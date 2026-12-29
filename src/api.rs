//! The daemon-side JSON/mutation API server and the shared
//! dashboard data logic behind it.
//!
//! The daemon serves JSON only on `api_bind:api_port` (defaults
//! `127.0.0.1:8081`; `api_port: 0` disables the listener for a
//! headless daemon): `GET /api/state` (the published state as one
//! DTO, see `crate::api_dto`), `GET /api/entry-view` (one
//! entry's OCR/comparison view for the item page),
//! `GET /api/worker-log` (the item page's initial
//! worker-activity page), `GET /api/metrics` (the efficiency
//! metrics — once published, as of the last publish, the same
//! shape the cycle tab renders, so `api_request` counts lag
//! until the next publish; before the first publication, a
//! live fallback take, below), the existing
//! `/api/queue`, `/api/item`, `/api/item/log`, `/api/budget` and
//! `/api/activity` JSON handlers, `GET /api/scope`, and the mutations
//! (`POST /api/priority`, `/api/decide`, `/api/review-decide`,
//! `/api/update-check`, `/api/item/cancel`, `/api/item/retry`,
//! `/api/scope/preview`, `/api/scope/apply`)
//! with their peer rules (loopback-or-bearer-token for
//! priority/decide/review-decide, loopback-caller-only for update-check, worker-control and scope, attested by token plus protocol header across a bridge), `application/json`
//! requirement, audit lines, and coordinated disk writes
//! while a cycle holds the queue lock: a mutation lands
//! through the same guarded-save path the CLI operator
//! actions use, with its binding re-validated per attempt,
//! instead of refusing for the cycle's whole length. Every mutation parse rejects cross-site fetch metadata and any
//! `Sec-Fetch-Site` other than `same-origin` and a browser
//! `Origin` that is not the UI's own: a loopback peer must
//! name this loopback UI, a non-loopback token mutation must
//! be same-origin (`Origin` matching `Host`), and scope
//! additionally requires a local `Host`. A client with no
//! `Origin` (the CLI, the UI proxy hop) passes that gate and
//! still faces the peer/token rule. Browser reads from a loopback peer face the same
//! origin rule, so a DNS-rebound site cannot read state through
//! the victim's browser; reads from a non-loopback peer keep the
//! documented unauthenticated LAN/bridge behaviour. With
//! browser password auth enabled, POSTs to the UI sign-in and
//! logout routes face the same-origin rule too, and so does
//! every `Authorization`-carrying request on any route:
//! cached Basic credentials are ambient, so the origin gate
//! is what stops a cross-site form or subresource riding
//! them into a session mint, a cookie clear, or an argon2
//! verify on a read or unknown route. Headerless,
//! same-origin, and `Sec-Fetch-Site: none` requests pass
//! that gate; the credential check still decides. The
//! `freshcrab-ui` process renders HTML from `/api/state` and
//! proxies `/api/*` here, adding `Freshcrab-Update-Check: v1`
//! after validating update-check callers and the worker-control
//! protocol header after validating cancel/retry callers. It holds the daemon token server-side, no queue or config file.
//!
//! Reads render from the daemon-published snapshot, never the
//! live queue: `ArcSwap<PublishedState>` seeded at startup,
//! refreshed during worker runs and at cycle stage boundaries
//! (poll, discovery, classify) via the queue `on_progress`
//! hook — entries, poll and coverage advancing together —
//! and re-published at cycle end. Before the first publish
//! `/api/state` answers 503; the other reads keep the
//! per-request fallback take. `/api/metrics` is one of those:
//! before the first publication it answers 200 from that
//! fallback take, so its efficiency metrics are a live
//! snapshot of the metrics store at request time (503 only
//! when no queue/budget take is available at all); after the
//! first publication it serves the published
//! `efficiency_metrics` as of the last publish, so counts
//! recorded since lag until the next publish. Redaction
//! (`safe_record`) and the identity-record scrub run here, with
//! the data, before anything crosses the wire.
//!
//! One request per connection, no keep-alive: a single-threaded
//! accept loop with socket timeouts bounds what one slow client
//! can hold up. A bind failure is fatal when the API is enabled,
//! matching the dashboard rule it replaces; disabling is the
//! explicit `api_port: 0` config choice.

pub mod builds;
pub mod item_log;
pub mod ocr;
mod scope;
pub mod spend;
pub mod theme;

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::{Arc, Mutex, MutexGuard, TryLockError};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime};

mod run_controls;

use arc_swap::ArcSwap;
use geectl::config as geectl_config;
use percent_encoding::{NON_ALPHANUMERIC, percent_decode_str, utf8_percent_encode};
use serde::{Deserialize, Serialize};

use crate::api_dto::{
    API_VERSION, AlwaysNull, ApiErrorKindDto, BudgetDto, BudgetPacingDto, BudgetResponseDto,
    ComparisonMissingDto, ComparisonViewDto, ConfigViewDto, DailySrCapDto, DecideRequest,
    DecideResponse, DecisionViewDto, EfficiencyMetricsDto, EntryViewDto, ErrorDto,
    GeectlMetricsDto, InstancesDto, ItemResponseDto, ItemReviewResponseDto, ItemUpdaterResponseDto,
    ObsBuildSummaryDto, OcrViewDto, PackageCoverageDto, PackageTotalDto, PackageTotalsDto,
    PriorityRequest, PriorityResponse, QueueResponseDto, QueueRowDto, ReviewActionCapDto,
    ReviewActionTotalDto, ReviewDecideRequest, ReviewDecideResponse, ReviewKindDto, SnapshotDto,
    StateDto, TokensMicrosCapDto, TokensMicrosDto, ToolMetricsDto, UnavailableStatusDto,
    UpdaterKindDto,
};
mod update_check;
pub use crate::api_dto::{ActivityStats, DayActivity};
use crate::config::{
    Config, PreparedPriorityOverrides, Priority, SharedModeBoundary, load_config,
    set_priority_override, valid_override_handle,
};
use crate::daemon::{PollAttempt, PollState, effective_dry_run, effective_testing};
use crate::dry_run::DryRun;
use crate::forward::ForwardVerdict;
use crate::ident::identity_reference;
use crate::metrics::Metrics;
use crate::notify::{Notifier, submission_url};
use crate::observer::{BudgetSnapshot, Observer};
use crate::queue::{
    CoordinatedError, DAY_SECS, DiskRows, HandoffDecision, LastCycleDispatch, Queue, QueueEntry,
    UpdateKind, coordinated_disk_action, day_key, day_of_epoch, day_start, instance_key, now_unix,
    parse_day, sr_filed_in_range, testing_graduation_fingerprint_for, ts_in_range,
};
use crate::review_queue::{
    ActionCapRow, InstanceScan, ReviewQueue, ReviewRecord, TERMINAL_RETENTION_DAYS,
    action_cap_rows, cap_reached, enumerate_instances, today_action_usage_at,
};
pub use crate::status::format_cycle_time;
use crate::status::{StatusData, present_instance_names};

/// Maximum request head including the terminating blank line, excluding the body.
pub const MAX_REQUEST_BYTES: usize = 64 * 1024;
/// The largest request body the parser accepts: 64 KiB.
pub const MAX_BODY_BYTES: usize = 64 * 1024;
/// The socket timeout for one connection, and the total deadline
/// for reading its request.
pub const CONNECTION_TIMEOUT_SECS: u64 = 10;
/// The dashboard page size: 100 rows, the cut disclosed.
pub const PAGE_SIZE: usize = 100;

const MAX_LOG_VALUE_CHARS: usize = 500;

/// Render a value that may carry remote or request-derived bytes
/// safe against log-line forging: every Cc control character
/// (newline, carriage return, NUL, ...) becomes U+FFFD and the
/// result is capped, so a crafted value cannot forge a log line
/// or flood the log. Cf format characters (including bidi
/// overrides) pass through unchanged: they cannot start a new
/// log line, so they are outside this helper's scope. All
/// request-fed log sites go through this — never interpolate
/// raw remote data into a log message. Its production caller is
/// the priority-mutation audit line, which interpolates the
/// request-supplied handle through this helper; the socket smoke
/// tests below are the other callers.
pub fn sanitize_for_log(value: &str) -> String {
    let mut out = String::with_capacity(value.len().min(MAX_LOG_VALUE_CHARS));
    for ch in value.chars().take(MAX_LOG_VALUE_CHARS) {
        if ch.is_control() {
            out.push('\u{FFFD}');
        } else {
            out.push(ch);
        }
    }
    out
}

/// Rate bound for audit lines an unauthenticated caller can
/// trigger (credential failures, login refusals, mutation
/// refusals): at most `AUDIT_LOG_PER_MINUTE` lines a minute
/// print, the rest count into one suppressed summary when
/// the window rolls. Per-line sanitizing alone left the
/// rate unbounded, so a guessing burst could flood the
/// journal faster than the lockout it was already hitting.
pub const AUDIT_LOG_PER_MINUTE: usize = 60;

#[derive(Default)]
struct AuditLogLimiter {
    window_start: Option<Instant>,
    printed: usize,
    suppressed: usize,
}

impl AuditLogLimiter {
    /// Whether this line prints now; a rolled window first
    /// reports how many lines the last window suppressed.
    fn admit(&mut self, now: Instant) -> (bool, usize) {
        let rolled = self
            .window_start
            .is_none_or(|start| now.duration_since(start) >= Duration::from_secs(60));
        let suppressed = if rolled {
            self.window_start = Some(now);
            self.printed = 0;
            std::mem::take(&mut self.suppressed)
        } else {
            0
        };
        if self.printed < AUDIT_LOG_PER_MINUTE {
            self.printed += 1;
            (true, suppressed)
        } else {
            self.suppressed += 1;
            (false, suppressed)
        }
    }
}

thread_local! {
    static AUDITED_THIS_REQUEST: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    static AUDIT_REQUEST_ARMED: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    static AUDIT_DETAIL: std::cell::RefCell<Option<String>> =
        const { std::cell::RefCell::new(None) };
}

/// Reset the per-request audit marker at the connection
/// layer; the connection refusal line prints only when no
/// handler outcome line already audited this request.
pub fn audit_request_reset() {
    AUDITED_THIS_REQUEST.with(|flag| flag.set(false));
    AUDIT_REQUEST_ARMED.with(|flag| flag.set(true));
    AUDIT_DETAIL.with(|detail| *detail.borrow_mut() = None);
}

pub fn audit_request_end() {
    AUDIT_REQUEST_ARMED.with(|flag| flag.set(false));
    AUDIT_DETAIL.with(|detail| *detail.borrow_mut() = None);
}

/// Record operation detail for this request's single audit
/// entry without printing it: the final outcome line (peer
/// and status, logged once the outcome is known) carries
/// the detail, so an inner failure or success detail can
/// neither consume the audit slot before verification nor
/// suppress the peer/status summary. Detail recorded
/// outside a request scope is dropped at the next reset
/// rather than leaking into another request's entry.
pub fn audit_detail(detail: String) {
    AUDIT_DETAIL.with(|slot| {
        let mut slot = slot.borrow_mut();
        match slot.as_mut() {
            Some(existing) => {
                existing.push_str("; ");
                existing.push_str(&detail);
            }
            None => *slot = Some(detail),
        }
    });
}

fn audit_detail_pending() -> bool {
    AUDIT_DETAIL.with(|detail| detail.borrow().is_some())
}

/// The connection layer's final outcome line: printed once,
/// when no handler line already audited this request, for
/// every refusal — and for a success-status response that
/// carries deferred failure detail (a page served without
/// its CSRF chrome), so recorded detail is never dropped
/// silently. The line carries peer and status; deferred
/// detail rides it (see `audit_detail`).
pub fn audit_final_outcome(line: String, status: u16) {
    if !audit_request_seen() && (status >= 400 || audit_detail_pending()) {
        audit_log_outcome(line, status);
    }
}

pub fn audit_request_seen() -> bool {
    AUDITED_THIS_REQUEST.with(|flag| flag.get())
}

pub(crate) fn audit_request_armed() -> bool {
    AUDIT_REQUEST_ARMED.with(|flag| flag.get())
}

/// Which rate budget an audit line draws on. Refusals an
/// unauthenticated caller can trigger, operator successes,
/// and background failures (config reload, scan, panic)
/// each get their own, so a flood in one class cannot
/// suppress the others.
#[derive(Clone, Copy)]
enum AuditBudget {
    Refusal,
    Success,
    Background,
}

/// Print one audit line through the shared rate bound.
/// Callers pass a fully built line carrying only static
/// outcomes, canonical peers and recognized route names —
/// never a presented credential, token, or raw target.
/// Non-request audit lines (config reload, scan, panic):
/// bounded on the background budget, but they neither mark
/// nor are suppressed by the per-request audit owner.
pub fn audit_log_background(line: String) {
    let seen = AUDITED_THIS_REQUEST.with(|flag| flag.get());
    AUDITED_THIS_REQUEST.with(|flag| flag.set(false));
    audit_log_bounded(line, AuditBudget::Background);
    AUDITED_THIS_REQUEST.with(|flag| flag.set(seen));
}

pub fn audit_log(line: String) {
    audit_log_bounded(line, AuditBudget::Refusal);
}

/// Success/operator audit lines share a separate budget so
/// an unauthenticated refusal flood cannot suppress them.
pub fn audit_log_outcome(line: String, status: u16) {
    audit_log_bounded(
        line,
        if status < 400 {
            AuditBudget::Success
        } else {
            AuditBudget::Refusal
        },
    );
}

pub fn audit_log_success(line: String) {
    audit_log_bounded(line, AuditBudget::Success);
}

fn audit_log_bounded(line: String, budget: AuditBudget) {
    // One audit line per request: the final outcome line
    // owns it, carrying any deferred operation detail;
    // later outcome/status lines for the same request are
    // suppressed at this shared layer. Background lines
    // neither consume the detail nor the request slot.
    let armed = AUDIT_REQUEST_ARMED.with(|flag| flag.get());
    if armed && AUDITED_THIS_REQUEST.with(|flag| flag.replace(true)) {
        AUDIT_DETAIL.with(|detail| *detail.borrow_mut() = None);
        return;
    }
    let line = if armed && !matches!(budget, AuditBudget::Background) {
        match AUDIT_DETAIL.with(|detail| detail.borrow_mut().take()) {
            Some(detail) => format!("{line}; {detail}"),
            None => line,
        }
    } else {
        line
    };
    // One journal line per entry, whatever a caller built.
    let line = line.replace(['\n', '\r'], " ");
    static LIMITER: std::sync::Mutex<AuditLogLimiter> = std::sync::Mutex::new(AuditLogLimiter {
        window_start: None,
        printed: 0,
        suppressed: 0,
    });
    static SUCCESS_LIMITER: std::sync::Mutex<AuditLogLimiter> =
        std::sync::Mutex::new(AuditLogLimiter {
            window_start: None,
            printed: 0,
            suppressed: 0,
        });
    static BACKGROUND_LIMITER: std::sync::Mutex<AuditLogLimiter> =
        std::sync::Mutex::new(AuditLogLimiter {
            window_start: None,
            printed: 0,
            suppressed: 0,
        });
    let limiter = match budget {
        AuditBudget::Refusal => &LIMITER,
        AuditBudget::Success => &SUCCESS_LIMITER,
        AuditBudget::Background => &BACKGROUND_LIMITER,
    };
    let (admit, suppressed) = limiter
        .lock()
        .map(|mut limiter| limiter.admit(Instant::now()))
        .unwrap_or((true, 0));
    if suppressed > 0 {
        eprintln!("freshcrab: audit log suppressed {suppressed} line(s) in the last minute");
    }
    if admit {
        eprintln!("{line}");
    }
}

/// An immutable copy of the queue store at one instant, taken by
/// the server thread from the daemon's in-memory queue. Handlers
/// render from this alone — never from the live `Queue` — so a
/// render cannot race a cycle's mutation, and handler tests build
/// one from a canned `Queue` without binding a port.
#[derive(Debug, Clone)]
pub struct QueueSnapshot {
    pub entries: Vec<QueueEntry>,
    pub reviews: Vec<ReviewRecord>,
    /// The batched coordinated-release records: a batch lock,
    /// escalation or testing hold stands on the batch record
    /// with member state untouched, so the dashboard sections
    /// read batches beside entries or they read false none
    /// mid-batch, exactly like the status view.
    pub batches: Vec<crate::batch::BatchRecord>,
    pub last_cycle_dispatch: Option<LastCycleDispatch>,
    pub check_instance: Option<String>,
    pub update_checks: Vec<crate::api_dto::UpdateCheckDto>,
    pub outcomes: crate::outcomes::Outcomes,
    /// SRs filed on the budget day, which may precede a decision refresh.
    pub srs_filed_today: usize,
    /// Daily-SR-cap slots reserved at snapshot time: the display
    /// reads the same exhausted rule as the gates, so the panel
    /// never reports the cap unreached while a run is cap-stopped
    /// on reservations.
    pub reserved_sr_slots: usize,
    pub hygiene_watched: HashSet<String>,
    pub snapshot_at: u64,
    /// True when the snapshot reads the dry-run shadow fork:
    /// the namespace of the state shown, fixed at startup
    /// whatever the config gate now says.
    pub shadow: bool,
}

impl QueueSnapshot {
    /// True when no daily-SR-cap slot is left at snapshot time:
    /// the snapshot side of `Queue::no_sr_slot_left`, over the
    /// carried counts — the budget display reads it, so the panel
    /// and the gates answer from the one rule.
    pub fn no_sr_slot_left(&self, cap: Option<u32>) -> bool {
        cap_reached(
            cap.map(|cap| cap as usize),
            self.srs_filed_today + self.reserved_sr_slots,
        )
    }

    pub fn from_queue_at(queue: &Queue, now: u64) -> Self {
        Self::for_budget(queue, now, now)
    }

    fn for_budget(queue: &Queue, now: u64, budget_at: u64) -> Self {
        let mut outcomes = queue.outcomes.clone();
        for entry in queue.entries() {
            if entry
                .lock
                .as_ref()
                .is_some_and(|lock| lock.unnamed_run.is_some())
            {
                outcomes.finish_claim(entry, cohorts::Run::Pending);
            }
        }
        Self {
            entries: queue.entries().to_vec(),
            outcomes,
            reviews: queue.reviews().to_vec(),
            batches: queue.batches().to_vec(),
            check_instance: queue.check_instance.clone(),
            update_checks: queue
                .update_checks
                .iter()
                .map(|check| {
                    // Exhaustive destructure: a new check field
                    // breaks this conversion until the DTO
                    // carries it. `requested_at`/`completed_at`
                    // are the deliberate omissions — cooldown
                    // bookkeeping, not wire data.
                    let crate::queue::checks::Check {
                        id,
                        instance,
                        package,
                        requested_at: _,
                        completed_at: _,
                        outcome,
                    } = check;
                    crate::api_dto::UpdateCheckDto {
                        id: *id,
                        package: package.clone(),
                        instance: instance.clone(),
                        label: outcome.label().to_owned(),
                    }
                })
                .collect(),
            last_cycle_dispatch: queue.last_cycle_dispatch().cloned(),
            srs_filed_today: queue.srs_filed_on_day(day_of_epoch(budget_at)),
            reserved_sr_slots: queue.reserved_sr_slots(),
            hygiene_watched: queue.hygiene_watched_packages(),
            snapshot_at: now,
            shadow: queue.is_shadow(),
        }
    }
}

/// Whether a cycle is running right now, and when the current or
/// last one started and finished: the daemon status the dashboard
/// renders as-is. `finished_at` is the last cycle that completed;
/// a cycle that was skipped (kill switch, throttled budget) still
/// counts as finished — it ran and did nothing.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CycleStatus {
    pub in_progress: bool,
    pub started_at: Option<u64>,
    pub finished_at: Option<u64>,
}

/// The dashboard state the daemon publishes: the last snapshot
/// and budget take, the cycle status, and the last cycle's poll
/// summary. The daemon seeds it at startup and re-publishes at
/// the end of every cycle; the server thread reads it under a
/// `try_lock` and never blocks on a cycle for it.
#[derive(Clone, Default)]
pub struct PublishedState {
    pub(crate) snapshot: Option<Arc<QueueSnapshot>>,
    pub(crate) budget: Option<Arc<BudgetTake>>,
    /// Disk-landed operator mutations the live queue has not
    /// merged yet, retained across publishes: every snapshot
    /// rebuild reapplies them, so a stage-boundary progress
    /// publish or the cycle-end publish cannot erase a
    /// recorded decision the daemon save has not merged.
    pub(crate) overlays: Vec<PendingOverlay>,
    pub cycle: CycleStatus,
    pub poll: Option<PollState>,
    /// The last discovery sweep's coverage health, retained
    /// across publishes like the poll state.
    pub coverage: Option<crate::api_dto::CoverageHealthDto>,
    /// The last review classification's health, retained
    /// across publishes like the coverage.
    pub review_classification: Option<crate::api_dto::ReviewClassificationHealthDto>,
    /// The releaser audit trail as of the last publish,
    /// retained across stage refreshes like the coverage.
    /// `None` before the first publish names a queue store.
    pub releaser_audit: Option<crate::api_dto::ReleaserAuditDto>,
    pub tool_metrics: ToolMetricsDto,
    pub efficiency_metrics: EfficiencyMetricsDto,
}

/// The read half of a published state: the snapshot and budget
/// take unwrapped, so a handler never has to guess whether a
/// published state is complete.
#[derive(Clone)]
pub struct PublishedRead {
    pub snapshot: Arc<QueueSnapshot>,
    pub budget: Arc<BudgetTake>,
    pub cycle: CycleStatus,
    pub poll: Option<PollState>,
    pub coverage: Option<crate::api_dto::CoverageHealthDto>,
    pub review_classification: Option<crate::api_dto::ReviewClassificationHealthDto>,
    pub releaser_audit: Option<crate::api_dto::ReleaserAuditDto>,
    pub tool_metrics: ToolMetricsDto,
    pub efficiency_metrics: EfficiencyMetricsDto,
}

/// The state the server thread shares with the daemon: the
/// in-memory queue and the in-memory observer behind mutexes,
/// and the config path the thread reloads per request (last-good
/// on a bad reload).
pub struct ApiState {
    pub queue: Arc<Mutex<Queue>>,
    /// The last state the daemon published (seeded at startup,
    /// re-published at each cycle end): the server thread loads
    /// this instead of taking the queue lock per request, so a
    /// read serves the daemon's state as-is even while a cycle
    /// holds the lock. An `ArcSwap`, not a mutex: a read loads
    /// the latest publication lock-free, and a write swaps it
    /// in with an RCU update — neither can be defeated by a
    /// live lock held elsewhere.
    pub published: ArcSwap<PublishedState>,
    /// The daemon's observer: the budget snapshot is taken from
    /// here per request, never from the ledger file, so the panel
    /// shows live reservations.
    pub observer: Arc<Mutex<Observer>>,
    pub config_path: String,
    /// The queue store path: a mutation that lands while a cycle
    /// holds the queue lock writes through the coordinated disk
    /// path at this path instead of refusing.
    pub queue_path: String,
    /// The daemon's startup dry-run override (CLI flag > env
    /// var), fixed for the run: the decide endpoints resolve the
    /// effective dry-run per request as override-or-config (the
    /// daemon loop's formula), so a decide in dry-run records
    /// into the shadow preview with a `-shadow` label, and a
    /// mode/namespace mismatch answers 409.
    pub dry_run_override: Option<bool>,
    /// The daemon's startup testing override (CLI flag > env
    /// var), fixed for the run: the config view resolves the
    /// effective testing mode as override-or-config (the
    /// daemon loop's formula), so a `--testing` startup
    /// serves testing and a `--no-testing` startup never does,
    /// whatever the config file says.
    pub testing_override: Option<bool>,
    /// The mode boundary shared with the daemon loop: a safe
    /// window either side observes on reload ratchets it for
    /// both, so the API never serves live after the daemon
    /// has seen safe (see `SharedModeBoundary`).
    pub mode_boundary: SharedModeBoundary,
    /// The daemon-shared broker gate/latch state: a safe
    /// flip this API observes on reload publishes here, so
    /// running worker brokers refuse mutating operations
    /// before the daemon's next cycle.
    pub broker_state: Arc<crate::worker_broker::BrokerState>,
    /// The daemon's metrics store, shared with the cycle: the
    /// publish path reads the retained rpmcrab sum from it.
    pub metrics: Arc<Metrics>,
    /// The configured mutation token (`FRESHCRAB_API_TOKEN`
    /// at daemon startup), or `None` for loopback-only
    /// mutations. Never served, never logged.
    pub mutation_token: Option<String>,
}

impl ApiState {
    pub fn watch_cycle(self: &Arc<Self>, queue: &mut Queue, reloaded: bool) {
        // Only a successful reload can displace an unpublished failed decision.
        // A snapshot carrying unmerged disk overlays differs
        // from the live queue by exactly those overlays; that
        // difference is recorded operator work, not an
        // unpublished failure, and progress must keep flowing.
        let current = self.published.load();
        if !current.snapshot.as_ref().is_some_and(|snapshot| {
            let mut expected = QueueSnapshot::from_queue_at(queue, snapshot.snapshot_at);
            let mut overlays = current.overlays.clone();
            apply_overlays(&mut expected, &mut overlays);
            snapshot.entries == expected.entries
                && snapshot.reviews == expected.reviews
                && snapshot.batches == expected.batches
                && snapshot.update_checks == expected.update_checks
        }) {
            if !reloaded {
                return;
            }
            refresh_published_snapshot(&self.published, queue);
        }
        let state = Arc::downgrade(self);
        queue.on_progress = Some(Box::new(move |queue, progress| {
            if let Some(state) = state.upgrade() {
                refresh_published_stage(&state.published, queue, progress);
            }
        }));
    }

    /// The releaser audit trail beside the queue store, in
    /// the queue's own namespace (`shadow` copied from the
    /// queue under its lock), loaded for `publish`. The
    /// caller loads it outside the queue and observer
    /// locks: reading and validating the trail (up to
    /// 16 MiB) must never hold queue mutations hostage to
    /// disk I/O. An unnamed store (no queue path) loads
    /// none: a relative audit path would read whatever
    /// the working directory holds. An unreadable trail
    /// loads the fixed marker, never an empty history.
    pub fn load_releaser_audit(&self, shadow: bool) -> Option<crate::api_dto::ReleaserAuditDto> {
        (!self.queue_path.is_empty()).then(|| {
            crate::api_dto::ReleaserAuditDto::from_trail(crate::releaser::load_audit_records(
                &crate::releaser::audit_path_for_mode(&self.queue_path, shadow),
            ))
        })
    }

    /// Publish the dashboard state at the end of a cycle (or the
    /// startup seed): a fresh snapshot and budget take from the
    /// queue and observer the daemon holds, plus the cycle's poll
    /// summary and status. The takes are built before the swap,
    /// and the swap is an RCU update on the current publication:
    /// a read loads the latest publication lock-free and never
    /// blocks on a cycle, and a concurrent decision refresh is
    /// preserved, not clobbered. A cycle that recorded no poll
    /// leaves the last poll in place. Both takes share one
    /// captured instant, so the queue half's SR count and the
    /// budget half's spend are keyed to the same day even across
    /// a midnight UTC boundary.
    pub fn publish(
        &self,
        queue: &Queue,
        observer: &Observer,
        poll: Option<PollAttempt>,
        cycle: CycleStatus,
        releaser_audit: Option<crate::api_dto::ReleaserAuditDto>,
    ) {
        // Build the takes before the swap: the clones run while
        // the daemon holds the queue and observer locks, and a
        // read racing a publish loads the previous publication,
        // never a half-swapped one. The swap is an RCU update
        // on the current publication, so a decision refresh that
        // lands between the load and the swap is retried onto
        // the newer value instead of being clobbered. One
        // instant for both halves: the queue snapshot and the
        // budget take derive their stamps and days from the same
        // `now`, so a publication can never mix days across a
        // midnight UTC boundary between the two takes.
        let now = now_unix();
        let snapshot = Arc::new(QueueSnapshot::from_queue_at(queue, now));
        let budget = Arc::new(take_budget_at(observer, now));
        let tool_metrics = tool_metrics(&self.metrics);
        let efficiency_metrics = EfficiencyMetricsDto::from(&self.metrics.snapshot());
        // Counters before the RCU: the closure may retry, and
        // cloning the record must never clone the down set.
        let poll = poll.map(PollAttempt::into_record);
        self.published.rcu(|current| {
            let mut next = (**current).clone();
            // A disk-landed mutation the queue has not merged
            // yet survives the publish: reapply its overlay
            // onto the fresh snapshot instead of erasing the
            // recorded decision at cycle end.
            let mut snapshot = snapshot.as_ref().clone();
            apply_overlays(&mut snapshot, &mut next.overlays);
            next.snapshot = Some(Arc::new(snapshot));
            next.budget = Some(Arc::clone(&budget));
            // A failed or skipped attempt replaces the latest
            // outcome and keeps the last success with its own
            // timestamp; a cycle with no poll attempt (seed,
            // requested wake) leaves the poll state untouched.
            if let Some(attempt) = poll.clone() {
                next.poll = Some(match next.poll.take() {
                    Some(mut state) => {
                        state.record_published(attempt);
                        state
                    }
                    None => PollState::from_record(attempt),
                });
            }
            next.cycle = cycle.clone();
            next.releaser_audit = releaser_audit.clone();
            next.tool_metrics = tool_metrics.clone();
            next.efficiency_metrics = efficiency_metrics.clone();
            Arc::new(next)
        });
    }

    /// Mark a cycle started: the dashboard shows the cycle in
    /// progress until the cycle-end publish clears it. The
    /// finished stamp is kept, so the page still says when the
    /// last cycle completed. The update touches the cycle half
    /// only, and takes no lock — marking a cycle started can
    /// never hold a decision refresh (or a read) off, and the
    /// snapshot, budget and poll halves survive it untouched.
    pub fn mark_cycle_started(&self, at: u64) {
        self.published.rcu(|current| {
            let mut next = (**current).clone();
            next.cycle = CycleStatus {
                in_progress: true,
                started_at: Some(at),
                finished_at: current.cycle.finished_at,
            };
            Arc::new(next)
        });
    }

    /// Record one discovery sweep's coverage health: retained
    /// across publishes (like the poll state) so a partial
    /// sweep banners until a later sweep replaces it. A cycle
    /// that ran no sweep leaves the last coverage in place.
    pub fn record_coverage(&self, coverage: Option<crate::api_dto::CoverageHealthDto>) {
        let Some(coverage) = coverage else {
            return;
        };
        self.published.rcu(|current| {
            let mut next = (**current).clone();
            next.coverage = Some(coverage.clone());
            Arc::new(next)
        });
    }

    /// Record one review classification's health: retained
    /// across publishes (like the coverage) so a failed
    /// classification banners until a later one replaces it.
    /// A cycle that ran no classification leaves the last
    /// health in place.
    pub fn record_review_classification(
        &self,
        health: Option<crate::api_dto::ReviewClassificationHealthDto>,
    ) {
        let Some(health) = health else {
            return;
        };
        self.published.rcu(|current| {
            let mut next = (**current).clone();
            next.review_classification = Some(health.clone());
            Arc::new(next)
        });
    }

    /// Read the last published dashboard state, if any: a
    /// lock-free load of the latest publication, so a read never
    /// blocks on a publish — or 503s because one is in flight.
    /// `None` only when nothing was ever published: the caller
    /// falls back to the per-request take, and only then to 503.
    pub fn read_published(&self) -> Option<PublishedRead> {
        let published = self.published.load_full();
        let snapshot = published.snapshot.clone()?;
        let budget = published.budget.clone()?;
        Some(PublishedRead {
            snapshot,
            budget,
            cycle: published.cycle.clone(),
            poll: published.poll.clone(),
            coverage: published.coverage.clone(),
            review_classification: published.review_classification.clone(),
            releaser_audit: published.releaser_audit.clone(),
            tool_metrics: published.tool_metrics.clone(),
            efficiency_metrics: published.efficiency_metrics.clone(),
        })
    }
}

/// Decisions and worker progress advance only the queue. RCU preserves
/// concurrent cycle markers and pins SR usage to the stored budget day.
/// Unmerged disk overlays reapply onto the rebuilt snapshot, so
/// stage-boundary progress never un-records a decision the
/// daemon save has not merged yet.
fn refresh_published_snapshot(published: &ArcSwap<PublishedState>, queue: &Queue) {
    refresh_published_stage(published, queue, &crate::queue::StageProgress::default());
}

/// One stage-boundary publication: the rebuilt snapshot and
/// the boundary's poll and coverage swap in together, so a
/// read never mixes this stage's entries with the previous
/// cycle's poll or coverage. The cycle status and budget take
/// are preserved; unmerged disk overlays reapply onto the
/// rebuilt snapshot exactly as a plain progress refresh does.
fn refresh_published_stage(
    published: &ArcSwap<PublishedState>,
    queue: &Queue,
    progress: &crate::queue::StageProgress,
) {
    let now = now_unix();
    published.rcu(|current| {
        let budget_at = current.budget.as_ref().map_or(now, |budget| budget.at);
        let mut snapshot = QueueSnapshot::for_budget(queue, now, budget_at);
        let mut next = (**current).clone();
        apply_overlays(&mut snapshot, &mut next.overlays);
        next.snapshot = Some(Arc::new(snapshot));
        if let Some(attempt) = &progress.poll {
            next.poll = Some(match next.poll.take() {
                Some(mut state) => {
                    state.record_published(attempt.clone());
                    state
                }
                None => PollState::from_record(attempt.clone()),
            });
        }
        if let Some(coverage) = &progress.coverage {
            next.coverage = Some(coverage.clone());
        }
        Arc::new(next)
    });
}

/// The identity of a config file at one stat: mtime and size,
/// plus inode and ctime on Unix. Mtime alone misses a rewrite
/// inside one timestamp tick and a same-mtime replacement;
/// size catches the tick rewrite only when the length
/// changes, and inode/ctime catch the replacement on Unix.
/// Off Unix, a same-length rewrite inside one tick carries
/// the same stamp and is not proven changed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct FileStamp {
    modified: Option<SystemTime>,
    len: u64,
    #[cfg(unix)]
    inode: u64,
    #[cfg(unix)]
    ctime: i64,
    #[cfg(unix)]
    ctime_nsec: i64,
}

impl FileStamp {
    /// The stamp of the file at `path`, `None` when it cannot
    /// be stat-ed (missing or unreadable).
    fn of(path: &std::path::Path) -> Option<FileStamp> {
        let metadata = std::fs::metadata(path).ok()?;
        #[cfg(unix)]
        let (inode, ctime, ctime_nsec) = {
            use std::os::unix::fs::MetadataExt;
            (metadata.ino(), metadata.ctime(), metadata.ctime_nsec())
        };
        Some(FileStamp {
            modified: metadata.modified().ok(),
            len: metadata.len(),
            #[cfg(unix)]
            inode,
            #[cfg(unix)]
            ctime,
            #[cfg(unix)]
            ctime_nsec,
        })
    }

    /// A synthetic stamp for tests pinning the cache key.
    #[cfg(test)]
    fn synthetic(modified: SystemTime, len: u64) -> FileStamp {
        FileStamp {
            modified: Some(modified),
            len,
            #[cfg(unix)]
            inode: 0,
            #[cfg(unix)]
            ctime: 0,
            #[cfg(unix)]
            ctime_nsec: 0,
        }
    }
}

/// The shared reload discipline for the per-request caches: the
/// file stamp at the last good load and the last load failure. A
/// reload runs only when the file changed since the last load; a
/// missing/unreadable file has no stamp and reloads on every
/// request, with the failure logged once per distinct error
/// instead of once per request. The gate is the mechanics only:
/// what a cache serves on failure is its own policy.
#[derive(Default)]
pub(crate) struct ReloadGate {
    stamp: Option<FileStamp>,
    last_error: Option<String>,
}

impl ReloadGate {
    /// True when `current` is a different stamp from the last
    /// good load, or when either side has no stamp to compare:
    /// without a stamp the file cannot be proven unchanged, so
    /// the caller reloads.
    fn stale(&self, current: Option<FileStamp>) -> bool {
        match (current, self.stamp) {
            (Some(current), Some(last)) => current != last,
            _ => true,
        }
    }

    /// True when `current` matches the stamp of the last good
    /// load exactly, including both missing: a successful load
    /// with no stamp (a missing config file, the default config)
    /// caches like any other unchanged file. The scan cache uses
    /// this; `stale` treats unknown as changed, which is right
    /// for the config failure path but would rescan a
    /// missing-config scan on every request.
    fn unchanged(&self, current: Option<FileStamp>) -> bool {
        self.stamp == current
    }

    /// Forget the last failure: the current stamp matches the
    /// last good load again — an intervening changed file that
    /// failed to load has reverted (for example it appeared,
    /// failed, and was removed) — so the served value is
    /// current, and a warning naming that failure would never
    /// clear on its own: the unchanged early return runs no
    /// load to clear it.
    fn note_unchanged(&mut self) {
        self.last_error = None;
    }

    /// Record a good load at `stamp`: the gate stops reloading
    /// until the file changes, and forgets the last failure.
    fn note_success(&mut self, stamp: Option<FileStamp>) {
        self.stamp = stamp;
        self.last_error = None;
    }

    /// Record a failed load; true when this failure has not been
    /// logged yet (the caller logs it), false when the same
    /// failure was already logged.
    fn note_failure(&mut self, message: &str) -> bool {
        if self.last_error.as_deref() == Some(message) {
            return false;
        }
        self.last_error = Some(message.to_string());
        true
    }
}

/// The per-request config reload cache: a reload gate plus the
/// last config-load error. A failed reload keeps the last good
/// config and records the error for the panel warning — a broken
/// edit must not silently drop the kill switch or the caps to
/// their defaults, and the recorded error keeps the staleness
/// visible instead of silent. A successful reload is clamped
/// to the shared mode boundary (see `SharedModeBoundary`): it
/// may move toward safe, never away, so a config edit cannot
/// flip the served mode live between requests — and a safe
/// window the daemon cycle observed binds the API even when
/// the file flipped back before the next request.
pub(crate) struct ConfigCache {
    gate: ReloadGate,
    config_error: Option<String>,
    /// The mode boundary shared with the daemon loop. It
    /// outlives this cache: resetting the cache (scope apply)
    /// keeps the same ratchet.
    mode_boundary: SharedModeBoundary,
    /// The daemon-shared broker state the ratcheted gate
    /// tightens on every reload check: publication is
    /// tighten-only, so an unchanged-config request never
    /// erases a stricter gate the daemon cycle forced (a
    /// held dry flip's kill switch beside a dry-run
    /// boundary); cycle resets belong to the daemon.
    broker_state: Arc<crate::worker_broker::BrokerState>,
}

impl Default for ConfigCache {
    fn default() -> Self {
        ConfigCache::with_boundary(SharedModeBoundary::default())
    }
}

impl ConfigCache {
    /// A cache clamping reloads to `mode_boundary`, the
    /// ratchet shared with the daemon loop.
    pub(crate) fn with_boundary(mode_boundary: SharedModeBoundary) -> Self {
        Self::with_boundary_and_state(mode_boundary, Arc::default())
    }

    pub(crate) fn with_boundary_and_state(
        mode_boundary: SharedModeBoundary,
        broker_state: Arc<crate::worker_broker::BrokerState>,
    ) -> Self {
        ConfigCache {
            gate: ReloadGate::default(),
            config_error: None,
            mode_boundary,
            broker_state,
        }
    }

    /// Reset the reload cache after a scope apply replaced
    /// the config file: the replaced file reloads, but the
    /// shared mode boundary and the daemon-shared broker
    /// state both survive — a fresh broker state would
    /// publish later safe flips to an isolated instance no
    /// broker reads.
    pub(crate) fn reset_for_scope_apply(&mut self) {
        *self = ConfigCache::with_boundary_and_state(
            self.mode_boundary.clone(),
            Arc::clone(&self.broker_state),
        );
    }

    /// The recorded config-load error, if the last load failed.
    pub(crate) fn config_error(&self) -> Option<&str> {
        self.config_error.as_deref()
    }

    /// Reload `config` from `path` when the file changed since
    /// the last load. The served config is held to the shared
    /// boundary on every call, reload or not: the daemon may
    /// have ratcheted the boundary since this config was
    /// loaded, and a cached live config must not serve live
    /// after that.
    pub(crate) fn reload_if_stale(&mut self, path: &str, config: &mut Config) {
        let stamp = FileStamp::of(std::path::Path::new(path));
        if !self.gate.stale(stamp) {
            self.gate.note_unchanged();
            self.config_error = None;
            self.mode_boundary.enforce(config);
            self.broker_state.tighten_gate(self.mode_boundary.gate());
            return;
        }
        match load_config(path) {
            Ok(mut reloaded) => {
                self.mode_boundary.clamp_reload(&mut reloaded);
                // Publish the ratcheted gate: a safe flip
                // observed here binds running brokers now,
                // not at the daemon's next reload.
                self.broker_state.tighten_gate(self.mode_boundary.gate());
                *config = reloaded;
                self.gate.note_success(stamp);
                self.config_error = None;
            }
            Err(e) => {
                // The last good config still serves, held to
                // the boundary the daemon may have ratcheted
                // since it loaded.
                self.mode_boundary.enforce(config);
                self.broker_state.tighten_gate(self.mode_boundary.gate());
                let message = e.to_string();
                if self.gate.note_failure(&message) {
                    audit_log_background(format!(
                        "freshcrab-api: config reload failed: {}, keeping the last good config",
                        sanitize_for_log(&message)
                    ));
                }
                self.config_error = Some(message);
            }
        }
    }
}

/// The per-request instance-scan cache: a reload gate plus the
/// last scan. The scan runs only when the geectl config file
/// changed since the last scan; the file stamp is compared by
/// equality, so a missing config file (no stamp, default config)
/// caches like any other unchanged file, while a file appearing
/// later still rescans. Last-good on failure: a failed rescan
/// keeps serving the last scan and rescans on the next request,
/// with the failure logged once per distinct error instead of
/// once per request and marked stale (`is_stale`) so the
/// served scan is never silently stale — the raw error stays
/// in that log, never on the wire; a file reverting to the
/// cached stamp (appeared, failed, removed again) clears the
/// stale mark without a rescan, as the served scan is
/// current again. A request before any good scan renders the
/// unavailable warning. The scan also reads
/// credentials from the process environment, which does not
/// change mid-process; the file stamp is what the cache keys on.
#[derive(Default)]
pub struct ScanCache {
    gate: ReloadGate,
    scan: Option<Arc<InstanceScan>>,
}

impl ScanCache {
    /// The scan for this request: the cached scan when the geectl
    /// config file is unchanged since the last scan, a fresh scan
    /// otherwise.
    pub fn current(&mut self) -> Option<Arc<InstanceScan>> {
        let stamp = geectl_config::config_path()
            .ok()
            .and_then(|path| FileStamp::of(&path));
        self.current_with(stamp)
    }

    /// Whether the served scan is stale: the last rescan
    /// failed and the last good scan is still serving, so the
    /// instances shown may lag the config on disk. False
    /// while the served scan is current, and before any good
    /// scan (the unavailable warning covers that case). The
    /// rescan error itself is logged where it failed, never
    /// served: stale data is not an unavailable scan.
    pub fn is_stale(&self) -> bool {
        self.scan.is_some() && self.gate.last_error.is_some()
    }

    /// The scan for a given geectl config stamp, so tests pin the
    /// caching without touching the real config file.
    fn current_with(&mut self, stamp: Option<FileStamp>) -> Option<Arc<InstanceScan>> {
        // Equality, not stale: a missing config file has no
        // stamp, and a successful scan with stamp None (the
        // default config) caches like any other unchanged file.
        // stale treats unknown as changed, which is right for the
        // ConfigCache failure path but would rescan here on every
        // request.
        if self.scan.is_some() && self.gate.unchanged(stamp) {
            self.gate.note_unchanged();
            return self.scan.clone();
        }
        match enumerate_instances() {
            Ok(scan) => {
                self.gate.note_success(stamp);
                self.scan = Some(Arc::new(scan));
            }
            Err(e) => {
                let message = e.to_string();
                if self.gate.note_failure(&message) {
                    audit_log_background(format!(
                        "freshcrab-api: instance scan failed: {}",
                        sanitize_for_log(&message)
                    ));
                }
            }
        }
        self.scan.clone()
    }
}

/// Lock the shared queue, recovering from a poisoned mutex: a
/// cycle that panicked while holding the lock must not wedge the
/// daemon (or the dashboard) forever — the queue it held is still
/// readable.
pub(crate) fn lock_queue(queue: &Mutex<Queue>) -> MutexGuard<'_, Queue> {
    queue
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// Try to lock the shared queue for a mutation, recovering from a
/// poisoned mutex like `lock_queue` — but never blocking: the
/// daemon holds the lock for the whole of a cycle, which runs for
/// minutes, and a decide request must never block on it (see the
/// module docs). `None` means the daemon holds the lock right
/// now; the caller takes the coordinated disk path instead of
/// blocking or refusing (see `operator_queue`).
fn try_lock_queue(queue: &Mutex<Queue>) -> Option<MutexGuard<'_, Queue>> {
    match queue.try_lock() {
        Ok(guard) => Some(guard),
        Err(TryLockError::Poisoned(poisoned)) => Some(poisoned.into_inner()),
        Err(TryLockError::WouldBlock) => None,
    }
}

/// The queue one operator mutation acts on: the daemon's live
/// queue when no cycle holds it, else a read-only load of the
/// store the mutation writes through the coordinated disk path.
/// Either way the mutation lands now — a cycle runs for minutes
/// and back-to-back cycles would refuse most operator actions —
/// and the daemon's next save merges a disk-landed change field
/// by field.
pub(crate) enum OperatorQueue<'a> {
    Live(MutexGuard<'a, Queue>),
    Disk(Box<Queue>),
}

impl OperatorQueue<'_> {
    pub(crate) fn is_live(&self) -> bool {
        matches!(self, OperatorQueue::Live(_))
    }
}

impl std::ops::Deref for OperatorQueue<'_> {
    type Target = Queue;
    fn deref(&self) -> &Queue {
        match self {
            OperatorQueue::Live(queue) => queue,
            OperatorQueue::Disk(queue) => queue,
        }
    }
}

impl std::ops::DerefMut for OperatorQueue<'_> {
    fn deref_mut(&mut self) -> &mut Queue {
        match self {
            OperatorQueue::Live(queue) => queue,
            OperatorQueue::Disk(queue) => queue,
        }
    }
}

/// The operator queue for one mutation: live when the lock is
/// free, a disk load when a cycle holds it. A store that cannot
/// load is a 500 with the detail on stderr, never in the response.
pub(crate) fn operator_queue<'a>(
    queue: &'a Mutex<Queue>,
    queue_path: &str,
    ui_base_url: Option<String>,
    dry_run: &DryRun,
) -> Result<OperatorQueue<'a>, Response> {
    if let Some(guard) = try_lock_queue(queue) {
        return Ok(OperatorQueue::Live(guard));
    }
    // The disk fork follows the mode: dry-run acts on the
    // shadow preview, never the live store.
    match Queue::open_read_for_mode(queue_path, dry_run) {
        Ok(mut disk) => {
            // The disk queue's notifier carries the configured
            // UI base like every other handler's: the caller
            // passes it explicitly, never a defaulted config.
            disk.set_notifier(Notifier::from_env_with_ui_base(ui_base_url));
            Ok(OperatorQueue::Disk(Box::new(disk)))
        }
        Err(e) => {
            audit_detail(format!(
                "cannot load the queue store for a mutation during a cycle: {}",
                sanitize_for_log(&e.to_string())
            ));
            Err(Response::internal_error(true))
        }
    }
}

/// Run one operator mutation: on the live queue when no cycle
/// holds it (save in place, roll back on an act or save failure),
/// else through the coordinated disk path with reload-and-retry.
/// The act re-validates its binding against the queue it is given
/// on every attempt and returns its value plus whether it changed
/// the store. A refused act rolls the live queue back and discards
/// its pending notifications on either path, so a mutation that
/// did not land never persists on the daemon's next save or
/// flushes with a later stage. A landed act flushes only its
/// own recorded notifications on either path — staged apart
/// from the daemon's pending set and retry queue on the live
/// path, a fresh sink on the disk path — so notification
/// timing does not depend on whether a cycle happened to hold
/// the lock, and a decide click never drains daemon retries
/// inline. Returns the value
/// and, on the disk path, the rows before and after the landing
/// attempt, so the caller can overlay only the act's own field
/// changes onto the published snapshot for read-back.
pub(crate) fn coordinated_mutation<T, F>(
    queue: &Mutex<Queue>,
    queue_path: &str,
    published: &ArcSwap<PublishedState>,
    config: &Config,
    dry_run: &DryRun,
    target_desc: &str,
    mut act: F,
) -> Result<(T, Option<(DiskRows, DiskRows)>), Response>
where
    F: FnMut(&mut Queue) -> Result<(T, bool), Response>,
{
    if let Some(mut locked) = try_lock_queue(queue) {
        // A mode/namespace mismatch (config flipped without
        // restart) records nothing in either direction.
        if !locked.namespace_matches(dry_run) {
            return Err(Response::namespace_mismatch(true));
        }
        // Stage the act's notifications apart from the daemon's
        // pending set: a refused or unlanded act discards only
        // its own events, and a landed act flushes only its
        // own — never the daemon's pending events or retries.
        let daemon_notifier = locked.notifier().clone();
        let staged = daemon_notifier.staging();
        locked.set_notifier(staged.clone());
        let rollback = Some(locked.decision_rollback());
        let (value, changed) = match act(&mut locked) {
            Ok(done) => done,
            Err(response) => {
                locked.set_notifier(daemon_notifier);
                staged.discard_pending();
                if let Some(rollback) = rollback {
                    rollback(&mut locked);
                }
                return Err(response);
            }
        };
        if !changed {
            locked.set_notifier(daemon_notifier);
            staged.discard_pending();
            return Ok((value, None));
        }
        if let Err(e) = locked.save(dry_run) {
            locked.set_notifier(daemon_notifier);
            staged.discard_pending();
            if let Some(rollback) = rollback {
                rollback(&mut locked);
            }
            audit_detail(format!(
                "{target_desc} save failed: {}",
                sanitize_for_log(&e.to_string())
            ));
            return Err(Response::internal_error(true));
        }
        staged.flush_recorded(dry_run);
        locked.set_notifier(daemon_notifier);
        locked.save_promoted_markers(dry_run);
        refresh_published_snapshot(published, &locked);
        return Ok((value, None));
    }
    // The lock is held, so the daemon store's namespace is
    // read from the published snapshot: a mismatch refuses
    // instead of landing the act on the other fork beside a
    // daemon that will never merge it.
    if published
        .load()
        .snapshot
        .as_ref()
        .is_some_and(|snapshot| snapshot.shadow != dry_run.enabled())
    {
        return Err(Response::namespace_mismatch(true));
    }
    let notifier = Notifier::from_env_with_ui_base(config.ui_base_url.clone());
    match coordinated_disk_action(queue_path, dry_run, notifier, act) {
        Ok((value, before, after)) => Ok((value, Some((before, after)))),
        Err(CoordinatedError::Act(response)) => Err(response),
        Err(CoordinatedError::Store(e)) => {
            audit_detail(format!(
                "{target_desc} failed during a cycle: {}",
                sanitize_for_log(&e.to_string())
            ));
            Err(Response::internal_error(true))
        }
        Err(CoordinatedError::ChangedExhausted) => {
            audit_detail(format!(
                "{target_desc} refused: queue kept changing under the coordinated save"
            ));
            Err(Response::service_unavailable(
                true,
                "queue kept changing, retry the action",
            ))
        }
    }
}

/// One disk-landed operator mutation the live queue has not
/// merged yet: the rows as the landing attempt found them and
/// as it left them. Retained in the publication and reapplied
/// onto every rebuilt snapshot — stage-boundary progress,
/// cycle-end publish, a live mutation's refresh — until the
/// queue catches up: a field the queue now carries at the
/// act's value is merged, a field the daemon moved past the
/// act's base is superseded (the merge keeps memory there
/// too), and either way the overlay drops. Only a field still
/// at the act's base value is unmerged, and only that field
/// overlays, so read-back never replaces cycle progress with
/// the stale disk row and never un-records the mutation.
/// Rebuilds an overlay may read back a row the snapshot
/// lacks before it drops: a row created on disk during the
/// cycle reads back while the daemon has not adopted it, but
/// a row the daemon pruned or superseded must not pin a
/// phantom beside its replacement forever. The daemon merge
/// lands within the cycle, so this bound is generous against
/// stage-boundary and live-refresh rebuilds.
const OVERLAY_ABSENT_REBUILD_LIMIT: u32 = 16;

#[derive(Clone)]
pub(crate) enum PendingOverlay {
    Entry {
        before: Box<QueueEntry>,
        after: Box<QueueEntry>,
        absent_rebuilds: u32,
    },
    Record {
        before: Box<ReviewRecord>,
        after: Box<ReviewRecord>,
        absent_rebuilds: u32,
    },
    Checks {
        before: Vec<crate::queue::checks::Check>,
        after: Vec<crate::queue::checks::Check>,
        absent_rebuilds: u32,
    },
}

impl PendingOverlay {
    /// Apply the overlay onto one snapshot; true while any
    /// part of it is still unmerged and must be retained for
    /// the next rebuild.
    fn apply(&mut self, snapshot: &mut QueueSnapshot) -> bool {
        match self {
            PendingOverlay::Entry {
                before,
                after,
                absent_rebuilds,
            } => {
                // A retry overlay drops once the snapshot shows
                // an in-flight sibling for the work item: the
                // merge suppresses the retry beside the sibling,
                // so reading it back would show a duplicate
                // in-flight row the queue will never carry.
                let retry_shaped = before.status == "cancelled"
                    && after.status == "pending"
                    && after
                        .cancellation
                        .as_ref()
                        .is_some_and(|c| c.phase == crate::queue::CancelPhase::Retried);
                if retry_shaped
                    && snapshot.entries.iter().any(|other| {
                        other.matches_work_item_target(
                            &after.target,
                            &after.package,
                            &after.instance,
                        ) && !(other.target == after.target
                            && other.package == after.package
                            && other.instance == after.instance
                            && other.created_at == after.created_at)
                            && (other.status == "pending" || other.status == "in_progress")
                    })
                {
                    return false;
                }
                // The slot is the same generation: exact
                // identity, or the same created_at under a
                // restamped instance (the wildcard work-item
                // match), never a replacement row.
                let slot_at = snapshot
                    .entries
                    .iter()
                    .position(|slot| {
                        slot.target == after.target
                            && slot.package == after.package
                            && slot.instance == after.instance
                            && slot.created_at == after.created_at
                    })
                    .or_else(|| {
                        snapshot.entries.iter().position(|slot| {
                            slot.matches_work_item_target(
                                &after.target,
                                &after.package,
                                &after.instance,
                            ) && slot.created_at == after.created_at
                        })
                    });
                let Some(slot_at) = slot_at else {
                    // A same work-item row with a different
                    // created_at is the replacement, restamped
                    // instance included: the binding moved and
                    // the overlay drops instead of pushing the
                    // stale row beside it on every rebuild. A
                    // different non-empty instance is a sibling
                    // work item and does not drop the read-back.
                    if snapshot.entries.iter().any(|row| {
                        row.matches_work_item_target(&after.target, &after.package, &after.instance)
                    }) {
                        return false;
                    }
                    // Genuinely absent: the cycle has not
                    // adopted the row yet, so the disk row is
                    // the read-back — bounded, so a pruned row
                    // cannot pin a phantom forever.
                    *absent_rebuilds += 1;
                    if *absent_rebuilds > OVERLAY_ABSENT_REBUILD_LIMIT {
                        return false;
                    }
                    snapshot.entries.push((**after).clone());
                    return true;
                };
                *absent_rebuilds = 0;
                let slot = &mut snapshot.entries[slot_at];
                // Binding backstop: the slot's question, run,
                // or held filing moved past the act's base, so
                // the act is superseded — its fields never read
                // back over the newer binding, and the overlay
                // drops like a merged one.
                if crate::queue::entry_binding_moved(slot, before) {
                    return false;
                }
                let (merged, mut pending) = overlay_row(slot, before, after);
                if let Some(mut merged) = merged {
                    // The serialized diff carries the comparison
                    // digest, never the display bytes: keep the
                    // slot's record when the digest still names it.
                    if merged.comparison_id == slot.comparison_id {
                        merged.comparison = slot.comparison.clone();
                    }
                    *slot = merged;
                }
                // The journal unions like the daemon merge: act
                // events the slot lacks append in disk order,
                // capped like `push_event`. An appended event
                // the cap drains is merged away, not pending.
                if after.events != before.events {
                    let mut appended = false;
                    for event in &after.events {
                        if !slot.events.contains(event) {
                            slot.events.push(event.clone());
                            appended = true;
                        }
                    }
                    if slot.events.len() > crate::queue::QUEUE_EVENT_JOURNAL_CAP {
                        let overflow = slot.events.len() - crate::queue::QUEUE_EVENT_JOURNAL_CAP;
                        slot.events.drain(..overflow);
                    }
                    pending |= appended
                        && after.events.iter().any(|event| {
                            !before.events.contains(event) && slot.events.contains(event)
                        });
                }
                pending
            }
            PendingOverlay::Record {
                before,
                after,
                absent_rebuilds,
            } => {
                let Some(slot) = snapshot.reviews.iter_mut().find(|slot| {
                    slot.instance == after.instance && slot.reference == after.reference
                }) else {
                    // Absent record: read back bounded, like
                    // the entry half — a pruned record must
                    // not pin a phantom decided row forever.
                    *absent_rebuilds += 1;
                    if *absent_rebuilds > OVERLAY_ABSENT_REBUILD_LIMIT {
                        return false;
                    }
                    snapshot.reviews.push((**after).clone());
                    return true;
                };
                *absent_rebuilds = 0;
                if crate::queue::record_binding_moved(slot, before) {
                    return false;
                }
                let (merged, pending) = overlay_row(slot, before, after);
                if let Some(merged) = merged {
                    *slot = merged;
                }
                pending
            }
            PendingOverlay::Checks {
                before,
                after,
                absent_rebuilds,
            } => {
                use crate::queue::checks::Outcome;
                let mut pending = false;
                // A check the act pruned at the cap leaves the
                // snapshot instead of resurrecting on the next
                // read — unless the daemon moved its outcome in
                // memory since, which supersedes the prune like
                // the merge cap enforcement resolves it.
                snapshot.update_checks.retain(|slot| {
                    match before.iter().find(|old| old.id == slot.id) {
                        Some(old) if !after.iter().any(|check| check.id == slot.id) => {
                            if slot.label != old.outcome.label() {
                                true
                            } else {
                                pending = true;
                                false
                            }
                        }
                        _ => true,
                    }
                });
                if after.iter().any(|check| {
                    !before.iter().any(|old| old.id == check.id)
                        && !snapshot
                            .update_checks
                            .iter()
                            .any(|slot| slot.id == check.id)
                }) {
                    *absent_rebuilds += 1;
                } else {
                    *absent_rebuilds = 0;
                }
                for check in after {
                    let dto = crate::api_dto::UpdateCheckDto {
                        id: check.id,
                        package: check.package.clone(),
                        instance: check.instance.clone(),
                        label: check.outcome.label().to_owned(),
                    };
                    match snapshot
                        .update_checks
                        .iter_mut()
                        .find(|slot| slot.id == check.id)
                    {
                        Some(slot) => {
                            // The disk label wins over the base
                            // label and over a stale pending
                            // label (a completed outcome the
                            // snapshot predates); a completed
                            // daemon label the disk has not
                            // caught up with stands.
                            let base_label = before
                                .iter()
                                .find(|old| old.id == check.id)
                                .map(|old| old.outcome.label());
                            if slot.label != dto.label
                                && (Some(slot.label.as_str()) == base_label
                                    || (slot.label == Outcome::Pending.label()
                                        && check.outcome != Outcome::Pending))
                            {
                                *slot = dto;
                                pending = true;
                            }
                        }
                        None => {
                            // Only a check the act added is
                            // unmerged when the snapshot lacks
                            // it. A check on both sides of the
                            // act diff missing from the rebuilt
                            // snapshot was pruned by the daemon
                            // merge (the cap enforcement removes
                            // a different expendable check when
                            // the daemon moved the act-pruned
                            // one): pushing it back resurrects
                            // the prune and hides the fresh
                            // completion, on every rebuild. An
                            // act-added check the merge pruned
                            // is the same shape after the merge,
                            // so the absent read-back is bounded
                            // like the entry and record halves.
                            if !before.iter().any(|old| old.id == check.id)
                                && *absent_rebuilds <= OVERLAY_ABSENT_REBUILD_LIMIT
                            {
                                snapshot.update_checks.push(dto);
                                pending = true;
                            }
                        }
                    }
                }
                snapshot.update_checks.sort_by_key(|c| c.id);
                // No cap enforcement here: the snapshot DTO
                // carries no completion time, so the overlay
                // cannot judge expendability, and removing the
                // first non-pending row hid fresh completions
                // the merge keeps. The transient union may sit
                // past the cap until the daemon merge prunes
                // expendable rows; the overlay only ever
                // removes rows inside the act diff.
                pending
            }
        }
    }

    /// Whether two overlays name the same row, so a later act
    /// coalesces into the retained one instead of stacking:
    /// the earliest base and the latest landed row bound the
    /// unmerged diff.
    fn same_row(&self, other: &PendingOverlay) -> bool {
        match (self, other) {
            (PendingOverlay::Entry { after, .. }, PendingOverlay::Entry { after: other, .. }) => {
                after.package == other.package
                    && after.instance == other.instance
                    && after.created_at == other.created_at
            }
            (PendingOverlay::Record { after, .. }, PendingOverlay::Record { after: other, .. }) => {
                after.instance == other.instance && after.reference == other.reference
            }
            (PendingOverlay::Checks { .. }, PendingOverlay::Checks { .. }) => true,
            _ => false,
        }
    }

    /// The step from this retained overlay's landed row to a
    /// later act's landed row: the diff read-back applies
    /// onto a snapshot already carrying this overlay.
    fn step_to(&self, later: &PendingOverlay) -> PendingOverlay {
        match (self, later) {
            (PendingOverlay::Entry { after, .. }, PendingOverlay::Entry { after: landed, .. }) => {
                PendingOverlay::Entry {
                    before: after.clone(),
                    after: landed.clone(),
                    absent_rebuilds: 0,
                }
            }
            (
                PendingOverlay::Record { after, .. },
                PendingOverlay::Record { after: landed, .. },
            ) => PendingOverlay::Record {
                before: after.clone(),
                after: landed.clone(),
                absent_rebuilds: 0,
            },
            (
                PendingOverlay::Checks { after, .. },
                PendingOverlay::Checks { after: landed, .. },
            ) => PendingOverlay::Checks {
                before: after.clone(),
                after: landed.clone(),
                absent_rebuilds: 0,
            },
            _ => unreachable!("step_to only coalesces same-row overlays"),
        }
    }

    fn absorb(&mut self, later: PendingOverlay) {
        // A later act on the same row restarts the absent
        // bound: the new act's read-back gets its own window.
        match (self, later) {
            (
                PendingOverlay::Entry {
                    after,
                    absent_rebuilds,
                    ..
                },
                PendingOverlay::Entry { after: landed, .. },
            ) => {
                *after = landed;
                *absent_rebuilds = 0;
            }
            (
                PendingOverlay::Record {
                    after,
                    absent_rebuilds,
                    ..
                },
                PendingOverlay::Record { after: landed, .. },
            ) => {
                *after = landed;
                *absent_rebuilds = 0;
            }
            (
                PendingOverlay::Checks {
                    after,
                    absent_rebuilds,
                    ..
                },
                PendingOverlay::Checks { after: landed, .. },
            ) => {
                *after = landed;
                *absent_rebuilds = 0;
            }
            _ => unreachable!("absorb only coalesces same-row overlays"),
        }
    }
}

/// Reapply every retained overlay onto a rebuilt snapshot,
/// dropping the ones the queue has merged or superseded.
fn apply_overlays(snapshot: &mut QueueSnapshot, overlays: &mut Vec<PendingOverlay>) {
    overlays.retain_mut(|overlay| overlay.apply(snapshot));
}

/// Record disk-landed overlays in the publication and apply
/// them onto the current snapshot for immediate read-back.
/// Only the landed diff applies here, based on the retained
/// row when one coalesces: reapplying every retained overlay
/// onto the already-overlaid snapshot would read as merged
/// and prune work the queue has not merged. Retention is
/// unconditional here; the next snapshot rebuild from the
/// queue is what prunes merged or superseded overlays.
fn record_overlays(published: &ArcSwap<PublishedState>, landed: Vec<PendingOverlay>) {
    if landed.is_empty() {
        return;
    }
    published.rcu(|current| {
        let mut next = (**current).clone();
        let mut transient = Vec::new();
        for overlay in &landed {
            match next
                .overlays
                .iter_mut()
                .find(|retained| retained.same_row(overlay))
            {
                Some(retained) => {
                    transient.push(retained.step_to(overlay));
                    retained.absorb(overlay.clone());
                }
                None => {
                    transient.push(overlay.clone());
                    next.overlays.push(overlay.clone());
                }
            }
        }
        if let Some(snapshot) = &next.snapshot {
            let mut snapshot = (**snapshot).clone();
            for overlay in &mut transient {
                overlay.apply(&mut snapshot);
            }
            next.snapshot = Some(Arc::new(snapshot));
        }
        Arc::new(next)
    });
}

/// Apply one row's act-changed fields onto its snapshot slot,
/// three-way against the act's base row: a field still at the
/// base value takes the act's value (unmerged, retained), a
/// field already at the act's value is merged, and a field
/// the daemon moved elsewhere is superseded and stands — the
/// same rule the daemon merge applies against its load-time
/// snapshot. Returns the merged row when a field moved, and
/// whether any field is still unmerged.
fn overlay_row<T>(slot: &T, before: &T, after: &T) -> (Option<T>, bool)
where
    T: serde::Serialize + serde::de::DeserializeOwned,
{
    let (Ok(slot_v), Ok(before_v), Ok(after_v)) = (
        serde_json::to_value(slot),
        serde_json::to_value(before),
        serde_json::to_value(after),
    ) else {
        return (None, false);
    };
    let (
        serde_json::Value::Object(slot_map),
        serde_json::Value::Object(before_map),
        serde_json::Value::Object(after_map),
    ) = (slot_v, before_v, after_v)
    else {
        return (None, false);
    };
    let mut merged = slot_map.clone();
    let mut pending = false;
    let keys: std::collections::BTreeSet<&String> =
        before_map.keys().chain(after_map.keys()).collect();
    for key in keys {
        let (base, landed) = (before_map.get(key), after_map.get(key));
        if base == landed || slot_map.get(key) != base {
            continue;
        }
        match landed {
            Some(value) => {
                merged.insert(key.clone(), value.clone());
            }
            None => {
                merged.remove(key);
            }
        }
        pending = true;
    }
    if !pending {
        return (None, false);
    }
    match serde_json::from_value(serde_json::Value::Object(merged)) {
        Ok(row) => (Some(row), true),
        Err(_) => (None, false),
    }
}

/// The snapshot rows that may be the (package, instance) entry
/// an operator act names: exact-instance rows when any stand,
/// else the work-item matches. A cycle refresh restamps an
/// entry instance ("" -> "default") in memory before the disk
/// row moves, so an act bound to the empty instance must still
/// find its row in the published snapshot; a different
/// non-empty instance is a sibling work item and never
/// candidates. Callers refuse only when candidates stand and
/// none of them binds the act, so a multi-instance package is
/// not refused on a sibling instance's row.
pub(super) fn snapshot_entry_candidates<'a>(
    snapshot: &'a QueueSnapshot,
    package: &str,
    instance: &str,
) -> Vec<&'a QueueEntry> {
    let exact: Vec<&QueueEntry> = snapshot
        .entries
        .iter()
        .filter(|entry| entry.matches_identity(package, instance))
        .collect();
    if !exact.is_empty() {
        return exact;
    }
    snapshot
        .entries
        .iter()
        .filter(|entry| entry.matches_work_item(package, instance))
        .collect()
}

/// Overlay one disk-landed entry onto the published snapshot, so
/// the next read shows the mutation instead of the pre-cycle
/// publication. Only the fields the act changed move, and only
/// onto the slot still carrying that generation: every other
/// field and row keeps the daemon's in-memory state. The
/// overlay retains across snapshot rebuilds until the daemon
/// save merges it.
pub(crate) fn overlay_published_entry(
    published: &ArcSwap<PublishedState>,
    before: &DiskRows,
    after: &DiskRows,
    package: &str,
    instance: Option<&str>,
) {
    let landed: Vec<PendingOverlay> = after
        .entries
        .iter()
        .filter(|entry| {
            entry.package == package && instance.is_none_or(|instance| entry.instance == instance)
        })
        .filter_map(|entry| {
            before
                .entries
                .iter()
                .find(|old| {
                    old.package == entry.package
                        && old.instance == entry.instance
                        && old.created_at == entry.created_at
                })
                .filter(|old| *old != entry)
                .map(|old| PendingOverlay::Entry {
                    before: Box::new(old.clone()),
                    after: Box::new(entry.clone()),
                    absent_rebuilds: 0,
                })
        })
        .collect();
    record_overlays(published, landed);
}

/// The review-record half of `overlay_published_entry`.
pub(crate) fn overlay_published_record(
    published: &ArcSwap<PublishedState>,
    before: &DiskRows,
    after: &DiskRows,
    instance: &str,
    reference: &str,
) {
    let (Some(old), Some(landed)) = (
        before
            .reviews
            .iter()
            .find(|record| record.instance == instance && record.reference == reference),
        after
            .reviews
            .iter()
            .find(|record| record.instance == instance && record.reference == reference),
    ) else {
        return;
    };
    if old == landed {
        return;
    }
    record_overlays(
        published,
        vec![PendingOverlay::Record {
            before: Box::new(old.clone()),
            after: Box::new(landed.clone()),
            absent_rebuilds: 0,
        }],
    );
}

/// Overlay disk-landed update checks onto the published snapshot
/// by the act's own diff: a check the act queued is appended, a
/// check whose outcome moved since the act loaded updates its
/// label, and a check the act pruned at the cap leaves the
/// snapshot instead of resurrecting on the next read. Checks the
/// act did not touch keep the snapshot's copy, and a both-sides
/// check the rebuilt snapshot lacks was merge-pruned, never
/// pushed back. The overlay retains across snapshot rebuilds
/// until the daemon save merges it, so a cooling-down outcome
/// read back by a Limited answer stays read back; a no-op
/// before == after overlay still records for that stale-label
/// read-back and cannot resurrect a prune.
pub(crate) fn overlay_published_checks(
    published: &ArcSwap<PublishedState>,
    before: &[crate::queue::checks::Check],
    after: &[crate::queue::checks::Check],
) {
    record_overlays(
        published,
        vec![PendingOverlay::Checks {
            before: before.to_vec(),
            after: after.to_vec(),
            absent_rebuilds: 0,
        }],
    );
}

/// Lock the shared observer, recovering from a poisoned mutex:
/// a cycle that panicked while holding the lock must not wedge
/// the daemon (or the dashboard) forever — the observer it held
/// is still readable.
pub(crate) fn lock_observer(observer: &Mutex<Observer>) -> MutexGuard<'_, Observer> {
    observer
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

#[derive(Default)]
pub(crate) struct FallbackCache {
    queue: Option<Arc<QueueSnapshot>>,
    budget: Option<Arc<BudgetTake>>,
    last_pair: Option<(Arc<QueueSnapshot>, Arc<BudgetTake>)>,
}

impl FallbackCache {
    fn take(&mut self, state: &ApiState, now: u64) -> Result<DashboardSnapshot, &'static str> {
        // Alternating lock contention can deliver the two halves on separate requests.
        let snapshot = snapshot_for_at(&state.queue, &mut self.queue, now);
        let budget = budget_take_for_at(&state.observer, &mut self.budget, now);
        let snapshot = snapshot.ok_or("no queue snapshot yet, try again after the first cycle")?;
        let budget = budget.ok_or("no budget snapshot yet, try again after the first cycle")?;
        if day_of_epoch(snapshot.snapshot_at) == day_of_epoch(budget.at) {
            self.last_pair = Some((snapshot, budget));
        }
        let (snapshot, budget) = self
            .last_pair
            .clone()
            .ok_or("no matching snapshot yet, try again after the first cycle")?;
        Ok(DashboardSnapshot {
            snapshot,
            budget,
            cycle: CycleStatus::default(),
            poll: None,
            coverage: state.published.load().coverage.clone(),
            review_classification: state.published.load().review_classification.clone(),
            releaser_audit: state.published.load().releaser_audit.clone(),
            tool_metrics: tool_metrics(&state.metrics),
            efficiency_metrics: EfficiencyMetricsDto::from(&state.metrics.snapshot()),
        })
    }
}

/// One take from a mutex-guarded value, cached for the next
/// request: a fresh take when the daemon is between cycles, the
/// last take while a cycle holds the lock, and nothing when no
/// take exists yet (the daemon has not finished its first cycle
/// — 503, not a stale page). The take/cache discipline lives
/// here once; the queue snapshot and the budget take differ only
/// in what they take.
fn take_cached<T, U, F>(mutex: &Mutex<T>, cached: &mut Option<Arc<U>>, take: F) -> Option<Arc<U>>
where
    F: FnOnce(&T) -> U,
{
    match mutex.try_lock() {
        Ok(guard) => {
            let taken = Arc::new(take(&guard));
            *cached = Some(Arc::clone(&taken));
            Some(taken)
        }
        Err(TryLockError::Poisoned(poisoned)) => {
            let taken = Arc::new(take(&poisoned.into_inner()));
            *cached = Some(Arc::clone(&taken));
            Some(taken)
        }
        Err(TryLockError::WouldBlock) => cached.clone(),
    }
}

/// The queue snapshot for one request, stamped with the caller's
/// `now`: a fresh copy when the daemon is between cycles, the
/// last snapshot taken while a cycle holds the lock, and nothing
/// when no snapshot exists yet — via the shared `take_cached`
/// discipline. The stamp comes from the caller's `now`, the same
/// one-instant rule as `from_queue_at`, for a caller that already
/// captured the instant both halves of the take share (see
/// `handle_connection`).
fn snapshot_for_at(
    queue: &Mutex<Queue>,
    cached: &mut Option<Arc<QueueSnapshot>>,
    now: u64,
) -> Option<Arc<QueueSnapshot>> {
    take_cached(queue, cached, |queue| {
        QueueSnapshot::from_queue_at(queue, now)
    })
}

/// The observer snapshot for one request: the budget snapshot
/// plus the degraded warning, stamped when taken — taken via the
/// shared `take_cached` discipline, so a fresh take when the
/// daemon is between cycles, the last take while a cycle holds
/// the lock, and nothing when no take exists yet (the daemon has
/// not finished its first cycle — 503, not a stale page).
#[derive(Debug, Clone)]
pub struct BudgetTake {
    pub snapshot: BudgetSnapshot,
    pub degraded: Option<String>,
    pub at: u64,
}

/// Take one budget snapshot from the observer, stamped with the
/// caller's `now`: the snapshot's day and the stamp derive from
/// that one instant — the snapshot comes from the observer's
/// single-date-read seam (`Observer::snapshot_at`) on the day of
/// `now`, never from a fresh `today_utc()` read — so the spend
/// and allowances and the stamp can never straddle midnight. The
/// caller captures the instant once and both halves of a
/// publication share it (see `publish`).
fn take_budget_at(observer: &Observer, now: u64) -> BudgetTake {
    BudgetTake {
        snapshot: observer.snapshot_at(now),
        degraded: observer.degraded().map(|e| e.0.clone()),
        at: now,
    }
}

/// The budget take for one request, stamped with the caller's
/// `now`: a fresh take when the daemon is between cycles, the
/// last take while a cycle holds the lock, and nothing when no
/// take exists yet (the daemon has not finished its first cycle
/// — 503, not a stale page) — via the shared `take_cached`
/// discipline. The stamp comes from the caller's `now`, the same
/// one-instant rule as `take_budget_at`, for a caller that
/// already captured the instant both halves of the take share
/// (see `handle_connection`).
fn budget_take_for_at(
    observer: &Mutex<Observer>,
    cached: &mut Option<Arc<BudgetTake>>,
    now: u64,
) -> Option<Arc<BudgetTake>> {
    take_cached(observer, cached, |observer| take_budget_at(observer, now))
}

/// The dashboard request's one take: the queue snapshot and the
/// budget take acquired together for this request, plus the cycle
/// status and the last cycle's poll summary from the same
/// published state. The budget stamp determines the day for both caps.
pub struct DashboardSnapshot {
    pub snapshot: Arc<QueueSnapshot>,
    pub budget: Arc<BudgetTake>,
    pub cycle: CycleStatus,
    pub poll: Option<PollState>,
    pub coverage: Option<crate::api_dto::CoverageHealthDto>,
    pub review_classification: Option<crate::api_dto::ReviewClassificationHealthDto>,
    pub releaser_audit: Option<crate::api_dto::ReleaserAuditDto>,
    pub tool_metrics: ToolMetricsDto,
    pub efficiency_metrics: EfficiencyMetricsDto,
}

/// The tool counters as of now: geectl's process-wide snapshot
/// converted to the wire shape, plus the rpmcrab sum the
/// metrics store retained from collected completions.
fn tool_metrics(metrics: &Metrics) -> ToolMetricsDto {
    // Exhaustive destructure: a new geectl counter breaks
    // this conversion until the DTO carries it, instead of
    // dropping silently on a geectl upgrade.
    let geectl::metrics::CountersSnapshot {
        http_requests,
        http_retries,
        http_errors,
        cache_hits,
        cache_misses,
    } = geectl::metrics::snapshot();
    ToolMetricsDto {
        geectl: GeectlMetricsDto {
            http_requests,
            http_retries,
            http_errors,
            cache_hits,
            cache_misses,
        },
        rpmcrab: metrics.rpmcrab_metrics(),
    }
}

/// One parsed HTTP request: the method, the path, the query
/// pairs, and the (optional) body. The body is read (and
/// rejected when over 64 KiB, `ParseError::Oversized`) whatever
/// the route: POST bodies reach the mutations, and a body on a
/// read route is ignored by the GET handler instead of leaving
/// unread bytes on the connection.
#[derive(Clone, PartialEq, Eq)]
pub struct HttpRequest {
    pub method: String,
    pub path: String,
    pub query: Vec<(String, String)>,
    pub body: Vec<u8>,
    /// The `Content-Type` header value, if one was sent
    /// (trimmed). The mutations read it: a POST without
    /// `application/json` is refused (415), so a cross-origin
    /// text/plain body can never land a mutation; the UI proxy
    /// forwards it verbatim and enforces the same rule at its
    /// edge.
    pub content_type: Option<String>,
    pub update_check_v1: bool,
    pub worker_protocol: bool,
    /// The `Authorization` header value, if one was sent
    /// (trimmed). Mutations read it for the bearer-token rule;
    /// the value is never logged.
    pub authorization: Option<String>,
    /// The `Cookie` header value, if one was sent (trimmed).
    /// Captured only when browser password auth is enabled;
    /// the daemon parse and the no-password UI ignore the
    /// header entirely. The UI session guard reads it; the
    /// value is never logged and never forwarded to the
    /// daemon.
    pub cookie: Option<String>,
    /// The `X-CSRF-Token` header value, if one was sent
    /// (trimmed), captured only under browser password auth
    /// like `cookie`. The UI mutation guard compares it
    /// against the session token; never logged, never
    /// forwarded.
    pub csrf_token: Option<String>,
    /// The `X-Forwarded-Proto` header value, if one was sent
    /// (trimmed), captured only under browser password auth
    /// like `cookie`. It pins the browser Origin scheme at
    /// parse time (see `forwarded_scheme`) and the UI reads
    /// it to decide the session cookie `Secure` flag behind
    /// a TLS-terminating proxy.
    pub forwarded_proto: Option<String>,
    /// The UI edge attests this request arrived from the
    /// host loopback: a loopback peer, or an operator-listed
    /// loopback-publish source peer, under a local Host
    /// with no forwarded headers. Computed at parse time at
    /// the UI boundary only; the daemon parse always leaves
    /// it false, and forwarded headers never create it.
    pub loopback_trusted: bool,
    /// A forwarded/proxy identity header was present: at
    /// the daemon hop this voids raw-loopback attestation
    /// (a same-host proxy is distinguishable), exactly as
    /// at the UI edge. The UI proxy sends none.
    pub forwarded_present: bool,
    /// The browser sent `Origin: null` (webview / sandboxed
    /// frame). The parser admits it only where a CSRF proof
    /// or a read-only route decides; handlers that take a
    /// credential without CSRF (Basic logout) refuse it.
    pub origin_null: bool,
}

/// Redacted: the authorization value, the query values and
/// the body never print. Presence of a credential is the only
/// fact a debug line may carry.
impl std::fmt::Debug for HttpRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HttpRequest")
            .field("method", &self.method)
            .field("path", &self.path)
            .field(
                "query_keys",
                &self.query.iter().map(|(key, _)| key).collect::<Vec<_>>(),
            )
            .field("body_len", &self.body.len())
            .field("content_type", &self.content_type)
            .field("update_check_v1", &self.update_check_v1)
            .field("worker_protocol", &self.worker_protocol)
            .field(
                "authorization",
                &self.authorization.as_ref().map(|_| "<redacted>"),
            )
            .field("cookie", &self.cookie.as_ref().map(|_| "<redacted>"))
            .field(
                "csrf_token",
                &self.csrf_token.as_ref().map(|_| "<redacted>"),
            )
            .field("forwarded_proto", &self.forwarded_proto)
            .field("loopback_trusted", &self.loopback_trusted)
            .field("forwarded_present", &self.forwarded_present)
            .field("origin_null", &self.origin_null)
            .finish()
    }
}

/// Which named refusal a `Forbidden` parse error carries.
/// Precedence decisions match the kind, never the message
/// text, so copy changes cannot change routing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ForbiddenKind {
    /// A missing or invalid route protocol header.
    Protocol,
    /// A cross-origin update check.
    CrossOrigin,
    /// The loopback-only topology/credential refusal.
    LoopbackOnly,
}

/// Why a request could not be parsed: malformed (a bad request
/// line, a bad header, a non-UTF-8 head), oversized (past the
/// caps), or incomplete (EOF or timeout). Keep the target when
/// known so the listener can audit refusals and return JSON for `/api/*`.
/// `Forbidden` is a named parse refusal (a bad protocol
/// header, a cross-origin update check, or the loopback-only
/// topology/credential refusal that outranks both) and
/// carries the named 403 body both hops answer with, never
/// a bare "forbidden", plus the target for the audit lines.
#[derive(Debug, PartialEq, Eq)]
pub enum ParseError {
    Forbidden(ForbiddenKind, &'static str, Option<String>),
    Malformed(Option<String>),
    Oversized(Option<String>),
    Incomplete(Option<String>),
}

impl ParseError {
    fn is_protocol_refusal(&self) -> bool {
        matches!(self, Self::Forbidden(ForbiddenKind::Protocol, _, _))
    }
}

/// Whether a request target names an `/api/*` route, for the
/// error shape: `/api/*` errors are JSON, page errors are text.
/// `None` is a request whose line never parsed — text.
pub fn is_api_target(target: Option<&str>) -> bool {
    target.is_some_and(|t| t.starts_with("/api/"))
}

/// A reader that bounds each read by the time left until the
/// connection deadline (shared with the freshcrab-ui server,
/// whose request read and daemon-response read carry the same
/// deadline rule): the socket timeout for a read is the
/// smaller of the remaining time and CONNECTION_TIMEOUT_SECS, so
/// a read that starts just before the deadline cannot block for
/// a full timeout past it. The loop-top check in `read_request`
/// is the backstop for readers that ignore the timeout (the
/// test readers below).
pub struct DeadlineReader<'a> {
    inner: &'a mut TcpStream,
    deadline: Instant,
}

impl<'a> DeadlineReader<'a> {
    pub fn new(inner: &'a mut TcpStream, deadline: Instant) -> Self {
        Self { inner, deadline }
    }
}

impl Read for DeadlineReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let remaining = self
            .deadline
            .saturating_duration_since(Instant::now())
            .min(Duration::from_secs(CONNECTION_TIMEOUT_SECS));
        if remaining.is_zero() {
            // The deadline is already past: a zero socket timeout
            // would make the read return WouldBlock at once, which
            // the caller would have to reinterpret — report the
            // timeout directly instead.
            return Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "deadline reached",
            ));
        }
        self.inner.set_read_timeout(Some(remaining))?;
        self.inner.read(buf)
    }
}

/// The bounded request-line prefix both connection layers
/// read before parsing: bytes up to the first space (the
/// method token, at most 64 bytes), however fragmented the
/// arrival (`HE` then `AD ...` included), plus whether the
/// parsed method is HEAD. Parse refusals therefore strip
/// the body exactly like parsed HEAD responses, derived
/// from the method token itself, never a fixed-size peek
/// that a fragmented arrival defeats. The prefix bytes are
/// chained back in front of the stream for the parser.
pub struct MethodPrefix {
    bytes: Vec<u8>,
    pub head_only: bool,
}

impl MethodPrefix {
    pub fn chain<'a>(
        self,
        stream: &'a mut TcpStream,
        deadline: Instant,
    ) -> std::io::Chain<std::io::Cursor<Vec<u8>>, DeadlineReader<'a>> {
        std::io::Cursor::new(self.bytes).chain(DeadlineReader::new(stream, deadline))
    }
}

/// After answering, half-close and drain any unread client
/// bytes briefly so closing the socket does not reset the
/// connection and destroy the refusal just written (the
/// oversized/truncated shapes). Bounded in time and bytes.
pub fn drain_after_response(stream: &mut TcpStream) {
    let _ = stream.shutdown(std::net::Shutdown::Write);
    let _ = stream.set_read_timeout(Some(Duration::from_millis(100)));
    let mut sink = [0u8; 4096];
    let mut drained = 0usize;
    let drain_deadline = Instant::now() + Duration::from_millis(300);
    while drained <= MAX_REQUEST_BYTES && Instant::now() < drain_deadline {
        match stream.read(&mut sink) {
            Ok(0) | Err(_) => break,
            Ok(n) => drained += n,
        }
    }
}

pub fn read_method_prefix(stream: &mut TcpStream, deadline: Instant) -> MethodPrefix {
    let mut reader = DeadlineReader::new(stream, deadline);
    read_method_prefix_from(&mut reader, deadline)
}

fn read_method_prefix_from<R: Read>(reader: &mut R, deadline: Instant) -> MethodPrefix {
    // Bounded: at most two leading empty lines (RFC-tolerated
    // before the request line, stripped so the parser sees
    // the request) plus a 64-byte method token. A flood of
    // CR bytes hits the same bound, never grows unbounded.
    let mut bytes = Vec::new();
    let mut byte = [0u8; 1];
    let mut method_start = None;
    loop {
        if bytes.len() > 72 || Instant::now() >= deadline {
            break;
        }
        match read_chunk(reader, &mut byte, deadline, None) {
            Ok(0) | Err(_) => break,
            Ok(_) => {
                if method_start.is_none() {
                    if byte[0] == b'\n' {
                        bytes.push(b'\n');
                        continue;
                    }
                    if byte[0] == b'\r' {
                        bytes.push(b'\r');
                        continue;
                    }
                    // Strip the tolerated leading empty lines
                    // so the parser sees the request line.
                    bytes.clear();
                    method_start = Some(bytes.len());
                }
                bytes.push(byte[0]);
                if byte[0] == b' ' || byte[0] == b'\t' || byte[0] == b'\n' {
                    break;
                }
            }
        }
    }
    // The method token ends at the first separator, line
    // ending, or EOF: a bare `HEAD` line (no target) is
    // still HEAD, so its parse refusal strips the body.
    let head_only = method_start.is_some_and(|start| {
        let mut method = &bytes[start..];
        while matches!(method.last(), Some(b' ' | b'\t' | b'\r' | b'\n')) {
            method = &method[..method.len() - 1];
        }
        method == b"HEAD"
    });
    MethodPrefix { bytes, head_only }
}

/// One read with the stall mapping: a timed-out or would-block
/// read is an `Incomplete` (the peer stalled), an interrupted
/// read is retried while the deadline holds, anything else is
/// `Malformed`. The loop-top deadline check in `read_request`
/// stays the backstop for readers that ignore the timeout.
fn read_chunk<R: Read>(
    reader: &mut R,
    chunk: &mut [u8],
    deadline: Instant,
    target: Option<String>,
) -> Result<usize, ParseError> {
    loop {
        match reader.read(chunk) {
            Ok(n) => return Ok(n),
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {
                if Instant::now() >= deadline {
                    return Err(ParseError::Incomplete(target));
                }
            }
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
                ) =>
            {
                return Err(ParseError::Incomplete(target));
            }
            Err(_) => return Err(ParseError::Malformed(target)),
        }
    }
}

/// Read one request from a stream: the head first (capped), then
/// exactly the Content-Length body (capped). The read stops at
/// `deadline` with an `Incomplete`: the loop checks it before
/// every read, and a socket reader (`DeadlineReader`) also bounds
/// each read by the time left until it, so the deadline bounds
/// the request read. It does not bound the rest of the
/// connection: the snapshot clone, the config reload, the route,
/// and the response write run after the read, the write under
/// its own CONNECTION_TIMEOUT_SECS socket timeout. Generic over
/// `Read` so tests feed byte slices instead of binding a socket.
pub fn read_request<R: Read>(
    reader: &mut R,
    deadline: Instant,
    peer: Option<SocketAddr>,
) -> Result<HttpRequest, ParseError> {
    read_request_boundary(reader, deadline, peer, RequestBoundary::Daemon, &[])
}

/// `read_request` at the UI edge. With browser password auth
/// enabled a same-origin browser request is origin-allowed
/// even when the peer is loopback under a non-local `Host`
/// (a TLS reverse proxy on the same host), because the
/// session cookie and Basic credentials are bound to the
/// dashboard host — a DNS-rebound site carries neither.
/// Without a password there is no credential to bind, so
/// every route requires a local `Host`: a same-host reverse
/// proxy forwarding a public client headerless (no `Origin`,
/// no `Sec-Fetch-Site`) must not turn it into a loopback
/// peer the mutation guard and the server-side daemon token
/// then authorize. Loopback-only routes (scope,
/// update-check, worker control) keep the local rules either
/// way. The daemon parse (`read_request`) is a different
/// boundary: the UI proxy hop and the CLI reach it headerless
/// under the daemon's own `Host`, token mutations included.
pub fn read_request_ui<R: Read>(
    reader: &mut R,
    deadline: Instant,
    peer: Option<SocketAddr>,
    browser_auth: bool,
    loopback_peers: &[IpAddr],
) -> Result<HttpRequest, ParseError> {
    let boundary = if browser_auth {
        RequestBoundary::UiBrowserAuth
    } else {
        RequestBoundary::UiNoPassword
    };
    read_request_boundary(reader, deadline, peer, boundary, loopback_peers)
}

/// Which listener a request arrived at: the origin and Host
/// rules differ per boundary, and no boolean pair names the
/// three without an invalid fourth combination.
#[derive(Clone, Copy, PartialEq, Eq)]
enum RequestBoundary {
    Daemon,
    UiNoPassword,
    UiBrowserAuth,
}

impl RequestBoundary {
    fn browser_auth(self) -> bool {
        self == Self::UiBrowserAuth
    }
}

fn read_request_boundary<R: Read>(
    reader: &mut R,
    deadline: Instant,
    peer: Option<SocketAddr>,
    boundary: RequestBoundary,
    loopback_peers: &[IpAddr],
) -> Result<HttpRequest, ParseError> {
    read_request_at(reader, deadline, boundary, peer, loopback_peers).map(|(request, _)| request)
}

fn partial_scope_target(head: &[u8]) -> Option<String> {
    // Request line only: the headers (and the scope Host gate)
    // may not have arrived yet.
    let end = find_subslice(head, b"\r\n")?;
    let line = std::str::from_utf8(&head[..end]).ok()?;
    let mut parts = line.split(' ');
    let method = parts.next()?;
    let target = parts.next()?;
    let version = parts.next()?;
    if parts.next().is_some()
        || !matches!(version, "HTTP/1.0" | "HTTP/1.1")
        || !target.starts_with('/')
        || target.chars().any(char::is_control)
    {
        return None;
    }
    let path = target.split('?').next()?;
    (method == "POST" && route_class(path).is_some()).then(|| path.to_owned())
}

fn read_request_at<R: Read>(
    reader: &mut R,
    deadline: Instant,
    boundary: RequestBoundary,
    peer: Option<SocketAddr>,
    loopback_peers: &[IpAddr],
) -> Result<(HttpRequest, bool), ParseError> {
    let mut head: Vec<u8> = Vec::new();
    let mut chunk = [0u8; 4096];
    let head_end = loop {
        if Instant::now() >= deadline {
            return Err(ParseError::Incomplete(partial_scope_target(&head)));
        }
        if head.len() > MAX_REQUEST_BYTES {
            return Err(ParseError::Oversized(partial_scope_target(&head)));
        }
        let n = match read_chunk(reader, &mut chunk, deadline, None) {
            Ok(0) | Err(ParseError::Incomplete(_)) => {
                return Err(ParseError::Incomplete(partial_scope_target(&head)));
            }
            Err(ParseError::Malformed(_)) => {
                return Err(ParseError::Malformed(partial_scope_target(&head)));
            }
            result => result?,
        };
        head.extend_from_slice(&chunk[..n]);
        if let Some(end) = find_subslice(&head, b"\r\n\r\n") {
            break end + 4;
        }
    };
    let RequestHead {
        target,
        content_length,
        method,
        content_type,
        update_check_v1,
        worker_protocol,
        scope_protocol,
        authorization,
        cookie,
        csrf_token,
        forwarded_proto,
        loopback_trusted,
        forwarded_present,
        origin_null,
    } = parse_head(&head[..head_end], boundary, peer, loopback_peers)?;

    if content_length > MAX_BODY_BYTES {
        return Err(ParseError::Oversized(Some(target.clone())));
    }
    let mut body: Vec<u8> = head.split_off(head_end);
    while body.len() < content_length {
        if Instant::now() >= deadline {
            return Err(ParseError::Incomplete(Some(target)));
        }
        if body.len() > MAX_BODY_BYTES {
            return Err(ParseError::Oversized(Some(target.clone())));
        }
        let n = read_chunk(reader, &mut chunk, deadline, Some(target.clone()))?;
        if n == 0 {
            return Err(ParseError::Incomplete(Some(target)));
        }
        body.extend_from_slice(&chunk[..n]);
    }
    body.truncate(content_length);

    let (path, query) = match target.split_once('?') {
        Some((path, query)) => (path, query),
        None => (target.as_str(), ""),
    };
    Ok((
        HttpRequest {
            method,
            path: path.to_string(),
            query: parse_query(query),
            body,
            content_type,
            update_check_v1,
            worker_protocol,
            authorization,
            cookie,
            csrf_token,
            forwarded_proto,
            loopback_trusted,
            forwarded_present,
            origin_null,
        },
        scope_protocol,
    ))
}

struct RequestHead {
    method: String,
    target: String,
    content_length: usize,
    content_type: Option<String>,
    update_check_v1: bool,
    worker_protocol: bool,
    scope_protocol: bool,
    authorization: Option<String>,
    cookie: Option<String>,
    csrf_token: Option<String>,
    forwarded_proto: Option<String>,
    loopback_trusted: bool,
    forwarded_present: bool,
    origin_null: bool,
}

#[cfg(test)]
fn parse_request(mut bytes: &[u8]) -> Result<HttpRequest, ParseError> {
    read_request(
        &mut bytes,
        Instant::now() + Duration::from_secs(60),
        Some("127.0.0.1:12345".parse().unwrap()),
    )
}

/// The no-password UI edge parse, for the browser shapes
/// that arrive there: worker-control and update-check
/// protocol headers are added by the UI proxy after this
/// parse, so only the daemon boundary requires them.
#[cfg(test)]
fn parse_request_ui(mut bytes: &[u8]) -> Result<HttpRequest, ParseError> {
    read_request_ui(
        &mut bytes,
        Instant::now() + Duration::from_secs(60),
        Some("127.0.0.1:12345".parse().unwrap()),
        false,
        &[],
    )
}

fn local_host(host: Option<&str>) -> bool {
    let Some(host) = host else { return false };
    // Host names are case-insensitive: LOCALHOST is local.
    let lower = host.to_ascii_lowercase();
    host.parse::<SocketAddr>()
        .is_ok_and(|addr| ip_is_loopback(addr.ip()))
        || host.parse::<std::net::IpAddr>().is_ok_and(ip_is_loopback)
        || lower
            .strip_prefix('[')
            .and_then(|rest| rest.strip_suffix(']'))
            .is_some_and(|addr| addr.parse::<std::net::IpAddr>().is_ok_and(ip_is_loopback))
        || matches!(lower.as_str(), "localhost" | "localhost.")
        || lower
            .strip_prefix("localhost:")
            .or_else(|| lower.strip_prefix("localhost.:"))
            .is_some_and(|port| port.parse::<u16>().is_ok())
}

/// An authority (`host`, `host:port`, `[ipv6]:port`) split
/// for comparison: the host lowercased (names are
/// case-insensitive), the port numeric. Anything carrying a
/// delimiter an authority cannot — userinfo, path, query,
/// whitespace — or a non-numeric port is `None`, so a
/// malformed Origin/Host never matches.
fn authority(value: &str) -> Option<(String, Option<u16>)> {
    let (host, port) = if let Some(rest) = value.strip_prefix('[') {
        let (addr, rest) = rest.split_once(']')?;
        let port = match rest {
            "" => None,
            _ => Some(rest.strip_prefix(':')?),
        };
        (format!("[{addr}]"), port)
    } else {
        match value.split_once(':') {
            Some((host, port)) => (host.to_string(), Some(port)),
            None => (value.to_string(), None),
        }
    };
    if host.is_empty()
        || host.chars().any(|c| {
            c.is_whitespace() || c.is_control() || matches!(c, '@' | '/' | '?' | '#' | '\\')
        })
    {
        return None;
    }
    let port = match port {
        None => None,
        Some(port) if !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) => {
            Some(port.parse::<u16>().ok()?)
        }
        Some(_) => return None,
    };
    Some((host.to_ascii_lowercase(), port))
}

/// Whether `origin` names `host` under one of `schemes`,
/// the one Origin/Host comparison every origin gate shares:
/// scheme and host case-insensitive, and the scheme's
/// default port (80 http, 443 https) may be explicit on
/// either side or omitted on both — `https://example.com`
/// and `Host: example.com:443` are the same origin. A
/// non-default port, or the other scheme's default, must
/// match exactly.
fn origin_matches_host(origin: &str, host: &str, schemes: &[&str]) -> bool {
    let Some((scheme, origin_authority)) = origin.split_once("://") else {
        return false;
    };
    let scheme = scheme.to_ascii_lowercase();
    if !schemes.contains(&scheme.as_str()) {
        return false;
    }
    let default_port = if scheme == "https" { 443 } else { 80 };
    let normalize =
        |(name, port): (String, Option<u16>)| (name, port.filter(|port| *port != default_port));
    match (authority(origin_authority), authority(host)) {
        (Some(origin), Some(host)) => normalize(origin) == normalize(host),
        _ => false,
    }
}

// CLI clients need no Origin. Browser mutations must come from this loopback UI.
fn local_origin(host: Option<&str>, origin: Option<&str>, site: Option<&str>) -> bool {
    if site.is_some_and(|value| value != "same-origin") {
        return false;
    }
    let Some(origin) = origin else { return true };
    local_host(host) && host.is_some_and(|host| origin_matches_host(origin, host, &["http"]))
}

/// The one scheme a browser `Origin` may name under browser
/// password auth: the first `X-Forwarded-Proto` value when a
/// proxy attests it, plain `http` when the header is absent
/// (the UI listener terminates no TLS, so a direct request
/// arrived over http). A present value naming neither scheme
/// is `None` and pins nothing — every Origin then refuses.
/// The proxy must overwrite the header, never append a
/// client-supplied one; a direct client spoofing it only
/// chooses which scheme its own Origin must name, and a
/// cross-site browser request cannot set the header at all
/// without a CORS preflight this server never answers.
pub fn forwarded_scheme(forwarded_proto: Option<&str>) -> Option<&'static str> {
    match forwarded_proto {
        None => Some("http"),
        Some(value) => match value.split(',').next().map(str::trim) {
            Some(first) if first.eq_ignore_ascii_case("https") => Some("https"),
            Some(first) if first.eq_ignore_ascii_case("http") => Some("http"),
            _ => None,
        },
    }
}

/// Same-origin browser request under any Host: the `Origin`,
/// when present, names this Host over http or https, and a
/// supplied `Sec-Fetch-Site` is `same-origin` or `none`
/// (top-level navigation). Which of the two schemes is this
/// deployment's is pinned separately in `parse_head`
/// (`forwarded_scheme`), on every route, so the other
/// scheme for the same authority never passes here either.
/// A headerless client passes; the auth guard still decides.
/// With browser password auth the session/Basic credential
/// is bound to the dashboard host, so this allowance (the
/// TLS reverse-proxy shape, loopback peer under a public
/// Host) cannot be ridden by a DNS-rebound site, which
/// carries no such credential.
fn same_origin(host: Option<&str>, origin: Option<&str>, site: Option<&str>) -> bool {
    if site.is_some_and(|value| !matches!(value, "same-origin" | "none")) {
        return false;
    }
    let Some(origin) = origin else { return true };
    host.is_some_and(|host| origin_matches_host(origin, host, &["http", "https"]))
}

/// The one route classification table both routers and
/// every origin/auth gate read, so a new route is classified
/// once and every set derived from it (Origin-null reads,
/// mutations, loopback-only) includes it by construction.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum RouteClass {
    PageRead,
    ApiRead,
    Mutation,
    LoopbackOnlyRead,
    LoopbackOnlyMutation,
    Auth,
}

pub const PAGE_READ_ROUTES: &[&str] = &["/", "/budget", "/item", "/activity"];
pub const API_READ_ROUTES: &[&str] = &[
    "/api/state",
    "/api/queue",
    "/api/item",
    "/api/item/log",
    "/api/budget",
    "/api/activity",
    "/api/entry-view",
    "/api/worker-log",
    "/api/metrics",
];
pub const GENERIC_MUTATION_ROUTES: &[&str] =
    &["/api/priority", "/api/decide", "/api/review-decide"];
pub const LOOPBACK_ONLY_READ_ROUTES: &[&str] = &["/scope", "/api/scope"];
pub const SCOPE_ROUTES: &[&str] = &["/api/scope", "/api/scope/preview", "/api/scope/apply"];
pub const LOOPBACK_ONLY_MUTATION_ROUTES: &[&str] = &[
    "/api/scope/preview",
    "/api/scope/apply",
    "/api/update-check",
];

/// Every loopback-only route that carries a protocol
/// header, with the header the UI proxy adds when it
/// attests a loopback caller to the daemon. One table:
/// the route-table test asserts every loopback-only
/// mutation (and the scope read) appears here, so a new
/// loopback-only route cannot ship without its protocol.
pub const PROTOCOL_ROUTES: &[(&str, &str, &str)] = &[
    ("/api/scope", "X-Freshcrab-Scope", "1"),
    ("/api/scope/preview", "X-Freshcrab-Scope", "1"),
    ("/api/scope/apply", "X-Freshcrab-Scope", "1"),
    (update_check::PATH, "Freshcrab-Update-Check", "v1"),
    (
        run_controls::CANCEL,
        crate::api_dto::WORKER_CONTROL_HEADER,
        crate::api_dto::WORKER_CONTROL_PROTOCOL,
    ),
    (
        run_controls::RETRY,
        crate::api_dto::WORKER_CONTROL_HEADER,
        crate::api_dto::WORKER_CONTROL_PROTOCOL,
    ),
];

pub fn protocol_header_for_route(path: &str) -> Option<(&'static str, &'static str)> {
    PROTOCOL_ROUTES
        .iter()
        .find(|(route, _, _)| *route == path)
        .map(|(_, header, value)| (*header, *value))
}
pub const AUTH_ROUTES: &[&str] = &["/login", "/login/basic", "/logout"];

pub fn route_class(path: &str) -> Option<RouteClass> {
    if PAGE_READ_ROUTES.contains(&path) {
        Some(RouteClass::PageRead)
    } else if API_READ_ROUTES.contains(&path) {
        Some(RouteClass::ApiRead)
    } else if GENERIC_MUTATION_ROUTES.contains(&path) {
        Some(RouteClass::Mutation)
    } else if LOOPBACK_ONLY_READ_ROUTES.contains(&path) {
        Some(RouteClass::LoopbackOnlyRead)
    } else if LOOPBACK_ONLY_MUTATION_ROUTES.contains(&path) || is_worker_control(path) {
        Some(RouteClass::LoopbackOnlyMutation)
    } else if AUTH_ROUTES.contains(&path) {
        Some(RouteClass::Auth)
    } else {
        None
    }
}

/// Read routes an `Origin: null` browser shape may reach
/// under browser auth: the dashboard pages and their JSON
/// reads. One set for the origin gate and the ambient-
/// credential gate, so the two cannot drift. Loopback-only
/// reads (scope) and mutations are not here: those need a
/// CSRF proof or the loopback caller, never a null origin
/// alone.
fn origin_null_read_path(path: &str) -> bool {
    matches!(
        route_class(path),
        Some(RouteClass::PageRead | RouteClass::ApiRead)
    )
}

/// Browser reads: a loopback (or unknown) peer carrying browser
/// headers must name this loopback UI, or a DNS-rebound site
/// reads state through the victim's browser. A non-loopback
/// peer keeps the unauthenticated LAN/bridge read behaviour,
/// and a headerless client (CLI, the UI's daemon fetch) passes.
fn read_origin_allowed(
    host: Option<&str>,
    origin: Option<&str>,
    site: Option<&str>,
    peer: Option<SocketAddr>,
) -> bool {
    if peer.is_some_and(|addr| !ip_is_loopback(addr.ip())) {
        return true;
    }
    if origin.is_some() {
        return local_origin(host, origin, site);
    }
    match site {
        None => true,
        Some("same-origin" | "none") => local_host(host),
        Some(_) => false,
    }
}

/// Every POST mutation path: the one set the origin gate, the
/// UI proxy edge, and the audit lines all name.
pub fn is_mutation_path(path: &str) -> bool {
    matches!(
        route_class(path),
        Some(RouteClass::Mutation | RouteClass::LoopbackOnlyMutation)
    )
}

/// The loopback-only mutation paths: update-check, worker
/// control and scope. A browser-presented bearer <redacted> never
/// opens them; only the UI attestation forwards the
/// server-side token. The one set both the UI edge check
/// and its forwarding exclusion read, so the two cannot drift.
pub fn is_loopback_only_mutation_path(path: &str) -> bool {
    route_class(path) == Some(RouteClass::LoopbackOnlyMutation)
}

/// Every loopback-only route, any method: the scope page
/// and scope reads beside the loopback-only mutations.
/// The one route set the parser's deferred refusal, the
/// UI auth guard and the UI proxy edge all name, so the
/// naming cannot drift per route or per hop.
pub fn is_loopback_only_route(path: &str) -> bool {
    matches!(
        route_class(path),
        Some(RouteClass::LoopbackOnlyRead | RouteClass::LoopbackOnlyMutation)
    )
}

/// The named loopback-only refusal for this peer and
/// presented credential, or None when no loopback-only
/// refusal names the cause. A presented credential is
/// named for removal only where it is not legitimate at
/// this hop: the no-password UI never accepts one on
/// these routes, while the daemon hop accepts the UI
/// bearer attestation and browser password auth reads
/// the header as the Basic sign-in — neither is ever
/// named as a credential to remove. A non-loopback peer
/// gets the topology message, and a loopback peer keeps
/// whatever original refusal (public Host, origin,
/// protocol) deferred.
fn loopback_only_message(
    remote: Option<SocketAddr>,
    authorization: Option<&str>,
    credential_legitimate: bool,
    loopback_trusted: bool,
    require_attestation: bool,
) -> Option<&'static str> {
    if authorization.is_some() && !credential_legitimate {
        Some(LOOPBACK_ONLY_CREDENTIAL_MESSAGE)
    } else if !loopback_trusted && (require_attestation || !is_loopback_peer(remote)) {
        Some(LOOPBACK_ONLY_MESSAGE)
    } else {
        None
    }
}

/// [`loopback_only_message`] for a route: None when the
/// route is not loopback-only at all. The one decision
/// the parser's deferred refusal and the UI auth guard
/// share.
pub fn loopback_only_refusal_message(
    path: &str,
    remote: Option<SocketAddr>,
    authorization: Option<&str>,
    browser_auth: bool,
    loopback_trusted: bool,
) -> Option<&'static str> {
    is_loopback_only_route(path)
        .then(|| {
            loopback_only_message(
                remote,
                authorization,
                browser_auth,
                loopback_trusted,
                // UI-edge callers: a raw loopback peer with
                // forwarded/public shape is a proxy client,
                // not the loopback caller.
                true,
            )
        })
        .flatten()
}

/// Well-known proxy identity headers, named for the
/// matrix test and documentation. The list is not the
/// rule: attestation fails closed on any header outside
/// the known-safe set in [`is_forwarded_identity_header`],
/// so a vendor identity shape nobody has named yet voids
/// exactly like a listed one.
pub const FORWARDED_IDENTITY_HEADERS: &[&str] = &[
    "forwarded",
    "via",
    "x-real-ip",
    "cf-connecting-ip",
    "cf-connecting-ipv6",
    "true-client-ip",
    "x-true-client-ip",
    "x-client-ip",
    "fly-client-ip",
    "x-original-forwarded-for",
    "x-envoy-external-address",
    "fastly-client-ip",
    "x-cluster-client-ip",
    "x-azure-clientip",
    "x-forwarded",
    "forwarded-for",
    "x-original-host",
    "x-forwarded-for",
    "x-forwarded-host",
    "x-forwarded-proto",
    "x-forwarded-port",
    "x-forwarded-server",
    "client-ip",
    "x-remote-ip",
    "x-remote-addr",
    "x-originating-ip",
    "cloudfront-viewer-address",
    "x-nf-client-connection-ip",
    "x-proxyuser-ip",
    "proxy-connection",
    "x-real-host",
    "x-original-url",
    "cf-visitor",
    "x-amz-cf-id",
    "x-envoy-original-path",
    "real-ip",
    "x-source-ip",
    "x-forwarding-for",
];

/// Whether a header voids loopback attestation. The rule
/// is inverted: only known-safe headers attest — the
/// browser/client set a direct loopback caller sends, the
/// credential and CSRF headers this UI itself uses, and
/// the daemon protocol headers. Every other header voids,
/// listed proxy-identity shapes and unknown vendor shapes
/// alike: no enumeration of identity headers can be
/// complete, and a header this process does not recognize
/// is exactly the shape a same-host proxy adds. The cost
/// is fail-closed: a client or extension sending a custom
/// header faces the password (or the loopback-only
/// refusal) instead of the passwordless dashboard.
pub fn is_forwarded_identity_header(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    const SAFE: &[&str] = &[
        "host",
        "connection",
        "user-agent",
        "accept",
        "accept-language",
        "accept-encoding",
        "accept-charset",
        "cache-control",
        "pragma",
        "dnt",
        "sec-gpc",
        "upgrade-insecure-requests",
        "referer",
        "origin",
        "cookie",
        "authorization",
        "content-type",
        "content-length",
        "x-csrf-token",
        "x-requested-with",
        "priority",
        "te",
        "expect",
        "date",
        "range",
        // Daemon protocol headers the UI proxy adds when it
        // attests its validated loopback caller.
        "x-freshcrab-scope",
        "freshcrab-worker-control",
        "freshcrab-update-check",
    ];
    !(SAFE.contains(&lower.as_str())
        || lower.starts_with("sec-fetch-")
        || lower.starts_with("sec-ch-")
        || lower.starts_with("access-control-request-")
        || lower.starts_with("if-"))
}

/// Parse the request line and the headers of one head (including
/// its trailing blank line): the method, the target, the
/// Content-Length (0 when absent), and the `Content-Type` header
/// value (None when absent). A duplicate Content-Length or
/// `Content-Type`, a non-numeric Content-Length, a bad version,
/// or a malformed line is a 400, never a guess: an ambiguous
/// header must not be resolved by picking one. The method and
/// header names must be HTTP tokens, the target origin-form
/// (`/...`) with no control bytes, and header values carry no
/// control bytes but tab: the UI proxy forwards the method,
/// target, and Content-Type to the daemon verbatim, so a
/// control byte accepted here would be a forged request line
/// or header there.
fn parse_head(
    bytes: &[u8],
    boundary: RequestBoundary,
    peer: Option<SocketAddr>,
    loopback_peers: &[IpAddr],
) -> Result<RequestHead, ParseError> {
    let daemon = boundary == RequestBoundary::Daemon;
    let browser_auth = boundary.browser_auth();
    if bytes.len() > MAX_REQUEST_BYTES {
        return Err(ParseError::Oversized(partial_scope_target(bytes)));
    }
    let text = std::str::from_utf8(bytes)
        .map_err(|_| ParseError::Malformed(partial_scope_target(bytes)))?;
    let mut lines = text
        .strip_suffix("\r\n")
        .ok_or(ParseError::Malformed(None))?
        .lines();

    let request_line = lines.next().ok_or(ParseError::Malformed(None))?;
    let mut parts = request_line.split(' ');
    let method = parts.next().ok_or(ParseError::Malformed(None))?;
    let target = parts.next().ok_or(ParseError::Malformed(None))?;
    let update_check = target.split('?').next() == Some(update_check::PATH);
    let scope_read = matches!(method, "GET" | "HEAD")
        && target
            .split('?')
            .next()
            .is_some_and(|path| route_class(path) == Some(RouteClass::LoopbackOnlyRead));

    let version = parts
        .next()
        .ok_or_else(|| ParseError::Malformed(Some(target.to_string())))?;
    let token = |value: &str| {
        !value.is_empty()
            && value.bytes().all(|b| {
                b.is_ascii_alphanumeric()
                    || matches!(
                        b,
                        b'!' | b'#'
                            | b'$'
                            | b'%'
                            | b'&'
                            | b'\''
                            | b'*'
                            | b'+'
                            | b'-'
                            | b'.'
                            | b'^'
                            | b'_'
                            | b'`'
                            | b'|'
                            | b'~'
                    )
            })
    };
    if parts.next().is_some()
        || !token(method)
        || !target.starts_with('/')
        || target.chars().any(char::is_control)
    {
        return Err(ParseError::Malformed(Some(target.to_string())));
    }
    if version != "HTTP/1.0" && version != "HTTP/1.1" {
        return Err(ParseError::Malformed(Some(target.to_string())));
    }
    let mut content_length: Option<usize> = None;
    let mut content_type: Option<String> = None;
    let mut update_check_v1 = false;
    // The route protocol headers (`X-Freshcrab-Scope: 1`
    // and its worker-control/update-check counterparts) are
    // public version markers, not credentials: they compare
    // plainly here, and the bearer <redacted> that attests the
    // caller compares in constant time in
    // `mutation_authorized`.
    let mut scope_protocol = None;
    let path = target.split('?').next().unwrap_or_default();
    let worker_control = is_worker_control(path);
    let mutation = method == "POST" && is_mutation_path(path);
    let read = matches!(method, "GET" | "HEAD");
    // Every loopback-only route, any method: scope reads
    // and wrong-method requests refuse on topology or a
    // presented credential exactly like the POST routes,
    // so their parse refusals defer the same way. Fixing
    // the method or the Host cannot cure that refusal.
    let scope_path = scope::handles(path);
    let update_check_path = path == update_check::PATH;
    let loopback_only_route = is_loopback_only_route(path);
    // UI sign-in/logout POSTs under browser password auth:
    // state-changing (session mint, cookie clear) with no
    // CSRF token on the Basic exchange or logout, so they
    // take the same-origin gate below. Only the UI parser
    // enables browser_auth; the daemon never serves these
    // routes and its parse is unchanged.
    let auth_post = browser_auth && method == "POST" && route_class(path) == Some(RouteClass::Auth);
    // At the UI edge every route captures
    // Host/Origin/Sec-Fetch-Site: with browser auth the
    // Authorization gate below applies to reads and unknown
    // routes too, and without a password the local-Host rule
    // does, not only the routes the origin gate names.
    let gated =
        mutation || loopback_only_route || read || auth_post || boundary != RequestBoundary::Daemon;
    let mut protocol = None;
    // A loopback-only refusal that must wait until the
    // whole head is read: the topology/credential refusal
    // outranks protocol and cross-origin advice, and the
    // credential may arrive after the offending header.
    // The first such refusal wins; a later genuinely
    // malformed header still answers 400.
    let mut deferred: Option<ParseError> = None;
    let mut authorization: Option<String> = None;
    let mut cookie: Option<String> = None;
    let mut csrf_token: Option<String> = None;
    let mut forwarded_proto: Option<String> = None;
    let mut forwarded_present = false;
    let (mut host, mut origin, mut site) = (None, None, None);
    for line in lines {
        if line.is_empty() && !gated {
            // The blank line terminates the headers.
            break;
        }
        let (name, value) = line
            .split_once(':')
            .ok_or_else(|| ParseError::Malformed(Some(target.to_string())))?;
        if !token(name) || value.chars().any(|c| c.is_control() && c != '\t') {
            return Err(ParseError::Malformed(Some(target.to_string())));
        }
        if scope::handles(path)
            && name.eq_ignore_ascii_case("x-freshcrab-scope")
            && scope_protocol.replace(value.trim()).is_some()
            && deferred.is_none()
        {
            deferred = Some(ParseError::Malformed(Some(target.to_string())));
        }
        // Cookie, X-CSRF-Token and X-Forwarded-Proto are
        // browser-auth inputs: captured, with duplicates
        // refused, only when browser auth is enabled. The
        // daemon parse and the no-password UI ignore them
        // entirely, duplicates included, as before browser
        // auth existed.
        if is_forwarded_identity_header(name) {
            forwarded_present = true;
        }
        if name.eq_ignore_ascii_case("content-length") {
            if content_length.is_some() {
                return Err(ParseError::Malformed(Some(target.to_string())));
            }
            let value = value.trim();
            if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
                return Err(ParseError::Malformed(Some(target.to_string())));
            }
            let len = value
                .parse::<usize>()
                .map_err(|_| ParseError::Malformed(Some(target.to_string())))?;
            content_length = Some(len);
        } else if name.eq_ignore_ascii_case("content-type") {
            if content_type.is_some() {
                return Err(ParseError::Malformed(Some(target.to_string())));
            }
            content_type = Some(value.trim().to_string());
        } else if name.eq_ignore_ascii_case("authorization") {
            if authorization.is_some() {
                return Err(ParseError::Malformed(Some(target.to_string())));
            }
            authorization = Some(value.trim().to_string());
        } else if browser_auth && name.eq_ignore_ascii_case("cookie") {
            if cookie.is_some() {
                return Err(ParseError::Malformed(Some(target.to_string())));
            }
            cookie = Some(value.trim().to_string());
        } else if browser_auth && name.eq_ignore_ascii_case("x-csrf-token") {
            if csrf_token.is_some() {
                return Err(ParseError::Malformed(Some(target.to_string())));
            }
            csrf_token = Some(value.trim().to_string());
        } else if browser_auth && name.eq_ignore_ascii_case("x-forwarded-proto") {
            if forwarded_proto.is_some() {
                return Err(ParseError::Malformed(Some(target.to_string())));
            }
            forwarded_proto = Some(value.trim().to_string());
        } else if update_check && name.eq_ignore_ascii_case("Freshcrab-Update-Check") {
            if update_check_v1 || value.trim_matches([' ', '\t']) != "v1" {
                if deferred.is_none() {
                    deferred = Some(ParseError::Forbidden(
                        ForbiddenKind::Protocol,
                        UPDATE_CHECK_PROTOCOL_MESSAGE,
                        Some(target.to_string()),
                    ));
                }
            } else {
                update_check_v1 = true;
            }
        } else if gated {
            let slot = if name.eq_ignore_ascii_case("host") {
                &mut host
            } else if name.eq_ignore_ascii_case("origin") {
                &mut origin
            } else if name.eq_ignore_ascii_case("sec-fetch-site") {
                &mut site
            } else if worker_control
                && name.eq_ignore_ascii_case(crate::api_dto::WORKER_CONTROL_HEADER)
            {
                &mut protocol
            } else {
                continue;
            };
            if slot.replace(value.trim()).is_some() {
                if update_check {
                    if deferred.is_none()
                        || deferred
                            .as_ref()
                            .is_some_and(ParseError::is_protocol_refusal)
                    {
                        deferred = Some(ParseError::Forbidden(
                            ForbiddenKind::CrossOrigin,
                            CROSS_ORIGIN_UPDATE_CHECK_MESSAGE,
                            Some(target.to_string()),
                        ));
                    }
                } else if loopback_only_route {
                    if deferred.is_none()
                        || deferred
                            .as_ref()
                            .is_some_and(ParseError::is_protocol_refusal)
                    {
                        deferred = Some(ParseError::Malformed(Some(target.to_string())));
                    }
                } else {
                    return Err(ParseError::Malformed(Some(target.to_string())));
                }
            }
        }
    }
    // Host-loopback attestation for this request: a loopback
    // peer, or an operator-listed loopback-publish source
    // peer (the bridge gateway / hairpin address a published
    // 127.0.0.1 port presents as), under a local Host with
    // no forwarded headers. A forwarded header means a proxy
    // shape, whose client is not the peer, so it never
    // attests; a non-local Host is the DNS-rebinding shape.
    // A headerless same-host proxy is indistinguishable from
    // a local client by construction: such a proxy must set
    // forwarded headers (docs/runbook.md) or not connect via
    // 127.0.0.1/::1 — empty peers disables only the listed
    // and discovered peers, literal loopback still attests.
    let loopback_trusted = boundary != RequestBoundary::Daemon
        && !forwarded_present
        && local_host(host)
        && peer.is_some_and(|addr| {
            ip_is_loopback(addr.ip())
                || loopback_peers
                    .iter()
                    .any(|listed| canonical_ip(*listed) == canonical_ip(addr.ip()))
        });
    let origin_null = origin == Some("null");
    // Scheme pin, every browser-auth route before any origin
    // branch: an Origin naming the other scheme for this
    // authority — a plain-HTTP page on the dashboard host
    // riding a TLS deployment, or an https claim a direct
    // plain-HTTP listener cannot have received — refuses
    // here, whichever branch below would have allowed it.
    // Headerless clients carry no Origin to pin.
    let scheme_allowed = !browser_auth
        || origin_null
        || origin.is_none_or(|origin| {
            forwarded_scheme(forwarded_proto.as_deref()).is_some_and(|scheme| {
                origin
                    .split_once("://")
                    .is_some_and(|(origin_scheme, _)| origin_scheme.eq_ignore_ascii_case(scheme))
            })
        });
    let origin_allowed = if loopback_trusted {
        // The loopback caller: Origin absent, null (webview /
        // sandboxed browser), or naming this local Host over
        // http, and no cross-site fetch metadata. Mutations
        // still carry the CSRF token check in the handler.
        site.is_none_or(|value| matches!(value, "same-origin" | "none"))
            && (origin.is_none()
                || origin_null
                || origin.is_some_and(|o| {
                    host.is_some_and(|host| origin_matches_host(o, host, &["http"]))
                }))
    } else if scope_read {
        // Scope reads require a local Host even with no Origin:
        // a DNS-rebound site reaches loopback under its own name.
        // Browser navigation carries Sec-Fetch-Site: none. The
        // daemon boundary headerless shape is the UI proxy hop
        // under the daemon's own Host; the handler token
        // attestation decides there.
        (daemon
            && authorization.is_some()
            && scope_protocol == Some("1")
            && origin.is_none()
            && site.is_none())
            || (local_host(host)
                && site.is_none_or(|value| matches!(value, "same-origin" | "none"))
                && origin.is_none_or(|o| {
                    host.is_some_and(|host| origin_matches_host(o, host, &["http"]))
                }))
    } else if scope_path {
        // Scope is loopback-only: no bearer token opens it, so
        // it never takes the token mutation origin allowance.
        // Under a public-Host reverse proxy (loopback peer,
        // public Host) the browser same-origin shape refuses
        // here, signed in or not; scope is a loopback-
        // dashboard control. The daemon boundary headerless
        // shape is the UI proxy hop; handler attestation
        // decides there.
        (daemon
            && authorization.is_some()
            && scope_protocol == Some("1")
            && origin.is_none()
            && site.is_none())
            || (local_host(host) && local_origin(host, origin, site))
    } else if worker_control || update_check_path {
        // The same local-Host limit as scope for browser
        // requests: a public-Host proxy shape refuses. A
        // headerless client keeps the CLI shape and faces
        // the peer, sign-in and CSRF checks at the UI edge.
        local_origin(host, origin, site)
    } else if mutation {
        // A token-authorized mutation from a non-loopback
        // browser carries that UI's own origin (origin ==
        // host, same-origin fetch); the bearer check still
        // decides. A loopback peer keeps the loopback-UI
        // origin rule, so a DNS-rebound site cannot ride the
        // no-token loopback path.
        local_origin(host, origin, site)
            || (peer.is_some_and(|addr| !ip_is_loopback(addr.ip()))
                && site.is_none_or(|value| value == "same-origin")
                && origin.is_some_and(|origin| {
                    host.is_some_and(|host| origin_matches_host(origin, host, &["http"]))
                }))
            || (browser_auth && same_origin(host, origin, site))
            || (browser_auth
                && origin_null
                && csrf_token.is_some()
                && site.is_none_or(|value| matches!(value, "same-origin" | "none")))
    } else if auth_post {
        // Same-origin browser POSTs and headerless clients
        // (curl exchanging Basic) pass; a cross-site or
        // same-site form POST, whose Origin/Sec-Fetch-Site
        // names another site, refuses. The credential and
        // CSRF checks in the UI handler still decide. The
        // login form additionally accepts Origin: null
        // (webview / sandboxed browser): its signed CSRF
        // double-submit in the handler is the proof a
        // cross-site form cannot forge. Logout accepts it
        // only on the same proof: the handler refuses a
        // null-origin Basic logout, which carries no CSRF
        // token. The Basic exchange keeps the strict shape.
        same_origin(host, origin, site)
            || (matches!(path, "/login" | "/logout")
                && origin_null
                && site.is_none_or(|value| matches!(value, "same-origin" | "none")))
    } else if read {
        read_origin_allowed(host, origin, site, peer)
            || (browser_auth && same_origin(host, origin, site))
            || (browser_auth
                && origin_null
                && origin_null_read_path(path)
                && site.is_none_or(|value| matches!(value, "same-origin" | "none")))
    } else {
        true
    };
    // Cached Basic credentials are ambient on every route
    // in their protection space, so under browser auth an
    // Authorization-carrying request whose Origin or
    // Sec-Fetch-Site names another site refuses here,
    // whatever the method or path: reaching authenticate()
    // would burn an argon2 verify, or record a failure
    // toward lockout, before the handler answers a read or
    // a 404. Headerless clients, same-origin browser
    // requests, and Sec-Fetch-Site: none navigation pass;
    // the credential check still decides. Without browser
    // auth the parse is unchanged. The refusal defers like
    // the origin refusal, so the topology/credential
    // precedence below still names the actionable cause.
    let authorization_allowed = !browser_auth
        || loopback_trusted
        || authorization.is_none()
        || same_origin(host, origin, site)
        || (origin_null
            && (auth_post
                || (read && origin_null_read_path(path))
                // Session mutation with ambient cached Basic:
                // the CSRF proof the handler verifies is what
                // a cross-site form cannot forge, so the
                // ambient credential does not refuse it here.
                || (mutation && csrf_token.is_some()))
            && site.is_none_or(|value| matches!(value, "same-origin" | "none")));
    // No password at the UI edge: a local Host on every
    // route, headerless requests included. The peer alone
    // cannot tell a local client from a same-host reverse
    // proxy forwarding a public one, and there is no
    // host-bound credential to decide instead. The daemon
    // boundary keeps the headerless shape: its Host is the
    // daemon's own name on the UI proxy hop.
    let host_allowed = boundary != RequestBoundary::UiNoPassword || local_host(host);
    if (!scheme_allowed || !origin_allowed || !authorization_allowed || !host_allowed)
        && (deferred.is_none()
            || deferred
                .as_ref()
                .is_some_and(ParseError::is_protocol_refusal))
    {
        deferred = Some(if update_check {
            ParseError::Forbidden(
                ForbiddenKind::CrossOrigin,
                CROSS_ORIGIN_UPDATE_CHECK_MESSAGE,
                Some(target.to_string()),
            )
        } else {
            ParseError::Malformed(Some(target.to_string()))
        });
    }
    if let Some(refusal) = deferred {
        // Topology/credential precedence: protocol and
        // cross-origin advice cannot fix a refusal the peer
        // or the presented credential already causes, so a
        // combined failure names that refusal instead. The
        // loopback, credential-free request keeps the
        // original refusal unchanged.
        // At the daemon boundary a presented credential is
        // the UI bearer attestation the handler validates,
        // so neither it nor the bridge peer it arrives from
        // causes the refusal: the deferred protocol or
        // origin error stands for that hop instead of
        // advice to remove Authorization or use loopback.
        let daemon_bearer_hop = daemon && authorization.is_some();
        if !daemon_bearer_hop
            && let Some(message) = is_loopback_only_route(path)
                .then(|| {
                    loopback_only_message(
                        peer,
                        authorization.as_deref(),
                        browser_auth || daemon,
                        loopback_trusted,
                        boundary != RequestBoundary::Daemon,
                    )
                })
                .flatten()
        {
            return Err(ParseError::Forbidden(
                ForbiddenKind::LoopbackOnly,
                message,
                Some(target.to_string()),
            ));
        }
        // Method advice outranks protocol advice at the
        // parser too: a wrong-method loopback-only request
        // parses so the handler answers 405.
        let method_ok = match route_class(path) {
            Some(RouteClass::LoopbackOnlyRead) => matches!(method, "GET" | "HEAD"),
            Some(RouteClass::LoopbackOnlyMutation) => method == "POST",
            _ => true,
        };
        let protocol_refusal = refusal.is_protocol_refusal();
        if method_ok || !protocol_refusal {
            return Err(refusal);
        }
    }
    Ok(RequestHead {
        method: method.to_string(),
        target: target.to_string(),
        content_length: content_length.unwrap_or(0),
        content_type,
        update_check_v1,
        worker_protocol: protocol == Some(crate::api_dto::WORKER_CONTROL_PROTOCOL),
        scope_protocol: scope_protocol == Some("1"),
        authorization,
        cookie,
        csrf_token,
        forwarded_proto,
        loopback_trusted,
        forwarded_present,
        origin_null,
    })
}

/// Whether `path` is a worker-control route.
pub fn is_worker_control(path: &str) -> bool {
    matches!(path, run_controls::CANCEL | run_controls::RETRY)
}

/// The first offset of `needle` in `haystack`, if any.
fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

/// Parse a query string into key/value pairs. A bare key (no
/// `=`) reads as an empty value; `+` is a space (form encoding),
/// and `%XX` sequences decode after that, so a literal `+`
/// arrives as `%2B`.
pub fn parse_query(query: &str) -> Vec<(String, String)> {
    if query.is_empty() {
        return Vec::new();
    }
    query
        .split('&')
        .map(|pair| match pair.split_once('=') {
            Some((key, value)) => (key, value),
            None => (pair, ""),
        })
        .map(|(key, value)| (decode_query_component(key), decode_query_component(value)))
        .collect()
}

/// Whether a query repeats a key. The API read policy is one
/// rule everywhere a query is consumed: a duplicate key is a
/// 400, never first- or last-wins. The HTML filter pages keep
/// their lenient fallback parsers; the API routes refuse
/// before those parsers run.
pub fn has_duplicate_query_keys(query: &[(String, String)]) -> bool {
    let mut seen = std::collections::HashSet::new();
    query.iter().any(|(key, _)| !seen.insert(key))
}

fn decode_query_component(value: &str) -> String {
    let plus_as_space = value.replace('+', " ");
    percent_decode_str(&plus_as_space)
        .decode_utf8_lossy()
        .into_owned()
}

/// Percent-encode one query value for a link the dashboard
/// renders: everything but alphanumerics is escaped, so a
/// package, ref, or instance with a colon or a slash survives
/// the round trip. Shared with the notification link line
/// (`crate::notify::item_page_path_review` /
/// `item_page_path_updater`).
pub fn encode_query_value(value: &str) -> String {
    utf8_percent_encode(value, NON_ALPHANUMERIC).to_string()
}

/// One HTTP response: the status, the content type, and the
/// body. Rendered as HTTP/1.1 with `Connection: close` — one
/// request per connection, no keep-alive.
pub struct Response {
    pub status: u16,
    pub reason: &'static str,
    pub content_type: &'static str,
    pub body: String,
    pub allow: Option<&'static str>,
}

impl Response {
    pub fn ok(content_type: &'static str, body: String) -> Self {
        Self {
            status: 200,
            reason: "OK",
            content_type,
            body,
            allow: None,
        }
    }

    /// One JSON error body, built with `serde_json`: a message
    /// carrying a quote or a backslash can never break the shape
    /// (see `service_unavailable`). Every
    /// named error builds its JSON body here, never a hand-written
    /// literal.
    pub fn json_error_body(message: &str) -> String {
        Self::json_error_body_with_kind(message, None)
    }

    /// The JSON error body with a machine-readable `kind` for
    /// the errors a client branches on; `None` serves the
    /// plain `{ "error": "..." }` shape.
    pub fn json_error_body_with_kind(message: &str, kind: Option<ApiErrorKindDto>) -> String {
        serde_json::to_string(&ErrorDto {
            error: message.to_string(),
            kind,
        })
        .expect("error value holds only a string, so serialization cannot fail")
    }

    /// One pretty-JSON dump: the value pretty-serialized, or `{}`
    /// when serialization fails. The item page full-record dumps and
    /// `Response::json` both read it, so the serialize-or-`{}` tail
    /// lives in one place.
    pub fn pretty_json(value: &impl Serialize) -> String {
        serde_json::to_string_pretty(value).unwrap_or_else(|_| "{}".to_string())
    }

    /// One JSON success response: the value pretty-serialized, or
    /// `{}` when serialization fails. Every `/api/*` success arm
    /// answers through here, so the serialize-or-`{}` tail lives
    /// in one place.
    pub fn json(value: &impl Serialize) -> Self {
        Self::ok("application/json", Self::pretty_json(value))
    }

    /// One error constructor. The error shape follows the path,
    /// like `not_found` and `method_not_allowed`: `/api/*` errors
    /// are JSON, page errors are HTML or text. `json` selects the
    /// JSON body (application/json); otherwise `page_body` builds
    /// the page body, sent as text/html when it is HTML, text/plain
    /// otherwise. The page body is a closure called only for page
    /// clients, so a themed error page is never rendered for a
    /// JSON error that would discard it. Every named error
    /// delegates here, so the branch and the page content-type
    /// contract live in one place.
    pub fn error<'a>(
        status: u16,
        reason: &'static str,
        json: bool,
        json_body: &str,
        page_body: impl FnOnce() -> Cow<'a, str>,
    ) -> Self {
        let (content_type, body) = if json {
            ("application/json", format!("{json_body}\n"))
        } else {
            let page_body = page_body();
            if page_body.trim_start().starts_with("<!DOCTYPE html>") {
                ("text/html; charset=utf-8", format!("{page_body}\n"))
            } else {
                ("text/plain; charset=utf-8", format!("{page_body}\n"))
            }
        };
        Self {
            status,
            reason,
            content_type,
            body,
            allow: None,
        }
    }

    pub fn bad_request(json: bool) -> Self {
        Self::error(
            400,
            "Bad Request",
            json,
            &Self::json_error_body("bad request"),
            || "bad request".into(),
        )
    }

    /// A 400 for a query matching more than one item: distinct
    /// from `bad_request`, so an ambiguous lookup is never
    /// confused with a malformed one.
    pub fn ambiguous_item(json: bool) -> Self {
        Self::error(
            400,
            "Bad Request",
            json,
            &Self::json_error_body("ambiguous item"),
            || "ambiguous item".into(),
        )
    }

    /// A 409 for a revision-bound decision whose viewed question no
    /// longer resolves (entry gone, no longer escalated, Hotfix,
    /// or re-escalated with a new unknown): the request conflicts
    /// with the current state, distinct from a plain 400 refusal,
    /// so the UI can say the question is stale instead of implying
    /// the decision itself was rejected. The body carries
    /// `kind: "stale_decision"` for the UI branch. A direct
    /// fingerprint decide for a missing entry is 404 instead —
    /// there is no viewed question to be stale.
    pub fn stale_decision(json: bool) -> Self {
        Self::error(
            409,
            "Conflict",
            json,
            &Self::json_error_body_with_kind(
                "stale decision",
                Some(ApiErrorKindDto::StaleDecision),
            ),
            || "stale decision".into(),
        )
    }

    /// A 409 for a mutation whose effective mode does not match
    /// the store namespace (config flipped without restart):
    /// the decision is refused whole, never recorded into the
    /// wrong namespace or failed as a 500 save error.
    pub fn namespace_mismatch(json: bool) -> Self {
        Self::error(
            409,
            "Conflict",
            json,
            &Self::json_error_body("dry-run namespace mismatch; restart to change mode"),
            || "dry-run namespace mismatch; restart to change mode".into(),
        )
    }

    /// The themed 404 page both 404 constructors answer with
    /// for page requests: the token sheet, lang, viewport and
    /// color-scheme like every other page, never bare HTML.
    fn not_found_page(message: &str) -> String {
        format!(
            "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\">\
             <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\
             <meta name=\"color-scheme\" content=\"light dark\">{}\
             <title>freshcrab 404 {message}</title><style>{}</style></head>\
             <body><main><h1>404 {message}</h1><p><a href=\"/\">back to the queue</a></p></main></body></html>",
            theme::theme_color_meta(),
            theme::THEME_CSS
        )
    }

    pub fn not_found(json: bool) -> Self {
        Self::error(
            404,
            "Not Found",
            json,
            &Self::json_error_body("no such item"),
            || Self::not_found_page("no such item").into(),
        )
    }

    /// A 404 for an unknown route: distinct from `not_found`, so
    /// a bad path is never confused with a valid lookup that
    /// missed ("no such route" vs "no such item").
    pub fn not_found_route(json: bool) -> Self {
        Self::error(
            404,
            "Not Found",
            json,
            &Self::json_error_body("no such route"),
            || Self::not_found_page("no such route").into(),
        )
    }

    pub fn method_not_allowed(json: bool) -> Self {
        Self::method_not_allowed_with(json, "GET, HEAD", "method not allowed, use GET")
    }

    /// The one 405 constructor: status, body and `Allow`
    /// are decided together here, never by a caller adding
    /// its own `Allow` header beside this one. `allow` is
    /// the route's method list; `message` names the same
    /// methods in prose.
    pub fn method_not_allowed_with(json: bool, allow: &'static str, message: &'static str) -> Self {
        let mut response = Self::error(
            405,
            "Method Not Allowed",
            json,
            &Self::json_error_body(message),
            || message.into(),
        );
        response.allow = Some(allow);
        response
    }

    /// A 405 for a POST-only route: the message names POST, so a
    /// GET against the mutation is never told to use GET.
    pub fn method_not_allowed_post(json: bool) -> Self {
        Self::method_not_allowed_with(json, "POST", "method not allowed, use POST")
    }

    /// A 415 for a mutation whose body is not JSON: the message
    /// names the required content type, so a refused text/plain
    /// body is never confused with a malformed one.
    pub fn unsupported_media_type(json: bool) -> Self {
        Self::error(
            415,
            "Unsupported Media Type",
            json,
            &Self::json_error_body("unsupported media type, use application/json"),
            || "unsupported media type, use application/json".into(),
        )
    }

    /// A 403 for a mutation refused by the auth rule.
    pub fn forbidden(json: bool) -> Self {
        Self::forbidden_message(json, "forbidden")
    }

    /// A 403 whose body names the refusal, for refusals the
    /// operator can act on (the loopback-only rule above all:
    /// a bare "forbidden" on the scope page reads as a bug,
    /// not as a deployment-topology refusal).
    pub fn forbidden_message(json: bool, message: &str) -> Self {
        Self::error(
            403,
            "Forbidden",
            json,
            &Self::json_error_body(message),
            || message.into(),
        )
    }

    /// The named loopback-only refusal for this peer and
    /// presented credential, or None when the request may
    /// proceed: a presented credential fails closed named as
    /// such, a non-loopback peer gets the topology body. The
    /// one decision both hops and every loopback-only handler
    /// share, so the naming cannot drift per route.
    pub fn loopback_only_refusal(
        remote: Option<SocketAddr>,
        authorization: Option<&str>,
        loopback_trusted: bool,
    ) -> Option<Self> {
        // The daemon handlers and the UI proxy edge: no
        // browser sign-in reaches here, so a presented
        // credential is named, as before.
        loopback_only_message(remote, authorization, false, loopback_trusted, false)
            .map(|message| Self::forbidden_message(true, message))
    }

    /// A 500 for a mutation the server could not store: the
    /// detail goes to stderr, never into the response — the store
    /// error can name config content.
    pub fn internal_error(json: bool) -> Self {
        Self::error(
            500,
            "Internal Server Error",
            json,
            &Self::json_error_body("internal error"),
            || "internal error".into(),
        )
    }

    pub fn payload_too_large(json: bool) -> Self {
        Self::error(
            413,
            "Payload Too Large",
            json,
            &Self::json_error_body("request too large"),
            || "request too large".into(),
        )
    }

    pub fn service_unavailable(json: bool, message: &str) -> Self {
        Self::error(
            503,
            "Service Unavailable",
            json,
            &Self::json_error_body(message),
            || message.into(),
        )
    }

    pub fn render(&self) -> String {
        self.render_head_only(false)
    }

    /// Render with the body stripped for a HEAD request:
    /// the GET `Content-Length` stays, no body bytes follow.
    /// The one place the daemon strips, for routed answers
    /// and parse refusals alike.
    pub fn render_head_only(&self, head_only: bool) -> String {
        let allow = self
            .allow
            .map(|allow| format!("Allow: {allow}\r\n"))
            .unwrap_or_default();
        let body = if head_only { "" } else { &self.body };
        format!(
            "HTTP/1.1 {} {}\r\nContent-Type: {}\r\nContent-Length: {}\r\n{allow}Connection: close\r\n\r\n{}",
            self.status,
            self.reason,
            self.content_type,
            self.body.len(),
            body
        )
    }
}

/// Write one response to a stream. Generic over `Write` so tests
/// capture the bytes instead of binding a socket.
fn respond<W: Write>(writer: &mut W, response: &Response, head_only: bool) {
    let _ = writer.write_all(response.render_head_only(head_only).as_bytes());
    let _ = writer.flush();
}

/// How a mutation was authorized, for the audit line. The
/// token value itself is never logged.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MutationAuth {
    Loopback,
    Token,
}

impl MutationAuth {
    pub fn label(self) -> &'static str {
        match self {
            MutationAuth::Loopback => "loopback",
            MutationAuth::Token => "token",
        }
    }
}

/// The bearer token an `Authorization` header carries, if it is
/// exactly `Bearer <token>` with a plausible token shape. Any
/// other shape is no token, never a guess.
pub fn bearer_token(authorization: Option<&str>) -> Option<&str> {
    let value = authorization?;
    let (scheme, token) = value.split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("bearer") || !token_shape(token, 512) {
        return None;
    }
    Some(token)
}

/// The one token shape: ASCII printable, no whitespace. A
/// browser header value is a ByteString, so a non-ASCII token
/// the daemon accepted could never be presented through the
/// interactive-review form; the charset refuses it at startup
/// instead of trapping the deployment.
fn token_shape(token: &str, max: usize) -> bool {
    !token.is_empty() && token.len() <= max && token.bytes().all(|byte| byte.is_ascii_graphic())
}

/// Whether a configured mutation token is acceptable: 32-512
/// ASCII printable characters, no whitespace. A weak or
/// malformed configured token fails startup, never silently
/// authorizes.
pub fn valid_mutation_token(token: &str) -> bool {
    token.len() >= 32 && token_shape(token, 512)
}

/// The mutation token from the environment:
/// `FRESHCRAB_API_TOKEN`, or `FRESHCRAB_API_TOKEN_FILE` naming
/// a file whose trimmed contents are the token. Both set, an
/// unreadable file, or an invalid token is an error — the
/// daemon fails closed at startup rather than serving
/// mutations under a token the operator did not intend.
pub fn mutation_token_from_env() -> Result<Option<String>, String> {
    let direct = env_string("FRESHCRAB_API_TOKEN")?;
    let file = env_string("FRESHCRAB_API_TOKEN_FILE")?;
    mutation_token_from(direct.as_deref(), file.as_deref())
}

/// One environment variable as a string: unset is `None`, a
/// set-but-non-UTF-8 value is an error, never silently unset.
fn env_string(name: &str) -> Result<Option<String>, String> {
    match std::env::var(name) {
        Ok(value) => Ok(Some(value)),
        Err(std::env::VarError::NotPresent) => Ok(None),
        Err(std::env::VarError::NotUnicode(_)) => Err(format!("{name} is not valid UTF-8")),
    }
}

fn mutation_token_from(direct: Option<&str>, file: Option<&str>) -> Result<Option<String>, String> {
    let token = match (direct, file) {
        (Some(_), Some(_)) => {
            return Err(
                "FRESHCRAB_API_TOKEN and FRESHCRAB_API_TOKEN_FILE are both set".to_string(),
            );
        }
        (Some(token), None) => Some(token.to_string()),
        (None, Some(path)) => Some(
            std::fs::read_to_string(path)
                .map_err(|e| format!("cannot read FRESHCRAB_API_TOKEN_FILE: {e}"))?
                .trim()
                .to_string(),
        ),
        (None, None) => None,
    };
    match token {
        Some(token) if valid_mutation_token(&token) => Ok(Some(token)),
        Some(_) => Err(
            "mutation token must be 32-512 ASCII printable characters with no whitespace"
                .to_string(),
        ),
        None => Ok(None),
    }
}

/// The loopback-only 403 body, shared by the daemon
/// handlers and the UI proxy edge so both hops explain the
/// same refusal the same way.
pub const LOOPBACK_ONLY_MESSAGE: &str = "loopback only: this endpoint requires a loopback connection to the UI (a host-loopback published container port counts); a signed-in remote or LAN connection does not open it; bridge deployments need the daemon token configured in both processes";

/// A generic mutation (priority/decide/review-decide) whose
/// server-side token the daemon does not validate: a
/// configuration mismatch, not a topology refusal, so it
/// never borrows the loopback-only wording.
pub const MUTATION_TOKEN_CONFIG_MESSAGE: &str = "server token mismatch: the daemon does not advertise token validation for the UI server token; set FRESHCRAB_API_TOKEN to the same value in both the daemon and UI processes or neither";

/// Loopback caller attested at the UI edge, but no daemon
/// token to attest it across the bridge hop.
pub const LOOPBACK_TOKEN_CONFIG_MESSAGE: &str = "server token mismatch: this loopback-only endpoint needs the same FRESHCRAB_API_TOKEN value in both the daemon and UI processes to attest the loopback caller across the container bridge";

/// The credential-presented loopback-only 403 body, shared
/// by the daemon handlers and the UI proxy edge.
pub const LOOPBACK_ONLY_CREDENTIAL_MESSAGE: &str = "loopback only: this endpoint does not accept a browser credential; remove the Authorization header and use a loopback connection to the UI (a host-loopback published container port counts)";

/// A legacy UI proxy cannot send the update-check protocol
/// header; name the upgrade instead of the topology rule.
pub const UPDATE_CHECK_PROTOCOL_MESSAGE: &str =
    "update-check protocol header missing or invalid: upgrade the UI proxy";

/// A legacy UI proxy cannot send the scope protocol header;
/// name the upgrade instead of the topology rule.
pub const SCOPE_PROTOCOL_MESSAGE: &str =
    "scope protocol header missing or invalid: upgrade the UI proxy";

/// Worker-control protocol counterpart of the scope
/// protocol message.
pub const WORKER_CONTROL_PROTOCOL_MESSAGE: &str =
    "worker-control protocol header missing or invalid: upgrade the UI proxy";

/// The cross-origin update-check parse refusal, named at
/// both hops instead of a bare "forbidden".
pub const CROSS_ORIGIN_UPDATE_CHECK_MESSAGE: &str = "cross-origin update check refused: update-check requires a same-origin request to the loopback UI";

/// The canonical form of an IP for peer comparison: an
/// IPv4-mapped IPv6 address (`::ffff:127.0.0.1`, as a
/// dual-stack bind reports IPv4 peers) unwraps to its IPv4
/// form and everything else is itself, so a listed peer and
/// a presented peer compare equal across the mapped spelling.
pub fn canonical_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4),
        v4 => v4,
    }
}

/// Whether an IP is loopback, counting the IPv4-mapped form
/// a dual-stack bind reports for IPv4 peers
/// (`::ffff:127.0.0.1`): `IpAddr::is_loopback` is false for
/// the mapped form, which would refuse a genuinely local
/// browser as a remote peer.
pub fn ip_is_loopback(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(addr) => addr.is_loopback(),
        IpAddr::V6(addr) => {
            addr.is_loopback()
                || addr
                    .to_ipv4_mapped()
                    .is_some_and(|mapped| mapped.is_loopback())
        }
    }
}

/// Whether a peer address is a loopback peer (unknown is not).
pub fn is_loopback_peer(remote: Option<SocketAddr>) -> bool {
    remote.is_some_and(|addr| ip_is_loopback(addr.ip()))
}

/// The peer daemon authorization may attest: forwarded
/// headers void the raw-loopback shape at this hop too.
pub fn attested_peer(request: &HttpRequest, remote: Option<SocketAddr>) -> Option<SocketAddr> {
    if request.forwarded_present {
        None
    } else {
        remote
    }
}

/// Whether a mutation request is authorized at the daemon.
/// A presented `Authorization` header must validate against
/// the configured mutation token even on a loopback peer:
/// the UI forwards its server-side token over its own
/// loopback hop, so loopback must never launder a wrong
/// token — or any token when none is configured. Without a
/// presented header, a loopback peer authorizes and every
/// other peer (unknown included) is refused. Fail-closed on
/// every other shape.
pub fn mutation_authorized(
    remote: Option<SocketAddr>,
    authorization: Option<&str>,
    configured_token: Option<&str>,
) -> Option<MutationAuth> {
    if authorization.is_some() {
        let presented = bearer_token(authorization)?;
        let configured = configured_token?;
        return crate::digest::constant_time_eq(presented.as_bytes(), configured.as_bytes())
            .then_some(MutationAuth::Token);
    }
    is_loopback_peer(remote).then_some(MutationAuth::Loopback)
}

/// The generic-mutation refusal at the daemon: a presented
/// bearer that does not validate is a server-token mismatch
/// and is named as such; no credential from a non-loopback
/// peer keeps the plain forbidden.
pub fn mutation_refusal(authorization: Option<&str>, configured_token: Option<&str>) -> Response {
    if authorization.is_some_and(|value| bearer_token(Some(value)).is_some())
        && !matches!(
            mutation_authorized(None, authorization, configured_token),
            Some(MutationAuth::Token)
        )
    {
        Response::forbidden_message(true, MUTATION_TOKEN_CONFIG_MESSAGE)
    } else {
        Response::forbidden(true)
    }
}

/// Whether a loopback-only daemon route may proceed: a
/// loopback peer presenting no credential (host-network
/// shape), or the UI proxy attesting a loopback caller it
/// already validated (loopback peer at the UI edge, CSRF on
/// mutations) with the server-side bearer token plus the
/// route protocol header (bridge shape, where neither hop
/// peer is loopback). The token is the attestation
/// credential: any holder is indistinguishable from the
/// UI, so it stays server-side (daemon + UI) and never
/// reaches a browser. A presented credential that is not
/// that attestation fails closed in the handlers.
pub fn loopback_only_attested(
    remote: Option<SocketAddr>,
    authorization: Option<&str>,
    configured_token: Option<&str>,
    protocol_ok: bool,
) -> bool {
    if authorization.is_none() {
        return is_loopback_peer(remote);
    }
    protocol_ok
        && matches!(
            mutation_authorized(remote, authorization, configured_token),
            Some(MutationAuth::Token)
        )
}

/// The shared loopback-only attestation refusal ladder:
/// None when attested, the protocol message when the
/// configured token arrived without its route protocol
/// header, otherwise the topology/credential refusal.
/// Scope, update-check and worker-control all decide here.
pub fn loopback_only_attestation_refusal(
    remote: Option<SocketAddr>,
    authorization: Option<&str>,
    configured_token: Option<&str>,
    protocol_ok: bool,
    protocol_message: &'static str,
    method_ok: bool,
) -> Option<Response> {
    if loopback_only_attested(remote, authorization, configured_token, protocol_ok) {
        return None;
    }
    if authorization.is_some()
        && matches!(
            mutation_authorized(remote, authorization, configured_token),
            Some(MutationAuth::Token)
        )
    {
        // Method advice outranks protocol advice: a
        // wrong-method request hears 405 from the handler.
        return method_ok.then(|| Response::forbidden_message(true, protocol_message));
    }
    // A presented bearer that is not the configured server
    // token (or any bearer when none is configured) is a
    // server-token mismatch, named as such at this refusal
    // layer instead of borrowing the topology wording. A
    // non-bearer credential keeps the credential refusal.
    if authorization.is_some_and(|value| bearer_token(Some(value)).is_some()) {
        return Some(Response::forbidden_message(
            true,
            LOOPBACK_TOKEN_CONFIG_MESSAGE,
        ));
    }
    Response::loopback_only_refusal(remote, authorization, false)
}

/// Parse one mutation body as its strict request struct — the
/// one parser every mutation handler (priority, decide,
/// review-decide, scope, update-check, worker-control) uses:
/// unknown and duplicate fields refuse (`deny_unknown_fields`
/// on the request structs, duplicate rejection in struct
/// deserialization) instead of dropping or last-wins through
/// a `Value` parse. Struct deserialization also accepts
/// positional arrays; the wire shape is an object.
fn parse_mutation_body<T: serde::de::DeserializeOwned>(body: &[u8]) -> Option<T> {
    if !body.trim_ascii_start().starts_with(b"{") {
        return None;
    }
    serde_json::from_slice(body).ok()
}

/// Parse the priority body: `{"handle": ..., "priority": ...}`
/// with both fields present strings and no other field.
/// Anything else — malformed JSON, missing, mistyped,
/// unknown or duplicate fields — is a 400, never a guess.
fn parse_priority_body(body: &[u8]) -> Option<(String, String)> {
    let request: PriorityRequest = parse_mutation_body(body)?;
    Some((request.handle, request.priority))
}

/// Whether a `Content-Type` header value names JSON: the media
/// type before any `;` parameters, case-insensitive. A missing
/// header is not JSON.
pub fn is_json_content_type(value: Option<&str>) -> bool {
    value.is_some_and(|value| {
        value
            .split(';')
            .next()
            .is_some_and(|media| media.trim().eq_ignore_ascii_case("application/json"))
    })
}

/// The default priority of the item a handle names, if any: an
/// updater entry by package, or a review record by reference —
/// the one lookup both the live queue and the published snapshot
/// answer, so the two sources cannot disagree on what a handle
/// means.
fn priority_default_for(
    handle: &str,
    entries: &[QueueEntry],
    reviews: &[ReviewRecord],
) -> Option<Priority> {
    entries
        .iter()
        .find(|entry| entry.package == handle)
        .map(|entry| entry.kind.default_priority())
        .or_else(|| {
            let identity = identity_reference(handle);
            reviews
                .iter()
                .find(|record| identity_reference(&record.reference) == identity)
                .map(|record| {
                    if record.hotfix {
                        Priority::Hotfix
                    } else {
                        Priority::Routine
                    }
                })
        })
}

/// The priority mutation: `POST /api/priority
/// {handle, priority}` stores a priority override through the
/// same `config::set_priority_override` the CLI uses — one path,
/// not two. Auth runs before the body is parsed: loopback
/// without a presented header, or the configured bearer token,
/// else 403 + log. After auth, a POST whose
/// `Content-Type` is not `application/json` is refused with 415,
/// before the body is parsed: a cross-origin text/plain body can
/// never land the mutation. The handle is looked up against the
/// live queue first — a handle added by the current cycle is
/// known, one decided away this cycle is not — with the
/// published snapshot as the fallback only while a cycle holds
/// the queue lock. The response is
/// `{handle, priority, effective}` after read-back, plus the
/// next-cycle bound; a handle matching no current item warns,
/// never refuses. Each adjustment is logged to stderr (handle,
/// old → new effective priority, remote address). A store
/// failure is a 500 with the detail
/// on stderr, never in the response — the store error can name
/// config content.
#[allow(clippy::too_many_arguments)]
fn handle_priority(
    request: &HttpRequest,
    snapshot: &QueueSnapshot,
    queue: &Mutex<Queue>,
    config: &Config,
    config_path: &str,
    remote: Option<SocketAddr>,
    mutation_token: Option<&str>,
) -> Response {
    let remote_str = remote
        .map(|addr| addr.to_string())
        .unwrap_or_else(|| "unknown".to_string());
    let Some(auth) = mutation_authorized(
        attested_peer(request, remote),
        request.authorization.as_deref(),
        mutation_token,
    ) else {
        audit_log(format!(
            "freshcrab-api: refused priority mutation from {remote_str} (mutation not authorized)"
        ));
        return mutation_refusal(request.authorization.as_deref(), mutation_token);
    };
    if !is_json_content_type(request.content_type.as_deref()) {
        audit_log(format!(
            "freshcrab-api: refused priority mutation from {remote_str} (content type is not application/json)"
        ));
        return Response::unsupported_media_type(true);
    }
    let Some((handle, word)) = parse_priority_body(&request.body) else {
        return Response::bad_request(true);
    };
    let Some(priority) = Priority::parse(&word) else {
        return Response::bad_request(true);
    };
    if !valid_override_handle(&handle) {
        return Response::bad_request(true);
    }
    // The handle's current item, if any: the live queue first —
    // a handle added by the current cycle is known, and one
    // decided away this cycle is not — with the published
    // snapshot as the fallback only while a cycle holds the
    // queue lock. The old effective priority is the
    // pre-mutation one for that item; a handle with no current
    // item has no old effective, only a previous override (or
    // none).
    let default = match queue.try_lock() {
        Ok(live) => priority_default_for(&handle, live.entries(), live.reviews()),
        Err(TryLockError::Poisoned(poisoned)) => {
            let live = poisoned.into_inner();
            priority_default_for(&handle, live.entries(), live.reviews())
        }
        Err(TryLockError::WouldBlock) => {
            priority_default_for(&handle, &snapshot.entries, &snapshot.reviews)
        }
    };
    let unknown = default.is_none();
    let old = match default {
        Some(default) => config
            .effective_priority(&handle, default)
            .as_str()
            .to_string(),
        None => config
            .priority_override(&handle)
            .map(|priority| priority.as_str().to_string())
            .unwrap_or_else(|| "none".to_string()),
    };
    let stored = match set_priority_override(std::path::Path::new(config_path), &handle, priority) {
        Ok(stored) => stored,
        Err(e) => {
            audit_detail(format!(
                "priority update failed for {}: {}",
                sanitize_for_log(&handle),
                sanitize_for_log(&e.to_string())
            ));
            return Response::internal_error(true);
        }
    };
    // The override wins, so the read-back confirmation inside
    // `set_priority_override` is the effective confirmation:
    // the handle now dispatches as the stored priority.
    audit_log_success(format!(
        "freshcrab-api: priority {}: {old} -> {} from {remote_str} via {}{}",
        sanitize_for_log(&handle),
        stored.as_str(),
        auth.label(),
        if unknown {
            " (unknown handle: no current item matches)"
        } else {
            ""
        }
    ));
    let body = PriorityResponse {
        handle,
        priority: stored.as_str().to_string(),
        effective: stored.as_str().to_string(),
        next_cycle_within_secs: config.planner.poll_interval_seconds,
        warning: unknown.then(|| "no current item matches this handle".to_string()),
    };
    Response::json(&body)
}

/// One required body field: a non-empty string.
/// Whitespace-only is empty: a decision with no text in it
/// records nothing.
fn required_body_field(value: String) -> Option<String> {
    (!value.trim().is_empty()).then_some(value)
}

/// One optional body field that, when presented, must be a
/// non-empty string: presented-but-empty is malformed, never
/// the absent field.
fn optional_required_body_field(value: Option<String>) -> Option<Option<String>> {
    match value {
        None => Some(None),
        Some(value) => required_body_field(value).map(Some),
    }
}

/// The opaque per-question revision binding an
/// interactive-review decision to the displayed question:
/// the random token minted with the handoff record (see
/// `HandoffRecord::decision_revision`), never a digest of
/// the fingerprint, evidence or any other field — the
/// served record withholds or scrubs those, and a
/// deterministic digest would let readers confirm guesses
/// about the withheld content. A replacement handoff is a
/// new record with a new revision, so a stale submission
/// refuses instead of answering a question nobody read.
/// `None` when the record carries no revision (written
/// before the field existed): no decision actions bind
/// until it re-escalates.
fn decision_revision_of(entry: &QueueEntry) -> Option<String> {
    let revision = &entry.handoff.as_ref()?.decision_revision;
    (!revision.trim().is_empty()).then(|| revision.clone())
}

/// Whether a presented revision binds this entry's
/// displayed question: digest comparison, so a wrong
/// revision leaks no prefix timing.
fn decision_binding_matches(presented: &str, entry: &QueueEntry) -> bool {
    decision_revision_of(entry).is_some_and(|expected| {
        crate::digest::constant_time_eq(presented.as_bytes(), expected.as_bytes())
    })
}

/// The opaque per-question revision binding an
/// interactive-review decision to one escalated review
/// record's displayed question: the random token `escalate`
/// minted (see `ReviewRecord::escalation_revision`), never
/// a digest of the reason, question or fingerprint. `None`
/// when the record is not escalated or carries no revision
/// — no decision actions bind. A stale page whose record
/// re-escalated (a fresh revision) or moved out of
/// escalated resolves to no binding and refuses as a stale
/// question instead of terminalizing the new state.
pub fn review_decision_revision(record: &ReviewRecord) -> Option<String> {
    if record.status != "escalated" {
        return None;
    }
    record
        .escalation_revision
        .clone()
        .filter(|revision| !revision.trim().is_empty())
}

/// Whether a presented revision binds this record's
/// displayed question: digest comparison, so a wrong
/// revision leaks no prefix timing.
fn review_decision_binding_matches(presented: &str, record: &ReviewRecord) -> bool {
    review_decision_revision(record).is_some_and(|expected| {
        crate::digest::constant_time_eq(presented.as_bytes(), expected.as_bytes())
    })
}

/// The one binding a decide body carries: exactly one, by
/// construction from parsing through resolution. The revision form
/// resolves to the raw fingerprint under the queue lock; the
/// resolved value travels beside the binding, never replaces
/// it, so the response can echo the binding the caller
/// presented and never the raw fingerprint a revision resolved to.
enum DecideBinding {
    /// The CLI form: the raw handoff fingerprint.
    Fingerprint(String),
    /// The interactive-review form: the opaque per-question
    /// revision of the viewed question.
    DecisionRevision(String),
}

/// The parsed decide body (see `parse_decide_body`).
struct DecideBody {
    package: String,
    /// The entry instance the decision binds to. Required with
    /// the revision binding (the form names the viewed entry);
    /// optional with the raw fingerprint (the CLI form).
    instance: Option<String>,
    binding: DecideBinding,
    decision: String,
    decided_by: String,
    review_event_id: Option<String>,
    snapshot_hash: Option<String>,
}

/// Parse the decide body: `{"package", "decision",
/// "decided_by"}` plus exactly one binding — `"fingerprint"`
/// (the CLI form) or `"decision_revision"` (the
/// interactive-review form) — and the optional
/// approval-evidence pair `{"review_event_id",
/// "snapshot_hash"}`. Required fields must be present
/// non-empty strings; both bindings or neither is malformed;
/// the optional pair travels together (one without the other
/// is malformed, like the CLI's refusal), and a
/// present-but-null or mistyped optional field is malformed
/// too. Unknown fields — a presented `fingerprint_hash`
/// whatever its value included: it is not a binding this
/// endpoint honors, so dropping it would record the decision
/// under a different binding than the one presented — and
/// duplicate fields refuse in the strict struct parse.
/// Anything else — malformed JSON, a missing or mistyped
/// required field — is a 400, never a guess.
fn parse_decide_body(body: &[u8]) -> Option<DecideBody> {
    let request: DecideRequest = parse_mutation_body(body)?;
    let DecideRequest {
        package,
        instance,
        fingerprint,
        decision_revision,
        decision,
        decided_by,
        review_event_id,
        snapshot_hash,
    } = request;
    let package = required_body_field(package)?;
    let fingerprint = optional_required_body_field(fingerprint)?;
    let decision_revision = optional_required_body_field(decision_revision)?;
    let binding = match (fingerprint, decision_revision) {
        (Some(fingerprint), None) => DecideBinding::Fingerprint(fingerprint),
        (None, Some(revision)) => DecideBinding::DecisionRevision(revision),
        _ => return None,
    };
    // The instance may be the empty string (the default
    // instance), so it parses as an optional string, not a
    // required non-empty field. A revision-bound decide must name
    // it: the revision alone does not say which instance's entry
    // was viewed.
    if matches!(binding, DecideBinding::DecisionRevision(_)) && instance.is_none() {
        return None;
    }
    let decision = required_body_field(decision)?;
    let decided_by = required_body_field(decided_by)?;
    if review_event_id.is_some() != snapshot_hash.is_some() {
        return None;
    }
    Some(DecideBody {
        package,
        instance,
        binding,
        decision,
        decided_by,
        review_event_id,
        snapshot_hash,
    })
}

/// The decisions interface: `POST /api/decide
/// {package, instance?, fingerprint | decision_revision,
/// decision, decided_by, review_event_id?, snapshot_hash?}`
/// records a human decision through the exact CLI `decide`
/// sequence — the same `HandoffDecision`, the same graduation
/// branch (`record_graduation_decision_for`, raw-fingerprint
/// binding only) and handoff branch
/// (`record_handoff_decision_outcome_for`), the same save after
/// a successful act — no new decision kinds, no second path.
/// The act runs on the daemon queue when no cycle holds it, else
/// through the coordinated disk path with the binding
/// re-validated on every attempt, so a decide lands during a
/// cycle instead of refusing for its whole length; the daemon's
/// next save merges it and the touched entry is overlaid onto
/// the published snapshot, so the next GET reads the decision
/// back. Auth runs before the body is parsed: loopback
/// without a presented header, or the configured bearer token,
/// else 403 + log. After auth, a POST whose `Content-Type` is
/// not `application/json` is refused with 415, before the body
/// is parsed. The response names the outcome the CLI reports —
/// `unparked`, `testing-review-approved`, `forward-approved`,
/// `recorded`, `graduated`, `graduation-recorded` (in dry-run on
/// the shadow store: `recorded-shadow` / `graduated-shadow` /
/// `graduation-recorded-shadow`, recorded in the preview fork
/// only; a namespace mismatch — config flipped without restart —
/// is 409 and records nothing) — plus whether it was recorded
/// and the next-cycle bound. A direct fingerprint
/// decide for a package with nothing to decide on is 404; a
/// revision-bound decide whose viewed entry no longer resolves
/// is 409 `stale decision` (the question changed since it was
/// viewed, not a missing package). A decision the recorders
/// refuse (Hotfix, fingerprint mismatch, already graduated, not
/// eligible) is 400 with the reason on stderr, never in the
/// response. Each decision is logged to stderr (package,
/// decision, outcome, remote address). A store failure is a 500
/// with the detail on stderr, never in the response.
#[allow(clippy::too_many_arguments)]
fn handle_decide(
    request: &HttpRequest,
    queue: &Mutex<Queue>,
    queue_path: &str,
    published: &ArcSwap<PublishedState>,
    config: &Config,
    dry_run_override: Option<bool>,
    remote: Option<SocketAddr>,
    mutation_token: Option<&str>,
) -> Response {
    let remote_str = remote
        .map(|addr| addr.to_string())
        .unwrap_or_else(|| "unknown".to_string());
    let Some(auth) = mutation_authorized(
        attested_peer(request, remote),
        request.authorization.as_deref(),
        mutation_token,
    ) else {
        audit_log(format!(
            "freshcrab-api: refused decide mutation from {remote_str} (mutation not authorized)"
        ));
        return mutation_refusal(request.authorization.as_deref(), mutation_token);
    };
    if !is_json_content_type(request.content_type.as_deref()) {
        audit_log(format!(
            "freshcrab-api: refused decide mutation from {remote_str} (content type is not application/json)"
        ));
        return Response::unsupported_media_type(true);
    }
    let Some(DecideBody {
        package,
        instance,
        binding,
        decision,
        decided_by,
        review_event_id,
        snapshot_hash,
    }) = parse_decide_body(&request.body)
    else {
        return Response::bad_request(true);
    };
    // The effective dry-run is the daemon loop's formula
    // (override-or-config); the store namespace is authority:
    // dry-run records into the shadow fork, never live.
    let dry_run = DryRun::new(effective_dry_run(dry_run_override, config.dry_run));
    let revision_bound = matches!(binding, DecideBinding::DecisionRevision(_));
    // The published snapshot is the viewed state the revision
    // was minted for. When it already shows a replaced question
    // (the cycle re-escalated in memory and published), the
    // viewed revision refuses here instead of validating
    // against the older disk row and landing a decision the
    // merge would have to suppress. A snapshot without the
    // entry says nothing; the act's own validation decides.
    if let DecideBinding::DecisionRevision(revision) = &binding
        && let Some(snapshot) = published.load().snapshot.clone()
        && let Some(instance) = instance.as_deref()
    {
        // Exact-instance rows first, then the work-item match:
        // a restamped row is still this entry, and the viewed
        // revision refuses when no candidate binds it.
        let candidates = snapshot_entry_candidates(&snapshot, &package, instance);
        if !candidates.is_empty()
            && !candidates.iter().any(|entry| {
                entry.status == "escalated"
                    && entry.kind != UpdateKind::Hotfix
                    && decision_binding_matches(revision, entry)
            })
        {
            return Response::stale_decision(true);
        }
    }
    let target_desc = format!("decide for {}", sanitize_for_log(&package));
    let act_package = package.clone();
    let act_instance = instance.clone();
    let act_decision = decision.clone();
    let act_decided_by = decided_by.clone();
    let act_review_event_id = review_event_id.clone();
    let act_snapshot_hash = snapshot_hash.clone();
    let testing_graduate_after = config.testing_graduate_after;
    let result = coordinated_mutation(
        queue,
        queue_path,
        published,
        config,
        &dry_run,
        &target_desc,
        |locked| {
            // A revision-bound decide resolves against the current
            // handoff on the queue this attempt holds: the revision
            // must bind the exact escalation the reviewer saw, so a
            // stale page (the entry gone, no longer escalated, or
            // re-escalated with a new unknown) is a 409 stale
            // decision, never a decision recorded against a
            // question nobody read. The raw fingerprint stays
            // daemon-side from here on.
            let (fingerprint, decision_revision) = match &binding {
                DecideBinding::Fingerprint(fingerprint) => (fingerprint.clone(), None),
                DecideBinding::DecisionRevision(revision) => {
                    let instance = act_instance.as_deref().unwrap_or_default();
                    let resolved = locked.entries().iter().find_map(|entry| {
                        (entry.package == act_package
                            && entry.instance == instance
                            && entry.status == "escalated"
                            && entry.kind != UpdateKind::Hotfix
                            && decision_binding_matches(revision, entry))
                        .then_some(entry.handoff.as_ref())
                        .flatten()
                        .map(|handoff| handoff.fingerprint.clone())
                    });
                    match resolved {
                        Some(fingerprint) => (fingerprint, Some(revision.clone())),
                        None => return Err(Response::stale_decision(true)),
                    }
                }
            };
            let record = HandoffDecision::new(
                &fingerprint,
                &act_decision,
                &act_decided_by,
                act_review_event_id.clone(),
                act_snapshot_hash.clone(),
            );
            // Nothing to decide on: no entry for the named
            // (package, instance) and no held forward answering the
            // fingerprint — 404, like the item lookup, instead of
            // the recorder's no-entry 400. A Hotfix entry still
            // counts as present here so it reaches the recorder's
            // 400, not 404.
            let batch_decide = fingerprint == format!("batch:{act_package}")
                && locked.batch(&act_package).is_some();
            let decidable = batch_decide
                || locked.entries().iter().any(|entry| {
                    entry.package == act_package
                        && act_instance
                            .as_deref()
                            .is_none_or(|instance| entry.instance == instance)
                })
                || locked.reviews().iter().any(|record| {
                    record.matches_instance_selector(act_instance.as_deref())
                        && record.answers_forward_decision(&act_package, &fingerprint)
                });
            if !decidable {
                return Err(Response::not_found(true));
            }
            // The CLI decide sequence, verbatim: a graduation
            // fingerprint takes the graduation branch, anything
            // else the handoff branch — including the forward
            // fallback inside the recorder, whose outcome names
            // the target.
            let outcome = if decision_revision.is_none() && batch_decide {
                // A batched coordinated release: hold, retry,
                // file-partial, approve-testing or waive-nits on the batch
                // record, the CLI batch decide verbatim.
                match locked.record_batch_decision(
                    &act_package,
                    &act_decision,
                    &record.decided_by,
                    &dry_run,
                ) {
                    Ok(()) => {
                        if dry_run.enabled() {
                            "batch-recorded-shadow"
                        } else {
                            "batch-recorded"
                        }
                    }
                    Err(e) => {
                        audit_detail(format!(
                            "decide failed for {}: {}",
                            sanitize_for_log(&act_package),
                            sanitize_for_log(&e.to_string())
                        ));
                        return Err(Response::bad_request(true));
                    }
                }
            } else if decision_revision.is_none()
                && fingerprint == testing_graduation_fingerprint_for(&act_package)
            {
                match locked.record_graduation_decision_for(
                    &act_package,
                    act_instance.as_deref(),
                    record,
                    testing_graduate_after,
                    &dry_run,
                ) {
                    Ok(graduated) => {
                        if dry_run.enabled() {
                            if act_decision.trim().eq_ignore_ascii_case("approve") {
                                "graduated-shadow"
                            } else {
                                "graduation-recorded-shadow"
                            }
                        } else if graduated {
                            "graduated"
                        } else {
                            "graduation-recorded"
                        }
                    }
                    Err(e) => {
                        audit_detail(format!(
                            "decide failed for {}: {}",
                            sanitize_for_log(&act_package),
                            sanitize_for_log(&e.to_string())
                        ));
                        return Err(Response::bad_request(true));
                    }
                }
            } else {
                match locked.record_handoff_decision_outcome_for(
                    &act_package,
                    act_instance.as_deref(),
                    record,
                    &dry_run,
                ) {
                    Ok(outcome) => {
                        if dry_run.enabled() {
                            "recorded-shadow"
                        } else {
                            outcome.label()
                        }
                    }
                    Err(e) => {
                        audit_detail(format!(
                            "decide failed for {}: {}",
                            sanitize_for_log(&act_package),
                            sanitize_for_log(&e.to_string())
                        ));
                        return Err(Response::bad_request(true));
                    }
                }
            };
            Ok(((outcome.to_string(), fingerprint, decision_revision), true))
        },
    );
    let ((outcome, fingerprint, decision_revision), disk) = match result {
        Ok(done) => done,
        Err(response) => return response,
    };
    // The save landed (live, or the shadow fork in dry-run):
    // overlay the touched rows onto the published snapshot so
    // the next GET reads the decision back instead of the
    // pre-decision publication.
    if let Some((before, after)) = &disk {
        overlay_published_entry(published, before, after, &package, instance.as_deref());
        // A forward-approved decide lands on a review
        // record, not an entry: overlay that record too.
        for record in after.reviews.iter().filter(|record| {
            record.matches_instance_selector(instance.as_deref())
                && record.answers_forward_decision(&package, &fingerprint)
        }) {
            overlay_published_record(
                published,
                before,
                after,
                &record.instance.clone(),
                &record.reference.clone(),
            );
        }
    }
    let recorded = true;
    audit_log_success(format!(
        "freshcrab-api: decide {}: {} ({outcome}) from {remote_str} via {}",
        sanitize_for_log(&package),
        sanitize_for_log(&decision),
        auth.label()
    ));
    // Echo the binding the caller presented, never the raw
    // fingerprint a revision-bound decide resolved to.
    let (fingerprint, decision_revision) = if revision_bound {
        (None, decision_revision)
    } else {
        (Some(fingerprint), None)
    };
    Response::json(&DecideResponse {
        package,
        fingerprint,
        decision_revision,
        decision,
        decided_by,
        outcome,
        recorded,
        dry_run: dry_run.enabled(),
        next_cycle_within_secs: config.planner.poll_interval_seconds,
    })
}

/// Parse the review-decide body: `{"instance", "reference",
/// "decision", "decision_revision"?}` with the first three
/// present non-empty strings. The revision is the
/// interactive-review binding; absent keeps the CLI-shaped
/// direct decide, presented-but-empty or null is malformed.
/// Unknown fields — a presented `fingerprint_hash` whatever
/// its value included: it is not a binding this endpoint
/// honors, so dropping it would record a terminal decision
/// without the binding the caller presented — and duplicate
/// fields refuse in the strict struct parse. Anything else —
/// malformed JSON, missing or mistyped fields — is a 400,
/// never a guess.
fn parse_review_decide_body(body: &[u8]) -> Option<(String, String, String, Option<String>)> {
    let request: ReviewDecideRequest = parse_mutation_body(body)?;
    let ReviewDecideRequest {
        instance,
        reference,
        decision,
        decision_revision,
    } = request;
    let revision = optional_required_body_field(decision_revision)?;
    Some((
        required_body_field(instance)?,
        required_body_field(reference)?,
        required_body_field(decision)?,
        revision,
    ))
}

/// The decisions interface for review records: `POST
/// /api/review-decide {instance, reference, decision,
/// decision_revision?}` records a human decision through the
/// exact `--review-decide` sequence — the same
/// `ReviewQueue::record_human_decision` the CLI uses, the same
/// save after a successful record, and the published snapshot
/// refreshed after the save, so the next GET reads the decision
/// back. During a cycle the act lands through the coordinated
/// disk path with the binding re-validated per attempt, like
/// `handle_decide`. The decision must be one of `approved` /
/// `declined` / `dismissed` (the recorder's vocabulary);
/// anything else is a 400, and a record that does not exist is
/// a 404, like the CLI's "no review record" exit. Auth,
/// content type, and the audit line follow the decide endpoint.
/// `record_human_decision` mutates the store it is given, so
/// dry-run calls it only on the shadow fork; a namespace
/// mismatch (config flipped without restart) is 409 and
/// records nothing.
#[allow(clippy::too_many_arguments)]
fn handle_review_decide(
    request: &HttpRequest,
    queue: &Mutex<Queue>,
    queue_path: &str,
    published: &ArcSwap<PublishedState>,
    config: &Config,
    dry_run_override: Option<bool>,
    remote: Option<SocketAddr>,
    mutation_token: Option<&str>,
) -> Response {
    let remote_str = remote
        .map(|addr| addr.to_string())
        .unwrap_or_else(|| "unknown".to_string());
    let Some(auth) = mutation_authorized(
        attested_peer(request, remote),
        request.authorization.as_deref(),
        mutation_token,
    ) else {
        audit_log(format!(
            "freshcrab-api: refused review-decide mutation from {remote_str} (mutation not authorized)"
        ));
        return mutation_refusal(request.authorization.as_deref(), mutation_token);
    };
    if !is_json_content_type(request.content_type.as_deref()) {
        audit_log(format!(
            "freshcrab-api: refused review-decide mutation from {remote_str} (content type is not application/json)"
        ));
        return Response::unsupported_media_type(true);
    }
    let Some((instance, reference, decision, binding_revision)) =
        parse_review_decide_body(&request.body)
    else {
        return Response::bad_request(true);
    };
    let dry_run = DryRun::new(effective_dry_run(dry_run_override, config.dry_run));
    // The record half of the decide snapshot check: a viewed
    // revision the published snapshot already replaced refuses
    // here instead of validating against the older disk row.
    if let Some(revision) = &binding_revision
        && let Some(snapshot) = published.load().snapshot.clone()
        && let Some(record) = snapshot
            .reviews
            .iter()
            .find(|record| record.instance == instance && record.reference == reference)
        && !review_decision_binding_matches(revision, record)
    {
        return Response::stale_decision(true);
    }
    let target_desc = format!(
        "review-decide for {} on {}",
        sanitize_for_log(&reference),
        sanitize_for_log(&instance)
    );
    let act_instance = instance.clone();
    let act_reference = reference.clone();
    let act_decision = decision.clone();
    let result = coordinated_mutation(
        queue,
        queue_path,
        published,
        config,
        &dry_run,
        &target_desc,
        |locked| {
            // A revision-bound review decide resolves against the
            // current record on the queue this attempt holds, like
            // the updater form: the revision must bind the exact
            // escalation the reviewer saw, so a stale page (record
            // gone, no longer escalated, or re-escalated with a
            // changed reason) is a 409 stale decision, never a
            // terminal decision on a new question.
            if let Some(revision) = &binding_revision {
                let binds = locked
                    .find_review(&act_instance, &act_reference)
                    .is_some_and(|record| review_decision_binding_matches(revision, record));
                if !binds {
                    return Err(Response::stale_decision(true));
                }
            }
            // Dry-run records on the shadow fork like the CLI;
            // the namespace gate in `coordinated_mutation`
            // already refused a mismatched store.
            let mut records = ReviewQueue::new(locked);
            match records.record_human_decision(&act_instance, &act_reference, &act_decision) {
                Ok(true) => {
                    records.write_back();
                    Ok((true, true))
                }
                Ok(false) => Err(Response::not_found(true)),
                Err(e) => {
                    audit_detail(format!(
                        "review-decide failed for {} on {}: {}",
                        sanitize_for_log(&act_reference),
                        sanitize_for_log(&act_instance),
                        sanitize_for_log(&e.to_string())
                    ));
                    Err(Response::bad_request(true))
                }
            }
        },
    );
    let (recorded, disk) = match result {
        Ok(done) => done,
        Err(response) => return response,
    };
    if recorded && let Some((before, after)) = &disk {
        overlay_published_record(published, before, after, &instance, &reference);
    }
    audit_log_success(format!(
        "freshcrab-api: review-decide {} on {}: {} ({}) from {remote_str} via {}",
        sanitize_for_log(&reference),
        sanitize_for_log(&instance),
        sanitize_for_log(&decision),
        if dry_run.enabled() {
            "recorded-shadow"
        } else {
            "recorded"
        },
        auth.label()
    ));
    Response::json(&ReviewDecideResponse {
        instance,
        reference,
        decision,
        outcome: if dry_run.enabled() {
            "recorded-shadow".to_string()
        } else {
            "recorded".to_string()
        },
        recorded,
        dry_run: dry_run.enabled(),
        next_cycle_within_secs: config.planner.poll_interval_seconds,
    })
}

/// One item on the item page: an updater entry or a review
/// record, borrowed from the snapshot.
pub enum Item<'a> {
    Updater(&'a QueueEntry),
    Reviewer(&'a ReviewRecord),
}

/// Why an item lookup failed: a malformed query, or a query that
/// names more than one item.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ItemLookupError {
    /// A missing or unknown `kind`, or a missing package/ref.
    BadRequest,
    /// More than one item matches: the query does not identify
    /// one item. A query without `instance` matches any instance,
    /// so a package or reference present in several instances is
    /// ambiguous until the instance is named.
    Ambiguous,
}

pub fn updater_by_identity<'a>(
    snapshot: &'a QueueSnapshot,
    package: &str,
    instance: Option<&str>,
) -> Result<Option<Item<'a>>, ItemLookupError> {
    let mut matches = snapshot.entries.iter().filter(|entry| {
        entry.package == package && instance.is_none_or(|pin| entry.instance == pin)
    });
    let first = matches.next();
    if matches.next().is_some() {
        return Err(ItemLookupError::Ambiguous);
    }
    Ok(first.map(Item::Updater))
}

/// Find the item an `/item` or `/api/item` query names:
/// `kind=updater&package=<package>&instance=<instance>` or
/// `kind=review&ref=<reference>&instance=<instance>`. `Ok(None)`
/// is a well-formed query naming nothing (404);
/// `Err(ItemLookupError::BadRequest)` is a missing or unknown
/// `kind`, or a missing package/ref (400);
/// `Err(ItemLookupError::Ambiguous)` is a query matching more
/// than one item (400); a duplicated query key is a malformed
/// query (400), never first-wins. The instance rule is one
/// rule for both kinds: an absent instance matches any
/// instance, a present one — empty included — pins exactly
/// that instance, so an explicit empty instance names the
/// unstamped row.
pub fn item_from_query<'a>(
    snapshot: &'a QueueSnapshot,
    query: &[(String, String)],
) -> Result<Option<Item<'a>>, ItemLookupError> {
    if has_duplicate_query_keys(query) {
        return Err(ItemLookupError::BadRequest);
    }
    let get = |key: &str| {
        query
            .iter()
            .find(|(name, _)| name == key)
            .map(|(_, value)| value.as_str())
    };
    let kind = get("kind").ok_or(ItemLookupError::BadRequest)?;
    let instance = get("instance");
    match kind {
        "updater" => {
            let package = get("package").ok_or(ItemLookupError::BadRequest)?;
            updater_by_identity(snapshot, package, instance)
        }
        "review" => {
            let reference = get("ref").ok_or(ItemLookupError::BadRequest)?;
            let identity = identity_reference(reference);
            let matches: Vec<&ReviewRecord> = snapshot
                .reviews
                .iter()
                .filter(|record| {
                    // A folding-forge reference spelled in
                    // another case names the stored record;
                    // OBS references stay exact.
                    identity_reference(&record.reference) == identity
                        && instance.is_none_or(|pin| record.instance == pin)
                })
                .collect();
            match matches.as_slice() {
                [] => Ok(None),
                [record] => Ok(Some(Item::Reviewer(record))),
                _ => Err(ItemLookupError::Ambiguous),
            }
        }
        _ => Err(ItemLookupError::BadRequest),
    }
}

/// The queue values the dashboard filter offers: the
/// select lists exactly these, so anything else in the query
/// string is ignored (treated as "any") rather than rendering
/// the select with nothing selected.
pub const DASHBOARD_TABS: &[(&str, &str)] = &[
    ("queue", "Queue"),
    ("budget", "Budget"),
    ("cycle", "Cycle"),
    ("held", "Held filings"),
    ("escalated", "Escalated"),
    ("in-progress", "In progress"),
    ("parked", "Parked"),
    ("orphaned", "Orphaned"),
    ("releaser", "Releaser"),
];
pub const QUEUE_FILTER_VALUES: &[&str] = &["updater", "reviewer", "submitter", "hotfix", "cleanup"];
/// The kind values the dashboard filter offers.
pub const KIND_FILTER_VALUES: &[&str] = &["routine", "security", "hotfix"];
/// The activity values the per-day table links use: the
/// select lists exactly these, so anything else in the query
/// string is ignored (treated as "any") rather than rendering
/// the select with nothing selected.
pub const ACTIVITY_VALUES: &[&str] = &[
    "reviewed",
    "req-changes",
    "human",
    "forwards",
    "declined-to-us",
];

/// The dashboard list filters, parsed from the query
/// string: the queue, the state, the forge/instance, the kind,
/// the text search, the needs-a-human preset, and the page.
/// Every filter is optional; an empty value means "any".
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ListQuery {
    pub tab: Option<&'static str>,
    pub queue: Option<String>,
    pub state: Option<String>,
    pub instance: Option<String>,
    pub kind: Option<String>,
    pub text: Option<String>,
    pub needs_human: bool,
    pub in_progress: bool,
    pub page: usize,
    /// The day filter (`day=YYYY-MM-DD`): only items active on
    /// that UTC day. Parsed once, as the day-start epoch.
    pub day: Option<u64>,
    /// The activity filter (`activity=reviewed|req-changes|human|
    /// forwards|declined-to-us`): only review records
    /// carrying that activity (on `day` when one is set, any day
    /// otherwise). An updater entry carries no review activity,
    /// so an activity filter excludes entries.
    pub activity: Option<String>,
}

impl ListQuery {
    pub fn from_dashboard(query: &[(String, String)]) -> Self {
        Self {
            tab: query
                .iter()
                .find(|(key, _)| key == "tab")
                .and_then(|(_, value)| {
                    DASHBOARD_TABS
                        .iter()
                        .find(|(id, _)| id == value)
                        .map(|&(id, _)| id)
                }),
            in_progress: query
                .iter()
                .any(|(key, value)| key == "progress" && value == "1"),
            ..Self::from_query(query)
        }
    }

    pub fn from_query(query: &[(String, String)]) -> Self {
        let mut list = Self {
            page: 1,
            ..Self::default()
        };
        for (key, value) in query {
            match key.as_str() {
                "queue" if !value.is_empty() && QUEUE_FILTER_VALUES.contains(&value.as_str()) => {
                    list.queue = Some(value.clone())
                }
                "state" if !value.is_empty() => list.state = Some(value.clone()),
                "instance" if !value.is_empty() => list.instance = Some(value.clone()),
                "kind" if !value.is_empty() && KIND_FILTER_VALUES.contains(&value.as_str()) => {
                    list.kind = Some(value.clone())
                }
                "q" if !value.is_empty() => list.text = Some(value.clone()),
                "human" if value == "1" || value.eq_ignore_ascii_case("true") => {
                    list.needs_human = true;
                }
                "day" if !value.is_empty() => {
                    if let Some(day) = parse_day(value) {
                        list.day = Some(day);
                    }
                }
                "activity" if !value.is_empty() && ACTIVITY_VALUES.contains(&value.as_str()) => {
                    list.activity = Some(value.clone())
                }
                "page" => {
                    if let Ok(page) = value.parse::<usize>()
                        && page >= 1
                    {
                        list.page = page;
                    }
                }
                _ => {}
            }
        }
        list
    }

    /// The query string for a link to this filter set at `page`,
    /// with the values encoded, so the page navigation keeps the
    /// active filters.
    pub fn to_query_string(&self, page: usize) -> String {
        let mut parts: Vec<String> = Vec::new();
        if let Some(queue) = &self.queue {
            parts.push(format!("queue={}", encode_query_value(queue)));
        }
        if let Some(state) = &self.state {
            parts.push(format!("state={}", encode_query_value(state)));
        }
        if let Some(instance) = &self.instance {
            parts.push(format!("instance={}", encode_query_value(instance)));
        }
        if let Some(kind) = &self.kind {
            parts.push(format!("kind={}", encode_query_value(kind)));
        }
        if let Some(text) = &self.text {
            parts.push(format!("q={}", encode_query_value(text)));
        }
        if self.needs_human {
            parts.push("human=1".to_string());
        }
        if self.in_progress {
            parts.push("progress=1".to_string());
        }
        if let Some(day) = self.day {
            parts.push(format!("day={}", day_key(day)));
        }
        if let Some(activity) = &self.activity {
            parts.push(format!("activity={}", encode_query_value(activity)));
        }
        parts.push(format!("page={page}"));
        format!("?{}", parts.join("&"))
    }
}

/// One row of the dashboard list: an updater entry or a
/// review record, normalized to the same columns. It feeds the
/// HTML table directly and the `/api/queue` JSON through its
/// DTO conversion, so the two views cannot disagree; the row
/// itself does not serialize. The rendered age is not a field: it is
/// a render-time derivation from `updated_at`, formatted by the
/// HTML loop for visible rows only — building it per row would
/// allocate for rows filtering and pagination then drop, and for
/// JSON, which never carries it.
#[derive(Debug, Clone)]
pub struct QueueRow {
    /// The handle: a package name for an updater entry, a review
    /// ref for a review record.
    pub handle: String,
    pub entry_index: Option<usize>,
    /// The title: the package for an entry, the record title.
    pub title: String,
    /// The author, for the text search (empty for entries, which
    /// carry no author).
    pub author: String,
    /// The forge/instance the item belongs to.
    pub instance: String,
    /// The queue the item belongs to: updater / reviewer /
    /// submitter / hotfix / cleanup.
    pub queue: &'static str,
    /// True when the row is a review record (false for an updater
    /// entry): the submitter queue holds both, so the item-page
    /// link kind cannot be read off the queue alone.
    pub is_record: bool,
    /// The store state string.
    pub state: String,
    /// The batch-board phase for an updater entry (queued,
    /// updating, gating, reviewing, fixing, ready-to-file,
    /// filed, landed, forwarded, blocked, waiting-user); empty
    /// for a review record, which the board does not cover, and
    /// for skipped work, which is off the board.
    pub phase: String,
    /// True when an in-progress entry's lock is stale (no
    /// progress, or the updater went silent outside the build
    /// step); false for records and for entries that are not
    /// in progress.
    pub stale: bool,
    /// The open human question for an escalated entry, if any.
    pub ask: Option<String>,
    /// The update kind: routine / security / hotfix for entries;
    /// hotfix for a hotfix record, empty for other records
    /// (records carry no update kind).
    pub kind: String,
    /// The effective priority class.
    pub priority: Priority,
    /// True when a config priority override names this handle.
    pub priority_overridden: bool,
    /// The last-update epoch seconds, as stored.
    pub updated_at: String,
    /// True when the record's cooldown expired (the operator must
    /// act); false for entries, which carry no cooldown.
    pub cooldown_expired: bool,
    /// The lock holder, while the item is in progress.
    pub lock_holder: Option<String>,
    /// The lock's step, while the item is in progress.
    pub lock_step: Option<String>,
    /// Seconds of cooldown remaining, while a cooldown is active.
    pub cooldown_remaining_secs: Option<u64>,
    /// Seconds of grace remaining, while a grace is running.
    pub grace_remaining_secs: Option<u64>,
    pub obs_build: Option<Box<builds::Summary>>,
}

/// The queue an updater entry belongs to. Precedence is
/// hotfix first (a hotfix entry is hotfix even while its filing
/// is pending), then submitter (a pending filing), then cleanup
/// (a package the hygiene sweep is watching), then updater.
pub fn queue_of_entry(entry: &QueueEntry, hygiene_watched: &HashSet<String>) -> &'static str {
    if entry.kind == UpdateKind::Hotfix {
        return "hotfix";
    }
    if entry.pending_filing.is_some() {
        return "submitter";
    }
    if hygiene_watched.contains(&entry.package) {
        return "cleanup";
    }
    "updater"
}

/// The queue a review record belongs to. Precedence is
/// hotfix first, then submitter (a forward verdict of DUE — the
/// submitter has something to file), then reviewer. A pending
/// action intent does NOT put a record in the submitter queue:
/// the only production writer of that field is the reviewer
/// follow-up path, so an intent-bearing record is still the
/// reviewer's, not the submitter's.
pub fn queue_of_record(record: &ReviewRecord) -> &'static str {
    if record.hotfix {
        return "hotfix";
    }
    if record
        .forward_verdict
        .as_deref()
        .and_then(ForwardVerdict::parse)
        .is_some_and(|v| v.is_due())
    {
        return "submitter";
    }
    "reviewer"
}

/// The update kind as a word, for the row and the kind filter.
pub fn update_kind_str(kind: UpdateKind) -> &'static str {
    match kind {
        UpdateKind::Routine => "routine",
        UpdateKind::Security => "security",
        UpdateKind::Hotfix => "hotfix",
    }
}

/// The epoch seconds a stored timestamp names, or 0 when it does
/// not parse (a store written by hand): the list sort key — a
/// corrupt value sorts oldest-first, so it surfaces instead of
/// hiding. The day filters do not use this; they exclude a
/// corrupt timestamp (see `updated_day`).
fn updated_at_secs(updated_at: &str) -> u64 {
    updated_at.parse::<u64>().unwrap_or(0)
}

/// The start of the UTC day a stored timestamp falls on, or None
/// when it does not parse (a store written by hand): an
/// unparsable timestamp matches no day filter, not even the
/// epoch day.
fn updated_day(updated_at: &str) -> Option<u64> {
    ts_secs(Some(updated_at)).map(day_start)
}

/// Whether an updater entry passes the list day/activity
/// filters: an entry carries no review activity, so an
/// activity filter excludes it; a day filter keeps it only when
/// its last update falls on that UTC day.
fn list_day_matches_entry(entry: &QueueEntry, query: &ListQuery) -> bool {
    if query.activity.is_some() {
        return false;
    }
    match query.day {
        Some(day) => updated_day(&entry.updated_at) == Some(day),
        None => true,
    }
}

/// Whether a review record passes the list day/activity filters:
/// an activity filter keeps only records carrying that activity
/// (on `day` when one is set, any day otherwise); a day filter
/// alone keeps records last updated on that UTC day.
fn list_day_matches_record(record: &ReviewRecord, query: &ListQuery) -> bool {
    match (&query.day, &query.activity) {
        (Some(day), Some(activity)) => record_has_activity_on_day(record, activity, *day),
        (Some(day), None) => updated_day(&record.updated_at) == Some(*day),
        (None, Some(activity)) => record_has_activity(record, activity),
        (None, None) => true,
    }
}

/// The seconds remaining until an epoch-seconds deadline, or
/// None when the deadline is absent, unparsable, or past.
fn remaining_secs(until: Option<&str>, now: u64) -> Option<u64> {
    let until = until?.parse::<u64>().ok()?;
    until.checked_sub(now)
}

/// One updater entry as a dashboard row. Staleness reads the
/// current time: the snapshot stamp is when the snapshot
/// was taken, which can lag a cycle behind — a lock that went
/// stale after the take still shows fresh against it. The ask
/// reads only while the entry waits on a human: a handoff record
/// on another status is fix-work routing, not an open question.
fn entry_row(
    entry: &QueueEntry,
    snapshot: &QueueSnapshot,
    overrides: &PreparedPriorityOverrides,
    now: u64,
) -> QueueRow {
    let (priority, overridden) =
        overrides.effective_with_override(&entry.package, entry.kind.default_priority());
    QueueRow {
        handle: entry.package.clone(),
        entry_index: None,
        obs_build: None,
        title: entry.package.clone(),
        author: String::new(),
        instance: entry.instance.clone(),
        queue: queue_of_entry(entry, &snapshot.hygiene_watched),
        is_record: false,
        state: entry.status.clone(),
        phase: Queue::board_phase(entry).to_string(),
        stale: Queue::board_stale(entry, now),
        ask: if entry.status == "escalated" {
            entry
                .handoff
                .as_ref()
                .map(|handoff| crate::worker::public_escalation_reason(&handoff.unknown).to_owned())
        } else {
            None
        },
        kind: update_kind_str(entry.kind).to_string(),
        priority,
        priority_overridden: overridden,
        updated_at: entry.updated_at.clone(),
        cooldown_expired: false,
        lock_holder: entry.lock.as_ref().map(|lock| lock.locked_by.clone()),
        lock_step: entry.lock.as_ref().and_then(|lock| lock.step.clone()),
        cooldown_remaining_secs: None,
        grace_remaining_secs: None,
    }
}

/// One review record as a dashboard row. A record's default
/// priority is hotfix when flagged hotfix, routine otherwise —
/// records carry no update kind to derive one from.
pub fn record_row(
    record: &ReviewRecord,
    overrides: &PreparedPriorityOverrides,
    now: u64,
) -> QueueRow {
    let default = if record.hotfix {
        Priority::Hotfix
    } else {
        Priority::Routine
    };
    let (priority, overridden) = overrides.effective_with_override(&record.reference, default);
    QueueRow {
        handle: record.reference.clone(),
        entry_index: None,
        obs_build: None,
        title: record.title.clone(),
        author: record.author.clone(),
        instance: record.instance.clone(),
        queue: queue_of_record(record),
        is_record: true,
        state: record.status.clone(),
        // Records have no board phase: the board tracks updater
        // entries, and a review record is not one.
        phase: String::new(),
        stale: false,
        ask: None,
        kind: if record.hotfix {
            "hotfix".to_string()
        } else {
            String::new()
        },
        priority,
        priority_overridden: overridden,
        updated_at: record.updated_at.clone(),
        cooldown_expired: record.cooldown_expired(now),
        lock_holder: record.lock.as_ref().map(|lock| lock.locked_by.clone()),
        lock_step: record.lock.as_ref().and_then(|lock| lock.step.clone()),
        // The countdown renders only while the cooldown genuinely
        // applies: self-filed and not hotfix, the same predicate
        // `ReviewQueue::cooldown_active` uses. A hotfix or
        // never-filed row still records a cooldown_until, but the
        // cooldown never held it back, so the cell reads like no
        // cooldown instead of counting down.
        cooldown_remaining_secs: if crate::review_queue::ReviewQueue::cooldown_active(record, now) {
            remaining_secs(record.cooldown_until.as_deref(), now)
        } else {
            None
        },
        grace_remaining_secs: remaining_secs(record.grace_until.as_deref(), now),
    }
}

/// The dashboard list: every entry and record as rows,
/// filtered, then sorted by effective priority rank and oldest
/// first (the handle breaks an exact tie, so the order is
/// total). The text search is a case-insensitive substring over
/// the package/reference, the title, and the author. The
/// needs-a-human preset keeps blocked and escalated items and
/// records whose cooldown expired (parked is the escalated
/// records, so it is subsumed by the escalated state).
pub fn filtered_sorted_rows(
    snapshot: &QueueSnapshot,
    config: &Config,
    query: &ListQuery,
) -> Vec<QueueRow> {
    filtered_sorted_rows_at(snapshot, config, query, now_unix())
}

/// The filtered, sorted rows for one captured `now`: the row
/// builders and the caller share the one instant, so the ages a
/// render derives from `updated_at` and the cooldown/grace the
/// rows carry can never straddle a minute boundary mid-page.
pub fn filtered_sorted_rows_at(
    snapshot: &QueueSnapshot,
    config: &Config,
    query: &ListQuery,
    now: u64,
) -> Vec<QueueRow> {
    let mut rows = dashboard_rows(snapshot, config, query, now);
    apply_status_and_sort(&mut rows, query);
    rows
}

pub fn matches_status(row: &QueueRow, query: &ListQuery) -> bool {
    query.state.as_ref().is_none_or(|state| row.state == *state)
        && (!query.in_progress || row.lock_holder.is_some())
        && (!query.needs_human
            || matches!(row.state.as_str(), "blocked" | "escalated")
            || row.cooldown_expired)
}

pub fn dashboard_rows(
    snapshot: &QueueSnapshot,
    config: &Config,
    query: &ListQuery,
    now: u64,
) -> Vec<QueueRow> {
    // Overrides prepared once for every row this render builds.
    let overrides = config.prepare_priority_overrides();
    let mut rows: Vec<QueueRow> = snapshot
        .entries
        .iter()
        .enumerate()
        .filter(|(_, entry)| list_day_matches_entry(entry, query))
        .map(|(index, entry)| QueueRow {
            entry_index: Some(index),
            ..entry_row(entry, snapshot, &overrides, now)
        })
        .chain(
            snapshot
                .reviews
                .iter()
                .filter(|record| list_day_matches_record(record, query))
                .map(|record| record_row(record, &overrides, now)),
        )
        .collect();
    // Lowercase the search needle once, not once per row.
    let needle = query.text.as_ref().map(|text| text.to_lowercase());
    rows.retain(|row| {
        if let Some(queue) = &query.queue
            && row.queue != queue.as_str()
        {
            return false;
        }
        if let Some(instance) = &query.instance
            && row.instance != *instance
        {
            return false;
        }
        if let Some(kind) = &query.kind
            && row.kind != *kind
        {
            return false;
        }
        if let Some(needle) = &needle {
            let haystack = format!("{} {} {}", row.handle, row.title, row.author).to_lowercase();
            if !haystack.contains(needle.as_str()) {
                return false;
            }
        }
        true
    });
    rows
}

pub fn apply_status_and_sort(rows: &mut Vec<QueueRow>, query: &ListQuery) {
    rows.retain(|row| matches_status(row, query));
    // The key parses `updated_at` once per row, never once
    // per comparison.
    rows.sort_by_cached_key(|row| {
        (
            row.priority.rank(),
            updated_at_secs(&row.updated_at),
            row.handle.clone(),
        )
    });
}

/// One page of rows: 100 rows, the cut disclosed by the
/// caller as "N of M shown". A page past the end renders empty
/// rather than clamping — the navigation offers the way back.
pub fn paginate(rows: Vec<QueueRow>, page: usize) -> (Vec<QueueRow>, usize) {
    let page = page.max(1);
    let total = rows.len();
    let start = (page - 1).saturating_mul(PAGE_SIZE).min(total);
    let end = (start + PAGE_SIZE).min(total);
    (rows[start..end].to_vec(), page)
}

/// Escape the five HTML-significant characters, so a store value
/// can never break out of the markup it renders in.
pub fn escape_html(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for ch in value.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}

/// A duration in seconds as the largest whole unit: `45s`,
/// `12m`, `3h`, `2d`.
pub fn duration_text(secs: u64) -> String {
    if secs >= 86_400 {
        format!("{}d", secs / 86_400)
    } else if secs >= 3_600 {
        format!("{}h", secs / 3_600)
    } else if secs >= 60 {
        format!("{}m", secs / 60)
    } else {
        format!("{secs}s")
    }
}

pub fn utc_time(timestamp: &str) -> String {
    if timestamp.parse::<u64>().is_err() {
        return escape_html(timestamp);
    }
    let iso = format_cycle_time(timestamp);
    if let Some((date, clock)) = iso.strip_suffix('Z').and_then(|s| s.split_once('T')) {
        return format!(
            "<time datetime=\"{iso}\"><span>{date}</span> <span>{clock} UTC</span></time>"
        );
    }
    escape_html(timestamp)
}

pub fn grouped_tokens(tokens: u64) -> String {
    let mut digits = tokens.to_string();
    let mut index = digits.len();
    while index > 3 {
        index -= 3;
        digits.insert(index, ',');
    }
    digits
}

pub fn age_text(updated_at: &str, now: u64) -> String {
    let Ok(updated) = updated_at.parse::<u64>() else {
        return "Unknown".to_string();
    };
    let diff = now.saturating_sub(updated);
    if diff >= 30 * DAY_SECS {
        day_key(updated)
    } else if diff < 5 {
        "just now".to_string()
    } else {
        format!("{} ago", duration_text(diff))
    }
}

/// The link to one updater entry's item page.
pub fn item_href_updater(entry: &QueueEntry) -> String {
    format!(
        "/item?kind=updater&package={}&instance={}",
        encode_query_value(&entry.package),
        encode_query_value(&entry.instance),
    )
}

/// The link to one review record's item page.
pub fn item_href_reviewer(record: &ReviewRecord) -> String {
    format!(
        "/item?kind=review&ref={}&instance={}",
        encode_query_value(&record.reference),
        encode_query_value(&record.instance),
    )
}

/// The forge link for one item: the submission URL for a
/// review record; for an updater entry the OBS request page when
/// an SR id is recorded. Entries carry no instance URL, so the
/// entry link assumes the default OBS instance.
pub fn forge_link_entry(entry: &QueueEntry) -> Option<String> {
    let sr_id = entry.sr_id.as_deref()?;
    submission_url(&format!("obs:{sr_id}"), "", "")
}

/// The budget panel's data: the money control from the
/// observer snapshot, the review-action caps and the daily SR
/// cap from the queue snapshot and the config, and the
/// last-cycle dispatch from the snapshot. Built once per
/// request and rendered as HTML and JSON from the same values,
/// so the page and the API can never disagree.
pub struct BudgetPanel {
    pub snapshot: BudgetSnapshot,
    pub caps: [ActionCapRow; 4],
    pub total_used: usize,
    pub total_cap: Option<usize>,
    pub total_reached: bool,
    pub srs_filed_today: usize,
    pub daily_sr_cap: Option<u32>,
    /// Whether the daily SR cap is reached: computed once in
    /// `from_snapshots`, so the HTML panel and the JSON API read
    /// the same bool (page/API invariant, no re-computed inline
    /// comparison).
    pub daily_sr_cap_reached: bool,
    pub last_cycle: Option<LastCycleDispatch>,
    pub degraded: Option<String>,
    pub config_warning: Option<String>,
    pub snapshot_at: u64,
    /// The queue snapshot's stamp: the budget half's `snapshot_at`
    /// is the budget take's `at`, so a pair straddling two cycle
    /// generations keeps both stamps instead of one.
    pub queue_snapshot_at: u64,
}

impl BudgetPanel {
    /// Build the panel from one dashboard take, the config, and
    /// the recorded config-load error, if any: the snapshot's
    /// month / today / reservations / pacing, the caps from
    /// `action_cap_rows` against the config's per-kind and total
    /// day caps, the SR count from the snapshot, the last-cycle
    /// dispatch from the snapshot, and the config warning when the
    /// config did not load (the panel then shows the last good
    /// config's caps). Both stamps are kept:
    /// `snapshot_at` is the budget take's stamp,
    /// `queue_snapshot_at` the queue snapshot's.
    pub fn from_snapshots(
        dashboard: &DashboardSnapshot,
        config: &Config,
        config_error: Option<&str>,
    ) -> Self {
        let summary = action_cap_rows(
            &today_action_usage_at(&dashboard.snapshot.reviews, dashboard.budget.at),
            config,
        );
        Self {
            snapshot: dashboard.budget.snapshot.clone(),
            caps: summary.rows,
            total_used: summary.total_used,
            total_cap: summary.total_cap,
            total_reached: summary.total_reached,
            srs_filed_today: dashboard.snapshot.srs_filed_today,
            daily_sr_cap: config.daily_sr_cap,
            daily_sr_cap_reached: dashboard.snapshot.no_sr_slot_left(config.daily_sr_cap),
            last_cycle: dashboard.snapshot.last_cycle_dispatch.clone(),
            degraded: dashboard.budget.degraded.clone(),
            config_warning: StatusData::config_warning_last_good_for(config_error),
            snapshot_at: dashboard.budget.at,
            queue_snapshot_at: dashboard.snapshot.snapshot_at,
        }
    }
}

/// The budget panel as its DTO (`GET /api/budget`): the same
/// values the HTML panel renders, so the API and the page can
/// never disagree. Caps and allowances are `null` when
/// unlimited; the warning is `null` unless the observer is
/// degraded.
pub fn budget_response(panel: &BudgetPanel, query: &[(String, String)]) -> BudgetResponseDto {
    let snapshot = &panel.snapshot;
    let query = spend::Query::api(query);
    let today = query.project(&snapshot.attribution_today);
    let month = query.project(&snapshot.attribution_month);
    let totals = |totals: Vec<crate::observer::PackageTotal<'_>>| {
        totals
            .into_iter()
            .map(|total| {
                let crate::observer::PackageTotal {
                    package,
                    input,
                    output,
                    cache_read,
                    cache_write,
                    cost_micros,
                } = total;
                PackageTotalDto {
                    package: package.to_string(),
                    input,
                    output,
                    cache_read,
                    cache_write,
                    cost_micros,
                }
            })
            .collect()
    };
    BudgetResponseDto {
        snapshot_at: panel.snapshot_at,
        queue_snapshot_at: panel.queue_snapshot_at,
        month: snapshot.month.clone(),
        spent_month: TokensMicrosDto {
            tokens: snapshot.spent_month.0,
            micros: snapshot.spent_month.1,
        },
        month_caps: TokensMicrosCapDto {
            tokens: snapshot.month_caps.0,
            micros: snapshot.month_caps.1,
        },
        spent_today: TokensMicrosDto {
            tokens: snapshot.spent_today.0,
            micros: snapshot.spent_today.1,
        },
        attribution_today: today.wire_rows(),
        attribution_month: month.wire_rows(),
        package_totals: PackageTotalsDto {
            today: totals(today.totals),
            month: totals(month.totals),
        },
        package_coverage: PackageCoverageDto {
            scope: spend::COVERAGE.to_string(),
            unattributed_estimates: AlwaysNull,
            today: today.meta.dto(),
            month: month.meta.dto(),
        },
        daily_allowances: TokensMicrosCapDto {
            tokens: snapshot.daily_allowances.0,
            micros: snapshot.daily_allowances.1,
        },
        pacing: BudgetPacingDto {
            remaining_tokens: snapshot.pacing.0,
            remaining_micros: snapshot.pacing.1,
            days_remaining: snapshot.pacing.2,
        },
        reserved: TokensMicrosDto {
            tokens: snapshot.reserved.0,
            micros: snapshot.reserved.1,
        },
        review_action_caps: panel
            .caps
            .iter()
            .map(|row| {
                // Exhaustive destructure, like the package
                // totals above: a new cap-row field breaks
                // this conversion until the DTO carries it.
                let ActionCapRow {
                    kind,
                    used,
                    day_cap,
                    cap_reached,
                } = row;
                ReviewActionCapDto {
                    kind: kind.to_string(),
                    used: *used,
                    day_cap: *day_cap,
                    cap_reached: *cap_reached,
                }
            })
            .collect(),
        review_action_total: ReviewActionTotalDto {
            used: panel.total_used,
            day_cap: panel.total_cap,
            cap_reached: panel.total_reached,
        },
        daily_sr_cap: DailySrCapDto {
            filed_today: panel.srs_filed_today,
            cap: panel.daily_sr_cap,
            cap_reached: panel.daily_sr_cap_reached,
        },
        last_cycle: panel.last_cycle.clone(),
        warning: panel.degraded.clone(),
        config_warning: panel.config_warning.clone(),
    }
}

/// One dashboard row as its wire DTO. The destructure is
/// exhaustive on purpose: a new `QueueRow` field breaks this
/// conversion until the DTO carries it, so the dashboard and
/// `/api/queue` cannot drift apart silently. `entry_index` is
/// the one deliberate omission — a snapshot position, not
/// wire data.
impl From<QueueRow> for QueueRowDto {
    fn from(row: QueueRow) -> Self {
        let QueueRow {
            handle,
            entry_index: _,
            title,
            author,
            instance,
            queue,
            is_record,
            state,
            phase,
            stale,
            ask,
            kind,
            priority,
            priority_overridden,
            updated_at,
            cooldown_expired,
            lock_holder,
            lock_step,
            cooldown_remaining_secs,
            grace_remaining_secs,
            obs_build,
        } = row;
        QueueRowDto {
            handle,
            title,
            author,
            instance,
            queue: queue.to_string(),
            is_record,
            state,
            phase,
            stale,
            ask,
            kind,
            priority,
            priority_overridden,
            updated_at,
            cooldown_expired,
            lock_holder,
            lock_step,
            cooldown_remaining_secs,
            grace_remaining_secs,
            obs_build: obs_build.map(|summary| (*summary).into()),
        }
    }
}

pub mod cohorts;

fn requested_activity(snapshot: &QueueSnapshot, request: &HttpRequest) -> ActivityStats {
    let query = ActivityQuery::from_query(&request.query);
    let now = snapshot.snapshot_at;
    let (from, to) = resolve_activity_range(&query, now);
    activity_stats(snapshot, from, to, now, query.page)
}

/// The longest activity range, in days: terminal records older
/// than this are pruned, so a longer range would silently
/// undercount.
const MAX_ACTIVITY_DAYS: u64 = TERMINAL_RETENTION_DAYS;

/// The default activity range, in days.
const DEFAULT_ACTIVITY_DAYS: u64 = 30;

/// The activity range query: a preset (`range=7|30|90`,
/// days back from today) or a custom range (`from` + `to` as
/// `YYYY-MM-DD`); a lone `from` runs to today, a lone `to` runs
/// from the 90-day cap. Anything malformed falls back to the
/// default, like the list filters: the page always shows the range
/// it actually used, so a bad value is visible, never silent.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ActivityQuery {
    pub range: Option<u64>,
    pub from: Option<u64>,
    pub to: Option<u64>,
    pub page: cohorts::Page,
}

impl ActivityQuery {
    pub fn from_query(query: &[(String, String)]) -> Self {
        let mut parsed = Self::default();
        for (key, value) in query {
            match key.as_str() {
                "page" => parsed.page.number = value.parse().unwrap_or_default(),
                "sample" => {
                    parsed.page.sample = value
                        .split_once('-')
                        .and_then(|(a, b)| Some((a.parse().ok()?, b.parse().ok()?)))
                }
                "range" => {
                    if let Ok(days) = value.parse::<u64>()
                        && matches!(days, 7 | 30 | 90)
                    {
                        parsed.range = Some(days);
                    }
                }
                "from" if !value.is_empty() => {
                    if let Some(day) = parse_day(value) {
                        parsed.from = Some(day);
                    }
                }
                "to" if !value.is_empty() => {
                    if let Some(day) = parse_day(value) {
                        parsed.to = Some(day);
                    }
                }
                _ => {}
            }
        }
        parsed
    }

    /// The canonical query pairs for this parsed query: one
    /// pair per key, only the values that differ from the
    /// default. Serializing the parsed form is how a caller
    /// holding duplicate keys forwards the effective values
    /// exactly once: the API refuses duplicate keys, and
    /// `from_query`'s rules (a later valid range/from/to
    /// wins, a malformed one keeps the earlier valid value,
    /// a malformed page/sample clears it) decide which
    /// duplicate was effective.
    pub fn to_query_pairs(&self) -> Vec<(&'static str, String)> {
        let mut pairs = Vec::new();
        if let Some(range) = self.range {
            pairs.push(("range", range.to_string()));
        }
        if let Some(from) = self.from {
            pairs.push(("from", day_key(from)));
        }
        if let Some(to) = self.to {
            pairs.push(("to", day_key(to)));
        }
        if self.page.number != 0 {
            pairs.push(("page", self.page.number.to_string()));
        }
        if let Some((runs, filings)) = self.page.sample {
            pairs.push(("sample", format!("{runs}-{filings}")));
        }
        pairs
    }
}

/// Resolve the query to the day range the stats cover, as
/// (from, to) day-start epochs with `to` exclusive: the range is
/// whole UTC days, `to` clamped to the end of today, `from`
/// clamped to `MAX_ACTIVITY_DAYS` back. A preset names the
/// calendar days it covers (a 30-day preset covers 30 days: 29
/// back plus today), so the lookback is `days - 1`. A custom
/// from/to wins over a preset when both are present; a lone
/// `from` runs to today, a lone `to` runs from the cap. A
/// malformed range (from after to) falls back to the default 30
/// days; a well-formed custom range with no overlap with
/// retention returns empty (from, from) instead, so an
/// out-of-retention request shows nothing rather than unrelated
/// recent data.
pub fn resolve_activity_range(query: &ActivityQuery, now: u64) -> (u64, u64) {
    let today = day_start(now);
    let earliest = today.saturating_sub(MAX_ACTIVITY_DAYS * DAY_SECS);
    let preset_range = |days: u64| {
        (
            today.saturating_sub(days.saturating_sub(1) * DAY_SECS),
            today + DAY_SECS,
        )
    };
    let (from, to) = match (query.from, query.to) {
        (Some(from), Some(to)) => (from, to + DAY_SECS),
        (Some(from), None) => (from, today + DAY_SECS),
        (None, Some(to)) => (earliest, to + DAY_SECS),
        _ => preset_range(query.range.unwrap_or(DEFAULT_ACTIVITY_DAYS)),
    };
    let from = from.max(earliest);
    let to = to.min(today + DAY_SECS);
    if from >= to {
        // A custom range the retention window never overlaps is
        // empty, not the default: the caller asked for dates
        // outside retention, and showing the default 30 days
        // would answer a question nobody asked. A malformed
        // range (from after to as given) still falls back to
        // the default, like a preset.
        let malformed = matches!((query.from, query.to), (Some(f), Some(t)) if f > t);
        if !malformed && (query.from.is_some() || query.to.is_some()) {
            (from, from)
        } else {
            preset_range(DEFAULT_ACTIVITY_DAYS)
        }
    } else {
        (from, to)
    }
}

/// The epoch seconds a stored timestamp names, or None when it
/// does not parse (a store written by hand).
fn ts_secs(value: Option<&str>) -> Option<u64> {
    value?.parse::<u64>().ok()
}

/// One decided-outcome event on a record: a posted
/// action, a human decision, or a forward decision. The single
/// source the list filter (`record_has_activity_in`) and the stats
/// aggregator (`activity_stats`) both read, so a leg's membership
/// rule changes once. An event with no parseable timestamp is not
/// an event at all: a bare `human_decision_at` with no decision,
/// or a forward on a record that never self-filed, yields nothing.
enum ActivityEvent<'a> {
    /// A posted action: one event per action.
    PostedAction { ts: u64, action: &'a str },
    /// A human decision: only when a decision is present — a bare
    /// timestamp with no decision is not one.
    HumanDecision { ts: u64, decision: &'a str },
    /// A forward decision on a self-filed record: only when the
    /// record self-filed and carries a verdict.
    ForwardDecision { ts: u64, verdict: &'a str },
}

impl ActivityEvent<'_> {
    fn ts(&self) -> u64 {
        match self {
            ActivityEvent::PostedAction { ts, .. }
            | ActivityEvent::HumanDecision { ts, .. }
            | ActivityEvent::ForwardDecision { ts, .. } => *ts,
        }
    }
}

/// The decided-outcome events on one record, in the order the
/// stats fold them: posted actions, then the human decision, then
/// the forward decision.
fn record_activity_events(record: &ReviewRecord) -> Vec<ActivityEvent<'_>> {
    let mut events = Vec::new();
    for action in &record.action_history {
        if let Ok(ts) = action.at.parse::<u64>() {
            events.push(ActivityEvent::PostedAction {
                ts,
                action: action.action.as_str(),
            });
        }
    }
    if let Some(decision) = &record.human_decision
        && let Some(ts) = ts_secs(record.human_decision_at.as_deref())
    {
        events.push(ActivityEvent::HumanDecision {
            ts,
            decision: decision.as_str(),
        });
    }
    if record.self_filed
        && let Some(verdict) = &record.forward_verdict
        && let Some(ts) = ts_secs(record.forward_decided_at.as_deref())
    {
        events.push(ActivityEvent::ForwardDecision {
            ts,
            verdict: verdict.as_str(),
        });
    }
    events
}

/// Whether a record carries the named activity at any time:
/// the list `activity` filter without a day.
fn record_has_activity(record: &ReviewRecord, activity: &str) -> bool {
    record_has_activity_in(record, activity, u64::MIN, u64::MAX)
}

/// Whether a record carries the named activity on one UTC day:
/// the list `activity` filter with a day.
fn record_has_activity_on_day(record: &ReviewRecord, activity: &str, day: u64) -> bool {
    record_has_activity_in(record, activity, day, day + DAY_SECS)
}

/// Whether a record carries the named activity in [from, to).
/// Activities are the per-day table's columns:
/// `reviewed` is any decided-outcome event (a posted action or
/// a human decision — the decision plus its timestamp, like the
/// stats, never a bare timestamp); `req-changes` a posted
/// request-changes;
/// `human` a human decision (the decision plus its timestamp —
/// a bare timestamp with no decision is not one, like the
/// stats); `forwards` a decided forward on a self-filed record;
/// `declined-to-us` a declined forward on a self-filed record.
/// It reads the shared `record_activity_events` source, like
/// `activity_stats`, so a leg's definition changes once.
fn record_has_activity_in(record: &ReviewRecord, activity: &str, from: u64, to: u64) -> bool {
    let in_range = |ts: u64| ts_in_range(ts, from, to);
    record_activity_events(record).iter().any(|event| {
        if !in_range(event.ts()) {
            return false;
        }
        match (activity, event) {
            (
                "reviewed",
                ActivityEvent::PostedAction { .. } | ActivityEvent::HumanDecision { .. },
            ) => true,
            ("req-changes", ActivityEvent::PostedAction { action, .. }) => {
                *action == "request-changes"
            }
            ("human", ActivityEvent::HumanDecision { .. }) => true,
            ("forwards", ActivityEvent::ForwardDecision { .. }) => true,
            ("declined-to-us", ActivityEvent::ForwardDecision { verdict, .. }) => {
                ForwardVerdict::parse(verdict).is_some_and(|v| v.is_declined_to_us())
            }
            _ => false,
        }
    })
}

/// A percentage with one decimal, or 0.0 with no denominator
/// (an empty range decides nothing, and 0 of 0 is 0%, never NaN).
fn pct(part: u64, whole: u64) -> f64 {
    if whole == 0 {
        0.0
    } else {
        ((part as f64) * 1000.0 / (whole as f64)).round() / 10.0
    }
}

/// A per-day percentage, or None with no denominator (the graph
/// breaks the line there instead of plotting a false 0).
pub fn pct_or_none(part: u64, whole: u64) -> Option<f64> {
    if whole == 0 {
        None
    } else {
        Some(pct(part, whole))
    }
}

/// Apply `f` to the per-day bucket an in-range timestamp falls
/// in; a timestamp outside the table is dropped, never indexed
/// out of bounds — before the range (which `saturating_sub`
/// would otherwise fold onto day 0), past its end, or too large
/// to index (the conversion refuses instead of wrapping to 0).
fn bump_day(per_day: &mut [DayActivity], from: u64, ts: u64, f: impl FnOnce(&mut DayActivity)) {
    if ts < from {
        return;
    }
    let Ok(idx) = usize::try_from((ts - from) / DAY_SECS) else {
        return;
    };
    if let Some(day) = per_day.get_mut(idx) {
        f(day);
    }
}

/// Aggregate the activity stats for [from, to). `now`
/// bounds the cooldown expiry (a cooldown counts as expired only
/// once its time has passed). `from` and `to` are day-start
/// epochs with `to` exclusive, as `resolve_activity_range`
/// returns them.
pub fn activity_stats(
    snapshot: &QueueSnapshot,
    from: u64,
    to: u64,
    now: u64,
    page: cohorts::Page,
) -> ActivityStats {
    let days = to.saturating_sub(from) / DAY_SECS;
    let coverage_start = snapshot
        .outcomes
        .coverage_start
        .map(|start| start.max(cohorts::Outcomes::oldest_start(snapshot.snapshot_at)));
    let mut per_day: Vec<DayActivity> = (0..days)
        .map(|i| DayActivity {
            unknown_run_start: snapshot
                .outcomes
                .unknown_start_days
                .contains(&(from + i * DAY_SECS)),
            cohort_coverage: cohorts::Coverage::for_day(
                from + i * DAY_SECS,
                coverage_start,
                snapshot.snapshot_at,
            ),
            cohorts: Default::default(),
            date: day_key(from + i * DAY_SECS),
            reviewed: 0,
            req_changes: 0,
            human: 0,
            human_declined: 0,
            forwards: 0,
            declined_to_us: 0,
            accepted_pct: None,
            rejected_by_us_pct: None,
            rejected_to_us_pct: None,
        })
        .collect();
    let mut reviewed = 0u64;
    let mut rejected_by_us = 0u64;
    let mut rejected_to_us = 0u64;
    let mut forwards_decided = 0u64;
    let mut reviewed_records = 0u64;
    let mut reviewed_by_tier: BTreeMap<String, u64> = BTreeMap::new();
    let mut reviewed_by_backend: BTreeMap<String, u64> = BTreeMap::new();
    let mut reviewed_self_filed = 0u64;
    let mut actions_by_kind: BTreeMap<String, u64> = BTreeMap::new();
    let mut human_decisions: BTreeMap<String, u64> = BTreeMap::new();
    let mut escalations = 0u64;
    let mut escalations_by_reason: BTreeMap<String, u64> = BTreeMap::new();
    let mut cooldowns_expired = 0u64;
    let mut rejected_by_us_by_reason: BTreeMap<String, u64> = BTreeMap::new();
    let mut forward_verdicts: BTreeMap<String, u64> = BTreeMap::new();
    let in_range = |ts: u64| ts_in_range(ts, from, to);
    for record in &snapshot.reviews {
        let tier = if record.tier.is_empty() {
            "unclassified"
        } else {
            record.tier.as_str()
        };
        let backend = if record.backend.is_empty() {
            "unknown"
        } else {
            record.backend.as_str()
        };
        let mut had_outcome = false;
        // Decided-outcome events: one fold over the shared event
        // source — the same events the list filter reads, so the
        // totals and the list can never disagree about a leg. A
        // forward decision is not a `reviewed` event: it counts
        // toward `forwards_decided` only, like the filter's
        // `reviewed` leg counts posted actions and human decisions
        // only.
        for event in record_activity_events(record) {
            match event {
                ActivityEvent::PostedAction { ts, action } => {
                    if !in_range(ts) {
                        continue;
                    }
                    reviewed += 1;
                    had_outcome = true;
                    *reviewed_by_tier.entry(ocr::scrubbed(tier)).or_insert(0) += 1;
                    *reviewed_by_backend
                        .entry(ocr::scrubbed(backend))
                        .or_insert(0) += 1;
                    if record.self_filed {
                        reviewed_self_filed += 1;
                    }
                    *actions_by_kind.entry(ocr::scrubbed(action)).or_insert(0) += 1;
                    bump_day(&mut per_day, from, ts, |day| day.reviewed += 1);
                    if action == "request-changes" {
                        rejected_by_us += 1;
                        let reason = match &record.matched_rule {
                            Some(rule) => format!("rule \"{rule}\""),
                            None => "no matched rule".to_string(),
                        };
                        *rejected_by_us_by_reason
                            .entry(ocr::scrubbed(&reason))
                            .or_insert(0) += 1;
                        bump_day(&mut per_day, from, ts, |day| day.req_changes += 1);
                    }
                }
                ActivityEvent::HumanDecision { ts, decision } => {
                    if !in_range(ts) {
                        continue;
                    }
                    reviewed += 1;
                    had_outcome = true;
                    *reviewed_by_tier.entry(ocr::scrubbed(tier)).or_insert(0) += 1;
                    *reviewed_by_backend
                        .entry(ocr::scrubbed(backend))
                        .or_insert(0) += 1;
                    if record.self_filed {
                        reviewed_self_filed += 1;
                    }
                    *human_decisions.entry(ocr::scrubbed(decision)).or_insert(0) += 1;
                    bump_day(&mut per_day, from, ts, |day| {
                        day.reviewed += 1;
                        day.human += 1;
                    });
                    if decision == "declined" {
                        rejected_by_us += 1;
                        *rejected_by_us_by_reason
                            .entry("human declined".to_string())
                            .or_insert(0) += 1;
                        bump_day(&mut per_day, from, ts, |day| day.human_declined += 1);
                    }
                }
                ActivityEvent::ForwardDecision { ts, verdict } => {
                    if !in_range(ts) {
                        continue;
                    }
                    forwards_decided += 1;
                    *forward_verdicts.entry(ocr::scrubbed(verdict)).or_insert(0) += 1;
                    bump_day(&mut per_day, from, ts, |day| day.forwards += 1);
                    if ForwardVerdict::parse(verdict).is_some_and(|v| v.is_declined_to_us()) {
                        rejected_to_us += 1;
                        bump_day(&mut per_day, from, ts, |day| day.declined_to_us += 1);
                    }
                }
            }
        }
        // An escalation in range.
        if let Some(ts) = ts_secs(record.escalated_at.as_deref())
            && in_range(ts)
        {
            escalations += 1;
            let reason = record
                .escalation_reason
                .as_deref()
                .map(ocr::scrubbed)
                .unwrap_or_else(|| "no reason".to_string());
            *escalations_by_reason.entry(reason).or_insert(0) += 1;
        }
        // A cooldown expiry in range, once its time has passed —
        // the same expiry `ReviewRecord::cooldown_expired` reads.
        if let Some(until) = record.cooldown_expiry_ts()
            && in_range(until)
            && until <= now
        {
            cooldowns_expired += 1;
        }
        if had_outcome {
            reviewed_records += 1;
        }
    }
    // Batch escalations in range count beside the record and
    // entry legs above, by the batch's own escalated_at.
    for batch in &snapshot.batches {
        if let Some(ts) = ts_secs(batch.escalated_at.as_deref())
            && in_range(ts)
        {
            escalations += 1;
            let reason = batch
                .escalation_reason
                .as_deref()
                .map(ocr::scrubbed)
                .unwrap_or_else(|| "no reason".to_string());
            *escalations_by_reason.entry(reason).or_insert(0) += 1;
        }
    }
    // SRs filed in range: distinct ids, the entry leg (an
    // `sr_id` with a `filed_at` in range) plus the forward leg
    // (a record's durable `self_filed_id`/`self_filed_at`
    // mark) — the same two legs `Queue::srs_filed_on_day`
    // reads, minus the decision-ledger leg, which the snapshot
    // does not carry: a filing whose record mark was dropped by
    // a refresh and whose entry is gone counts through the
    // ledger only, so the display undercounts those. A `gitea:`
    // pull-request handle is not an SR and never counts.
    // Entry escalations in range count too, like the dashboard
    // escalated section (which counts entries and records);
    // batch escalations count in their own leg above.
    // Request ids are per-instance, like the cap count: the
    // same numeric id on two instances is two filings, keyed
    // on (instance_key, id) like the cap.
    let mut filed_ids: std::collections::BTreeSet<(String, String)> =
        std::collections::BTreeSet::new();
    for entry in &snapshot.entries {
        if let Some(id) = &entry.sr_id
            && sr_filed_in_range(id, entry.filed_at.as_deref(), from, to)
        {
            filed_ids.insert((instance_key(&entry.instance).to_string(), id.clone()));
        }
        if let Some(ts) = ts_secs(entry.escalated_at.as_deref())
            && in_range(ts)
        {
            escalations += 1;
            let reason = ocr::reason(entry).unwrap_or("no reason").to_string();
            *escalations_by_reason.entry(reason).or_insert(0) += 1;
        }
    }
    for record in &snapshot.reviews {
        if let (Some(id), Some(at)) = (&record.self_filed_id, &record.self_filed_at)
            && sr_filed_in_range(id, Some(at.as_str()), from, to)
        {
            filed_ids.insert((instance_key(&record.instance).to_string(), id.clone()));
        }
    }
    let srs_filed: u64 = filed_ids.len() as u64;
    for day in &mut per_day {
        if day.unknown_run_start && day.cohort_coverage == cohorts::Coverage::Full {
            day.cohort_coverage = cohorts::Coverage::Partial;
        }
        let rejected = day.req_changes + day.human_declined;
        day.accepted_pct = pct_or_none(day.reviewed - rejected, day.reviewed);
        day.rejected_by_us_pct = pct_or_none(rejected, day.reviewed);
        day.rejected_to_us_pct = pct_or_none(day.declined_to_us, day.forwards);
    }
    ActivityStats {
        cohorts: cohorts::reduce(
            &snapshot.outcomes,
            from,
            to.min(snapshot.snapshot_at.saturating_add(1)),
            &mut per_day,
            page,
            coverage_start,
        ),
        from: day_key(from),
        // An empty range covers no day: its end is its start,
        // not the day before (there is no last covered day).
        to: if days == 0 {
            day_key(from)
        } else {
            day_key(to.saturating_sub(DAY_SECS))
        },
        days,
        reviewed,
        rejected_by_us,
        rejected_by_us_pct: pct(rejected_by_us, reviewed),
        rejected_to_us,
        forwards_decided,
        rejected_to_us_pct: pct(rejected_to_us, forwards_decided),
        reviewed_records,
        reviewed_by_tier,
        reviewed_by_backend,
        reviewed_self_filed,
        actions_by_kind,
        human_decisions,
        escalations,
        escalations_by_reason,
        srs_filed,
        cooldowns_expired,
        rejected_by_us_by_reason,
        forward_verdicts,
        per_day,
    }
}

/// Spawn the daemon API server thread, bound once at startup to
/// `bind:port`, starting from the daemon's already-loaded
/// config and reloading it per request. A bind failure is
/// fatal: the daemon exits 1, since an enabled API is not
/// optional (disable it explicitly with `api_port: 0`). The
/// bind is parsed as an IP literal (config load already
/// rejects non-IP binds; this parse is the defence for any
/// other caller), and a non-loopback bind warns loudly: the
/// API has no authentication for reads.
pub(crate) fn spawn_api_server(
    state: Arc<ApiState>,
    bind: &str,
    port: u16,
    initial: Config,
) -> std::io::Result<JoinHandle<()>> {
    let ip: IpAddr = bind
        .parse()
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e))?;
    let addr = SocketAddr::new(ip, port);
    let listener = TcpListener::bind(addr)?;
    if !ip_is_loopback(ip) {
        eprintln!(
            "freshcrab-api: WARNING: listening on {addr}, which is not loopback — there is no authentication, so anyone who can reach it can read the queue"
        );
    }
    eprintln!("freshcrab-api: listening on {addr}");
    let handle = thread::Builder::new()
        .name("freshcrab-api".to_string())
        .spawn(move || {
            let result = catch_unwind(AssertUnwindSafe(|| serve(listener, state, initial)));
            if result.is_err() {
                audit_log_background(
                    "freshcrab-api: server thread panicked, listener down (daemon continues)"
                        .to_string(),
                );
            }
        })?;
    Ok(handle)
}

/// Whether an accept failure is worth logging: the first one
/// always, then at most once a second.
fn accept_log_due(last: Option<Instant>) -> bool {
    last.is_none_or(|at| at.elapsed() >= Duration::from_secs(1))
}

/// The accept loop: one connection at a time, each behind
/// socket timeouts and a panic boundary.
fn serve(listener: TcpListener, state: Arc<ApiState>, initial: Config) {
    let mut fallback = FallbackCache::default();
    let mut config = initial;
    let mut last_accept_log: Option<Instant> = None;
    let mut config_cache = ConfigCache::with_boundary_and_state(
        state.mode_boundary.clone(),
        state.broker_state.clone(),
    );
    let mut scan_cache = ScanCache::default();
    for stream in listener.incoming() {
        let mut stream = match stream {
            Ok(stream) => stream,
            Err(e) => {
                if accept_log_due(last_accept_log) {
                    eprintln!(
                        "freshcrab-api: accept failed ({}), backing off",
                        sanitize_for_log(&e.to_string())
                    );
                    last_accept_log = Some(Instant::now());
                }
                std::thread::sleep(Duration::from_millis(10));
                continue;
            }
        };
        let _ = stream.set_read_timeout(Some(Duration::from_secs(CONNECTION_TIMEOUT_SECS)));
        let _ = stream.set_write_timeout(Some(Duration::from_secs(CONNECTION_TIMEOUT_SECS)));
        let result = catch_unwind(AssertUnwindSafe(|| {
            handle_connection(
                &mut stream,
                &state,
                &mut fallback,
                &mut config,
                &mut config_cache,
                &mut scan_cache,
            )
        }));
        if result.is_err() {
            audit_log_background("freshcrab-api: handler panic, connection dropped".to_string());
        }
    }
}

/// Only log recognized endpoints, never the raw target from a rejected request.
pub fn audit_scope_request(
    boundary: &str,
    target: Option<&str>,
    remote: Option<SocketAddr>,
    status: u16,
) {
    let Some(path) = target
        .and_then(|s| s.split('?').next())
        .filter(|s| route_class(s).is_some_and(|class| class != RouteClass::Auth))
    else {
        return;
    };
    let peer = remote.map_or_else(|| "unknown".into(), |addr| addr.to_string());
    if status < 400 {
        audit_log_success(format!("{boundary}: {path} from {peer}: {status}"));
    } else {
        audit_log(format!("{boundary}: {path} from {peer}: {status}"));
    }
}

/// One connection: read the request, snapshot the queue, reload
/// the config when the file changed (last good on failure),
/// route, respond. One timer boundary for every parsed request:
/// routing produces the response inside the timer and the
/// socket write happens after it drops — early returns and the
/// normal route alike, so `api_request` never includes
/// `respond`.
fn handle_connection(
    stream: &mut TcpStream,
    state: &ApiState,
    fallback: &mut FallbackCache,
    config: &mut Config,
    config_cache: &mut ConfigCache,
    scan_cache: &mut ScanCache,
) {
    audit_request_reset();
    let deadline = Instant::now() + Duration::from_secs(CONNECTION_TIMEOUT_SECS);
    let peer = stream.peer_addr().ok();
    // HEAD is GET without a body, on parse refusals too:
    // read the bounded method prefix before parsing, route
    // the parsed request as GET, and strip the body at the
    // one respond() below.
    let prefix = read_method_prefix(stream, deadline);
    let mut head_only = prefix.head_only;
    let audit_path: Option<String>;
    let response = match read_request_at(
        &mut prefix.chain(stream, deadline),
        deadline,
        RequestBoundary::Daemon,
        peer,
        &[],
    ) {
        Ok((mut request, scope_protocol)) if scope::handles(&request.path) => {
            head_only = request.method == "HEAD";
            if head_only {
                request.method = "GET".to_string();
            }
            let _request_timer = state.metrics.timer_quiet(crate::metrics::STAGE_API_REQUEST);
            let remote = peer;
            // Scope routes read the config file themselves:
            // clamp a copy and publish any safe flip first,
            // so a running broker does not authorize against
            // the previous gate during scope I/O. The served
            // config and cache stay untouched: a rejected
            // apply must not force a reload.
            if let Ok(mut on_disk) = load_config(&state.config_path) {
                state.mode_boundary.clamp_reload(&mut on_disk);
            }
            state.broker_state.tighten_gate(state.mode_boundary.gate());
            let mut replaced = false;
            let response = scope::handle(
                &request,
                &state.config_path,
                &state.queue,
                &state.queue_path,
                &state.published,
                remote,
                &mut replaced,
                scope_protocol,
                state.mutation_token.as_deref(),
            );
            audit_path = Some(request.path.clone());
            // scope::handle audits POST outcomes itself
            // while the request slot is armed; no second
            // success line here.
            if replaced {
                // The cache resets so the replaced file
                // reloads; the shared boundary and broker
                // state survive the reset.
                config_cache.reset_for_scope_apply();
                config_cache.reload_if_stale(&state.config_path, config);
            }
            Some(response)
        }
        Ok((mut request, _)) => {
            head_only = request.method == "HEAD";
            if head_only {
                request.method = "GET".to_string();
            }
            // Per-request stage timing: parsed request to routed
            // response, recorded quietly — the aggregates on the
            // cycle tab carry it, not a log line per request.
            audit_path = Some(request.path.clone());
            let _request_timer = state.metrics.timer_quiet(crate::metrics::STAGE_API_REQUEST);
            route_connection(
                stream,
                state,
                fallback,
                config,
                config_cache,
                scan_cache,
                &request,
            )
        }

        Err(ParseError::Forbidden(_, message, target)) => {
            audit_path = target
                .as_deref()
                .map(|t| t.split('?').next().unwrap_or_default().to_string());
            Some(refused_request(
                stream,
                target.as_deref(),
                Response::forbidden_message(true, message),
            ))
        }
        Err(ParseError::Oversized(target)) => {
            audit_path = target
                .as_deref()
                .map(|t| t.split('?').next().unwrap_or_default().to_string());
            Some(refused_request(
                stream,
                target.as_deref(),
                Response::payload_too_large(true),
            ))
        }
        Err(ParseError::Malformed(target) | ParseError::Incomplete(target)) => {
            audit_path = target
                .as_deref()
                .map(|t| t.split('?').next().unwrap_or_default().to_string());
            Some(refused_request(
                stream,
                target.as_deref(),
                Response::bad_request(true),
            ))
        }
    };
    if let Some(response) = response {
        // Every daemon refusal routes through the bounded
        // audit log at this construction layer, recognized
        // routes only, never the raw target; deferred
        // handler detail rides this peer/status line.
        let path = audit_path
            .as_deref()
            .filter(|path| route_class(path).is_some())
            .unwrap_or("<unrecognized>");
        audit_final_outcome(
            format!(
                "freshcrab-api: {path} from {}: {}",
                peer.map_or_else(|| "unknown".to_string(), |addr| addr.to_string()),
                response.status
            ),
            response.status,
        );
        respond(stream, &response, head_only);
        if audit_path.as_deref() != Some("/api/item/log") || response.status >= 400 {
            drain_after_response(stream);
        }
        audit_request_end();
    }
}

/// Route one parsed request to its response, without writing
/// it: the caller owns the socket write, outside the request
/// timer. `None` drops the connection with no response (the
/// log stream could not be made nonblocking). One published
/// read per request, reused by every branch: the availability
/// check and the dashboard take are the same read, so the
/// published metrics map is cloned once, not once per check.
fn route_connection(
    stream: &TcpStream,
    state: &ApiState,
    fallback: &mut FallbackCache,
    config: &mut Config,
    config_cache: &mut ConfigCache,
    scan_cache: &mut ScanCache,
    request: &HttpRequest,
) -> Option<Response> {
    let published = state.read_published();
    if request.path == "/api/item/log" {
        if stream.set_nonblocking(true).is_err() {
            return None;
        }
        let snapshot = published
            .map(|p| p.snapshot)
            .or_else(|| snapshot_for_at(&state.queue, &mut fallback.queue, now_unix()));
        return Some(match snapshot {
            Some(snapshot) => item_log::handle(&snapshot, request),
            None => Response::service_unavailable(
                true,
                "no queue snapshot yet, try again after the first cycle",
            ),
        });
    }
    if request.path == "/api/state" && request.method != "GET" {
        return Some(Response::method_not_allowed(true));
    }
    if request.path == "/api/state" && published.is_none() {
        // No per-request take for the state DTO: before the
        // first publish there is no state to serve.
        return Some(Response::service_unavailable(
            true,
            "no queue snapshot yet, try again after the first cycle",
        ));
    }
    let dashboard = match published {
        Some(published) => DashboardSnapshot {
            snapshot: published.snapshot,
            budget: published.budget,
            cycle: published.cycle,
            poll: published.poll,
            coverage: published.coverage,
            review_classification: published.review_classification,
            releaser_audit: published.releaser_audit,
            tool_metrics: published.tool_metrics,
            efficiency_metrics: published.efficiency_metrics,
        },
        None => match fallback.take(state, now_unix()) {
            Ok(dashboard) => dashboard,
            Err(message) => return Some(Response::service_unavailable(true, message)),
        },
    };
    config_cache.reload_if_stale(&state.config_path, config);
    let panel = BudgetPanel::from_snapshots(&dashboard, config, config_cache.config_error());
    Some(route_api(
        request,
        &dashboard,
        &panel,
        config,
        config_cache.config_error(),
        scan_cache,
        &state.config_path,
        &state.queue,
        &state.queue_path,
        &state.published,
        state.dry_run_override,
        state.testing_override,
        stream.peer_addr().ok(),
        state.mutation_token.as_deref(),
        &state.broker_state,
        &state.mode_boundary,
    ))
}

fn refused_request(_stream: &TcpStream, _target: Option<&str>, response: Response) -> Response {
    // The connection layer audits the refusal once, through
    // the bounded audit log, with the recognized route.
    response
}

/// Scrub every identity record's filesystem paths and
/// container identity from a served entry — the spawn, the
/// dispatch intent, and each orphan carry the same identity
/// set, so scrubbing one beside the others unscrubbed would
/// still cross the wire (data-dir handover paths included).
/// The UI reads only record presence, `run_id`, and `backend`,
/// so the agent workdir root never crosses the wire.
fn scrub_spawn_identity(spawn: &mut crate::queue::SpawnRecord) {
    spawn.workdir = String::new();
    spawn.dispatch_charge = None;
    spawn.handover_path = None;
    spawn.extra_handover_paths.clear();
    spawn.container_id = None;
    spawn.container_name = None;
    spawn.extra_container_targets.clear();
}

pub(crate) fn scrub_entry_identity(entry: &mut QueueEntry) {
    if let Some(spawn) = &mut entry.spawn_record {
        scrub_spawn_identity(spawn);
    }
    for intent in entry.dispatch_intents_mut() {
        intent.handover_path = None;
        intent.extra_handover_paths.clear();
        intent.container_id = None;
        intent.container_name = None;
        intent.extra_container_targets.clear();
    }
}

/// The served copy of one entry: redacted (`safe_record`) and
/// identity-scrubbed, daemon-side, with the data. Every API
/// surface serving a `QueueEntry` (`/api/state`, `/api/item`)
/// goes through this copy; no other serializer carries the
/// entry's identity records.
pub(crate) fn served_entry(entry: &QueueEntry, config: &Config) -> QueueEntry {
    let mut served = ocr::safe_record(entry, config);
    scrub_entry_identity(&mut served);
    served
}

/// The served copy of one review record: the record as the
/// dashboard reads it, with the worker-written text an
/// escalation carries — the escalation reason, question and
/// fingerprint, each testing decision's fingerprint and
/// decision, the recorded human decision, and the audit
/// trail — and the classification text `activity_stats`
/// keys its maps by (tier, backend, matched rule, decided
/// and posted actions with their fingerprints, forward
/// verdict) scrubbed through the same helper `safe_record`
/// applies to an entry (and `served_batch` to a batch), so an
/// OCR NO-GO excerpt collapses to the entry surface's spelling
/// instead of crossing `/api/state` or `/api/item` on the
/// record beside the withheld entry and batch equivalents.
/// Ordinary reasons and questions cross verbatim, like an
/// entry's: the interactive
/// review binding is the opaque `escalation_revision`, never
/// the fingerprint, so scrubbing the fingerprint binds nothing
/// differently.
pub(crate) fn served_review(record: &ReviewRecord) -> ReviewRecord {
    let mut served = record.clone();
    served.escalation_reason = served.escalation_reason.as_deref().map(ocr::scrubbed);
    served.escalation_question = served.escalation_question.as_deref().map(ocr::scrubbed);
    served.escalation_fingerprint = served.escalation_fingerprint.as_deref().map(ocr::scrubbed);
    served.human_decision = served.human_decision.as_deref().map(ocr::scrubbed);
    served.tier = ocr::scrubbed(&served.tier);
    served.backend = ocr::scrubbed(&served.backend);
    served.matched_rule = served.matched_rule.as_deref().map(ocr::scrubbed);
    served.action = served.action.as_deref().map(ocr::scrubbed);
    served.forward_verdict = served.forward_verdict.as_deref().map(ocr::scrubbed);
    for posted in &mut served.action_history {
        posted.action = ocr::scrubbed(&posted.action);
        posted.fingerprint = ocr::scrubbed(&posted.fingerprint);
    }
    served.audit_log = served
        .audit_log
        .iter()
        .map(|line| ocr::scrubbed(line))
        .collect();
    for decision in served
        .testing_review_decision
        .iter_mut()
        .chain(served.testing_refusals_by_destination.values_mut())
    {
        decision.fingerprint = ocr::scrubbed(&decision.fingerprint);
        decision.decision = ocr::scrubbed(&decision.decision);
    }
    served
}

/// The served copy of one batch record: the section facts the
/// dashboard renders (status, members, testing hold, pending
/// filing, escalation reason, lock, spawn run and finished
/// state) with identity and evidence withheld — spawn
/// identity scrubbed like an entry's, handoff evidence
/// withheld, and the combined verdict and member filings left
/// off the wire (the status JSON is the evidence surface;
/// the dashboard sections never render them). The
/// worker-written text a batch escalation carries — the
/// escalation reason, the handoff unknown/tried/options/
/// fingerprint, each member outcome detail and the recorded
/// decision — scrubs through the same helper `safe_record`
/// applies to an
/// entry, so an OCR NO-GO excerpt collapses to the entry
/// surface's spelling instead of crossing `/api/state` on
/// the batch beside the withheld solo equivalent.
pub(crate) fn served_batch(batch: &crate::batch::BatchRecord) -> crate::batch::BatchRecord {
    let mut served = batch.clone();
    if let Some(spawn) = &mut served.spawn_record {
        scrub_spawn_identity(spawn);
    }
    if let Some(handoff) = &mut served.handoff {
        handoff.crash_log_run_id = None;
        handoff.evidence = "[withheld]".into();
        handoff.tried = handoff.tried.iter().map(|t| ocr::scrubbed(t)).collect();
        handoff.unknown = ocr::scrubbed(&handoff.unknown);
        handoff.fingerprint = ocr::scrubbed(&handoff.fingerprint);
        handoff.options = handoff
            .options
            .iter()
            .map(|option| ocr::scrubbed(option))
            .collect();
    }
    served.escalation_reason = served.escalation_reason.as_deref().map(ocr::scrubbed);
    served.decision = served.decision.as_deref().map(ocr::scrubbed);
    for outcome in &mut served.member_outcomes {
        outcome.detail = ocr::scrubbed(&outcome.detail);
    }
    served.ocr_verdict = None;
    served.member_filings.clear();
    served
}

/// The OCR view as its DTO: the classification strings owned.
/// The destructure is exhaustive: a new `ocr::View` field
/// breaks this conversion until the DTO carries it.
impl From<ocr::View> for OcrViewDto {
    fn from(view: ocr::View) -> Self {
        let ocr::View {
            verdict,
            binding,
            grader,
            tree,
            findings,
            truncated,
        } = view;
        Self {
            verdict: verdict.to_string(),
            binding: binding.to_string(),
            grader,
            tree,
            findings,
            truncated,
        }
    }
}

/// The filing-comparison view as its DTO.
fn comparison_view_dto(entry: &QueueEntry) -> ComparisonViewDto {
    match crate::filing_diff::view(entry) {
        crate::filing_diff::View::Current(record) => {
            ComparisonViewDto::Current(Box::new(record.clone()))
        }
        crate::filing_diff::View::Missing { reason } => {
            ComparisonViewDto::Missing(ComparisonMissingDto {
                status: UnavailableStatusDto,
                reason: reason.to_string(),
            })
        }
    }
}

/// The daemon-computed view for one entry: OCR classification
/// from the original entry and the filing comparison.
fn entry_view(
    entry: &QueueEntry,
    config: &Config,
    enabled: bool,
    queue: &Mutex<Queue>,
    snapshot: &QueueSnapshot,
) -> EntryViewDto {
    let view = ocr::View::new(entry);
    let comparison = comparison_view_dto(entry);
    // Interactive review binds only an escalated, decidable
    // entry with a handoff; anything else (Hotfix included:
    // the recorder refuses it) exposes no decision actions.
    let decision = (entry.status == "escalated" && entry.kind != UpdateKind::Hotfix)
        .then_some(entry.handoff.as_ref())
        .flatten()
        .and_then(|handoff| {
            Some(DecisionViewDto {
                decision_revision: decision_revision_of(entry)?,
                options: handoff
                    .options
                    .iter()
                    .map(|option| ocr::scrubbed(option))
                    .collect(),
                escalation_reason: ocr::reason(entry).map(str::to_owned),
                escalated_at: entry.escalated_at.clone(),
            })
        });
    EntryViewDto {
        worker_control: enabled
            .then(|| run_controls::control(entry, config, queue, snapshot))
            .flatten(),
        package: entry.package.clone(),
        instance: entry.instance.clone(),
        decision,
        ocr: OcrViewDto::from(view),
        comparison,
    }
}

/// `GET /api/entry-view?package=&instance=&created_at=`: one
/// entry's view as `Option<EntryViewDto>` JSON. A generation
/// that no longer matches answers `null`, never 404, so a
/// snapshot that advanced between the state fetch and this
/// fetch yields the no-view fallback instead of another
/// generation's patch under the older rendered entry.
fn handle_entry_view(
    snapshot: &QueueSnapshot,
    request: &HttpRequest,
    config: &Config,
    enabled: bool,
    queue: &Mutex<Queue>,
) -> Response {
    let get = |key: &str| {
        request
            .query
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.as_str())
    };
    if has_duplicate_query_keys(&request.query) {
        return Response::bad_request(true);
    }
    let (Some(package), Some(created_at)) = (get("package"), get("created_at")) else {
        return Response::bad_request(true);
    };
    let instance = get("instance").unwrap_or("");
    let view = snapshot
        .entries
        .iter()
        .find(|entry| {
            entry.package == package && entry.instance == instance && entry.created_at == created_at
        })
        .map(|entry| entry_view(entry, config, enabled, queue, snapshot));
    Response::json(&view)
}

/// Build the `/api/state` DTO from one dashboard take, the
/// reloaded config, and the instance scan: the published state
/// plus the config values rendering reads and the scan result,
/// resolved daemon-side where the geectl config and the
/// credential environment live.
pub fn state_dto(
    dashboard: &DashboardSnapshot,
    config: &Config,
    config_error: Option<&str>,
    scan_cache: &mut ScanCache,
    dry_run_override: Option<bool>,
    testing_override: Option<bool>,
    mutation_token_configured: bool,
) -> StateDto {
    let snapshot = &dashboard.snapshot;
    let instances = match scan_cache.current() {
        Some(scan) => InstancesDto {
            present: Some(
                present_instance_names(&scan, config)
                    .into_iter()
                    .collect::<BTreeSet<String>>(),
            ),
            stale: scan_cache.is_stale(),
            warning: None,
        },
        None => InstancesDto {
            present: None,
            stale: false,
            warning: Some("instance scan unavailable".to_string()),
        },
    };
    StateDto {
        activity: None,
        api_version: API_VERSION,
        daemon_version: env!("CARGO_PKG_VERSION").to_string(),
        snapshot: SnapshotDto {
            check_instance: snapshot
                .check_instance
                .clone()
                .filter(|_| config_error.is_none() && crate::queue::checks::supported(config)),
            update_checks: snapshot.update_checks.clone(),
            entries: snapshot
                .entries
                .iter()
                .map(|entry| served_entry(entry, config))
                .collect(),
            reviews: snapshot.reviews.iter().map(served_review).collect(),
            batches: snapshot.batches.iter().map(served_batch).collect(),
            last_cycle_dispatch: snapshot.last_cycle_dispatch.clone(),
            srs_filed_today: snapshot.srs_filed_today,
            reserved_sr_slots: snapshot.reserved_sr_slots,
            hygiene_watched: snapshot.hygiene_watched.iter().cloned().collect(),
            snapshot_at: snapshot.snapshot_at,
        },
        budget: BudgetDto {
            snapshot: dashboard.budget.snapshot.clone(),
            degraded: dashboard.budget.degraded.clone(),
            at: dashboard.budget.at,
        },
        cycle: dashboard.cycle.clone(),
        poll: dashboard.poll.clone(),
        config_view: ConfigViewDto {
            kill_switch: config.kill_switch,
            config_error: config_error.map(str::to_string),
            daily_sr_cap: config.daily_sr_cap,
            max_review_actions_per_day: config.max_review_actions_per_day,
            max_comment_actions_per_day: config.max_comment_actions_per_day,
            max_request_changes_actions_per_day: config.max_request_changes_actions_per_day,
            max_follow_up_actions_per_day: config.max_follow_up_actions_per_day,
            max_accept_actions_per_day: config.max_accept_actions_per_day,
            poll_interval_seconds: config.planner.poll_interval_seconds,
            testing_graduate_after: config.testing_graduate_after,
            priority_overrides: config.priority_overrides.clone(),
            // The namespace of the state shown, not the config
            // value: after a refused dry-off flip the snapshot
            // is still the shadow preview, and after a dry-on
            // reload over a live store it is still the live
            // fork until a restart into the shadow namespace.
            dry_run: snapshot.shadow,
            report_only: config.report_only,
            testing: effective_testing(testing_override, config.testing),
            // The operating gate, not the namespace: a dry-on
            // reload over a live store serves `dry-run` here
            // while `dry_run` above still labels the live
            // snapshot, and a shadow snapshot never serves a
            // mode more live than dry-run.
            mode: config.operating_mode(
                effective_dry_run(dry_run_override, config.dry_run) || snapshot.shadow,
                effective_testing(testing_override, config.testing),
            ),
            releaser_mode: config.releaser_mode,
        },
        instances,
        tool_metrics: dashboard.tool_metrics.clone(),
        efficiency_metrics: dashboard.efficiency_metrics.clone(),
        mutation_token_configured,
        coverage: dashboard.coverage.clone(),
        review_classification: dashboard.review_classification.clone(),
        releaser_audit: dashboard.releaser_audit.clone(),
    }
}

/// Route one daemon API request: JSON and mutations only. An
/// unknown path is a 404 JSON error whatever the method; a
/// known path with the wrong method is 405.
#[allow(clippy::too_many_arguments)]
pub fn route_api(
    request: &HttpRequest,
    dashboard: &DashboardSnapshot,
    panel: &BudgetPanel,
    config: &Config,
    config_error: Option<&str>,
    scan_cache: &mut ScanCache,
    config_path: &str,
    queue: &Mutex<Queue>,
    queue_path: &str,
    published: &ArcSwap<PublishedState>,
    dry_run_override: Option<bool>,
    testing_override: Option<bool>,
    remote: Option<SocketAddr>,
    mutation_token: Option<&str>,
    broker_state: &crate::worker_broker::BrokerState,
    mode_boundary: &SharedModeBoundary,
) -> Response {
    if request.path == update_check::PATH {
        return update_check::handle(
            request,
            queue,
            queue_path,
            published,
            dashboard,
            config_path,
            config_error,
            dry_run_override,
            testing_override,
            remote,
            mutation_token,
            broker_state,
            mode_boundary,
        );
    }
    let snapshot = &dashboard.snapshot;
    let controls_enabled = config_error.is_none()
        && run_controls::enabled(config, panel, dry_run_override, testing_override);
    if let Some(action) = run_controls::action(&request.path, config) {
        return run_controls::handle(
            request,
            action,
            queue,
            queue_path,
            published,
            controls_enabled,
            config,
            remote,
            mutation_token,
        );
    }
    if !matches!(
        route_class(&request.path),
        Some(RouteClass::ApiRead | RouteClass::Mutation)
    ) {
        return Response::not_found_route(true);
    }
    if request.path == "/api/priority" {
        if request.method != "POST" {
            return Response::method_not_allowed_post(true);
        }
        return handle_priority(
            request,
            snapshot,
            queue,
            config,
            config_path,
            remote,
            mutation_token,
        );
    }
    if request.path == "/api/decide" {
        if request.method != "POST" {
            return Response::method_not_allowed_post(true);
        }
        return handle_decide(
            request,
            queue,
            queue_path,
            published,
            config,
            dry_run_override,
            remote,
            mutation_token,
        );
    }
    if request.path == "/api/review-decide" {
        if request.method != "POST" {
            return Response::method_not_allowed_post(true);
        }
        return handle_review_decide(
            request,
            queue,
            queue_path,
            published,
            config,
            dry_run_override,
            remote,
            mutation_token,
        );
    }
    if request.method != "GET" {
        return Response::method_not_allowed(true);
    }
    // One duplicate-query policy for every API read, the
    // filter-shaped ones included: a repeated key is a 400,
    // never the list/activity/spend parsers' last- or
    // first-wins. Those parsers stay lenient for the HTML
    // filter pages, which never reach this route.
    if has_duplicate_query_keys(&request.query) {
        return Response::bad_request(true);
    }
    match request.path.as_str() {
        "/api/state" => {
            let mut state = state_dto(
                dashboard,
                config,
                config_error,
                scan_cache,
                dry_run_override,
                testing_override,
                mutation_token.is_some(),
            );
            if request
                .query
                .iter()
                .any(|(key, value)| key == "include" && value == "activity")
            {
                state.activity = Some(requested_activity(snapshot, request));
            }
            Response::json(&state)
        }
        "/api/metrics" => Response::json(&dashboard.efficiency_metrics),
        "/api/entry-view" => handle_entry_view(
            snapshot,
            request,
            config,
            controls_enabled && !snapshot.shadow,
            queue,
        ),
        "/api/worker-log" => item_log::handle_initial(snapshot, request),
        "/api/queue" => {
            let query = ListQuery::from_query(&request.query);
            let served_at = now_unix();
            let rows = filtered_sorted_rows_at(snapshot, config, &query, served_at);
            let total = rows.len();
            let (mut page_rows, page) = paginate(rows, query.page);
            for row in &mut page_rows {
                if let Some(index) = row.entry_index {
                    row.obs_build =
                        builds::summary(&snapshot.entries[index], served_at).map(Box::new);
                }
            }
            Response::json(&QueueResponseDto {
                snapshot_at: snapshot.snapshot_at,
                served_at,
                total,
                shown: page_rows.len(),
                page,
                rows: page_rows.into_iter().map(QueueRowDto::from).collect(),
                cycle: dashboard.cycle.clone(),
                poll: dashboard.poll.clone(),
            })
        }
        "/api/budget" => Response::json(&budget_response(panel, &request.query)),
        "/api/activity" => Response::json(&requested_activity(snapshot, request)),
        "/api/item/log" => item_log::handle(snapshot, request),
        "/api/item" => {
            let served_at = now_unix();
            match item_from_query(snapshot, &request.query) {
                Ok(Some(Item::Updater(entry))) => {
                    Response::json(&ItemResponseDto::Updater(ItemUpdaterResponseDto {
                        snapshot_at: snapshot.snapshot_at,
                        served_at,
                        obs_build: builds::summary(entry, served_at).map(ObsBuildSummaryDto::from),
                        kind: UpdaterKindDto,
                        item: Box::new(served_entry(entry, config)),
                        ocr: OcrViewDto::from(ocr::View::new(entry)),
                        comparison: comparison_view_dto(entry),
                    }))
                }
                Ok(Some(Item::Reviewer(record))) => {
                    Response::json(&ItemResponseDto::Review(ItemReviewResponseDto {
                        snapshot_at: snapshot.snapshot_at,
                        served_at,
                        obs_build: None,
                        kind: ReviewKindDto,
                        item: Box::new(served_review(record)),
                    }))
                }
                Ok(None) => Response::not_found(true),
                Err(ItemLookupError::Ambiguous) => Response::ambiguous_item(true),
                Err(ItemLookupError::BadRequest) => Response::bad_request(true),
            }
        }
        _ => Response::not_found_route(true),
    }
}

#[cfg(test)]
pub(crate) use tests::get_for_test;
#[cfg(test)]
pub(crate) use tests::watch_test_cycle;

#[cfg(test)]
mod tests {
    mod ocr;
    mod worker_controls;

    use super::*;
    use crate::dispatcher::ForgeDispatchCounts;
    use crate::observer::TokenAttribution;
    use crate::queue::{
        DedupChecks, HandoffKind, HandoffProgress, HandoffRecord, ItemLock, PendingFiling,
    };
    use crate::review_queue::ReviewAction;
    use crate::target::Target;
    use std::collections::BTreeMap;

    /// Route one request in tests through the daemon API route.
    #[allow(clippy::too_many_arguments)]
    fn route_dispatch(
        request: &HttpRequest,
        dashboard: &DashboardSnapshot,
        panel: &BudgetPanel,
        config: &Config,
        scan_cache: &mut ScanCache,
        config_path: &str,
        queue: &Mutex<Queue>,
        queue_path: &str,
        published: &ArcSwap<PublishedState>,
        dry_run_override: Option<bool>,
        remote: Option<SocketAddr>,
    ) -> Response {
        route_api(
            request,
            dashboard,
            panel,
            config,
            None,
            scan_cache,
            config_path,
            queue,
            queue_path,
            published,
            dry_run_override,
            None,
            remote,
            None,
            &crate::worker_broker::BrokerState::default(),
            &SharedModeBoundary::default(),
        )
    }

    fn test_entry(package: &str, kind: UpdateKind) -> QueueEntry {
        QueueEntry::new(package, "1.0", "1.1", "test", &Target::Factory, kind)
    }

    fn test_record(reference: &str, instance: &str) -> ReviewRecord {
        ReviewRecord::new(reference, instance, "gitea", "Some title", "alice", None)
    }

    fn test_filing() -> PendingFiling {
        PendingFiling {
            kind: "submit".to_string(),
            source_project: "home:alice".to_string(),
            source_packages: vec!["delta".to_string()],
            target_project: "openSUSE:Factory".to_string(),
            target_releaseproject: None,
            description: "test filing".to_string(),
            changes_entry: "- test".to_string(),
            cves: Vec::new(),
            tree: "abc123".to_string(),
            identity: Default::default(),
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

    #[test]
    fn obs_build_absence_is_explicit_null_on_both_read_apis() {
        let snapshot = canned_snapshot();
        let config = canned_config();
        let api = |path: &str| {
            let response = route_test(&get(path), &snapshot, &config);
            assert_eq!(response.status, 200);
            serde_json::from_str::<serde_json::Value>(&response.body).unwrap()
        };
        let list = api("/api/queue");
        let rows = list["rows"].as_array().unwrap();
        assert!(!rows.is_empty());
        for row in rows {
            assert_eq!(row.get("obs_build"), Some(&serde_json::Value::Null));
        }
        for path in [
            "/api/item?kind=updater&package=alpha",
            "/api/item?kind=review&ref=obs:1",
        ] {
            assert_eq!(api(path).get("obs_build"), Some(&serde_json::Value::Null));
        }
    }

    #[test]
    fn obs_build_current_spawn_controls_attribution_and_public_links() {
        let mut entry = test_entry("foo", UpdateKind::Routine);
        entry.obs_build = Some(serde_json::from_value(serde_json::json!({
            "run_id":"run","instance":"default","project":"branch","package":"renamed",
            "revision":"a".repeat(32),"observed_at":120,"checked_at":120,"submitted_at":110,
            "rows":[],"omitted":1,"incomplete":false,"url":"https://build.opensuse.org/package/show/branch/renamed",
            "counts":{"failed":1,"running":0,"pending":0,"unknown":0,"succeeded":0}
        })).unwrap());
        assert!(builds::package_url(&entry).is_some());
        let mut snapshot = canned_snapshot();
        snapshot.reviews.clear();
        snapshot.entries = (0..=PAGE_SIZE)
            .rev()
            .map(|n| {
                let mut item = entry.clone();
                item.package = format!("pkg-{n:03}");
                item.obs_build.as_mut().unwrap().run_id = item.package.clone();
                item
            })
            .collect();
        let config = canned_config();
        let rows = filtered_sorted_rows_at(&snapshot, &config, &ListQuery::default(), 120);
        assert!(rows.iter().all(|row| row.obs_build.is_none()));
        let response = route_test(&get("/api/queue?page=2"), &snapshot, &config);
        let json: serde_json::Value = serde_json::from_str(&response.body).unwrap();
        assert_eq!(json["shown"], 1);
        let row = &json["rows"][0];
        assert_eq!(row["obs_build"]["run_id"], row["handle"]);
        assert!(row.get("entry_index").is_none());
        let mut spawn = crate::queue::SpawnRecord::new("run", "cid", "worker", "unused");
        let target = serde_json::json!({"instance":"default","project":"branch","package":"renamed","server":"a".repeat(64)});
        spawn.build_target = Some(serde_json::from_value(target.clone()).unwrap());
        entry.spawn_record = Some(spawn.clone());
        assert!(builds::summary(&entry, 120).is_some());
        assert!(builds::package_url(&entry).is_none());
        let future = builds::summary(&entry, 119).unwrap();
        assert_eq!(future.age_secs, 0);
        assert!(future.stale);
        assert!(future.incomplete);
        for key in ["run_id", "instance", "project", "package", "missing"] {
            let mut bad = spawn.clone();
            match key {
                "run_id" => bad.run_id = "other".into(),
                "missing" => bad.build_target = None,
                _ => {
                    let mut t = target.clone();
                    t[key] = "other".into();
                    bad.build_target = Some(serde_json::from_value(t).unwrap());
                }
            }
            entry.spawn_record = Some(bad);
            assert!(builds::summary(&entry, 120).is_none(), "{key}");
        }
    }

    #[test]
    fn obs_build_readers_share_escaped_snapshot_without_worker_access() {
        use crate::worker::{OcrFinding, OcrGrade, OcrVerdict};

        let mut snapshot = canned_snapshot();
        snapshot.snapshot_at = now_unix() - 600;
        let config = canned_config();
        let entry = &mut snapshot.entries[0];
        entry.status = "in_progress".into();
        entry.lock = Some(crate::queue::ItemLock::new("worker", snapshot.snapshot_at));
        entry.pending_filing = None;
        entry.ocr_verdict = Some(
            OcrVerdict::no_go(
                "a".repeat(64),
                "grader".into(),
                None,
                "now".into(),
                vec![OcrFinding {
                    file: "foo.spec".into(),
                    line: 42,
                    grade: OcrGrade::Low,
                    evidence: "unbound finding text".into(),
                }],
            )
            .unwrap(),
        );
        entry.obs_build = Some(
            serde_json::from_value(serde_json::json!({
                "run_id":"run", "instance":"default", "project":"home:me:branch",
                "package":"renamed", "revision":"abcd", "observed_at":snapshot.snapshot_at-90,
                "rows":[{"repository":"<script>","arch":"x86_64","state":"failed"}],
                "omitted":2, "incomplete":true, "url":"javascript:alert(1)",
                "counts":{"failed":1,"running":2,"succeeded":0,"unknown":0,"pending":0},
                "checked_at":snapshot.snapshot_at,"submitted_at":1
            }))
            .unwrap(),
        );
        let item = format!("item?kind=updater&package={}", entry.package);
        for _ in 0..20 {
            let json: serde_json::Value = serde_json::from_str(
                &route_test(&get(&format!("/api/{item}")), &snapshot, &config).body,
            )
            .unwrap();
            assert_eq!(json["snapshot_at"], snapshot.snapshot_at);
            assert!(json["obs_build"]["age_secs"].as_u64().unwrap() >= 690);
            assert_eq!(json["obs_build"]["revision"], "abcd");
            assert_eq!(json["ocr"]["findings"][0]["line"], 42);
            assert!(!json.to_string().contains("unbound finding text"));
            assert_eq!(json["obs_build"]["unbound_progress"], true);
            assert_eq!(json["obs_build"]["counts"]["failed"], 1);
            assert_eq!(
                json["item"]["obs_build"]["rows"][0]["repository"],
                "<script>"
            );
        }
        let b = snapshot.entries[0].obs_build.as_mut().unwrap();
        b.incomplete = false;
        b.counts.failed = 0;
        let observed_at = b.observed_at;
        assert!(
            !builds::summary(&snapshot.entries[0], observed_at + 300)
                .unwrap()
                .stale
        );
        assert!(
            builds::summary(&snapshot.entries[0], observed_at + 301)
                .unwrap()
                .stale
        );
        let api = |path: &str| -> serde_json::Value {
            serde_json::from_str(&route_test(&get(path), &snapshot, &config).body).unwrap()
        };
        let list = api("/api/queue");
        let row = list["rows"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["obs_build"].is_object())
            .unwrap();
        let detail = api(&format!("/api/{item}"));
        for view in [row, &detail] {
            for field in ["run_id", "instance", "project", "package"] {
                assert_eq!(view["obs_build"][field], detail["item"]["obs_build"][field]);
            }
            assert_eq!(view["obs_build"]["revision"], "abcd");
            assert_eq!(view["obs_build"]["observed_at"], observed_at);
            assert_eq!(view["obs_build"]["stale"], true);
            assert!(view["obs_build"]["age_secs"].as_u64().unwrap() >= 690);
        }
        for (view, build) in [(&list, &row["obs_build"]), (&detail, &detail["obs_build"])] {
            assert_eq!(
                view["served_at"].as_u64().unwrap() - observed_at,
                build["age_secs"]
            );
        }
        for view in [list, detail, api("/api/item?kind=review&ref=obs:1")] {
            assert_eq!(view["snapshot_at"], snapshot.snapshot_at);
            assert!(view["served_at"].is_u64());
        }
        let b = snapshot.entries[0].obs_build.as_mut().unwrap();
        b.counts = Default::default();
        b.rows.clear();
        b.revision = "a".repeat(32);
        b.url = Some("https://build.opensuse.org/package/show/other/renamed".into());
        assert!(builds::package_url(&snapshot.entries[0]).is_none());
        let summary = builds::summary(&snapshot.entries[0], observed_at).unwrap();
        assert!(summary.incomplete);
        assert!(summary.stale);
    }

    /// A canned snapshot covering every queue, every filter axis,
    /// and every store-read section. Updated-ats are small fixed
    /// epoch strings, so the default sort is deterministic.
    fn canned_snapshot() -> QueueSnapshot {
        let mut alpha = test_entry("alpha", UpdateKind::Routine);
        alpha.updated_at = "300".to_string();
        let mut beta = test_entry("beta", UpdateKind::Security);
        beta.updated_at = "100".to_string();
        let mut gamma = test_entry("gamma", UpdateKind::Hotfix);
        gamma.pending_filing = Some(test_filing());
        gamma.updated_at = "200".to_string();
        let mut delta = test_entry("delta", UpdateKind::Routine);
        delta.testing = true;
        delta.pending_filing = Some(test_filing());
        delta.updated_at = "400".to_string();
        let mut epsilon = test_entry("epsilon", UpdateKind::Routine);
        epsilon.status = "escalated".to_string();
        epsilon.escalation_reason = Some("content silence".to_string());
        epsilon.updated_at = "500".to_string();
        let mut zeta = test_entry("zeta", UpdateKind::Routine);
        zeta.updated_at = "600".to_string();

        let mut one = test_record("obs:1", "default");
        one.updated_at = "150".to_string();
        let mut two = test_record("obs:2", "default");
        two.hotfix = true;
        two.status = "escalated".to_string();
        two.escalation_reason = Some("needs a human".to_string());
        two.updated_at = "250".to_string();
        let mut three = test_record("obs:3", "default");
        three.forward_verdict = Some("DUE".to_string());
        three.updated_at = "350".to_string();
        let mut four = test_record("obs:4", "default");
        // Self-filed, so the lapsed cooldown counts as expired:
        // the needs-human and expired-render tests pin that state.
        four.self_filed = true;
        four.cooldown_until = Some((now_unix() - 60).to_string());
        four.updated_at = "450".to_string();
        let mut five = test_record("obs:5", "default");
        five.lock = Some(ItemLock::new("worker-1", now_unix()));
        five.updated_at = "550".to_string();
        let mut six = test_record("obs:6", "gone");
        six.status = "terminal".to_string();
        six.updated_at = "650".to_string();
        let mut seven = test_record("obs:7", "gone");
        seven.updated_at = "700".to_string();
        let mut eight = test_record("obs:8", "default");
        eight.reference = "obs:123".to_string();
        eight.updated_at = "800".to_string();
        let mut nine = test_entry("theta", UpdateKind::Routine);
        nine.sr_id = Some("456".to_string());
        nine.updated_at = "900".to_string();

        QueueSnapshot {
            batches: Vec::new(),
            shadow: false,
            entries: vec![alpha, beta, gamma, delta, epsilon, zeta, nine],
            reviews: vec![one, two, three, four, five, six, seven, eight],
            check_instance: None,
            update_checks: vec![],
            outcomes: Default::default(),
            last_cycle_dispatch: Some(LastCycleDispatch {
                at: "1700000000".to_string(),
                by_forge: BTreeMap::from([(
                    "obs/default".to_string(),
                    ForgeDispatchCounts {
                        dispatched: 2,
                        skipped: 1,
                        cap_stopped: 0,
                    },
                )]),
                cap_stopped: 0,
            }),
            hygiene_watched: HashSet::from(["zeta".to_string()]),
            srs_filed_today: 0,
            reserved_sr_slots: 0,
            snapshot_at: 1_700_000_000,
        }
    }

    fn canned_config() -> Config {
        Config::default()
    }

    fn handles(rows: &[QueueRow]) -> Vec<&str> {
        rows.iter().map(|row| row.handle.as_str()).collect()
    }

    fn get(path: &str) -> HttpRequest {
        let (path, query) = match path.split_once('?') {
            Some((path, query)) => (path, query),
            None => (path, ""),
        };
        HttpRequest {
            update_check_v1: false,
            worker_protocol: false,
            authorization: None,
            cookie: None,
            csrf_token: None,
            forwarded_proto: None,
            method: "GET".to_string(),
            path: path.to_string(),
            query: parse_query(query),
            body: Vec::new(),
            content_type: None,
            loopback_trusted: false,
            forwarded_present: false,
            origin_null: false,
        }
    }

    /// Build a priority-mutation request in tests: a POST to
    /// `/api/priority` with a JSON body (Content-Type:
    /// `application/json`).
    fn post_priority(body: &str) -> HttpRequest {
        HttpRequest {
            update_check_v1: false,
            worker_protocol: false,
            authorization: None,
            cookie: None,
            csrf_token: None,
            forwarded_proto: None,
            method: "POST".to_string(),
            path: "/api/priority".to_string(),
            query: Vec::new(),
            body: body.as_bytes().to_vec(),
            content_type: Some("application/json".to_string()),
            loopback_trusted: false,
            forwarded_present: false,
            origin_null: false,
        }
    }

    /// Build a priority-mutation request with an explicit
    /// `Content-Type` (None = the header is absent).
    fn post_priority_content_type(body: &str, content_type: Option<&str>) -> HttpRequest {
        HttpRequest {
            update_check_v1: false,
            worker_protocol: false,
            authorization: None,
            cookie: None,
            csrf_token: None,
            forwarded_proto: None,
            method: "POST".to_string(),
            path: "/api/priority".to_string(),
            query: Vec::new(),
            body: body.as_bytes().to_vec(),
            content_type: content_type.map(str::to_string),
            loopback_trusted: false,
            forwarded_present: false,
            origin_null: false,
        }
    }

    /// Route a priority mutation in tests, with an explicit
    /// config file and peer address: the production route with
    /// the mutation's inputs made explicit.
    /// The live queue mirrors the snapshot: the steady state, in
    /// which the published snapshot is the queue copy the last
    /// cycle-end publish took.
    fn route_priority_test(
        request: &HttpRequest,
        snapshot: &QueueSnapshot,
        config: &Config,
        config_path: &str,
        remote: Option<SocketAddr>,
    ) -> Response {
        route_priority_test_with_live(
            request,
            snapshot,
            &snapshot.entries,
            &snapshot.reviews,
            config,
            config_path,
            remote,
        )
    }

    /// Route a priority mutation in tests against an explicit
    /// live queue: the entries and records the live queue holds,
    /// which may differ from the snapshot — a handle added this
    /// cycle, or decided away — so the lookup's source is pinned.
    #[allow(clippy::too_many_arguments)]
    fn route_priority_test_with_live(
        request: &HttpRequest,
        snapshot: &QueueSnapshot,
        live_entries: &[QueueEntry],
        live_records: &[ReviewRecord],
        config: &Config,
        config_path: &str,
        remote: Option<SocketAddr>,
    ) -> Response {
        let (queue, dir) = live_queue_for(live_entries, live_records);
        let response =
            route_priority_on_queue(request, snapshot, &queue, config, config_path, remote);
        drop(queue);
        drop(dir);
        response
    }

    /// A live queue holding the given entries and records, on a
    /// temp store: the queue a priority test routes against.
    fn live_queue_for(
        entries: &[QueueEntry],
        records: &[ReviewRecord],
    ) -> (Mutex<Queue>, crate::test_support::TestTempDir) {
        let dir = crate::test_support::test_tempdir().unwrap();
        let path = dir.path().join("queue.json");
        let mut queue = Queue::open(path.to_str().unwrap()).unwrap();
        let dry_run = DryRun::new(false);
        for entry in entries {
            queue
                .add(entry.clone(), DedupChecks::none(), &dry_run)
                .unwrap();
        }
        queue.reviews_mut().extend(records.iter().cloned());
        (Mutex::new(queue), dir)
    }

    /// Route a priority mutation in tests against a caller-held
    /// live queue: the production route with the mutation's
    /// inputs made explicit, so a test can hold the queue lock
    /// across the route and pin the snapshot fallback.
    fn route_priority_on_queue(
        request: &HttpRequest,
        snapshot: &QueueSnapshot,
        queue: &Mutex<Queue>,
        config: &Config,
        config_path: &str,
        remote: Option<SocketAddr>,
    ) -> Response {
        let dashboard = dashboard_for(snapshot, &canned_budget());
        let panel = BudgetPanel::from_snapshots(&dashboard, config, None);
        let published = ArcSwap::from_pointee(PublishedState::default());
        route_dispatch(
            request,
            &dashboard,
            &panel,
            config,
            &mut ScanCache::default(),
            config_path,
            queue,
            "",
            &published,
            None,
            remote,
        )
    }

    fn loopback_addr() -> SocketAddr {
        "127.0.0.1:54321".parse().unwrap()
    }

    fn remote_addr() -> SocketAddr {
        "192.0.2.1:54321".parse().unwrap()
    }

    /// A priority mutation through the route, over a temp config
    /// file: the response plus the file's text after the call.
    fn post_priority_on_temp_config(
        body: &str,
        initial: &str,
        remote: Option<SocketAddr>,
    ) -> (Response, String, crate::test_support::TestTempDir) {
        let snapshot = canned_snapshot();
        post_priority_on_temp_config_with_live(
            body,
            initial,
            &snapshot,
            &snapshot.entries,
            &snapshot.reviews,
            remote,
        )
    }

    /// A priority mutation through the route, over a temp config
    /// file, against an explicit live queue: the response plus
    /// the file's text after the call. The snapshot and the live
    /// queue may differ, so the lookup's source is pinned.
    fn post_priority_on_temp_config_with_live(
        body: &str,
        initial: &str,
        snapshot: &QueueSnapshot,
        live_entries: &[QueueEntry],
        live_records: &[ReviewRecord],
        remote: Option<SocketAddr>,
    ) -> (Response, String, crate::test_support::TestTempDir) {
        let dir = crate::test_support::test_tempdir().unwrap();
        let path = dir.path().join("config.yaml");
        std::fs::write(&path, initial).unwrap();
        let response = route_priority_test_with_live(
            &post_priority(body),
            snapshot,
            live_entries,
            live_records,
            &canned_config(),
            path.to_str().unwrap(),
            remote,
        );
        let text = std::fs::read_to_string(&path).unwrap();
        (response, text, dir)
    }

    /// Route one request in tests, with a fresh scan cache: the
    /// production route takes the cache the server thread owns.
    fn route_test(request: &HttpRequest, snapshot: &QueueSnapshot, config: &Config) -> Response {
        route_test_with_budget(request, snapshot, &canned_budget(), config)
    }

    /// The exact key set of one JSON object body: the golden
    /// shape the browser JS reads. DTO deserialization alone
    /// tolerates extra fields, so the contract tests pin the
    /// keys too — a handler field rename, drop, or addition
    /// fails here instead of in the browser.
    fn assert_exact_keys(value: &serde_json::Value, expected: &[&str]) {
        let mut keys: Vec<&str> = value
            .as_object()
            .unwrap_or_else(|| panic!("not an object: {value}"))
            .keys()
            .map(String::as_str)
            .collect();
        keys.sort_unstable();
        let mut expected = expected.to_vec();
        expected.sort_unstable();
        assert_eq!(keys, expected, "body was: {value}");
    }

    #[test]
    fn mutation_response_bodies_deserialize_into_their_dtos() {
        use crate::api_dto::{DecideResponse, ErrorDto, PriorityResponse, ReviewDecideResponse};
        // Priority, known and unknown handle (the warning leg).
        let (response, _text, _dir) = post_priority_on_temp_config(
            r#"{"handle":"alpha","priority":"security"}"#,
            "",
            Some(loopback_addr()),
        );
        assert_eq!(response.status, 200);
        let dto: PriorityResponse = serde_json::from_str(&response.body).unwrap();
        assert_eq!(dto.handle, "alpha");
        assert_eq!(dto.priority, "security");
        assert_eq!(dto.effective, "security");
        assert_eq!(dto.next_cycle_within_secs, 600);
        assert_eq!(dto.warning, None);
        assert_exact_keys(
            &serde_json::from_str(&response.body).unwrap(),
            &["handle", "priority", "effective", "next_cycle_within_secs"],
        );
        let (response, _text, _dir) = post_priority_on_temp_config(
            r#"{"handle":"not-queued","priority":"hotfix"}"#,
            "",
            Some(loopback_addr()),
        );
        let dto: PriorityResponse = serde_json::from_str(&response.body).unwrap();
        assert_eq!(
            dto.warning.as_deref(),
            Some("no current item matches this handle")
        );
        assert_exact_keys(
            &serde_json::from_str(&response.body).unwrap(),
            &[
                "handle",
                "priority",
                "effective",
                "next_cycle_within_secs",
                "warning",
            ],
        );

        // Decide, fingerprint-bound: the fingerprint echoes back.
        let (queue, _dir, _path) = decide_test_queue();
        let response = route_decide_test(
            &post_decide(
                "/api/decide",
                r#"{"package":"esc-pkg","fingerprint":"build:why?","decision":"retry","decided_by":"tom"}"#,
            ),
            &queue,
            &live_config(),
            None,
            Some(loopback_addr()),
        );
        assert_eq!(response.status, 200, "{}", response.body);
        let dto: DecideResponse = serde_json::from_str(&response.body).unwrap();
        assert_eq!(dto.package, "esc-pkg");
        assert_eq!(dto.fingerprint.as_deref(), Some("build:why?"));
        assert_eq!(dto.decision_revision, None);
        assert_eq!(dto.outcome, "unparked");
        assert!(dto.recorded && !dto.dry_run);
        assert_exact_keys(
            &serde_json::from_str(&response.body).unwrap(),
            &[
                "package",
                "fingerprint",
                "decision",
                "decided_by",
                "outcome",
                "recorded",
                "dry_run",
                "next_cycle_within_secs",
            ],
        );

        // Decide, revision-bound: the revision echoes, the raw
        // fingerprint never does.
        let (queue, _dir, _path) = decide_test_queue();
        let revision =
            decision_revision_of(queue.lock().unwrap().find("esc-pkg").unwrap()).unwrap();
        let body = format!(
            r#"{{"package":"esc-pkg","instance":"","decision_revision":"{revision}","decision":"retry","decided_by":"tom"}}"#
        );
        let response = route_decide_test(
            &post_decide("/api/decide", &body),
            &queue,
            &live_config(),
            None,
            Some(loopback_addr()),
        );
        assert_eq!(response.status, 200, "{}", response.body);
        let dto: DecideResponse = serde_json::from_str(&response.body).unwrap();
        assert_eq!(dto.decision_revision.as_deref(), Some(revision.as_str()));
        assert_eq!(dto.fingerprint, None);
        assert_exact_keys(
            &serde_json::from_str(&response.body).unwrap(),
            &[
                "package",
                "decision_revision",
                "decision",
                "decided_by",
                "outcome",
                "recorded",
                "dry_run",
                "next_cycle_within_secs",
            ],
        );

        // Review-decide: a namespace mismatch is 409, then live
        // records on the same record.
        let (queue, _dir, _path) = decide_test_queue();
        let response = route_decide_test(
            &post_decide(
                "/api/review-decide",
                r#"{"instance":"default","reference":"obs:9","decision":"approved"}"#,
            ),
            &queue,
            &live_config(),
            Some(true),
            Some(loopback_addr()),
        );
        assert_eq!(response.status, 409, "{}", response.body);
        let response = route_decide_test(
            &post_decide(
                "/api/review-decide",
                r#"{"instance":"default","reference":"obs:9","decision":"approved"}"#,
            ),
            &queue,
            &live_config(),
            None,
            Some(loopback_addr()),
        );
        assert_eq!(response.status, 200, "{}", response.body);
        let dto: ReviewDecideResponse = serde_json::from_str(&response.body).unwrap();
        assert_eq!(dto.instance, "default");
        assert_eq!(dto.reference, "obs:9");
        assert_eq!(dto.decision, "approved");
        assert_eq!(dto.outcome, "recorded");
        assert!(dto.recorded);
        assert!(!dto.dry_run);
        assert_exact_keys(
            &serde_json::from_str(&response.body).unwrap(),
            &[
                "instance",
                "reference",
                "decision",
                "outcome",
                "recorded",
                "dry_run",
                "next_cycle_within_secs",
            ],
        );

        // The error body every /api/* refusal serves.
        let response = route_decide_test(
            &post_decide("/api/decide", "{}"),
            &queue,
            &live_config(),
            None,
            Some(loopback_addr()),
        );
        assert_eq!(response.status, 400);
        let dto: ErrorDto = serde_json::from_str(&response.body).unwrap();
        assert_eq!(dto.error, "bad request");
        assert_exact_keys(&serde_json::from_str(&response.body).unwrap(), &["error"]);
    }

    #[test]
    fn queue_response_body_deserializes_into_its_dto() {
        use crate::api_dto::QueueResponseDto;
        let snapshot = canned_snapshot();
        let response = route_test(&get("/api/queue"), &snapshot, &canned_config());
        assert_eq!(response.status, 200);
        let dto: QueueResponseDto = serde_json::from_str(&response.body).unwrap();
        // The fields dashboard.html validates and renders.
        assert_eq!(dto.shown, dto.rows.len());
        assert!(dto.total >= dto.shown);
        assert!(dto.page >= 1);
        let alpha = dto.rows.iter().find(|row| row.handle == "alpha").unwrap();
        assert_eq!(alpha.title, "alpha");
        assert_eq!(alpha.queue, "updater");
        assert!(!alpha.is_record);
        assert_eq!(alpha.priority, crate::config::Priority::Routine);
        assert!(alpha.obs_build.is_none());
        let value: serde_json::Value = serde_json::from_str(&response.body).unwrap();
        assert_exact_keys(
            &value,
            &[
                "snapshot_at",
                "served_at",
                "total",
                "shown",
                "page",
                "rows",
                "cycle",
                "poll",
            ],
        );
        assert_exact_keys(
            &value["cycle"],
            &["in_progress", "started_at", "finished_at"],
        );
        assert_exact_keys(
            &value["rows"][0],
            &[
                "handle",
                "title",
                "author",
                "instance",
                "queue",
                "is_record",
                "state",
                "phase",
                "stale",
                "ask",
                "kind",
                "priority",
                "priority_overridden",
                "updated_at",
                "cooldown_expired",
                "lock_holder",
                "lock_step",
                "cooldown_remaining_secs",
                "grace_remaining_secs",
                "obs_build",
            ],
        );

        // A present OBS summary keeps its nested shape.
        let mut entry = test_entry("foo", UpdateKind::Routine);
        entry.obs_build = Some(
            serde_json::from_value(serde_json::json!({
                "run_id":"foo","instance":"default","project":"branch","package":"foo",
                "revision":"a".repeat(32),"observed_at":120,"checked_at":120,"submitted_at":110,
                "rows":[],"omitted":1,"incomplete":false,
                "counts":{"failed":1,"running":0,"pending":0,"unknown":0,"succeeded":0}
            }))
            .unwrap(),
        );
        let mut snapshot = canned_snapshot();
        snapshot.reviews.clear();
        snapshot.entries = vec![entry];
        let response = route_test(&get("/api/queue"), &snapshot, &canned_config());
        assert_eq!(response.status, 200);
        let dto: QueueResponseDto = serde_json::from_str(&response.body).unwrap();
        let summary = dto.rows[0].obs_build.as_ref().unwrap();
        assert_eq!(summary.run_id, "foo");
        assert_eq!(summary.counts.failed, 1);
        let value: serde_json::Value = serde_json::from_str(&response.body).unwrap();
        assert_exact_keys(
            &value["rows"][0]["obs_build"],
            &[
                "run_id",
                "instance",
                "project",
                "package",
                "unbound_progress",
                "revision",
                "observed_at",
                "counts",
                "age_secs",
                "stale",
                "incomplete",
                "omitted",
            ],
        );
        assert_exact_keys(
            &value["rows"][0]["obs_build"]["counts"],
            &["pending", "running", "succeeded", "failed", "unknown"],
        );
    }

    #[test]
    fn item_response_bodies_deserialize_into_their_dto() {
        use crate::api_dto::ItemResponseDto;
        let snapshot = canned_snapshot();
        let config = canned_config();
        let response = route_test(
            &get("/api/item?kind=updater&package=alpha"),
            &snapshot,
            &config,
        );
        assert_eq!(response.status, 200);
        let dto: ItemResponseDto = serde_json::from_str(&response.body).unwrap();
        let ItemResponseDto::Updater(crate::api_dto::ItemUpdaterResponseDto {
            kind,
            item,
            obs_build,
            ..
        }) = dto
        else {
            panic!("updater arm expected: {}", response.body);
        };
        assert_eq!(kind.as_str(), "updater");
        assert_eq!(item.package, "alpha");
        assert!(obs_build.is_none());
        assert_exact_keys(
            &serde_json::from_str(&response.body).unwrap(),
            &[
                "snapshot_at",
                "served_at",
                "obs_build",
                "kind",
                "item",
                "ocr",
                "comparison",
            ],
        );
        let response = route_test(&get("/api/item?kind=review&ref=obs:1"), &snapshot, &config);
        assert_eq!(response.status, 200);
        let dto: ItemResponseDto = serde_json::from_str(&response.body).unwrap();
        let ItemResponseDto::Review(crate::api_dto::ItemReviewResponseDto {
            kind,
            item,
            obs_build,
            ..
        }) = dto
        else {
            panic!("review arm expected: {}", response.body);
        };
        assert_eq!(kind.as_str(), "review");
        assert_eq!(item.reference, "obs:1");
        assert!(obs_build.is_none());
        assert_exact_keys(
            &serde_json::from_str(&response.body).unwrap(),
            &["snapshot_at", "served_at", "obs_build", "kind", "item"],
        );
    }

    #[test]
    fn activity_response_body_deserializes_into_its_dto() {
        let snapshot = canned_snapshot();
        let response = route_test(&get("/api/activity?range=7"), &snapshot, &canned_config());
        assert_eq!(response.status, 200);
        let dto: crate::api_dto::ActivityStats = serde_json::from_str(&response.body).unwrap();
        assert_eq!(dto.days, 7);
        assert_eq!(dto.per_day.len(), 7);
    }

    #[test]
    fn budget_response_body_deserializes_into_its_dto() {
        use crate::api_dto::BudgetResponseDto;
        let snapshot = canned_snapshot();
        let response = route_test(&get("/api/budget"), &snapshot, &canned_config());
        assert_eq!(response.status, 200);
        let dto: BudgetResponseDto = serde_json::from_str(&response.body).unwrap();
        assert_eq!(
            serde_json::to_value(dto.package_coverage.unattributed_estimates).unwrap(),
            serde_json::Value::Null
        );
        assert!(serde_json::from_str::<AlwaysNull>("null").is_ok());
        assert!(serde_json::from_str::<AlwaysNull>("{}").is_err());
        assert!(serde_json::from_str::<AlwaysNull>("0").is_err());
        assert_eq!(dto.month, "2026-12");
        assert_eq!(dto.spent_month.tokens, 1_000);
        assert_eq!(dto.spent_month.micros, 2_000_000);
        assert_eq!(dto.month_caps.tokens, Some(100_000));
        assert_eq!(dto.pacing.days_remaining, 20);
        assert_eq!(dto.review_action_caps.len(), 4);
        let value: serde_json::Value = serde_json::from_str(&response.body).unwrap();
        assert_exact_keys(
            &value,
            &[
                "snapshot_at",
                "queue_snapshot_at",
                "month",
                "spent_month",
                "month_caps",
                "spent_today",
                "attribution_today",
                "attribution_month",
                "package_totals",
                "package_coverage",
                "daily_allowances",
                "pacing",
                "reserved",
                "review_action_caps",
                "review_action_total",
                "daily_sr_cap",
                "last_cycle",
                "warning",
                "config_warning",
            ],
        );
        assert_exact_keys(&value["spent_month"], &["tokens", "micros"]);
        assert_exact_keys(
            &value["pacing"],
            &["remaining_tokens", "remaining_micros", "days_remaining"],
        );
        assert_exact_keys(&value["package_totals"], &["today", "month"]);
        assert_exact_keys(
            &value["package_coverage"],
            &["scope", "unattributed_estimates", "today", "month"],
        );
        assert_exact_keys(
            &value["package_coverage"]["today"],
            &[
                "status",
                "has_overflow",
                "has_unknown",
                "page",
                "page_size",
                "rows_paged",
                "packages",
                "overflow_packages",
                "unknown_packages",
                "rows",
            ],
        );
        assert_exact_keys(
            &value["review_action_caps"][0],
            &["kind", "used", "day_cap", "cap_reached"],
        );
        assert_exact_keys(
            &value["review_action_total"],
            &["used", "day_cap", "cap_reached"],
        );
        assert_exact_keys(
            &value["daily_sr_cap"],
            &["filed_today", "cap", "cap_reached"],
        );

        // An attribution row on a paged read carries the overflow
        // flag the unpaged shape omits.
        let mut panel = canned_panel(&snapshot, &canned_config());
        panel.snapshot.attribution_today.push(TokenAttribution {
            package: "alpha".to_string(),
            step: "validate".to_string(),
            model: "model-a".to_string(),
            backend: "opencode".to_string(),
            input: 100,
            output: 200,
            cache_read: 300,
            cache_write: 400,
            cost_micros: 1_234,
            overflow: Some(true),
            overflow_unknown: false,
        });
        panel.snapshot.attribution_today.push(TokenAttribution {
            package: "beta".to_string(),
            step: "validate".to_string(),
            model: "model-a".to_string(),
            backend: "opencode".to_string(),
            input: 10,
            output: 20,
            cache_read: 30,
            cache_write: 40,
            cost_micros: 123,
            overflow: Some(false),
            overflow_unknown: false,
        });
        let body = serde_json::to_string(&budget_response(&panel, &parse_query("page=1"))).unwrap();
        let dto: BudgetResponseDto = serde_json::from_str(&body).unwrap();
        assert_eq!(dto.attribution_today.len(), 2);
        assert!(dto.attribution_today[0].overflow);
        assert!(!dto.attribution_today[0].overflow_unknown);
        // The overflow package leaves the exact totals and
        // names itself in the coverage metadata instead.
        assert_eq!(dto.package_coverage.today.overflow_packages, ["alpha"]);
        assert_eq!(dto.package_totals.today[0].package, "beta");
        let value: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_exact_keys(
            &value["attribution_today"][0],
            &[
                "package",
                "step",
                "model",
                "backend",
                "input",
                "output",
                "cache_read",
                "cache_write",
                "cost_micros",
                "overflow",
            ],
        );
        assert_exact_keys(
            &value["package_totals"]["today"][0],
            &[
                "package",
                "input",
                "output",
                "cache_read",
                "cache_write",
                "cost_micros",
            ],
        );

        // A present last-cycle dispatch keeps its nested shape.
        panel.last_cycle = Some(LastCycleDispatch {
            at: "1700000300".to_string(),
            by_forge: BTreeMap::from([(
                "obs/default".to_string(),
                ForgeDispatchCounts {
                    dispatched: 3,
                    skipped: 1,
                    cap_stopped: 2,
                },
            )]),
            cap_stopped: 2,
        });
        let body = serde_json::to_string(&budget_response(&panel, &[])).unwrap();
        let dto: BudgetResponseDto = serde_json::from_str(&body).unwrap();
        assert_eq!(dto.last_cycle.as_ref().unwrap().cap_stopped, 2);
        let value: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_exact_keys(&value["last_cycle"], &["at", "by_forge", "cap_stopped"]);
        assert_exact_keys(
            &value["last_cycle"]["by_forge"]["obs/default"],
            &["dispatched", "skipped", "cap_stopped"],
        );
    }

    #[test]
    fn update_check_route_requires_post_and_a_verified_peer() {
        let mut request = get("/api/update-check");
        let snapshot = canned_snapshot();
        let config = canned_config();
        // route_test has no verified peer: the topology
        // refusal outranks the method advice, as on scope.
        assert_eq!(route_test(&request, &snapshot, &config).status, 403);
        request.method = "POST".into();
        request.content_type = Some("application/json".into());
        request.update_check_v1 = true;
        assert_eq!(route_test(&request, &snapshot, &config).status, 403);
    }

    #[test]
    fn metrics_route_serves_the_published_shape_and_rejects_non_get() {
        let snapshot = canned_snapshot();
        let config = canned_config();
        let mut dashboard = dashboard_for(&snapshot, &canned_budget());
        dashboard.efficiency_metrics = EfficiencyMetricsDto {
            cycle: 3,
            started_unix: 1_700_000_000,
            cycle_started_unix: 1_700_000_100,
            stages: BTreeMap::from([(
                "collect".to_string(),
                crate::api_dto::StageStatsDto {
                    count: 2,
                    total_ms: 30,
                    avg_ms: 15,
                    max_ms: 20,
                    min_ms: 10,
                    last_ms: 20,
                    last_unix: 1_700_000_100,
                    cycle_max_ms: 20,
                },
            )]),
        };
        let panel = BudgetPanel::from_snapshots(&dashboard, &config, None);
        let dir = crate::test_support::test_tempdir().unwrap();
        let path = dir.path().join("queue.json");
        let queue = Mutex::new(Queue::open(path.to_str().unwrap()).unwrap());
        let published = ArcSwap::from_pointee(PublishedState::default());
        let route = |request: &HttpRequest| {
            route_dispatch(
                request,
                &dashboard,
                &panel,
                &config,
                &mut ScanCache::default(),
                "config.yaml",
                &queue,
                path.to_str().unwrap(),
                &published,
                None,
                None,
            )
        };
        let response = route(&get("/api/metrics"));
        assert_eq!(response.status, 200);
        let body: serde_json::Value = serde_json::from_str(&response.body).unwrap();
        assert_eq!(body["cycle"], 3);
        assert_eq!(body["started_unix"], 1_700_000_000);
        assert_eq!(body["stages"]["collect"]["count"], 2);
        assert_eq!(body["stages"]["collect"]["avg_ms"], 15);
        assert_eq!(body["stages"]["collect"]["cycle_max_ms"], 20);
        let mut post = get("/api/metrics");
        post.method = "POST".into();
        assert_eq!(route(&post).status, 405);
    }

    #[test]
    fn metrics_before_first_publication_is_live_after_is_published() {
        use std::io::{Read, Write};
        use std::net::{TcpListener, TcpStream};
        let (queue, _dir, path) = decide_test_queue();
        let observer = test_observer(path.to_str().unwrap());
        // Nothing published yet: the startup seed has not run.
        let state = Arc::new(ApiState {
            queue: Arc::new(queue),
            observer: Arc::clone(&observer),
            published: ArcSwap::from_pointee(PublishedState::default()),
            config_path: "config.yaml".to_string(),
            queue_path: path.to_str().unwrap().to_string(),
            dry_run_override: None,
            testing_override: None,
            mode_boundary: SharedModeBoundary::default(),
            broker_state: Arc::default(),
            metrics: Arc::new(crate::metrics::Metrics::new()),
            mutation_token: None,
        });
        assert!(state.read_published().is_none());
        state.metrics.begin_cycle();
        state
            .metrics
            .record_observation(crate::metrics::STAGE_COLLECT, 5, now_unix());
        let mut fallback = FallbackCache::default();
        let mut config = live_config();
        let mut config_cache = ConfigCache::default();
        let mut scan_cache = ScanCache::default();
        let mut request = || -> serde_json::Value {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = listener.local_addr().unwrap();
            let mut client = TcpStream::connect(addr).unwrap();
            client
                .set_read_timeout(Some(Duration::from_secs(10)))
                .unwrap();
            client
                .write_all(b"GET /api/metrics HTTP/1.1\r\n\r\n")
                .unwrap();
            let (mut server_stream, _) = listener.accept().unwrap();
            handle_connection(
                &mut server_stream,
                &state,
                &mut fallback,
                &mut config,
                &mut config_cache,
                &mut scan_cache,
            );
            drop(server_stream);
            let mut response = String::new();
            client.read_to_string(&mut response).unwrap();
            assert!(response.starts_with("HTTP/1.1 200"));
            serde_json::from_str(response.split("\r\n\r\n").nth(1).unwrap()).unwrap()
        };
        // Before the first publication the fallback take serves
        // a live snapshot: the collect observation is already
        // counted, with no publish in between, and a second
        // request after another observation counts it too —
        // per-request freshness, not a cached fallback value.
        let body = request();
        assert_eq!(body["stages"]["collect"]["count"], 1);
        state
            .metrics
            .record_observation(crate::metrics::STAGE_COLLECT, 6, now_unix());
        let body = request();
        assert_eq!(body["stages"]["collect"]["count"], 2);
        // After the first publication the published snapshot is
        // served as of that publish: a later observation lags
        // until the next publish.
        {
            let queue = state.queue.lock().unwrap();
            let observer = observer.lock().unwrap();
            state.publish(
                &queue,
                &observer,
                None,
                CycleStatus::default(),
                state.load_releaser_audit(queue.is_shadow()),
            );
        }
        state
            .metrics
            .record_observation(crate::metrics::STAGE_COLLECT, 7, now_unix());
        let body = request();
        assert_eq!(body["stages"]["collect"]["count"], 2);
        {
            let queue = state.queue.lock().unwrap();
            let observer = observer.lock().unwrap();
            state.publish(
                &queue,
                &observer,
                None,
                CycleStatus::default(),
                state.load_releaser_audit(queue.is_shadow()),
            );
        }
        let body = request();
        assert_eq!(body["stages"]["collect"]["count"], 3);
    }

    #[test]
    fn connection_records_api_request_stage_that_never_wins_slowest_step() {
        use std::io::{Read, Write};
        use std::net::{TcpListener, TcpStream};
        let (state, _dir, _path) = decide_test_state();
        state.metrics.begin_cycle();
        state
            .metrics
            .record_observation(crate::metrics::STAGE_COLLECT, 5, now_unix());
        state
            .metrics
            .record_observation(crate::metrics::STAGE_API_REQUEST, 999_999, now_unix());
        {
            let queue = state.queue.lock().unwrap();
            let observer = state.observer.lock().unwrap();
            state.publish(
                &queue,
                &observer,
                None,
                CycleStatus::default(),
                state.load_releaser_audit(queue.is_shadow()),
            );
        }
        let request = |raw: &[u8]| -> String {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = listener.local_addr().unwrap();
            let mut client = TcpStream::connect(addr).unwrap();
            client
                .set_read_timeout(Some(Duration::from_secs(10)))
                .unwrap();
            client.write_all(raw).unwrap();
            let (mut server_stream, _) = listener.accept().unwrap();
            let mut config = live_config();
            handle_connection(
                &mut server_stream,
                &state,
                &mut FallbackCache::default(),
                &mut config,
                &mut ConfigCache::default(),
                &mut ScanCache::default(),
            );
            drop(server_stream);
            let mut response = String::new();
            client.read_to_string(&mut response).unwrap();
            response
        };
        let response = request(b"GET /api/metrics HTTP/1.1\r\n\r\n");
        assert!(response.starts_with("HTTP/1.1 200"));
        // Published-state lag is the design: the body carries
        // the api_request count as of the last publish (1), not
        // including this request.
        let body: serde_json::Value =
            serde_json::from_str(response.split("\r\n\r\n").nth(1).unwrap()).unwrap();
        assert_eq!(body["stages"]["api_request"]["count"], 1);
        let response = request(b"POST /api/metrics HTTP/1.1\r\nContent-Length: 0\r\n\r\n");
        assert!(response.starts_with("HTTP/1.1 405"));
        // Early returns record on the same boundary as the
        // normal route: the state method refusal and the log
        // route both count, with the socket write outside the
        // timer for every path.
        let response = request(b"POST /api/state HTTP/1.1\r\nContent-Length: 0\r\n\r\n");
        assert!(response.starts_with("HTTP/1.1 405"));
        let _ = request(b"GET /api/item/log HTTP/1.1\r\n\r\n");
        // Every request recorded the quiet stage on top of the
        // seeded observation, and it never wins slowest-step
        // despite dwarfing the genuine step.
        let snapshot = state.metrics.snapshot();
        assert_eq!(snapshot.stages[crate::metrics::STAGE_API_REQUEST].count, 5);
        assert_eq!(
            snapshot.slowest_step(),
            Some((crate::metrics::STAGE_COLLECT.to_string(), 5))
        );
    }

    pub(crate) fn get_for_test(path: &str, snapshot: &QueueSnapshot) -> String {
        route_test(&get(path), snapshot, &canned_config()).body
    }

    fn route_test_with_budget(
        request: &HttpRequest,
        snapshot: &QueueSnapshot,
        budget: &BudgetTake,
        config: &Config,
    ) -> Response {
        let dashboard = dashboard_for(snapshot, budget);
        let panel = BudgetPanel::from_snapshots(&dashboard, config, None);
        let dir = crate::test_support::test_tempdir().unwrap();
        let path = dir.path().join("queue.json");
        let queue = Mutex::new(Queue::open(path.to_str().unwrap()).unwrap());
        let published = ArcSwap::from_pointee(PublishedState::default());
        let response = route_dispatch(
            request,
            &dashboard,
            &panel,
            config,
            &mut ScanCache::default(),
            "config.yaml",
            &queue,
            path.to_str().unwrap(),
            &published,
            None,
            None,
        );
        drop(queue);
        drop(dir);
        response
    }

    /// A canned budget take for the handler tests: a fixed
    /// snapshot with both caps set, so the panel tests pin
    /// rendered values without a ledger on disk.
    fn canned_budget() -> BudgetTake {
        BudgetTake {
            snapshot: BudgetSnapshot {
                month: "2026-12".to_string(),
                spent_month: (1_000, 2_000_000),
                month_caps: (Some(100_000), Some(50_000_000)),
                spent_today: (100, 200_000),
                daily_allowances: (Some(5_000), Some(2_500_000)),
                reserved: (0, 0),
                pacing: (Some(99_000), Some(48_000_000), 20),
                attribution_today: Vec::new(),
                attribution_month: Vec::new(),
            },
            degraded: None,
            at: 1_700_000_000,
        }
    }

    /// One dashboard take from a snapshot and a budget take, for
    /// the panel tests: the production pair is built in
    /// `handle_connection` from the same two takes.
    fn dashboard_for(snapshot: &QueueSnapshot, budget: &BudgetTake) -> DashboardSnapshot {
        DashboardSnapshot {
            snapshot: Arc::new(snapshot.clone()),
            budget: Arc::new(budget.clone()),
            cycle: CycleStatus::default(),
            poll: None,
            coverage: None,
            review_classification: None,
            releaser_audit: None,
            tool_metrics: ToolMetricsDto::default(),
            efficiency_metrics: EfficiencyMetricsDto::default(),
        }
    }

    fn canned_panel(snapshot: &QueueSnapshot, config: &Config) -> BudgetPanel {
        BudgetPanel::from_snapshots(&dashboard_for(snapshot, &canned_budget()), config, None)
    }

    #[test]
    fn budget_panel_counts_action_usage_on_the_budget_day() {
        let _clock = crate::observer::PinnedToday::pin_at((2026, 12, 16));
        let now = now_unix();
        let mut record = test_record("obs:9", "default");
        record.action_history.push(ReviewAction {
            action: "comment".to_string(),
            id: "c0".to_string(),
            at: (now - 13 * 3600).to_string(),
            fingerprint: "fp-c0".to_string(),
        });
        let mut snapshot = canned_snapshot();
        snapshot.reviews = vec![record];
        snapshot.snapshot_at = now;
        let mut budget = canned_budget();
        budget.at = now - 12 * 3600 - 1800;
        let panel =
            BudgetPanel::from_snapshots(&dashboard_for(&snapshot, &budget), &canned_config(), None);
        assert_eq!(panel.caps[0].used, 1);
        assert_eq!(panel.total_used, 1);
        budget.at = now;
        let panel =
            BudgetPanel::from_snapshots(&dashboard_for(&snapshot, &budget), &canned_config(), None);
        assert_eq!(panel.caps[0].used, 0);
        assert_eq!(panel.total_used, 0);
    }

    #[test]
    fn take_cached_serves_the_cached_take_while_the_lock_is_held() {
        // The shared take/cache discipline, pinned once for both
        // takes: no cached take yet and the lock held means
        // nothing (not a block); a fresh take caches; while the
        // lock is held the cached take is served, the same Arc.
        let mutex = Mutex::new(1u32);
        let mut cached: Option<Arc<String>> = None;
        let guard = mutex.lock().unwrap();
        assert!(take_cached(&mutex, &mut cached, |v| v.to_string()).is_none());
        drop(guard);
        let taken = take_cached(&mutex, &mut cached, |v| v.to_string()).unwrap();
        assert_eq!(&*taken, "1");
        let _guard = mutex.lock().unwrap();
        let served = take_cached(&mutex, &mut cached, |v| v.to_string()).unwrap();
        assert!(Arc::ptr_eq(&taken, &served));
    }

    #[test]
    fn take_cached_takes_from_a_poisoned_mutex() {
        // The poisoned arm of the shared discipline: a poisoned
        // mutex still takes from the inner value and caches it.
        let mutex = std::sync::Arc::new(Mutex::new(2u32));
        let poisoned = std::sync::Arc::clone(&mutex);
        let _ = std::thread::spawn(move || {
            let _guard = poisoned.lock().unwrap();
            panic!("poison the mutex for the test");
        })
        .join();
        let mut cached: Option<Arc<String>> = None;
        let taken = take_cached(&mutex, &mut cached, |v| v.to_string()).unwrap();
        assert_eq!(&*taken, "2");
        assert!(cached.is_some());
    }

    #[test]
    fn json_error_body_escapes_the_message() {
        // The shared error-body home, pinned on a hostile
        // message: a quote and a backslash in the message must
        // round-trip through JSON, never break the shape — every
        // error constructor owns that now.
        let body = Response::json_error_body("bad \"quoted\" \\ request");
        let value: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(value["error"], "bad \"quoted\" \\ request");
    }

    #[test]
    fn json_error_constructors_share_the_body() {
        // Every named error builds its JSON body through the one
        // helper: the bodies parse, carry the message, and the
        // success constructor answers pretty JSON.
        for (error, message) in [
            (Response::bad_request(true), "bad request"),
            (Response::ambiguous_item(true), "ambiguous item"),
            (Response::not_found(true), "no such item"),
            (Response::not_found_route(true), "no such route"),
            (
                Response::method_not_allowed(true),
                "method not allowed, use GET",
            ),
            (
                Response::method_not_allowed_post(true),
                "method not allowed, use POST",
            ),
            (
                Response::unsupported_media_type(true),
                "unsupported media type, use application/json",
            ),
            (Response::forbidden(true), "forbidden"),
            (Response::internal_error(true), "internal error"),
            (Response::payload_too_large(true), "request too large"),
            (
                Response::service_unavailable(true, "no queue snapshot yet"),
                "no queue snapshot yet",
            ),
        ] {
            assert_eq!(error.content_type, "application/json");
            let value: serde_json::Value = serde_json::from_str(error.body.trim()).unwrap();
            assert_eq!(value["error"], message);
        }
        let ok = Response::json(&serde_json::json!({"a": 1}));
        assert_eq!(ok.content_type, "application/json");
        assert_eq!(ok.body, "{\n  \"a\": 1\n}");
    }

    #[test]
    fn method_not_allowed_allow_and_head_render() {
        // One constructor owns status, body and Allow; HEAD
        // rendering strips the body and keeps the GET
        // Content-Length, on 405s and reads alike.
        let response = Response::method_not_allowed_with(
            true,
            "GET, HEAD, POST",
            "method not allowed, use GET or POST",
        );
        assert_eq!(response.allow, Some("GET, HEAD, POST"));
        let rendered = response.render();
        assert_eq!(rendered.matches("Allow:").count(), 1, "{rendered}");
        assert!(rendered.contains("Allow: GET, HEAD, POST\r\n"));
        let head = response.render_head_only(true);
        assert!(head.ends_with("\r\n\r\n"), "{head:?}");
        assert!(
            head.contains(&format!("Content-Length: {}", response.body.len())),
            "{head}"
        );
        assert_eq!(Response::method_not_allowed(true).allow, Some("GET, HEAD"));
        assert_eq!(Response::method_not_allowed_post(true).allow, Some("POST"));
    }

    #[test]
    fn audit_log_limiter_bounds_unauthenticated_lines() {
        let mut limiter = AuditLogLimiter::default();
        let now = Instant::now();
        for _ in 0..AUDIT_LOG_PER_MINUTE {
            assert_eq!(limiter.admit(now), (true, 0));
        }
        assert_eq!(limiter.admit(now), (false, 0));
        assert_eq!(limiter.admit(now), (false, 0));
        // The next window prints again and reports the
        // suppressed count once.
        let later = now + Duration::from_secs(61);
        assert_eq!(limiter.admit(later), (true, 2));
        assert_eq!(limiter.admit(later), (true, 0));
    }

    #[test]
    fn route_table_classification_is_complete() {
        // Every route in the table classifies, and the
        // derived sets include each by construction:
        // Origin-null reads are exactly page/API reads
        // (/api/item/log included), mutations and
        // loopback-only routes never read as Origin-null.
        let all: Vec<&str> = PAGE_READ_ROUTES
            .iter()
            .chain(API_READ_ROUTES)
            .chain(GENERIC_MUTATION_ROUTES)
            .chain(LOOPBACK_ONLY_READ_ROUTES)
            .chain(AUTH_ROUTES)
            .copied()
            .chain(LOOPBACK_ONLY_MUTATION_ROUTES.iter().copied())
            .chain([run_controls::CANCEL, run_controls::RETRY])
            .collect();
        for path in &all {
            let class = route_class(path).unwrap_or_else(|| panic!("unclassified {path}"));
            assert_eq!(
                origin_null_read_path(path),
                matches!(class, RouteClass::PageRead | RouteClass::ApiRead),
                "{path}"
            );
            assert_eq!(
                is_mutation_path(path),
                matches!(
                    class,
                    RouteClass::Mutation | RouteClass::LoopbackOnlyMutation
                ),
                "{path}"
            );
            assert_eq!(
                is_loopback_only_route(path),
                matches!(
                    class,
                    RouteClass::LoopbackOnlyRead | RouteClass::LoopbackOnlyMutation
                ),
                "{path}"
            );
        }
        assert!(origin_null_read_path("/api/item/log"));
        assert_eq!(route_class("/nope"), None);
        // Every loopback-only mutation and the scope read
        // carries a protocol header from the one table;
        // no other route does.
        for path in &all {
            let needs_protocol = route_class(path) == Some(RouteClass::LoopbackOnlyMutation)
                || *path == "/api/scope";
            assert_eq!(
                protocol_header_for_route(path).is_some(),
                needs_protocol,
                "{path}"
            );
        }
    }

    #[test]
    fn method_prefix_survives_fragmented_head() {
        struct Fragmented<'a> {
            chunks: std::collections::VecDeque<&'a [u8]>,
        }
        impl Read for Fragmented<'_> {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                let Some(chunk) = self.chunks.pop_front() else {
                    return Ok(0);
                };
                let n = chunk.len().min(buf.len());
                buf[..n].copy_from_slice(&chunk[..n]);
                if n < chunk.len() {
                    self.chunks.push_front(&chunk[n..]);
                }
                Ok(n)
            }
        }
        let deadline = Instant::now() + Duration::from_secs(60);
        let mut reader = Fragmented {
            chunks: [b"HE".as_slice(), b"AD /api/state HTTP/1.1\r\n".as_slice()]
                .into_iter()
                .collect(),
        };
        let prefix = read_method_prefix_from(&mut reader, deadline);
        assert!(prefix.head_only);
        assert_eq!(prefix.bytes, b"HEAD ");
        let mut reader = Fragmented {
            chunks: [b"GET / HTTP/1.1\r\n".as_slice()].into_iter().collect(),
        };
        assert!(!read_method_prefix_from(&mut reader, deadline).head_only);
        // Bare HEAD (no target): the parse refusal still
        // strips the body, however the line ends.
        for bare in [
            b"HEAD\r\n".as_slice(),
            b"HEAD\n".as_slice(),
            b"HEAD\r".as_slice(),
            b"HEAD".as_slice(),
            b"HEAD\t".as_slice(),
        ] {
            let mut reader = Fragmented {
                chunks: [bare].into_iter().collect(),
            };
            assert!(
                read_method_prefix_from(&mut reader, deadline).head_only,
                "{bare:?}"
            );
        }
        let mut reader = Fragmented {
            chunks: [b"HE".as_slice(), b"AD".as_slice()].into_iter().collect(),
        };
        assert!(read_method_prefix_from(&mut reader, deadline).head_only);
        for other in [b"GET\r\n".as_slice(), b"HEADX\r\n".as_slice()] {
            let mut reader = Fragmented {
                chunks: [other].into_iter().collect(),
            };
            assert!(
                !read_method_prefix_from(&mut reader, deadline).head_only,
                "{other:?}"
            );
        }
    }

    #[test]
    fn forwarded_identity_matrix_covers_the_list() {
        for header in FORWARDED_IDENTITY_HEADERS {
            assert!(is_forwarded_identity_header(header), "{header}");
            assert!(
                is_forwarded_identity_header(&header.to_ascii_uppercase()),
                "{header}"
            );
        }
        for variant in [
            "x-vercel-forwarded-for",
            "cf-connecting-ipv6",
            "fly-client-ip",
            "x-custom-forwarded-thing",
            // Separator-less / renamed vendor shapes.
            "x-remoteip",
            "x-realip",
            "x-azure-socketip",
            "x-remote-host",
            "x-remote-user",
            "x-forward-for",
            "x-via",
            "x-original-ip",
            // Token variants of the same identity shapes.
            "x-bluecoat-via",
            "x-client-address",
            "x-client-host",
            "x-originating-host",
            "source-ip",
            "real-user",
            "x-cf-visitor",
            // Identity-noun and vendor shapes.
            "x-auth-request-user",
            "x-auth-request-email",
            "cf-access-authenticated-user-email",
            "cf-ray",
            "x-goog-authenticated-user-email",
            "x-goog-authenticated-user-id",
            "x-amzn-oidc-identity",
            "tailscale-user-login",
            "x-user-ip",
            "x-origin-ip",
            "x-true-ip",
            "x-peer-ip",
            "x-actual-ip",
            "x-external-ip",
            "end-user-ip",
            // Auth-proxy identity shapes.
            "x-authentik-username",
            "x-authentik-uid",
            "x-authentik-jwt",
            "x-pomerium-jwt-assertion",
            "x-pomerium-claim-sub",
            "shib-session-id",
            "shib-authentication-instant",
            "x-ms-token-aad-id-token",
            "x-username",
            "username",
            "x-login",
            "x-account-id",
            "x-principal-id",
            "x-subject",
            "x-uid",
            "x-groups",
            "x-roles",
            "x-tenant-id",
            "x-sso-username",
            "x-jwt-assertion",
            "x-access-token",
            "x-iap-jwt-assertion",
            "x-vercel-proxied-for",
            "x-proxied-for",
            "cloudfront-viewer-country",
            "x-group",
            "x-role",
            "x-sub",
            "x-display-name",
            "x-org-id",
            "x-session-id",
            "x-permissions",
            "x-scopes",
            "x-saml-attributes",
            "x-oauth-token",
            "x-vouch-token",
            "mellon-name-id",
            "x-spiffe-id",
            "x-cert-serial",
            "x-ssl-issuer",
            "x-serverless-authorization",
            "eppn",
            "affiliation",
            "entitlement",
            "mail",
            "displayname",
            "x-ipaddr",
            "x-addr",
            "givenname",
            "x-fullname",
            "nameid",
            "persistent-id",
            "x-id-token",
            "x-bearer-token",
            "x-authorization",
            "x-employee-id",
            "x-member-of",
            "x-company-id",
            "x-team-id",
            "x-department",
            "x-privileges",
            "x-authorities",
            "orgid",
            "x-clusterip",
            "cfipcountry",
            "x-geoip-country",
            "x-country-code",
            "x-vercel-id",
            "x-nf-geo",
            "x-azure-fdid",
            "x-ms-token-facebook-id-token",
            "x-akamai-edgescape",
            "akamai-origin-hop",
            "x-origin-host",
            "x-istio-attributes",
            "xfcc",
            "xmail",
            "xemail",
            "xuser",
            "xauth",
            "xsource",
            "xconnecting",
            "xip",
            "xcf",
            // Unknown headers void: no enumeration can name
            // every vendor identity shape.
            "x-whatever-identity",
            "x-custom-header",
            "x-request-id",
        ] {
            assert!(is_forwarded_identity_header(variant), "{variant}");
        }
        // Every listed header and every variant above also
        // voids with its separators dropped, underscored,
        // or dotted.
        for header in FORWARDED_IDENTITY_HEADERS.iter().copied().chain([
            "x-remoteip",
            "x-bluecoat-via",
            "x-auth-request-user",
            "cf-ray",
            "tailscale-user-login",
            "x-authentik-username",
            "x-login",
            "x-account-id",
            "x-uid",
            "x-groups",
            "x-roles",
            "x-sso-id",
            "x-jwt",
            "x-claim-sub",
            "x-ms-token-aad-id-token",
            "x-proxied-for",
            "x-session-id",
            "x-oauth-token",
        ]) {
            for variant in [
                header.replace('-', ""),
                header.replace('-', "_"),
                header.replace('-', "."),
            ] {
                assert!(is_forwarded_identity_header(&variant), "{variant}");
            }
        }
        for plain in [
            "host",
            "origin",
            "content-type",
            "accept",
            "user-agent",
            "access-control-request-method",
            "access-control-request-headers",
            "sec-fetch-site",
            "sec-fetch-user",
            "sec-fetch-mode",
            "sec-fetch-dest",
            "authorization",
            "x-csrf-token",
            "x-freshcrab-scope",
            "freshcrab-worker-control",
            "freshcrab-update-check",
            // Known-safe browser / client / protocol set.
            "accept-language",
            "accept-encoding",
            "connection",
            "cache-control",
            "upgrade-insecure-requests",
            "referer",
            "cookie",
            "content-type",
            "content-length",
            "sec-ch-ua",
            "sec-ch-ua-mobile",
            "sec-ch-ua-platform",
            "x-requested-with",
            "priority",
            "if-none-match",
            "if-modified-since",
            "accept-charset",
            "pragma",
            "dnt",
            "sec-gpc",
            "te",
            "expect",
            "date",
            "range",
        ] {
            assert!(!is_forwarded_identity_header(plain), "{plain}");
        }
    }

    #[test]
    fn api_handlers_log_through_the_bounded_audit_log() {
        // Grep gate: handler refusals and panic lines must
        // not bypass the audit rate bound with a direct
        // eprintln. Startup and accept lines are the
        // allowlist (accept is rate-limited separately).
        for (name, source) in [
            ("api.rs", include_str!("api.rs")),
            ("run_controls.rs", include_str!("api/run_controls.rs")),
            ("scope.rs", include_str!("api/scope.rs")),
            ("update_check.rs", include_str!("api/update_check.rs")),
        ] {
            for (index, line) in source.lines().enumerate() {
                if line.contains("eprintln!(")
                    && !line.contains("contains(")
                    && !line.contains("audit log suppressed")
                    && !line.contains("eprintln!(\"{line}\")")
                {
                    let context: String = source
                        .lines()
                        .skip(index)
                        .take(4)
                        .collect::<Vec<_>>()
                        .join(" ");
                    assert!(
                        context.contains("listening")
                            || context.contains("accept failed")
                            || context.contains("WARNING"),
                        "{name}:{} bypasses audit_log: {line}",
                        index + 1
                    );
                }
            }
        }
    }

    #[test]
    fn audit_lines_name_the_peer_or_defer_as_detail() {
        // Grep gate for the audit-slot rule: a handler audit
        // line either names the peer itself or is recorded
        // as deferred detail for the final peer/status
        // outcome line. A detail-only audit line consumes
        // the per-request slot and suppresses that outcome
        // line, losing peer and status.
        let needles = [
            ["audit", "log("].join("_"),
            ["audit", "log", "success("].join("_"),
            ["audit", "log", "outcome("].join("_"),
        ];
        for (name, source) in [
            ("api.rs", include_str!("api.rs")),
            ("run_controls.rs", include_str!("api/run_controls.rs")),
            ("scope.rs", include_str!("api/scope.rs")),
            ("update_check.rs", include_str!("api/update_check.rs")),
        ] {
            let lines: Vec<&str> = source.lines().collect();
            for (index, line) in lines.iter().enumerate() {
                // The shared final-outcome helper prints the
                // caller-built peer/status line; the callers
                // are the sites this gate checks.
                if line.contains("fn ")
                    || line.contains("contains(")
                    || line.trim() == "audit_log_outcome(line, status);"
                {
                    continue;
                }
                if needles.iter().any(|needle| line.contains(needle.as_str())) {
                    let context = lines[index..(index + 9).min(lines.len())].join(" ");
                    assert!(
                        context.contains("remote")
                            || context.contains("peer")
                            || context.contains("auth_audit_line"),
                        "{name}:{} audit line names no peer and is not deferred detail: {line}",
                        index + 1
                    );
                }
            }
        }
    }

    #[test]
    fn mutation_failure_audits_once_with_peer_status_and_detail() {
        let output =
            crate::test_support::run_child_test("api::tests::mutation_failure_audit_child");
        let stderr = String::from_utf8_lossy(&output.stderr);
        for (path, status, detail) in [
            ("/api/priority", ": 500;", "priority update failed"),
            ("/api/decide", ": 500;", "decide for esc-pkg save failed"),
            ("/api/review-decide", ": 400;", "review-decide failed"),
        ] {
            let lines: Vec<_> = stderr.lines().filter(|l| l.contains(detail)).collect();
            assert_eq!(lines.len(), 1, "{detail}: {stderr}");
            assert!(
                lines[0].contains(path)
                    && lines[0].contains("from 127.0.0.1:54321")
                    && lines[0].contains(status),
                "{}",
                lines[0]
            );
        }
    }

    #[test]
    fn mutation_failure_audit_child() {
        // Priority store failure: the config file is missing.
        let dir = crate::test_support::test_tempdir().unwrap();
        let missing = dir.path().join("missing.yaml");
        audit_request_reset();
        let response = route_priority_test(
            &post_priority(r#"{"handle":"alpha","priority":"security"}"#),
            &canned_snapshot(),
            &canned_config(),
            missing.to_str().unwrap(),
            Some(loopback_addr()),
        );
        assert_eq!(response.status, 500);
        audit_final_outcome(
            format!(
                "freshcrab-api: /api/priority from {}: {}",
                loopback_addr(),
                response.status
            ),
            response.status,
        );
        audit_request_end();
        // Decide save failure: the queue store path is a
        // directory. Review-decide failure: an invalid
        // decision word the recorder refuses (live mode: a dry
        // call on this live store is a namespace mismatch).
        let (queue, _dir, queue_path) = decide_test_queue();
        std::fs::remove_file(&queue_path).unwrap();
        std::fs::create_dir(&queue_path).unwrap();
        for (path, body, dry_run_override, status) in [
            (
                "/api/decide",
                r#"{"package":"esc-pkg","fingerprint":"build:why?","decision":"retry","decided_by":"tom"}"#,
                None,
                500,
            ),
            (
                "/api/review-decide",
                r#"{"instance":"default","reference":"obs:9","decision":"bogus"}"#,
                None,
                400,
            ),
        ] {
            audit_request_reset();
            let response = route_decide_test(
                &post_decide(path, body),
                &queue,
                &live_config(),
                dry_run_override,
                Some(loopback_addr()),
            );
            assert_eq!(response.status, status, "{path}: {}", response.body);
            audit_final_outcome(
                format!(
                    "freshcrab-api: {path} from {}: {}",
                    loopback_addr(),
                    response.status
                ),
                response.status,
            );
            audit_request_end();
        }
    }

    #[test]
    fn audit_final_outcome_success_draws_on_the_success_budget() {
        let output =
            crate::test_support::run_child_test("api::tests::audit_final_outcome_success_child");
        let stderr = String::from_utf8_lossy(&output.stderr);
        let lines: Vec<_> = stderr
            .lines()
            .filter(|line| line.contains("audit success outcome"))
            .collect();
        assert_eq!(lines.len(), 1, "{stderr}");
        assert!(lines[0].contains(": 200; deferred detail"), "{}", lines[0]);
    }

    #[test]
    fn audit_final_outcome_success_child() {
        // Exhaust the refusal budget first: a success-status
        // final outcome carrying deferred detail draws on
        // the success budget, so a refusal flood cannot
        // suppress it.
        for _ in 0..AUDIT_LOG_PER_MINUTE {
            audit_log("freshcrab-api: refusal filler peer=unknown".to_string());
        }
        audit_request_reset();
        audit_detail("deferred detail".to_string());
        audit_final_outcome(
            "freshcrab-api: audit success outcome from 127.0.0.1:54321: 200".to_string(),
            200,
        );
        audit_request_end();
    }

    #[test]
    fn budget_take_expires_reservations_at_the_publication_instant() {
        use crate::observer::{BudgetDecision, PinnedToday, RESERVATION_TTL_SECS};

        let _clock = PinnedToday::pin_at((2026, 12, 16));
        let dir = crate::test_support::test_tempdir().unwrap();
        let path = dir.path().join("queue.json");
        let mut settings = canned_config().observer;
        settings.action_unit_model = "test-model".into();
        settings.action_unit_estimate_input_tokens = 100;
        settings.action_unit_estimate_output_tokens = 50;
        settings.model_prices.insert(
            "test-model".into(),
            crate::config::ModelPrice {
                input_per_million_micros: 1_000_000,
                output_per_million_micros: 2_000_000,
            },
        );
        let mut observer = Observer::initialize(
            &settings,
            path.to_str().unwrap(),
            &crate::dry_run::DryRun::new(true),
        )
        .unwrap();
        let BudgetDecision::Proceed(hold) = observer.check_action_unit().unwrap() else {
            panic!("expected a reservation");
        };
        let expiry = hold.created_secs + RESERVATION_TTL_SECS;
        let before = take_budget_at(&observer, expiry - 1);
        let at = take_budget_at(&observer, expiry);
        assert_eq!(before.snapshot.reserved, (150, 200));
        assert_eq!(at.snapshot.reserved, (0, 0));
    }

    /// An observer for the socket smoke tests: dry-run, so the
    /// ledger is in-memory only and no budget file is written
    /// next to the temp queue.
    fn test_observer(queue_path: &str) -> Arc<Mutex<Observer>> {
        let settings = crate::config::ObserverSettings {
            token_cap: None,
            money_cap_micros: None,
            model_prices: std::collections::BTreeMap::new(),
            budget_file: String::new(),
            action_unit_model: String::new(),
            action_unit_estimate_input_tokens: 0,
            action_unit_estimate_output_tokens: 0,
            batch_per_package_estimate_input_tokens: 0,
            batch_per_package_estimate_output_tokens: 0,
        };
        Arc::new(Mutex::new(
            Observer::initialize(&settings, queue_path, &crate::dry_run::DryRun::new(true))
                .unwrap(),
        ))
    }

    #[test]
    fn queue_classification_pins() {
        let snapshot = canned_snapshot();
        let config = canned_config();
        let rows = filtered_sorted_rows(&snapshot, &config, &ListQuery::default());
        let by_handle = |handle: &str| {
            rows.iter()
                .find(|row| row.handle == handle)
                .unwrap_or_else(|| panic!("no row for {handle}"))
        };
        assert_eq!(by_handle("alpha").queue, "updater");
        assert_eq!(by_handle("beta").queue, "updater");
        // A hotfix entry is hotfix even with a pending filing.
        assert_eq!(by_handle("gamma").queue, "hotfix");
        // A testing entry with a pending filing is submitter.
        assert_eq!(by_handle("delta").queue, "submitter");
        assert_eq!(by_handle("epsilon").queue, "updater");
        assert_eq!(by_handle("zeta").queue, "cleanup");
        assert_eq!(by_handle("obs:1").queue, "reviewer");
        assert_eq!(by_handle("obs:2").queue, "hotfix");
        // A forward verdict of DUE is submitter.
        assert_eq!(by_handle("obs:3").queue, "submitter");
        assert_eq!(by_handle("obs:4").queue, "reviewer");
    }

    #[test]
    fn default_sort_is_priority_then_oldest() {
        let snapshot = canned_snapshot();
        let config = canned_config();
        let rows = filtered_sorted_rows(&snapshot, &config, &ListQuery::default());
        assert_eq!(
            handles(&rows),
            vec![
                "beta", "gamma", "obs:2", "obs:1", "alpha", "obs:3", "delta", "obs:4", "epsilon",
                "obs:5", "zeta", "obs:6", "obs:7", "obs:123", "theta",
            ]
        );
    }

    #[test]
    fn queue_state_kind_instance_and_text_filters() {
        let snapshot = canned_snapshot();
        let config = canned_config();
        let query = ListQuery {
            queue: Some("hotfix".to_string()),
            ..ListQuery::default()
        };
        assert_eq!(
            handles(&filtered_sorted_rows(&snapshot, &config, &query)),
            vec!["gamma", "obs:2"]
        );
        let query = ListQuery {
            state: Some("escalated".to_string()),
            ..ListQuery::default()
        };
        assert_eq!(
            handles(&filtered_sorted_rows(&snapshot, &config, &query)),
            vec!["obs:2", "epsilon"]
        );
        let query = ListQuery {
            kind: Some("security".to_string()),
            ..ListQuery::default()
        };
        assert_eq!(
            handles(&filtered_sorted_rows(&snapshot, &config, &query)),
            vec!["beta"]
        );
        let query = ListQuery {
            instance: Some("gone".to_string()),
            ..ListQuery::default()
        };
        assert_eq!(
            handles(&filtered_sorted_rows(&snapshot, &config, &query)),
            vec!["obs:6", "obs:7"]
        );
        let query = ListQuery {
            text: Some("ALPHA".to_string()),
            ..ListQuery::default()
        };
        assert_eq!(
            handles(&filtered_sorted_rows(&snapshot, &config, &query)),
            vec!["alpha"]
        );
        let query = ListQuery {
            text: Some("alice".to_string()),
            ..ListQuery::default()
        };
        assert_eq!(
            handles(&filtered_sorted_rows(&snapshot, &config, &query)).len(),
            8,
            "every record is authored by alice"
        );
    }

    #[test]
    fn needs_human_preset_keeps_blocked_escalated_and_cooldown_expired() {
        let snapshot = canned_snapshot();
        let config = canned_config();
        let query = ListQuery {
            needs_human: true,
            ..ListQuery::default()
        };
        assert_eq!(
            handles(&filtered_sorted_rows(&snapshot, &config, &query)),
            vec!["obs:2", "obs:4", "epsilon"]
        );
    }

    #[test]
    fn pending_action_intent_alone_does_not_put_a_record_in_the_submitter_queue() {
        // The only production writer of the intent is the reviewer
        // follow-up path: an intent-bearing record is still the
        // reviewer's, not the submitter's.
        let mut intent = test_record("obs:intent", "default");
        intent.pending_action_intent = Some("comment".to_string());
        assert_eq!(queue_of_record(&intent), "reviewer");
        let mut due = test_record("obs:due", "default");
        due.forward_verdict = Some("DUE".to_string());
        assert_eq!(queue_of_record(&due), "submitter");
        let mut both = test_record("obs:both", "default");
        both.forward_verdict = Some("DUE".to_string());
        both.pending_action_intent = Some("comment".to_string());
        assert_eq!(queue_of_record(&both), "submitter");
        let mut hotfix = test_record("obs:hotfix", "default");
        hotfix.hotfix = true;
        hotfix.forward_verdict = Some("DUE".to_string());
        assert_eq!(queue_of_record(&hotfix), "hotfix");
    }

    #[test]
    fn priority_override_wins_and_marks_the_row() {
        let snapshot = canned_snapshot();
        let mut config = canned_config();
        config
            .priority_overrides
            .push(crate::config::PriorityOverride {
                handle: "alpha".to_string(),
                priority: Priority::Security,
            });
        let rows = filtered_sorted_rows(&snapshot, &config, &ListQuery::default());
        let alpha = rows.iter().find(|row| row.handle == "alpha").unwrap();
        assert_eq!(alpha.priority, Priority::Security);
        assert!(alpha.priority_overridden);
        assert_eq!(
            handles(&rows)[..2],
            ["beta", "alpha"],
            "the override joins beta at the security rank, oldest first"
        );
        let beta = rows.iter().find(|row| row.handle == "beta").unwrap();
        assert!(!beta.priority_overridden);
    }

    #[test]
    fn pagination_discloses_the_cut_at_100_rows() {
        let mut snapshot = canned_snapshot();
        for i in 0..150 {
            let mut entry = test_entry(&format!("pkg-{i:03}"), UpdateKind::Routine);
            entry.updated_at = format!("{}", 1_000 + i);
            snapshot.entries.push(entry);
        }
        let config = canned_config();
        let rows = filtered_sorted_rows(&snapshot, &config, &ListQuery::default());
        assert_eq!(rows.len(), 165);
        let (page_one, _) = paginate(rows.clone(), 1);
        assert_eq!(page_one.len(), 100);
        let (page_two, _) = paginate(rows, 2);
        assert_eq!(page_two.len(), 65);
    }

    #[test]
    fn row_ages_come_from_the_passed_now() {
        // Rows carry no pre-formatted age: the HTML loop
        // derives it from `updated_at` and its one captured
        // instant for visible rows only, and the JSON never
        // carries it. A large fixture under a selective filter
        // proves the filtered rows and their derived ages are
        // unchanged by the deferral.
        let entries: Vec<_> = (0..250)
            .map(|i| {
                let mut entry = test_entry(&format!("pkg-{i}"), UpdateKind::Routine);
                entry.updated_at = "1000".to_string();
                entry
            })
            .collect();
        let snapshot = QueueSnapshot {
            batches: Vec::new(),
            shadow: false,
            entries,
            reviews: vec![],
            check_instance: None,
            update_checks: vec![],
            outcomes: Default::default(),
            last_cycle_dispatch: None,
            srs_filed_today: 0,
            reserved_sr_slots: 0,
            hygiene_watched: HashSet::new(),
            snapshot_at: 1_700_000_000,
        };
        let config = canned_config();
        let query = ListQuery {
            text: Some("pkg-249".to_string()),
            ..ListQuery::default()
        };
        let rows = filtered_sorted_rows_at(&snapshot, &config, &query, 1059);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].handle, "pkg-249");
        assert_eq!(age_text(&rows[0].updated_at, 1059), "59s ago");
        assert_eq!(age_text(&rows[0].updated_at, 1061), "1m ago");
        let json =
            serde_json::to_value(QueueRowDto::from(rows.into_iter().next().unwrap())).unwrap();
        assert!(json.get("age").is_none(), "row JSON: {json}");
        assert_eq!(json["updated_at"], "1000");
    }

    #[test]
    fn budget_panel_counts_reserved_slots_toward_the_sr_cap() {
        // Reservations spend the cap like filings: nine filed plus
        // one reserved reaches a cap of ten, while nine filed alone
        // does not — ignoring reservations would show a cap-stopped
        // run with the cap unreached.
        let mut snapshot = canned_snapshot();
        snapshot.srs_filed_today = 9;
        let config = Config {
            daily_sr_cap: Some(10),
            ..Config::default()
        };
        snapshot.reserved_sr_slots = 0;
        assert!(!canned_panel(&snapshot, &config).daily_sr_cap_reached);
        snapshot.reserved_sr_slots = 1;
        assert!(canned_panel(&snapshot, &config).daily_sr_cap_reached);
    }

    #[test]
    fn api_budget_refuses_a_post() {
        let snapshot = canned_snapshot();
        let config = canned_config();
        let mut post = get("/api/budget");
        post.method = "POST".to_string();
        let response = route_test(&post, &snapshot, &config);
        assert_eq!(response.status, 405);
    }

    #[test]
    fn worker_log_retains_only_public_steps_after_container_removal() {
        use crate::worker_log;
        let snapshot = canned_snapshot();
        // ShortWorkdir: the worker-log socket address must fit
        // sockaddr_un however long the checkout path is.
        let dir = crate::test_support::ShortWorkdir::new("log");
        let id = "test-worker-log-retention";
        assert!(worker_log::listen(dir.path(), id));
        for step in [
            "branch",
            "bump",
            "<script>private-secret",
            "build",
            "validate",
        ] {
            worker_log::send(dir.path(), Some(step));
        }
        // Force a failed send even when the background reader keeps up.
        std::fs::remove_file(dir.path().join(".steps")).unwrap();
        worker_log::send(dir.path(), Some("file"));
        drop(dir);
        let entry = snapshot
            .entries
            .iter()
            .find(|e| e.package == "alpha")
            .unwrap();
        worker_log::finish(entry, id);
        let config = canned_config();
        for path in ["/api/item", "/api/item/log"] {
            let response = route_test(
                &get(&format!("{path}?kind=updater&package=alpha&run_id={id}")),
                &snapshot,
                &config,
            );
            assert_eq!(response.status, 200);
            assert!(!response.body.contains("private-secret"));
            if path == "/api/item/log" {
                let page: serde_json::Value = serde_json::from_str(&response.body).unwrap();
                assert_eq!(page["terminal"], true);
                assert_eq!(page["gap"], true);
                assert_eq!(page["events"][3]["step"], "validate");
                assert_eq!(page["next"], 4);
                let caught_up = route_test(
                    &get(&format!(
                        "{path}?kind=updater&package=alpha&run_id={id}&after=4"
                    )),
                    &snapshot,
                    &config,
                );
                let page: serde_json::Value = serde_json::from_str(&caught_up.body).unwrap();
                assert_eq!(page["gap"], true);
                assert_eq!(page["events"], serde_json::json!([]));
                assert_eq!(page["next"], 4);
            }
        }
        worker_log::abandon(id);
    }

    #[test]
    fn worker_log_labels_unsupported_backends() {
        let mut snapshot = canned_snapshot();
        let entry = snapshot
            .entries
            .iter_mut()
            .find(|e| e.package == "alpha")
            .unwrap();
        entry.lock = Some(crate::queue::ItemLock::new("worker", 123));
        let config = canned_config();
        // No spawn yet: the initial page is the no-page
        // fallback (the UI renders the lock heartbeat line).
        let entry = snapshot
            .entries
            .iter()
            .find(|e| e.package == "alpha")
            .unwrap();
        assert!(item_log::initial_page(entry).is_none());
        let mut spawn = crate::queue::SpawnRecord::new("muse-run", "id", "name", "/missing");
        spawn.backend = crate::config::AgentBackend::Muse;
        snapshot
            .entries
            .iter_mut()
            .find(|e| e.package == "alpha")
            .unwrap()
            .spawn_record = Some(spawn);
        let response = route_test(
            &get("/api/item/log?kind=updater&package=alpha&run_id=muse-run"),
            &snapshot,
            &config,
        );
        let page: serde_json::Value = serde_json::from_str(&response.body).unwrap();
        assert_eq!(page["source"], "heartbeat only");
        assert_eq!(page["heartbeat"], 123);
        assert_eq!(page["events"], serde_json::json!([]));
    }

    #[test]
    fn worker_log_follows_one_run_and_drains_terminal_pages() {
        use crate::queue::SpawnRecord;
        use crate::worker_log::{Event, Sample};
        let mut snapshot = canned_snapshot();
        let config = canned_config();
        let log = |s: &QueueSnapshot, suffix: &str| {
            route_test(
                &get(&format!(
                    "/api/item/log?kind=updater&package=alpha&run_id=run-a{suffix}"
                )),
                s,
                &config,
            )
        };
        let body = |s: &QueueSnapshot, suffix: &str| {
            let response = log(s, suffix);
            assert_eq!(response.status, 200);
            // The polling body is the DTO, not a private shape:
            // it must deserialize into WorkerLogPageDto.
            let dto: crate::api_dto::WorkerLogPageDto =
                serde_json::from_str(&response.body).unwrap();
            assert_eq!(dto.run_id, "run-a");
            serde_json::from_str::<serde_json::Value>(&response.body).unwrap()
        };
        let entry = snapshot
            .entries
            .iter_mut()
            .find(|e| e.package == "alpha")
            .unwrap();
        entry.spawn_record = Some(SpawnRecord::new(
            "run-a",
            "private-id",
            "container",
            "/removed",
        ));
        entry.instance.clear();
        let restart = body(&snapshot, "&after=12");
        assert_eq!(restart["gap"], true);
        assert_eq!(restart["next"], 12);
        assert_eq!(restart["terminal"], false);
        crate::worker_log::stopped("run-a");
        let exited = body(&snapshot, "&after=12");
        assert_eq!(exited["terminal"], true);
        assert_eq!(exited["gap"], true);
        crate::worker_log::abandon("run-a");
        let sample = Sample {
            events: (5..=260)
                .map(|seq| Event {
                    seq,
                    time: seq,
                    step: "build",
                    severity: "info",
                    message: "Worker reported step",
                })
                .collect(),
            last: 260,
            ..Sample::default()
        };
        crate::worker_log::publish_test("run-a", sample);
        let first = body(&snapshot, "&limit=9999");
        assert_exact_keys(
            &first,
            &[
                "run_id",
                "source",
                "events",
                "next",
                "gap",
                "terminal",
                "more",
                "heartbeat",
            ],
        );
        assert_exact_keys(
            &first["events"][0],
            &["seq", "time", "step", "severity", "message"],
        );
        assert_eq!(first["events"].as_array().unwrap().len(), 200);
        assert_eq!(first["gap"], true);
        assert_eq!(first["next"], 204);
        assert_eq!(first["more"], true);
        assert!(!first.to_string().contains("private-id"));
        assert_eq!(body(&snapshot, "&after=999")["gap"], true);
        for suffix in ["&limit=0", "&after=-1", "&after=1&after=2", "&run_id=run-b"] {
            assert_eq!(log(&snapshot, suffix).status, 400);
        }
        let entry = snapshot
            .entries
            .iter()
            .find(|e| e.package == "alpha")
            .unwrap();
        let initial = item_log::initial_page(entry).unwrap();
        assert_eq!(initial.next, 204);
        assert_eq!(initial.events.len(), 200);
        let entry = snapshot
            .entries
            .iter_mut()
            .find(|e| e.package == "alpha")
            .unwrap();
        entry.spawn_record = None;
        crate::worker_log::finish(entry, "run-a");
        let last = body(&snapshot, "&after=204");
        assert_eq!(last["terminal"], true);
        assert_eq!(last["events"][0]["seq"], 205);
        assert_eq!(last["gap"], false);
        assert_eq!(last["next"], 260);
        assert_eq!(
            body(&snapshot, "&after=260")["events"],
            serde_json::json!([])
        );
        snapshot
            .entries
            .iter_mut()
            .find(|e| e.package == "alpha")
            .unwrap()
            .spawn_record = Some(SpawnRecord::new("run-b", "id", "new", "/gone"));
        assert_eq!(body(&snapshot, "&after=204"), last);
        assert_eq!(
            route_test(
                &get("/api/item/log?kind=updater&package=alpha&run_id=missing"),
                &snapshot,
                &config
            )
            .status,
            409
        );
        let mut other = test_entry("alpha", UpdateKind::Routine);
        other.instance = "other".into();
        snapshot.entries.push(other);
        assert_eq!(body(&snapshot, "&instance=&after=204"), last);
        assert_eq!(log(&snapshot, "&instance=other").status, 409);
        crate::worker_log::abandon("run-a");
        assert_eq!(
            route_test(&get("/api/queue"), &snapshot, &config).status,
            200
        );
    }

    #[test]
    fn comparison_cache_evicts_without_changing_the_gate() {
        let dir = crate::test_support::test_tempdir().unwrap();
        let path = dir.path().join("queue");
        let mut entries = Vec::new();
        for i in 0..18 {
            let mut item = test_entry(&format!("pkg{i}"), UpdateKind::Routine);
            item.instance = "obs".into();
            item.record_gate_green(BTreeMap::from([("delta.spec".into(), "a".repeat(32))]));
            let mut filing = test_filing();
            filing.tree = item.gate_stamp.as_ref().unwrap().tree.clone();
            item.pending_filing = Some(filing);
            let record = crate::filing_diff::fixture(&item, "+".repeat(64 * 1024));
            entries.push(item);
            crate::filing_diff::publish(&mut entries, record);
        }
        assert!(crate::filing_diff::cache_update(
            &mut entries,
            std::iter::empty(),
            false
        ));
        assert!(crate::filing_diff::store(
            path.to_str().unwrap(),
            "",
            &mut entries
        ));
        assert!(
            dir.path()
                .join("queue.comparisons")
                .metadata()
                .unwrap()
                .len()
                <= 1024 * 1024
        );
        assert!(entries.last().unwrap().comparison.is_some());
        assert!(
            entries
                .iter()
                .any(|e| e.comparison.is_none() && e.comparison_id.is_some())
        );
        for entry in &entries {
            assert_eq!(
                entry.pending_filing.as_ref().unwrap().tree,
                entry.gate_stamp.as_ref().unwrap().tree
            );
        }
    }

    #[test]
    fn stale_guarded_save_preserves_a_sidecar_only_repair() {
        check_sidecar_repair("a", "b");
        check_sidecar_repair("b", "a");
    }

    fn check_sidecar_repair(remove: &str, keep: &str) {
        let dry = crate::dry_run::DryRun::new(false);
        let dir = crate::test_support::test_tempdir().unwrap();
        let path = dir.path().join("queue.json");
        let cache = dir.path().join("queue.json.comparisons");
        let backup = dir.path().join("only-a");
        let open = || Queue::open_read(path.to_str().unwrap()).unwrap();
        let mut writer = Queue::open(path.to_str().unwrap()).unwrap();
        for package in ["a", "b"] {
            let mut item = test_entry(package, UpdateKind::Routine);
            item.record_gate_green(BTreeMap::from([(
                format!("{package}.spec"),
                "a".repeat(32),
            )]));
            let mut filing = test_filing();
            filing.source_packages = vec![package.into()];
            filing.tree = item.gate_stamp.as_ref().unwrap().tree.clone();
            item.pending_filing = Some(filing.clone());
            let record = crate::filing_diff::fixture(&item, format!("+edit {package}\n"));
            writer
                .add(item, crate::queue::DedupChecks::none(), &dry)
                .unwrap();
            writer.staged_comparison = Some(record);
            writer
                .record_pending_filing_for(package, "", filing, &dry)
                .unwrap();
            if package == "b" {
                std::fs::rename(&cache, &backup).unwrap();
                std::fs::create_dir(&cache).unwrap();
            }
            writer.save(&dry).unwrap();
        }
        std::fs::remove_dir(&cache).unwrap();
        std::fs::rename(backup, &cache).unwrap();
        // Simulate an older writer with no durable retry copy.
        let _ = std::fs::remove_file(dir.path().join("queue.json.comparisons.pending"));
        let mut stale = open();
        let mut merging = open();
        assert!(stale.find("a").unwrap().comparison.is_some());
        assert!(stale.find("b").unwrap().comparison.is_none());
        let before = std::fs::read(&path).unwrap();
        writer.save(&dry).unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), before);
        assert!(open().find("b").unwrap().comparison.is_some());
        merging.merge_disk_changes().unwrap();
        assert!(merging.find("b").unwrap().comparison.is_some());
        assert!(stale.clear_pending_filing(remove, &dry));
        assert!(matches!(
            stale.save_if_unmodified(&dry).unwrap(),
            crate::queue::GuardedSave::Written
        ));
        let restarted = open();
        assert!(restarted.find(remove).unwrap().comparison_id.is_none());
        assert!(restarted.find(keep).unwrap().comparison.is_some());
        assert!(stale.find(keep).unwrap().comparison.is_some());
        assert!(
            !std::fs::read_to_string(cache)
                .unwrap()
                .contains(&format!("+edit {remove}"))
        );
    }

    #[test]
    fn staged_comparison_survives_another_instances_filing() {
        let dry = crate::dry_run::DryRun::new(false);
        let dir = crate::test_support::test_tempdir().unwrap();
        let mut queue = Queue::open(dir.path().join("queue").to_str().unwrap()).unwrap();
        let mut entry = test_entry("delta", UpdateKind::Routine);
        entry.record_gate_green(BTreeMap::from([("delta.spec".into(), "a".repeat(32))]));
        let mut filing = test_filing();
        filing.tree = entry.gate_stamp.as_ref().unwrap().tree.clone();
        for instance in ["other", "obs"] {
            entry.instance = instance.into();
            queue
                .add(entry.clone(), crate::queue::DedupChecks::none(), &dry)
                .unwrap();
        }
        entry.pending_filing = Some(filing.clone());
        let record = crate::filing_diff::fixture(&entry, "+obs only".into());
        queue.staged_comparison = Some(record.clone());
        queue
            .record_pending_filing_for("delta", "other", filing.clone(), &dry)
            .unwrap();
        assert!(
            queue
                .find_for("delta", "other")
                .unwrap()
                .comparison_id
                .is_none()
        );
        queue
            .record_pending_filing_for("delta", "obs", filing, &dry)
            .unwrap();
        assert_eq!(
            queue
                .find_for("delta", "obs")
                .unwrap()
                .comparison
                .as_deref(),
            Some(&record)
        );
        assert!(queue.staged_comparison.is_none());
    }

    #[test]
    fn failed_queue_publication_preserves_committed_pending_evidence() {
        let dry = crate::dry_run::DryRun::new(false);
        for guarded in [false, true] {
            let dir = crate::test_support::test_tempdir().unwrap();
            let path = dir.path().join("queue.json");
            let cache = dir.path().join("queue.json.comparisons");
            let pending = dir.path().join("queue.json.comparisons.pending");
            let open = || Queue::open(path.to_str().unwrap()).unwrap();
            let save = |q: &mut Queue| {
                if guarded {
                    q.save_if_unmodified(&dry).map(|result| {
                        assert!(matches!(result, crate::queue::GuardedSave::Written));
                    })
                } else {
                    q.save(&dry)
                }
            };
            let mut queue = open();
            let mut entry = test_entry("delta", UpdateKind::Routine);
            entry.record_gate_green(BTreeMap::from([("delta.spec".into(), "a".repeat(32))]));
            let mut filing = test_filing();
            filing.tree = entry.gate_stamp.as_ref().unwrap().tree.clone();
            entry.pending_filing = Some(filing.clone());
            let a = crate::filing_diff::fixture(&entry, "+committed A".into());
            let b = crate::filing_diff::fixture(&entry, "+replacement B".into());
            let replace = |q: &mut Queue, record: &crate::filing_diff::Record| {
                q.staged_comparison = Some(record.clone());
                q.record_pending_filing_for("delta", "", filing.clone(), &dry)
                    .unwrap();
            };
            queue
                .add(entry, crate::queue::DedupChecks::none(), &dry)
                .unwrap();
            queue.save(&dry).unwrap();
            std::fs::create_dir(&cache).unwrap();
            replace(&mut queue, &a);
            save(&mut queue).unwrap();
            let committed = std::fs::read(&path).unwrap();
            for remove in [false, true, false] {
                if remove {
                    assert!(queue.clear_pending_filing("delta", &dry));
                } else {
                    replace(&mut queue, &b);
                }
                crate::atomic::FAIL_RENAME.set(Some(path.clone()));
                assert!(save(&mut queue).is_err());
                assert!(crate::atomic::FAIL_RENAME.take().is_none());
                assert_eq!(std::fs::read(&path).unwrap(), committed);
                let recovery = std::fs::read_to_string(&pending).unwrap();
                assert_eq!(recovery.matches("committed A").count(), 1);
                assert_eq!(
                    recovery.matches("replacement B").count(),
                    usize::from(!remove)
                );
                drop(queue);
                queue = open();
                assert_eq!(queue.find("delta").unwrap().comparison.as_deref(), Some(&a));
            }
            replace(&mut queue, &b);
            save(&mut queue).unwrap();
            drop(queue);
            queue = open();
            assert_eq!(queue.find("delta").unwrap().comparison.as_deref(), Some(&b));
            assert!(queue.clear_pending_filing("delta", &dry));
            crate::atomic::FAIL_RENAME.set(Some(path.clone()));
            assert!(save(&mut queue).is_err());
            drop(queue);
            queue = open();
            assert_eq!(queue.find("delta").unwrap().comparison.as_deref(), Some(&b));
            assert!(
                !std::fs::read_to_string(&pending)
                    .unwrap()
                    .contains("committed A")
            );
            std::fs::remove_dir(&cache).unwrap();
            save(&mut queue).unwrap();
            drop(queue);
            assert!(!pending.exists());
            assert!(
                !std::fs::read_to_string(cache)
                    .unwrap()
                    .contains("committed A")
            );
            assert_eq!(
                open().find("delta").unwrap().comparison.as_deref(),
                Some(&b)
            );
        }
    }

    #[test]
    fn failed_comparison_write_retries_on_unchanged_queue() {
        let dry = crate::dry_run::DryRun::new(false);
        for guarded in [false, true] {
            for reload in ["same", "reload", "restart"] {
                let dir = crate::test_support::test_tempdir().unwrap();
                let path = dir.path().join("queue.json");
                let cache = dir.path().join("queue.json.comparisons");
                let pending = dir.path().join("queue.json.comparisons.pending");
                let mut queue = Queue::open(path.to_str().unwrap()).unwrap();
                let mut entry = test_entry("delta", UpdateKind::Routine);
                entry.record_gate_green(BTreeMap::from([("delta.spec".into(), "a".repeat(32))]));
                let mut filing = test_filing();
                filing.tree = entry.gate_stamp.as_ref().unwrap().tree.clone();
                entry.pending_filing = Some(filing.clone());
                let record = crate::filing_diff::fixture(&entry, "+retry evidence\n".into());
                queue
                    .add(entry, crate::queue::DedupChecks::none(), &dry)
                    .unwrap();
                queue.save(&dry).unwrap();
                queue.staged_comparison = Some(record);
                queue
                    .record_pending_filing_for("delta", "", filing, &dry)
                    .unwrap();
                let save = |queue: &mut Queue| {
                    if guarded {
                        assert!(matches!(
                            queue.save_if_unmodified(&dry).unwrap(),
                            crate::queue::GuardedSave::Written
                        ));
                    } else {
                        queue.save(&dry).unwrap();
                    }
                };
                // A directory blocks just the sidecar rename, even when running as root.
                std::fs::create_dir(&cache).unwrap();
                save(&mut queue);
                let bytes = std::fs::read(&path).unwrap();
                assert!(pending.is_file());
                std::fs::remove_dir(&cache).unwrap();
                if reload == "restart" {
                    drop(queue);
                    queue = Queue::open(path.to_str().unwrap()).unwrap();
                    assert!(queue.find("delta").unwrap().comparison.is_some());
                } else if reload == "reload" {
                    queue.load().unwrap();
                }
                save(&mut queue);
                assert_eq!(std::fs::read(&path).unwrap(), bytes);
                assert!(!pending.exists());
                assert!(
                    std::fs::read_to_string(&cache)
                        .unwrap()
                        .contains("+retry evidence")
                );
                let restored = Queue::open_read(path.to_str().unwrap()).unwrap();
                assert!(
                    restored.find("delta").unwrap().comparison.is_some(),
                    "guarded={guarded} reload={reload}"
                );
                queue.clear_pending_filing("delta", &dry);
                let old = std::fs::read(&cache).unwrap();
                std::fs::remove_file(&cache).unwrap();
                std::fs::create_dir(&cache).unwrap();
                save(&mut queue);
                std::fs::remove_dir(&cache).unwrap();
                if reload == "restart" {
                    std::fs::write(&cache, old).unwrap();
                    // Legacy interrupted removals have no pending marker.
                    if !guarded {
                        std::fs::remove_file(&pending).unwrap();
                    }
                    drop(queue);
                    queue = Queue::open(path.to_str().unwrap()).unwrap();
                }
                save(&mut queue);
                assert_eq!(std::fs::read_to_string(&cache).unwrap(), "[]");
                assert!(!pending.exists());
            }
        }
    }

    #[test]
    fn comparison_survives_noop_and_same_tree_gate_runs_only() {
        let mut item = test_entry("delta", UpdateKind::Routine);
        let files = BTreeMap::from([
            ("delta.spec".into(), "a".repeat(32)),
            ("delta.changes".into(), "b".repeat(32)),
        ]);
        assert!(item.record_gate_green(files.clone()));
        let mut filing = test_filing();
        filing.tree = QueueEntry::gate_tree_key(&files);
        item.pending_filing = Some(filing);
        let record = crate::filing_diff::fixture(&item, "+edit\n".into());
        crate::filing_diff::publish(std::slice::from_mut(&mut item), record);
        let id = item.comparison_id.clone().unwrap();
        assert!(!item.record_gate_green(BTreeMap::new()));
        assert_eq!(item.comparison_id.as_ref(), Some(&id));
        assert!(item.record_gate_green(files.clone()));
        assert_eq!(item.comparison_id.as_ref(), Some(&id));
        assert!(item.comparison.is_some());
        for name in ["delta.spec", "delta.changes"] {
            let mut changed = item.clone();
            let mut next = files.clone();
            next.insert(name.into(), "c".repeat(32));
            assert!(changed.record_gate_green(next));
            assert!(changed.comparison_id.is_none() && changed.comparison.is_none());
        }
    }

    #[test]
    fn comparison_is_snapshot_only_escaped_and_bound_after_restart() {
        let dir = crate::test_support::test_tempdir().unwrap();
        let path = dir.path().join("queue.json");
        let queue_path = path.to_str().unwrap();
        let config = canned_config();
        let mut snapshot = canned_snapshot();
        let entry = snapshot
            .entries
            .iter_mut()
            .find(|e| e.package == "delta")
            .unwrap();
        entry.instance = "obs".into();
        assert!(entry.record_gate_green(BTreeMap::from([("delta.spec".into(), "a".repeat(32))])));
        entry.pending_filing.as_mut().unwrap().tree =
            entry.gate_stamp.as_ref().unwrap().tree.clone();
        let record = crate::filing_diff::fixture(entry, "+<script>unsafe&</script>\n".into());
        let old = serde_json::to_string(&[&entry]).unwrap();
        assert!(!old.contains("comparison"));
        std::fs::write(&path, old).unwrap();
        let mut queue = Queue::open(queue_path).unwrap();
        queue.staged_comparison = Some(record);
        let dry = crate::dry_run::DryRun::new(false);
        queue
            .record_pending_filing_for("delta", "obs", entry.pending_filing.clone().unwrap(), &dry)
            .unwrap();
        queue.save(&dry).unwrap();
        let id = queue
            .find_for("delta", "obs")
            .unwrap()
            .comparison_id
            .clone()
            .unwrap();
        queue
            .lock_entry_for("delta", "obs", "submitter", now_unix(), &dry)
            .unwrap();
        queue.save(&dry).unwrap();
        let locked = queue.find_for("delta", "obs").unwrap();
        assert_eq!(locked.attempts, entry.attempts + 1);
        assert_eq!(locked.comparison_id.as_ref(), Some(&id));
        let mut retry = locked.pending_filing.clone().unwrap();
        retry.retry_after = Some((now_unix() + 300).to_string());
        queue
            .record_pending_filing_for("delta", "obs", retry, &dry)
            .unwrap();
        queue.save(&dry).unwrap();
        drop(queue);
        assert!(!std::fs::read_to_string(&path).unwrap().contains("unsafe"));
        let load = || Queue::open_read(queue_path).unwrap().entries().to_vec();
        snapshot.entries = load();
        #[cfg(unix)]
        {
            let cache = format!("{queue_path}.comparisons");
            let original = dir.path().join("original");
            std::fs::rename(&cache, &original).unwrap();
            std::os::unix::fs::symlink(&original, &cache).unwrap();
            assert!(load()[0].comparison.is_none());
            std::fs::remove_file(&cache).unwrap();
            assert!(
                std::process::Command::new("mkfifo")
                    .arg(&cache)
                    .status()
                    .unwrap()
                    .success()
            );
            assert!(load()[0].comparison.is_none());
        }
        std::fs::remove_file(format!("{queue_path}.comparisons")).unwrap();
        let api = get("/api/item?kind=updater&package=delta&instance=obs");
        for _ in 0..2 {
            let body = route_test(&api, &snapshot, &config).body;
            let json: serde_json::Value = serde_json::from_str(&body).unwrap();
            assert_eq!(json["comparison"]["patch"], "+<script>unsafe&</script>\n");
            assert!(!json["item"].to_string().contains("unsafe"));
            let page = crate::filing_diff::view(&snapshot.entries[0]).html(escape_html);
            assert!(page.contains("+&lt;script&gt;unsafe&amp;&lt;/script&gt;"));
            assert!(!page.contains("<script>unsafe"));
        }
        let original = snapshot.entries[0].clone();
        for change in 0..12 {
            let mut item = original.clone();
            match change {
                0 => item.pending_filing.as_mut().unwrap().tree = "new".into(),
                1 => item.gate_stamp.as_mut().unwrap().files.clear(),
                2 => item.upstream_version = "2".into(),
                3 => item.pending_filing.as_mut().unwrap().source_project = "replacement".into(),
                4 => item.comparison_id = Some("different baseline".into()),
                5 => item.factory_version = "different".into(),
                6 => item.gate_stamp.as_mut().unwrap().tree = "different".into(),
                7 => item.pending_filing.as_mut().unwrap().kind = "maintenance".into(),
                8 => item.pending_filing.as_mut().unwrap().target_project = "other".into(),
                9 => item
                    .pending_filing
                    .as_mut()
                    .unwrap()
                    .source_packages
                    .clear(),
                10 => item.instance = "other".into(),
                _ => item.package = "other".into(),
            }
            assert!(matches!(
                crate::filing_diff::view(&item),
                crate::filing_diff::View::Missing { .. }
            ));
            if change >= 10 {
                continue;
            }
            snapshot.entries[0] = item;
            assert!(!route_test(&api, &snapshot, &config).body.contains("unsafe"));
            assert!(
                !crate::filing_diff::view(&snapshot.entries[0])
                    .html(escape_html)
                    .contains("unsafe")
            );
        }
        snapshot.entries = load();
        assert!(
            route_test(&api, &snapshot, &config)
                .body
                .contains("missing or evicted")
        );
    }

    /// Build a decide-mutation request in tests: a POST to the
    /// given path with a JSON body and the `Content-Type:
    /// application/json` header set.
    fn post_decide(path: &str, body: &str) -> HttpRequest {
        HttpRequest {
            update_check_v1: false,
            worker_protocol: is_worker_control(path),
            authorization: None,
            cookie: None,
            csrf_token: None,
            forwarded_proto: None,
            method: "POST".to_string(),
            path: path.to_string(),
            query: Vec::new(),
            body: body.as_bytes().to_vec(),
            content_type: Some("application/json".to_string()),
            loopback_trusted: false,
            forwarded_present: false,
            origin_null: false,
        }
    }

    /// Build a decide-mutation request with an explicit
    /// `Content-Type` (None = the header is absent).
    fn post_decide_content_type(path: &str, body: &str, content_type: Option<&str>) -> HttpRequest {
        HttpRequest {
            update_check_v1: false,
            worker_protocol: is_worker_control(path),
            authorization: None,
            cookie: None,
            csrf_token: None,
            forwarded_proto: None,
            method: "POST".to_string(),
            path: path.to_string(),
            query: Vec::new(),
            body: body.as_bytes().to_vec(),
            content_type: content_type.map(str::to_string),
            loopback_trusted: false,
            forwarded_present: false,
            origin_null: false,
        }
    }

    /// Route a decide mutation in tests: the production route
    /// over the test queue, with the dry-run override and peer
    /// address made explicit — the snapshot is canned (the decide
    /// handlers read post-act state from the live queue, not the
    /// snapshot).
    fn route_decide_test(
        request: &HttpRequest,
        queue: &Mutex<Queue>,
        config: &Config,
        dry_run_override: Option<bool>,
        remote: Option<SocketAddr>,
    ) -> Response {
        let queue_path = queue
            .try_lock()
            .map(|locked| locked.path().to_string())
            .unwrap_or_default();
        route_decide_test_on_path(
            request,
            queue,
            &queue_path,
            config,
            dry_run_override,
            remote,
        )
    }

    /// [`route_decide_test`] with the queue path named, for the
    /// held-lock tests where the path cannot be read off the
    /// locked queue.
    fn route_decide_test_on_path(
        request: &HttpRequest,
        queue: &Mutex<Queue>,
        queue_path: &str,
        config: &Config,
        dry_run_override: Option<bool>,
        remote: Option<SocketAddr>,
    ) -> Response {
        let snapshot = canned_snapshot();
        let dashboard = dashboard_for(&snapshot, &canned_budget());
        let panel = BudgetPanel::from_snapshots(&dashboard, config, None);
        let published = ArcSwap::from_pointee(PublishedState::default());
        route_dispatch(
            request,
            &dashboard,
            &panel,
            config,
            &mut ScanCache::default(),
            "config.yaml",
            queue,
            queue_path,
            &published,
            dry_run_override,
            remote,
        )
    }

    /// A live queue for the decide tests, with one of each
    /// decidable shape: an escalated entry (`esc-pkg`, handoff
    /// fingerprint `build:why?`), a pending testing-held entry
    /// (`test-pkg`, filing tree `abc123`), a graduation-eligible
    /// entry (`grad-pkg`, streak 1), and a review record (`obs:9`
    /// on `default`) — plus the temp dir that owns the queue
    /// file, so the tests can re-read it and prove the decision
    /// persisted.
    fn decide_test_queue() -> (
        Mutex<Queue>,
        crate::test_support::TestTempDir,
        std::path::PathBuf,
    ) {
        decide_test_queue_in(false)
    }

    fn decide_test_queue_shadow() -> (
        Mutex<Queue>,
        crate::test_support::TestTempDir,
        std::path::PathBuf,
    ) {
        decide_test_queue_in(true)
    }

    fn decide_test_queue_in(
        shadow: bool,
    ) -> (
        Mutex<Queue>,
        crate::test_support::TestTempDir,
        std::path::PathBuf,
    ) {
        let dir = crate::test_support::test_tempdir().unwrap();
        let path = dir.path().join(if shadow {
            "queue.json.dry-run"
        } else {
            "queue.json"
        });
        let mut queue = Queue::open(path.to_str().unwrap()).unwrap();
        let dry_run = DryRun::new(shadow);
        let mut esc = test_entry("esc-pkg", UpdateKind::Routine);
        esc.status = "escalated".to_string();
        esc.escalation_reason = Some("content silence".to_string());
        esc.handoff = Some(HandoffRecord::new(
            HandoffKind::Human,
            "build",
            HandoffProgress::default(),
            vec![],
            "why?",
            "",
            1,
            "worker-1",
            None,
        ));
        queue.add(esc, DedupChecks::none(), &dry_run).unwrap();
        let mut held = test_entry("test-pkg", UpdateKind::Routine);
        held.testing = true;
        held.pending_filing = Some(test_filing());
        queue.add(held, DedupChecks::none(), &dry_run).unwrap();
        let mut grad = test_entry("grad-pkg", UpdateKind::Routine);
        grad.testing = true;
        grad.testing_graduation_streak = 1;
        queue.add(grad, DedupChecks::none(), &dry_run).unwrap();
        queue.reviews_mut().push(test_record("obs:9", "default"));
        queue.save(&dry_run).unwrap();
        (Mutex::new(queue), dir, path)
    }

    /// A config with dry-run off, for the live decide tests:
    /// `Config::default()` is dry-run (live mutations need
    /// `--live`), so the canned config would turn every live
    /// test into a shadow record. The dry-run tests pass the
    /// override instead.
    fn live_config() -> Config {
        let mut config = canned_config();
        config.dry_run = false;
        config
    }

    #[test]
    fn worker_controls_check_live_identity_mode_and_contention() {
        use crate::queue::{RunAction, SpawnRecord};
        let (queue, _dir, path) = decide_test_queue();
        let dry = DryRun::new(false);
        let mut config = live_config();
        config.report_only = false;
        let body = {
            let mut q = queue.lock().unwrap();
            q.add(
                test_entry("active", UpdateKind::Routine),
                DedupChecks::none(),
                &dry,
            )
            .unwrap();
            q.set_status("active", "in_progress", &dry).unwrap();
            q.lock_entry("active", "worker", now_unix(), &dry).unwrap();
            q.record_spawn_for(
                "active",
                "",
                SpawnRecord::new("run-1", "c1", "worker", "."),
                &dry,
            )
            .unwrap();
            q.save(&dry).unwrap();
            let entry = q.find("active").unwrap();
            assert!(
                entry_view(entry, &config, true, &queue, &canned_snapshot())
                    .worker_control
                    .is_some()
            );
            assert!(
                entry_view(entry, &config, false, &queue, &canned_snapshot())
                    .worker_control
                    .is_none()
            );
            serde_json::to_string(&entry.run_request(RunAction::Cancel).unwrap()).unwrap()
        };
        let url = "/api/item/cancel";
        let post = post_decide(url, &body);
        let call = |request: &HttpRequest, cfg: &Config, dry| {
            audit_request_reset();
            let status = route_decide_test(request, &queue, cfg, dry, Some(loopback_addr())).status;
            audit_request_end();
            status
        };
        assert_eq!(call(&get(url), &config, None), 405);
        assert_eq!(call(&post, &config, Some(true)), 503);
        config.kill_switch = true;
        assert_eq!(call(&post, &config, None), 503);
        config.kill_switch = false;
        assert_eq!(
            route_decide_test(&post, &queue, &config, None, None).status,
            403
        );
        assert_eq!(
            call(&post_decide_content_type(url, &body, None), &config, None),
            415
        );
        assert_eq!(
            call(
                &post_decide(url, &body.replace("run-1", "old")),
                &config,
                None
            ),
            409
        );
        assert_eq!(
            call(
                &post_decide(url, &body.replace('{', "{\"extra\":1,")),
                &config,
                None
            ),
            400
        );
        assert_eq!(
            call(
                &post_decide(url, &body.replace("run-1", "run-1\\nforged")),
                &config,
                None
            ),
            400
        );
        {
            // During a cycle the cancel lands on the coordinated
            // disk queue; the live entry adopts it on the next
            // daemon save, and a repeat click stays idempotent.
            let held = queue.lock().unwrap();
            assert_eq!(
                route_decide_test_on_path(
                    &post,
                    &queue,
                    path.to_str().unwrap(),
                    &config,
                    None,
                    Some(loopback_addr()),
                )
                .status,
                200
            );
            assert!(!held.find("active").unwrap().cancelling());
            let disk = Queue::open_read(path.to_str().unwrap()).unwrap();
            assert!(disk.find("active").unwrap().cancelling());
        }
        assert_eq!(call(&post, &config, None), 200);
        assert_eq!(call(&post, &config, None), 200);
        assert_eq!(
            call(&post_decide("/api/item/retry", &body), &config, None),
            409
        );
        let saved = Queue::open_read(path.to_str().unwrap()).unwrap();
        let entry = saved.find("active").unwrap();
        assert!(entry.cancelling() && entry.spawn_record.is_some());
        assert!(
            entry_view(entry, &config, true, &queue, &canned_snapshot())
                .worker_control
                .is_none()
        );
    }

    #[test]
    fn cancel_retries_when_a_writer_lands_mid_attempt() {
        // A writer landing between the disk load and the run
        // CAS is a lost race, not a stale binding: the handler
        // reloads, re-validates the run binding, and records
        // instead of answering 409 for a click that still binds.
        use crate::queue::{RunAction, SpawnRecord};
        let (queue, _dir, path) = decide_test_queue();
        let dry = DryRun::new(false);
        let mut config = live_config();
        config.report_only = false;
        let body = {
            let mut q = queue.lock().unwrap();
            q.add(
                test_entry("active", UpdateKind::Routine),
                DedupChecks::none(),
                &dry,
            )
            .unwrap();
            q.set_status("active", "in_progress", &dry).unwrap();
            q.lock_entry("active", "worker", now_unix(), &dry).unwrap();
            q.record_spawn_for(
                "active",
                "",
                SpawnRecord::new("run-1", "c1", "worker", "."),
                &dry,
            )
            .unwrap();
            q.save(&dry).unwrap();
            serde_json::to_string(
                &q.find("active")
                    .unwrap()
                    .run_request(RunAction::Cancel)
                    .unwrap(),
            )
            .unwrap()
        };
        let _held = queue.lock().unwrap();
        Queue::race_next_run_save();
        let response = route_decide_test_on_path(
            &post_decide("/api/item/cancel", &body),
            &queue,
            path.to_str().unwrap(),
            &config,
            None,
            Some(loopback_addr()),
        );
        assert_eq!(response.status, 200, "{}", response.body);
        let disk = Queue::open_read(path.to_str().unwrap()).unwrap();
        assert!(disk.find("active").unwrap().cancelling());
    }

    #[test]
    fn mutation_origins_share_the_same_loopback_authorities() {
        for path in [
            run_controls::CANCEL,
            run_controls::RETRY,
            update_check::PATH,
        ] {
            for (host, allowed) in [
                ("localhost", true),
                ("[::1]", true),
                ("127.0.0.2:8080", true),
                ("127.0.0.2", true),
                ("::1", false),
                ("example.org", false),
            ] {
                let wire = format!(
                    "POST {path} HTTP/1.1\r\nHost: {host}\r\nOrigin: http://{host}\r\n\r\n"
                );
                assert_eq!(
                    parse_request_ui(wire.as_bytes()).is_ok(),
                    allowed,
                    "{path} {host}"
                );
            }
        }
    }

    #[test]
    fn origin_host_comparison_normalizes_case_and_default_port() {
        // Local-origin shapes (mutation, scope read/post):
        // host and scheme case and an explicit default port
        // on either side name the same origin.
        for head in [
            "POST /api/decide HTTP/1.1\r\nHost: LOCALHOST:8765\r\nOrigin: http://localhost:8765\r\n\r\n",
            "POST /api/decide HTTP/1.1\r\nHost: localhost:80\r\nOrigin: http://localhost\r\n\r\n",
            "POST /api/decide HTTP/1.1\r\nHost: localhost\r\nOrigin: HTTP://LOCALHOST:80\r\n\r\n",
            "GET /api/scope HTTP/1.1\r\nHost: LOCALHOST:80\r\nOrigin: http://localhost\r\n\r\n",
            "POST /api/scope/preview HTTP/1.1\r\nHost: localhost\r\nOrigin: http://LOCALHOST:80\r\n\r\n",
        ] {
            assert!(
                parse_head(head.as_bytes(), RequestBoundary::Daemon, None, &[]).is_ok(),
                "{head}"
            );
        }
        // Browser-auth same-origin shape (login POST, reads):
        // https default port too, either side.
        for head in [
            "POST /login HTTP/1.1\r\nHost: Example.COM:443\r\nOrigin: https://example.com\r\nX-Forwarded-Proto: https\r\n\r\n",
            "POST /login HTTP/1.1\r\nHost: example.com\r\nOrigin: HTTPS://EXAMPLE.com:443\r\nX-Forwarded-Proto: https\r\n\r\n",
            "POST /logout HTTP/1.1\r\nHost: example.com:80\r\nOrigin: http://EXAMPLE.COM\r\n\r\n",
            "GET / HTTP/1.1\r\nHost: EXAMPLE.com\r\nOrigin: https://example.com:443\r\nSec-Fetch-Site: same-origin\r\nX-Forwarded-Proto: https\r\n\r\n",
        ] {
            assert!(
                parse_head(head.as_bytes(), RequestBoundary::UiBrowserAuth, None, &[]).is_ok(),
                "{head}"
            );
        }
        // Token mutation from a non-loopback browser: the
        // same normalization on its http origin check.
        let remote: Option<SocketAddr> = Some("192.168.1.50:12345".parse().unwrap());
        let head = "POST /api/decide HTTP/1.1\r\nHost: EXAMPLE.com:80\r\nOrigin: http://example.com\r\nSec-Fetch-Site: same-origin\r\n\r\n";
        assert!(
            parse_head(head.as_bytes(), RequestBoundary::Daemon, remote, &[]).is_ok(),
            "{head}"
        );
        // Normalization widens nothing else: a default port
        // for the other scheme, a non-default port present
        // on one side only, or a different host still refuse.
        for head in [
            "POST /login HTTP/1.1\r\nHost: example.com:443\r\nOrigin: http://example.com\r\n\r\n",
            "POST /login HTTP/1.1\r\nHost: example.com:80\r\nOrigin: https://example.com\r\n\r\n",
            "POST /login HTTP/1.1\r\nHost: example.com\r\nOrigin: https://example.com:8443\r\n\r\n",
            "POST /login HTTP/1.1\r\nHost: example.com:8443\r\nOrigin: https://example.com\r\n\r\n",
            "POST /login HTTP/1.1\r\nHost: example.com:443\r\nOrigin: https://other.example\r\n\r\n",
            "POST /api/decide HTTP/1.1\r\nHost: localhost:443\r\nOrigin: http://localhost\r\n\r\n",
            "POST /api/decide HTTP/1.1\r\nHost: localhost\r\nOrigin: http://localhost:8765\r\n\r\n",
        ] {
            assert!(
                parse_head(head.as_bytes(), RequestBoundary::UiBrowserAuth, None, &[]).is_err(),
                "{head}"
            );
        }
    }

    #[test]
    fn origin_scheme_is_pinned_to_the_forwarded_proto() {
        // The browser check pins one scheme: the first
        // X-Forwarded-Proto value when a proxy attests it,
        // plain http for a direct request (the UI listener
        // terminates no TLS). The other scheme for the same
        // authority refuses on every browser-auth route, so
        // a plain-HTTP page on the dashboard host cannot ride
        // a TLS deployment (or the reverse), whichever origin
        // branch the route takes.
        let remote: Option<SocketAddr> = Some("192.168.1.50:12345".parse().unwrap());
        for head in [
            // TLS proxy shape: https Origin, attested https.
            "POST /login HTTP/1.1\r\nHost: example.com\r\nOrigin: https://example.com\r\nX-Forwarded-Proto: https\r\n\r\n",
            "POST /login HTTP/1.1\r\nHost: example.com\r\nOrigin: https://example.com\r\nX-Forwarded-Proto: HTTPS\r\n\r\n",
            // First value wins, as for the Secure cookie flag.
            "POST /login HTTP/1.1\r\nHost: example.com\r\nOrigin: https://example.com\r\nX-Forwarded-Proto: https, http\r\n\r\n",
            // Direct plain HTTP, with and without attestation.
            "POST /login HTTP/1.1\r\nHost: example.com:8080\r\nOrigin: http://example.com:8080\r\n\r\n",
            "POST /login HTTP/1.1\r\nHost: example.com:8080\r\nOrigin: http://example.com:8080\r\nX-Forwarded-Proto: http\r\n\r\n",
            // Headerless clients carry no Origin to pin; the
            // credential check still decides.
            "POST /login HTTP/1.1\r\nHost: example.com\r\nX-Forwarded-Proto: https\r\n\r\n",
            "POST /login HTTP/1.1\r\nHost: example.com\r\nX-Forwarded-Proto: bogus\r\n\r\n",
        ] {
            assert!(
                parse_head(head.as_bytes(), RequestBoundary::UiBrowserAuth, remote, &[]).is_ok(),
                "{head}"
            );
        }
        for head in [
            // Downgrade: http Origin under a TLS attestation,
            // on the auth, mutation, read and Authorization
            // branches alike.
            "POST /login HTTP/1.1\r\nHost: example.com\r\nOrigin: http://example.com\r\nX-Forwarded-Proto: https\r\n\r\n",
            "POST /api/decide HTTP/1.1\r\nHost: example.com\r\nOrigin: http://example.com\r\nSec-Fetch-Site: same-origin\r\nX-Forwarded-Proto: https\r\n\r\n",
            "GET / HTTP/1.1\r\nHost: example.com\r\nOrigin: http://example.com\r\nSec-Fetch-Site: same-origin\r\nX-Forwarded-Proto: https\r\n\r\n",
            "GET /unknown HTTP/1.1\r\nHost: example.com\r\nAuthorization: Basic eA==\r\nOrigin: http://example.com\r\nX-Forwarded-Proto: https\r\n\r\n",
            // The loopback-Host branch is pinned too.
            "POST /api/scope/preview HTTP/1.1\r\nHost: localhost:8765\r\nOrigin: http://localhost:8765\r\nX-Forwarded-Proto: https\r\n\r\n",
            // Upgrade claim: https Origin with no attestation
            // (a proxy that does not overwrite the header is
            // not a TLS deployment this gate can see), or an
            // http attestation.
            "POST /login HTTP/1.1\r\nHost: example.com\r\nOrigin: https://example.com\r\n\r\n",
            "POST /login HTTP/1.1\r\nHost: example.com\r\nOrigin: https://example.com\r\nX-Forwarded-Proto: http\r\n\r\n",
            "POST /login HTTP/1.1\r\nHost: example.com\r\nOrigin: http://example.com\r\nX-Forwarded-Proto: https, http\r\n\r\n",
            // A malformed attestation pins no scheme: any
            // Origin refuses.
            "POST /login HTTP/1.1\r\nHost: example.com\r\nOrigin: http://example.com\r\nX-Forwarded-Proto: bogus\r\n\r\n",
            "POST /login HTTP/1.1\r\nHost: example.com\r\nOrigin: https://example.com\r\nX-Forwarded-Proto: \r\n\r\n",
        ] {
            assert!(
                parse_head(head.as_bytes(), RequestBoundary::UiBrowserAuth, remote, &[]).is_err(),
                "{head}"
            );
        }
    }

    #[test]
    fn all_mutations_and_browser_reads_refuse_rebound_origins() {
        for path in ["/api/priority", "/api/decide", "/api/review-decide"] {
            for headers in [
                "Host: evil.example\r\nOrigin: http://evil.example",
                "Host: localhost:8765\r\nOrigin: https://other.example",
                "Host: localhost:8765\r\nSec-Fetch-Site: cross-site",
                "Host: localhost:8765\r\nHost: localhost:8765",
                "Host: localhost:8765\r\nOrigin: http://localhost:8765\r\nOrigin: http://localhost:8765",
            ] {
                let wire = format!("POST {path} HTTP/1.1\r\n{headers}\r\n\r\n");
                assert!(parse_request(wire.as_bytes()).is_err(), "{path} {headers}");
            }
            for headers in [
                "Host: localhost:8765\r\nOrigin: http://localhost:8765",
                "Host: daemon:8081",
            ] {
                let wire = format!("POST {path} HTTP/1.1\r\n{headers}\r\n\r\n");
                assert!(parse_request(wire.as_bytes()).is_ok(), "{path} {headers}");
            }
        }
        for path in ["/api/state", "/api/entry-view?package=foo", "/"] {
            for headers in [
                "Host: evil.example\r\nOrigin: http://evil.example\r\nSec-Fetch-Site: same-origin",
                "Host: evil.example\r\nSec-Fetch-Site: none",
                "Host: localhost:8765\r\nOrigin: https://other.example",
                "Host: localhost:8765\r\nSec-Fetch-Site: cross-site",
            ] {
                let wire = format!("GET {path} HTTP/1.1\r\n{headers}\r\n\r\n");
                assert!(parse_request(wire.as_bytes()).is_err(), "{path} {headers}");
            }
            for headers in [
                "Host: localhost:8765\r\nOrigin: http://localhost:8765\r\nSec-Fetch-Site: same-origin",
                "Host: localhost:8765\r\nSec-Fetch-Site: none",
                "Host: daemon:8081",
            ] {
                let wire = format!("GET {path} HTTP/1.1\r\n{headers}\r\n\r\n");
                assert!(parse_request(wire.as_bytes()).is_ok(), "{path} {headers}");
            }
        }
    }

    #[test]
    fn browser_read_gate_keeps_lan_reads_and_refuses_unknown_peer_origins() {
        let wire = "GET /api/state HTTP/1.1\r\nHost: 192.168.1.5:8080\r\nOrigin: http://192.168.1.5:8080\r\nSec-Fetch-Site: same-origin\r\n\r\n";
        let lan: Option<SocketAddr> = Some("192.168.1.9:12345".parse().unwrap());
        assert!(
            read_request(
                &mut wire.as_bytes(),
                Instant::now() + Duration::from_secs(60),
                lan,
            )
            .is_ok()
        );
        assert!(
            read_request(
                &mut wire.as_bytes(),
                Instant::now() + Duration::from_secs(60),
                None,
            )
            .is_err()
        );
    }

    #[test]
    fn parser_does_not_audit_worker_control_parse_refusals() {
        let output = crate::test_support::run_child_test(
            "api::tests::worker_controls_refuse_cross_origin_browser_posts",
        );
        let stderr = String::from_utf8_lossy(&output.stderr);
        for action in ["cancel", "retry"] {
            assert_eq!(
                stderr
                    .matches(&format!(
                        "freshcrab-ui: refused mutation /api/item/{action}"
                    ))
                    .count(),
                0,
                "{stderr}"
            );
        }
        assert!(!stderr.contains("other.example") && !stderr.contains("?x=1"));
    }

    #[test]
    fn worker_controls_refuse_cross_origin_browser_posts() {
        for action in ["cancel", "retry"] {
            let request = |headers: &str| {
                parse_request_ui(
                    format!(
                "POST /api/item/{action}?x=1 HTTP/1.1\r\nHost: localhost:8765\r\n{headers}\r\n\r\n"
            )
                    .as_bytes(),
                )
            };
            assert!(request("Origin: http://localhost:8765").is_ok());
            assert!(request("Origin: https://other.example").is_err());
            // Origin: null from a loopback caller parses;
            // the handler CSRF gate decides the mutation.
            assert!(request("Origin: null").is_ok());
            assert!(request("Sec-Fetch-Site: cross-site").is_err());
            assert!(request("hOsT: localhost:8765").is_err());
            assert!(request("Sec-Fetch-Site: same-origin\r\nsEc-FeTch-Site: same-origin").is_err());
            assert!(request("Origin : https://other.example").is_err());
            assert!(request("\nOrigin: https://other.example").is_err());
            assert!(
                request("Origin: http://localhost:8765\r\nOrigin: http://localhost:8765").is_err()
            );
        }
    }

    #[test]
    fn decide_unparks_escalated_entry_and_persists() {
        let (queue, _dir, path) = decide_test_queue();
        let response = route_decide_test(
            &post_decide(
                "/api/decide",
                r#"{"package":"esc-pkg","fingerprint":"build:why?","decision":"retry","decided_by":"tom"}"#,
            ),
            &queue,
            &live_config(),
            None,
            Some(loopback_addr()),
        );
        assert_eq!(response.status, 200);
        let body: serde_json::Value = serde_json::from_str(&response.body).unwrap();
        assert_eq!(body["package"], "esc-pkg");
        assert_eq!(body["outcome"], "unparked");
        assert_eq!(body["recorded"], true);
        assert_eq!(body["dry_run"], false);
        // In memory the entry is pending again with the decision
        // recorded; on disk the same, re-read from the file.
        let locked = lock_queue(&queue);
        let entry = locked.find("esc-pkg").unwrap();
        assert_eq!(entry.status, "pending");
        assert!(entry.handoff_decision.is_some());
        drop(locked);
        let reread = Queue::open_read(path.to_str().unwrap()).unwrap();
        let entry = reread.find("esc-pkg").unwrap();
        assert_eq!(entry.status, "pending");
        assert!(entry.handoff_decision.is_some());
    }

    #[test]
    fn decide_recorded_decision_shows_on_the_item_page() {
        let (queue, _dir, _path) = decide_test_queue();
        let response = route_decide_test(
            &post_decide(
                "/api/decide",
                r#"{"package":"esc-pkg","fingerprint":"build:why?","decision":"retry","decided_by":"tom"}"#,
            ),
            &queue,
            &live_config(),
            None,
            Some(loopback_addr()),
        );
        assert_eq!(response.status, 200);
        // The item page is store-read: re-snapshot from the live
        // queue and render the entry — the recorded decision is
        // in the full-record dump.
        let locked = lock_queue(&queue);
        let snapshot = QueueSnapshot::from_queue_at(&locked, now_unix());
        let entry = locked.find("esc-pkg").unwrap();
        let _ = &snapshot;
        let page = Response::pretty_json(&served_entry(entry, &live_config()));
        assert!(page.contains("retry"), "page was: {page}");
        assert!(page.contains("build:why?"), "page was: {page}");
    }

    #[test]
    fn decide_approves_testing_review() {
        let (queue, _dir, _path) = decide_test_queue();
        let fingerprint = {
            let locked = lock_queue(&queue);
            locked
                .find("test-pkg")
                .unwrap()
                .testing_review_fingerprint()
                .unwrap()
        };
        let body_text = serde_json::json!({
            "package": "test-pkg",
            "fingerprint": fingerprint,
            "decision": "approve",
            "decided_by": "tom",
        })
        .to_string();
        let response = route_decide_test(
            &post_decide("/api/decide", &body_text),
            &queue,
            &live_config(),
            None,
            Some(loopback_addr()),
        );
        assert_eq!(response.status, 200);
        let body: serde_json::Value = serde_json::from_str(&response.body).unwrap();
        assert_eq!(body["outcome"], "testing-review-approved");
        let locked = lock_queue(&queue);
        assert!(locked.find("test-pkg").unwrap().testing_review_approved());
    }

    #[test]
    fn decide_omitted_instance_reports_testing_review_on_resolved_instance() {
        // An omitted-instance decide landing on a non-default
        // instance's testing-held entry reports
        // `testing-review-approved`: the outcome label reads
        // the entry the selector resolved to, not the default
        // instance's entry.
        let dir = crate::test_support::test_tempdir().unwrap();
        let path = dir.path().join("queue.json");
        let mut queue = Queue::open(path.to_str().unwrap()).unwrap();
        let mut held = test_entry("test-pkg", UpdateKind::Routine);
        held.instance = "other".to_string();
        held.testing = true;
        held.pending_filing = Some(test_filing());
        queue
            .add(held, DedupChecks::none(), &DryRun::new(false))
            .unwrap();
        queue.save(&DryRun::new(false)).unwrap();
        let queue = Mutex::new(queue);
        let fingerprint = {
            let locked = lock_queue(&queue);
            locked
                .find_for("test-pkg", "other")
                .unwrap()
                .testing_review_fingerprint()
                .unwrap()
        };
        let body_text = serde_json::json!({
            "package": "test-pkg",
            "fingerprint": fingerprint,
            "decision": "approve",
            "decided_by": "tom",
        })
        .to_string();
        let response = route_decide_test(
            &post_decide("/api/decide", &body_text),
            &queue,
            &live_config(),
            None,
            Some(loopback_addr()),
        );
        assert_eq!(response.status, 200);
        let body: serde_json::Value = serde_json::from_str(&response.body).unwrap();
        assert_eq!(body["outcome"], "testing-review-approved");
        let locked = lock_queue(&queue);
        assert!(
            locked
                .find_for("test-pkg", "other")
                .unwrap()
                .testing_review_approved()
        );
    }

    /// A review record whose forward the submitter held in a
    /// testing run: the snapshot gives it a forward fingerprint
    /// to decide on, and the binding gives it the forward package
    /// (`foo`) the decision lookup scopes by.
    fn held_forward_record() -> ReviewRecord {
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
    fn decide_approves_held_forward() {
        // The `forward-approved` outcome: a decision for a held
        // forward on a review record — no queue entry for the
        // package — records on the record and reports
        // `forward-approved`. The explicit empty instance
        // selects the default review record.
        let dir = crate::test_support::test_tempdir().unwrap();
        let path = dir.path().join("queue.json");
        let mut queue = Queue::open(path.to_str().unwrap()).unwrap();
        queue.reviews_mut().push(held_forward_record());
        // An entry for the same package already carries a
        // recorded testing approval: the outcome must name the
        // forward this decide recorded on, not that post-state.
        let mut entry = test_entry("foo", UpdateKind::Routine);
        entry.testing = true;
        entry.pending_filing = Some(test_filing());
        let entry_fingerprint = entry.testing_review_fingerprint().unwrap();
        entry.handoff_decision = Some(HandoffDecision::new(
            &entry_fingerprint,
            "approve",
            "tom",
            None,
            None,
        ));
        assert!(entry.testing_review_approved());
        let dry_run = DryRun::new(false);
        queue.add(entry, DedupChecks::none(), &dry_run).unwrap();
        queue.save(&dry_run).unwrap();
        let queue = Mutex::new(queue);
        let fingerprint = {
            let locked = lock_queue(&queue);
            locked.reviews()[0]
                .testing_review_fingerprint()
                .expect("held with a snapshot")
        };
        let body_text = serde_json::json!({
            "package": "foo",
            "instance": "",
            "fingerprint": fingerprint,
            "decision": "approve",
            "decided_by": "tom",
        })
        .to_string();
        let response = route_decide_test(
            &post_decide("/api/decide", &body_text),
            &queue,
            &live_config(),
            None,
            Some(loopback_addr()),
        );
        assert_eq!(response.status, 200);
        let body: serde_json::Value = serde_json::from_str(&response.body).unwrap();
        assert_eq!(body["outcome"], "forward-approved");
        let locked = lock_queue(&queue);
        assert!(locked.reviews()[0].testing_review_approved());
    }

    #[test]
    fn decide_refuses_a_terminal_held_forward() {
        // A terminal record retains its testing hold, but the
        // submitter files no terminal forward: the decide must
        // not report `forward-approved` for it. With no queue
        // entry for the package there is nothing to decide on,
        // so the answer is the same 404 as a missing package
        // and nothing records.
        let dir = crate::test_support::test_tempdir().unwrap();
        let path = dir.path().join("queue.json");
        let mut queue = Queue::open(path.to_str().unwrap()).unwrap();
        let mut record = held_forward_record();
        let fingerprint = record
            .testing_review_fingerprint()
            .expect("held with a snapshot");
        record.status = "terminal".to_string();
        queue.reviews_mut().push(record);
        let dry_run = DryRun::new(false);
        queue.save(&dry_run).unwrap();
        let queue = Mutex::new(queue);
        let body_text = serde_json::json!({
            "package": "foo",
            "instance": "",
            "fingerprint": fingerprint,
            "decision": "approve",
            "decided_by": "tom",
        })
        .to_string();
        let response = route_decide_test(
            &post_decide("/api/decide", &body_text),
            &queue,
            &live_config(),
            None,
            Some(loopback_addr()),
        );
        assert_eq!(response.status, 404);
        let locked = lock_queue(&queue);
        assert!(locked.reviews()[0].testing_review_decision.is_none());
        assert!(!locked.reviews()[0].testing_review_approved());
    }

    #[test]
    fn operator_queue_is_live_when_free_and_disk_when_held() {
        let (queue, _dir, path) = decide_test_queue();
        let config = live_config();
        assert!(matches!(
            operator_queue(
                &queue,
                path.to_str().unwrap(),
                config.ui_base_url.clone(),
                &DryRun::new(false),
            ),
            Ok(locked) if locked.is_live()
        ));
        let _held = queue.lock().unwrap();
        let Ok(disk) = operator_queue(
            &queue,
            path.to_str().unwrap(),
            config.ui_base_url.clone(),
            &DryRun::new(false),
        ) else {
            panic!("disk queue opens while the lock is held");
        };
        assert!(!disk.is_live());
        assert!(disk.find("esc-pkg").is_some());
    }

    #[test]
    fn decide_lands_on_disk_when_queue_locked() {
        // A decide POST while the daemon holds the queue lock
        // for a cycle records through the coordinated disk path
        // instead of refusing for the cycle's whole length: the
        // response records, the disk queue carries the decision,
        // the published snapshot overlays it for read-back, and
        // the daemon's next save merges it into the live queue.
        let (state, _dir, path) = decide_test_state();
        let held = state.queue.lock().unwrap();
        let response = route_decide_published_test(
            &post_decide(
                "/api/decide",
                r#"{"package":"esc-pkg","fingerprint":"build:why?","decision":"retry","decided_by":"tom"}"#,
            ),
            &state,
            &live_config(),
            None,
            Some(loopback_addr()),
        );
        assert_eq!(response.status, 200, "{}", response.body);
        let disk = Queue::open_read(path.to_str().unwrap()).unwrap();
        assert!(disk.find("esc-pkg").unwrap().handoff_decision.is_some());
        assert!(held.find("esc-pkg").unwrap().handoff_decision.is_none());
        let published = state.read_published().unwrap();
        let entry = published
            .snapshot
            .entries
            .iter()
            .find(|entry| entry.package == "esc-pkg")
            .unwrap();
        assert!(entry.handoff_decision.is_some());
        drop(held);
        let mut locked = state.queue.lock().unwrap();
        locked.save(&DryRun::new(false)).unwrap();
        assert!(locked.find("esc-pkg").unwrap().handoff_decision.is_some());
    }

    #[test]
    fn decide_overlay_keeps_snapshot_cycle_progress() {
        // The published snapshot carries this cycle's in-memory
        // progress for the entry; the disk decide overlays only
        // the fields the act changed, never the whole stale disk
        // row over the snapshot row.
        let (state, _dir, _path) = decide_test_state();
        state.published.rcu(|current| {
            let mut next = (**current).clone();
            let mut snapshot = (**next.snapshot.as_ref().unwrap()).clone();
            let entry = snapshot
                .entries
                .iter_mut()
                .find(|entry| entry.package == "esc-pkg")
                .unwrap();
            entry.upstream_version = "9.9-cycle".to_string();
            next.snapshot = Some(Arc::new(snapshot));
            Arc::new(next)
        });
        let _held = state.queue.lock().unwrap();
        let response = route_decide_published_test(
            &post_decide(
                "/api/decide",
                r#"{"package":"esc-pkg","fingerprint":"build:why?","decision":"retry","decided_by":"tom"}"#,
            ),
            &state,
            &live_config(),
            None,
            Some(loopback_addr()),
        );
        assert_eq!(response.status, 200, "{}", response.body);
        let published = state.read_published().unwrap();
        let entry = published
            .snapshot
            .entries
            .iter()
            .find(|entry| entry.package == "esc-pkg")
            .unwrap();
        assert!(entry.handoff_decision.is_some());
        assert_eq!(entry.upstream_version, "9.9-cycle");
    }

    #[test]
    fn review_decide_dry_run_does_not_overlay_snapshot() {
        // A dry-run review decide against a live daemon during a
        // cycle is a namespace mismatch: it records nothing and
        // the snapshot record keeps its cycle progress instead of
        // being replaced by the unmutated disk record.
        let (state, _dir, _path) = decide_test_state();
        state.published.rcu(|current| {
            let mut next = (**current).clone();
            let mut snapshot = (**next.snapshot.as_ref().unwrap()).clone();
            let record = snapshot
                .reviews
                .iter_mut()
                .find(|record| record.reference == "obs:9")
                .unwrap();
            record.human_decision = Some("cycle-progress".to_string());
            next.snapshot = Some(Arc::new(snapshot));
            Arc::new(next)
        });
        let _held = state.queue.lock().unwrap();
        let response = route_decide_published_test(
            &post_decide(
                "/api/review-decide",
                r#"{"instance":"default","reference":"obs:9","decision":"approved"}"#,
            ),
            &state,
            &live_config(),
            Some(true),
            Some(loopback_addr()),
        );
        assert_eq!(response.status, 409, "{}", response.body);
        assert!(
            response.body.contains("namespace mismatch"),
            "{}",
            response.body
        );
        let published = state.read_published().unwrap();
        let record = published
            .snapshot
            .reviews
            .iter()
            .find(|record| record.reference == "obs:9")
            .unwrap();
        assert_eq!(record.human_decision.as_deref(), Some("cycle-progress"));
    }

    #[test]
    fn decide_dry_run_lands_on_shadow_disk_when_queue_locked() {
        // A dry-run decide while a shadow cycle holds the lock
        // records through the coordinated disk path into the
        // shadow fork: outcome labelled `-shadow`, the live
        // sibling never created, and the published snapshot
        // overlays the decision for read-back.
        let (queue, _dir, shadow_path) = decide_test_queue_shadow();
        let live_path = shadow_path.with_file_name("queue.json");
        let state = seed_state(queue, &live_path);
        let _held = state.queue.lock().unwrap();
        let response = route_decide_published_test(
            &post_decide(
                "/api/decide",
                r#"{"package":"esc-pkg","fingerprint":"build:why?","decision":"retry","decided_by":"tom"}"#,
            ),
            &state,
            &live_config(),
            Some(true),
            Some(loopback_addr()),
        );
        assert_eq!(response.status, 200, "{}", response.body);
        let body: serde_json::Value = serde_json::from_str(&response.body).unwrap();
        assert_eq!(body["outcome"], "recorded-shadow");
        assert_eq!(body["recorded"], true);
        assert!(!live_path.exists(), "live store must not be created");
        let shadow = Queue::open_read(shadow_path.to_str().unwrap()).unwrap();
        assert!(shadow.find("esc-pkg").unwrap().handoff_decision.is_some());
        let published = state.read_published().unwrap();
        assert!(published.snapshot.shadow);
        let entry = published
            .snapshot
            .entries
            .iter()
            .find(|entry| entry.package == "esc-pkg")
            .unwrap();
        assert!(entry.handoff_decision.is_some());
    }

    #[test]
    fn review_decide_lands_on_disk_when_queue_locked() {
        let (state, _dir, path) = decide_test_state();
        let held = state.queue.lock().unwrap();
        let response = route_decide_published_test(
            &post_decide(
                "/api/review-decide",
                r#"{"instance":"default","reference":"obs:9","decision":"approved"}"#,
            ),
            &state,
            &live_config(),
            None,
            Some(loopback_addr()),
        );
        assert_eq!(response.status, 200, "{}", response.body);
        let disk = Queue::open_read(path.to_str().unwrap()).unwrap();
        assert_eq!(
            disk.find_review("default", "obs:9")
                .unwrap()
                .human_decision
                .as_deref(),
            Some("approved")
        );
        assert!(
            held.find_review("default", "obs:9")
                .unwrap()
                .human_decision
                .is_none()
        );
        let published = state.read_published().unwrap();
        let record = published
            .snapshot
            .reviews
            .iter()
            .find(|record| record.reference == "obs:9")
            .unwrap();
        assert_eq!(record.human_decision.as_deref(), Some("approved"));
        drop(held);
        let mut locked = state.queue.lock().unwrap();
        locked.save(&DryRun::new(false)).unwrap();
        assert_eq!(
            locked
                .find_review("default", "obs:9")
                .unwrap()
                .human_decision
                .as_deref(),
            Some("approved")
        );
    }

    #[test]
    fn decide_revision_stale_when_snapshot_question_moved() {
        // The published snapshot is the viewed state: the cycle
        // re-escalated the entry in memory (same fingerprint, new
        // revision) and published it, while the disk row still
        // carries the viewed revision. A decide presenting the
        // viewed revision must refuse stale instead of landing on
        // disk and merging onto the new question.
        let (state, _dir, path) = decide_test_state();
        let viewed =
            decision_revision_of(state.queue.lock().unwrap().find("esc-pkg").unwrap()).unwrap();
        state.published.rcu(|current| {
            let mut next = (**current).clone();
            let mut snapshot = (**next.snapshot.as_ref().unwrap()).clone();
            let entry = snapshot
                .entries
                .iter_mut()
                .find(|entry| entry.package == "esc-pkg")
                .unwrap();
            entry.handoff.as_mut().unwrap().decision_revision = "f".repeat(64);
            next.snapshot = Some(Arc::new(snapshot));
            Arc::new(next)
        });
        let _held = state.queue.lock().unwrap();
        let body = format!(
            r#"{{"package":"esc-pkg","instance":"","decision_revision":"{viewed}","decision":"retry","decided_by":"tom"}}"#
        );
        let response = route_decide_published_test(
            &post_decide("/api/decide", &body),
            &state,
            &live_config(),
            None,
            Some(loopback_addr()),
        );
        assert_eq!(response.status, 409, "{}", response.body);
        let disk = Queue::open_read(path.to_str().unwrap()).unwrap();
        assert!(disk.find("esc-pkg").unwrap().handoff_decision.is_none());
        assert_eq!(disk.find("esc-pkg").unwrap().status, "escalated");
    }

    #[test]
    fn review_decide_revision_stale_when_snapshot_question_moved() {
        // The review-record half: the snapshot record
        // re-escalated with a fresh revision while disk still
        // carries the viewed one; the viewed revision refuses.
        let (state, _dir, path) = decide_test_state();
        let viewed = {
            let mut locked = state.queue.lock().unwrap();
            let mut records = ReviewQueue::new(&mut locked);
            assert!(
                records.escalate("default", "obs:9", "first reason", Some("ship it?"), "fp-1",)
            );
            records.save(&DryRun::new(false)).unwrap();
            let revision =
                review_decision_revision(locked.find_review("default", "obs:9").unwrap()).unwrap();
            refresh_published_snapshot(&state.published, &locked);
            revision
        };
        state.published.rcu(|current| {
            let mut next = (**current).clone();
            let mut snapshot = (**next.snapshot.as_ref().unwrap()).clone();
            let record = snapshot
                .reviews
                .iter_mut()
                .find(|record| record.reference == "obs:9")
                .unwrap();
            record.escalation_revision = Some("e".repeat(64));
            next.snapshot = Some(Arc::new(snapshot));
            Arc::new(next)
        });
        let _held = state.queue.lock().unwrap();
        let body = format!(
            r#"{{"instance":"default","reference":"obs:9","decision":"approved","decision_revision":"{viewed}"}}"#
        );
        let response = route_decide_published_test(
            &post_decide("/api/review-decide", &body),
            &state,
            &live_config(),
            None,
            Some(loopback_addr()),
        );
        assert_eq!(response.status, 409, "{}", response.body);
        let disk = Queue::open_read(path.to_str().unwrap()).unwrap();
        let record = disk.find_review("default", "obs:9").unwrap();
        assert_eq!(record.status, "escalated");
        assert!(record.human_decision.is_none());
    }

    #[test]
    fn disk_decide_does_not_merge_onto_replaced_question() {
        // Merge backstop: the decide lands on disk for the
        // viewed question, then the cycle re-escalates the same
        // fingerprint with a new revision in memory before the
        // daemon save. The field merge must not adopt the
        // decision or the unpark onto the new question, and the
        // retained overlay must not read it back over the new
        // question at publish.
        let (state, _dir, _path) = decide_test_state();
        state.mark_cycle_started(now_unix());
        state.watch_cycle(&mut state.queue.lock().unwrap(), false);
        let mut held = state.queue.lock().unwrap();
        let response = route_decide_published_test(
            &post_decide(
                "/api/decide",
                r#"{"package":"esc-pkg","fingerprint":"build:why?","decision":"retry","decided_by":"tom"}"#,
            ),
            &state,
            &live_config(),
            None,
            Some(loopback_addr()),
        );
        assert_eq!(response.status, 200, "{}", response.body);
        // The cycle replaces the question in memory: same
        // fingerprint, fresh revision, still escalated.
        let viewed_revision = decision_revision_of(held.find("esc-pkg").unwrap()).unwrap();
        held.escalate_for("esc-pkg", "", "a different reason", &DryRun::new(false))
            .unwrap();
        assert_ne!(
            decision_revision_of(held.find("esc-pkg").unwrap()).unwrap(),
            viewed_revision
        );
        held.report_progress();
        let published = state.read_published().unwrap();
        let slot = published
            .snapshot
            .entries
            .iter()
            .find(|entry| entry.package == "esc-pkg")
            .unwrap();
        assert!(
            slot.handoff_decision.is_none(),
            "overlay read the decision back over the replaced question"
        );
        assert_eq!(slot.status, "escalated");
        held.save(&DryRun::new(false)).unwrap();
        let entry = held.find("esc-pkg").unwrap();
        assert!(entry.handoff_decision.is_none());
        assert_eq!(entry.status, "escalated");
        assert_ne!(
            entry.handoff.as_ref().unwrap().decision_revision,
            viewed_revision
        );
    }

    #[test]
    fn disk_review_decide_does_not_merge_onto_replaced_question() {
        // The record half of the merge backstop: a disk-landed
        // terminal decision must not adopt onto a record the
        // cycle re-escalated with a fresh revision.
        let (state, _dir, _path) = decide_test_state();
        {
            let mut locked = state.queue.lock().unwrap();
            let mut records = ReviewQueue::new(&mut locked);
            assert!(
                records.escalate("default", "obs:9", "first reason", Some("ship it?"), "fp-1",)
            );
            records.save(&DryRun::new(false)).unwrap();
            refresh_published_snapshot(&state.published, &locked);
        }
        let mut held = state.queue.lock().unwrap();
        let response = route_decide_published_test(
            &post_decide(
                "/api/review-decide",
                r#"{"instance":"default","reference":"obs:9","decision":"approved"}"#,
            ),
            &state,
            &live_config(),
            None,
            Some(loopback_addr()),
        );
        assert_eq!(response.status, 200, "{}", response.body);
        {
            let mut records = ReviewQueue::new(&mut held);
            assert!(records.escalate(
                "default",
                "obs:9",
                "a different reason",
                Some("drop it?"),
                "fp-2",
            ));
            records.write_back();
        }
        held.save(&DryRun::new(false)).unwrap();
        let record = held.find_review("default", "obs:9").unwrap();
        assert_eq!(record.status, "escalated");
        assert!(record.human_decision.is_none());
    }

    #[test]
    fn disk_cancel_does_not_merge_onto_replaced_run() {
        // The run-control sibling: a disk-landed cancel for run-1
        // must not adopt onto the entry after the cycle recorded
        // a replacement spawn (new run, bumped generation).
        use crate::queue::{RunAction, SpawnRecord};
        let (state, _dir, _path) = decide_test_state();
        let dry = DryRun::new(false);
        let body = {
            let mut q = state.queue.lock().unwrap();
            q.add(
                test_entry("active", UpdateKind::Routine),
                DedupChecks::none(),
                &dry,
            )
            .unwrap();
            q.set_status("active", "in_progress", &dry).unwrap();
            q.lock_entry("active", "worker", now_unix(), &dry).unwrap();
            q.record_spawn_for(
                "active",
                "",
                SpawnRecord::new("run-1", "c1", "worker", "."),
                &dry,
            )
            .unwrap();
            q.save(&dry).unwrap();
            refresh_published_snapshot(&state.published, &q);
            serde_json::to_string(
                &q.find("active")
                    .unwrap()
                    .run_request(RunAction::Cancel)
                    .unwrap(),
            )
            .unwrap()
        };
        let mut config = live_config();
        config.report_only = false;
        let mut held = state.queue.lock().unwrap();
        let response = route_decide_published_test(
            &post_decide("/api/item/cancel", &body),
            &state,
            &config,
            None,
            Some(loopback_addr()),
        );
        assert_eq!(response.status, 200, "{}", response.body);
        // The cycle finishes run-1 and records run-2 in memory.
        held.clear_spawn_for("active", "", &dry).unwrap();
        held.record_spawn_for(
            "active",
            "",
            SpawnRecord::new("run-2", "c2", "worker", "."),
            &dry,
        )
        .unwrap();
        held.save(&dry).unwrap();
        let entry = held.find("active").unwrap();
        assert!(!entry.cancelling(), "cancel for run-1 adopted onto run-2");
        assert_eq!(entry.spawn_record.as_ref().unwrap().run_id, "run-2");
    }

    #[test]
    fn cancel_stale_when_snapshot_run_moved() {
        // Handler half for run controls: the snapshot already
        // shows the replacement run, so a cancel click bound to
        // the old run refuses instead of landing on disk.
        use crate::queue::{RunAction, SpawnRecord};
        let (state, _dir, path) = decide_test_state();
        let dry = DryRun::new(false);
        let body = {
            let mut q = state.queue.lock().unwrap();
            q.add(
                test_entry("active", UpdateKind::Routine),
                DedupChecks::none(),
                &dry,
            )
            .unwrap();
            q.set_status("active", "in_progress", &dry).unwrap();
            q.lock_entry("active", "worker", now_unix(), &dry).unwrap();
            q.record_spawn_for(
                "active",
                "",
                SpawnRecord::new("run-1", "c1", "worker", "."),
                &dry,
            )
            .unwrap();
            q.save(&dry).unwrap();
            refresh_published_snapshot(&state.published, &q);
            serde_json::to_string(
                &q.find("active")
                    .unwrap()
                    .run_request(RunAction::Cancel)
                    .unwrap(),
            )
            .unwrap()
        };
        state.published.rcu(|current| {
            let mut next = (**current).clone();
            let mut snapshot = (**next.snapshot.as_ref().unwrap()).clone();
            let entry = snapshot
                .entries
                .iter_mut()
                .find(|entry| entry.package == "active")
                .unwrap();
            entry.spawn_record = Some(SpawnRecord::new("run-2", "c2", "worker", "."));
            entry.run_generation += 1;
            next.snapshot = Some(Arc::new(snapshot));
            Arc::new(next)
        });
        let mut config = live_config();
        config.report_only = false;
        let _held = state.queue.lock().unwrap();
        let response = route_decide_published_test(
            &post_decide("/api/item/cancel", &body),
            &state,
            &config,
            None,
            Some(loopback_addr()),
        );
        assert_eq!(response.status, 409, "{}", response.body);
        let disk = Queue::open_read(path.to_str().unwrap()).unwrap();
        assert!(!disk.find("active").unwrap().cancelling());
    }

    #[test]
    fn retry_refuses_when_snapshot_shows_in_flight_sibling() {
        // The cycle created a pending sibling for the work item
        // in memory and published it; the disk queue still shows
        // only the cancelled entry, so the disk retry check
        // cannot see the sibling. The handler must refuse from
        // the snapshot instead of recording a duplicate
        // in-flight row.
        use crate::queue::{CancelPhase, RunAction, SpawnRecord};
        let (state, _dir, path) = decide_test_state();
        let dry = DryRun::new(false);
        let body = {
            let mut q = state.queue.lock().unwrap();
            q.add(
                test_entry("active", UpdateKind::Routine),
                DedupChecks::none(),
                &dry,
            )
            .unwrap();
            q.set_status("active", "in_progress", &dry).unwrap();
            q.lock_entry("active", "worker", now_unix(), &dry).unwrap();
            q.record_spawn_for(
                "active",
                "",
                SpawnRecord::new("run-1", "c1", "worker", "."),
                &dry,
            )
            .unwrap();
            q.save(&dry).unwrap();
            let cancel = q
                .find("active")
                .unwrap()
                .run_request(RunAction::Cancel)
                .unwrap();
            assert!(
                q.request_run_action(RunAction::Cancel, &cancel, &dry)
                    .unwrap()
            );
            let active = q.find("active").unwrap().clone();
            q.reconcile_cancel(&active, CancelPhase::Cancelled, now_unix(), &dry)
                .unwrap();
            q.save(&dry).unwrap();
            refresh_published_snapshot(&state.published, &q);
            serde_json::to_string(
                &q.find("active")
                    .unwrap()
                    .run_request(RunAction::Retry(1))
                    .unwrap(),
            )
            .unwrap()
        };
        state.published.rcu(|current| {
            let mut next = (**current).clone();
            let mut snapshot = (**next.snapshot.as_ref().unwrap()).clone();
            let mut sibling = snapshot
                .entries
                .iter()
                .find(|entry| entry.package == "active")
                .unwrap()
                .clone();
            sibling.instance = "other".to_string();
            sibling.status = "pending".to_string();
            sibling.cancellation = None;
            snapshot.entries.push(sibling);
            next.snapshot = Some(Arc::new(snapshot));
            Arc::new(next)
        });
        let mut config = live_config();
        config.report_only = false;
        config.watch_all_packages = true;
        let _held = state.queue.lock().unwrap();
        let response = route_decide_published_test(
            &post_decide("/api/item/retry", &body),
            &state,
            &config,
            None,
            Some(loopback_addr()),
        );
        assert_eq!(response.status, 409, "{}", response.body);
        let disk = Queue::open_read(path.to_str().unwrap()).unwrap();
        assert_eq!(disk.find("active").unwrap().status, "cancelled");
    }

    #[test]
    fn retry_success_requeues_cancelled_entry_and_persists() {
        // The item-retry success path end to end through the
        // API route: a cancelled entry with a reconciled
        // cancellation retries to pending on disk, with the
        // cancellation marked retried. The refusal shapes are
        // pinned beside this; the success shape was not.
        use crate::queue::{CancelPhase, RunAction, SpawnRecord};
        let (state, _dir, path) = decide_test_state();
        let dry = DryRun::new(false);
        let body = {
            let mut q = state.queue.lock().unwrap();
            q.add(
                test_entry("active", UpdateKind::Routine),
                DedupChecks::none(),
                &dry,
            )
            .unwrap();
            q.set_status("active", "in_progress", &dry).unwrap();
            q.lock_entry("active", "worker", now_unix(), &dry).unwrap();
            q.record_spawn_for(
                "active",
                "",
                SpawnRecord::new("run-1", "c1", "worker", "."),
                &dry,
            )
            .unwrap();
            q.save(&dry).unwrap();
            let cancel = q
                .find("active")
                .unwrap()
                .run_request(RunAction::Cancel)
                .unwrap();
            assert!(
                q.request_run_action(RunAction::Cancel, &cancel, &dry)
                    .unwrap()
            );
            let active = q.find("active").unwrap().clone();
            q.reconcile_cancel(&active, CancelPhase::Cancelled, now_unix(), &dry)
                .unwrap();
            q.save(&dry).unwrap();
            refresh_published_snapshot(&state.published, &q);
            serde_json::to_string(
                &q.find("active")
                    .unwrap()
                    .run_request(RunAction::Retry(1))
                    .unwrap(),
            )
            .unwrap()
        };
        let mut config = live_config();
        config.report_only = false;
        config.watch_all_packages = true;
        let _held = state.queue.lock().unwrap();
        let response = route_decide_published_test(
            &post_decide("/api/item/retry", &body),
            &state,
            &config,
            None,
            Some(loopback_addr()),
        );
        assert_eq!(response.status, 200, "{}", response.body);
        let disk = Queue::open_read(path.to_str().unwrap()).unwrap();
        let entry = disk.find("active").unwrap();
        assert_eq!(entry.status, "pending");
        assert_eq!(
            entry.cancellation.as_ref().map(|c| c.phase),
            Some(CancelPhase::Retried)
        );
    }

    #[test]
    fn overlay_drops_on_replacement_and_bounds_absent_retention() {
        // A replacement entry (same package+instance, new
        // created_at, new question) supersedes a retained
        // overlay: the stale decided row must not read back
        // beside it on any rebuild. A genuinely absent row
        // (created on disk during the cycle) reads back at
        // first but retention is bounded, so a pruned row
        // cannot pin a phantom forever. The record half
        // bounds the same way.
        let (state, _dir, _path) = decide_test_state();
        let before = state.queue.lock().unwrap().find("esc-pkg").unwrap().clone();
        let mut after = before.clone();
        after.status = "pending".to_string();
        after.handoff_decision = Some(HandoffDecision::new(
            "build:why?",
            "retry",
            "tom",
            None,
            None,
        ));
        let mut overlay = PendingOverlay::Entry {
            before: Box::new(before.clone()),
            after: Box::new(after),
            absent_rebuilds: 0,
        };
        let mut replacement = before.clone();
        replacement.created_at = "9999999999".to_string();
        replacement.handoff.as_mut().unwrap().decision_revision = "f".repeat(64);
        for rebuild in 1..=2 {
            let mut snapshot = canned_snapshot();
            snapshot.entries = vec![replacement.clone()];
            assert!(
                !overlay.apply(&mut snapshot),
                "replacement rebuild {rebuild} retained the stale overlay"
            );
            assert_eq!(
                snapshot.entries.len(),
                1,
                "phantom row on rebuild {rebuild}"
            );
            assert!(snapshot.entries[0].handoff_decision.is_none());
        }
        // Absent slot: retained at first, dropped within a bound.
        let mut retained = true;
        for _ in 0..64 {
            let mut snapshot = canned_snapshot();
            snapshot.entries = Vec::new();
            retained = overlay.apply(&mut snapshot);
            if !retained {
                assert!(snapshot.entries.is_empty(), "dropped overlay still pushed");
                break;
            }
            assert_eq!(snapshot.entries.len(), 1);
        }
        assert!(!retained, "absent entry overlay retained forever");

        let record_before = state
            .queue
            .lock()
            .unwrap()
            .find_review("default", "obs:9")
            .unwrap()
            .clone();
        let mut record_after = record_before.clone();
        record_after.status = "terminal".to_string();
        record_after.human_decision = Some("approved".to_string());
        let mut record_overlay = PendingOverlay::Record {
            before: Box::new(record_before),
            after: Box::new(record_after),
            absent_rebuilds: 0,
        };
        let mut retained = true;
        for _ in 0..64 {
            let mut snapshot = canned_snapshot();
            snapshot.reviews = Vec::new();
            retained = record_overlay.apply(&mut snapshot);
            if !retained {
                assert!(snapshot.reviews.is_empty(), "dropped overlay still pushed");
                break;
            }
            assert_eq!(snapshot.reviews.len(), 1);
        }
        assert!(!retained, "absent record overlay retained forever");

        // Checks half: an act-added check the merge pruned
        // must not push back forever either.
        let check = crate::queue::checks::Check {
            id: 7,
            instance: String::new(),
            package: "esc-pkg".to_string(),
            requested_at: 1,
            completed_at: None,
            outcome: crate::queue::checks::Outcome::Pending,
        };
        let mut checks_overlay = PendingOverlay::Checks {
            before: Vec::new(),
            after: vec![check],
            absent_rebuilds: 0,
        };
        let mut retained = true;
        for _ in 0..64 {
            let mut snapshot = canned_snapshot();
            snapshot.update_checks = Vec::new();
            retained = checks_overlay.apply(&mut snapshot);
            if !retained {
                assert!(snapshot.update_checks.is_empty());
                break;
            }
            assert_eq!(snapshot.update_checks.len(), 1);
        }
        assert!(!retained, "absent checks overlay retained forever");
    }

    #[test]
    fn retry_overlay_drops_beside_snapshot_in_flight_sibling() {
        // A retry overlay landed before the cycle created the
        // sibling: once a rebuild shows the in-flight sibling,
        // the overlay must not read the retried row back as a
        // second in-flight row.
        use crate::queue::{CancelPhase, Cancellation};
        let mut before = test_entry("active", UpdateKind::Routine);
        before.status = "cancelled".to_string();
        before.cancellation = Some(Cancellation {
            run_id: "run-1".to_string(),
            generation: 0,
            phase: CancelPhase::Cancelled,
            requested_at: 1,
            reconciled_at: Some(2),
            updated_at: 2,
            kill: Default::default(),
        });
        let mut after = before.clone();
        after.status = "pending".to_string();
        after.cancellation.as_mut().unwrap().phase = CancelPhase::Retried;
        let mut overlay = PendingOverlay::Entry {
            before: Box::new(before.clone()),
            after: Box::new(after),
            absent_rebuilds: 0,
        };
        let mut sibling = before.clone();
        sibling.instance = "other".to_string();
        sibling.status = "pending".to_string();
        sibling.cancellation = None;
        let mut snapshot = canned_snapshot();
        snapshot.entries = vec![before, sibling];
        assert!(!overlay.apply(&mut snapshot));
        assert_eq!(snapshot.entries[0].status, "cancelled");
    }

    #[test]
    fn decide_revision_stale_when_snapshot_question_restamped_and_moved() {
        // The cycle restamped the entry instance ("" -> "default")
        // and re-escalated it in memory, publishing both; the disk
        // row still carries the viewed revision under the empty
        // instance. The snapshot check identifies the row by
        // work-item match when no exact-instance row stands, so
        // the viewed revision refuses instead of landing on disk
        // and being suppressed at the merge.
        let (state, _dir, path) = decide_test_state();
        let viewed =
            decision_revision_of(state.queue.lock().unwrap().find("esc-pkg").unwrap()).unwrap();
        state.published.rcu(|current| {
            let mut next = (**current).clone();
            let mut snapshot = (**next.snapshot.as_ref().unwrap()).clone();
            let entry = snapshot
                .entries
                .iter_mut()
                .find(|entry| entry.package == "esc-pkg")
                .unwrap();
            entry.instance = "default".to_string();
            entry.handoff.as_mut().unwrap().decision_revision = "f".repeat(64);
            next.snapshot = Some(Arc::new(snapshot));
            Arc::new(next)
        });
        let _held = state.queue.lock().unwrap();
        let body = format!(
            r#"{{"package":"esc-pkg","instance":"","decision_revision":"{viewed}","decision":"retry","decided_by":"tom"}}"#
        );
        let response = route_decide_published_test(
            &post_decide("/api/decide", &body),
            &state,
            &live_config(),
            None,
            Some(loopback_addr()),
        );
        assert_eq!(response.status, 409, "{}", response.body);
        let disk = Queue::open_read(path.to_str().unwrap()).unwrap();
        assert!(disk.find("esc-pkg").unwrap().handoff_decision.is_none());
        assert_eq!(disk.find("esc-pkg").unwrap().status, "escalated");
    }

    #[test]
    fn cancel_stale_when_snapshot_run_restamped_and_moved() {
        // The run-control half: the snapshot shows the entry
        // restamped to "default" on the replacement run while the
        // disk row still carries the viewed run under the empty
        // instance. The cancel click bound to the viewed run
        // refuses instead of recording an act the merge would
        // suppress.
        use crate::queue::{RunAction, SpawnRecord};
        let (state, _dir, path) = decide_test_state();
        let dry = DryRun::new(false);
        let body = {
            let mut q = state.queue.lock().unwrap();
            q.add(
                test_entry("active", UpdateKind::Routine),
                DedupChecks::none(),
                &dry,
            )
            .unwrap();
            q.set_status("active", "in_progress", &dry).unwrap();
            q.lock_entry("active", "worker", now_unix(), &dry).unwrap();
            q.record_spawn_for(
                "active",
                "",
                SpawnRecord::new("run-1", "c1", "worker", "."),
                &dry,
            )
            .unwrap();
            q.save(&dry).unwrap();
            refresh_published_snapshot(&state.published, &q);
            serde_json::to_string(
                &q.find("active")
                    .unwrap()
                    .run_request(RunAction::Cancel)
                    .unwrap(),
            )
            .unwrap()
        };
        state.published.rcu(|current| {
            let mut next = (**current).clone();
            let mut snapshot = (**next.snapshot.as_ref().unwrap()).clone();
            let entry = snapshot
                .entries
                .iter_mut()
                .find(|entry| entry.package == "active")
                .unwrap();
            entry.instance = "default".to_string();
            entry.spawn_record = Some(SpawnRecord::new("run-2", "c2", "worker", "."));
            entry.run_generation += 1;
            next.snapshot = Some(Arc::new(snapshot));
            Arc::new(next)
        });
        let mut config = live_config();
        config.report_only = false;
        let _held = state.queue.lock().unwrap();
        let response = route_decide_published_test(
            &post_decide("/api/item/cancel", &body),
            &state,
            &config,
            None,
            Some(loopback_addr()),
        );
        assert_eq!(response.status, 409, "{}", response.body);
        let disk = Queue::open_read(path.to_str().unwrap()).unwrap();
        assert!(!disk.find("active").unwrap().cancelling());
    }

    #[test]
    fn cancel_not_refused_by_sibling_instance_snapshot_row() {
        // A snapshot row for a different non-empty instance is a
        // sibling work item, not this entry restamped: its moved
        // run does not refuse a cancel that still binds the disk
        // row for the named instance.
        use crate::queue::{RunAction, SpawnRecord};
        let (state, _dir, path) = decide_test_state();
        let dry = DryRun::new(false);
        let body = {
            let mut q = state.queue.lock().unwrap();
            let mut entry = test_entry("active", UpdateKind::Routine);
            entry.instance = "github:example".to_string();
            q.add(entry, DedupChecks::none(), &dry).unwrap();
            q.set_status_for("active", "github:example", "in_progress", &dry)
                .unwrap();
            q.lock_entry_for("active", "github:example", "worker", now_unix(), &dry)
                .unwrap();
            q.record_spawn_for(
                "active",
                "github:example",
                SpawnRecord::new("run-1", "c1", "worker", "."),
                &dry,
            )
            .unwrap();
            q.save(&dry).unwrap();
            refresh_published_snapshot(&state.published, &q);
            serde_json::to_string(
                &q.find_for("active", "github:example")
                    .unwrap()
                    .run_request(RunAction::Cancel)
                    .unwrap(),
            )
            .unwrap()
        };
        state.published.rcu(|current| {
            let mut next = (**current).clone();
            let mut snapshot = (**next.snapshot.as_ref().unwrap()).clone();
            let entry = snapshot
                .entries
                .iter_mut()
                .find(|entry| entry.package == "active")
                .unwrap();
            entry.instance = "gitlab:example".to_string();
            entry.spawn_record = Some(SpawnRecord::new("run-2", "c2", "worker", "."));
            entry.run_generation += 1;
            next.snapshot = Some(Arc::new(snapshot));
            Arc::new(next)
        });
        let mut config = live_config();
        config.report_only = false;
        let _held = state.queue.lock().unwrap();
        let response = route_decide_published_test(
            &post_decide("/api/item/cancel", &body),
            &state,
            &config,
            None,
            Some(loopback_addr()),
        );
        assert_eq!(response.status, 200, "{}", response.body);
        let disk = Queue::open_read(path.to_str().unwrap()).unwrap();
        assert!(
            disk.find_for("active", "github:example")
                .unwrap()
                .cancelling()
        );
    }

    #[test]
    fn overlay_drops_on_restamped_replacement() {
        // The replacement row carries the restamped instance
        // ("default") and a new created_at: the retained overlay
        // for the empty-instance row drops instead of pushing the
        // stale decided row beside its replacement. A genuinely
        // absent row beside a different non-empty instance still
        // reads back.
        let (state, _dir, _path) = decide_test_state();
        let before = state.queue.lock().unwrap().find("esc-pkg").unwrap().clone();
        let mut after = before.clone();
        after.status = "pending".to_string();
        after.handoff_decision = Some(HandoffDecision::new(
            "build:why?",
            "retry",
            "tom",
            None,
            None,
        ));
        let mut overlay = PendingOverlay::Entry {
            before: Box::new(before.clone()),
            after: Box::new(after.clone()),
            absent_rebuilds: 0,
        };
        let mut replacement = before.clone();
        replacement.instance = "default".to_string();
        replacement.created_at = "9999999999".to_string();
        replacement.handoff.as_mut().unwrap().decision_revision = "f".repeat(64);
        let mut snapshot = canned_snapshot();
        snapshot.entries = vec![replacement];
        assert!(
            !overlay.apply(&mut snapshot),
            "restamped replacement retained the stale overlay"
        );
        assert_eq!(snapshot.entries.len(), 1, "phantom row beside replacement");
        assert!(snapshot.entries[0].handoff_decision.is_none());

        let mut absent_after = after;
        absent_after.instance = "github:example".to_string();
        let mut absent_overlay = PendingOverlay::Entry {
            before: Box::new(before.clone()),
            after: Box::new(absent_after),
            absent_rebuilds: 0,
        };
        let mut sibling = before;
        sibling.instance = "gitlab:example".to_string();
        sibling.created_at = "9999999999".to_string();
        let mut snapshot = canned_snapshot();
        snapshot.entries = vec![sibling];
        assert!(
            absent_overlay.apply(&mut snapshot),
            "absent row beside a sibling instance dropped instead of reading back"
        );
        assert_eq!(snapshot.entries.len(), 2);
    }

    #[test]
    fn disk_overlay_survives_progress_and_publish_until_merge() {
        // A disk-landed decide/review-decide during a cycle
        // overlays the published snapshot for read-back; the
        // stage-boundary progress publish and the cycle-end
        // publish rebuild the snapshot from the live queue,
        // which has not merged the disk write yet, and must not
        // erase the recorded decisions. The daemon save merges
        // them and the read-back stands.
        let (state, _dir, _path) = decide_test_state();
        state.mark_cycle_started(now_unix());
        state.watch_cycle(&mut state.queue.lock().unwrap(), false);
        let held = state.queue.lock().unwrap();
        for request in [
            post_decide(
                "/api/decide",
                r#"{"package":"esc-pkg","fingerprint":"build:why?","decision":"retry","decided_by":"tom"}"#,
            ),
            post_decide(
                "/api/review-decide",
                r#"{"instance":"default","reference":"obs:9","decision":"approved"}"#,
            ),
        ] {
            let response = route_decide_published_test(
                &request,
                &state,
                &live_config(),
                None,
                Some(loopback_addr()),
            );
            assert_eq!(response.status, 200, "{}", response.body);
        }
        let assert_recorded = |stage: &str| {
            let published = state.read_published().unwrap();
            let entry = published
                .snapshot
                .entries
                .iter()
                .find(|entry| entry.package == "esc-pkg")
                .unwrap();
            assert!(
                entry.handoff_decision.is_some(),
                "decide overlay erased at {stage}"
            );
            let record = published
                .snapshot
                .reviews
                .iter()
                .find(|record| record.reference == "obs:9")
                .unwrap();
            assert_eq!(
                record.human_decision.as_deref(),
                Some("approved"),
                "review-decide overlay erased at {stage}"
            );
        };
        assert_recorded("overlay");
        held.report_progress();
        assert_recorded("stage-boundary progress publish");
        let observer = state.observer.lock().unwrap();
        state.publish(
            &held,
            &observer,
            None,
            CycleStatus {
                in_progress: false,
                started_at: None,
                finished_at: Some(now_unix()),
            },
            state.load_releaser_audit(held.is_shadow()),
        );
        drop(observer);
        assert_recorded("cycle-end publish");
        assert!(held.find("esc-pkg").unwrap().handoff_decision.is_none());
        drop(held);
        let mut locked = state.queue.lock().unwrap();
        locked.save(&DryRun::new(false)).unwrap();
        assert!(locked.find("esc-pkg").unwrap().handoff_decision.is_some());
        drop(locked);
        assert_recorded("daemon merge save");
    }

    #[test]
    fn run_action_rows_diff_is_act_only_after_a_concurrent_writer() {
        // A writer lands a field change between the operator
        // load and the run CAS: the before row captured after
        // the merge already carries the writer's field, so
        // the overlay diff is the cancel alone and cannot
        // overwrite cycle progress with the writer's field.
        use crate::queue::{RunAction, SpawnRecord};
        let (queue, _dir, path) = decide_test_queue();
        let dry = DryRun::new(false);
        let body = {
            let mut q = queue.lock().unwrap();
            q.add(
                test_entry("active", UpdateKind::Routine),
                DedupChecks::none(),
                &dry,
            )
            .unwrap();
            q.set_status("active", "in_progress", &dry).unwrap();
            q.lock_entry("active", "worker", now_unix(), &dry).unwrap();
            q.record_spawn_for(
                "active",
                "",
                SpawnRecord::new("run-1", "c1", "worker", "."),
                &dry,
            )
            .unwrap();
            q.save(&dry).unwrap();
            q.find("active")
                .unwrap()
                .run_request(RunAction::Cancel)
                .unwrap()
        };
        let mut operator = Queue::open_read(path.to_str().unwrap()).unwrap();
        let mut writer = Queue::open_read(path.to_str().unwrap()).unwrap();
        writer
            .heartbeat_entry_for(
                "active",
                "",
                Some("build".to_string()),
                HandoffProgress::default(),
                now_unix(),
                &dry,
            )
            .unwrap();
        assert_eq!(
            writer.save_if_unmodified(&dry).unwrap(),
            crate::queue::GuardedSave::Written
        );
        let (before, after) = operator
            .request_run_action_rows(RunAction::Cancel, &body, &dry)
            .unwrap()
            .expect("cancel lands");
        let before = before
            .entries
            .iter()
            .find(|entry| entry.package == "active")
            .unwrap();
        let after = after
            .entries
            .iter()
            .find(|entry| entry.package == "active")
            .unwrap();
        assert_eq!(before.lock.as_ref().unwrap().step.as_deref(), Some("build"));
        assert_eq!(after.lock.as_ref().unwrap().step.as_deref(), Some("build"));
        assert!(!before.cancelling());
        assert!(after.cancelling());
    }

    #[test]
    fn cancel_overlay_survives_progress_publish() {
        // The cancel half of the overlay-survives-progress
        // rule: a disk-landed cancel during a cycle stays
        // read back across the stage-boundary publish.
        use crate::queue::{RunAction, SpawnRecord};
        let (state, _dir, _path) = decide_test_state();
        let dry = DryRun::new(false);
        let body = {
            let mut q = state.queue.lock().unwrap();
            q.add(
                test_entry("active", UpdateKind::Routine),
                DedupChecks::none(),
                &dry,
            )
            .unwrap();
            q.set_status("active", "in_progress", &dry).unwrap();
            q.lock_entry("active", "worker", now_unix(), &dry).unwrap();
            q.record_spawn_for(
                "active",
                "",
                SpawnRecord::new("run-1", "c1", "worker", "."),
                &dry,
            )
            .unwrap();
            q.save(&dry).unwrap();
            refresh_published_snapshot(&state.published, &q);
            serde_json::to_string(
                &q.find("active")
                    .unwrap()
                    .run_request(RunAction::Cancel)
                    .unwrap(),
            )
            .unwrap()
        };
        let mut config = live_config();
        config.report_only = false;
        state.mark_cycle_started(now_unix());
        state.watch_cycle(&mut state.queue.lock().unwrap(), false);
        let held = state.queue.lock().unwrap();
        let response = route_decide_published_test(
            &post_decide("/api/item/cancel", &body),
            &state,
            &config,
            None,
            Some(loopback_addr()),
        );
        assert_eq!(response.status, 200, "{}", response.body);
        let cancelling = |stage: &str| {
            assert!(
                state
                    .read_published()
                    .unwrap()
                    .snapshot
                    .entries
                    .iter()
                    .find(|entry| entry.package == "active")
                    .unwrap()
                    .cancelling(),
                "cancel overlay erased at {stage}"
            );
        };
        cancelling("overlay");
        held.report_progress();
        cancelling("stage-boundary progress publish");
    }

    #[test]
    fn repeat_disk_cancel_keeps_the_overlay_across_progress() {
        // A repeat cancel click during the same cycle is
        // idempotent on disk and must not prune or replace
        // the retained overlay: read-back still shows the
        // cancel after the progress publish.
        use crate::queue::{RunAction, SpawnRecord};
        let (state, _dir, _path) = decide_test_state();
        let dry = DryRun::new(false);
        let body = {
            let mut q = state.queue.lock().unwrap();
            q.add(
                test_entry("active", UpdateKind::Routine),
                DedupChecks::none(),
                &dry,
            )
            .unwrap();
            q.set_status("active", "in_progress", &dry).unwrap();
            q.lock_entry("active", "worker", now_unix(), &dry).unwrap();
            q.record_spawn_for(
                "active",
                "",
                SpawnRecord::new("run-1", "c1", "worker", "."),
                &dry,
            )
            .unwrap();
            q.save(&dry).unwrap();
            refresh_published_snapshot(&state.published, &q);
            serde_json::to_string(
                &q.find("active")
                    .unwrap()
                    .run_request(RunAction::Cancel)
                    .unwrap(),
            )
            .unwrap()
        };
        let mut config = live_config();
        config.report_only = false;
        state.mark_cycle_started(now_unix());
        state.watch_cycle(&mut state.queue.lock().unwrap(), false);
        let held = state.queue.lock().unwrap();
        for click in 1..=2 {
            let response = route_decide_published_test(
                &post_decide("/api/item/cancel", &body),
                &state,
                &config,
                None,
                Some(loopback_addr()),
            );
            assert_eq!(response.status, 200, "click {click}: {}", response.body);
        }
        held.report_progress();
        assert!(
            state
                .read_published()
                .unwrap()
                .snapshot
                .entries
                .iter()
                .find(|entry| entry.package == "active")
                .unwrap()
                .cancelling(),
            "cancel overlay erased by progress publish after repeat click"
        );
    }

    #[test]
    fn live_mutation_flushes_only_its_own_notifications() {
        // A landed live act flushes its recorded events only:
        // the daemon's pending event stays pending and its due
        // retry stays queued, exactly like the disk path's
        // fresh sink. A refused act discards only its own
        // events, never the daemon's pending set.
        use crate::http::FakeHttpClient;
        use crate::notify::NotifyEvent;
        let (queue, _dir, path) = decide_test_queue();
        let client = Arc::new(FakeHttpClient::new());
        let notifier = Notifier::with_urls(
            Some("https://discord.example/hook".to_string()),
            None,
            client.clone(),
        );
        let entries: Vec<QueueEntry> = queue.lock().unwrap().entries().to_vec();
        let entry = |package: &str| {
            entries
                .iter()
                .find(|entry| entry.package == package)
                .unwrap()
                .clone()
        };
        // One due retry and one daemon pending event.
        notifier.notify(&NotifyEvent::blocked_package(&entry("esc-pkg"), "retry"));
        notifier.flush(&DryRun::new(false));
        notifier.make_retries_due();
        notifier.notify(&NotifyEvent::blocked_package(&entry("grad-pkg"), "daemon"));
        assert_eq!(notifier.pending_len(), 1);
        queue.lock().unwrap().set_notifier(notifier.clone());
        let published = ArcSwap::from_pointee(PublishedState::default());
        let config = live_config();
        let posted = client.posted().len();
        let act_entry = entry("test-pkg");
        let Ok(((), disk)) = coordinated_mutation(
            &queue,
            path.to_str().unwrap(),
            &published,
            &config,
            &DryRun::new(false),
            "test act",
            |locked| {
                locked
                    .notifier()
                    .notify(&NotifyEvent::blocked_package(&act_entry, "act"));
                Ok(((), true))
            },
        ) else {
            panic!("live act lands");
        };
        assert!(disk.is_none());
        assert_eq!(
            client.posted().len(),
            posted + 1,
            "only the act event posts inline"
        );
        assert_eq!(notifier.pending_len(), 1, "daemon pending untouched");
        // A refused act discards only its own event.
        let refused_entry = entry("test-pkg");
        let refused = coordinated_mutation(
            &queue,
            path.to_str().unwrap(),
            &published,
            &config,
            &DryRun::new(false),
            "test act",
            |locked| {
                locked
                    .notifier()
                    .notify(&NotifyEvent::blocked_package(&refused_entry, "refused"));
                Err::<((), bool), Response>(Response::bad_request(true))
            },
        );
        assert!(refused.is_err());
        assert_eq!(client.posted().len(), posted + 1);
        assert_eq!(notifier.pending_len(), 1, "daemon pending survives refusal");
        // The daemon flush still sends retry and pending.
        notifier.flush(&DryRun::new(false));
        assert_eq!(client.posted().len(), posted + 3);
        assert_eq!(notifier.pending_len(), 0);
    }

    #[test]
    fn operator_queue_disk_notifier_carries_the_configured_ui_base() {
        let (queue, _dir, path) = decide_test_queue();
        let _held = queue.lock().unwrap();
        let Ok(disk) = operator_queue(
            &queue,
            path.to_str().unwrap(),
            Some("https://freshcrab.lab.example".to_string()),
            &DryRun::new(false),
        ) else {
            panic!("disk queue opens while the lock is held");
        };
        assert_eq!(
            disk.notifier().ui_base_url().as_deref(),
            Some("https://freshcrab.lab.example")
        );
    }

    #[test]
    fn decide_graduates_eligible_package() {
        let (queue, _dir, path) = decide_test_queue();
        let response = route_decide_test(
            &post_decide(
                "/api/decide",
                r#"{"package":"grad-pkg","fingerprint":"testing-graduation:grad-pkg","decision":"approve","decided_by":"tom"}"#,
            ),
            &queue,
            &live_config(),
            None,
            Some(loopback_addr()),
        );
        assert_eq!(response.status, 200);
        let body: serde_json::Value = serde_json::from_str(&response.body).unwrap();
        assert_eq!(body["outcome"], "graduated");
        let reread = Queue::open_read(path.to_str().unwrap()).unwrap();
        assert!(reread.find("grad-pkg").unwrap().testing_graduated);
    }

    #[test]
    fn decide_fingerprint_mismatch_is_400() {
        let (queue, _dir, _path) = decide_test_queue();
        let response = route_decide_test(
            &post_decide(
                "/api/decide",
                r#"{"package":"esc-pkg","fingerprint":"build:something-else","decision":"retry","decided_by":"tom"}"#,
            ),
            &queue,
            &live_config(),
            None,
            Some(loopback_addr()),
        );
        assert_eq!(response.status, 400);
        // Nothing moved: the entry is still escalated.
        let locked = lock_queue(&queue);
        assert_eq!(locked.find("esc-pkg").unwrap().status, "escalated");
    }

    #[test]
    fn decide_unknown_package_is_404() {
        let (queue, _dir, _path) = decide_test_queue();
        let response = route_decide_test(
            &post_decide(
                "/api/decide",
                r#"{"package":"nope","fingerprint":"build:why?","decision":"retry","decided_by":"tom"}"#,
            ),
            &queue,
            &live_config(),
            None,
            Some(loopback_addr()),
        );
        assert_eq!(response.status, 404);
    }

    #[test]
    fn decide_hotfix_only_package_is_400_not_404() {
        // The decidable pre-check is package-wide, not `find`
        // (empty-instance only): a package with only a Hotfix
        // entry — non-empty instance — must reach the recorder's
        // 400, not the pre-check's 404.
        let (queue, _dir, _path) = decide_test_queue();
        {
            let mut locked = lock_queue(&queue);
            let dry_run = DryRun::new(false);
            let mut hotfix = test_entry("hotfix-pkg", UpdateKind::Hotfix);
            hotfix.instance = "obs:9".to_string();
            locked.add(hotfix, DedupChecks::none(), &dry_run).unwrap();
        }
        let response = route_decide_test(
            &post_decide(
                "/api/decide",
                r#"{"package":"hotfix-pkg","fingerprint":"build:why?","decision":"retry","decided_by":"tom"}"#,
            ),
            &queue,
            &live_config(),
            None,
            Some(loopback_addr()),
        );
        assert_eq!(response.status, 400);
    }

    #[test]
    fn decide_split_approval_evidence_is_400() {
        let (queue, _dir, _path) = decide_test_queue();
        let response = route_decide_test(
            &post_decide(
                "/api/decide",
                r#"{"package":"esc-pkg","fingerprint":"build:why?","decision":"retry","decided_by":"tom","review_event_id":"42"}"#,
            ),
            &queue,
            &live_config(),
            None,
            Some(loopback_addr()),
        );
        assert_eq!(response.status, 400);
        let locked = lock_queue(&queue);
        assert_eq!(locked.find("esc-pkg").unwrap().status, "escalated");
    }

    #[test]
    fn decide_namespace_mismatch_is_409_and_writes_nothing() {
        let (queue, _dir, path) = decide_test_queue();
        let response = route_decide_test(
            &post_decide(
                "/api/decide",
                r#"{"package":"esc-pkg","fingerprint":"build:why?","decision":"retry","decided_by":"tom"}"#,
            ),
            &queue,
            &live_config(),
            Some(true),
            Some(loopback_addr()),
        );
        assert_eq!(response.status, 409, "{}", response.body);
        // Unchanged in memory and on disk.
        let locked = lock_queue(&queue);
        let entry = locked.find("esc-pkg").unwrap();
        assert_eq!(entry.status, "escalated");
        assert!(entry.handoff_decision.is_none());
        drop(locked);
        let reread = Queue::open_read(path.to_str().unwrap()).unwrap();
        let entry = reread.find("esc-pkg").unwrap();
        assert_eq!(entry.status, "escalated");
        assert!(entry.handoff_decision.is_none());
    }

    #[test]
    fn decide_config_dry_run_records_into_shadow() {
        // The canned config is dry-run and no override is given,
        // so the effective dry-run comes from the config: on the
        // shadow store the decision records into the preview.
        let (queue, _dir, path) = decide_test_queue_shadow();
        let response = route_decide_test(
            &post_decide(
                "/api/decide",
                r#"{"package":"esc-pkg","fingerprint":"build:why?","decision":"retry","decided_by":"tom"}"#,
            ),
            &queue,
            &canned_config(),
            None,
            Some(loopback_addr()),
        );
        assert_eq!(response.status, 200, "{}", response.body);
        let body: serde_json::Value = serde_json::from_str(&response.body).unwrap();
        assert_eq!(body["outcome"], "recorded-shadow");
        assert_eq!(body["recorded"], true);
        assert_eq!(body["dry_run"], true);
        let locked = lock_queue(&queue);
        assert!(locked.find("esc-pkg").unwrap().handoff_decision.is_some());
        drop(locked);
        // The live sibling was never created.
        assert!(!path.with_file_name("queue.json").exists());
        let reread = Queue::open_read(path.to_str().unwrap()).unwrap();
        assert!(reread.find("esc-pkg").unwrap().handoff_decision.is_some());
    }

    #[test]
    fn decide_dry_run_graduation_records_into_shadow() {
        let (queue, _dir, _path) = decide_test_queue_shadow();
        let response = route_decide_test(
            &post_decide(
                "/api/decide",
                r#"{"package":"grad-pkg","fingerprint":"testing-graduation:grad-pkg","decision":"approve","decided_by":"tom"}"#,
            ),
            &queue,
            &live_config(),
            Some(true),
            Some(loopback_addr()),
        );
        assert_eq!(response.status, 200, "{}", response.body);
        let body: serde_json::Value = serde_json::from_str(&response.body).unwrap();
        assert_eq!(body["outcome"], "graduated-shadow");
        assert_eq!(body["recorded"], true);
        let locked = lock_queue(&queue);
        assert!(locked.find("grad-pkg").unwrap().testing_graduated);
    }

    #[test]
    fn review_decide_by_revision_rejects_a_replaced_question() {
        let (queue, _dir, _path) = decide_test_queue();
        let viewed_revision = {
            let mut locked = queue.lock().unwrap();
            let mut records = ReviewQueue::new(&mut locked);
            assert!(
                records.escalate("default", "obs:9", "first reason", Some("ship it?"), "fp-1",)
            );
            records.save(&DryRun::new(false)).unwrap();
            review_decision_revision(locked.find_review("default", "obs:9").unwrap()).unwrap()
        };
        // The record re-escalates with a changed reason before
        // the viewed form submits: a fresh opaque revision is
        // minted, voiding the viewed one.
        {
            let mut locked = queue.lock().unwrap();
            let mut records = ReviewQueue::new(&mut locked);
            assert!(records.escalate(
                "default",
                "obs:9",
                "a different reason",
                Some("drop it?"),
                "fp-2",
            ));
            records.save(&DryRun::new(false)).unwrap();
            assert_ne!(
                review_decision_revision(locked.find_review("default", "obs:9").unwrap()).unwrap(),
                viewed_revision
            );
        }
        let body = format!(
            r#"{{"instance":"default","reference":"obs:9","decision":"approved","decision_revision":"{viewed_revision}"}}"#
        );
        let response = route_decide_test(
            &post_decide("/api/review-decide", &body),
            &queue,
            &live_config(),
            None,
            Some(loopback_addr()),
        );
        assert_eq!(response.status, 409, "{}", response.body);
        let parsed: serde_json::Value = serde_json::from_str(&response.body).unwrap();
        assert_eq!(parsed["error"], "stale decision");
        assert_eq!(parsed["kind"], "stale_decision");
        let locked = queue.lock().unwrap();
        let record = locked.find_review("default", "obs:9").unwrap();
        assert_eq!(record.status, "escalated");
        assert!(record.human_decision.is_none());
    }

    #[test]
    fn presented_fingerprint_hash_is_400_never_an_unbound_decide() {
        // `fingerprint_hash` is not a binding either decide
        // endpoint honors: a body presenting it must refuse,
        // never drop it and record the decision unbound (the
        // review form) or under a different binding than the
        // one presented (the updater form). Presence refuses
        // whatever the value — empty, null, mistyped, or beside
        // a valid current binding. An empty presented revision
        // refuses the same way: presented-but-empty is not the
        // absent-revision direct decide.
        let (queue, _dir, _path) = decide_test_queue();
        let revision = {
            let mut locked = queue.lock().unwrap();
            let mut records = ReviewQueue::new(&mut locked);
            assert!(records.escalate(
                "default",
                "obs:9",
                "needs a human",
                Some("ship it?"),
                "fp-1",
            ));
            records.save(&DryRun::new(false)).unwrap();
            review_decision_revision(locked.find_review("default", "obs:9").unwrap()).unwrap()
        };
        let updater_revision = {
            let locked = queue.lock().unwrap();
            decision_revision_of(locked.find("esc-pkg").unwrap()).unwrap()
        };
        for (path, body) in [
            (
                "/api/review-decide",
                r#"{"instance":"default","reference":"obs:9","decision":"approved","fingerprint_hash":"abc"}"#
                    .to_string(),
            ),
            (
                "/api/review-decide",
                r#"{"instance":"default","reference":"obs:9","decision":"approved","fingerprint_hash":""}"#
                    .to_string(),
            ),
            (
                "/api/review-decide",
                r#"{"instance":"default","reference":"obs:9","decision":"approved","fingerprint_hash":null}"#
                    .to_string(),
            ),
            (
                "/api/review-decide",
                r#"{"instance":"default","reference":"obs:9","decision":"approved","fingerprint_hash":123}"#
                    .to_string(),
            ),
            (
                "/api/review-decide",
                format!(
                    r#"{{"instance":"default","reference":"obs:9","decision":"approved","decision_revision":"{revision}","fingerprint_hash":"abc"}}"#
                ),
            ),
            (
                "/api/review-decide",
                r#"{"instance":"default","reference":"obs:9","decision":"approved","decision_revision":""}"#
                    .to_string(),
            ),
            (
                "/api/review-decide",
                r#"{"instance":"default","reference":"obs:9","decision":"approved","decision_revision":"   "}"#
                    .to_string(),
            ),
            (
                "/api/review-decide",
                r#"{"instance":"default","reference":"obs:9","decision":"approved","decision_revision":null}"#
                    .to_string(),
            ),
            (
                "/api/decide",
                r#"{"package":"esc-pkg","fingerprint":"build:why?","fingerprint_hash":"abc","decision":"retry","decided_by":"tom"}"#
                    .to_string(),
            ),
            (
                "/api/decide",
                format!(
                    r#"{{"package":"esc-pkg","instance":"","decision_revision":"{updater_revision}","fingerprint_hash":"abc","decision":"retry","decided_by":"tom"}}"#
                ),
            ),
            (
                "/api/decide",
                r#"{"package":"esc-pkg","fingerprint_hash":"abc","decision":"retry","decided_by":"tom"}"#
                    .to_string(),
            ),
            (
                "/api/decide",
                r#"{"package":"esc-pkg","instance":"","decision_revision":"","decision":"retry","decided_by":"tom"}"#
                    .to_string(),
            ),
        ] {
            let response = route_decide_test(
                &post_decide(path, &body),
                &queue,
                &live_config(),
                None,
                Some(loopback_addr()),
            );
            assert_eq!(response.status, 400, "{path} {body}: {}", response.body);
            let parsed: serde_json::Value = serde_json::from_str(&response.body).unwrap();
            assert_eq!(parsed["error"], "bad request", "{path} {body}");
        }
        let locked = queue.lock().unwrap();
        let entry = locked.find("esc-pkg").unwrap();
        assert_eq!(entry.status, "escalated");
        assert!(entry.handoff_decision.is_none());
        let record = locked.find_review("default", "obs:9").unwrap();
        assert_eq!(record.status, "escalated");
        assert!(record.human_decision.is_none());
    }

    #[test]
    fn decide_bodies_reject_unknown_and_duplicate_fields() {
        // Strict struct parsing, like scope/update-check/
        // worker-control: an unknown field refuses instead of
        // dropping (an unknown binding name beside a valid
        // binding must not record under a different binding
        // than the one presented, and alone must not record
        // unbound), and a duplicate key refuses instead of
        // last-wins. A present-but-null optional stays
        // malformed — never the absent field — and the wire
        // shape is an object, never a positional array.
        let (queue, _dir, _path) = decide_test_queue();
        let revision = {
            let mut locked = queue.lock().unwrap();
            let mut records = ReviewQueue::new(&mut locked);
            assert!(records.escalate(
                "default",
                "obs:9",
                "needs a human",
                Some("ship it?"),
                "fp-1",
            ));
            records.save(&DryRun::new(false)).unwrap();
            review_decision_revision(locked.find_review("default", "obs:9").unwrap()).unwrap()
        };
        let updater_revision = {
            let locked = queue.lock().unwrap();
            decision_revision_of(locked.find("esc-pkg").unwrap()).unwrap()
        };
        for (path, body) in [
            // Unknown binding names beside a valid binding.
            (
                "/api/decide",
                r#"{"package":"esc-pkg","fingerprint":"build:why?","revision":"abc","decision":"retry","decided_by":"tom"}"#
                    .to_string(),
            ),
            (
                "/api/decide",
                format!(
                    r#"{{"package":"esc-pkg","instance":"","decision_revision":"{updater_revision}","fingerprintHash":"abc","decision":"retry","decided_by":"tom"}}"#
                ),
            ),
            (
                "/api/decide",
                r#"{"package":"esc-pkg","binding":"build:why?","decision":"retry","decided_by":"tom"}"#
                    .to_string(),
            ),
            (
                "/api/review-decide",
                format!(
                    r#"{{"instance":"default","reference":"obs:9","decision":"approved","decision_revision":"{revision}","revision":"abc"}}"#
                ),
            ),
            (
                "/api/review-decide",
                r#"{"instance":"default","reference":"obs:9","decision":"approved","revision":"abc"}"#
                    .to_string(),
            ),
            (
                "/api/review-decide",
                r#"{"instance":"default","reference":"obs:9","decision":"approved","bogus":1}"#
                    .to_string(),
            ),
            // Duplicate keys: decision, instance, revision.
            (
                "/api/decide",
                r#"{"package":"esc-pkg","fingerprint":"build:why?","decision":"decline","decision":"retry","decided_by":"tom"}"#
                    .to_string(),
            ),
            (
                "/api/decide",
                format!(
                    r#"{{"package":"esc-pkg","instance":"","instance":"","decision_revision":"{updater_revision}","decision":"retry","decided_by":"tom"}}"#
                ),
            ),
            (
                "/api/decide",
                format!(
                    r#"{{"package":"esc-pkg","instance":"","decision_revision":"{updater_revision}","decision_revision":"{updater_revision}","decision":"retry","decided_by":"tom"}}"#
                ),
            ),
            (
                "/api/review-decide",
                r#"{"instance":"default","reference":"obs:9","decision":"declined","decision":"approved"}"#
                    .to_string(),
            ),
            (
                "/api/review-decide",
                r#"{"instance":"other","instance":"default","reference":"obs:9","decision":"approved"}"#
                    .to_string(),
            ),
            (
                "/api/review-decide",
                format!(
                    r#"{{"instance":"default","reference":"obs:9","decision":"approved","decision_revision":"{revision}","decision_revision":"{revision}"}}"#
                ),
            ),
            // Present-but-null optionals are malformed, never
            // absent: a null fingerprint beside a revision, a
            // null instance, and null evidence must not parse
            // as the field simply not being presented.
            (
                "/api/decide",
                format!(
                    r#"{{"package":"esc-pkg","instance":"","fingerprint":null,"decision_revision":"{updater_revision}","decision":"retry","decided_by":"tom"}}"#
                ),
            ),
            (
                "/api/decide",
                r#"{"package":"esc-pkg","instance":null,"fingerprint":"build:why?","decision":"retry","decided_by":"tom"}"#
                    .to_string(),
            ),
            (
                "/api/decide",
                r#"{"package":"esc-pkg","fingerprint":"build:why?","decision":"retry","decided_by":"tom","review_event_id":null,"snapshot_hash":null}"#
                    .to_string(),
            ),
            // Positional arrays are not the wire shape.
            (
                "/api/decide",
                r#"["esc-pkg","","build:why?",null,"retry","tom",null,null]"#.to_string(),
            ),
            (
                "/api/review-decide",
                r#"["default","obs:9","approved",null]"#.to_string(),
            ),
        ] {
            let response = route_decide_test(
                &post_decide(path, &body),
                &queue,
                &live_config(),
                None,
                Some(loopback_addr()),
            );
            assert_eq!(response.status, 400, "{path} {body}: {}", response.body);
            let parsed: serde_json::Value = serde_json::from_str(&response.body).unwrap();
            assert_eq!(parsed["error"], "bad request", "{path} {body}");
        }
        let locked = queue.lock().unwrap();
        let entry = locked.find("esc-pkg").unwrap();
        assert_eq!(entry.status, "escalated");
        assert!(entry.handoff_decision.is_none());
        let record = locked.find_review("default", "obs:9").unwrap();
        assert_eq!(record.status, "escalated");
        assert!(record.human_decision.is_none());
    }

    #[test]
    fn decide_by_revision_never_routes_to_graduation() {
        // An escalated handoff whose step and unknown spell the
        // graduation fingerprint: the revision form answers the
        // viewed handoff, never the graduation question.
        let (queue, _dir, _path) = decide_test_queue();
        let revision = {
            let mut locked = queue.lock().unwrap();
            let mut entry = test_entry("collide-pkg", UpdateKind::Routine);
            entry.instance = "grad".to_string();
            entry.status = "escalated".to_string();
            entry.testing = true;
            entry.testing_graduation_streak = 9;
            entry.handoff = Some(HandoffRecord::new(
                HandoffKind::Human,
                "testing-graduation",
                HandoffProgress::default(),
                vec![],
                "collide-pkg",
                "",
                1,
                "worker-1",
                None,
            ));
            locked
                .add(entry, DedupChecks::none(), &DryRun::new(false))
                .unwrap();
            decision_revision_of(locked.find_for("collide-pkg", "grad").unwrap()).unwrap()
        };
        let body = format!(
            r#"{{"package":"collide-pkg","instance":"grad","decision_revision":"{revision}","decision":"approve","decided_by":"tom"}}"#
        );
        let response = route_decide_test(
            &post_decide("/api/decide", &body),
            &queue,
            &live_config(),
            None,
            Some(loopback_addr()),
        );
        assert_eq!(response.status, 200, "{}", response.body);
        let parsed: serde_json::Value = serde_json::from_str(&response.body).unwrap();
        assert_eq!(parsed["outcome"], "unparked");
        let locked = queue.lock().unwrap();
        let entry = locked.find_for("collide-pkg", "grad").unwrap();
        assert_eq!(entry.status, "pending");
        assert!(!entry.testing_graduated);
        assert!(entry.handoff_decision.is_some());
    }

    #[test]
    fn review_decide_approves_record_and_persists() {
        let (queue, _dir, path) = decide_test_queue();
        let response = route_decide_test(
            &post_decide(
                "/api/review-decide",
                r#"{"instance":"default","reference":"obs:9","decision":"approved"}"#,
            ),
            &queue,
            &live_config(),
            None,
            Some(loopback_addr()),
        );
        assert_eq!(response.status, 200);
        let body: serde_json::Value = serde_json::from_str(&response.body).unwrap();
        assert_eq!(body["outcome"], "recorded");
        assert_eq!(body["recorded"], true);
        let reread = Queue::open_read(path.to_str().unwrap()).unwrap();
        let record = reread.find_review("default", "obs:9").unwrap();
        assert_eq!(record.status, "terminal");
        assert_eq!(record.human_decision.as_deref(), Some("approved"));
    }

    /// Route a decide mutation against a seeded ApiState: the
    /// production route over the state's live queue and published
    /// slot, with the dashboard read back from the publication
    /// like `handle_connection` reads it — so the test proves
    /// what a GET after the POST would serve.
    fn route_decide_published_test(
        request: &HttpRequest,
        state: &ApiState,
        config: &Config,
        dry_run_override: Option<bool>,
        remote: Option<SocketAddr>,
    ) -> Response {
        let dashboard = state
            .read_published()
            .map(|published| DashboardSnapshot {
                snapshot: published.snapshot,
                budget: published.budget,
                cycle: published.cycle,
                poll: published.poll,
                coverage: published.coverage,
                review_classification: published.review_classification,
                releaser_audit: published.releaser_audit,
                tool_metrics: published.tool_metrics,
                efficiency_metrics: published.efficiency_metrics,
            })
            .unwrap_or_else(|| dashboard_for(&canned_snapshot(), &canned_budget()));
        let panel = BudgetPanel::from_snapshots(&dashboard, config, None);
        route_dispatch(
            request,
            &dashboard,
            &panel,
            config,
            &mut ScanCache::default(),
            "config.yaml",
            &state.queue,
            &state.queue_path,
            &state.published,
            dry_run_override,
            remote,
        )
    }

    /// A ApiState around the decide-test queue, seeded from the
    /// live queue and observer like the daemon seeds at startup:
    /// the publication the decide-refresh tests read back.
    fn decide_test_state() -> (
        Arc<ApiState>,
        crate::test_support::TestTempDir,
        std::path::PathBuf,
    ) {
        let (queue, dir, path) = decide_test_queue();
        (seed_state(queue, &path), dir, path)
    }

    fn seed_state(queue: Mutex<Queue>, path: &std::path::Path) -> Arc<ApiState> {
        let observer = test_observer(path.to_str().unwrap());
        let state = Arc::new(ApiState {
            queue: Arc::new(queue),
            observer,
            published: ArcSwap::from_pointee(PublishedState::default()),
            config_path: "config.yaml".to_string(),
            queue_path: path.to_str().unwrap().to_string(),
            dry_run_override: None,
            testing_override: None,
            mode_boundary: SharedModeBoundary::default(),
            broker_state: Arc::default(),
            metrics: Arc::new(crate::metrics::Metrics::new()),
            mutation_token: None,
        });
        {
            let queue_guard = state.queue.lock().unwrap();
            let observer_guard = state.observer.lock().unwrap();
            state.publish(
                &queue_guard,
                &observer_guard,
                None,
                CycleStatus::default(),
                state.load_releaser_audit(queue_guard.is_shadow()),
            );
        }
        state
    }

    #[test]
    fn publish_serves_the_releaser_audit_trail_beside_the_queue() {
        let (queue, dir, path) = decide_test_queue();
        let audit_path = dir.path().join("releaser-audit.jsonl");
        crate::releaser::judge_and_record(
            &audit_path,
            1_700_000_000,
            crate::releaser::ReleaserMode::DryRun,
            crate::releaser::ReleaserDecision::Accept {
                request: "123".to_string(),
            },
            vec![crate::releaser::GateVerdict {
                gate: "installcheck".to_string(),
                verdict: crate::releaser::GateVerdictKind::Pass,
                detail: "clean".to_string(),
            }],
        )
        .unwrap();
        let state = seed_state(queue, &path);
        let audit = state
            .read_published()
            .unwrap()
            .releaser_audit
            .expect("publish names the audit trail");
        assert_eq!(audit.total, 1);
        assert_eq!(audit.records.len(), 1);
        assert_eq!(audit.error, None);
        // A torn trail republishes as the unreadable
        // marker, never as the empty history it is not.
        std::fs::write(&audit_path, "{torn\n").unwrap();
        {
            let queue_guard = state.queue.lock().unwrap();
            let observer_guard = state.observer.lock().unwrap();
            state.publish(
                &queue_guard,
                &observer_guard,
                None,
                CycleStatus::default(),
                state.load_releaser_audit(queue_guard.is_shadow()),
            );
        }
        let audit = state.read_published().unwrap().releaser_audit.unwrap();
        assert_eq!(
            audit.error.as_deref(),
            Some("releaser audit trail unreadable")
        );
        assert!(audit.records.is_empty());
    }

    #[test]
    fn publish_serves_shadow_audit_and_none_for_empty_queue_path() {
        let record = |path: &std::path::Path, request: &str| {
            crate::releaser::judge_and_record(
                path,
                1_700_000_000,
                crate::releaser::ReleaserMode::DryRun,
                crate::releaser::ReleaserDecision::Accept {
                    request: request.to_string(),
                },
                vec![crate::releaser::GateVerdict {
                    gate: "installcheck".to_string(),
                    verdict: crate::releaser::GateVerdictKind::Pass,
                    detail: "clean".to_string(),
                }],
            )
            .unwrap();
        };
        // A shadow queue serves the shadow trail, never the
        // live trail beside it.
        let (queue, dir, path) = decide_test_queue_shadow();
        record(&dir.path().join("releaser-audit.jsonl"), "live-only");
        record(
            &dir.path().join("releaser-audit.jsonl.dry-run"),
            "shadow-only",
        );
        let state = seed_state(queue, &path);
        let audit = state
            .read_published()
            .unwrap()
            .releaser_audit
            .expect("shadow publish names the audit trail");
        assert_eq!(audit.total, 1);
        match &audit.records[0].decision {
            crate::releaser::ReleaserDecision::Accept { request } => {
                assert_eq!(request, "shadow-only");
            }
            other => panic!("shadow trail served, got {other:?}"),
        }
        // An empty queue path publishes none: a relative
        // audit path would read whatever the working
        // directory holds, and a stale named publication
        // must not stand.
        let (queue, dir, path) = decide_test_queue();
        record(&dir.path().join("releaser-audit.jsonl"), "named");
        let mut state = seed_state(queue, &path);
        assert!(state.read_published().unwrap().releaser_audit.is_some());
        Arc::get_mut(&mut state)
            .expect("seeded state is unshared")
            .queue_path
            .clear();
        {
            let queue_guard = state.queue.lock().unwrap();
            let observer_guard = state.observer.lock().unwrap();
            state.publish(
                &queue_guard,
                &observer_guard,
                None,
                CycleStatus::default(),
                state.load_releaser_audit(queue_guard.is_shadow()),
            );
        }
        assert_eq!(state.read_published().unwrap().releaser_audit, None);
    }

    pub(crate) fn watch_test_cycle(queue: Queue, path: &std::path::Path) -> Arc<ApiState> {
        let state = seed_state(Mutex::new(queue), path);
        state.mark_cycle_started(now_unix());
        state.watch_cycle(&mut state.queue.lock().unwrap(), false);
        state
    }

    #[test]
    fn failed_decisions_cannot_leak_through_worker_progress() {
        for request in [
            post_decide(
                "/api/decide",
                r#"{"package":"esc-pkg","fingerprint":"build:why?","decision":"retry","decided_by":"tom"}"#,
            ),
            post_decide(
                "/api/review-decide",
                r#"{"instance":"default","reference":"obs:9","decision":"approved"}"#,
            ),
        ] {
            let (state, _dir, path) = decide_test_state();
            let before = state.read_published().unwrap();
            std::fs::remove_file(&path).unwrap();
            std::fs::create_dir(&path).unwrap();
            let result = route_decide_published_test(
                &request,
                &state,
                &live_config(),
                None,
                Some(loopback_addr()),
            );
            assert_eq!(result.status, 500);
            state.mark_cycle_started(now_unix());
            let mut queue = state.queue.lock().unwrap();
            state.watch_cycle(&mut queue, false);
            queue.report_progress();
            let during = state.read_published().unwrap();
            assert_eq!(during.snapshot.entries, before.snapshot.entries);
            assert_eq!(during.snapshot.reviews, before.snapshot.reviews);
        }
    }

    #[test]
    fn unpublished_queue_without_reload_does_not_publish_progress() {
        let (state, _dir, _) = decide_test_state();
        let mut queue = state.queue.lock().unwrap();
        let before = state.read_published().unwrap();
        queue
            .lock_entry("grad-pkg", "worker", 123, &DryRun::new(false))
            .unwrap();
        assert_ne!(before.snapshot.entries, queue.entries());
        state.watch_cycle(&mut queue, false);
        queue.report_progress();
        let after = state.read_published().unwrap();
        assert_eq!(after.snapshot.entries, before.snapshot.entries);
        assert_eq!(after.snapshot.reviews, before.snapshot.reviews);
    }

    #[test]
    fn successful_reload_restores_progress_after_unpublished_changes() {
        let (state, _dir, _) = decide_test_state();
        let mut queue = state.queue.lock().unwrap();
        let live = DryRun::new(false);
        queue.lock_entry("grad-pkg", "worker", 123, &live).unwrap();
        queue.save(&live).unwrap();
        queue.unlock_entry("grad-pkg", &live).unwrap();
        queue.load().unwrap();
        state.mark_cycle_started(123);
        state.watch_cycle(&mut queue, true);
        assert_eq!(
            state.read_published().unwrap().snapshot.entries,
            queue.entries()
        );
        queue.unlock_entry("grad-pkg", &live).unwrap();
        queue.save(&live).unwrap();
        assert_eq!(
            state.read_published().unwrap().snapshot.entries,
            queue.entries()
        );
    }

    #[test]
    fn worker_progress_preserves_cycle_budget_and_poll() {
        let (state, _dir, _path) = decide_test_state();
        let mut queue = state.queue.lock().unwrap();
        let observer = state.observer.lock().unwrap();
        state.publish(
            &queue,
            &observer,
            Some(PollAttempt::succeeded(
                1_700_000_000,
                crate::daemon::PollSummary {
                    items: 7,
                    ..Default::default()
                },
            )),
            CycleStatus::default(),
            state.load_releaser_audit(queue.is_shadow()),
        );
        let before = state.read_published().unwrap();
        state.mark_cycle_started(123);
        state.watch_cycle(&mut queue, false);
        let live = DryRun::new(false);
        queue.lock_entry("grad-pkg", "worker", 123, &live).unwrap();
        queue
            .heartbeat_entry_for(
                "grad-pkg",
                "",
                Some("build".into()),
                HandoffProgress::default(),
                124,
                &live,
            )
            .unwrap();
        let during = state.read_published().unwrap();
        assert!(during.cycle.in_progress);
        assert_eq!(during.cycle.started_at, Some(123));
        assert!(Arc::ptr_eq(&before.budget, &during.budget));
        assert_eq!(during.poll.unwrap().last_success.unwrap().counters.items, 7);
        let entry = during
            .snapshot
            .entries
            .iter()
            .find(|e| e.package == "grad-pkg")
            .unwrap();
        assert_eq!(entry.lock.as_ref().unwrap().step.as_deref(), Some("build"));
    }

    #[test]
    fn stage_progress_publishes_entries_poll_and_coverage_together() {
        let (state, _dir, _path) = decide_test_state();
        let mut queue = state.queue.lock().unwrap();
        let observer = state.observer.lock().unwrap();
        state.publish(
            &queue,
            &observer,
            Some(PollAttempt::succeeded(
                1_700_000_000,
                crate::daemon::PollSummary {
                    items: 7,
                    ..Default::default()
                },
            )),
            CycleStatus::default(),
            state.load_releaser_audit(queue.is_shadow()),
        );
        drop(observer);
        state.mark_cycle_started(123);
        state.watch_cycle(&mut queue, false);
        let live = DryRun::new(false);
        queue.lock_entry("grad-pkg", "worker", 123, &live).unwrap();
        let coverage = crate::api_dto::CoverageHealthDto {
            verdict: "partial".to_string(),
            checked: 3,
            lost: vec!["repology".to_string()],
            at: 1_700_000_100,
            ..Default::default()
        };
        queue.report_stage_progress(crate::queue::StageProgress {
            poll: Some(
                PollAttempt::succeeded(
                    1_700_000_100,
                    crate::daemon::PollSummary {
                        items: 9,
                        ..Default::default()
                    },
                )
                .record(),
            ),
            coverage: Some(coverage.clone()),
        });
        let during = state.read_published().unwrap();
        assert!(during.cycle.in_progress);
        assert_eq!(during.cycle.started_at, Some(123));
        let poll = during.poll.expect("stage poll published");
        assert_eq!(poll.latest.at, 1_700_000_100);
        assert_eq!(poll.last_success.unwrap().counters.items, 9);
        assert_eq!(during.coverage, Some(coverage));
        let entry = during
            .snapshot
            .entries
            .iter()
            .find(|e| e.package == "grad-pkg")
            .unwrap();
        assert!(entry.lock.is_some(), "stage entries published");
    }

    #[test]
    fn unpublished_queue_without_reload_does_not_publish_stage_progress() {
        let (state, _dir, _) = decide_test_state();
        let mut queue = state.queue.lock().unwrap();
        let before = state.read_published().unwrap();
        queue
            .lock_entry("grad-pkg", "worker", 123, &DryRun::new(false))
            .unwrap();
        state.watch_cycle(&mut queue, false);
        queue.report_stage_progress(crate::queue::StageProgress {
            poll: Some(
                PollAttempt::Skipped {
                    at: 1_700_000_100,
                    reason: "auth circuit breaker open",
                }
                .record(),
            ),
            coverage: Some(crate::api_dto::CoverageHealthDto::failed_sweep(
                1_700_000_100,
                "sweep failed".to_string(),
            )),
        });
        let after = state.read_published().unwrap();
        assert_eq!(after.snapshot.entries, before.snapshot.entries);
        assert_eq!(after.poll, before.poll);
        assert_eq!(after.coverage, before.coverage);
    }

    /// The row for one handle in a `GET /api/queue` body: the
    /// readback assertion reads the decided state off the
    /// served rows, not the live queue.
    fn queue_row_for<'a>(body: &'a serde_json::Value, handle: &str) -> &'a serde_json::Value {
        body["rows"]
            .as_array()
            .expect("rows array")
            .iter()
            .find(|row| row["handle"] == handle)
            .unwrap_or_else(|| panic!("no row for {handle}"))
    }

    #[test]
    fn failed_decision_stays_out_of_later_saves_and_publications() {
        let handoff = post_decide(
            "/api/decide",
            r#"{"package":"esc-pkg","fingerprint":"build:why?","decision":"retry","decided_by":"tom"}"#,
        );
        let review = post_decide(
            "/api/review-decide",
            r#"{"instance":"default","reference":"obs:9","decision":"approved"}"#,
        );
        for (failed, succeeded, handoff_won) in
            [(&handoff, &review, false), (&review, &handoff, true)]
        {
            let (state, _dir, path) = decide_test_state();
            let before = state.read_published().unwrap();
            // A dirty cycle may have work that isn't on disk or published yet.
            state
                .queue
                .lock()
                .unwrap()
                .add(
                    test_entry("unsaved", UpdateKind::Routine),
                    DedupChecks::none(),
                    &DryRun::new(false),
                )
                .unwrap();
            let post = |request| {
                route_decide_published_test(
                    request,
                    &state,
                    &live_config(),
                    None,
                    Some(loopback_addr()),
                )
                .status
            };
            let backup = path.with_extension("backup");
            std::fs::rename(&path, &backup).unwrap();
            std::fs::create_dir(&path).unwrap();
            assert_eq!(post(failed), 500);
            std::fs::remove_dir(&path).unwrap();
            std::fs::rename(backup, &path).unwrap();
            assert_eq!(post(succeeded), 200);

            let check = || {
                let published = state.read_published().unwrap();
                let entries = &published.snapshot.entries;
                assert!(entries.iter().any(|e| e.package == "unsaved"));
                let entry = entries.iter().find(|e| e.package == "esc-pkg").unwrap();
                if handoff_won {
                    assert_eq!(entry.status, "pending");
                    assert!(entry.handoff_decision.is_some());
                    assert_eq!(published.snapshot.reviews, before.snapshot.reviews);
                } else {
                    assert_eq!(
                        entry,
                        before
                            .snapshot
                            .entries
                            .iter()
                            .find(|e| e.package == "esc-pkg")
                            .unwrap()
                    );
                    assert_eq!(
                        published.snapshot.reviews[0].human_decision.as_deref(),
                        Some("approved")
                    );
                }
            };
            check();
            let mut queue = state.queue.lock().unwrap();
            queue.load().unwrap();
            queue.save(&DryRun::new(false)).unwrap();
            state.publish(
                &queue,
                &state.observer.lock().unwrap(),
                None,
                CycleStatus::default(),
                state.load_releaser_audit(queue.is_shadow()),
            );
            check();
        }
    }

    #[test]
    fn decide_refreshes_the_published_queue() {
        // A live decision refreshes the publication: the next
        // GET reads the decision back from the published snapshot,
        // not the pre-decision one the daemon published at the
        // last cycle end.
        let (state, _dir, _path) = decide_test_state();
        let response = route_decide_published_test(
            &post_decide(
                "/api/decide",
                r#"{"package":"esc-pkg","fingerprint":"build:why?","decision":"retry","decided_by":"tom"}"#,
            ),
            &state,
            &live_config(),
            None,
            Some(loopback_addr()),
        );
        assert_eq!(response.status, 200);
        let published = state.read_published().expect("published state");
        let entry = published
            .snapshot
            .entries
            .iter()
            .find(|entry| entry.package == "esc-pkg")
            .expect("esc-pkg in the published snapshot");
        assert_eq!(entry.status, "pending");
        assert!(entry.handoff_decision.is_some());
        // And a GET over the refreshed publication serves it.
        let get = route_decide_published_test(
            &HttpRequest {
                update_check_v1: false,
                worker_protocol: false,
                authorization: None,
                cookie: None,
                csrf_token: None,
                forwarded_proto: None,
                method: "GET".to_string(),
                path: "/api/queue".to_string(),
                query: Vec::new(),
                body: Vec::new(),
                content_type: None,
                loopback_trusted: false,
                forwarded_present: false,
                origin_null: false,
            },
            &state,
            &live_config(),
            None,
            Some(loopback_addr()),
        );
        assert_eq!(get.status, 200);
        let body: serde_json::Value = serde_json::from_str(&get.body).unwrap();
        assert_eq!(queue_row_for(&body, "esc-pkg")["state"], "pending");
    }

    #[test]
    fn review_decide_refreshes_the_published_queue() {
        // The same refresh on the review-decide endpoint: the
        // recorded decision is in the publication the next GET
        // serves, not only in the live queue.
        let (state, _dir, _path) = decide_test_state();
        let response = route_decide_published_test(
            &post_decide(
                "/api/review-decide",
                r#"{"instance":"default","reference":"obs:9","decision":"approved"}"#,
            ),
            &state,
            &live_config(),
            None,
            Some(loopback_addr()),
        );
        assert_eq!(response.status, 200);
        let published = state.read_published().expect("published state");
        let record = published
            .snapshot
            .reviews
            .iter()
            .find(|record| record.instance == "default" && record.reference == "obs:9")
            .expect("obs:9 in the published snapshot");
        assert_eq!(record.status, "terminal");
        assert_eq!(record.human_decision.as_deref(), Some("approved"));
        // And a GET over the refreshed publication serves it.
        let get = route_decide_published_test(
            &HttpRequest {
                update_check_v1: false,
                worker_protocol: false,
                authorization: None,
                cookie: None,
                csrf_token: None,
                forwarded_proto: None,
                method: "GET".to_string(),
                path: "/api/queue".to_string(),
                query: Vec::new(),
                body: Vec::new(),
                content_type: None,
                loopback_trusted: false,
                forwarded_present: false,
                origin_null: false,
            },
            &state,
            &live_config(),
            None,
            Some(loopback_addr()),
        );
        assert_eq!(get.status, 200);
        let body: serde_json::Value = serde_json::from_str(&get.body).unwrap();
        assert_eq!(queue_row_for(&body, "obs:9")["state"], "terminal");
    }

    /// A cycle publisher coordinated by handshake: it marks the
    /// cycle started, waits for the test's decision to land, then
    /// publishes once at cycle end. The publisher holds no lock
    /// while the test decides — the decision's save acquires the
    /// queue — and the publish is ordered strictly after the
    /// refresh, so the readback proves the cycle-end publish did
    /// not regress the refreshed snapshot. Every ordering is a
    /// channel send/receive, never a sleep or a retry: the cycle
    /// starts before the decision, and the publish lands after
    /// it, by construction.
    struct CoordinatedCycle {
        started: std::sync::mpsc::Receiver<()>,
        recorded: std::sync::mpsc::Sender<()>,
        published: std::sync::mpsc::Receiver<()>,
        handle: std::thread::JoinHandle<()>,
    }

    impl CoordinatedCycle {
        fn start(state: &Arc<ApiState>) -> Self {
            let (started_tx, started_rx) = std::sync::mpsc::channel();
            let (recorded_tx, recorded_rx) = std::sync::mpsc::channel();
            let (published_tx, published_rx) = std::sync::mpsc::channel();
            let state = Arc::clone(state);
            let handle = std::thread::spawn(move || {
                state.mark_cycle_started(1_700_000_000);
                started_tx
                    .send(())
                    .expect("test waits for the cycle to start");
                recorded_rx.recv().expect("test records its decision");
                let queue = lock_queue(&state.queue);
                let observer = lock_observer(&state.observer);
                state.publish(
                    &queue,
                    &observer,
                    Some(PollAttempt::succeeded(
                        1_700_000_001,
                        crate::daemon::PollSummary::default(),
                    )),
                    CycleStatus {
                        in_progress: false,
                        started_at: Some(1_700_000_000),
                        finished_at: Some(1_700_000_001),
                    },
                    state.load_releaser_audit(queue.is_shadow()),
                );
                published_tx
                    .send(())
                    .expect("test waits for the cycle-end publish");
            });
            CoordinatedCycle {
                started: started_rx,
                recorded: recorded_tx,
                published: published_rx,
                handle,
            }
        }

        /// Block until the publisher marked the cycle started:
        /// from here the decision runs while a cycle is in
        /// progress — the contention is established, not raced.
        fn wait_started(&self) {
            self.started
                .recv()
                .expect("publisher marked the cycle started");
        }

        /// Tell the publisher the decision landed: it publishes
        /// once at cycle end.
        fn decision_recorded(&self) {
            self.recorded
                .send(())
                .expect("publisher waits for the decision");
        }

        /// Block until the cycle-end publish landed, then join
        /// the publisher thread: a publisher panic fails the
        /// test here, never a silent pass.
        fn wait_published(self) {
            self.published
                .recv()
                .expect("publisher published at cycle end");
            self.handle.join().expect("publisher thread");
        }
    }

    #[test]
    fn first_get_serves_seeded_state_under_publication_contention() {
        // The first GET during a publication serves the seeded
        // state, not a 503: the read loads the latest publication
        // lock-free, so a publish in flight cannot make it miss.
        // The contention is established by holding the live locks
        // — the queue and observer locks the daemon holds for the
        // whole of a cycle — across the GET, not by racing a
        // publisher thread: no storm can start late (no overlap)
        // or hold the locks through every attempt. (Before the
        // fix, the try_lock miss fell through to the per-request
        // take, which the cycle's queue lock also refused — 503
        // on the very first request.)
        use std::io::{Read, Write};
        use std::net::{TcpListener, TcpStream};
        let (state, _dir, _path) = decide_test_state();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let mut client = TcpStream::connect(addr).unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        let server_stream = listener.accept().unwrap().0;
        client
            .write_all(b"GET /api/queue HTTP/1.1\r\n\r\n")
            .unwrap();
        // Both live locks held across the GET, like a cycle in
        // flight: the GET is handled only after the locks are
        // held, so the 200 proves the seeded publication serves
        // under contention. The handler runs on a worker and
        // the wait for it is bounded while the guards are still
        // held: a blocking-lock regression fails this test
        // instead of hanging it.
        let queue_held = state.queue.lock().unwrap();
        let observer_held = state.observer.lock().unwrap();
        let worker_state = Arc::clone(&state);
        let (done_tx, done_rx) = std::sync::mpsc::channel();
        let worker = std::thread::spawn(move || {
            let mut stream = server_stream;
            let mut config = live_config();
            handle_connection(
                &mut stream,
                &worker_state,
                &mut FallbackCache::default(),
                &mut config,
                &mut ConfigCache::default(),
                &mut ScanCache::default(),
            );
            drop(stream);
            let _ = done_tx.send(());
        });
        let finished = done_rx.recv_timeout(Duration::from_secs(10));
        drop(queue_held);
        drop(observer_held);
        worker.join().expect("seeded GET worker");
        assert!(
            finished.is_ok(),
            "seeded GET blocked on a live lock instead of serving the publication"
        );
        let mut response = String::new();
        client.read_to_string(&mut response).unwrap();
        assert!(response.starts_with("HTTP/1.1 200"),);
        assert!(response.contains("esc-pkg"));
    }

    #[test]
    fn decide_readback_survives_publication_contention() {
        // A live decision read back under publication contention:
        // the cycle-state update and the decision refresh are
        // coordinated by handshake — the cycle starts, the
        // decision lands while it is in progress (its save
        // acquires the queue, which the publisher does not hold),
        // then the cycle-end publish lands — and the readback
        // after each step carries the decision. The decide runs
        // exactly once: no retry lottery, and no later publish
        // regresses the snapshot to the pre-decision one.
        let (state, _dir, _path) = decide_test_state();
        let cycle = CoordinatedCycle::start(&state);
        cycle.wait_started();
        let response = route_decide_published_test(
            &post_decide(
                "/api/decide",
                r#"{"package":"esc-pkg","fingerprint":"build:why?","decision":"retry","decided_by":"tom"}"#,
            ),
            &state,
            &live_config(),
            None,
            Some(loopback_addr()),
        );
        assert_eq!(response.status, 200);
        // The refresh landed while the cycle was in progress: the
        // publication carries the decision, and still shows the
        // cycle started — the update really preceded the decide.
        let published = state.read_published().expect("published state");
        assert!(published.cycle.in_progress);
        assert_eq!(published.cycle.started_at, Some(1_700_000_000));
        let entry = published
            .snapshot
            .entries
            .iter()
            .find(|entry| entry.package == "esc-pkg")
            .expect("esc-pkg in the published snapshot");
        assert_eq!(entry.status, "pending");
        assert!(entry.handoff_decision.is_some());
        cycle.decision_recorded();
        cycle.wait_published();
        // And the cycle-end publish did not regress it: the
        // publication still carries the decision, now with the
        // cycle finished.
        let published = state.read_published().expect("published state");
        assert!(!published.cycle.in_progress);
        assert_eq!(published.cycle.finished_at, Some(1_700_000_001));
        let entry = published
            .snapshot
            .entries
            .iter()
            .find(|entry| entry.package == "esc-pkg")
            .expect("esc-pkg in the published snapshot");
        assert_eq!(entry.status, "pending");
        assert!(entry.handoff_decision.is_some());
        let get = route_decide_published_test(
            &HttpRequest {
                update_check_v1: false,
                worker_protocol: false,
                authorization: None,
                cookie: None,
                csrf_token: None,
                forwarded_proto: None,
                method: "GET".to_string(),
                path: "/api/queue".to_string(),
                query: Vec::new(),
                body: Vec::new(),
                content_type: None,
                loopback_trusted: false,
                forwarded_present: false,
                origin_null: false,
            },
            &state,
            &live_config(),
            None,
            Some(loopback_addr()),
        );
        assert_eq!(get.status, 200);
        let body: serde_json::Value = serde_json::from_str(&get.body).unwrap();
        assert_eq!(queue_row_for(&body, "esc-pkg")["state"], "pending");
    }

    #[test]
    fn review_decide_readback_survives_publication_contention() {
        // The same readback on the review-decide endpoint: the
        // recorded decision is in every publication the cycle
        // serves, not only in the live queue — the cycle-state
        // update, the refresh and the cycle-end publish in the
        // same handshake order as the decide endpoint above.
        let (state, _dir, _path) = decide_test_state();
        let cycle = CoordinatedCycle::start(&state);
        cycle.wait_started();
        let response = route_decide_published_test(
            &post_decide(
                "/api/review-decide",
                r#"{"instance":"default","reference":"obs:9","decision":"approved"}"#,
            ),
            &state,
            &live_config(),
            None,
            Some(loopback_addr()),
        );
        assert_eq!(response.status, 200);
        // The refresh landed while the cycle was in progress.
        let published = state.read_published().expect("published state");
        assert!(published.cycle.in_progress);
        assert_eq!(published.cycle.started_at, Some(1_700_000_000));
        let record = published
            .snapshot
            .reviews
            .iter()
            .find(|record| record.instance == "default" && record.reference == "obs:9")
            .expect("obs:9 in the published snapshot");
        assert_eq!(record.status, "terminal");
        assert_eq!(record.human_decision.as_deref(), Some("approved"));
        cycle.decision_recorded();
        cycle.wait_published();
        // And the cycle-end publish did not regress it.
        let published = state.read_published().expect("published state");
        assert!(!published.cycle.in_progress);
        assert_eq!(published.cycle.finished_at, Some(1_700_000_001));
        let record = published
            .snapshot
            .reviews
            .iter()
            .find(|record| record.instance == "default" && record.reference == "obs:9")
            .expect("obs:9 in the published snapshot");
        assert_eq!(record.status, "terminal");
        assert_eq!(record.human_decision.as_deref(), Some("approved"));
        let get = route_decide_published_test(
            &HttpRequest {
                update_check_v1: false,
                worker_protocol: false,
                authorization: None,
                cookie: None,
                csrf_token: None,
                forwarded_proto: None,
                method: "GET".to_string(),
                path: "/api/queue".to_string(),
                query: Vec::new(),
                body: Vec::new(),
                content_type: None,
                loopback_trusted: false,
                forwarded_present: false,
                origin_null: false,
            },
            &state,
            &live_config(),
            None,
            Some(loopback_addr()),
        );
        assert_eq!(get.status, 200);
        let body: serde_json::Value = serde_json::from_str(&get.body).unwrap();
        assert_eq!(queue_row_for(&body, "obs:9")["state"], "terminal");
    }

    #[test]
    fn competing_cycle_start_and_queue_refresh_preserve_both() {
        // A cycle-start marker and a queue refresh racing on
        // the publication: neither RCU update may clobber the
        // other. The refresh carries a queue change the seeded
        // snapshot does not have, so a lost refresh is visible;
        // a lost marker leaves the cycle not in progress.
        let (state, _dir, _path) = decide_test_state();
        {
            let mut queue = state.queue.lock().unwrap();
            queue
                .add(
                    test_entry("race-pkg", UpdateKind::Routine),
                    DedupChecks::none(),
                    &DryRun::new(false),
                )
                .unwrap();
        }
        let barrier = Arc::new(std::sync::Barrier::new(3));
        let (done_tx, done_rx) = std::sync::mpsc::channel();
        let mut workers = Vec::new();
        for marker in [true, false] {
            let state = Arc::clone(&state);
            let barrier = Arc::clone(&barrier);
            let done_tx = done_tx.clone();
            workers.push(std::thread::spawn(move || {
                barrier.wait();
                if marker {
                    state.mark_cycle_started(1_700_000_000);
                } else {
                    let queue = state.queue.lock().unwrap();
                    refresh_published_snapshot(&state.published, &queue);
                }
                let _ = done_tx.send(());
            }));
        }
        drop(done_tx);
        barrier.wait();
        for _ in 0..2 {
            done_rx
                .recv_timeout(Duration::from_secs(10))
                .expect("competing publication update finished");
        }
        for worker in workers {
            worker.join().expect("publication worker");
        }
        let published = state.read_published().expect("published state");
        assert!(published.cycle.in_progress);
        assert_eq!(published.cycle.started_at, Some(1_700_000_000));
        assert!(
            published
                .snapshot
                .entries
                .iter()
                .any(|entry| entry.package == "race-pkg"),
            "queue refresh was clobbered by the cycle marker"
        );
    }

    #[test]
    fn snapshot_stamp_and_filed_sr_day_come_from_one_instant() {
        // The snapshot's filed-SR count and its stamp derive
        // from one captured timestamp: with the clock pinned to
        // noon, a filing made at that instant counts for the
        // snapshot's day, and the stamp falls on the same day.
        // The midnight straddle — the clock advancing between
        // two reads inside from_queue_at — is closed by
        // construction (one `now` binding); this pins the
        // boundary consistency it guarantees, so the budget
        // panel's two day-derivations (the SR count and the
        // review-action usage off snapshot_at) can never
        // disagree.
        let _clock = crate::observer::PinnedToday::pin_at((2026, 12, 16));
        let dir = crate::test_support::test_tempdir().unwrap();
        let path = dir.path().join("queue.json");
        let mut queue = Queue::open(path.to_str().unwrap()).unwrap();
        queue
            .add(
                test_entry("foo", UpdateKind::Routine),
                DedupChecks::none(),
                &DryRun::new(false),
            )
            .unwrap();
        queue
            .mark_filed("foo", "1400001", &DryRun::new(false))
            .unwrap();
        let snapshot = QueueSnapshot::from_queue_at(&queue, now_unix());
        assert_eq!(snapshot.srs_filed_today, 1);
        assert_eq!(
            day_of_epoch(snapshot.snapshot_at),
            day_of_epoch(crate::observer::pinned_now().expect("clock pinned"))
        );
    }

    #[test]
    fn publish_stamps_both_halves_from_one_instant() {
        // The publication's two halves share one captured
        // instant: with the clock pinned a second before
        // midnight UTC and the epoch ticking two seconds per
        // `now_unix` read, a publish that re-read the epoch for
        // either half would stamp it on the next day. The spend
        // and the filed-SR count are distinguishable across the
        // boundary — both belong to the pinned day and read as
        // zero on the next — so a second epoch read anywhere in
        // the publish is caught, not just a stamp mismatch.
        let _clock = crate::observer::PinnedToday::pin_at_instant(1_797_465_599);
        let dir = crate::test_support::test_tempdir().unwrap();
        let path = dir.path().join("queue.json");
        let mut queue = Queue::open(path.to_str().unwrap()).unwrap();
        let live = DryRun::new(false);
        queue
            .add(
                test_entry("foo", UpdateKind::Routine),
                DedupChecks::none(),
                &live,
            )
            .unwrap();
        queue.mark_filed("foo", "1400001", &live).unwrap();
        let mut settings = canned_config().observer;
        settings.model_prices.insert(
            "test-model".into(),
            crate::config::ModelPrice {
                input_per_million_micros: 1_000_000,
                output_per_million_micros: 2_000_000,
            },
        );
        let mut observer =
            Observer::initialize(&settings, path.to_str().unwrap(), &DryRun::new(true)).unwrap();
        observer
            .record_spend(
                crate::observer::BudgetClient::Obs,
                "test-model",
                crate::observer::TokenUsage {
                    input: 10,
                    output: 5,
                },
                &DryRun::new(true),
            )
            .unwrap();
        let state = ApiState {
            queue: Arc::new(Mutex::new(queue)),
            observer: Arc::new(Mutex::new(observer)),
            published: ArcSwap::from_pointee(PublishedState::default()),
            config_path: "config.yaml".to_string(),
            queue_path: String::new(),
            dry_run_override: None,
            testing_override: None,
            mode_boundary: SharedModeBoundary::default(),
            broker_state: Arc::default(),
            metrics: Arc::new(crate::metrics::Metrics::new()),
            mutation_token: None,
        };
        let _tick = crate::observer::PinnedEpochTick::arm(2);
        {
            let queue_guard = state.queue.lock().unwrap();
            let observer_guard = state.observer.lock().unwrap();
            state.publish(
                &queue_guard,
                &observer_guard,
                None,
                CycleStatus::default(),
                state.load_releaser_audit(queue_guard.is_shadow()),
            );
        }
        let published = state.read_published().expect("published state");
        assert_eq!(published.snapshot.snapshot_at, 1_797_465_599);
        assert_eq!(published.budget.at, 1_797_465_599);
        assert_eq!(published.snapshot.srs_filed_today, 1);
        assert_eq!(published.budget.snapshot.spent_today, (15, 20));
    }

    #[test]
    fn midnight_fallback_keeps_the_last_pair_until_both_halves_advance() {
        let (state, _dir, _path) = decide_test_state();
        let mut cache = FallbackCache::default();
        let before = 1_797_465_599;
        let after = before + 1;
        cache.take(&state, before).unwrap();
        let observer = state.observer.lock().unwrap();
        let old = cache.take(&state, after).unwrap();
        assert_eq!((old.snapshot.snapshot_at, old.budget.at), (before, before));
        drop(observer);
        let _queue = state.queue.lock().unwrap();
        let fresh = cache.take(&state, after).unwrap();
        assert_eq!(
            (fresh.snapshot.snapshot_at, fresh.budget.at),
            (after, after)
        );
    }

    #[test]
    fn cold_fallback_recovers_under_alternating_locks() {
        let (state, _dir, _path) = decide_test_state();
        let mut cache = FallbackCache::default();
        let now = 1_797_465_600;
        let observer = state.observer.lock().unwrap();
        assert!(cache.take(&state, now).is_err());
        drop(observer);
        let _queue = state.queue.lock().unwrap();
        let fresh = cache.take(&state, now + 1).unwrap();
        assert_eq!(
            (fresh.snapshot.snapshot_at, fresh.budget.at),
            (now, now + 1)
        );
    }

    #[test]
    fn midnight_decision_advances_queue_time_but_keeps_budget_day() {
        let _before = crate::observer::PinnedToday::pin_at_instant(1_797_465_599);
        let (state, _dir, _path) = decide_test_state();
        {
            let mut queue = state.queue.lock().unwrap();
            let live = DryRun::new(false);
            queue
                .add(
                    test_entry("foo", UpdateKind::Routine),
                    DedupChecks::none(),
                    &live,
                )
                .unwrap();
            queue.mark_filed("foo", "1400001", &live).unwrap();
            state.publish(
                &queue,
                &state.observer.lock().unwrap(),
                None,
                CycleStatus::default(),
                state.load_releaser_audit(queue.is_shadow()),
            );
        }
        let _after = crate::observer::PinnedToday::pin_at_instant(1_797_465_630);
        let response = route_decide_published_test(
            &post_decide(
                "/api/decide",
                r#"{"package":"esc-pkg","fingerprint":"build:why?","decision":"retry","decided_by":"tom"}"#,
            ),
            &state,
            &live_config(),
            None,
            Some(loopback_addr()),
        );
        assert_eq!(response.status, 200);
        let published = state.read_published().expect("published state");
        assert!(
            published
                .snapshot
                .entries
                .iter()
                .any(|e| e.package == "esc-pkg" && e.handoff_decision.is_some())
        );
        assert_eq!(published.budget.at, 1_797_465_599);
        assert_eq!(published.snapshot.srs_filed_today, 1);
        assert_eq!(published.snapshot.snapshot_at, 1_797_465_630);
    }

    #[test]
    fn decide_namespace_mismatch_does_not_refresh_the_published_queue() {
        // A mismatched decision records nothing, so the
        // publication must keep the pre-decision state.
        let (state, _dir, _path) = decide_test_state();
        let response = route_decide_published_test(
            &post_decide(
                "/api/decide",
                r#"{"package":"esc-pkg","fingerprint":"build:why?","decision":"retry","decided_by":"tom"}"#,
            ),
            &state,
            &live_config(),
            Some(true),
            Some(loopback_addr()),
        );
        assert_eq!(response.status, 409, "{}", response.body);
        let published = state.read_published().expect("published state");
        let entry = published
            .snapshot
            .entries
            .iter()
            .find(|entry| entry.package == "esc-pkg")
            .expect("esc-pkg in the published snapshot");
        assert_eq!(entry.status, "escalated");
        assert!(entry.handoff_decision.is_none());
    }

    #[test]
    fn review_decide_invalid_decision_is_400() {
        let (queue, _dir, _path) = decide_test_queue();
        let response = route_decide_test(
            &post_decide(
                "/api/review-decide",
                r#"{"instance":"default","reference":"obs:9","decision":"maybe"}"#,
            ),
            &queue,
            &live_config(),
            None,
            Some(loopback_addr()),
        );
        assert_eq!(response.status, 400);
        let locked = lock_queue(&queue);
        let record = locked.find_review("default", "obs:9").unwrap();
        assert_ne!(record.status, "terminal");
        assert!(record.human_decision.is_none());
    }

    #[test]
    fn review_decide_namespace_mismatch_is_409_before_validation() {
        // The mismatch refusal precedes decision validation: an
        // overlong decision is refused whole, never logged.
        let (queue, _dir, _path) = decide_test_queue();
        let decision = format!("x{}", "y\n".repeat(30000));
        let body = format!(
            r#"{{"instance":"default","reference":"obs:9","decision":{}}}"#,
            serde_json::to_string(&decision).unwrap()
        );
        let response = route_decide_test(
            &post_decide("/api/review-decide", &body),
            &queue,
            &live_config(),
            Some(true),
            Some(loopback_addr()),
        );
        assert_eq!(response.status, 409, "{}", response.body);
        let locked = lock_queue(&queue);
        let record = locked.find_review("default", "obs:9").unwrap();
        assert_ne!(record.status, "terminal");
        assert!(record.human_decision.is_none());
    }

    #[test]
    fn review_decide_unknown_record_is_404() {
        let (queue, _dir, _path) = decide_test_queue();
        let response = route_decide_test(
            &post_decide(
                "/api/review-decide",
                r#"{"instance":"default","reference":"obs:404","decision":"approved"}"#,
            ),
            &queue,
            &live_config(),
            None,
            Some(loopback_addr()),
        );
        assert_eq!(response.status, 404);
    }

    #[test]
    fn review_decide_namespace_mismatch_writes_nothing() {
        let (queue, _dir, path) = decide_test_queue();
        let response = route_decide_test(
            &post_decide(
                "/api/review-decide",
                r#"{"instance":"default","reference":"obs:9","decision":"approved"}"#,
            ),
            &queue,
            &live_config(),
            Some(true),
            Some(loopback_addr()),
        );
        assert_eq!(response.status, 409, "{}", response.body);
        // The record is untouched in memory and on disk.
        let locked = lock_queue(&queue);
        let record = locked.find_review("default", "obs:9").unwrap();
        assert_ne!(record.status, "terminal");
        assert!(record.human_decision.is_none());
        drop(locked);
        let reread = Queue::open_read(path.to_str().unwrap()).unwrap();
        let record = reread.find_review("default", "obs:9").unwrap();
        assert_ne!(record.status, "terminal");
        assert!(record.human_decision.is_none());
    }

    #[test]
    fn review_decide_dry_run_records_into_shadow() {
        let (queue, _dir, path) = decide_test_queue_shadow();
        let response = route_decide_test(
            &post_decide(
                "/api/review-decide",
                r#"{"instance":"default","reference":"obs:9","decision":"approved"}"#,
            ),
            &queue,
            &live_config(),
            Some(true),
            Some(loopback_addr()),
        );
        assert_eq!(response.status, 200, "{}", response.body);
        let body: serde_json::Value = serde_json::from_str(&response.body).unwrap();
        assert_eq!(body["outcome"], "recorded-shadow");
        assert_eq!(body["recorded"], true);
        assert_eq!(body["dry_run"], true);
        assert!(!path.with_file_name("queue.json").exists());
        let reread = Queue::open_read(path.to_str().unwrap()).unwrap();
        assert!(
            reread
                .find_review("default", "obs:9")
                .unwrap()
                .human_decision
                .is_some()
        );
    }

    #[test]
    fn run_control_on_shadow_store_is_namespace_mismatch_409() {
        // Effective live (live config, no override) against a
        // shadow store: config flipped without restart.
        let (queue, _dir, _path) = decide_test_queue_shadow();
        let mut config = live_config();
        config.report_only = false;
        let response = route_decide_test(
            &post_decide(
                "/api/item/cancel",
                r#"{"instance":"","package":"esc-pkg","expected_run_id":"run-1","expected_generation":1}"#,
            ),
            &queue,
            &config,
            None,
            Some(loopback_addr()),
        );
        assert_eq!(response.status, 409, "{}", response.body);
        assert!(
            response.body.contains("namespace mismatch"),
            "{}",
            response.body
        );
    }

    #[test]
    fn review_decide_auth_refuses_a_remote_client() {
        // The third mutation handler has the same rule: with no
        // token configured, a bearer header from a remote peer
        // is refused like any other non-loopback request. The
        // header arrives through the real parser, so the test
        // pins the whole path, not just the rule fn.
        let (queue, _dir, _path) = decide_test_queue();
        let body = r#"{"instance":"default","reference":"obs:9","decision":"approved"}"#;
        let raw = format!(
            "POST /api/review-decide HTTP/1.1\r\nAuthorization: Bearer <redacted>\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
            body.len(),
            body
        );
        let request = parse_request(raw.as_bytes()).unwrap();
        let response =
            route_decide_test(&request, &queue, &live_config(), None, Some(remote_addr()));
        assert_eq!(response.status, 403);
    }

    #[test]
    fn decide_auth_refuses_a_remote_client_even_with_a_token() {
        // No token is configured in this harness: a bearer
        // header from a remote peer grants nothing on its own
        // and is refused like any other non-loopback request.
        // The header arrives through the real parser, so the
        // test pins the whole path, not just the rule fn. The
        // configured-token path is pinned by
        // mutation_auth_loopback_or_token.
        let (queue, _dir, _path) = decide_test_queue();
        let body = r#"{"package":"esc-pkg","fingerprint":"build:why?","decision":"retry","decided_by":"tom"}"#;
        let raw = format!(
            "POST /api/decide HTTP/1.1\r\nAuthorization: Bearer <redacted>\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
            body.len(),
            body
        );
        let request = parse_request(raw.as_bytes()).unwrap();
        let response =
            route_decide_test(&request, &queue, &live_config(), None, Some(remote_addr()));
        assert_eq!(response.status, 403);
    }

    #[test]
    fn decide_auth_refuses_a_remote_client() {
        let (queue, _dir, _path) = decide_test_queue();
        let response = route_decide_test(
            &post_decide(
                "/api/decide",
                r#"{"package":"esc-pkg","fingerprint":"build:why?","decision":"retry","decided_by":"tom"}"#,
            ),
            &queue,
            &live_config(),
            None,
            Some(remote_addr()),
        );
        assert_eq!(response.status, 403);
    }

    #[test]
    fn decide_remote_with_configured_token_records_wrong_token_refused() {
        let token = "0123456789abcdef0123456789abcdef";
        let (queue, _dir, path) = decide_test_queue();
        let queue_path = path.to_str().unwrap();
        let published = ArcSwap::from_pointee(PublishedState::default());
        let body = r#"{"package":"esc-pkg","fingerprint":"build:why?","decision":"retry","decided_by":"tom"}"#;
        // Wrong token: refused, nothing recorded.
        let mut request = post_decide("/api/decide", body);
        request.authorization = Some("Bearer wrong".to_string());
        let response = handle_decide(
            &request,
            &queue,
            queue_path,
            &published,
            &live_config(),
            None,
            Some(remote_addr()),
            Some(token),
        );
        assert_eq!(response.status, 403);
        // The same wrong token arriving over a loopback peer —
        // the UI proxying a remote browser from the same host —
        // is refused too, as is any token when none is
        // configured: loopback never launders a presented
        // header.
        let response = handle_decide(
            &request,
            &queue,
            queue_path,
            &published,
            &live_config(),
            None,
            Some(loopback_addr()),
            Some(token),
        );
        assert_eq!(response.status, 403);
        let response = handle_decide(
            &request,
            &queue,
            queue_path,
            &published,
            &live_config(),
            None,
            Some(loopback_addr()),
            None,
        );
        assert_eq!(response.status, 403);
        // Correct token from a remote peer: records like loopback.
        request.authorization = Some(format!("Bearer {token}"));
        let response = handle_decide(
            &request,
            &queue,
            queue_path,
            &published,
            &live_config(),
            None,
            Some(remote_addr()),
            Some(token),
        );
        assert_eq!(response.status, 200, "{}", response.body);
        let locked = queue.lock().unwrap();
        let entry = locked.find("esc-pkg").unwrap();
        assert!(entry.handoff_decision.is_some(), "{entry:?}");
    }

    #[test]
    fn decide_by_decision_revision_binds_the_current_handoff() {
        let (queue, _dir, _path) = decide_test_queue();
        let revision = {
            let locked = queue.lock().unwrap();
            decision_revision_of(locked.find("esc-pkg").unwrap()).unwrap()
        };
        // The entry view carries the binding, never the raw
        // fingerprint; a non-escalated entry carries none.
        {
            let locked = queue.lock().unwrap();
            let entry = locked.find("esc-pkg").unwrap();
            let view = entry_view(entry, &live_config(), false, &queue, &canned_snapshot());
            let decision = view.decision.as_ref().expect("escalated binding");
            assert_eq!(decision.decision_revision, revision);
            let json = serde_json::to_string(&view).unwrap();
            assert!(!json.contains("build:why?"), "{json}");
            let mut pending = entry.clone();
            pending.status = "pending".to_string();
            assert!(
                entry_view(&pending, &live_config(), false, &queue, &canned_snapshot())
                    .decision
                    .is_none()
            );
        }
        let body = format!(
            r#"{{"package":"esc-pkg","instance":"","decision_revision":"{revision}","decision":"retry","decided_by":"tom"}}"#
        );
        let response = route_decide_test(
            &post_decide("/api/decide", &body),
            &queue,
            &live_config(),
            None,
            Some(loopback_addr()),
        );
        assert_eq!(response.status, 200, "{}", response.body);
        assert!(
            !response.body.contains("build:why?"),
            "revision-bound response must not echo the raw fingerprint: {}",
            response.body
        );
        assert!(response.body.contains(&revision), "{}", response.body);
        let locked = queue.lock().unwrap();
        assert!(locked.find("esc-pkg").unwrap().handoff_decision.is_some());
    }

    #[test]
    fn decision_revision_is_opaque_not_a_digest_of_the_question() {
        // Two identical questions carry different revisions:
        // the revision is a random token minted with the
        // record, never a deterministic digest a reader could
        // recompute from guessed fingerprint, evidence or
        // tried fields the served record withholds. A legacy
        // record with no revision exposes no binding.
        let make = || {
            HandoffRecord::new(
                HandoffKind::Human,
                "build",
                HandoffProgress::default(),
                vec!["tried the thing".to_string()],
                "why?",
                "withheld evidence",
                1,
                "worker-1",
                None,
            )
            .with_options(vec!["ship it".to_string()])
        };
        let (first, second) = (make(), make());
        assert_eq!(first.fingerprint, second.fingerprint);
        assert_eq!(first.evidence, second.evidence);
        assert_ne!(first.decision_revision, second.decision_revision);
        assert_eq!(first.decision_revision.len(), 64);
        let mut entry = test_entry("esc-pkg", UpdateKind::Routine);
        entry.status = "escalated".to_string();
        entry.handoff = Some(first);
        assert!(decision_revision_of(&entry).is_some());
        entry.handoff.as_mut().unwrap().decision_revision.clear();
        assert!(decision_revision_of(&entry).is_none());
        assert!(!decision_binding_matches("", &entry));
        // A redacted handoff (OCR NO-GO evidence withheld in
        // the served record) still binds by its revision, and
        // the revision is no digest of the withheld fields a
        // reader could recompute from a guess.
        let mut redacted = test_entry("esc-pkg", UpdateKind::Routine);
        redacted.status = "escalated".to_string();
        let mut handoff = make();
        handoff.evidence = "OCR NO-GO: withheld finding".to_string();
        let revision = handoff.decision_revision.clone();
        redacted.handoff = Some(handoff);
        let served = served_entry(&redacted, &live_config());
        assert_eq!(served.handoff.as_ref().unwrap().evidence, "[withheld]");
        assert_eq!(decision_revision_of(&redacted).unwrap(), revision);
        use sha2::{Digest as _, Sha256};
        for guess in [
            "build:why?",
            "OCR NO-GO: withheld finding",
            "tried the thing",
        ] {
            let digest = Sha256::digest(guess.as_bytes())
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect::<String>();
            assert_ne!(revision, digest);
        }
    }

    #[test]
    fn decide_by_decision_revision_rejects_a_replaced_question() {
        // Replacing the handoff — same step and unknown,
        // changed options and escalation reason — mints a new
        // opaque revision and voids the viewed one.
        let (queue, _dir, _path) = decide_test_queue();
        let viewed_revision = {
            let locked = queue.lock().unwrap();
            let entry = locked.find("esc-pkg").unwrap();
            entry_view(entry, &live_config(), false, &queue, &canned_snapshot())
                .decision
                .expect("escalated binding")
                .decision_revision
        };
        {
            // Replacement: same step and unknown, changed
            // options and reason.
            let mut locked = queue.lock().unwrap();
            let replacement = HandoffRecord::new(
                HandoffKind::Human,
                "build",
                HandoffProgress::default(),
                vec![],
                "why?",
                "",
                2,
                "worker-2",
                None,
            )
            .with_options(vec!["ship it".to_string(), "drop it".to_string()]);
            locked
                .escalate_with_handoff_for(
                    "esc-pkg",
                    "",
                    "a different reason",
                    Some(replacement),
                    &DryRun::new(false),
                )
                .unwrap();
        }
        let body = format!(
            r#"{{"package":"esc-pkg","instance":"","decision_revision":"{viewed_revision}","decision":"retry","decided_by":"tom"}}"#
        );
        let response = route_decide_test(
            &post_decide("/api/decide", &body),
            &queue,
            &live_config(),
            None,
            Some(loopback_addr()),
        );
        assert_eq!(response.status, 409, "{}", response.body);
        let parsed: serde_json::Value = serde_json::from_str(&response.body).unwrap();
        assert_eq!(parsed["error"], "stale decision");
        assert_eq!(parsed["kind"], "stale_decision");
        let locked = queue.lock().unwrap();
        let entry = locked.find("esc-pkg").unwrap();
        assert_eq!(entry.status, "escalated");
        assert!(entry.handoff_decision.is_none());
    }

    #[test]
    fn decide_by_wrong_or_ambiguous_decision_revision_refuses() {
        let (queue, _dir, _path) = decide_test_queue();
        let wrong = "0".repeat(64);
        let revision = {
            let locked = queue.lock().unwrap();
            decision_revision_of(locked.find("esc-pkg").unwrap()).unwrap()
        };
        for (body, status) in [
            // A revision that binds nothing current is stale.
            (
                format!(
                    r#"{{"package":"esc-pkg","instance":"","decision_revision":"{wrong}","decision":"retry","decided_by":"tom"}}"#
                ),
                409,
            ),
            // Hash without the viewed instance: unbound, refused.
            (
                format!(
                    r#"{{"package":"esc-pkg","decision_revision":"{}","decision":"retry","decided_by":"tom"}}"#,
                    revision
                ),
                400,
            ),
            // Both bindings: ambiguous, never resolved by picking one.
            (
                format!(
                    r#"{{"package":"esc-pkg","fingerprint":"build:why?","decision_revision":"{}","decision":"retry","decided_by":"tom"}}"#,
                    revision
                ),
                400,
            ),
            // Neither binding.
            (
                r#"{"package":"esc-pkg","decision":"retry","decided_by":"tom"}"#.to_string(),
                400,
            ),
        ] {
            let response = route_decide_test(
                &post_decide("/api/decide", &body),
                &queue,
                &live_config(),
                None,
                Some(loopback_addr()),
            );
            assert_eq!(response.status, status, "{body}: {}", response.body);
        }
        let locked = queue.lock().unwrap();
        let entry = locked.find("esc-pkg").unwrap();
        assert_eq!(entry.status, "escalated");
        assert!(entry.handoff_decision.is_none());
    }

    #[test]
    fn decide_missing_entry_status_differs_by_binding() {
        // Missing entry: a direct fingerprint decide is 404
        // (nothing to decide on); a revision-bound decide is 409
        // stale (the viewed question no longer resolves). A
        // direct fingerprint mismatch on an existing entry is a
        // plain 400 refusal, not stale.
        let (queue, _dir, _path) = decide_test_queue();
        let revision = {
            let locked = queue.lock().unwrap();
            decision_revision_of(locked.find("esc-pkg").unwrap()).unwrap()
        };
        for (body, status, error) in [
            (
                r#"{"package":"missing","fingerprint":"build:why?","decision":"retry","decided_by":"tom"}"#
                    .to_string(),
                404,
                "no such item",
            ),
            (
                format!(
                    r#"{{"package":"missing","instance":"","decision_revision":"{revision}","decision":"retry","decided_by":"tom"}}"#
                ),
                409,
                "stale decision",
            ),
            (
                format!(
                    r#"{{"package":"esc-pkg","instance":"other","decision_revision":"{revision}","decision":"retry","decided_by":"tom"}}"#
                ),
                409,
                "stale decision",
            ),
            (
                r#"{"package":"esc-pkg","fingerprint":"build:other?","decision":"retry","decided_by":"tom"}"#
                    .to_string(),
                400,
                "bad request",
            ),
        ] {
            let response = route_decide_test(
                &post_decide("/api/decide", &body),
                &queue,
                &live_config(),
                None,
                Some(loopback_addr()),
            );
            assert_eq!(response.status, status, "{body}: {}", response.body);
            let parsed: serde_json::Value = serde_json::from_str(&response.body).unwrap();
            assert_eq!(parsed["error"], error, "{body}");
            if error == "stale decision" {
                assert_eq!(parsed["kind"], "stale_decision", "{body}");
            } else {
                assert!(parsed.get("kind").is_none(), "{body}: {parsed}");
            }
        }
    }

    #[test]
    fn decide_by_revision_binds_the_named_instance_and_refuses_hotfix() {
        // One package on three instances, each escalated on
        // the identical fingerprint; the third is Hotfix.
        let dir = crate::test_support::test_tempdir().unwrap();
        let path = dir.path().join("queue.json");
        let mut queue = Queue::open(path.to_str().unwrap()).unwrap();
        for (instance, kind) in [
            ("one", UpdateKind::Routine),
            ("other", UpdateKind::Routine),
            ("hot", UpdateKind::Hotfix),
        ] {
            let mut entry = test_entry("esc-pkg", kind);
            entry.instance = instance.to_string();
            entry.status = "escalated".to_string();
            entry.handoff = Some(HandoffRecord::new(
                HandoffKind::Human,
                "build",
                HandoffProgress::default(),
                vec![],
                "why?",
                "",
                1,
                "worker-1",
                None,
            ));
            queue
                .add(entry, DedupChecks::none(), &DryRun::new(false))
                .unwrap();
        }
        queue.save(&DryRun::new(false)).unwrap();
        let queue = Mutex::new(queue);
        // No decision binding is exposed for a Hotfix entry.
        {
            let locked = queue.lock().unwrap();
            let hotfix = locked.find_for("esc-pkg", "hot").unwrap().clone();
            drop(locked);
            assert!(
                entry_view(&hotfix, &live_config(), false, &queue, &canned_snapshot())
                    .decision
                    .is_none()
            );
        }
        let (hot_revision, other_revision) = {
            let locked = queue.lock().unwrap();
            (
                decision_revision_of(locked.find_for("esc-pkg", "hot").unwrap()).unwrap(),
                decision_revision_of(locked.find_for("esc-pkg", "other").unwrap()).unwrap(),
            )
        };
        assert_ne!(hot_revision, other_revision);
        // The Hotfix instance's revision decide is refused and
        // records nothing.
        let body = format!(
            r#"{{"package":"esc-pkg","instance":"hot","decision_revision":"{hot_revision}","decision":"retry","decided_by":"tom"}}"#
        );
        let response = route_decide_test(
            &post_decide("/api/decide", &body),
            &queue,
            &live_config(),
            None,
            Some(loopback_addr()),
        );
        assert_eq!(response.status, 409, "{}", response.body);
        // Naming the second instance unparks that entry only,
        // never the first package match.
        let body = format!(
            r#"{{"package":"esc-pkg","instance":"other","decision_revision":"{other_revision}","decision":"retry","decided_by":"tom"}}"#
        );
        let response = route_decide_test(
            &post_decide("/api/decide", &body),
            &queue,
            &live_config(),
            None,
            Some(loopback_addr()),
        );
        assert_eq!(response.status, 200, "{}", response.body);
        let locked = queue.lock().unwrap();
        let first = locked.find_for("esc-pkg", "one").unwrap();
        assert_eq!(first.status, "escalated");
        assert!(first.handoff_decision.is_none());
        let other = locked.find_for("esc-pkg", "other").unwrap();
        assert_eq!(other.status, "pending");
        assert!(other.handoff_decision.is_some());
    }

    #[test]
    fn decide_wrong_method_is_405() {
        let (queue, _dir, _path) = decide_test_queue();
        let response = route_decide_test(
            &get("/api/decide"),
            &queue,
            &live_config(),
            None,
            Some(loopback_addr()),
        );
        assert_eq!(response.status, 405);
        let response = route_decide_test(
            &get("/api/review-decide"),
            &queue,
            &live_config(),
            None,
            Some(loopback_addr()),
        );
        assert_eq!(response.status, 405);
    }

    #[test]
    fn decide_wrong_content_type_is_415() {
        let (queue, _dir, _path) = decide_test_queue();
        let response = route_decide_test(
            &post_decide_content_type(
                "/api/decide",
                r#"{"package":"esc-pkg","fingerprint":"build:why?","decision":"retry","decided_by":"tom"}"#,
                Some("text/plain"),
            ),
            &queue,
            &live_config(),
            None,
            Some(loopback_addr()),
        );
        assert_eq!(response.status, 415);
    }

    #[test]
    fn decide_malformed_json_is_400() {
        let (queue, _dir, _path) = decide_test_queue();
        let response = route_decide_test(
            &post_decide("/api/decide", "{not json"),
            &queue,
            &live_config(),
            None,
            Some(loopback_addr()),
        );
        assert_eq!(response.status, 400);
        let response = route_decide_test(
            &post_decide("/api/review-decide", "{not json"),
            &queue,
            &live_config(),
            None,
            Some(loopback_addr()),
        );
        assert_eq!(response.status, 400);
    }

    #[test]
    fn mutation_auth_loopback_or_token() {
        let token = "0123456789abcdef0123456789abcdef";
        let header = format!("Bearer {token}");
        // Loopback without a presented header is authorized
        // with or without a configured token.
        assert_eq!(
            mutation_authorized(Some(loopback_addr()), None, None),
            Some(MutationAuth::Loopback)
        );
        assert_eq!(
            mutation_authorized(Some(loopback_addr()), None, Some(token)),
            Some(MutationAuth::Loopback)
        );
        // A presented header must validate even on loopback:
        // the UI forwards a remote browser's header over its
        // loopback hop, so a wrong token — or any token when
        // none is configured — is refused, never laundered.
        assert_eq!(
            mutation_authorized(Some(loopback_addr()), Some(&header), Some(token)),
            Some(MutationAuth::Token)
        );
        for (authorization, configured) in [
            (Some("Bearer wrong"), Some(token)),
            (Some(header.as_str()), None),
            (Some("Bearer anything"), None),
            (Some("Basic abc"), Some(token)),
            (Some(""), None),
        ] {
            assert_eq!(
                mutation_authorized(Some(loopback_addr()), authorization, configured),
                None,
                "{authorization:?} / {configured:?}"
            );
        }
        // Non-loopback needs the configured token, exactly.
        assert_eq!(
            mutation_authorized(Some(remote_addr()), Some(&header), Some(token)),
            Some(MutationAuth::Token)
        );
        assert_eq!(
            mutation_authorized(None, Some(&header), Some(token)),
            Some(MutationAuth::Token)
        );
        for (authorization, configured) in [
            (None, Some(token)),
            (Some("Bearer wrong"), Some(token)),
            (Some(header.as_str()), None),
            (Some(token), Some(token)),
            (Some("Bearer"), Some(token)),
            (Some("Basic abc"), Some(token)),
        ] {
            assert_eq!(
                mutation_authorized(Some(remote_addr()), authorization, configured),
                None,
                "{authorization:?} / {configured:?}"
            );
        }
        // Configured-token validation fails closed.
        assert!(valid_mutation_token(token));
        assert!(!valid_mutation_token("short"));
        // ASCII printable only: a browser header value is a
        // ByteString, so a non-ASCII token could never be
        // presented through the form.
        assert!(!valid_mutation_token(&"\u{e9}".repeat(32)));
        assert!(bearer_token(Some(&format!("Bearer {}", "\u{e9}".repeat(32)))).is_none());
        assert!(valid_mutation_token(&"a".repeat(512)));
        assert!(!valid_mutation_token(&"a".repeat(513)));
        assert!(!valid_mutation_token("0123456789abcdef 0123456789abcdef"));
        assert_eq!(mutation_token_from(None, None).unwrap(), None);
        assert_eq!(
            mutation_token_from(Some(token), None).unwrap().as_deref(),
            Some(token)
        );
        assert!(mutation_token_from(Some("short"), None).is_err());
        assert!(mutation_token_from(Some(token), Some("/tmp/token")).is_err());
        assert!(mutation_token_from(None, Some("/nonexistent/token")).is_err());
    }

    #[test]
    fn parser_origin_gate_admits_remote_same_origin_mutation_only() {
        // A non-loopback browser on the UI's own origin parses
        // (the bearer check still decides); the same origin
        // from a loopback peer is a DNS-rebound site and is
        // refused, as is a cross-origin remote post.
        let raw = b"POST /api/decide?token=secret-token-value HTTP/1.1\r\nHost: 192.168.1.50:8080\r\nOrigin: http://192.168.1.50:8080\r\nSec-Fetch-Site: same-origin\r\nAuthorization: Bearer x\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{}";
        let mut reader: &[u8] = raw;
        assert!(
            read_request(
                &mut reader,
                Instant::now() + Duration::from_secs(60),
                Some(remote_addr()),
            )
            .is_ok()
        );
        let mut reader: &[u8] = raw;
        assert!(
            read_request(
                &mut reader,
                Instant::now() + Duration::from_secs(60),
                Some(loopback_addr()),
            )
            .is_err()
        );
        let raw = b"POST /api/decide HTTP/1.1\r\nHost: 192.168.1.50:8080\r\nOrigin: http://evil.example\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{}";
        let mut reader: &[u8] = raw;
        assert!(
            read_request(
                &mut reader,
                Instant::now() + Duration::from_secs(60),
                Some(remote_addr()),
            )
            .is_err()
        );
    }

    #[test]
    fn parser_captures_the_authorization_header() {
        // The bearer header is captured for the mutation auth
        // rule; a duplicate is ambiguous and malformed, never
        // resolved by picking one.
        let request = parse_request(
            b"POST /api/priority HTTP/1.1\r\nAuthorization: Bearer abc\r\nContent-Length: 2\r\n\r\n{}",
        )
        .unwrap();
        assert_eq!(request.authorization.as_deref(), Some("Bearer abc"));
        assert!(
            parse_request(
                b"POST /api/priority HTTP/1.1\r\nAuthorization: Bearer abc\r\nAuthorization: Bearer def\r\nContent-Length: 2\r\n\r\n{}",
            )
            .is_err()
        );
    }

    #[test]
    fn loopback_only_mutation_paths_are_the_token_exclusions() {
        for path in [
            "/api/update-check",
            "/api/item/cancel",
            "/api/item/retry",
            "/api/scope/preview",
            "/api/scope/apply",
        ] {
            assert!(is_loopback_only_mutation_path(path), "{path}");
            assert!(is_mutation_path(path), "{path}");
        }
        for path in [
            "/api/priority",
            "/api/decide",
            "/api/review-decide",
            "/api/scope",
        ] {
            assert!(!is_loopback_only_mutation_path(path), "{path}");
        }
        // The route set adds the scope page and scope read
        // to the mutations; nothing else is loopback-only.
        for path in [
            "/scope",
            "/api/scope",
            "/api/scope/preview",
            "/api/scope/apply",
            "/api/update-check",
            "/api/item/cancel",
            "/api/item/retry",
        ] {
            assert!(is_loopback_only_route(path), "{path}");
        }
        for path in ["/", "/api/priority", "/api/decide", "/api/review-decide"] {
            assert!(!is_loopback_only_route(path), "{path}");
        }
    }

    #[test]
    fn http_request_debug_redacts_the_authorization_header() {
        let request = parse_request(
            b"POST /api/decide HTTP/1.1\r\nAuthorization: Bearer synthetic-debug-token-12345\r\nContent-Length: 2\r\n\r\n{}",
        )
        .unwrap();
        let debug = format!("{request:?}");
        assert!(!debug.contains("synthetic-debug-token-12345"), "{debug}");
        assert!(!debug.contains("Bearer"), "{debug}");
        assert!(debug.contains("<redacted>"), "{debug}");
    }

    #[test]
    fn priority_round_trip_stores_through_the_shared_fn() {
        let (response, text, _dir) = post_priority_on_temp_config(
            r#"{"handle":"alpha","priority":"security"}"#,
            "",
            Some(loopback_addr()),
        );
        assert_eq!(response.status, 200);
        let body: serde_json::Value = serde_json::from_str(&response.body).unwrap();
        assert_eq!(body["handle"], "alpha");
        assert_eq!(body["priority"], "security");
        assert_eq!(body["effective"], "security");
        assert_eq!(body["next_cycle_within_secs"], 600);
        assert!(body.get("warning").is_none(), "body was: {body}");
        // The file carries the override, and a fresh load reads
        // it back at the stored priority: the handler stores
        // through the same `set_priority_override` the CLI uses.
        assert!(text.contains("priority_overrides:"), "config was: {text}");
        assert!(text.contains("alpha:security"), "config was: {text}");
        assert_eq!(
            crate::config::load_config_text(&text)
                .unwrap()
                .priority_override("alpha"),
            Some(crate::config::Priority::Security)
        );
    }

    #[test]
    fn priority_round_trip_on_a_record_handle() {
        // obs:2 is a hotfix record by default, so the override
        // demotes it to routine.
        let (response, text, _dir) = post_priority_on_temp_config(
            r#"{"handle":"obs:2","priority":"routine"}"#,
            "",
            Some(loopback_addr()),
        );
        assert_eq!(response.status, 200);
        let body: serde_json::Value = serde_json::from_str(&response.body).unwrap();
        assert_eq!(body["handle"], "obs:2");
        assert_eq!(body["effective"], "routine");
        assert!(text.contains("obs:2:routine"), "config was: {text}");
    }

    #[test]
    fn priority_read_back_refusal_leaves_the_file_untouched() {
        // The existing entry names an invalid priority word, so
        // the upsert result would not validate: the shared fn
        // refuses, the handler answers 500, and the file is
        // byte-identical.
        let initial = "priority_overrides:\n  - vim:urgent\n";
        let (response, text, _dir) = post_priority_on_temp_config(
            r#"{"handle":"kernel","priority":"hotfix"}"#,
            initial,
            Some(loopback_addr()),
        );
        assert_eq!(response.status, 500);
        assert_eq!(text, initial);
    }

    #[test]
    fn priority_missing_config_file_is_500() {
        let dir = crate::test_support::test_tempdir().unwrap();
        let path = dir.path().join("missing.yaml");
        let response = route_priority_test(
            &post_priority(r#"{"handle":"alpha","priority":"security"}"#),
            &canned_snapshot(),
            &canned_config(),
            path.to_str().unwrap(),
            Some(loopback_addr()),
        );
        assert_eq!(response.status, 500);
        assert!(!path.exists());
    }

    #[test]
    fn priority_unknown_handle_warns_but_stores() {
        let (response, text, _dir) = post_priority_on_temp_config(
            r#"{"handle":"not-queued","priority":"hotfix"}"#,
            "",
            Some(loopback_addr()),
        );
        assert_eq!(response.status, 200);
        let body: serde_json::Value = serde_json::from_str(&response.body).unwrap();
        assert_eq!(body["warning"], "no current item matches this handle");
        assert!(text.contains("not-queued:hotfix"), "config was: {text}");
    }

    #[test]
    fn priority_live_queue_handle_added_this_cycle_is_known() {
        // A handle added by the current cycle is in the live
        // queue but not yet in the published snapshot: the
        // lookup reads the live queue, so the mutation knows the
        // handle and warns about nothing.
        let snapshot = canned_snapshot();
        let mut live_entries = snapshot.entries.clone();
        live_entries.push(test_entry("new-pkg", UpdateKind::Routine));
        let (response, text, _dir) = post_priority_on_temp_config_with_live(
            r#"{"handle":"new-pkg","priority":"hotfix"}"#,
            "",
            &snapshot,
            &live_entries,
            &snapshot.reviews,
            Some(loopback_addr()),
        );
        assert_eq!(response.status, 200);
        let body: serde_json::Value = serde_json::from_str(&response.body).unwrap();
        assert!(body.get("warning").is_none(), "body was: {body}");
        assert!(text.contains("new-pkg:hotfix"), "config was: {text}");
    }

    #[test]
    fn priority_handle_decided_away_this_cycle_warns() {
        // A handle decided away this cycle is in the published
        // snapshot but no longer in the live queue: the lookup
        // reads the live queue, so the mutation warns that no
        // current item matches — and still stores the override.
        let snapshot = canned_snapshot();
        let live_entries: Vec<QueueEntry> = snapshot
            .entries
            .iter()
            .filter(|entry| entry.package != "alpha")
            .cloned()
            .collect();
        let (response, text, _dir) = post_priority_on_temp_config_with_live(
            r#"{"handle":"alpha","priority":"security"}"#,
            "",
            &snapshot,
            &live_entries,
            &snapshot.reviews,
            Some(loopback_addr()),
        );
        assert_eq!(response.status, 200);
        let body: serde_json::Value = serde_json::from_str(&response.body).unwrap();
        assert_eq!(body["warning"], "no current item matches this handle");
        assert!(text.contains("alpha:security"), "config was: {text}");
    }

    #[test]
    fn priority_snapshot_fallback_when_cycle_holds_the_lock() {
        // While a cycle holds the queue lock the live queue
        // cannot be read, so the lookup falls back to the
        // published snapshot: a handle the snapshot knows reads
        // as known, with no warning.
        let snapshot = canned_snapshot();
        let (queue, _dir) = live_queue_for(&snapshot.entries, &snapshot.reviews);
        let config_dir = crate::test_support::test_tempdir().unwrap();
        let config_path = config_dir.path().join("config.yaml");
        std::fs::write(&config_path, "").unwrap();
        let _held = queue.lock().unwrap();
        let response = route_priority_on_queue(
            &post_priority(r#"{"handle":"alpha","priority":"security"}"#),
            &snapshot,
            &queue,
            &canned_config(),
            config_path.to_str().unwrap(),
            Some(loopback_addr()),
        );
        assert_eq!(response.status, 200);
        let body: serde_json::Value = serde_json::from_str(&response.body).unwrap();
        assert!(body.get("warning").is_none(), "body was: {body}");
    }

    #[test]
    fn priority_remote_client_is_refused() {
        let dir = crate::test_support::test_tempdir().unwrap();
        let path = dir.path().join("config.yaml");
        std::fs::write(&path, "").unwrap();
        let path_str = path.to_str().unwrap();
        // No header: 403.
        let response = route_priority_test(
            &post_priority(r#"{"handle":"alpha","priority":"security"}"#),
            &canned_snapshot(),
            &canned_config(),
            path_str,
            Some(remote_addr()),
        );
        assert_eq!(response.status, 403);
        // A bearer header does not open it: no token is
        // configured in this harness.
        // The header arrives through the real parser, so the test
        // pins the whole path, not just the rule fn.
        let body = r#"{"handle":"alpha","priority":"security"}"#;
        let raw = format!(
            "POST /api/priority HTTP/1.1\r\nAuthorization: Bearer <redacted>\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
            body.len(),
            body
        );
        let request = parse_request(raw.as_bytes()).unwrap();
        let response = route_priority_test(
            &request,
            &canned_snapshot(),
            &canned_config(),
            path_str,
            Some(remote_addr()),
        );
        assert_eq!(response.status, 403);
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "");
    }

    #[test]
    fn priority_text_plain_content_type_is_415_and_stores_nothing() {
        // The CSRF case: a cross-origin text/plain POST carries a
        // well-formed JSON body, but the content type is not JSON.
        let dir = crate::test_support::test_tempdir().unwrap();
        let path = dir.path().join("config.yaml");
        std::fs::write(&path, "").unwrap();
        let response = route_priority_test(
            &post_priority_content_type(
                r#"{"handle":"alpha","priority":"security"}"#,
                Some("text/plain"),
            ),
            &canned_snapshot(),
            &canned_config(),
            path.to_str().unwrap(),
            Some(loopback_addr()),
        );
        assert_eq!(response.status, 415);
        assert_eq!(
            response.body,
            "{\"error\":\"unsupported media type, use application/json\"}\n"
        );
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "");
    }

    #[test]
    fn priority_missing_content_type_is_415() {
        let dir = crate::test_support::test_tempdir().unwrap();
        let path = dir.path().join("config.yaml");
        std::fs::write(&path, "").unwrap();
        let response = route_priority_test(
            &post_priority_content_type(r#"{"handle":"alpha","priority":"security"}"#, None),
            &canned_snapshot(),
            &canned_config(),
            path.to_str().unwrap(),
            Some(loopback_addr()),
        );
        assert_eq!(response.status, 415);
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "");
    }

    #[test]
    fn priority_json_content_type_with_parameters_is_accepted() {
        // Parameters (and case) do not change the media type.
        let dir = crate::test_support::test_tempdir().unwrap();
        let path = dir.path().join("config.yaml");
        std::fs::write(&path, "").unwrap();
        let response = route_priority_test(
            &post_priority_content_type(
                r#"{"handle":"alpha","priority":"security"}"#,
                Some("Application/JSON; charset=utf-8"),
            ),
            &canned_snapshot(),
            &canned_config(),
            path.to_str().unwrap(),
            Some(loopback_addr()),
        );
        assert_eq!(response.status, 200);
        assert!(
            std::fs::read_to_string(&path)
                .unwrap()
                .contains("alpha:security"),
            "config was not stored"
        );
    }

    #[test]
    fn json_content_type_names_json_only() {
        assert!(is_json_content_type(Some("application/json")));
        assert!(is_json_content_type(Some(
            "Application/JSON; charset=utf-8"
        )));
        assert!(is_json_content_type(Some("  application/json  ")));
        assert!(!is_json_content_type(None));
        assert!(!is_json_content_type(Some("text/plain")));
        assert!(!is_json_content_type(Some("application/json-patch+json")));
        assert!(!is_json_content_type(Some("")));
    }

    #[test]
    fn priority_malformed_bodies_are_400() {
        for body in [
            "{not json",
            "{}",
            r#"{"handle":"alpha"}"#,
            r#"{"priority":"security"}"#,
            r#"{"handle":"alpha","priority":"urgent"}"#,
            r#"{"handle":"my pkg","priority":"security"}"#,
            r#"{"handle":"","priority":"security"}"#,
            r#"{"handle":42,"priority":"security"}"#,
            // Unknown fields refuse, never drop: a presented
            // field this endpoint does not honor must not be
            // silently ignored beside a valid body.
            r#"{"handle":"alpha","priority":"security","bogus":1}"#,
            r#"{"handle":"alpha","priority":"security","fingerprint_hash":"abc"}"#,
            // Duplicate keys refuse, never last-wins.
            r#"{"handle":"alpha","priority":"routine","priority":"security"}"#,
            r#"{"handle":"beta","handle":"alpha","priority":"security"}"#,
            // The wire shape is an object, never a positional
            // array struct deserialization would accept.
            r#"["alpha","security"]"#,
        ] {
            let (response, _text, _dir) =
                post_priority_on_temp_config(body, "", Some(loopback_addr()));
            assert_eq!(response.status, 400, "body was: {body}");
        }
    }

    #[test]
    fn queue_rows_carry_board_phase_stale_and_ask() {
        // The board fields on the row: a working entry reads its
        // lock step as the phase, a stale lock marks stale, an
        // escalated entry reads waiting-user with the ask, and a
        // review record carries none of them. Staleness reads the
        // current time, not the snapshot stamp, so lock times are
        // relative to wall time here.
        let snapshot = canned_snapshot();
        let config = canned_config();
        let now = now_unix();
        let mut working = test_entry("working", UpdateKind::Routine);
        working.status = "in_progress".to_string();
        working.lock = Some(ItemLock::new("worker-1", now));
        let row = entry_row(
            &working,
            &snapshot,
            &config.prepare_priority_overrides(),
            now,
        );
        assert_eq!(row.phase, "updating");
        assert!(!row.stale);
        assert_eq!(row.ask, None);
        let mut stale = test_entry("stale", UpdateKind::Routine);
        stale.status = "in_progress".to_string();
        stale.lock = Some(ItemLock::new("worker-1", now - 3600));
        let row = entry_row(&stale, &snapshot, &config.prepare_priority_overrides(), now);
        assert_eq!(row.phase, "updating");
        assert!(row.stale);
        let mut waiting = test_entry("waiting", UpdateKind::Routine);
        waiting.status = "escalated".to_string();
        waiting.handoff = Some(
            HandoffRecord::new(
                HandoffKind::Human,
                "updating",
                HandoffProgress::default(),
                Vec::new(),
                "which path?",
                "no devel project",
                1,
                "worker-1",
                None,
            )
            .with_options(vec!["drop it".to_string(), "ship it".to_string()]),
        );
        let row = entry_row(
            &waiting,
            &snapshot,
            &config.prepare_priority_overrides(),
            now,
        );
        assert_eq!(row.phase, "waiting-user");
        assert!(!row.stale);
        assert_eq!(row.ask.as_deref(), Some("which path?"));
        // A pending entry carrying a handoff (fix-work routing)
        // shows no ask: the question belongs to waiting-user only.
        let mut routing = test_entry("routing", UpdateKind::Routine);
        routing.handoff = Some(
            HandoffRecord::new(
                HandoffKind::Human,
                "fixing",
                HandoffProgress::default(),
                Vec::new(),
                "which fix?",
                "fix-work routing",
                1,
                "worker-1",
                None,
            )
            .with_options(vec!["drop it".to_string(), "ship it".to_string()]),
        );
        let row = entry_row(
            &routing,
            &snapshot,
            &config.prepare_priority_overrides(),
            now,
        );
        assert_eq!(row.phase, "queued");
        assert_eq!(row.ask, None);
        // Skipped work is off the board: a done entry without an
        // SR projects as no phase, never queued.
        let mut skipped = test_entry("skipped", UpdateKind::Routine);
        skipped.status = "done".to_string();
        let row = entry_row(
            &skipped,
            &snapshot,
            &config.prepare_priority_overrides(),
            now,
        );
        assert_eq!(row.phase, "");
        assert_eq!(row.state, "done");
        let record = test_record("obs:9", "default");
        let row = record_row(&record, &config.prepare_priority_overrides(), now_unix());
        assert_eq!(row.phase, "");
        assert!(!row.stale);
        assert_eq!(row.ask, None);
    }

    fn spend_row(package: &str, cost_micros: u64) -> TokenAttribution {
        TokenAttribution {
            package: package.into(),
            step: "build".to_string(),
            model: "test-model".to_string(),
            backend: "opencode".to_string(),
            input: 100,
            output: 50,
            cache_read: 20,
            cache_write: 5,
            cost_micros,
            overflow: Some(false),
            overflow_unknown: false,
        }
    }

    #[test]
    fn api_budget_preserves_complete_attribution_until_paging_is_requested() {
        let snapshot = canned_snapshot();
        let config = canned_config();
        let mut budget = canned_budget();
        budget.snapshot.attribution_today = (0..26)
            .map(|i| spend_row(&format!("pkg{i:02}"), i))
            .collect();
        budget.snapshot.attribution_month = budget.snapshot.attribution_today.clone();
        budget
            .snapshot
            .attribution_month
            .push(spend_row("yesterday", 99));
        let fetch = |url: &str| {
            let response = route_test_with_budget(&get(url), &snapshot, &budget, &config);
            assert_eq!(response.status, 200);
            serde_json::from_str::<serde_json::Value>(&response.body).unwrap()
        };
        let default = fetch("/api/budget");
        let first = fetch("/api/budget?page=1");
        let second = fetch("/api/budget?page=2");
        for (period, rows) in [
            ("today", &budget.snapshot.attribution_today),
            ("month", &budget.snapshot.attribution_month),
        ] {
            let key = format!("attribution_{period}");
            assert_eq!(default["package_coverage"][period]["rows_paged"], false);
            assert_eq!(first["package_coverage"][period]["rows_paged"], true);
            let golden: Vec<_> = rows
                .iter()
                .map(|row| {
                    serde_json::json!({
                        "package": row.package, "step": "build", "model": "test-model",
                        "backend": "opencode", "input": 100, "output": 50,
                        "cache_read": 20, "cache_write": 5, "cost_micros": row.cost_micros,
                    })
                })
                .collect();
            assert_eq!(default[&key], serde_json::json!(golden));
            assert_eq!(first[&key], serde_json::json!(&golden[..25]));
            assert_eq!(second[&key], serde_json::json!(&golden[25..]));
            assert_eq!(
                default["package_totals"][period],
                first["package_totals"][period]
            );
            assert_eq!(second["package_coverage"][period]["rows"], rows.len());
        }
    }

    #[test]
    fn spend_pages_count_full_filtered_totals_before_slicing() {
        let snapshot = canned_snapshot();
        let config = canned_config();
        let mut budget = canned_budget();
        for index in 0..26 {
            budget
                .snapshot
                .attribution_month
                .push(spend_row(&format!("pkg{index:02}"), 1));
            let mut row = spend_row("foo", 1);
            row.step = format!("step{index:02}");
            budget.snapshot.attribution_month.push(row);
        }
        let panel = BudgetPanel::from_snapshots(&dashboard_for(&snapshot, &budget), &config, None);
        let page = parse_query("period=month&page=2");
        let json = serde_json::to_value(budget_response(&panel, &page)).unwrap();
        assert_eq!(json["package_totals"]["month"].as_array().unwrap().len(), 2);
        assert_eq!(json["package_totals"]["month"][0]["package"], "pkg24");
        let html = spend::render(&panel, &page);
        assert!(html.contains("pkg24"));
        assert!(!html.contains("pkg23"));
        // Both spend navs (period and pagination) get the flex
        // layout and link spacing, and numeric cells align
        // right on the cells themselves: the theme sheet sets
        // th/td text-align, so table inheritance cannot do it.
        assert!(html.contains("<nav aria-label=\"Spend pages\">"));
        // The shared theme-color pair, exactly once each.
        assert!(html.contains(&super::theme::theme_color_meta()));
        assert_eq!(html.matches("theme-color").count(), 2);
        for rule in [
            "nav[aria-label=\"Spend period\"], nav[aria-label=\"Spend pages\"]",
            "nav[aria-label=\"Spend period\"] a, nav[aria-label=\"Spend pages\"] a",
            "th, td { text-align: right;",
        ] {
            assert!(
                super::theme::css_normalized(&html).contains(&super::theme::css_normalized(rule)),
                "spend sheet must carry {rule}"
            );
        }
        let detail = parse_query("package=foo&page=2");
        let json = serde_json::to_value(budget_response(&panel, &detail)).unwrap();
        assert_eq!(json["package_totals"]["month"][0]["cost_micros"], 26);
        assert_eq!(json["attribution_month"].as_array().unwrap().len(), 1);
        let html = spend::render(&panel, &detail);
        assert!(html.contains("$0.000026"));
        assert!(html.contains("step25"));
        assert!(!html.contains("step24"));
        let past = parse_query("package=foo&page=3");
        let json = serde_json::to_value(budget_response(&panel, &past)).unwrap();
        assert_eq!(json["package_coverage"]["month"]["rows"], 26);
        assert_eq!(json["attribution_month"], serde_json::json!([]));
        assert_eq!(json["package_totals"]["month"], serde_json::json!([]));
        let html = spend::render(&panel, &past);
        assert!(html.contains("Page unavailable"));
        assert!(!html.contains("$0.000026"));
        assert!(
            spend::render(&panel, &parse_query(&format!("page={}", usize::MAX)))
                .contains("First Page")
        );
    }

    #[test]
    fn ambiguous_historical_attribution_is_unknown_without_changing_legacy_json() {
        let snapshot = canned_snapshot();
        let config = canned_config();
        let mut budget = canned_budget();
        let legacy = serde_json::json!({
            "package":"old", "step":"build", "model":"test-model", "backend":"z",
            "input":u64::MAX, "cache_read":1, "cache_write":0, "output":0, "cost_micros":u64::MAX
        });
        budget.snapshot.attribution_month = vec![
            serde_json::from_value(legacy.clone()).unwrap(),
            spend_row("exact", u64::MAX),
        ];
        let panel = BudgetPanel::from_snapshots(&dashboard_for(&snapshot, &budget), &config, None);
        let all = serde_json::to_value(budget_response(&panel, &[])).unwrap();
        assert_eq!(all["attribution_month"][0], legacy);
        assert_eq!(all["package_coverage"]["month"]["status"], "unknown");
        assert_eq!(
            all["package_coverage"]["month"]["unknown_packages"],
            serde_json::json!(["old"])
        );
        assert_eq!(all["package_totals"]["month"].as_array().unwrap().len(), 1);
        assert_eq!(all["package_totals"]["month"][0]["package"], "exact");
        let filter = parse_query("package=old");
        let json = serde_json::to_value(budget_response(&panel, &filter)).unwrap();
        assert_eq!(json["attribution_month"][0]["overflow_unknown"], true);
        assert!(json["attribution_month"][0].get("overflow").is_none());
        assert_eq!(json["package_totals"]["month"], serde_json::json!([]));
        let html = spend::render(&panel, &filter);
        assert!(html.contains("<td>Unknown (legacy data)</td>"));
        assert!(!html.contains("$18446744073709.551615"));
        assert!(html.contains("accuracy unknown"));
        assert!(!html.contains("Arithmetic overflow"));
    }

    #[test]
    fn spend_overflow_preserves_distinct_counts_and_filtered_evidence() {
        let snapshot = canned_snapshot();
        let config = canned_config();
        let mut budget = canned_budget();
        let mut clamped = spend_row("foo", u64::MAX);
        clamped.overflow = Some(true);
        budget.snapshot.attribution_month = vec![clamped, spend_row("bar", 1)];
        let panel = BudgetPanel::from_snapshots(&dashboard_for(&snapshot, &budget), &config, None);
        let all = serde_json::to_value(budget_response(&panel, &[])).unwrap();
        assert_eq!(all["package_coverage"]["month"]["packages"], 2);
        assert_eq!(all["package_coverage"]["month"]["status"], "overflow");
        assert_eq!(
            all["attribution_month"][0],
            serde_json::json!({
                "package": "foo", "step": "build", "model": "test-model",
                "backend": "opencode", "input": 100, "output": 50,
                "cache_read": 20, "cache_write": 5, "cost_micros": u64::MAX,
            })
        );
        assert_eq!(all["package_totals"]["month"][0]["package"], "bar");
        assert_eq!(
            all["package_coverage"]["month"]["overflow_packages"],
            serde_json::json!(["foo"])
        );
        let html = spend::render(&panel, &[]);
        assert!(html.contains("package=foo\""));
        assert!(html.contains("package=bar\""));
        assert!(html.contains("$0.000001"));
        let filter = parse_query("package=foo");
        let json = serde_json::to_value(budget_response(&panel, &filter)).unwrap();
        assert_eq!(json["attribution_month"][0]["overflow"], true);
        assert_eq!(json["package_coverage"]["month"]["status"], "overflow");
        assert_eq!(json["package_coverage"]["month"]["packages"], 1);
        assert_eq!(json["package_totals"]["month"], serde_json::json!([]));
        let detail = spend::render(&panel, &filter);
        assert!(detail.contains("overflow; values clamped"));
        assert!(detail.contains("<td>Unavailable (overflow)</td>"));
        assert!(!detail.contains("$18446744073709.551615"));
        let other =
            serde_json::to_value(budget_response(&panel, &parse_query("package=bar"))).unwrap();
        assert_eq!(other["package_totals"]["month"][0]["cost_micros"], 1);

        for i in 0..24 {
            budget
                .snapshot
                .attribution_month
                .push(spend_row(&format!("pkg{i}"), 1));
        }
        let panel = BudgetPanel::from_snapshots(&dashboard_for(&snapshot, &budget), &config, None);
        assert!(!spend::render(&panel, &[]).contains("package=foo\""));
        let page = parse_query("page=2");
        assert!(spend::render(&panel, &page).contains("package=foo\""));
        assert_eq!(
            serde_json::to_value(budget_response(&panel, &page)).unwrap()["package_coverage"]["month"]
                ["overflow_packages"],
            serde_json::json!(["foo"])
        );
    }

    #[test]
    fn spend_preserves_both_signals_when_month_merges_the_same_key_in_either_order() {
        let _clock = crate::observer::PinnedToday::pin_at((2026, 1, 6));
        let snapshot = canned_snapshot();
        let config = canned_config();
        let legacy = serde_json::json!({
            "package":"mixed", "step":"build", "model":"test-model", "backend":"z",
            "input":u64::MAX, "output":0, "cache_read":0, "cache_write":0, "cost_micros":1
        });
        let mut clamped = legacy.clone();
        clamped["input"] = 0.into();
        clamped["output"] = u64::MAX.into();
        clamped["overflow"] = true.into();
        for (monday, tuesday) in [(&legacy, &clamped), (&clamped, &legacy)] {
            let dir = crate::test_support::test_tempdir().unwrap();
            let ledger = serde_json::json!({
                "version": crate::observer::BUDGET_LEDGER_VERSION,
                "month": "2026-01",
                "days": {
                    "2026-01-05": {"attribution": [monday]},
                    "2026-01-06": {"attribution": [tuesday]},
                },
                "carries": {}
            });
            std::fs::write(dir.path().join("budget.json"), ledger.to_string()).unwrap();
            let observer = test_observer(dir.path().join("queue.json").to_str().unwrap());
            let mut budget = canned_budget();
            budget.snapshot = observer.lock().unwrap().snapshot();
            let panel =
                BudgetPanel::from_snapshots(&dashboard_for(&snapshot, &budget), &config, None);
            let query = parse_query("period=month&package=mixed");
            let json = serde_json::to_value(budget_response(&panel, &query)).unwrap();
            let coverage = &json["package_coverage"]["month"];
            assert_eq!(coverage["rows"], 1);
            assert_eq!(coverage["packages"], 1);
            assert_eq!(coverage["has_overflow"], true);
            assert_eq!(coverage["has_unknown"], true);
            assert_eq!(coverage["overflow_packages"], serde_json::json!(["mixed"]));
            assert_eq!(coverage["unknown_packages"], serde_json::json!([]));
            assert_eq!(json["package_totals"]["month"], serde_json::json!([]));
            assert_eq!(json["attribution_month"][0]["overflow"], true);
            assert_eq!(json["attribution_month"][0]["overflow_unknown"], true);
            assert_eq!(json["attribution_month"][0]["cost_micros"], 2);
            let plain = serde_json::to_value(budget_response(&panel, &[])).unwrap();
            assert_eq!(plain["attribution_month"][0].as_object().unwrap().len(), 9);
            let html = spend::render(&panel, &query);
            assert!(html.contains("Arithmetic overflow"));
            assert!(html.contains("Some historical rows"));
            assert!(html.contains("overflow; values clamped; legacy data; accuracy unknown"));
            assert!(!html.contains("$0.000002"));
        }
    }

    #[test]
    fn spend_preserves_legacy_warning_when_the_same_package_overflows() {
        let snapshot = canned_snapshot();
        let config = canned_config();
        let mut budget = canned_budget();
        let mut legacy = spend_row("mixed", u64::MAX);
        legacy.overflow = None;
        let mut clamped = spend_row("mixed", 0);
        clamped.step = "test".into();
        clamped.overflow = Some(true);
        let mut exact = spend_row("mixed", 1);
        exact.step = "review".into();
        budget.snapshot.attribution_today = vec![legacy.clone(), clamped];
        budget.snapshot.attribution_month = vec![exact, legacy];
        let panel = BudgetPanel::from_snapshots(&dashboard_for(&snapshot, &budget), &config, None);
        for period in ["today", "month"] {
            let query = parse_query(&format!("period={period}&package=mixed"));
            let json = serde_json::to_value(budget_response(&panel, &query)).unwrap();
            let coverage = &json["package_coverage"][period];
            assert_eq!(coverage["packages"], 1);
            assert_eq!(coverage["has_overflow"], true);
            assert_eq!(coverage["has_unknown"], true);
            assert_eq!(coverage["overflow_packages"], serde_json::json!(["mixed"]));
            assert_eq!(coverage["unknown_packages"], serde_json::json!([]));
            let html = spend::render(&panel, &query);
            assert!(html.contains("Arithmetic overflow"));
            assert!(html.contains("Some historical rows"));
        }
    }

    #[test]
    fn spend_reports_both_inexact_conditions_before_pagination() {
        let snapshot = canned_snapshot();
        let config = canned_config();
        let mut budget = canned_budget();
        let rows = &mut budget.snapshot.attribution_month;
        rows.extend((0..25).map(|i| spend_row(&format!("pkg{i}"), 1)));
        let mut overflow = spend_row("overflow", u64::MAX);
        overflow.overflow = Some(true);
        let mut unknown = spend_row("legacy", u64::MAX);
        unknown.overflow = None;
        rows.extend([overflow, unknown]);
        let panel = BudgetPanel::from_snapshots(&dashboard_for(&snapshot, &budget), &config, None);
        let json = serde_json::to_value(budget_response(&panel, &[])).unwrap();
        let coverage = &json["package_coverage"]["month"];
        assert_eq!(coverage["has_overflow"], true);
        assert_eq!(coverage["has_unknown"], true);
        assert_eq!(coverage["overflow_packages"], serde_json::json!([]));
        assert_eq!(coverage["unknown_packages"], serde_json::json!([]));
        let html = spend::render(&panel, &[]);
        assert!(html.contains("Arithmetic overflow"));
        assert!(html.contains("Some historical rows"));
        for package in ["legacy", "overflow"] {
            let query = parse_query(&format!("package={package}&page=2"));
            let json = serde_json::to_value(budget_response(&panel, &query)).unwrap();
            let coverage = &json["package_coverage"]["month"];
            assert_eq!(coverage["overflow_packages"], serde_json::json!([]));
            assert_eq!(coverage["unknown_packages"], serde_json::json!([]));
            let html = spend::render(&panel, &query);
            assert!(html.contains("Page unavailable"));
            assert!(!html.contains("<table>"));
        }
    }

    #[test]
    fn spend_overflow_and_empty_new_month_are_not_zero() {
        let snapshot = canned_snapshot();
        let config = canned_config();
        let mut budget = canned_budget();
        budget.snapshot.attribution_month = vec![spend_row("foo", u64::MAX), spend_row("foo", 1)];
        for status in ["overflow", "unavailable"] {
            let panel =
                BudgetPanel::from_snapshots(&dashboard_for(&snapshot, &budget), &config, None);
            let json = serde_json::to_value(budget_response(&panel, &[])).unwrap();
            assert_eq!(json["package_coverage"]["month"]["status"], status);
            assert_eq!(
                json["package_coverage"]["month"]["packages"],
                usize::from(status == "overflow")
            );
            assert_eq!(json["package_totals"]["month"], serde_json::json!([]));
            let html = spend::render(&panel, &[]);
            assert!(html.contains(status));
            assert!(html.contains(&budget.snapshot.month));
            budget.snapshot.month = "2027-01".into();
            budget.snapshot.attribution_month.clear();
        }
    }

    #[test]
    fn spend_routes_use_the_published_budget_while_the_cycle_holds_both_locks() {
        let (state, _dir, _path) = decide_test_state();
        let mut budget = canned_budget();
        budget.snapshot.attribution_month = (0..6)
            .map(|index| spend_row(&format!("published{index}"), 321))
            .collect();
        let mut published = (**state.published.load()).clone();
        published.budget = Some(Arc::new(budget));
        state.published.store(Arc::new(published));
        let (_server, port) = spawn_api_on_free_port(Arc::clone(&state), "127.0.0.1");
        let _queue = state.queue.lock().unwrap();
        let _observer = state.observer.lock().unwrap();
        let api = http_get(port, "/api/budget?package=published0");
        let json: serde_json::Value =
            serde_json::from_str(api.split_once("\r\n\r\n").unwrap().1).unwrap();
        assert_eq!(json["snapshot_at"], 1_700_000_000);
        assert_eq!(json["package_totals"]["month"][0]["cost_micros"], 321);
    }

    #[test]
    fn api_errors_are_json() {
        let snapshot = canned_snapshot();
        let config = canned_config();
        let response = route_test(&get("/api/item"), &snapshot, &config);
        assert_eq!(response.status, 400);
        assert_eq!(response.content_type, "application/json");
        let json: serde_json::Value = serde_json::from_str(&response.body).unwrap();
        assert_eq!(json["error"], "bad request");
        let response = Response::service_unavailable(
            true,
            "no queue snapshot yet, try again after the first cycle",
        );
        assert_eq!(response.status, 503);
        assert_eq!(response.content_type, "application/json");
        let json: serde_json::Value = serde_json::from_str(&response.body).unwrap();
        assert_eq!(
            json["error"],
            "no queue snapshot yet, try again after the first cycle"
        );
        let response =
            Response::service_unavailable(true, "retry \"later\" \\ after\nthe next cycle");
        assert_eq!(response.status, 503);
        assert_eq!(response.content_type, "application/json");
        let json: serde_json::Value = serde_json::from_str(&response.body).unwrap();
        assert_eq!(json["error"], "retry \"later\" \\ after\nthe next cycle");
        // Pin the raw bytes, not just the parsed round-trip: the
        // escape must survive byte-for-byte in the body.
        assert_eq!(
            response.body,
            "{\"error\":\"retry \\\"later\\\" \\\\ after\\nthe next cycle\"}\n"
        );
        let response = Response::service_unavailable(
            false,
            "no queue snapshot yet, try again after the first cycle",
        );
        assert_eq!(response.status, 503);
        assert_eq!(response.content_type, "text/plain; charset=utf-8");
        let response = Response::payload_too_large(true);
        assert_eq!(response.status, 413);
        assert_eq!(response.content_type, "application/json");
        let json: serde_json::Value = serde_json::from_str(&response.body).unwrap();
        assert_eq!(json["error"], "request too large");
        let response = Response::payload_too_large(false);
        assert_eq!(response.status, 413);
        assert_eq!(response.content_type, "text/plain; charset=utf-8");
        assert_eq!(response.body, "request too large\n");
    }

    /// The published state round-trips: publish seeds a snapshot
    /// and budget take, marks the cycle finished with the poll
    /// summary, and a later `mark_cycle_started` flips it to in
    /// progress while keeping the finished stamp.
    #[test]
    fn published_state_round_trips() {
        let dir = crate::test_support::test_tempdir().unwrap();
        let path = dir.path().join("queue.json");
        let queue = Queue::open(path.to_str().unwrap()).unwrap();
        let observer = test_observer(path.to_str().unwrap());
        let state = ApiState {
            queue: Arc::new(Mutex::new(queue)),
            observer: Arc::clone(&observer),
            published: ArcSwap::from_pointee(PublishedState::default()),
            config_path: "config.yaml".to_string(),
            queue_path: String::new(),
            dry_run_override: None,
            testing_override: None,
            mode_boundary: SharedModeBoundary::default(),
            broker_state: Arc::default(),
            metrics: Arc::new(crate::metrics::Metrics::new()),
            mutation_token: None,
        };
        assert!(state.read_published().is_none());
        let poll = PollAttempt::succeeded(
            1_700_000_300,
            crate::daemon::PollSummary {
                items: 7,
                polled_forges: 1,
                skipped_out_of_scope: 7,
                ..Default::default()
            },
        );
        {
            let queue_guard = state.queue.lock().unwrap();
            let observer_guard = observer.lock().unwrap();
            state.publish(
                &queue_guard,
                &observer_guard,
                Some(poll),
                CycleStatus {
                    in_progress: false,
                    started_at: Some(1_700_000_000),
                    finished_at: Some(1_700_000_300),
                },
                state.load_releaser_audit(queue_guard.is_shadow()),
            );
        }
        let published = state.read_published().expect("published state");
        assert!(!published.cycle.in_progress);
        assert_eq!(published.cycle.started_at, Some(1_700_000_000));
        assert_eq!(published.cycle.finished_at, Some(1_700_000_300));
        let poll = published.poll.as_ref().unwrap();
        assert_eq!(
            poll.latest.outcome,
            crate::daemon::PollLatestOutcome::Succeeded
        );
        assert_eq!(poll.latest.at, 1_700_000_300);
        assert_eq!(poll.last_success.as_ref().unwrap().counters.items, 7);
        assert_eq!(
            poll.last_success
                .as_ref()
                .unwrap()
                .counters
                .skipped_out_of_scope,
            7
        );
        state.mark_cycle_started(1_700_000_600);
        let published = state.read_published().expect("published state");
        assert!(published.cycle.in_progress);
        assert_eq!(published.cycle.started_at, Some(1_700_000_600));
        assert_eq!(published.cycle.finished_at, Some(1_700_000_300));
        // A cycle with no poll attempt keeps the last state.
        let releaser_audit = state.load_releaser_audit(state.queue.lock().unwrap().is_shadow());
        state.publish(
            &state.queue.lock().unwrap(),
            &observer.lock().unwrap(),
            None,
            CycleStatus {
                in_progress: false,
                started_at: Some(1_700_000_900),
                finished_at: Some(1_700_001_200),
            },
            releaser_audit,
        );
        let published = state.read_published().expect("published state");
        assert_eq!(
            published
                .poll
                .as_ref()
                .unwrap()
                .last_success
                .as_ref()
                .unwrap()
                .counters
                .items,
            7
        );
        assert_eq!(published.cycle.finished_at, Some(1_700_001_200));
        // A failed attempt replaces the latest outcome and
        // retains the last success with its original time; a
        // skipped attempt then does the same, and a recovery
        // replaces both.
        for attempt in [
            PollAttempt::Failed {
                at: 1_700_001_500,
                reason: "forge poll failed",
            },
            PollAttempt::Skipped {
                at: 1_700_001_800,
                reason: "kill switch on",
            },
        ] {
            let releaser_audit = state.load_releaser_audit(state.queue.lock().unwrap().is_shadow());
            state.publish(
                &state.queue.lock().unwrap(),
                &observer.lock().unwrap(),
                Some(attempt),
                CycleStatus::default(),
                releaser_audit,
            );
            let published = state.read_published().expect("published state");
            let poll = published.poll.as_ref().unwrap();
            assert_ne!(
                poll.latest.outcome,
                crate::daemon::PollLatestOutcome::Succeeded
            );
            assert!(poll.latest.reason.is_some());
            let success = poll.last_success.as_ref().unwrap();
            assert_eq!(success.at, 1_700_000_300);
            assert_eq!(success.counters.items, 7);
        }
        let releaser_audit = state.load_releaser_audit(state.queue.lock().unwrap().is_shadow());
        state.publish(
            &state.queue.lock().unwrap(),
            &observer.lock().unwrap(),
            Some(PollAttempt::succeeded(
                1_700_002_100,
                crate::daemon::PollSummary {
                    items: 9,
                    ..Default::default()
                },
            )),
            CycleStatus::default(),
            releaser_audit,
        );
        let published = state.read_published().expect("published state");
        let poll = published.poll.as_ref().unwrap();
        assert_eq!(
            poll.latest.outcome,
            crate::daemon::PollLatestOutcome::Succeeded
        );
        assert_eq!(poll.latest.at, 1_700_002_100);
        assert_eq!(poll.last_success.as_ref().unwrap().at, 1_700_002_100);
        assert_eq!(poll.last_success.as_ref().unwrap().counters.items, 9);
    }

    /// Publish fills the tool metrics: the retained rpmcrab sum
    /// as recorded, and geectl's counters as of the publish.
    /// The counters are process-wide and monotonic, so each
    /// published count sits between the baseline plus the
    /// increments recorded here and a later snapshot.
    #[test]
    fn publish_fills_tool_metrics() {
        let dir = crate::test_support::test_tempdir().unwrap();
        let path = dir.path().join("queue.json");
        let queue = Queue::open(path.to_str().unwrap()).unwrap();
        let observer = test_observer(path.to_str().unwrap());
        let state = ApiState {
            queue: Arc::new(Mutex::new(queue)),
            observer: Arc::clone(&observer),
            published: ArcSwap::from_pointee(PublishedState::default()),
            config_path: "config.yaml".to_string(),
            queue_path: String::new(),
            dry_run_override: None,
            testing_override: None,
            mode_boundary: SharedModeBoundary::default(),
            broker_state: Arc::default(),
            metrics: Arc::new(crate::metrics::Metrics::new()),
            mutation_token: None,
        };
        let reported = crate::api_dto::RpmcrabMetricsDto {
            checks_run: 10,
            findings_error: 2,
            ..Default::default()
        };
        state.metrics.record_rpmcrab(&reported);
        let baseline = geectl::metrics::snapshot();
        geectl::metrics::global().record_http_request(true);
        geectl::metrics::global().record_http_error();
        geectl::metrics::global().record_cache_hit();
        geectl::metrics::global().record_cache_miss();
        let releaser_audit = state.load_releaser_audit(state.queue.lock().unwrap().is_shadow());
        state.publish(
            &state.queue.lock().unwrap(),
            &observer.lock().unwrap(),
            None,
            CycleStatus::default(),
            releaser_audit,
        );
        let published = state.read_published().expect("published state");
        assert_eq!(published.tool_metrics.rpmcrab, Some(reported));
        let snapshot = geectl::metrics::snapshot();
        let geectl = published.tool_metrics.geectl;
        assert!(geectl.http_requests >= baseline.http_requests.saturating_add(1));
        assert!(geectl.http_retries >= baseline.http_retries.saturating_add(1));
        assert!(geectl.http_errors >= baseline.http_errors.saturating_add(1));
        assert!(geectl.cache_hits >= baseline.cache_hits.saturating_add(1));
        assert!(geectl.cache_misses >= baseline.cache_misses.saturating_add(1));
        assert!(geectl.http_requests <= snapshot.http_requests);
        assert!(geectl.http_retries <= snapshot.http_retries);
        assert!(geectl.http_errors <= snapshot.http_errors);
        assert!(geectl.cache_hits <= snapshot.cache_hits);
        assert!(geectl.cache_misses <= snapshot.cache_misses);
        // The efficiency half publishes the stage store as-is.
        state.metrics.begin_cycle();
        state
            .metrics
            .record_observation(crate::metrics::STAGE_POLL, 250, 1_700_000_000);
        let releaser_audit = state.load_releaser_audit(state.queue.lock().unwrap().is_shadow());
        state.publish(
            &state.queue.lock().unwrap(),
            &observer.lock().unwrap(),
            None,
            CycleStatus::default(),
            releaser_audit,
        );
        let published = state.read_published().expect("published state");
        assert_eq!(published.efficiency_metrics.cycle, 1);
        let poll = &published.efficiency_metrics.stages[crate::metrics::STAGE_POLL];
        assert_eq!(poll.count, 1);
        assert_eq!(poll.total_ms, 250);
        assert_eq!(poll.avg_ms, 250);
        assert_eq!(poll.last_unix, 1_700_000_000);
    }

    /// One HTTP GET over a fresh connection, read to close: the
    /// socket tests' request/response round-trip, shared by the
    /// tests that need two reads in a row.
    fn http_get(port: u16, target: &str) -> String {
        let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        stream
            .write_all(format!("GET {target} HTTP/1.1\r\nHost: localhost\r\n\r\n").as_bytes())
            .unwrap();
        let mut response = String::new();
        stream.read_to_string(&mut response).unwrap();
        response
    }

    #[test]
    fn server_serves_the_seeded_state_while_publishing() {
        // The publish race, pinned: the read loads the latest
        // publication lock-free, so a GET that lands while a
        // publish swaps the slot in — queue and observer locks
        // both held, like a cycle in flight — still serves the
        // seeded dashboard instead of 503ing. There is no slot
        // lock to hold and no kept publication to seed first:
        // even the first GET under contention serves the seeded
        // state, and the per-request fallback (which the held
        // locks refuse) is never reached.
        let path = crate::test_support::test_tmp_root().join(format!(
            "freshcrab-webui-publish-race-{}.json",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(format!("{}.lock", path.display()));
        let mut queue = Queue::open(path.to_str().unwrap()).unwrap();
        queue
            .add(
                test_entry("seed-pkg", UpdateKind::Routine),
                DedupChecks::none(),
                &crate::dry_run::DryRun::new(false),
            )
            .unwrap();
        let state = Arc::new(ApiState {
            queue: Arc::new(Mutex::new(queue)),
            observer: test_observer(path.to_str().unwrap()),
            config_path: path.to_str().unwrap().to_string() + ".missing-config.yaml",
            queue_path: String::new(),
            dry_run_override: None,
            testing_override: None,
            mode_boundary: SharedModeBoundary::default(),
            broker_state: Arc::default(),
            published: ArcSwap::from_pointee(PublishedState::default()),
            metrics: Arc::new(crate::metrics::Metrics::new()),
            mutation_token: None,
        });
        {
            let queue_guard = state.queue.lock().unwrap();
            let observer_guard = state.observer.lock().unwrap();
            state.publish(
                &queue_guard,
                &observer_guard,
                None,
                CycleStatus::default(),
                state.load_releaser_audit(queue_guard.is_shadow()),
            );
        }
        let (_server, port) = spawn_api_on_free_port(Arc::clone(&state), "127.0.0.1");
        // Both GETs land with the cycle's locks held: the first
        // proves the first GET serves the seeded state under
        // contention, the second that a later GET does too.
        let _queue_held = state.queue.lock().unwrap();
        let _observer_held = state.observer.lock().unwrap();
        let first = http_get(port, "/api/queue");
        assert!(
            first.starts_with("HTTP/1.1 200 OK\r\n"),
            "got: {}",
            sanitize_for_log(&first)
        );
        assert!(
            first.contains("seed-pkg"),
            "got: {}",
            sanitize_for_log(&first)
        );
        let second = http_get(port, "/api/state");
        assert!(
            second.starts_with("HTTP/1.1 200 OK\r\n"),
            "got: {}",
            sanitize_for_log(&second)
        );
        assert!(
            second.contains("seed-pkg"),
            "got: {}",
            sanitize_for_log(&second)
        );
        drop(_queue_held);
        drop(_observer_held);
        drop(state);
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(format!("{}.lock", path.display()));
    }

    /// A seeded
    /// published state serves 200 with the daemon state as-is
    /// even while a cycle holds the queue lock — no request ever
    /// needs to land between cycles.
    #[test]
    fn server_serves_published_snapshot_while_queue_locked() {
        let path = crate::test_support::test_tmp_root().join(format!(
            "freshcrab-webui-published-{}.json",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(format!("{}.lock", path.display()));
        let queue = Queue::open(path.to_str().unwrap()).unwrap();
        let observer = test_observer(path.to_str().unwrap());
        let state = Arc::new(ApiState {
            queue: Arc::new(Mutex::new(queue)),
            observer: Arc::clone(&observer),
            published: ArcSwap::from_pointee(PublishedState::default()),
            config_path: path.to_str().unwrap().to_string() + ".missing-config.yaml",
            queue_path: String::new(),
            dry_run_override: None,
            testing_override: None,
            mode_boundary: SharedModeBoundary::default(),
            broker_state: Arc::default(),
            metrics: Arc::new(crate::metrics::Metrics::new()),
            mutation_token: None,
        });
        {
            let queue_guard = state.queue.lock().unwrap();
            let observer_guard = observer.lock().unwrap();
            state.publish(
                &queue_guard,
                &observer_guard,
                Some(PollAttempt::succeeded(
                    1_700_000_000,
                    crate::daemon::PollSummary {
                        items: 7,
                        polled_forges: 1,
                        skipped_wrong_response: 1,
                        skipped_out_of_scope: 7,
                        ..Default::default()
                    },
                )),
                CycleStatus {
                    in_progress: true,
                    started_at: Some(1_700_000_000),
                    finished_at: None,
                },
                state.load_releaser_audit(queue_guard.is_shadow()),
            );
        }
        let (_server, port) = spawn_api_on_free_port(Arc::clone(&state), "127.0.0.1");
        let http_get = |raw: &str| -> String {
            let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            stream.write_all(raw.as_bytes()).unwrap();
            let mut response = String::new();
            stream.read_to_string(&mut response).unwrap();
            response
        };
        // Hold the queue lock for the whole request, like a cycle
        // does: the published state must serve anyway.
        let _held = state.queue.lock().unwrap();
        let response = http_get("GET /api/queue HTTP/1.1\r\nHost: localhost\r\n\r\n");
        assert!(
            response.starts_with("HTTP/1.1 200 OK\r\n"),
            "got: {}",
            sanitize_for_log(&response)
        );

        let api = http_get("GET /api/queue HTTP/1.1\r\nHost: localhost\r\n\r\n");
        assert!(
            api.starts_with("HTTP/1.1 200 OK\r\n"),
            "got: {}",
            sanitize_for_log(&api)
        );
        let body = api.split("\r\n\r\n").nth(1).expect("api body");
        let json: serde_json::Value = serde_json::from_str(body).unwrap();
        assert_eq!(json["cycle"]["in_progress"], true);
        assert_eq!(json["poll"]["latest"]["outcome"], "succeeded");
        assert_eq!(json["poll"]["latest"]["at"], 1_700_000_000);
        assert_eq!(json["poll"]["last_success"]["at"], 1_700_000_000);
        assert_eq!(json["poll"]["last_success"]["items"], 7);
        assert_eq!(json["poll"]["last_success"]["skipped_wrong_response"], 1);
        assert_eq!(json["poll"]["last_success"]["skipped_out_of_scope"], 7);
    }

    /// The defensive path stays: a ApiState that was never seeded
    /// still 503s when a cycle holds the queue lock.
    #[test]
    fn server_still_503s_when_nothing_published_and_queue_locked() {
        let path = crate::test_support::test_tmp_root().join(format!(
            "freshcrab-webui-nopublish-{}.json",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(format!("{}.lock", path.display()));
        let queue = Queue::open(path.to_str().unwrap()).unwrap();
        let state = Arc::new(ApiState {
            queue: Arc::new(Mutex::new(queue)),
            observer: test_observer(path.to_str().unwrap()),
            published: ArcSwap::from_pointee(PublishedState::default()),
            config_path: path.to_str().unwrap().to_string() + ".missing-config.yaml",
            queue_path: String::new(),
            dry_run_override: None,
            testing_override: None,
            mode_boundary: SharedModeBoundary::default(),
            broker_state: Arc::default(),
            metrics: Arc::new(crate::metrics::Metrics::new()),
            mutation_token: None,
        });
        let (_server, port) = spawn_api_on_free_port(Arc::clone(&state), "127.0.0.1");
        let _held = state.queue.lock().unwrap();
        let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        stream
            .write_all(b"GET /api/queue HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .unwrap();
        let mut response = String::new();
        stream.read_to_string(&mut response).unwrap();
        assert!(
            response.starts_with("HTTP/1.1 503 Service Unavailable\r\n"),
            "got: {}",
            sanitize_for_log(&response)
        );
        assert!(
            response.contains("no queue snapshot yet"),
            "got: {}",
            sanitize_for_log(&response)
        );
    }

    #[test]
    fn parser_accepts_a_get_and_a_post_with_body() {
        let request =
            parse_request(b"GET /api/queue?queue=hotfix HTTP/1.1\r\nHost: x\r\n\r\n").unwrap();
        assert_eq!(request.method, "GET");
        assert_eq!(request.path, "/api/queue");
        assert_eq!(
            request.query,
            vec![("queue".to_string(), "hotfix".to_string())]
        );
        assert!(request.body.is_empty());
        let request =
            parse_request(b"POST /item HTTP/1.1\r\nContent-Length: 5\r\n\r\nhello").unwrap();
        assert_eq!(request.method, "POST");
        assert_eq!(request.body, b"hello");
    }

    #[test]
    fn parser_refuses_malformed_oversized_and_short_requests() {
        assert_eq!(
            parse_request(b"GET / HTTP/9.9\r\n\r\n"),
            Err(ParseError::Malformed(Some("/".to_string())))
        );
        assert_eq!(
            parse_request(b"GET  HTTP/1.1\r\n\r\n"),
            Err(ParseError::Malformed(Some(String::new())))
        );
        assert_eq!(
            parse_request(b"GET / HTTP/1.1\r\nBadHeader\r\n\r\n"),
            Err(ParseError::Malformed(Some("/".to_string())))
        );
        assert_eq!(
            parse_request(b"GET / HTTP/1.1\r\nContent-Length: 1\r\nContent-Length: 1\r\n\r\nx"),
            Err(ParseError::Malformed(Some("/".to_string())))
        );
        assert_eq!(
            parse_request(b"GET / HTTP/1.1\r\nContent-Length: 65537\r\n\r\n"),
            Err(ParseError::Oversized(Some("/".to_string())))
        );
        assert_eq!(
            parse_request(b"GET / HTTP/1.1\r\nContent-Length: 5\r\n\r\nhel"),
            Err(ParseError::Incomplete(Some("/".into())))
        );
        assert_eq!(
            parse_request(b"GET / HTTP/1.1\r\nContent-Length: notanumber\r\n\r\n"),
            Err(ParseError::Malformed(Some("/".to_string())))
        );
        // Control bytes and non-token names are malformed, never
        // forwarded: the UI proxy sends the method, target, and
        // Content-Type to the daemon verbatim.
        for raw in [
            &b"GE\x00T / HTTP/1.1\r\n\r\n"[..],
            b"GET http://example.test/ HTTP/1.1\r\n\r\n",
            b"GET /\x0c HTTP/1.1\r\n\r\n",
            b"GET / HTTP/1.1\r\nBad Header: x\r\n\r\n",
            b"POST /api/decide HTTP/1.1\r\nContent-Length: 2\r\nContent-Type: application/json\x0cInjected: x\r\n\r\n{}",
            b"GET / HTTP/1.1\r\nContent-Length: +5\r\n\r\nhello",
        ] {
            assert!(
                matches!(parse_request(raw), Err(ParseError::Malformed(_))),
                "raw: {raw:?}"
            );
        }
    }

    #[test]
    fn parse_errors_carry_the_request_target() {
        assert_eq!(
            parse_request(b"GET /api/queue HTTP/1.1\r\nContent-Length: 70000\r\n\r\n"),
            Err(ParseError::Oversized(Some("/api/queue".to_string())))
        );
        assert_eq!(
            parse_request(
                b"GET /api/queue HTTP/1.1\r\nContent-Length: 1\r\nContent-Length: 1\r\n\r\nx"
            ),
            Err(ParseError::Malformed(Some("/api/queue".to_string())))
        );
        assert_eq!(
            parse_request(b"GET /api/queue HTTP/1.1\r\nContent-Length: notanumber\r\n\r\n"),
            Err(ParseError::Malformed(Some("/api/queue".to_string())))
        );
    }

    #[test]
    fn query_decoding_turns_plus_into_a_space() {
        assert_eq!(
            parse_query("q=hello+world&kind="),
            vec![
                ("q".to_string(), "hello world".to_string()),
                ("kind".to_string(), String::new()),
            ]
        );
        assert_eq!(
            parse_query("q=a%2Bb"),
            vec![("q".to_string(), "a+b".to_string())]
        );
        assert_eq!(
            parse_query("bare"),
            vec![("bare".to_string(), String::new())]
        );
    }

    /// A reader that yields one byte per read, pinning the
    /// incremental head/body logic in `read_request`.
    struct OneByteReader<'a> {
        bytes: &'a [u8],
        pos: usize,
    }

    impl Read for OneByteReader<'_> {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            if self.pos >= self.bytes.len() || buf.is_empty() {
                return Ok(0);
            }
            buf[0] = self.bytes[self.pos];
            self.pos += 1;
            Ok(1)
        }
    }

    #[test]
    fn parse_request_captures_content_type_and_refuses_a_duplicate() {
        let request = parse_request(
            b"POST /api/priority HTTP/1.1\r\nContent-Length: 2\r\nContent-Type: application/json\r\n\r\n{}",
        )
        .unwrap();
        assert_eq!(request.content_type.as_deref(), Some("application/json"));
        assert!(parse_request(
            b"POST /api/priority HTTP/1.1\r\nContent-Length: 2\r\nContent-Type: text/plain\r\nContent-Type: application/json\r\n\r\n{}",
        )
        .is_err());
    }

    #[test]
    fn scope_reads_and_posts_require_a_local_host() {
        // DNS rebinding: a loopback peer with an evil Host and
        // no Origin must not read scope or reach the scope page.
        for head in [
            "GET /api/scope HTTP/1.1\r\nHost: evil.example\r\n\r\n",
            "GET /api/scope HTTP/1.1\r\n\r\n",
            "GET /scope HTTP/1.1\r\nHost: evil.example\r\n\r\n",
            "POST /api/scope/preview HTTP/1.1\r\nHost: evil.example\r\nContent-Length: 0\r\n\r\n",
            "GET /api/scope HTTP/1.1\r\nHost: localhost\r\nHost: evil.example\r\n\r\n",
        ] {
            assert!(
                parse_head(head.as_bytes(), RequestBoundary::Daemon, None, &[]).is_err(),
                "{head}"
            );
        }
        for head in [
            "GET /api/scope HTTP/1.1\r\nHost: localhost:8080\r\n\r\n",
            "GET /api/scope HTTP/1.1\r\nHost: 127.0.0.1:8080\r\nOrigin: http://127.0.0.1:8080\r\n\r\n",
            "GET /scope HTTP/1.1\r\nHost: [::1]:8080\r\nSec-Fetch-Site: none\r\n\r\n",
        ] {
            assert!(
                parse_head(head.as_bytes(), RequestBoundary::Daemon, None, &[]).is_ok(),
                "{head}"
            );
        }
    }

    #[test]
    fn read_request_reads_a_head_and_body_one_byte_at_a_time() {
        let raw = b"GET /?q=a+b HTTP/1.1\r\nContent-Length: 3\r\n\r\nxyz";
        let mut reader = OneByteReader { bytes: raw, pos: 0 };
        let request =
            read_request(&mut reader, Instant::now() + Duration::from_secs(60), None).unwrap();
        assert_eq!(request.path, "/");
        assert_eq!(request.query, vec![("q".to_string(), "a b".to_string())]);
        assert_eq!(request.body, b"xyz");
    }

    #[test]
    fn completed_head_limit_counts_the_terminator_but_not_the_body() {
        let mut raw =
            b"POST /api/scope/apply?opaque=secret HTTP/1.1\r\nHost: localhost\r\nContent-Length: 4\r\nX-Pad: "
                .to_vec();
        raw.resize(MAX_REQUEST_BYTES - 4, b'a');
        raw.extend_from_slice(b"\r\n\r\ndata");
        for split in [0, 7, MAX_REQUEST_BYTES - 2] {
            let mut reader = raw[..split].chain(&raw[split..]);
            let request =
                read_request(&mut reader, Instant::now() + Duration::from_secs(5), None).unwrap();
            assert_eq!(request.body, b"data");
        }
        raw.insert(MAX_REQUEST_BYTES - 4, b'a');
        for split in [0, 7, MAX_REQUEST_BYTES - 2] {
            let mut reader = raw[..split].chain(&raw[split..]);
            assert_eq!(
                read_request(&mut reader, Instant::now() + Duration::from_secs(5), None),
                Err(ParseError::Oversized(Some("/api/scope/apply".into())))
            );
        }
    }

    #[test]
    fn invalid_header_encoding_preserves_only_a_valid_scope_post_line() {
        for (line, target) in [
            (
                &b"POST /api/scope/preview?opaque=secret HTTP/1.1"[..],
                Some("/api/scope/preview"),
            ),
            (b"POST /api/scope/preview?opaque=\xff HTTP/1.1", None),
            (b"POST /api/scope/preview HTTP/9.9", None),
            (b"POST /api/other HTTP/1.1", None),
        ] {
            let mut reader = line.chain(&b"\r\nX-Bad: \xff\r\n\r\n"[..]);
            assert_eq!(
                read_request(&mut reader, Instant::now() + Duration::from_secs(5), None),
                Err(ParseError::Malformed(target.map(String::from)))
            );
        }
    }

    #[test]
    fn read_request_refuses_an_oversized_head() {
        let mut raw = b"GET / HTTP/1.1\r\n".to_vec();
        raw.extend(std::iter::repeat_n(b'a', MAX_REQUEST_BYTES));
        let mut reader = raw.as_slice();
        assert_eq!(
            read_request(&mut reader, Instant::now() + Duration::from_secs(60), None),
            Err(ParseError::Oversized(None))
        );
    }

    #[test]
    fn read_request_stops_at_the_deadline() {
        // A trickling client must not hold the accept loop past
        // the read deadline: with the deadline already past, a
        // well-formed request still in the reader is refused.
        let raw = b"GET / HTTP/1.1\r\n\r\n";
        let mut reader = raw.as_slice();
        assert_eq!(
            read_request(&mut reader, Instant::now() - Duration::from_secs(1), None),
            Err(ParseError::Incomplete(None))
        );
    }

    #[test]
    fn read_request_times_out_a_stalled_client_at_the_deadline() {
        // The Slowloris pin: a client that connects, sends a
        // partial head, then stalls must not hold the read past
        // the deadline — each read is bounded by the time left
        // until it, not by the full socket timeout.
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            // Mirror serve(): the socket carries the full
            // CONNECTION_TIMEOUT_SECS read timeout; the deadline
            // reader tightens each read to the time left.
            stream
                .set_read_timeout(Some(Duration::from_secs(CONNECTION_TIMEOUT_SECS)))
                .unwrap();
            let deadline = Instant::now() + Duration::from_millis(200);
            let started = Instant::now();
            let result = read_request(
                &mut DeadlineReader {
                    inner: &mut stream,
                    deadline,
                },
                deadline,
                None,
            );
            (result, started.elapsed())
        });
        let mut client = TcpStream::connect(addr).unwrap();
        client.write_all(b"GET / HTTP/1.1\r\n").unwrap();
        // Stall: hold the connection open, send nothing more.
        let (result, elapsed) = server.join().unwrap();
        assert_eq!(result, Err(ParseError::Incomplete(None)));
        assert!(
            elapsed < Duration::from_secs(5),
            "stalled client held the read for {elapsed:?}"
        );
    }

    /// A reader that fails its first read with the given kind,
    /// then serves the bytes after it: for pinning the read-error
    /// mapping without a socket.
    struct FailOnceReader {
        kind: std::io::ErrorKind,
        failed: bool,
        inner: std::io::Cursor<Vec<u8>>,
    }

    impl FailOnceReader {
        fn new(kind: std::io::ErrorKind, bytes: &[u8]) -> Self {
            Self {
                kind,
                failed: false,
                inner: std::io::Cursor::new(bytes.to_vec()),
            }
        }
    }

    impl Read for FailOnceReader {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            if !self.failed {
                self.failed = true;
                return Err(std::io::Error::new(self.kind, "injected"));
            }
            self.inner.read(buf)
        }
    }

    #[test]
    fn stalled_scope_headers_retain_only_a_complete_request_line() {
        for (line, target) in [
            (
                "POST /api/scope/apply?opaque=secret HTTP/1.1\r\nX-Partial: secret",
                Some("/api/scope/apply"),
            ),
            ("POST /api/scope/apply HTTP/1.1", None),
        ] {
            let mut reader = line
                .as_bytes()
                .chain(FailOnceReader::new(std::io::ErrorKind::TimedOut, b""));
            assert_eq!(
                read_request(&mut reader, Instant::now() + Duration::from_secs(5), None),
                Err(ParseError::Incomplete(target.map(String::from)))
            );
        }
    }

    #[test]
    fn stalled_scope_body_keeps_the_target_for_the_rejecting_listener() {
        for kind in [std::io::ErrorKind::TimedOut, std::io::ErrorKind::WouldBlock] {
            let head =
                b"POST /api/scope/apply?opaque=secret HTTP/1.1\r\nHost: localhost\r\nContent-Length: 10\r\n\r\n{";
            let mut reader = head.as_slice().chain(FailOnceReader::new(kind, b""));
            assert_eq!(
                read_request(&mut reader, Instant::now() + Duration::from_secs(5), None),
                Err(ParseError::Incomplete(Some(
                    "/api/scope/apply?opaque=secret".into()
                )))
            );
        }
    }

    #[test]
    fn read_request_maps_a_timed_out_read_to_incomplete() {
        let mut reader =
            FailOnceReader::new(std::io::ErrorKind::TimedOut, b"GET / HTTP/1.1\r\n\r\n");
        assert_eq!(
            read_request(&mut reader, Instant::now() + Duration::from_secs(60), None),
            Err(ParseError::Incomplete(None))
        );
    }

    #[test]
    fn read_request_maps_a_would_block_read_to_incomplete() {
        let mut reader =
            FailOnceReader::new(std::io::ErrorKind::WouldBlock, b"GET / HTTP/1.1\r\n\r\n");
        assert_eq!(
            read_request(&mut reader, Instant::now() + Duration::from_secs(60), None),
            Err(ParseError::Incomplete(None))
        );
    }

    #[test]
    fn read_request_retries_an_interrupted_read() {
        let mut reader =
            FailOnceReader::new(std::io::ErrorKind::Interrupted, b"GET / HTTP/1.1\r\n\r\n");
        let request = read_request(&mut reader, Instant::now() + Duration::from_secs(60), None)
            .expect("an interrupted read is retried");
        assert_eq!(request.method, "GET");
        assert_eq!(request.path, "/");
    }

    #[test]
    fn deadline_reader_reports_timed_out_once_the_deadline_is_past() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut reader = DeadlineReader {
                inner: &mut stream,
                deadline: Instant::now() - Duration::from_secs(1),
            };
            let mut buf = [0u8; 8];
            reader.read(&mut buf)
        });
        let _client = TcpStream::connect(addr).unwrap();
        let err = server.join().unwrap().unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::TimedOut);
    }

    #[test]
    fn accept_failures_log_at_most_once_a_second() {
        assert!(accept_log_due(None));
        assert!(!accept_log_due(Some(Instant::now())));
        assert!(accept_log_due(Some(
            Instant::now() - Duration::from_secs(2)
        )));
    }

    #[test]
    fn snapshot_for_at_serves_fresh_cached_or_nothing() {
        let path = crate::test_support::test_tmp_root()
            .join(format!("freshcrab-webui-test-{}.json", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(format!("{}.lock", path.display()));
        let queue = Queue::open(path.to_str().unwrap()).unwrap();
        let shared = Arc::new(Mutex::new(queue));
        let mut cached: Option<Arc<QueueSnapshot>> = None;
        // Fresh: a snapshot is taken.
        let fresh = snapshot_for_at(&shared, &mut cached, now_unix()).unwrap();
        assert!(fresh.entries.is_empty());
        // Locked, no cache: nothing to serve.
        let guard = shared.lock().unwrap();
        let mut empty: Option<Arc<QueueSnapshot>> = None;
        assert!(snapshot_for_at(&shared, &mut empty, now_unix()).is_none());
        // Locked, with a cache: the last snapshot serves.
        assert!(snapshot_for_at(&shared, &mut cached, now_unix()).is_some());
        drop(guard);
        // A poisoned mutex recovers instead of failing.
        let poisoned = Arc::clone(&shared);
        let handle = std::thread::spawn(move || {
            let _guard = poisoned.lock().unwrap();
            panic!("test poison");
        });
        assert!(handle.join().is_err());
        assert!(snapshot_for_at(&shared, &mut cached, now_unix()).is_some());
        drop(shared);
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(format!("{}.lock", path.display()));
    }

    /// An ephemeral loopback port for the socket tests: bind :0
    /// and read the port back. The probe listener is dropped
    /// before the server re-binds, so another process can steal
    /// the port in between (TOCTOU) — `spawn_api_on_free_port`
    /// retries on AddrInUse instead of failing the test.
    fn ephemeral_port(bind: &str) -> u16 {
        let ip: IpAddr = bind.parse().unwrap();
        let listener = TcpListener::bind(SocketAddr::new(ip, 0)).unwrap();
        listener.local_addr().unwrap().port()
    }

    /// Spawn the dashboard on a free loopback port, retrying
    /// when the probed port is stolen before the bind.
    fn spawn_api_on_free_port(state: Arc<ApiState>, bind: &str) -> (JoinHandle<()>, u16) {
        for _ in 0..16 {
            let port = ephemeral_port(bind);
            // The initial config is the startup-loaded one, as
            // in production. The mode boundary is the state's:
            // production seeds it from the startup config in
            // the daemon, fixtures seed it explicitly or take
            // the default safe boundary.
            let initial = load_config(&state.config_path).unwrap_or_default();
            match spawn_api_server(Arc::clone(&state), bind, port, initial) {
                Ok(handle) => return (handle, port),
                Err(e) if e.kind() == std::io::ErrorKind::AddrInUse => continue,
                Err(e) => panic!("spawn_api_server failed: {e}"),
            }
        }
        panic!("could not bind a free loopback port after 16 attempts");
    }

    #[test]
    fn log_backpressure_does_not_hold_the_next_dashboard_request() {
        fn fill(stream: &mut TcpStream) {
            let mut filled = 0;
            loop {
                match stream.write(&[0; 65536]) {
                    Ok(n) if n > 0 => filled += n,
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                    other => panic!("unexpected write: {other:?}"),
                }
                assert!(filled < 64 * 1024 * 1024);
            }
        }
        let dir = crate::test_support::test_tempdir().unwrap();
        let path = dir.path().join("queue.json");
        let mut queue = Queue::open(path.to_str().unwrap()).unwrap();
        let mut entry = test_entry("slow", UpdateKind::Routine);
        entry.spawn_record = Some(crate::queue::SpawnRecord::new(
            "slow-log", "removed", "worker", "/missing",
        ));
        queue
            .add(entry, DedupChecks::none(), &crate::test_support::live())
            .unwrap();
        let state = ApiState {
            queue: Arc::new(Mutex::new(queue)),
            observer: test_observer(path.to_str().unwrap()),
            config_path: path.to_string_lossy().into_owned(),
            queue_path: String::new(),
            dry_run_override: None,
            testing_override: None,
            mode_boundary: SharedModeBoundary::default(),
            broker_state: Arc::default(),
            published: ArcSwap::from_pointee(PublishedState::default()),
            metrics: Arc::new(crate::metrics::Metrics::new()),
            mutation_token: None,
        };
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let mut slow = TcpStream::connect(addr).unwrap();
        slow.write_all(b"GET /api/item/log?kind=updater&package=slow&run_id=slow-log HTTP/1.1\r\nHost: localhost\r\n\r\n").unwrap();
        let (mut full, _) = listener.accept().unwrap();
        full.set_nonblocking(true).unwrap();
        fill(&mut full);
        full.set_nonblocking(false).unwrap();
        full.set_write_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        let mut dashboard = TcpStream::connect(addr).unwrap();
        dashboard
            .write_all(b"GET /api/queue HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .unwrap();
        dashboard
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        let server = std::thread::spawn(move || {
            let mut fallback = FallbackCache::default();
            let mut config = Config::default();
            let mut cache = ConfigCache::default();
            let mut scan = ScanCache::default();
            handle_connection(
                &mut full,
                &state,
                &mut fallback,
                &mut config,
                &mut cache,
                &mut scan,
            );
            assert!(fallback.budget.is_none());
            // A delayed ACK can briefly free space even though the peer never reads.
            fill(&mut full);
            let (mut next, _) = listener.accept().unwrap();
            handle_connection(
                &mut next,
                &state,
                &mut fallback,
                &mut config,
                &mut cache,
                &mut scan,
            );
        });
        let mut response = String::new();
        dashboard.read_to_string(&mut response).unwrap();
        assert!(response.starts_with("HTTP/1.1 200 OK"));
        server.join().unwrap();
        drop(slow);
    }

    #[test]
    fn server_serves_the_api_over_loopback() {
        // Pin the socket path
        // (spawn, accept, handle, respond) the port-free handler
        // tests cannot reach. Loopback only, ephemeral port.
        let path = crate::test_support::test_tmp_root()
            .join(format!("freshcrab-webui-smoke-{}.json", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(format!("{}.lock", path.display()));
        let mut queue = Queue::open(path.to_str().unwrap()).unwrap();
        let mut smoke = test_entry("smoke", UpdateKind::Routine);
        smoke.spawn_record = Some(crate::queue::SpawnRecord::new(
            "smoke-run",
            "removed",
            "worker",
            "/missing",
        ));
        queue
            .add(
                smoke,
                DedupChecks::none(),
                &crate::dry_run::DryRun::new(false),
            )
            .unwrap();
        let state = Arc::new(ApiState {
            queue: Arc::new(Mutex::new(queue)),
            observer: test_observer(path.to_str().unwrap()),
            config_path: path.to_str().unwrap().to_string() + ".missing-config.yaml",
            queue_path: String::new(),
            dry_run_override: None,
            testing_override: None,
            mode_boundary: SharedModeBoundary::default(),
            broker_state: Arc::default(),
            published: ArcSwap::from_pointee(PublishedState::default()),
            metrics: Arc::new(crate::metrics::Metrics::new()),
            mutation_token: None,
        });
        let (_server, port) = spawn_api_on_free_port(Arc::clone(&state), "127.0.0.1");
        let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        stream
            .write_all(b"GET /api/queue HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .unwrap();
        let mut response = String::new();
        stream.read_to_string(&mut response).unwrap();
        assert!(
            response.starts_with("HTTP/1.1 200 OK\r\n"),
            "got: {}",
            sanitize_for_log(&response)
        );
        assert!(
            response.contains("\"smoke\""),
            "got: {}",
            sanitize_for_log(&response)
        );
        {
            // A cycle owns both stores. The published item still follows fresh reports.
            let queue = state.queue.lock().unwrap();
            let observer = state.observer.lock().unwrap();
            state.publish(
                &queue,
                &observer,
                None,
                CycleStatus::default(),
                state.load_releaser_audit(queue.is_shadow()),
            );
            let dir = crate::test_support::ShortWorkdir::new("log");
            assert!(crate::worker_log::listen(dir.path(), "smoke-run"));
            let poll = || {
                let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
                stream
                    .set_read_timeout(Some(Duration::from_secs(3)))
                    .unwrap();
                stream.write_all(b"GET /api/item/log?kind=updater&package=smoke&run_id=smoke-run HTTP/1.1\r\nHost: localhost\r\n\r\n").unwrap();
                let mut response = String::new();
                stream.read_to_string(&mut response).unwrap();
                assert!(response.starts_with("HTTP/1.1 200 OK"));
                serde_json::from_str::<serde_json::Value>(
                    response.split_once("\r\n\r\n").unwrap().1,
                )
                .unwrap()
            };
            assert_eq!(poll()["next"], 0);
            crate::worker_log::send(dir.path(), Some("build"));
            crate::worker_log::stopped("smoke-run");
            let last = poll();
            assert_eq!(last["events"][0]["step"], "build");
            assert_eq!(last["terminal"], true);
            crate::worker_log::abandon("smoke-run");
        }
        drop(state);
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(format!("{}.lock", path.display()));
    }

    #[test]
    fn server_starts_on_a_non_loopback_bind() {
        // An `api_bind` of `0.0.0.0` still starts the server —
        // the off-loopback bind logs a warning, it does not
        // refuse to listen. Reached over loopback, the API
        // answers as usual.
        let path = crate::test_support::test_tmp_root().join(format!(
            "freshcrab-webui-smoke-v4-{}.json",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(format!("{}.lock", path.display()));
        let queue = Queue::open(path.to_str().unwrap()).unwrap();
        let state = Arc::new(ApiState {
            queue: Arc::new(Mutex::new(queue)),
            observer: test_observer(path.to_str().unwrap()),
            config_path: path.to_str().unwrap().to_string() + ".missing-config.yaml",
            queue_path: String::new(),
            dry_run_override: None,
            testing_override: None,
            mode_boundary: SharedModeBoundary::default(),
            broker_state: Arc::default(),
            published: ArcSwap::from_pointee(PublishedState::default()),
            metrics: Arc::new(crate::metrics::Metrics::new()),
            mutation_token: None,
        });
        let port = {
            let listener = TcpListener::bind("0.0.0.0:0").unwrap();
            listener.local_addr().unwrap().port()
        };
        let _server =
            spawn_api_server(Arc::clone(&state), "0.0.0.0", port, Config::default()).unwrap();
        let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        stream
            .write_all(b"GET /api/queue HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .unwrap();
        let mut response = String::new();
        stream.read_to_string(&mut response).unwrap();
        assert!(
            response.starts_with("HTTP/1.1 200 OK\r\n"),
            "got: {}",
            sanitize_for_log(&response)
        );

        drop(state);
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(format!("{}.lock", path.display()));
    }

    #[test]
    fn server_binds_ipv6_loopback() {
        // The IPv6 half of the loopback smoke test: an `api_bind`
        // of `::1` binds as "[::1]:port", never "::1:port", which
        // TcpListener::bind rejects outright.
        let path = crate::test_support::test_tmp_root().join(format!(
            "freshcrab-webui-smoke-v6-{}.json",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(format!("{}.lock", path.display()));
        let mut queue = Queue::open(path.to_str().unwrap()).unwrap();
        queue
            .add(
                test_entry("smoke-v6", UpdateKind::Routine),
                DedupChecks::none(),
                &crate::dry_run::DryRun::new(false),
            )
            .unwrap();
        let state = Arc::new(ApiState {
            queue: Arc::new(Mutex::new(queue)),
            observer: test_observer(path.to_str().unwrap()),
            config_path: path.to_str().unwrap().to_string() + ".missing-config.yaml",
            queue_path: String::new(),
            dry_run_override: None,
            testing_override: None,
            mode_boundary: SharedModeBoundary::default(),
            broker_state: Arc::default(),
            published: ArcSwap::from_pointee(PublishedState::default()),
            metrics: Arc::new(crate::metrics::Metrics::new()),
            mutation_token: None,
        });
        let (_server, port) = spawn_api_on_free_port(Arc::clone(&state), "::1");
        let mut stream = TcpStream::connect((std::net::Ipv6Addr::LOCALHOST, port)).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        stream
            .write_all(b"GET /api/queue HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .unwrap();
        let mut response = String::new();
        stream.read_to_string(&mut response).unwrap();
        assert!(
            response.starts_with("HTTP/1.1 200 OK\r\n"),
            "got: {}",
            sanitize_for_log(&response)
        );
        assert!(
            response.contains("smoke-v6"),
            "got: {}",
            sanitize_for_log(&response)
        );
        drop(state);
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(format!("{}.lock", path.display()));
    }

    #[test]
    fn api_parse_errors_are_json_over_the_socket() {
        // End to end: a 413 for /api/* is JSON,
        // and a 400 on a malformed /api/* request is JSON too.
        let path = crate::test_support::test_tmp_root().join(format!(
            "freshcrab-webui-smoke-api-err-{}.json",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(format!("{}.lock", path.display()));
        let queue = Queue::open(path.to_str().unwrap()).unwrap();
        let state = Arc::new(ApiState {
            queue: Arc::new(Mutex::new(queue)),
            observer: test_observer(path.to_str().unwrap()),
            config_path: path.to_str().unwrap().to_string() + ".missing-config.yaml",
            queue_path: String::new(),
            dry_run_override: None,
            testing_override: None,
            mode_boundary: SharedModeBoundary::default(),
            broker_state: Arc::default(),
            published: ArcSwap::from_pointee(PublishedState::default()),
            metrics: Arc::new(crate::metrics::Metrics::new()),
            mutation_token: None,
        });
        let (_server, port) = spawn_api_on_free_port(Arc::clone(&state), "127.0.0.1");
        let request = |raw: &[u8]| -> String {
            let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            stream.write_all(raw).unwrap();
            let mut response = String::new();
            stream.read_to_string(&mut response).unwrap();
            response
        };
        let response = request(b"GET /api/queue HTTP/1.1\r\nContent-Length: 70000\r\n\r\n");
        assert!(
            response.starts_with("HTTP/1.1 413 Payload Too Large\r\n"),
            "got: {}",
            sanitize_for_log(&response)
        );
        assert!(
            response.contains("Content-Type: application/json\r\n"),
            "got: {}",
            sanitize_for_log(&response)
        );
        assert!(
            response.contains("{\"error\":\"request too large\"}"),
            "got: {}",
            sanitize_for_log(&response)
        );
        let response =
            request(b"GET /api/queue HTTP/1.1\r\nContent-Length: 1\r\nContent-Length: 1\r\n\r\nx");
        assert!(
            response.starts_with("HTTP/1.1 400 Bad Request\r\n"),
            "got: {}",
            sanitize_for_log(&response)
        );
        assert!(
            response.contains("Content-Type: application/json\r\n"),
            "got: {}",
            sanitize_for_log(&response)
        );
        assert!(
            response.contains("{\"error\":\"bad request\"}"),
            "got: {}",
            sanitize_for_log(&response)
        );
        drop(state);
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(format!("{}.lock", path.display()));
    }

    #[test]
    fn response_renders_content_length_and_close() {
        let response = Response::ok("text/html; charset=utf-8", "<h1>x</h1>".to_string());
        let rendered = response.render();
        assert!(rendered.starts_with("HTTP/1.1 200 OK\r\n"));
        assert!(rendered.contains("Content-Length: 10\r\n"));
        assert!(rendered.contains("Connection: close\r\n"));
        assert!(rendered.ends_with("\r\n\r\n<h1>x</h1>"));
    }

    #[test]
    fn error_constructors_agree_on_the_content_type_contract() {
        // JSON errors are application/json; page errors are
        // text/html for the HTML 404s, text/plain otherwise.
        for (json, expected) in [
            (true, "application/json"),
            (false, "text/plain; charset=utf-8"),
        ] {
            assert_eq!(Response::bad_request(json).content_type, expected);
            assert_eq!(Response::ambiguous_item(json).content_type, expected);
            assert_eq!(Response::method_not_allowed(json).content_type, expected);
            assert_eq!(Response::payload_too_large(json).content_type, expected);
            assert_eq!(
                Response::service_unavailable(json, "down").content_type,
                expected
            );
        }
        assert_eq!(Response::not_found(true).content_type, "application/json");
        assert_eq!(
            Response::not_found(false).content_type,
            "text/html; charset=utf-8"
        );
        assert_eq!(
            Response::not_found_route(true).content_type,
            "application/json"
        );
        assert_eq!(
            Response::not_found_route(false).content_type,
            "text/html; charset=utf-8"
        );
        // The bodies agree too: JSON carries the error key, the
        // page carries the plain message.
        assert!(Response::bad_request(true).body.contains("\"error\""));
        assert_eq!(Response::bad_request(false).body, "bad request\n");
        assert!(Response::not_found(false).body.contains("404 no such item"));
        // Both 404 pages are themed like every other page:
        // lang, viewport, color-scheme and the token sheet.
        for page in [Response::not_found(false), Response::not_found_route(false)] {
            for needle in [
                "<html lang=\"en\">",
                "name=\"viewport\"",
                "name=\"color-scheme\" content=\"light dark\"",
                super::theme::THEME_CSS,
                "<main>",
                "back to the queue",
            ] {
                assert!(page.body.contains(needle), "404 page lacks {needle:?}");
            }
            assert!(
                page.body.contains(&super::theme::theme_color_meta()),
                "404 page lacks the shared theme-color pair"
            );
            assert_eq!(page.body.matches("theme-color").count(), 2);
        }
    }

    #[test]
    fn error_page_body_is_built_only_for_page_clients() {
        // The themed 404 page inlines the whole token sheet;
        // a JSON 404 must not render it just to discard it.
        // The page closure runs only on the page branch.
        let built = std::cell::Cell::new(0);
        let page = || {
            built.set(built.get() + 1);
            Response::not_found_page("no such item").into()
        };
        let json = Response::error(
            404,
            "Not Found",
            true,
            &Response::json_error_body("no such item"),
            page,
        );
        assert_eq!(built.get(), 0, "JSON error built the themed page");
        assert_eq!(json.content_type, "application/json");
        assert!(!json.body.contains("theme-color"));
        let html = Response::error(
            404,
            "Not Found",
            false,
            &Response::json_error_body("no such item"),
            page,
        );
        assert_eq!(built.get(), 1, "page error must build the page once");
        assert_eq!(html.content_type, "text/html; charset=utf-8");
        assert!(html.body.contains("404 no such item"));
        // Both named 404s answer JSON without the sheet.
        for json in [Response::not_found(true), Response::not_found_route(true)] {
            assert_eq!(json.content_type, "application/json");
            assert!(!json.body.contains(super::theme::THEME_CSS));
        }
    }

    #[test]
    fn sanitize_for_log_neutralizes_log_injection() {
        // A crafted value with an embedded newline must not be able
        // to forge a log line: no control character survives, and
        // the value is capped at one line.
        let crafted = "ok\nFAKE freshcrab-api: listening on 1.2.3.4\r\nmore\x00tail";
        let clean = sanitize_for_log(crafted);
        assert_eq!(sanitize_for_log("a\nb"), "a\u{FFFD}b");
        assert!(
            clean.chars().all(|ch| !ch.is_control()),
            "control characters survived: {clean:?}"
        );
        assert!(
            !clean.contains('\n') && !clean.contains('\r'),
            "forged line break intact: {clean:?}"
        );
        // Cf format characters pass through: a bidi override cannot
        // start a new log line, so neutralizing it is out of scope.
        assert_eq!(sanitize_for_log("a\u{202E}b"), "a\u{202E}b");
        let long = "x".repeat(2000);
        assert!(sanitize_for_log(&long).chars().count() <= 500);
    }

    #[test]
    fn reload_gate_is_stale_only_on_a_new_stamp() {
        let t0 = SystemTime::UNIX_EPOCH;
        let t1 = SystemTime::UNIX_EPOCH + Duration::from_secs(1);
        let mut gate = ReloadGate::default();
        assert!(gate.stale(Some(FileStamp::synthetic(t0, 10))));
        assert!(gate.stale(None));
        gate.note_success(Some(FileStamp::synthetic(t0, 10)));
        assert!(!gate.stale(Some(FileStamp::synthetic(t0, 10))));
        assert!(gate.stale(Some(FileStamp::synthetic(t1, 10))));
        // Same mtime, different size: a rewrite inside one
        // timestamp tick is still a change.
        assert!(gate.stale(Some(FileStamp::synthetic(t0, 11))));
        assert!(gate.stale(None));
    }

    #[test]
    fn reload_gate_unchanged_matches_a_missing_stamp() {
        let mut gate = ReloadGate::default();
        assert!(gate.unchanged(None));
        gate.note_success(Some(FileStamp::synthetic(SystemTime::UNIX_EPOCH, 10)));
        assert!(!gate.unchanged(None));
        assert!(gate.unchanged(Some(FileStamp::synthetic(SystemTime::UNIX_EPOCH, 10))));
        assert!(!gate.unchanged(Some(FileStamp::synthetic(SystemTime::UNIX_EPOCH, 11))));
    }

    #[test]
    fn reload_gate_logs_a_failure_once_per_distinct_error() {
        let mut gate = ReloadGate::default();
        assert!(gate.note_failure("boom"));
        assert!(!gate.note_failure("boom"));
        assert!(gate.note_failure("other"));
        gate.note_success(Some(FileStamp::synthetic(SystemTime::UNIX_EPOCH, 10)));
        assert!(gate.note_failure("boom"));
    }

    #[test]
    fn config_cache_reloads_only_when_the_file_changed() {
        let dir = crate::test_support::test_tempdir().unwrap();
        let path = dir.path().join("config.yaml");
        // Consecutive writes can share a filesystem timestamp.
        let write_config = |port, seconds| {
            use std::io::Write;
            let mut file = std::fs::File::create(&path).unwrap();
            writeln!(file, "api_port: {port}").unwrap();
            file.set_modified(SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(seconds))
                .unwrap();
        };
        write_config(9001, 10);
        let mut cache = ConfigCache::default();
        let mut config = Config::default();
        cache.reload_if_stale(path.to_str().unwrap(), &mut config);
        assert_eq!(config.api_port, 9001);
        assert_eq!(cache.gate.stamp, FileStamp::of(&path));
        // A changed file reloads; a missing file keeps the last
        // good config (never the defaults: a broken edit must not
        // silently drop the kill switch or the caps) and records
        // the error.
        write_config(9002, 20);
        cache.reload_if_stale(path.to_str().unwrap(), &mut config);
        assert_eq!(config.api_port, 9002);
        std::fs::remove_file(&path).unwrap();
        cache.reload_if_stale(path.to_str().unwrap(), &mut config);
        assert_eq!(config.api_port, 9002);
        assert!(cache.gate.last_error.is_some());
        assert!(cache.config_error().is_some());
        // A restored file reloads again and clears the error.
        write_config(9003, 30);
        cache.reload_if_stale(path.to_str().unwrap(), &mut config);
        assert_eq!(config.api_port, 9003);
        assert!(cache.config_error().is_none());
    }

    #[test]
    fn config_cache_reload_never_flips_safe_mode_to_live() {
        let dir = crate::test_support::test_tempdir().unwrap();
        let path = dir.path().join("config.yaml");
        std::fs::write(
            &path,
            "dry_run: false\nreport_only: false\nkill_switch: false\ntesting: false\n\
             review_comment_stage: true\nreview_request_changes_stage: true\n\
             review_accept_stage: true\nreview_follow_up_stage: true\n",
        )
        .unwrap();
        let mut config = Config {
            dry_run: true,
            report_only: true,
            kill_switch: true,
            testing: true,
            ..Config::default()
        };
        let mut cache = ConfigCache::with_boundary(SharedModeBoundary::new(&config, None, None));
        cache.reload_if_stale(path.to_str().unwrap(), &mut config);
        assert!(config.dry_run, "reload flipped dry_run off");
        assert!(config.report_only, "reload flipped report_only off");
        assert!(config.kill_switch, "reload lifted the kill switch");
        assert!(config.testing, "reload flipped testing off");
        assert!(!config.review_comment_stage);
        assert!(!config.review_request_changes_stage);
        assert!(!config.review_accept_stage);
        assert!(!config.review_follow_up_stage);
    }

    #[test]
    fn api_reload_tightens_the_broker_gate_never_loosens_it() {
        // A held dry flip forces the kill switch locally in
        // the daemon cycle while the boundary still says
        // dry-run: an unchanged-config API request must not
        // erase the stricter cycle decision, and a boundary
        // ratchet to kill still tightens through the API.
        let dir = crate::test_support::test_tempdir().unwrap();
        let path = dir.path().join("config.yaml");
        std::fs::write(&path, "dry_run: true\n").unwrap();
        let startup = Config {
            dry_run: true,
            report_only: false,
            kill_switch: false,
            testing: false,
            ..Config::default()
        };
        let boundary = SharedModeBoundary::new(&startup, None, None);
        let state = Arc::new(crate::worker_broker::BrokerState::new(
            crate::live_gate::LiveGate::KillSwitch,
        ));
        let mut cache = ConfigCache::with_boundary_and_state(boundary.clone(), Arc::clone(&state));
        let mut config = startup.clone();
        cache.reload_if_stale(path.to_str().unwrap(), &mut config);
        assert_eq!(state.gate(), crate::live_gate::LiveGate::KillSwitch);
        // Unchanged file, second request: still kill.
        cache.reload_if_stale(path.to_str().unwrap(), &mut config);
        assert_eq!(state.gate(), crate::live_gate::LiveGate::KillSwitch);
        // The boundary ratchets to kill; a live broker gate
        // tightens through the next API reload.
        let mut daemon_reloaded = Config {
            kill_switch: true,
            ..startup.clone()
        };
        boundary.clamp_reload(&mut daemon_reloaded);
        state.set_gate(crate::live_gate::LiveGate::Live);
        cache.reload_if_stale(path.to_str().unwrap(), &mut config);
        assert_eq!(state.gate(), crate::live_gate::LiveGate::KillSwitch);
    }

    #[test]
    fn api_reload_between_daemon_read_and_reset_still_binds_brokers() {
        // The daemon reads the boundary, then an API reload
        // clamps and publishes DryRun, then the daemon cycle
        // reset stores its stale Live read: a broker
        // authorizing after the reset must still see DryRun,
        // with no window where the reset overwrote the clamp.
        let dir = crate::test_support::test_tempdir().unwrap();
        let path = dir.path().join("config.yaml");
        std::fs::write(&path, "dry_run: true\n").unwrap();
        let live = Config {
            dry_run: false,
            report_only: false,
            kill_switch: false,
            testing: false,
            ..Config::default()
        };
        let boundary = SharedModeBoundary::new(&live, None, None);
        let state = Arc::new(crate::worker_broker::BrokerState::new(
            crate::live_gate::LiveGate::Live,
        ));
        let mut cache = ConfigCache::with_boundary_and_state(boundary.clone(), Arc::clone(&state));
        // The daemon's boundary read, before the reload.
        assert_eq!(boundary.gate(), crate::live_gate::LiveGate::Live);
        let mut config = live.clone();
        cache.reload_if_stale(path.to_str().unwrap(), &mut config);
        assert_eq!(state.gate(), crate::live_gate::LiveGate::DryRun);
        // The cycle reset stores the cycle gate resolved
        // from the stale snapshot, as the daemon loop does;
        // the clamp stands at every instant after it.
        state.set_gate(crate::live_gate::LiveGate::resolve(
            &live,
            &crate::dry_run::DryRun::new(false),
            false,
        ));
        assert_eq!(state.gate(), crate::live_gate::LiveGate::DryRun);
        state.tighten_gate(boundary.gate());
        assert_eq!(state.gate(), crate::live_gate::LiveGate::DryRun);
    }

    #[test]
    fn scope_apply_reset_preserves_the_shared_broker_state() {
        // After a scope apply the cache resets, but later
        // API reloads still publish to the daemon-shared
        // broker state: a safe flip observed after the apply
        // binds the brokers the daemon holds.
        let dir = crate::test_support::test_tempdir().unwrap();
        let path = dir.path().join("config.yaml");
        std::fs::write(
            &path,
            "dry_run: false\nreport_only: false\nkill_switch: false\ntesting: false\n",
        )
        .unwrap();
        let live = Config {
            dry_run: false,
            report_only: false,
            kill_switch: false,
            testing: false,
            ..Config::default()
        };
        let boundary = SharedModeBoundary::new(&live, None, None);
        let state = Arc::new(crate::worker_broker::BrokerState::default());
        let mut cache = ConfigCache::with_boundary_and_state(boundary.clone(), Arc::clone(&state));
        let mut config = live.clone();
        cache.reload_if_stale(path.to_str().unwrap(), &mut config);
        assert_eq!(state.gate(), crate::live_gate::LiveGate::Live);
        cache.reset_for_scope_apply();
        // The replaced file now says kill: the reload after
        // the reset tightens the same shared state.
        std::fs::write(&path, "kill_switch: true\n").unwrap();
        std::fs::File::open(&path)
            .unwrap()
            .set_modified(SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(60))
            .unwrap();
        cache.reload_if_stale(path.to_str().unwrap(), &mut config);
        assert!(config.kill_switch);
        assert_eq!(state.gate(), crate::live_gate::LiveGate::KillSwitch);
    }

    #[test]
    fn daemon_safe_window_binds_the_api_through_the_shared_boundary() {
        // The daemon and the API share one ratchet: a safe
        // window only the daemon observed (its cycle reload)
        // still binds the API, even when the file has flipped
        // back to live before the next request.
        let dir = crate::test_support::test_tempdir().unwrap();
        let path = dir.path().join("config.yaml");
        let live_text = "dry_run: false\nreport_only: false\nkill_switch: false\n\
                         testing: false\nreview_comment_stage: true\n";
        let write_live = |seconds| {
            std::fs::write(&path, live_text).unwrap();
            std::fs::OpenOptions::new()
                .write(true)
                .open(&path)
                .unwrap()
                .set_modified(SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(seconds))
                .unwrap();
        };
        write_live(10);
        let live = Config {
            dry_run: false,
            report_only: false,
            kill_switch: false,
            testing: false,
            review_comment_stage: true,
            ..Config::default()
        };
        let boundary = SharedModeBoundary::new(&live, None, None);
        let mut cache = ConfigCache::with_boundary(boundary.clone());
        let mut config = live.clone();
        cache.reload_if_stale(path.to_str().unwrap(), &mut config);
        assert!(!config.dry_run, "live startup must serve live");
        // The daemon cycle observes the safe window; no API
        // request lands while the file says safe.
        let mut daemon_reloaded = Config {
            dry_run: true,
            report_only: true,
            kill_switch: true,
            testing: true,
            review_comment_stage: false,
            ..live.clone()
        };
        boundary.clamp_reload(&mut daemon_reloaded);
        // The file flips back to live before the next request:
        // the API reload is refused by the shared ratchet.
        write_live(20);
        cache.reload_if_stale(path.to_str().unwrap(), &mut config);
        assert!(config.dry_run, "API served live after a daemon safe window");
        assert!(config.report_only);
        assert!(config.kill_switch);
        assert!(config.testing);
        assert!(!config.review_comment_stage);
        // Even a cached live config with no file change since
        // the last load is held to the boundary on the next
        // request, never served live.
        config = live.clone();
        cache.reload_if_stale(path.to_str().unwrap(), &mut config);
        assert!(
            config.dry_run,
            "cached live config served after the ratchet"
        );
        assert!(config.report_only && config.kill_switch && config.testing);
        // The reverse: a safe window only the API observed
        // binds the daemon's next cycle reload.
        let boundary = SharedModeBoundary::new(&live, None, None);
        let mut cache = ConfigCache::with_boundary(boundary.clone());
        std::fs::write(&path, "dry_run: true\nreport_only: true\n").unwrap();
        std::fs::OpenOptions::new()
            .write(true)
            .open(&path)
            .unwrap()
            .set_modified(SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(30))
            .unwrap();
        let mut config = live.clone();
        cache.reload_if_stale(path.to_str().unwrap(), &mut config);
        assert!(config.dry_run && config.report_only);
        let mut daemon_reloaded = live;
        boundary.clamp_reload(&mut daemon_reloaded);
        assert!(
            daemon_reloaded.dry_run && daemon_reloaded.report_only,
            "daemon went live after an API safe window"
        );
    }

    #[test]
    fn api_state_serves_the_effective_testing_override_both_ways() {
        let snapshot = canned_snapshot();
        let dashboard = dashboard_for(&snapshot, &canned_budget());
        let dir = crate::test_support::test_tempdir().unwrap();
        let queue =
            Mutex::new(Queue::open(dir.path().join("queue.json").to_str().unwrap()).unwrap());
        let published = ArcSwap::from_pointee(PublishedState::default());
        for (config_testing, testing_override, expected_testing, expected_mode) in [
            (false, Some(true), true, "testing"),
            (true, Some(false), false, "live"),
        ] {
            let config = Config {
                dry_run: false,
                report_only: false,
                testing: config_testing,
                ..canned_config()
            };
            let panel = BudgetPanel::from_snapshots(&dashboard, &config, None);
            let response = route_api(
                &get("/api/state"),
                &dashboard,
                &panel,
                &config,
                None,
                &mut ScanCache::default(),
                "config.yaml",
                &queue,
                dir.path().join("queue.json").to_str().unwrap(),
                &published,
                None,
                testing_override,
                None,
                None,
                &crate::worker_broker::BrokerState::default(),
                &SharedModeBoundary::default(),
            );
            assert_eq!(response.status, 200);
            let state: crate::api_dto::StateDto = serde_json::from_str(&response.body).unwrap();
            assert_eq!(state.config_view.testing, expected_testing);
            assert_eq!(state.config_view.mode.label(), expected_mode);
        }
    }

    #[test]
    fn api_state_labels_namespace_and_operating_mode_separately() {
        // Dry-on reload over a live store: the snapshot is
        // still the live fork (`dry_run: false`) while the
        // operating gate already serves `dry-run`. The mirror
        // (shadow snapshot, config flipped live) never serves
        // a mode more live than dry-run either.
        let dir = crate::test_support::test_tempdir().unwrap();
        let queue =
            Mutex::new(Queue::open(dir.path().join("queue.json").to_str().unwrap()).unwrap());
        let published = ArcSwap::from_pointee(PublishedState::default());
        for (shadow, config_dry_run, expected_namespace, expected_mode) in [
            (false, true, false, "dry-run"),
            (true, false, true, "dry-run"),
            (false, false, false, "live"),
        ] {
            let mut snapshot = canned_snapshot();
            snapshot.shadow = shadow;
            let dashboard = dashboard_for(&snapshot, &canned_budget());
            let config = Config {
                dry_run: config_dry_run,
                report_only: false,
                testing: false,
                ..canned_config()
            };
            let panel = BudgetPanel::from_snapshots(&dashboard, &config, None);
            let response = route_api(
                &get("/api/state"),
                &dashboard,
                &panel,
                &config,
                None,
                &mut ScanCache::default(),
                "config.yaml",
                &queue,
                dir.path().join("queue.json").to_str().unwrap(),
                &published,
                None,
                None,
                None,
                None,
                &crate::worker_broker::BrokerState::default(),
                &SharedModeBoundary::default(),
            );
            assert_eq!(response.status, 200);
            let state: crate::api_dto::StateDto = serde_json::from_str(&response.body).unwrap();
            assert_eq!(state.config_view.dry_run, expected_namespace);
            assert_eq!(state.config_view.mode.label(), expected_mode);
        }
    }

    #[test]
    fn scan_cache_reuses_the_scan_when_the_config_file_is_missing() {
        let mut cache = ScanCache::default();
        let first = cache.current_with(None).unwrap();
        let second = cache.current_with(None).unwrap();
        assert!(Arc::ptr_eq(&first, &second));
        // A config file appearing later still rescans.
        let third = cache
            .current_with(Some(FileStamp::synthetic(SystemTime::UNIX_EPOCH, 10)))
            .unwrap();
        assert!(!Arc::ptr_eq(&first, &third));
    }

    #[test]
    fn scan_cache_reuses_the_scan_while_the_config_is_unchanged() {
        let mut cache = ScanCache::default();
        let stamp = FileStamp::synthetic(SystemTime::UNIX_EPOCH, 10);
        let first = cache.current_with(Some(stamp));
        assert!(first.is_some(), "the empty geectl config still scans");
        let first = first.unwrap();
        let second = cache.current_with(Some(stamp)).unwrap();
        assert!(Arc::ptr_eq(&first, &second));
        let third = cache
            .current_with(Some(FileStamp::synthetic(
                SystemTime::UNIX_EPOCH + Duration::from_secs(1),
                10,
            )))
            .unwrap();
        assert!(!Arc::ptr_eq(&first, &third));
        // Same mtime, different size: a rewrite inside one
        // timestamp tick rescans too.
        let fourth = cache
            .current_with(Some(FileStamp::synthetic(
                SystemTime::UNIX_EPOCH + Duration::from_secs(1),
                11,
            )))
            .unwrap();
        assert!(!Arc::ptr_eq(&third, &fourth));
    }

    #[test]
    fn config_cache_reloads_on_a_same_mtime_rewrite() {
        // A rewrite inside one timestamp tick keeps the mtime:
        // size (and on Unix inode/ctime) still names the change,
        // so the new config serves instead of the cached one.
        let dir = crate::test_support::test_tempdir().unwrap();
        let path = dir.path().join("config.yaml");
        let write_at = |path: &std::path::Path, text: &str| {
            std::fs::write(path, text).unwrap();
            std::fs::OpenOptions::new()
                .write(true)
                .open(path)
                .unwrap()
                .set_modified(SystemTime::UNIX_EPOCH + Duration::from_secs(10))
                .unwrap();
        };
        write_at(&path, "api_port: 9001\n");
        let mut cache = ConfigCache::default();
        let mut config = Config::default();
        cache.reload_if_stale(path.to_str().unwrap(), &mut config);
        assert_eq!(config.api_port, 9001);
        // Same mtime, longer file.
        write_at(&path, "api_port: 10001\n");
        cache.reload_if_stale(path.to_str().unwrap(), &mut config);
        assert_eq!(config.api_port, 10001);
        // Same mtime and size, replaced file (new inode).
        // Unix only: off Unix the stamp is mtime and length,
        // which this replacement retains, so the cache cannot
        // distinguish the two ports there.
        #[cfg(unix)]
        {
            let replacement = dir.path().join("config.yaml.new");
            write_at(&replacement, "api_port: 10002\n");
            std::fs::rename(&replacement, &path).unwrap();
            cache.reload_if_stale(path.to_str().unwrap(), &mut config);
            assert_eq!(config.api_port, 10002);
        }
    }

    #[test]
    fn scan_cache_marks_a_failed_rescan_stale() {
        // A failed rescan keeps serving the last good scan,
        // marked stale instead of presented as current; the
        // error text itself never leaves the daemon log.
        // Before any good scan the mark stays off
        // (unavailable covers that case), and a successful
        // rescan clears it.
        let mut cache = ScanCache::default();
        assert!(!cache.is_stale());
        let stamp = FileStamp::synthetic(SystemTime::UNIX_EPOCH, 10);
        assert!(cache.current_with(Some(stamp)).is_some());
        assert!(!cache.is_stale());
        cache.gate.note_failure("config exploded\nforged line");
        assert!(cache.is_stale());
        let next = FileStamp::synthetic(SystemTime::UNIX_EPOCH + Duration::from_secs(1), 10);
        assert!(cache.current_with(Some(next)).is_some());
        assert!(!cache.is_stale());
    }

    #[test]
    fn scan_cache_stale_mark_clears_on_appear_fail_remove() {
        // Appear-fail-remove: a missing geectl config scans good
        // (stamp None), a config file appears and the rescan
        // fails, then the file is removed again and the stamp
        // reverts to the cached None. The unchanged early return
        // serves the same scan — current again for the missing
        // config — so the stale mark must clear there; no
        // rescan runs to clear it. The failed rescan is noted
        // directly: `enumerate_instances` reads the real geectl
        // config, so a test cannot stage its failure.
        let mut cache = ScanCache::default();
        let first = cache.current_with(None).unwrap();
        cache.gate.note_failure("config exploded");
        assert!(cache.is_stale());
        let again = cache.current_with(None).unwrap();
        assert!(Arc::ptr_eq(&first, &again));
        assert!(!cache.is_stale());
        assert!(cache.gate.last_error.is_none());
    }

    #[test]
    fn config_cache_error_clears_on_revert_to_the_cached_stamp() {
        // The ConfigCache sibling of appear-fail-remove: an
        // intervening broken edit failed to load, then the file
        // is back at the cached stamp, so the unchanged early
        // return serves the last good config as current and the
        // recorded error must clear there. The failure is noted
        // directly: an exact stamp revert cannot be staged
        // through the filesystem, where ctime moves on restore.
        let dir = crate::test_support::test_tempdir().unwrap();
        let path = dir.path().join("config.yaml");
        std::fs::write(&path, "api_port: 9001\n").unwrap();
        let mut cache = ConfigCache::default();
        let mut config = Config::default();
        cache.reload_if_stale(path.to_str().unwrap(), &mut config);
        assert_eq!(config.api_port, 9001);
        cache.gate.note_failure("config exploded");
        cache.config_error = Some("config exploded".to_string());
        cache.reload_if_stale(path.to_str().unwrap(), &mut config);
        assert_eq!(config.api_port, 9001);
        assert!(cache.config_error().is_none());
        assert!(cache.gate.last_error.is_none());
    }

    /// One posted action at an epoch timestamp, for the activity
    /// fixture.
    fn activity_action(action: &str, at: u64) -> ReviewAction {
        ReviewAction {
            action: action.to_string(),
            id: "1".to_string(),
            at: at.to_string(),
            fingerprint: String::new(),
        }
    }

    /// A canned snapshot for the activity view: records with
    /// dated events around a fixed `now`, so the aggregation is
    /// deterministic. Day 2: one self-filed FORWARDED forward and
    /// one accept. Day 1: one comment plus one request-changes
    /// (rule "no-spec-change") and one filed SR. Day 0: one human
    /// decline, one MINE-DECLINED forward, one escalation, one
    /// expired cooldown. One old record sits outside the range.
    fn canned_activity_snapshot(now: u64) -> QueueSnapshot {
        let day0 = day_start(now);
        let day1 = day0 - DAY_SECS;
        let day2 = day0 - 2 * DAY_SECS;
        let mut a = test_record("obs:101", "default");
        a.tier = "auto".to_string();
        a.backend = "gitea".to_string();
        a.matched_rule = Some("no-spec-change".to_string());
        a.action_history = vec![
            activity_action("comment", day1 + 3600),
            activity_action("request-changes", day1 + 7200),
        ];
        a.updated_at = (day1 + 7200).to_string();
        let mut b = test_record("obs:102", "default");
        b.tier = "human".to_string();
        b.backend = "obs".to_string();
        b.self_filed = true;
        b.human_decision = Some("declined".to_string());
        b.human_decision_at = Some((day0 + 3600).to_string());
        b.forward_verdict = Some("MINE-DECLINED".to_string());
        b.forward_decided_at = Some((day0 + 7200).to_string());
        b.escalation_reason = Some("needs a human".to_string());
        b.escalated_at = Some((day0 + 100).to_string());
        b.cooldown_until = Some((day0 + 50).to_string());
        b.updated_at = (day0 + 7200).to_string();
        let mut c = test_record("obs:103", "default");
        c.tier = "mid".to_string();
        c.backend = "gitea".to_string();
        c.self_filed = true;
        c.forward_verdict = Some("FORWARDED".to_string());
        c.forward_decided_at = Some((day2 + 3600).to_string());
        c.action_history = vec![activity_action("accept", day2 + 7200)];
        c.updated_at = (day2 + 7200).to_string();
        let mut old = test_record("obs:104", "default");
        old.action_history = vec![activity_action("request-changes", day2 - 4 * DAY_SECS)];
        old.updated_at = (day2 - 4 * DAY_SECS).to_string();

        let mut e1 = test_entry("filed-pkg", UpdateKind::Routine);
        e1.sr_id = Some("123".to_string());
        e1.filed_at = Some((day1 + 3600).to_string());
        e1.updated_at = (day1 + 3600).to_string();
        let mut e2 = test_entry("unfiled-pkg", UpdateKind::Routine);
        e2.updated_at = (day1 + 100).to_string();

        QueueSnapshot {
            batches: Vec::new(),
            shadow: false,
            entries: vec![e1, e2],
            reviews: vec![a, b, c, old],
            check_instance: None,
            update_checks: vec![],
            outcomes: Default::default(),
            last_cycle_dispatch: None,
            srs_filed_today: 0,
            reserved_sr_slots: 0,
            hygiene_watched: HashSet::new(),
            snapshot_at: now,
        }
    }

    #[test]
    fn day_filter_excludes_a_corrupt_timestamp() {
        let now = 1_769_472_000;
        let mut entry = test_entry("alpha", UpdateKind::Routine);
        entry.updated_at = "not-a-time".to_string();
        let mut record = test_record("obs:101", "default");
        record.updated_at = "not-a-time".to_string();
        for day in [day_start(now), day_start(now) - DAY_SECS, 0] {
            let query = ListQuery {
                day: Some(day),
                ..Default::default()
            };
            assert!(!list_day_matches_entry(&entry, &query));
            assert!(!list_day_matches_record(&record, &query));
        }
    }

    #[test]
    fn activity_ignores_a_corrupt_action_timestamp() {
        let now = 1_769_472_000;
        let mut record = test_record("obs:101", "default");
        record.action_history = vec![activity_action("comment", 0)];
        record.action_history[0].at = "not-a-time".to_string();
        assert!(!record_has_activity(&record, "reviewed"));
        assert!(!record_has_activity_on_day(
            &record,
            "reviewed",
            day_start(now)
        ));
        let snapshot = QueueSnapshot {
            batches: Vec::new(),
            shadow: false,
            entries: vec![],
            reviews: vec![record],
            check_instance: None,
            update_checks: vec![],
            outcomes: Default::default(),
            last_cycle_dispatch: None,
            srs_filed_today: 0,
            reserved_sr_slots: 0,
            hygiene_watched: HashSet::new(),
            snapshot_at: now,
        };
        let stats = activity_stats(&snapshot, 0, now + DAY_SECS, now, Default::default());
        assert_eq!(stats.reviewed, 0);
        assert_eq!(stats.reviewed_records, 0);
    }

    #[test]
    fn activity_human_decisions_key_scrubs_like_served_review() {
        let now = 1_800_000_000;
        let mut snapshot = canned_activity_snapshot(now);
        // Ordinary vocabulary crosses verbatim (pinned in the
        // mock-shape test); an excerpt-shaped decision collapses
        // to the served spelling, never a raw map key.
        snapshot.reviews[1].human_decision =
            Some("OCR NO-GO on tree abc: SECRET finding excerpt".to_string());
        // Sibling activity keys scrub identically.
        snapshot.reviews[0].tier = "OCR NO-GO tier SECRET excerpt".to_string();
        snapshot.reviews[0].backend = "OCR NO-GO backend SECRET excerpt".to_string();
        snapshot.reviews[0].matched_rule = Some("OCR NO-GO rule SECRET excerpt".to_string());
        snapshot.reviews[0].action_history[0].action =
            "OCR NO-GO action SECRET excerpt".to_string();
        snapshot.reviews[1].forward_verdict = Some("OCR NO-GO verdict SECRET excerpt".to_string());
        let stats = activity_stats(
            &snapshot,
            day_start(now) - 2 * DAY_SECS,
            day_start(now) + DAY_SECS,
            now,
            Default::default(),
        );
        assert_eq!(
            stats.human_decisions,
            BTreeMap::from([("OCR NO-GO (see OCR findings)".to_string(), 1)])
        );
        let scrubbed = "OCR NO-GO (see OCR findings)".to_string();
        assert!(stats.reviewed_by_tier.contains_key(&scrubbed));
        assert!(stats.reviewed_by_backend.contains_key(&scrubbed));
        assert!(stats.actions_by_kind.contains_key(&scrubbed));
        assert!(stats.forward_verdicts.contains_key(&scrubbed));
        assert!(
            stats
                .rejected_by_us_by_reason
                .keys()
                .all(|k| !k.contains("excerpt")),
            "rejected reasons: {:?}",
            stats.rejected_by_us_by_reason
        );
        for map in [
            &stats.human_decisions,
            &stats.reviewed_by_tier,
            &stats.reviewed_by_backend,
            &stats.actions_by_kind,
            &stats.forward_verdicts,
            &stats.rejected_by_us_by_reason,
        ] {
            assert!(
                map.keys()
                    .all(|k| !k.contains("excerpt") && !k.contains("SECRET")),
                "raw excerpt key in {map:?}"
            );
        }
    }

    #[test]
    fn pct_rounds_to_one_decimal_and_zero_of_zero_is_zero() {
        assert_eq!(pct(1, 3), 33.3);
        assert_eq!(pct(2, 3), 66.7);
        assert_eq!(pct(0, 0), 0.0);
        assert_eq!(pct(1, 2), 50.0);
        assert_eq!(pct_or_none(1, 2), Some(50.0));
        assert_eq!(pct_or_none(1, 0), None);
    }

    #[test]
    fn resolve_activity_range_pins_defaults_presets_and_caps() {
        let now = 1_800_000_000;
        let today = day_start(now);
        // Default: 30 days.
        let (from, to) = resolve_activity_range(&ActivityQuery::default(), now);
        assert_eq!((from, to), (today - 29 * DAY_SECS, today + DAY_SECS));
        // Presets.
        let q = ActivityQuery {
            range: Some(7),
            ..Default::default()
        };
        assert_eq!(
            resolve_activity_range(&q, now),
            (today - 6 * DAY_SECS, today + DAY_SECS)
        );
        let q = ActivityQuery {
            range: Some(90),
            ..Default::default()
        };
        assert_eq!(
            resolve_activity_range(&q, now),
            (today - 89 * DAY_SECS, today + DAY_SECS)
        );
        // Custom range.
        let q = ActivityQuery {
            from: parse_day("2026-11-01"),
            to: parse_day("2026-11-15"),
            ..Default::default()
        };
        let (from, to) = resolve_activity_range(&q, now);
        assert_eq!(day_key(from), "2026-11-01");
        assert_eq!(day_key(to - DAY_SECS), "2026-11-15");
        // From older than 90 days clamps to the cap.
        let q = ActivityQuery {
            from: parse_day("2020-01-01"),
            to: parse_day("2027-01-15"),
            ..Default::default()
        };
        let (from, to) = resolve_activity_range(&q, now);
        assert_eq!(from, today - 90 * DAY_SECS);
        assert_eq!(to, today + DAY_SECS);
        // From after to falls back to the default.
        let q = ActivityQuery {
            from: parse_day("2027-01-15"),
            to: parse_day("2027-01-10"),
            ..Default::default()
        };
        assert_eq!(
            resolve_activity_range(&q, now),
            (today - 29 * DAY_SECS, today + DAY_SECS)
        );
        // A lone from runs to today; a lone to runs from the cap.
        let q = ActivityQuery {
            from: parse_day("2026-11-01"),
            ..Default::default()
        };
        assert_eq!(
            resolve_activity_range(&q, now),
            (parse_day("2026-11-01").unwrap(), today + DAY_SECS)
        );
        let q = ActivityQuery {
            to: parse_day("2026-11-15"),
            ..Default::default()
        };
        assert_eq!(
            resolve_activity_range(&q, now),
            (
                today - 90 * DAY_SECS,
                parse_day("2026-11-15").unwrap() + DAY_SECS
            )
        );
        // An unknown preset falls back to the default.
        let q = ActivityQuery::from_query(&[("range".to_string(), "45".to_string())]);
        assert_eq!(
            resolve_activity_range(&q, now),
            (today - 29 * DAY_SECS, today + DAY_SECS)
        );
    }

    #[test]
    fn activity_counts_batch_escalations_in_range() {
        let now = 1_800_000_000;
        let mut snapshot = canned_activity_snapshot(now);
        let before = activity_stats(
            &snapshot,
            day_start(now) - 2 * DAY_SECS,
            day_start(now) + DAY_SECS,
            now,
            Default::default(),
        );
        let mut batch: crate::batch::BatchRecord = serde_json::from_value(serde_json::json!({
            "id": "batch-activity",
            "devel_project": "KDE:Gear",
            "factory_version": "1.0",
            "upstream_version": "2.0",
            "members": ["foo", "bar"],
            "status": "escalated",
            "created_at": "100",
            "updated_at": "100"
        }))
        .unwrap();
        batch.escalation_reason = Some("batch blocked by bar".to_string());
        batch.escalated_at = Some((day_start(now) + 200).to_string());
        snapshot.batches = vec![batch];
        let stats = activity_stats(
            &snapshot,
            day_start(now) - 2 * DAY_SECS,
            day_start(now) + DAY_SECS,
            now,
            Default::default(),
        );
        assert_eq!(stats.escalations, before.escalations + 1);
        assert_eq!(
            stats.escalations_by_reason.get("batch blocked by bar"),
            Some(&1)
        );
        // Outside the range the same batch counts nothing.
        let stats = activity_stats(
            &snapshot,
            day_start(now) + DAY_SECS,
            day_start(now) + 2 * DAY_SECS,
            now,
            Default::default(),
        );
        assert_eq!(stats.escalations, 0);
    }

    #[test]
    fn activity_stats_pins_the_mock_shape() {
        let now = 1_800_000_000;
        let snapshot = canned_activity_snapshot(now);
        let day0 = day_start(now);
        let stats = activity_stats(
            &snapshot,
            day0 - 2 * DAY_SECS,
            day0 + DAY_SECS,
            now,
            Default::default(),
        );
        // Headline: 4 decided-outcome events, 2 rejected by us,
        // 2 forwards decided, 1 rejected to us.
        assert_eq!(stats.reviewed, 4);
        assert_eq!(stats.rejected_by_us, 2);
        assert_eq!(stats.rejected_by_us_pct, 50.0);
        assert_eq!(stats.forwards_decided, 2);
        assert_eq!(stats.rejected_to_us, 1);
        assert_eq!(stats.rejected_to_us_pct, 50.0);
        assert_eq!(stats.reviewed_records, 3);
        assert_eq!(
            stats.reviewed_by_tier,
            BTreeMap::from([
                ("auto".to_string(), 2),
                ("human".to_string(), 1),
                ("mid".to_string(), 1),
            ])
        );
        assert_eq!(
            stats.reviewed_by_backend,
            BTreeMap::from([("gitea".to_string(), 3), ("obs".to_string(), 1),])
        );
        assert_eq!(stats.reviewed_self_filed, 2);
        assert_eq!(
            stats.actions_by_kind,
            BTreeMap::from([
                ("accept".to_string(), 1),
                ("comment".to_string(), 1),
                ("request-changes".to_string(), 1),
            ])
        );
        assert_eq!(
            stats.human_decisions,
            BTreeMap::from([("declined".to_string(), 1)])
        );
        assert_eq!(stats.escalations, 1);
        assert_eq!(
            stats.escalations_by_reason,
            BTreeMap::from([("needs a human".to_string(), 1)])
        );
        assert_eq!(stats.srs_filed, 1);
        assert_eq!(stats.cooldowns_expired, 1);
        assert_eq!(
            stats.rejected_by_us_by_reason,
            BTreeMap::from([
                ("human declined".to_string(), 1),
                ("rule \"no-spec-change\"".to_string(), 1),
            ])
        );
        assert_eq!(
            stats.forward_verdicts,
            BTreeMap::from([
                ("FORWARDED".to_string(), 1),
                ("MINE-DECLINED".to_string(), 1),
            ])
        );
        // Per day, zero-filled, oldest first.
        assert_eq!(stats.per_day.len(), 3);
        let day2 = &stats.per_day[0];
        assert_eq!(day2.reviewed, 1);
        assert_eq!(day2.req_changes, 0);
        assert_eq!(day2.human, 0);
        assert_eq!(day2.forwards, 1);
        assert_eq!(day2.declined_to_us, 0);
        assert_eq!(day2.accepted_pct, Some(100.0));
        assert_eq!(day2.rejected_by_us_pct, Some(0.0));
        assert_eq!(day2.rejected_to_us_pct, Some(0.0));
        let day1 = &stats.per_day[1];
        assert_eq!(day1.reviewed, 2);
        assert_eq!(day1.req_changes, 1);
        assert_eq!(day1.human, 0);
        assert_eq!(day1.forwards, 0);
        assert_eq!(day1.declined_to_us, 0);
        assert_eq!(day1.accepted_pct, Some(50.0));
        assert_eq!(day1.rejected_by_us_pct, Some(50.0));
        assert_eq!(day1.rejected_to_us_pct, None);
        let day0 = &stats.per_day[2];
        assert_eq!(day0.reviewed, 1);
        assert_eq!(day0.req_changes, 0);
        assert_eq!(day0.human, 1);
        assert_eq!(day0.human_declined, 1);
        assert_eq!(day0.forwards, 1);
        assert_eq!(day0.declined_to_us, 1);
        assert_eq!(day0.accepted_pct, Some(0.0));
        assert_eq!(day0.rejected_by_us_pct, Some(100.0));
        assert_eq!(day0.rejected_to_us_pct, Some(100.0));
    }

    #[test]
    fn activity_stats_cooldown_expired_requires_self_filed_and_not_hotfix() {
        let now = 1_800_000_000;
        let day0 = day_start(now);
        // Never self-filed, lapsed cooldown: no cooldown to expire.
        let mut never_filed = test_record("obs:201", "default");
        never_filed.cooldown_until = Some((day0 + 50).to_string());
        // Self-filed hotfix, lapsed cooldown: the cooldown never
        // held it back.
        let mut hotfix = test_record("obs:202", "default");
        hotfix.self_filed = true;
        hotfix.hotfix = true;
        hotfix.cooldown_until = Some((day0 + 50).to_string());
        // Self-filed, lapsed cooldown: expired, as before.
        let mut filed = test_record("obs:203", "default");
        filed.self_filed = true;
        filed.cooldown_until = Some((day0 + 50).to_string());
        let snapshot = QueueSnapshot {
            batches: Vec::new(),
            shadow: false,
            entries: vec![],
            reviews: vec![never_filed, hotfix, filed],
            check_instance: None,
            update_checks: vec![],
            outcomes: Default::default(),
            last_cycle_dispatch: None,
            srs_filed_today: 0,
            reserved_sr_slots: 0,
            hygiene_watched: HashSet::new(),
            snapshot_at: now,
        };
        let stats = activity_stats(&snapshot, day0, day0 + DAY_SECS, now, Default::default());
        assert_eq!(stats.cooldowns_expired, 1);
    }

    #[test]
    fn activity_human_requires_a_decision_not_just_a_timestamp() {
        let now = 1_800_000_000;
        let day0 = day_start(now);
        let mut bare = test_record("obs:204", "default");
        bare.human_decision_at = Some((day0 + 3600).to_string());
        assert!(!record_has_activity(&bare, "human"));
        assert!(!record_has_activity_on_day(&bare, "human", day0));
        let mut decided = test_record("obs:205", "default");
        decided.human_decision = Some("approved".to_string());
        decided.human_decision_at = Some((day0 + 3600).to_string());
        assert!(record_has_activity(&decided, "human"));
        assert!(record_has_activity_on_day(&decided, "human", day0));
    }

    #[test]
    fn activity_reviewed_requires_a_decision_not_just_a_timestamp() {
        let now = 1_800_000_000;
        let day0 = day_start(now);
        // A bare timestamp is not a decided outcome: the
        // ?activity=reviewed list must not show it, like the stats.
        let mut bare = test_record("obs:209", "default");
        bare.human_decision_at = Some((day0 + 3600).to_string());
        assert!(!record_has_activity(&bare, "reviewed"));
        assert!(!record_has_activity_on_day(&bare, "reviewed", day0));
        let mut decided = test_record("obs:210", "default");
        decided.human_decision = Some("approved".to_string());
        decided.human_decision_at = Some((day0 + 3600).to_string());
        assert!(record_has_activity(&decided, "reviewed"));
        assert!(record_has_activity_on_day(&decided, "reviewed", day0));
        // List vs totals: the reviewed list over the day matches
        // the stats over the same day exactly.
        let snapshot = QueueSnapshot {
            batches: Vec::new(),
            shadow: false,
            entries: vec![],
            reviews: vec![bare, decided],
            check_instance: None,
            update_checks: vec![],
            outcomes: Default::default(),
            last_cycle_dispatch: None,
            srs_filed_today: 0,
            reserved_sr_slots: 0,
            hygiene_watched: HashSet::new(),
            snapshot_at: now,
        };
        let stats = activity_stats(&snapshot, day0, day0 + DAY_SECS, now, Default::default());
        assert_eq!(stats.reviewed, 1);
        assert_eq!(stats.reviewed_records, 1);
        assert_eq!(
            snapshot
                .reviews
                .iter()
                .filter(|r| record_has_activity_on_day(r, "reviewed", day0))
                .count(),
            stats.reviewed_records as usize
        );
    }

    #[test]
    fn activity_list_matches_stats_on_every_leg() {
        // The list-vs-totals agreement, generalised from `reviewed`
        // to every leg: the filter and the stats read the one event
        // source, so a list filtered to a day shows exactly the
        // records the per-day table counts. Each fixture record
        // carries at most one event of a leg per day, so the record
        // count and the event count coincide there; `reviewed` is
        // compared range-wide against the distinct-record count,
        // like the reviewed-leg test (one record can post twice in
        // a day, so its per-day event count is not a record count).
        let now = 1_800_000_000;
        let snapshot = canned_activity_snapshot(now);
        let day0 = day_start(now);
        let from = day0 - 2 * DAY_SECS;
        let stats = activity_stats(&snapshot, from, day0 + DAY_SECS, now, Default::default());
        assert_eq!(
            snapshot
                .reviews
                .iter()
                .filter(|r| record_has_activity_in(r, "reviewed", from, day0 + DAY_SECS))
                .count(),
            stats.reviewed_records as usize
        );
        for (i, day) in [day0 - 2 * DAY_SECS, day0 - DAY_SECS, day0]
            .iter()
            .enumerate()
        {
            let per_day = &stats.per_day[i];
            for (activity, counted) in [
                ("req-changes", per_day.req_changes),
                ("human", per_day.human),
                ("forwards", per_day.forwards),
                ("declined-to-us", per_day.declined_to_us),
            ] {
                assert_eq!(
                    snapshot
                        .reviews
                        .iter()
                        .filter(|r| record_has_activity_on_day(r, activity, *day))
                        .count(),
                    counted as usize,
                    "{activity} on day {i}"
                );
            }
        }
    }

    #[test]
    fn activity_stats_srs_filed_requires_sr_id_and_counts_forwards_once() {
        let now = 1_800_000_000;
        let day0 = day_start(now);
        let mut with_id = test_entry("filed-pkg", UpdateKind::Routine);
        with_id.sr_id = Some("1400001".to_string());
        with_id.filed_at = Some((day0 + 3600).to_string());
        // A filed_at with no sr_id is not a filing.
        let mut no_id = test_entry("noid-pkg", UpdateKind::Routine);
        no_id.filed_at = Some((day0 + 3600).to_string());
        // A Gitea pull-request handle is not an SR.
        let mut gitea = test_entry("gitea-pkg", UpdateKind::Routine);
        gitea.sr_id = Some("gitea:owner/repo#3".to_string());
        gitea.filed_at = Some((day0 + 3600).to_string());
        // The same SR through the forward leg: counts once.
        let mut forward = test_record("obs:206", "default");
        forward.self_filed = true;
        forward.self_filed_id = Some("1400001".to_string());
        forward.self_filed_at = Some((day0 + 3600).to_string());
        // A forward-only filing: no entry, only the record mark.
        let mut forward_only = test_record("obs:207", "default");
        forward_only.self_filed = true;
        forward_only.self_filed_id = Some("1400002".to_string());
        forward_only.self_filed_at = Some((day0 + 7200).to_string());
        let snapshot = QueueSnapshot {
            batches: Vec::new(),
            shadow: false,
            entries: vec![with_id, no_id, gitea],
            reviews: vec![forward, forward_only],
            check_instance: None,
            update_checks: vec![],
            outcomes: Default::default(),
            last_cycle_dispatch: None,
            srs_filed_today: 0,
            reserved_sr_slots: 0,
            hygiene_watched: HashSet::new(),
            snapshot_at: now,
        };
        let stats = activity_stats(&snapshot, day0, day0 + DAY_SECS, now, Default::default());
        assert_eq!(stats.srs_filed, 2);
    }

    #[test]
    fn activity_stats_counts_entry_escalations_too() {
        let now = 1_800_000_000;
        let day0 = day_start(now);
        let mut entry = test_entry("esc-pkg", UpdateKind::Routine);
        entry.status = "escalated".to_string();
        entry.escalated_at = Some((day0 + 3600).to_string());
        entry.escalation_reason = Some("needs a human".to_string());
        let mut record = test_record("obs:208", "default");
        record.escalated_at = Some((day0 + 7200).to_string());
        record.escalation_reason = Some("needs a human".to_string());
        let snapshot = QueueSnapshot {
            batches: Vec::new(),
            shadow: false,
            entries: vec![entry],
            reviews: vec![record],
            check_instance: None,
            update_checks: vec![],
            outcomes: Default::default(),
            last_cycle_dispatch: None,
            srs_filed_today: 0,
            reserved_sr_slots: 0,
            hygiene_watched: HashSet::new(),
            snapshot_at: now,
        };
        let stats = activity_stats(&snapshot, day0, day0 + DAY_SECS, now, Default::default());
        assert_eq!(stats.escalations, 2);
        assert_eq!(
            stats.escalations_by_reason,
            BTreeMap::from([("needs a human".to_string(), 2)])
        );
    }

    #[test]
    fn resolve_activity_range_returns_empty_for_no_retention_overlap() {
        let now = 1_800_000_000;
        let today = day_start(now);
        // Entirely before retention: empty at the cap, not the default.
        let q = ActivityQuery {
            from: parse_day("2020-01-01"),
            to: parse_day("2020-01-31"),
            ..Default::default()
        };
        assert_eq!(
            resolve_activity_range(&q, now),
            (today - 90 * DAY_SECS, today - 90 * DAY_SECS)
        );
        // Entirely after today: empty at the requested start.
        let q = ActivityQuery {
            from: parse_day("2028-01-01"),
            to: parse_day("2028-01-31"),
            ..Default::default()
        };
        let (from, to) = resolve_activity_range(&q, now);
        assert_eq!(from, to);
        assert_eq!(from, parse_day("2028-01-01").unwrap());
        // And the stats on an empty range are zero with no per-day rows.
        let snapshot = canned_activity_snapshot(now);
        let stats = activity_stats(&snapshot, from, to, now, Default::default());
        assert_eq!(stats.days, 0);
        assert!(stats.per_day.is_empty());
        assert_eq!(stats.reviewed, 0);
        assert_eq!(stats.from, stats.to);
    }

    #[test]
    fn bump_day_drops_timestamps_outside_the_table() {
        let from = 1_800_000_000;
        let mut per_day = vec![DayActivity {
            cohort_coverage: cohorts::Coverage::Full,
            unknown_run_start: false,
            cohorts: Default::default(),
            date: "2027-01-15".to_string(),
            reviewed: 0,
            req_changes: 0,
            human: 0,
            human_declined: 0,
            forwards: 0,
            declined_to_us: 0,
            accepted_pct: None,
            rejected_by_us_pct: None,
            rejected_to_us_pct: None,
        }];
        // Before the range: no longer folded onto day 0.
        bump_day(&mut per_day, from, from - 1, |day| day.reviewed += 1);
        assert_eq!(per_day[0].reviewed, 0);
        // Past the end: dropped.
        bump_day(&mut per_day, from, from + DAY_SECS, |day| day.reviewed += 1);
        assert_eq!(per_day[0].reviewed, 0);
        // In range: counted.
        bump_day(&mut per_day, from, from + 3600, |day| day.reviewed += 1);
        assert_eq!(per_day[0].reviewed, 1);
    }

    #[test]
    fn activity_stats_empty_range_is_zero() {
        let snapshot = QueueSnapshot {
            batches: Vec::new(),
            shadow: false,
            entries: vec![],
            reviews: vec![],
            check_instance: None,
            update_checks: vec![],
            outcomes: Default::default(),
            last_cycle_dispatch: None,
            srs_filed_today: 0,
            reserved_sr_slots: 0,
            hygiene_watched: HashSet::new(),
            snapshot_at: 0,
        };
        let stats = activity_stats(&snapshot, 0, 7 * DAY_SECS, 0, Default::default());
        assert_eq!(stats.reviewed, 0);
        assert_eq!(stats.rejected_by_us_pct, 0.0);
        assert_eq!(stats.rejected_to_us_pct, 0.0);
        assert_eq!(stats.per_day.len(), 7);
        assert!(stats.per_day.iter().all(|d| d.accepted_pct.is_none()));
        assert!(stats.per_day.iter().all(|d| d.reviewed == 0));
    }

    #[test]
    fn unnamed_claim_is_visible_until_named_or_finished() {
        let dir = crate::test_support::test_tempdir().unwrap();
        let path = dir.path().join("queue.json");
        let now = day_start(now_unix()) + 600;
        let _clock = crate::observer::PinnedToday::pin_at_instant(now);
        let live = DryRun::new(false);
        let mut queue = Queue::open(path.to_str().unwrap()).unwrap();
        queue
            .add(
                test_entry("foo", UpdateKind::Routine),
                crate::queue::DedupChecks::none(),
                &live,
            )
            .unwrap();
        let snapshot = |q: &Queue| QueueSnapshot::from_queue_at(q, now).outcomes.runs;
        queue
            .claim_entry_for("foo", "", "alice", None, &live)
            .unwrap();
        let pending = snapshot(&queue);
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].state, cohorts::Run::Pending);
        queue.save(&live).unwrap();
        queue.load().unwrap();
        assert_eq!(snapshot(&queue), pending);
        queue
            .claim_entry_for("foo", "", "alice", Some("named"), &live)
            .unwrap();
        queue.set_status("foo", "blocked", &live).unwrap();
        queue.save(&live).unwrap();
        queue.load().unwrap();
        let runs = snapshot(&queue);
        assert_eq!(runs.len(), 1);
        assert_eq!(runs[0].id, "named");
        assert_eq!(runs[0].at, pending[0].at);
        assert_eq!(runs[0].state, cohorts::Run::Failed);
    }

    #[test]
    fn legacy_work_named_after_midnight_stays_on_its_acquisition_day() {
        assert_legacy_activity_after_completion(2);
    }

    #[test]
    fn legacy_work_completed_without_renewal_stays_on_its_acquisition_day() {
        assert_legacy_activity_after_completion(0);
    }

    fn assert_legacy_activity_after_completion(renewals: usize) {
        let dir = crate::test_support::test_tempdir().unwrap();
        let path = dir.path().join("queue.json");
        let today = day_start(now_unix());
        let started = today - 60;
        let now = today + 600;
        let _clock = crate::observer::PinnedToday::pin_at_instant(now);
        let mut entry = serde_json::to_value(test_entry("foo", UpdateKind::Routine)).unwrap();
        entry["status"] = "in_progress".into();
        entry["lock"] = serde_json::json!({
            "locked_by": "alice", "locked_at": started.to_string(),
            "last_progress_at": (today + 120).to_string(), "step": "updating"
        });
        entry["events"] = serde_json::json!([
            {"package":"foo", "agent":"alice", "time":started.to_string(),
             "event":"transition", "from":"queued", "to":"updating"},
            {"package":"foo", "agent":"alice", "time":(today + 60).to_string(),
             "event":"claimed", "from":"updating", "to":"updating", "next":"night"},
            {"package":"foo", "agent":"alice", "time":(today + 120).to_string(),
             "event":"claimed", "from":"updating", "to":"updating", "next":"night"}
        ]);
        std::fs::write(&path, serde_json::json!({"entries":[entry]}).to_string()).unwrap();
        let mut queue = Queue::open(path.to_str().unwrap()).unwrap();
        let live = DryRun::new(false);
        for _ in 0..renewals {
            queue
                .claim_entry_for("foo", "", "alice", Some("night"), &live)
                .unwrap();
            queue.save(&live).unwrap();
            queue.load().unwrap();
        }
        queue.set_status("foo", "blocked", &live).unwrap();
        queue.save(&live).unwrap();
        queue.load().unwrap();
        let snapshot = QueueSnapshot::from_queue_at(&queue, now);
        let response = route_test(&get("/api/activity?range=7"), &snapshot, &canned_config());
        let stats: serde_json::Value = serde_json::from_str(&response.body).unwrap();
        assert_eq!(stats["cohort_total"], 1);
        assert_eq!(stats["per_day"][5]["updater"]["failed"], 1);
        assert_eq!(stats["per_day"][6]["updater"]["failed"], 0);
        assert_eq!(stats["cohort_rows"][0]["id"], "night");
        assert_eq!(stats["cohort_rows"][0]["at"], started);
    }

    #[test]
    fn activity_only_shows_retained_future_evidence_when_the_clock_catches_up() {
        let now = day_start(now_unix()) + 600;
        let mut snapshot = canned_activity_snapshot(now);
        snapshot.outcomes.coverage_start = Some(1);
        snapshot
            .outcomes
            .record_run("foo", "", "later", now + 1, cohorts::Run::Failed);
        for offset in [0, 1] {
            snapshot.snapshot_at = now + offset;
            let stats = activity_stats(
                &snapshot,
                day_start(now),
                day_start(now) + DAY_SECS,
                now + offset,
                Default::default(),
            );
            assert_eq!(stats.cohorts.cohort_total, offset as usize);
            assert_eq!(
                stats.cohorts.coverage_start,
                Some(cohorts::Outcomes::oldest_start(now))
            );
        }
    }

    #[test]
    fn unprovable_legacy_start_marks_the_lock_day_without_inventing_a_run() {
        let dir = crate::test_support::test_tempdir().unwrap();
        let path = dir.path().join("queue.json");
        let today = day_start(now_unix());
        let now = today + 600;
        let _clock = crate::observer::PinnedToday::pin_at_instant(now);
        let mut entry = serde_json::to_value(test_entry("foo", UpdateKind::Routine)).unwrap();
        entry["status"] = "in_progress".into();
        entry["lock"] = serde_json::json!({
            "locked_by":"alice", "locked_at":(today - 60).to_string(),
            "last_progress_at":today.to_string()
        });
        std::fs::write(
            &path,
            serde_json::json!({"entries":[entry],
                "outcomes":{"coverage_start":today - 3 * DAY_SECS}
            })
            .to_string(),
        )
        .unwrap();
        let mut queue = Queue::open(path.to_str().unwrap()).unwrap();
        let live = DryRun::new(false);
        queue
            .claim_entry_for("foo", "", "alice", Some("legacy"), &live)
            .unwrap();
        queue.set_status("foo", "blocked", &live).unwrap();
        queue.save(&live).unwrap();
        queue.load().unwrap();
        let snapshot = QueueSnapshot::from_queue_at(&queue, now);
        let response = route_test(&get("/api/activity?range=7"), &snapshot, &canned_config());
        let stats: serde_json::Value = serde_json::from_str(&response.body).unwrap();
        assert_eq!(stats["cohort_total"], 0);
        assert_eq!(stats["per_day"][4]["cohort_coverage"], "full");
        assert_eq!(stats["per_day"][5]["cohort_coverage"], "partial");
        assert_eq!(stats["per_day"][5]["unknown_run_start"], true);
    }

    #[test]
    fn loaded_legacy_filings_are_unknown_before_any_poll() {
        let dir = crate::test_support::test_tempdir().unwrap();
        let path = dir.path().join("queue.json");
        let file = path.to_str().unwrap();
        let now = now_unix();
        let legacy = serde_json::json!({
            "entries": [],
            "outcomes": {
                "coverage_start": now, "cursor": 0, "runs": [],
                "obs_submits": [
                    {"package":"foo","instance":"default","id":"1","at":now,"state":"open"},
                    {"package":"foo","instance":"default","id":"2","at":now,"state":"accepted"},
                    {"package":"foo","instance":"default","id":"3","at":now,"state":"declined"}
                ]
            }
        })
        .to_string();
        std::fs::write(&path, &legacy).unwrap();
        let read = Queue::open_read(file).unwrap();
        let snapshot = QueueSnapshot::from_queue_at(&read, now);
        let cfg = canned_config();
        let api = route_test(&get("/api/activity?range=7"), &snapshot, &cfg);
        let data: serde_json::Value = serde_json::from_str(&api.body).unwrap();
        assert_eq!(data["outgoing_devel"]["open"], 0);
        assert_eq!(data["outgoing_devel"]["unknown"], 1);
        assert_eq!(data["outgoing_devel"]["accepted_pct"], 50.0);
        assert_eq!(data["cohort_rows"][0]["state"], "unknown");
        assert_eq!(
            data["cohort_rows"][0].get("server_id"),
            Some(&serde_json::Value::Null)
        );
        let mut queue = Queue::open(file).unwrap();
        queue.save(&DryRun::new(true)).unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), legacy);
        queue.save(&DryRun::new(false)).unwrap();
        let saved: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        let rows = &saved["outcomes"]["obs_submits"];
        assert_eq!(rows[0]["state"], "unknown");
        assert_eq!(rows[1]["state"], "accepted");
        assert_eq!(rows[2]["state"], "declined");
        queue.load().unwrap();
        assert_eq!(queue.outcomes.obs_submits, snapshot.outcomes.obs_submits);
    }

    #[test]
    #[ignore = "requires Playwright and Chromium"]
    fn activity_browser() {
        use crate::outcomes::{Filing, Run};
        let (state, _dir, _) = decide_test_state();
        let mut queue = state.queue.lock().unwrap();
        let day = day_start(now_unix()) - DAY_SECS;
        queue.outcomes.coverage_start = Some(day + 100);
        for i in 0..50 {
            queue.outcomes.record_run(
                "<foo>",
                if i == 1 { "default" } else { "" },
                &match i {
                    2 | 3 => format!("{}{i}", "x".repeat(299)),
                    4 | 5 => format!("{}{i}", "🦀<&\"".repeat(1024)),
                    _ => format!("run-{}", if i == 1 { 0 } else { i }),
                },
                day + 100 + i,
                if i < 25 { Run::Ready } else { Run::Failed },
            );
        }
        for (i, result) in [Filing::Accepted, Filing::Declined, Filing::Open]
            .into_iter()
            .enumerate()
        {
            queue.outcomes.submitted(
                "foo",
                "default",
                if i < 2 { "1" } else { "3" },
                day + 200,
                if i == 1 {
                    "https://second.example.org"
                } else {
                    geectl::obs::OBS_API_BASE
                },
            );
            queue.outcomes.obs_submits[i].state = result;
        }
        state.publish(
            &queue,
            &state.observer.lock().unwrap(),
            None,
            CycleStatus::default(),
            state.load_releaser_audit(queue.is_shadow()),
        );
        drop(queue);
        let (_server, port) = spawn_api_on_free_port(Arc::clone(&state), "127.0.0.1");
        let status = std::process::Command::new("python3")
            .arg("tests/activity_browser.py")
            .arg(format!("http://127.0.0.1:{port}"))
            .arg(day_key(day))
            .status()
            .unwrap();
        assert!(status.success());
    }

    #[test]
    fn list_day_and_activity_filters_pin() {
        let now = 1_800_000_000;
        let snapshot = canned_activity_snapshot(now);
        let config = canned_config();
        let day0 = day_key(day_start(now));
        let day1 = day_key(day_start(now) - DAY_SECS);
        // Day filter alone: items last updated that day.
        let query = ListQuery {
            day: parse_day(&day0),
            ..Default::default()
        };
        assert_eq!(
            handles(&filtered_sorted_rows(&snapshot, &config, &query)),
            vec!["obs:102"]
        );
        // Request-changes on day 1.
        let query = ListQuery {
            day: parse_day(&day1),
            activity: Some("req-changes".to_string()),
            ..Default::default()
        };
        assert_eq!(
            handles(&filtered_sorted_rows(&snapshot, &config, &query)),
            vec!["obs:101"]
        );
        // Human decisions on day 0.
        let query = ListQuery {
            day: parse_day(&day0),
            activity: Some("human".to_string()),
            ..Default::default()
        };
        assert_eq!(
            handles(&filtered_sorted_rows(&snapshot, &config, &query)),
            vec!["obs:102"]
        );
        // Declined-to-us on day 0; nothing declined on day 1.
        let query = ListQuery {
            day: parse_day(&day0),
            activity: Some("declined-to-us".to_string()),
            ..Default::default()
        };
        assert_eq!(
            handles(&filtered_sorted_rows(&snapshot, &config, &query)),
            vec!["obs:102"]
        );
        let query = ListQuery {
            day: parse_day(&day1),
            activity: Some("declined-to-us".to_string()),
            ..Default::default()
        };
        assert!(filtered_sorted_rows(&snapshot, &config, &query).is_empty());
        // An unknown activity value is ignored, like any other
        // unknown filter value: parsing drops it, so only the day
        // filter applies.
        let query = ListQuery::from_query(&[
            ("day".to_string(), day0.clone()),
            ("activity".to_string(), "bogus".to_string()),
        ]);
        assert_eq!(query.activity, None);
        let rows = filtered_sorted_rows(&snapshot, &config, &query);
        assert_eq!(handles(&rows), vec!["obs:102"]);
    }

    #[test]
    fn unparsable_updated_at_matches_no_day() {
        let mut record = test_record("obs:201", "default");
        record.updated_at = "hand-written".to_string();
        let mut entry = test_entry("bad-pkg", UpdateKind::Routine);
        entry.updated_at = "hand-written".to_string();
        let query = ListQuery {
            day: parse_day("1970-01-01"),
            ..Default::default()
        };
        assert!(!list_day_matches_record(&record, &query));
        assert!(!list_day_matches_entry(&entry, &query));
    }

    #[test]
    fn api_state_serves_the_published_dto_scrubbed_and_redacted() {
        let mut snapshot = canned_snapshot();
        // Shadow snapshot: the DTO labels the namespace shown,
        // even though the route override/config could flip.
        snapshot.shadow = true;
        snapshot.entries[0].spawn_record = Some(crate::queue::SpawnRecord {
            build_target: None,
            dispatch_charge: None,
            settlement_deferred: false,
            finished: false,
            crash_reason: None,
            run_id: "run-1".to_string(),
            backend: crate::config::AgentBackend::Opencode,
            container_id: Some("cid".to_string()),
            container_name: Some("cname".to_string()),
            started_at: "1700000100".to_string(),
            workdir: "/secret/workdir".to_string(),
            handover_path: Some("/secret/handover.json".to_string()),
            extra_container_targets: vec!["cid-extra".to_string()],
            extra_handover_paths: vec!["/secret/handover-extra.json".to_string()],
            mode: None,
        });
        let dashboard = dashboard_for(&snapshot, &canned_budget());
        let panel = BudgetPanel::from_snapshots(&dashboard, &canned_config(), None);
        let dir = crate::test_support::test_tempdir().unwrap();
        let queue =
            Mutex::new(Queue::open(dir.path().join("queue.json").to_str().unwrap()).unwrap());
        let published = ArcSwap::from_pointee(PublishedState::default());
        let response = route_api(
            &get("/api/state"),
            &dashboard,
            &panel,
            &canned_config(),
            None,
            &mut ScanCache::default(),
            "config.yaml",
            &queue,
            dir.path().join("queue.json").to_str().unwrap(),
            &published,
            Some(true),
            None,
            None,
            None,
            &crate::worker_broker::BrokerState::default(),
            &SharedModeBoundary::default(),
        );
        assert_eq!(response.status, 200);
        let state: crate::api_dto::StateDto = serde_json::from_str(&response.body).unwrap();
        assert_eq!(state.api_version, crate::api_dto::API_VERSION);
        assert_eq!(state.daemon_version, env!("CARGO_PKG_VERSION"));
        assert_eq!(state.snapshot.entries.len(), snapshot.entries.len());
        assert!(
            !response.body.contains("entry_views"),
            "state must not ship per-entry views: {}",
            response.body
        );
        assert_eq!(state.snapshot.snapshot_at, snapshot.snapshot_at);
        assert!(state.config_view.dry_run);
        assert!(state.config_view.report_only);
        assert!(!state.config_view.testing);
        assert_eq!(state.config_view.mode.label(), "dry-run");
        let spawn = state.snapshot.entries[0].spawn_record.as_ref().unwrap();
        assert_eq!(spawn.run_id, "run-1");
        assert_eq!(spawn.workdir, "");
        assert_eq!(spawn.handover_path, None);
        assert_eq!(spawn.container_id, None);
        assert_eq!(spawn.container_name, None);
        assert!(spawn.extra_container_targets.is_empty());
        assert!(spawn.extra_handover_paths.is_empty());
        assert!(!response.body.contains("/secret/"));
        assert!(!response.body.contains("cid-extra"));
    }

    #[test]
    fn api_state_scrubs_dispatch_intent_and_orphan_identity() {
        // Every identity record on the served entry scrubs,
        // not just the spawn: the dispatch intent and each
        // orphan carry the same container/handover identity
        // (data-dir paths included) and must not cross the
        // wire beside the scrubbed spawn. Presence, run id,
        // and recorded_at stay, like the spawn's run_id.
        let mut snapshot = canned_snapshot();
        let mut intent = crate::queue::DispatchIntent::new("run-1", "1700000100");
        intent.container_id = Some("intent-cid".to_string());
        intent.container_name = Some("intent-cname".to_string());
        intent.handover_path = Some("/secret/intent-handover.json".to_string());
        intent.extra_container_targets = vec!["intent-cid-extra".to_string()];
        intent.extra_handover_paths = vec!["/secret/intent-handover-extra.json".to_string()];
        snapshot.entries[0].dispatch_intent = Some(intent);
        let mut orphan = crate::queue::DispatchIntent::new("run-0", "1700000000");
        orphan.container_id = Some("orphan-cid".to_string());
        orphan.container_name = Some("orphan-cname".to_string());
        orphan.handover_path = Some("/secret/orphan-handover.json".to_string());
        orphan.extra_container_targets = vec!["orphan-cid-extra".to_string()];
        orphan.extra_handover_paths = vec!["/secret/orphan-handover-extra.json".to_string()];
        snapshot.entries[0].dispatch_orphans = vec![orphan];
        let dashboard = dashboard_for(&snapshot, &canned_budget());
        let panel = BudgetPanel::from_snapshots(&dashboard, &canned_config(), None);
        let dir = crate::test_support::test_tempdir().unwrap();
        let queue =
            Mutex::new(Queue::open(dir.path().join("queue.json").to_str().unwrap()).unwrap());
        let published = ArcSwap::from_pointee(PublishedState::default());
        let response = route_api(
            &get("/api/state"),
            &dashboard,
            &panel,
            &canned_config(),
            None,
            &mut ScanCache::default(),
            "config.yaml",
            &queue,
            dir.path().join("queue.json").to_str().unwrap(),
            &published,
            Some(true),
            None,
            None,
            None,
            &crate::worker_broker::BrokerState::default(),
            &SharedModeBoundary::default(),
        );
        assert_eq!(response.status, 200);
        for marker in [
            "/secret/",
            "intent-cid",
            "intent-cname",
            "orphan-cid",
            "orphan-cname",
        ] {
            assert!(!response.body.contains(marker), "identity crossed the wire");
        }
        let state: crate::api_dto::StateDto = serde_json::from_str(&response.body).unwrap();
        let entry = &state.snapshot.entries[0];
        let intent = entry.dispatch_intent.as_ref().unwrap();
        assert_eq!(intent.run_id, "run-1");
        assert_eq!(intent.recorded_at, "1700000100");
        assert_eq!(intent.container_id, None);
        assert_eq!(intent.container_name, None);
        assert_eq!(intent.handover_path, None);
        assert!(intent.extra_container_targets.is_empty());
        assert!(intent.extra_handover_paths.is_empty());
        assert_eq!(entry.dispatch_orphans.len(), 1);
        let orphan = &entry.dispatch_orphans[0];
        assert_eq!(orphan.run_id, "run-0");
        assert_eq!(orphan.container_id, None);
        assert_eq!(orphan.container_name, None);
        assert_eq!(orphan.handover_path, None);
        assert!(orphan.extra_container_targets.is_empty());
        assert!(orphan.extra_handover_paths.is_empty());
        // The item surface serves the same scrubbed copy.
        let served = served_entry(&snapshot.entries[0], &canned_config());
        let body = Response::pretty_json(&served);
        assert!(!body.contains("/secret/"));
        assert!(!body.contains("intent-cid"));
        assert!(!body.contains("orphan-cid"));
    }

    #[test]
    fn served_batch_scrubs_escalation_and_handoff_text_like_an_entry() {
        // Entry parity: `safe_record` collapses any worker text
        // carrying an OCR NO-GO excerpt before it crosses
        // `/api/state`. A batch escalated from a worker outcome
        // carries the same worker-written text on its escalation
        // reason, handoff and member outcomes, so the served
        // batch scrubs those fields through the same helper
        // instead of rendering the excerpt in the dashboard
        // escalated tab while the solo equivalent is withheld.
        let batch: crate::batch::BatchRecord = serde_json::from_value(serde_json::json!({
            "id": "batch-escalated",
            "devel_project": "KDE:Gear",
            "factory_version": "1.0",
            "upstream_version": "2.0",
            "members": ["foo", "bar"],
            "status": "escalated",
            "escalation_reason": "OCR NO-GO SECRET-REASON",
            "handoff": {
                "step": "validate",
                "tried": ["OCR NO-GO SECRET-TRIED"],
                "unknown": "OCR NO-GO SECRET-UNKNOWN",
                "options": ["OCR NO-GO SECRET-OPTION", "retry the build"],
                "evidence": "OCR NO-GO SECRET-EVIDENCE",
                "crash_log_run_id": "SECRET-CRASH-RUN",
                "fingerprint": "OCR NO-GO SECRET-FINGERPRINT",
                "attempt": 1,
                "worker": "worker-1",
                "at": "100"
            },
            "spawn_record": {
                "run_id": "run-1",
                "started_at": "100",
                "workdir": "/secret/workdir",
                "container_id": "SECRET-CONTAINER",
                "handover_path": "/secret/handover.json"
            },
            "member_outcomes": [{
                "package": "bar",
                "state": "failed",
                "step": "validate",
                "detail": "OCR NO-GO SECRET-DETAIL"
            }],
            "created_at": "100",
            "updated_at": "100"
        }))
        .unwrap();
        let served = served_batch(&batch);
        let body = Response::pretty_json(&served);
        for marker in [
            "SECRET-REASON",
            "SECRET-TRIED",
            "SECRET-UNKNOWN",
            "SECRET-OPTION",
            "SECRET-FINGERPRINT",
            "SECRET-DETAIL",
            "SECRET-EVIDENCE",
            "SECRET-CRASH-RUN",
            "SECRET-CONTAINER",
            "/secret/",
        ] {
            assert!(!body.contains(marker), "{marker} crossed the wire: {body}");
        }
        // The collapsed reason is the entry surface's spelling,
        // so the dashboard escalated tab still names the hold.
        assert_eq!(
            served.escalation_reason.as_deref(),
            Some("OCR NO-GO (see OCR findings)")
        );
        let handoff = served.handoff.as_ref().unwrap();
        assert_eq!(handoff.unknown, "OCR NO-GO (see OCR findings)");
        assert_eq!(handoff.tried, ["OCR NO-GO (see OCR findings)"]);
        assert_eq!(
            handoff.options,
            ["OCR NO-GO (see OCR findings)", "retry the build"]
        );
        assert_eq!(handoff.fingerprint, "OCR NO-GO (see OCR findings)");
        assert_eq!(handoff.evidence, "[withheld]");
        assert_eq!(handoff.crash_log_run_id, None);
        assert_eq!(
            served.member_outcomes[0].detail,
            "OCR NO-GO (see OCR findings)"
        );
        // An ordinary escalation reason crosses verbatim, like an
        // entry's: only the OCR excerpt collapses.
        let mut ordinary = batch;
        ordinary.escalation_reason = Some("batch blocked by bar: build failed".to_string());
        assert_eq!(
            served_batch(&ordinary).escalation_reason.as_deref(),
            Some("batch blocked by bar: build failed")
        );
    }

    #[test]
    fn served_reviews_scrub_escalation_text_like_an_entry() {
        // Entry/batch parity: `safe_record` and `served_batch`
        // collapse any worker text carrying an OCR NO-GO excerpt
        // before it crosses `/api/state`. A review record's
        // escalation reason/question/fingerprint and its testing
        // decisions carry the same worker-written text, so the
        // served snapshot scrubs them through the same helper
        // instead of crossing raw beside the withheld entry and
        // batch equivalents. The activity stats keyed by
        // escalation reason scrub the review leg like the entry
        // leg already does.
        let mut snapshot = canned_snapshot();
        let mut record = test_record("obs:9", "default");
        record.status = "escalated".to_string();
        record.escalation_reason = Some("OCR NO-GO SECRET-REASON".to_string());
        record.escalation_question = Some("OCR NO-GO SECRET-QUESTION".to_string());
        record.escalation_fingerprint = Some("OCR NO-GO SECRET-FINGERPRINT".to_string());
        record.escalated_at = Some((snapshot.snapshot_at - 3600).to_string());
        record.testing_review_decision = Some(HandoffDecision::new(
            "OCR NO-GO SECRET-DECISION-FP",
            "OCR NO-GO SECRET-DECISION",
            "tom",
            None,
            None,
        ));
        record.testing_refusals_by_destination.insert(
            "openSUSE:Factory/foo".to_string(),
            HandoffDecision::new(
                "OCR NO-GO SECRET-REFUSAL-FP",
                "OCR NO-GO SECRET-REFUSAL",
                "tom",
                None,
                None,
            ),
        );
        let mut ordinary = test_record("obs:10", "default");
        ordinary.status = "escalated".to_string();
        ordinary.escalation_reason = Some("needs a human".to_string());
        ordinary.escalation_question = Some("which path?".to_string());
        snapshot.reviews = vec![record, ordinary];
        let response = route_test(
            &get("/api/state?include=activity"),
            &snapshot,
            &canned_config(),
        );
        assert_eq!(response.status, 200);
        for marker in [
            "SECRET-REASON",
            "SECRET-QUESTION",
            "SECRET-FINGERPRINT",
            "SECRET-DECISION-FP",
            "SECRET-DECISION",
            "SECRET-REFUSAL-FP",
            "SECRET-REFUSAL",
        ] {
            assert!(
                !response.body.contains(marker),
                "{marker} crossed the wire: {}",
                response.body
            );
        }
        // The collapsed spelling is the entry surface's, so the
        // dashboard still names the hold; ordinary text crosses
        // verbatim, like an entry's.
        assert!(response.body.contains("OCR NO-GO (see OCR findings)"));
        assert!(response.body.contains("needs a human"));
        assert!(response.body.contains("which path?"));
    }

    #[test]
    fn api_item_review_scrubs_escalation_text_like_state() {
        // The item surface serves the same scrubbed copy as
        // `/api/state`: a review record fetched by ref must not
        // cross raw beside the withheld state equivalent. The
        // residual free-text fields on the served record (the
        // audit trail and the recorded human decision) scrub
        // through the same helper; ordinary text crosses
        // verbatim, like an entry's.
        let mut snapshot = canned_snapshot();
        let mut record = test_record("obs:9", "default");
        record.status = "escalated".to_string();
        record.escalation_reason = Some("OCR NO-GO SECRET-REASON".to_string());
        record.escalation_question = Some("OCR NO-GO SECRET-QUESTION".to_string());
        record.escalation_fingerprint = Some("OCR NO-GO SECRET-FINGERPRINT".to_string());
        record.human_decision = Some("OCR NO-GO SECRET-HUMAN-DECISION".to_string());
        record
            .audit_log
            .push("100: OCR NO-GO SECRET-AUDIT".to_string());
        record.testing_review_decision = Some(HandoffDecision::new(
            "OCR NO-GO SECRET-DECISION-FP",
            "OCR NO-GO SECRET-DECISION",
            "tom",
            None,
            None,
        ));
        let mut ordinary = test_record("obs:10", "default");
        ordinary.status = "escalated".to_string();
        ordinary.escalation_reason = Some("needs a human".to_string());
        ordinary.escalation_question = Some("which path?".to_string());
        snapshot.reviews = vec![record, ordinary];
        let response = route_test(
            &get("/api/item?kind=review&ref=obs:9"),
            &snapshot,
            &canned_config(),
        );
        assert_eq!(response.status, 200);
        for marker in [
            "SECRET-REASON",
            "SECRET-QUESTION",
            "SECRET-FINGERPRINT",
            "SECRET-HUMAN-DECISION",
            "SECRET-AUDIT",
            "SECRET-DECISION-FP",
            "SECRET-DECISION",
        ] {
            assert!(
                !response.body.contains(marker),
                "{marker} crossed the wire: {}",
                response.body
            );
        }
        assert!(response.body.contains("OCR NO-GO (see OCR findings)"));
        let ordinary = route_test(
            &get("/api/item?kind=review&ref=obs:10"),
            &snapshot,
            &canned_config(),
        );
        assert_eq!(ordinary.status, 200);
        assert!(ordinary.body.contains("needs a human"));
        assert!(ordinary.body.contains("which path?"));
    }

    #[test]
    fn served_records_scrub_residual_worker_text() {
        // Sibling parity inside the served copies: a batch's
        // recorded decision, an entry's declined-filing comment
        // (untrusted forge text) and its bounded-wait reason are
        // free text beside the scrubbed escalation fields, so an
        // OCR NO-GO excerpt collapses there too instead of
        // crossing on the residual field.
        let batch: crate::batch::BatchRecord = serde_json::from_value(serde_json::json!({
            "id": "batch-decided",
            "devel_project": "KDE:Gear",
            "factory_version": "1.0",
            "upstream_version": "2.0",
            "members": ["foo"],
            "status": "escalated",
            "decision": "OCR NO-GO SECRET-BATCH-DECISION",
            "created_at": "100",
            "updated_at": "100"
        }))
        .unwrap();
        let body = Response::pretty_json(&served_batch(&batch));
        assert!(
            !body.contains("SECRET-BATCH-DECISION"),
            "batch decision crossed the wire: {body}"
        );
        let mut entry = test_entry("alpha", UpdateKind::Routine);
        entry.declined_filing = Some(crate::queue::DeclinedFiling {
            sr_id: "1401757".to_string(),
            decliner: "reviewer".to_string(),
            comment: "OCR NO-GO SECRET-DECLINE-COMMENT".to_string(),
            upstream_version: "1.1".to_string(),
        });
        entry.wait = Some(crate::waits::WaitState {
            verdict: crate::waits::BuildWaitVerdict::Failed,
            next_check_at: 200,
            reason: "OCR NO-GO SECRET-WAIT-REASON".to_string(),
            recorded_at: 100,
        });
        let body = Response::pretty_json(&served_entry(&entry, &canned_config()));
        for marker in ["SECRET-DECLINE-COMMENT", "SECRET-WAIT-REASON"] {
            assert!(!body.contains(marker), "{marker} crossed the wire: {body}");
        }
        assert!(body.contains("OCR NO-GO (see OCR findings)"));
    }

    #[test]
    fn served_review_scrubs_the_activity_key_fields() {
        // `activity_stats` keys its maps by the scrubbed tier,
        // backend, matched rule, posted action and forward
        // verdict; the served record beside those stats must
        // not cross the same fields raw, or an excerpt-shaped
        // value the stats collapse still crosses `/api/state`
        // (and `/api/item`, the same copy) on the record. The
        // decided action and each posted action's fingerprint
        // are the same vocabulary/fingerprint classes already
        // scrubbed on the record, so they scrub too. Ordinary
        // classification text crosses verbatim.
        let mut record = test_record("obs:9", "default");
        record.tier = "OCR NO-GO SECRET-TIER".to_string();
        record.backend = "OCR NO-GO SECRET-BACKEND".to_string();
        record.matched_rule = Some("OCR NO-GO SECRET-RULE".to_string());
        record.action = Some("OCR NO-GO SECRET-ACTION".to_string());
        record.forward_verdict = Some("OCR NO-GO SECRET-VERDICT".to_string());
        record.action_history = vec![ReviewAction {
            action: "OCR NO-GO SECRET-POSTED".to_string(),
            id: "1".to_string(),
            at: "100".to_string(),
            fingerprint: "OCR NO-GO SECRET-POSTED-FP".to_string(),
        }];
        let mut snapshot = canned_snapshot();
        snapshot.reviews = vec![record];
        let response = route_test(
            &get("/api/state?include=activity"),
            &snapshot,
            &canned_config(),
        );
        assert_eq!(response.status, 200);
        for marker in [
            "SECRET-TIER",
            "SECRET-BACKEND",
            "SECRET-RULE",
            "SECRET-ACTION",
            "SECRET-VERDICT",
            "SECRET-POSTED",
            "SECRET-POSTED-FP",
        ] {
            assert!(
                !response.body.contains(marker),
                "{marker} crossed the wire: {}",
                response.body
            );
        }
        assert!(response.body.contains("OCR NO-GO (see OCR findings)"));
        let mut ordinary = test_record("obs:10", "default");
        ordinary.tier = "human".to_string();
        ordinary.backend = "obs".to_string();
        ordinary.matched_rule = Some("bug-needs-human".to_string());
        ordinary.action = Some("request-changes".to_string());
        ordinary.forward_verdict = Some("MINE-DECLINED".to_string());
        ordinary.action_history = vec![ReviewAction {
            action: "comment".to_string(),
            id: "2".to_string(),
            at: "100".to_string(),
            fingerprint: "abc123".to_string(),
        }];
        let served = served_review(&ordinary);
        assert_eq!(served.tier, "human");
        assert_eq!(served.backend, "obs");
        assert_eq!(served.matched_rule.as_deref(), Some("bug-needs-human"));
        assert_eq!(served.action.as_deref(), Some("request-changes"));
        assert_eq!(served.forward_verdict.as_deref(), Some("MINE-DECLINED"));
        assert_eq!(served.action_history[0].action, "comment");
        assert_eq!(served.action_history[0].fingerprint, "abc123");
    }

    #[test]
    fn api_worker_log_answers_null_without_a_matching_generation() {
        let snapshot = canned_snapshot();
        let entry = &snapshot.entries[0];
        let path = format!(
            "/api/worker-log?package={}&instance={}&created_at={}",
            entry.package, entry.instance, entry.created_at
        );
        let response = route_test(&get(&path), &snapshot, &canned_config());
        assert_eq!(response.status, 200);
        // No spawn and no finished sample: the no-page fallback.
        assert_eq!(response.body.trim(), "null");
        let stale = format!(
            "/api/worker-log?package={}&instance={}&created_at=1",
            entry.package, entry.instance
        );
        let response = route_test(&get(&stale), &snapshot, &canned_config());
        assert_eq!(response.status, 200);
        assert_eq!(response.body.trim(), "null");
        let response = route_test(
            &get("/api/worker-log?package=alpha"),
            &snapshot,
            &canned_config(),
        );
        assert_eq!(response.status, 400);
    }

    #[test]
    fn api_entry_view_serves_one_entry_and_null_for_stale_generation() {
        let snapshot = canned_snapshot();
        let entry = &snapshot.entries[0];
        let path = format!(
            "/api/entry-view?package={}&instance={}&created_at={}",
            entry.package, entry.instance, entry.created_at
        );
        let response = route_test(&get(&path), &snapshot, &canned_config());
        assert_eq!(response.status, 200);
        let view: crate::api_dto::EntryViewDto = serde_json::from_str(&response.body).unwrap();
        assert_eq!(view.package, entry.package);
        let stale = format!(
            "/api/entry-view?package={}&instance={}&created_at=1",
            entry.package, entry.instance
        );
        let response = route_test(&get(&stale), &snapshot, &canned_config());
        assert_eq!(response.status, 200);
        assert_eq!(response.body.trim(), "null");
        let response = route_test(
            &get("/api/entry-view?package=alpha"),
            &snapshot,
            &canned_config(),
        );
        assert_eq!(response.status, 400);
    }

    #[test]
    fn api_get_routes_refuse_duplicate_query_keys() {
        // One duplicate-query policy for every API read: a
        // repeated key is a 400, never first- or last-wins.
        let snapshot = canned_snapshot();
        for path in [
            "/api/state?include=activity&include=activity",
            "/api/metrics?page=1&page=2",
            "/api/entry-view?package=alpha&package=beta&created_at=1",
            "/api/worker-log?package=alpha&package=beta&created_at=1",
            "/api/queue?page=1&page=2",
            "/api/budget?page=1&page=2",
            "/api/item?kind=updater&kind=review&package=alpha",
            "/api/item/log?run_id=a&run_id=b",
            "/api/activity?range=7&range=30",
        ] {
            let response = route_test(&get(path), &snapshot, &canned_config());
            assert_eq!(response.status, 400, "{path}: {}", response.body);
        }
        // The shared item lookup refuses duplicates itself, so
        // the item page follows the same policy.
        for query in [
            "kind=updater&kind=updater&package=alpha",
            "kind=updater&package=alpha&package=beta",
            "kind=review&ref=obs:1&instance=default&instance=other",
        ] {
            assert!(
                matches!(
                    item_from_query(&snapshot, &parse_query(query)),
                    Err(ItemLookupError::BadRequest)
                ),
                "{query}"
            );
        }
    }

    #[test]
    fn review_item_lookup_folds_folding_forge_references() {
        // A Gitea/GitHub reference spelled in another case
        // names the stored record; the priority default
        // lookup reads the same identity.
        let mut snapshot = canned_snapshot();
        snapshot
            .reviews
            .push(test_record("gitea:openSUSE/Foo#7", "api"));
        let item = item_from_query(
            &snapshot,
            &parse_query("kind=review&ref=gitea:opensuse/foo%237&instance=api"),
        )
        .unwrap()
        .unwrap();
        let Item::Reviewer(record) = item else {
            panic!("reviewer item");
        };
        assert_eq!(record.reference, "gitea:openSUSE/Foo#7");
        assert_eq!(
            priority_default_for("gitea:OPENSUSE/FOO#7", &snapshot.entries, &snapshot.reviews),
            Some(Priority::Routine)
        );
    }

    #[test]
    fn review_item_lookup_pins_an_explicit_empty_instance() {
        // The instance rule is one rule for both kinds: absent
        // matches any instance, an explicit empty value pins
        // the unstamped row.
        let mut snapshot = canned_snapshot();
        snapshot.reviews.push(test_record("obs:1", ""));
        assert!(matches!(
            item_from_query(&snapshot, &parse_query("kind=review&ref=obs:1")),
            Err(ItemLookupError::Ambiguous)
        ));
        let item = item_from_query(&snapshot, &parse_query("kind=review&ref=obs:1&instance="))
            .unwrap()
            .unwrap();
        let Item::Reviewer(record) = item else {
            panic!("reviewer item");
        };
        assert_eq!(record.instance, "");
    }

    #[test]
    fn api_listener_serves_json_only() {
        let snapshot = canned_snapshot();
        let config = canned_config();
        let dashboard = dashboard_for(&snapshot, &canned_budget());
        let panel = BudgetPanel::from_snapshots(&dashboard, &config, None);
        let dir = crate::test_support::test_tempdir().unwrap();
        let queue =
            Mutex::new(Queue::open(dir.path().join("queue.json").to_str().unwrap()).unwrap());
        let published = ArcSwap::from_pointee(PublishedState::default());
        for path in ["/api/queue", "/api/budget", "/api/activity"] {
            let response = route_api(
                &get(path),
                &dashboard,
                &panel,
                &config,
                None,
                &mut ScanCache::default(),
                "config.yaml",
                &queue,
                dir.path().join("queue.json").to_str().unwrap(),
                &published,
                None,
                None,
                None,
                None,
                &crate::worker_broker::BrokerState::default(),
                &SharedModeBoundary::default(),
            );
            assert_eq!(response.status, 200, "{path}");
            assert_eq!(response.content_type, "application/json", "{path}");
        }
        // The API listener serves no HTML.
        for path in ["/", "/item", "/budget", "/activity", "/api/nope"] {
            let response = route_api(
                &get(path),
                &dashboard,
                &panel,
                &config,
                None,
                &mut ScanCache::default(),
                "config.yaml",
                &queue,
                dir.path().join("queue.json").to_str().unwrap(),
                &published,
                None,
                None,
                None,
                None,
                &crate::worker_broker::BrokerState::default(),
                &SharedModeBoundary::default(),
            );
            assert_eq!(response.status, 404, "{path}");
            assert_eq!(response.content_type, "application/json", "{path}");
        }
    }

    #[test]
    fn api_mutations_refuse_non_loopback_peers() {
        let snapshot = canned_snapshot();
        let config = canned_config();
        let dashboard = dashboard_for(&snapshot, &canned_budget());
        let panel = BudgetPanel::from_snapshots(&dashboard, &config, None);
        let dir = crate::test_support::test_tempdir().unwrap();
        let queue =
            Mutex::new(Queue::open(dir.path().join("queue.json").to_str().unwrap()).unwrap());
        let published = ArcSwap::from_pointee(PublishedState::default());
        let request = post_priority(r#"{"handle":"alpha","priority":"security"}"#);
        let response = route_api(
            &request,
            &dashboard,
            &panel,
            &config,
            None,
            &mut ScanCache::default(),
            "config.yaml",
            &queue,
            dir.path().join("queue.json").to_str().unwrap(),
            &published,
            None,
            None,
            Some(remote_addr()),
            None,
            &crate::worker_broker::BrokerState::default(),
            &SharedModeBoundary::default(),
        );
        assert_eq!(response.status, 403);
    }
}
