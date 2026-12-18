//! The web UI dashboard: a read-only view of
//! the daemon's queue store, served by the daemon itself on
//! loopback.
//!
//! The read API plus the dashboard page (§4 of the design): the
//! daemon spawns one server thread on `ui_bind:ui_port`
//! (defaults `127.0.0.1:8080`, config keys `ui_bind` /
//! `ui_port`), serving `GET /` (the server-rendered dashboard),
//! `GET /api/queue` (the same list as JSON), `GET /item?...` and
//! `GET /api/item?...` (one item as HTML or JSON). There are
//! three mutations — the priority override below and the two
//! human-decision endpoints (§2.11) — and no live forge
//! section: every value is store-read, from the last poll,
//! labelled as such on every page.
//!
//! The budget panel (§2.5), `GET /budget` and `GET /api/budget`:
//! the money control from the daemon's in-memory observer
//! (`Observer::snapshot`, live reservations and metered package usage included), the
//! review-action caps and the daily SR cap from the queue
//! snapshot and the config, and the last-cycle dispatch line —
//! all rendered from one per-request panel, HTML and JSON alike.
//!
//! The priority mutation (§2.6): `POST /api/priority`
//! stores a priority override through the same
//! `config::set_priority_override` the CLI uses, with the §2.7
//! auth rule (loopback-only, 403 + log otherwise), the
//! unknown-handle warning, and one stderr audit line per
//! adjustment.
//!
//! The activity view: `GET /activity` (the
//! server-rendered page) and `GET /api/activity` (the same stats
//! as JSON). The stats are an aggregation over the snapshot's
//! review records and updater entries — % rejected by us, %
//! rejected to us, the supporting counts, and a per-day table
//! with a per-day % graph — over a 7 / 30 / 90-day preset or a
//! custom range, default 30 days, capped at 90 days back
//! (terminal records older than `TERMINAL_RETENTION_DAYS` are
//! pruned, so older would silently undercount). Every stat traces
//! to a recorded field; nothing is invented. See the mock in
//! `web-ui-activity-view-mock-2026-12-11.md`.
//!
//! The human decisions interface (§2.11): `POST
//! /api/decide` and `POST /api/review-decide` host the same
//! decisions the CLI offers — `freshcrab decide` on held filings
//! and escalated entries, `--review-decide` on review records —
//! through the exact CLI sequence via shared code (the queue
//! recorders), no new decision kinds, no second path. The §2.7
//! auth rule (loopback-only, 403 + log otherwise) and one
//! stderr audit line per decision apply, like the priority
//! mutation; the item page shows the recorded decision
//! afterwards.
//!
//! The server thread serves the last snapshot the daemon
//! published: the daemon seeds one at startup from the freshly
//! loaded queue and observer, refreshes the queue during worker
//! runs and after successful saves, and re-publishes at the end of
//! every cycle (snapshot + budget take + cycle status + poll
//! summary), so a read always renders the daemon's state as-is —
//! an empty queue is a state to display, not a 503 — with the
//! snapshot time shown on the page. The daemon holds the queue
//! lock for the whole of a cycle, which runs for minutes, so a
//! request must never block on it: the published slot is an
//! `ArcSwap`, and a read loads the latest publication lock-free
//! — no lock to contend on, so even the first GET during a
//! publish serves the seeded state instead of 503ing. Writes
//! are RCU read-modify-write updates on the same slot, so a
//! decision refresh can neither be silently skipped by a
//! contended lock nor clobber a concurrent publish's halves.
//! Only a request that arrives before any snapshot was ever
//! published (the daemon never seeded — a startup bug, not a
//! state) falls back to the per-request take, and 503s when
//! that yields nothing either.
//! The decide mutations follow the same rule in the other
//! direction: they take the lock under a `try_lock` and answer
//! 503, retry after the cycle, when the daemon holds it — a
//! mutation must never block on a cycle either. After a
//! successful save a decision refreshes the published snapshot,
//! so the next GET reads it back instead of the pre-decision
//! publication. The thread never
//! takes the daemon down with it: a handler panic drops that
//! connection, and a server-thread panic ends the dashboard, not
//! the daemon.
//!
//! One request per connection, no keep-alive: the dashboard is a
//! lab tool, and a single-threaded accept loop with socket
//! timeouts bounds what one slow client can hold up.

mod item_log;
mod spend;

use std::collections::{BTreeMap, HashSet};
use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::{Arc, Mutex, MutexGuard, TryLockError};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime};

use arc_swap::ArcSwap;
use geectl::config as geectl_config;
use percent_encoding::{percent_decode_str, utf8_percent_encode, NON_ALPHANUMERIC};
use serde::{Deserialize, Serialize};

mod ocr;

use crate::config::{load_config, set_priority_override, valid_override_handle, Config, Priority};
use crate::daemon::{effective_dry_run, PollSummary};
use crate::dry_run::DryRun;
use crate::forward::ForwardVerdict;
use crate::notify::submission_url;
use crate::observer::{BudgetSnapshot, Observer};
use crate::queue::{
    day_key, day_of_epoch, day_start, now_unix, parse_day, sr_filed_in_range,
    testing_graduation_fingerprint_for, ts_in_range, HandoffDecision, LastCycleDispatch, Queue,
    QueueEntry, UpdateKind, DAY_SECS,
};
use crate::review_queue::{
    action_cap_rows, cap_reached, enumerate_instances, format_cap, format_cap_with,
    today_action_usage_at, ActionCapRow, InstanceScan, ReviewQueue, ReviewRecord, HUMAN_DECISIONS,
    TERMINAL_RETENTION_DAYS,
};
use crate::status::{
    credential_sources, escalated_entries, escalated_records, format_cycle_time, format_micros,
    held_filings, in_progress_entries, in_progress_records, orphaned_records, parked_records,
    present_instance_names, StatusData,
};

/// The largest request the parser accepts (headers + body): 64 KiB.
/// A dashboard request is a short GET line; anything larger is a
/// client error, never a read into an unbounded buffer.
const MAX_REQUEST_BYTES: usize = 64 * 1024;
/// The largest request body the parser accepts: 64 KiB. The
/// mutations take POST bodies, so a body is read for routing —
/// anything larger is a client error, never a read into an
/// unbounded buffer.
const MAX_BODY_BYTES: usize = 64 * 1024;
/// The socket timeout for one dashboard connection, and the total
/// deadline for reading its request: a slow client holds the
/// (single-threaded) accept loop for at most this long in total.
/// Each read is bounded by the smaller of the time left until
/// the deadline and the socket timeout, so a client that trickles
/// one byte at a time cannot hold the loop past the deadline.
const CONNECTION_TIMEOUT_SECS: u64 = 10;
/// The dashboard page size (§2.3): 100 rows, the cut disclosed.
const PAGE_SIZE: usize = 100;
// Unmodified css/pico.jade.min.css from npm @picocss/pico@2.1.1 (MIT).
const PAGE_STYLE: &str = include_str!("vendor/pico-2.1.1/pico.jade.min.css");

fn page_start(title: &str) -> String {
    format!(
        r##"<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="light dark">
<meta name="theme-color" media="(prefers-color-scheme: light)" content="#ffffff">
<meta name="theme-color" media="(prefers-color-scheme: dark)" content="#13171f">
<title>freshcrab {title}</title><style>{PAGE_STYLE}</style></head>
<body class="container"><header id="top"><nav aria-label="Site"><div>
<a href="#main">Skip to Content</a> · <a href="/" aria-label="freshcrab dashboard"><strong translate="no">
<svg width="32" height="26" viewBox="0 0 48 38" aria-hidden="true" fill="currentColor">
<path d="M12 17C5 19 0 13 3 4l5 6 6-7c3 6 2 10-2 14Zm24 0c7 2 12-4 9-13l-5 6-6-7c-3 6-2 10 2 14Z"/>
<path d="M13 21 6 20l-4 4m12 2-7 1-3 5m15-3-6 3-1 4m23-15 7-1 4 4m-12 2 7 1 3 5m-15-3 6 3 1 4" stroke="currentColor" fill="none" stroke-width="3" stroke-linecap="round"/>
<rect x="10" y="13" width="28" height="19" rx="9"/><circle cx="19" cy="21" r="2" fill="var(--pico-background-color)"/><circle cx="29" cy="21" r="2" fill="var(--pico-background-color)"/>
</svg> freshcrab</strong></a> · <a href="/activity">Activity</a>
</div></nav></header>
<main id="main" tabindex="-1">
"##
    )
}

const PAGE_END: &str = "</main><footer><a href=\"#top\">Back to Top ↑</a></footer></body></html>\n";
/// The store-read label: every value on the page comes from the
/// queue store as of the last poll, never from a fresh forge read.
/// The dashboard is a view over stored state, and the label says
/// so on every page, so a stale value is never mistaken for live.
const STORE_READ_NOTE: &str = "values reflect the last poll, not a fresh forge read";

/// The longest value a log line may carry from request- or
/// remote-derived data: a crafted response is still diagnosable
/// from its prefix, and it cannot flood the log.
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
fn sanitize_for_log(value: &str) -> String {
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

/// An immutable copy of the queue store at one instant, taken by
/// the server thread from the daemon's in-memory queue. Handlers
/// render from this alone — never from the live `Queue` — so a
/// render cannot race a cycle's mutation, and handler tests build
/// one from a canned `Queue` without binding a port.
#[derive(Debug, Clone)]
pub(crate) struct QueueSnapshot {
    pub(crate) entries: Vec<QueueEntry>,
    pub(crate) reviews: Vec<ReviewRecord>,
    pub(crate) last_cycle_dispatch: Option<LastCycleDispatch>,
    /// SRs filed on the budget day, which may precede a decision refresh.
    pub(crate) srs_filed_today: usize,
    /// Daily-SR-cap slots reserved at snapshot time: the display
    /// reads the same exhausted rule as the gates, so the panel
    /// never reports the cap unreached while a run is cap-stopped
    /// on reservations.
    pub(crate) reserved_sr_slots: usize,
    pub(crate) hygiene_watched: HashSet<String>,
    pub(crate) snapshot_at: u64,
}

impl QueueSnapshot {
    /// True when no daily-SR-cap slot is left at snapshot time:
    /// the snapshot side of `Queue::no_sr_slot_left`, over the
    /// carried counts — the budget display reads it, so the panel
    /// and the gates answer from the one rule.
    pub(crate) fn no_sr_slot_left(&self, cap: Option<u32>) -> bool {
        cap_reached(
            cap.map(|cap| cap as usize),
            self.srs_filed_today + self.reserved_sr_slots,
        )
    }

    pub(crate) fn from_queue_at(queue: &Queue, now: u64) -> Self {
        Self::for_budget(queue, now, now)
    }

    fn for_budget(queue: &Queue, now: u64, budget_at: u64) -> Self {
        Self {
            entries: queue.entries().to_vec(),
            reviews: queue.reviews().to_vec(),
            last_cycle_dispatch: queue.last_cycle_dispatch().cloned(),
            srs_filed_today: queue.srs_filed_on_day(day_of_epoch(budget_at)),
            reserved_sr_slots: queue.reserved_sr_slots(),
            hygiene_watched: queue.hygiene_watched_packages(),
            snapshot_at: now,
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
pub(crate) struct PublishedState {
    pub(crate) snapshot: Option<Arc<QueueSnapshot>>,
    pub(crate) budget: Option<Arc<BudgetTake>>,
    pub(crate) cycle: CycleStatus,
    pub(crate) poll: Option<PollSummary>,
}

/// The read half of a published state: the snapshot and budget
/// take unwrapped, so a handler never has to guess whether a
/// published state is complete.
#[derive(Clone)]
pub(crate) struct PublishedRead {
    pub(crate) snapshot: Arc<QueueSnapshot>,
    pub(crate) budget: Arc<BudgetTake>,
    pub(crate) cycle: CycleStatus,
    pub(crate) poll: Option<PollSummary>,
}

/// The state the server thread shares with the daemon: the
/// in-memory queue and the in-memory observer behind mutexes,
/// and the config path the thread reloads per request (last-good
/// on a bad reload).
pub(crate) struct UiState {
    pub(crate) queue: Arc<Mutex<Queue>>,
    /// The last state the daemon published (seeded at startup,
    /// re-published at each cycle end): the server thread loads
    /// this instead of taking the queue lock per request, so a
    /// read serves the daemon's state as-is even while a cycle
    /// holds the lock. An `ArcSwap`, not a mutex: a read loads
    /// the latest publication lock-free, and a write swaps it
    /// in with an RCU update — neither can be defeated by a
    /// live lock held elsewhere.
    pub(crate) published: ArcSwap<PublishedState>,
    /// The daemon's observer: the budget snapshot is taken from
    /// here per request, never from the ledger file, so the panel
    /// shows live reservations.
    pub(crate) observer: Arc<Mutex<Observer>>,
    pub(crate) config_path: String,
    /// The daemon's startup dry-run override (CLI flag > env
    /// var), fixed for the run: the decide endpoints resolve the
    /// effective dry-run per request as override-or-config (the
    /// daemon loop's formula), so a decide in dry-run validates
    /// and reports would-do like the CLI instead of writing.
    pub(crate) dry_run_override: Option<bool>,
}

impl UiState {
    pub(crate) fn watch_cycle(self: &Arc<Self>, queue: &mut Queue, reloaded: bool) {
        // Only a successful reload can displace an unpublished failed decision.
        let current = self.published.load();
        if !current.snapshot.as_ref().is_some_and(|snapshot| {
            snapshot.entries == queue.entries() && snapshot.reviews == queue.reviews()
        }) {
            if !reloaded {
                return;
            }
            refresh_published_snapshot(&self.published, queue);
        }
        let state = Arc::downgrade(self);
        queue.on_progress = Some(Box::new(move |queue| {
            if let Some(state) = state.upgrade() {
                refresh_published_snapshot(&state.published, queue);
            }
        }));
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
    pub(crate) fn publish(
        &self,
        queue: &Queue,
        observer: &Observer,
        poll: Option<PollSummary>,
        cycle: CycleStatus,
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
        self.published.rcu(|current| {
            let mut next = (**current).clone();
            next.snapshot = Some(Arc::clone(&snapshot));
            next.budget = Some(Arc::clone(&budget));
            // A cycle that recorded no poll (skipped, throttled,
            // failed) keeps the last cycle's poll: the dashboard shows
            // the last poll that ran, not a blank for a cycle that did
            // not poll.
            if let Some(poll) = &poll {
                next.poll = Some(poll.clone());
            }
            next.cycle = cycle.clone();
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
    pub(crate) fn mark_cycle_started(&self, at: u64) {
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

    /// Read the last published dashboard state, if any: a
    /// lock-free load of the latest publication, so a read never
    /// blocks on a publish — or 503s because one is in flight.
    /// `None` only when nothing was ever published: the caller
    /// falls back to the per-request take, and only then to 503.
    pub(crate) fn read_published(&self) -> Option<PublishedRead> {
        let published = self.published.load_full();
        let snapshot = published.snapshot.clone()?;
        let budget = published.budget.clone()?;
        Some(PublishedRead {
            snapshot,
            budget,
            cycle: published.cycle.clone(),
            poll: published.poll.clone(),
        })
    }
}

/// Decisions and worker progress advance only the queue. RCU preserves
/// concurrent cycle markers and pins SR usage to the stored budget day.
fn refresh_published_snapshot(published: &ArcSwap<PublishedState>, queue: &Queue) {
    let now = now_unix();
    published.rcu(|current| {
        let budget_at = current.budget.as_ref().map_or(now, |budget| budget.at);
        let snapshot = Arc::new(QueueSnapshot::for_budget(queue, now, budget_at));
        let mut next = (**current).clone();
        next.snapshot = Some(snapshot);
        Arc::new(next)
    });
}

/// The shared reload discipline for the per-request caches: the
/// mtime at the last good load and the last load failure. A reload
/// runs only when the file changed since the last load; a
/// missing/unreadable file has no mtime and reloads on every
/// request, with the failure logged once per distinct error
/// instead of once per request. The gate is the mechanics only:
/// what a cache serves on failure is its own policy.
#[derive(Default)]
struct ReloadGate {
    mtime: Option<SystemTime>,
    last_error: Option<String>,
}

impl ReloadGate {
    /// True when `current` is a different mtime from the last good
    /// load, or when either side has no mtime to compare: without
    /// a mtime the file cannot be proven unchanged, so the caller
    /// reloads.
    fn stale(&self, current: Option<SystemTime>) -> bool {
        match (current, self.mtime) {
            (Some(current), Some(last)) => current != last,
            _ => true,
        }
    }

    /// True when `current` matches the mtime of the last good
    /// load exactly, including both missing: a successful load
    /// with no mtime (a missing config file, the default config)
    /// caches like any other unchanged file. The scan cache uses
    /// this; `stale` treats unknown as changed, which is right
    /// for the config failure path but would rescan a
    /// missing-config scan on every request.
    fn unchanged(&self, current: Option<SystemTime>) -> bool {
        self.mtime == current
    }

    /// Record a good load at `mtime`: the gate stops reloading
    /// until the file changes, and forgets the last failure.
    fn note_success(&mut self, mtime: Option<SystemTime>) {
        self.mtime = mtime;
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
/// last config-load error. A failed reload falls back to the
/// defaults, like the status path, and records the error for the
/// panel warning — a broken config never silently keeps serving
/// stale values.
#[derive(Default)]
struct ConfigCache {
    gate: ReloadGate,
    config_error: Option<String>,
}

impl ConfigCache {
    /// The recorded config-load error, if the last load failed.
    fn config_error(&self) -> Option<&str> {
        self.config_error.as_deref()
    }

    /// Reload `config` from `path` when the file changed since
    /// the last load.
    fn reload_if_stale(&mut self, path: &str, config: &mut Config) {
        let mtime = std::fs::metadata(path)
            .and_then(|metadata| metadata.modified())
            .ok();
        if !self.gate.stale(mtime) {
            return;
        }
        match load_config(path) {
            Ok(reloaded) => {
                *config = reloaded;
                self.gate.note_success(mtime);
                self.config_error = None;
            }
            Err(e) => {
                let message = e.to_string();
                if self.gate.note_failure(&message) {
                    eprintln!(
                        "freshcrab-ui: config reload failed: {}, falling back to defaults",
                        sanitize_for_log(&message)
                    );
                }
                *config = Config::default();
                self.config_error = Some(message);
            }
        }
    }
}

/// The per-request instance-scan cache: a reload gate plus the
/// last scan. The scan runs only when the geectl config file
/// changed since the last scan; the mtime is compared by equality,
/// so a missing config file (no mtime, default config) caches like
/// any other unchanged file, while a file appearing later still
/// rescans. Last-good on failure: a failed rescan keeps serving
/// the last scan and rescans on the next request, with the failure
/// logged once per distinct error instead of once per request,
/// and a request before any good scan renders the warning.
/// The scan also reads credentials from the process environment,
/// which does not change mid-process; the file mtime is what the
/// cache keys on.
#[derive(Default)]
struct ScanCache {
    gate: ReloadGate,
    scan: Option<Arc<InstanceScan>>,
}

impl ScanCache {
    /// The scan for this request: the cached scan when the geectl
    /// config file is unchanged since the last scan, a fresh scan
    /// otherwise.
    fn current(&mut self) -> Option<Arc<InstanceScan>> {
        let mtime = geectl_config::config_path()
            .ok()
            .and_then(|path| std::fs::metadata(path).and_then(|m| m.modified()).ok());
        self.current_with(mtime)
    }

    /// The scan for a given geectl config mtime, so tests pin the
    /// caching without touching the real config file.
    fn current_with(&mut self, mtime: Option<SystemTime>) -> Option<Arc<InstanceScan>> {
        // Equality, not stale: a missing config file has no
        // mtime, and a successful scan with mtime None (the
        // default config) caches like any other unchanged file.
        // stale treats unknown as changed, which is right for the
        // ConfigCache failure path but would rescan here on every
        // request.
        if self.scan.is_some() && self.gate.unchanged(mtime) {
            return self.scan.clone();
        }
        match enumerate_instances() {
            Ok(scan) => {
                self.gate.note_success(mtime);
                self.scan = Some(Arc::new(scan));
            }
            Err(e) => {
                let message = e.to_string();
                if self.gate.note_failure(&message) {
                    eprintln!(
                        "freshcrab-ui: instance scan failed: {}",
                        sanitize_for_log(&message)
                    );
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
/// now; the caller answers 503, retry after the cycle, matching
/// the snapshot discipline (`take_cached`).
fn try_lock_queue(queue: &Mutex<Queue>) -> Option<MutexGuard<'_, Queue>> {
    match queue.try_lock() {
        Ok(guard) => Some(guard),
        Err(TryLockError::Poisoned(poisoned)) => Some(poisoned.into_inner()),
        Err(TryLockError::WouldBlock) => None,
    }
}

/// Lock the shared queue for a mutation, or answer 503: the one
/// lock-or-refuse rule the mutation handlers read (`handle_decide`,
/// `handle_review_decide`). A held lock logs the refused target
/// and answers 503, retry after the cycle — never blocking on a
/// cycle that runs for minutes (see `try_lock_queue`).
fn lock_queue_or_503<'a>(
    queue: &'a Mutex<Queue>,
    target_desc: &str,
) -> Result<MutexGuard<'a, Queue>, Response> {
    match try_lock_queue(queue) {
        Some(guard) => Ok(guard),
        None => {
            eprintln!(
                "freshcrab-ui: {target_desc} refused: queue locked by a cycle, retry after the cycle"
            );
            Err(Response::service_unavailable(
                true,
                "queue locked by a cycle, retry after the cycle",
            ))
        }
    }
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

/// Spawn the dashboard server thread, bound once at startup to
/// `bind:port`. The thread starts from the daemon's already-loaded
/// config (`initial`) and reloads it per request for the
/// kill-switch banner and the effective priorities; the bind and
/// the port are startup-only, since the listener is bound once.
/// Seeding from the loaded config (rather than the defaults)
/// means the first request already renders the real priorities
/// and kill-switch state, even if the config file is unreadable
/// at that moment. A bind failure is fatal: the daemon exits 1,
/// since startup requires the port — the dashboard is not
/// optional.
pub(crate) fn spawn_ui_server(
    state: Arc<UiState>,
    bind: &str,
    port: u16,
    initial: Config,
) -> std::io::Result<JoinHandle<()>> {
    // Parse the bind as an IP literal and build the socket
    // address from it: formatting "{bind}:{port}" breaks IPv6
    // ("::1:8080" is not a valid socket address — v6 needs
    // "[::1]:8080"), so a `ui_bind` of `::1` could never bind.
    // Config load already rejects non-IP binds; this parse is the
    // defence for any other caller.
    let ip: IpAddr = bind
        .parse()
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e))?;
    let addr = SocketAddr::new(ip, port);
    let listener = TcpListener::bind(addr)?;
    // The dashboard has no authentication: a bind that is not
    // loopback exposes the queue to whoever can reach it, so it
    // logs a warning at startup rather than failing silently.
    if !ip.is_loopback() {
        eprintln!(
            "freshcrab-ui: WARNING: listening on {addr}, which is not loopback — the dashboard has no authentication, so anyone who can reach it can read the queue"
        );
    }
    eprintln!("freshcrab-ui: listening on {addr}");
    let handle = thread::Builder::new()
        .name("freshcrab-ui".to_string())
        .spawn(move || {
            let result = catch_unwind(AssertUnwindSafe(|| serve(listener, state, initial)));
            if result.is_err() {
                eprintln!(
                    "freshcrab-ui: server thread panicked, dashboard down (daemon continues)"
                );
            }
        })?;
    Ok(handle)
}

/// Whether an accept failure is worth logging: the first one
/// always, then at most once a second, so a persistent failure
/// (e.g. EMFILE) cannot flood stderr at the 10ms backoff rate.
fn accept_log_due(last: Option<Instant>) -> bool {
    last.is_none_or(|at| at.elapsed() >= Duration::from_secs(1))
}

/// The accept loop: one connection at a time, each behind socket
/// timeouts and a panic boundary, so a bad client or a handler
/// panic drops that connection, never the loop.
fn serve(listener: TcpListener, state: Arc<UiState>, initial: Config) {
    let mut fallback = FallbackCache::default();
    let mut config = initial;
    let mut last_accept_log: Option<Instant> = None;
    let mut config_cache = ConfigCache::default();
    let mut scan_cache = ScanCache::default();
    for stream in listener.incoming() {
        let mut stream = match stream {
            Ok(stream) => stream,
            Err(e) => {
                // A persistent accept failure (e.g. EMFILE) must not
                // busy-loop the thread — or flood the log: log the
                // cause at most once a second, back off briefly,
                // and retry.
                if accept_log_due(last_accept_log) {
                    eprintln!(
                        "freshcrab-ui: accept failed ({}), backing off",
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
            eprintln!("freshcrab-ui: handler panic, connection dropped");
        }
    }
}

/// One connection: read the request, snapshot the queue, reload
/// the config when the file changed (defaults on failure),
/// route, respond.
fn handle_connection(
    stream: &mut TcpStream,
    state: &UiState,
    fallback: &mut FallbackCache,
    config: &mut Config,
    config_cache: &mut ConfigCache,
    scan_cache: &mut ScanCache,
) {
    let deadline = Instant::now() + Duration::from_secs(CONNECTION_TIMEOUT_SECS);
    let response = match read_request(
        &mut DeadlineReader {
            inner: &mut *stream,
            deadline,
        },
        deadline,
    ) {
        Ok(request) => {
            if request.path == "/api/item/log" {
                // A poll can retry the same cursor if its socket is full.
                if stream.set_nonblocking(true).is_err() {
                    return;
                }
                let snapshot = state
                    .read_published()
                    .map(|p| p.snapshot)
                    .or_else(|| snapshot_for_at(&state.queue, &mut fallback.queue, now_unix()));
                let response = match snapshot {
                    Some(snapshot) => item_log::handle(&snapshot, &request),
                    None => Response::service_unavailable(
                        true,
                        "no queue snapshot yet, try again after the first cycle",
                    ),
                };
                respond(stream, &response);
                return;
            }
            // The published state first: the daemon seeds it at
            // startup and re-publishes at each cycle end, so a
            // read renders the daemon's state as-is even while a
            // cycle holds the queue lock. The load is lock-free,
            // so a read racing a publish serves the latest
            // complete publication — never a 503 for contention,
            // not even the first GET. Only a UiState that was
            // never seeded falls back to the per-request take —
            // and 503s when that yields nothing either.
            let dashboard = match state.read_published() {
                Some(published) => DashboardSnapshot {
                    snapshot: published.snapshot,
                    budget: published.budget,
                    cycle: published.cycle,
                    poll: published.poll,
                },
                None => match fallback.take(state, now_unix()) {
                    Ok(dashboard) => dashboard,
                    Err(message) => {
                        respond(
                            stream,
                            &Response::service_unavailable(
                                is_api_target(Some(&request.path)),
                                message,
                            ),
                        );
                        return;
                    }
                },
            };
            config_cache.reload_if_stale(&state.config_path, config);
            let panel =
                BudgetPanel::from_snapshots(&dashboard, config, config_cache.config_error());
            route(
                &request,
                &dashboard,
                &panel,
                config,
                &mut *scan_cache,
                &state.config_path,
                &state.queue,
                &state.published,
                state.dry_run_override,
                stream.peer_addr().ok(),
            )
        }
        Err(ParseError::Oversized(target)) => {
            Response::payload_too_large(is_api_target(target.as_deref()))
        }
        Err(ParseError::Malformed(target)) => {
            Response::bad_request(is_api_target(target.as_deref()))
        }
        Err(ParseError::Incomplete) => Response::bad_request(false),
    };
    respond(stream, &response);
}

#[derive(Default)]
struct FallbackCache {
    queue: Option<Arc<QueueSnapshot>>,
    budget: Option<Arc<BudgetTake>>,
    last_pair: Option<(Arc<QueueSnapshot>, Arc<BudgetTake>)>,
}

impl FallbackCache {
    fn take(&mut self, state: &UiState, now: u64) -> Result<DashboardSnapshot, &'static str> {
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
pub(crate) struct BudgetTake {
    snapshot: BudgetSnapshot,
    degraded: Option<String>,
    at: u64,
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
struct DashboardSnapshot {
    snapshot: Arc<QueueSnapshot>,
    budget: Arc<BudgetTake>,
    cycle: CycleStatus,
    poll: Option<PollSummary>,
}

/// One parsed HTTP request: the method, the path, the query
/// pairs, and the (optional) body. The body is read (and
/// rejected when over 64 KiB, `ParseError::Oversized`) whatever
/// the route: POST bodies reach the mutations, and a body on a
/// read route is ignored by the GET handler instead of leaving
/// unread bytes on the connection.
#[derive(Debug, PartialEq, Eq)]
struct HttpRequest {
    method: String,
    path: String,
    query: Vec<(String, String)>,
    body: Vec<u8>,
    /// The `Content-Type` header value, if one was sent
    /// (trimmed). Only the priority mutation reads it: a POST
    /// without `application/json` is refused (415), so a
    /// cross-origin text/plain body can never land the mutation.
    content_type: Option<String>,
}

/// Why a request could not be parsed: malformed (a bad request
/// line, a bad header, a non-UTF-8 head), oversized (past the
/// caps), or incomplete (the connection closed mid-request).
/// `Malformed` and `Oversized` carry the request target when the
/// request line parsed before the failure, so the error shape can
/// follow the path (`/api/*` errors are JSON); `None` is a
/// request whose line never parsed.
#[derive(Debug, PartialEq, Eq)]
enum ParseError {
    Malformed(Option<String>),
    Oversized(Option<String>),
    Incomplete,
}

/// Whether a request target names an `/api/*` route, for the
/// error shape: `/api/*` errors are JSON, page errors are text.
/// `None` is a request whose line never parsed — text.
fn is_api_target(target: Option<&str>) -> bool {
    target.is_some_and(|t| t.starts_with("/api/"))
}

/// A reader that bounds each read by the time left until the
/// connection deadline: the socket timeout for a read is the
/// smaller of the remaining time and CONNECTION_TIMEOUT_SECS, so
/// a read that starts just before the deadline cannot block for
/// a full timeout past it. The loop-top check in `read_request`
/// is the backstop for readers that ignore the timeout (the
/// test readers below).
struct DeadlineReader<'a> {
    inner: &'a mut TcpStream,
    deadline: Instant,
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
                    return Err(ParseError::Incomplete);
                }
            }
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
                ) =>
            {
                return Err(ParseError::Incomplete);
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
fn read_request<R: Read>(reader: &mut R, deadline: Instant) -> Result<HttpRequest, ParseError> {
    let mut head: Vec<u8> = Vec::new();
    let mut chunk = [0u8; 4096];
    let head_end = loop {
        if Instant::now() >= deadline {
            return Err(ParseError::Incomplete);
        }
        if head.len() > MAX_REQUEST_BYTES {
            return Err(ParseError::Oversized(None));
        }
        let n = read_chunk(reader, &mut chunk, deadline, None)?;
        if n == 0 {
            return Err(ParseError::Incomplete);
        }
        head.extend_from_slice(&chunk[..n]);
        if let Some(end) = find_subslice(&head, b"\r\n\r\n") {
            break end + 4;
        }
    };
    let (_, target, content_length, _) = parse_head(&head[..head_end])?;
    if content_length > MAX_BODY_BYTES {
        return Err(ParseError::Oversized(Some(target.clone())));
    }
    let mut body: Vec<u8> = head.split_off(head_end);
    while body.len() < content_length {
        if Instant::now() >= deadline {
            return Err(ParseError::Incomplete);
        }
        if body.len() > MAX_BODY_BYTES {
            return Err(ParseError::Oversized(Some(target.clone())));
        }
        let n = read_chunk(reader, &mut chunk, deadline, Some(target.clone()))?;
        if n == 0 {
            return Err(ParseError::Incomplete);
        }
        body.extend_from_slice(&chunk[..n]);
    }
    body.truncate(content_length);
    let mut bytes = head;
    bytes.extend_from_slice(&body);
    parse_request(&bytes)
}

/// Parse a complete request (head + body) from bytes: the
/// request line, the headers, the Content-Length body. The
/// tests pin this directly; `read_request` feeds it.
fn parse_request(bytes: &[u8]) -> Result<HttpRequest, ParseError> {
    let end = find_subslice(bytes, b"\r\n\r\n").ok_or(ParseError::Incomplete)?;
    let (method, target, expected, content_type) = parse_head(&bytes[..end + 4])?;
    if expected > MAX_BODY_BYTES {
        return Err(ParseError::Oversized(Some(target)));
    }
    let body = &bytes[end + 4..];
    if body.len() < expected {
        return Err(ParseError::Incomplete);
    }
    let (path, query) = match target.split_once('?') {
        Some((path, query)) => (path, query),
        None => (target.as_str(), ""),
    };
    Ok(HttpRequest {
        method,
        path: path.to_string(),
        query: parse_query(query),
        body: body[..expected].to_vec(),
        content_type,
    })
}

/// Parse the request line and the headers of one head (including
/// its trailing blank line): the method, the target, the
/// Content-Length (0 when absent), and the `Content-Type` header
/// value (None when absent). A duplicate Content-Length or
/// `Content-Type`, a non-numeric Content-Length, a bad version,
/// or a malformed line is a 400, never a guess: an ambiguous
/// header must not be resolved by picking one.
fn parse_head(bytes: &[u8]) -> Result<(String, String, usize, Option<String>), ParseError> {
    let text = std::str::from_utf8(bytes).map_err(|_| ParseError::Malformed(None))?;
    let mut lines = text.lines();
    let request_line = lines.next().ok_or(ParseError::Malformed(None))?;
    let mut parts = request_line.split(' ');
    let method = parts.next().ok_or(ParseError::Malformed(None))?;
    let target = parts.next().ok_or(ParseError::Malformed(None))?;
    let version = parts
        .next()
        .ok_or_else(|| ParseError::Malformed(Some(target.to_string())))?;
    if parts.next().is_some() || method.is_empty() || target.is_empty() {
        return Err(ParseError::Malformed(Some(target.to_string())));
    }
    if version != "HTTP/1.0" && version != "HTTP/1.1" {
        return Err(ParseError::Malformed(Some(target.to_string())));
    }
    let mut content_length: Option<usize> = None;
    let mut content_type: Option<String> = None;
    for line in lines {
        if line.is_empty() {
            // The blank line terminates the headers.
            break;
        }
        let (name, value) = line
            .split_once(':')
            .ok_or_else(|| ParseError::Malformed(Some(target.to_string())))?;
        if name.eq_ignore_ascii_case("content-length") {
            if content_length.is_some() {
                return Err(ParseError::Malformed(Some(target.to_string())));
            }
            let len = value
                .trim()
                .parse::<usize>()
                .map_err(|_| ParseError::Malformed(Some(target.to_string())))?;
            content_length = Some(len);
        } else if name.eq_ignore_ascii_case("content-type") {
            if content_type.is_some() {
                return Err(ParseError::Malformed(Some(target.to_string())));
            }
            content_type = Some(value.trim().to_string());
        }
    }
    Ok((
        method.to_string(),
        target.to_string(),
        content_length.unwrap_or(0),
        content_type,
    ))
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
fn parse_query(query: &str) -> Vec<(String, String)> {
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
pub(crate) fn encode_query_value(value: &str) -> String {
    utf8_percent_encode(value, NON_ALPHANUMERIC).to_string()
}

/// One HTTP response: the status, the content type, and the
/// body. Rendered as HTTP/1.1 with `Connection: close` — one
/// request per connection, no keep-alive.
struct Response {
    status: u16,
    reason: &'static str,
    content_type: &'static str,
    body: String,
}

impl Response {
    fn ok(content_type: &'static str, body: String) -> Self {
        Self {
            status: 200,
            reason: "OK",
            content_type,
            body,
        }
    }

    /// One JSON error body, built with `serde_json`: a message
    /// carrying a quote or a backslash can never break the shape
    /// (see `service_unavailable`). Every
    /// named error builds its JSON body here, never a hand-written
    /// literal.
    fn json_error_body(message: &str) -> String {
        serde_json::to_string(&serde_json::json!({ "error": message }))
            .expect("error value holds only a string, so serialization cannot fail")
    }

    /// One pretty-JSON dump: the value pretty-serialized, or `{}`
    /// when serialization fails. The item page full-record dumps and
    /// `Response::json` both read it, so the serialize-or-`{}` tail
    /// lives in one place.
    fn pretty_json(value: &impl Serialize) -> String {
        serde_json::to_string_pretty(value).unwrap_or_else(|_| "{}".to_string())
    }

    /// One JSON success response: the value pretty-serialized, or
    /// `{}` when serialization fails. Every `/api/*` success arm
    /// answers through here, so the serialize-or-`{}` tail lives
    /// in one place.
    fn json(value: &impl Serialize) -> Self {
        Self::ok("application/json", Self::pretty_json(value))
    }

    /// One error constructor. The error shape follows the path,
    /// like `not_found` and `method_not_allowed`: `/api/*` errors
    /// are JSON, page errors are HTML or text. `json` selects the
    /// JSON body (application/json); otherwise `page_body` is the
    /// page body, sent as text/html when it is HTML, text/plain
    /// otherwise. Every named error delegates here, so the branch
    /// and the page content-type contract live in one place.
    fn error(
        status: u16,
        reason: &'static str,
        json: bool,
        json_body: &str,
        page_body: &str,
    ) -> Self {
        let (content_type, body) = if json {
            ("application/json", format!("{json_body}\n"))
        } else if page_body.trim_start().starts_with("<!DOCTYPE html>") {
            ("text/html; charset=utf-8", format!("{page_body}\n"))
        } else {
            ("text/plain; charset=utf-8", format!("{page_body}\n"))
        };
        Self {
            status,
            reason,
            content_type,
            body,
        }
    }

    fn bad_request(json: bool) -> Self {
        Self::error(
            400,
            "Bad Request",
            json,
            &Self::json_error_body("bad request"),
            "bad request",
        )
    }

    /// A 400 for a query matching more than one item: distinct
    /// from `bad_request`, so an ambiguous lookup is never
    /// confused with a malformed one.
    fn ambiguous_item(json: bool) -> Self {
        Self::error(
            400,
            "Bad Request",
            json,
            &Self::json_error_body("ambiguous item"),
            "ambiguous item",
        )
    }

    fn not_found(json: bool) -> Self {
        Self::error(
            404,
            "Not Found",
            json,
            &Self::json_error_body("no such item"),
            "<!DOCTYPE html><html><body><h1>404 no such item</h1><p><a href=\"/\">back to the queue</a></p></body></html>",
        )
    }

    /// A 404 for an unknown route: distinct from `not_found`, so
    /// a bad path is never confused with a valid lookup that
    /// missed ("no such route" vs "no such item").
    fn not_found_route(json: bool) -> Self {
        Self::error(
            404,
            "Not Found",
            json,
            &Self::json_error_body("no such route"),
            "<!DOCTYPE html><html><body><h1>404 no such route</h1><p><a href=\"/\">back to the queue</a></p></body></html>",
        )
    }

    fn method_not_allowed(json: bool) -> Self {
        Self::error(
            405,
            "Method Not Allowed",
            json,
            &Self::json_error_body("method not allowed, use GET"),
            "method not allowed, use GET",
        )
    }

    /// A 405 for a POST-only route: the message names POST, so a
    /// GET against the mutation is never told to use GET.
    fn method_not_allowed_post(json: bool) -> Self {
        Self::error(
            405,
            "Method Not Allowed",
            json,
            &Self::json_error_body("method not allowed, use POST"),
            "method not allowed, use POST",
        )
    }

    /// A 415 for a mutation whose body is not JSON: the message
    /// names the required content type, so a refused text/plain
    /// body is never confused with a malformed one.
    fn unsupported_media_type(json: bool) -> Self {
        Self::error(
            415,
            "Unsupported Media Type",
            json,
            &Self::json_error_body("unsupported media type, use application/json"),
            "unsupported media type, use application/json",
        )
    }

    /// A 403 for a mutation refused by the auth rule: loopback
    /// only, nothing else.
    fn forbidden(json: bool) -> Self {
        Self::error(
            403,
            "Forbidden",
            json,
            &Self::json_error_body("forbidden"),
            "forbidden",
        )
    }

    /// A 500 for a mutation the server could not store: the
    /// detail goes to stderr, never into the response — the store
    /// error can name config content.
    fn internal_error(json: bool) -> Self {
        Self::error(
            500,
            "Internal Server Error",
            json,
            &Self::json_error_body("internal error"),
            "internal error",
        )
    }

    fn payload_too_large(json: bool) -> Self {
        Self::error(
            413,
            "Payload Too Large",
            json,
            &Self::json_error_body("request too large"),
            "request too large",
        )
    }

    fn service_unavailable(json: bool, message: &str) -> Self {
        Self::error(
            503,
            "Service Unavailable",
            json,
            &Self::json_error_body(message),
            message,
        )
    }

    fn render(&self) -> String {
        format!(
            "HTTP/1.1 {} {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            self.status,
            self.reason,
            self.content_type,
            self.body.len(),
            self.body
        )
    }
}

/// Write one response to a stream. Generic over `Write` so tests
/// capture the bytes instead of binding a socket.
fn respond<W: Write>(writer: &mut W, response: &Response) {
    let _ = writer.write_all(response.render().as_bytes());
    let _ = writer.flush();
}

/// Whether a mutation request is authorized (§2.7): loopback
/// only. There is no token: a non-loopback peer is refused
/// whatever it presents, and an unknown peer (None) counts as
/// non-loopback.
fn mutation_authorized(remote: Option<SocketAddr>) -> bool {
    remote.is_some_and(|addr| addr.ip().is_loopback())
}

/// Parse the priority body: `{"handle": ..., "priority": ...}`
/// with both fields present strings. Anything else — malformed
/// JSON, missing or mistyped fields — is a 400, never a guess.
fn parse_priority_body(body: &[u8]) -> Option<(String, String)> {
    let value: serde_json::Value = serde_json::from_slice(body).ok()?;
    let object = value.as_object()?;
    let handle = object.get("handle")?.as_str()?.to_string();
    let priority = object.get("priority")?.as_str()?.to_string();
    Some((handle, priority))
}

/// Whether a `Content-Type` header value names JSON: the media
/// type before any `;` parameters, case-insensitive. A missing
/// header is not JSON.
fn is_json_content_type(value: Option<&str>) -> bool {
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
            reviews
                .iter()
                .find(|record| record.reference == handle)
                .map(|record| {
                    if record.hotfix {
                        Priority::Hotfix
                    } else {
                        Priority::Routine
                    }
                })
        })
}

/// The priority mutation (§2.6): `POST /api/priority
/// {handle, priority}` stores a priority override through the
/// same `config::set_priority_override` the CLI uses — one path,
/// not two. Auth (§2.7) runs before the body is parsed: loopback
/// only, else 403 + log. After auth, a POST whose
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
) -> Response {
    let remote_str = remote
        .map(|addr| addr.to_string())
        .unwrap_or_else(|| "unknown".to_string());
    if !mutation_authorized(remote) {
        eprintln!("freshcrab-ui: refused priority mutation from {remote_str} (not loopback)");
        return Response::forbidden(true);
    }
    if !is_json_content_type(request.content_type.as_deref()) {
        eprintln!(
            "freshcrab-ui: refused priority mutation from {remote_str} (content type is not application/json)"
        );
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
            eprintln!(
                "freshcrab-ui: priority update failed for {}: {}",
                sanitize_for_log(&handle),
                sanitize_for_log(&e.to_string())
            );
            return Response::internal_error(true);
        }
    };
    // The override wins, so the read-back confirmation inside
    // `set_priority_override` is the effective confirmation:
    // the handle now dispatches as the stored priority.
    let mut body = serde_json::json!({
        "handle": handle,
        "priority": stored.as_str(),
        "effective": stored.as_str(),
        "next_cycle_within_secs": config.planner.poll_interval_seconds,
    });
    if unknown {
        body["warning"] = serde_json::json!("no current item matches this handle");
    }
    eprintln!(
        "freshcrab-ui: priority {}: {old} -> {} from {remote_str}{}",
        sanitize_for_log(&handle),
        stored.as_str(),
        if unknown {
            " (unknown handle: no current item matches)"
        } else {
            ""
        }
    );
    Response::json(&body)
}

/// One required body field: a present non-empty string.
/// Whitespace-only is empty: a decision with no text in it
/// records nothing.
fn required_body_field(
    object: &serde_json::Map<String, serde_json::Value>,
    key: &str,
) -> Option<String> {
    object
        .get(key)
        .and_then(|value| value.as_str())
        .filter(|value| !value.trim().is_empty())
        .map(str::to_string)
}

/// The parsed decide body (see `parse_decide_body`).
struct DecideBody {
    package: String,
    fingerprint: String,
    decision: String,
    decided_by: String,
    review_event_id: Option<String>,
    snapshot_hash: Option<String>,
}

/// Parse the decide body: `{"package", "fingerprint",
/// "decision", "decided_by"}` plus the optional approval-evidence
/// pair `{"review_event_id", "snapshot_hash"}`. All four required
/// fields must be present non-empty strings; the optional pair
/// travels together (one without the other is malformed, like the
/// CLI's refusal), and a present-but-mistyped optional field is
/// malformed too. Anything else — malformed JSON, a missing or
/// mistyped required field — is a 400, never a guess.
fn parse_decide_body(body: &[u8]) -> Option<DecideBody> {
    let value: serde_json::Value = serde_json::from_slice(body).ok()?;
    let object = value.as_object()?;
    let package = required_body_field(object, "package")?;
    let fingerprint = required_body_field(object, "fingerprint")?;
    let decision = required_body_field(object, "decision")?;
    let decided_by = required_body_field(object, "decided_by")?;
    let optional = |key: &str| -> Option<Option<String>> {
        match object.get(key) {
            None => Some(None),
            Some(value) => value.as_str().map(|text| Some(text.to_string())),
        }
    };
    let review_event_id = optional("review_event_id")?;
    let snapshot_hash = optional("snapshot_hash")?;
    if review_event_id.is_some() != snapshot_hash.is_some() {
        return None;
    }
    Some(DecideBody {
        package,
        fingerprint,
        decision,
        decided_by,
        review_event_id,
        snapshot_hash,
    })
}

/// The decisions interface (§2.11): `POST /api/decide
/// {package, fingerprint, decision, decided_by,
/// review_event_id?, snapshot_hash?}` records a human decision
/// through the exact CLI `decide` sequence — the same
/// `HandoffDecision`, the same graduation branch
/// (`record_graduation_decision`) and handoff branch
/// (`record_handoff_decision`) on the daemon's live queue, the
/// same save after a successful act — no new decision kinds, no
/// second path. A successful save refreshes the published
/// snapshot, so the next GET reads the decision back instead of
/// the pre-decision publication. Auth (§2.7) runs before the
/// body is parsed:
/// loopback only, else 403 + log. After auth, a POST
/// whose `Content-Type` is not `application/json` is refused
/// with 415, before the body is parsed. The response names the
/// outcome the CLI reports — `unparked`,
/// `testing-review-approved`, `forward-approved`, `recorded`,
/// `graduated`, `graduation-recorded` (or `would-record` /
/// `would-graduate` / `would-record-graduation` in dry-run,
/// where the decision validates but nothing is written) — plus
/// whether it was recorded and the next-cycle bound. When the
/// daemon holds the queue lock for a cycle, the decide answers
/// 503, retry after the cycle, instead of blocking on it. A
/// package with nothing to decide on is 404; a decision the
/// recorders refuse (Hotfix, fingerprint mismatch, already
/// graduated, not
/// eligible) is 400 with the reason on stderr, never in the
/// response. Each decision is logged to stderr (package,
/// decision, outcome, remote address). A
/// store failure is a 500 with the detail on stderr, never in
/// the response.
fn handle_decide(
    request: &HttpRequest,
    queue: &Mutex<Queue>,
    published: &ArcSwap<PublishedState>,
    config: &Config,
    dry_run_override: Option<bool>,
    remote: Option<SocketAddr>,
) -> Response {
    let remote_str = remote
        .map(|addr| addr.to_string())
        .unwrap_or_else(|| "unknown".to_string());
    if !mutation_authorized(remote) {
        eprintln!("freshcrab-ui: refused decide mutation from {remote_str} (not loopback)");
        return Response::forbidden(true);
    }
    if !is_json_content_type(request.content_type.as_deref()) {
        eprintln!(
            "freshcrab-ui: refused decide mutation from {remote_str} (content type is not application/json)"
        );
        return Response::unsupported_media_type(true);
    }
    let Some(body) = parse_decide_body(&request.body) else {
        return Response::bad_request(true);
    };
    // The effective dry-run is the daemon loop's formula
    // (override-or-config): the recorders gate on it, so a
    // dry-run decision validates and reports would-do like the
    // CLI instead of writing.
    let dry_run = DryRun::new(effective_dry_run(dry_run_override, config.dry_run));
    let record = HandoffDecision::new(
        &body.fingerprint,
        &body.decision,
        &body.decided_by,
        body.review_event_id.clone(),
        body.snapshot_hash.clone(),
    );
    // The decide must never block on a cycle: the daemon holds
    // the lock for the whole of a cycle, which runs for minutes,
    // and `serve` is a sequential accept loop — a blocking wait
    // here would stall the entire dashboard and hang the client.
    // A held lock is 503, retry after the cycle, matching the
    // snapshot discipline.
    let mut locked = match lock_queue_or_503(
        queue,
        &format!("decide for {}", sanitize_for_log(&body.package)),
    ) {
        Ok(locked) => locked,
        Err(response) => return response,
    };
    // Nothing to decide on: no entry for the package and no held
    // forward answering the fingerprint — 404, like the item
    // lookup, instead of the recorder's no-entry 400. The check
    // is package-wide, not `find`: `find` matches only the
    // empty instance, while the recorders match by package across
    // instances (`decidable_entry`), so a Hotfix-only package must
    // reach the recorder's 400, not this 404.
    let decidable = locked
        .entries()
        .iter()
        .any(|entry| entry.package == body.package)
        || locked
            .reviews()
            .iter()
            .any(|record| record.answers_forward_decision(&body.package, &body.fingerprint));
    if !decidable {
        return Response::not_found(true);
    }
    let rollback = (!dry_run.enabled()).then(|| locked.decision_rollback());
    // The CLI decide sequence, verbatim: a graduation fingerprint
    // takes the graduation branch, anything else the handoff
    // branch — including the forward fallback inside the
    // recorder and the approved-entry / approved-forward reads
    // for the report.
    let outcome = if body.fingerprint == testing_graduation_fingerprint_for(&body.package) {
        match locked.record_graduation_decision(
            &body.package,
            record,
            config.testing_graduate_after,
            &dry_run,
        ) {
            Ok(graduated) => {
                if dry_run.enabled() {
                    if body.decision.trim().eq_ignore_ascii_case("approve") {
                        "would-graduate"
                    } else {
                        "would-record-graduation"
                    }
                } else if graduated {
                    "graduated"
                } else {
                    "graduation-recorded"
                }
            }
            Err(e) => {
                eprintln!(
                    "freshcrab-ui: decide failed for {}: {}",
                    sanitize_for_log(&body.package),
                    sanitize_for_log(&e.to_string())
                );
                return Response::bad_request(true);
            }
        }
    } else {
        match locked.record_handoff_decision(&body.package, record, &dry_run) {
            Ok(unparked) => {
                if dry_run.enabled() {
                    "would-record"
                } else if unparked {
                    "unparked"
                } else if locked
                    .find(&body.package)
                    .is_some_and(|entry| entry.testing_review_approved())
                {
                    "testing-review-approved"
                } else if locked.reviews().iter().any(|record| {
                    record.status != "terminal"
                        && record.testing_review_approved()
                        && record.answers_forward_decision(&body.package, &body.fingerprint)
                }) {
                    "forward-approved"
                } else {
                    "recorded"
                }
            }
            Err(e) => {
                eprintln!(
                    "freshcrab-ui: decide failed for {}: {}",
                    sanitize_for_log(&body.package),
                    sanitize_for_log(&e.to_string())
                );
                return Response::bad_request(true);
            }
        }
    };
    // The CLI saves after a successful decide unconditionally;
    // in dry-run the save is a no-op, so the would-do writes
    // nothing.
    if let Err(e) = locked.save(&dry_run) {
        if let Some(rollback) = rollback {
            rollback(&mut locked);
        }
        eprintln!(
            "freshcrab-ui: decide save failed for {}: {}",
            sanitize_for_log(&body.package),
            sanitize_for_log(&e.to_string())
        );
        return Response::internal_error(true);
    }
    // The save landed: refresh the published snapshot so the
    // next GET reads the decision back instead of the
    // pre-decision publication. In dry-run nothing was recorded
    // (the save is a no-op), so the publication already matches.
    if !dry_run.enabled() {
        refresh_published_snapshot(published, &locked);
    }
    let recorded = !dry_run.enabled();
    eprintln!(
        "freshcrab-ui: decide {}: {} ({outcome}) from {remote_str}{}",
        sanitize_for_log(&body.package),
        sanitize_for_log(&body.decision),
        if recorded {
            ""
        } else {
            " (dry-run: not recorded)"
        }
    );
    Response::json(&serde_json::json!({
        "package": body.package,
        "fingerprint": body.fingerprint,
        "decision": body.decision,
        "decided_by": body.decided_by,
        "outcome": outcome,
        "recorded": recorded,
        "dry_run": dry_run.enabled(),
        "next_cycle_within_secs": config.planner.poll_interval_seconds,
    }))
}

/// Parse the review-decide body: `{"instance", "reference",
/// "decision"}` with all three present non-empty strings.
/// Anything else — malformed JSON, missing or mistyped fields —
/// is a 400, never a guess.
fn parse_review_decide_body(body: &[u8]) -> Option<(String, String, String)> {
    let value: serde_json::Value = serde_json::from_slice(body).ok()?;
    let object = value.as_object()?;
    Some((
        required_body_field(object, "instance")?,
        required_body_field(object, "reference")?,
        required_body_field(object, "decision")?,
    ))
}

/// The decisions interface (§2.11) for review records: `POST
/// /api/review-decide {instance, reference, decision}` records
/// a human decision through the exact `--review-decide`
/// sequence — the same `ReviewQueue::record_human_decision` the
/// CLI uses, the same save after a successful record, and the
/// published snapshot refreshed after the save, so the next GET
/// reads the decision back. The decision must be one of
/// `approved` / `declined` /
/// `dismissed` (the recorder's vocabulary); anything else is a
/// 400, and a record that does not exist is a 404, like the
/// CLI's "no review record" exit. When the daemon holds the
/// queue lock for a cycle, the handler answers 503, retry after
/// the cycle, instead of blocking on it. Auth (§2.7), content
/// type, and the audit line follow the decide endpoint.
/// `record_human_decision` has no dry-run gate — it mutates
/// unconditionally, and the CLI is safe only because the process
/// exits — so in dry-run this handler validates without calling
/// it: the daemon's in-memory queue lives on, and a would-do
/// must not move it.
fn handle_review_decide(
    request: &HttpRequest,
    queue: &Mutex<Queue>,
    published: &ArcSwap<PublishedState>,
    config: &Config,
    dry_run_override: Option<bool>,
    remote: Option<SocketAddr>,
) -> Response {
    let remote_str = remote
        .map(|addr| addr.to_string())
        .unwrap_or_else(|| "unknown".to_string());
    if !mutation_authorized(remote) {
        eprintln!("freshcrab-ui: refused review-decide mutation from {remote_str} (not loopback)");
        return Response::forbidden(true);
    }
    if !is_json_content_type(request.content_type.as_deref()) {
        eprintln!(
            "freshcrab-ui: refused review-decide mutation from {remote_str} (content type is not application/json)"
        );
        return Response::unsupported_media_type(true);
    }
    let Some((instance, reference, decision)) = parse_review_decide_body(&request.body) else {
        return Response::bad_request(true);
    };
    let dry_run = DryRun::new(effective_dry_run(dry_run_override, config.dry_run));
    // Never block on a cycle (see `handle_decide`): a held lock
    // is 503, retry after the cycle.
    let mut locked = match lock_queue_or_503(
        queue,
        &format!(
            "review-decide for {} on {}",
            sanitize_for_log(&reference),
            sanitize_for_log(&instance)
        ),
    ) {
        Ok(locked) => locked,
        Err(response) => return response,
    };
    if dry_run.enabled() {
        // Validate without mutating (see the doc comment): the
        // decision vocabulary is the recorder's, and the record
        // must exist — a would-do for a missing record errors
        // like the live path.
        if !HUMAN_DECISIONS.contains(&decision.as_str()) {
            eprintln!(
                "freshcrab-ui: review-decide failed for {} on {}: invalid human decision {} (expected one of {})",
                sanitize_for_log(&reference),
                sanitize_for_log(&instance),
                sanitize_for_log(&decision),
                HUMAN_DECISIONS.join(", ")
            );
            return Response::bad_request(true);
        }
        let exists = ReviewQueue::new(&mut locked)
            .find(&instance, &reference)
            .is_some();
        if !exists {
            return Response::not_found(true);
        }
        eprintln!(
            "freshcrab-ui: review-decide {} on {}: {} (would-record, dry-run: not recorded) from {remote_str}",
            sanitize_for_log(&reference),
            sanitize_for_log(&instance),
            sanitize_for_log(&decision)
        );
        return Response::json(&serde_json::json!({
            "instance": instance,
            "reference": reference,
            "decision": decision,
            "outcome": "would-record",
            "recorded": false,
            "dry_run": true,
            "next_cycle_within_secs": config.planner.poll_interval_seconds,
        }));
    }
    let rollback = locked.decision_rollback();
    let mut records = ReviewQueue::new(&mut locked);
    match records.record_human_decision(&instance, &reference, &decision) {
        Ok(true) => {
            // The save landed (this arm is live-only: dry-run
            // returns earlier): refresh the published snapshot
            // so the next GET reads the decision back instead of
            // the pre-decision publication.
            let saved = records.save(&dry_run);
            drop(records);
            if let Err(e) = saved {
                rollback(&mut locked);
                eprintln!(
                    "freshcrab-ui: review-decide save failed for {} on {}: {}",
                    sanitize_for_log(&reference),
                    sanitize_for_log(&instance),
                    sanitize_for_log(&e.to_string())
                );
                return Response::internal_error(true);
            }
            refresh_published_snapshot(published, &locked);
            eprintln!(
                "freshcrab-ui: review-decide {} on {}: {} (recorded) from {remote_str}",
                sanitize_for_log(&reference),
                sanitize_for_log(&instance),
                sanitize_for_log(&decision)
            );
            Response::json(&serde_json::json!({
                "instance": instance,
                "reference": reference,
                "decision": decision,
                "outcome": "recorded",
                "recorded": true,
                "dry_run": false,
                "next_cycle_within_secs": config.planner.poll_interval_seconds,
            }))
        }
        Ok(false) => Response::not_found(true),
        Err(e) => {
            eprintln!(
                "freshcrab-ui: review-decide failed for {} on {}: {}",
                sanitize_for_log(&reference),
                sanitize_for_log(&instance),
                sanitize_for_log(&e.to_string())
            );
            Response::bad_request(true)
        }
    }
}

/// Route one request (§2.2): `GET /` is the dashboard, `GET
/// /api/queue` the same list as JSON, `GET /api/budget` the
/// budget panel as JSON, `GET /item?...` and `GET /api/item?...`
/// one item as HTML or JSON, `GET /activity` the activity page
/// and `GET /api/activity` the same stats as JSON, `POST
/// /api/decide` and `POST /api/review-decide` the human
/// decisions (§2.11) through the CLI sequence.
/// The path is matched
/// first: an unknown path is 404 whatever the method, a known
/// path with the wrong method is 405 (the mutations take POST
/// only, everything else GET only). A route 404 and an item
/// 404 are different errors ("no such route" vs "no such item").
/// The error shape follows the path: `/api/*` errors are JSON,
/// page errors are HTML or text. `config_path` is the config file
/// the mutation writes; `queue` is the live queue the decide
/// mutations act on, `dry_run_override` the daemon's startup
/// dry-run override for them; `remote` is the peer address for
/// the mutation's auth rule and audit line (None when unknown —
/// treated as non-loopback, so it is refused). The mutation's
/// inputs ride as parameters so tests pin them without touching
/// the process environment.
#[allow(clippy::too_many_arguments)]
fn route(
    request: &HttpRequest,
    dashboard: &DashboardSnapshot,
    panel: &BudgetPanel,
    config: &Config,
    scan_cache: &mut ScanCache,
    config_path: &str,
    queue: &Mutex<Queue>,
    published: &ArcSwap<PublishedState>,
    dry_run_override: Option<bool>,
    remote: Option<SocketAddr>,
) -> Response {
    let json = is_api_target(Some(&request.path));
    let snapshot = &dashboard.snapshot;
    // The path is matched before the method: POST to an unknown
    // path is a 404 (there is no such route), not a 405.
    if !matches!(
        request.path.as_str(),
        "/" | "/api/queue"
            | "/budget"
            | "/api/budget"
            | "/item"
            | "/api/item"
            | "/api/item/log"
            | "/activity"
            | "/api/activity"
            | "/api/priority"
            | "/api/decide"
            | "/api/review-decide"
    ) {
        return Response::not_found_route(json);
    }
    if request.path == "/api/priority" {
        if request.method != "POST" {
            return Response::method_not_allowed_post(json);
        }
        return handle_priority(request, snapshot, queue, config, config_path, remote);
    }
    if request.path == "/api/decide" {
        if request.method != "POST" {
            return Response::method_not_allowed_post(json);
        }
        return handle_decide(request, queue, published, config, dry_run_override, remote);
    }
    if request.path == "/api/review-decide" {
        if request.method != "POST" {
            return Response::method_not_allowed_post(json);
        }
        return handle_review_decide(request, queue, published, config, dry_run_override, remote);
    }
    if request.method != "GET" {
        return Response::method_not_allowed(json);
    }
    match request.path.as_str() {
        "/" => {
            // The orphaned section needs the set of instances
            // still configured: the scan reads the geectl config
            // file, never the forges. The scan is cached on the
            // geectl config mtime (see ScanCache): a failed
            // rescan keeps the last scan, and only a request
            // before any good scan renders a warning in that
            // section, not a failed page.
            let present = scan_cache
                .current()
                .map(|scan| present_instance_names(&scan, config));
            Response::ok(
                "text/html; charset=utf-8",
                render_dashboard(
                    snapshot,
                    panel,
                    config,
                    &ListQuery::from_dashboard(&request.query),
                    present.as_ref(),
                    &dashboard.cycle,
                    dashboard.poll.as_ref(),
                ),
            )
        }
        "/api/queue" => {
            let query = ListQuery::from_query(&request.query);
            let rows = filtered_sorted_rows(snapshot, config, &query);
            let total = rows.len();
            let (page_rows, page) = paginate(rows, query.page);
            let body = serde_json::json!({
                "snapshot_at": snapshot.snapshot_at,
                "total": total,
                "shown": page_rows.len(),
                "page": page,
                "rows": page_rows,
                "cycle": {
                    "in_progress": dashboard.cycle.in_progress,
                    "started_at": dashboard.cycle.started_at,
                    "finished_at": dashboard.cycle.finished_at,
                },
                "poll": dashboard.poll.as_ref().map(|poll| serde_json::json!({
                    "items": poll.items,
                    "polled_forges": poll.polled_forges,
                    "skipped_down": poll.skipped_down,
                    "skipped_not_configured": poll.skipped_not_configured,
                    "truncated_forges": poll.truncated_forges,
                    "skipped_wrong_response": poll.skipped_wrong_response,
                    "upserted": poll.upserted,
                    "updated": poll.updated,
                    "skipped_unknown": poll.skipped_unknown,
                    "skipped_out_of_scope": poll.skipped_out_of_scope,
                    "marked_terminal": poll.marked_terminal,
                })),
            });
            Response::json(&body)
        }
        "/api/budget" => Response::json(&budget_json(panel, &request.query)),
        "/budget" => Response::ok(
            "text/html; charset=utf-8",
            spend::render(panel, &request.query),
        ),
        "/activity" => {
            let now = now_unix();
            Response::ok(
                "text/html; charset=utf-8",
                render_activity(snapshot, &ActivityQuery::from_query(&request.query), now),
            )
        }
        "/api/activity" => {
            let now = now_unix();
            let query = ActivityQuery::from_query(&request.query);
            let (from, to) = resolve_activity_range(&query, now);
            Response::json(&activity_stats(snapshot, from, to, now))
        }
        "/item" => match item_from_query(snapshot, &request.query) {
            Ok(Some(item)) => Response::ok(
                "text/html; charset=utf-8",
                render_item(snapshot, config, item),
            ),
            Ok(None) => Response::not_found(false),
            Err(ItemLookupError::Ambiguous) => Response::ambiguous_item(false),
            Err(ItemLookupError::BadRequest) => Response::bad_request(false),
        },
        "/api/item/log" => item_log::handle(snapshot, request),
        "/api/item" => match item_from_query(snapshot, &request.query) {
            Ok(Some(Item::Updater(entry))) => Response::json(&serde_json::json!({
                "kind": "updater",
                "item": ocr::safe_record(entry, config),
                "ocr": ocr::View::new(entry),
                "comparison": crate::filing_diff::view(entry),
            })),
            Ok(Some(Item::Reviewer(record))) => Response::json(&serde_json::json!({
                "kind": "review",
                "item": record,
            })),
            Ok(None) => Response::not_found(true),
            Err(ItemLookupError::Ambiguous) => Response::ambiguous_item(true),
            Err(ItemLookupError::BadRequest) => Response::bad_request(true),
        },
        _ => Response::not_found_route(json),
    }
}

/// One item on the item page: an updater entry or a review
/// record, borrowed from the snapshot.
enum Item<'a> {
    Updater(&'a QueueEntry),
    Reviewer(&'a ReviewRecord),
}

/// Why an item lookup failed: a malformed query, or a query that
/// names more than one item.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ItemLookupError {
    /// A missing or unknown `kind`, or a missing package/ref.
    BadRequest,
    /// More than one item matches: the query does not identify
    /// one item. A query without `instance` matches any instance,
    /// so a package or reference present in several instances is
    /// ambiguous until the instance is named.
    Ambiguous,
}

fn updater_by_identity<'a>(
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
/// than one item (400). The instance narrows within a package
/// or ref; an empty or absent instance matches any, so an
/// unstamped entry (whose instance is empty) is reachable by
/// package alone — and a package in several instances is
/// ambiguous without one.
fn item_from_query<'a>(
    snapshot: &'a QueueSnapshot,
    query: &[(String, String)],
) -> Result<Option<Item<'a>>, ItemLookupError> {
    let get = |key: &str| {
        query
            .iter()
            .find(|(name, _)| name == key)
            .map(|(_, value)| value.as_str())
    };
    let kind = get("kind").ok_or(ItemLookupError::BadRequest)?;
    let instance = get("instance").unwrap_or("");
    match kind {
        "updater" => {
            let package = get("package").ok_or(ItemLookupError::BadRequest)?;
            updater_by_identity(
                snapshot,
                package,
                get("instance").filter(|pin| !pin.is_empty()),
            )
        }
        "review" => {
            let reference = get("ref").ok_or(ItemLookupError::BadRequest)?;
            let matches: Vec<&ReviewRecord> = snapshot
                .reviews
                .iter()
                .filter(|record| {
                    record.reference == reference
                        && (instance.is_empty() || record.instance == instance)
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

/// The queue values the dashboard filter offers (§2.3): the
/// select lists exactly these, so anything else in the query
/// string is ignored (treated as "any") rather than rendering
/// the select with nothing selected.
const QUEUE_FILTER_VALUES: &[&str] = &["updater", "reviewer", "submitter", "hotfix", "cleanup"];
/// The kind values the dashboard filter offers.
const KIND_FILTER_VALUES: &[&str] = &["routine", "security", "hotfix"];
/// The activity values the per-day table links use: the
/// select lists exactly these, so anything else in the query
/// string is ignored (treated as "any") rather than rendering
/// the select with nothing selected.
const ACTIVITY_VALUES: &[&str] = &[
    "reviewed",
    "req-changes",
    "human",
    "forwards",
    "declined-to-us",
];

/// The dashboard list filters (§2.3), parsed from the query
/// string: the queue, the state, the forge/instance, the kind,
/// the text search, the needs-a-human preset, and the page.
/// Every filter is optional; an empty value means "any".
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct ListQuery {
    tab: Option<&'static str>,
    queue: Option<String>,
    state: Option<String>,
    instance: Option<String>,
    kind: Option<String>,
    text: Option<String>,
    needs_human: bool,
    in_progress: bool,
    page: usize,
    /// The day filter (`day=YYYY-MM-DD`): only items active on
    /// that UTC day. Parsed once, as the day-start epoch.
    day: Option<u64>,
    /// The activity filter (`activity=reviewed|req-changes|human|
    /// forwards|declined-to-us`): only review records
    /// carrying that activity (on `day` when one is set, any day
    /// otherwise). An updater entry carries no review activity,
    /// so an activity filter excludes entries.
    activity: Option<String>,
}

impl ListQuery {
    fn from_dashboard(query: &[(String, String)]) -> Self {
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

    fn from_query(query: &[(String, String)]) -> Self {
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
                    if let Ok(page) = value.parse::<usize>() {
                        if page >= 1 {
                            list.page = page;
                        }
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
    fn to_query_string(&self, page: usize) -> String {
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

/// One row of the dashboard list (§2.3): an updater entry or a
/// review record, normalized to the same columns. The same struct
/// feeds the HTML table and the `/api/queue` JSON, so the two
/// views cannot disagree. The rendered age is the exception: it
/// is computed from the row builders' one `now` and skipped from
/// the JSON — an age is a render-time derivation, not store data.
#[derive(Debug, Clone, Serialize)]
struct QueueRow {
    /// The handle: a package name for an updater entry, a review
    /// ref for a review record.
    handle: String,
    #[serde(skip)]
    entry_index: Option<usize>,
    /// The title: the package for an entry, the record title.
    title: String,
    /// The author, for the text search (empty for entries, which
    /// carry no author).
    author: String,
    /// The forge/instance the item belongs to.
    instance: String,
    /// The queue the item belongs to: updater / reviewer /
    /// submitter / hotfix / cleanup.
    queue: &'static str,
    /// True when the row is a review record (false for an updater
    /// entry): the submitter queue holds both, so the item-page
    /// link kind cannot be read off the queue alone.
    is_record: bool,
    /// The store state string.
    state: String,
    /// The batch-board phase for an updater entry (queued,
    /// updating, gating, reviewing, fixing, ready-to-file,
    /// filed, landed, forwarded, blocked, waiting-user); empty
    /// for a review record, which the board does not cover, and
    /// for skipped work, which is off the board.
    phase: String,
    /// True when an in-progress entry's lock is stale (no
    /// progress, or the updater went silent outside the build
    /// step); false for records and for entries that are not
    /// in progress.
    stale: bool,
    /// The open human question for an escalated entry, if any.
    ask: Option<String>,
    /// The update kind: routine / security / hotfix for entries;
    /// hotfix for a hotfix record, empty for other records
    /// (records carry no update kind).
    kind: String,
    /// The effective priority class.
    priority: Priority,
    /// True when a config priority override names this handle.
    priority_overridden: bool,
    /// The last-update epoch seconds, as stored.
    updated_at: String,
    /// The rendered age ("59s ago"): computed by the row
    /// builders from their one `now`, so the render loop reads
    /// no clock and a row's age can never straddle a minute
    /// boundary mid-page. Skipped from the `/api/queue` JSON:
    /// the age is a render-time derivation, not store data.
    #[serde(skip)]
    age: String,
    /// True when the record's cooldown expired (the operator must
    /// act); false for entries, which carry no cooldown.
    cooldown_expired: bool,
    /// The lock holder, while the item is in progress.
    lock_holder: Option<String>,
    /// The lock's step, while the item is in progress.
    lock_step: Option<String>,
    /// Seconds of cooldown remaining, while a cooldown is active.
    cooldown_remaining_secs: Option<u64>,
    /// Seconds of grace remaining, while a grace is running.
    grace_remaining_secs: Option<u64>,
}

/// The queue an updater entry belongs to (§2.3). Precedence is
/// hotfix first (a hotfix entry is hotfix even while its filing
/// is pending), then submitter (a pending filing), then cleanup
/// (a package the hygiene sweep is watching), then updater.
fn queue_of_entry(entry: &QueueEntry, hygiene_watched: &HashSet<String>) -> &'static str {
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

/// The queue a review record belongs to (§2.3). Precedence is
/// hotfix first, then submitter (a forward verdict of DUE — the
/// submitter has something to file), then reviewer. A pending
/// action intent does NOT put a record in the submitter queue:
/// the only production writer of that field is the reviewer
/// follow-up path, so an intent-bearing record is still the
/// reviewer's, not the submitter's.
fn queue_of_record(record: &ReviewRecord) -> &'static str {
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
fn update_kind_str(kind: UpdateKind) -> &'static str {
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
/// current time (#648): the snapshot stamp is when the snapshot
/// was taken, which can lag a cycle behind — a lock that went
/// stale after the take still shows fresh against it. The ask
/// reads only while the entry waits on a human: a handoff record
/// on another status is fix-work routing, not an open question.
fn entry_row(entry: &QueueEntry, snapshot: &QueueSnapshot, config: &Config, now: u64) -> QueueRow {
    let (priority, overridden) =
        config.effective_priority_with_override(&entry.package, entry.kind.default_priority());
    QueueRow {
        handle: entry.package.clone(),
        entry_index: None,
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
        age: age_text(&entry.updated_at, now),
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
fn record_row(record: &ReviewRecord, config: &Config, now: u64) -> QueueRow {
    let default = if record.hotfix {
        Priority::Hotfix
    } else {
        Priority::Routine
    };
    let (priority, overridden) =
        config.effective_priority_with_override(&record.reference, default);
    QueueRow {
        handle: record.reference.clone(),
        entry_index: None,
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
        age: age_text(&record.updated_at, now),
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

/// The dashboard list (§2.3): every entry and record as rows,
/// filtered, then sorted by effective priority rank and oldest
/// first (the handle breaks an exact tie, so the order is
/// total). The text search is a case-insensitive substring over
/// the package/reference, the title, and the author. The
/// needs-a-human preset keeps blocked and escalated items and
/// records whose cooldown expired (parked is the escalated
/// records, so it is subsumed by the escalated state).
fn filtered_sorted_rows(
    snapshot: &QueueSnapshot,
    config: &Config,
    query: &ListQuery,
) -> Vec<QueueRow> {
    filtered_sorted_rows_at(snapshot, config, query, now_unix())
}

/// The filtered, sorted rows for one captured `now`: the row
/// builders and the caller share the one instant, so the ages a
/// render shows and the cooldown/grace the rows carry can never
/// straddle a minute boundary mid-page (see `render_dashboard`).
fn filtered_sorted_rows_at(
    snapshot: &QueueSnapshot,
    config: &Config,
    query: &ListQuery,
    now: u64,
) -> Vec<QueueRow> {
    let mut rows = dashboard_rows(snapshot, config, query, now);
    apply_status_and_sort(&mut rows, query);
    rows
}

fn matches_status(row: &QueueRow, query: &ListQuery) -> bool {
    query.state.as_ref().is_none_or(|state| row.state == *state)
        && (!query.in_progress || row.lock_holder.is_some())
        && (!query.needs_human
            || matches!(row.state.as_str(), "blocked" | "escalated")
            || row.cooldown_expired)
}

fn dashboard_rows(
    snapshot: &QueueSnapshot,
    config: &Config,
    query: &ListQuery,
    now: u64,
) -> Vec<QueueRow> {
    let mut rows: Vec<QueueRow> = snapshot
        .entries
        .iter()
        .enumerate()
        .filter(|(_, entry)| list_day_matches_entry(entry, query))
        .map(|(index, entry)| QueueRow {
            entry_index: Some(index),
            ..entry_row(entry, snapshot, config, now)
        })
        .chain(
            snapshot
                .reviews
                .iter()
                .filter(|record| list_day_matches_record(record, query))
                .map(|record| record_row(record, config, now)),
        )
        .collect();
    // Lowercase the search needle once, not once per row.
    let needle = query.text.as_ref().map(|text| text.to_lowercase());
    rows.retain(|row| {
        if let Some(queue) = &query.queue {
            if row.queue != queue.as_str() {
                return false;
            }
        }
        if let Some(instance) = &query.instance {
            if row.instance != *instance {
                return false;
            }
        }
        if let Some(kind) = &query.kind {
            if row.kind != *kind {
                return false;
            }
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

fn apply_status_and_sort(rows: &mut Vec<QueueRow>, query: &ListQuery) {
    rows.retain(|row| matches_status(row, query));
    rows.sort_by(|a, b| {
        a.priority
            .rank()
            .cmp(&b.priority.rank())
            .then_with(|| updated_at_secs(&a.updated_at).cmp(&updated_at_secs(&b.updated_at)))
            .then_with(|| a.handle.cmp(&b.handle))
    });
}

/// One page of rows (§2.3): 100 rows, the cut disclosed by the
/// caller as "N of M shown". A page past the end renders empty
/// rather than clamping — the navigation offers the way back.
fn paginate(rows: Vec<QueueRow>, page: usize) -> (Vec<QueueRow>, usize) {
    let page = page.max(1);
    let total = rows.len();
    let start = (page - 1).saturating_mul(PAGE_SIZE).min(total);
    let end = (start + PAGE_SIZE).min(total);
    (rows[start..end].to_vec(), page)
}

/// Escape the five HTML-significant characters, so a store value
/// can never break out of the markup it renders in.
fn escape_html(value: &str) -> String {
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
fn duration_text(secs: u64) -> String {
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

fn utc_time(timestamp: &str) -> String {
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

fn grouped_tokens(tokens: u64) -> String {
    let mut digits = tokens.to_string();
    let mut index = digits.len();
    while index > 3 {
        index -= 3;
        digits.insert(index, ',');
    }
    digits
}

fn age_text(updated_at: &str, now: u64) -> String {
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
fn item_href_updater(entry: &QueueEntry) -> String {
    format!(
        "/item?kind=updater&package={}&instance={}",
        encode_query_value(&entry.package),
        encode_query_value(&entry.instance),
    )
}

/// The link to one review record's item page.
fn item_href_reviewer(record: &ReviewRecord) -> String {
    format!(
        "/item?kind=review&ref={}&instance={}",
        encode_query_value(&record.reference),
        encode_query_value(&record.instance),
    )
}

/// The forge link for one item (§2.4): the submission URL for a
/// review record; for an updater entry the OBS request page when
/// an SR id is recorded. Entries carry no instance URL, so the
/// entry link assumes the default OBS instance.
fn forge_link_entry(entry: &QueueEntry) -> Option<String> {
    let sr_id = entry.sr_id.as_deref()?;
    submission_url(&format!("obs:{sr_id}"), "", "")
}

const DASHBOARD_TABS: &[(&str, &str)] = &[
    ("queue", "Queue"),
    ("budget", "Budget"),
    ("cycle", "Cycle"),
    ("held", "Held filings"),
    ("escalated", "Escalated"),
    ("in-progress", "In progress"),
    ("parked", "Parked"),
    ("orphaned", "Orphaned"),
];

/// Presets replace status filters but keep the rest of the search.
fn status_summary(rows: &[QueueRow], query: &ListQuery) -> String {
    let mut out = String::from("<nav id=\"summary\" aria-label=\"Filter by status\"><ol>");
    for (tone, label, state, icon) in [
        (
            "all",
            "All Updates",
            None,
            "M2 7l10-5 10 5-10 5zM2 12l10 5 10-5M2 17l10 5 10-5",
        ),
        (
            "human",
            "Needs Human",
            None,
            "M5 21v-2a7 6 0 0 1 14 0v2M16 7a4 4 0 1 1-8 0 4 4 0 1 1 8 0",
        ),
        (
            "blocked",
            "Blocked",
            Some("blocked"),
            "M8 3h8l5 5v8l-5 5H8l-5-5V8zM8 12h8",
        ),
        (
            "progress",
            "Has Lock",
            None,
            "M12 3a9 9 0 1 1-9 9M4 8l.1-.2M7 4.5l.2-.1",
        ),
        (
            "pending",
            "Pending",
            Some("pending"),
            "M21 12a9 9 0 1 1-18 0 9 9 0 1 1 18 0M12 7v5l3 2",
        ),
    ] {
        let preset = ListQuery {
            needs_human: tone == "human",
            in_progress: tone == "progress",
            state: state.map(String::from),
            ..query.clone()
        };
        let count = rows
            .iter()
            .filter(|row| matches_status(row, &preset))
            .count();
        let current = if preset == *query {
            " aria-current=\"true\""
        } else {
            ""
        };
        let url = escape_html(&preset.to_query_string(1));
        out.push_str(&format!(
            r#"<li><a href="/{url}"{current}><span><svg width="20" height="20" aria-hidden="true" viewBox="0 0 24 24" stroke="currentColor" fill="none" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="{icon}"/></svg> {label}</span> <strong>{count}</strong></a></li>"#
        ));
    }
    out.push_str("</ol></nav>");
    out
}

/// The selected dashboard view. `present` is the set of
/// instance names still configured (for the orphaned section);
/// None when the instance scan failed, in which case the
/// orphaned section says so instead of guessing. The section
/// also says so when the config did not load (`panel` carries
/// the warning): the present set is partial then — hosts known
/// only via config are missing — and a wrong section is worse
/// than none, the same suppression the status view applies.
fn render_dashboard(
    snapshot: &QueueSnapshot,
    panel: &BudgetPanel,
    config: &Config,
    query: &ListQuery,
    present: Option<&HashSet<String>>,
    cycle: &CycleStatus,
    poll: Option<&PollSummary>,
) -> String {
    let tab = query.tab.unwrap_or("queue");
    let mut out = page_start(tab);
    out.push_str("<h1>Update Dashboard</h1><nav aria-label=\"Dashboard\"><ol>");
    let filters = escape_html(&query.to_query_string(query.page.max(1)));
    for &(id, label) in DASHBOARD_TABS {
        let href = format!("/{filters}&amp;tab={id}");
        if id == tab {
            out.push_str(&format!(
                "<li><a href=\"{href}\" aria-current=\"page\"><strong>{label}</strong></a></li>"
            ));
        } else {
            out.push_str(&format!("<li><a href=\"{href}\">{label}</a></li>"));
        }
    }
    out.push_str("</ol></nav>");
    out.push_str(&format!(
        "<p><small>Queue: {} · Budget: {}<br>Store-read snapshot: {}.</small></p>\n",
        utc_time(&snapshot.snapshot_at.to_string()),
        utc_time(&panel.snapshot_at.to_string()),
        STORE_READ_NOTE
    ));
    let spent = panel.snapshot.spent_month.0;
    let cap = panel.snapshot.month_caps.0;
    out.push_str(&format!(
        "<p>Monthly Tokens <strong>{} / {}</strong>",
        grouped_tokens(spent),
        format_cap_with(cap, grouped_tokens)
    ));
    if panel.degraded.is_some() {
        out.push_str("<br><mark>Warning</mark> Budget observer degraded. Usage is unverified.");
    } else if let Some(max) = cap.filter(|&n| n > 0) {
        out.push_str(&format!(
            "<progress aria-label=\"Monthly tokens used\" value=\"{}\" max=\"{max}\"></progress>",
            spent.min(max)
        ));
    }
    out.push_str("</p>");
    if config.kill_switch {
        out.push_str("<p><mark>Warning</mark> Kill switch is ON &mdash; the daemon is paused (kill_switch in config.yaml).</p>\n");
    } else if panel.config_warning.is_some() {
        // The config did not load, so the kill-switch state is
        // unknown (defaults read false): say so where the banner
        // would be, instead of silently hiding it.
        out.push_str("<p><mark>Warning</mark> Kill switch state unknown &mdash; config unreadable, showing defaults (kill_switch in config.yaml).</p>\n");
    }
    if tab == "queue" {
        out.push_str(&format!(
            "<section id=\"queue\" aria-label=\"Queue\" data-page-size=\"{PAGE_SIZE}\">"
        ));
    } else {
        out.push_str(&format!("<section id=\"{tab}\">"));
    }
    match tab {
        "budget" => out.push_str(&render_budget_panel(panel)),
        "cycle" => out.push_str(&render_cycle(cycle, poll, panel)),
        "held" => out.push_str(&render_held_section(snapshot)),
        "escalated" => out.push_str(&render_escalated_section(snapshot)),
        "in-progress" => out.push_str(&render_in_progress_section(snapshot)),
        "parked" => out.push_str(&render_parked_section(snapshot)),
        "orphaned" => {
            // An unreadable config makes the present set incomplete.
            let present = if panel.config_warning.is_some() {
                None
            } else {
                present
            };
            out.push_str(&render_orphaned_section(snapshot, present));
        }
        _ => render_queue(&mut out, snapshot, config, query),
    }
    out.push_str("</section>");
    out.push_str(include_str!("dashboard.html"));
    out.push_str(PAGE_END);
    out
}

fn render_cycle(cycle: &CycleStatus, poll: Option<&PollSummary>, panel: &BudgetPanel) -> String {
    let mut out = String::from("<h2>Cycle</h2><div id=\"cycle-state\">");
    // The daemon status, as-is: whether a cycle is running, when
    // the last one finished, and what its poll produced — an
    // empty queue is a state to display, not an error.
    match (cycle.in_progress, cycle.started_at, cycle.finished_at) {
        (true, Some(started), Some(finished)) => {
            out.push_str(&format!(
                "<p>Cycle in progress since {} &mdash; last cycle finished at {}.</p>\n",
                escape_html(&format_cycle_time(&started.to_string())),
                escape_html(&format_cycle_time(&finished.to_string()))
            ));
        }
        (true, Some(started), None) => {
            out.push_str(&format!(
                "<p>Cycle in progress since {}.</p>\n",
                escape_html(&format_cycle_time(&started.to_string()))
            ));
        }
        (true, None, Some(finished)) => {
            out.push_str(&format!(
                "<p>Cycle in progress &mdash; last cycle finished at {}.</p>\n",
                escape_html(&format_cycle_time(&finished.to_string()))
            ));
        }
        (true, None, None) => {
            out.push_str("<p>Cycle in progress.</p>\n");
        }
        (false, _, Some(finished)) => {
            out.push_str(&format!(
                "<p>Last cycle finished at {}.</p>\n",
                escape_html(&format_cycle_time(&finished.to_string()))
            ));
        }
        (false, _, None) => {
            out.push_str("<p>No cycle completed yet.</p>\n");
        }
    }
    out.push_str("</div><div id=\"poll-state\">");
    match poll {
        Some(poll) => {
            let forges = if poll.polled_forges == 1 {
                "1 forge".to_string()
            } else {
                format!("{} forges", poll.polled_forges)
            };
            out.push_str(&format!(
                "<p>Last poll: {} items from {} ({} down, {} unconfigured, {} truncated, {} malformed); ingest: {} new, {} updated, {} skipped, {} out of scope, {} marked terminal.</p>\n",
                poll.items,
                forges,
                poll.skipped_down,
                poll.skipped_not_configured,
                poll.truncated_forges,
                poll.skipped_wrong_response,
                poll.upserted,
                poll.updated,
                poll.skipped_unknown,
                poll.skipped_out_of_scope,
                poll.marked_terminal
            ));
        }
        None => {
            out.push_str("<p>No poll recorded for the last cycle.</p>\n");
        }
    }
    out.push_str("</div>");
    out.push_str(&render_dispatch(panel));
    out
}

fn render_queue(out: &mut String, snapshot: &QueueSnapshot, config: &Config, query: &ListQuery) {
    let mut rows = dashboard_rows(snapshot, config, query, now_unix());
    out.push_str("<h2>Update Queue</h2>");
    out.push_str(&status_summary(&rows, query));
    apply_status_and_sort(&mut rows, query);
    let total = rows.len();
    let (page_rows, page) = paginate(rows, query.page);
    let shown = page_rows.len();

    out.push_str(
        "<form method=\"get\" action=\"/\" autocomplete=\"off\" aria-label=\"Filter queue\"><div class=\"grid\">\n",
    );
    out.push_str(&format!(
        "<label>Search <input type=\"search\" spellcheck=\"false\" placeholder=\"Handle, title or author…\" name=\"q\" value=\"{}\"></label>\n",
        escape_html(query.text.as_deref().unwrap_or(""))
    ));
    out.push_str(&format!(
        "<label>Queue <select name=\"queue\">{}</select></label>\n",
        select_options(QUEUE_FILTER_VALUES, query.queue.as_deref())
    ));
    out.push_str("</div><div class=\"grid\"><button type=\"submit\">Filter</button><a href=\"/\">Reset</a></div>\n");
    let advanced = query.state.is_some()
        || query.instance.is_some()
        || query.kind.is_some()
        || query.in_progress
        || query.needs_human
        || query.day.is_some()
        || query.activity.is_some();
    out.push_str(&format!(
        "<details{}><summary>More Filters</summary><div class=\"grid\">",
        if advanced { " open" } else { "" }
    ));
    out.push_str(&format!(
        "<label>State <input spellcheck=\"false\" name=\"state\" value=\"{}\"></label>\n",
        escape_html(query.state.as_deref().unwrap_or(""))
    ));
    out.push_str(&format!(
        "<label>Instance <input spellcheck=\"false\" name=\"instance\" value=\"{}\"></label>\n",
        escape_html(query.instance.as_deref().unwrap_or(""))
    ));
    out.push_str(&format!(
        "<label>Kind <select name=\"kind\">{}</select></label>\n",
        select_options(KIND_FILTER_VALUES, query.kind.as_deref())
    ));
    out.push_str(&format!(
        "</div><label><input type=\"checkbox\" name=\"progress\" value=\"1\"{}> Has Lock</label>\n",
        if query.in_progress { " checked" } else { "" }
    ));
    out.push_str(&format!(
        "<label><input type=\"checkbox\" name=\"human\" value=\"1\"{}> Needs a human</label>\n",
        if query.needs_human { " checked" } else { "" }
    ));
    out.push_str(&format!(
        "<div class=\"grid\"><label>Day <input type=\"date\" name=\"day\" value=\"{}\"></label>\n",
        escape_html(query.day.map(day_key).as_deref().unwrap_or(""))
    ));
    out.push_str(&format!(
        "<label>Activity <select name=\"activity\">{}</select></label>\n",
        select_options(ACTIVITY_VALUES, query.activity.as_deref())
    ));
    out.push_str("</div><button type=\"submit\">Apply Filters</button></details></form>\n");
    out.push_str(&format!(
        "<p>Queue rows as of <span id=\"queue-time\">{}</span></p>\n\
         <p id=\"queue-count\" tabindex=\"-1\">{shown} of {total} shown (page {page})</p>\n",
        utc_time(&snapshot.snapshot_at.to_string())
    ));
    out.push_str("<p><small>Scroll horizontally for more columns. Expand Updated for queue details.</small></p>\
        <div class=\"overflow-auto\" tabindex=\"0\" role=\"region\" aria-label=\"Queue items\">\
        <table class=\"striped\"><thead><tr><th>Handle</th><th>Version / Title</th><th>State</th><th>Phase / Ask</th><th>Updated</th></tr></thead>\n<tbody>\n");
    for row in &page_rows {
        let key = escape_html(&row_href(row));
        let age = escape_html(&row.age);
        let version = match row.entry_index {
            Some(index) => format!(
                "<code translate=\"no\">{} <span>→</span> <b>{}</b></code>",
                escape_html(&snapshot.entries[index].factory_version),
                escape_html(&snapshot.entries[index].upstream_version)
            ),
            None => escape_html(&row.title),
        };
        out.push_str(&format!(
            "<tr data-row-key=\"{key}\"><td translate=\"no\"><a href=\"{key}\">{}</a><br><small>{} {}</small></td>\
             <td>{version}</td><td><strong>{}</strong>{}{}</td>\
             <td>{}<br><small>{}</small></td>\
             <td><details data-disclosure=\"queue-details\"><summary aria-label=\"{age} — time and queue details for {}\">{age}</summary>\
             <dl><dt>Updated (UTC)</dt><dd>{}</dd><dt>Kind</dt><dd>{}</dd><dt>Priority</dt><dd>{}{}</dd>\
             <dt>Lock</dt><dd>{}</dd><dt>Cooldown</dt><dd>{}</dd><dt>Grace</dt><dd>{}</dd></dl></details></td></tr>\n",
            escape_html(&row.handle),
            escape_html(row.queue),
            escape_html(&row.instance),
            escape_html(&row.state),
            if row.lock_holder.is_some() { "<br><small>Has lock</small>" } else { "" },
            if row.cooldown_expired { "<br><small>Cooldown expired</small>" } else { "" },
            escape_html(&phase_text(row)),
            escape_html(&ask_text(row)),
            escape_html(&row.handle),
            utc_time(&row.updated_at),
            escape_html(&row.kind),
            escape_html(row.priority.as_str()),
            if row.priority_overridden { " (override)" } else { "" },
            escape_html(&lock_text(row)),
            escape_html(&cooldown_text(row)),
            escape_html(&remaining_text(row.grace_remaining_secs)),
        ));
    }
    out.push_str("</tbody></table></div>\n<div id=\"queue-empty\">");
    if page_rows.is_empty() {
        if total > 0 {
            out.push_str(&format!(
                "<p>Page {page} is past the end of the list &mdash; {total} items in total.</p>\n"
            ));
        } else {
            out.push_str("<p>No items match these filters.</p>\n");
        }
    }
    out.push_str("</div><p id=\"queue-pages\">");
    if page > 1 {
        out.push_str(&format!(
            "<a href=\"/{}\">Previous</a> ",
            escape_html(&query.to_query_string(page - 1))
        ));
    }
    if shown.saturating_add((page - 1).saturating_mul(PAGE_SIZE)) < total {
        out.push_str(&format!(
            "<a href=\"/{}\">Next</a>",
            escape_html(&query.to_query_string(page.saturating_add(1)))
        ));
    }
    out.push_str("</p>\n");
}

/// The item-page link for one row: entries link by package,
/// records by ref, each with the instance.
fn row_href(row: &QueueRow) -> String {
    if row.is_record {
        format!(
            "/item?kind=review&ref={}&instance={}",
            encode_query_value(&row.handle),
            encode_query_value(&row.instance),
        )
    } else {
        format!(
            "/item?kind=updater&package={}&instance={}",
            encode_query_value(&row.handle),
            encode_query_value(&row.instance),
        )
    }
}

/// The `<option>` elements for a filter select: "any" first,
/// then the values, with the active one selected.
fn select_options(values: &[&str], active: Option<&str>) -> String {
    let mut out = String::from("<option value=\"\"");
    if active.is_none() {
        out.push_str(" selected");
    }
    out.push_str(">any</option>");
    for value in values {
        out.push_str(&format!("<option value=\"{value}\""));
        if active == Some(*value) {
            out.push_str(" selected");
        }
        out.push_str(&format!(">{value}</option>"));
    }
    out
}

/// The phase cell: the board phase for an entry, "—" for a
/// record, with a stale marker when the entry's lock is stale.
fn phase_text(row: &QueueRow) -> String {
    let phase = if row.phase.is_empty() {
        "—".to_string()
    } else {
        row.phase.clone()
    };
    if row.stale {
        format!("{phase} (stale)")
    } else {
        phase
    }
}

/// The ask cell: the open human question for an escalated
/// entry, "—" when the row carries none.
fn ask_text(row: &QueueRow) -> String {
    row.ask.clone().unwrap_or_else(|| "—".to_string())
}

/// The lock cell: holder and step while in progress, "—" when
/// the item holds no lock.
fn lock_text(row: &QueueRow) -> String {
    match (&row.lock_holder, &row.lock_step) {
        (Some(holder), Some(step)) => format!("{holder} — {step}"),
        (Some(holder), None) => holder.clone(),
        (None, _) => "—".to_string(),
    }
}

/// A remaining-seconds cell: the duration while active, "—" when
/// there is no deadline.
fn remaining_text(remaining: Option<u64>) -> String {
    match remaining {
        Some(secs) => duration_text(secs),
        None => "—".to_string(),
    }
}

/// The cooldown cell: "expired" once the cooldown lapsed (the
/// operator must act), the remaining time while it runs, "—"
/// when the row carries no cooldown at all. An expired cooldown
/// must not render like no cooldown — the two states need
/// opposite actions.
fn cooldown_text(row: &QueueRow) -> String {
    if row.cooldown_expired {
        "expired".to_string()
    } else {
        remaining_text(row.cooldown_remaining_secs)
    }
}

/// The held-filings section: the testing-mode filings the
/// submitter held for human review, with the pending filing
/// rendered in full. The predicate is the status view's
/// (`status::held_filings`), so the two surfaces cannot drift.
fn render_held_section(snapshot: &QueueSnapshot) -> String {
    let held = held_filings(&snapshot.entries);
    let mut out = format!("<h2>Held filings (store-read): {}</h2>\n", held.len());
    if held.is_empty() {
        out.push_str("<p>none held</p>\n");
        return out;
    }
    out.push_str("<ul>\n");
    for (entry, filing) in held {
        let filing_json = serde_json::to_string_pretty(filing).unwrap_or_else(|_| "{}".to_string());
        out.push_str(&format!(
            "<li><a href=\"{}\">{}</a> &mdash; held, pending filing: \
             <pre tabindex=\"0\" role=\"region\" aria-label=\"Pending filing for {}\" translate=\"no\">{}</pre></li>\n",
            escape_html(&item_href_updater(entry)),
            escape_html(&entry.package),
            escape_html(&entry.package),
            escape_html(&filing_json),
        ));
    }
    out.push_str("</ul>\n");
    out
}

/// The escalated section: entries and records the daemon parked
/// for human triage, with the escalation reason. The predicates
/// are the status view's, so the two surfaces cannot drift.
fn render_escalated_section(snapshot: &QueueSnapshot) -> String {
    let entries = escalated_entries(&snapshot.entries);
    let records = escalated_records(&snapshot.reviews);
    let mut out = format!(
        "<h2>Escalated (store-read): {}</h2>\n",
        entries.len() + records.len()
    );
    if entries.is_empty() && records.is_empty() {
        out.push_str("<p>none escalated</p>\n");
        return out;
    }
    out.push_str("<ul>\n");
    for entry in entries {
        let reason = ocr::reason(entry).unwrap_or("no reason recorded");
        out.push_str(&format!(
            "<li><a href=\"{}\">{}</a> escalated &mdash; {}</li>\n",
            escape_html(&item_href_updater(entry)),
            escape_html(&entry.package),
            escape_html(reason),
        ));
    }
    for record in records {
        let reason = record
            .escalation_reason
            .as_deref()
            .unwrap_or("no reason recorded");
        out.push_str(&format!(
            "<li><a href=\"{}\">{}</a> escalated &mdash; {}</li>\n",
            escape_html(&item_href_reviewer(record)),
            escape_html(&record.location()),
            escape_html(reason),
        ));
    }
    out.push_str("</ul>\n");
    out
}

/// The in-progress section: the items holding a live assignment
/// lock, with the lock holder and step. The predicates are the
/// status view's, so the two surfaces cannot drift.
fn render_in_progress_section(snapshot: &QueueSnapshot) -> String {
    let entries = in_progress_entries(&snapshot.entries);
    let records = in_progress_records(&snapshot.reviews);
    let mut out = format!(
        "<h2>In progress (store-read): {}</h2>\n",
        entries.len() + records.len()
    );
    if entries.is_empty() && records.is_empty() {
        out.push_str("<p>none in progress</p>\n");
        return out;
    }
    out.push_str("<ul>\n");
    for (entry, lock) in entries {
        let step = lock.step.as_deref().unwrap_or("no step yet");
        out.push_str(&format!(
            "<li><a href=\"{}\">{}</a> in progress &mdash; {} &mdash; {}</li>\n",
            escape_html(&item_href_updater(entry)),
            escape_html(&entry.package),
            escape_html(&lock.locked_by),
            escape_html(step),
        ));
    }
    for (record, lock) in records {
        let step = lock.step.as_deref().unwrap_or("no step yet");
        out.push_str(&format!(
            "<li><a href=\"{}\">{}</a> in progress &mdash; {} &mdash; {}</li>\n",
            escape_html(&item_href_reviewer(record)),
            escape_html(&record.location()),
            escape_html(&lock.locked_by),
            escape_html(step),
        ));
    }
    out.push_str("</ul>\n");
    out
}

/// The parked section: the escalated review records with their
/// reconciliation state. The predicate is the status view's, so
/// the two surfaces cannot drift.
fn render_parked_section(snapshot: &QueueSnapshot) -> String {
    let parked = parked_records(&snapshot.reviews);
    let mut out = format!("<h2>Parked (store-read): {}</h2>\n", parked.len());
    if parked.is_empty() {
        out.push_str("<p>none parked</p>\n");
        return out;
    }
    out.push_str("<ul>\n");
    for record in parked {
        let state = match crate::review_queue::parked_follow_up_intent(record) {
            Some(intent) => format!("intent {intent} (reconcile candidate)"),
            None => {
                let reason = record
                    .escalation_reason
                    .as_deref()
                    .unwrap_or("no reason recorded");
                format!("no follow-up intent: {reason}")
            }
        };
        out.push_str(&format!(
            "<li><a href=\"{}\">{}</a> parked &mdash; {}</li>\n",
            escape_html(&item_href_reviewer(record)),
            escape_html(&record.location()),
            escape_html(&state),
        ));
    }
    out.push_str("</ul>\n");
    out
}

/// The orphaned section: the non-terminal review records whose
/// instance left the config, grouped under the missing instance
/// with the credential source each instance's records name. The
/// predicate is the status view's, so the two surfaces cannot
/// drift. When the instance scan failed (`present` is None) the
/// section says so instead of guessing: a GitHub record would
/// read as orphaned on an empty present set.
fn render_orphaned_section(snapshot: &QueueSnapshot, present: Option<&HashSet<String>>) -> String {
    let Some(present) = present else {
        return "<h2>Orphaned (store-read)</h2>\n<p>instance scan unavailable, orphaned state unknown</p>\n"
            .to_string();
    };
    let orphaned = orphaned_records(&snapshot.reviews, present);
    let total: usize = orphaned.values().map(Vec::len).sum();
    let mut out = format!(
        "<h2>Orphaned (store-read): {total} orphaned on {} missing instance(s)</h2>\n",
        orphaned.len()
    );
    if total == 0 {
        out.push_str("<p>none orphaned</p>\n");
        return out;
    }
    for (instance, records) in &orphaned {
        let sources = credential_sources(records);
        let sources = if sources.is_empty() {
            "unknown".to_string()
        } else {
            sources.join(", ")
        };
        out.push_str(&format!(
            "<h3>orphaned instance {}: {} record(s), credential source: {}</h3>\n<ul>\n",
            escape_html(instance),
            records.len(),
            escape_html(&sources),
        ));
        for record in records {
            out.push_str(&format!(
                "<li><a href=\"{}\">{}</a> orphaned &mdash; instance {} not in the current scan</li>\n",
                escape_html(&item_href_reviewer(record)),
                escape_html(&record.location()),
                escape_html(&record.instance),
            ));
        }
        out.push_str("</ul>\n");
    }
    out
}

/// The budget panel's data (§2.5): the money control from the
/// observer snapshot, the review-action caps and the daily SR
/// cap from the queue snapshot and the config, and the last-cycle
/// dispatch from the snapshot. Built once per request and
/// rendered as HTML and JSON from the same values, so the page
/// and the API can never disagree. The pacing inputs come from
/// `BudgetSnapshot.pacing` — the allowance math is never
/// recomputed in this layer; the computed allowances are already
/// in `daily_allowances`.
struct BudgetPanel {
    snapshot: BudgetSnapshot,
    caps: [ActionCapRow; 4],
    total_used: usize,
    total_cap: Option<usize>,
    total_reached: bool,
    srs_filed_today: usize,
    daily_sr_cap: Option<u32>,
    /// Whether the daily SR cap is reached: computed once in
    /// `from_snapshots`, so the HTML panel and the JSON API read
    /// the same bool (page/API invariant, no re-computed inline
    /// comparison).
    daily_sr_cap_reached: bool,
    last_cycle: Option<LastCycleDispatch>,
    degraded: Option<String>,
    config_warning: Option<String>,
    snapshot_at: u64,
    /// The queue snapshot's stamp: the budget half's `snapshot_at`
    /// is the budget take's `at`, so a pair straddling two cycle
    /// generations keeps both stamps instead of one.
    queue_snapshot_at: u64,
}

impl BudgetPanel {
    /// Build the panel from one dashboard take, the config, and
    /// the recorded config-load error, if any: the snapshot's
    /// month / today / reservations / pacing, the caps from
    /// `action_cap_rows` against the config's per-kind and total
    /// day caps, the SR count from the snapshot, the last-cycle
    /// dispatch from the snapshot, and the shared config-fallback
    /// warning when the config did not load. Both stamps are kept:
    /// `snapshot_at` is the budget take's stamp,
    /// `queue_snapshot_at` the queue snapshot's.
    fn from_snapshots(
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
            config_warning: StatusData::config_warning_for(config_error),
            snapshot_at: dashboard.budget.at,
            queue_snapshot_at: dashboard.snapshot.snapshot_at,
        }
    }
}

/// Render the budget panel (§2.5) as HTML: the month and today
/// lines, the pacing line, live reservations, the review-action
/// caps with cap-reached marking, the daily SR cap, the degraded
/// warning when the observer is degraded. The money wording mirrors `render_budget_section`
/// in status.rs, so the dashboard and `freshcrab status` can
/// never disagree about the numbers.
fn render_budget_panel(panel: &BudgetPanel) -> String {
    let snapshot = &panel.snapshot;
    let mut out = String::new();
    out.push_str(&format!(
        "<div id=\"budget-spend\"><h2>Budget — {}</h2>\n",
        escape_html(&snapshot.month)
    ));
    let (spent_tokens, spent_micros) = snapshot.spent_month;
    let (token_cap, money_cap) = snapshot.month_caps;
    let spent_tokens = grouped_tokens(spent_tokens);
    let cap_tokens = format_cap_with(token_cap, grouped_tokens);
    let cap_money = format_cap_with(money_cap, format_micros);
    out.push_str(&format!(
        "<p>month {spent_tokens}/{cap_tokens} tokens, {}/{cap_money}</p>\n",
        format_micros(spent_micros)
    ));
    let (today_tokens, today_micros) = snapshot.spent_today;
    let (allowance_tokens, allowance_micros) = snapshot.daily_allowances;
    let today_tokens = grouped_tokens(today_tokens);
    let allowance_tokens = format_cap_with(allowance_tokens, grouped_tokens);
    let allowance_money = format_cap_with(allowance_micros, format_micros);
    out.push_str(&format!(
        "<p>today {today_tokens}/{allowance_tokens} tokens, {}/{allowance_money}</p>\n",
        format_micros(today_micros)
    ));
    let (pacing_tokens, pacing_micros, days_remaining) = snapshot.pacing;
    if pacing_tokens.is_some() || pacing_micros.is_some() {
        let pacing_tokens = format_cap_with(pacing_tokens, grouped_tokens);
        let pacing_money = format_cap_with(pacing_micros, format_micros);
        let days = if days_remaining == 1 {
            "1 day".to_string()
        } else {
            format!("{days_remaining} days")
        };
        out.push_str(&format!(
            "<p>pacing {pacing_tokens} tokens ({pacing_money}) over {days} remaining</p>\n"
        ));
    }
    let (reserved_tokens, reserved_micros) = snapshot.reserved;
    if reserved_tokens == 0 && reserved_micros == 0 {
        out.push_str("<p>live reservations: none</p>\n");
    } else {
        out.push_str(&format!(
            "<p>live reservations: {} tokens ({})</p>\n",
            grouped_tokens(reserved_tokens),
            format_micros(reserved_micros)
        ));
    }
    out.push_str("<p>Package Spend (attributed metered rows only, same names combined): ");
    for (period, label, rows) in [
        ("today", "Today", &snapshot.attribution_today),
        ("month", "This Month", &snapshot.attribution_month),
    ] {
        out.push_str(&format!("<a href=\"/budget?period={period}\">{label}</a>"));
        if rows.is_empty() {
            out.push_str(" (unavailable)");
        }
        if period == "today" {
            out.push_str(" · ");
        }
    }
    out.push_str("</p>\n");
    if spend::inline_breakdown(&snapshot.attribution_today) {
        out.push_str(
            "<h3>By package and phase today (metered use, truncated to cents)</h3>\n<ul>\n",
        );
        for row in &snapshot.attribution_today {
            out.push_str(&format!(
                "<li>{} {} {}/{}: {} fresh + {} cached tokens ({})</li>\n",
                escape_html(&row.package),
                escape_html(&row.step),
                escape_html(&row.model),
                escape_html(&row.backend),
                grouped_tokens(row.input.saturating_add(row.output)),
                grouped_tokens(row.cache_read.saturating_add(row.cache_write)),
                format_micros(row.cost_micros),
            ));
        }
        out.push_str("</ul>\n");
    }
    if spend::inline_breakdown(&snapshot.attribution_month) {
        out.push_str(
            "<h3>By package and phase this month (metered use, truncated to cents)</h3>\n<ul>\n",
        );
        for row in &snapshot.attribution_month {
            out.push_str(&format!(
                "<li>{} {} {}/{}: {} fresh + {} cached tokens ({})</li>\n",
                escape_html(&row.package),
                escape_html(&row.step),
                escape_html(&row.model),
                escape_html(&row.backend),
                grouped_tokens(row.input.saturating_add(row.output)),
                grouped_tokens(row.cache_read.saturating_add(row.cache_write)),
                format_micros(row.cost_micros),
            ));
        }
        out.push_str("</ul>\n");
    }
    out.push_str("</div>\n");
    let mut kinds = String::new();
    for row in &panel.caps {
        if !kinds.is_empty() {
            kinds.push_str(", ");
        }
        kinds.push_str(&format!(
            "{} {}/{}",
            row.kind,
            row.used,
            format_cap(row.day_cap)
        ));
        if row.cap_reached {
            kinds.push_str(" (cap reached)");
        }
    }
    let total = format!("total {}/{}", panel.total_used, format_cap(panel.total_cap));
    let total = if panel.total_reached {
        format!("{total} (cap reached)")
    } else {
        total
    };
    out.push_str(&format!(
        "<p>Review action caps today: {kinds} — {total}</p>\n"
    ));
    let sr = format!(
        "{} filed today / {}",
        panel.srs_filed_today,
        format_cap(panel.daily_sr_cap.map(|cap| cap as usize))
    );
    let sr = if panel.daily_sr_cap_reached {
        format!("{sr} (cap reached)")
    } else {
        sr
    };
    out.push_str(&format!("<p>Daily SR cap: {sr}</p>\n"));
    if let Some(degraded) = &panel.degraded {
        out.push_str(&format!(
            "<p><mark>warning: budget ledger degraded: {}</mark></p>\n",
            escape_html(degraded)
        ));
    }
    if let Some(warning) = &panel.config_warning {
        out.push_str(&format!(
            "<p><mark>warning: {}</mark></p>\n",
            escape_html(warning)
        ));
    }
    out
}

fn render_dispatch(panel: &BudgetPanel) -> String {
    let mut out = String::new();
    match &panel.last_cycle {
        Some(dispatch) => {
            out.push_str(&format!(
                "<h2>Last cycle dispatch (store-read): {}</h2>\n<ul>\n",
                escape_html(&format_cycle_time(&dispatch.at))
            ));
            for (key, counts) in &dispatch.by_forge {
                let legs = crate::dispatcher::dispatch_legs(counts)
                    .iter()
                    .map(|(label, n)| format!("{n} {label}"))
                    .collect::<Vec<_>>()
                    .join(", ");
                out.push_str(&format!("<li>{}: {legs}</li>\n", escape_html(key)));
            }
            out.push_str("</ul>\n");
        }
        None => {
            out.push_str("<h2>Last cycle dispatch (store-read)</h2>\n<p>none recorded</p>\n");
        }
    }
    out
}

/// The budget panel as JSON (`GET /api/budget`): the same values
/// the HTML panel renders, so the API and the page can never
/// disagree. Caps and allowances are `null` when unlimited; the
/// warning is `null` unless the observer is degraded.
fn budget_json(panel: &BudgetPanel, query: &[(String, String)]) -> serde_json::Value {
    let snapshot = &panel.snapshot;
    let query = spend::Query::api(query);
    let today = query.project(&snapshot.attribution_today);
    let month = query.project(&snapshot.attribution_month);
    serde_json::json!({
        "snapshot_at": panel.snapshot_at,
        "queue_snapshot_at": panel.queue_snapshot_at,
        "month": snapshot.month.clone(),
        "spent_month": {"tokens": snapshot.spent_month.0, "micros": snapshot.spent_month.1},
        "month_caps": {"tokens": snapshot.month_caps.0, "micros": snapshot.month_caps.1},
        "spent_today": {"tokens": snapshot.spent_today.0, "micros": snapshot.spent_today.1},
        "attribution_today": today.wire_rows(),
        "attribution_month": month.wire_rows(),
        "package_totals": {"today": today.totals, "month": month.totals},
        "package_coverage": {
            "scope": spend::COVERAGE,
            "unattributed_estimates": null,
            "today": today.meta,
            "month": month.meta,
        },
        "daily_allowances": {"tokens": snapshot.daily_allowances.0, "micros": snapshot.daily_allowances.1},
        "pacing": {
            "remaining_tokens": snapshot.pacing.0,
            "remaining_micros": snapshot.pacing.1,
            "days_remaining": snapshot.pacing.2,
        },
        "reserved": {"tokens": snapshot.reserved.0, "micros": snapshot.reserved.1},
        "review_action_caps": panel.caps.iter().map(|row| {
            serde_json::json!({
                "kind": row.kind,
                "used": row.used,
                "day_cap": row.day_cap,
                "cap_reached": row.cap_reached,
            })
        }).collect::<Vec<_>>(),
        "review_action_total": {
            "used": panel.total_used,
            "day_cap": panel.total_cap,
            "cap_reached": panel.total_reached,
        },
        "daily_sr_cap": {
            "filed_today": panel.srs_filed_today,
            "cap": panel.daily_sr_cap,
            "cap_reached": panel.daily_sr_cap_reached,
        },
        "last_cycle": panel.last_cycle.as_ref().map(|dispatch| {
            serde_json::json!({
                "at": dispatch.at.clone(),
                "cap_stopped": dispatch.cap_stopped,
                "by_forge": dispatch.by_forge.iter().map(|(key, counts)| {
                    (key.clone(), serde_json::json!({
                        "dispatched": counts.dispatched,
                        "skipped": counts.skipped,
                        "cap_stopped": counts.cap_stopped,
                    }))
                }).collect::<serde_json::Map<String, serde_json::Value>>(),
            })
        }),
        "warning": panel.degraded.clone(),
        "config_warning": panel.config_warning.clone(),
    })
}

#[cfg(test)]
pub(crate) use tests::get_for_test;

/// The item page (§2.4): the key fields as a readable list, the
/// forge link, and the full record as JSON, so every field is
/// present. Values are store-read, labelled as such.
fn render_item(snapshot: &QueueSnapshot, config: &Config, item: Item<'_>) -> String {
    let mut out = page_start("item");
    out.push_str(&format!(
        "<p>Store-read snapshot as of {} &mdash; {}.</p>\n",
        utc_time(&snapshot.snapshot_at.to_string()),
        STORE_READ_NOTE
    ));
    match item {
        Item::Updater(entry) => {
            let (priority, overridden) = config
                .effective_priority_with_override(&entry.package, entry.kind.default_priority());
            out.push_str(&format!(
                "<h1 translate=\"no\">{}</h1>\n",
                escape_html(&entry.package)
            ));
            out.push_str("<dl>\n");
            item_field(
                &mut out,
                "Queue",
                queue_of_entry(entry, &snapshot.hygiene_watched),
            );
            item_field(&mut out, "State", &entry.status);
            item_field(&mut out, "Kind", update_kind_str(entry.kind));
            item_field(
                &mut out,
                "Priority",
                &format!(
                    "{}{}",
                    priority.as_str(),
                    if overridden { " (override)" } else { "" }
                ),
            );
            item_field(&mut out, "Instance", &entry.instance);
            item_field(&mut out, "Factory version", &entry.factory_version);
            item_field(&mut out, "Upstream version", &entry.upstream_version);
            item_field(&mut out, "Source", &entry.source);
            item_field(&mut out, "Target", &entry.target.to_string());
            item_field(
                &mut out,
                "Testing",
                if entry.testing { "yes" } else { "no" },
            );
            item_field(&mut out, "SR id", entry.sr_id.as_deref().unwrap_or("—"));
            item_field(&mut out, "CVEs", &entry.cves.join(", "));
            item_field(
                &mut out,
                "Escalation reason",
                ocr::reason(entry).unwrap_or("—"),
            );
            item_field(&mut out, "Created", &format_cycle_time(&entry.created_at));
            item_field(&mut out, "Updated", &format_cycle_time(&entry.updated_at));
            if let Some(lock) = &entry.lock {
                item_field(&mut out, "Lock holder", &lock.locked_by);
                item_field(
                    &mut out,
                    "Lock step",
                    lock.step.as_deref().unwrap_or("no step yet"),
                );
            }
            out.push_str("</dl>\n");
            ocr::View::new(entry).render(&mut out);
            let entry = &ocr::safe_record(entry, config);
            item_log::render(&mut out, &item);
            if let Some(link) = forge_link_entry(entry) {
                out.push_str(&format!(
                    "<p>Forge: <a href=\"{}\">{}</a></p>\n",
                    escape_html(&link),
                    escape_html(&link)
                ));
            }
            out.push_str(&format!(
                "<p><a href=\"{}\">Package spend this month (all runs and instances)</a></p>\n",
                spend::href("month", Some(&entry.package), 1)
            ));
            out.push_str(&crate::filing_diff::view(entry).html(escape_html));
            let json = Response::pretty_json(entry);
            out.push_str("<details><summary>Full record (store-read)</summary>\n<pre tabindex=\"0\" role=\"region\" aria-label=\"Full record\" translate=\"no\">");
            out.push_str(&escape_html(&json));
            out.push_str("</pre></details>\n");
        }
        Item::Reviewer(record) => {
            let default = if record.hotfix {
                Priority::Hotfix
            } else {
                Priority::Routine
            };
            let (priority, overridden) =
                config.effective_priority_with_override(&record.reference, default);
            out.push_str(&format!(
                "<h1 translate=\"no\">{} {}</h1>\n",
                escape_html(&record.instance),
                escape_html(&record.reference)
            ));
            out.push_str("<dl>\n");
            item_field(&mut out, "Queue", queue_of_record(record));
            item_field(&mut out, "State", &record.status);
            item_field(&mut out, "Title", &record.title);
            item_field(&mut out, "Author", &record.author);
            item_field(&mut out, "Instance", &record.instance);
            item_field(&mut out, "Backend", &record.backend);
            item_field(&mut out, "Tier", &record.tier);
            item_field(
                &mut out,
                "Priority",
                &format!(
                    "{}{}",
                    priority.as_str(),
                    if overridden { " (override)" } else { "" }
                ),
            );
            item_field(&mut out, "Kind", if record.hotfix { "hotfix" } else { "—" });
            item_field(
                &mut out,
                "Verdict",
                record.verdict.as_deref().unwrap_or("—"),
            );
            item_field(&mut out, "Hold", if record.hold { "yes" } else { "no" });
            item_field(
                &mut out,
                "Forward verdict",
                record.forward_verdict.as_deref().unwrap_or("—"),
            );
            item_field(
                &mut out,
                "Cooldown until",
                record
                    .cooldown_until
                    .as_deref()
                    .map(format_cycle_time)
                    .as_deref()
                    .unwrap_or("—"),
            );
            item_field(
                &mut out,
                "Grace until",
                record
                    .grace_until
                    .as_deref()
                    .map(format_cycle_time)
                    .as_deref()
                    .unwrap_or("—"),
            );
            item_field(&mut out, "Created", &format_cycle_time(&record.created_at));
            item_field(&mut out, "Updated", &format_cycle_time(&record.updated_at));
            if let Some(lock) = &record.lock {
                item_field(&mut out, "Lock holder", &lock.locked_by);
                item_field(
                    &mut out,
                    "Lock step",
                    lock.step.as_deref().unwrap_or("no step yet"),
                );
            }
            out.push_str("</dl>\n");
            item_log::render(&mut out, &item);
            if let Some(link) =
                submission_url(&record.reference, &record.instance, &record.instance_url)
            {
                out.push_str(&format!(
                    "<p>Forge: <a href=\"{}\">{}</a></p>\n",
                    escape_html(&link),
                    escape_html(&link)
                ));
            }
            let json = Response::pretty_json(record);
            out.push_str("<details><summary>Full record (store-read)</summary>\n<pre tabindex=\"0\" role=\"region\" aria-label=\"Full record\" translate=\"no\">");
            out.push_str(&escape_html(&json));
            out.push_str("</pre></details>\n");
        }
    }
    out.push_str(PAGE_END);
    out
}

/// One definition-list field on the item page.
fn item_field(out: &mut String, name: &str, value: &str) {
    out.push_str(&format!(
        "<dt>{}</dt><dd>{}</dd>\n",
        escape_html(name),
        escape_html(value)
    ));
}

// The activity view.
//
// The stats are an aggregation over the snapshot's review
// records and updater entries, over a 7 / 30 / 90-day preset or
// a custom range, default 30 days, capped at 90 days back
// (terminal records older than `TERMINAL_RETENTION_DAYS` are
// pruned, so older would silently undercount). Every count
// traces to a recorded field: decided-outcome events are posted
// actions (`action_history`, each entry one event at `at`) plus
// human decisions (`human_decision` at `human_decision_at`); a
// forward decision is a `forward_verdict` at
// `forward_decided_at` on a self-filed record; an SR filing is
// a distinct filed id — an updater entry's `sr_id` at
// `filed_at`, or a self-filed record's `self_filed_id` at
// `self_filed_at` (the decision-ledger leg is not in the
// snapshot, so ledger-only filings are not counted); a cooldown
// expiry is a `cooldown_until` in range that has passed
// (`cooldown_until <= now`) on a self-filed, non-hotfix record.
// Counts are events, not records: one record can carry
// several posted actions plus a human decision, and each counts
// — except `reviewed_records`, which counts distinct records
// with a decided outcome in range.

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
struct ActivityQuery {
    range: Option<u64>,
    from: Option<u64>,
    to: Option<u64>,
}

impl ActivityQuery {
    fn from_query(query: &[(String, String)]) -> Self {
        let mut parsed = Self::default();
        for (key, value) in query {
            match key.as_str() {
                "range" => {
                    if let Ok(days) = value.parse::<u64>() {
                        if matches!(days, 7 | 30 | 90) {
                            parsed.range = Some(days);
                        }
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
fn resolve_activity_range(query: &ActivityQuery, now: u64) -> (u64, u64) {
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
    if let Some(decision) = &record.human_decision {
        if let Some(ts) = ts_secs(record.human_decision_at.as_deref()) {
            events.push(ActivityEvent::HumanDecision {
                ts,
                decision: decision.as_str(),
            });
        }
    }
    if record.self_filed {
        if let Some(verdict) = &record.forward_verdict {
            if let Some(ts) = ts_secs(record.forward_decided_at.as_deref()) {
                events.push(ActivityEvent::ForwardDecision {
                    ts,
                    verdict: verdict.as_str(),
                });
            }
        }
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

/// One day of the per-day table: the counts for that
/// UTC day, zero-filled — a day with no activity still renders,
/// so the table (and the graph) never hides a quiet day.
#[derive(Debug, Clone, PartialEq, Serialize)]
struct DayActivity {
    date: String,
    reviewed: u64,
    req_changes: u64,
    human: u64,
    /// Human declines that day: the subset of `human` that
    /// counts toward % rejected by us. Carried for the graph;
    /// the table shows the `human` column only.
    human_declined: u64,
    forwards: u64,
    declined_to_us: u64,
    /// % accepted by us that day, or null when nothing was
    /// decided (no denominator).
    accepted_pct: Option<f64>,
    /// % rejected by us that day, or null when nothing was decided.
    rejected_by_us_pct: Option<f64>,
    /// % rejected to us that day, or null when no forward was decided.
    rejected_to_us_pct: Option<f64>,
}

/// The activity stats for one range: the two headline
/// percentages, the supporting counts, the reason breakdowns,
/// and the per-day table the graph plots from.
#[derive(Debug, Clone, PartialEq, Serialize)]
struct ActivityStats {
    from: String,
    to: String,
    /// Calendar days the range covers, inclusive of both ends:
    /// a 30-day preset covers 30 days (29 back plus today), so
    /// this equals `per_day.len()`.
    days: u64,
    reviewed: u64,
    rejected_by_us: u64,
    rejected_by_us_pct: f64,
    rejected_to_us: u64,
    forwards_decided: u64,
    rejected_to_us_pct: f64,
    /// Distinct records with a decided outcome in range.
    reviewed_records: u64,
    /// Decided-outcome events in range, by the record's tier
    /// (`unclassified` when the record carries none).
    reviewed_by_tier: BTreeMap<String, u64>,
    /// Decided-outcome events in range, by the record's backend
    /// (`unknown` when the record carries none).
    reviewed_by_backend: BTreeMap<String, u64>,
    /// Decided-outcome events in range on self-filed records.
    reviewed_self_filed: u64,
    /// Posted actions in range, by kind.
    actions_by_kind: BTreeMap<String, u64>,
    /// Human decisions in range, by decision.
    human_decisions: BTreeMap<String, u64>,
    escalations: u64,
    escalations_by_reason: BTreeMap<String, u64>,
    srs_filed: u64,
    cooldowns_expired: u64,
    /// Rejected-by-us events in range, by reason: the record's
    /// matched rule for a posted request-changes, `human
    /// declined` for a declined human decision.
    rejected_by_us_by_reason: BTreeMap<String, u64>,
    /// Self-filed forwards decided in range, by verdict.
    forward_verdicts: BTreeMap<String, u64>,
    per_day: Vec<DayActivity>,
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
fn pct_or_none(part: u64, whole: u64) -> Option<f64> {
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
fn activity_stats(snapshot: &QueueSnapshot, from: u64, to: u64, now: u64) -> ActivityStats {
    let days = to.saturating_sub(from) / DAY_SECS;
    let mut per_day: Vec<DayActivity> = (0..days)
        .map(|i| DayActivity {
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
                    *reviewed_by_tier.entry(tier.to_string()).or_insert(0) += 1;
                    *reviewed_by_backend.entry(backend.to_string()).or_insert(0) += 1;
                    if record.self_filed {
                        reviewed_self_filed += 1;
                    }
                    *actions_by_kind.entry(action.to_string()).or_insert(0) += 1;
                    bump_day(&mut per_day, from, ts, |day| day.reviewed += 1);
                    if action == "request-changes" {
                        rejected_by_us += 1;
                        let reason = match &record.matched_rule {
                            Some(rule) => format!("rule \"{rule}\""),
                            None => "no matched rule".to_string(),
                        };
                        *rejected_by_us_by_reason.entry(reason).or_insert(0) += 1;
                        bump_day(&mut per_day, from, ts, |day| day.req_changes += 1);
                    }
                }
                ActivityEvent::HumanDecision { ts, decision } => {
                    if !in_range(ts) {
                        continue;
                    }
                    reviewed += 1;
                    had_outcome = true;
                    *reviewed_by_tier.entry(tier.to_string()).or_insert(0) += 1;
                    *reviewed_by_backend.entry(backend.to_string()).or_insert(0) += 1;
                    if record.self_filed {
                        reviewed_self_filed += 1;
                    }
                    *human_decisions.entry(decision.to_string()).or_insert(0) += 1;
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
                    *forward_verdicts.entry(verdict.to_string()).or_insert(0) += 1;
                    bump_day(&mut per_day, from, ts, |day| day.forwards += 1);
                    if ForwardVerdict::parse(verdict).is_some_and(|v| v.is_declined_to_us()) {
                        rejected_to_us += 1;
                        bump_day(&mut per_day, from, ts, |day| day.declined_to_us += 1);
                    }
                }
            }
        }
        // An escalation in range.
        if let Some(ts) = ts_secs(record.escalated_at.as_deref()) {
            if in_range(ts) {
                escalations += 1;
                let reason = record
                    .escalation_reason
                    .clone()
                    .unwrap_or_else(|| "no reason".to_string());
                *escalations_by_reason.entry(reason).or_insert(0) += 1;
            }
        }
        // A cooldown expiry in range, once its time has passed —
        // the same expiry `ReviewRecord::cooldown_expired` reads.
        if let Some(until) = record.cooldown_expiry_ts() {
            if in_range(until) && until <= now {
                cooldowns_expired += 1;
            }
        }
        if had_outcome {
            reviewed_records += 1;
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
    // escalated section (which counts entries and records).
    let mut filed_ids: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    for entry in &snapshot.entries {
        if let Some(id) = &entry.sr_id {
            if sr_filed_in_range(id, entry.filed_at.as_deref(), from, to) {
                filed_ids.insert(id.clone());
            }
        }
        if let Some(ts) = ts_secs(entry.escalated_at.as_deref()) {
            if in_range(ts) {
                escalations += 1;
                let reason = ocr::reason(entry).unwrap_or("no reason").to_string();
                *escalations_by_reason.entry(reason).or_insert(0) += 1;
            }
        }
    }
    for record in &snapshot.reviews {
        if let (Some(id), Some(at)) = (&record.self_filed_id, &record.self_filed_at) {
            if sr_filed_in_range(id, Some(at.as_str()), from, to) {
                filed_ids.insert(id.clone());
            }
        }
    }
    let srs_filed: u64 = filed_ids.len() as u64;
    for day in &mut per_day {
        let rejected = day.req_changes + day.human_declined;
        day.accepted_pct = pct_or_none(day.reviewed - rejected, day.reviewed);
        day.rejected_by_us_pct = pct_or_none(rejected, day.reviewed);
        day.rejected_to_us_pct = pct_or_none(day.declined_to_us, day.forwards);
    }
    ActivityStats {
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

/// One breakdown as an HTML table: rows sorted by
/// count descending, then name ascending, so the top reasons
/// read first. An empty map renders a "none" line instead of an
/// empty table.
fn breakdown_table(title: &str, map: &BTreeMap<String, u64>) -> String {
    let mut out = String::new();
    out.push_str(&format!("<h2>{}</h2>\n", escape_html(title)));
    if map.is_empty() {
        out.push_str("<p>none</p>\n");
        return out;
    }
    let mut rows: Vec<(&String, &u64)> = map.iter().collect();
    rows.sort_by(|a, b| b.1.cmp(a.1).then_with(|| a.0.cmp(b.0)));
    out.push_str(&format!(
        "<div class=\"overflow-auto\" tabindex=\"0\" role=\"region\" aria-label=\"{}\"><table><thead><tr><th>Reason</th><th>Count</th></tr></thead>\n<tbody>\n",
        escape_html(title)
    ));
    for (name, count) in rows {
        out.push_str(&format!(
            "<tr><td>{}</td><td>{}</td></tr>\n",
            escape_html(name),
            count
        ));
    }
    out.push_str("</tbody></table></div>\n");
    out
}

/// One graph series: the per-day percentage a line plots, or
/// None on a day with no denominator.
type ActivitySeries = fn(&DayActivity) -> Option<f64>;

/// The per-day % graph: % accepted, %
/// rejected by us, % rejected to us over the selected range, one
/// line each, from the same per-day aggregation as the table.
/// Server-rendered inline SVG — no JavaScript, no static files,
/// like the rest of the page. A day with no denominator leaves a
/// gap in that line instead of plotting a false 0; the table
/// stays as the exact numbers.
fn render_activity_graph(per_day: &[DayActivity]) -> String {
    if per_day.is_empty() {
        return "<p>No days in range.</p>\n".to_string();
    }
    const WIDTH: f64 = 480.0;
    const HEIGHT: f64 = 184.0;
    const LEFT: f64 = 80.0;
    const RIGHT: f64 = 8.0;
    const TOP: f64 = 22.0;
    const BOTTOM: f64 = 40.0;
    let plot_w = WIDTH - LEFT - RIGHT;
    let plot_h = HEIGHT - TOP - BOTTOM;
    let n = per_day.len();
    let x = |i: usize| -> f64 {
        if n <= 1 {
            LEFT + plot_w / 2.0
        } else {
            LEFT + (i as f64) * plot_w / (n - 1) as f64
        }
    };
    let y = |pct: f64| -> f64 { TOP + (100.0 - pct.clamp(0.0, 100.0)) / 100.0 * plot_h };
    // One polyline per contiguous run of defined points; a
    // single defined day renders as a dot, not a line.
    fn polyline(points: &[(f64, f64)], color: &str, dash: &str) -> String {
        match points {
            [] => String::new(),
            [(x, y)] => {
                let shape = match dash {
                    "none" => "<circle r=\"6\"/>",
                    "10 5" => "<rect x=\"-4\" y=\"-4\" width=\"8\" height=\"8\"/>",
                    _ => "<path d=\"M0 -3 3 0 0 3 -3 0Z\"/>",
                };
                format!("<g transform=\"translate({x:.1} {y:.1})\" fill=\"{color}\">{shape}</g>\n")
            }
            [first, .., last] => {
                let pts: Vec<String> = points
                    .iter()
                    .map(|(x, y)| format!("{x:.1},{y:.1}"))
                    .collect();
                format!(
                    "<polyline points=\"{}\" fill=\"none\" stroke=\"{color}\" stroke-width=\"3\" stroke-dasharray=\"{dash}\"/>\n{}{}",
                    pts.join(" "),
                    polyline(&[*first], color, dash),
                    polyline(&[*last], color, dash)
                )
            }
        }
    }
    // Separate plots keep coincident series visible, even on short runs.
    let mut out = String::from(
        "<p>Gaps mean unavailable.</p><div role=\"region\" aria-label=\"Daily percentage charts\">",
    );
    let series: [(ActivitySeries, &str, &str, &str); 3] = [
        (
            |d| d.accepted_pct,
            "var(--pico-primary)",
            "none",
            "● Accepted (solid)",
        ),
        (
            |d| d.rejected_by_us_pct,
            "var(--pico-del-color)",
            "10 5",
            "■ Rejected by us (dashed)",
        ),
        (
            |d| d.rejected_to_us_pct,
            "var(--pico-contrast)",
            "2 4",
            "◆ Rejected to us (dotted)",
        ),
    ];
    for (get, color, dash, label) in series {
        out.push_str(&format!(
        "<h3>{label}</h3><svg width=\"100%\" fill=\"currentColor\" viewBox=\"0 0 {WIDTH} {HEIGHT}\" role=\"img\" aria-label=\"{label}. See daily table for values.\">\n"
    ));
        for pct in [0.0, 25.0, 50.0, 75.0, 100.0] {
            let gy = y(pct);
            out.push_str(&format!(
            "<line x1=\"{LEFT}\" y1=\"{gy:.1}\" x2=\"{:.1}\" y2=\"{gy:.1}\" stroke=\"var(--pico-muted-border-color)\"/>\n",
            LEFT + plot_w,
        ));
        }
        let mut run: Vec<(f64, f64)> = Vec::new();
        for (i, day) in per_day.iter().enumerate() {
            match get(day) {
                Some(pct) => run.push((x(i), y(pct))),
                None => {
                    out.push_str(&polyline(&run, color, dash));
                    run.clear();
                }
            }
        }
        out.push_str(&polyline(&run, color, dash));
        if let Some(first) = per_day.first() {
            out.push_str(&format!(
                "<text x=\"{LEFT}\" y=\"{:.1}\">{}</text>\n",
                HEIGHT - 8.0,
                escape_html(&first.date)
            ));
        }
        if n > 1 {
            if let Some(last) = per_day.last() {
                out.push_str(&format!(
                    "<text x=\"{:.1}\" y=\"{:.1}\" text-anchor=\"end\">{}</text>\n",
                    LEFT + plot_w,
                    HEIGHT - 8.0,
                    escape_html(&last.date)
                ));
            }
        }
        for pct in [0.0, 25.0, 50.0, 75.0, 100.0] {
            out.push_str(&format!(
                "<text x=\"{}\" y=\"{:.1}\" text-anchor=\"end\">{pct:.0}%</text>",
                LEFT - 10.0,
                y(pct) + 4.0
            ));
        }
        out.push_str("</svg>\n");
    }
    out.push_str("</div>");
    out
}

/// The From/To values the form and the JSON link carry:
/// normally the resolved range the stats cover, but an empty
/// range resolves to (from, from) with days 0, which
/// re-resolves as a 1-day range — so an empty range carries the
/// original custom query instead, which re-resolves to the same
/// empty range. A side the query never named stays absent, so a
/// lone `from` or `to` round-trips too.
fn activity_link_range(
    query: &ActivityQuery,
    stats: &ActivityStats,
) -> (Option<String>, Option<String>) {
    if stats.days == 0 && (query.from.is_some() || query.to.is_some()) {
        (query.from.map(day_key), query.to.map(day_key))
    } else {
        (Some(stats.from.clone()), Some(stats.to.clone()))
    }
}

/// The activity page: the headline percentages, the
/// reason breakdowns, the supporting counts, the per-day table
/// with links to the list view filtered to that day, and the
/// per-day % graph — all from `activity_stats` over the
/// requested range. Store-read, like the dashboard: every value
/// comes from the queue store as of the last poll.
fn render_activity(snapshot: &QueueSnapshot, query: &ActivityQuery, now: u64) -> String {
    let (from, to) = resolve_activity_range(query, now);
    let stats = activity_stats(snapshot, from, to, now);
    let preset = query.from.is_none() && query.to.is_none();
    let range_label = if preset {
        // The preset names the lookback; label the days the range
        // actually covers (the same number, unless the retention
        // cap clamped it), with the covered dates in parens.
        format!("last {} days ({} to {})", stats.days, stats.from, stats.to)
    } else {
        format!("{} days ({} to {})", stats.days, stats.from, stats.to)
    };
    let mut out = page_start("activity");
    out.push_str(&format!(
        "<h1>Activity &mdash; {}</h1>\n",
        escape_html(&range_label)
    ));
    out.push_str(&format!(
        "<p>Store-read snapshot as of {} &mdash; {}.</p>\n",
        utc_time(&snapshot.snapshot_at.to_string()),
        STORE_READ_NOTE
    ));
    out.push_str("<p>[<a href=\"/activity?range=7\">7d</a>] [<a href=\"/activity?range=30\">30d</a>] [<a href=\"/activity?range=90\">90d</a>]</p>\n");
    let (link_from, link_to) = activity_link_range(query, &stats);
    out.push_str(
        "<form method=\"get\" action=\"/activity\" autocomplete=\"off\"><div class=\"grid\">\n",
    );
    out.push_str(&format!(
        "<label>From <input type=\"date\" name=\"from\" value=\"{}\"></label>\n",
        escape_html(link_from.as_deref().unwrap_or(""))
    ));
    out.push_str(&format!(
        "<label>To <input type=\"date\" name=\"to\" value=\"{}\"></label>\n",
        escape_html(link_to.as_deref().unwrap_or(""))
    ));
    out.push_str("</div><button type=\"submit\">Show</button>\n</form>\n");
    let rejection_rate = |part, total| {
        pct_or_none(part, total).map_or_else(
            || "unavailable".to_string(),
            |rate| format!("{rate:.1}% ({part} of {total})"),
        )
    };
    out.push_str(&format!(
        "<p>Reviewed {} &nbsp; Rejected by us {} &nbsp; Rejected to us {}</p>\n",
        stats.reviewed,
        rejection_rate(stats.rejected_by_us, stats.reviewed),
        rejection_rate(stats.rejected_to_us, stats.forwards_decided)
    ));
    out.push_str(&format!(
        "<p>Escalated {} &nbsp; SRs filed {} &nbsp; Forwards decided {} &nbsp; Cooldowns expired {}</p>\n",
        stats.escalations, stats.srs_filed, stats.forwards_decided, stats.cooldowns_expired
    ));
    out.push_str(&format!(
        "<p>Reviewed records: {} distinct; {} of the decided events on self-filed records.</p>\n",
        stats.reviewed_records, stats.reviewed_self_filed
    ));
    out.push_str(&breakdown_table(
        "Rejected by us — by reason",
        &stats.rejected_by_us_by_reason,
    ));
    // The table is the declined forwards only: the full
    // `forward_verdicts` map carries every verdict (FORWARDED
    // included), which the title would misread as rejections.
    let declined_to_us: BTreeMap<String, u64> = stats
        .forward_verdicts
        .iter()
        .filter(|(verdict, _)| {
            ForwardVerdict::parse(verdict).is_some_and(|v| v.is_declined_to_us())
        })
        .map(|(verdict, count)| (verdict.clone(), *count))
        .collect();
    out.push_str(&breakdown_table(
        "Rejected to us — by forward verdict",
        &declined_to_us,
    ));
    out.push_str(&breakdown_table(
        "Reviewed by tier",
        &stats.reviewed_by_tier,
    ));
    out.push_str(&breakdown_table(
        "Reviewed by backend",
        &stats.reviewed_by_backend,
    ));
    out.push_str(&breakdown_table("Actions by kind", &stats.actions_by_kind));
    out.push_str(&breakdown_table("Human decisions", &stats.human_decisions));
    out.push_str(&breakdown_table(
        "Escalations by reason",
        &stats.escalations_by_reason,
    ));
    out.push_str("<h2>Per-day %</h2>\n");
    out.push_str(&render_activity_graph(&stats.per_day));
    out.push_str("<h2>Per day</h2><p>Gaps and dashes mean unavailable. Scroll the table horizontally for all columns.</p>\n");
    out.push_str("<div class=\"overflow-auto\" tabindex=\"0\" role=\"region\" aria-label=\"Daily activity and percentages\"><table><thead><tr><th>Date</th><th>Reviewed</th><th>Req-changes</th><th>Human</th><th>Forwards</th><th>Declined to us</th><th>Accepted</th><th>Rejected by us</th><th>Rejected to us</th></tr></thead>\n<tbody>\n");
    let pct = |value: Option<f64>| value.map_or_else(|| "—".to_string(), |v| format!("{v:.1}%"));
    for day in &stats.per_day {
        out.push_str(&format!(
            "<tr><th scope=\"row\">{}</th><td><a href=\"/?day={}&activity=reviewed\">{}</a></td><td><a href=\"/?day={}&activity=req-changes\">{}</a></td><td><a href=\"/?day={}&activity=human\">{}</a></td><td><a href=\"/?day={}&activity=forwards\">{}</a></td><td><a href=\"/?day={}&activity=declined-to-us\">{}</a></td><td>{}</td><td>{}</td><td>{}</td></tr>\n",
            escape_html(&day.date),
            day.date, day.reviewed,
            day.date, day.req_changes,
            day.date, day.human,
            day.date, day.forwards,
            day.date, day.declined_to_us,
            pct(day.accepted_pct), pct(day.rejected_by_us_pct), pct(day.rejected_to_us_pct)
        ));
    }
    out.push_str("</tbody></table></div>\n");
    out.push_str("<p>Terminal reviews older than 90 days are pruned; counts cover recorded forward declines only.</p>\n");
    let json_query = match (&link_from, &link_to) {
        (Some(from), Some(to)) => format!("from={from}&to={to}"),
        (Some(from), None) => format!("from={from}"),
        (None, Some(to)) => format!("to={to}"),
        // Unreachable: the helper always yields at least one
        // side (the resolved range when the query named none).
        (None, None) => format!("from={}&to={}", stats.from, stats.to),
    };
    out.push_str(&format!(
        "<p><a href=\"/\">back to the queue</a> &middot; <a href=\"/api/activity?{json_query}\">JSON</a></p>\n",
    ));
    out.push_str(PAGE_END);
    out
}

#[cfg(test)]
pub(crate) use tests::watch_test_cycle;

#[cfg(test)]
mod tests {
    mod ocr;

    use super::*;
    use crate::dispatcher::ForgeDispatchCounts;
    use crate::observer::TokenAttribution;
    use crate::queue::{
        DedupChecks, HandoffKind, HandoffProgress, HandoffRecord, ItemLock, PendingFiling,
    };
    use crate::review_queue::ReviewAction;
    use crate::target::Target;
    use std::collections::BTreeMap;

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
            entries: vec![alpha, beta, gamma, delta, epsilon, zeta, nine],
            reviews: vec![one, two, three, four, five, six, seven, eight],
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
            method: "GET".to_string(),
            path: path.to_string(),
            query: parse_query(query),
            body: Vec::new(),
            content_type: None,
        }
    }

    /// Build a priority-mutation request in tests: a POST to
    /// `/api/priority` with a JSON body (Content-Type:
    /// `application/json`).
    fn post_priority(body: &str) -> HttpRequest {
        HttpRequest {
            method: "POST".to_string(),
            path: "/api/priority".to_string(),
            query: Vec::new(),
            body: body.as_bytes().to_vec(),
            content_type: Some("application/json".to_string()),
        }
    }

    /// Build a priority-mutation request with an explicit
    /// `Content-Type` (None = the header is absent).
    fn post_priority_content_type(body: &str, content_type: Option<&str>) -> HttpRequest {
        HttpRequest {
            method: "POST".to_string(),
            path: "/api/priority".to_string(),
            query: Vec::new(),
            body: body.as_bytes().to_vec(),
            content_type: content_type.map(str::to_string),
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
        route(
            request,
            &dashboard,
            &panel,
            config,
            &mut ScanCache::default(),
            config_path,
            queue,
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
    /// production  takes the cache the server thread owns.
    fn route_test(request: &HttpRequest, snapshot: &QueueSnapshot, config: &Config) -> Response {
        route_test_with_budget(request, snapshot, &canned_budget(), config)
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
        let response = route(
            request,
            &dashboard,
            &panel,
            config,
            &mut ScanCache::default(),
            "config.yaml",
            &queue,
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

    fn cooldown_expired_requires_self_filed_and_excludes_hotfix() {
        let config = canned_config();
        let now = now_unix();
        // Self-filed, lapsed cooldown: expired, as before.
        let mut self_filed = test_record("obs:10", "default");
        self_filed.self_filed = true;
        self_filed.cooldown_until = Some((now - 60).to_string());
        assert!(record_row(&self_filed, &config, now).cooldown_expired);
        // Self-filed hotfix, lapsed cooldown: the cooldown never
        // held it back, so the row is not expired and the cell
        // reads like no cooldown, not "expired".
        let mut hotfix = test_record("obs:11", "default");
        hotfix.self_filed = true;
        hotfix.hotfix = true;
        hotfix.cooldown_until = Some((now - 60).to_string());
        let hotfix_row = record_row(&hotfix, &config, now);
        assert!(!hotfix_row.cooldown_expired);
        assert_eq!(cooldown_text(&hotfix_row), "—");
        // Never self-filed, lapsed cooldown: no cooldown to expire.
        let mut never_filed = test_record("obs:12", "default");
        never_filed.cooldown_until = Some((now - 60).to_string());
        assert!(!record_row(&never_filed, &config, now).cooldown_expired);
        // Neither gated-out row matches the needs-human filter
        // through its cooldown.
        let mut snapshot = canned_snapshot();
        snapshot.reviews.push(hotfix);
        snapshot.reviews.push(never_filed);
        let query = ListQuery {
            needs_human: true,
            ..ListQuery::default()
        };
        let rows = filtered_sorted_rows(&snapshot, &config, &query);
        let found = handles(&rows);
        assert!(!found.contains(&"obs:11"));
        assert!(!found.contains(&"obs:12"));
    }

    #[test]
    fn cooldown_countdown_requires_self_filed_and_excludes_hotfix() {
        let config = canned_config();
        let now = now_unix();
        // Self-filed, running cooldown: the countdown shows.
        let mut self_filed = test_record("obs:13", "default");
        self_filed.self_filed = true;
        self_filed.cooldown_until = Some((now + 3600).to_string());
        assert_eq!(
            record_row(&self_filed, &config, now).cooldown_remaining_secs,
            Some(3600)
        );
        // Self-filed hotfix, future cooldown: the cooldown never
        // applies, so no countdown — the cell reads like no cooldown.
        let mut hotfix = test_record("obs:14", "default");
        hotfix.self_filed = true;
        hotfix.hotfix = true;
        hotfix.cooldown_until = Some((now + 3600).to_string());
        let hotfix_row = record_row(&hotfix, &config, now);
        assert_eq!(hotfix_row.cooldown_remaining_secs, None);
        assert_eq!(cooldown_text(&hotfix_row), "—");
        // Never self-filed, future cooldown: likewise no countdown.
        let mut never_filed = test_record("obs:15", "default");
        never_filed.cooldown_until = Some((now + 3600).to_string());
        let never_row = record_row(&never_filed, &config, now);
        assert_eq!(never_row.cooldown_remaining_secs, None);
        assert_eq!(cooldown_text(&never_row), "—");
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
    fn huge_page_number_does_not_panic_and_renders_empty() {
        let snapshot = canned_snapshot();
        let config = canned_config();
        let response = route_test(
            &get("/api/queue?page=18446744073709551615"),
            &snapshot,
            &config,
        );
        assert_eq!(response.status, 200);
        let json: serde_json::Value = serde_json::from_str(&response.body).unwrap();
        assert_eq!(json["shown"], 0);
        assert_eq!(json["total"], 15);
        let html = render_dashboard(
            &snapshot,
            &canned_panel(&snapshot, &config),
            &config,
            &ListQuery::from_query(&parse_query("page=99")),
            Some(&HashSet::new()),
            &CycleStatus::default(),
            None,
        );
        assert!(
            html.contains("Page 99 is past the end of the list"),
            "got: {html}"
        );
    }

    #[test]
    fn dashboard_uses_relative_ages_until_a_month_and_groups_token_counts() {
        let now = 1_700_000_000;
        assert_eq!(age_text("1699999940", now), "1m ago");
        assert_eq!(age_text("300", now), "1970-01-01");
        assert_eq!(utc_time("<bad>"), "&lt;bad&gt;");
        assert_eq!(grouped_tokens(1_234_567), "1,234,567");
    }

    #[test]
    fn summary_counts_before_pagination_and_keeps_non_status_filters() {
        let mut snapshot = canned_snapshot();
        for i in 0..101 {
            snapshot
                .entries
                .push(test_entry(&format!("pkg-{i}"), UpdateKind::Routine));
        }
        let config = canned_config();
        let html = route_test(&get("/?q=pkg-&state=pending"), &snapshot, &config).body;
        assert!(html.contains("Pending</span> <strong>101</strong>"));
        assert!(html.contains("100 of 101 shown (page 1)"));
        assert_eq!(html.matches("<tr data-row-key=").count(), 100);
        assert!(html.contains("q=pkg%2D&amp;progress=1&amp;page=1"));
        assert!(html.contains("state=pending&amp;q=pkg%2D&amp;page=2"));
        let locked = route_test(&get("/?progress=1"), &snapshot, &config).body;
        assert!(locked.contains("Has Lock</span> <strong>1</strong>"));
        assert!(locked.contains("<br><small>Has lock</small>"));
        assert!(locked.contains("1 of 1 shown (page 1)"));
        assert!(locked.contains("time and queue details for obs:5"));
        assert!(locked.contains("name=\"progress\" value=\"1\" checked"));
        let filters = route_test(
            &get("/?queue=reviewer&kind=hotfix&activity=human&human=1"),
            &snapshot,
            &config,
        )
        .body;
        for value in ["reviewer", "hotfix", "human"] {
            assert!(filters.contains(&format!("<option value=\"{value}\" selected>")));
        }
        assert!(filters.contains("name=\"human\" value=\"1\" checked"));
        assert!(filters.contains("<details open>"));
        let api = route_test(&get("/api/queue?progress=1"), &snapshot, &config);
        let data: serde_json::Value = serde_json::from_str(&api.body).unwrap();
        assert_eq!(data["total"], 116);
        assert!(data["rows"][0].get("entry_index").is_none());
    }

    #[test]
    fn dashboard_pages_keep_escaped_details_and_empty_states() {
        let mut snapshot = canned_snapshot();
        snapshot.entries[0].package = "<a&".repeat(150);
        let config = canned_config();
        let item = render_item(&snapshot, &config, Item::Updater(&snapshot.entries[0]));
        let queue = route_test(&get("/"), &snapshot, &config).body;
        for html in [&item, &queue] {
            assert!(html.contains(&"&lt;a&amp;".repeat(150)));
            assert!(html.contains("href=\"#main\""));
            assert!(html.contains("width=device-width"));
        }
        assert!(item.contains("<summary>Full record (store-read)</summary>"));
        assert!(queue.contains("aria-label=\"Filter by status\""));
        assert!(queue.contains("Updated (UTC)"));
        snapshot.entries.clear();
        snapshot.reviews.clear();
        let empty = route_test(&get("/"), &snapshot, &config).body;
        assert!(empty.contains("All Updates</span> <strong>0</strong>"));
        assert!(empty.contains("No items match these filters."));
        let activity = route_test(&get("/activity?range=90"), &snapshot, &config).body;
        assert!(activity.contains("aria-label=\"Daily activity and percentages\""));
        assert!(activity.contains("Rejected by us unavailable"));
        assert!(activity.contains("Rejected to us unavailable"));
        assert!(!activity.contains("(0 of 0)"));
        let api = route_test(&get("/api/activity?range=90"), &snapshot, &config);
        let data: serde_json::Value = serde_json::from_str(&api.body).unwrap();
        assert_eq!(data["rejected_by_us_pct"], 0.0);
        assert_eq!(data["rejected_to_us_pct"], 0.0);
        assert_eq!(
            activity.matches("<td>—</td><td>—</td><td>—</td>").count(),
            90
        );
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
    fn expired_cooldown_renders_expired_not_a_dash() {
        // The canned snapshot's obs:4 record has a cooldown that
        // lapsed a minute ago: its cooldown cell must say so, not
        // render the same "—" as a row with no cooldown at all.
        let snapshot = canned_snapshot();
        let config = canned_config();
        let html = render_dashboard(
            &snapshot,
            &canned_panel(&snapshot, &config),
            &config,
            &ListQuery::default(),
            None,
            &CycleStatus::default(),
            None,
        );
        assert!(
            html.contains("<dt>Cooldown</dt><dd>expired</dd>"),
            "got: {html}"
        );
    }

    #[test]
    fn queue_identity_survives_filtering_and_distinguishes_instances() {
        let mut snapshot = canned_snapshot();
        let mut other = snapshot.entries[0].clone();
        other.instance = "other&host".into();
        snapshot.entries.push(other);
        let config = canned_config();
        let key = "data-row-key=\"/item?kind=updater&amp;package=alpha&amp;instance=other%26host\"";
        for path in ["/", "/?instance=other%26host"] {
            let html = route_test(&get(path), &snapshot, &config).body;
            assert_eq!(html.matches(key).count(), 1);
            let row = html
                .split_once(key)
                .unwrap()
                .1
                .split_once("</tr>")
                .unwrap()
                .0;
            assert_eq!(row.matches("<td").count(), 5);
            assert!(row.contains("<details data-disclosure=\"queue-details\"><summary"));
        }
    }

    #[test]
    fn dashboard_tabs_are_shareable_and_only_render_the_selected_section() {
        let snapshot = canned_snapshot();
        let config = canned_config();
        for (tab, text) in [
            ("queue", "15 of 15 shown (page 1)"),
            ("budget", "Budget — 2026-12"),
            (
                "cycle",
                "obs/default: 2 dispatched, 1 skipped, 0 cap-stopped",
            ),
            ("held", "Held filings (store-read): 1"),
            ("escalated", "Escalated (store-read): 2"),
            ("in-progress", "In progress (store-read): 1"),
            ("parked", "Parked (store-read): 1"),
            (
                "orphaned",
                "Orphaned (store-read): 1 orphaned on 1 missing instance(s)",
            ),
        ] {
            let query = ListQuery::from_dashboard(&[("tab".into(), tab.into())]);
            let html = render_dashboard(
                &snapshot,
                &canned_panel(&snapshot, &config),
                &config,
                &query,
                Some(&HashSet::from(["default".into()])),
                &CycleStatus::default(),
                None,
            );
            assert!(html.contains(text), "missing {text}");
            assert!(html.contains("Store-read snapshot:"));
            assert!(html.contains("values reflect the last poll"));
            assert_eq!(html.matches("aria-current=\"page\"").count(), 1);
            assert!(html.contains(&format!("tab={tab}\" aria-current=\"page\"")));
            assert!(html.contains(&format!("<section id=\"{tab}\"")));
            for hook in ["queue-time", "queue-count", "queue-empty", "queue-pages"] {
                assert_eq!(
                    html.matches(&format!("id=\"{hook}\"")).count(),
                    usize::from(tab == "queue")
                );
            }
            for hook in ["cycle", "cycle-state", "poll-state"] {
                assert_eq!(
                    html.matches(&format!("id=\"{hook}\"")).count(),
                    usize::from(tab == "cycle")
                );
            }
            if tab == "cycle" {
                assert!(html.contains("<div id=\"cycle-state\"><p>"));
                assert!(html.contains("</div><div id=\"poll-state\"><p>"));
                assert!(html.contains("</div><h2>Last cycle dispatch"));
            }
            assert_eq!(html.contains("Filter queue"), tab == "queue");
            assert_eq!(
                html.contains("Last cycle dispatch (store-read)"),
                tab == "cycle"
            );
        }
        let html = route_test(
            &get("/?tab=budget&q=a%26b&progress=1&page=3"),
            &snapshot,
            &config,
        )
        .body;
        assert!(html.contains("/?q=a%26b&amp;progress=1&amp;page=3&amp;tab=queue"));
        let html = route_test(&get("/?tab=unknown"), &snapshot, &config).body;
        assert!(html.contains("<section id=\"queue\" aria-label=\"Queue\" data-page-size=\"100\">"));
        assert!(html.contains("/item?kind=updater&amp;package=alpha&amp;instance="));
    }

    #[test]
    fn dashboard_rows_with_the_same_updated_at_render_the_same_age() {
        // The rows carry their ages from the row builders' one
        // `now`, and the render loop prints the stored age — it
        // reads no clock, so two rows with the same updated_at
        // can never render different ages across a minute
        // boundary mid-page. The epoch tick arms the pinned
        // clock to advance 2s on every `now_unix()` read, so a
        // render loop that re-read the clock per row would see
        // 61s and 63s ("1m ago") instead of the captured 59s:
        // the test fails on the pre-fix loop, not just on a
        // builder that re-reads. The tick is armed only for the
        // render, after the snapshot is built, so no setup read
        // moves the pin. The clock is pinned, so the expected
        // age is exact, not just equal between rows.
        let _clock = crate::observer::PinnedToday::pin_at_instant(1_700_000_000);
        let mut one = test_entry("one", UpdateKind::Routine);
        one.updated_at = "1699999941".to_string();
        let mut two = test_entry("two", UpdateKind::Routine);
        two.updated_at = "1699999941".to_string();
        let snapshot = QueueSnapshot {
            entries: vec![one, two],
            reviews: vec![],
            last_cycle_dispatch: None,
            srs_filed_today: 0,
            reserved_sr_slots: 0,
            hygiene_watched: HashSet::new(),
            snapshot_at: 1_700_000_000,
        };
        let config = canned_config();
        let present = HashSet::from(["default".to_string()]);
        let panel = canned_panel(&snapshot, &config);
        let _tick = crate::observer::PinnedEpochTick::arm(2);
        let html = render_dashboard(
            &snapshot,
            &panel,
            &config,
            &ListQuery::default(),
            Some(&present),
            &CycleStatus::default(),
            None,
        );
        let age_of = |handle: &str| -> String {
            let row = html
                .split("<tr data-row-key=")
                .find(|row| row.contains(&format!(">{handle}</a>")))
                .unwrap_or_else(|| panic!("no row for {handle}"));
            row.split("</summary>")
                .next()
                .and_then(|before| before.rsplit('>').next())
                .map(String::from)
                .unwrap_or_else(|| panic!("no age in row for {handle}"))
        };
        assert_eq!(age_of("one"), "59s ago");
        assert_eq!(age_of("two"), "59s ago");
    }

    #[test]
    fn row_ages_come_from_the_passed_now() {
        // The row builders derive the age from the `now` they
        // are passed, never from a fresh clock read: the same
        // rows built a minute-boundary apart render "59s ago"
        // then "1m ago". This is the discriminating test for the
        // one-now render — the dashboard test above pins the
        // rendered outcome, this one pins the seam.
        let mut entry = test_entry("one", UpdateKind::Routine);
        entry.updated_at = "1000".to_string();
        let snapshot = QueueSnapshot {
            entries: vec![entry],
            reviews: vec![],
            last_cycle_dispatch: None,
            srs_filed_today: 0,
            reserved_sr_slots: 0,
            hygiene_watched: HashSet::new(),
            snapshot_at: 1_700_000_000,
        };
        let config = canned_config();
        let query = ListQuery::default();
        let rows = filtered_sorted_rows_at(&snapshot, &config, &query, 1059);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].age, "59s ago");
        let rows = filtered_sorted_rows_at(&snapshot, &config, &query, 1061);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].age, "1m ago");
    }

    #[test]
    fn budget_panel_pins_rendered_values() {
        let snapshot = canned_snapshot();
        let config = canned_config();
        let panel = canned_panel(&snapshot, &config);
        let html = render_budget_panel(&panel);
        assert!(html.contains("<h2>Budget — 2026-12</h2>"), "got: {html}");
        assert!(
            html.contains("month 1,000/100,000 tokens, $2.00/$50.00"),
            "got: {html}"
        );
        assert!(
            html.contains("today 100/5,000 tokens, $0.20/$2.50"),
            "got: {html}"
        );
        assert!(
            html.contains("pacing 99,000 tokens ($48.00) over 20 days remaining"),
            "got: {html}"
        );
        assert!(html.contains("live reservations: none"), "got: {html}");
        let kinds = format!(
            "comment 0/{}, request-changes 0/{}, follow-up 0/{}, accept 0/{}",
            format_cap(config.max_comment_actions_per_day.map(|cap| cap as usize)),
            format_cap(
                config
                    .max_request_changes_actions_per_day
                    .map(|cap| cap as usize)
            ),
            format_cap(config.max_follow_up_actions_per_day.map(|cap| cap as usize)),
            format_cap(config.max_accept_actions_per_day.map(|cap| cap as usize)),
        );
        assert!(html.contains(&kinds), "got: {html}");
        assert!(
            html.contains(&format!(
                "total 0/{}",
                format_cap(config.max_review_actions_per_day.map(|cap| cap as usize))
            )),
            "got: {html}"
        );
        assert!(
            html.contains("Daily SR cap: 0 filed today / 10"),
            "got: {html}"
        );
        assert!(!html.contains("budget ledger degraded"), "got: {html}");
        let html = render_dispatch(&panel);
        assert!(
            html.contains("Last cycle dispatch (store-read)"),
            "got: {html}"
        );
        assert!(
            html.contains("obs/default: 2 dispatched, 1 skipped, 0 cap-stopped"),
            "got: {html}"
        );
    }

    #[test]
    fn budget_panel_counts_reserved_slots_toward_the_sr_cap() {
        // Reservations spend the cap like filings: nine filed plus
        // one reserved reaches a cap of ten, while nine filed alone
        // does not — the panel used to ignore reservations, so a
        // cap-stopped run still showed the cap unreached.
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
    fn budget_panel_unlimited_sr_cap_never_reached() {
        // A 0 daily SR cap is unlimited (None): the panel never
        // marks it reached and renders "unlimited".
        let mut snapshot = canned_snapshot();
        snapshot.srs_filed_today = 10;
        let config = Config {
            daily_sr_cap: None,
            ..Config::default()
        };
        let panel = canned_panel(&snapshot, &config);
        assert!(!panel.daily_sr_cap_reached);
        let html = render_budget_panel(&panel);
        assert!(
            html.contains("Daily SR cap: 10 filed today / unlimited"),
            "got: {html}"
        );
        let response = route_test(&get("/api/budget"), &snapshot, &config);
        assert_eq!(response.status, 200);
        let json: serde_json::Value = serde_json::from_str(&response.body).unwrap();
        assert_eq!(json["daily_sr_cap"]["cap"], serde_json::Value::Null);
        assert_eq!(json["daily_sr_cap"]["cap_reached"], false);
    }

    #[test]
    fn budget_panel_marks_daily_sr_cap_reached() {
        let mut snapshot = canned_snapshot();
        snapshot.srs_filed_today = 10;
        let config = canned_config();
        assert_eq!(config.daily_sr_cap, Some(10));
        let panel = canned_panel(&snapshot, &config);
        assert!(panel.daily_sr_cap_reached);
        let html = render_budget_panel(&panel);
        assert!(
            html.contains("Daily SR cap: 10 filed today / 10 (cap reached)"),
            "got: {html}"
        );
        let response = route_test(&get("/api/budget"), &snapshot, &config);
        assert_eq!(response.status, 200);
        let json: serde_json::Value = serde_json::from_str(&response.body).unwrap();
        assert_eq!(json["daily_sr_cap"]["filed_today"], 10);
        assert_eq!(json["daily_sr_cap"]["cap"], 10);
        assert_eq!(json["daily_sr_cap"]["cap_reached"], true);
    }

    #[test]
    fn budget_panel_shows_cap_stopped() {
        let mut snapshot = canned_snapshot();
        let config = canned_config();
        if let Some(dispatch) = &mut snapshot.last_cycle_dispatch {
            dispatch.cap_stopped = 3;
            if let Some(counts) = dispatch.by_forge.get_mut("obs/default") {
                counts.cap_stopped = 3;
            }
        }
        let html = render_dispatch(&canned_panel(&snapshot, &config));
        assert!(
            html.contains("obs/default: 2 dispatched, 1 skipped, 3 cap-stopped"),
            "got: {html}"
        );
        let response = route_test(&get("/api/budget"), &snapshot, &config);
        let json: serde_json::Value = serde_json::from_str(&response.body).unwrap();
        assert_eq!(
            json["last_cycle"]["by_forge"]["obs/default"]["cap_stopped"],
            3
        );
        assert_eq!(json["last_cycle"]["cap_stopped"], 3);
    }

    #[test]
    fn budget_panel_marks_cap_reached() {
        let mut snapshot = canned_snapshot();
        // Two comment actions today against a day cap of two:
        // the kind and the total both read cap reached.
        let mut one = test_record("obs:9", "default");
        one.action_history = vec![
            crate::review_queue::ReviewAction {
                action: "comment".to_string(),
                id: "1".to_string(),
                at: now_unix().to_string(),
                fingerprint: String::new(),
            },
            crate::review_queue::ReviewAction {
                action: "comment".to_string(),
                id: "2".to_string(),
                at: now_unix().to_string(),
                fingerprint: String::new(),
            },
        ];
        snapshot.reviews.push(one);
        let mut config = canned_config();
        config.max_comment_actions_per_day = Some(2);
        config.max_review_actions_per_day = Some(2);
        let html = render_budget_panel(&canned_panel(&snapshot, &config));
        assert!(html.contains("comment 2/2 (cap reached)"), "got: {html}");
        assert!(html.contains("total 2/2 (cap reached)"), "got: {html}");
    }

    #[test]
    fn budget_panel_warns_when_degraded() {
        let snapshot = canned_snapshot();
        let config = canned_config();
        let mut budget = canned_budget();
        budget.degraded = Some("cannot save budget ledger /tmp/budget.json: disk full".to_string());
        let panel = BudgetPanel::from_snapshots(&dashboard_for(&snapshot, &budget), &config, None);
        let html = render_budget_panel(&panel);
        assert!(
            html.contains(
                "warning: budget ledger degraded: cannot save budget ledger /tmp/budget.json"
            ),
            "got: {html}"
        );
    }

    #[test]
    fn budget_panel_shows_the_config_warning() {
        let snapshot = canned_snapshot();
        let config = canned_config();
        let panel = BudgetPanel::from_snapshots(
            &dashboard_for(&snapshot, &canned_budget()),
            &config,
            Some("no such file"),
        );
        let html = render_budget_panel(&panel);
        assert!(
            html.contains("warning: config unreadable: no such file (showing defaults)"),
            "got: {html}"
        );
        let json = budget_json(&panel, &[]);
        assert_eq!(
            json["config_warning"],
            "config unreadable: no such file (showing defaults)"
        );
    }

    #[test]
    fn budget_panel_unlimited_reads_unlimited() {
        let snapshot = canned_snapshot();
        let config = canned_config();
        let mut budget = canned_budget();
        budget.snapshot.month_caps = (None, None);
        budget.snapshot.daily_allowances = (None, None);
        budget.snapshot.pacing = (None, None, 20);
        let panel = BudgetPanel::from_snapshots(&dashboard_for(&snapshot, &budget), &config, None);
        let html = render_budget_panel(&panel);
        assert!(
            html.contains("month 1,000/unlimited tokens, $2.00/unlimited"),
            "got: {html}"
        );
        assert!(
            html.contains("today 100/unlimited tokens, $0.20/unlimited"),
            "got: {html}"
        );
        assert!(!html.contains("pacing"), "got: {html}");
    }

    #[test]
    fn budget_panel_records_both_stamps() {
        // The torn-read fix, pinned: the panel records the budget
        // take's stamp and the queue snapshot's stamp separately,
        // the API carries both, and the dashboard labels each half
        // with its own — a pair straddling generations is visible,
        // never silently one instant.
        let mut snapshot = canned_snapshot();
        snapshot.snapshot_at = 1_700_000_100;
        let mut budget = canned_budget();
        budget.at = 1_700_000_000;
        let panel =
            BudgetPanel::from_snapshots(&dashboard_for(&snapshot, &budget), &canned_config(), None);
        assert_eq!(panel.snapshot_at, 1_700_000_000);
        assert_eq!(panel.queue_snapshot_at, 1_700_000_100);
        let json = budget_json(&panel, &[]);
        assert_eq!(json["snapshot_at"], 1_700_000_000);
        assert_eq!(json["queue_snapshot_at"], 1_700_000_100);
        let response = route_test_with_budget(&get("/"), &snapshot, &budget, &canned_config());
        assert_eq!(response.status, 200);
        assert!(
            response
                .body
                .contains("Queue: <time datetime=\"2023-11-14T22:15:00Z\">"),
            "got: {}",
            response.body
        );
        assert!(
            response
                .body
                .contains("Budget: <time datetime=\"2023-11-14T22:13:20Z\">"),
            "got: {}",
            response.body
        );
    }

    #[test]
    fn api_budget_returns_the_panel_as_json() {
        let snapshot = canned_snapshot();
        let config = canned_config();
        let response = route_test(&get("/api/budget"), &snapshot, &config);
        assert_eq!(response.status, 200);
        let json: serde_json::Value = serde_json::from_str(&response.body).unwrap();
        assert_eq!(json["snapshot_at"], 1_700_000_000);
        assert_eq!(json["month"], "2026-12");
        assert_eq!(json["spent_month"]["tokens"], 1000);
        assert_eq!(json["month_caps"]["tokens"], 100_000);
        assert_eq!(json["pacing"]["remaining_tokens"], 99_000);
        assert_eq!(json["pacing"]["days_remaining"], 20);
        assert_eq!(json["review_action_caps"][0]["kind"], "comment");
        assert_eq!(json["review_action_caps"][0]["used"], 0);
        assert_eq!(json["review_action_caps"][0]["cap_reached"], false);
        assert_eq!(json["daily_sr_cap"]["filed_today"], 0);
        assert_eq!(json["daily_sr_cap"]["cap"], 10);
        assert_eq!(json["daily_sr_cap"]["cap_reached"], false);
        assert_eq!(
            json["last_cycle"]["by_forge"]["obs/default"]["dispatched"],
            2
        );
        assert_eq!(
            json["last_cycle"]["by_forge"]["obs/default"]["cap_stopped"],
            0
        );
        assert_eq!(json["last_cycle"]["cap_stopped"], 0);
        assert!(json["warning"].is_null());
        assert!(json["config_warning"].is_null());
    }

    #[test]
    fn dashboard_shows_the_budget_panel() {
        let snapshot = canned_snapshot();
        let config = canned_config();
        let response = route_test(&get("/?tab=budget"), &snapshot, &config);
        assert_eq!(response.status, 200);
        assert!(
            response.body.contains("<h2>Budget — 2026-12</h2>"),
            "got: {}",
            response.body
        );
        assert!(
            response
                .body
                .contains("pacing 99,000 tokens ($48.00) over 20 days remaining"),
            "got: {}",
            response.body
        );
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
    fn dashboard_suppresses_orphaned_section_on_unreadable_config() {
        let mut snapshot = canned_snapshot();
        let mut gone = test_record("obs:301", "gone");
        gone.updated_at = "100".to_string();
        snapshot.reviews.push(gone);
        let config = canned_config();
        let present: HashSet<String> = HashSet::from(["default".to_string()]);
        // Config unreadable: the present set is partial, so the
        // section says unknown instead of listing the record
        // on the missing instance as orphaned.
        let panel = BudgetPanel::from_snapshots(
            &dashboard_for(&snapshot, &canned_budget()),
            &config,
            Some("config unreadable: no such file"),
        );
        let html = render_dashboard(
            &snapshot,
            &panel,
            &config,
            &ListQuery {
                tab: Some("orphaned"),
                ..Default::default()
            },
            Some(&present),
            &CycleStatus::default(),
            None,
        );
        assert!(
            html.contains("instance scan unavailable, orphaned state unknown"),
            "got: {html}"
        );
        assert!(!html.contains("orphaned instance gone"), "got: {html}");
        // Config fine: the same present set lists the orphans
        // (the canned snapshot already holds one on "gone").
        let panel = canned_panel(&snapshot, &config);
        let html = render_dashboard(
            &snapshot,
            &panel,
            &config,
            &ListQuery {
                tab: Some("orphaned"),
                ..Default::default()
            },
            Some(&present),
            &CycleStatus::default(),
            None,
        );
        assert!(
            html.contains("orphaned instance gone: 2 record(s)"),
            "got: {html}"
        );
    }

    #[test]
    fn dashboard_shows_kill_switch_unknown_on_unreadable_config() {
        let snapshot = canned_snapshot();
        let config = canned_config();
        assert!(!config.kill_switch);
        let panel = BudgetPanel::from_snapshots(
            &dashboard_for(&snapshot, &canned_budget()),
            &config,
            Some("config unreadable: no such file"),
        );
        let html = render_dashboard(
            &snapshot,
            &panel,
            &config,
            &ListQuery::default(),
            None,
            &CycleStatus::default(),
            None,
        );
        assert!(html.contains("Kill switch state unknown"), "got: {html}");
        // Config fine and switch off: no note at all.
        let panel = canned_panel(&snapshot, &config);
        let html = render_dashboard(
            &snapshot,
            &panel,
            &config,
            &ListQuery::default(),
            None,
            &CycleStatus::default(),
            None,
        );
        assert!(!html.contains("Kill switch"), "got: {html}");
    }

    #[test]
    fn dashboard_shows_kill_switch_banner() {
        let snapshot = canned_snapshot();
        let mut config = canned_config();
        config.kill_switch = true;
        let html = render_dashboard(
            &snapshot,
            &canned_panel(&snapshot, &config),
            &config,
            &ListQuery {
                tab: Some("orphaned"),
                ..Default::default()
            },
            None,
            &CycleStatus::default(),
            None,
        );
        assert!(html.contains("Kill switch is ON"), "got: {html}");
        assert!(
            html.contains("instance scan unavailable, orphaned state unknown"),
            "got: {html}"
        );
    }

    #[test]
    fn dashboard_escapes_store_values() {
        let mut snapshot = canned_snapshot();
        let mut evil = test_entry("<b>evil</b>", UpdateKind::Routine);
        evil.updated_at = "50".to_string();
        snapshot.entries.push(evil);
        let html = render_dashboard(
            &snapshot,
            &canned_panel(&snapshot, &canned_config()),
            &canned_config(),
            &ListQuery::default(),
            Some(&HashSet::new()),
            &CycleStatus::default(),
            None,
        );
        assert!(html.contains("&lt;b&gt;evil&lt;/b&gt;"), "got: {html}");
        assert!(!html.contains("<b>evil</b>"), "got: {html}");
    }

    #[test]
    #[ignore = "requires Playwright and Chromium"]
    fn worker_log_browser() {
        let dir = crate::test_support::test_tempdir().unwrap();
        let mut snapshot = canned_snapshot();
        let config = canned_config();
        let entry = snapshot
            .entries
            .iter_mut()
            .find(|e| e.package == "alpha")
            .unwrap();
        entry.instance.clear();
        entry.spawn_record = Some(crate::queue::SpawnRecord::new(
            "browser-run",
            "removed",
            "worker",
            "/missing",
        ));
        assert!(crate::worker_log::listen(dir.path(), "browser-run"));
        let html = route_test(&get("/item?kind=updater&package=alpha"), &snapshot, &config);
        std::fs::write(dir.path().join("item.html"), html.body).unwrap();
        crate::worker_log::send(dir.path(), Some("branch"));
        crate::worker_log::send(dir.path(), Some("build"));
        std::fs::remove_file(dir.path().join(".steps")).unwrap();
        crate::worker_log::send(dir.path(), Some("validate"));
        crate::worker_log::stopped("browser-run");
        let log = route_test(
            &get("/api/item/log?kind=updater&package=alpha&instance=&run_id=browser-run&after=0"),
            &snapshot,
            &config,
        );
        std::fs::write(dir.path().join("log.json"), log.body).unwrap();
        crate::worker_log::abandon("browser-run");
        assert!(std::process::Command::new("python3")
            .arg("tests/worker_log_browser.py")
            .arg(dir.path())
            .status()
            .unwrap()
            .success());
    }

    #[test]
    fn worker_log_retains_only_public_steps_after_container_removal() {
        use crate::worker_log;
        let snapshot = canned_snapshot();
        let dir = crate::test_support::test_tempdir().unwrap();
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
        for path in ["/item", "/api/item", "/api/item/log"] {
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
        let html = route_test(&get("/item?kind=updater&package=alpha"), &snapshot, &config).body;
        assert!(html.contains("Heartbeat only: 123"));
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
        assert_eq!(first["events"].as_array().unwrap().len(), 200);
        assert_eq!(first["gap"], true);
        assert_eq!(first["next"], 204);
        assert_eq!(first["more"], true);
        assert!(!first.to_string().contains("private-id"));
        assert_eq!(body(&snapshot, "&after=999")["gap"], true);
        for suffix in ["&limit=0", "&after=-1", "&after=1&after=2", "&run_id=run-b"] {
            assert_eq!(log(&snapshot, suffix).status, 400);
        }
        let html = route_test(&get("/item?kind=updater&package=alpha"), &snapshot, &config).body;
        assert!(html.contains("data-next=\"204\""));
        assert!(html.contains("Pause Updates"));
        assert!(html.contains("visibilitychange"));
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
        assert!(html.contains("data-instance=\"\""));
        let mut other = test_entry("alpha", UpdateKind::Routine);
        other.instance = "other".into();
        snapshot.entries.push(other);
        assert_eq!(body(&snapshot, "&instance=&after=204"), last);
        assert_eq!(log(&snapshot, "&instance=other").status, 409);
        crate::worker_log::abandon("run-a");
        assert_eq!(route_test(&get("/"), &snapshot, &config).status, 200);
    }

    #[test]
    fn item_page_shows_every_field_and_the_forge_link() {
        let snapshot = canned_snapshot();
        let config = canned_config();
        let item = item_from_query(&snapshot, &parse_query("kind=review&ref=obs:123"))
            .unwrap()
            .unwrap();
        let html = render_item(&snapshot, &config, item);
        assert!(html.contains("Store-read snapshot as of"), "got: {html}");
        assert!(
            html.contains("https://build.opensuse.org/request/show/123"),
            "got: {html}"
        );
        assert!(
            html.contains("&quot;reference&quot;: &quot;obs:123&quot;"),
            "got: {html}"
        );
        let item = item_from_query(&snapshot, &parse_query("kind=updater&package=theta"))
            .unwrap()
            .unwrap();
        let html = render_item(&snapshot, &config, item);
        assert!(
            html.contains("https://build.opensuse.org/request/show/456"),
            "got: {html}"
        );
        assert!(
            html.contains("&quot;package&quot;: &quot;theta&quot;"),
            "got: {html}"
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
        assert!(entries
            .iter()
            .any(|e| e.comparison.is_none() && e.comparison_id.is_some()));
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
        assert!(!std::fs::read_to_string(cache)
            .unwrap()
            .contains(&format!("+edit {remove}")));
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
        assert!(queue
            .find_for("delta", "other")
            .unwrap()
            .comparison_id
            .is_none());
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
            assert!(!std::fs::read_to_string(&pending)
                .unwrap()
                .contains("committed A"));
            std::fs::remove_dir(&cache).unwrap();
            save(&mut queue).unwrap();
            drop(queue);
            assert!(!pending.exists());
            assert!(!std::fs::read_to_string(cache)
                .unwrap()
                .contains("committed A"));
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
                assert!(std::fs::read_to_string(&cache)
                    .unwrap()
                    .contains("+retry evidence"));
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
            assert!(std::process::Command::new("mkfifo")
                .arg(&cache)
                .status()
                .unwrap()
                .success());
            assert!(load()[0].comparison.is_none());
        }
        std::fs::remove_file(format!("{queue_path}.comparisons")).unwrap();
        let api = get("/api/item?kind=updater&package=delta&instance=obs");
        let html = get("/item?kind=updater&package=delta&instance=obs");
        for _ in 0..2 {
            let body = route_test(&api, &snapshot, &config).body;
            let json: serde_json::Value = serde_json::from_str(&body).unwrap();
            assert_eq!(json["comparison"]["patch"], "+<script>unsafe&</script>\n");
            assert!(!json["item"].to_string().contains("unsafe"));
            let page = route_test(&html, &snapshot, &config).body;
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
            for request in [&html, &api] {
                assert!(!route_test(request, &snapshot, &config)
                    .body
                    .contains("unsafe"));
            }
        }
        snapshot.entries = load();
        assert!(route_test(&api, &snapshot, &config)
            .body
            .contains("missing or evicted"));
    }

    #[test]
    fn item_lookup_needs_kind_and_names_nothing_unknown() {
        let snapshot = canned_snapshot();
        assert!(item_from_query(&snapshot, &parse_query("package=alpha")).is_err());
        assert!(item_from_query(&snapshot, &parse_query("kind=other&package=alpha")).is_err());
        assert!(item_from_query(&snapshot, &parse_query("kind=updater")).is_err());
        assert!(
            item_from_query(&snapshot, &parse_query("kind=updater&package=nope"))
                .unwrap()
                .is_none()
        );
        assert!(item_from_query(
            &snapshot,
            &parse_query("kind=review&ref=obs:1&instance=default")
        )
        .unwrap()
        .is_some());
        assert!(item_from_query(
            &snapshot,
            &parse_query("kind=review&ref=obs:1&instance=other")
        )
        .unwrap()
        .is_none());
        // A query matching more than one item is ambiguous (400),
        // not the first match: a package in two instances, or a
        // reference in two instances, with no instance given.
        let mut ambiguous = canned_snapshot();
        let mut second_theta = test_entry("theta", UpdateKind::Routine);
        second_theta.instance = "other".to_string();
        ambiguous.entries.push(second_theta);
        ambiguous.reviews.push(test_record("obs:1", "other"));
        assert!(matches!(
            item_from_query(&ambiguous, &parse_query("kind=updater&package=theta")),
            Err(ItemLookupError::Ambiguous)
        ));
        assert!(matches!(
            item_from_query(&ambiguous, &parse_query("kind=review&ref=obs:1")),
            Err(ItemLookupError::Ambiguous)
        ));
        // Naming the instance disambiguates.
        assert!(item_from_query(
            &ambiguous,
            &parse_query("kind=updater&package=theta&instance=other")
        )
        .unwrap()
        .is_some());
        assert!(item_from_query(
            &ambiguous,
            &parse_query("kind=review&ref=obs:1&instance=other")
        )
        .unwrap()
        .is_some());
        // And the route answers 400 with the ambiguous wording.
        let config = canned_config();
        let response = route_test(
            &get("/api/item?kind=updater&package=theta"),
            &ambiguous,
            &config,
        );
        assert_eq!(response.status, 400);
        let json: serde_json::Value = serde_json::from_str(&response.body).unwrap();
        assert_eq!(json["error"], "ambiguous item");
        let response = route_test(&get("/item?kind=review&ref=obs:1"), &ambiguous, &config);
        assert_eq!(response.status, 400);
        assert_eq!(response.body, "ambiguous item\n");
    }

    /// Build a decide-mutation request in tests: a POST to the
    /// given path with a JSON body and the `Content-Type:
    /// application/json` header set.
    fn post_decide(path: &str, body: &str) -> HttpRequest {
        HttpRequest {
            method: "POST".to_string(),
            path: path.to_string(),
            query: Vec::new(),
            body: body.as_bytes().to_vec(),
            content_type: Some("application/json".to_string()),
        }
    }

    /// Build a decide-mutation request with an explicit
    /// `Content-Type` (None = the header is absent).
    fn post_decide_content_type(path: &str, body: &str, content_type: Option<&str>) -> HttpRequest {
        HttpRequest {
            method: "POST".to_string(),
            path: path.to_string(),
            query: Vec::new(),
            body: body.as_bytes().to_vec(),
            content_type: content_type.map(str::to_string),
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
        let snapshot = canned_snapshot();
        let dashboard = dashboard_for(&snapshot, &canned_budget());
        let panel = BudgetPanel::from_snapshots(&dashboard, config, None);
        let published = ArcSwap::from_pointee(PublishedState::default());
        route(
            request,
            &dashboard,
            &panel,
            config,
            &mut ScanCache::default(),
            "config.yaml",
            queue,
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
        let dir = crate::test_support::test_tempdir().unwrap();
        let path = dir.path().join("queue.json");
        let mut queue = Queue::open(path.to_str().unwrap()).unwrap();
        let dry_run = DryRun::new(false);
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
    /// `Config::default()` is dry-run (mutations need `--live`),
    /// so the canned config would turn every live test into a
    /// would-do. The dry-run tests pass the override instead.
    fn live_config() -> Config {
        let mut config = canned_config();
        config.dry_run = false;
        config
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
        let page = render_item(&snapshot, &live_config(), Item::Updater(entry));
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
        // `forward-approved`.
        let dir = crate::test_support::test_tempdir().unwrap();
        let path = dir.path().join("queue.json");
        let mut queue = Queue::open(path.to_str().unwrap()).unwrap();
        queue.reviews_mut().push(held_forward_record());
        let dry_run = DryRun::new(false);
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
    fn lock_queue_or_503_locks_free_and_refuses_held() {
        // The one lock-or-refuse rule: a free queue hands the
        // guard over, a held queue answers 503 with the retry
        // message. Both mutation handlers read this, so a
        // handler that re-spelled the refusal breaks the 503
        // tests through the helper.
        let (queue, _dir, _path) = decide_test_queue();
        assert!(lock_queue_or_503(&queue, "decide for foo").is_ok());
        let _held = queue.lock().unwrap();
        let response = match lock_queue_or_503(&queue, "decide for foo") {
            Ok(_) => panic!("expected 503 for a held queue"),
            Err(response) => response,
        };
        assert_eq!(response.status, 503);
        assert!(
            response
                .body
                .contains("queue locked by a cycle, retry after the cycle"),
            "unexpected body: {}",
            response.body
        );
    }

    #[test]
    fn decide_returns_503_when_queue_locked() {
        // The never-block discipline: a decide POST while the
        // daemon holds the queue lock for a cycle answers 503,
        // retry after the cycle, instead of blocking on the lock.
        let (queue, _dir, _path) = decide_test_queue();
        let _held = queue.lock().unwrap();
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
        assert_eq!(response.status, 503);
    }

    #[test]
    fn review_decide_returns_503_when_queue_locked() {
        // Same discipline on the review-decide handler: a held
        // lock is 503, never a blocking wait.
        let (queue, _dir, _path) = decide_test_queue();
        let _held = queue.lock().unwrap();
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
        assert_eq!(response.status, 503);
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
    fn decide_dry_run_reports_would_do_and_writes_nothing() {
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
        assert_eq!(response.status, 200);
        let body: serde_json::Value = serde_json::from_str(&response.body).unwrap();
        assert_eq!(body["outcome"], "would-record");
        assert_eq!(body["recorded"], false);
        assert_eq!(body["dry_run"], true);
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
    fn decide_config_dry_run_reports_would_do() {
        // The canned config is dry-run and no override is given,
        // so the effective dry-run comes from the config: the
        // decision validates but writes nothing.
        let (queue, _dir, _path) = decide_test_queue();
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
        assert_eq!(response.status, 200);
        let body: serde_json::Value = serde_json::from_str(&response.body).unwrap();
        assert_eq!(body["outcome"], "would-record");
        assert_eq!(body["recorded"], false);
        let locked = lock_queue(&queue);
        assert_eq!(locked.find("esc-pkg").unwrap().status, "escalated");
    }

    #[test]
    fn decide_dry_run_graduation_reports_would_graduate() {
        let (queue, _dir, _path) = decide_test_queue();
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
        assert_eq!(response.status, 200);
        let body: serde_json::Value = serde_json::from_str(&response.body).unwrap();
        assert_eq!(body["outcome"], "would-graduate");
        assert_eq!(body["recorded"], false);
        let locked = lock_queue(&queue);
        assert!(!locked.find("grad-pkg").unwrap().testing_graduated);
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

    /// Route a decide mutation against a seeded UiState: the
    /// production route over the state's live queue and published
    /// slot, with the dashboard read back from the publication
    /// like `handle_connection` reads it — so the test proves
    /// what a GET after the POST would serve.
    fn route_decide_published_test(
        request: &HttpRequest,
        state: &UiState,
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
            })
            .unwrap_or_else(|| dashboard_for(&canned_snapshot(), &canned_budget()));
        let panel = BudgetPanel::from_snapshots(&dashboard, config, None);
        route(
            request,
            &dashboard,
            &panel,
            config,
            &mut ScanCache::default(),
            "config.yaml",
            &state.queue,
            &state.published,
            dry_run_override,
            remote,
        )
    }

    /// A UiState around the decide-test queue, seeded from the
    /// live queue and observer like the daemon seeds at startup:
    /// the publication the decide-refresh tests read back.
    fn decide_test_state() -> (
        Arc<UiState>,
        crate::test_support::TestTempDir,
        std::path::PathBuf,
    ) {
        let (queue, dir, path) = decide_test_queue();
        (seed_state(queue, &path), dir, path)
    }

    fn seed_state(queue: Mutex<Queue>, path: &std::path::Path) -> Arc<UiState> {
        let observer = test_observer(path.to_str().unwrap());
        let state = Arc::new(UiState {
            queue: Arc::new(queue),
            observer,
            published: ArcSwap::from_pointee(PublishedState::default()),
            config_path: "config.yaml".to_string(),
            dry_run_override: None,
        });
        {
            let queue_guard = state.queue.lock().unwrap();
            let observer_guard = state.observer.lock().unwrap();
            state.publish(&queue_guard, &observer_guard, None, CycleStatus::default());
        }
        state
    }

    pub(crate) fn watch_test_cycle(queue: Queue, path: &std::path::Path) -> Arc<UiState> {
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
    #[ignore = "uv run --with playwright cargo test --lib dashboard_browser -- --ignored"]
    fn dashboard_browser() {
        let (state, dir, _) = decide_test_state();
        let config = live_config();
        let request = HttpRequest {
            method: "GET".into(),
            path: "/api/queue".into(),
            query: parse_query("q=pkg&page=1"),
            body: Vec::new(),
            content_type: None,
        };
        let snapshot = state.read_published().unwrap().snapshot;
        let html = render_dashboard(
            &snapshot,
            &canned_panel(&snapshot, &config),
            &config,
            &ListQuery::from_query(&request.query),
            Some(&HashSet::new()),
            &CycleStatus::default(),
            None,
        );
        std::fs::write(dir.path().join("index.html"), html).unwrap();
        let mut paged = canned_snapshot();
        paged.reviews.clear();
        paged.entries = (0..240)
            .map(|i| test_entry(&format!("pkg-{i:03}"), UpdateKind::Routine))
            .collect();
        for (name, query) in [
            ("encoded", "state=pending&q=pkg%2D&page=2"),
            ("reordered", "q=pkg&state=pending&page=2"),
            ("explicit", "state=pending&q=pkg&page=2&tab=queue"),
            (
                "duplicate",
                "q=zzz&q=pkg&state=pending&page=2&tab=queue&tab=cycle",
            ),
        ] {
            for (endpoint, ext) in [("/", "html"), ("/api/queue", "json")] {
                let response = route_test(&get(&format!("{endpoint}?{query}")), &paged, &config);
                assert_eq!(response.status, 200);
                std::fs::write(dir.path().join(format!("{name}.{ext}")), response.body).unwrap();
            }
            std::fs::write(dir.path().join(format!("{name}.query")), query).unwrap();
        }
        for (name, query) in [
            ("queue", "tab=queue"),
            ("filtered", "tab=queue&progress=1"),
            ("cycle", "tab=cycle"),
            ("budget", "tab=budget"),
            ("held", "tab=held"),
            ("escalated", "tab=escalated"),
            ("in-progress", "tab=in-progress"),
            ("parked", "tab=parked"),
            ("orphaned", "tab=orphaned"),
        ] {
            let html = route_test(&get(&format!("/?{query}")), &snapshot, &config).body;
            std::fs::write(dir.path().join(format!("{name}.html")), html).unwrap();
        }
        let capture = |name| {
            let response =
                route_decide_published_test(&request, &state, &config, None, Some(loopback_addr()));
            assert_eq!(response.status, 200);
            std::fs::write(dir.path().join(format!("{name}.json")), response.body).unwrap();
        };
        state.publish(
            &state.queue.lock().unwrap(),
            &state.observer.lock().unwrap(),
            Some(PollSummary {
                items: 17,
                polled_forges: 1,
                ..Default::default()
            }),
            CycleStatus::default(),
        );
        let live = DryRun::new(false);
        state.mark_cycle_started(123);
        {
            let mut queue = state.queue.lock().unwrap();
            state.watch_cycle(&mut queue, false);
            queue.lock_entry("grad-pkg", "worker", 123, &live).unwrap();
            queue
                .set_status_for("grad-pkg", "", "in_progress", &live)
                .unwrap();
            queue.save(&live).unwrap();
            capture("start");
            queue.set_status_for("grad-pkg", "", "done", &live).unwrap();
            queue.save(&live).unwrap();
            capture("done");
            queue.on_progress = None;
            state.publish(
                &queue,
                &state.observer.lock().unwrap(),
                None,
                CycleStatus::default(),
            );
        }
        let response = route_decide_published_test(
            &post_decide(
                "/api/decide",
                r#"{"package":"esc-pkg","fingerprint":"build:why?","decision":"retry","decided_by":"tom"}"#,
            ),
            &state,
            &config,
            None,
            Some(loopback_addr()),
        );
        assert_eq!(response.status, 200);
        capture("decision");
        assert!(std::process::Command::new("python3")
            .arg("tests/dashboard_browser.py")
            .arg(dir.path())
            .status()
            .unwrap()
            .success());
    }

    #[test]
    fn worker_progress_preserves_cycle_budget_and_poll() {
        let (state, _dir, _path) = decide_test_state();
        let mut queue = state.queue.lock().unwrap();
        let observer = state.observer.lock().unwrap();
        state.publish(
            &queue,
            &observer,
            Some(PollSummary {
                items: 7,
                ..Default::default()
            }),
            CycleStatus::default(),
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
        assert_eq!(during.poll.unwrap().items, 7);
        let entry = during
            .snapshot
            .entries
            .iter()
            .find(|e| e.package == "grad-pkg")
            .unwrap();
        assert_eq!(entry.lock.as_ref().unwrap().step.as_deref(), Some("build"));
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
                method: "GET".to_string(),
                path: "/api/queue".to_string(),
                query: Vec::new(),
                body: Vec::new(),
                content_type: None,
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
                method: "GET".to_string(),
                path: "/api/queue".to_string(),
                query: Vec::new(),
                body: Vec::new(),
                content_type: None,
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
        fn start(state: &Arc<UiState>) -> Self {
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
                    Some(PollSummary::default()),
                    CycleStatus {
                        in_progress: false,
                        started_at: Some(1_700_000_000),
                        finished_at: Some(1_700_000_001),
                    },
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
        let mut server_stream = listener.accept().unwrap().0;
        client
            .write_all(b"GET /api/queue HTTP/1.1\r\n\r\n")
            .unwrap();
        // Both live locks held across the GET, like a cycle in
        // flight: the GET is handled only after the locks are
        // held, so the 200 proves the seeded publication serves
        // under contention.
        let _queue_held = state.queue.lock().unwrap();
        let _observer_held = state.observer.lock().unwrap();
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
        drop(_queue_held);
        drop(_observer_held);
        let mut response = String::new();
        client.read_to_string(&mut response).unwrap();
        assert!(
            response.starts_with("HTTP/1.1 200"),
            "response was: {response}"
        );
        assert!(response.contains("esc-pkg"), "response was: {response}");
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
                method: "GET".to_string(),
                path: "/api/queue".to_string(),
                query: Vec::new(),
                body: Vec::new(),
                content_type: None,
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
                method: "GET".to_string(),
                path: "/api/queue".to_string(),
                query: Vec::new(),
                body: Vec::new(),
                content_type: None,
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
        // midnight UTC and ticking two seconds per `today_utc`
        // read, a publish that re-read the clock for the budget
        // half would stamp it on the next day — the queue half's
        // SR count and the budget half's spend keyed to different
        // days. The one `now` in `publish` closes that straddle.
        let (state, _dir, _path) = decide_test_state();
        let _clock = crate::observer::PinnedToday::pin_at_instant(1_797_465_599);
        let _tick = crate::observer::PinnedTick::arm(2);
        {
            let queue_guard = state.queue.lock().unwrap();
            let observer_guard = state.observer.lock().unwrap();
            state.publish(&queue_guard, &observer_guard, None, CycleStatus::default());
        }
        let published = state.read_published().expect("published state");
        assert_eq!(published.budget.at, published.snapshot.snapshot_at);
        assert_eq!(
            day_of_epoch(published.budget.at),
            day_of_epoch(1_797_465_599)
        );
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
        assert!(published
            .snapshot
            .entries
            .iter()
            .any(|e| e.package == "esc-pkg" && e.handoff_decision.is_some()));
        assert_eq!(published.budget.at, 1_797_465_599);
        assert_eq!(published.snapshot.srs_filed_today, 1);
        assert_eq!(published.snapshot.snapshot_at, 1_797_465_630);
    }

    #[test]
    fn decide_dry_run_does_not_refresh_the_published_queue() {
        // A dry-run decision records nothing, so the publication
        // must keep the pre-decision state: the refresh runs only
        // after a live save.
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
        assert_eq!(response.status, 200);
        let body: serde_json::Value = serde_json::from_str(&response.body).unwrap();
        assert_eq!(body["outcome"], "would-record");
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
    fn review_decide_dry_run_overlong_invalid_decision_is_400() {
        // An overlong decision with an embedded newline must not
        // forge a log line or bypass the 500-char cap: the dry-run
        // invalid-decision log sanitizes the decision like every
        // other request-fed log site.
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
        assert_eq!(response.status, 400);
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
    fn review_decide_dry_run_writes_nothing() {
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
        assert_eq!(response.status, 200);
        let body: serde_json::Value = serde_json::from_str(&response.body).unwrap();
        assert_eq!(body["outcome"], "would-record");
        assert_eq!(body["recorded"], false);
        // The recorder has no dry-run gate, so the handler must
        // not call it: the record is untouched in memory and on
        // disk.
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
    fn review_decide_auth_refuses_a_remote_client() {
        // The third mutation handler has the same loopback-only
        // rule: a bearer <redacted> from a remote peer is refused
        // like any other non-loopback request. The header arrives
        // through the real parser, so the test pins the whole path,
        // not just the rule fn.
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
        // There is no token: a bearer header from a remote peer is
        // refused like any other non-loopback request. The header
        // arrives through the real parser, so the test pins the
        // whole path, not just the rule fn.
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
    fn decide_auth_refuses_a_remote_client_with_stale_token_env() {
        // The token is dropped: a stale FRESHCRAB_UI_TOKEN in the
        // environment grants nothing. The bearer matches the env
        // var exactly, so a restored bearer-equals-env check would
        // grant it — the 403 pins the loopback-only rule, not a
        // bearer mismatch. The header arrives through the real
        // parser, so the test pins the whole path, not just the
        // rule fn.
        std::env::set_var("FRESHCRAB_UI_TOKEN", "stale-token");
        let (queue, _dir, _path) = decide_test_queue();
        let body = r#"{"package":"esc-pkg","fingerprint":"build:why?","decision":"retry","decided_by":"tom"}"#;
        let raw = format!(
            "POST /api/decide HTTP/1.1\r\nAuthorization: Bearer stale-token\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
            body.len(),
            body
        );
        let request = parse_request(raw.as_bytes()).unwrap();
        let response =
            route_decide_test(&request, &queue, &live_config(), None, Some(remote_addr()));
        std::env::remove_var("FRESHCRAB_UI_TOKEN");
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
    fn priority_auth_loopback_only() {
        // Loopback is authorized; anything else is refused, and
        // an unknown peer counts as non-loopback. There is no
        // token to present.
        assert!(mutation_authorized(Some(loopback_addr())));
        assert!(!mutation_authorized(Some(remote_addr())));
        assert!(!mutation_authorized(None));
    }

    #[test]
    fn priority_parser_ignores_the_authorization_header() {
        // The header is no longer captured: a request carrying
        // one parses like any other, and a duplicate is not
        // ambiguous — there is nothing to disambiguate.
        let request = parse_request(
            b"POST /api/priority HTTP/1.1\r\nAuthorization: Bearer <redacted>\r\nContent-Length: 2\r\n\r\n{}",
        )
        .unwrap();
        assert_eq!(request.method, "POST");
        assert_eq!(request.path, "/api/priority");
        let request = parse_request(
            b"POST /api/priority HTTP/1.1\r\nAuthorization: Bearer <redacted>\r\nAuthorization: Bearer <redacted>\r\nContent-Length: 2\r\n\r\n{}",
        )
        .unwrap();
        assert_eq!(request.method, "POST");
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
        // A bearer header does not open it: there is no token.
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
        ] {
            let (response, _text, _dir) =
                post_priority_on_temp_config(body, "", Some(loopback_addr()));
            assert_eq!(response.status, 400, "body was: {body}");
        }
    }

    #[test]
    fn priority_get_is_405_naming_post() {
        let response = route_test(&get("/api/priority"), &canned_snapshot(), &canned_config());
        assert_eq!(response.status, 405);
        assert!(
            response.body.contains("use POST"),
            "body was: {}",
            response.body
        );
    }

    #[test]
    fn router_serves_pages_json_and_errors() {
        let snapshot = canned_snapshot();
        let config = canned_config();
        let response = route_test(&get("/"), &snapshot, &config);
        assert_eq!(response.status, 200);
        assert!(response.body.contains("freshcrab queue"));
        let response = route_test(&get("/api/queue"), &snapshot, &config);
        assert_eq!(response.status, 200);
        let json: serde_json::Value = serde_json::from_str(&response.body).unwrap();
        assert_eq!(json["total"], 15);
        assert_eq!(json["shown"], 15);
        assert_eq!(json["rows"][0]["handle"], "beta");
        // Priority serializes as the lowercase word, as before.
        assert_eq!(json["rows"][0]["priority"], "security");
        let response = route_test(&get("/api/queue?queue=hotfix"), &snapshot, &config);
        let json: serde_json::Value = serde_json::from_str(&response.body).unwrap();
        assert_eq!(json["total"], 2);
        let response = route_test(&get("/api/item?kind=review&ref=obs:1"), &snapshot, &config);
        assert_eq!(response.status, 200);
        assert!(response.body.contains("\"kind\": \"review\""));
        let response = route_test(&get("/item?kind=updater&package=nope"), &snapshot, &config);
        assert_eq!(response.status, 404);
        assert!(response.body.contains("no such item"));
        let response = route_test(
            &get("/api/item?kind=updater&package=nope"),
            &snapshot,
            &config,
        );
        assert_eq!(response.status, 404);
        assert!(response.body.contains("\"error\""));
        let response = route_test(&get("/item"), &snapshot, &config);
        assert_eq!(response.status, 400);
        let response = route_test(&get("/nope"), &snapshot, &config);
        assert_eq!(response.status, 404);
        assert!(response.body.contains("no such route"));
        let mut post = get("/");
        post.method = "POST".to_string();
        let response = route_test(&post, &snapshot, &config);
        assert_eq!(response.status, 405);
        // An unknown path is a 404 whatever the method; a known
        // path with a wrong method stays a 405.
        let mut post = get("/nope");
        post.method = "POST".to_string();
        let response = route_test(&post, &snapshot, &config);
        assert_eq!(response.status, 404);
        assert!(response.body.contains("no such route"));
        let mut post = get("/api/nope");
        post.method = "POST".to_string();
        let response = route_test(&post, &snapshot, &config);
        assert_eq!(response.status, 404);
        let json: serde_json::Value = serde_json::from_str(&response.body).unwrap();
        assert_eq!(json["error"], "no such route");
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
        let row = entry_row(&working, &snapshot, &config, now);
        assert_eq!(row.phase, "updating");
        assert!(!row.stale);
        assert_eq!(row.ask, None);
        let mut stale = test_entry("stale", UpdateKind::Routine);
        stale.status = "in_progress".to_string();
        stale.lock = Some(ItemLock::new("worker-1", now - 3600));
        let row = entry_row(&stale, &snapshot, &config, now);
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
        let row = entry_row(&waiting, &snapshot, &config, now);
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
        let row = entry_row(&routing, &snapshot, &config, now);
        assert_eq!(row.phase, "queued");
        assert_eq!(row.ask, None);
        // Skipped work is off the board: a done entry without an
        // SR projects as no phase, never queued.
        let mut skipped = test_entry("skipped", UpdateKind::Routine);
        skipped.status = "done".to_string();
        let row = entry_row(&skipped, &snapshot, &config, now);
        assert_eq!(row.phase, "");
        assert_eq!(row.state, "done");
        let record = test_record("obs:9", "default");
        let row = record_row(&record, &config, now_unix());
        assert_eq!(row.phase, "");
        assert!(!row.stale);
        assert_eq!(row.ask, None);
    }

    #[test]
    fn dashboard_table_renders_the_open_ask() {
        // The ask is a dashboard column, not JSON-only: a human
        // reading the queue view sees the open question.
        let mut snapshot = canned_snapshot();
        let waiting = snapshot
            .entries
            .iter_mut()
            .find(|entry| entry.package == "epsilon")
            .unwrap();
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
        let config = canned_config();
        let response = route_test(&get("/"), &snapshot, &config);
        assert_eq!(response.status, 200);
        assert!(response.body.contains(">Phase / Ask</th>"));
        assert!(response.body.contains("which path?"));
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
    fn spend_links_combine_instances_and_escape_exact_names() {
        let mut snapshot = canned_snapshot();
        let name = "a+<&";
        for (entry, instance) in snapshot.entries.iter_mut().zip(["one", "two"]) {
            entry.package = name.into();
            entry.instance = instance.into();
        }
        let config = canned_config();
        let mut budget = canned_budget();
        let mut second = spend_row(name, 2);
        budget.snapshot.reserved = (10, 7);
        second.model = "<model>".into();
        second.step = "test".into();
        budget.snapshot.attribution_today = vec![spend_row(name, 1)];
        budget.snapshot.attribution_month = vec![
            spend_row("z", 3),
            spend_row(name, 1),
            second,
            spend_row("A+<&", 0),
        ];
        let render =
            |url: &str| route_test_with_budget(&get(url), &snapshot, &budget, &config).body;
        let link = "/budget?period=month&amp;package=a%2B%3C%26";
        for instance in ["one", "two"] {
            assert!(render(&format!(
                "/item?kind=updater&package=a%2B%3C%26&instance={instance}"
            ))
            .contains(link));
        }
        let table = render("/budget");
        assert!(table.contains(link), "{table}");
        assert!(table.find("a+&lt;&amp;").unwrap() < table.find(">z</a>").unwrap());
        assert!(table.contains("$0.000000"));
        assert!(table.contains("10 tokens ($0.000007)"));
        let detail = render(&link.replace("&amp;", "&"));
        assert!(detail.contains("$0.000003"));
        assert!(detail.contains("&lt;model&gt;"));
        assert!(!detail.contains("<model>"));
        assert!(!detail.contains("A+&lt;"));
        let json: serde_json::Value = serde_json::from_str(&render("/api/budget")).unwrap();
        let totals = &json["package_totals"];
        assert_eq!(totals["today"][0]["cost_micros"], 1);
        assert_eq!(totals["month"][0]["package"], name);
        assert_eq!(totals["month"][0]["cost_micros"], 3);
        assert_eq!(totals["month"][1]["package"], "z");
        assert_eq!(totals["month"][2]["cost_micros"], 0);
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
    fn oversized_budget_pages_do_not_repeat_page_one() {
        let snapshot = canned_snapshot();
        let config = canned_config();
        let mut budget = canned_budget();
        budget.snapshot.attribution_month.push(spend_row("foo", 1));
        let page = format!("page={}", usize::MAX as u128 + 1);
        let html = route_test_with_budget(
            &get(&format!("/budget?{page}")),
            &snapshot,
            &budget,
            &config,
        );
        assert!(html.body.contains("Page unavailable"));
        assert!(!html.body.contains(">foo</a>"));
        let response = route_test_with_budget(
            &get(&format!("/api/budget?{page}")),
            &snapshot,
            &budget,
            &config,
        );
        let json: serde_json::Value = serde_json::from_str(&response.body).unwrap();
        assert_eq!(json["package_coverage"]["month"]["page"], usize::MAX);
        assert_eq!(json["package_totals"]["month"], serde_json::json!([]));
        assert_eq!(json["attribution_month"], serde_json::json!([]));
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
        let json = budget_json(&panel, &page);
        assert_eq!(json["package_totals"]["month"].as_array().unwrap().len(), 2);
        assert_eq!(json["package_totals"]["month"][0]["package"], "pkg24");
        let html = spend::render(&panel, &page);
        assert!(html.contains("pkg24"));
        assert!(!html.contains("pkg23"));
        let detail = parse_query("package=foo&page=2");
        let json = budget_json(&panel, &detail);
        assert_eq!(json["package_totals"]["month"][0]["cost_micros"], 26);
        assert_eq!(json["attribution_month"].as_array().unwrap().len(), 1);
        let html = spend::render(&panel, &detail);
        assert!(html.contains("$0.000026"));
        assert!(html.contains("step25"));
        assert!(!html.contains("step24"));
        let past = parse_query("package=foo&page=3");
        let json = budget_json(&panel, &past);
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
        let all = budget_json(&panel, &[]);
        assert_eq!(all["attribution_month"][0], legacy);
        assert_eq!(all["package_coverage"]["month"]["status"], "unknown");
        assert_eq!(
            all["package_coverage"]["month"]["unknown_packages"],
            serde_json::json!(["old"])
        );
        assert_eq!(all["package_totals"]["month"].as_array().unwrap().len(), 1);
        assert_eq!(all["package_totals"]["month"][0]["package"], "exact");
        let filter = parse_query("package=old");
        let json = budget_json(&panel, &filter);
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
        let all = budget_json(&panel, &[]);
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
        let json = budget_json(&panel, &filter);
        assert_eq!(json["attribution_month"][0]["overflow"], true);
        assert_eq!(json["package_coverage"]["month"]["status"], "overflow");
        assert_eq!(json["package_coverage"]["month"]["packages"], 1);
        assert_eq!(json["package_totals"]["month"], serde_json::json!([]));
        let detail = spend::render(&panel, &filter);
        assert!(detail.contains("overflow; values clamped"));
        assert!(detail.contains("<td>Unavailable (overflow)</td>"));
        assert!(!detail.contains("$18446744073709.551615"));
        let other = budget_json(&panel, &parse_query("package=bar"));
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
            budget_json(&panel, &page)["package_coverage"]["month"]["overflow_packages"],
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
            let json = budget_json(&panel, &query);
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
            let plain = budget_json(&panel, &[]);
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
            let json = budget_json(&panel, &query);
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
        let json = budget_json(&panel, &[]);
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
            let json = budget_json(&panel, &query);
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
            let json = budget_json(&panel, &[]);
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
        let (_server, port) = spawn_ui_on_free_port(Arc::clone(&state), "127.0.0.1");
        let _queue = state.queue.lock().unwrap();
        let _observer = state.observer.lock().unwrap();
        let dashboard = http_get(port, "/?tab=budget");
        assert!(dashboard.contains("/budget?period=month"));
        assert_eq!(dashboard.matches("id=\"budget-spend\"").count(), 1);
        assert!(!dashboard.contains("published0 build"));
        let detail = http_get(port, "/budget?period=month&package=published0");
        assert!(detail.contains("href=\"/?tab=budget#budget-spend\""));
        assert!(detail.contains("$0.000321"));
        assert!(detail.contains("2023-11-14T22:13:20Z"));
        let api = http_get(port, "/api/budget?package=published0");
        let json: serde_json::Value =
            serde_json::from_str(api.split_once("\r\n\r\n").unwrap().1).unwrap();
        assert_eq!(json["snapshot_at"], 1_700_000_000);
        assert_eq!(json["package_totals"]["month"][0]["cost_micros"], 321);
    }

    #[test]
    fn budget_json_and_panel_carry_attribution() {
        let row = spend_row("foo", 225);
        let mut budget = canned_budget();
        budget.snapshot.attribution_today = vec![row.clone()];
        budget.snapshot.attribution_month = vec![row];
        let snapshot = canned_snapshot();
        let config = canned_config();
        let panel = BudgetPanel::from_snapshots(&dashboard_for(&snapshot, &budget), &config, None);
        let json = budget_json(&panel, &[]);
        assert_eq!(json["attribution_today"][0]["package"], "foo");
        assert_eq!(json["attribution_today"][0]["cache_read"], 20);
        assert_eq!(json["attribution_month"][0]["step"], "build");
        let html = render_budget_panel(&panel);
        assert!(html.contains("foo build test-model/opencode: 150 fresh + 25 cached tokens"));
        assert!(html.contains("/budget?period=today"));
        assert!(html.contains("/budget?period=month"));
        for period in ["today", "month"] {
            assert_eq!(json["package_totals"][period][0]["cost_micros"], 225);
            let html = spend::render(
                &panel,
                &parse_query(&format!("period={period}&package=foo")),
            );
            for value in ["build", "test-model", "opencode", "$0.000225"] {
                assert!(html.contains(value));
            }
        }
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
        let response = route_test(&get("/item"), &snapshot, &config);
        assert_eq!(response.status, 400);
        assert_eq!(response.content_type, "text/plain; charset=utf-8");
        assert_eq!(response.body, "bad request\n");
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
        let state = UiState {
            queue: Arc::new(Mutex::new(queue)),
            observer: Arc::clone(&observer),
            published: ArcSwap::from_pointee(PublishedState::default()),
            config_path: "config.yaml".to_string(),
            dry_run_override: None,
        };
        assert!(state.read_published().is_none());
        let poll = PollSummary {
            items: 7,
            polled_forges: 1,
            skipped_out_of_scope: 7,
            ..Default::default()
        };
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
            );
        }
        let published = state.read_published().expect("published state");
        assert!(!published.cycle.in_progress);
        assert_eq!(published.cycle.started_at, Some(1_700_000_000));
        assert_eq!(published.cycle.finished_at, Some(1_700_000_300));
        assert_eq!(published.poll.as_ref().unwrap().items, 7);
        assert_eq!(published.poll.as_ref().unwrap().skipped_out_of_scope, 7);
        state.mark_cycle_started(1_700_000_600);
        let published = state.read_published().expect("published state");
        assert!(published.cycle.in_progress);
        assert_eq!(published.cycle.started_at, Some(1_700_000_600));
        assert_eq!(published.cycle.finished_at, Some(1_700_000_300));
        // A cycle that recorded no poll keeps the last one.
        state.publish(
            &state.queue.lock().unwrap(),
            &observer.lock().unwrap(),
            None,
            CycleStatus {
                in_progress: false,
                started_at: Some(1_700_000_900),
                finished_at: Some(1_700_001_200),
            },
        );
        let published = state.read_published().expect("published state");
        assert_eq!(published.poll.as_ref().unwrap().items, 7);
        assert_eq!(published.cycle.finished_at, Some(1_700_001_200));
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
        let state = Arc::new(UiState {
            queue: Arc::new(Mutex::new(queue)),
            observer: test_observer(path.to_str().unwrap()),
            config_path: path.to_str().unwrap().to_string() + ".missing-config.yaml",
            dry_run_override: None,
            published: ArcSwap::from_pointee(PublishedState::default()),
        });
        {
            let queue_guard = state.queue.lock().unwrap();
            let observer_guard = state.observer.lock().unwrap();
            state.publish(&queue_guard, &observer_guard, None, CycleStatus::default());
        }
        let (_server, port) = spawn_ui_on_free_port(Arc::clone(&state), "127.0.0.1");
        // Both GETs land with the cycle's locks held: the first
        // proves the first GET serves the seeded state under
        // contention, the second that a later GET does too.
        let _queue_held = state.queue.lock().unwrap();
        let _observer_held = state.observer.lock().unwrap();
        let first = http_get(port, "/");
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
        let second = http_get(port, "/");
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

    /// The dashboard renders the daemon status as-is: a cycle in
    /// progress with its poll line, and the no-cycle-yet state
    /// when nothing ran.
    #[test]
    fn dashboard_shows_cycle_and_poll_status() {
        let snapshot = canned_snapshot();
        let config = canned_config();
        let poll = PollSummary {
            items: 7,
            polled_forges: 1,
            skipped_wrong_response: 1,
            skipped_out_of_scope: 7,
            ..Default::default()
        };
        let html = render_dashboard(
            &snapshot,
            &canned_panel(&snapshot, &config),
            &config,
            &ListQuery {
                tab: Some("cycle"),
                ..Default::default()
            },
            None,
            &CycleStatus {
                in_progress: true,
                started_at: Some(1_700_000_000),
                finished_at: Some(1_700_000_300),
            },
            Some(&poll),
        );
        let html = html.split("<script>").next().unwrap();
        assert!(html.contains("Cycle in progress since"), "got: {html}");
        assert!(html.contains("last cycle finished at"), "got: {html}");
        assert!(
            html.contains("Last poll: 7 items from 1 forge"),
            "got: {html}"
        );
        // Running after the first cycle, without a start stamp:
        // the in-progress line still carries the last finish.
        let html = render_dashboard(
            &snapshot,
            &canned_panel(&snapshot, &config),
            &config,
            &ListQuery {
                tab: Some("cycle"),
                ..Default::default()
            },
            None,
            &CycleStatus {
                in_progress: true,
                started_at: None,
                finished_at: Some(1_700_000_300),
            },
            Some(&poll),
        );
        let html = html.split("<script>").next().unwrap();
        assert!(html.contains("Cycle in progress"), "got: {html}");
        assert!(html.contains("last cycle finished at"), "got: {html}");
        // Running with no previous cycle: no finish line at all.
        let html = render_dashboard(
            &snapshot,
            &canned_panel(&snapshot, &config),
            &config,
            &ListQuery {
                tab: Some("cycle"),
                ..Default::default()
            },
            None,
            &CycleStatus {
                in_progress: true,
                started_at: Some(1_700_000_600),
                finished_at: None,
            },
            Some(&poll),
        );
        let html = html.split("<script>").next().unwrap();
        assert!(html.contains("Cycle in progress since"), "got: {html}");
        assert!(!html.contains("cycle finished at"), "got: {html}");
        assert!(html.contains("1 malformed"), "got: {html}");
        let html = render_dashboard(
            &snapshot,
            &canned_panel(&snapshot, &config),
            &config,
            &ListQuery {
                tab: Some("cycle"),
                ..Default::default()
            },
            None,
            &CycleStatus::default(),
            None,
        );
        let html = html.split("<script>").next().unwrap();
        assert!(html.contains("No cycle completed yet."), "got: {html}");
        assert!(
            html.contains("No poll recorded for the last cycle."),
            "got: {html}"
        );
    }

    /// The regression test for the empty dashboard: a seeded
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
        let state = Arc::new(UiState {
            queue: Arc::new(Mutex::new(queue)),
            observer: Arc::clone(&observer),
            published: ArcSwap::from_pointee(PublishedState::default()),
            config_path: path.to_str().unwrap().to_string() + ".missing-config.yaml",
            dry_run_override: None,
        });
        {
            let queue_guard = state.queue.lock().unwrap();
            let observer_guard = observer.lock().unwrap();
            state.publish(
                &queue_guard,
                &observer_guard,
                Some(PollSummary {
                    items: 7,
                    polled_forges: 1,
                    skipped_wrong_response: 1,
                    skipped_out_of_scope: 7,
                    ..Default::default()
                }),
                CycleStatus {
                    in_progress: true,
                    started_at: Some(1_700_000_000),
                    finished_at: None,
                },
            );
        }
        let (_server, port) = spawn_ui_on_free_port(Arc::clone(&state), "127.0.0.1");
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
        let response = http_get("GET / HTTP/1.1\r\nHost: localhost\r\n\r\n");
        assert!(
            response.starts_with("HTTP/1.1 200 OK\r\n"),
            "got: {}",
            sanitize_for_log(&response)
        );
        assert!(
            response.contains("freshcrab queue"),
            "got: {}",
            sanitize_for_log(&response)
        );
        let cycle = http_get("GET /?tab=cycle HTTP/1.1\r\nHost: localhost\r\n\r\n");
        assert!(
            cycle.contains("Cycle in progress since"),
            "got: {}",
            sanitize_for_log(&response)
        );
        assert!(
            cycle.contains("Last poll: 7 items from 1 forge"),
            "got: {}",
            sanitize_for_log(&response)
        );
        assert!(
            response.contains("No items match these filters"),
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
        assert_eq!(json["poll"]["items"], 7);
        assert_eq!(json["poll"]["skipped_wrong_response"], 1);
        assert_eq!(json["poll"]["skipped_out_of_scope"], 7);
    }

    /// The defensive path stays: a UiState that was never seeded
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
        let state = Arc::new(UiState {
            queue: Arc::new(Mutex::new(queue)),
            observer: test_observer(path.to_str().unwrap()),
            published: ArcSwap::from_pointee(PublishedState::default()),
            config_path: path.to_str().unwrap().to_string() + ".missing-config.yaml",
            dry_run_override: None,
        });
        let (_server, port) = spawn_ui_on_free_port(Arc::clone(&state), "127.0.0.1");
        let _held = state.queue.lock().unwrap();
        let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        stream
            .write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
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
    fn dashboard_pagination_hrefs_escape_ampersands() {
        let snapshot = canned_snapshot();
        let config = canned_config();
        let response = route_test(
            &get("/?page=2&queue=hotfix&kind=security"),
            &snapshot,
            &config,
        );
        assert_eq!(response.status, 200);
        assert!(
            response
                .body
                .contains("href=\"/?queue=hotfix&amp;kind=security&amp;page=1\""),
            "got: {}",
            response.body
        );
    }

    #[test]
    fn list_query_ignores_unknown_filter_values() {
        let query = ListQuery::from_query(&parse_query("kind=bogus&queue=bogus"));
        assert_eq!(query.kind, None);
        assert_eq!(query.queue, None);
        let query = ListQuery::from_query(&parse_query("kind=security&queue=hotfix"));
        assert_eq!(query.kind.as_deref(), Some("security"));
        assert_eq!(query.queue.as_deref(), Some("hotfix"));
        let snapshot = canned_snapshot();
        let config = canned_config();
        let response = route_test(&get("/api/queue?kind=bogus"), &snapshot, &config);
        let json: serde_json::Value = serde_json::from_str(&response.body).unwrap();
        assert_eq!(json["total"], 15);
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
            Err(ParseError::Incomplete)
        );
        assert_eq!(
            parse_request(b"GET / HTTP/1.1\r\nContent-Length: notanumber\r\n\r\n"),
            Err(ParseError::Malformed(Some("/".to_string())))
        );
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
    fn read_request_reads_a_head_and_body_one_byte_at_a_time() {
        let raw = b"GET /?q=a+b HTTP/1.1\r\nContent-Length: 3\r\n\r\nxyz";
        let mut reader = OneByteReader { bytes: raw, pos: 0 };
        let request = read_request(&mut reader, Instant::now() + Duration::from_secs(60)).unwrap();
        assert_eq!(request.path, "/");
        assert_eq!(request.query, vec![("q".to_string(), "a b".to_string())]);
        assert_eq!(request.body, b"xyz");
    }

    #[test]
    fn read_request_refuses_an_oversized_head() {
        let mut raw = b"GET / HTTP/1.1\r\n".to_vec();
        raw.extend(std::iter::repeat_n(b'a', MAX_REQUEST_BYTES));
        let mut reader = raw.as_slice();
        assert_eq!(
            read_request(&mut reader, Instant::now() + Duration::from_secs(60)),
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
            read_request(&mut reader, Instant::now() - Duration::from_secs(1)),
            Err(ParseError::Incomplete)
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
            );
            (result, started.elapsed())
        });
        let mut client = TcpStream::connect(addr).unwrap();
        client.write_all(b"GET / HTTP/1.1\r\n").unwrap();
        // Stall: hold the connection open, send nothing more.
        let (result, elapsed) = server.join().unwrap();
        assert_eq!(result, Err(ParseError::Incomplete));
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
    fn read_request_maps_a_timed_out_read_to_incomplete() {
        let mut reader =
            FailOnceReader::new(std::io::ErrorKind::TimedOut, b"GET / HTTP/1.1\r\n\r\n");
        assert_eq!(
            read_request(&mut reader, Instant::now() + Duration::from_secs(60)),
            Err(ParseError::Incomplete)
        );
    }

    #[test]
    fn read_request_maps_a_would_block_read_to_incomplete() {
        let mut reader =
            FailOnceReader::new(std::io::ErrorKind::WouldBlock, b"GET / HTTP/1.1\r\n\r\n");
        assert_eq!(
            read_request(&mut reader, Instant::now() + Duration::from_secs(60)),
            Err(ParseError::Incomplete)
        );
    }

    #[test]
    fn read_request_retries_an_interrupted_read() {
        let mut reader =
            FailOnceReader::new(std::io::ErrorKind::Interrupted, b"GET / HTTP/1.1\r\n\r\n");
        let request = read_request(&mut reader, Instant::now() + Duration::from_secs(60))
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
    /// the port in between (TOCTOU) — `spawn_ui_on_free_port`
    /// retries on AddrInUse instead of failing the test.
    fn ephemeral_port(bind: &str) -> u16 {
        let ip: IpAddr = bind.parse().unwrap();
        let listener = TcpListener::bind(SocketAddr::new(ip, 0)).unwrap();
        listener.local_addr().unwrap().port()
    }

    /// Spawn the dashboard on a free loopback port, retrying
    /// when the probed port is stolen before the bind.
    fn spawn_ui_on_free_port(state: Arc<UiState>, bind: &str) -> (JoinHandle<()>, u16) {
        for _ in 0..16 {
            let port = ephemeral_port(bind);
            match spawn_ui_server(Arc::clone(&state), bind, port, Config::default()) {
                Ok(handle) => return (handle, port),
                Err(e) if e.kind() == std::io::ErrorKind::AddrInUse => continue,
                Err(e) => panic!("spawn_ui_server failed: {e}"),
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
        let state = UiState {
            queue: Arc::new(Mutex::new(queue)),
            observer: test_observer(path.to_str().unwrap()),
            config_path: path.to_string_lossy().into_owned(),
            dry_run_override: None,
            published: ArcSwap::from_pointee(PublishedState::default()),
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
            .write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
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
    fn server_serves_the_dashboard_over_loopback() {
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
        let state = Arc::new(UiState {
            queue: Arc::new(Mutex::new(queue)),
            observer: test_observer(path.to_str().unwrap()),
            config_path: path.to_str().unwrap().to_string() + ".missing-config.yaml",
            dry_run_override: None,
            published: ArcSwap::from_pointee(PublishedState::default()),
        });
        let (_server, port) = spawn_ui_on_free_port(Arc::clone(&state), "127.0.0.1");
        let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        stream
            .write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .unwrap();
        let mut response = String::new();
        stream.read_to_string(&mut response).unwrap();
        assert!(
            response.starts_with("HTTP/1.1 200 OK\r\n"),
            "got: {}",
            sanitize_for_log(&response)
        );
        assert!(
            response.contains("freshcrab queue"),
            "got: {}",
            sanitize_for_log(&response)
        );
        assert!(
            response.contains("smoke"),
            "got: {}",
            sanitize_for_log(&response)
        );
        assert!(
            response.contains("Store-read snapshot:"),
            "got: {}",
            sanitize_for_log(&response)
        );
        {
            // A cycle owns both stores. The published item still follows fresh reports.
            let queue = state.queue.lock().unwrap();
            let observer = state.observer.lock().unwrap();
            state.publish(&queue, &observer, None, CycleStatus::default());
            let dir = crate::test_support::test_tempdir().unwrap();
            assert!(crate::worker_log::listen(dir.path(), "smoke-run"));
            let poll = || {
                let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
                stream
                    .set_read_timeout(Some(Duration::from_secs(3)))
                    .unwrap();
                stream.write_all(b"GET /api/item/log?kind=updater&package=smoke&run_id=smoke-run HTTP/1.1\r\nHost: localhost\r\n\r\n").unwrap();
                let mut response = String::new();
                stream.read_to_string(&mut response).unwrap();
                assert!(response.starts_with("HTTP/1.1 200 OK"), "{response}");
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
        // A `ui_bind` of `0.0.0.0` still starts the server — the
        // off-loopback bind logs a warning, it does not refuse
        // to listen. Reached over loopback, the dashboard answers
        // as usual.
        let path = crate::test_support::test_tmp_root().join(format!(
            "freshcrab-webui-smoke-v4-{}.json",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(format!("{}.lock", path.display()));
        let queue = Queue::open(path.to_str().unwrap()).unwrap();
        let state = Arc::new(UiState {
            queue: Arc::new(Mutex::new(queue)),
            observer: test_observer(path.to_str().unwrap()),
            config_path: path.to_str().unwrap().to_string() + ".missing-config.yaml",
            dry_run_override: None,
            published: ArcSwap::from_pointee(PublishedState::default()),
        });
        let port = {
            let listener = TcpListener::bind("0.0.0.0:0").unwrap();
            listener.local_addr().unwrap().port()
        };
        let _server =
            spawn_ui_server(Arc::clone(&state), "0.0.0.0", port, Config::default()).unwrap();
        let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        stream
            .write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .unwrap();
        let mut response = String::new();
        stream.read_to_string(&mut response).unwrap();
        assert!(
            response.starts_with("HTTP/1.1 200 OK\r\n"),
            "got: {}",
            sanitize_for_log(&response)
        );
        assert!(
            response.contains("freshcrab queue"),
            "got: {}",
            sanitize_for_log(&response)
        );
        drop(state);
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(format!("{}.lock", path.display()));
    }

    #[test]
    fn server_binds_ipv6_loopback() {
        // The IPv6 half of the loopback smoke test: a `ui_bind`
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
        let state = Arc::new(UiState {
            queue: Arc::new(Mutex::new(queue)),
            observer: test_observer(path.to_str().unwrap()),
            config_path: path.to_str().unwrap().to_string() + ".missing-config.yaml",
            dry_run_override: None,
            published: ArcSwap::from_pointee(PublishedState::default()),
        });
        let (_server, port) = spawn_ui_on_free_port(Arc::clone(&state), "::1");
        let mut stream = TcpStream::connect((std::net::Ipv6Addr::LOCALHOST, port)).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        stream
            .write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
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
        let state = Arc::new(UiState {
            queue: Arc::new(Mutex::new(queue)),
            observer: test_observer(path.to_str().unwrap()),
            config_path: path.to_str().unwrap().to_string() + ".missing-config.yaml",
            dry_run_override: None,
            published: ArcSwap::from_pointee(PublishedState::default()),
        });
        let (_server, port) = spawn_ui_on_free_port(Arc::clone(&state), "127.0.0.1");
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
    }

    #[test]
    fn sanitize_for_log_neutralizes_log_injection() {
        // A crafted value with an embedded newline must not be able
        // to forge a log line: no control character survives, and
        // the value is capped at one line.
        let crafted = "ok\nFAKE freshcrab-ui: listening on 1.2.3.4\r\nmore\x00tail";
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
    fn reload_gate_is_stale_only_on_a_new_mtime() {
        let t0 = SystemTime::UNIX_EPOCH;
        let t1 = SystemTime::UNIX_EPOCH + Duration::from_secs(1);
        let mut gate = ReloadGate::default();
        assert!(gate.stale(Some(t0)));
        assert!(gate.stale(None));
        gate.note_success(Some(t0));
        assert!(!gate.stale(Some(t0)));
        assert!(gate.stale(Some(t1)));
        assert!(gate.stale(None));
    }

    #[test]
    fn reload_gate_unchanged_matches_a_missing_mtime() {
        let mut gate = ReloadGate::default();
        assert!(gate.unchanged(None));
        gate.note_success(Some(SystemTime::UNIX_EPOCH));
        assert!(!gate.unchanged(None));
        assert!(gate.unchanged(Some(SystemTime::UNIX_EPOCH)));
    }

    #[test]
    fn reload_gate_logs_a_failure_once_per_distinct_error() {
        let mut gate = ReloadGate::default();
        assert!(gate.note_failure("boom"));
        assert!(!gate.note_failure("boom"));
        assert!(gate.note_failure("other"));
        gate.note_success(Some(SystemTime::UNIX_EPOCH));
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
            writeln!(file, "ui_port: {port}").unwrap();
            file.set_modified(SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(seconds))
                .unwrap();
        };
        write_config(9001, 10);
        let mut cache = ConfigCache::default();
        let mut config = Config::default();
        cache.reload_if_stale(path.to_str().unwrap(), &mut config);
        assert_eq!(config.ui_port, 9001);
        assert_eq!(
            cache.gate.mtime,
            std::fs::metadata(&path).unwrap().modified().ok()
        );
        // A changed file reloads; a missing file falls back to
        // the defaults, like the status path, and records the error.
        write_config(9002, 20);
        cache.reload_if_stale(path.to_str().unwrap(), &mut config);
        assert_eq!(config.ui_port, 9002);
        std::fs::remove_file(&path).unwrap();
        cache.reload_if_stale(path.to_str().unwrap(), &mut config);
        assert_eq!(config.ui_port, crate::config::DEFAULT_UI_PORT);
        assert!(cache.gate.last_error.is_some());
        assert!(cache.config_error().is_some());
        // A restored file reloads again and clears the error.
        write_config(9003, 30);
        cache.reload_if_stale(path.to_str().unwrap(), &mut config);
        assert_eq!(config.ui_port, 9003);
        assert!(cache.config_error().is_none());
    }

    #[test]
    fn scan_cache_reuses_the_scan_when_the_config_file_is_missing() {
        let mut cache = ScanCache::default();
        let first = cache.current_with(None).unwrap();
        let second = cache.current_with(None).unwrap();
        assert!(Arc::ptr_eq(&first, &second));
        // A config file appearing later still rescans.
        let third = cache.current_with(Some(SystemTime::UNIX_EPOCH)).unwrap();
        assert!(!Arc::ptr_eq(&first, &third));
    }

    #[test]
    fn scan_cache_reuses_the_scan_while_the_config_is_unchanged() {
        let mut cache = ScanCache::default();
        let first = cache.current_with(Some(SystemTime::UNIX_EPOCH));
        assert!(first.is_some(), "the empty geectl config still scans");
        let first = first.unwrap();
        let second = cache.current_with(Some(SystemTime::UNIX_EPOCH)).unwrap();
        assert!(Arc::ptr_eq(&first, &second));
        let third = cache
            .current_with(Some(SystemTime::UNIX_EPOCH + Duration::from_secs(1)))
            .unwrap();
        assert!(!Arc::ptr_eq(&first, &third));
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
            entries: vec![e1, e2],
            reviews: vec![a, b, c, old],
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
            entries: vec![],
            reviews: vec![record],
            last_cycle_dispatch: None,
            srs_filed_today: 0,
            reserved_sr_slots: 0,
            hygiene_watched: HashSet::new(),
            snapshot_at: now,
        };
        let stats = activity_stats(&snapshot, 0, now + DAY_SECS, now);
        assert_eq!(stats.reviewed, 0);
        assert_eq!(stats.reviewed_records, 0);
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
    fn activity_stats_pins_the_mock_shape() {
        let now = 1_800_000_000;
        let snapshot = canned_activity_snapshot(now);
        let day0 = day_start(now);
        let stats = activity_stats(&snapshot, day0 - 2 * DAY_SECS, day0 + DAY_SECS, now);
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
            entries: vec![],
            reviews: vec![never_filed, hotfix, filed],
            last_cycle_dispatch: None,
            srs_filed_today: 0,
            reserved_sr_slots: 0,
            hygiene_watched: HashSet::new(),
            snapshot_at: now,
        };
        let stats = activity_stats(&snapshot, day0, day0 + DAY_SECS, now);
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
            entries: vec![],
            reviews: vec![bare, decided],
            last_cycle_dispatch: None,
            srs_filed_today: 0,
            reserved_sr_slots: 0,
            hygiene_watched: HashSet::new(),
            snapshot_at: now,
        };
        let stats = activity_stats(&snapshot, day0, day0 + DAY_SECS, now);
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
        let stats = activity_stats(&snapshot, from, day0 + DAY_SECS, now);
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
            entries: vec![with_id, no_id, gitea],
            reviews: vec![forward, forward_only],
            last_cycle_dispatch: None,
            srs_filed_today: 0,
            reserved_sr_slots: 0,
            hygiene_watched: HashSet::new(),
            snapshot_at: now,
        };
        let stats = activity_stats(&snapshot, day0, day0 + DAY_SECS, now);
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
            entries: vec![entry],
            reviews: vec![record],
            last_cycle_dispatch: None,
            srs_filed_today: 0,
            reserved_sr_slots: 0,
            hygiene_watched: HashSet::new(),
            snapshot_at: now,
        };
        let stats = activity_stats(&snapshot, day0, day0 + DAY_SECS, now);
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
        let stats = activity_stats(&snapshot, from, to, now);
        assert_eq!(stats.days, 0);
        assert!(stats.per_day.is_empty());
        assert_eq!(stats.reviewed, 0);
        assert_eq!(stats.from, stats.to);
    }

    #[test]
    fn activity_empty_range_link_and_form_round_trip() {
        let now = 1_800_000_000;
        let snapshot = canned_activity_snapshot(now);
        // Entirely before retention: the page shows 0 days, and
        // the JSON link and the From/To form carry the original
        // custom query — not the resolved (from, from), which
        // would re-resolve as a 1-day range.
        let query = ActivityQuery {
            from: parse_day("2020-01-01"),
            to: parse_day("2020-01-31"),
            ..Default::default()
        };
        let html = render_activity(&snapshot, &query, now);
        assert!(html.contains("0 days"));
        assert!(html.contains("name=\"from\" value=\"2020-01-01\""));
        assert!(html.contains("name=\"to\" value=\"2020-01-31\""));
        assert!(html.contains("/api/activity?from=2020-01-01&to=2020-01-31"));
        // Following the JSON link re-resolves to the same empty range.
        let href = html
            .split("/api/activity?")
            .nth(1)
            .expect("JSON link")
            .split('"')
            .next()
            .expect("link end");
        let params: Vec<(String, String)> = href
            .split('&')
            .filter_map(|pair| {
                let (k, v) = pair.split_once('=')?;
                Some((k.to_string(), v.to_string()))
            })
            .collect();
        let relinked = ActivityQuery::from_query(&params);
        let (from, to) = resolve_activity_range(&relinked, now);
        assert_eq!(from, to);
        assert_eq!(activity_stats(&snapshot, from, to, now).days, 0);
        // A lone `from` in the future round-trips the same way:
        // the form leaves To blank and the link carries `from` only.
        let query = ActivityQuery {
            from: parse_day("2028-01-01"),
            ..Default::default()
        };
        let html = render_activity(&snapshot, &query, now);
        assert!(html.contains("name=\"from\" value=\"2028-01-01\""));
        assert!(html.contains("name=\"to\" value=\"\""));
        assert!(html.contains("/api/activity?from=2028-01-01\""));
    }

    #[test]
    fn bump_day_drops_timestamps_outside_the_table() {
        let from = 1_800_000_000;
        let mut per_day = vec![DayActivity {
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
    fn activity_page_rejected_to_us_table_shows_declined_verdicts_only() {
        let now = now_unix();
        let snapshot = canned_activity_snapshot(now);
        let config = canned_config();
        let page = route_test(&get("/activity"), &snapshot, &config);
        assert_eq!(page.status, 200);
        assert!(
            page.body.contains("<td>MINE-DECLINED</td>"),
            "got: {}",
            page.body
        );
        assert!(
            !page.body.contains("<td>FORWARDED</td>"),
            "got: {}",
            page.body
        );
    }

    #[test]
    fn activity_stats_empty_range_is_zero() {
        let snapshot = QueueSnapshot {
            entries: vec![],
            reviews: vec![],
            last_cycle_dispatch: None,
            srs_filed_today: 0,
            reserved_sr_slots: 0,
            hygiene_watched: HashSet::new(),
            snapshot_at: 0,
        };
        let stats = activity_stats(&snapshot, 0, 7 * DAY_SECS, 0);
        assert_eq!(stats.reviewed, 0);
        assert_eq!(stats.rejected_by_us_pct, 0.0);
        assert_eq!(stats.rejected_to_us_pct, 0.0);
        assert_eq!(stats.per_day.len(), 7);
        assert!(stats.per_day.iter().all(|d| d.accepted_pct.is_none()));
        assert!(stats.per_day.iter().all(|d| d.reviewed == 0));
    }

    #[test]
    fn activity_graph_breaks_on_undefined_days() {
        let now = 1_800_000_000;
        let snapshot = canned_activity_snapshot(now);
        let day0 = day_start(now);
        let stats = activity_stats(&snapshot, day0 - 2 * DAY_SECS, day0 + DAY_SECS, now);
        let svg = render_activity_graph(&stats.per_day);
        assert!(svg.contains("<svg"));
        assert_eq!(svg.matches("role=\"img\"").count(), 3);
        assert_eq!(svg.matches("<svg width=\"100%\"").count(), 3);
        assert!(svg.contains("stroke-dasharray=\"none\""));
        assert!(svg.contains("stroke-dasharray=\"10 5\""));
        // % rejected to us is undefined on day 1 (no forward
        // decided), so its line breaks into two isolated diamonds.
        assert_eq!(svg.matches("<polyline").count(), 2);
        assert_eq!(
            svg.matches("fill=\"var(--pico-contrast)\"><path").count(),
            2
        );
    }

    #[test]
    fn activity_page_rounds_daily_percentages() {
        let now = now_unix();
        let mut snapshot = canned_activity_snapshot(now);
        let mut record = test_record("obs:105", "default");
        record.action_history = vec![
            activity_action("accept", now),
            activity_action("accept", now),
            activity_action("request-changes", now),
        ];
        snapshot.reviews = vec![record];
        let html = route_test(&get("/activity"), &snapshot, &canned_config()).body;
        assert!(html.contains("<td>66.7%</td><td>33.3%</td>"));
    }

    #[test]
    fn activity_routes_render_stats_graph_and_dashboard_link() {
        let now = now_unix();
        let snapshot = canned_activity_snapshot(now);
        let config = canned_config();
        let page = route_test(&get("/activity"), &snapshot, &config);
        assert_eq!(page.status, 200);
        assert!(page.body.contains("Activity"));
        // The heading labels the 30-day lookback, which the
        // range covers exactly.
        assert!(page.body.contains("last 30 days ("));
        assert!(!page.body.contains("last 31 days"));
        // The default 30-day range also catches the old record's
        // request-changes (6 days back), so the route totals are
        // 5 reviewed / 3 rejected, not the 3-day totals.
        assert!(page.body.contains("Rejected by us 60.0% (3 of 5)"));
        assert!(page.body.contains("Rejected to us 50.0% (1 of 2)"));
        assert!(page
            .body
            .contains("<td>100.0%</td><td>0.0%</td><td>0.0%</td>"));
        assert!(page.body.contains("<td>50.0%</td><td>50.0%</td><td>—</td>"));
        assert!(page.body.contains("<svg"));
        assert!(page.body.contains("Per-day %"));
        let api = route_test(&get("/api/activity"), &snapshot, &config);
        assert_eq!(api.status, 200);
        let value: serde_json::Value = serde_json::from_str(&api.body).unwrap();
        assert_eq!(value["reviewed"], 5);
        assert_eq!(value["rejected_by_us"], 3);
        // 30 days: 29 days back plus today.
        assert_eq!(value["per_day"].as_array().unwrap().len(), 30);
        let dash = route_test(&get("/"), &snapshot, &config);
        assert!(dash.body.contains("href=\"/activity\""));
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
}
