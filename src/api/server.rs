use super::*;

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
pub(crate) struct AuditLogLimiter {
    pub(crate) window_start: Option<Instant>,
    pub(crate) printed: usize,
    pub(crate) suppressed: usize,
}

impl AuditLogLimiter {
    /// Whether this line prints now; a rolled window first
    /// reports how many lines the last window suppressed.
    pub(crate) fn admit(&mut self, now: Instant) -> (bool, usize) {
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

pub(crate) fn audit_detail_pending() -> bool {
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
pub(crate) enum AuditBudget {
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

pub(crate) fn audit_log_bounded(line: String, budget: AuditBudget) {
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
    /// Unknown items needing human review, carried beside
    /// the rows so the dashboard shows and counts them.
    pub unknown_items: Vec<crate::queue::UnknownItemRecord>,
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
    /// The hygiene sweep state beside the watched set:
    /// last run, failure backoff, and the findings still
    /// qualifying, so the dashboard section renders the
    /// sweep itself, not only the package names it watches.
    pub hygiene: crate::api_dto::HygieneStateDto,
    pub snapshot_at: u64,
    /// True when the snapshot reads the dry-run shadow fork:
    /// the namespace of the state shown, fixed at startup
    /// whatever the config gate now says.
    pub shadow: bool,
    /// The incoming-queue escalations awaiting the human
    /// (newest serving window, oldest first), the full
    /// retained count, the latest poll's watching-nothing
    /// warnings, and when it last ran: the dashboard queue
    /// and escalated sections read these beside the review
    /// records, and the banner reads the warnings.
    pub incoming: Vec<crate::review_queue::IncomingEscalation>,
    pub incoming_total: usize,
    pub incoming_warnings: Vec<String>,
    pub incoming_last_poll_unix: u64,
    /// The arms (OBS instances plus GitHub hosts) the
    /// latest incoming poll scanned, beside its stamp: the
    /// UI renders both, so never-polled, stale, and
    /// polled-empty are distinguishable.
    pub incoming_arms_scanned: usize,
}

/// The most incoming escalations one snapshot serves: the
/// store retains more, and `incoming_total` says so.
pub(crate) const MAX_SERVED_INCOMING: usize = 200;

/// The published hygiene state from the store: the sweep
/// stamp, the failure backoff, and every first-seen record
/// still standing, oldest first. Keys are
/// `pkg:<project>/<package>` and
/// `repo:<project>/<repository>`; a key in neither shape
/// names no finding the section can state and is skipped,
/// like the watched-package projection skips it.
fn hygiene_state(queue: &Queue) -> crate::api_dto::HygieneStateDto {
    let mut findings: Vec<crate::api_dto::HygieneFindingDto> = queue
        .hygiene_first_seen()
        .iter()
        .filter_map(|(key, record)| {
            let (kind, rest) = if let Some(rest) = key.strip_prefix("pkg:") {
                ("package", rest)
            } else {
                ("repository", key.strip_prefix("repo:")?)
            };
            let (project, name) = rest.rsplit_once('/')?;
            Some(crate::api_dto::HygieneFindingDto {
                kind: kind.to_string(),
                project: project.to_string(),
                name: name.to_string(),
                first_seen_unix: record.first_seen,
                reason: record.notified_reason.clone(),
                // The record's held flag, or — for records
                // written before the flag — the ambiguous
                // evidence the partition itself judges held:
                // either way the finding never enforces.
                held_never_enforce: record.held_never_enforce
                    || record
                        .notified_reason
                        .contains(crate::hygiene::AMBIGUOUS_TARGET_PROJECT_REASON),
            })
        })
        .collect();
    findings.sort_by(|a, b| {
        a.first_seen_unix
            .cmp(&b.first_seen_unix)
            .then_with(|| a.project.cmp(&b.project))
            .then_with(|| a.name.cmp(&b.name))
    });
    let unrecorded = queue.hygiene_unrecorded();
    crate::api_dto::HygieneStateDto {
        last_run_unix: queue.cleanup_last_run(),
        retry_after_unix: queue.cleanup_backoff().retry_after(),
        failure_count: queue.cleanup_failure_count(),
        findings,
        unrecorded_notifier_disabled: unrecorded.notifier_disabled,
        unrecorded_notify_suppressed: unrecorded.notify_suppressed,
        unrecorded_duplicate: unrecorded.duplicate,
    }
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

    pub(crate) fn for_budget(queue: &Queue, now: u64, budget_at: u64) -> Self {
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
            unknown_items: queue.unknown_items().to_vec(),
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
            hygiene: hygiene_state(queue),
            snapshot_at: now,
            shadow: queue.is_shadow(),
            incoming: {
                let escalations = &queue.incoming_poll_state().escalations;
                let start = escalations.len().saturating_sub(MAX_SERVED_INCOMING);
                escalations[start..].to_vec()
            },
            incoming_total: queue.incoming_poll_state().escalations.len(),
            incoming_warnings: queue.incoming_poll_state().warnings.clone(),
            incoming_last_poll_unix: queue.incoming_poll_state().last_poll_unix,
            incoming_arms_scanned: queue.incoming_poll_state().arms_scanned,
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
pub(crate) fn refresh_published_snapshot(published: &ArcSwap<PublishedState>, queue: &Queue) {
    refresh_published_stage(published, queue, &crate::queue::StageProgress::default());
}

/// One stage-boundary publication: the rebuilt snapshot and
/// the boundary's poll and coverage swap in together, so a
/// read never mixes this stage's entries with the previous
/// cycle's poll or coverage. The cycle status and budget take
/// are preserved; unmerged disk overlays reapply onto the
/// rebuilt snapshot exactly as a plain progress refresh does.
pub(crate) fn refresh_published_stage(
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
/// the same stamp, so the change is unproven.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct FileStamp {
    pub(crate) modified: Option<SystemTime>,
    pub(crate) len: u64,
    #[cfg(unix)]
    pub(crate) inode: u64,
    #[cfg(unix)]
    pub(crate) ctime: i64,
    #[cfg(unix)]
    pub(crate) ctime_nsec: i64,
}

impl FileStamp {
    /// The stamp of the file at `path`, `None` when it cannot
    /// be stat-ed (missing or unreadable).
    pub(crate) fn of(path: &std::path::Path) -> Option<FileStamp> {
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
    pub(crate) fn synthetic(modified: SystemTime, len: u64) -> FileStamp {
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
    pub(crate) stamp: Option<FileStamp>,
    pub(crate) last_error: Option<String>,
}

impl ReloadGate {
    /// True when `current` is a different stamp from the last
    /// good load, or when either side has no stamp to compare:
    /// without a stamp the file cannot be proven unchanged, so
    /// the caller reloads.
    pub(crate) fn stale(&self, current: Option<FileStamp>) -> bool {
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
    pub(crate) fn unchanged(&self, current: Option<FileStamp>) -> bool {
        self.stamp == current
    }

    /// Forget the last failure: the current stamp matches the
    /// last good load again — an intervening changed file that
    /// failed to load has reverted (for example it appeared,
    /// failed, and was removed) — so the served value is
    /// current, and a warning naming that failure would never
    /// clear on its own: the unchanged early return runs no
    /// load to clear it.
    pub(crate) fn note_unchanged(&mut self) {
        self.last_error = None;
    }

    /// Record a good load at `stamp`: the gate stops reloading
    /// until the file changes, and forgets the last failure.
    pub(crate) fn note_success(&mut self, stamp: Option<FileStamp>) {
        self.stamp = stamp;
        self.last_error = None;
    }

    /// Record a failed load; true when this failure has not been
    /// logged yet (the caller logs it), false when the same
    /// failure was already logged.
    pub(crate) fn note_failure(&mut self, message: &str) -> bool {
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
    pub(crate) gate: ReloadGate,
    pub(crate) config_error: Option<String>,
    /// The mode boundary shared with the daemon loop. It
    /// outlives this cache: resetting the cache (scope apply)
    /// keeps the same ratchet.
    pub(crate) mode_boundary: SharedModeBoundary,
    /// The daemon-shared broker state the ratcheted gate
    /// tightens on every reload check: publication is
    /// tighten-only, so an unchanged-config request never
    /// erases a stricter gate the daemon cycle forced (a
    /// held dry flip's kill switch beside a dry-run
    /// boundary); cycle resets belong to the daemon.
    pub(crate) broker_state: Arc<crate::worker_broker::BrokerState>,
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
            self.mode_boundary.publish_restriction(&self.broker_state);
            return;
        }
        // Capture the switch generation before reading the
        // file, so a snapshot predating an operator switch
        // cannot undo it at clamp time.
        let snapshot_generation = self.mode_boundary.releaser_switch_generation();
        match load_config(path) {
            Ok(mut reloaded) => {
                self.mode_boundary
                    .clamp_reload(snapshot_generation, &mut reloaded);
                // Publish the ratcheted gate: a safe flip
                // observed here binds running brokers now,
                // not at the daemon's next reload.
                self.mode_boundary.publish_restriction(&self.broker_state);
                *config = reloaded;
                self.gate.note_success(stamp);
                self.config_error = None;
            }
            Err(e) => {
                // The last good config still serves, held to
                // the boundary the daemon may have ratcheted
                // since it loaded.
                self.mode_boundary.enforce(config);
                self.mode_boundary.publish_restriction(&self.broker_state);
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
    pub(crate) gate: ReloadGate,
    pub(crate) scan: Option<Arc<InstanceScan>>,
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
    pub(crate) fn current_with(&mut self, stamp: Option<FileStamp>) -> Option<Arc<InstanceScan>> {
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
pub(crate) fn try_lock_queue(queue: &Mutex<Queue>) -> Option<MutexGuard<'_, Queue>> {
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
    config: &Config,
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
            // UI base and notify trust like every other
            // handler's, and the fork judges under the same
            // trust settings: the caller passes the config
            // explicitly, never a defaulted one, so a
            // notify-bearing act on the fork is marked under
            // audit and sends nothing under human.
            disk.set_notifier(Notifier::from_env_with_config(config));
            disk.set_trust(config.trust);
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
    let notifier = Notifier::from_env_with_config(config);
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
pub(crate) const OVERLAY_ABSENT_REBUILD_LIMIT: u32 = 16;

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
    pub(crate) fn apply(&mut self, snapshot: &mut QueueSnapshot) -> bool {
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
    pub(crate) fn same_row(&self, other: &PendingOverlay) -> bool {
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
    pub(crate) fn step_to(&self, later: &PendingOverlay) -> PendingOverlay {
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

    pub(crate) fn absorb(&mut self, later: PendingOverlay) {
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
pub(crate) fn apply_overlays(snapshot: &mut QueueSnapshot, overlays: &mut Vec<PendingOverlay>) {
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
pub(crate) fn record_overlays(published: &ArcSwap<PublishedState>, landed: Vec<PendingOverlay>) {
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
pub(crate) fn overlay_row<T>(slot: &T, before: &T, after: &T) -> (Option<T>, bool)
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
    pub(crate) queue: Option<Arc<QueueSnapshot>>,
    pub(crate) budget: Option<Arc<BudgetTake>>,
    pub(crate) last_pair: Option<(Arc<QueueSnapshot>, Arc<BudgetTake>)>,
}

impl FallbackCache {
    pub(crate) fn take(
        &mut self,
        state: &ApiState,
        now: u64,
    ) -> Result<DashboardSnapshot, &'static str> {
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
pub(crate) fn take_cached<T, U, F>(
    mutex: &Mutex<T>,
    cached: &mut Option<Arc<U>>,
    take: F,
) -> Option<Arc<U>>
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
pub(crate) fn snapshot_for_at(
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
pub(crate) fn take_budget_at(observer: &Observer, now: u64) -> BudgetTake {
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
pub(crate) fn budget_take_for_at(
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
pub(crate) fn tool_metrics(metrics: &Metrics) -> ToolMetricsDto {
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
    pub(crate) fn is_protocol_refusal(&self) -> bool {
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
    pub(crate) inner: &'a mut TcpStream,
    pub(crate) deadline: Instant,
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
    pub(crate) bytes: Vec<u8>,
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

pub(crate) fn read_method_prefix_from<R: Read>(reader: &mut R, deadline: Instant) -> MethodPrefix {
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
pub(crate) fn read_chunk<R: Read>(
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
pub(crate) enum RequestBoundary {
    Daemon,
    UiNoPassword,
    UiBrowserAuth,
}

impl RequestBoundary {
    pub(crate) fn browser_auth(self) -> bool {
        self == Self::UiBrowserAuth
    }
}

pub(crate) fn read_request_boundary<R: Read>(
    reader: &mut R,
    deadline: Instant,
    peer: Option<SocketAddr>,
    boundary: RequestBoundary,
    loopback_peers: &[IpAddr],
) -> Result<HttpRequest, ParseError> {
    read_request_at(reader, deadline, boundary, peer, loopback_peers).map(|(request, _)| request)
}

pub(crate) fn partial_scope_target(head: &[u8]) -> Option<String> {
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

pub(crate) fn read_request_at<R: Read>(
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

pub(crate) struct RequestHead {
    pub(crate) method: String,
    pub(crate) target: String,
    pub(crate) content_length: usize,
    pub(crate) content_type: Option<String>,
    pub(crate) update_check_v1: bool,
    pub(crate) worker_protocol: bool,
    pub(crate) scope_protocol: bool,
    pub(crate) authorization: Option<String>,
    pub(crate) cookie: Option<String>,
    pub(crate) csrf_token: Option<String>,
    pub(crate) forwarded_proto: Option<String>,
    pub(crate) loopback_trusted: bool,
    pub(crate) forwarded_present: bool,
    pub(crate) origin_null: bool,
}

#[cfg(test)]
pub(crate) fn parse_request(mut bytes: &[u8]) -> Result<HttpRequest, ParseError> {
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
pub(crate) fn parse_request_ui(mut bytes: &[u8]) -> Result<HttpRequest, ParseError> {
    read_request_ui(
        &mut bytes,
        Instant::now() + Duration::from_secs(60),
        Some("127.0.0.1:12345".parse().unwrap()),
        false,
        &[],
    )
}

pub(crate) fn local_host(host: Option<&str>) -> bool {
    let Some(host) = host else { return false };
    // Host names are case-insensitive: LOCALHOST is local.
    let lower = host.to_ascii_lowercase();
    host.parse::<SocketAddr>()
        .is_ok_and(|addr| ip_is_loopback(addr.ip()))
        || host.parse::<std::net::IpAddr>().is_ok_and(ip_is_loopback)
        || lower.strip_prefix('[').is_some_and(|rest| {
            let (addr, port) = match rest.split_once(']') {
                Some((addr, "")) => (addr, None),
                Some((addr, rest)) => match rest.strip_prefix(':') {
                    Some(port) => (addr, Some(port)),
                    None => return false,
                },
                None => return false,
            };
            addr.parse::<std::net::IpAddr>().is_ok_and(ip_is_loopback)
                && port.is_none_or(|port| port.parse::<u16>().is_ok())
        })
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
pub(crate) fn authority(value: &str) -> Option<(String, Option<u16>)> {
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
pub(crate) fn origin_matches_host(origin: &str, host: &str, schemes: &[&str]) -> bool {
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

/// A browser Origin naming a local alias of this UI
/// (localhost, a loopback address) on the same port as a
/// local Host. Browsers treat localhost and 127.0.0.1 as
/// different origins, so a dashboard opened under one name
/// fetching under the other arrives same-site with a
/// mismatched Origin; both names are this machine. The
/// alias alone attests no peer: it only passes the origin
/// gate, and the handler's peer, token, CSRF, and
/// credential rules still decide the caller. A different
/// port or a non-local Origin still refuses.
pub(crate) fn local_alias_origin(host: Option<&str>, origin: &str) -> bool {
    let Some(host) = host else { return false };
    if !local_host(Some(host)) {
        return false;
    }
    let Some((scheme, origin_authority)) = origin.split_once("://") else {
        return false;
    };
    if !scheme.eq_ignore_ascii_case("http") || !local_host(Some(origin_authority)) {
        return false;
    }
    let normalize = |(name, port): (String, Option<u16>)| (name, port.filter(|port| *port != 80));
    match (authority(origin_authority), authority(host)) {
        (Some(origin), Some(host)) => normalize(origin).1 == normalize(host).1,
        _ => false,
    }
}

// CLI clients need no Origin. Browser mutations must come from this loopback UI.
pub(crate) fn local_origin(host: Option<&str>, origin: Option<&str>, site: Option<&str>) -> bool {
    let Some(origin) = origin else {
        return site.is_none_or(|value| value == "same-origin");
    };
    if site == Some("same-site") {
        return local_alias_origin(host, origin);
    }
    if site.is_some_and(|value| value != "same-origin") {
        return false;
    }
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
pub(crate) fn same_origin(host: Option<&str>, origin: Option<&str>, site: Option<&str>) -> bool {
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

pub const PAGE_READ_ROUTES: &[&str] = &[
    "/",
    "/budget",
    "/item",
    "/activity",
    // htmx fragments, the liveness stream and the static
    // script assets the dashboard loads: page reads, behind
    // the same UI auth and origin gates as the pages.
    "/fragments/needs-you",
    "/fragments/trust-strip",
    "/events/liveness",
    "/assets/htmx.min.js",
    "/assets/islands.js",
];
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
pub const GENERIC_MUTATION_ROUTES: &[&str] = &[
    "/api/priority",
    "/api/decide",
    "/api/review-decide",
    "/api/prepared-action",
];
pub const LOOPBACK_ONLY_READ_ROUTES: &[&str] = &["/scope", "/api/scope"];
pub const SCOPE_ROUTES: &[&str] = &["/api/scope", "/api/scope/preview", "/api/scope/apply"];
pub const LOOPBACK_ONLY_MUTATION_ROUTES: &[&str] = &[
    "/api/scope/preview",
    "/api/scope/apply",
    "/api/update-check",
    role_switch::PATH,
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
    // The role switch attests with the worker-control
    // protocol: same loopback-caller proof, same header.
    (
        role_switch::PATH,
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
pub(crate) fn origin_null_read_path(path: &str) -> bool {
    matches!(
        route_class(path),
        Some(RouteClass::PageRead | RouteClass::ApiRead)
    )
}

/// Browser reads: a loopback (or unknown) peer carrying browser
/// headers must name this loopback UI, or a DNS-rebound site
/// reads state through the victim's browser. A non-loopback
/// peer is judged by the daemon-token read gate instead,
/// and a headerless client (CLI, the UI's daemon fetch) passes.
pub(crate) fn read_origin_allowed(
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
pub(crate) fn loopback_only_message(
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
        // htmx fragment requests from this UI itself: the
        // headers htmx sets on its GETs. Treating them as
        // proxy identity voids loopback attestation and
        // 401s every live fragment (trust strip, needs-you)
        // for the passwordless loopback operator.
        "hx-request",
        "hx-trigger",
        "hx-trigger-name",
        "hx-target",
        "hx-current-url",
        "hx-boosted",
        "hx-history-restore-request",
        "hx-prompt",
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
pub(crate) fn parse_head(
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
    // The role switch attests with the worker-control
    // protocol header, so it shares the capture and the
    // local-Host origin branch below.
    let worker_control = is_worker_control(path) || path == role_switch::PATH;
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
        (site.is_none_or(|value| matches!(value, "same-origin" | "none"))
            && (origin.is_none()
                || origin_null
                || origin.is_some_and(|o| {
                    host.is_some_and(|host| origin_matches_host(o, host, &["http"]))
                })))
            || (site == Some("same-site") && origin.is_some_and(|o| local_alias_origin(host, o)))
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
                && ((site.is_none_or(|value| matches!(value, "same-origin" | "none"))
                    && origin.is_none_or(|o| {
                        host.is_some_and(|host| origin_matches_host(o, host, &["http"]))
                    }))
                    || (site == Some("same-site")
                        && origin.is_some_and(|o| local_alias_origin(host, o)))))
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
        || (site == Some("same-site") && origin.is_some_and(|o| local_alias_origin(host, o)))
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
