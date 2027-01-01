use super::*;

/// The forge reads the dispatch gate needs and the bounded wait
/// needs: the gate inputs
/// for one queued package, built from the store's review records
/// plus live OBS reads, and the devel-package build-results matrix
/// for the wait judge. The production implementation lives in
/// `crate::pipeline`; tests substitute a fake returning a canned
/// input and matrix.
pub trait GateSource {
    fn gate_input(
        &self,
        queue: &Queue,
        package: &str,
        entry: &QueueEntry,
    ) -> Result<GateInput, GateError>;

    /// The devel-package build-results matrix for the entry's
    /// package, carrying the devel project it was read for,
    /// plus the devel package name the cells belong to:
    /// the devel name can differ from the Factory name, and the
    /// wait judge filters cells by package name, so the judge must
    /// use the returned name — judging on the Factory name would
    /// read NoAnswer for a renamed devel package and file on a
    /// failed build. The matrix is read on the entry's own OBS
    /// client, so a tagged entry with no client fails closed
    /// instead of judging another instance's builds.
    fn build_results(&self, entry: &QueueEntry) -> Result<(BuildMatrix, String), GeectlError>;
}

/// One queue entry, one outcome: the dispatcher's view of the
/// worker. The dispatcher drives entries through this trait, not
/// the concrete worker, so a test can report the outcome the
/// live worker never produces yet (`Stuck`, the seam the LLM
/// worker reports through). The production implementation is the
/// concrete [`Worker`](crate::worker::Worker); tests substitute a
/// stub returning a canned outcome.
pub trait WorkerRunner {
    fn run(&self, entry: &QueueEntry, queue: &mut Queue) -> WorkerOutcome;

    /// Drive one member of a batched coordinated release
    /// through the batch's shared branch subproject. The
    /// default fails closed: a runner without batch support
    /// escalates the member instead of running it solo into a
    /// per-submission subproject.
    fn run_batch_member(
        &self,
        entry: &QueueEntry,
        _queue: &mut Queue,
        batch: &crate::worker::BatchDrive,
    ) -> WorkerOutcome {
        WorkerOutcome::Escalated {
            reason: format!(
                "runner does not support batch member runs ({} in {})",
                entry.package, batch.branch_project
            ),
            handoff: None,
        }
    }

    /// Resolve the batch's one shared branch subproject.
    /// `member` is any member entry (the gateway route); the
    /// default refuses, like `run_batch_member`.
    #[allow(clippy::result_large_err)]
    fn batch_branch_project(
        &self,
        _batch: &crate::batch::BatchRecord,
        _branch_packages: &[String],
        _member: &QueueEntry,
    ) -> Result<Option<String>, WorkerOutcome> {
        Err(WorkerOutcome::Escalated {
            reason: "runner does not support batch branch resolution".to_string(),
            handoff: None,
        })
    }

    /// The batch members' build-dependency graph, or `None`
    /// when it cannot be read (ordering falls back to sorted,
    /// a split decision holds all), plus the members'
    /// resolved devel (branch) package names either way, for
    /// the batch residue occupancy reads.
    fn batch_dependency_graph(
        &self,
        _batch: &crate::batch::BatchRecord,
        _member: &QueueEntry,
    ) -> (
        Option<std::collections::BTreeMap<String, std::collections::BTreeSet<String>>>,
        Vec<String>,
    ) {
        (None, Vec::new())
    }
    /// Stop the possible worker container for a spawn or
    /// intent that never landed. Returns whether it is
    /// confirmed stopped (see `UpdateExecutor::stop_spawn`:
    /// the production worker delegates to its executor, whose
    /// stop is the backend-agnostic authority). A false
    /// return keeps the caller's record standing.
    ///
    /// Required, never defaulted: every runner states how it
    /// confirms, so no runner reports an orphan stopped
    /// without touching it. A test runner that spawns no
    /// container confirms directly: there is no orphan, and
    /// dispatch logic must never shell the host's podman to
    /// learn that.
    fn stop_spawn(&self, spawn: &SpawnRecord) -> bool;

    /// The backend a dispatch through this runner may spawn
    /// under, named on the dispatch intent before the
    /// worker runs (see `UpdateExecutor::spawn_backend`).
    ///
    /// Required, never defaulted: a spawning runner that
    /// omitted the override would record a no-spawn
    /// intent whose crash orphan resolves by revoke alone
    /// with the container never stopped. A runner that
    /// spawns nothing states `None` explicitly; a wrapper
    /// forwards the wrapped runner's backend.
    fn spawn_backend(&self) -> Option<crate::config::AgentBackend>;

    /// Daemon grader outcomes produced through this runner
    /// since the last drain, for observer settlement. A
    /// runner that grades nothing drains empty; a wrapper
    /// forwards.
    fn take_grader_spends(&self) -> Vec<crate::worker::GraderSpend> {
        Vec::new()
    }

    /// The model a fresh grader run through this runner
    /// would spend on, for the dispatcher's budget
    /// reservation. A runner that grades nothing names none.
    fn grader_model(&self) -> Option<String> {
        None
    }

    /// Set this entry's grader budget decision on the
    /// runner, taken against the observer before it runs.
    fn set_grader_budget(&self, _budget: crate::worker::GraderBudget) {}

    /// Drain this entry's unconsumed grader budget decision
    /// after the entry, so an unused reservation releases.
    fn take_grader_budget(&self) -> crate::worker::GraderBudget {
        crate::worker::GraderBudget::Unchecked
    }
}

impl WorkerRunner for Worker<'_> {
    fn run(&self, entry: &QueueEntry, queue: &mut Queue) -> WorkerOutcome {
        Worker::run(self, entry, queue)
    }

    fn run_batch_member(
        &self,
        entry: &QueueEntry,
        queue: &mut Queue,
        batch: &crate::worker::BatchDrive,
    ) -> WorkerOutcome {
        Worker::run_batch_member(self, entry, queue, batch)
    }

    fn batch_branch_project(
        &self,
        batch: &crate::batch::BatchRecord,
        branch_packages: &[String],
        member: &QueueEntry,
    ) -> Result<Option<String>, WorkerOutcome> {
        let gateway = self.gateway_for(member)?;
        self.resolve_batch_branch_project(gateway, batch, branch_packages)
            .map_err(|e| {
                self.escalate_failure(
                    member,
                    &e,
                    "batch branch project resolution failed",
                    AuthForge::Obs,
                    "branch-project",
                    None,
                )
            })
    }

    fn batch_dependency_graph(
        &self,
        batch: &crate::batch::BatchRecord,
        member: &QueueEntry,
    ) -> (
        Option<std::collections::BTreeMap<String, std::collections::BTreeSet<String>>>,
        Vec<String>,
    ) {
        let Some(gateway) = self.gateway_for(member).ok() else {
            return (None, Vec::new());
        };
        Worker::batch_dependency_graph(self, gateway, batch)
    }

    fn stop_spawn(&self, spawn: &SpawnRecord) -> bool {
        Worker::stop_spawn(self, spawn)
    }

    fn spawn_backend(&self) -> Option<crate::config::AgentBackend> {
        Worker::spawn_backend(self)
    }

    fn take_grader_spends(&self) -> Vec<crate::worker::GraderSpend> {
        Worker::take_grader_spends(self)
    }

    fn grader_model(&self) -> Option<String> {
        Worker::grader_model(self).map(str::to_string)
    }

    fn set_grader_budget(&self, budget: crate::worker::GraderBudget) {
        Worker::set_grader_budget(self, budget);
    }

    fn take_grader_budget(&self) -> crate::worker::GraderBudget {
        Worker::take_grader_budget(self)
    }
}

/// Per-forge dispatch counts for one (forge, instance) pair:
/// how many entries reached the worker and how many skipped.
/// Keyed by `"{forge}/{instance}"` (see
/// `forge_dispatch_key`); updater dispatch counts OBS work under
/// `ForgeKind::Obs`, so the forge is "obs" for every row today
/// and the instance is the entry's instance.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ForgeDispatchCounts {
    /// Entries handed to the worker.
    pub dispatched: usize,
    /// Entries skipped: the same events the `skipped` total
    /// counts — a skipped row, a gated row, a waiting row, or a
    /// down-forge skip.
    pub skipped: usize,
    /// Entries stopped by the daily SR cap: the same events the
    /// `cap_stopped` total counts, counted apart from `skipped`
    /// so cap exhaustion is visible per leg, not folded into
    /// skips. Queue files written before this field existed load
    /// with zero (see `LastCycleDispatch::cap_stopped`).
    #[serde(default)]
    pub cap_stopped: usize,
}

/// The map key for one (forge, instance) pair's dispatch counts.
pub fn forge_dispatch_key(forge: &str, instance: &str) -> String {
    format!("{forge}/{instance}")
}

/// Render per-forge dispatch counts the way the cycle log and the
/// status view print them: one `forge/instance dispatched D
/// skipped S` segment per pair, sorted, joined with `; `. The key
/// renders stripped: a newline in a forge or instance name must
/// not forge an extra line in the cycle log or the status view
/// (see `crate::notify::strip_newlines`), so no call site has to
/// remember to strip it.
pub fn format_dispatch_by_forge(
    by_forge: &std::collections::BTreeMap<String, ForgeDispatchCounts>,
) -> String {
    by_forge
        .iter()
        .map(|(key, counts)| {
            let legs = dispatch_legs(counts)
                .iter()
                .map(|(label, n)| format!("{label} {n}"))
                .collect::<Vec<_>>()
                .join(" ");
            format!("{} {legs}", crate::notify::strip_newlines(key))
        })
        .collect::<Vec<_>>()
        .join("; ")
}

/// The three dispatch legs for one forge, in the shared order:
/// dispatched, skipped, cap-stopped. The labels and the order
/// live here once: the status view (via `format_dispatch_by_forge`)
/// and the budget panel both render these legs, so a new leg or
/// a reorder lands here and reaches both surfaces.
pub fn dispatch_legs(counts: &ForgeDispatchCounts) -> [(&'static str, usize); 3] {
    [
        ("dispatched", counts.dispatched),
        ("skipped", counts.skipped),
        ("cap-stopped", counts.cap_stopped),
    ]
}

/// One entry's outcome in a dispatch run, for the report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DispatchEntryOutcome {
    pub package: String,
    /// The forge this outcome's work belongs to (`ForgeKind::Obs`
    /// for updater dispatch: every dispatched entry is OBS work).
    pub forge: String,
    /// The instance this outcome's work belongs to (the entry's
    /// instance, or the matched down-set instance for a down-forge
    /// skip): the (forge, instance) pair is the key the per-forge
    /// counts aggregate on.
    pub instance: String,
    /// `filed`, `planned`, `skipped`, `escalated`, `stuck`, `gated`, `waiting`,
    /// or `pending-filing` (handed to the submitter, not yet filed).
    pub outcome: String,
    /// Why (for skipped/escalated/stuck), or the SR id (for filed).
    pub reason: String,
    /// The OBS request id, when an SR was filed.
    pub sr_id: Option<String>,
    /// True when the outcome files a forward (a review record),
    /// not a direct filing for a queue entry.
    pub forward: bool,
}

/// The report for one dispatch run. Serialized as JSON to stdout by the
/// CLI, so `freshcrab | jq` stays machine-readable.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DispatchReport {
    /// Entries handed to the worker.
    pub dispatched: usize,
    /// Entries whose request was filed (submit request or
    /// maintenance filing: a Gitea pull request or an SLE
    /// OBS incident).
    pub filed: usize,
    /// Entries planned in dry-run (nothing filed; preview state in shadow).
    pub planned: usize,
    /// Entries skipped (already handled: devel already new, open SR).
    pub skipped: usize,
    /// Forward candidates stopped by the daily SR cap: counted
    /// apart from `skipped`, so cap exhaustion is visible in the
    /// totals (the per-row outcome is `cap-stopped`).
    pub cap_stopped: usize,
    /// Entries escalated to a human.
    pub escalated: usize,
    /// A reviewer-discovery or delta-watch queue save failed
    /// mid-run: the in-memory queue holds a mutation the file
    /// lacks. The dispatcher itself never fails a save, so it
    /// stays false here — the pipeline sets it before the report
    /// prints.
    pub save_failed: bool,
    /// The review classification's health this run, additive
    /// in the stdout JSON: a ruleset that failed to load at
    /// any review stage reads degraded here, not only on
    /// stderr. The dispatcher itself never classifies, so it
    /// stays `None` here — the pipeline sets it before the
    /// report prints, like `save_failed`.
    pub review_classification: Option<crate::api_dto::ReviewClassificationHealthDto>,
    /// Entries parked with a handoff record for re-spawn with
    /// context (the LLM-side takeover).
    pub stuck: usize,
    /// Entries handed to a live-executor backend and parked with
    /// their lock held: the agent runs the steps asynchronously
    /// and the collect step finishes them.
    pub parked: usize,
    /// Entries whose filing the submitter held in testing mode.
    pub held: usize,
    /// Daily SR cap remaining after this run; `None` means the
    /// cap is unlimited.
    pub cap_remaining: Option<u32>,
    /// Per-forge dispatched/skipped counts, keyed
    /// `"{forge}/{instance}"`: the same events
    /// the `dispatched`/`skipped` totals count, broken down by
    /// the (forge, instance) pair. The map sums equal the totals.
    pub dispatch_by_forge: std::collections::BTreeMap<String, ForgeDispatchCounts>,
    pub outcomes: Vec<DispatchEntryOutcome>,
}

impl DispatchReport {
    /// Count one entry handed to the worker, for the (forge,
    /// instance) pair: the `dispatched` total and its per-forge
    /// count move together, so the map sums always equal the total.
    pub(crate) fn count_dispatched(&mut self, forge: &str, instance: &str) {
        self.dispatched += 1;
        self.dispatch_by_forge
            .entry(forge_dispatch_key(forge, instance))
            .or_default()
            .dispatched += 1;
    }

    /// Count one skipped entry, for the (forge, instance) pair:
    /// the `skipped` total and its per-forge count move together.
    /// Called for every event the `skipped` total counts — a
    /// skipped row, a gated row, a waiting row, or a down-forge
    /// skip — so the map sums always equal the total.
    pub(crate) fn count_skipped(&mut self, forge: &str, instance: &str) {
        self.skipped += 1;
        self.dispatch_by_forge
            .entry(forge_dispatch_key(forge, instance))
            .or_default()
            .skipped += 1;
    }

    /// Count one entry stopped by the daily SR cap, for the
    /// (forge, instance) pair: the `cap_stopped` total and its
    /// per-forge count move together, so the map sums always equal
    /// the total. The one cap-stop accounting: the dispatcher's
    /// pre-check calls it directly, and the pipeline fold carries
    /// the submitter's cap stops into it (see
    /// `fold_submitter_report`).
    pub(crate) fn count_cap_stopped(&mut self, forge: &str, instance: &str) {
        self.cap_stopped += 1;
        self.dispatch_by_forge
            .entry(forge_dispatch_key(forge, instance))
            .or_default()
            .cap_stopped += 1;
    }
}

/// The executor id the dispatcher locks entries under: the
/// assignment lock names the executor holding the item.
pub(crate) const DISPATCHER_EXECUTOR: &str = "dispatcher";

/// Distinct packages with LLM-kind handoffs that declare the LLM
/// backend down (the outage guard): repeated LLM-call failures
/// across different items, not one item failing repeatedly (that
/// is the per-fingerprint cap's job). The set accumulates across
/// runs in the queue store, so a batch smaller than the threshold
/// still trips the guard once enough distinct packages have
/// been seen. At default concurrency
/// (`crate::config::DEFAULT_CONCURRENCY` workers live at
/// once) the threshold is the whole live set failing — a shared-
/// dependency signature, not a per-item problem. A uniform backend failure reports the
/// same unknown for every item, so the key is the package, never
/// the unknown: three different unknowns on one package is three
/// per-item problems, the opposite signature.
pub const LLM_OUTAGE_PACKAGES: usize = crate::config::DEFAULT_CONCURRENCY as usize;

/// Release a reservation without recording spend, when one was
/// taken and an observer is present: the unit never started, or
/// its outcome was not recorded, so
/// its spend is not claimed either.
pub(crate) fn release_reservation(
    observer: &mut Option<&mut Observer>,
    reservation: Option<Reservation>,
) {
    if let (Some(obs), Some(res)) = (observer.as_deref_mut(), reservation) {
        obs.release(res.id);
    }
}

pub(crate) fn finish_dispatch_charge(
    queue: &mut Queue,
    observer: &mut Observer,
    dry: &DryRun,
    reservation: Option<u64>,
) -> Result<(), QueueError> {
    let Some(pending) = &queue.pending_dispatch else {
        return Ok(());
    };
    if let Some(id) = reservation {
        observer.hold_dispatch(pending, id);
    }
    if !crate::atomic::sync_parent(std::path::Path::new(queue.path())) {
        return Err(QueueError("dispatch directory sync failed".into()));
    }
    observer
        .commit_dispatch(pending, dry)
        .map_err(|e| QueueError(e.to_string()))?;
    if !crate::atomic::sync_parent(observer.path()) {
        return Err(QueueError("dispatch ledger directory sync failed".into()));
    }
    acknowledge_dispatch(queue, observer, dry)
}

pub(crate) fn acknowledge_dispatch(
    queue: &mut Queue,
    observer: &mut Observer,
    dry: &DryRun,
) -> Result<(), QueueError> {
    // The receipt may disappear only after no restart can replay the estimate.
    let pending = queue.pending_dispatch.as_mut().expect("committed dispatch");
    pending.acknowledged = true;
    let key = pending.key.clone();
    if !queue.save_with_durability(dry, true)? {
        return Err(QueueError(
            "dispatch acknowledgement directory sync failed".into(),
        ));
    }
    observer
        .retire_charge(&key, dry)
        .map_err(|e| QueueError(e.to_string()))?;
    queue.pending_dispatch = None;
    queue.save(dry)
}

/// The dispatcher. Holds the worker (which drives OBS through the gateway),
/// the config (concurrency, daily SR cap), and the dry-run mode.
/// The verdict kind as the operator reads it in the log and
/// the gated outcome's reason.
pub(crate) fn gate_kind_name(kind: GateKind) -> &'static str {
    match kind {
        GateKind::Stop => "STOP",
        GateKind::Incoming => "INCOMING",
        GateKind::LandedStop => "landed-STOP",
        GateKind::Forward => "FORWARD",
        GateKind::Proceed => "PROCEED",
        GateKind::CheckFailed => "CHECK-FAILED",
    }
}

pub struct Dispatcher<'a> {
    /// The entry watch scope, prepared once at construction:
    /// the dispatch scan asks per entry.
    pub(crate) entry_scope: PreparedEntryScope,
    /// The review index for entry-scope lookups, prepared
    /// from the first queue this run scans.
    pub(crate) entry_reviews: std::cell::RefCell<Option<crate::queue::ReviewIndex>>,
    pub(crate) membership: crate::queue::EntryMembership<'a>,
    pub(crate) scope_gateway: Option<&'a dyn ObsGateway>,
    pub(crate) worker: &'a dyn WorkerRunner,
    pub(crate) config: &'a Config,
    pub(crate) dry_run: &'a DryRun,
    /// Testing mode, snapshotted at construction: the dispatcher is
    /// built fresh every pipeline run, so the per-cycle mode is the
    /// snapshot — it never changes under a running dispatcher.
    pub(crate) testing: bool,
    pub(crate) gate_source: &'a dyn GateSource,
    /// The forges down this cycle: entries on a
    /// down (forge, instance) skip before the gate read — no live
    /// read, no save, recorded in the report only. Empty when the
    /// poll saw every forge answer.
    pub(crate) down_set: DownSet,
    /// The maintenance Gitea instance's alias: Gitea-routed
    /// entries skip when this instance is down — their worker reads
    /// the Gitea pool through the maintenance client. None when no
    /// maintenance Gitea client is configured; then no entry skips
    /// on Gitea.
    pub(crate) maintenance_gitea_alias: Option<String>,
    /// The filing instance's alias: unstamped entries run
    /// their OBS work on it, so their down lookup uses it. None
    /// when the pipeline could not name a filing instance; then
    /// an unstamped entry matches nothing and runs (fail-safe).
    pub(crate) filing_alias: Option<String>,
}

/// What one skip records: the (forge, instance) pair the skip
/// counts, the outcome row, and whether the outcome save runs.
/// The pair is the skip's own, not necessarily the entry's: a
/// down-forge skip counts the down instance the entry matched.
pub(crate) struct Skip<'a> {
    pub(crate) forge: &'a str,
    pub(crate) instance: &'a str,
    pub(crate) outcome: &'a str,
    pub(crate) reason: String,
    pub(crate) persist: bool,
}

/// Record one outcome in the decision ledger and save the queue
/// immediately: the ledger is the
/// record of what the dispatcher decided, so it is written per
/// entry — like a filing, which is saved immediately — never
/// only at the end of the batch. A batch that aborts mid-way
/// (auth rejection, budget failure, save failure) keeps the
/// ledger records for the entries it already processed. In
/// dry-run both steps land in the shadow preview. A failed save drops the
/// notifications recorded so far, like the end-of-batch save
/// below: the next stage's flush must not send them for state
/// that never landed. A successful save flushes them: pending
/// never holds landed work when the next entry is processed,
/// so a later per-entry save failure discards only the current
/// entry's unlanded event, never a landed escalation (every arm
/// flushes this way).
pub(crate) fn record_dispatch_outcome(
    queue: &mut Queue,
    dry_run: &DryRun,
    outcome: &DispatchEntryOutcome,
) -> Result<(), QueueError> {
    queue.record_decision(
        DecisionRecord {
            package: outcome.package.clone(),
            decision: outcome.outcome.clone(),
            landed_id: outcome.sr_id.clone(),
            at: now_iso(),
            instance: outcome.instance.clone(),
        },
        dry_run,
    );
    // The last save on the entry's path: a failed save aborts
    // the batch, so no later flush exists to send the retries
    // (see `Queue::save_and_flush_last`).
    queue.save_and_flush_last(dry_run)
}

/// Route a handoff record by its kind and its remaining budget.
/// One record, one path — the kind is what tells the dispatcher
/// which target the escalation is for:
///
/// - an `Llm` record is the LLM-side takeover: park the entry
///   with the record (`stuck`) for re-spawn with context on the
///   next dispatch, while the unknown still has attempts left
///   (`handoff_max_respawns` re-spawns per fingerprint) and the
///   remaining allocation can fit a re-spawn;
/// - a `Human` record is the human escalation, and an `Llm`
///   record whose attempts are spent, or whose remaining time in
///   the item's window or remaining tokens or micro-dollars in
///   the day's allowance are zero, escalates the same way, with
///   the record attached — a re-spawn that cannot fit the
///   remaining allocation does not start (fail-closed, with the
///   record intact for the human).
///
/// The decision reads the record, never the live observer: the
/// tokens and micro-dollars remainders are stamped on the record
/// before routing (the caller passes `remaining_daily_tokens`
/// and `remaining_daily_micros`), and the time remainder is the
/// item-window remainder the record carries. An uncapped
/// allowance (`None` tokens or micros) or an unmeasured time
/// remainder (`None`) refuses nothing — there is no allocation
/// to exceed.
#[allow(clippy::too_many_arguments)]
pub(crate) fn route_handoff(
    queue: &mut Queue,
    config: &Config,
    dry_run: &DryRun,
    target: &crate::target::Target,
    package: &str,
    instance: &str,
    reason: &str,
    handoff: HandoffRecord,
    report: &mut DispatchReport,
    restore_dispatch_intent: &mut bool,
) -> Result<(), QueueError> {
    // Unknown trust audit/human: no autonomous re-spawn;
    // the unknown escalates now with its handoff record.
    let respawn = queue.trust().unknown.safer(config.trust.unknown)
        == crate::config::TrustMode::Agent
        && handoff.can_respawn(config.handoff_max_respawns);
    if respawn {
        queue.record_stuck_handoff_for_target(target, package, instance, handoff, dry_run)?;
        report.stuck += 1;
        report.outcomes.push(DispatchEntryOutcome {
            package: package.to_string(),
            forge: ForgeKind::Obs.as_str().to_string(),
            instance: instance.to_string(),
            outcome: "stuck".to_string(),
            reason: reason.to_string(),
            sr_id: None,
            forward: false,
        });
    } else {
        queue.escalate_with_handoff_for_target(
            target,
            package,
            instance,
            reason,
            Some(handoff),
            dry_run,
        )?;
        report.escalated += 1;
        report.outcomes.push(DispatchEntryOutcome {
            package: package.to_string(),
            forge: ForgeKind::Obs.as_str().to_string(),
            instance: instance.to_string(),
            outcome: "escalated".to_string(),
            reason: reason.to_string(),
            sr_id: None,
            forward: false,
        });
    }
    // The stuck/escalated mutation is recorded: a failed
    // outcome save from here must not restore the dispatch
    // intent beside it (see the dispatcher's shared cleanup).
    *restore_dispatch_intent = false;
    record_dispatch_outcome(
        queue,
        dry_run,
        report.outcomes.last().expect("outcome just pushed"),
    )?;
    Ok(())
}

/// Stamp the tokens remainder onto the handoff record, note the
/// package for the outage detector when the record is failure
/// evidence, and route the record by kind and remaining budget
/// (see `route_handoff`).
/// The `Stuck` arm and the `Escalated`-with-handoff arm route a
/// record the same way; the one helper keeps the two arms from
/// drifting. A router-created record is a task, not failure
/// evidence: the Hotfix arm passes `outage_evidence` false, so
/// ordinary fix work never declares a backend outage. An
/// `ocr-review` record is fix-loop work by the same rule: a NO-GO
/// verdict is the grader working, not the backend failing — the
/// step refines the flag below, so every routing arm inherits it.
// One argument per routing input; the three call sites pass the
// same context, and a bundle would obscure the call sites.
#[allow(clippy::too_many_arguments)]
pub(crate) fn stamp_and_route_handoff(
    queue: &mut Queue,
    observer: &Option<&mut Observer>,
    config: &Config,
    dry_run: &DryRun,
    target: &crate::target::Target,
    package: &str,
    instance: &str,
    reason: &str,
    handoff: HandoffRecord,
    outage_evidence: bool,
    outage_packages: &mut std::collections::HashSet<String>,
    report: &mut DispatchReport,
    restore_dispatch_intent: &mut bool,
) -> Result<(), QueueError> {
    let tokens = observer
        .as_ref()
        .and_then(|obs| obs.remaining_daily_tokens());
    let micros = observer
        .as_ref()
        .and_then(|obs| obs.remaining_daily_micros());
    let handoff = handoff
        .with_tokens_remaining(tokens)
        .with_micros_remaining(micros);
    // A NO-GO verdict is not backend-failure evidence: the grader
    // ran and judged, so the backend is demonstrably up — counting
    // verdict refusals would pause dispatch on healthy backends
    // once enough packages NO-GO, and the fix loop the NO-GO feeds
    // would never run.
    let outage_evidence = outage_evidence && handoff.step != OCR_REVIEW_STEP;
    if outage_evidence && handoff.kind == HandoffKind::Llm {
        outage_packages.insert(package.to_string());
        queue.note_llm_outage_package(package, dry_run);
    }
    route_handoff(
        queue,
        config,
        dry_run,
        target,
        package,
        instance,
        reason,
        handoff,
        report,
        restore_dispatch_intent,
    )
}

/// The outcome of routing a `ReadyToFile` outcome: the filing was
/// recorded for the submitter, or the verdict-tree mismatch
/// escalated the entry instead.
pub(crate) enum ReadyToFileRoute {
    /// The filing is recorded as pending. Whether a daily-SR-cap
    /// slot was reserved for it is reported through the
    /// `slot_reserved` out-parameter, so the caller still knows
    /// on the error path: a slot reserved before a later failure
    /// must be released by the caller's cleanup.
    Filed,
    /// The verdict graded another tree: the entry escalated and
    /// no cap was spent and no filing recorded.
    TreeMismatchEscalated,
}

/// Route a `ReadyToFile` outcome: the
/// shared leg the dispatcher's `ReadyToFile` arm and the collect
/// router both run — the verdict must grade the filing's tree,
/// the filing records as pending for the submitter, and the
/// handoff reserves its daily-SR-cap slot unless the testing
/// hold withholds it. `restore_dispatch_intent` flips false once
/// the outcome mutation (the tree-mismatch escalation, or the
/// pending filing) is recorded, so a failed outcome save after
/// that point never restores the dispatch intent beside it; an
/// error before either leaves it standing for the caller's
/// cleanup.
#[allow(clippy::too_many_arguments)]
pub(crate) fn route_ready_to_file(
    queue: &mut Queue,
    config: &Config,
    dry_run: &DryRun,
    testing: bool,
    drain: bool,
    entry: &QueueEntry,
    plan: UpdatePlan,
    filing: PendingFiling,
    ocr_verdict: OcrVerdict,
    report: &mut DispatchReport,
    slot_reserved: &mut bool,
    restore_dispatch_intent: &mut bool,
) -> Result<ReadyToFileRoute, QueueError> {
    // The worker planned and gated the filing; the submitter
    // queue files it. Record the pending filing
    // now, so a crash after the worker returns cannot lose it.
    // The verdict binds to the filing's tree: the
    // worker judged this exact tree, so a verdict on another tree
    // never records beside this filing — the entry escalates
    // instead, and no cap is spent and no filing is recorded.
    if ocr_verdict.tree() != filing.tree {
        queue.finish_run(entry, crate::outcomes::Run::Failed, dry_run);
        let reason = format!(
            "OCR verdict tree {} does not match filing tree {}",
            ocr_verdict.tree(),
            filing.tree
        );
        queue.escalate_for_target(
            &entry.target,
            &entry.package,
            &entry.instance,
            &reason,
            dry_run,
        )?;
        *restore_dispatch_intent = false;
        report.escalated += 1;
        report.outcomes.push(DispatchEntryOutcome {
            package: entry.package.clone(),
            forge: ForgeKind::Obs.as_str().to_string(),
            instance: entry.instance.clone(),
            outcome: "escalated".to_string(),
            reason,
            sr_id: None,
            forward: false,
        });
        record_dispatch_outcome(
            queue,
            dry_run,
            report.outcomes.last().expect("outcome just pushed"),
        )?;
        return Ok(ReadyToFileRoute::TreeMismatchEscalated);
    }
    // A verdict bound to the entry's gate stamp records
    // through the daemon path (evidence preserved); anything
    // else is the attested claim it is, evidence stripped and
    // provenance capped — a ReadyToFile carrying a forged
    // proven verdict, or a deferred dry/report claim beside a
    // stamp carrying no adversarial digest, still cannot file
    // live or count toward graduation.
    let stamp_bound = queue
        .find_for_target(&entry.target, &entry.package, &entry.instance)
        .is_some_and(|stored| {
            stored
                .gate_stamp
                .as_ref()
                .is_some_and(|stamp| stamp.verdict_evidence_bound(&ocr_verdict))
        });
    if stamp_bound {
        queue.record_daemon_ocr_verdict_target(
            &entry.target,
            &entry.package,
            &entry.instance,
            ocr_verdict,
            &filing.tree,
            dry_run,
        )?;
    } else {
        queue.record_ocr_verdict_target(
            &entry.target,
            &entry.package,
            &entry.instance,
            ocr_verdict,
            &filing.tree,
            dry_run,
        )?;
    }
    // The handoff spends one of the remaining cap: the submitter
    // files it in the same pipeline run. The reserve is
    // filing-kind aware: a Gitea pull request is not an SR and
    // spends nothing; an SLE maintenance-obs incident spends a
    // slot like a submit. A Factory submit can only reach the
    // handoff while the cap has room — SR-bound entries skip at
    // the top of the loop once it is exhausted — but an SLE
    // incident's kind is decided by membership in the worker,
    // after that pre-check, so its reserve can legitimately
    // fail here: the filing still records below and the
    // submitter's kind-aware cap gate cap-stops it until the
    // cap resets, instead of aborting the batch for a filing
    // that is merely over cap.
    // A filing the testing hold will withhold spends none of the
    // daily SR cap: it is held, never filed. The entry is marked
    // testing as the filing is recorded, so a crash after the
    // handoff cannot lose the hold — the submitter re-reads the
    // mark, it does not infer it from the run's mode. A filing on
    // an entry already marked testing spends nothing either: the
    // submitter holds it in a live run too, so spending cap for it
    // would understate the remaining cap. A graduated filing files
    // live, so it reserves like any other filing.
    let mut reserved = false;
    if !drain
        && !entry.testing_hold_applies_with(
            testing,
            queue.trust().updater.safer(config.trust.updater) != crate::config::TrustMode::Agent,
        )
    {
        // Reserve the filing's cap slot in the store gate: the
        // submitter releases it as it decides the filing, so a
        // stale or duplicate drop never spends the cap. For a
        // submit the pre-check passed and nothing else consumes
        // a slot between it and this handoff, so the reservation
        // should always succeed — a pre-check/entry drift aborts
        // the batch loudly with cleanup instead of crashing it:
        // the caller releases the observer budget reservation
        // — held since before the worker ran — and unlocks the
        // entry, and no cap slot is released on that path (the
        // failed reservation took none, so `reserved` stays
        // false). An over-cap maintenance-obs filing is the one
        // legitimate failure, handled below. `reserved` reads
        // true only when a slot was actually taken, so cleanup
        // never releases a reservation this handoff did not make.
        if queue.reserve_sr_slot_for_filing(config.daily_sr_cap, entry, &filing) {
            reserved = Queue::sr_bound_filing(entry, &filing) && config.daily_sr_cap.is_some();
        } else if filing.kind == "maintenance-obs" {
            // Over cap, not drift (see above): record the
            // filing unreserved; the submitter cap-stops it.
            reserved = false;
        } else {
            return Err(QueueError(format!(
                "cap reservation failed for pre-check-passed entry {}",
                entry.package
            )));
        }
    }
    // The caller owns the flag: a slot reserved here must be
    // released by the caller's cleanup when a later step fails,
    // so it is reported at once, not only on the success path.
    *slot_reserved = reserved;
    queue.record_pending_filing_for_target(
        &entry.target,
        &entry.package,
        &entry.instance,
        filing,
        dry_run,
    )?;
    *restore_dispatch_intent = false;
    queue.finish_run(entry, crate::outcomes::Run::Ready, dry_run);
    if drain {
        queue.mark_drain_held_for_target(
            &entry.target,
            &entry.package,
            &entry.instance,
            dry_run,
        )?;
    } else if testing {
        queue.mark_testing_for_target(&entry.target, &entry.package, &entry.instance, dry_run)?;
    }
    let reason = if plan.target.is_leap() {
        "maintenance update ready to file".to_string()
    } else {
        "submit request ready to file".to_string()
    };
    report.outcomes.push(DispatchEntryOutcome {
        package: entry.package.clone(),
        forge: ForgeKind::Obs.as_str().to_string(),
        instance: entry.instance.clone(),
        outcome: "pending-filing".to_string(),
        reason,
        sr_id: None,
        forward: false,
    });
    record_dispatch_outcome(
        queue,
        dry_run,
        report.outcomes.last().expect("outcome just pushed"),
    )?;
    Ok(ReadyToFileRoute::Filed)
}

/// Routes collected live-executor outcomes: the same per-outcome
/// routing the dispatcher applies to
/// worker outcomes, without a worker run in between. The collect
/// step already ran the worker's work; this router only records
/// what the outcome means for the queue and the report.
pub(crate) struct CollectRouter<'a> {
    pub(crate) config: &'a Config,
    pub(crate) dry_run: &'a DryRun,
    pub(crate) gate: crate::live_gate::LiveGate,
    /// The worker, for the batch dependency graph a collected
    /// member failure's split decision reads. None in tests
    /// that route solo outcomes only: a batch failure then
    /// holds whole on the unread graph, never splits blind.
    pub(crate) worker: Option<&'a dyn WorkerRunner>,
}

impl<'a> CollectRouter<'a> {
    pub(crate) fn new(
        config: &'a Config,
        dry_run: &'a DryRun,
        gate: crate::live_gate::LiveGate,
    ) -> Self {
        CollectRouter {
            config,
            dry_run,
            gate,
            worker: None,
        }
    }

    pub(crate) fn with_worker(mut self, worker: &'a dyn WorkerRunner) -> Self {
        self.worker = Some(worker);
        self
    }

    /// Route one collected outcome. `observer` is the cycle's
    /// observer, for the handoff token remainders. A `Stuck` or
    /// `Escalated`-with-handoff outcome routes as outage
    /// evidence: the run died, so the record is failure evidence
    /// like the dispatch arms treat it.
    pub(crate) fn route(
        &self,
        queue: &mut Queue,
        observer: &Option<&mut Observer>,
        entry: &QueueEntry,
        outcome: WorkerOutcome,
        report: &mut DispatchReport,
    ) -> Result<(), QueueError> {
        if entry.batch_id.is_some() {
            return self.route_batch_member(queue, entry, outcome, report);
        }
        let mut outage_packages: std::collections::HashSet<String> =
            std::collections::HashSet::new();
        // The collected spawn's matching intent cleared at
        // the Started outcome; a distinct orphan intent may
        // still stand beside it (duplicate-only clears
        // preserve it for the guard/reclaim), and the routing
        // helpers' duplicate-only clears keep it standing.
        // The restore flag they flip is a dummy here: no
        // intent resolution runs on the collect path.
        let mut restore_dispatch_intent = true;
        match &outcome {
            WorkerOutcome::Skipped { .. } => {
                queue.finish_run(entry, crate::outcomes::Run::Cancelled, self.dry_run);
            }
            WorkerOutcome::Stuck { .. }
            | WorkerOutcome::Escalated { .. }
            | WorkerOutcome::NoDevelProject
            | WorkerOutcome::NotMaintained { .. } => {
                queue.finish_run(entry, crate::outcomes::Run::Failed, self.dry_run);
            }
            _ => {}
        }
        match outcome {
            WorkerOutcome::Skipped { reason } => {
                // Already handled (devel already new, or an open SR
                // targets it): nothing to file, mark done. The cap
                // is not consumed — no SR was filed.
                queue.set_status_for_target(
                    &entry.target,
                    &entry.package,
                    &entry.instance,
                    "done",
                    self.dry_run,
                )?;
                report.count_skipped(ForgeKind::Obs.as_str(), &entry.instance);
                report.outcomes.push(DispatchEntryOutcome {
                    package: entry.package.clone(),
                    forge: ForgeKind::Obs.as_str().to_string(),
                    instance: entry.instance.clone(),
                    outcome: "skipped".to_string(),
                    reason,
                    sr_id: None,
                    forward: false,
                });
                record_dispatch_outcome(
                    queue,
                    self.dry_run,
                    report.outcomes.last().expect("outcome just pushed"),
                )?;
            }
            WorkerOutcome::NoDevelProject => {
                queue.escalate_for_target(
                    &entry.target,
                    &entry.package,
                    &entry.instance,
                    "no devel project for this package",
                    self.dry_run,
                )?;
                report.escalated += 1;
                report.outcomes.push(DispatchEntryOutcome {
                    package: entry.package.clone(),
                    forge: ForgeKind::Obs.as_str().to_string(),
                    instance: entry.instance.clone(),
                    outcome: "escalated".to_string(),
                    reason: "no devel project for this package".to_string(),
                    sr_id: None,
                    forward: false,
                });
                record_dispatch_outcome(
                    queue,
                    self.dry_run,
                    report.outcomes.last().expect("outcome just pushed"),
                )?;
            }
            WorkerOutcome::NotMaintained { reason } => {
                queue.escalate_for_target(
                    &entry.target,
                    &entry.package,
                    &entry.instance,
                    &reason,
                    self.dry_run,
                )?;
                report.escalated += 1;
                report.outcomes.push(DispatchEntryOutcome {
                    package: entry.package.clone(),
                    forge: ForgeKind::Obs.as_str().to_string(),
                    instance: entry.instance.clone(),
                    outcome: "escalated".to_string(),
                    reason,
                    sr_id: None,
                    forward: false,
                });
                record_dispatch_outcome(
                    queue,
                    self.dry_run,
                    report.outcomes.last().expect("outcome just pushed"),
                )?;
            }
            WorkerOutcome::Planned { .. } => {
                return Err(QueueError(format!(
                    "collect returned Planned for {}: the collect step runs live only",
                    entry.package
                )));
            }
            WorkerOutcome::Started { .. } => {
                return Err(QueueError(format!(
                    "collect returned Started for {}: the collect step never starts a run",
                    entry.package
                )));
            }
            WorkerOutcome::Stuck { handoff } => {
                // The run died mid-item: the reason is the unknown
                // itself — a stuck run carries no separate reason —
                // and the record routes by kind and remaining budget.
                let reason = handoff.unknown.clone();
                stamp_and_route_handoff(
                    queue,
                    observer,
                    self.config,
                    self.dry_run,
                    &entry.target,
                    &entry.package,
                    &entry.instance,
                    &reason,
                    handoff,
                    true,
                    &mut outage_packages,
                    report,
                    &mut restore_dispatch_intent,
                )?;
            }
            WorkerOutcome::Escalated { reason, handoff } => match handoff {
                Some(handoff) => {
                    stamp_and_route_handoff(
                        queue,
                        observer,
                        self.config,
                        self.dry_run,
                        &entry.target,
                        &entry.package,
                        &entry.instance,
                        &reason,
                        handoff,
                        true,
                        &mut outage_packages,
                        report,
                        &mut restore_dispatch_intent,
                    )?;
                }
                None => {
                    // No handoff record, but still an escalation,
                    // not a clean completion.
                    queue.escalate_for_target(
                        &entry.target,
                        &entry.package,
                        &entry.instance,
                        &reason,
                        self.dry_run,
                    )?;
                    report.escalated += 1;
                    report.outcomes.push(DispatchEntryOutcome {
                        package: entry.package.clone(),
                        forge: ForgeKind::Obs.as_str().to_string(),
                        instance: entry.instance.clone(),
                        outcome: "escalated".to_string(),
                        reason,
                        sr_id: None,
                        forward: false,
                    });
                    record_dispatch_outcome(
                        queue,
                        self.dry_run,
                        report.outcomes.last().expect("outcome just pushed"),
                    )?;
                }
            },
            WorkerOutcome::AuthRejected { reason, forge } => {
                // Auth rejection is a run-level failure (bad or
                // rotated credentials on the named forge), not a
                // per-package problem: fail the run loudly instead
                // of escalating package by package. The entry stays
                // pending — the next run retries it once the
                // credentials are fixed.
                return Err(QueueError(match forge {
                    AuthForge::Obs => format!(
                        "OBS {} ({reason}); stopping collect — check {OBS_CREDENTIAL_SOURCES}",
                        crate::error::AUTH_REJECTED_MARKER
                    ),
                    AuthForge::Gitea => format!(
                        "Gitea {} ({reason}); stopping collect — check GEECTL_GITEA_TOKEN",
                        crate::error::AUTH_REJECTED_MARKER
                    ),
                }));
            }
            WorkerOutcome::ReadyToFile {
                plan,
                filing,
                ocr_verdict,
            } => {
                let mut slot_reserved = false;
                // Judge by the dispatch stamp, not only the
                // current mode: a testing-stamped run holds
                // after a flip to live, and a live run drains
                // into the hold when kill/report-only lands.
                let gate = crate::live_gate::LiveGate::effective(entry.stamped_mode(), self.gate);
                match route_ready_to_file(
                    queue,
                    self.config,
                    self.dry_run,
                    gate.holds_filing(),
                    gate.drains(),
                    entry,
                    plan,
                    *filing,
                    *ocr_verdict,
                    report,
                    &mut slot_reserved,
                    &mut restore_dispatch_intent,
                ) {
                    Ok(_) => {}
                    Err(e) => {
                        // Release the cap slot the routing reserved
                        // before failing, like the dispatch shared
                        // cleanup does: a slot that stays reserved
                        // shrinks the next run's cap until restart.
                        if slot_reserved {
                            queue.release_sr_slot(entry);
                        }
                        return Err(e);
                    }
                }
            }
        }
        Ok(())
    }
}

impl<'a> CollectRouter<'a> {
    /// Route one collected batch member outcome: the member
    /// filing accumulates on the batch (no member pending
    /// filing, no member SR slot), a failure routes by class
    /// like a dispatch failure, and the last proven member
    /// records the one batch pending filing with its one
    /// SR-cap slot. The batch lock and spawn mirror clear;
    /// the member returns to pending held by its batch stamp.
    pub(crate) fn route_batch_member(
        &self,
        queue: &mut Queue,
        entry: &QueueEntry,
        outcome: WorkerOutcome,
        report: &mut DispatchReport,
    ) -> Result<(), QueueError> {
        let batch_id = entry.batch_id.clone().expect("batch member");
        let batch = queue.batch(&batch_id).cloned().ok_or_else(|| {
            QueueError(format!(
                "batch member {} names missing batch {batch_id}",
                entry.package
            ))
        })?;
        queue.set_batch_spawn(&batch_id, None, self.dry_run);
        queue.unlock_batch(&batch_id, self.dry_run);
        if entry.status == "in_progress" {
            queue.set_status_for(&entry.package, &entry.instance, "pending", self.dry_run)?;
        }
        let gate = crate::live_gate::LiveGate::effective(entry.stamped_mode(), self.gate);
        match outcome {
            WorkerOutcome::ReadyToFile {
                plan,
                filing,
                ocr_verdict,
            } => {
                if ocr_verdict.tree() != filing.tree
                    || batch.branch_project.as_deref().is_some_and(|branch| {
                        plan.branch_project.as_deref() != Some(branch)
                            || filing.source_project != branch
                    })
                {
                    return route_batch_failure(
                        queue,
                        self.config,
                        self.dry_run,
                        gate.holds_filing(),
                        &batch_id,
                        &entry.package,
                        "collected batch member filing does not prove the batch branch subproject tree",
                        None,
                        false,
                        None,
                        report,
                    );
                }
                let stamp_bound =
                    queue
                        .find_for(&entry.package, &entry.instance)
                        .is_some_and(|stored| {
                            stored
                                .gate_stamp
                                .as_ref()
                                .is_some_and(|stamp| stamp.verdict_evidence_bound(&ocr_verdict))
                        });
                if stamp_bound {
                    queue.record_daemon_ocr_verdict(
                        &entry.package,
                        &entry.instance,
                        *ocr_verdict,
                        &filing.tree,
                        self.dry_run,
                    )?;
                } else {
                    queue.record_ocr_verdict(
                        &entry.package,
                        &entry.instance,
                        *ocr_verdict,
                        &filing.tree,
                        self.dry_run,
                    )?;
                }
                if gate.holds_filing() {
                    queue.mark_testing_for(&entry.package, &entry.instance, self.dry_run)?;
                    queue.set_batch_testing(&batch_id, true, self.dry_run);
                }
                queue.record_batch_member_filing(
                    &batch_id,
                    &entry.package,
                    *filing,
                    self.dry_run,
                )?;
                queue.record_batch_member_outcome(
                    &batch_id,
                    crate::batch::BatchMemberOutcome {
                        package: entry.package.clone(),
                        state: "proven".to_string(),
                        step: String::new(),
                        detail: String::new(),
                    },
                    self.dry_run,
                );
                let batch = queue.batch(&batch_id).expect("batch").clone();
                if queue.batch_filing_members(&batch).is_some() {
                    finish_batch_filing(
                        queue,
                        self.config,
                        self.dry_run,
                        gate.holds_filing() || gate.drains(),
                        &batch_id,
                        report,
                    )?;
                } else {
                    report.outcomes.push(DispatchEntryOutcome {
                        package: entry.package.clone(),
                        forge: ForgeKind::Obs.as_str().to_string(),
                        instance: entry.instance.clone(),
                        outcome: "pending-filing".to_string(),
                        reason: "batch member proven; the batch files once every member is proven"
                            .to_string(),
                        sr_id: None,
                        forward: false,
                    });
                }
                record_dispatch_outcome(
                    queue,
                    self.dry_run,
                    report.outcomes.last().expect("outcome just pushed"),
                )?;
                Ok(())
            }
            WorkerOutcome::AuthRejected { reason, forge } => Err(QueueError(match forge {
                AuthForge::Obs => format!(
                    "OBS {} ({reason}); stopping collect \u{2014} check {OBS_CREDENTIAL_SOURCES}",
                    crate::error::AUTH_REJECTED_MARKER
                ),
                AuthForge::Gitea => format!(
                    "Gitea {} ({reason}); stopping collect \u{2014} check GEECTL_GITEA_TOKEN",
                    crate::error::AUTH_REJECTED_MARKER
                ),
            })),
            WorkerOutcome::Planned { .. } | WorkerOutcome::Started { .. } => {
                Err(QueueError(format!(
                    "collect returned a dispatch outcome for batch member {}",
                    entry.package
                )))
            }
            outcome => {
                let (reason, handoff, stuck) = match outcome {
                    WorkerOutcome::Skipped { reason } => (reason, None, false),
                    WorkerOutcome::NoDevelProject => {
                        ("no devel project for this package".to_string(), None, false)
                    }
                    WorkerOutcome::NotMaintained { reason } => (reason, None, false),
                    WorkerOutcome::Stuck { handoff } => {
                        (handoff.unknown.clone(), Some(handoff), true)
                    }
                    WorkerOutcome::Escalated { reason, handoff } => (reason, handoff, false),
                    _ => unreachable!("remaining outcomes handled above"),
                };
                let (graph, devel_names) = self
                    .worker
                    .map(|worker| worker.batch_dependency_graph(&batch, entry))
                    .unwrap_or_default();
                queue.note_batch_branch_residue(&batch_id, &devel_names, self.dry_run);
                route_batch_failure(
                    queue,
                    self.config,
                    self.dry_run,
                    gate.holds_filing(),
                    &batch_id,
                    &entry.package,
                    &reason,
                    handoff,
                    stuck,
                    graph.as_ref(),
                    report,
                )?;
                record_dispatch_outcome(
                    queue,
                    self.dry_run,
                    report.outcomes.last().expect("outcome just pushed"),
                )?;
                Ok(())
            }
        }
    }
}

/// One orphan run's identity for the resolution authority:
/// the entry it stands on, its run id, and the recorded
/// container/handover identity when known.
pub(crate) struct OrphanRun<'a> {
    pub(crate) target: &'a crate::target::Target,
    pub(crate) package: &'a str,
    pub(crate) instance: &'a str,
    pub(crate) run_id: &'a str,
    /// Whether this run may have a live container only a
    /// container stop can resolve (an opencode dispatch, or
    /// a recorded container identity): a handover or
    /// no-spawn run with no recorded identity resolves by
    /// revoke alone, never on a podman inspect of a
    /// container that cannot exist.
    pub(crate) container_bearing: bool,
    pub(crate) container_id: Option<&'a str>,
    pub(crate) container_name: Option<&'a str>,
    pub(crate) handover_path: Option<&'a str>,
    pub(crate) extra_container_targets: &'a [String],
    pub(crate) extra_handover_paths: &'a [String],
}

/// Take this entry's grader budget decision against the
/// observer before the worker can launch a fresh grader:
/// reserve the action-unit estimate at the grader model, or
/// deny the fresh grade when the budget is exhausted or
/// throttled (cached verdict reuse stays free — the worker
/// never consults the decision for a recorded verdict, and
/// the worker still runs with the leg UNJUDGED). No
/// observer, or no grader that can spawn, reserves nothing.
/// A ledger that cannot account the estimate denies the
/// fresh grade fail-closed instead of running it unmetered.
/// The one reservation mapping collect and dispatch share.
pub(crate) fn reserve_grader_budget(
    worker: &dyn WorkerRunner,
    observer: &mut Option<&mut Observer>,
) {
    use crate::worker::GraderBudget;
    let Some(model) = worker.grader_model() else {
        worker.set_grader_budget(GraderBudget::Unchecked);
        return;
    };
    let Some(obs) = observer.as_deref_mut() else {
        worker.set_grader_budget(GraderBudget::Unchecked);
        return;
    };
    let budget = match obs.check_grader(&model) {
        Ok(None) => GraderBudget::Unchecked,
        Ok(Some(BudgetDecision::Proceed(reservation))) => GraderBudget::Reserved(reservation.id),
        Ok(Some(
            BudgetDecision::Throttled { reason } | BudgetDecision::BudgetExhausted { reason },
        )) => GraderBudget::Denied(format!("grader budget spent: {reason}")),
        Err(e) => GraderBudget::Denied(format!("grader budget check failed: {e}")),
    };
    worker.set_grader_budget(budget);
}

/// Settle daemon grader outcomes the worker produced at the
/// observer estimate: a spawned run commits its reservation
/// (or meters unreserved when none was taken), a definite
/// pre-launch failure releases its reservation unspent, and
/// an unused reservation — cached reuse, other legs red,
/// deferred grading — releases with no charge. An uncertain
/// startup reconciles to spawned or not before it reaches
/// this settlement (see `crate::live_executor`), so a
/// confirmed launch commits here exactly like a clean spawn
/// on both paths. The spend already happened, so a
/// pricing/ledger failure logs loudly and never un-collects
/// or un-files the batch; with no observer the outcomes
/// drain unmetered. The one settlement collect and dispatch
/// share.
pub(crate) fn drain_grader_spends(
    worker: &dyn WorkerRunner,
    observer: &mut Option<&mut Observer>,
    dry_run: &DryRun,
) {
    let spends = worker.take_grader_spends();
    let unused = worker.take_grader_budget();
    if let Some(obs) = observer.as_deref_mut() {
        for spend in spends {
            let settled = match (spend.spawned, spend.reservation) {
                (true, Some(id)) => {
                    obs.commit_grader_estimate(id, &spend.package, &spend.model, dry_run)
                }
                (true, None) => obs.record_grader_estimate(&spend.package, &spend.model, dry_run),
                (false, Some(id)) => {
                    obs.release(id);
                    Ok(0)
                }
                (false, None) => Ok(0),
            };
            if let Err(e) = settled {
                eprintln!(
                    "daemon grader spend for {} at {} not metered: {e}",
                    spend.package, spend.model
                );
            }
        }
        if let crate::worker::GraderBudget::Reserved(id) = unused {
            obs.release(id);
        }
    }
}

/// What the batch dispatch unit decided this cycle.
pub(crate) enum BatchDispatch {
    /// No dispatchable batch, or a blocker (security work,
    /// live solo workers, outage) goes first: the solo scan
    /// runs as usual.
    NotApplicable,
    /// The batch dispatched (or held whole on its budget):
    /// the exclusive unit owns the cycle.
    Done(DispatchReport),
    /// The daily SR cap is spent: the batch waits whole and
    /// solo non-SR work may still proceed; the caller merges
    /// this report into the solo report.
    CapStopped(DispatchReport),
}

impl<'a> Dispatcher<'a> {
    pub fn new(
        worker: &'a dyn WorkerRunner,
        config: &'a Config,
        dry_run: &'a DryRun,
        testing: bool,
        gate_source: &'a dyn GateSource,
    ) -> Self {
        Dispatcher {
            entry_scope: PreparedEntryScope::new(config),
            entry_reviews: std::cell::RefCell::new(None),
            membership: crate::queue::EntryMembership::Unbounded,
            scope_gateway: None,
            worker,
            config,
            dry_run,
            testing,
            gate_source,
            down_set: DownSet::default(),
            maintenance_gitea_alias: None,
            filing_alias: None,
        }
    }

    pub(crate) fn with_membership(
        mut self,
        packages: crate::queue::EntryMembership<'a>,
        gateway: &'a dyn ObsGateway,
    ) -> Self {
        self.membership = packages;
        self.scope_gateway = Some(gateway);
        self
    }

    pub(crate) fn in_scope(&self, queue: &Queue, entry: &QueueEntry) -> bool {
        if entry.fix_work_origin.is_some()
            && self
                .down_set
                .matching_for_entry(
                    entry,
                    self.filing_alias.as_deref(),
                    self.maintenance_gitea_alias.as_deref(),
                )
                .is_some()
        {
            return false;
        }
        if self.entry_reviews.borrow().is_none() {
            *self.entry_reviews.borrow_mut() = Some(crate::queue::ReviewIndex::prepare(queue));
        }
        let reviews = self.entry_reviews.borrow();
        self.entry_scope.watches_indexed(
            queue,
            entry,
            self.membership,
            self.scope_gateway,
            reviews.as_ref(),
        )
    }

    /// Set the down-forges for this run: the
    /// poll's down set, threaded from `cycle()` through the
    /// pipeline. The dispatcher is built fresh every pipeline
    /// run, so the set is the snapshot for this run.
    pub fn with_down_set(mut self, down_set: DownSet) -> Self {
        self.down_set = down_set;
        self
    }

    /// Set the maintenance Gitea instance's alias for this run:
    /// the pool host the maintenance Gitea arm files to.
    /// Gitea-routed entries match their down check against it.
    pub fn with_maintenance_gitea_alias(mut self, alias: Option<String>) -> Self {
        self.maintenance_gitea_alias = alias;
        self
    }

    /// Set the filing instance's alias for this run: the
    /// instance the pipeline files OBS work to. Unstamped entries
    /// match their OBS down check against it.
    pub fn with_filing_alias(mut self, alias: Option<String>) -> Self {
        self.filing_alias = alias;
        self
    }

    /// Take this entry's grader budget decision: the shared
    /// `reserve_grader_budget` collect and dispatch both
    /// run, so the reservation mapping cannot drift between
    /// the paths.
    pub(crate) fn reserve_grader_budget(&self, observer: &mut Option<&mut Observer>) {
        reserve_grader_budget(self.worker, observer);
    }

    /// Settle daemon grader outcomes through this dispatcher:
    /// the shared `drain_grader_spends` collect and
    /// dispatch both run. Called per entry (before any abort
    /// return) and once at the batch end.
    pub(crate) fn drain_grader_spends(&self, observer: &mut Option<&mut Observer>) {
        drain_grader_spends(self.worker, observer, self.dry_run);
    }

    /// Best-effort flush for abort paths: save the queue first so
    /// batch-start reclaim/park state lands, then flush the pending
    /// notifications so landed outcomes are not lost with the
    /// process. A failed save discards the pending notifications
    /// instead of flushing state that never landed (the
    /// `Queue::save_and_flush_last`); the flush still sends
    /// retries, which report state that already landed.
    pub(crate) fn flush_on_abort(&self, queue: &mut Queue) {
        if let Err(e) = queue.save_and_flush_last(self.dry_run) {
            eprintln!("abort flush: cannot save queue: {e}; discarding pending notifications");
        }
    }

    /// Stamp the tokens remainder onto the handoff record, note the
    /// package for the outage detector when the record is failure
    /// evidence, and route the record by kind and remaining budget
    /// (see `route_handoff`).
    /// The `Stuck` arm and the `Escalated`-with-handoff arm route a
    /// record the same way; the one helper keeps the two arms from
    /// drifting. A router-created record is a task, not failure
    /// evidence: the Hotfix arm passes `outage_evidence` false, so
    /// ordinary fix work never declares a backend outage.
    // One argument per routing input; the three call sites pass the
    // same context, and a bundle would obscure the call sites.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn stamp_and_route_handoff(
        &self,
        queue: &mut Queue,
        observer: &Option<&mut Observer>,
        target: &crate::target::Target,
        package: &str,
        instance: &str,
        reason: &str,
        handoff: HandoffRecord,
        outage_evidence: bool,
        outage_packages: &mut std::collections::HashSet<String>,
        report: &mut DispatchReport,
        restore_dispatch_intent: &mut bool,
    ) -> Result<(), QueueError> {
        stamp_and_route_handoff(
            queue,
            observer,
            self.config,
            self.dry_run,
            target,
            package,
            instance,
            reason,
            handoff,
            outage_evidence,
            outage_packages,
            report,
            restore_dispatch_intent,
        )
    }

    /// Run the loop-bottom LLM-outage check for one evaluated entry.
    /// A clean probe clears a declared outage; a routed handoff or
    /// an escalation without one keeps it declared; enough distinct
    /// LLM packages declare one. Returns true when the loop must
    /// stop: a declaration trips it at once, so there is no later
    /// read of the flag to update. The Hotfix arm runs this check
    /// too, with `keeps_outage` always true: a Hotfix skip is not a
    /// probe, so it never clears a declared outage — but a Hotfix
    /// routing adds no evidence (router-created records are tasks,
    /// not failures), so the trip here can only fire on genuine
    /// evidence seeded from the store, never on fix work. A
    /// declared outage cannot clear while only Hotfix entries are
    /// pending: clearing needs a probe, and a Hotfix entry cannot
    /// probe without dispatching LLM work to a down backend.
    ///
    /// LLM-backend outage guard: the probe clears the outage
    /// only by completing cleanly — a routed handoff (any kind)
    /// or an escalation without one keeps it declared, and the
    /// parked items keep their records. Distinct LLM-kind handoffs
    /// across distinct packages declare it: the shared backend is
    /// down, not the items — so LLM dispatch pauses and one outage
    /// escalation names the outage, never one per item. A
    /// parked-by-outage item is not a per-item escalation and never
    /// re-escalates on return: the next dispatch re-drives it with
    /// its record through the normal loop.
    pub(crate) fn outage_check(
        &self,
        queue: &mut Queue,
        outage_active: &mut bool,
        keeps_outage: bool,
        outage_packages: &std::collections::HashSet<String>,
    ) -> Result<bool, QueueError> {
        if *outage_active && !keeps_outage {
            // Declaring notifies; clearing must too, or the
            // operator is told the backend is down and never
            // told it is back.
            let cleared_at = now_iso();
            queue.clear_llm_outage(self.dry_run);
            *outage_active = false;
            queue
                .notifier()
                .notify(&NotifyEvent::llm_backend_back(&cleared_at));
            if self.dry_run.live() {
                eprintln!("LLM backend back: probe completed cleanly; resuming LLM dispatch");
            }
            Ok(false)
        } else if !*outage_active && outage_packages.len() >= self.config.llm_outage_packages {
            let declared_at = now_iso();
            queue.declare_llm_outage(declared_at.clone(), outage_packages.len(), self.dry_run);
            queue.notifier().notify(&NotifyEvent::llm_backend_outage(
                &declared_at,
                outage_packages.len(),
            ));
            if self.dry_run.live() {
                eprintln!(
                    "LLM backend outage: {} distinct packages; pausing LLM dispatch",
                    outage_packages.len()
                );
            }
            // The trip breaks the loop at once, so there is no
            // later read of the flag to update.
            Ok(true)
        } else {
            Ok(false)
        }
    }

    /// The one orphan-resolution authority for the dispatcher:
    /// resolve exactly `run_id` — stop its derived container
    /// (plus the recorded container id and name) through the worker's
    /// backend-agnostic stop when the run may have a
    /// container, and revoke its handover file
    /// (recorded path and derived path, whichever stand) for
    /// that run. A handover or no-spawn run with no recorded
    /// container identity has no container leg: confirming
    /// it through podman would park every intent of a
    /// deployment without podman (the shipped image, a
    /// handover-only daemon) on a container that cannot
    /// exist. Confirmed only when every leg the run carries
    /// confirms: a failed kill, a failed revoke, an invalid
    /// run id, or a handover path that cannot be derived
    /// (unresolvable data dir, no recorded path) is
    /// unresolved and the caller keeps that run's record.
    /// Both legs are always attempted, so a failed kill
    /// still signals the watcher.
    pub(crate) fn resolve_orphan_run(
        &self,
        queue: &Queue,
        orphan: OrphanRun<'_>,
        reason: &str,
    ) -> bool {
        let OrphanRun {
            target,
            package,
            instance,
            run_id,
            container_bearing,
            container_id,
            container_name,
            handover_path: recorded_handover_path,
            extra_container_targets,
            extra_handover_paths,
        } = orphan;
        let Some(container) = crate::handover::derived_container_name(run_id) else {
            eprintln!(
                "dispatch: orphan run id {run_id:?} for {package} is not a valid path/container component; keeping its record"
            );
            return false;
        };
        // The recorded identity stands exactly beside the
        // derived name: a name-only or renamed recorded
        // container stops by its recorded name, never replaced
        // by the derived name in the stop record. The stop set
        // is the union for this run: the caller's identity
        // plus every identity the entry's same-run records
        // carry (spawn and matching intent), so a recorded
        // name/id only the matching intent holds stops beside
        // the spawn's own, never beside a cleared record.
        let mut stop_record = SpawnRecord::new(run_id, &container, &container, "");
        stop_record.container_id = container_id.map(str::to_string);
        stop_record.container_name = container_name.map(str::to_string);
        stop_record.extra_container_targets = extra_container_targets.to_vec();
        stop_record.extra_handover_paths = extra_handover_paths.to_vec();
        let mut record_bearing = false;
        if let Some(entry) = queue.find_for_target(target, package, instance) {
            if let Some(spawn) = &entry.spawn_record
                && spawn.run_id == run_id
            {
                record_bearing |= spawn.container_bearing();
                stop_record.union_spawn_identity(spawn);
            }
            if let Some(intent) = entry
                .dispatch_intents()
                .into_iter()
                .find(|intent| intent.run_id == run_id)
            {
                record_bearing |= intent.container_bearing();
                stop_record.union_intent_identity(&intent);
            }
        }
        // The union decides the container leg, not the
        // caller's half alone: a same-run record carrying a
        // container identity (or an opencode intent beside
        // a handover spawn) makes the run bearing even when
        // the caller's record names none. The stop record
        // itself is no evidence — it is synthesized with the
        // derived name whatever the run's backend.
        let container_bearing = container_bearing
            || container_id.is_some_and(|id| !id.is_empty())
            || container_name.is_some_and(|name| !name.is_empty())
            || !extra_container_targets.is_empty()
            || record_bearing;
        let stopped = !container_bearing || self.worker.stop_spawn(&stop_record);
        // Every path the run may hold its request at:
        // recorded (entry records plus the caller's refused
        // spawn/intent identity) and derived — the same path
        // set reclaim, takeover, and refresh resolve. A
        // recorded path standing alone resolves on it even
        // when the derived path is underivable.
        let mut paths = queue.orphan_handover_paths_for_target(
            target,
            package,
            instance,
            run_id,
            recorded_handover_path,
        );
        for path in extra_handover_paths {
            if !path.is_empty() && !paths.iter().any(|value| value == path) {
                paths.push(path.clone());
            }
        }
        if paths.is_empty() {
            eprintln!(
                "dispatch: cannot derive orphan handover path for {package} run {run_id} (data dir unresolvable); keeping its record"
            );
            return false;
        }
        let mut revoked = true;
        for path in &paths {
            if let Err(e) =
                crate::handover::revoke_handover_file(std::path::Path::new(path), run_id, reason)
            {
                revoked = false;
                eprintln!(
                    "dispatch: cannot revoke orphan handover file {path}: {}",
                    e.message()
                );
            }
        }
        stopped && revoked
    }

    /// Roll back a recorded Started spawn after a post-record
    /// failure (status move or outcome save): resolve the
    /// spawn run through the authority; confirmed clears the
    /// spawn and its matching intent, unconfirmed keeps spawn,
    /// lock, and intent standing for collect/reclaim. Returns
    /// whether the rollback cleared the spawn.
    pub(crate) fn rollback_started_spawn(
        &self,
        queue: &mut Queue,
        entry: &QueueEntry,
        spawn: &SpawnRecord,
        dispatch_intent: Option<&crate::queue::DispatchIntent>,
        context: &str,
    ) -> bool {
        let reason = format!(
            "started spawn (run {}) rolled back after {context}; stopping the orphan",
            spawn.run_id
        );
        if !self.resolve_orphan_run(
            queue,
            OrphanRun {
                target: &entry.target,
                package: &entry.package,
                instance: &entry.instance,
                run_id: &spawn.run_id,
                container_bearing: spawn.container_bearing(),
                container_id: spawn.container_id.as_deref(),
                container_name: spawn.container_name.as_deref(),
                handover_path: spawn.handover_path.as_deref(),
                extra_container_targets: &spawn.extra_container_targets,
                extra_handover_paths: &spawn.extra_handover_paths,
            },
            &reason,
        ) {
            eprintln!(
                "keeping spawn record for {} after {context}: orphan run {} not confirmed resolved",
                entry.package, spawn.run_id
            );
            if let Some(intent) = dispatch_intent {
                queue.restore_dispatch_intent_for(
                    &entry.target,
                    &entry.package,
                    &entry.instance,
                    intent.clone(),
                );
            }
            return false;
        }
        match queue.clear_spawn_for_target(
            &entry.target,
            &entry.package,
            &entry.instance,
            self.dry_run,
        ) {
            Ok(_) => {
                queue.clear_dispatch_intent_run_for(
                    &entry.target,
                    &entry.package,
                    &entry.instance,
                    &spawn.run_id,
                );
                true
            }
            Err(e) => {
                eprintln!(
                    "failed to roll back spawn record for {} after {context}: {e}",
                    entry.package
                );
                false
            }
        }
    }

    /// Resolve a refused spawn and its dispatch intent as
    /// distinct possible orphans through the authority: a
    /// confirmed run clears its record; an unconfirmed run is
    /// recorded by its actual identity (the wrong-run spawn's
    /// run/container/handover, never only the pre-assigned
    /// intent that never spawned), so a later dispatch cannot
    /// run beside it. The one resolution both the solo and
    /// batch-member refused-spawn paths share.
    pub(crate) fn resolve_refused_spawn_and_intent(
        &self,
        queue: &mut Queue,
        entry: &QueueEntry,
        refused_spawn: Option<&SpawnRecord>,
        dispatch_intent: Option<&crate::queue::DispatchIntent>,
        context: &str,
    ) {
        let mut resolved_runs: Vec<String> = Vec::new();
        if let Some(spawn) = refused_spawn {
            let reason = format!(
                "refused spawn (run {}) after {context}; stopping the orphan",
                spawn.run_id
            );
            if self.resolve_orphan_run(
                queue,
                OrphanRun {
                    target: &entry.target,
                    package: &entry.package,
                    instance: &entry.instance,
                    run_id: &spawn.run_id,
                    container_bearing: spawn.container_bearing(),
                    container_id: spawn.container_id.as_deref(),
                    container_name: spawn.container_name.as_deref(),
                    handover_path: spawn.handover_path.as_deref(),
                    extra_container_targets: &spawn.extra_container_targets,
                    extra_handover_paths: &spawn.extra_handover_paths,
                },
                &reason,
            ) {
                resolved_runs.push(spawn.run_id.clone());
                queue.clear_dispatch_intent_run_for(
                    &entry.target,
                    &entry.package,
                    &entry.instance,
                    &spawn.run_id,
                );
            } else {
                queue.add_dispatch_intent_for(
                    &entry.target,
                    &entry.package,
                    &entry.instance,
                    crate::queue::DispatchIntent::from_spawn(spawn),
                );
            }
        }
        if let Some(intent) = dispatch_intent
            && !resolved_runs.contains(&intent.run_id)
            && refused_spawn.is_none_or(|spawn| spawn.run_id != intent.run_id)
        {
            let reason = format!(
                "dispatch intent (run {}) after {context}; stopping the possible orphan",
                intent.run_id
            );
            if self.resolve_orphan_run(
                queue,
                OrphanRun {
                    target: &entry.target,
                    package: &entry.package,
                    instance: &entry.instance,
                    run_id: &intent.run_id,
                    container_bearing: intent.container_bearing(),
                    container_id: intent.container_id.as_deref(),
                    container_name: intent.container_name.as_deref(),
                    handover_path: intent.handover_path.as_deref(),
                    extra_container_targets: &intent.extra_container_targets,
                    extra_handover_paths: &intent.extra_handover_paths,
                },
                &reason,
            ) {
                queue.clear_dispatch_intent_run_for(
                    &entry.target,
                    &entry.package,
                    &entry.instance,
                    &intent.run_id,
                );
            } else {
                queue.restore_dispatch_intent_for(
                    &entry.target,
                    &entry.package,
                    &entry.instance,
                    intent.clone(),
                );
            }
        }
    }

    /// Record one outcome in the decision ledger and save the queue
    /// immediately: the ledger is the
    /// record of what the dispatcher decided, so it is written per
    /// entry — like a filing, which is saved immediately — never
    /// only at the end of the batch. A batch that aborts mid-way
    /// (auth rejection, budget failure, save failure) keeps the
    /// ledger records for the entries it already processed. In
    /// dry-run both steps land in the shadow preview. A failed save drops the
    /// notifications recorded so far, like the end-of-batch save
    /// below: the next stage's flush must not send them for state
    /// that never landed. A successful save flushes them: pending
    /// never holds landed work when the next entry is processed,
    /// so a later per-entry save failure discards only the current
    /// entry's unlanded event, never a landed escalation (every arm flushes this way).
    pub(crate) fn record_outcome(
        &self,
        queue: &mut Queue,
        outcome: &DispatchEntryOutcome,
    ) -> Result<(), QueueError> {
        record_dispatch_outcome(queue, self.dry_run, outcome)
    }

    /// Skip an entry whose pending filing must not reach the
    /// submitter: clear the filing, count the skip, push the
    /// outcome — and record it, which persists the clear with the
    /// outcome save. One helper for all six skip arms, so the
    /// clear + count + outcome + save sequence cannot drift
    /// between them. `persist` is false only for the down-forge
    /// arm, which defers persistence to the cycle-end save: the
    /// forge is down, so the entry is re-evaluated next cycle
    /// anyway — the deferral is explicit here, never a silent
    /// omission.
    pub(crate) fn skip_entry(
        &self,
        queue: &mut Queue,
        report: &mut DispatchReport,
        entry: &QueueEntry,
        skip: Skip<'_>,
    ) -> Result<(), QueueError> {
        // The one preserve rule for every skip arm: beside an
        // unresolved action intent or dispatch orphan, the
        // pending filing is reconciliation evidence and stands
        // (the LandedStop arm's protection, centralized here
        // so sibling arms cannot clear it). The submitter
        // judges the standing intent before filing.
        let preserve = queue
            .find_for_target(&entry.target, &entry.package, &entry.instance)
            .is_some_and(|standing| {
                standing.action_intent.is_some()
                    || standing
                        .lock
                        .as_ref()
                        .is_some_and(|lock| lock.action_intent.is_some())
                    || standing.has_dispatch_intent()
                    // An approved held filing re-dispatching
                    // for its grading re-run keeps the filing
                    // (and approval) across a transient skip:
                    // clearing it would void the approval the
                    // re-run exists to honour.
                    || standing.testing_review_approved()
            });
        if !preserve {
            queue.clear_pending_filing_for_target(
                &entry.target,
                &entry.package,
                &entry.instance,
                self.dry_run,
            );
        }
        report.count_skipped(skip.forge, skip.instance);
        report.outcomes.push(DispatchEntryOutcome {
            package: entry.package.clone(),
            forge: skip.forge.to_string(),
            instance: skip.instance.to_string(),
            outcome: skip.outcome.to_string(),
            reason: skip.reason,
            sr_id: None,
            forward: false,
        });
        if skip.persist {
            self.record_outcome(queue, report.outcomes.last().expect("outcome just pushed"))?;
        } else if self.dry_run.live() {
            // Even without a filing, the clear resets testing and stamps updated_at.
            queue.report_progress();
        }
        Ok(())
    }

    /// Resolve residue runs on terminal entries through the
    /// orphan authority: an unfinished spawn and each
    /// distinct orphan intent are separate possible workers,
    /// cleared only on confirmed resolution of that exact
    /// run. The entry status and escalation reason stand —
    /// reconciliation frees worker slots, it does not
    /// re-triage the entry. A cancelling spawn is
    /// cancellation's and is never touched here (distinct
    /// orphans beside it still resolve); a finished spawn is
    /// filing evidence and stands. A fresh lock means a
    /// concurrent owner may still act, so the entry waits.
    pub(crate) fn reconcile_terminal_residue(
        &self,
        queue: &mut Queue,
        now: u64,
    ) -> Result<(), QueueError> {
        // Only entries with a run to resolve are cloned: an
        // unfinished non-cancelling spawn, or a distinct
        // orphan intent beside any spawn (finished included).
        // A finished-only spawn (matching intent included) and
        // a cancelling spawn with no distinct orphan produce
        // no runs, so they are filtered here instead of being
        // cloned and reason-formatted every cycle.
        let terminal: Vec<QueueEntry> = queue
            .entries()
            .iter()
            .filter(|entry| {
                entry.status != "pending"
                    && entry.status != "in_progress"
                    && (entry.has_distinct_orphan_intent()
                        || entry.unfinished_non_cancelling_spawn().is_some())
                    && entry.lock.as_ref().is_none_or(|lock| lock.is_stale(now))
            })
            .cloned()
            .collect();
        let mut changed = false;
        for entry in &terminal {
            let spawn_run = entry
                .unfinished_non_cancelling_spawn()
                .map(|spawn| spawn.run_id.clone());
            let mut runs: Vec<crate::queue::DispatchIntent> = entry.distinct_orphan_intents();
            if let Some(spawn) = &entry.spawn_record
                && spawn_run.as_deref() == Some(spawn.run_id.as_str())
                && !runs.iter().any(|intent| intent.run_id == spawn.run_id)
            {
                runs.push(crate::queue::DispatchIntent::from_spawn(spawn));
            }
            if runs.is_empty() {
                continue;
            }
            let reason = format!(
                "terminal residue on {} entry reconciled at dispatch; resolving the possible orphan instead of holding its concurrency slot",
                entry.status
            );
            let mut resolved: Vec<String> = Vec::new();
            for run in &runs {
                let mut run = run.clone();
                if let Some(spawn) = &entry.spawn_record
                    && spawn.run_id == run.run_id
                {
                    run.merge_identity(&crate::queue::DispatchIntent::from_spawn(spawn));
                }
                if self.resolve_orphan_run(
                    queue,
                    OrphanRun {
                        target: &entry.target,
                        package: &entry.package,
                        instance: &entry.instance,
                        run_id: &run.run_id,
                        container_bearing: run.container_bearing(),
                        container_id: run.container_id.as_deref(),
                        container_name: run.container_name.as_deref(),
                        handover_path: run.handover_path.as_deref(),
                        extra_container_targets: &run.extra_container_targets,
                        extra_handover_paths: &run.extra_handover_paths,
                    },
                    &reason,
                ) {
                    resolved.push(run.run_id.clone());
                }
            }
            for run_id in &resolved {
                queue.clear_dispatch_intent_run_for(
                    &entry.target,
                    &entry.package,
                    &entry.instance,
                    run_id,
                );
                changed = true;
            }
            if let Some(run_id) = &spawn_run
                && resolved.contains(run_id)
            {
                // Deferrable like collect/reclaim: a broker
                // race after stop confirmation keeps the spawn
                // standing for the next pass instead of
                // aborting the whole dispatch (and the
                // submitter behind it) on one entry.
                match queue.clear_spawn_deferrable(
                    &entry.target,
                    &entry.package,
                    &entry.instance,
                    self.dry_run,
                ) {
                    Ok(crate::queue::SpawnClear::Cleared(_)) => changed = true,
                    Ok(crate::queue::SpawnClear::BrokerBusy(run_id)) => {
                        eprintln!(
                            "dispatch: terminal residue for {} run {run_id} broker-busy; spawn stands",
                            entry.package
                        );
                    }
                    Err(e) => {
                        eprintln!(
                            "dispatch: terminal residue spawn clear for {} failed ({e}); spawn stands",
                            entry.package
                        );
                    }
                }
            }
        }
        if changed {
            queue.save(self.dry_run)?;
        }
        Ok(())
    }

    /// Dispatch pending queue entries; returns the report. Stranded
    /// `in_progress` entries reset first (crash recovery). Every status
    /// change propagates as an error, never a false success. Dispatch
    /// files nothing: a completed worker hands its filing to the
    /// submitter queue (`pending-filing`, saved immediately), the
    /// submitter files it in the same run, and the queue saves again at
    /// the end through the dry-run guard. A failed save is an error:
    /// after a live handoff the filing lives only in the queue file.
    /// An OBS auth rejection (401/403) stops the batch and propagates.
    /// With an observer, each entry reserves budget before the worker
    /// runs and commits estimated spend after the outcome; throttled
    /// or exhausted budget stops the batch, a failed check fails
    /// loudly. `None` reserves nothing and defers persisted retries.
    /// A batched release dispatches as one exclusive operation:
    /// security/hotfix and live solo workers first, scaled reservation
    /// whole or not at all, members sequential in dependency order,
    /// one pending filing with one SR-cap slot once all required
    /// members are proven. Counts count the operation; outcomes list
    /// every member.
    pub(crate) fn dispatch_batch(
        &self,
        queue: &mut Queue,
        observer: &mut Option<&mut Observer>,
        gate: crate::live_gate::LiveGate,
    ) -> Result<BatchDispatch, QueueError> {
        // The dispatchable batch: pending, no standing filing
        // or intent, every member present and held, no member
        // spawn or intent in flight (collect and the guard own
        // those). Oldest member first, then batch id.
        let mut candidates: Vec<(String, String)> = Vec::new();
        for batch in queue.batches() {
            if batch.status != "pending" && batch.status != "in_progress" {
                continue;
            }
            if batch.pending_filing.is_some()
                || batch.sr_id.is_some()
                || batch.action_intent.is_some()
                || batch.members.len() < 2
            {
                continue;
            }
            // A member package with an embargoed entry holds
            // whole: the batch waits until disclosure, a
            // Factory bump could carry the embargoed fix to
            // a public surface.
            if queue
                .entries()
                .iter()
                .any(|e| e.embargoed && batch.members.contains(&e.package))
                || batch
                    .members
                    .iter()
                    .any(|m| self.config.embargoed_packages().contains(m.as_str()))
            {
                continue;
            }
            let members = queue.batch_member_entries(batch);
            if members.len() != batch.members.len()
                || members.iter().any(|e| {
                    e.kind != UpdateKind::Routine
                        || e.target.is_leap()
                        || e.spawn_record.is_some()
                        || e.has_dispatch_intent()
                        || (e.status != "pending" && e.status != "in_progress")
                })
            {
                continue;
            }
            let oldest = members
                .iter()
                .map(|e| e.created_at.clone())
                .min()
                .unwrap_or_default();
            candidates.push((oldest, batch.id.clone()));
        }
        candidates.sort();
        let Some((_, batch_id)) = candidates.into_iter().next() else {
            return Ok(BatchDispatch::NotApplicable);
        };
        // Security and hotfix work dispatches first; live solo
        // workers drain toward exclusivity; guard residue and
        // a declared LLM outage keep the solo path. The batch
        // waits whole in every case.
        // Held embargo work never blocks an unrelated batch:
        // an embargoed entry (and held sibling security work
        // for its package) waits until disclosure by design,
        // so counting it here would starve every coordinated
        // batch for the whole embargo. The member-embargo
        // candidate hold above covers affected batches.
        let embargoed_packages = self.config.embargoed_packages();
        let blocked = queue.llm_backend_outage().is_some()
            || queue.entries().iter().any(|e| {
                e.batch_id.is_none()
                    && e.status == "pending"
                    && e.kind != UpdateKind::Routine
                    && !e.embargoed
                    && !embargoed_packages.contains(e.package.as_str())
                    && !queue
                        .entries()
                        .iter()
                        .any(|o| o.embargoed && o.package == e.package)
            })
            || queue.entries().iter().any(|e| {
                e.unfinished_spawn().is_some()
                    || e.distinct_orphan_intent_count() > 0
                    || (e.status == "pending"
                        && e.batch_id.is_none()
                        && (e.has_dispatch_intent() || e.spawn_record.is_some()))
            });
        if blocked {
            return Ok(BatchDispatch::NotApplicable);
        }
        let batch = queue.batch(&batch_id).expect("candidate batch").clone();
        let mut report = DispatchReport {
            dispatched: 0,
            filed: 0,
            planned: 0,
            skipped: 0,
            cap_stopped: 0,
            escalated: 0,
            save_failed: false,
            review_classification: None,
            stuck: 0,
            parked: 0,
            held: 0,
            cap_remaining: queue.cap_remaining(self.config.daily_sr_cap),
            dispatch_by_forge: std::collections::BTreeMap::new(),
            outcomes: Vec::new(),
        };
        let member_outcomes = |report: &mut DispatchReport,
                               batch: &crate::batch::BatchRecord,
                               outcome: &str,
                               reason: &str| {
            for member in &batch.members {
                report.outcomes.push(DispatchEntryOutcome {
                    package: member.clone(),
                    forge: ForgeKind::Obs.as_str().to_string(),
                    instance: String::new(),
                    outcome: outcome.to_string(),
                    reason: reason.to_string(),
                    sr_id: None,
                    forward: false,
                });
            }
        };
        // A foreign batch lock holds the whole unit: another
        // executor owns it, and solo work beside it would
        // break the exclusive unit. A stale foreign lock
        // (a crashed submitter/dispatcher) reclaims first,
        // mirroring the entry rules, instead of holding the
        // unit and starving solo work forever.
        if batch
            .lock
            .as_ref()
            .is_some_and(|lock| lock.locked_by != DISPATCHER_EXECUTOR)
            && queue.reclaim_stale_batch_lock(&batch_id, now_unix(), self.dry_run)
        {
            queue.save(self.dry_run)?;
        }
        let batch = queue.batch(&batch_id).expect("candidate batch").clone();
        if let Some(lock) = &batch.lock
            && lock.locked_by != DISPATCHER_EXECUTOR
        {
            report.held += 1;
            member_outcomes(
                &mut report,
                &batch,
                "held",
                &format!("batch locked by {}", lock.locked_by),
            );
            return Ok(BatchDispatch::Done(report));
        }
        // The daily SR cap: the batch spends one slot, so it
        // waits for one slot. Solo non-SR work may still
        // proceed this cycle (the caller merges this report).
        if !self.testing && queue.no_sr_slot_left(self.config.daily_sr_cap) {
            report.count_cap_stopped(ForgeKind::Obs.as_str(), "");
            member_outcomes(
                &mut report,
                &batch,
                "cap-stopped",
                "daily SR cap exhausted; the batch waits whole for one slot",
            );
            return Ok(BatchDispatch::CapStopped(report));
        }
        queue.lock_batch(&batch_id, DISPATCHER_EXECUTOR, now_unix(), self.dry_run)?;
        queue.save(self.dry_run)?;
        let batch = queue.batch(&batch_id).expect("locked batch").clone();
        // The shared branch subproject, resolved once and
        // stored on the record.
        let branch_project = match &batch.branch_project {
            Some(branch) => branch.clone(),
            None => {
                let member = queue
                    .batch_member_entries(&batch)
                    .into_iter()
                    .next()
                    .expect("members checked")
                    .clone();
                // Occupancy knows every name the batch has
                // branched: members, retained residue of
                // split/landed/proof-cleared members and
                // renamed devel branch names, proven sources.
                let branch_packages = batch.known_branch_packages();
                match self
                    .worker
                    .batch_branch_project(&batch, &branch_packages, &member)
                {
                    Ok(Some(branch)) => {
                        queue.set_batch_branch_project(&batch_id, &branch, self.dry_run);
                        queue.save(self.dry_run)?;
                        branch
                    }
                    Ok(None) => {
                        let cause = "no home project resolves for the batch branch subproject";
                        queue.escalate_batch(&batch_id, cause, None, None, self.dry_run);
                        report.escalated += 1;
                        member_outcomes(&mut report, &batch, "escalated", cause);
                        queue.save_and_flush_last(self.dry_run)?;
                        return Ok(BatchDispatch::Done(report));
                    }
                    Err(WorkerOutcome::AuthRejected { reason, forge }) => {
                        queue.unlock_batch(&batch_id, self.dry_run);
                        self.flush_on_abort(queue);
                        return Err(QueueError(match forge {
                            AuthForge::Obs => format!(
                                "OBS {} ({reason}); stopping dispatch \u{2014} check {OBS_CREDENTIAL_SOURCES}",
                                crate::error::AUTH_REJECTED_MARKER
                            ),
                            AuthForge::Gitea => format!(
                                "Gitea {} ({reason}); stopping dispatch \u{2014} check GEECTL_GITEA_TOKEN",
                                crate::error::AUTH_REJECTED_MARKER
                            ),
                        }));
                    }
                    Err(outcome) => {
                        let (reason, handoff) = match outcome {
                            WorkerOutcome::Escalated { reason, handoff } => (reason, handoff),
                            WorkerOutcome::Stuck { handoff } => {
                                (handoff.unknown.clone(), Some(handoff))
                            }
                            _ => ("batch branch resolution failed".to_string(), None),
                        };
                        queue.escalate_batch(&batch_id, &reason, None, handoff, self.dry_run);
                        report.escalated += 1;
                        member_outcomes(&mut report, &batch, "escalated", &reason);
                        queue.save_and_flush_last(self.dry_run)?;
                        return Ok(BatchDispatch::Done(report));
                    }
                }
            }
        };
        let batch = queue.batch(&batch_id).expect("batch").clone();
        // A human-approved partial filing files the proven
        // subset now: re-driving the blocker first would
        // strand the approval behind the very member it
        // bypasses.
        if batch.partial_approved && queue.batch_filing_members(&batch).is_some() {
            self.finish_batch_filing(queue, &batch_id, &mut report)?;
            report.cap_remaining = queue.cap_remaining(self.config.daily_sr_cap);
            queue.save_and_flush_last(self.dry_run)?;
            return Ok(BatchDispatch::Done(report));
        }
        // Dependency order for the member runs; an unread
        // graph orders sorted and never splits.
        let first_member = queue
            .batch_member_entries(&batch)
            .into_iter()
            .next()
            .expect("members checked")
            .clone();
        let (graph, devel_names) = self.worker.batch_dependency_graph(&batch, &first_member);
        // The resolved devel (branch) names join the batch
        // residue before any member runs: a renamed member
        // that then blocks unproven, splits out or lands
        // keeps its branch package known to occupancy.
        queue.note_batch_branch_residue(&batch_id, &devel_names, self.dry_run);
        let ordered = match &graph {
            Some(deps) => crate::batch::dependency_order(&batch.members, deps),
            None => batch.members.clone(),
        };
        for member in &ordered {
            let state = if batch.member_proven(member) {
                "proven"
            } else {
                "pending"
            };
            queue.record_batch_member_outcome(
                &batch_id,
                crate::batch::BatchMemberOutcome {
                    package: member.clone(),
                    state: state.to_string(),
                    step: String::new(),
                    detail: String::new(),
                },
                self.dry_run,
            );
        }
        queue.save(self.dry_run)?;
        let unproven: Vec<String> = ordered
            .iter()
            .filter(|m| !batch.member_proven(m))
            .cloned()
            .collect();
        // The scaled observer reservation, whole or not at
        // all: a batch that does not fit waits whole, and no
        // solo routine work dispatches to fit under the cap.
        // Only the uncharged remainder reserves: members
        // charged in earlier cycles never reserve again, and
        // the commit below records only the ran members'
        // portion, so the scaled estimate commits once total.
        let charged_before: Vec<String> = batch
            .budget_charged
            .iter()
            .filter(|m| batch.members.contains(m))
            .cloned()
            .collect();
        // The portion offset counts every charge the batch
        // already committed, a split-out member's included:
        // the first charged member committed the base, so
        // counting only standing charged members re-applies
        // the base when that member splits out before any
        // standing member charges. The exclusion above stays
        // standing-only — a split-out name excludes nobody.
        let charged_count = batch.budget_charged.len();
        let uncharged: Vec<String> = unproven
            .iter()
            .filter(|m| !charged_before.contains(m))
            .cloned()
            .collect();
        let mut reservation: Option<Reservation> = None;
        if !uncharged.is_empty()
            && let Some(obs) = observer.as_deref_mut()
        {
            match obs.check_batch_remaining(charged_count, uncharged.len()) {
                Ok(BudgetDecision::Proceed(res)) => reservation = Some(res),
                Ok(
                    BudgetDecision::Throttled { reason }
                    | BudgetDecision::BudgetExhausted { reason },
                ) => {
                    queue.unlock_batch(&batch_id, self.dry_run);
                    report.held += 1;
                    member_outcomes(
                        &mut report,
                        &batch,
                        "held",
                        &format!("batch budget reservation refused whole: {reason}"),
                    );
                    queue.save_and_flush_last(self.dry_run)?;
                    return Ok(BatchDispatch::Done(report));
                }
                Err(e) => {
                    queue.unlock_batch(&batch_id, self.dry_run);
                    self.flush_on_abort(queue);
                    return Err(QueueError(format!(
                        "batch budget check failed ({e}); stopping dispatch"
                    )));
                }
            }
        }
        report.count_dispatched(ForgeKind::Obs.as_str(), "");
        let context = crate::batch::BatchPlanContext::from_batch(&batch, &branch_project, &ordered);
        let drive = crate::worker::BatchDrive {
            branch_project: branch_project.clone(),
            context,
        };
        let mut parked = false;
        let mut failure: Option<(String, String, Option<HandoffRecord>, bool)> = None;
        let mut planned = 0usize;
        let mut ran: Vec<String> = Vec::new();
        for member in &unproven {
            let mut entry = queue
                .entries()
                .iter()
                .find(|e| &e.package == member && e.batch_id.as_deref() == Some(batch_id.as_str()))
                .expect("member checked")
                .clone();
            // The durable dispatch intent on the member entry,
            // persisted before the worker runs, exactly like a
            // solo dispatch: a crash after a spawn leaves the
            // record reclaim resolves. The member lock and
            // attempts stay untouched; the batch lock stands.
            let mut dispatch_intent: Option<crate::queue::DispatchIntent> = None;
            if self.dry_run.live() && !queue.is_shadow() {
                let run_id = crate::handover::new_run_id();
                if let Err(e) = queue.record_dispatch_intent_with_backend_and_mode_for(
                    &entry.package,
                    &entry.instance,
                    &run_id,
                    now_unix(),
                    self.worker.spawn_backend(),
                    Some(gate),
                    self.dry_run,
                ) {
                    release_reservation(observer, reservation);
                    queue.unlock_batch(&batch_id, self.dry_run);
                    self.flush_on_abort(queue);
                    return Err(QueueError(format!(
                        "cannot record the dispatch intent for batch member {} ({e}); stopping dispatch",
                        entry.package
                    )));
                }
                if let Err(e) = queue.save_durable(self.dry_run) {
                    queue.clear_dispatch_intent_run_for(
                        &entry.target,
                        &entry.package,
                        &entry.instance,
                        &run_id,
                    );
                    release_reservation(observer, reservation);
                    queue.unlock_batch(&batch_id, self.dry_run);
                    self.flush_on_abort(queue);
                    return Err(QueueError(format!(
                        "cannot persist the dispatch intent for batch member {} ({e}); stopping dispatch",
                        entry.package
                    )));
                }
                dispatch_intent = queue
                    .find_for(&entry.package, &entry.instance)
                    .and_then(|e| e.dispatch_intent.clone());
                // The worker plan derives its dispatch run id
                // (and stamped mode) from the entry it is
                // handed: refresh the clone recorded above, or
                // an external/container spawn mints its own run
                // id and the Started guard below refuses it as
                // untracked beside the durable intent.
                entry.dispatch_intent = dispatch_intent.clone();
            }
            self.reserve_grader_budget(observer);
            let outcome = self.worker.run_batch_member(&entry, queue, &drive);
            self.drain_grader_spends(observer);
            // A non-Started outcome may still have spawned
            // partially: resolve the intent run through the
            // orphan authority before recording, like solo.
            if self.dry_run.live()
                && !queue.is_shadow()
                && !matches!(outcome, WorkerOutcome::Started { .. })
                && let Some(intent) = &dispatch_intent
            {
                let reason = format!(
                    "batch member dispatch intent (run {}) outcome recorded without a spawn record; stopping the possible partial spawn",
                    intent.run_id
                );
                if self.resolve_orphan_run(
                    queue,
                    OrphanRun {
                        target: &entry.target,
                        package: &entry.package,
                        instance: &entry.instance,
                        run_id: &intent.run_id,
                        container_bearing: intent.container_bearing(),
                        container_id: intent.container_id.as_deref(),
                        container_name: intent.container_name.as_deref(),
                        handover_path: intent.handover_path.as_deref(),
                        extra_container_targets: &intent.extra_container_targets,
                        extra_handover_paths: &intent.extra_handover_paths,
                    },
                    &reason,
                ) {
                    queue.clear_dispatch_intent_run_for(
                        &entry.target,
                        &entry.package,
                        &entry.instance,
                        &intent.run_id,
                    );
                } else {
                    queue.restore_dispatch_intent_for(
                        &entry.target,
                        &entry.package,
                        &entry.instance,
                        intent.clone(),
                    );
                }
            }
            ran.push(member.clone());
            match outcome {
                WorkerOutcome::ReadyToFile {
                    plan,
                    filing,
                    ocr_verdict,
                } => {
                    if ocr_verdict.tree() != filing.tree
                        || plan.branch_project.as_deref() != Some(branch_project.as_str())
                        || filing.source_project != branch_project
                    {
                        failure = Some((
                            member.clone(),
                            format!(
                                "batch member {member} filing does not prove the batch branch subproject tree"
                            ),
                            None,
                            false,
                        ));
                        break;
                    }
                    // The member verdict records on the member
                    // entry (daemon-bound evidence preserved);
                    // the filing accumulates on the batch. No
                    // member pending filing, no member SR slot.
                    let stamp_bound =
                        queue
                            .find_for(&entry.package, &entry.instance)
                            .is_some_and(|stored| {
                                stored
                                    .gate_stamp
                                    .as_ref()
                                    .is_some_and(|stamp| stamp.verdict_evidence_bound(&ocr_verdict))
                            });
                    let recorded = if stamp_bound {
                        queue.record_daemon_ocr_verdict(
                            &entry.package,
                            &entry.instance,
                            *ocr_verdict,
                            &filing.tree,
                            self.dry_run,
                        )
                    } else {
                        queue.record_ocr_verdict(
                            &entry.package,
                            &entry.instance,
                            *ocr_verdict,
                            &filing.tree,
                            self.dry_run,
                        )
                    };
                    if let Err(e) = recorded.and_then(|()| {
                        queue.record_batch_member_filing(&batch_id, member, *filing, self.dry_run)
                    }) {
                        failure = Some((member.clone(), e.to_string(), None, false));
                        break;
                    }
                    if self.testing {
                        queue.mark_testing_for(&entry.package, &entry.instance, self.dry_run)?;
                        queue.set_batch_testing(&batch_id, true, self.dry_run);
                    }
                    queue.record_batch_member_outcome(
                        &batch_id,
                        crate::batch::BatchMemberOutcome {
                            package: member.clone(),
                            state: "proven".to_string(),
                            step: String::new(),
                            detail: String::new(),
                        },
                        self.dry_run,
                    );
                    queue.save(self.dry_run)?;
                }
                WorkerOutcome::Started { mut spawn } => {
                    spawn.mode = Some(gate);
                    if let Some(intent) = &dispatch_intent
                        && spawn.run_id != intent.run_id
                    {
                        // Resolve both distinct runs like the
                        // solo path: the actual spawn and the
                        // intent run are separate possible
                        // orphans, and an unconfirmed one stands
                        // recorded by its actual identity.
                        self.resolve_refused_spawn_and_intent(
                            queue,
                            &entry,
                            Some(&spawn),
                            Some(intent),
                            "batch member dispatch error",
                        );
                        release_reservation(observer, reservation);
                        queue.unlock_batch(&batch_id, self.dry_run);
                        self.flush_on_abort(queue);
                        return Err(QueueError(format!(
                            "batch member spawn run {} does not match the dispatch intent run {} for {}; refusing the untracked spawn",
                            spawn.run_id, intent.run_id, entry.package
                        )));
                    }
                    if self.dry_run.live() {
                        let ran_uncharged =
                            ran.iter().filter(|m| !charged_before.contains(m)).count();
                        spawn.dispatch_charge = observer
                            .as_deref()
                            .zip(reservation.as_ref())
                            .map(|(obs, res)| {
                                let portion =
                                    obs.batch_estimate_portion(charged_count, ran_uncharged);
                                obs.dispatch_charge_estimate(res, portion)
                            })
                            .transpose()
                            .map_err(QueueError)?
                            .map(Box::new);
                    }
                    queue.record_spawn_for(
                        &entry.package,
                        &entry.instance,
                        spawn.clone(),
                        self.dry_run,
                    )?;
                    queue.set_batch_spawn(&batch_id, Some(spawn.clone()), self.dry_run);
                    if self.testing {
                        queue.mark_testing_for(&entry.package, &entry.instance, self.dry_run)?;
                        queue.set_batch_testing(&batch_id, true, self.dry_run);
                    }
                    queue.set_status_for(
                        &entry.package,
                        &entry.instance,
                        "in_progress",
                        self.dry_run,
                    )?;
                    queue.record_batch_member_outcome(
                        &batch_id,
                        crate::batch::BatchMemberOutcome {
                            package: member.clone(),
                            state: "started".to_string(),
                            step: String::new(),
                            detail: format!("run {}", spawn.run_id),
                        },
                        self.dry_run,
                    );
                    if let Some(charge) = &spawn.dispatch_charge {
                        queue.pending_dispatch =
                            Some(charge.pending(queue.path(), &entry, &spawn.run_id));
                    }
                    report.parked += 1;
                    report.outcomes.push(DispatchEntryOutcome {
                        package: member.clone(),
                        forge: ForgeKind::Obs.as_str().to_string(),
                        instance: entry.instance.clone(),
                        outcome: "started".to_string(),
                        reason: format!(
                            "batch member handed to the {} backend (run {})",
                            spawn.backend.as_str(),
                            spawn.run_id
                        ),
                        sr_id: None,
                        forward: false,
                    });
                    queue.save(self.dry_run)?;
                    parked = true;
                    break;
                }
                WorkerOutcome::Planned { .. } => {
                    ran.pop();
                    planned += 1;
                    report.outcomes.push(DispatchEntryOutcome {
                        package: member.clone(),
                        forge: ForgeKind::Obs.as_str().to_string(),
                        instance: entry.instance.clone(),
                        outcome: "planned".to_string(),
                        reason: "dry-run: batch member plan logged, nothing filed".to_string(),
                        sr_id: None,
                        forward: false,
                    });
                }
                WorkerOutcome::Skipped { reason } => {
                    failure = Some((member.clone(), reason, None, false));
                    break;
                }
                WorkerOutcome::NoDevelProject => {
                    failure = Some((
                        member.clone(),
                        "no devel project for this package".to_string(),
                        None,
                        false,
                    ));
                    break;
                }
                WorkerOutcome::NotMaintained { reason } => {
                    failure = Some((member.clone(), reason, None, false));
                    break;
                }
                WorkerOutcome::Stuck { handoff } => {
                    let reason = handoff.unknown.clone();
                    failure = Some((member.clone(), reason, Some(handoff), true));
                    break;
                }
                WorkerOutcome::Escalated { reason, handoff } => {
                    failure = Some((member.clone(), reason, handoff, false));
                    break;
                }
                WorkerOutcome::AuthRejected { reason, forge } => {
                    release_reservation(observer, reservation);
                    queue.unlock_batch(&batch_id, self.dry_run);
                    self.flush_on_abort(queue);
                    return Err(QueueError(match forge {
                        AuthForge::Obs => format!(
                            "OBS {} ({reason}); stopping dispatch \u{2014} check {OBS_CREDENTIAL_SOURCES}",
                            crate::error::AUTH_REJECTED_MARKER
                        ),
                        AuthForge::Gitea => format!(
                            "Gitea {} ({reason}); stopping dispatch \u{2014} check GEECTL_GITEA_TOKEN",
                            crate::error::AUTH_REJECTED_MARKER
                        ),
                    }));
                }
            }
        }
        // Commit the ran members' portion of the scaled
        // reservation (or the parked spawn's charge, which
        // carries that portion): the scaled estimate commits
        // once per member across cycles, never the whole
        // remainder per spawn. A dry-run planned unit
        // releases it.
        let ran_uncharged: Vec<String> = ran
            .iter()
            .filter(|m| !charged_before.contains(m))
            .cloned()
            .collect();
        if let Some(res) = reservation
            && let Some(obs) = observer.as_deref_mut()
        {
            let result = if parked && self.dry_run.live() {
                finish_dispatch_charge(queue, obs, self.dry_run, Some(res.id))
            } else if planned > 0 && failure.is_none() && !parked {
                obs.release(res.id);
                Ok(())
            } else {
                let portion = obs.batch_estimate_portion(charged_count, ran_uncharged.len());
                obs.commit(res.id, portion, self.dry_run)
                    .map(|_| ())
                    .map_err(|e| QueueError(e.to_string()))
            };
            if let Err(e) = result {
                eprintln!("batch budget commit failed ({e}): stopping dispatch");
                if !parked {
                    queue.unlock_batch(&batch_id, self.dry_run);
                }
                self.flush_on_abort(queue);
                return Err(e);
            }
            if !(planned > 0 && failure.is_none() && !parked) {
                queue.mark_batch_budget_charged(&batch_id, &ran_uncharged, self.dry_run);
            }
        }
        if parked {
            // The batch lock stands with the parked member
            // spawn; collect accumulates the member and the
            // next cycle resumes the unit.
            report.cap_remaining = queue.cap_remaining(self.config.daily_sr_cap);
            queue.save_and_flush_last(self.dry_run)?;
            return Ok(BatchDispatch::Done(report));
        }
        if planned > 0 && failure.is_none() {
            report.planned += 1;
            queue.unlock_batch(&batch_id, self.dry_run);
            report.cap_remaining = queue.cap_remaining(self.config.daily_sr_cap);
            queue.save_and_flush_last(self.dry_run)?;
            return Ok(BatchDispatch::Done(report));
        }
        if let Some((member, reason, handoff, stuck)) = failure {
            self.route_batch_failure(
                queue,
                &batch_id,
                &member,
                &reason,
                handoff,
                stuck,
                graph.as_ref(),
                &mut report,
            )?;
            report.cap_remaining = queue.cap_remaining(self.config.daily_sr_cap);
            queue.save_and_flush_last(self.dry_run)?;
            return Ok(BatchDispatch::Done(report));
        }
        // Every required member proven: the one pending filing
        // on the batch, exactly one SR-cap slot unless the
        // testing hold withholds it.
        self.finish_batch_filing(queue, &batch_id, &mut report)?;
        report.cap_remaining = queue.cap_remaining(self.config.daily_sr_cap);
        queue.save_and_flush_last(self.dry_run)?;
        Ok(BatchDispatch::Done(report))
    }

    /// Record the batch pending filing and reserve its one
    /// SR-cap slot (unless testing holds it), with per-member
    /// pending-filing outcomes. Shared by the dispatch unit
    /// and the collect router's last-member accumulation.
    pub(crate) fn finish_batch_filing(
        &self,
        queue: &mut Queue,
        batch_id: &str,
        report: &mut DispatchReport,
    ) -> Result<(), QueueError> {
        finish_batch_filing(
            queue,
            self.config,
            self.dry_run,
            self.testing,
            batch_id,
            report,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn route_batch_failure(
        &self,
        queue: &mut Queue,
        batch_id: &str,
        member: &str,
        reason: &str,
        handoff: Option<HandoffRecord>,
        stuck: bool,
        graph: Option<&std::collections::BTreeMap<String, std::collections::BTreeSet<String>>>,
        report: &mut DispatchReport,
    ) -> Result<(), QueueError> {
        route_batch_failure(
            queue,
            self.config,
            self.dry_run,
            self.testing,
            batch_id,
            member,
            reason,
            handoff,
            stuck,
            graph,
            report,
        )
    }
}

/// Record the batch pending filing and reserve its one
/// SR-cap slot (unless testing holds it), with per-member
/// pending-filing outcomes.
pub(crate) fn finish_batch_filing(
    queue: &mut Queue,
    config: &Config,
    dry_run: &DryRun,
    testing: bool,
    batch_id: &str,
    report: &mut DispatchReport,
) -> Result<(), QueueError> {
    // A filing that cannot record (a member proof moved, a
    // verdict shape refused) escalates the batch and drops
    // the lock: propagating the error left the batch locked
    // in_progress, re-driving the same failure every cycle
    // and starving solo work behind the exclusive unit.
    let filed = match queue.record_batch_pending_filing(batch_id, testing, dry_run) {
        Ok(filed) => filed,
        Err(e) => {
            let cause =
                format!("batch filing cannot record: {e} (decide: hold, retry, or file-partial)");
            let members = queue
                .batch(batch_id)
                .map(|b| b.members.clone())
                .unwrap_or_default();
            queue.escalate_batch(batch_id, &cause, None, None, dry_run);
            queue.unlock_batch(batch_id, dry_run);
            report.escalated += 1;
            for member in &members {
                report.outcomes.push(DispatchEntryOutcome {
                    package: member.clone(),
                    forge: ForgeKind::Obs.as_str().to_string(),
                    instance: String::new(),
                    outcome: "escalated".to_string(),
                    reason: cause.clone(),
                    sr_id: None,
                    forward: false,
                });
            }
            return Ok(());
        }
    };
    // A testing-stamped member holds the batch whatever the
    // current mode: no SR slot reserves for a held filing.
    let testing = testing || queue.batch(batch_id).is_some_and(|b| b.testing);
    if !testing && !queue.reserve_sr_slot_batch(config.daily_sr_cap, batch_id) {
        // The filing stands pending; the submitter cap-checks
        // it next cycle. Never an error loop.
        for member in &filed {
            report.outcomes.push(DispatchEntryOutcome {
                package: member.clone(),
                forge: ForgeKind::Obs.as_str().to_string(),
                instance: String::new(),
                outcome: "cap-stopped".to_string(),
                reason: "daily SR cap exhausted; the batch filing waits whole".to_string(),
                sr_id: None,
                forward: false,
            });
        }
        return Ok(());
    }
    for member in &filed {
        report.outcomes.push(DispatchEntryOutcome {
            package: member.clone(),
            forge: ForgeKind::Obs.as_str().to_string(),
            instance: String::new(),
            outcome: "pending-filing".to_string(),
            reason: "coordinated release submit request ready to file".to_string(),
            sr_id: None,
            forward: false,
        });
    }
    Ok(())
}
