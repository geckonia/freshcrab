use super::*;

/// The effective manifest notice/grader consumers judge:
/// the proven expanded listing when present, else the plain
/// listing, with `_link`/`_service:*` metadata dropped like
/// the stamp. Inherited files a linked branch carries only
/// in its expansion are present here.
pub(crate) fn effective_manifest(
    files: &BTreeMap<String, String>,
    expanded: Option<&BTreeMap<String, String>>,
) -> BTreeMap<String, String> {
    expanded
        .unwrap_or(files)
        .iter()
        .filter(|(name, _)| name.as_str() != "_link" && !name.starts_with("_service:"))
        .map(|(name, hash)| (name.clone(), hash.clone()))
        .collect()
}

/// Which forge an auth failure names. The dispatcher renders the
/// remediation from it: OBS failures name `GEECTL_OBS_*`, Gitea failures
/// name the Gitea token — a Gitea failure must never render as an
/// OBS credential failure.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthForge {
    Obs,
    Gitea,
}

/// Map a geectl failure to the outcome: an auth failure is a
/// run-level failure ([`WorkerOutcome::AuthRejected`]), anything else
/// escalates the package. `what` names the step ("open-SR check failed
/// for foo", "SR filing failed", "maintenance filing failed").
/// `forge` names the forge the call ran against, so the auth outcome
/// carries the right remediation. The variant is preserved: an auth
/// failure at filing time stays distinguishable so the dispatcher
/// fails the run loudly instead of escalating the package. Geectl's
/// no-credentials error names its own `GEECTL_OBS_*` variables and
/// freshcrab reads the same ones, so the reason carries them
/// verbatim. The kind is preserved, so the auth/escalate decision is
/// unaffected.
pub(crate) fn map_failure_to_outcome(
    e: &GeectlError,
    what: &str,
    forge: AuthForge,
) -> WorkerOutcome {
    let reason = format!("{what}: {e}");
    if e.kind() == ErrorKind::AuthFailed {
        WorkerOutcome::AuthRejected { reason, forge }
    } else {
        WorkerOutcome::Escalated {
            reason,
            handoff: None,
        }
    }
}

/// The outcome of driving one queue entry through the worker.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WorkerOutcome {
    /// The dedup re-check says the update is already handled (the devel
    /// project already has the version, or an open SR targets the
    /// package). No SR is filed.
    Skipped { reason: String },
    /// No devel project could be resolved for the package. The entry
    /// escalates; filing needs a target.
    NoDevelProject,
    /// The package is not maintained on the entry's target, so no
    /// maintenance filing can be made. The entry escalates; the
    /// dispatcher handles it like `NoDevelProject`.
    NotMaintained { reason: String },
    /// Dry-run: the full plan and (when the branch project resolved)
    /// the exact filing payload (submit request or maintenance
    /// pull request) were logged and verified; nothing was filed and
    /// nothing changed. `payload` is None when the branch project
    /// could not be resolved (see `UpdatePlan::branch_project`).
    Planned {
        plan: UpdatePlan,
        payload: Option<FilingPayload>,
    },
    /// The worker stopped mid-item and hands the handoff record
    /// back: the dispatcher re-spawns the worker with the record as
    /// context (the LLM-side takeover, while the per-fingerprint
    /// attempts and the remaining allocation allow it) or escalates
    /// with the record when they do not. The live executor is the
    /// remaining work, so the current worker never returns this;
    /// the variant is the seam the LLM worker reports through.
    Stuck { handoff: HandoffRecord },
    /// The update could not be completed (a check failed, the plan was
    /// invalid, or live mode lacks its executor). Escalate with the
    /// reason and, when the stop carries a handoff record, the
    /// record: the dispatcher routes it by kind (an `Llm` record is
    /// the LLM-side takeover, a `Human` record the human escalation).
    Escalated {
        reason: String,
        handoff: Option<HandoffRecord>,
    },
    /// The forge API rejected the credentials (401/403) on a check or on
    /// filing. This is a run-level failure — bad or rotated
    /// credentials: the dispatcher stops the batch and fails the run
    /// loudly. The entry stays pending for the next run. `forge`
    /// names the forge whose credentials failed, so the dispatcher
    /// renders that forge's remediation (OBS: `GEECTL_OBS_*`; Gitea: the
    /// Gitea token) instead of always naming OBS.
    AuthRejected { reason: String, forge: AuthForge },
    /// Live: the update is done and the gate run is recorded, so
    /// the filing is ready for the submitter queue: the plain
    /// parts the submitter rebuilds the payload from, bound to the
    /// gate stamp's tree. The worker never files inline; the
    /// dispatcher records the filing as pending and the submitter
    /// files it after re-checking the stamp for the exact tree.
    /// `ocr_verdict` is the daemon grader's verdict on the
    /// exact tree — or, when grading is deferred (dry/report/
    /// drain), the worker GO claim capped attested for the
    /// held filing. A claimed NO-GO never reaches this
    /// outcome: the finish judged it before grading/stamping.
    /// Boxed: the verdict is a
    /// heap record, and inline it makes this variant trip
    /// `clippy::large_enum_variant` — the filing is boxed for the
    /// same reason.
    ReadyToFile {
        plan: UpdatePlan,
        filing: Box<PendingFiling>,
        ocr_verdict: Box<OcrVerdict>,
    },
    /// Live: the update was handed to an agent backend (Muse
    /// handover file or opencode container). The entry stays
    /// parked with its lock held and the spawn record on it
    /// until the collect step finishes it — the dispatcher
    /// records the spawn and keeps the lock (see the `Started`
    /// arm); it never marks the entry done or escalated here.
    Started { spawn: crate::queue::SpawnRecord },
}

/// The Factory prologue, factored for `run` and `collect`: the
/// devel lookup, the two dedup re-checks, the branch project,
/// and the plan. An early return is a `WorkerOutcome`, not an
/// error — the caller returns it as the outcome.
pub(crate) struct FactoryPlan {
    pub(crate) devel_project: String,
    pub(crate) devel_package: String,
    pub(crate) plan: UpdatePlan,
}

/// The maintenance prologue, factored for `run_maintenance` and
/// `collect`: the forge route, the plan, and the maintenance
/// target. `target` is `None` only in
/// dry-run when the Gitea arm is missing (a note, not an
/// escalation); live mode escalates there instead, so `collect`
/// treats a missing target as an escalation.
pub(crate) struct MaintenancePlan {
    pub(crate) target: Option<MaintenanceTarget>,
    pub(crate) plan: UpdatePlan,
}

/// Why the SLE incident proof chain did not prove: a refusal
/// naming the failed link and the redirect (escalate, never a
/// community fallback), or a failed proof read (defer
/// fail-closed; an auth failure stops the run).
pub(crate) enum SleProofFailure {
    Refused(String),
    Read(GeectlError),
}

/// Judge the live links of the SLE incident proof chain for
/// one SLE-base routing: the server-recorded
/// `OBS:UpdateProject` of the SLE project must exactly equal
/// the derived SLE 12/15 update sibling
/// ([`sle_incident_target`]), and the maintained-instances
/// listing must contain exactly the instance whose source
/// project is that proven update project and whose source
/// package is `package` ([`select_sle_instance`]). Returns
/// the proven update project and that instance. The final
/// link — a proven maintenance target for the incident — has
/// no production proof source today, so callers escalate on
/// it instead of filing; nothing here guesses one. A
/// non-SLE routing, an unproven SLE shape, a missing or
/// mismatching recorded value, and a zero/ambiguous instance
/// listing all refuse naming the SLE-workflow redirect.
pub(crate) fn judge_sle_incident_proofs(
    gateway: &dyn ObsGateway,
    routing: &SleRouting,
    target: &Target,
    package: &str,
) -> Result<(String, MaintainedInstance), SleProofFailure> {
    let SleRouting::SleWorkflow {
        sle_project,
        update_project,
    } = routing
    else {
        return Err(SleProofFailure::Refused(format!(
            "{package} is not an SLE-base package on {target}: no SLE incident route stands"
        )));
    };
    let redirect = format!(
        "{package} is an SLE-base package on {target} (it exists in {sle_project}): no Factory or community Leap filing; submit it to {sle_project} through the SLE workflow instead"
    );
    // An unproven shape derives no sibling: refuse before any
    // proof read is spent on it.
    if update_project.is_none() {
        return Err(SleProofFailure::Refused(format!(
            "{redirect}; {sle_project} is not a proven SLE 12/15 GA project shape, so no SLE incident target may be guessed from its name"
        )));
    }
    let recorded = gateway
        .project_update_project(sle_project)
        .map_err(SleProofFailure::Read)?;
    let update_project = sle_incident_target(routing, recorded.as_deref())
        .map_err(|proof| SleProofFailure::Refused(format!("{redirect}; {proof}")))?;
    let instances = gateway
        .maintained_instances(package, &MaintenanceBranchOptions::new())
        .map_err(SleProofFailure::Read)?;
    let instance = select_sle_instance(&instances, &update_project, package)
        .map_err(|reason| SleProofFailure::Refused(format!("{redirect}; {reason}")))?;
    Ok((update_project, instance.clone()))
}

/// The escalation for an SLE-base entry whose live proof
/// links judged proven: the incident's maintenance target
/// has no proven source, so nothing files — no hardcoded or
/// guessed target, no community fallback. Tracked in
/// https://github.com/geckonia/freshcrab/issues/1168.
pub(crate) fn sle_maintenance_target_unproven(
    package: &str,
    sle_project: &str,
    update_project: &str,
) -> String {
    format!(
        "{package} is an SLE-base package (it exists in {sle_project}): the SLE incident update project {update_project} is proven by the server-recorded OBS:UpdateProject and exactly one maintained instance stands on it, but the maintenance target is unproven — no proven source names the incident target project, so no incident is filed and no target is guessed (https://github.com/geckonia/freshcrab/issues/1168)"
    )
}

/// Error from worker operations (kept as a plain String in
/// [`WorkerOutcome::Escalated`]; this type is for the plan builder).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkerError(pub String);

impl fmt::Display for WorkerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "worker error: {}", self.0)
    }
}

impl std::error::Error for WorkerError {}

/// The duplicated-binaries outcome over one published-binary
/// search per distinct candidate name. A non-auth search
/// failure is partial evidence, never the end of the read:
/// the remaining names' independent searches still run with
/// the partial set, so a duplicate a later name proves fails
/// the leg whichever name sorts first, and an auth failure
/// on a later search still propagates. A duplicate already
/// proven on the rows read dominates the failed searches;
/// an Unknown carries every failure. No search read at all
/// (every search failed, or the candidate named no binary
/// to search) is Unread, never a partial listing with no
/// rows behind it.
pub(crate) fn duplicated_binaries_search_outcome<F>(
    own_sources: &[String],
    candidate: &CandidateBinaries,
    target_project: &str,
    mut search: F,
) -> Result<CheckOutcome, GeectlError>
where
    F: FnMut(&str) -> Result<(Vec<PublishedBinaryRow>, bool), GeectlError>,
{
    let names: BTreeSet<&str> = candidate
        .binaries
        .iter()
        .map(|binary| binary.name.as_str())
        .collect();
    let mut rows = Vec::new();
    let mut partial = false;
    let mut reads_ok = 0usize;
    let mut read_failures: Vec<String> = Vec::new();
    for name in names {
        match search(name) {
            Ok((found, complete)) => {
                reads_ok += 1;
                rows.extend(found);
                // A listing the read cannot prove complete
                // is partial evidence: a proven duplicate
                // still fails, absence proves nothing.
                partial |= !complete;
            }
            Err(e) if e.kind() == ErrorKind::AuthFailed => return Err(e),
            Err(e) => {
                partial = true;
                // Preserve which target project and binary
                // the failed search was for, and the error:
                // a bare partial listing hides why the leg
                // could not prove absence.
                read_failures.push(format!(
                    "published-binary search for {name} in {target_project}/standard failed ({e})"
                ));
            }
        }
    }
    let listing = if reads_ok == 0 {
        RepoListing::Unread
    } else if partial {
        RepoListing::Partial(rows)
    } else {
        RepoListing::Complete(rows)
    };
    let outcome = duplicated_binaries_outcome(own_sources, Some(candidate), &listing);
    Ok(match outcome {
        CheckOutcome::Unknown { reason } if !read_failures.is_empty() => CheckOutcome::Unknown {
            reason: format!("{}; {reason}", read_failures.join("; ")),
        },
        outcome => outcome,
    })
}

/// The worker: one queue entry, one update.
pub struct Worker<'a> {
    pub(crate) gateway: &'a dyn ObsGateway,
    pub(crate) executor: &'a dyn UpdateExecutor,
    /// The OBS home project from config (empty = unset; see
    /// `resolve_branch_project`).
    pub(crate) home_project: String,
    pub(crate) dry_run: &'a DryRun,
    /// The shared stage-timing store, when the caller attached
    /// one with [`Worker::with_metrics`]: spawn/run/collect
    /// timings record into it. `None` keeps the worker
    /// metric-free, so the existing `Worker::new` call sites
    /// don't change.
    pub(crate) metrics: Option<&'a Metrics>,
    /// The daemon spec-cleaner step for the gate's spec legs:
    /// the isolated container step the pipeline wires from the
    /// agent config in production, a clean test double under
    /// test support, an injected runner in forged-claim
    /// probes. Never a worker step or attestation.
    pub(crate) spec_cleaner: &'a dyn SpecCleanerRunner,
    /// The daemon rpmcrab runner for the spec-notices leg:
    /// the pinned system tool in production, a clean test
    /// double under test support, an injected runner in
    /// forged-claim probes. Never the worker's attested step
    /// or its reported counters.
    pub(crate) rpmcrab: &'a dyn RpmcrabRunner,
    /// The operator-configured intentional build cycles the
    /// `build-cycle` gate leg allows to close
    /// (`build_cycle_allowlist:` in config.yaml). Empty by
    /// default: no cycle is pre-approved.
    pub(crate) build_cycle_allowlist: Vec<Vec<String>>,
    /// The config embargo-marked package names
    /// (`leap_cves:` `:embargoed` entries), attached by the
    /// pipeline: the alias hold unions these with held
    /// entries, so a marking holds entry or no entry.
    /// Empty when the caller attached none.
    pub(crate) embargoed_packages: Vec<String>,
    /// The loaded config's watch scope, for the gate's
    /// tracked leg: the daemon re-reads the exclusion at
    /// filing time. `None` until the pipeline attaches it
    /// with [`Worker::with_watch_scope`] — the tracked leg
    /// then reads Unknown, never an unattested Pass.
    pub(crate) watch_scope: Option<crate::config::PreparedWatchScope>,
    /// The daemon-run grader for the adversarial leg: the
    /// separate container the pipeline wires from the agent
    /// config in production, a clean test double under test
    /// support, unavailable otherwise — never the worker's
    /// attested verdict.
    pub(crate) grader: &'a dyn DaemonGrader,
    /// Whether this run may spend the daemon grader: testing
    /// and live collect/dispatch grade; dry-run and drain
    /// (report-only/kill) collect defer grading, so those
    /// modes are unaffected — the held/planned filing carries
    /// the attested claim and live filing refuses it until a
    /// grading collect replaces it.
    pub(crate) grader_enabled: bool,
    /// Daemon grader outcomes this worker produced, drained
    /// by the pipeline/dispatcher into the observer ledger:
    /// the grader container reports no tokens, so a spawned
    /// run meters at the observer's action-unit estimate,
    /// attributed to the package under the grader model, and
    /// a definite pre-launch failure releases it unspent.
    pub(crate) grader_spends: std::cell::RefCell<Vec<GraderSpend>>,
    /// The budget decision for this entry's fresh grader,
    /// taken by the pipeline/dispatcher (which owns the
    /// observer) before the worker runs: a reservation to
    /// commit on spawn and release without one, or a denial
    /// that leaves the leg UNJUDGED without launching the
    /// grader. Cached verdict reuse never consults it, so
    /// reuse stays free even on an exhausted budget.
    pub(crate) grader_budget: std::cell::RefCell<GraderBudget>,
    /// The per-package overrides from config, for the
    /// `source-binaries` gate leg's exact-name allowlist and
    /// the `soname-abi` gate leg's exact-name removal
    /// allowlist. Empty when the caller attached none: every
    /// artifact name / uncovered soname removal then fails
    /// that leg.
    pub(crate) package_overrides: &'a [PackageOverride],
    /// The operator's recorded intentional-downgrade
    /// decisions from config, for the daemon gate's EVR
    /// downgrade leg. Empty authorizes nothing.
    pub(crate) downgrade_overrides: &'a [crate::config::DowngradeOverride],
    /// The URL downloader for the gate source leg's URL
    /// enforce comparison: the system downloader in
    /// production, a no-fetch double under test support, an
    /// injected downloader in probes. `None` leaves a pending
    /// URL download unjudged and the leg Unknown.
    pub(crate) url_downloader: Option<&'a (dyn geectl::local_build::UrlDownloader + Send + Sync)>,
}

/// One daemon grader outcome to settle in the observer
/// ledger: `spawned` commits the estimate (the run started,
/// whatever it later did), not-spawned releases the
/// reservation with no charge.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GraderSpend {
    pub package: String,
    pub model: String,
    /// The observer reservation taken before the fresh
    /// grade, when the caller reserved one.
    pub reservation: Option<u64>,
    pub spawned: bool,
}

/// The per-entry grader budget decision (see the worker
/// field): set by the caller that owns the observer before
/// each collect/dispatch entry, consumed by the first fresh
/// grade, and drained after the entry so an unused
/// reservation (cached reuse, other legs red, deferred,
/// staging failure before the request) releases unspent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GraderBudget {
    /// No observer reservation: the grade proceeds and a
    /// spawned run drains for metering, as before.
    Unchecked,
    /// The estimate is reserved under this observer
    /// reservation id.
    Reserved(u64),
    /// The budget check refused (exhausted, throttled, or
    /// the ledger cannot account the estimate): a fresh
    /// grader must not launch.
    Denied(String),
    /// This entry's reservation was already consumed by a
    /// fresh grade: a second fresh grade in the same entry
    /// has no reservation and must not launch unreserved.
    Spent,
}

impl<'a> Worker<'a> {
    pub fn new(
        gateway: &'a dyn ObsGateway,
        executor: &'a dyn UpdateExecutor,
        home_project: &str,
        dry_run: &'a DryRun,
    ) -> Self {
        Worker {
            gateway,
            executor,
            home_project: home_project.to_string(),
            dry_run,
            metrics: None,
            // Production starts scopeless (tracked Unknown,
            // fail-closed) until the pipeline attaches the
            // loaded config's scope; tests get the
            // empty-config scope, like the clean spec-cleaner
            // double above.
            #[cfg(any(test, feature = "test-support"))]
            watch_scope: Some(crate::test_support::broad_watch_scope()),
            #[cfg(not(any(test, feature = "test-support")))]
            watch_scope: None,
            #[cfg(any(test, feature = "test-support"))]
            spec_cleaner: &crate::test_support::CLEAN_SPEC_CLEANER,
            #[cfg(not(any(test, feature = "test-support")))]
            spec_cleaner: &crate::gates::UNAVAILABLE_SPEC_CLEANER,
            #[cfg(any(test, feature = "test-support"))]
            rpmcrab: &crate::test_support::CLEAN_RPMCRAB,
            #[cfg(not(any(test, feature = "test-support")))]
            rpmcrab: &crate::gates::SYSTEM_RPMCRAB,
            build_cycle_allowlist: Vec::new(),
            embargoed_packages: Vec::new(),
            #[cfg(any(test, feature = "test-support"))]
            grader: &crate::test_support::CLEAN_GRADER,
            #[cfg(not(any(test, feature = "test-support")))]
            grader: &crate::grader::UNAVAILABLE_GRADER,
            grader_enabled: true,
            grader_spends: std::cell::RefCell::new(Vec::new()),
            grader_budget: std::cell::RefCell::new(GraderBudget::Unchecked),
            package_overrides: &[],
            downgrade_overrides: &[],
            #[cfg(any(test, feature = "test-support"))]
            url_downloader: Some(&crate::source_policy::TOO_LARGE_URL_DOWNLOADER),
            #[cfg(not(any(test, feature = "test-support")))]
            url_downloader: Some(&crate::source_policy::SYSTEM_URL_DOWNLOADER),
        }
    }

    /// Attach the daemon grader: a builder, so the existing
    /// `Worker::new` call sites don't change. The pipeline
    /// wires the container grader from the agent config;
    /// forged-claim probes inject unavailable/NO-GO graders.
    pub(crate) fn with_daemon_grader(mut self, grader: &'a dyn DaemonGrader) -> Self {
        self.grader = grader;
        self
    }

    /// Whether this run may spend the daemon grader (see the
    /// field docs): the pipeline disables it for dry-run and
    /// drain collect.
    pub fn with_daemon_grader_enabled(mut self, enabled: bool) -> Self {
        self.grader_enabled = enabled;
        self
    }

    /// Attach the daemon spec-cleaner step: a builder, so the
    /// existing `Worker::new` call sites don't change. The
    /// pipeline wires the container step from the agent
    /// config; forged-claim probes inject a rewriting runner.
    pub fn with_spec_cleaner_runner(mut self, runner: &'a dyn SpecCleanerRunner) -> Self {
        self.spec_cleaner = runner;
        self
    }

    /// Attach the daemon rpmcrab runner: a builder, so the
    /// existing `Worker::new` call sites don't change.
    pub fn with_rpmcrab_runner(mut self, runner: &'a dyn RpmcrabRunner) -> Self {
        self.rpmcrab = runner;
        self
    }

    /// Attach the operator-configured build-cycle allowlist: a
    /// builder, so the existing `Worker::new` call sites don't
    /// change. Production wiring passes the loaded config's
    /// list; a worker without it pre-approves no cycle.
    pub fn with_build_cycle_allowlist(mut self, allowlist: Vec<Vec<String>>) -> Self {
        self.build_cycle_allowlist = allowlist;
        self
    }

    /// Attach the config embargo-marked package names: a
    /// builder, so the existing `Worker::new` call sites
    /// don't change. Without it only held entries key the
    /// alias hold.
    pub fn with_embargoed_packages(mut self, packages: Vec<String>) -> Self {
        self.embargoed_packages = packages;
        self
    }

    /// Every embargoed name standing: config markings plus
    /// held entries. A marking holds entry or no entry.
    pub(crate) fn embargoed_names<'b>(&'b self, queue: &'b Queue) -> Vec<&'b str> {
        let mut names: Vec<&str> = self.embargoed_packages.iter().map(String::as_str).collect();
        names.extend(
            queue
                .entries()
                .iter()
                .filter(|other| other.embargoed)
                .map(|other| other.package.as_str()),
        );
        names
    }

    /// Shared-devel alias hold for one entry whose devel
    /// identity is not yet resolved (the Leap maintenance
    /// path): expand the entry package's devel identity to
    /// every Factory alias and hold on intersection with
    /// the embargoed names. An unreadable identity or
    /// alias mapping fails closed. No marking standing
    /// never holds.
    pub(crate) fn embargo_alias_hold(&self, entry: &QueueEntry, queue: &Queue) -> bool {
        let embargoed = self.embargoed_names(queue);
        if embargoed.is_empty() {
            return false;
        }
        let Ok(gateway) = self.gateway_for(entry) else {
            return true;
        };
        let Ok(Some((devel_project, devel_package))) =
            gateway.devel_project(geectl::obs::FACTORY_PROJECT, &entry.package)
        else {
            return true;
        };
        if embargoed.contains(&devel_package.as_str()) {
            return true;
        }
        match gateway.factory_packages_for_devel(&devel_project, &devel_package) {
            Ok(aliases) => aliases
                .iter()
                .any(|alias| embargoed.contains(&alias.as_str())),
            Err(_) => true,
        }
    }

    /// Attach the operator's recorded intentional-downgrade
    /// decisions: a builder, so the existing `Worker::new`
    /// call sites don't change. Without it no downgrade is
    /// authorized.
    pub fn with_downgrade_overrides(
        mut self,
        overrides: &'a [crate::config::DowngradeOverride],
    ) -> Self {
        self.downgrade_overrides = overrides;
        self
    }

    /// Attach the loaded config's watch scope for the
    /// gate's tracked leg. A builder, so the existing
    /// `Worker::new` call sites don't change; the pipeline
    /// attaches it at every production construction.
    pub fn with_watch_scope(mut self, scope: crate::config::PreparedWatchScope) -> Self {
        self.watch_scope = Some(scope);
        self
    }

    /// Attach the shared stage-timing store: the spawn step in
    /// [`Worker::run`] records into it, and the run timings record
    /// in the collector when the spawn clears (see
    /// `route_collected_outcome`). A builder, so the existing
    /// `Worker::new` call sites don't change.
    pub fn with_metrics(mut self, metrics: &'a Metrics) -> Self {
        self.metrics = Some(metrics);
        self
    }

    /// Attach the config's per-package overrides: the judged
    /// package's `source_binaries_allow:` exact names exempt
    /// those files from the daemon `source-binaries` gate
    /// leg, and its `soname_removal_allow:` exact names
    /// exempt those proven soname removals from the daemon
    /// `soname-abi` gate leg. A builder, so the existing
    /// `Worker::new` call sites don't change; production
    /// sites with config attach it.
    pub fn with_package_overrides(mut self, overrides: &'a [PackageOverride]) -> Self {
        self.package_overrides = overrides;
        self
    }

    /// The shared stage-timing store, for the collector: the run
    /// timings record when the spawn clears, not in
    /// [`Worker::collect`], so the router reads it through the
    /// worker instead of the worker recording on every attempt.
    pub(crate) fn metrics(&self) -> Option<&Metrics> {
        self.metrics
    }

    /// Drain the daemon grader outcomes this worker
    /// produced, for the caller to settle in the observer
    /// ledger.
    pub(crate) fn take_grader_spends(&self) -> Vec<GraderSpend> {
        std::mem::take(&mut *self.grader_spends.borrow_mut())
    }

    /// The model a fresh grader run would spend on, for the
    /// caller's budget reservation: `None` when no grader
    /// can spawn, so nothing reserves.
    pub(crate) fn grader_model(&self) -> Option<&str> {
        self.grader_enabled.then(|| self.grader.model()).flatten()
    }

    /// Set this entry's grader budget decision, taken by
    /// the caller against the observer before the worker
    /// runs (see [`GraderBudget`]).
    pub(crate) fn set_grader_budget(&self, budget: GraderBudget) {
        *self.grader_budget.borrow_mut() = budget;
    }

    /// Drain this entry's unconsumed grader budget decision
    /// after the entry, so the caller releases a reservation
    /// no fresh grade consumed. Resets to `Unchecked` for
    /// the next entry.
    pub(crate) fn take_grader_budget(&self) -> GraderBudget {
        std::mem::replace(
            &mut *self.grader_budget.borrow_mut(),
            GraderBudget::Unchecked,
        )
    }

    /// Stop the worker container for a spawn that never landed:
    /// delegates to the executor, which owns the container seam.
    /// Returns the executor's confirmed-stopped signal (see
    /// `UpdateExecutor::stop_spawn`).
    pub(crate) fn stop_spawn(&self, spawn: &SpawnRecord) -> bool {
        self.executor.stop_spawn(spawn)
    }

    /// The backend a dispatch through this worker may spawn
    /// under (see `UpdateExecutor::spawn_backend`): named
    /// on the dispatch intent before the worker runs.
    pub(crate) fn spawn_backend(&self) -> Option<crate::config::AgentBackend> {
        self.executor.spawn_backend()
    }

    /// Escalate with the handoff record for the step that stopped:
    /// a mechanical unknown for the LLM (kind `Llm`), the reason as
    /// the question. The dispatcher routes the record by kind (the
    /// LLM-side takeover while attempts and allocation allow it, the
    /// human escalation when they do not). `pub(crate)` so the
    /// Muse collect path can escalate a merge-Escalated outcome
    /// with the merge's precise reason.
    pub(crate) fn escalate(
        &self,
        entry: &QueueEntry,
        step: &str,
        reason: String,
        branch_project: Option<&str>,
    ) -> WorkerOutcome {
        WorkerOutcome::Escalated {
            handoff: Some(HandoffRecord::from_entry(
                entry,
                HandoffKind::Llm,
                step,
                Vec::new(),
                &reason,
                "",
                branch_project,
            )),
            reason,
        }
    }

    /// Check the completion's branch project against the plan's:
    /// the one branch-project check the Leap and Factory collect
    /// arms both read. A completion filed from another branch
    /// project than the plan built escalates, with the plan value
    /// as the escalate branch — `None` (no plan branch) reads as
    /// the empty default, like the plans' own `unwrap_or_default`.
    pub(crate) fn check_branch_project(
        &self,
        entry: &QueueEntry,
        completion: &CompletionFile,
        plan_branch_project: Option<&str>,
    ) -> Option<WorkerOutcome> {
        if completion.branch_project != plan_branch_project.unwrap_or_default() {
            return Some(self.escalate(
                entry,
                "collect",
                format!(
                    "completion branch_project {} does not match the plan's {}",
                    completion.branch_project,
                    plan_branch_project.unwrap_or_default()
                ),
                plan_branch_project,
            ));
        }
        None
    }

    /// Judge a claimed NO-GO verdict: record it on the entry
    /// first — a NO-GO resets the graduation streak and clears
    /// a stale approve for the tree — then escalate with the
    /// verdict as the handoff unknown: the `ocr-review` step
    /// with the tree as the question, so the fingerprint is
    /// `ocr-review:<tree>` and the re-spawned agent receives
    /// the verdict as context. The per-fingerprint cap counts
    /// re-spawns on this tree: a NO-GO on a new tree is a new
    /// unknown with a fresh budget. `None` for a GO claim: it
    /// proves nothing and the daemon grader decides the leg.
    /// Shared by collect and both finishes, so a NO-GO blocks
    /// on every path that carries a claimed verdict — before
    /// any daemon grading or gate stamping, never beside a
    /// daemon GO or a deferred GREEN stamp. `step` names the
    /// record-failure escalation for the calling path.
    pub(crate) fn judge_claimed_no_go(
        &self,
        entry: &QueueEntry,
        queue: &mut Queue,
        verdict: &OcrVerdict,
        branch_project: &str,
        step: &str,
    ) -> Option<WorkerOutcome> {
        if verdict.kind() != OcrVerdictKind::NoGo {
            return None;
        }
        if let Err(e) = queue.record_ocr_verdict_target(
            &entry.target,
            &entry.package,
            &entry.instance,
            verdict.clone(),
            verdict.tree(),
            self.dry_run,
        ) {
            return Some(self.escalate(
                entry,
                step,
                format!("cannot record OCR verdict for {}: {e}", entry.package),
                Some(branch_project),
            ));
        }
        Some(WorkerOutcome::Escalated {
            reason: no_go_reason(verdict),
            handoff: Some(ocr_no_go_handoff(entry, verdict, branch_project)),
        })
    }

    pub(crate) fn handover_alias(&self, instance: &str) -> Result<String, GeectlError> {
        self.gateway
            .resolve_instance(instance)
            .map(|resolved| resolved.alias)
    }

    /// Map a geectl failure to the outcome, attaching the handoff
    /// record for the step that failed: a mechanical unknown for the
    /// LLM (kind `Llm`), with the failing read as the evidence
    /// pointer. An auth failure stays run-level (`AuthRejected`,
    /// no record) — the batch stops instead of escalating one
    /// package.
    /// The gateway view for this entry's instance: filings and
    /// reads for the entry go through its own instance's client.
    /// A missing client escalates the entry instead of routing
    /// its work through another instance's credentials.
    #[allow(clippy::result_large_err)]
    pub(crate) fn gateway_for(&self, entry: &QueueEntry) -> Result<&dyn ObsGateway, WorkerOutcome> {
        self.gateway.for_instance(&entry.instance).map_err(|e| {
            self.escalate_failure(
                entry,
                &e,
                &format!("instance client resolution failed for {}", entry.package),
                AuthForge::Obs,
                "instance",
                None,
            )
        })
    }

    pub(crate) fn escalate_failure(
        &self,
        entry: &QueueEntry,
        e: &GeectlError,
        what: &str,
        forge: AuthForge,
        step: &str,
        branch_project: Option<&str>,
    ) -> WorkerOutcome {
        match map_failure_to_outcome(e, what, forge) {
            WorkerOutcome::Escalated { reason, .. } => WorkerOutcome::Escalated {
                handoff: Some(HandoffRecord::from_entry(
                    entry,
                    HandoffKind::Llm,
                    step,
                    Vec::new(),
                    &reason,
                    what,
                    branch_project,
                )),
                reason,
            },
            // Anything else the mapper returns (an auth failure)
            // passes through unchanged: the mapped outcome is
            // computed once, and every arm is reachable.
            other => other,
        }
    }

    /// Drive one queue entry through the pipeline. See the module docs
    /// for the steps and the dry-run / live boundary.
    /// Build the per-step progress reporter for `entry`: the
    /// report is wired to the entry's lock, so a long step keeps
    /// the lock alive and a re-spawned worker re-verifies the refs
    /// instead of redoing them. A failed report fails the execution
    /// (see `UpdateExecutor::execute`); the reporter is dropped
    /// before the outcome is handled, so the queue borrow ends
    /// with the call.
    pub(crate) fn progress_reporter<'b>(
        &'b self,
        entry: &'b QueueEntry,
        queue: &'b mut Queue,
    ) -> impl FnMut(&str, HandoffProgress) -> Result<(), String> + 'b {
        move |step: &str, progress: HandoffProgress| {
            queue
                .heartbeat_entry_for_target(
                    &entry.target,
                    &entry.package,
                    &entry.instance,
                    Some(step.to_string()),
                    progress,
                    now_unix(),
                    self.dry_run,
                )
                .map_err(|e| e.to_string())
        }
    }

    /// Finish one parked live-executor run from its completion
    /// file: the collect step. The
    /// completion is the agent's attestation that step 7
    /// finished; the daemon re-derives the plan and the gate
    /// from the server and files only what it can prove — a
    /// completion the daemon cannot verify escalates the entry
    /// instead of filing on it. The caller validated the
    /// completion's run and package against the spawn record
    /// (`CompletionFile::validate_for`); this method checks the
    /// rest: every step attested, a filing and a verdict
    /// present, the verdict a GO on the completion's tree, the
    /// branch the plan resolves, and the rebuilt filing equal to
    /// the completion's, field for field. A NO-GO verdict
    /// escalates instead of filing, with the verdict as the
    /// handoff unknown (fingerprint `ocr-review:<tree>`).
    pub fn collect(
        &self,
        entry: &QueueEntry,
        queue: &mut Queue,
        completion: &CompletionFile,
    ) -> WorkerOutcome {
        // No stage timings here: the run timings record once, in
        // `route_collected_outcome`, when the spawn clears — a
        // cap-stopped collect re-collects the same run next cycle,
        // and recording on every attempt would count one
        // execution once per capped cycle.
        // Every step attested: a completion that does not attest
        // the whole run is not a finished run.
        if completion.steps != CompletedSteps::all() {
            return self.escalate(
                entry,
                "collect",
                "completion does not attest all five steps".to_string(),
                Some(completion.branch_project.as_str()),
            );
        }
        // The stamp identity the heartbeat reported when the
        // gate stamp was known and the identity the completion
        // carries are the same evidence: a disagreement is
        // contradictory stamp provenance and escalates instead
        // of filing on either telling. An unreported heartbeat
        // identity proves nothing either way — the completion
        // identity is judged against the daemon capture below.
        if let Some(lock) = &entry.lock {
            let reported = &lock.progress.identity.0;
            let carried = &completion.identity.0;
            if !reported.is_empty() && !reported.agrees_with(carried) {
                return self.escalate(
                    entry,
                    "collect",
                    format!(
                        "gate stamp identity reported by heartbeat disagrees with the completion gate stamp identity for {}",
                        entry.package
                    ),
                    Some(completion.branch_project.as_str()),
                );
            }
        }
        // A filing and a verdict are mandatory for the opencode
        // contract: without a filing there is nothing to file,
        // without a verdict nothing graded the tree.
        if completion.pending_filing.is_none() {
            if let Some(verdict) = completion
                .verdict
                .as_ref()
                .filter(|v| v.kind() == OcrVerdictKind::NoGo)
                && let Err(error) = queue.remember_blocked_ocr(
                    entry,
                    verdict,
                    &completion.gate_stamp_tree,
                    self.dry_run,
                )
            {
                eprintln!(
                    "collect: {}: cannot retain blocked OCR summary: {error}",
                    entry.package
                );
            }
            return self.escalate(
                entry,
                "collect",
                "completion carries no pending filing".to_string(),
                Some(completion.branch_project.as_str()),
            );
        }
        let Some(verdict) = &completion.verdict else {
            return self.escalate(
                entry,
                "collect",
                "completion carries no OCR verdict".to_string(),
                Some(completion.branch_project.as_str()),
            );
        };
        // The verdict must grade the completion's own tree: a GO
        // on another tree grades nothing the daemon files.
        if verdict.tree() != completion.gate_stamp_tree {
            return self.escalate(
                entry,
                "collect",
                tree_mismatch_reason(verdict, &completion.gate_stamp_tree),
                Some(completion.branch_project.as_str()),
            );
        }
        // A NO-GO is not a filing: judged here, before either
        // finish grades or stamps anything.
        if let Some(outcome) = self.judge_claimed_no_go(
            entry,
            queue,
            verdict,
            completion.branch_project.as_str(),
            "collect",
        ) {
            return outcome;
        }
        if entry.target.is_leap() {
            if self.embargo_alias_hold(entry, queue) {
                return WorkerOutcome::Skipped {
                    reason: crate::queue::EMBARGO_HOLD_REASON.to_string(),
                };
            }
            let maint = match self.resolve_maintenance_plan(entry) {
                Ok(maint) => maint,
                Err(outcome) => return outcome,
            };
            if let Some(outcome) =
                self.check_branch_project(entry, completion, maint.plan.branch_project.as_deref())
            {
                return outcome;
            }
            let Some(target) = maint.target else {
                return self.escalate(
                    entry,
                    "target",
                    format!("maintenance target not built for {}", entry.package),
                    maint.plan.branch_project.as_deref(),
                );
            };
            return self.finish_maintenance(
                entry,
                queue,
                maint.plan,
                target,
                &completion.steps,
                verdict.clone(),
                &CompletedEvidence {
                    rpmcrab_metrics: completion.rpmcrab_metrics.clone(),
                    rpmcrab_tool: completion.rpmcrab_tool.clone(),
                },
                Some(completion),
            );
        }
        // A batch member collects against the batch's shared
        // branch subproject, resolved once at batch dispatch
        // and stored on the record: re-resolving solo would
        // name a per-submission subproject the member never
        // branched into.
        let batch_drive = entry.batch_id.as_ref().and_then(|batch_id| {
            queue
                .batches()
                .iter()
                .find(|batch| &batch.id == batch_id)
                .and_then(|batch| {
                    batch
                        .branch_project
                        .as_ref()
                        .map(|branch_project| BatchDrive {
                            branch_project: branch_project.clone(),
                            context: crate::batch::BatchPlanContext::from_batch(
                                batch,
                                branch_project,
                                &batch.members,
                            ),
                        })
                })
        });
        if entry.batch_id.is_some() && batch_drive.is_none() {
            return self.escalate(
                entry,
                "collect",
                "batch member collect has no stored batch branch project".to_string(),
                Some(completion.branch_project.as_str()),
            );
        }
        let factory = match self.resolve_factory_plan(entry, queue, batch_drive.as_ref()) {
            Ok(factory) => factory,
            Err(outcome) => return outcome,
        };
        if let Some(outcome) =
            self.check_branch_project(entry, completion, factory.plan.branch_project.as_deref())
        {
            return outcome;
        }
        self.finish_factory(
            entry,
            queue,
            factory.plan,
            factory.devel_project,
            factory.devel_package,
            &completion.steps,
            verdict.clone(),
            &CompletedEvidence {
                rpmcrab_metrics: completion.rpmcrab_metrics.clone(),
                rpmcrab_tool: completion.rpmcrab_tool.clone(),
            },
            Some(completion),
        )
    }

    /// The Factory prologue (steps 1-5 of `run`): resolve the
    /// devel project, re-check both dedups, resolve the branch
    /// project, build the plan. An early return is the outcome
    /// `run` would have returned at that step.
    #[allow(clippy::result_large_err)]
    pub(crate) fn resolve_factory_plan(
        &self,
        entry: &QueueEntry,
        queue: &Queue,
        batch: Option<&BatchDrive>,
    ) -> Result<FactoryPlan, WorkerOutcome> {
        // 1. Resolve the devel project (public API read) against
        // Factory, the target the lookup reads.
        let gateway = self.gateway_for(entry)?;
        let (devel_project, devel_package) =
            match gateway.devel_project(geectl::obs::FACTORY_PROJECT, &entry.package) {
                Ok(Some((project, package))) => (project, package),
                Ok(None) => return Err(WorkerOutcome::NoDevelProject),
                Err(e) => {
                    return Err(self.escalate_failure(
                        entry,
                        &e,
                        &format!("devel project lookup failed for {}", entry.package),
                        AuthForge::Obs,
                        "devel",
                        None,
                    ));
                }
            };
        // Shared-devel alias hold: two Factory aliases of one
        // devel package (`foo` and `foo2` both devel-link to
        // `devel:bar/bar`) share one source tree, so a bump of
        // the unmarked alias carries the embargoed tree to a
        // public surface under the devel name. When any
        // embargo marking stands, expand this entry's devel
        // identity to every Factory alias and hold on
        // intersection; an unreadable alias mapping fails
        // closed. The reason is the redacted hold text.
        let embargoed_names = self.embargoed_names(queue);
        if !embargoed_names.is_empty() {
            let aliases = match gateway.factory_packages_for_devel(&devel_project, &devel_package) {
                Ok(aliases) => aliases,
                Err(_) => {
                    return Err(WorkerOutcome::Skipped {
                        reason: crate::queue::EMBARGO_HOLD_REASON.to_string(),
                    });
                }
            };
            if embargoed_names.contains(&devel_package.as_str())
                || aliases
                    .iter()
                    .any(|alias| embargoed_names.contains(&alias.as_str()))
            {
                return Err(WorkerOutcome::Skipped {
                    reason: crate::queue::EMBARGO_HOLD_REASON.to_string(),
                });
            }
        }
        // 2. Dedup re-check: the devel project may already have the new
        // version (the queue entry may be stale). A failed check
        // escalates (fail-closed): filing on an unchecked dedup would
        // file a duplicate.
        match gateway.devel_version(&entry.package) {
            Ok(Some(current)) => {
                if landed_at_or_past(&current, &entry.upstream_version) {
                    return Err(WorkerOutcome::Skipped {
                        reason: format!("devel already has {current}"),
                    });
                }
            }
            Ok(None) => {}
            Err(e) => {
                return Err(self.escalate_failure(
                    entry,
                    &e,
                    &format!("devel version check failed for {}", entry.package),
                    AuthForge::Obs,
                    "dedup",
                    None,
                ));
            }
        }
        // 3. Dedup re-check: an open SR may already target the package.
        // The check names the devel package: the SR targets the devel
        // project under the devel name, so the Factory name misses an
        // open SR for a renamed target.
        match gateway.has_open_sr(&devel_package) {
            Ok(true) => {
                return Err(WorkerOutcome::Skipped {
                    reason: "open submit request already targets it".to_string(),
                });
            }
            Ok(false) => {}
            Err(e) => {
                return Err(self.escalate_failure(
                    entry,
                    &e,
                    &format!("open-SR check failed for {}", entry.package),
                    AuthForge::Obs,
                    "dedup",
                    None,
                ));
            }
        }
        // A batch member must still resolve to the batch's
        // devel project: a member whose devel moved since
        // grouping no longer belongs to the coordinated
        // release, and driving it would file it into the wrong
        // project under the batch description.
        if let Some(batch) = batch
            && !batch
                .context
                .release_key
                .starts_with(&format!("{devel_project} "))
        {
            return Err(self.escalate(
                entry,
                "devel",
                format!(
                    "batch member {} resolves to devel project {devel_project}, not the batch release {}",
                    entry.package, batch.context.release_key
                ),
                Some(batch.branch_project.as_str()),
            ));
        }
        // 4. Resolve the branch project (may be None; see the field docs).
        // A failed resolution escalates, like a failed devel lookup
        // above: the branch project must be known-good before the
        // plan is built. A batch member branches into the batch's
        // shared subproject, occupancy-resolved once for the
        // whole batch at dispatch.
        let branch_project = match batch {
            Some(batch) => Ok(Some(batch.branch_project.clone())),
            None => self.resolve_branch_project(gateway, entry, &devel_package),
        };
        let branch_project = match branch_project {
            Ok(project) => project,
            Err(e) => {
                return Err(self.escalate_failure(
                    entry,
                    &e,
                    &format!("branch project resolution failed for {}", entry.package),
                    AuthForge::Obs,
                    "branch-project",
                    None,
                ));
            }
        };
        // 5. Build the plan (validates the CVE changelog rule for
        // security entries).
        let mut plan = match self.build_plan(
            entry,
            Some(&devel_project),
            Some(&devel_package),
            branch_project.clone(),
        ) {
            Ok(plan) => plan,
            Err(e) => {
                return Err(self.escalate(entry, "plan", e.0, branch_project.as_deref()));
            }
        };
        if let Some(batch) = batch {
            plan.batch = Some(batch.context.clone());
        }
        Ok(FactoryPlan {
            devel_project,
            devel_package,
            plan,
        })
    }

    /// The maintenance prologue (steps 1-4 of
    /// `run_maintenance`): route the forge by release, build
    /// the plan, build the maintenance target. An early return
    /// is the outcome `run_maintenance` would have returned at
    /// that step.
    #[allow(clippy::result_large_err)]
    pub(crate) fn resolve_maintenance_plan(
        &self,
        entry: &QueueEntry,
    ) -> Result<MaintenancePlan, WorkerOutcome> {
        // 1. Route the forge by release (`Target::maintenance_route`,
        // one helper shared with the executor's branch step, so the
        // two can never route the same release differently). A
        // git-maintained release (16.0/16.1, no `:Update` project)
        // files a Gitea pull request; anything else is not
        // maintained — refuse before any pool read, so an
        // end-of-life or unknown target can never fall through to
        // the Gitea arm. The pool/login reads run in step 4, after
        // the plan is built, and a failure there escalates with
        // the plan discarded.
        let gateway = self.gateway_for(entry)?;
        // A not-maintained release refuses before any read: no
        // membership verdict can give it a maintenance route.
        if matches!(
            entry.target.maintenance_route(),
            MaintenanceRoute::NotMaintained
        ) {
            return Err(WorkerOutcome::NotMaintained {
                reason: format!(
                    "{} is not a maintained Leap release: not git-maintained, so no maintenance update can be filed for it",
                    entry.target
                ),
            });
        }
        // SLE/SLFO membership before the pool or any branch:
        // an SLFO package belongs to a Leap feature request
        // and refuses the community Leap route. An SLE-base
        // package takes the SLE OBS incident arm — SLE 12/15
        // are supported and still use OBS Maintenance
        // workflows, so the arm stands even though no Leap
        // release routes to it. The arm judges its proof
        // chain live (recorded update project, then exactly
        // one maintained instance) and escalates while the
        // maintenance target is unproven; it never falls back
        // to the community route. A membership or proof read
        // that fails escalates fail-closed — unjudgeable is
        // never NotSle and never defaults to community
        // filing.
        let routing = match gateway.sle_membership_kind(&entry.target.obs_project(), &entry.package)
        {
            Ok(kind) => sle_routing(&kind),
            Err(e) => {
                return Err(self.escalate_failure(
                    entry,
                    &e,
                    &format!("SLE/SLFO membership lookup failed for {}", entry.package),
                    AuthForge::Obs,
                    "sle-membership",
                    None,
                ));
            }
        };
        match &routing {
            SleRouting::Community => {}
            SleRouting::SlfoFeatureRequest { .. } => {
                let reason = routing
                    .refusal_reason(&entry.target, &entry.package)
                    .expect("SLFO routing refuses the community route");
                return Err(WorkerOutcome::NotMaintained { reason });
            }
            SleRouting::SleWorkflow { sle_project, .. } => {
                match judge_sle_incident_proofs(gateway, &routing, &entry.target, &entry.package) {
                    Ok((update_project, _instance)) => {
                        return Err(WorkerOutcome::NotMaintained {
                            reason: sle_maintenance_target_unproven(
                                &entry.package,
                                sle_project,
                                &update_project,
                            ),
                        });
                    }
                    Err(SleProofFailure::Refused(reason)) => {
                        return Err(WorkerOutcome::NotMaintained { reason });
                    }
                    Err(SleProofFailure::Read(e)) => {
                        return Err(self.escalate_failure(
                            entry,
                            &e,
                            &format!("SLE incident proof lookup failed for {}", entry.package),
                            AuthForge::Obs,
                            "sle-incident-proof",
                            None,
                        ));
                    }
                }
            }
        }
        // 2. The candidate build project: the per-submission
        // branch subproject the executor lands the scmsync
        // package in, so the filing carries it and the submitter
        // can read the candidate matrix. A failed resolution
        // escalates like the Factory path's.
        let branch_project = match self.resolve_branch_project(gateway, entry, &entry.package) {
            Ok(project) => project,
            Err(e) => {
                return Err(self.escalate_failure(
                    entry,
                    &e,
                    &format!("branch project resolution failed for {}", entry.package),
                    AuthForge::Obs,
                    "branch-project",
                    None,
                ));
            }
        };
        // 3. Build the plan (validates the CVE changelog rule for
        // security entries). A Leap plan has no devel project.
        let plan = match self.build_plan(entry, None, None, branch_project.clone()) {
            Ok(plan) => plan,
            Err(e) => {
                return Err(self.escalate(entry, "plan", e.0, branch_project.as_deref()));
            }
        };
        // 4. Build the maintenance target from the plan. Only the
        // deterministic missing-arm refusal takes the payload path:
        // in dry-run it is a planned outcome with a note, in live
        // mode it escalates (nothing may be filed without a
        // target). Any other target-build failure is a failed read
        // (the Gitea pool/login reads are network reads): it
        // escalates even in dry-run — a failed read must not
        // read as planned, and an
        // auth failure must abort the batch instead of escalating
        // one package.
        let target = match self.maintenance_target(gateway, &plan) {
            Ok(target) => Some(target),
            Err(e) => {
                if is_missing_gitea_arm(&e) {
                    if self.dry_run.live() {
                        return Err(self.escalate(
                            entry,
                            "target",
                            e.to_string(),
                            plan.branch_project.as_deref(),
                        ));
                    }
                    self.dry_run.note(&format!(
                        "maintenance target not built for {}: {e}",
                        entry.package
                    ));
                    None
                } else {
                    // The target build reads the Gitea pool and
                    // login, so its auth failure names Gitea.
                    let forge = AuthForge::Gitea;
                    return Err(self.escalate_failure(
                        entry,
                        &e,
                        "maintenance target build failed",
                        forge,
                        "target",
                        plan.branch_project.as_deref(),
                    ));
                }
            }
        };
        Ok(MaintenancePlan { target, plan })
    }

    /// The Factory finish (the `Completed` tail of `run`):
    /// resolve the changelog target from the server, record the
    /// gate run, rebuild the filing from the plan. `completion`
    /// is `Some` on the collect path, where the recorded tree
    /// must equal the completion's gate stamp and the rebuilt
    /// filing must equal the completion's pending filing;
    /// `None` on the run path, where the executor already
    /// proved the tree.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn finish_factory(
        &self,
        entry: &QueueEntry,
        queue: &mut Queue,
        plan: UpdatePlan,
        devel_project: String,
        devel_package: String,
        steps: &CompletedSteps,
        verdict: OcrVerdict,
        evidence: &CompletedEvidence,
        completion: Option<&CompletionFile>,
    ) -> WorkerOutcome {
        // A claimed NO-GO blocks before any daemon grading or
        // stamping (collect judged its own already; the live
        // Completed path reaches here unjudged).
        if let Some(outcome) = self.judge_claimed_no_go(
            entry,
            queue,
            &verdict,
            plan.branch_project.as_deref().unwrap_or_default(),
            "gate",
        ) {
            return outcome;
        }
        let Some(branch_project) = plan.branch_project.clone() else {
            return self.escalate(
                entry,
                "file",
                "cannot file: no branch project resolved".to_string(),
                None,
            );
        };
        let gateway = match self.gateway_for(entry) {
            Ok(gateway) => gateway,
            Err(outcome) => return outcome,
        };
        // The changelog target comes from the server now:
        // geectl's resolve_changelog_target_server resolves the
        // branch package's maintenance link origin, else the devel
        // pair the step-1 lookup already resolved - never re-read,
        // never the plan target as `explicit`. A failed read
        // escalates: an unresolvable target is UNKNOWN, never
        // targetless-green.
        let resolved_target = match gateway.resolve_changelog_target_server(
            geectl::obs::FACTORY_PROJECT,
            &entry.package,
            Some((devel_project.as_str(), devel_package.as_str())),
        ) {
            Ok(target) => target,
            Err(e) => {
                return self.escalate_failure(
                    entry,
                    &e,
                    &format!("changelog target resolution failed for {}", plan.package),
                    AuthForge::Obs,
                    "target",
                    plan.branch_project.as_deref(),
                );
            }
        };
        let (tree, pin, daemon_verdict) = match self.record_gate_for_completed(
            queue,
            &plan,
            steps,
            evidence,
            &verdict,
            resolved_target
                .as_ref()
                .map(|(project, package)| (project.as_str(), package.as_str())),
            None,
            completion.map(|c| c.identity.0.clone()),
        ) {
            Ok(recorded) => recorded,
            Err(GateRecordFailure::DaemonNoGo(verdict)) => {
                return WorkerOutcome::Escalated {
                    reason: no_go_reason(&verdict),
                    handoff: Some(ocr_no_go_handoff(entry, &verdict, &branch_project)),
                };
            }
            Err(GateRecordFailure::Error(e)) => {
                return self.escalate_failure(
                    entry,
                    &e,
                    &format!("gate run failed for {}", plan.package),
                    AuthForge::Obs,
                    "gate",
                    plan.branch_project.as_deref(),
                );
            }
        };
        // Collect only: the recorded tree is the branch's real
        // current tree — the completion's gate stamp must name
        // exactly it, or something changed the branch after the
        // agent finished and the filing would file the wrong tree.
        if let Some(completion) = completion
            && tree != completion.gate_stamp_tree
        {
            return self.escalate(
                entry,
                "gate",
                format!(
                    "gate tree {tree} does not match the completion's gate_stamp_tree {}",
                    completion.gate_stamp_tree
                ),
                plan.branch_project.as_deref(),
            );
        }
        // Live: the payload build above validated the SR (step 6
        // escalates in live mode when the branch project is
        // unresolved, so a missing payload here is unreachable);
        // the filing carries the same parts and the submitter
        // rebuilds the payload from them.
        let Some(pin) = pin.obs() else {
            return self.escalate(
                entry,
                "gate",
                format!(
                    "gate stamped a Gitea head pin for the OBS submit filing of {}",
                    plan.package
                ),
                plan.branch_project.as_deref(),
            );
        };
        let filing = filing_for_submit(&plan, &branch_project, &devel_project, tree, pin);
        // Collect only: the completion's pending filing must be
        // exactly the filing the daemon rebuilds from the plan —
        // the agent files what the daemon would file, field for
        // field, or the run escalates instead of filing a filing
        // nobody verified.
        if let Some(completion) = completion
            && let Some(pending) = &completion.pending_filing
            && let Some(field) = pending_filing_mismatch(&filing, pending)
        {
            return self.escalate(
                entry,
                "file",
                format!("completion pending_filing disagrees with the rebuilt filing on {field}"),
                plan.branch_project.as_deref(),
            );
        }
        // The filing carries the daemon grader's verdict, not
        // the worker's claim: a claimed NO-GO was judged at
        // the finish entry and never reaches here, and only
        // the daemon-run verdict proves the adversarial leg.
        WorkerOutcome::ReadyToFile {
            plan,
            filing: Box::new(filing),
            ocr_verdict: Box::new(daemon_verdict),
        }
    }

    pub(crate) fn fresh_pool_entry(queue: &Queue, entry: &QueueEntry) -> Option<QueueEntry> {
        queue
            .find_for_target(&entry.target, &entry.package, &entry.instance)
            .cloned()
    }

    /// The maintenance finish (the `Completed` tail of
    /// `run_maintenance`): resolve the changelog target, record
    /// the gate run, pass the exact-tree pool gate on the Gitea
    /// arm, rebuild the filing from the plan. `completion` is
    /// `Some` on the collect path, with the same tree and
    /// filing checks as `finish_factory`.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn finish_maintenance(
        &self,
        entry: &QueueEntry,
        queue: &mut Queue,
        plan: UpdatePlan,
        target: MaintenanceTarget,
        steps: &CompletedSteps,
        verdict: OcrVerdict,
        evidence: &CompletedEvidence,
        completion: Option<&CompletionFile>,
    ) -> WorkerOutcome {
        // A claimed NO-GO blocks before any daemon grading or
        // stamping (collect judged its own already; the live
        // Completed path reaches here unjudged).
        if let Some(outcome) = self.judge_claimed_no_go(
            entry,
            queue,
            &verdict,
            plan.branch_project.as_deref().unwrap_or_default(),
            "gate",
        ) {
            return outcome;
        }
        // A Gitea filing without a candidate build project can
        // never acquire candidate build evidence: escalate
        // instead of handing the submitter a filing it defers
        // on every retry.
        if matches!(target, MaintenanceTarget::Gitea { .. }) && plan.branch_project.is_none() {
            return self.escalate(
                entry,
                "branch-project",
                format!(
                    "no candidate build project resolved for {} on {}: no home project or acting login names one",
                    entry.package, entry.target
                ),
                None,
            );
        }
        // The candidate project must carry the specified
        // repository for the release with the exact definition:
        // the submitter judges its cells 1:1 against the
        // release project's `standard`, and a candidate with
        // no such repository (the Gitea branch copies none) or
        // only a `standard` repository defers undetermined on
        // every retry. Verify before recording the gate, so a
        // completion that skipped the repository step
        // escalates naming the gap instead of handing the
        // submitter a filing it can never judge.
        {
            let candidate_project = plan.branch_project.clone();
            let release_project = maintenance_release_project(&plan);
            match (candidate_project, release_project) {
                (Some(candidate_project), Some(release_project)) => {
                    let gateway = match self.gateway_for(entry) {
                        Ok(gateway) => gateway,
                        Err(outcome) => return outcome,
                    };
                    if let Err(e) =
                        verify_specified_repository(gateway, &candidate_project, &release_project)
                    {
                        return self.escalate_failure(
                            entry,
                            &e,
                            &format!(
                                "specified-repository verification failed for {}",
                                plan.package
                            ),
                            AuthForge::Obs,
                            "branch-repository",
                            plan.branch_project.as_deref(),
                        );
                    }
                }
                _ => {
                    return self.escalate(
                        entry,
                        "branch-repository",
                        format!(
                            "no candidate or release project names the specified repository for {} on {}",
                            entry.package, entry.target
                        ),
                        plan.branch_project.as_deref(),
                    );
                }
            }
        }
        // Record the gate run for the completed plan first: the
        // pool gate below reads the stamp, and the filing carries
        // its tree. The changelog target comes from the server
        // for the SLE OBS arm: the branch package's link origin
        // (the maintained source) via geectl's
        // resolve_changelog_target_server, never the plan's
        // instance pair; the Gitea arm has no OBS target
        // snapshot. A missing branch project reads as no target
        // — UNKNOWN, never targetless-green.
        let gateway = match self.gateway_for(entry) {
            Ok(gateway) => gateway,
            Err(outcome) => return outcome,
        };
        let resolved_target: Option<(String, String)> = match &target {
            MaintenanceTarget::Obs(payload) => {
                let branch_package = match payload.source_packages().first() {
                    Some(package) => package.as_str(),
                    None => {
                        return self.escalate(
                            entry,
                            "target",
                            format!(
                                "cannot record the gate run for {}: maintenance payload names no source package",
                                plan.package
                            ),
                            plan.branch_project.as_deref(),
                        );
                    }
                };
                match plan.branch_project.as_deref() {
                    Some(branch_project) => {
                        match gateway.resolve_changelog_target_server(
                            branch_project,
                            branch_package,
                            None,
                        ) {
                            Ok(target) => target,
                            Err(e) => {
                                return self.escalate_failure(
                                    entry,
                                    &e,
                                    &format!(
                                        "changelog target resolution failed for {}",
                                        plan.package
                                    ),
                                    AuthForge::Obs,
                                    "target",
                                    plan.branch_project.as_deref(),
                                );
                            }
                        }
                    }
                    None => None,
                }
            }
            MaintenanceTarget::Gitea { .. } => None,
        };
        let changelog_target = resolved_target
            .as_ref()
            .map(|(project, package)| (project.as_str(), package.as_str()));
        let (tree, pin, daemon_verdict) = match self.record_gate_for_completed(
            queue,
            &plan,
            steps,
            evidence,
            &verdict,
            changelog_target,
            Some(&target),
            completion.map(|c| c.identity.0.clone()),
        ) {
            Ok(recorded) => recorded,
            Err(GateRecordFailure::DaemonNoGo(verdict)) => {
                return WorkerOutcome::Escalated {
                    reason: no_go_reason(&verdict),
                    handoff: Some(ocr_no_go_handoff(
                        entry,
                        &verdict,
                        plan.branch_project.as_deref().unwrap_or_default(),
                    )),
                };
            }
            Err(GateRecordFailure::Error(e)) => {
                // The forge follows the arm: the Gitea arm reads
                // ran against Gitea, the SLE OBS arm reads
                // against OBS, so the auth outcome names the
                // right token to refresh.
                let forge = match &target {
                    MaintenanceTarget::Gitea { .. } => AuthForge::Gitea,
                    _ => AuthForge::Obs,
                };
                return self.escalate_failure(
                    entry,
                    &e,
                    &format!("gate run failed for {}", plan.package),
                    forge,
                    "gate",
                    plan.branch_project.as_deref(),
                );
            }
        };
        // Collect only: the recorded tree is the branch's real
        // current tree — the completion's gate stamp must name
        // exactly it.
        if let Some(completion) = completion
            && tree != completion.gate_stamp_tree
        {
            return self.escalate(
                entry,
                "gate",
                format!(
                    "gate tree {tree} does not match the completion's gate_stamp_tree {}",
                    completion.gate_stamp_tree
                ),
                plan.branch_project.as_deref(),
            );
        }
        // Deferred grading holds the Gitea completion like the
        // other arms: the stamp carries no adversarial digest,
        // so there is no judged evidence to bind or route on —
        // binding it would replace a graded pool stamp for the
        // same tree and base with unknown provenance, and
        // routing on it would escalate a completion that is
        // only waiting for a grading collect. The held filing
        // records through the collect/dispatch router and live
        // filing refuses the inconsistent stamp until a graded
        // run replaces it.
        // Exact-tree pool gate: a Leap pool PR opens only
        // with a GREEN build + PASS review for HEAD's exact tree
        // and base. The gate binds to the filed PR base: the pool
        // branch the target resolves (slfo-1.2 for a leap-16.0
        // entry), not the entry's target (leap-16.0), which names
        // the release, not the branch the PR lands on. The gate
        // stamp's verdicts are bound to that base in the
        // pool-stamp store and the route reads the store record —
        // the gate stamp alone never authorizes a filing. No stamp,
        // or a stamp without the build or the review, escalates
        // instead of filing. The own-open-PR flag is false — no
        // own PR known open — because the gateway exposes no
        // pull-request search to ask; a route that opens when
        // one is already open
        // fails at the create, and the submitter backs off on the
        // duplicate refusal instead of filing twice (see
        // `crate::submitter`).
        if self.grader_enabled
            && let MaintenanceTarget::Gitea { options, .. } = &target
        {
            let base = options.base.clone();
            // The stamp was just recorded on the queue's entry, not
            // on the passed batch clone: read it fresh, or the bind
            // below reads no stamp.
            let Some(fresh) = Self::fresh_pool_entry(queue, entry) else {
                return self.escalate(
                    entry,
                    "pool-gate",
                    format!(
                        "no queue entry for {}: cannot bind the pool stamp",
                        entry.package
                    ),
                    plan.branch_project.as_deref(),
                );
            };
            if !crate::gates::record_pool_stamp_from_gate(queue, &fresh, &base, self.dry_run) {
                return self.escalate(
                    entry,
                    "pool-gate",
                    format!(
                        "no consistent gate stamp for {}: a pool PR opens only with a GREEN build + PASS review for HEAD's exact tree and base",
                        entry.package
                    ),
                    plan.branch_project.as_deref(),
                );
            }
            let Some(input) = crate::gates::pool_gate_input(queue, &fresh, &base, false) else {
                return self.escalate(
                    entry,
                    "pool-gate",
                    format!(
                        "no pool stamp for {} on {base}: a pool PR opens only with a GREEN build + PASS review for HEAD's exact tree and base",
                        entry.package
                    ),
                    plan.branch_project.as_deref(),
                );
            };
            match crate::gates::pool_route(&input) {
                // Update falls through to create: updating the
                // already-open own PR is unsupported until the
                // gateway exposes a pull-request search/update API.
                // Unreachable today — the worker passes false for
                // own_open_pr_on_base — and a route that opens when
                // one is already open fails at the create with
                // AlreadyExists, escalated as a duplicate for human
                // triage.
                crate::gates::PoolRoute::Open | crate::gates::PoolRoute::Update => {}
                crate::gates::PoolRoute::NotReady {
                    build_green,
                    review_pass,
                } => {
                    return self.escalate(
                        entry,
                        "pool-gate",
                        format!(
                            "pool gate not met for {} on {base}: build_green={build_green}, review_pass={review_pass}, provenance={}",
                            entry.package,
                            input.provenance.label()
                        ),
                        plan.branch_project.as_deref(),
                    );
                }
                crate::gates::PoolRoute::Refused { reasons } => {
                    return self.escalate(
                        entry,
                        "pool-gate",
                        format!(
                            "pool gate refused for {} on {base}: {}",
                            entry.package,
                            reasons
                                .iter()
                                .map(crate::gates::PoolRefusal::as_str)
                                .collect::<Vec<_>>()
                                .join(", ")
                        ),
                        plan.branch_project.as_deref(),
                    );
                }
            }
        }
        // Hand the filing to the submitter queue: the submitter
        // rebuilds the target from the filing's plain parts and
        // files it after re-checking the gate stamp for the exact
        // tree. The duplicate handling that lived here (an open
        // incident or PR may be another maintainer's, or the
        // crash-recovery case) moves to the submitter: it checks
        // for an open submission before filing and backs off on a
        // failed filing instead of filing twice.
        if let Err(reason) = judged_sle_incident(&plan) {
            return self.escalate(entry, "file", reason, plan.branch_project.as_deref());
        }
        let filing = match (&target, &plan.sle_incident) {
            (MaintenanceTarget::Obs(_), Some(sle)) => match pin.obs() {
                Some(pin) => filing_for_maintenance_obs(&plan, sle, tree, pin),
                None => {
                    return self.escalate(
                        entry,
                        "gate",
                        format!(
                            "gate stamped a Gitea head pin for the OBS maintenance filing of {}",
                            plan.package
                        ),
                        plan.branch_project.as_deref(),
                    );
                }
            },
            (
                MaintenanceTarget::Gitea {
                    owner,
                    repo,
                    options,
                },
                None,
            ) => match pin.gitea() {
                Some(pin) => filing_for_maintenance_gitea(&plan, owner, repo, options, tree, pin),
                None => {
                    return self.escalate(
                        entry,
                        "gate",
                        format!(
                            "gate stamped an OBS revision pin for the Gitea maintenance filing of {}",
                            plan.package
                        ),
                        plan.branch_project.as_deref(),
                    );
                }
            },
            _ => {
                return self.escalate(
                    entry,
                    "file",
                    format!(
                        "maintenance target without its SLE incident plan for {}",
                        entry.package
                    ),
                    plan.branch_project.as_deref(),
                );
            }
        };
        // Collect only: the completion's pending filing must be
        // exactly the filing the daemon rebuilds from the plan.
        if let Some(completion) = completion
            && let Some(pending) = &completion.pending_filing
            && let Some(field) = pending_filing_mismatch(&filing, pending)
        {
            return self.escalate(
                entry,
                "file",
                format!("completion pending_filing disagrees with the rebuilt filing on {field}"),
                plan.branch_project.as_deref(),
            );
        }
        // The filing carries the daemon grader's verdict, not
        // the worker's claim: a claimed NO-GO was judged at
        // the finish entry and never reaches here, and only
        // the daemon-run verdict proves the adversarial leg.
        WorkerOutcome::ReadyToFile {
            plan,
            filing: Box::new(filing),
            ocr_verdict: Box::new(daemon_verdict),
        }
    }

    pub fn run(&self, entry: &QueueEntry, queue: &mut Queue) -> WorkerOutcome {
        // A batch member never runs solo: the batch dispatches
        // as one unit through `run_batch_member`.
        if let Some(batch_id) = &entry.batch_id {
            return self.escalate(
                entry,
                "dispatch",
                format!(
                    "entry is held in batch {batch_id}; it dispatches with its batch, not solo"
                ),
                None,
            );
        }
        self.run_inner(entry, queue, None)
    }

    /// Drive one member of a batched coordinated release: the
    /// solo Factory route with the batch's shared branch
    /// subproject and batch context stamped on the plan. The
    /// member's own build verdict, validator pass and gate
    /// stamp are produced exactly as solo; only the branch
    /// project and the filing handoff differ (the dispatcher
    /// accumulates the member filing on the batch).
    pub fn run_batch_member(
        &self,
        entry: &QueueEntry,
        queue: &mut Queue,
        batch: &BatchDrive,
    ) -> WorkerOutcome {
        if entry.target.is_leap() || entry.kind != UpdateKind::Routine {
            return self.escalate(
                entry,
                "dispatch",
                "only routine Factory entries batch".to_string(),
                Some(batch.branch_project.as_str()),
            );
        }
        self.run_inner(entry, queue, Some(batch))
    }

    pub(crate) fn run_inner(
        &self,
        entry: &QueueEntry,
        queue: &mut Queue,
        batch: Option<&BatchDrive>,
    ) -> WorkerOutcome {
        // An embargoed entry never runs: every branch, brief,
        // and filing surface here is public, and no private
        // surface is proven. The dispatcher excludes it from
        // dispatch; this guard covers an entry marked embargoed
        // while in progress and any direct call. The reason is
        // the redacted hold text, naming no embargoed detail.
        if entry.embargoed {
            return self.escalate(
                entry,
                "embargo",
                crate::queue::EMBARGO_HOLD_REASON.to_string(),
                None,
            );
        }
        // A sibling entry for a package with an embargoed entry
        // holds too: a Factory bump could carry the embargoed
        // fix to a public surface.
        if queue
            .entries()
            .iter()
            .any(|other| other.embargoed && other.package == entry.package)
        {
            return WorkerOutcome::Skipped {
                reason: crate::queue::EMBARGO_HOLD_REASON.to_string(),
            };
        }
        // Leap entries file maintenance updates, not submit
        // requests: a different lookup, payload, and filing path.
        // The queue is the single store the maintenance arm reads
        // its pool-stamp proof from (and binds it into); the
        // Factory path never touches it.
        if entry.target.is_leap() {
            // Shared-devel alias hold: a Leap entry under the
            // unmarked alias branches and files the embargoed
            // tree publicly.
            if self.embargo_alias_hold(entry, queue) {
                return WorkerOutcome::Skipped {
                    reason: crate::queue::EMBARGO_HOLD_REASON.to_string(),
                };
            }
            return self.run_maintenance(entry, queue);
        }
        let FactoryPlan {
            devel_project,
            devel_package,
            plan,
        } = match self.resolve_factory_plan(entry, queue, batch) {
            Ok(factory) => factory,
            Err(outcome) => return outcome,
        };
        // 6. Build the SR payload, judged against the acting
        // home proven from this entry's gateway view. When the
        // branch project is unresolved, the payload stays
        // unbuilt: in dry-run that is a planned outcome with a
        // clear note (the plan is still logged); in live mode
        // it is an escalation (filing needs a source project).
        let gateway = match self.gateway_for(entry) {
            Ok(gateway) => gateway,
            Err(outcome) => return outcome,
        };
        let own_home = match own_home_project(&self.home_project, gateway.acting_login().as_deref())
        {
            Ok(own_home) => own_home,
            Err(reason) => {
                return self.escalate(entry, "payload", reason, plan.branch_project.as_deref());
            }
        };
        let payload = match payload_from_plan(&plan, own_home.as_deref()) {
            Ok(payload) => Some(payload),
            Err(e) => {
                if self.dry_run.live() {
                    return self.escalate(
                        entry,
                        "payload",
                        e.to_string(),
                        plan.branch_project.as_deref(),
                    );
                }
                self.dry_run
                    .note(&format!("SR payload not built for {}: {e}", entry.package));
                None
            }
        };
        // 7. Execute the update steps.
        let mut report = self.progress_reporter(entry, queue);
        // The spawn step: container spawn for the opencode
        // backend, handover-file write for the Muse backend —
        // the "spinning machines" step. Timed per entry, quiet:
        // one log line per spawn would flood the log, and the
        // aggregates carry the signal.
        let mut spawn_timer = self
            .metrics
            .as_ref()
            .map(|metrics| metrics.timer_quiet(STAGE_SPAWN));
        // The batch handoff reaches the member run on retry:
        // the member entry carries no handoff while batched,
        // so without this the re-drive brief never sees why
        // the batch stopped.
        let batch_handoff = batch.and_then(|b| b.context.handoff.as_ref());
        let execution = self.executor.execute(
            &plan,
            gateway,
            self.dry_run,
            &mut report,
            entry.handoff.as_ref().or(batch_handoff),
            entry.handoff_decision.as_ref(),
        );
        drop(report);
        let execution = match execution {
            Ok(execution) => execution,
            Err(reason) => {
                // The spawn was attempted and failed: the
                // attempt is timed.
                drop(spawn_timer);
                return self.escalate(entry, "execute", reason, plan.branch_project.as_deref());
            }
        };
        // No spawn happened here, so no spawn is timed: a Planned
        // execution never spawns, and a Completed execution in
        // dry-run is downgraded to Planned below without a spawn
        // either — only a live Completed run spins a machine.
        if (matches!(execution, Execution::Planned) || !self.dry_run.live())
            && let Some(timer) = spawn_timer.as_mut()
        {
            timer.cancel();
        }
        drop(spawn_timer);
        match execution {
            Execution::Planned => WorkerOutcome::Planned {
                plan,
                payload: payload.map(FilingPayload::Submit),
            },
            Execution::Completed(steps, verdict, evidence) => {
                // Dry-run never records a gate run or hands a filing
                // to the submitter: a completed executor in dry-run
                // stays Planned, like the executor's own Planned.
                if !self.dry_run.live() {
                    return WorkerOutcome::Planned {
                        plan,
                        payload: payload.map(FilingPayload::Submit),
                    };
                }
                // Live: record the gate run for the completed plan,
                // then hand the filing to the submitter queue. The
                // payload build above validated the SR (step 6
                // escalates in live mode when the branch project is
                // unresolved, so a missing payload here is
                // unreachable); the filing carries the same parts
                // and the submitter rebuilds the payload from them.
                let Some(_payload) = payload else {
                    return self.escalate(
                        entry,
                        "file",
                        "cannot file: no SR payload was built".to_string(),
                        plan.branch_project.as_deref(),
                    );
                };
                self.finish_factory(
                    entry,
                    queue,
                    plan,
                    devel_project,
                    devel_package,
                    &steps,
                    verdict,
                    &evidence,
                    None,
                )
            }
            Execution::Started { spawn } => WorkerOutcome::Started { spawn },
        }
    }

    /// Drive one Leap queue entry through the maintenance pipeline:
    /// route the forge by release, build the plan and the maintenance
    /// target, execute the update steps, record the gate run, and
    /// hand the filing to the submitter queue. The worker never
    /// files inline.
    ///
    /// Routing: a git-maintained release (16.0/16.1) files a
    /// Gitea pull request against the pool repo's codestream
    /// branch, from a fix branch in the token owner's fork (see
    /// `gitea_fix_branch_name`). Anything else is not maintained
    /// and is refused before any forge read
    /// (`Target::maintenance_route`); no Leap release routes to
    /// an OBS incident. An SLE-base package instead takes the
    /// SLE OBS incident arm in the prologue: SLE 12/15 are
    /// supported and still use OBS Maintenance workflows, so
    /// the arm stands with its proof chain judged live and
    /// filing escalated while the maintenance target is
    /// unproven. The caller names the forge explicitly in the
    /// target; there is no silent fallback between forges.
    ///
    /// The devel-project lookup, devel-version check, and open-SR
    /// check of the Factory path do not apply: a Leap update has
    /// no devel project, and an open maintenance pull request or
    /// incident is refused by geectl's filing-time dedup (the
    /// gateway's `file_maintenance_update` in live mode), so
    /// there is no worker-side open-submission check. A
    /// duplicate found that way escalates with the blocking
    /// reference for human triage, not `Skipped`: the dedup
    /// identity carries no fix/CVE identity, so the open
    /// submission may be another maintainer's or for a different
    /// CVE (see the submitter's duplicate handling). The branch
    /// itself is an executor step, as on the Factory path: for
    /// the SLE arm the executor creates the maintenance branch
    /// with the gateway's `maintenance_branch` into the
    /// instance target project; for the Gitea arm it forks the
    /// pool repo with the gateway's `maintenance_branch_gitea`
    /// into the plan's branch project — the candidate build
    /// project the filing carries — and the fix branch is
    /// created by the live executor's apply step under the
    /// conventional name before filing.
    pub(crate) fn run_maintenance(&self, entry: &QueueEntry, queue: &mut Queue) -> WorkerOutcome {
        let MaintenancePlan { target, plan } = match self.resolve_maintenance_plan(entry) {
            Ok(maint) => maint,
            Err(outcome) => return outcome,
        };
        // 5. Execute the update steps, through the entry's
        // resolved gateway view — never the root gateway, so a
        // tagged maintenance entry executes against its own
        // instance's client like the Factory path does.
        let gateway = match self.gateway_for(entry) {
            Ok(gateway) => gateway,
            Err(outcome) => return outcome,
        };
        let mut report = self.progress_reporter(entry, queue);
        // The spawn step: container spawn for the opencode
        // backend, handover-file write for the Muse backend —
        // the "spinning machines" step. Timed per entry, quiet:
        // one log line per spawn would flood the log, and the
        // aggregates carry the signal.
        let mut spawn_timer = self
            .metrics
            .as_ref()
            .map(|metrics| metrics.timer_quiet(STAGE_SPAWN));
        let execution = self.executor.execute(
            &plan,
            gateway,
            self.dry_run,
            &mut report,
            entry.handoff.as_ref(),
            entry.handoff_decision.as_ref(),
        );
        drop(report);
        let execution = match execution {
            Ok(execution) => execution,
            Err(reason) => {
                // The spawn was attempted and failed: the
                // attempt is timed.
                drop(spawn_timer);
                return self.escalate(entry, "execute", reason, plan.branch_project.as_deref());
            }
        };
        // No spawn happened here, so no spawn is timed: a Planned
        // execution never spawns, and a Completed execution in
        // dry-run is downgraded to Planned below without a spawn
        // either — only a live Completed run spins a machine.
        if (matches!(execution, Execution::Planned) || !self.dry_run.live())
            && let Some(timer) = spawn_timer.as_mut()
        {
            timer.cancel();
        }
        drop(spawn_timer);
        match execution {
            Execution::Planned => WorkerOutcome::Planned {
                plan,
                payload: target.map(FilingPayload::Maintenance),
            },
            Execution::Completed(steps, verdict, evidence) => {
                // Dry-run never records a gate run or hands a filing
                // to the submitter: a completed executor in dry-run
                // stays Planned, like the executor's own Planned.
                if !self.dry_run.live() {
                    return WorkerOutcome::Planned {
                        plan,
                        payload: target.map(FilingPayload::Maintenance),
                    };
                }
                // A target failure escalates before execution in
                // live mode (see step 4), so this is unreachable
                // there; fail closed rather than filing nothing.
                let Some(target) = target else {
                    return self.escalate(
                        entry,
                        "target",
                        format!("maintenance target not built for {}", entry.package),
                        plan.branch_project.as_deref(),
                    );
                };
                self.finish_maintenance(
                    entry, queue, plan, target, &steps, verdict, &evidence, None,
                )
            }
            Execution::Started { spawn } => WorkerOutcome::Started { spawn },
        }
    }

    /// The spec version the plan says the branch tree carries: the
    /// upstream version for a Factory bump, the shipped version for
    /// a Leap backport (a Release bump, no version change). The
    /// upstream-releases whitelist (see
    /// [`validate_changelog_snapshots`]) holds only for a tree at
    /// this version.
    pub(crate) fn planned_spec_version(plan: &UpdatePlan) -> &str {
        if plan.target.is_leap() {
            &plan.factory_version
        } else {
            &plan.upstream_version
        }
    }

    /// The duplicated-binaries leg's target project and
    /// judged-cell discipline for one plan: a maintenance
    /// filing judges the Leap release project in its specified
    /// repository, and a Factory submission judges the target
    /// project in the devel subset.
    pub(crate) fn duplicated_binaries_target(
        plan: &UpdatePlan,
        maintenance: bool,
    ) -> (String, ValidationContext, Option<String>) {
        if maintenance {
            let release = maintenance_release_project(plan);
            (
                release.clone().unwrap_or_else(|| plan.target.obs_project()),
                ValidationContext::Maintenance,
                release.map(|release| specified_repository(&release)),
            )
        } else {
            (plan.target.obs_project(), ValidationContext::Devel, None)
        }
    }

    /// The duplicated-binaries outcome for one completed plan:
    /// the candidate binaries the branch build produced, judged
    /// against the published rows for those names in the target
    /// project's `standard` repository. One published-binary
    /// search per distinct candidate name — the whole-repository
    /// file listing carries no source attribution, so the
    /// per-name search is the typed route that names the other
    /// source. A failed search is a partial listing (a
    /// duplicate another name's search proves still fails;
    /// otherwise Unknown): every other name's independent
    /// search still runs, so duplicate detection never
    /// depends on which name sorts first; an auth failure
    /// propagates.
    pub(crate) fn duplicated_binaries_leg(
        gateway: &dyn ObsGateway,
        plan: &UpdatePlan,
        candidate_project: &str,
        build_package: &str,
        maintenance_target: Option<&MaintenanceTarget>,
    ) -> Result<CheckOutcome, GeectlError> {
        let (target_project, context, specified) =
            Worker::duplicated_binaries_target(plan, maintenance_target.is_some());
        let candidate = match gateway.candidate_binaries(
            candidate_project,
            build_package,
            context,
            specified.as_deref(),
        ) {
            Ok(candidate) => candidate,
            Err(e) if e.kind() == ErrorKind::AuthFailed => return Err(e),
            Err(e) => {
                // The failed read is the diagnostic: name the
                // candidate project and build package and keep
                // the error, never a bare unread.
                return Ok(CheckOutcome::Unknown {
                    reason: format!(
                        "candidate binaries for {build_package} in {candidate_project} could not be read ({e}), so the duplicated-binaries comparison did not run"
                    ),
                });
            }
        };
        // Only the target-repository source name is own there:
        // a renamed devel package's name in the target
        // repository is a different source, and treating it as
        // own would mask exactly the duplicate this leg judges.
        let own_sources: Vec<String> = vec![plan.package.clone()];
        duplicated_binaries_search_outcome(&own_sources, &candidate, &target_project, |name| {
            gateway.published_binary_sources(&target_project, "standard", name)
        })
    }

    /// Record the gate run for a completed plan and return the
    /// stamped tree: the pre-submit gates as a verdict over
    /// the evidence the worker has, bound to the branch tree the
    /// executor committed. The tree comes from the branch listing
    /// on OBS — the tree the filing files and the OBS build built.
    /// The run is GREEN only when every red-able check passed; a
    /// RED or unjudged run stamps nothing and the caller
    /// escalates instead of handing over a filing with no proof.
    /// The error keeps the failure kind: a failed read (a 401 on
    /// the changelog snapshots, a failed tree listing) reaches the
    /// caller as the same error, so the caller can tell an auth
    /// failure — a run-level abort — from a failure that
    /// escalates the package.
    ///
    /// The outcomes and their provenance are
    /// [`daemon_gate_outcomes`]: a check reads Pass only on
    /// evidence the daemon computed itself from the exact tree —
    /// the expanded listing view, the hash-verified snapshot of
    /// every spec/changes in it, the daemon spec-cleaner container, the
    /// OBS build-state read. The adversarial leg is the
    /// daemon-run grader's bound verdict over the exact tree
    /// (unavailable reads Unknown, never an attested fallback);
    /// spec-notices is the daemon's own rpmcrab run over the
    /// built RPMs it downloaded, and skill-scripts rests on
    /// the executor's
    /// attested branch+bump steps. A check with no daemon
    /// evidence reads Unknown, never Pass.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn record_gate_for_completed(
        &self,
        queue: &mut Queue,
        plan: &UpdatePlan,
        steps: &CompletedSteps,
        // The executor's reported rpmcrab counters ride the
        // metrics ledger only; the gate judges none of them.
        _evidence: &CompletedEvidence,
        claimed_verdict: &OcrVerdict,
        changelog_target: Option<(&str, &str)>,
        maintenance_target: Option<&MaintenanceTarget>,
        stamp_identity: Option<StampIdentity>,
    ) -> Result<(String, CheckedPin, OcrVerdict), GateRecordFailure> {
        // The gate tree and changelog reads go through the plan's
        // instance client; the Gitea arm reads through the same
        // view and fails closed when it carries no Gitea client.
        let gateway = self.gateway.for_instance(&plan.instance)?;
        // The branch source: an OBS branch project for the
        // Factory and SLE incident arms; the fork's fix branch
        // for the Gitea arm, whose tree lives in the fork (its
        // OBS candidate build project carries build evidence,
        // not the gated tree). The tree listing and the
        // changelog snapshot both address the branch package:
        // for the SLE incident arm that is the payload's dotted
        // source package (`foo.SUSE_SLE-15-SP6_Update`), not
        // the entry package. The files inside keep the base
        // package's names after branching, so the incident
        // arm's changelog read uses the entry package as the
        // file stem; the Factory arm's uses the devel package
        // instead (see below).
        //
        // The branch package and the local file stem: the SLE
        // incident arm branches the dotted source package, but
        // its files keep the base package's names, so the stem
        // stays the entry package there. The Factory arm
        // branches the devel package itself: a renamed devel
        // package's branch carries the devel name, not the
        // Factory name, so addressing it by the entry name
        // 404s the local read into Unknown instead of the real
        // baseline. Both the gate-tree read inside the match
        // and the changelog read after it need the stem, so it
        // is computed here.
        let (branch_package, local_stem): (&str, &str) = match maintenance_target {
            Some(MaintenanceTarget::Obs(payload)) => (
                payload
                    .source_packages()
                    .first()
                    .map(String::as_str)
                    .ok_or_else(|| {
                        GeectlError::new(
                            ErrorKind::InternalError,
                            format!(
                                "cannot record the gate run for {}: maintenance payload names no source package",
                                plan.package
                            ),
                        )
                    })?,
                plan.package.as_str(),
            ),
            _ => {
                let devel = plan
                    .devel_package
                    .as_deref()
                    .unwrap_or(plan.package.as_str());
                (devel, devel)
            }
        };
        queue.staged_comparison = None;
        let mut comparison = None;
        // The changelog gate is `geectl changelog validate` over
        // the branch snapshot (see `changelog_outcome`): the
        // executor generates the real entry from upstream, so no
        // plan-entry match is asked for.
        // The proven expanded listing, OBS arm only: the
        // Gitea tree names every committed file, so it
        // carries none.
        let mut expanded_listing = None;
        let (files, changelog, local_snapshot, target_snapshot, pin, byte_files, target_signing) =
            match maintenance_target {
                Some(MaintenanceTarget::Gitea {
                    owner,
                    repo,
                    options,
                    ..
                }) => {
                    let Some((login, branch)) = options.head.split_once(':') else {
                        return Err(GateRecordFailure::Error(GeectlError::new(
                            ErrorKind::InternalError,
                            format!(
                                "cannot record the gate run for {}: malformed Gitea head {:?}",
                                plan.package, options.head
                            ),
                        )));
                    };
                    let branch_tree =
                        gateway
                            .gitea_branch_tree(login, repo, branch)
                            .map_err(|e| {
                                GeectlError::new(
                                    e.kind(),
                                    format!("gate tree read failed for {}: {e}", plan.package),
                                )
                            })?;
                    if !crate::obs_gateway::is_commit_sha(&branch_tree.head_sha) {
                        return Err(GateRecordFailure::Error(GeectlError::new(
                            ErrorKind::InternalError,
                            format!(
                                "cannot record the gate run for {}: the fork branch head {:?} is not a commit SHA to pin",
                                plan.package, branch_tree.head_sha
                            ),
                        )));
                    }
                    let pin = CheckedPin::Gitea(branch_tree.head_sha.clone());
                    let files = branch_tree.files;
                    let (changelog, local_snapshot, target_snapshot, base_listing) = self
                        .gitea_changelog_outcome(
                            plan,
                            gateway,
                            login,
                            repo,
                            branch,
                            owner,
                            &options.base,
                            &files,
                        )?;
                    let byte_files = read_byte_evidence(
                        gateway,
                        &files,
                        ByteEvidenceArm::Gitea { owner: login, repo },
                    )?;
                    // The pool base's signing state: the previous
                    // side of the signing delta guard, over the
                    // base listing the changelog comparison
                    // already read — one pinned snapshot for
                    // both. Only an early changelog return
                    // (no local snapshot to compare) left the
                    // base unread; then the signing read
                    // fetches it, still one listing total.
                    let target_signing = match base_listing {
                        Some(read) => signing_state_from_target_listing(
                            gateway,
                            SigningArm::Gitea {
                                owner,
                                repo,
                                branch: &options.base,
                            },
                            read,
                        )?,
                        None => read_target_signing_state(
                            gateway,
                            SigningArm::Gitea {
                                owner,
                                repo,
                                branch: &options.base,
                            },
                        )?,
                    };
                    (
                        files,
                        changelog,
                        local_snapshot,
                        target_snapshot,
                        pin,
                        byte_files,
                        target_signing,
                    )
                }
                _ => {
                    let branch_project = plan.branch_project.as_deref().ok_or_else(|| {
                        GeectlError::new(
                            ErrorKind::InternalError,
                            format!(
                                "cannot record the gate run for {}: no branch project resolved",
                                plan.package
                            ),
                        )
                    })?;
                    let source_tree = gateway
                        .source_tree(branch_project, branch_package)
                        .map_err(|e| {
                            GeectlError::new(
                                e.kind(),
                                format!("gate tree read failed for {}: {e}", plan.package),
                            )
                        })?;
                    // The pin comes from the same listing that stamps
                    // the tree: a listing with no expanded srcmd5
                    // cannot name the checked revision, so the gate
                    // cannot stamp a filing that would file unpinned.
                    let pin = CheckedPin::Obs(
                    source_tree
                        .srcmd5
                        .clone()
                        .filter(|srcmd5| crate::obs_gateway::is_srcmd5_digest(srcmd5))
                        .ok_or_else(|| {
                            GeectlError::new(
                                ErrorKind::InternalError,
                                format!(
                                    "cannot record the gate run for {}: the source listing for {branch_project}/{branch_package} carries no expanded srcmd5 to pin the checked tree",
                                    plan.package
                                ),
                            )
                        })?,
                );
                    expanded_listing = source_tree.expanded_files;
                    let files = source_tree.files;
                    let baseline = maintenance_target.is_none().then(|| {
                        crate::filing_diff::pin(gateway, plan, changelog_target, branch_package)
                    });
                    let (changelog, local_snapshot, target_snapshot, target_listing) = self
                        .changelog_outcome(
                            plan,
                            gateway,
                            branch_project,
                            branch_package,
                            local_stem,
                            changelog_target,
                            expanded_listing.as_ref().unwrap_or(&files),
                        )?;
                    comparison = baseline.map(|pin| (pin, target_snapshot.clone()));
                    // Byte evidence over the expanded names
                    // when the expansion is proven: a linked
                    // branch's keyring, signature, and signed
                    // payload stand in the expanded tree, not
                    // the plain listing, and the signing
                    // delta judges their bytes. The plain
                    // listing is the whole tree otherwise.
                    let byte_files = read_byte_evidence(
                        gateway,
                        expanded_listing.as_ref().unwrap_or(&files),
                        ByteEvidenceArm::Obs {
                            project: branch_project,
                            package: branch_package,
                        },
                    )?;
                    // The changelog target's signing state: the
                    // previous side of the signing delta guard,
                    // over the target listing the changelog
                    // comparison already read — one pinned
                    // snapshot for both, missing target
                    // included. Only an early changelog return
                    // left the target unread; then the signing
                    // read fetches it, still one listing
                    // total. No target named is no previous
                    // state read; the source leg reads Unknown
                    // over it, as it does over the missing
                    // base snapshot.
                    let target_signing = match (changelog_target, target_listing) {
                        (Some((project, package)), Some(read)) => {
                            signing_state_from_target_listing(
                                gateway,
                                SigningArm::Obs { project, package },
                                read,
                            )?
                        }
                        (Some((project, package)), None) => read_target_signing_state(
                            gateway,
                            SigningArm::Obs { project, package },
                        )?,
                        (None, _) => None,
                    };
                    (
                        files,
                        changelog,
                        local_snapshot,
                        target_snapshot,
                        pin,
                        byte_files,
                        target_signing,
                    )
                }
            };
        // Bind the captured pin to the gate stamp's identity
        // before stamping: on the collect path the completion
        // carries the identity the gate evidence judged, and
        // the daemon capture must name that same expansion —
        // a retarget between the gate stamp and the freeze is
        // captured by both the agent and the daemon, so
        // freeze/daemon agreement alone would file the moved
        // tree. Missing, malformed, cross-arm, extra-package,
        // or disagreeing stamp identity escalates for a
        // re-check; a legacy completion without identity is
        // unknown provenance and never files on the freeze pin
        // alone. On the run path there is no completion and no
        // separate freeze: the daemon gate judged the evidence
        // at this capture, so the stamp identity is the
        // capture itself and the window is zero by
        // construction.
        let identity = match stamp_identity {
            Some(identity) => {
                let expected = match &pin {
                    CheckedPin::Obs(srcmd5) => StampIdentity::obs(branch_package, srcmd5),
                    CheckedPin::Gitea(head) => StampIdentity::gitea(head),
                };
                if identity.is_empty() {
                    return Err(GateRecordFailure::Error(GeectlError::new(
                        ErrorKind::InternalError,
                        format!(
                            "gate stamp identity missing for {}: the completion carries no gate stamp identity, so the checked expansion is unknown provenance",
                            plan.package
                        ),
                    )));
                }
                if !identity.agrees_with(&expected)
                    || identity
                        .source_revs
                        .values()
                        .any(|pin| !crate::obs_gateway::is_srcmd5_digest(pin))
                    || identity
                        .gitea_head_sha
                        .as_deref()
                        .is_some_and(|head| !crate::obs_gateway::is_commit_sha(head))
                {
                    return Err(GateRecordFailure::Error(GeectlError::new(
                        ErrorKind::InternalError,
                        format!(
                            "gate stamp identity for {} does not match the captured checked identity: the expansion moved between the gate stamp and the freeze",
                            plan.package
                        ),
                    )));
                }
                identity
            }
            None => match &pin {
                CheckedPin::Obs(srcmd5) => StampIdentity::obs(branch_package, srcmd5),
                CheckedPin::Gitea(head) => StampIdentity::gitea(head),
            },
        };
        // Daemon-computed gate: the build leg reads OBS build
        // state through the gateway (candidate project for the
        // Gitea arm, branch project otherwise) and judges it
        // with the shared evidence discipline — the devel
        // subset for a Factory submission, the specified
        // repository only for a maintenance filing — the
        // spec legs run the daemon spec-cleaner container over the
        // verified snapshot, and the typed validators judge
        // the exact listing. The spec-notices leg is the
        // daemon's own rpmcrab run over the built RPMs it
        // downloads (below) and skill-scripts reads the
        // attested branch+bump steps; the adversarial leg is
        // the daemon grader's. An auth failure on the
        // build read propagates: it aborts the run, it does
        // not escalate one package.
        // The package both evidence reads judge, derived
        // once: the build-state read and the soname-abi
        // candidate read target the same package by
        // construction, never by two matches staying in
        // step through a routing change.
        let build_package = match maintenance_target {
            Some(MaintenanceTarget::Gitea { .. }) => plan.package.as_str(),
            _ => branch_package,
        };
        // The judged-cell discipline every candidate read
        // shares — build state, soname-abi, duplicated
        // binaries, and the daemon rpmcrab leg's RPM
        // download — derived once.
        let (validation_context, specified_repo) = match maintenance_target {
            Some(_) => (
                ValidationContext::Maintenance,
                maintenance_release_project(plan).map(|release| specified_repository(&release)),
            ),
            None => (ValidationContext::Devel, None),
        };
        let (build, candidate_matrix) = match plan.branch_project.as_deref() {
            Some(candidate_project) => {
                match gateway.build_results(candidate_project, build_package) {
                    Ok(results) => {
                        // One matrix, judged by reference by
                        // both the build leg here and the
                        // soname-abi leg below: a large
                        // repository matrix is never cloned
                        // per judge.
                        let matrix = BuildMatrix::new(candidate_project, results);
                        let outcome = build_gate_outcome(
                            &matrix,
                            build_package,
                            validation_context,
                            specified_repo.as_deref(),
                        );
                        (outcome, Some(matrix))
                    }
                    Err(e) if e.kind() == ErrorKind::AuthFailed => return Err(e.into()),
                    Err(e) => (
                        CheckOutcome::Unknown {
                            reason: format!(
                                "daemon build-state read failed for {}: {e}",
                                plan.package
                            ),
                        },
                        None,
                    ),
                }
            }
            None => (
                CheckOutcome::Unknown {
                    reason: format!(
                        "no candidate project names build evidence for {}",
                        plan.package
                    ),
                },
                None,
            ),
        };
        // The downgrade rule's target kind: the changelog
        // target's project, or — on the Gitea arm, which has no
        // OBS changelog target — the Leap release project, so
        // the rule judges the branch spec against the pool base
        // snapshot instead of skipping inside a proven leg.
        let gate_target_project = gate_target_project(
            changelog_target.map(|(project, _)| project),
            matches!(maintenance_target, Some(MaintenanceTarget::Gitea { .. })),
            &plan.target,
        );
        // Sibling source packages beyond the branch package:
        // the gate evidence binds one tree, so a payload
        // naming more stays UNJUDGED naming them (the
        // payload builders construct single-package filings;
        // a multi-package payload must not stamp proven over
        // trees the daemon never judged).
        let sibling_packages: Vec<String> = match maintenance_target {
            Some(MaintenanceTarget::Obs(payload)) => {
                payload.source_packages().get(1..).unwrap_or(&[]).to_vec()
            }
            _ => Vec::new(),
        };
        // The stamped plain listing and tree key: the stamp
        // drops `_link`/`_service:*` and records this set;
        // tree_digest recomputes from it alone.
        let stamped_files: BTreeMap<String, String> = files
            .iter()
            .filter(|(name, _)| name.as_str() != "_link" && !name.starts_with("_service:"))
            .map(|(name, hash)| (name.clone(), hash.clone()))
            .collect();
        let tree = QueueEntry::gate_tree_key(&stamped_files);
        // The manifest notice/grader consumers judge: the
        // effective (expanded) tree, so inherited patch and
        // rpmlintrc files are present, never read as deleted
        // or missing. Stamp identity above stays the plain
        // listing's, separate from this manifest.
        let effective_files = effective_manifest(&files, expanded_listing.as_ref());
        // The daemon rpmcrab leg downloads the built RPMs:
        // it runs only when every other non-grader leg passes
        // (below), so a gate that cannot stamp GREEN spends
        // no download. The placeholder entry is replaced by
        // the decided leg, like the grader's.
        let spec_notices = LegEvidence::rpmcrab_unavailable("daemon rpmcrab pending".to_string());
        let spec_cleaner = spec_cleaner_outcome(self.spec_cleaner, local_snapshot.as_ref());
        // The build-cycle and rdeps legs judge one candidate
        // graph evidence read; an unread graph or candidate
        // entry reads Unknown on both, never a pass.
        let (build_cycle, rdeps) =
            match candidate_graph_evidence(gateway, plan, maintenance_target, branch_package)? {
                CandidateGraphEvidenceOutcome::Read(evidence) => (
                    build_cycle_gate_verdict(&evidence, &plan.package, &self.build_cycle_allowlist),
                    rdeps_gate_outcome(gateway, &plan.package, &evidence)?,
                ),
                CandidateGraphEvidenceOutcome::Unknown { outcome, .. } => {
                    (outcome.clone(), outcome)
                }
            };
        let source_binaries_allow: &[String] = self
            .package_overrides
            .iter()
            .find(|entry| entry.package == plan.package)
            .map(|entry| entry.source_binaries_allow.as_slice())
            .unwrap_or(&[]);
        let ownership = ownership_gate_outcome(gateway, plan, maintenance_target.is_some())?;
        // The soname-abi leg: candidate binaries from every
        // credited repository of the branch project (the
        // specified repository for maintenance, every
        // Factory-arm repository in the daemon-read matrix
        // otherwise — a branch project's own `standard`
        // earns no credit), each judged against the shipped
        // previous build (Factory for a devel filing, plus
        // Factory:ARM when the matrix carries a credited
        // settled aarch64 cell, the Leap update and release
        // projects for maintenance, never the devel
        // baseline), with the abi-symbols
        // warning leg riding the same evidence. See
        // `soname_and_symbol_legs` for the evidence
        // discipline; an auth failure propagates like the
        // build read.
        let soname_removal_allow: &[String] = self
            .package_overrides
            .iter()
            .find(|entry| entry.package == plan.package)
            .map(|entry| entry.soname_removal_allow.as_slice())
            .unwrap_or(&[]);
        let (soname_abi, abi_symbols) = {
            let maintenance = maintenance_target.is_some();
            soname_and_symbol_legs(
                gateway,
                candidate_matrix.as_ref(),
                build_package,
                &plan.package,
                maintenance,
                specified_repo.as_deref(),
                &soname_previous_projects(
                    plan,
                    maintenance,
                    candidate_matrix.as_ref(),
                    build_package,
                ),
                soname_removal_allow,
            )?
        };
        // The warning leg's Note is its whole point, and a
        // GREEN run records no per-check detail in the
        // stamp: surface the removal in the daemon log like
        // the filing warnings, or the warning warns nobody.
        // The detail is one bounded line by construction
        // (symbol names carry no control characters).
        if let CheckOutcome::Note { detail } = &abi_symbols {
            eprintln!(
                "gate: {}: abi-symbols: {}",
                plan.package,
                crate::notify::strip_newlines(detail)
            );
        }
        // The duplicated-binaries leg: the candidate's binaries
        // from the branch build judged against the target
        // repository's published listing. An auth failure
        // propagates like the build leg's; any other failed read
        // is Unknown, never Pass.
        let duplicated_binaries = match plan.branch_project.as_deref() {
            Some(candidate_project) => {
                match Worker::duplicated_binaries_leg(
                    gateway,
                    plan,
                    candidate_project,
                    build_package,
                    maintenance_target,
                ) {
                    Ok(outcome) => outcome,
                    Err(e) if e.kind() == ErrorKind::AuthFailed => return Err(e.into()),
                    Err(e) => CheckOutcome::Unknown {
                        reason: format!(
                            "duplicated-binaries read failed for {}: {e}",
                            plan.package
                        ),
                    },
                }
            }
            None => CheckOutcome::Unknown {
                reason: format!(
                    "no candidate project names candidate binaries for {}",
                    plan.package
                ),
            },
        };
        // The merged-repo installcheck leg: the gateway
        // snapshot judged by the typed judge. No judged
        // cell, a failed read, or no candidate project
        // reads Unknown and the run stays UNJUDGED —
        // never a defaulted Pass.
        // An auth failure propagates, like the build read.
        // The landing repositories are derived per cell
        // from the plan target and the daemon-read build
        // matrix under the shared scope
        // (`installcheck_mappings`): branch repository
        // names map to the target project/repository they
        // land in, never the changelog target and never a
        // silent default. A succeeded judged cell with no
        // known landing mapping reads Unknown naming it.
        let installcheck = match plan.branch_project.as_deref() {
            Some(candidate_project) => {
                let release = maintenance_target
                    .is_some()
                    .then(|| maintenance_release_project(plan))
                    .flatten();
                match installcheck_mappings(
                    &plan.target,
                    release.as_deref(),
                    specified_repo.as_deref(),
                    candidate_matrix.as_ref(),
                    build_package,
                ) {
                    Ok(mappings) => installcheck_leg(
                        gateway,
                        candidate_project,
                        build_package,
                        &mappings,
                        &plan.package,
                    )?,
                    Err(reason) => CheckOutcome::Unknown { reason },
                }
            }
            // No candidate project names build evidence:
            // the leg is unjudged.
            None => crate::installcheck::installcheck_outcome(None),
        };
        // The non-grader outcomes, computed exactly once:
        // the source leg's URL validator spends a fresh
        // download budget per computation, so computing them
        // again for the final verdict would repeat the
        // network reads and could change the evidence after
        // the decision to spend on grading. The adversarial
        // entry starts as the pending placeholder the
        // other-legs decision reads past, and the decided
        // grader leg replaces that one entry below
        // ([`daemon_adversarial_outcome`]).
        let mut outcomes = daemon_gate_outcomes(
            DaemonGateEvidence {
                listing: &files,
                expanded_listing: expanded_listing.as_ref(),
                local: local_snapshot.as_ref(),
                target: target_snapshot.as_ref(),
                target_project: gate_target_project.as_deref(),
                package: Some(&plan.package),
                // The filing target package: the devel name on
                // the Factory arm (a renamed devel package
                // files under its own name), the entry name on
                // the maintenance and Gitea arms. The stem
                // computed above is that name on every arm.
                filing_package: Some(local_stem),
                url_downloader: self.url_downloader,
                listing_kind: if matches!(maintenance_target, Some(MaintenanceTarget::Gitea { .. }))
                {
                    crate::source_policy::ListingKind::GitTree
                } else {
                    crate::source_policy::ListingKind::Obs
                },
                changelog: changelog.clone(),
                build: build.clone(),
                spec_cleaner: spec_cleaner.clone(),
                build_cycle: build_cycle.clone(),
                rdeps: rdeps.clone(),
                tracked: self
                    .watch_scope
                    .as_ref()
                    .map(|scope| !scope.excludes_name(&plan.package)),
                // The skill-driven steps: branch and bump ran
                // under the packaging skill. Their attestation
                // is the skill-scripts leg's evidence.
                skill_scripts_attested: steps.branch && steps.bump,
                ownership: ownership.clone(),
                sibling_packages: &sibling_packages,
                source_binaries_allow,
                soname_abi: soname_abi.clone(),
                abi_symbols: abi_symbols.clone(),
                downgrade_overrides: self.downgrade_overrides,
                duplicated_binaries: duplicated_binaries.clone(),
                installcheck: installcheck.clone(),
                byte_files: byte_files.as_ref(),
                target_signing: target_signing.as_ref(),
            },
            &LegEvidence::grader_unavailable("daemon grader pending".to_string()),
            &spec_notices,
        );
        // The daemon rpmcrab leg over the built RPMs: the
        // daemon downloads them from the judged build cells
        // and runs the pinned rpmcrab itself, so the leg is
        // proven, never the executor's reported counters.
        // The download is real spend, so it runs only when
        // every other non-grader leg passes: a gate that
        // cannot stamp GREEN downloads no RPMs, and the leg
        // reads UNJUDGED naming why. The decided leg
        // replaces the placeholder entry above; no leg is
        // recomputed for the final verdict. An auth failure
        // on the download propagates like the build read.
        let legs_before_rpmcrab_green = outcomes
            .iter()
            .filter(|result| {
                result.check.is_red_able()
                    && result.check != GateCheck::AdversarialAudit
                    && result.check != GateCheck::SpecNotices
            })
            .all(|result| result.outcome == CheckOutcome::Pass);
        let spec_notices = if legs_before_rpmcrab_green {
            self.daemon_spec_notices_leg(
                gateway,
                plan,
                maintenance_target,
                branch_package,
                build_package,
                validation_context,
                specified_repo.as_deref(),
                local_snapshot.as_ref(),
                &tree,
                &identity,
                &effective_files,
            )?
        } else {
            LegEvidence::rpmcrab_unavailable(
                "daemon rpmcrab not run: other gate legs are not green".to_string(),
            )
        };
        let spec_notices_outcome = daemon_spec_notices_outcome(&spec_notices, &sibling_packages);
        match outcomes
            .iter_mut()
            .find(|result| result.check == GateCheck::SpecNotices)
        {
            Some(slot) => *slot = spec_notices_outcome,
            None => outcomes.push(spec_notices_outcome),
        }
        // The daemon grader over the exact checked tree: extra
        // text files (patches and the like) are read by the
        // daemon and verified against the listing before
        // staging; anything the daemon cannot stage completely
        // leaves the leg UNJUDGED instead of grading a
        // partial tree. The worker's attested adversarial step
        // decides nothing here and its GO claim proves
        // nothing — a NO-GO claim was judged at the finish
        // entry, before grading. The grader is
        // an agent run with real spend and a bounded collect
        // wait, so it grades only when every other leg passes:
        // a gate that cannot stamp GREEN spends no grader.
        let other_legs_green = outcomes
            .iter()
            .filter(|result| {
                result.check.is_red_able() && result.check != GateCheck::AdversarialAudit
            })
            .all(|result| result.outcome == CheckOutcome::Pass);
        let (adversarial, daemon_verdict) = if !self.grader_enabled {
            // Deferred grading carries the worker GO claim
            // capped attested with any claimed daemon evidence
            // stripped: a forged proven verdict records as the
            // claim it is, never daemon-proven. A NO-GO claim
            // never reaches here — the finish judged it before
            // grading, so no held GREEN stamps beside it.
            (
                LegEvidence::grader_deferred(),
                Some(
                    claimed_verdict
                        .clone()
                        .with_provenance(crate::provenance::EvidenceProvenance::Attested),
                ),
            )
        } else if !other_legs_green {
            (
                LegEvidence::grader_unavailable(
                    "daemon grader not run: other gate legs are not green".to_string(),
                ),
                None,
            )
        } else {
            match self.grader_extra_files(
                gateway,
                plan,
                maintenance_target,
                changelog_target,
                branch_package,
                &effective_files,
                local_snapshot.as_ref(),
                target_snapshot.as_ref(),
            )? {
                Ok(staged) => {
                    let request = GraderRequest {
                        package: &plan.package,
                        tree: tree.clone(),
                        identity: &identity,
                        files: &effective_files,
                        stamped_files: &stamped_files,
                        base_files: staged.base_files.as_ref(),
                        local: local_snapshot.as_ref(),
                        target: target_snapshot.as_ref(),
                        extra_local: &staged.extra_local,
                        extra_target: &staged.extra_target,
                        unstaged_changes: &staged.unstaged_changes,
                        description: &plan.description,
                        changes_entry: &plan.changes_entry,
                    };
                    // A recorded daemon verdict bound to this
                    // exact evidence set grades the tree
                    // already: reuse it instead of spending a
                    // second grader run on a re-collect.
                    let reused = queue
                        .find_for_target(&plan.target, &plan.package, &plan.instance)
                        .and_then(|entry| entry.ocr_verdict.clone())
                        .filter(|verdict| {
                            verdict.is_daemon_proven()
                                && verdict.tree() == tree
                                && verdict.daemon_evidence().is_some_and(|evidence| {
                                    evidence.evidence_digest == request.evidence_digest()
                                })
                        });
                    let graded = match reused {
                        // Cached reuse is free: it never
                        // consults the budget decision, so an
                        // exhausted budget still reuses the
                        // recorded verdict and the caller's
                        // drain releases the unused reservation.
                        Some(verdict) => Ok(verdict),
                        None => {
                            // Consume the decision: a reserved
                            // estimate covers one fresh grade
                            // (a second would launch
                            // unreserved), a denial stands for
                            // every fresh grade this entry, and
                            // the unreserved regime stays
                            // unreserved for callers that take
                            // no reservation.
                            let budget = self.grader_budget.borrow().clone();
                            match budget {
                                GraderBudget::Denied(reason) => Err(format!(
                                    "daemon grader not run: {reason}"
                                )),
                                GraderBudget::Spent => Err(
                                    "daemon grader not run: this entry already consumed its grader budget reservation"
                                        .to_string(),
                                ),
                                GraderBudget::Unchecked | GraderBudget::Reserved(_) => {
                                    let reservation = match budget {
                                        GraderBudget::Reserved(id) => {
                                            *self.grader_budget.borrow_mut() =
                                                GraderBudget::Spent;
                                            Some(id)
                                        }
                                        _ => None,
                                    };
                                    let _timer = self
                                        .metrics
                                        .map(|metrics| metrics.timer(STAGE_DAEMON_GRADER));
                                    let outcome = self.grader.grade(&request);
                                    // Spend records on a launched
                                    // spawn, including a run that
                                    // later times out or an
                                    // uncertain startup reconciled
                                    // to launched; a definite
                                    // pre-launch failure queues only
                                    // the reservation release.
                                    if outcome.spawned || reservation.is_some() {
                                        self.grader_spends.borrow_mut().push(GraderSpend {
                                            package: plan.package.clone(),
                                            model: self
                                                .grader
                                                .model()
                                                .unwrap_or_default()
                                                .to_string(),
                                            reservation,
                                            spawned: outcome.spawned,
                                        });
                                    }
                                    outcome.verdict
                                }
                            }
                        }
                    };
                    match graded {
                    Ok(verdict)
                        if verdict.is_daemon_proven()
                            && verdict.tree() == tree
                            && verdict
                                .daemon_evidence()
                                .is_some_and(|e| e.evidence_digest == request.evidence_digest()) =>
                    {
                        let digest = verdict
                            .daemon_evidence()
                            .expect("daemon-proven verdict carries evidence")
                            .evidence_digest
                            .clone();
                        let leg = match verdict.kind() {
                            OcrVerdictKind::Go => LegEvidence::daemon_go(digest),
                            OcrVerdictKind::NoGo => LegEvidence::daemon_no_go(
                                digest,
                                format!(
                                    "daemon grader NO-GO on tree {tree}: {}",
                                    verdict
                                        .findings()
                                        .iter()
                                        .map(|f| format!(
                                            "{}:{} ({:?}) {}",
                                            f.file, f.line, f.grade, f.evidence
                                        ))
                                        .collect::<Vec<_>>()
                                        .join("; ")
                                ),
                            ),
                        };
                        (leg, Some(verdict))
                    }
                    Ok(_) => (
                        LegEvidence::grader_unavailable(
                            "daemon grader returned a verdict not bound to the exact checked tree"
                                .to_string(),
                        ),
                        None,
                    ),
                    Err(reason) => (LegEvidence::grader_unavailable(reason), None),
                }
                }
                Err(reason) => (LegEvidence::grader_unavailable(reason), None),
            }
        };
        // The decided grader leg replaces the placeholder
        // entry in the outcomes computed above: no leg is
        // recomputed for the final verdict.
        let adversarial_outcome = daemon_adversarial_outcome(&adversarial, &sibling_packages);
        match outcomes
            .iter_mut()
            .find(|result| result.check == GateCheck::AdversarialAudit)
        {
            Some(slot) => *slot = adversarial_outcome,
            None => outcomes.push(adversarial_outcome),
        }
        let mut run = evaluate_gate(outcomes);
        run.identity = identity;
        let record = queue.stamp_gate_run_for(
            &plan.target,
            &plan.package,
            &plan.instance,
            files,
            &run,
            &audit_sha_for_plan(plan),
            self.dry_run,
        );
        // A daemon NO-GO records on the entry — after the red
        // run dropped the stamp (the drop clears any recorded
        // verdict), so the record stands: the streak resets, a
        // stale approve clears, and a re-collect of identical
        // evidence reuses this verdict instead of re-grading.
        // The caller escalates it with the `ocr-review`
        // handoff, mirroring the worker NO-GO in collect; it
        // is never dropped into a gate error string.
        if let Some(verdict) = &daemon_verdict
            && verdict.kind() == OcrVerdictKind::NoGo
            && verdict.is_daemon_proven()
        {
            if let Err(e) = queue.record_daemon_ocr_verdict_target(
                &plan.target,
                &plan.package,
                &plan.instance,
                verdict.clone(),
                &tree,
                self.dry_run,
            ) {
                return Err(GateRecordFailure::Error(GeectlError::new(
                    ErrorKind::InternalError,
                    format!("cannot record daemon OCR verdict for {}: {e}", plan.package),
                )));
            }
            return Err(GateRecordFailure::DaemonNoGo(Box::new(verdict.clone())));
        }
        match record {
            GateRecord::Stamped => {
                let entry = queue.find_for_target(&plan.target, &plan.package, &plan.instance);
                let tree = entry
                    .and_then(|e| e.gate_stamp.as_ref())
                    .map(|stamp| stamp.tree.clone());
                if let (Some((pin, target)), Some(entry)) = (comparison, entry) {
                    queue.staged_comparison = crate::filing_diff::capture(
                        gateway,
                        entry,
                        plan,
                        pin,
                        target.as_ref(),
                        local_snapshot.as_ref(),
                    );
                }
                let tree = tree.ok_or_else(|| {
                    GeectlError::new(
                        ErrorKind::InternalError,
                        format!("gate stamped for {} but no stamp reads back", plan.package),
                    )
                })?;
                let verdict = daemon_verdict.ok_or_else(|| {
                    GeectlError::new(
                        ErrorKind::InternalError,
                        format!(
                            "gate stamped GREEN for {} without a daemon grader verdict",
                            plan.package
                        ),
                    )
                })?;
                Ok((tree, pin, verdict))
            }
            _ => Err(GateRecordFailure::Error(GeectlError::new(
                ErrorKind::InternalError,
                format!(
                    "gate {} for {}: {}",
                    gate_verdict_reason(&run.verdict),
                    plan.package,
                    run.results
                        .iter()
                        .filter_map(|result| match &result.outcome {
                            CheckOutcome::Fail { reason } | CheckOutcome::Unknown { reason } => {
                                Some(format!("{}: {reason}", result.check.name()))
                            }
                            _ => None,
                        })
                        .collect::<Vec<_>>()
                        .join("; ")
                ),
            ))),
        }
    }
}
