use super::*;

/// The filing instance itself: the first enumerated instance
/// whose URL is the filing URL. The gateway takes its alias
/// with `alias_configured`, so a synthesized `default` never
/// acquires a `_DEFAULT` credential scope downstream.
pub(crate) fn filing_instance_for<'a>(
    instances: &'a [Instance],
    filing_url: &str,
) -> Option<&'a Instance> {
    instances
        .iter()
        .find(|instance| geectl::auth::same_api_url(&instance.url, filing_url).unwrap_or(false))
}

/// The filing instance's own OBS client from an enumerated
/// scan: it carries the devel-packages Gitea credentials
/// enumeration recorded for that instance. The raw default
/// client does not, so its index reads resolve the token from
/// the environment again and fail when only the alias-scoped
/// token is configured. Every path that reads the devel index
/// through the filing instance selects its client here, so
/// scheduled and requested discovery present the same
/// credentials. None when no enumerated filing instance has
/// an OBS arm: the caller falls back to its default client,
/// and the devel dedup then fails closed when no eligible
/// token exists.
pub fn filing_obs_client_from_scan<'a>(
    http: &'a dyn geectl::http::HttpClient,
    scan: &InstanceScan,
    filing_url: &str,
) -> Option<crate::credential_policy::SshObsClient<'a>> {
    let instance = filing_instance_for(&scan.instances, filing_url)?;
    instance_clients(http, instance).obs
}

/// [`filing_obs_client_from_scan`] over a fresh enumeration,
/// for the paths that hold no scan: the requested wake, the
/// maintainer-scope resolution, and cancellation collection.
/// An enumeration or filing-URL failure is logged and reads
/// as no filing client, never as another instance's client.
pub fn filing_obs_client<'a>(
    http: &'a dyn geectl::http::HttpClient,
) -> Option<crate::credential_policy::SshObsClient<'a>> {
    let scan = match enumerate_instances() {
        Ok(scan) => scan,
        Err(e) => {
            eprintln!("filing client: cannot enumerate instances: {e}");
            return None;
        }
    };
    let filing_url = match effective_obs_url_and_instances() {
        Ok((url, _)) => url,
        Err(e) => {
            eprintln!("filing client: cannot read the effective OBS URL: {e}");
            return None;
        }
    };
    filing_obs_client_from_scan(http, &scan, &filing_url)
}

/// The filing instance's alias over a fresh enumeration, for
/// the drain surfaces that hold no scan: the daemon cycle, the
/// one-shot kill/report-only pre-hold, and `drain_in_flight`.
/// The drain's legacy graduation fallback reads it, so an
/// unlabeled entry answers a record on the filing instance
/// whatever its alias. An enumeration or filing-URL failure is
/// logged and reads as unknown, which the fallback reads as
/// `default`.
pub fn filing_alias() -> Option<String> {
    let scan = match enumerate_instances() {
        Ok(scan) => scan,
        Err(e) => {
            eprintln!("filing alias: cannot enumerate instances: {e}");
            return None;
        }
    };
    let filing_url = match effective_obs_url_and_instances() {
        Ok((url, _)) => url,
        Err(e) => {
            eprintln!("filing alias: cannot read the effective OBS URL: {e}");
            return None;
        }
    };
    filing_alias_for(&scan.instances, &filing_url)
}

/// The stage-boundary auth check: a noted/local rejection
/// stops the pipeline before the next credential-presenting
/// stage, as the marker error the daemon trips on. Drains the
/// note into the local so it is never lost on an Err path.
pub(crate) fn auth_stop(auth_rejected: &mut Option<String>) -> Result<(), String> {
    if auth_rejected.is_none() {
        *auth_rejected = crate::error::take_auth_rejection();
    } else {
        // Drain anyway: a stale note must not leak past the
        // stop into the next cycle.
        let _ = crate::error::take_auth_rejection();
    }
    match auth_rejected {
        Some(reason) => Err(crate::error::auth_rejected_error(reason)),
        None => Ok(()),
    }
}

pub(crate) fn cancellation_work(queue: &Queue) -> bool {
    queue.pending_collection.is_some()
        || queue.retire_charge.is_some()
        || !queue.pending_marks.is_empty()
        || !queue.pending_receipts.is_empty()
        || queue
            .entries()
            .iter()
            .any(QueueEntry::needs_cancel_collection)
}

/// Merge a collect report's save failure into the run's
/// `save_failed` flag: the report-only feed return never
/// reaches `fold_collect_report`, so without this merge an Ok
/// collect report with a failed save (or the synthetic report
/// a failed drain collect folds into) reads as persisted.
pub(crate) fn merge_collect_save_failed(
    save_failed: &mut bool,
    collect: Option<&crate::dispatcher::DispatchReport>,
) {
    if let Some(collect) = collect {
        *save_failed |= collect.save_failed;
    }
}

/// The scoped report-only drain: hold recorded filings and
/// collect finished runs into the hold, reporting whether any
/// of it failed to persist — the drain save, a failed collect,
/// or an Ok collect report carrying a failed save. Callers
/// fold the answer into the feed's `save_failed`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn scoped_report_only_drain(
    queue: &mut Queue,
    observer: &mut Option<&mut Observer>,
    config: &Config,
    dry_run: &DryRun,
    testing: bool,
    worker: &Worker<'_>,
    inspector: &dyn ContainerInspector,
    filing_instance: Option<&str>,
) -> bool {
    if !dry_run.live() {
        return false;
    }
    let mut save_failed = false;
    let (direct, forwards) = queue.drain_hold_pending(dry_run, filing_instance);
    if direct + forwards > 0
        && let Err(e) = queue.save(dry_run)
    {
        eprintln!("scoped drain hold save failed: {e}");
        save_failed = true;
    }
    if queue.entries().iter().any(|e| e.spawn_record.is_some()) {
        match collect_finished_runs(
            queue,
            observer,
            config,
            dry_run,
            testing,
            worker,
            inspector,
            now_unix(),
            crate::live_gate::LiveGate::resolve(config, dry_run, testing),
        ) {
            Ok(collect) => merge_collect_save_failed(&mut save_failed, Some(&collect)),
            Err(e) => {
                eprintln!("scoped drain collect failed: {e}");
                save_failed = true;
            }
        }
    }
    save_failed
}

/// Drain in-flight runs under kill switch / report-only:
/// collect finished runs into the testing hold and hold
/// already-recorded filings, without polling or dispatching.
/// The daemon kill-switch cycle and the one-shot paused path
/// call this so the brake actually drains.
#[allow(clippy::too_many_arguments)]
pub(crate) fn drain_in_flight(
    geectl_http: &geectl::http::UreqClient,
    obs: &crate::credential_policy::SshObsClient,
    config: &Config,
    queue: &mut Queue,
    observer: &mut Observer,
    dry: &DryRun,
    testing: bool,
    metrics: &Metrics,
) -> Result<bool, String> {
    if !dry.live() || !crate::live_gate::LiveGate::resolve(config, dry, testing).drains() {
        return Ok(true);
    }
    let filing = filing_alias();
    let (direct, forwards) = queue.drain_hold_pending(dry, filing.as_deref());
    if direct + forwards > 0 {
        queue.save(dry).map_err(|e| e.to_string())?;
    }
    if !queue.entries().iter().any(|e| e.spawn_record.is_some()) {
        return Ok(true);
    }
    collect_only(
        geectl_http,
        obs,
        config,
        queue,
        observer,
        dry,
        testing,
        metrics,
        false,
        crate::live_gate::LiveGate::resolve(config, dry, testing),
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn reconcile_cancellations_only(
    geectl_http: &geectl::http::UreqClient,
    obs: &crate::credential_policy::SshObsClient,
    config: &Config,
    queue: &mut Queue,
    observer: &mut Observer,
    dry: &DryRun,
    testing: bool,
    metrics: &Metrics,
    gate: crate::live_gate::LiveGate,
    broker_state: &crate::worker_broker::BrokerState,
) -> Result<bool, String> {
    if !crate::live_gate::MayAct::resolve(config, dry, testing).live_run()
        || !cancellation_work(queue)
    {
        return Ok(true);
    }
    // A safe flip published after the cycle snapshot binds
    // cancellation collection too: under the brake the
    // cancellation stands for the drain path, never reaching
    // `cancellation::inspect` under the stale live snapshot.
    let binding = collect_binding(config, gate, broker_state);
    if binding.flipped_safe {
        return Ok(true);
    }
    collect_only(
        geectl_http,
        obs,
        binding.config.as_ref(),
        queue,
        observer,
        dry,
        testing,
        metrics,
        true,
        binding.gate,
    )
}

/// The daemon spec-cleaner step for this deployment: the
/// isolated container step over the configured agent image
/// when the agent section names one (every backend — the
/// worker never cleans, so muse and external need the image
/// exactly like opencode), unavailable otherwise — a
/// deployment without the image refuses the leg Unknown
/// instead of falling back to a host tool or a worker
/// claim. Test builds clean with the clean double, like
/// the grader seam.
pub(crate) fn daemon_spec_cleaner_for(config: &Config) -> Box<dyn crate::gates::SpecCleanerRunner> {
    #[cfg(any(test, feature = "test-support"))]
    {
        let _ = config;
        Box::new(crate::test_support::CleanSpecCleaner)
    }
    #[cfg(not(any(test, feature = "test-support")))]
    {
        match &config.agent {
            Some(agent) if !agent.container_image.trim().is_empty() => Box::new(
                crate::gates::ContainerSpecCleaner::new(agent.container_image.clone()),
            ),
            Some(_) => Box::new(crate::gates::UnavailableSpecCleaner {
                reason: "daemon spec-cleaner step unavailable: the agent section configures no container_image, so no daemon spec-cleaner container can run"
                    .into(),
            }),
            None => Box::new(crate::gates::UnavailableSpecCleaner {
                reason: "daemon spec-cleaner step unavailable: no agent section configures a container image, so no daemon spec-cleaner container can run"
                    .into(),
            }),
        }
    }
}

/// The daemon grader for this deployment: the configured
/// agent in a separate worker-image container when the agent
/// section configures one, unavailable otherwise — a
/// muse/external-only deployment without container config
/// refuses live filing instead of falling back to the
/// worker-attested GO. Test builds grade with the clean
/// double, like the spec-cleaner seam.
pub(crate) fn daemon_grader_for(config: &Config) -> Box<dyn crate::grader::DaemonGrader> {
    #[cfg(any(test, feature = "test-support"))]
    {
        let _ = config;
        Box::new(crate::test_support::CleanGrader)
    }
    #[cfg(not(any(test, feature = "test-support")))]
    {
        match &config.agent {
            Some(agent) if agent.grader_configured() => {
                Box::new(crate::grader::ContainerGrader::new(agent.clone()))
            }
            Some(_) => Box::new(crate::grader::UnavailableGrader {
                reason: "daemon grader unavailable: the agent section configures no opencode worker container (command, model, container_image, workdir_root, egress_allowlist), so no daemon grader can run"
                    .into(),
            }),
            None => Box::new(crate::grader::UnavailableGrader {
                reason: "daemon grader unavailable: no agent section configures a worker container, so no daemon grader can run"
                    .into(),
            }),
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn collect_only(
    geectl_http: &geectl::http::UreqClient,
    obs: &crate::credential_policy::SshObsClient,
    config: &Config,
    queue: &mut Queue,
    observer: &mut Observer,
    dry: &DryRun,
    testing: bool,
    metrics: &Metrics,
    cancellations_only: bool,
    gate: crate::live_gate::LiveGate,
) -> Result<bool, String> {
    queue.confirm_run_sync().map_err(|e| e.to_string())?;
    let mut clients = Vec::new();
    let mut alias = None;
    if queue.entries().iter().any(|e| {
        e.cancelling()
            && e.needs_cancel_collection()
            && e.spawn_record
                .as_ref()
                .is_some_and(|s| s.backend.is_handover())
    }) {
        let scan = enumerate_instances().map_err(|e| e.to_string())?;
        let (url, _) = effective_obs_url_and_instances().map_err(|e| e.to_string())?;
        alias = filing_instance_for(&scan.instances, &url)
            .map(|instance| (instance.alias.clone(), instance.alias_configured));
        for instance in &scan.instances {
            if let Some(client) = instance_clients(geectl_http, instance).obs {
                clients.push((
                    instance.alias.clone(),
                    instance.url.clone(),
                    instance.alias_configured,
                    client,
                ));
            }
        }
    }
    // The gateway's default view is the filing client when one
    // enumerates, so collection's devel reads present the same
    // credentials as discovery's; the raw default client is
    // the fallback when none does.
    let filing_client = filing_obs_client(geectl_http);
    let gateway = crate::obs_gateway::GeectlObsGateway::from_instance_clients(
        filing_client.as_ref().unwrap_or(obs),
        clients.iter().map(|(alias, url, configured, client)| {
            (alias.clone(), url.clone(), *configured, client)
        }),
        alias,
        None,
    )
    .with_downgrade_overrides(&config.downgrade_overrides);
    let grader = daemon_grader_for(config);
    let spec_cleaner = daemon_spec_cleaner_for(config);
    let worker = Worker::new(&gateway, &DryRunExecutor, &config.home_project, dry)
        .with_metrics(metrics)
        .with_build_cycle_allowlist(config.build_cycle_allowlist.clone())
        .with_embargoed_packages(
            config
                .embargoed_packages()
                .into_iter()
                .map(str::to_string)
                .collect(),
        )
        .with_watch_scope(config.prepare_scope(ForgeKind::Obs))
        .with_daemon_grader(grader.as_ref())
        .with_spec_cleaner_runner(spec_cleaner.as_ref())
        .with_daemon_grader_enabled(
            crate::live_gate::MayAct::resolve(config, dry, testing).live_run(),
        )
        .with_package_overrides(&config.package_overrides)
        .with_downgrade_overrides(&config.downgrade_overrides);
    queue.reset_sr_reservations();
    let _timer = metrics.timer(STAGE_COLLECT);
    let report = collect_runs(
        queue,
        &mut Some(observer),
        config,
        dry,
        testing,
        &worker,
        &PodmanInspector,
        now_unix(),
        cancellations_only,
        gate,
    )?;
    Ok(!report.save_failed)
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn poll_or_reconcile<T>(
    poll: impl FnOnce(&mut Queue) -> Result<T, String>,
    queue: &mut Queue,
    observer: &mut Option<&mut Observer>,
    config: &Config,
    dry_run: &DryRun,
    testing: bool,
    worker: &Worker<'_>,
    inspector: &dyn ContainerInspector,
    now: u64,
    broker_state: &crate::worker_broker::BrokerState,
) -> Result<T, String> {
    let gate = crate::live_gate::LiveGate::resolve(config, dry_run, testing);
    let active = gate.may_mutate();
    if active {
        queue.confirm_run_sync().map_err(|e| e.to_string())?;
    }
    // Candidate dedup can reject OBS credentials even after a successful poll.
    let result = poll(queue);
    if let Err(error) = &result
        && active
        && cancellation_work(queue)
    {
        // Recheck the shared gate after the failed poll: a
        // flip toward safe during discovery binds this
        // cancellation collection, which otherwise reaches
        // `cancellation::inspect` and kills a container under
        // the stale live snapshot. A Live -> Testing flip
        // still collects, under the effective gate.
        let binding = collect_binding(config, gate, broker_state);
        if !binding.flipped_safe {
            queue.reset_sr_reservations();
            let _collect_timer = worker.metrics().map(|metrics| metrics.timer(STAGE_COLLECT));
            collect_runs(
                queue,
                observer,
                binding.config.as_ref(),
                dry_run,
                testing,
                worker,
                inspector,
                now,
                true,
                binding.gate,
            )
            .map_err(|e| format!("{error}; cancellation collection failed: {e}"))?;
        }
    }
    result
}

/// Record a review stage's ruleset load failure in the
/// published classification health: classify sets the health
/// first, and a later stage (verdict, handover dispatch,
/// comment/request-changes/accept/follow-up) that then fails
/// to load the same ruleset — the file changed mid-cycle, or
/// classify never reached the load — must not leave the
/// health reading healthy while the stage is dead. A stage
/// error that is not a load failure leaves the health
/// standing: it names the ruleset, not the stage.
pub(crate) fn note_ruleset_stage_failure(
    review_classification_out: &mut Option<crate::api_dto::ReviewClassificationHealthDto>,
    review_ruleset_path: &str,
    error: &ReviewQueueError,
) {
    if error.is_ruleset_load() {
        *review_classification_out = Some(crate::api_dto::ReviewClassificationHealthDto::failed(
            review_ruleset_path,
            now_unix(),
            error.to_string(),
        ));
    }
}

/// [`note_ruleset_stage_failure`] for a stage that reports
/// its load failure as a string instead of returning it
/// (handover dispatch defers and continues).
pub(crate) fn note_ruleset_error(
    review_classification_out: &mut Option<crate::api_dto::ReviewClassificationHealthDto>,
    review_ruleset_path: &str,
    error: String,
) {
    *review_classification_out = Some(crate::api_dto::ReviewClassificationHealthDto::failed(
        review_ruleset_path,
        now_unix(),
        error,
    ));
}

#[allow(clippy::too_many_arguments)]
pub fn run_pipeline_once(
    geectl_http: &geectl::http::UreqClient,
    http: &dyn crate::http::HttpClient,
    obs: &crate::credential_policy::SshObsClient,
    factory: &FactoryClient,
    watcher: &Watcher,
    config: &Config,
    queue: &mut Queue,
    packages: Option<&[String]>,
    review_ruleset_path: &str,
    dry_run: &DryRun,
    testing: &Testing,
    observer: Option<&mut Observer>,
    sweep: Sweep,
    down_set: DownSet,
    metrics: &Metrics,
    scope_git_failures: &[crate::hygiene::GitScopeFailure],
) -> Result<PipelineReport, String> {
    // One-shot runs share no daemon state: an isolated broker
    // state seeded from this run's gate.
    let broker_state = std::sync::Arc::new(crate::worker_broker::BrokerState::new(
        crate::live_gate::LiveGate::resolve(config, dry_run, testing.enabled()),
    ));
    run_pipeline_once_with_state(
        geectl_http,
        http,
        obs,
        factory,
        watcher,
        config,
        queue,
        packages,
        review_ruleset_path,
        dry_run,
        testing,
        observer,
        sweep,
        down_set,
        metrics,
        scope_git_failures,
        &broker_state,
        &mut None,
    )
}

/// The config clone one stage boundary judges by: the
/// cycle snapshot held to the published trust
/// restriction, cloned only when the restriction
/// actually tightens a surface (or a safe flip forces
/// the boundary flag), so a mid-cycle trust flip binds
/// the stage through the same effective-config
/// machinery a startup safe mode uses.
fn boundary_config<'a>(
    config: &'a Config,
    broker_state: Option<&crate::worker_broker::BrokerState>,
    force: Option<fn(&mut Config)>,
) -> std::borrow::Cow<'a, Config> {
    let trust = broker_state.map_or(config.trust, |state| state.effective_trust(config.trust));
    if force.is_none() && trust == config.trust {
        return std::borrow::Cow::Borrowed(config);
    }
    let mut flipped = config.clone();
    flipped.trust = trust;
    if let Some(force) = force {
        force(&mut flipped);
    }
    std::borrow::Cow::Owned(flipped)
}

/// The acting clone for review stages: a safe flip binds
/// through report-only, a trust flip through the
/// tightened trust surfaces, and readiness, timers and
/// execution all judge this one effective config.
pub(crate) fn acting_config<'a>(
    config: &'a Config,
    flipped_safe: bool,
    broker_state: &crate::worker_broker::BrokerState,
) -> std::borrow::Cow<'a, Config> {
    boundary_config(
        config,
        Some(broker_state),
        flipped_safe.then_some(|config: &mut Config| config.report_only = true),
    )
}

/// The drain clone for collect/dispatch/filing boundaries:
/// a safe flip binds through the kill switch, so in-flight
/// runs park into the hold and recorded filings drain-hold,
/// never the stale live snapshot; a trust flip tightens
/// the surfaces on the same clone.
pub(crate) fn drain_config<'a>(
    config: &'a Config,
    flipped_safe: bool,
    broker_state: Option<&crate::worker_broker::BrokerState>,
) -> std::borrow::Cow<'a, Config> {
    boundary_config(
        config,
        broker_state,
        flipped_safe.then_some(|config: &mut Config| config.kill_switch = true),
    )
}

/// One collection boundary's effective mode, bound from the
/// cycle snapshot gate and the shared gate at that
/// boundary: a safe flip drains through the kill-switch
/// clone and gate, and a Live -> Testing flip carries the
/// effective testing gate into collection (a non-graduated
/// result holds instead of reserving an SR slot or
/// cap-stopping before the submitter sees the hold). Every
/// collection entry that starts from a live snapshot binds
/// through this one decision; the drain entries already
/// judge a draining snapshot.
pub(crate) struct CollectBinding<'a> {
    pub(crate) config: std::borrow::Cow<'a, Config>,
    pub(crate) gate: crate::live_gate::LiveGate,
    pub(crate) flipped_safe: bool,
}

pub(crate) fn collect_binding<'a>(
    config: &'a Config,
    snapshot: crate::live_gate::LiveGate,
    broker_state: &crate::worker_broker::BrokerState,
) -> CollectBinding<'a> {
    let current = broker_state.gate();
    let flipped_safe = crate::live_gate::LiveGate::flipped_safe(snapshot, current);
    let effective = crate::live_gate::LiveGate::most_restrictive(snapshot, current);
    CollectBinding {
        config: drain_config(config, flipped_safe, Some(broker_state)),
        // The drain clone's gate on a safe flip, so collect
        // error handling and the cap pre-check judge the
        // drain decision, never the stale snapshot. A
        // draining snapshot keeps its drain decision under a
        // DryRun restriction (dry outranks report-only in
        // resolution, but DryRun does not drain): the brake
        // the cycle started under still parks, never kills.
        gate: if flipped_safe {
            crate::live_gate::LiveGate::KillSwitch
        } else if snapshot.drains() && !effective.drains() {
            snapshot
        } else {
            effective
        },
        flipped_safe,
    }
}

/// `run_pipeline_once` sharing the daemon's broker state: a
/// safe flip the API or daemon reload publishes mid-cycle
/// binds the review acting stages, the dispatcher and the
/// submitter at their boundaries, not only the next cycle.
#[allow(clippy::too_many_arguments)]
pub fn run_pipeline_once_with_state(
    geectl_http: &geectl::http::UreqClient,
    http: &dyn crate::http::HttpClient,
    obs: &crate::credential_policy::SshObsClient,
    factory: &FactoryClient,
    watcher: &Watcher,
    config: &Config,
    queue: &mut Queue,
    packages: Option<&[String]>,
    review_ruleset_path: &str,
    dry_run: &DryRun,
    testing: &Testing,
    observer: Option<&mut Observer>,
    sweep: Sweep,
    down_set: DownSet,
    metrics: &Metrics,
    scope_git_failures: &[crate::hygiene::GitScopeFailure],
    broker_state: &std::sync::Arc<crate::worker_broker::BrokerState>,
    review_classification_out: &mut Option<crate::api_dto::ReviewClassificationHealthDto>,
) -> Result<PipelineReport, String> {
    run_pipeline_once_with_state_and_tokens(
        geectl_http,
        http,
        obs,
        factory,
        watcher,
        config,
        queue,
        packages,
        review_ruleset_path,
        dry_run,
        testing,
        observer,
        sweep,
        down_set,
        metrics,
        scope_git_failures,
        broker_state,
        review_classification_out,
        &env_token,
    )
}

/// [`run_pipeline_once_with_state`] with the forge token
/// reader injected, like `github_discovery_sources_with`:
/// production passes the process environment, so a test can
/// pin a canned token instead of touching process env vars.
#[allow(clippy::too_many_arguments)]
pub(crate) fn run_pipeline_once_with_state_and_tokens(
    geectl_http: &geectl::http::UreqClient,
    http: &dyn crate::http::HttpClient,
    obs: &crate::credential_policy::SshObsClient,
    factory: &FactoryClient,
    watcher: &Watcher,
    config: &Config,
    queue: &mut Queue,
    packages: Option<&[String]>,
    review_ruleset_path: &str,
    dry_run: &DryRun,
    testing: &Testing,
    mut observer: Option<&mut Observer>,
    sweep: Sweep,
    down_set: DownSet,
    metrics: &Metrics,
    // `scope_git_failures` carries the `--maintainer` scope's
    // failed git-maintainership reads (the main path resolves
    // that scope before the run); the daemon passes none.
    // Merged into the coverage after the sweep, with the poll
    // scope's own failures.
    scope_git_failures: &[crate::hygiene::GitScopeFailure],
    broker_state: &std::sync::Arc<crate::worker_broker::BrokerState>,
    // The classification health, written the moment classify
    // returns: a later stage error returns no report, and the
    // daemon must still publish this cycle's health instead
    // of a retained seed or a loadability reload masking a
    // classification failure.
    review_classification_out: &mut Option<crate::api_dto::ReviewClassificationHealthDto>,
    read_token: &dyn Fn(&str) -> Option<String>,
) -> Result<PipelineReport, String> {
    queue.clear_stage_coverage();
    queue.set_broker_state(broker_state.clone());
    queue.set_trust(config.trust);
    queue.notifier().set_trust_mode(config.trust.notify);
    // A mid-cycle safe flip: the shared gate no longer
    // mutates while this cycle's config snapshot still does.
    // Acting stages judge by a report-only clone, dispatch
    // and filing by a kill-switch clone, so the flip binds
    // at each stage boundary through the same machinery a
    // startup safe mode uses. A Live -> Testing flip is the
    // other shape: broker mutations stand, but dispatch
    // stamps testing and the submitter holds filing, so
    // the cycle never files live under a testing gate.
    let flipped_safe = |config: &Config| {
        crate::live_gate::LiveGate::flipped_safe(
            crate::live_gate::LiveGate::resolve(config, dry_run, testing.enabled()),
            broker_state.gate(),
        )
    };
    let flipped_testing = |config: &Config| {
        crate::live_gate::LiveGate::flipped_to_testing(
            crate::live_gate::LiveGate::resolve(config, dry_run, testing.enabled()),
            broker_state.gate(),
        )
    };
    // The Gitea client for the maintenance Gitea arm is built
    // here, before the maintained resolution and discovery: the
    // maintained scope reads `_maintainership.json` through it,
    // and own filings are keyed by the instance they were filed
    // to, so the Gitea URL must be known before the filings are
    // computed. "" when no client is configured — the Gitea arm
    // then stays unavailable, and an own Gitea filing keyed to
    // "" matches nothing.
    let mut auth_rejected = None;
    auth_stop(&mut auth_rejected)?;
    let pool_host = (!config.maintenance_gitea_host.is_empty())
        .then_some(config.maintenance_gitea_host.as_str());
    let MaintenanceGiteaSelection {
        client,
        error: gitea_error,
    } = maintenance_gitea_client(geectl_http, pool_host);
    let (maintenance_gitea_alias, gitea_client) = match client {
        Some((alias, client)) => (Some(alias), Some(client)),
        None => (None, None),
    };
    let gitea_url = gitea_client
        .as_ref()
        .map(|c| c.base_url().to_string())
        .unwrap_or_default();
    let (filing_url, instance_urls) = effective_obs_url_and_instances().unwrap_or_else(|e| {
        auth_rejected = crate::error::auth_rejection_reason(&e.to_string());
        eprintln!(
            "review queue: cannot read the effective OBS URL ({e}); own filings will not match"
        );
        (String::new(), Default::default())
    });
    let instance_scan = enumerate_instances();
    let mut delta_obs = std::collections::HashMap::new();
    let mut instance_configured: std::collections::HashMap<String, bool> =
        std::collections::HashMap::new();
    let mut filing_alias = None;
    let mut filing_default = None;
    match &instance_scan {
        Ok(scan) => {
            filing_alias = filing_alias_for(&scan.instances, &filing_url);
            filing_default = filing_instance_for(&scan.instances, &filing_url)
                .map(|instance| (instance.alias.clone(), instance.alias_configured));
            for instance in &scan.instances {
                if let Some(obs_arm) = instance_clients(geectl_http, instance).obs {
                    delta_obs
                        .entry(instance.alias.clone())
                        .or_insert((instance.url.clone(), obs_arm));
                    instance_configured
                        .entry(instance.alias.clone())
                        .or_insert(instance.alias_configured);
                }
            }
        }
        Err(e) => {
            auth_rejected =
                auth_rejected.or_else(|| crate::error::auth_rejection_reason(&e.to_string()));
            eprintln!("delta watch: cannot enumerate instances for final-state reads: {e}");
        }
    }
    // Discovery and the gate read through the filing client
    // when one was enumerated (see
    // `filing_obs_client_from_scan`): it carries the
    // devel-packages credentials the raw default client lacks.
    let filing_client = instance_scan
        .as_ref()
        .ok()
        .and_then(|scan| filing_obs_client_from_scan(geectl_http, scan, &filing_url));
    let filing_obs = filing_client.as_ref().unwrap_or(obs);
    let gateway = if delta_obs.is_empty() {
        let mut gateway = crate::obs_gateway::GeectlObsGateway::new(filing_obs)
            .with_obs_url(filing_url.clone())
            .with_downgrade_overrides(&config.downgrade_overrides);
        if let Some(gitea) = gitea_client.as_ref() {
            gateway = gateway.with_gitea(gitea);
        }
        gateway
    } else {
        crate::obs_gateway::GeectlObsGateway::from_instance_clients(
            filing_obs,
            delta_obs.iter().map(|(alias, (url, client))| {
                (
                    alias.clone(),
                    url.clone(),
                    instance_configured.get(alias).copied().unwrap_or(false),
                    client,
                )
            }),
            filing_default.clone(),
            gitea_client.as_ref(),
        )
        .with_obs_url(filing_url.clone())
        .with_downgrade_overrides(&config.downgrade_overrides)
    };
    let grader = daemon_grader_for(config);
    let spec_cleaner = daemon_spec_cleaner_for(config);
    let collect_worker = Worker::new(&gateway, &DryRunExecutor, &config.home_project, dry_run)
        .with_metrics(metrics)
        .with_build_cycle_allowlist(config.build_cycle_allowlist.clone())
        .with_embargoed_packages(
            config
                .embargoed_packages()
                .into_iter()
                .map(str::to_string)
                .collect(),
        )
        .with_watch_scope(config.prepare_scope(ForgeKind::Obs))
        .with_daemon_grader(grader.as_ref())
        .with_spec_cleaner_runner(spec_cleaner.as_ref())
        .with_daemon_grader_enabled(
            crate::live_gate::MayAct::resolve(config, dry_run, testing.enabled()).live_run(),
        )
        .with_package_overrides(&config.package_overrides)
        .with_downgrade_overrides(&config.downgrade_overrides);
    queue.retry_scope.clear();
    // The sweep is the caller's, never inferred from the
    // observer: both paths carry a budget observer now, and a
    // one-shot run must not consume the daemon's pending update
    // checks the way a scheduled cycle does.
    // The GitHub sources for the incoming poll and reviewer
    // discovery, built once from the config's forges entries
    // and the environment tokens (see
    // `github_discovery_sources_with`): one source per configured
    // host, so they live in this scope and both stages below
    // borrow them.
    let github = github_discovery_sources_with(http, config, read_token);
    // The incoming poll: once per run, before update
    // discovery, read everything the acting login owns — the
    // OBS incoming queue and unread notifications, and the
    // GitHub changes-requested/review-requested/assigned/
    // org queue (self-authored items excluded) —
    // and escalate every new item to the human in the UI
    // with a proposed action. Queue scope is ownership,
    // never the update watch list. Escalate-only: it
    // accepts, declines, comments on, marks read, merges,
    // and reviews nothing, so it runs in report-only
    // mode and defaults on (`incoming_poll` in the config);
    // the kill switch pauses it like every stage. It runs
    // first so the owned queue populates promptly and never
    // waits behind the maintained-scope crawl or the
    // Repology sweep. A scoped pass is a feed read, not a
    // queue cycle, and skips it. A failure is logged loudly
    // and the run continues; an auth rejection is carried
    // into update discovery's auth stop below, inside
    // `poll_or_reconcile`, so a pending cancellation still
    // collects and discovery never presents the same
    // credential again.
    if packages.is_some() {
        eprintln!("incoming poll: skipped: scoped pass");
    } else if !config.incoming_poll {
        eprintln!("incoming poll: skipped: incoming_poll is off");
    } else if config.kill_switch {
        eprintln!("incoming poll: skipped: kill switch");
    } else {
        let incoming_timer = metrics.timer(STAGE_INCOMING_POLL);
        match poll_incoming(geectl_http, &mut *queue, dry_run, config, &github) {
            Ok(report) => {
                // Skipped arms and read errors already ride
                // in the warnings; log each failure once,
                // keeping only the auth classification here.
                for (_alias, error) in &report.errors {
                    auth_rejected =
                        auth_rejected.or_else(|| crate::error::auth_rejection_reason(error));
                }
                for warning in &report.warnings {
                    eprintln!("incoming poll: warning: {}", strip_newlines(warning));
                }
                for escalation in &report.new_escalations {
                    eprintln!(
                        "incoming poll: escalated {} {}: {} Proposed: {}",
                        strip_newlines(&escalation.instance),
                        strip_newlines(&escalation.reference),
                        strip_newlines(&escalation.summary),
                        strip_newlines(&escalation.proposed_action)
                    );
                }
                if report.arms_scanned > 0 || !report.new_escalations.is_empty() {
                    eprintln!(
                        "incoming poll: {} instance arm(s) scanned, {} new escalation(s), {} deferred",
                        report.arms_scanned,
                        report.new_escalations.len(),
                        report.deferred
                    );
                }
            }
            Err(e) => {
                auth_rejected =
                    auth_rejected.or_else(|| crate::error::auth_rejection_reason(&e.to_string()));
                eprintln!("incoming poll failed: {e}");
            }
        }
        drop(incoming_timer);
    }

    let UpdateDiscovery {
        entries,
        coverage,
        maintained,
    } = poll_or_reconcile(
        |queue| {
            auth_stop(&mut auth_rejected)?;
            // The stage times the discovery sweep itself:
            // confirm_run_sync before it and a cancellation
            // collect after an error are not update discovery.
            let _update_discovery_timer = metrics.timer(STAGE_UPDATE_DISCOVERY);
            discover_updates(
                filing_obs,
                factory,
                watcher,
                config,
                queue,
                packages,
                dry_run,
                sweep,
                gitea_client.as_ref(),
                gitea_error.as_deref(),
                scope_git_failures,
            )
        },
        queue,
        &mut observer,
        config,
        dry_run,
        testing.enabled(),
        &collect_worker,
        &PodmanInspector,
        now_unix(),
        broker_state,
    )?;
    // Discovery boundary: coverage and the discovered entries
    // publish together before the review stages, and the
    // report carries this same coverage — its timestamp is
    // the sweep's, not the pipeline's end.
    let coverage_health = coverage.health(now_unix());
    queue.report_stage_progress(crate::queue::StageProgress {
        poll: None,
        coverage: Some(coverage_health.clone()),
    });
    let maintained = maintained.as_entry_membership();
    if packages.is_none() && config.packages.is_empty() && !config.watch_all_packages {
        queue
            .retry_scope
            .extend(coverage.packages.iter().map(|p| p.package.clone()));
    }

    // Scope/watcher/devel/coverage auth stops here, before
    // discovery presents the same credentials again.
    auth_stop(&mut auth_rejected)?;
    // A scoped report-only pass is a read of the feed, not a
    // pipeline step: return the envelope now instead of running
    // the review discovery/signal-refresh/classify stages over
    // every maintained submission, which is unbounded work the
    // scope never asked for. The unscoped pass (and the daemon)
    // still runs the full review pipeline before its feed return.
    if packages.is_some() && config.report_only {
        // Even a scoped read drains in-flight runs into the
        // hold; it just does no other pipeline work. The drain's
        // save failure threads into the feed, and the sweep's
        // coverage health still publishes on the report so a
        // partial scoped sweep banners instead of reading clean.
        let mut save_failed = scoped_report_only_drain(
            &mut *queue,
            &mut observer,
            config,
            dry_run,
            testing.enabled(),
            &collect_worker,
            &PodmanInspector,
            filing_alias.as_deref(),
        );
        let feed = crate::feed::FeedReport::report_only(entries, &coverage, save_failed);
        let mut report =
            finish_feed_observation(queue, &gateway, dry_run, feed, &mut save_failed, None)?;
        report.coverage = Some(coverage_health);
        return Ok(report);
    }
    // The review queue discovers submissions across all configured
    // instances on every run (report-only: it reads and records,
    // posts nothing). It runs after the update queue is saved, so
    // the own filings it matches against are current. Own filings
    // are keyed by the filing instance (the effective OBS URL the
    // pipeline files to, and the maintenance Gitea instance URL)
    // plus the filing id, so the same number on another instance
    // is never treated as freshcrab's own. The review queue reads
    // through geectl's pull-request surface with geectl's own
    // credentials (GEECTL_*). A discovery failure is logged loudly
    // and the run continues: the review records live in the same
    // store as the update queue, so a corrupt store fails the run
    // at open, but
    // a discovery failure or a malformed geectl config must not
    // break the update pipeline or its stdout JSON.
    let own_filings = own_filings(queue.entries(), &filing_url, &instance_urls, &gitea_url);
    // One freshness token for this run, shared by the signal
    // refresh and the classification: only snapshots this run
    // refreshed are classified, so a failed refresh never hands
    // an old clean snapshot to the ruleset.
    let freshness = freshness_token();
    // One clock reading for the acting stages: the daemon core
    // dispatches from `actionable_prioritized(config, now)`, so
    // both stages share the same `now`.
    let now = now_unix();
    // One action budget for this run, shared by the comment and
    // request-changes stages: the per-run and per-day caps bound
    // both stages together, with pacing between posts. The caps
    // come from config, not constants.
    let action_budget = ActionBudget::from_config(config);
    // The review queue's unresolved devel names, for the gate
    // record: discovery runs before reviewer discovery, so its
    // report hands them over here.
    let mut queue_unresolved_devel_packages: Vec<String> = Vec::new();
    let discovery_timer = metrics.timer(STAGE_REVIEW_DISCOVERY);
    match discover(
        config,
        &own_filings,
        geectl_http,
        http,
        &mut *queue,
        dry_run,
        &filing_url,
    ) {
        Ok(report) => {
            queue_unresolved_devel_packages = report.unresolved_devel_packages.clone();
            let scanned = report.instances.iter().filter(|i| !i.skipped).count();
            eprintln!(
                "review queue: {scanned} instance arm(s) scanned, {} discovered, {} new, {} updated, {} terminal, {} unresolved",
                report.discovered,
                report.new_records,
                report.updated_records,
                report.terminal_marked,
                report.unresolved
            );
            for (alias, reason) in &report.unscannable {
                eprintln!(
                    "review queue: instance {} unscannable: {}",
                    strip_newlines(alias),
                    strip_newlines(reason)
                );
            }
            for instance in &report.instances {
                if let Some(error) = &instance.error {
                    auth_rejected =
                        auth_rejected.or_else(|| crate::error::auth_rejection_reason(error));
                    if instance.skipped {
                        eprintln!(
                            "review queue: {} {} skipped: {error}",
                            instance.alias, instance.backend
                        );
                    } else {
                        eprintln!(
                            "review queue: {} {} search failed: {error}",
                            instance.alias, instance.backend
                        );
                    }
                }
            }
        }
        Err(e) => {
            auth_rejected =
                auth_rejected.or_else(|| crate::error::auth_rejection_reason(&e.to_string()));
            eprintln!("review queue discovery failed: {e}");
        }
    }
    drop(discovery_timer);
    queue.report_progress();
    auth_stop(&mut auth_rejected)?;

    // Reviewer discovery: the OBS and
    // Gitea legs over the same instances the review queue just
    // scanned, resolving the acting identity per instance. The
    // buckets are recorded in the store, so a partial read is
    // durable state and the dispatch gate reads them from there.
    // A discovery failure is logged loudly and the run continues,
    // like the review queue steps above: the buckets inform the
    // gate, they never break the update pipeline.
    let gitlab = gitlab_discovery_sources_with(http, config, read_token);
    let reviewer_discovery_timer = metrics.timer(STAGE_REVIEWER_DISCOVERY);
    let ReviewerDiscoveryRun {
        identities,
        fresh: fresh_discovery,
        save_failed: discovery_save_failed,
        listed_before,
        devel: devel_resolutions,
    } = match &instance_scan {
        Ok(scan) => run_reviewer_discovery(
            geectl_http,
            &github,
            &gitlab,
            &mut *queue,
            dry_run,
            scan.clone(),
            &filing_url,
            &queue_unresolved_devel_packages,
        ),
        Err(e) => {
            auth_rejected =
                auth_rejected.or_else(|| crate::error::auth_rejection_reason(&e.to_string()));
            eprintln!("reviewer discovery: cannot enumerate instances: {e}");
            ReviewerDiscoveryRun::empty()
        }
    };
    drop(reviewer_discovery_timer);
    auth_stop(&mut auth_rejected)?;

    // The review queue reads the signal snapshot for every
    // non-terminal record on every run (step 2, report-only: it
    // reads and records, posts nothing). It runs after discovery,
    // so the records it refreshes are current. A refresh failure
    // is logged loudly and the run continues, like discovery: the
    // review records share the update queue's store and must not
    // break the update pipeline or its stdout JSON.
    // Which refresh legs failed, for the delta watch: a failure
    // skips only that instance's leg, per instance — the healthy
    // instances' entries still refresh, the failed instance's old
    // entries carry forward, and no RESOLVE line is fabricated for
    // what the run could not read.
    let mut refresh_failed_obs: std::collections::HashSet<String> =
        std::collections::HashSet::new();
    let mut refresh_failed_gitea: std::collections::HashSet<String> =
        std::collections::HashSet::new();
    let signals_timer = metrics.timer(STAGE_REVIEW_SIGNALS);
    match refresh_signals(
        config,
        &own_filings,
        geectl_http,
        &mut *queue,
        dry_run,
        &freshness,
        now,
        &filing_url,
    ) {
        Ok(report) => {
            eprintln!(
                "review queue: signals refreshed for {} records, {} with failed reads, {} skipped (out of scope)",
                report.refreshed, report.failed, report.skipped_out_of_scope
            );
            if !report.unresolved_devel_packages.is_empty() {
                eprintln!(
                    "review queue: devel name unresolved for {}; the refresh scope may have skipped their records",
                    report
                        .unresolved_devel_packages
                        .iter()
                        .map(|name| strip_newlines(name))
                        .collect::<Vec<_>>()
                        .join(", ")
                );
            }
            for instance in &report.instances {
                if instance.error.is_some() && !instance.skipped {
                    match instance.backend.as_str() {
                        "obs" => {
                            refresh_failed_obs.insert(instance.alias.clone());
                        }
                        "gitea" => {
                            refresh_failed_gitea.insert(instance.alias.clone());
                        }
                        _ => {}
                    }
                }
            }
            for instance in &report.instances {
                if let Some(error) = &instance.error {
                    auth_rejected =
                        auth_rejected.or_else(|| crate::error::auth_rejection_reason(error));
                    if instance.skipped {
                        eprintln!(
                            "review queue: {} {} skipped: {error}",
                            instance.alias, instance.backend
                        );
                    } else {
                        eprintln!(
                            "review queue: {} {} refresh failed: {error}",
                            instance.alias, instance.backend
                        );
                    }
                }
            }
        }
        Err(e) => {
            auth_rejected =
                auth_rejected.or_else(|| crate::error::auth_rejection_reason(&e.to_string()));
            eprintln!("review queue signal refresh failed: {e}");
        }
    }
    drop(signals_timer);
    auth_stop(&mut auth_rejected)?;

    // Delta watch: diff the review
    // records against the stored submission baseline and log NEW,
    // state-change and RESOLVE lines. A failure is logged loudly
    // and the run continues, like the review queue steps above.
    // Direct-forge signal refresh: GitHub/GitLab records get a
    // live detail read and the shared snapshot, so the same
    // classification and acting stages judge them as OBS/Gitea.
    {
        let mut review = ReviewQueue::new(&mut *queue);
        let (refreshed, failed) =
            refresh_direct_signals(config, &github, &gitlab, &mut review, &freshness);
        if refreshed > 0 {
            eprintln!(
                "review queue: direct signals refreshed for {refreshed} records, {failed} with failed reads"
            );
        }
        if let Err(e) = review.save(dry_run) {
            eprintln!("review queue: direct signal save failed: {e}");
        }
    }
    auth_stop(&mut auth_rejected)?;
    let delta_watch_timer = metrics.timer(STAGE_DELTA_WATCH);
    let delta_save_failed = run_delta_watch(
        &mut *queue,
        &identities,
        &refresh_failed_obs,
        &refresh_failed_gitea,
        &delta_obs,
        dry_run,
    );
    drop(delta_watch_timer);
    auth_stop(&mut auth_rejected)?;
    // A failed reviewer-discovery or delta-watch save leaves an
    // in-memory mutation the file lacks: the cycle-end flush
    // shortcut would report clean and the next cycle's reload
    // would drop it, so the failure rides the report to the
    // cycle-end save (see `finish_cycle`).
    let mut save_failed = discovery_save_failed || delta_save_failed;

    // The review queue classifies every snapshot against the
    // ruleset (step 3, report-only: it records the tier and the
    // decided action; it posts nothing). It runs after the signal
    // refresh, so the snapshots it classifies are current. A
    // ruleset that fails to load refuses the run: the failure is
    // logged loudly and the run classifies nothing (the
    // classification is skipped, not defaulted). Like discovery
    // and refresh, a classification failure must not break the
    // update pipeline or its stdout JSON.
    let classify_timer = metrics.timer(STAGE_REVIEW_CLASSIFY);
    match classify_records(
        config,
        review_ruleset_path,
        &mut *queue,
        dry_run,
        Some(&freshness),
    ) {
        Ok(report) => {
            *review_classification_out = Some(crate::api_dto::ReviewClassificationHealthDto::ok(
                review_ruleset_path,
                now_unix(),
            ));
            eprintln!(
                "review queue: classified {} records ({} auto, {} mid, {} human; {} skipped: {} terminal, {} escalated, {} without snapshot, {} no longer open, {} not refreshed this run)",
                report.classified,
                report.auto,
                report.mid,
                report.human,
                report.skipped_terminal
                    + report.skipped_escalated
                    + report.skipped_no_snapshot
                    + report.skipped_not_open
                    + report.skipped_not_refreshed
                    + report.skipped_out_of_scope,
                report.skipped_terminal,
                report.skipped_escalated,
                report.skipped_no_snapshot,
                report.skipped_not_open,
                report.skipped_not_refreshed
            );
        }
        Err(e) => {
            *review_classification_out =
                Some(crate::api_dto::ReviewClassificationHealthDto::failed(
                    review_ruleset_path,
                    now_unix(),
                    e.to_string(),
                ));
            auth_rejected =
                auth_rejected.or_else(|| crate::error::auth_rejection_reason(&e.to_string()));
            eprintln!("review queue classification failed: {e}");
        }
    }
    drop(classify_timer);
    queue.report_progress();
    auth_stop(&mut auth_rejected)?;

    // The daemon reviewer stage: once per run,
    // after classification, record the verdict grades staged on
    // review records (see `PendingGrade`). It runs after
    // classification, so the records it records on are current,
    // and before the hotfix-arrival notifications, so a newly
    // recorded FIXABLE notifies in the same run. A ruleset that
    // fails to load fails the stage, like classification: the
    // error is returned, the caller logs it loudly, the grades
    // stay staged, and the run continues, like the other review
    // stages.
    let reviewer_verdict_timer = metrics.timer(STAGE_REVIEWER_VERDICT);
    match record_pending_verdicts(config, &mut *queue, dry_run, review_ruleset_path) {
        Ok(report) => {
            if report.pending > 0 {
                eprintln!(
                    "review queue: {} pending verdict grade(s): {} recorded, {} escalated, {} refused, {} deferred, {} not found",
                    report.pending,
                    report.recorded,
                    report.escalated,
                    report.refused,
                    report.deferred,
                    report.not_found
                );
            }
        }
        Err(e) => {
            note_ruleset_stage_failure(review_classification_out, review_ruleset_path, &e);
            auth_rejected =
                auth_rejected.or_else(|| crate::error::auth_rejection_reason(&e.to_string()));
            eprintln!("review queue verdict recording failed: {e}");
        }
    }
    drop(reviewer_verdict_timer);
    auth_stop(&mut auth_rejected)?;

    // The review-handover dispatch: once per run, after the
    // verdict stage, write a review handover for every
    // non-terminal contributor record on a maintained package
    // with no verdict for the current stamp key (see
    // `dispatch_review_handovers`). It runs after the verdict
    // stage, so a grade recorded this run suppresses its
    // handover in the same run, and a grade staged but not yet
    // recorded defers it (the staged grade is reconciled from
    // the record and from the stored queue file before any
    // completed handover is replaced). `report_only` suppresses it like
    // the other reviewer writes: a handover wakes a review agent,
    // so it is a dispatch, not a record. A failure is logged
    // loudly and the run continues, like the other review stages.
    if config.report_only || flipped_safe(config) {
        eprintln!(
            "review queue: review handover dispatch skipped: report_only suppresses reviewer dispatch"
        );
    } else {
        match review_handover_dir(queue) {
            Ok(handover_dir) => {
                let report = dispatch_review_handovers(
                    &Config::default(),
                    queue,
                    dry_run,
                    fresh_discovery.as_ref(),
                    &identities,
                    &freshness,
                    &handover_dir,
                    &config.path,
                    review_ruleset_path,
                    queue.path(),
                );
                if let Some(error) = &report.ruleset_error {
                    note_ruleset_error(
                        review_classification_out,
                        review_ruleset_path,
                        error.clone(),
                    );
                }
                if report.dispatched > 0 || report.deferred > 0 || report.retired > 0 {
                    eprintln!(
                        "review queue: {} review handover(s) written, {} already dispatched, {} deferred, {} skipped, {} retired",
                        report.dispatched,
                        report.already_dispatched,
                        report.deferred,
                        report.skipped,
                        report.retired
                    );
                }
            }
            Err(e) => {
                auth_rejected =
                    auth_rejected.or_else(|| crate::error::auth_rejection_reason(&e.to_string()));
                eprintln!("review queue review handover dispatch skipped: {e}");
            }
        }
    }

    // The fix-work router: a FIXABLE record's fix
    // is dispatched through the LLM handoff and queued as a
    // Hotfix update entry, so the dispatcher takes it before
    // Routine work in the same run. It runs after the verdict
    // stage, so the records it routes on are current. A routing
    // failure is logged loudly and the run continues, like the
    // other review stages: the record stays FIXABLE for the next
    // cycle.
    if let Err(e) = route_hotfix_fix_work(config, &mut *queue, dry_run) {
        auth_rejected =
            auth_rejected.or_else(|| crate::error::auth_rejection_reason(&e.to_string()));
        eprintln!("review queue fix-work routing failed: {e}");
    }

    // The cooldown-expired notifications: once per
    // run, after classification, notify for every self-owned
    // submission whose 24-hour cooldown has expired and that
    // has not been notified for this cooldown period yet. A
    // failure is logged loudly and the run continues, like the
    // other review stages.
    match notify_expired_cooldowns(&mut *queue, dry_run, now) {
        Ok(notified) => {
            if notified > 0 {
                if dry_run.enabled() {
                    eprintln!(
                        "review queue: would record {notified} expired cooldown notification(s) (dry run)"
                    );
                } else {
                    eprintln!("review queue: recorded {notified} expired cooldown notification(s)");
                }
            }
        }
        Err(e) => {
            auth_rejected =
                auth_rejected.or_else(|| crate::error::auth_rejection_reason(&e.to_string()));
            eprintln!("review queue cooldown notification failed: {e}");
        }
    }

    // The hotfix-arrival notifications: once per
    // run, after classification, notify for every hotfix
    // arrival not yet notified. A failure is logged loudly and
    // the run continues, like the other review stages.
    match notify_hotfix_arrivals(&mut *queue, dry_run) {
        Ok(notified) => {
            if notified > 0 {
                if dry_run.enabled() {
                    eprintln!(
                        "review queue: would record {notified} hotfix arrival notification(s) (dry run)"
                    );
                } else {
                    eprintln!("review queue: recorded {notified} hotfix arrival notification(s)");
                }
            }
        }
        Err(e) => {
            auth_rejected =
                auth_rejected.or_else(|| crate::error::auth_rejection_reason(&e.to_string()));
            eprintln!("review queue hotfix notification failed: {e}");
        }
    }

    // The unknown-item notifications: once per run, notify
    // for every durable unknown item not yet notified for its
    // current reason. A failure is logged loudly and the run
    // continues, like the other review stages.
    match notify_unknown_items(&mut *queue, dry_run) {
        Ok(notified) => {
            if notified > 0 {
                if dry_run.enabled() {
                    eprintln!(
                        "review queue: would record {notified} unknown-item notification(s) (dry run)"
                    );
                } else {
                    eprintln!("review queue: recorded {notified} unknown-item notification(s)");
                }
            }
        }
        Err(e) => {
            auth_rejected =
                auth_rejected.or_else(|| crate::error::auth_rejection_reason(&e.to_string()));
            eprintln!("review queue unknown-item notification failed: {e}");
        }
    }

    // The human handoff (step 4): each run lists the human-tier
    // items with ref, tier, signal snapshot, ruleset version, and
    // the exact question for the human. The report is the handoff;
    // the human acts through the geectl `pull-request` CLI or the
    // web UI. A failure to read the handoff is logged loudly and
    // the run continues.
    match human_handoff_report(queue) {
        Ok(items) => {
            for item in &items {
                let snapshot = item.signal_snapshot.as_ref().map_or_else(
                    || "no snapshot".to_string(),
                    |snapshot| snapshot.to_string(),
                );
                eprintln!(
                    "review queue: human tier: {} {} tier={} ruleset={} question: {} snapshot: {}",
                    item.instance,
                    item.reference,
                    item.tier,
                    item.ruleset_version.as_deref().unwrap_or("none"),
                    item.question,
                    snapshot
                );
            }
        }
        Err(e) => {
            auth_rejected =
                auth_rejected.or_else(|| crate::error::auth_rejection_reason(&e.to_string()));
            eprintln!("review queue handoff report failed: {e}");
        }
    }

    // Handover/fix-work/notify auth stops here, before
    // collect files/escalates presenting credentials.
    auth_stop(&mut auth_rejected)?;
    // Lock recovery, once per pipeline run: stale locks in both
    // stores are reclaimed here, before the acting stages and
    // before the dispatcher's `in_progress` reset — one pass
    // here, not a prologue per review arm plus a dispatcher
    // copy rescanning what the first arm reclaimed. The daemon's
    // cycle runs this pipeline once per cycle, and the one-shot
    // path runs the same pipeline, so one pass covers both. A
    // reclaim failure is fatal: the run must not act on locks
    // nobody holds.
    // A run starts with no cap slot reserved: the daemon reuses
    // one Queue across cycles, so a reservation that survived its
    // run (a dispatch error, a deferred filing) must not shrink
    // the next run's cap until restart — a run's reservations
    // never outlive the run (see `Queue::reset_sr_reservations`).
    // It resets here, before collect, not at dispatch start:
    // collect reserves slots for its filings, and dispatch must
    // account for them instead of resetting them away.
    queue.reset_sr_reservations();
    // Collect finished live-executor runs before reclaim: a
    // collected entry's lock clears with its routing, so reclaim
    // must never see it first. Dry-run leaves parked runs alone;
    // the drain modes (kill switch / report-only) collect into
    // the testing hold (see `crate::live_gate`). The collect
    // report folds into the dispatch report after dispatch,
    // below.
    let collect_report = if dry_run.live() {
        // A safe flip between handover dispatch and collect
        // binds collect too: the drain clone parks a running
        // worker into the hold instead of reaching
        // `kill_force` under the stale live snapshot, and a
        // drain collect failure stays non-fatal below. A
        // Live -> Testing flip binds through the effective
        // gate, so collection holds the result instead of
        // reserving or cap-stopping it.
        let binding = collect_binding(
            config,
            crate::live_gate::LiveGate::resolve(config, dry_run, testing.enabled()),
            broker_state,
        );
        let collect_config = &binding.config;
        let collect_result = {
            let _collect_timer = metrics.timer(STAGE_COLLECT);
            collect_finished_runs(
                &mut *queue,
                &mut observer,
                collect_config.as_ref(),
                dry_run,
                testing.enabled(),
                &collect_worker,
                &PodmanInspector,
                now,
                binding.gate,
            )
        };
        let collect = match collect_result {
            Ok(collect) => collect,
            Err(e) if binding.gate.drains() => {
                // A drain collect failure must not take the
                // report-only feed / paused cycle down.
                eprintln!("collect drain failed: {e}");
                crate::dispatcher::DispatchReport {
                    dispatched: 0,
                    filed: 0,
                    planned: 0,
                    skipped: 0,
                    cap_stopped: 0,
                    escalated: 0,
                    save_failed: true,
                    review_classification: None,
                    stuck: 0,
                    parked: 0,
                    held: 0,
                    cap_remaining: None,
                    dispatch_by_forge: std::collections::BTreeMap::new(),
                    outcomes: Vec::new(),
                }
            }
            Err(e) => {
                return Err(
                    if let Some(reason) = crate::error::auth_rejection_reason(&e.to_string())
                        .or_else(crate::error::take_auth_rejection)
                        .or_else(|| auth_rejected.clone())
                    {
                        crate::error::auth_rejected_error(&reason)
                    } else {
                        format!("error: collect failed: {e}")
                    },
                );
            }
        };
        let ready = collect
            .outcomes
            .iter()
            .filter(|o| o.outcome == "pending-filing")
            .count();
        if ready > 0 || collect.escalated > 0 || collect.stuck > 0 {
            eprintln!(
                "collected {} finished run(s), {} ready to file, {} escalated, {} stuck",
                ready + collect.escalated + collect.stuck,
                ready,
                collect.escalated,
                collect.stuck
            );
        }
        Some(collect)
    } else {
        None
    };

    // The claim window is the configured per-backend window,
    // the same one backend selection reads: a watcher that touched
    // its marker inside it is live, so the reclaim preserves the
    // request it is about to claim instead of revoking it.
    let claim_window = |backend: AgentBackend| {
        config
            .agent
            .as_ref()
            .map(|agent| agent.claim_window_secs(backend))
            .unwrap_or(crate::config::DEFAULT_CLAIM_WINDOW_SECS)
    };
    // Grader-container recovery beside the reclaim: a daemon
    // crash after a grader launch (or a failed cleanup)
    // leaves a persisted identity record under the workdir
    // root; reconcile exactly those containers before the
    // cycle acts. Live only — a dry cycle kills nothing.
    if dry_run.live()
        && let Some(agent) = &config.agent
    {
        crate::grader::reconcile_grader_containers(
            std::path::Path::new(&agent.workdir_root),
            &PodmanInspector,
        );
    }
    let reclaim_timer = metrics.timer(STAGE_RECLAIM);
    let reclaim = match reclaim_for_cycle(queue, now, dry_run, &PodmanInspector, &claim_window) {
        Ok(reclaim) => reclaim,
        Err(e) => {
            if let Some(reason) = crate::error::auth_rejection_reason(&e)
                .or_else(crate::error::take_auth_rejection)
                .or_else(|| auth_rejected.clone())
            {
                return Err(crate::error::auth_rejected_error(&reason));
            }
            return Err(e);
        }
    };
    drop(reclaim_timer);
    auth_stop(&mut auth_rejected)?;
    if dry_run.live() && (reclaim.queue_requeued > 0 || reclaim.queue_parked > 0) {
        eprintln!(
            "reclaimed {} stale locks ({} requeued, {} parked with unreconciled intent)",
            reclaim.queue_requeued + reclaim.queue_parked,
            reclaim.queue_requeued,
            reclaim.queue_parked
        );
    }
    if dry_run.live() && reclaim.queue_content_silence > 0 {
        eprintln!(
            "escalated {} locks with content unchanged for the reclaim window while heartbeating",
            reclaim.queue_content_silence
        );
    }
    if dry_run.live() && (reclaim.review_requeued > 0 || reclaim.review_parked > 0) {
        eprintln!(
            "reclaimed {} stale record locks ({} requeued, {} parked with unreconciled intent)",
            reclaim.review_requeued + reclaim.review_parked,
            reclaim.review_requeued,
            reclaim.review_parked
        );
    }
    if dry_run.live() && reclaim.review_content_silence > 0 {
        eprintln!(
            "escalated {} record locks with content unchanged for the reclaim window while heartbeating",
            reclaim.review_content_silence
        );
    }

    // The review queue posts triage comments (step 5,
    // comment-only stage): records whose decided action is
    // `comment`, through geectl's pull-request comment call. The
    // stage is off by default and runs only on its explicit
    // go-ahead (`review_comment_stage`); the driver refuses a
    // misordered stage. Like discovery, refresh, and classify,
    // this runs before the `report_only` return below — but
    // `report_only` suppresses it: the stage flags gate whether
    // it acts, `dry_run` gates whether it writes, and
    // `report_only` stops it from posting at all. A failure is
    // logged loudly and the run continues.
    // One effective config per stage: readiness, the timer
    // and execution judge the same flipped snapshot, so a
    // suppressed stage records no near-zero observation.
    action_budget.add_live_arms(&direct_live_arms(&github, &gitlab));
    let stage_config = acting_config(config, flipped_safe(config), broker_state);
    if stage_config.report_only && stage_config.review_comment_stage {
        eprintln!("review queue: comment stage skipped: report_only suppresses reviewer writes");
    }
    // The timer exists only when the stage is ready: a suppressed
    // stage records nothing, not a near-zero observation.
    let comment_timer =
        crate::review_queue::review_stage_ready(stage_config.as_ref(), ReviewStage::Comment)
            .unwrap_or(false)
            .then(|| metrics.timer(STAGE_REVIEW_COMMENT));
    verify_direct_canary_before_stage(
        stage_config.as_ref(),
        &github,
        &gitlab,
        &mut *queue,
        &action_budget,
        ReviewActionKind::Comment,
        ReviewStage::Comment,
    );
    auth_stop(&mut auth_rejected)?;
    match post_comments(
        stage_config.as_ref(),
        &own_filings,
        geectl_http,
        &mut *queue,
        review_ruleset_path,
        dry_run,
        &action_budget,
        Some(&freshness),
        now,
    ) {
        Ok(report) => {
            eprintln!(
                "review queue: comments posted for {} records, {} already posted, {} adopted from the server, {} planned (dry-run), {} prepared (audit), {} escalated, {} suppressed, {} skipped, {} not refreshed, {} cap-stopped, {} canary-stopped, {} failed {})",
                report.posted,
                report.skipped_unchanged,
                report.skipped_adopted,
                report.planned,
                report.prepared,
                report.escalated,
                report.suppressed,
                report.skipped,
                report.skipped_not_refreshed,
                report.cap_stopped,
                report.canary_stopped,
                report.failed,
                cap_tail(&action_budget, ReviewActionKind::Comment)
            );
            for instance in &report.instances {
                if let Some(error) = &instance.error {
                    auth_rejected =
                        auth_rejected.or_else(|| crate::error::auth_rejection_reason(error));
                    if instance.skipped {
                        eprintln!(
                            "review queue: {} {} skipped: {error}",
                            instance.alias, instance.backend
                        );
                    } else {
                        eprintln!(
                            "review queue: {} {} comment failed: {error}",
                            instance.alias, instance.backend
                        );
                    }
                }
            }
        }
        Err(e) => {
            note_ruleset_stage_failure(review_classification_out, review_ruleset_path, &e);
            auth_rejected =
                auth_rejected.or_else(|| crate::error::auth_rejection_reason(&e.to_string()));
            eprintln!("review queue comment stage failed: {e}");
        }
    }
    drop(comment_timer);
    run_direct_stage(
        stage_config.as_ref(),
        &github,
        &gitlab,
        &mut *queue,
        review_ruleset_path,
        dry_run,
        &action_budget,
        &freshness,
        now,
        false,
    );
    auth_stop(&mut auth_rejected)?;

    // The review queue requests changes (step 6, reject stage):
    // records whose decided action is `request-changes`, through
    // geectl's pull-request request-changes call. The stage is off
    // by default and runs only on its explicit go-ahead
    // (`review_request_changes_stage`, which needs the comment
    // stage on); the driver refuses a misordered stage. Like the
    // comment stage, this runs before the `report_only` return
    // below — but `report_only` suppresses it: the stage flags
    // gate whether it acts, `dry_run` gates whether it writes,
    // and `report_only` stops it from requesting changes at all.
    // A failure is logged loudly and the run continues.
    // The skip log fires only when the stage is otherwise ready:
    // the ordering check runs before the `report_only` check, so
    // a misordered stage (request-changes on, comment off) errors
    // in `request_changes` below instead of logging a skip it
    // never took. The comment stage needs no such gate: its
    // readiness can never Err (`earlier_on` is hardcoded true).
    let stage_config = acting_config(config, flipped_safe(config), broker_state);
    if stage_config.report_only
        && stage_config.review_request_changes_stage
        && review_stage_ready(stage_config.as_ref(), ReviewStage::RequestChanges).is_ok()
    {
        eprintln!(
            "review queue: request-changes stage skipped: report_only suppresses reviewer writes"
        );
    }
    let request_changes_timer =
        crate::review_queue::review_stage_ready(stage_config.as_ref(), ReviewStage::RequestChanges)
            .unwrap_or(false)
            .then(|| metrics.timer(STAGE_REVIEW_REQUEST_CHANGES));
    verify_direct_canary_before_stage(
        stage_config.as_ref(),
        &github,
        &gitlab,
        &mut *queue,
        &action_budget,
        ReviewActionKind::RequestChanges,
        ReviewStage::RequestChanges,
    );
    auth_stop(&mut auth_rejected)?;
    match request_changes(
        stage_config.as_ref(),
        &own_filings,
        geectl_http,
        &mut *queue,
        review_ruleset_path,
        dry_run,
        &action_budget,
        Some(&freshness),
        now,
    ) {
        Ok(report) => {
            eprintln!(
                "review queue: changes requested for {} records, {} already requested, {} already changes-requested on the server, {} planned (dry-run), {} prepared (audit), {} escalated, {} suppressed, {} skipped, {} not refreshed, {} cap-stopped, {} canary-stopped, {} failed {})",
                report.requested,
                report.skipped_unchanged,
                report.skipped_already_requested,
                report.planned,
                report.prepared,
                report.escalated,
                report.suppressed,
                report.skipped,
                report.skipped_not_refreshed,
                report.cap_stopped,
                report.canary_stopped,
                report.failed,
                cap_tail(&action_budget, ReviewActionKind::RequestChanges)
            );
            for instance in &report.instances {
                if let Some(error) = &instance.error {
                    auth_rejected =
                        auth_rejected.or_else(|| crate::error::auth_rejection_reason(error));
                    if instance.skipped {
                        eprintln!(
                            "review queue: {} {} skipped: {error}",
                            instance.alias, instance.backend
                        );
                    } else {
                        eprintln!(
                            "review queue: {} {} request-changes failed: {error}",
                            instance.alias, instance.backend
                        );
                    }
                }
            }
        }
        Err(e) => {
            note_ruleset_stage_failure(review_classification_out, review_ruleset_path, &e);
            auth_rejected =
                auth_rejected.or_else(|| crate::error::auth_rejection_reason(&e.to_string()));
            eprintln!("review queue request-changes stage failed: {e}");
        }
    }
    drop(request_changes_timer);
    run_direct_stage(
        stage_config.as_ref(),
        &github,
        &gitlab,
        &mut *queue,
        review_ruleset_path,
        dry_run,
        &action_budget,
        &freshness,
        now,
        true,
    );
    auth_stop(&mut auth_rejected)?;

    // The review queue starts trivial-fix grace periods (step 7,
    // accept stage): records whose decided action is
    // `accept-trivial`, through geectl's pull-request comment
    // call. The stage is off by default and runs only on its
    // explicit go-ahead (`review_accept_stage`, which needs the
    // comment and request-changes stages on); the driver refuses
    // a misordered stage. Like the comment stage, this runs
    // before the `report_only` return below — but `report_only`
    // suppresses it: the stage flags gate whether it acts,
    // `dry_run` gates whether it writes, and `report_only` stops
    // it from posting at all. A failure is logged loudly and the
    // run continues. The skip log fires only when the stage is
    // otherwise ready: the ordering check runs before the
    // `report_only` check, so a misordered stage errors in
    // `act_accept_trivial` below instead of logging a skip it
    // never took.
    let stage_config = acting_config(config, flipped_safe(config), broker_state);
    if stage_config.report_only
        && stage_config.review_accept_stage
        && review_stage_ready(stage_config.as_ref(), ReviewStage::Accept).is_ok()
    {
        eprintln!("review queue: accept stage skipped: report_only suppresses reviewer writes");
    }
    // Testing suppresses the accept stage like report-only:
    // starting a trivial-fix grace is a step toward an
    // auto-accept landing, and testing work must not land
    // anything. Comment/request-changes reviewer writes
    // still run in testing; the follow-up landing below is
    // suppressed the same way. Only a ready stage is
    // suppressed: a misordered stage still errors in
    // `act_accept_trivial` below, like report-only. Only
    // effective Testing suppresses: under dry-run the gate
    // is DryRun and testing has no effect
    // (`Testing::warn_if_dry_run`), so both stage previews
    // survive toggling it. One gate resolution judges both
    // stages.
    // A Live -> Testing flip published mid-cycle binds the
    // suppression too, like dispatch and the submitter: the
    // snapshot alone would land accept/follow-up writes
    // under the testing gate.
    let testing_gate = crate::live_gate::LiveGate::resolve(config, dry_run, testing.enabled())
        .is_testing()
        || flipped_testing(config);
    let accept_suppressed_testing = testing_gate
        && matches!(
            review_stage_ready(stage_config.as_ref(), ReviewStage::Accept),
            Ok(true)
        );
    if accept_suppressed_testing {
        eprintln!("review queue: accept stage skipped: testing suppresses accept");
    }
    let trivial_timer = (!accept_suppressed_testing
        && crate::review_queue::review_stage_ready(stage_config.as_ref(), ReviewStage::Accept)
            .unwrap_or(false))
    .then(|| metrics.timer(STAGE_REVIEW_TRIVIAL));
    match if accept_suppressed_testing {
        Ok(crate::review_queue::AcceptReport::default())
    } else {
        act_accept_trivial(
            stage_config.as_ref(),
            &own_filings,
            geectl_http,
            &mut *queue,
            review_ruleset_path,
            dry_run,
            &action_budget,
            Some(&freshness),
            now,
        )
    } {
        Ok(report) => {
            eprintln!(
                "review queue: grace periods started for {} records, {} comments posted, {} already posted, {} adopted from the server, {} escalated (tier unresolvable), {} planned (dry-run), {} prepared (audit), {} skipped, {} not refreshed, {} cap-stopped, {} canary-stopped, {} failed {})",
                report.graces_started,
                report.posted,
                report.skipped_unchanged,
                report.skipped_adopted,
                report.escalated,
                report.planned,
                report.prepared,
                report.skipped,
                report.skipped_not_refreshed,
                report.cap_stopped,
                report.canary_stopped,
                report.failed,
                cap_tail(&action_budget, ReviewActionKind::Accept)
            );
            for instance in &report.instances {
                if let Some(error) = &instance.error {
                    auth_rejected =
                        auth_rejected.or_else(|| crate::error::auth_rejection_reason(error));
                    if instance.skipped {
                        eprintln!(
                            "review queue: {} {} skipped: {error}",
                            instance.alias, instance.backend
                        );
                    } else {
                        eprintln!(
                            "review queue: {} {} accept failed: {error}",
                            instance.alias, instance.backend
                        );
                    }
                }
            }
        }
        Err(e) => {
            note_ruleset_stage_failure(review_classification_out, review_ruleset_path, &e);
            auth_rejected =
                auth_rejected.or_else(|| crate::error::auth_rejection_reason(&e.to_string()));
            eprintln!("review queue accept stage failed: {e}");
        }
    }
    drop(trivial_timer);
    auth_stop(&mut auth_rejected)?;

    // The follow-up stage (stage 7b): acts on records whose
    // trivial-fix grace expired, after a human approved the exact
    // reviewed revision — through geectl's working-copy `commit`.
    // Like the accept stage, this runs before the `report_only`
    // return below — but `report_only` suppresses it: the stage
    // flags gate whether it acts, `dry_run` gates whether it
    // writes, and `report_only` stops it from writing at all. A
    // failure is logged loudly and the run continues. The skip
    // log fires only when the stage is otherwise ready: the
    // ordering check runs before the `report_only` check, so a
    // misordered stage errors in `act_follow_up` below instead
    // of logging a skip it never took.
    let stage_config = acting_config(config, flipped_safe(config), broker_state);
    if stage_config.report_only
        && stage_config.review_follow_up_stage
        && review_stage_ready(stage_config.as_ref(), ReviewStage::FollowUp).is_ok()
    {
        eprintln!("review queue: follow-up stage skipped: report_only suppresses reviewer writes");
    }
    // Testing suppresses the follow-up landing like the
    // accept stage: a grace that started before testing (or
    // an approval granted during it) must not land a write
    // while testing work must not land anything. The grace
    // and approval stand for when testing turns off; the
    // exact-revision approval rechecks then. Only a ready
    // stage is suppressed: a misordered stage still errors
    // in `act_follow_up` below, like report-only. The same
    // effective-Testing gate as the accept stage judges
    // here, so the dry-run preview survives toggling
    // testing. The read-only reconcile pass after it still
    // runs. The flip is rechecked at this boundary: a
    // Live -> Testing flip landing during the accept stage
    // binds the follow-up landing, like a safe flip does
    // through the recomputed stage config.
    let follow_up_suppressed_testing = (testing_gate || flipped_testing(config))
        && matches!(
            review_stage_ready(stage_config.as_ref(), ReviewStage::FollowUp),
            Ok(true)
        );
    if follow_up_suppressed_testing {
        eprintln!("review queue: follow-up stage skipped: testing suppresses follow-up");
    }
    let followup_timer = (!follow_up_suppressed_testing
        && crate::review_queue::review_stage_ready(stage_config.as_ref(), ReviewStage::FollowUp)
            .unwrap_or(false))
    .then(|| metrics.timer(STAGE_REVIEW_FOLLOWUP));
    match if follow_up_suppressed_testing {
        Ok(crate::review_queue::FollowUpReport::default())
    } else {
        act_follow_up(
            stage_config.as_ref(),
            &own_filings,
            geectl_http,
            &mut *queue,
            review_ruleset_path,
            dry_run,
            &action_budget,
            Some(&freshness),
            now,
        )
    } {
        Ok(report) => {
            eprintln!(
                "review queue: follow-up writes landed for {} records, {} already followed up, {} awaiting approval, {} planned (dry-run), {} prepared (audit), {} skipped, {} not refreshed, {} escalated, {} cap-stopped, {} canary-stopped, {} failed {})",
                report.followed_up,
                report.skipped_unchanged,
                report.awaiting_approval,
                report.planned,
                report.prepared,
                report.skipped,
                report.skipped_not_refreshed,
                report.escalated,
                report.cap_stopped,
                report.canary_stopped,
                report.failed,
                cap_tail(&action_budget, ReviewActionKind::FollowUp)
            );
            for instance in &report.instances {
                if let Some(error) = &instance.error {
                    auth_rejected =
                        auth_rejected.or_else(|| crate::error::auth_rejection_reason(error));
                    if instance.skipped {
                        eprintln!(
                            "review queue: {} {} skipped: {error}",
                            instance.alias, instance.backend
                        );
                    } else {
                        eprintln!(
                            "review queue: {} {} follow-up failed: {error}",
                            instance.alias, instance.backend
                        );
                    }
                }
            }
        }
        Err(e) => {
            note_ruleset_stage_failure(review_classification_out, review_ruleset_path, &e);
            auth_rejected =
                auth_rejected.or_else(|| crate::error::auth_rejection_reason(&e.to_string()));
            eprintln!("review queue follow-up stage failed: {e}");
        }
    }
    drop(followup_timer);
    auth_stop(&mut auth_rejected)?;

    // The reconcile pass: parked records whose
    // follow-up intent is unreconciled get a server re-read before
    // dispatch, so a landed write records and clears instead of
    // waiting on a human, and a provably absent write requeues.
    // The pass only reads; it writes nothing to the forge. A
    // failure is logged loudly and the run continues.
    let stage_config = acting_config(config, flipped_safe(config), broker_state);
    if stage_config.report_only
        && stage_config.review_follow_up_stage
        && review_stage_ready(stage_config.as_ref(), ReviewStage::FollowUp).is_ok()
    {
        eprintln!("review queue: reconcile stage skipped: report_only suppresses reviewer writes");
    }
    let reconcile_timer =
        crate::review_queue::review_stage_ready(stage_config.as_ref(), ReviewStage::FollowUp)
            .unwrap_or(false)
            .then(|| metrics.timer(STAGE_RECONCILE));
    match reconcile_parked(
        stage_config.as_ref(),
        &own_filings,
        geectl_http,
        &mut *queue,
        dry_run,
    ) {
        Ok(report) => {
            eprintln!(
                "review queue: parked records reconciled: {} landed, {} requeued, {} inconclusive, {} skipped (forge down), {} planned (dry-run)",
                report.landed,
                report.requeued,
                report.inconclusive,
                report.skipped_down,
                report.planned
            );
            for instance in &report.instances {
                if let Some(error) = &instance.error {
                    auth_rejected =
                        auth_rejected.or_else(|| crate::error::auth_rejection_reason(error));
                    if instance.skipped {
                        eprintln!(
                            "review queue: {} {} skipped: {error}",
                            instance.alias, instance.backend
                        );
                    } else {
                        eprintln!(
                            "review queue: {} {} reconcile failed: {error}",
                            instance.alias, instance.backend
                        );
                    }
                }
            }
        }
        Err(e) => {
            auth_rejected =
                auth_rejected.or_else(|| crate::error::auth_rejection_reason(&e.to_string()));
            eprintln!("review queue reconcile stage failed: {e}");
        }
    }
    drop(reconcile_timer);
    auth_stop(&mut auth_rejected)?;

    // The report-only return below never reaches
    // `fold_collect_report`: merge the collect's save failure
    // into the local flag before the feed is created from it.
    merge_collect_save_failed(&mut save_failed, collect_report.as_ref());
    if config.report_only && dry_run.live() {
        // The unscoped report-only return never reaches the
        // submitter gate: hold recorded filings/forwards here.
        let (direct, forwards) = queue.drain_hold_pending(dry_run, filing_alias.as_deref());
        if direct + forwards > 0
            && let Err(e) = queue.save(dry_run)
        {
            eprintln!("report-only drain hold save failed: {e}");
            save_failed = true;
        }
    }
    let feed = config
        .report_only
        .then(|| crate::feed::FeedReport::report_only(entries, &coverage, save_failed));
    if let Some(mut report) = finish_observation(
        queue,
        &gateway,
        dry_run,
        feed,
        &mut save_failed,
        review_classification_out.clone(),
    )? {
        report.coverage = Some(coverage_health.clone());
        return Ok(report);
    }

    // The dispatcher drives the queued entries through the worker and
    // files submit requests to the devel projects. Dry-run (default
    // true) still applies: the worker logs the plan and the exact SR
    // payload and files nothing. The executor is the backend the
    // `agent:` section selects (`opencode` runs the worker
    // container, `muse` hands over through a handover file, `auto`
    // prefers opencode with fallback on backend-down) — and in live
    // mode without an `agent:` section, or with both backends down,
    // the entries refuse and escalate instead of filing (see
    // `executor_for_dispatch`).
    // Boundary recheck before dispatch: a safe flip during
    // discovery/collect/review binds dispatch and filing
    // through a kill-switch clone (gated skips preserve
    // intents; the submitter drain-holds), never the stale
    // live snapshot.
    // The original cycle snapshot: every later boundary
    // evaluates the flip against it, never against the
    // kill-switch clone dispatch may shadow `config` with —
    // the clone no longer may act, so `flipped_safe` on it
    // cannot detect the transition and the submitter
    // boundary diagnostic is lost.
    let cycle_config = config;
    let dispatch_config;
    // Updater trust, judged at this boundary against the
    // published restriction: a mid-cycle flip to human
    // dispatches and files nothing (entries queue and
    // report; review/incoming already ran under the real
    // config); a flip to audit dispatches and prepares,
    // holding every filing for the human click through
    // the testing hold below. The dispatch config is the
    // boundary clone either way, so dispatcher trust
    // reads (unknown re-spawn, updater holds) judge the
    // tightened surfaces, never the stale snapshot.
    let boundary_trust = broker_state.effective_trust(cycle_config.trust);
    let updater_audit = boundary_trust.updater == crate::config::TrustMode::Audit;
    let flipped_safe_now = flipped_safe(cycle_config);
    let config = if flipped_safe_now || boundary_trust.updater == crate::config::TrustMode::Human {
        if flipped_safe_now {
            eprintln!(
                "mode flipped safe mid-cycle ({}): dispatch and filing held this cycle",
                broker_state.gate().as_str()
            );
        } else {
            eprintln!("trust.updater is human: dispatch and filing held");
        }
        dispatch_config = drain_config(cycle_config, true, Some(broker_state)).into_owned();
        &dispatch_config
    } else {
        if flipped_testing(cycle_config) {
            eprintln!(
                "mode flipped to testing mid-cycle: dispatch stamps testing and filing is held; broker mutations stand"
            );
        }
        dispatch_config = drain_config(cycle_config, false, Some(broker_state)).into_owned();
        &dispatch_config
    };
    let executor = match executor_for_dispatch_with_state(config, queue, dry_run, now, broker_state)
    {
        Ok(executor) => executor,
        Err(e) => {
            if let Some(reason) = crate::error::take_auth_rejection() {
                return Err(crate::error::auth_rejected_error(&reason));
            }
            return Err(e);
        }
    };
    // The worker drives OBS through the gateway (geectl behind it);
    // the Factory collector keeps the SshObsClient (its public
    // reads are geectl calls, not freshcrab OBS logic). The gateway
    // also carries the Gitea client for the maintenance Gitea arm
    // (built above, before discovery, so own filings can key Gitea
    // filings by its URL); none configured means the Gitea arm
    // fails closed (see `maintenance_gitea_client`).
    // The dispatch gateway routes each filing through its entry's
    // instance client (one view per scannable instance from the
    // delta watch above); an instance with no client escalates
    // the filing instead of filing through the default client's
    // credentials. The Gitea client attaches to the default
    // instance's view only. With no scannable instances the
    // gateway is the single default client, and a tagged entry
    // fails closed instead of routing through it. The gateway
    // was built before collect above, so both halves resolve
    // through the same views.
    let worker = Worker::new(&gateway, executor.as_ref(), &config.home_project, dry_run)
        .with_metrics(metrics)
        .with_build_cycle_allowlist(config.build_cycle_allowlist.clone())
        .with_embargoed_packages(
            config
                .embargoed_packages()
                .into_iter()
                .map(str::to_string)
                .collect(),
        )
        .with_watch_scope(config.prepare_scope(ForgeKind::Obs))
        .with_daemon_grader(grader.as_ref())
        .with_spec_cleaner_runner(spec_cleaner.as_ref())
        .with_daemon_grader_enabled(
            crate::live_gate::MayAct::resolve(config, dry_run, testing.enabled()).live_run(),
        )
        .with_package_overrides(&config.package_overrides)
        .with_downgrade_overrides(&config.downgrade_overrides);
    // The dispatch gate reads the
    // store's review records plus live OBS reads. The reviewer
    // record is this run's fresh one when discovery produced
    // one: the gate reads it directly, not the stored copy
    // (dry-run persists only the shadow copy, and a save can
    // fail), so it never hands the gate the previous run's
    // buckets. The fresh record does not change mid-run.
    // The gate reads open OBS requests on the instance they live
    // on: the per-instance clients come from the delta watch's
    // enumeration, which covers the same instances discovery just
    // scanned. An instance with no client fails the gate closed
    // for its records (see `gate_input`), never reads on the
    // filing instance's client.
    let gate_instance_obs: std::collections::HashMap<
        String,
        &crate::credential_policy::SshObsClient<'_>,
    > = delta_obs
        .iter()
        .map(|(alias, (_url, obs))| (alias.clone(), obs))
        .collect();
    // The submitter runs after dispatch, on the same run: it files
    // on the filing instance, so the alias is cloned here before
    // the gate source takes it. Each filing and forward judges
    // under its own instance view's login — the submitter takes
    // no login argument, so no login can leak across instances.
    let submitter_filing_instance = filing_alias.clone();
    // The grouping pass below reuses this run's devel
    // resolutions instead of re-reading them; clone the map for
    // it before the gate source takes the original, and only
    // when the pass will actually consume them: a gate that
    // may not dispatch groups nothing, a dissolve-only pass
    // (grouping disabled, standing batches only) resolves no
    // devel projects, and a noted auth rejection skips the
    // pass outright — none of those cycles pays the clone.
    let grouping_may_run = crate::live_gate::LiveGate::resolve(
        config,
        dry_run,
        testing.enabled() || flipped_testing(cycle_config),
    )
    .may_dispatch()
        && (config.batch_min_size > 0
            || !queue.batches().is_empty()
            || queue.entries().iter().any(|e| e.batch_id.is_some()));
    let batch_devel_resolutions = if grouping_may_run
        && config.batch_min_size >= 2
        && !crate::error::auth_rejection_noted()
    {
        devel_resolutions.clone()
    } else {
        std::collections::BTreeMap::new()
    };
    let gate_source = PipelineGateSource::new(
        filing_obs,
        identities,
        discovery_for_gate(fresh_discovery),
        gate_instance_obs,
        filing_alias.clone(),
    )
    .with_listed_unknowns(if config.trust.unknown == crate::config::TrustMode::Agent {
        listed_before
    } else {
        std::collections::BTreeSet::new()
    })
    .with_devel_resolutions(devel_resolutions);
    // Batched coordinated-release grouping
    // (docs/batched-updates.md section 1): re-run each cycle
    // after discovery and before dispatch, so a release
    // discovered across several sweeps still groups and a
    // member that left eligibility leaves its batch. Members
    // are held from solo dispatch by the queue's dispatch view.
    // A gate that may not dispatch (kill switch, report-only)
    // groups nothing, and a noted auth rejection skips the pass
    // entirely — no mutation, no save, no credential presented.
    // The pass also runs with grouping disabled while any batch
    // record or member stamp stands, so disabling dissolves
    // regroupable batches and clears a dangling stamp instead
    // of holding its entry forever.
    //
    // Devel resolution is a tri-state and reads are spent once:
    // a standing member whose release key is unchanged resolves
    // from its batch record with no OBS read; the run's
    // `devel_resolutions` answer next (a recorded absence is
    // known-none, a missing key is a failed or unattempted
    // read); only a candidate version pair already at the
    // minimum spends a fresh read, cached per package for the
    // pass. A failed read is unknown, never known-none, so it
    // cannot dissolve a standing batch or release its members.
    if grouping_may_run {
        if crate::error::auth_rejection_noted() {
            eprintln!("batched updates: auth rejection noted; grouping skipped this cycle");
        } else {
            let candidates = crate::batch::candidate_packages(
                queue.entries(),
                config.batch_min_size as usize,
                &config.embargoed_packages(),
            );
            // Standing members resolve from their batch record:
            // the release key is already proven for the set, so
            // a steady batch costs no devel reads at all.
            let standing: std::collections::HashMap<String, String> = queue
                .batches()
                .iter()
                .filter(|batch| batch.regroupable())
                .flat_map(|batch| {
                    queue
                        .entries()
                        .iter()
                        .filter(move |entry| {
                            entry.batch_id.as_deref() == Some(batch.id.as_str())
                                && entry.factory_version == batch.factory_version
                                && entry.upstream_version == batch.upstream_version
                        })
                        .map(move |entry| (entry.package.clone(), batch.devel_project.clone()))
                })
                .collect();
            // `regroup_batches` memoizes this closure per
            // package, so each package resolves at most once
            // in the pass and no second cache is needed here.
            let report = queue.regroup_batches(
                config.batch_min_size,
                dry_run,
                &config.embargoed_packages(),
                |entry| {
                use crate::batch::DevelResolution;
                if let Some(devel_project) = standing.get(&entry.package) {
                    return DevelResolution::Resolved(devel_project.clone());
                }
                if let Some(resolved) = batch_devel_resolutions.get(&entry.package) {
                    return match resolved {
                        // The devel package name rides along:
                        // grouping records it in the batch
                        // residue, so a renamed member's branch
                        // package is known to occupancy even
                        // while it blocks unproven.
                        Some((project, package)) => DevelResolution::ResolvedNamed {
                            project: project.clone(),
                            package: package.clone(),
                        },
                        None => DevelResolution::KnownNone,
                    };
                }
                if !candidates.contains(&entry.package) {
                    return DevelResolution::KnownNone;
                }
                if crate::error::auth_rejection_noted() {
                    return DevelResolution::Unknown;
                }
                match crate::obs_gateway::ObsGateway::devel_project(
                    &gateway,
                    FACTORY_PROJECT,
                    &entry.package,
                ) {
                    Ok(Some((project, package))) => {
                        DevelResolution::ResolvedNamed { project, package }
                    }
                    Ok(None) => DevelResolution::KnownNone,
                    Err(e) => {
                        eprintln!(
                            "batched updates: devel lookup failed for {}: {e}; resolution unknown this cycle",
                            entry.package
                        );
                        DevelResolution::Unknown
                    }
                }
            });
            if report.changed {
                eprintln!(
                    "batched updates: {} batch(es) formed, {} dissolved, {} frozen on unknown devel, {} member(s) held",
                    report.formed, report.dissolved, report.frozen, report.members
                );
                if let Err(e) = queue.save(dry_run) {
                    eprintln!("batched updates: cannot save queue: {e}");
                    save_failed = true;
                }
            } else if report.frozen > 0 {
                eprintln!(
                    "batched updates: {} batch(es) frozen on unknown devel, {} member(s) held",
                    report.frozen, report.members
                );
            }
        }
    }
    let dispatcher = Dispatcher::new(
        &worker,
        config,
        dry_run,
        testing.enabled() || flipped_testing(cycle_config) || updater_audit,
        &gate_source,
    )
    .with_membership(maintained, &gateway)
    .with_down_set(down_set)
    .with_maintenance_gitea_alias(maintenance_gitea_alias)
    .with_filing_alias(filing_alias);
    let mut report = {
        let _dispatch_timer = metrics.timer(STAGE_DISPATCH);
        dispatcher
            .dispatch(&mut *queue, observer)
            .map_err(|e| format!("error: dispatch failed: {e}"))?
    };

    // Fold the collect report in: the collect ran before
    // dispatch, so its filings and escalations count in the run's
    // totals and the stdout JSON.
    if let Some(collect) = collect_report {
        fold_collect_report(&mut report, collect);
    }
    // The submitter queue: file the pending direct
    // filings the worker recorded, and evaluate the forward rules on
    // the review records. It runs after dispatch, and its counts fold
    // into the dispatch report before anything prints it.
    // The submitter fails the run loudly on an auth failure or
    // a failed queue save: a partial report must not fold into an
    // Ok pipeline report with a green exit.
    // The submitter boundary re-judges trust: a flip
    // during dispatch binds filing here (human drains
    // through the submitter's restricted token, audit
    // through the testing hold), and the submitter
    // config carries the tightened surfaces.
    let submitter_updater_audit =
        broker_state.effective_trust(cycle_config.trust).updater == crate::config::TrustMode::Audit;
    let submitter_config;
    let submitter_config_ref = if flipped_safe(cycle_config) {
        eprintln!(
            "mode flipped safe mid-cycle ({}): filing held this cycle",
            broker_state.gate().as_str()
        );
        submitter_config = drain_config(cycle_config, true, Some(broker_state)).into_owned();
        &submitter_config
    } else {
        if flipped_testing(cycle_config) {
            eprintln!(
                "mode flipped to testing mid-cycle: filing held this cycle; broker mutations stand"
            );
        }
        submitter_config = drain_config(cycle_config, false, Some(broker_state)).into_owned();
        &submitter_config
    };
    let submitter_report = crate::submitter::run_submitter_with_state(
        &mut *queue,
        &gateway,
        submitter_config_ref,
        submitter_filing_instance.as_deref(),
        dry_run,
        crate::live_gate::MayAct::resolve(
            cycle_config,
            dry_run,
            testing.enabled() || flipped_testing(cycle_config) || submitter_updater_audit,
        ),
        maintained,
        Some(broker_state),
    )
    .map_err(|e| format!("error: submitter failed: {e}"))?;
    fold_submitter_report(
        &mut report,
        &submitter_report,
        queue.cap_remaining(config.daily_sr_cap),
    );
    // The submitter recorded notifications after the dispatcher's
    // end-of-dispatch flush: flush them now. No save here — the
    // submitter saves every mutation itself (the direct phase
    // saves its outcomes, every forward mutation saves its
    // reviews, a filed forward saves the queue), so a second save
    // would persist nothing.
    queue.notifier().flush(dry_run);
    eprintln!(
        "dispatched {} package(s), filed {} SR(s), {} planned, {} skipped, {} cap-stopped, {} escalated, {} stuck, {} parked, {} held",
        report.dispatched,
        report.filed,
        report.planned,
        report.skipped,
        report.cap_stopped,
        report.escalated,
        report.stuck,
        report.parked,
        report.held
    );
    eprintln!(
        "submitter: filed {} direct + {} forward(s), {} planned, {} skipped, {} cap-stopped, {} held",
        submitter_report.direct_filed,
        submitter_report.forwards_filed,
        submitter_report.direct_planned + submitter_report.forwards_planned,
        submitter_report.direct_skipped + submitter_report.forwards_skipped,
        submitter_report.direct_cap_stopped + submitter_report.forwards_cap_stopped,
        submitter_report.direct_held + submitter_report.forwards_held
    );
    // The one-shot path prints this report and fails the run
    // on a save failure: the flag rides the stdout JSON so a
    // failed discovery, delta-watch, or collect save is visible,
    // not silent. The fold above already OR'd the collect's flag
    // in, so this ORs the discovery/delta flag without clobbering
    // it.
    report.save_failed |= save_failed;
    // The classification health rides the stdout JSON the
    // same way: a one-shot run whose ruleset failed to load
    // at any review stage must not print a healthy-looking
    // report with the failure only on stderr.
    report.review_classification = review_classification_out.clone();
    let json = serde_json::to_string_pretty(&report)
        .map_err(|e| format!("cannot serialize dispatch report: {e}"))?;
    Ok(PipelineReport {
        dispatched: report.dispatched,
        filed: report.filed,
        planned: report.planned,
        skipped: report.skipped,
        cap_stopped: report.cap_stopped,
        escalated: report.escalated,
        stuck: report.stuck,
        parked: report.parked,
        held: report.held,
        dispatch_by_forge: report.dispatch_by_forge,
        save_failed: report.save_failed,
        auth_rejected,
        coverage: Some(coverage_health),
        review_classification: review_classification_out.clone(),
        stdout_json: json,
    })
}

// Report-only suppresses actions, not observation of earlier submissions.
pub(crate) fn finish_observation(
    queue: &mut Queue,
    gateway: &dyn crate::obs_gateway::ObsGateway,
    dry_run: &DryRun,
    feed: Option<crate::feed::FeedReport>,
    save_failed: &mut bool,
    review_classification: Option<crate::api_dto::ReviewClassificationHealthDto>,
) -> Result<Option<PipelineReport>, String> {
    let Some(feed) = feed else {
        // Observation still reconciles and saves filing
        // outcomes on the acting path; only the feed report
        // is absent.
        reconcile_outcomes(queue, gateway, dry_run, save_failed)?;
        return Ok(None);
    };
    finish_feed_observation(
        queue,
        gateway,
        dry_run,
        feed,
        save_failed,
        review_classification,
    )
    .map(Some)
}

/// Reconcile filing outcomes and persist them, noting a save
/// failure on `save_failed`; a noted auth rejection stops the
/// run before the next credential-presenting stage.
pub(crate) fn reconcile_outcomes(
    queue: &mut Queue,
    gateway: &dyn crate::obs_gateway::ObsGateway,
    dry_run: &DryRun,
    save_failed: &mut bool,
) -> Result<(), String> {
    // Namespace match: live reconciles live outcomes, dry-run
    // reconciles the shadow preview; a mismatched store is left
    // alone rather than mutated into the wrong namespace.
    if queue.namespace_matches(dry_run)
        && queue.outcomes.reconcile(gateway, now_unix())
        && let Err(e) = queue.save(dry_run)
    {
        eprintln!("error: saving filing outcomes: {e}");
        *save_failed = true;
    }
    let mut auth_rejected = None;
    auth_stop(&mut auth_rejected)
}

/// [`finish_observation`] with a feed in hand: the report is
/// always produced, so the scoped report-only return needs no
/// missing-report case.
pub(crate) fn finish_feed_observation(
    queue: &mut Queue,
    gateway: &dyn crate::obs_gateway::ObsGateway,
    dry_run: &DryRun,
    mut feed: crate::feed::FeedReport,
    save_failed: &mut bool,
    review_classification: Option<crate::api_dto::ReviewClassificationHealthDto>,
) -> Result<PipelineReport, String> {
    reconcile_outcomes(queue, gateway, dry_run, save_failed)?;
    // The classification health rides the feed envelope:
    // a report-only one-shot whose ruleset failed to load
    // must not print a healthy-looking feed with the
    // failure only on stderr.
    feed.review_classification = review_classification.clone();
    feed.save_failed |= *save_failed;
    let json = serde_json::to_string_pretty(&feed)
        .map_err(|e| format!("cannot serialize report-only feed: {e}"))?;
    Ok(PipelineReport {
        dispatched: 0,
        filed: 0,
        planned: 0,
        skipped: 0,
        cap_stopped: 0,
        escalated: 0,
        stuck: 0,
        parked: 0,
        held: 0,
        dispatch_by_forge: std::collections::BTreeMap::new(),
        save_failed: feed.save_failed,
        auth_rejected: None,
        coverage: Some(
            crate::api_dto::CoverageHealthDto {
                verdict: match feed.coverage.verdict {
                    crate::feed::FeedCoverageVerdict::Complete => "complete".to_string(),
                    crate::feed::FeedCoverageVerdict::Partial => "partial".to_string(),
                },
                checked: feed.coverage.checked,
                scope_packages: feed.coverage.scope_packages,
                lost: feed.coverage.lost_sources.clone(),
                undetermined: feed.coverage.undetermined.clone(),
                failed: feed.coverage.failed.clone(),
                deliberate_skips: Vec::new(),
                warnings: feed.coverage.warnings.clone(),
                at: now_unix(),
            }
            .bounded(),
        ),
        review_classification,
        stdout_json: json,
    })
}

/// The acting identities reviewer discovery resolved per
/// instance: `(obs_login, gitea_login)`. Either side is None when
/// that arm has no credentials or its identity read failed.
pub type InstanceIdentities = std::collections::HashMap<String, (Option<String>, Option<String>)>;

/// A run's devel resolutions, per (instance alias, package): the
/// resolved (devel project, devel package), or None when the
/// package has no devel project.
pub(crate) type DevelCache = std::collections::HashMap<(String, String), Option<(String, String)>>;

/// Project-meta reads for an instance with no OBS arm:
/// every read fails, so reviewer discovery's detail lookups read
/// UNKNOWN instead of inventing a maintainer set. The OBS leg
/// itself already reads UNKNOWN without its arm; this stub only
/// covers the Gitea leg's meta-dependent detail reads.
pub(crate) struct NoMeta;

impl ProjectMetaRead for NoMeta {
    fn project_maintainers(
        &self,
        _project: &str,
        _memberships: &GroupMembershipCache,
    ) -> Result<std::collections::BTreeSet<String>, GeectlError> {
        Err(GeectlError::new(
            ErrorKind::ServerError,
            "no OBS arm on this instance: project meta unavailable",
        ))
    }

    fn project_has_scmsync(&self, _project: &str) -> Result<bool, GeectlError> {
        Err(GeectlError::new(
            ErrorKind::ServerError,
            "no OBS arm on this instance: project meta unavailable",
        ))
    }

    fn reviewers(&self, _project: &str, _package: &str) -> Result<Vec<String>, GeectlError> {
        Err(GeectlError::new(
            ErrorKind::ServerError,
            "no OBS arm on this instance: project meta unavailable",
        ))
    }
}

/// The stored form of one leg outcome at the persistence
/// boundary: the typed outcome, with the unknown reason's
/// newlines stripped so a hostile reason cannot forge lines in
/// the persisted record.
pub(crate) fn stored_leg(outcome: &LegOutcome) -> LegOutcome {
    match outcome {
        LegOutcome::Unknown(reason) => LegOutcome::Unknown(strip_newlines(reason)),
        leg => leg.clone(),
    }
}

/// The stored bucket items for a leg's summaries: the reference
/// plus the target package the gate matches on. The package comes
/// from the forge's split (`crate::ident::split_repository`): a
/// last-segment parse would store `c` for a retargeted `a/b/c`
/// target, and the gate would match it to the wrong package. An
/// unparsable target stores `""` — the existing fail-closed
/// encoding, which the gate matches to every package (see
/// `gate_input`), so an item whose target cannot be read never
/// files over silently.
pub(crate) fn bucket_items(
    forge: ForgeKind,
    summaries: &[geectl::pull_request::PullRequestSummary],
) -> Vec<ReviewerDiscoveryBucketItem> {
    summaries
        .iter()
        .map(|summary| ReviewerDiscoveryBucketItem {
            reference: summary.reference.to_string(),
            package: package_of_target(forge, &summary.target.repository).to_string(),
        })
        .collect()
}

/// The stored bucket items for a GitHub/GitLab leg's rows: the
/// reference plus the target package the gate matches on. The
/// package comes from the forge's split
/// (`crate::ident::split_repository`): a GitLab project path is
/// nested (`group/sub/project`), and the strict split would store
/// `""` for it — matching every package — instead of its project.
/// An unparsable target stores `""` — the existing fail-closed
/// encoding, which the gate matches to every package, so an item
/// whose target cannot be read never files over silently.
pub(crate) fn review_bucket_items(
    forge: ForgeKind,
    rows: &[ReviewRow],
) -> Vec<ReviewerDiscoveryBucketItem> {
    rows.iter()
        .map(|row| ReviewerDiscoveryBucketItem {
            reference: row.reference.clone(),
            package: package_of_target(forge, &row.target).to_string(),
        })
        .collect()
}

/// An explicit unknown reviewer-discovery entry for an instance
/// this run could not scan: empty buckets, all four legs UNKNOWN,
/// and the reason in `unknown_items`, so the dispatch gate fails
/// closed on it instead of reading the previous run's buckets —
/// or an empty list — as current.
pub(crate) fn unknown_discovery_instance(alias: &str, reason: &str) -> ReviewerDiscoveryInstance {
    // The alias is the stored key and stays as-is; the reason and
    // the rendered warning are stripped, so a hostile scan reason
    // cannot forge lines in the persisted record.
    let reason = strip_newlines(reason);
    ReviewerDiscoveryInstance {
        alias: alias.to_string(),
        user: String::new(),
        obs_leg: LegOutcome::Unknown(reason.to_string()),
        gitea_leg: LegOutcome::Unknown(reason.to_string()),
        github_leg: LegOutcome::Unknown(reason.to_string()),
        gitlab_leg: LegOutcome::Unknown(reason.to_string()),
        unknown_items: vec![StoredUnknownItem {
            handle: String::new(),
            reason: reason.to_string(),
        }],
        warnings: vec![format!(
            "reviewer discovery: {} skipped: {reason}",
            strip_newlines(alias)
        )],
        ..Default::default()
    }
}

/// What one discovery run produced for the dispatch gate: acting
/// identities, fresh record, save failure, the pre-run
/// unknown-items list (never post-merge, so a fresh unknown fails
/// once then is exempt), and devel resolutions to reuse.
pub(crate) struct ReviewerDiscoveryRun {
    pub(crate) identities: InstanceIdentities,
    pub(crate) fresh: Option<ReviewerDiscoveryRecord>,
    pub(crate) save_failed: bool,
    pub(crate) listed_before: std::collections::BTreeSet<(String, String)>,
    pub(crate) devel: std::collections::BTreeMap<String, Option<(String, String)>>,
}

impl ReviewerDiscoveryRun {
    /// An empty run: no identities, no record, nothing listed,
    /// no resolutions — what a failed enumeration returns.
    pub(crate) fn empty() -> Self {
        ReviewerDiscoveryRun {
            identities: InstanceIdentities::new(),
            fresh: None,
            save_failed: false,
            listed_before: std::collections::BTreeSet::new(),
            devel: std::collections::BTreeMap::new(),
        }
    }
}

/// Run reviewer discovery over every enumerated instance and
/// record the outcome. Legs are scoped to queued packages, decided
/// on the fetched detail target; an out-of-scope row still costs
/// its detail read. Budgets derive from queued-set size (ten rows
/// per name, at least 50; detail reads capped at eight times the
/// row cap, shared across all four legs), never
/// uncapped. The set is always built, so the pipeline never runs
/// unscoped; an unresolved devel name is recorded and that package
/// fails closed. A leg dropping an in-scope row at its cap reads
/// `Truncated` and warns. Returns acting identities and this run's
/// fresh record for the dispatch gate, which reads it from here,
/// not the stored copy. Scan entries sharing an alias merge into
/// one record; the scan is enumerated once and shared with the
/// delta watch. `github`/`gitlab` hold one source per configured
/// host; a listed forge without a token polls `NotConfigured` and
/// reads UNKNOWN.
#[allow(clippy::too_many_arguments)]
pub(crate) fn run_reviewer_discovery(
    geectl_http: &dyn geectl::http::HttpClient,
    github: &[GitHubSource<'_>],
    gitlab: &[GitLabSource<'_>],
    queue: &mut Queue,
    dry_run: &DryRun,
    scan: crate::review_queue::InstanceScan,
    filing_url: &str,
    queue_unresolved_devel_packages: &[String],
) -> ReviewerDiscoveryRun {
    run_reviewer_discovery_with(
        geectl_http,
        github,
        gitlab,
        queue,
        dry_run,
        scan,
        filing_url,
        queue_unresolved_devel_packages,
    )
}

/// The reviewer-discovery record the dispatch gate reads: this
/// run's fresh record, and nothing else. The gate reads it from
/// here, not the stored copy (dry-run persists only the shadow
/// copy, and a save can fail) — and when discovery produced no
/// fresh record (it failed this
/// run), the stored record is stale, never current: presenting it
/// as current would let the gate PROCEED on the previous run's
/// buckets after a total discovery failure. The gate fails closed
/// on None instead (see `gate_input`).
pub(crate) fn discovery_for_gate(
    fresh: Option<ReviewerDiscoveryRecord>,
) -> Option<ReviewerDiscoveryRecord> {
    fresh
}

/// The queued packages reviewer discovery is scoped to, plus the
/// filing-instance devel resolutions the scope read: the gate
/// reuses these instead of re-reading each queued package's devel
/// name on the filing instance (see `PipelineGateSource`).
/// `names` is the Factory name of every pending or in_progress
/// entry plus its devel package name; `unresolved` names the
/// queued packages whose devel name could not be resolved;
/// `devel` maps a Factory package name to its (devel project,
/// devel package) on the filing instance, for every package
/// whose devel name resolved.
pub(crate) struct QueuedPackageScope {
    pub(crate) names: std::collections::BTreeSet<String>,
    pub(crate) unresolved: Vec<String>,
    /// Factory package name -> its resolved devel (project,
    /// package), or None when Factory records no devel for it:
    /// a stable fact within the run, so the gate reuses it
    /// instead of re-reading the Factory meta for a package
    /// that has no devel project. Only a failed read stays
    /// unrecorded — it may be transient, so the gate retries.
    pub(crate) devel: std::collections::BTreeMap<String, Option<(String, String)>>,
}

/// The queued packages reviewer discovery is scoped to: the
/// Factory name of every pending or in_progress entry plus its
/// devel package name, resolved against the filing instance's
/// OBS. In_progress entries count because the dispatcher
/// resets stranded ones back to pending after discovery and
/// dispatches them in the same run: a scope built from pending()
/// alone would drop their contributor rows and let the gate
/// PROCEED over them.
/// The devel name matters because a contributor item for a queued
/// package targets the devel package, not the Factory name — a
/// filter on Factory names alone would drop it and let the gate
/// file over a contributor's submission. Returns the set plus the
/// queued names whose devel name could not be resolved: a
/// persistent devel failure fails closed only for the affected
/// package(s) — their names are recorded in the discovery record
/// and the gate CheckFaileds them — instead of discarding the
/// whole set and running unscoped, which truncates fail-closed on
/// busy instances and blocks every filing. A package with no
/// devel project contributes only its Factory name (there is no
/// devel name to miss), and a package with no default OBS client
/// contributes only its Factory name and is listed as unresolved.
/// An empty queue scopes to the empty set: no queued package
/// matches, so only rows with no parsable target (kept by design)
/// are classified.
pub(crate) fn queued_package_set(
    geectl_http: &dyn geectl::http::HttpClient,
    queue: &Queue,
    scan: &crate::review_queue::InstanceScan,
    filing_url: &str,
) -> QueuedPackageScope {
    // Pending entries plus in_progress ones: the dispatcher
    // resets stranded in_progress back to pending after discovery
    // and dispatches them in the same run. The set only widens the
    // filter, so including in_progress packages drops fewer rows —
    // the safe direction.
    let mut packages: std::collections::BTreeSet<String> = queue
        .entries()
        .iter()
        .filter(|entry| entry.status == "pending" || entry.status == "in_progress")
        .map(|entry| entry.package.clone())
        .collect();
    let mut devel: std::collections::BTreeMap<String, Option<(String, String)>> =
        std::collections::BTreeMap::new();
    if packages.is_empty() {
        return QueuedPackageScope {
            names: packages,
            unresolved: Vec::new(),
            devel,
        };
    }
    // The filing instance is where devel projects are resolved
    // (see `filing_obs_instance`, shared with the review queue's
    // admission set): the URL match first, the default alias as
    // fallback. Without either, every package is unresolved: the
    // set keeps only the Factory names, and the gate fails each
    // package closed on its own name instead of running unscoped.
    let mut unresolved: Vec<String> = Vec::new();
    let Some(default) = filing_obs_instance(scan, filing_url) else {
        unresolved.extend(packages.iter().cloned());
        return QueuedPackageScope {
            names: packages,
            unresolved,
            devel,
        };
    };
    let clients = instance_clients(geectl_http, default);
    let Some(obs) = clients.obs else {
        unresolved.extend(packages.iter().cloned());
        return QueuedPackageScope {
            names: packages,
            unresolved,
            devel,
        };
    };
    for package in packages.clone() {
        if crate::error::auth_rejection_noted() {
            unresolved.push(package);
            continue;
        }
        // A single failed devel read must not discard the whole
        // scope set. A package whose
        // devel name still cannot be resolved contributes only
        // its Factory name and is listed as unresolved — a
        // contributor item targeting the unknown devel name would
        // otherwise be silently dropped, so the gate fails that
        // package closed instead of filing over it.
        match devel_project_lookup(&obs, FACTORY_PROJECT, &package) {
            Ok(Some(record)) => {
                devel.insert(
                    package.clone(),
                    Some((record.project.clone(), record.package.clone())),
                );
                packages.insert(record.package);
            }
            Ok(None) => {
                devel.insert(package.clone(), None);
            }
            Err(_) => {
                unresolved.push(package);
            }
        }
    }
    QueuedPackageScope {
        names: packages,
        unresolved,
        devel,
    }
}

/// Resolve one package's devel project. No freshcrab-side
/// retry: geectl's HTTP client is the one retry layer, and a
/// failure past it falls back to unscoped discovery in the
/// caller instead of re-issuing inline.
pub(crate) fn devel_project_lookup(
    obs: &crate::credential_policy::SshObsClient,
    project: &str,
    package: &str,
) -> Result<Option<DevelRecord>, GeectlError> {
    obs.devel_project(project, package)
}

/// The discovery budgets for a scoped run over `set_len` queued
/// package names: the row cap allows ten rows per name (at least
/// the unscoped 50), and the detail budget is eight times the row
/// cap in total, shared across all four legs (GitHub spends one
/// read per uncached team ask; GitLab spends none).
/// The budgets are derived from the queued set size, never
/// uncapped: the reviewer-filtered list can still hold many rows
/// per name, and fetching the detail for each of them would
/// exhaust rate limits and stall dispatch.
pub(crate) fn scoped_discovery_budgets(set_len: usize) -> (usize, usize) {
    let rows = set_len.saturating_mul(10).max(50);
    (rows, rows.saturating_mul(8))
}

/// One direct source's polled rows for this run, shared across
/// alias groups: the listing, or its failure, and whether the
/// poll truncated (the list may omit open items).
pub(crate) struct PolledForgeRows {
    pub(crate) rows: Result<Vec<ReviewRow>, String>,
    pub(crate) truncated: bool,
}

/// Poll one direct source for this run's reviewer-discovery rows,
/// capped at the discovery row cap: the poll fetches at most the
/// rows the legs can keep. The rows are `ReviewRow`s built from
/// the polled items, so the classifiers read the asks off the
/// list instead of a per-row detail read — and the poll itself is
/// listing-only (`poll_listing`): discovery never reads a review
/// or check state, so it must not spend the detail budget on
/// enrichment. `None` when the forge is not configured: the
/// caller skips the arm and the leg stays `Known`. A poll failure
/// is kept as the listing error — the leg reads UNKNOWN from it,
/// never an empty list — and is logged loudly here, once per run:
/// the leg's own no-identity reason does not name why the poll
/// failed.
/// Poll one forge's rows for the reviewer-discovery legs, in
/// `scope`. The GitHub scope names the in-scope repos: the poll
/// admits only those before any fetch, so an out-of-scope repo
/// never spends page budget (its repos are known before fetch).
/// The GitLab scope stays broad: its targets arrive per row from
/// an instance-wide list, so its scope is checked per row in the
/// poll and per item in the legs instead.
pub(crate) fn poll_forge_rows<S: ForgeSource>(
    source: Option<&S>,
    scope: PollScope,
) -> Option<PolledForgeRows> {
    let source = source?;
    let polled = match source.poll_listing(&scope) {
        Ok(page) => PolledForgeRows {
            rows: Ok(page.items.iter().map(ReviewRow::from).collect()),
            truncated: page.truncated,
        },
        Err(error) => PolledForgeRows {
            rows: Err(error.to_string()),
            truncated: false,
        },
    };
    if let Err(reason) = &polled.rows {
        crate::error::note_possible_auth_rejection(reason);
        eprintln!(
            "reviewer discovery: {} poll failed: {reason}",
            source.kind().as_str()
        );
    }
    Some(polled)
}

/// One generic discovery-source builder: the GitHub and GitLab
/// builders are the same loop — one source per configured host,
/// first spelling wins, the host's own token variable — differing
/// only in the forge name, the token base, the default host, the
/// host normalizer, and the constructor. A host spelled twice in
/// `forges` (github:GHE.EXAMPLE.COM plus github:ghe.example.com/)
/// builds once: a doubled source would poll the host twice,
/// classify its rows twice, and spend the shared detail budget
/// twice.
pub(crate) fn discovery_sources_with<'a, S>(
    http: &'a dyn crate::http::HttpClient,
    config: &Config,
    read: &dyn Fn(&str) -> Option<String>,
    forge: ForgeKind,
    token_base: &str,
    default_host: &str,
    build: impl Fn(&'a dyn crate::http::HttpClient, &str, &str, Option<String>) -> S,
) -> Vec<S> {
    let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();
    let mut sources = Vec::new();
    for entry in config
        .forges
        .iter()
        .filter(|entry| entry.kind() == Some(forge))
    {
        let host = forge.normalize_host(&entry.instance);
        if !seen.insert(host.clone()) {
            continue;
        }
        let var = crate::sources::token_var_for_host(token_base, default_host, &host);
        let token = read(&var);
        sources.push(build(http, &entry.instance, &host, token));
    }
    sources
}

/// The GitHub sources reviewer discovery polls, when the config
/// lists GitHub forges: one source per configured host — a host
/// spelled twice in forges polls once, first spelling wins — on
/// its instance host, over that host's `github_repos` list. Empty
/// when no GitHub forge is configured: the legs stay at their
/// default `Known`, it is not an arm of this deployment. A listed
/// forge without a token still builds: its poll reads
/// `NotConfigured` and the leg reads UNKNOWN, never "nothing
/// pending". `read` is the token reader — production passes the
/// process environment — so tests pin the per-host variable with
/// a canned map instead of the process environment. The token is
/// the host's own variable:
/// the plain variable on the default host, the host-suffixed
/// variable otherwise — the same variable the daemon poll and the
/// credential reference read, so a second host never polls on the
/// plain token.
pub(crate) fn github_discovery_sources_with<'a>(
    http: &'a dyn crate::http::HttpClient,
    config: &Config,
    read: &dyn Fn(&str) -> Option<String>,
) -> Vec<GitHubSource<'a>> {
    discovery_sources_with(
        http,
        config,
        read,
        ForgeKind::GitHub,
        crate::sources::github::TOKEN_ENV,
        crate::sources::github::DEFAULT_HOST,
        |http, instance, host, token| {
            GitHubSource::new(http, instance, config.github_repos_for_host(host), token)
        },
    )
}

/// The GitLab sources reviewer discovery polls, when the config
/// lists GitLab forges: one source per configured host — a host
/// spelled twice in forges polls once, first spelling wins — on
/// its instance host. Empty when no GitLab forge is configured,
/// and a listed forge without a token still builds, like GitHub.
/// `read` is the token reader — production passes the process
/// environment — so tests pin the per-host variable with a canned
/// map instead of the process environment. The token is the
/// host's own variable, as for GitHub above.
pub(crate) fn gitlab_discovery_sources_with<'a>(
    http: &'a dyn crate::http::HttpClient,
    config: &Config,
    read: &dyn Fn(&str) -> Option<String>,
) -> Vec<GitLabSource<'a>> {
    discovery_sources_with(
        http,
        config,
        read,
        ForgeKind::GitLab,
        crate::sources::gitlab::TOKEN_ENV,
        crate::sources::gitlab::DEFAULT_HOST,
        |http, instance, _host, token| GitLabSource::new(http, instance, token),
    )
}

/// The repos a hoisted GitHub scope admits: the configured repos
/// whose package is queued, under GitHub's identity rule — a
/// repo spelled in another case is the queued package, the
/// same match discovery's `in_scope` reads
/// (`QueuedPackageMembership`), so mixed scope never silently
/// drops the case-variant repo before its rows can reach the
/// folding leg. A malformed entry (no slash, so no package
/// name) is kept: it names no package, so it cannot be proven
/// out of scope.
pub(crate) fn github_scope_repositories(
    repos: &[String],
    packages: &std::collections::BTreeSet<String>,
) -> Vec<String> {
    let scope = QueuedPackageMembership::prepare(ForgeKind::GitHub, packages);
    repos
        .iter()
        .filter(|repo| scope.matches(repo))
        .cloned()
        .collect()
}

/// One poll pass over a direct forge's hosts: the GitHub and
/// GitLab polls are the same map — each host's source polls its
/// own rows under its own scope — so the source list, the host
/// reader, and the scope are the only things that differ. Empty
/// when the group list is empty: no groups means no discovery
/// run at all.
pub(crate) fn poll_direct_forge_hosts<S: ForgeSource>(
    sources: &[S],
    groups_empty: bool,
    host: impl Fn(&S) -> &str,
    scope: impl Fn(&S) -> PollScope,
) -> Vec<(String, PolledForgeRows)> {
    if groups_empty {
        return Vec::new();
    }
    let mut polls = Vec::new();
    for source in sources {
        if crate::error::auth_rejection_noted() {
            // The host is not polled, but its leg still reads
            // UNKNOWN from the listing error: dropping the host
            // would leave its leg absent, and an absent leg
            // reads Known in the completeness judgment.
            polls.push((
                host(source).to_string(),
                PolledForgeRows {
                    rows: Err(crate::error::auth_guard_error().to_string()),
                    truncated: false,
                },
            ));
            continue;
        }
        polls.push((
            host(source).to_string(),
            poll_forge_rows(Some(source), scope(source)).expect("a built source always polls"),
        ));
    }
    polls
}

/// The primary host, whose legs stay the run's single leg fields:
/// the default host when one is configured, else the first
/// configured host. The legs stay put when the primary is the
/// host the first-entry-only source read — the default host listed
/// first for its forge, or the first entry for the forge when no
/// default host is configured.
pub(crate) fn primary_direct_forge_host<S>(
    sources: &[S],
    default_host: &str,
    host: impl Fn(&S) -> &str,
) -> Option<String> {
    sources
        .iter()
        .find(|source| host(source) == default_host)
        .or_else(|| sources.first())
        .map(|source| host(source).to_string())
}

/// One per-host direct-source leg driver: the GitHub and GitLab
/// arms are the same loop — find the host's source, classify its
/// polled rows through `discover_leg`, upgrade a truncated Known
/// leg, fold the unknown items and warnings into the run, bucket
/// the rows, and promote the primary host's leg onto the run. The
/// arms differ only in the forge, the identity accessor, and the
/// classifier, so those are parameters; `host_of` reads a source's
/// host, which the `ForgeSource` trait does not carry.
#[allow(clippy::too_many_arguments)]
pub(crate) fn run_direct_forge_legs<S, H, I, C>(
    forge: ForgeKind,
    display: &str,
    polls: &[(String, PolledForgeRows)],
    sources: &[S],
    primary: &Option<String>,
    row_limit: usize,
    scope: &QueuedPackageMembership,
    discovery: &mut ReviewerDiscovery,
    legs: &mut std::collections::BTreeMap<String, LegOutcome>,
    buckets: &mut std::collections::BTreeMap<String, Vec<ReviewerDiscoveryBucketItem>>,
    host_of: H,
    identity: I,
    mut classify: C,
) where
    H: Fn(&S) -> &str,
    I: Fn(&S) -> Option<String>,
    C: FnMut(&S, &str, &ReviewRow, &mut ReviewerDiscovery),
{
    for (host, polled) in polls {
        if crate::error::auth_rejection_noted() {
            // The host's rows are never classified: its leg reads
            // UNKNOWN in the per-host map (and on the primary
            // field), never absent-and-therefore-Known, so a
            // complete-poll retirement cannot run over a host
            // the break never reached.
            let reason = crate::error::auth_guard_error().to_string();
            discovery.warnings.push(format!(
                "WARNING: {display} reviewer-discovery leg UNKNOWN on {}: {reason}",
                strip_newlines(host)
            ));
            let leg = LegOutcome::Unknown(reason);
            if Some(host) == primary.as_ref() {
                discovery.set_leg_for(forge, leg.clone());
                discovery.set_bucket_rows_for(forge, Vec::new());
            }
            legs.insert(strip_newlines(host), stored_leg(&leg));
            buckets.insert(strip_newlines(host), Vec::new());
            continue;
        }
        let Some(source) = sources.iter().find(|source| host_of(source) == host) else {
            continue;
        };
        let host_user = identity(source);
        let mut leg_discovery = ReviewerDiscovery::default();
        let mut leg = discover_leg(
            || polled.rows.clone(),
            forge.as_str(),
            display,
            Some(host.as_str()),
            host_user.as_deref(),
            row_limit,
            Some(scope),
            forge,
            &mut leg_discovery,
            &mut |acting_user, row, leg_discovery| {
                classify(source, acting_user, row, leg_discovery);
            },
        );
        if polled.truncated && matches!(leg, LegOutcome::Known) {
            let shown = polled.rows.as_ref().map(|rows| rows.len()).unwrap_or(0);
            leg = LegOutcome::Truncated { shown };
            leg_discovery.warnings.push(format!(
                "WARNING: {} reviewer-discovery leg truncated on {}: poll truncated: more items may exist",
                forge.as_str(),
                strip_newlines(host)
            ));
        }
        // The per-host unknown items, warnings and seen handles
        // join the group's own: completeness is judged on the run
        // as a whole, the daemon surfaces every host's warning,
        // and the durable unknown-items list prunes against every
        // host's seen rows — a per-host seen set dropped here
        // would leave its listed unknowns unprunable.
        discovery
            .unknown_items
            .append(&mut leg_discovery.unknown_items);
        discovery.warnings.append(&mut leg_discovery.warnings);
        discovery
            .seen_handles
            .append(&mut leg_discovery.seen_handles);
        let bucket_items = review_bucket_items(forge, leg_discovery.bucket_rows_for(forge));
        if Some(host) == primary.as_ref() {
            discovery.set_leg_for(forge, leg.clone());
            let rows = leg_discovery.take_bucket_rows_for(forge);
            discovery.set_bucket_rows_for(forge, rows);
        }
        legs.insert(strip_newlines(host), stored_leg(&leg));
        buckets.insert(strip_newlines(host), bucket_items);
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn run_reviewer_discovery_with(
    geectl_http: &dyn geectl::http::HttpClient,
    github: &[GitHubSource<'_>],
    gitlab: &[GitLabSource<'_>],
    queue: &mut Queue,
    dry_run: &DryRun,
    scan: crate::review_queue::InstanceScan,
    filing_url: &str,
    queue_unresolved_devel_packages: &[String],
) -> ReviewerDiscoveryRun {
    // The listed-unknown keys as of BEFORE this run's discovery:
    // the run merges its fresh unknowns into the queue below, so a
    // snapshot taken after would already list them and the gate
    // would never fail a fresh unknown closed. The gate reads this
    // snapshot, so a fresh stable unknown fails once and is exempt
    // from the next run on; a transient unknown is never listed
    // and keeps failing until it is reclassified.
    // (alias, key) pairs: the key string alone collides
    // across instances when aliases contain `:` (see
    // `UnknownItemRecord`), so the gate compares the owner
    // exactly instead of matching bare keys.
    let listed_before: std::collections::BTreeSet<(String, String)> = queue
        .unknown_items()
        .iter()
        .map(|item| (item.alias.clone(), item.key.clone()))
        .collect();
    let mut identities = InstanceIdentities::new();
    let mut instances = Vec::new();
    // Scope the legs to the queued packages (Factory name plus
    // devel name): on a busy instance the open set holds far more
    // requests than the fixed budgets cover, so the legs truncate
    // and the gate fails closed on every package, every run,
    // forever. Scoped, the queue bounds the work — but the budgets
    // are derived from the queued set size, never uncapped: the
    // search returns the reviewer's queue, and fetching the detail
    // (show plus maintainer and team reads) for each of them would
    // exhaust rate limits and stall dispatch. Each queued name can
    // draw several open
    // requests, so the row cap allows ten rows per name (at
    // least the unscoped 50); the detail budget is eight times
    // the row cap in total, shared across all four legs.
    // A leg dropping
    // any row at its cap still reads Truncated and warns loudly,
    // never silently drops rows: a dropped tail row is unproven,
    // its summary may predate a retarget into scope. Unscoped
    // (the set could not be built), the fixed 50-row / 10-lookup
    // budgets apply as before.
    let QueuedPackageScope {
        names: packages,
        unresolved: mut unresolved_devel_packages,
        devel,
    } = queued_package_set(geectl_http, queue, &scan, filing_url);
    // The review queue resolves the same devel names against the
    // same filing instance for admission (see
    // `queued_repositories`): a package unresolved there is
    // unresolved for the gate even when this path's own read
    // succeeded — the two resolutions retry differently, so a
    // flaky read can fail on one and succeed on the other, and a
    // success here does not prove the queue admitted the
    // submission. The record carries the union, so the gate
    // fails each affected package closed.
    for name in queue_unresolved_devel_packages {
        if !unresolved_devel_packages.contains(name) {
            unresolved_devel_packages.push(name.clone());
        }
    }
    unresolved_devel_packages.sort();
    if !unresolved_devel_packages.is_empty() {
        eprintln!(
            "reviewer discovery: devel name unresolved for {}; the gate fails those packages closed",
            unresolved_devel_packages
                .iter()
                .map(|name| strip_newlines(name))
                .collect::<Vec<_>>()
                .join(", ")
        );
    }
    let (row_limit, max_detail_lookups) = scoped_discovery_budgets(packages.len());
    // One logical instance per alias: the default scan yields two
    // entries both aliased `default` (the OBS default URL and the
    // Gitea default URL, deduped by URL only), and two entries
    // sharing an alias must not collide in the alias-keyed maps.
    // Alias is documented as not-identity, so the entries merge
    // by alias: the OBS leg runs on the entry carrying OBS
    // credentials, the Gitea leg on the entry carrying Gitea
    // credentials, and the merged record carries all four legs.
    // Without the merge the second entry's identity overwrites
    // the first in `identities`, and the gate's filing filter
    // matches both records — each UNKNOWN on its missing arm —
    // so every package fails closed in the default dual-forge
    // config and dispatch skips everything.
    let mut groups: Vec<(String, Vec<&crate::review_queue::Instance>)> = Vec::new();
    for instance in &scan.instances {
        match groups
            .iter_mut()
            .find(|(alias, _)| alias == &instance.alias)
        {
            Some((_, members)) => members.push(instance),
            None => groups.push((instance.alias.clone(), vec![instance])),
        }
    }
    // The GitHub/GitLab arms poll once per host per run, not once
    // per alias group: every group classifies each host's rows,
    // and the GitHub team membership cache is shared across
    // groups. No poll when there is no group to classify for.
    // Each host's poll knows its repos before fetching, and the
    // packages scope is computed before the poll: repos whose name
    // is outside the queued set are named out of the poll's scope,
    // so an out-of-scope repo is never read — its pages stay in
    // the shared budget for the repos that are in scope. The legs
    // still check scope per row: the GitLab list cannot be
    // pre-filtered, and the shared leg driver applies the same
    // check to every arm. An empty filter leaves the poll broad
    // (a scope naming no repository admits every repository), so
    // a run with no queued package in any configured repo polls
    // as before and the legs drop the rows per item.
    // The row cap bounds each host's listing the way it bounds
    // each leg today; the detail budget is the one shared budget
    // — the `lookups` counter in the group loop below spans
    // hosts, so a host cannot spend past it and leave a later
    // host unproven.
    let github_polls: Vec<(String, PolledForgeRows)> = poll_direct_forge_hosts(
        github,
        groups.is_empty(),
        |source| source.host(),
        |source| PollScope {
            repositories: github_scope_repositories(source.repos(), &packages),
            limit: Some(row_limit),
            admit_none: false,
        },
    );
    let gitlab_polls: Vec<(String, PolledForgeRows)> = poll_direct_forge_hosts(
        gitlab,
        groups.is_empty(),
        |source| source.host(),
        |_source| PollScope {
            repositories: Vec::new(),
            limit: Some(row_limit),
            admit_none: false,
        },
    );
    // The single leg fields stay the primary host's legs: the
    // default host when one is configured, else the first
    // configured host. The legs stay put when the primary is
    // the host the first-entry-only source read — the default
    // host listed first for its forge, or the first entry for
    // the forge when no default host is configured.
    let github_primary =
        primary_direct_forge_host(github, crate::sources::github::DEFAULT_HOST, |source| {
            source.host()
        });
    let gitlab_primary =
        primary_direct_forge_host(gitlab, crate::sources::gitlab::DEFAULT_HOST, |source| {
            source.host()
        });
    for (alias, members) in &groups {
        if crate::error::auth_rejection_noted() {
            // The instance is never scanned: record it UNKNOWN
            // explicitly, like the no-identity skip below —
            // dropping it would leave the previous run's buckets
            // standing as if they were current, and no
            // unknown-items merge runs for it, so nothing
            // retires on the unscanned poll.
            identities.insert(alias.clone(), (None, None));
            instances.push(unknown_discovery_instance(
                alias,
                &crate::error::auth_guard_error().to_string(),
            ));
            continue;
        }
        // One client per arm, and one acting login per arm: the
        // OBS leg drops the OBS identity's own items, the Gitea
        // leg the Gitea identity's — a single login for both legs
        // misattributes split logins. An arm without credentials
        // is not a failure — its leg reads UNKNOWN from the search
        // error, never "nothing pending". Each arm is built from
        // the first member carrying credentials for it, so the OBS
        // leg reads on the OBS URL and the Gitea leg on the Gitea
        // URL, never both on one entry's URL. The GitHub/GitLab
        // arms are not built from members: their sources are
        // single-instance for the run, and their identities come
        // from the sources' identity reads (the poll that listed
        // this run's rows).
        let mut obs = None;
        let mut gitea = None;
        for entry in members {
            let clients = instance_clients(geectl_http, entry);
            if obs.is_none() {
                obs = clients.obs;
            }
            if gitea.is_none() {
                gitea = clients.gitea;
            }
            if obs.is_some() && gitea.is_some() {
                break;
            }
        }
        let obs_client = crate::credential_policy::SshPullRequestClient::new(obs.as_ref(), None);
        let gitea_client =
            crate::credential_policy::SshPullRequestClient::new(None, gitea.as_ref());
        let obs_user = members
            .iter()
            .find(|entry| entry.obs_credentials.is_some())
            .and_then(|entry| acting_login(&obs_client, PullRequestBackend::Obs, entry));
        let gitea_user = members
            .iter()
            .find(|entry| entry.gitea_credentials.is_some())
            .and_then(|entry| acting_login(&gitea_client, PullRequestBackend::Gitea, entry));
        let github_user = github.iter().find_map(|source| source.identity_login());
        let gitlab_user = gitlab.iter().find_map(|source| source.identity_username());
        identities.insert(alias.clone(), (obs_user.clone(), gitea_user.clone()));
        let Some(user) = obs_user
            .clone()
            .or(gitea_user.clone())
            .or(github_user.clone())
            .or(gitlab_user.clone())
        else {
            // No acting identity: own items cannot be dropped, so
            // the buckets would be meaningless — record the miss
            // loudly and skip the instance, never an empty list.
            // The miss is recorded as an explicit unknown entry:
            // dropping the instance would leave the previous run's
            // buckets standing as if they were current.
            eprintln!(
                "reviewer discovery: {} skipped: no acting identity on any arm",
                strip_newlines(alias)
            );
            instances.push(unknown_discovery_instance(
                alias,
                "no acting identity on any arm",
            ));
            continue;
        };
        let no_meta = NoMeta;
        let meta: &dyn ProjectMetaRead = match &obs {
            Some(obs) => obs,
            None => &no_meta,
        };
        // One detail budget across all four legs: the GitHub
        // classifier's team-membership reads draw from the same
        // counter the OBS/Gitea classifiers do, so the run never
        // spends past the derived budget on any leg.
        let mut lookups = 0usize;
        let mut discovery: ReviewerDiscovery = reviewer_discovery_split(
            &obs_client,
            &gitea_client,
            meta,
            obs_user.as_deref(),
            gitea_user.as_deref(),
            row_limit,
            max_detail_lookups,
            &mut lookups,
            Some(&packages),
        );
        // The GitHub/GitLab arms run alongside the OBS/Gitea arms
        // on the same shared budget, over the rows polled once
        // per host for the run. A forge with no source is not an
        // arm of this deployment: its leg stays at the default
        // `Known`, it is never read as a failure. A listed forge
        // whose poll failed has no identity, so its leg reads
        // UNKNOWN from the driver, never an empty list — the poll
        // failure itself was already logged loudly when it was
        // polled. A truncated poll reads `Truncated`, never a
        // complete list the poll never saw.
        // One arm per configured GitHub host: each host's rows
        // classify against that host's repos and identity. The
        // primary host's leg and buckets stay on the single
        // fields so existing consumers do not move; every host's
        // leg and buckets also land on the per-host maps below.
        let mut github_legs: std::collections::BTreeMap<String, LegOutcome> =
            std::collections::BTreeMap::new();
        let mut github_buckets: std::collections::BTreeMap<
            String,
            Vec<ReviewerDiscoveryBucketItem>,
        > = std::collections::BTreeMap::new();
        let github_scope = QueuedPackageMembership::prepare(ForgeKind::GitHub, &packages);
        run_direct_forge_legs(
            ForgeKind::GitHub,
            "GitHub",
            &github_polls,
            github,
            &github_primary,
            row_limit,
            &github_scope,
            &mut discovery,
            &mut github_legs,
            &mut github_buckets,
            |source| source.host(),
            |source| source.identity_login(),
            |source, acting_user, row, leg_discovery| {
                classify_github(
                    source,
                    acting_user,
                    row,
                    &mut lookups,
                    max_detail_lookups,
                    Some(&github_scope),
                    leg_discovery,
                );
            },
        );
        // One arm per configured GitLab host, as for GitHub above.
        let mut gitlab_legs: std::collections::BTreeMap<String, LegOutcome> =
            std::collections::BTreeMap::new();
        let mut gitlab_buckets: std::collections::BTreeMap<
            String,
            Vec<ReviewerDiscoveryBucketItem>,
        > = std::collections::BTreeMap::new();
        let gitlab_scope = QueuedPackageMembership::prepare(ForgeKind::GitLab, &packages);
        run_direct_forge_legs(
            ForgeKind::GitLab,
            "GitLab",
            &gitlab_polls,
            gitlab,
            &gitlab_primary,
            row_limit,
            &gitlab_scope,
            &mut discovery,
            &mut gitlab_legs,
            &mut gitlab_buckets,
            |source| source.host(),
            |source| source.identity_username(),
            |_source, acting_user, row, leg_discovery| {
                classify_gitlab(acting_user, row, Some(&gitlab_scope), leg_discovery);
            },
        );
        discovery.user = user.clone();
        // Merge this run's unknowns into the durable list: only
        // stably unclassifiable items list; a listed item is a
        // known-unknown, never retried blindly, and exempt at the
        // gate only while its current reason stays stable. The
        // merge runs before the record save below, so the list
        // persists in the same save. Retirement reads the poll's
        // completeness for this instance: every leg Known,
        // including every per-host leg — only a complete poll
        // proves a listed item closed (see
        // `Queue::merge_unknown_items`).
        let poll_complete = discovery.obs_leg.is_known()
            && discovery.gitea_leg.is_known()
            && discovery.github_leg.is_known()
            && discovery.gitlab_leg.is_known()
            && github_legs.values().all(|leg| leg.is_known())
            && gitlab_legs.values().all(|leg| leg.is_known());
        let (added, removed) = queue.merge_unknown_items(
            alias,
            &discovery.unknown_items,
            &discovery.seen_handles,
            poll_complete,
            &now_iso(),
            dry_run,
        );
        if added > 0 || removed > 0 {
            eprintln!(
                "reviewer discovery: {} unknown items list: {} added, {} removed",
                strip_newlines(alias),
                added,
                removed
            );
        }
        // The stored record is the single completeness judgment:
        // the four legs and the per-host maps are typed outcomes,
        // so `is_complete` over the record sees a secondary host
        // fail the way it sees a primary leg fail — no second
        // judgment from string spellings.
        let record = ReviewerDiscoveryInstance {
            alias: alias.clone(),
            user,
            obs_leg: stored_leg(&discovery.obs_leg),
            gitea_leg: stored_leg(&discovery.gitea_leg),
            github_leg: stored_leg(&discovery.github_leg),
            gitlab_leg: stored_leg(&discovery.gitlab_leg),
            bucket_a: bucket_items(ForgeKind::Obs, &discovery.bucket_a),
            bucket_b: bucket_items(ForgeKind::Obs, &discovery.bucket_b),
            bucket_c: bucket_items(ForgeKind::Gitea, &discovery.bucket_c),
            bucket_github: review_bucket_items(ForgeKind::GitHub, &discovery.bucket_github),
            bucket_gitlab: review_bucket_items(ForgeKind::GitLab, &discovery.bucket_gitlab),
            github_legs,
            gitlab_legs,
            bucket_github_by_host: github_buckets,
            bucket_gitlab_by_host: gitlab_buckets,
            unknown_items: discovery
                .unknown_items
                .iter()
                .map(|item| StoredUnknownItem {
                    handle: strip_newlines(&item.handle),
                    reason: strip_newlines(&item.reason),
                })
                .collect(),
            warnings: discovery
                .warnings
                .iter()
                .map(|warning| strip_newlines(warning))
                .collect(),
        };
        discovery.note_auth_rejections();
        let complete = record.is_complete();
        // The warnings already carry their own `WARNING: `
        // prefix — no second one — and the leg reasons are
        // forge-influenced, so every line is stripped.
        for warning in &discovery.warnings {
            eprintln!(
                "reviewer discovery: {} {}",
                strip_newlines(alias),
                strip_newlines(warning)
            );
        }
        for item in &discovery.unknown_items {
            eprintln!(
                "reviewer discovery: {} unknown item {}: {}",
                strip_newlines(alias),
                strip_newlines(&item.handle),
                strip_newlines(&item.reason)
            );
        }
        eprintln!(
            "reviewer discovery: {} obs={} gitea={} github={} gitlab={} buckets A={} B={} C={} github={} gitlab={} unknown={} complete={complete}",
            strip_newlines(alias),
            strip_newlines(&discovery.obs_leg.to_string()),
            strip_newlines(&discovery.gitea_leg.to_string()),
            strip_newlines(&discovery.github_leg.to_string()),
            strip_newlines(&discovery.gitlab_leg.to_string()),
            discovery.bucket_a.len(),
            discovery.bucket_b.len(),
            discovery.bucket_c.len(),
            discovery.bucket_github.len(),
            discovery.bucket_gitlab.len(),
            discovery.unknown_items.len(),
        );
        if !complete {
            eprintln!(
                "reviewer discovery: {} incomplete: nothing pending cannot be read from this run",
                strip_newlines(alias)
            );
        }
        instances.push(record);
    }
    for entry in &scan.unscannable {
        let (alias, reason) = (&entry.alias, &entry.reason);
        crate::error::note_possible_auth_rejection(reason);
        eprintln!(
            "reviewer discovery: instance {} unscannable: {}",
            strip_newlines(alias),
            strip_newlines(reason)
        );
        // An unscannable entry for an alias the merged record
        // already covers folds into that record's warnings
        // instead of a second record for the same alias: the
        // gate's filing filter matches by alias, so a duplicate
        // record would fail the same instance closed twice — and
        // a misconfigured arm on one URL must not hide the other
        // URL's known legs. The folded reason keeps the
        // misconfiguration loud; the record's own UNKNOWN leg
        // already fails the gate closed for it.
        match instances
            .iter_mut()
            .find(|instance| instance.alias == *alias)
        {
            Some(record) => record.warnings.push(format!(
                "reviewer discovery: {} unscannable: {}",
                strip_newlines(alias),
                strip_newlines(reason)
            )),
            None => instances.push(unknown_discovery_instance(
                alias,
                &format!("unscannable: {}", strip_newlines(reason)),
            )),
        }
    }
    // The filing instance's URL and the alias its unknown leg
    // takes when no enumerated instance matches it. The
    // carry-forward below must not duplicate the synthetic leg,
    // so the alias is computed here, before it. When the filing
    // URL is production the alias stays "production", the shape
    // the gate has always scoped in; otherwise the filing
    // instance IS the default, at the effective URL.
    let synthetic_filing_alias =
        filing_alias_for(&scan.instances, filing_url).unwrap_or_else(|| {
            if geectl::auth::same_api_url(filing_url, geectl::obs::OBS_API_BASE).unwrap_or(false) {
                "production".to_string()
            } else {
                "default".to_string()
            }
        });
    // Instances the previous run recorded but this scan no longer
    // contains were removed from the config: their records are
    // orphaned, so the fresh record carries them as UNKNOWN
    // instead of dropping them — the gate must read their absence
    // as "unread", never as "nothing pending", and their
    // last-known buckets are discarded, never carried. An alias
    // the current scan already covers (scanned or unscannable)
    // keeps its fresh entry; the synthetic filing alias is
    // owned by the filing fallback below, never carried
    // forward. The entry goes away once no non-terminal record
    // names the alias: with nothing left to guard, it must not
    // fail the gate closed forever for an instance the operator
    // already cleared.
    if let Some(previous) = queue.reviewer_discovery() {
        for instance in &previous.instances {
            if instance.alias == "production" || instance.alias == synthetic_filing_alias {
                continue;
            }
            if instances.iter().any(|i| i.alias == instance.alias) {
                continue;
            }
            if !queue
                .reviews()
                .iter()
                .any(|r| r.instance == instance.alias && r.status != "terminal")
            {
                continue;
            }
            eprintln!(
                "reviewer discovery: instance {} removed from the config: its records are orphaned, last-known buckets discarded",
                strip_newlines(&instance.alias)
            );
            instances.push(unknown_discovery_instance(
                &instance.alias,
                "instance removed from the config: its records are orphaned and their last-known buckets are discarded",
            ));
        }
    }
    // The filing leg: the pipeline files to the effective OBS
    // URL, so the gate must read the filing instance's reviewer
    // state before it proceeds on a filing. When no enumerated
    // instance matches the filing URL — the default carries no
    // usable credentials, or no OBS instance is configured at
    // all — there is no filing leg in the record, and the gate
    // would read the other instances' buckets as if they covered
    // the filing, proceeding over contributor rows it never saw.
    // Record the filing instance as unknown instead, the same
    // shape as an unscannable instance: the gate fails closed on
    // its UNKNOWN leg, never silently proceeds on another
    // instance's state. A scan instance already aliased like the
    // synthetic leg (a mislabeled staging instance) keeps its own
    // record — this pushes a second one, and a duplicate fails
    // the same instance closed twice, which is the safe direction.
    if filing_alias_for(&scan.instances, filing_url).is_none() {
        let reason = if geectl::auth::same_api_url(filing_url, geectl::obs::OBS_API_BASE)
            .unwrap_or(false)
        {
            "no production OBS instance in the geectl config: reviewer state there was never read"
                .to_string()
        } else {
            format!(
                "no OBS instance matches the effective OBS URL {filing_url}: reviewer state there was never read"
            )
        };
        instances.push(unknown_discovery_instance(&synthetic_filing_alias, &reason));
    }
    // The fresh record, for the dispatch gate: the gate reads
    // it from here, not the stored copy (dry-run persists only
    // the shadow copy, below).
    let fresh = if instances.is_empty() {
        None
    } else {
        Some(ReviewerDiscoveryRecord {
            recorded_at: now_iso(),
            instances,
            unresolved_devel_packages,
        })
    };
    // A failed save leaves the fresh record in memory only: the
    // flag rides the return to the cycle-end save, so the flush
    // shortcut cannot drop it on the next cycle's reload.
    let mut save_failed = false;
    if let Some(record) = &fresh {
        queue.record_reviewer_discovery(record.clone(), dry_run);
        if let Err(e) = queue.save(dry_run) {
            // Local store error: never noted as a forge auth
            // rejection (it presented no credential).
            eprintln!("reviewer discovery: cannot save queue: {e}");
            save_failed = true;
        }
    }
    ReviewerDiscoveryRun {
        identities,
        fresh,
        save_failed,
        listed_before,
        devel,
    }
}
