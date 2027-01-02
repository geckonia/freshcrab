use super::*;

pub(crate) fn verified_check_instance(
    config_current: bool,
    bound_url: &str,
    resolve: impl FnOnce() -> Option<String>,
) -> Option<String> {
    if !config_current {
        return None;
    }
    let bound = crate::queue::checks::instance_key(bound_url)?;
    resolve().filter(|current| *current == bound)
}

/// The effective dry-run gate for this cycle: the CLI/env
/// override given at startup wins when one was given; otherwise
/// the reloaded config's `dry_run`, clamped to the mode
/// boundary — a reload may turn dry-run on, never off, so
/// going live takes a restart (see `ModeBoundary`). The gate
/// is not the namespace: the store fork was fixed at startup
/// (see `apply_dry_run_reload`).
pub(crate) fn effective_dry_run(dry_run_override: Option<bool>, config_dry_run: bool) -> bool {
    dry_run_override.unwrap_or(config_dry_run)
}

/// Clamp the cycle's config reload to the shared mode
/// boundary and publish the restriction to running
/// brokers immediately, before any filing-alias lookup
/// or drain-hold persistence: a safe flip this cycle
/// observes binds broker authorization from the clamp,
/// not from the cycle gate reset after that I/O. A
/// failed reload enforces the boundary on the last good
/// config and publishes the same way. Returns whether
/// the config is current.
pub(crate) fn clamp_cycle_config(
    boundary: &SharedModeBoundary,
    broker_state: &crate::worker_broker::BrokerState,
    current: &mut Config,
    snapshot_generation: u64,
    reloaded: Result<Config, crate::config::ConfigError>,
) -> bool {
    // The shared mode boundary: the reload may move only
    // toward safe, and the ratchet is the one the API
    // serves from, so a safe window this cycle observes
    // binds the API even if the file flips back before
    // the next request (and the reverse).
    let config_current = match reloaded {
        Ok(mut reloaded) => {
            boundary.clamp_reload(snapshot_generation, &mut reloaded);
            *current = reloaded;
            true
        }
        Err(e) => {
            // The last good config still runs the cycle
            // (live stages paused), held to the boundary
            // the API may have ratcheted since it loaded.
            boundary.enforce(current);
            eprintln!(
                "cannot reload the config ({e}): keeping the last good config, live stages paused until it loads"
            );
            false
        }
    };
    boundary.publish_restriction(broker_state);
    config_current
}

/// Persist the drain hold a dry-run flip over the live
/// namespace needs before the gate turns: hold recorded and
/// in-flight work while the store still writes live, with
/// one retry on a failed save. Returns true when the flip
/// may proceed — the hold is durable, or there was nothing
/// to hold. False keeps the flip held: the caller runs the
/// cycle under the kill switch instead and retries next
/// cycle, because turning dry with the hold only in memory
/// loses it on the next reload or restart and flip-back
/// could file unreviewed. `unsaved` carries a previous
/// cycle's failed save: the hold already stands in memory,
/// so the drain counts zero newly held and the save must
/// still retry.
pub(crate) fn persist_dry_drain_hold(
    queue: &mut crate::queue::Queue,
    dry_run: &DryRun,
    filing_alias: Option<&str>,
    unsaved: bool,
) -> bool {
    let (direct, forwards) = queue.drain_hold_pending(dry_run, filing_alias);
    if direct + forwards == 0 && !unsaved {
        return true;
    }
    match queue.save(dry_run).or_else(|_| queue.save(dry_run)) {
        Ok(()) => {
            if direct + forwards > 0 {
                eprintln!(
                    "dry-run flip: drain-held {} pending filing(s) before the gate turned",
                    direct + forwards
                );
            }
            true
        }
        Err(e) => {
            eprintln!(
                "dry-run flip drain hold save failed ({e}): holding the dry-run flip, this cycle runs under the kill switch and the save retries next cycle"
            );
            false
        }
    }
}

/// Apply the boundary-clamped dry-run gate to the running
/// daemon. The gate may turn on, never off: turning it on
/// over the live namespace engages would-do for external
/// actions and refuses state mutations against the live fork
/// (see `Queue::state_allowed`), so nothing live is written
/// and nothing files — but the store stays the live fork the
/// process opened at startup, so the preview does not
/// persist until a restart opens the shadow namespace and
/// reseeds it. Turning it off is refused outright (the mode
/// boundary already clamps it; this is the second lock), so
/// a shadow daemon never goes live in-process. Returns true
/// when the gate flipped on.
pub(crate) fn apply_dry_run_reload(
    dry_run: &DryRun,
    effective: bool,
    queue_is_shadow: bool,
) -> bool {
    if effective == dry_run.enabled() {
        return false;
    }
    if !effective {
        eprintln!("dry-run mode change from reloaded config refused: going live takes a restart");
        return false;
    }
    dry_run.set_enabled(true);
    if queue_is_shadow {
        eprintln!("dry-run turned on from the reloaded config: shadow preview");
    } else {
        eprintln!(
            "dry-run turned on from the reloaded config: external actions are would-do and live state is not written; restart to persist the preview in the .dry-run shadow namespace"
        );
    }
    true
}

/// The effective testing mode for this cycle: the CLI/env override
/// given at startup wins when one was given; otherwise the reloaded
/// config's `testing`, clamped to the mode boundary — a reload
/// may turn testing on, never off.
pub(crate) fn effective_testing(testing_override: Option<bool>, config_testing: bool) -> bool {
    testing_override.unwrap_or(config_testing)
}

/// Finish one cycle: persist what the cycle recorded. The
/// cycle-end save is not unconditional: it runs only when the
/// cycle mutated state (or needs the rescue persist below) - an
/// unchanged cycle flushes notifications and skips the save, so an
/// idle daemon does not rewrite the store every cycle. When the
/// cleanup recorded nothing and the queue entered the cycle clean,
/// the save would persist nothing — and its failure path would
/// discard the submitter's notifications for filings that already
/// landed — so the run just flushes there. But a failed poll or
/// pipeline may have mutated the queue without persisting it: the
/// poll ingest and the submitter save inline, and either aborts on
/// its save failure, so the in-memory queue can hold a filed
/// decision the file lacks. Reviewer discovery and the delta watch
/// save inline too, and log-and-continue on their save failure,
/// so the same holds for a discovery record or a delta baseline —
/// their failure rides the pipeline report into the mid-cycle
/// flag below. The flush shortcut would then report
/// clean and the next cycle's reload would drop the mutation, so
/// a failed mid-cycle run takes the save path instead: the save is
/// the rescue persist for that state, and a failed rescue reports
/// dirty so the next cycle keeps the in-memory queue and retries
/// the save.
pub(crate) fn finish_cycle(
    queue: &mut Queue,
    dry_run: &DryRun,
    run: &CleanupRun,
    queue_clean: bool,
    mid_cycle_failed: bool,
    // A changed last-cycle dispatch record: the cycle-end save
    // persists it even when nothing else in the cycle mutated
    // the store, or the status view would keep reading the
    // cycle before.
    last_cycle_changed: bool,
) -> bool {
    if run.newly_recorded.is_empty()
        && queue.cleanup_last_run() == run.prev_last_run
        && queue.cleanup_backoff() == run.prev_backoff
        && queue.hygiene_unrecorded() == run.prev_unrecorded
        && queue_clean
        && !mid_cycle_failed
        && !last_cycle_changed
    {
        queue.notifier().flush(dry_run);
        // A flush that delivered a pending notification
        // must persist the delivery marker, or the next
        // cycle re-sends it. The promotion save is
        // best-effort: the delivery already landed, so a
        // failed save only risks one duplicate.
        if queue.promote_delivered_notifications(dry_run) {
            match queue.save(dry_run) {
                Ok(()) => true,
                Err(e) => {
                    eprintln!(
                        "cycle-end promotion save failed ({e}): the delivery stands, the marker retry will re-notify once"
                    );
                    false
                }
            }
        } else {
            queue_clean
        }
    } else {
        save_after_cleanup(queue, dry_run, run)
    }
}

/// The `pipeline by forge` line for one pass: the per-forge
/// dispatched/skipped counts, or a named empty line when the pass
/// dispatched and skipped nothing — the store records the pass
/// either way, so the log must say the pass was empty instead of
/// saying nothing at all.
pub(crate) fn pipeline_by_forge_line(
    by_forge: &std::collections::BTreeMap<String, crate::dispatcher::ForgeDispatchCounts>,
) -> String {
    if by_forge.is_empty() {
        "pipeline by forge: none dispatched or skipped".to_string()
    } else {
        format!(
            "pipeline by forge: {}",
            crate::dispatcher::format_dispatch_by_forge(by_forge)
        )
    }
}

/// Run one daemon cycle: the kill switch, the budget headroom
/// probe, the forge poll with ingest, one pipeline pass, the
/// cleanup triggers, and a queue save. A failed poll keeps the
/// queue as-is and the pipeline still runs on it; a failed
/// pipeline is logged and retried next cycle. The post-cycle save
/// persists the ingest (and any pipeline additions the pipeline
/// did not save itself, e.g. when it failed loudly on an auth
/// rejection before its own save). Returns the outcome and whether
/// the queue is clean after this cycle: true unless the post-cycle
/// save failed — an early return (kill switch, budget gate) leaves
/// the flag as it entered.
/// A poll Ok clears the breaker only when no stage noted a
/// rejection into it: a swallowed enrichment rejection is not
/// credentials working. The note stays for the pipeline's
/// opening auth stop, which trips the breaker.
pub(crate) fn clear_breaker_after_poll(
    breaker: &mut AuthBreaker,
    snapshot: Option<crate::worker_broker::AuthLatchSnapshot>,
) {
    if crate::error::auth_rejection_noted() {
        eprintln!(
            "poll: a stage noted an auth rejection; the breaker is not cleared and the pipeline stops on it"
        );
    } else if !breaker.clear_proved(snapshot) {
        eprintln!(
            "poll: a broker auth rejection landed during the poll; the breaker is not cleared and the pipeline stops on it"
        );
    }
}

/// Publish a known poll attempt at its stage boundary, with
/// the queue snapshot, instead of leaving the previous
/// cycle's poll standing until the cycle-end publish. A
/// requested wake records no poll attempt and publishes
/// nothing here.
pub(crate) fn stage_publish_poll(queue: &mut Queue, poll: &Option<PollAttempt>) {
    if let Some(attempt) = poll {
        queue.report_stage_progress(StageProgress {
            poll: Some(attempt.record()),
            coverage: None,
        });
    }
}

#[cfg(test)]
#[allow(clippy::too_many_arguments)]
pub(crate) fn run_cycle(
    geectl_http: &UreqClient,
    http: &crate::http::UreqClient,
    obs: &SshObsClient,
    factory: &FactoryClient,
    watcher: &Watcher,
    config: &Config,
    queue: &mut Queue,
    observer: &mut Observer,
    queue_path: &str,
    review_ruleset_path: &str,
    dry_run: &DryRun,
    testing: &Testing,
    queue_clean: bool,
    metrics: &Metrics,
    breaker: &mut AuthBreaker,
    fingerprint: &str,
    requested: bool,
    config_current: bool,
) -> (
    CycleOutcome,
    bool,
    Option<PollAttempt>,
    Option<crate::api_dto::CoverageHealthDto>,
    Option<crate::api_dto::ReviewClassificationHealthDto>,
) {
    let broker_state = std::sync::Arc::new(crate::worker_broker::BrokerState::new(
        crate::live_gate::LiveGate::resolve(config, dry_run, testing.enabled()),
    ));
    cycle_with_state(
        geectl_http,
        http,
        obs,
        factory,
        watcher,
        config,
        queue,
        observer,
        queue_path,
        review_ruleset_path,
        dry_run,
        testing,
        queue_clean,
        metrics,
        breaker,
        fingerprint,
        requested,
        config_current,
        &broker_state,
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn cycle_with_state(
    geectl_http: &UreqClient,
    http: &crate::http::UreqClient,
    obs: &SshObsClient,
    factory: &FactoryClient,
    watcher: &Watcher,
    config: &Config,
    queue: &mut Queue,
    observer: &mut Observer,
    queue_path: &str,
    review_ruleset_path: &str,
    dry_run: &DryRun,
    testing: &Testing,
    queue_clean: bool,
    metrics: &Metrics,
    breaker: &mut AuthBreaker,
    fingerprint: &str,
    requested: bool,
    config_current: bool,
    broker_state: &std::sync::Arc<crate::worker_broker::BrokerState>,
) -> (
    CycleOutcome,
    bool,
    Option<PollAttempt>,
    Option<crate::api_dto::CoverageHealthDto>,
    Option<crate::api_dto::ReviewClassificationHealthDto>,
) {
    // Publish this cycle's credential generation before any
    // latch sync: a broker rejection binds to the generation
    // it presented, recomputed through the resolver after
    // resolution, and a rotation releases a latch bound to
    // the old one instead of blocking the probe. The stamp
    // orders this fingerprint against a generation resolved
    // after the publication.
    let resolver_config = config.clone();
    let resolver_salt = *breaker.salt();
    let generation_stamp = broker_state.set_credential_generation(
        fingerprint,
        Some(std::sync::Arc::new(move || {
            credential_fingerprint(&resolver_config, &resolver_salt)
        })),
    );
    // The observer caps reload every cycle: a tightened cap
    // applies from this cycle's budget gate, not from the next
    // restart. The ledger, reservations, and carried remainders
    // are kept (see `Observer::update_settings`).
    observer.update_settings(config.observer.clone());
    // Drain any stale noted rejection from outside this cycle:
    // it must not trip this cycle for a previous rejection.
    let _ = crate::error::take_auth_rejection();
    queue.retry_scope.clear();
    // Drain hold first: throttled / breaker-open cycles never
    // reach the pipeline, but the brake must still hold
    // recorded and in-flight work against flip-back. A failed
    // drain save dirties the queue for every early return
    // below: a later drain in this cycle sees zero changes and
    // would report clean, and the next reload would discard
    // the unsaved holds.
    let mut queue_clean = queue_clean;
    let drains = dry_run.live()
        && crate::live_gate::MayAct::resolve(config, dry_run, testing.enabled()).drains();
    let filing_alias = drains.then(crate::pipeline::filing_alias).flatten();
    if drains {
        let (direct, forwards) = queue.drain_hold_pending(dry_run, filing_alias.as_deref());
        if direct + forwards > 0
            && let Err(e) = queue.save(dry_run)
        {
            eprintln!("drain hold save failed: {e}");
            queue_clean = false;
        }
    }
    let now = now_unix();
    breaker.sync_broker_auth_latch(broker_state, now, fingerprint, generation_stamp);
    if config.kill_switch {
        let poll = (!requested).then_some(PollAttempt::Skipped {
            at: now,
            reason: "kill switch on",
        });
        stage_publish_poll(queue, &poll);
        // The brake drains: finished in-flight runs collect
        // into the testing hold and recorded filings are held,
        // so lifting the switch cannot file them unreviewed.
        let clean = if breaker.blocks(now, fingerprint).is_some() {
            // Rejected credentials are not re-presented to
            // collect; the hold alone protects flip-back.
            let (direct, forwards) = queue.drain_hold_pending(dry_run, filing_alias.as_deref());
            direct + forwards == 0 || queue.save(dry_run).is_ok()
        } else {
            crate::pipeline::drain_in_flight(
                geectl_http,
                obs,
                config,
                queue,
                observer,
                dry_run,
                testing.enabled(),
                metrics,
            )
            .unwrap_or_else(|e| {
                eprintln!("kill switch drain failed: {e}");
                false
            })
        };
        if let Some(rejection) = crate::error::take_typed_auth_rejection() {
            breaker.trip(now, fingerprint, rejection.reason);
        }
        eprintln!("kill switch is on: daemon paused, nothing polled or filed this cycle");
        let queue_clean = queue_clean && clean;
        return (CycleOutcome::Paused, queue_clean, poll, None, None);
    }
    // The budget gate runs every cycle, not just at startup: a
    // live cycle must not run with an unlimited budget, however
    // the budget settings were reloaded. A throttled budget
    // skips the cycle
    // (like a paused one), it never acts; a gate that cannot be
    // trusted stops the daemon, like exhaustion.
    let may_act = MayAct::resolve(config, dry_run, testing.enabled());
    let live = may_act.live_run();
    // A failed config reload pauses the live stages, like the
    // kill switch: the last good config stays loaded for the
    // read-only surfaces, but acting on it live would defeat the
    // edit that failed to load — it may have been the kill
    // switch, dry-run, or a tightened cap. Dry-run and
    // report-only cycles mutate nothing live, so they proceed
    // on the last good config until the file loads again.
    // Precedence: this pause runs BEFORE the budget gate below,
    // so a failed reload deliberately defers a budget-gate
    // failure (StopFailed) until the first live cycle after the
    // config loads again. Nothing acts live while paused, so
    // the gate has nothing to protect yet; stopping the daemon
    // here would also defeat pause-until-it-loads — the broken
    // edit may be the operator fixing the very budget the gate
    // would refuse, and a stop would then need a restart after
    // the fix instead of resuming on the next cycle. The kill
    // switch above defers the gate the same way. Deferral is
    // not a waiver: that first unpaused live cycle runs the
    // gate before any poll or filing, so an untrusted budget
    // still stops the daemon before it can act.
    if live && !config_current {
        eprintln!("config reload failed: live stages paused this cycle, nothing polled or filed");
        return (
            CycleOutcome::Paused,
            queue_clean,
            (!requested).then_some(PollAttempt::Skipped {
                at: now,
                reason: "config reload failed",
            }),
            None,
            None,
        );
    }
    if let Err(e) = observer.require_finite_for_live(live).and_then(|_| {
        if live {
            observer.ensure_live_ledger(dry_run)
        } else {
            Ok(())
        }
    }) {
        // A budget gate that cannot be trusted stops the daemon,
        // like exhaustion: skipping would spin skipped cycles
        // forever on a misconfigured budget, one log line per cycle
        // and no exit. The gate fails on a live run with an
        // unlimited budget — a config error, not observer health;
        // the probe below fails on a degraded observer or an
        // invalid ledger month — so every gate failure stops.
        return (
            CycleOutcome::StopFailed(format!("budget gate failed: {e}")),
            queue_clean,
            (!requested).then_some(PollAttempt::Skipped {
                at: now,
                reason: "budget gate refused the cycle",
            }),
            None,
            None,
        );
    }
    if requested
        && (config.report_only
            || queue.check_instance.is_none()
            || !queue
                .update_checks
                .iter()
                .any(|c| c.outcome == crate::queue::checks::Outcome::Pending))
    {
        return (CycleOutcome::Continue, queue_clean, None, None, None);
    }
    // Neither a throttle nor an open breaker should strand a local worker.
    let reconcile = |queue: &mut Queue, observer: &mut Observer| {
        // A requested wake is discovery-only, even when scheduled work is blocked.
        if requested {
            return true;
        }
        crate::pipeline::reconcile_cancellations_only(
            geectl_http,
            obs,
            config,
            queue,
            observer,
            dry_run,
            testing.enabled(),
            metrics,
            crate::live_gate::LiveGate::resolve(config, dry_run, testing.enabled()),
            broker_state,
        )
        .unwrap_or_else(|e| {
            eprintln!("cancellation collection failed: {e}");
            false
        })
    };
    match budget_headroom(observer) {
        Ok(BudgetDecision::Proceed(_)) => {}
        Ok(BudgetDecision::Throttled { reason }) => {
            eprintln!("budget throttled: {reason}; cancellation collection only");
            let poll = (!requested).then_some(PollAttempt::Skipped {
                at: now,
                reason: "budget throttled",
            });
            stage_publish_poll(queue, &poll);
            let clean = reconcile(queue, observer);
            return (
                CycleOutcome::Continue,
                queue_clean && clean,
                poll,
                None,
                None,
            );
        }
        Ok(BudgetDecision::BudgetExhausted { reason }) => {
            return (
                CycleOutcome::Stop(reason),
                queue_clean,
                (!requested).then_some(PollAttempt::Skipped {
                    at: now,
                    reason: "budget exhausted",
                }),
                None,
                None,
            );
        }
        Err(e) => {
            return (
                CycleOutcome::StopFailed(format!("budget check failed: {e}")),
                queue_clean,
                (!requested).then_some(PollAttempt::Skipped {
                    at: now,
                    reason: "budget check failed",
                }),
                None,
                None,
            );
        }
    }
    // The auth circuit breaker: a forge rejected these
    // credentials, so no forge-touching stage runs until the
    // credentials change or the probe interval elapses.
    // Re-polling rejected credentials every cycle trips provider
    // lockouts; the stopped state is logged
    // every cycle so the dashboard log names it, not silence.
    if let Some(reason) = breaker.blocks(now, fingerprint) {
        eprintln!(
            "auth circuit breaker open ({reason}): poll, pipeline and cleanup stopped until the credentials change or the {}s probe interval elapses",
            AUTH_BREAKER_PROBE_SECONDS
        );
        let poll = (!requested).then_some(PollAttempt::Skipped {
            at: now,
            reason: "auth circuit breaker open",
        });
        stage_publish_poll(queue, &poll);
        let clean = reconcile(queue, observer);
        return (
            CycleOutcome::Continue,
            queue_clean && clean,
            poll,
            None,
            None,
        );
    }
    if requested {
        // Only a scheduled poll can probe and clear a tripped breaker.
        if breaker.is_tripped() {
            return (CycleOutcome::Continue, queue_clean, None, None, None);
        }
        // A wake grants discovery only, never another dispatch or submission pass.
        let pool_host = (!config.maintenance_gitea_host.is_empty())
            .then_some(config.maintenance_gitea_host.as_str());
        let selection = crate::pipeline::maintenance_gitea_client(geectl_http, pool_host);
        // The wake presents the filing instance's credentials,
        // like scheduled discovery: the raw default client
        // lacks the enumerated devel-packages token, so an
        // alias-only token would skip valid candidates here
        // while the scheduled pass queues them.
        let filing_client = crate::pipeline::filing_obs_client(geectl_http);
        match crate::pipeline::discover_updates(
            filing_client.as_ref().unwrap_or(obs),
            factory,
            watcher,
            config,
            queue,
            None,
            dry_run,
            crate::pipeline::Sweep::Requested,
            selection.client.as_ref().map(|(_, client)| client),
            selection.error.as_deref(),
            &[],
        ) {
            Ok(discovery) => {
                let coverage = discovery.coverage.health(now_unix());
                queue.report_stage_progress(StageProgress {
                    poll: None,
                    coverage: Some(coverage.clone()),
                });
                return (
                    CycleOutcome::Continue,
                    queue_clean,
                    None,
                    Some(coverage),
                    None,
                );
            }
            Err(e) => {
                if let Some(reason) = crate::error::auth_rejection_reason(&e) {
                    breaker.trip(now_unix(), fingerprint, reason);
                }
                eprintln!("requested discovery failed: {e}");
                let coverage = crate::api_dto::CoverageHealthDto::failed_sweep(
                    now_unix(),
                    format!("requested discovery failed: {e}"),
                );
                queue.report_stage_progress(StageProgress {
                    poll: None,
                    coverage: Some(coverage.clone()),
                });
                return (CycleOutcome::Continue, false, None, Some(coverage), None);
            }
        }
    }
    // The cycle's stage timings start here: the budget gate
    // and kill switch above are not cycle work, so a throttled
    // or paused cycle never counts as a pipeline pass.
    let cycle_no = metrics.begin_cycle();
    let _cycle_timer = metrics.timer(STAGE_CYCLE);
    // A failed poll or pipeline may have mutated the queue
    // without persisting it (the ingest saves itself, the
    // submitter saves inline, and either aborts on its save
    // failure; reviewer discovery and the delta watch save
    // inline and report their failure on the pipeline report),
    // so the failure is carried to the cycle-end save: the flush
    // shortcut below is only safe when nothing failed.
    // A tripped breaker that no longer blocks is probing: this
    // cycle is the single probe, consumed whatever its outcome
    // unless the poll succeeds and clears the breaker.
    let probing = breaker.is_tripped();
    // The latch as it stands before the poll: a successful
    // poll clears only this rejection, never one a broker
    // lands while the poll runs.
    let latch_snapshot = breaker.latch_snapshot();
    let poll_timer = metrics.timer(STAGE_POLL);
    let (poll_failed, down_set, poll_summary) = match poll_and_ingest(
        geectl_http,
        http,
        config,
        queue,
        dry_run,
        metrics,
    ) {
        Ok(summary) => {
            eprintln!(
                "poll: {} items from {} forges ({} down, {} unconfigured, {} truncated); ingest: {} new, {} updated, {} skipped, {} out of scope",
                summary.items,
                summary.polled_forges,
                summary.skipped_down,
                summary.skipped_not_configured,
                summary.truncated_forges,
                summary.upserted,
                summary.updated,
                summary.skipped_unknown,
                summary.skipped_out_of_scope
            );
            clear_breaker_after_poll(breaker, latch_snapshot);
            let down = summary.down.clone();
            (
                false,
                down,
                Some(PollAttempt::succeeded(now_unix(), summary)),
            )
        }
        Err(PollError::AuthRejected(e)) => {
            eprintln!(
                "forge poll failed ({e}): auth circuit breaker tripped; pipeline and cleanup skipped this cycle"
            );
            breaker.trip(now_unix(), fingerprint, e);
            (
                true,
                DownSet::default(),
                Some(PollAttempt::Failed {
                    at: now_unix(),
                    reason: "credentials rejected",
                }),
            )
        }
        Err(PollError::Other(e)) => {
            // Consume the probe only when the fingerprint is
            // unchanged: a changed fingerprint was never
            // auth-tested by an Other failure (network/5xx),
            // so re-arming against it would lock the new
            // credentials out for an hour untested. The old
            // trip stands; the next cycle probes again.
            if probing && breaker.probe_consumed_by_other(fingerprint) {
                breaker.retrip(now_unix(), fingerprint);
            }
            eprintln!("forge poll failed ({e}): continuing with the queue as-is");
            (
                true,
                DownSet::default(),
                Some(PollAttempt::Failed {
                    at: now_unix(),
                    reason: "forge poll failed",
                }),
            )
        }
    };
    drop(poll_timer);
    // Stage-boundary snapshot progress: entries and this
    // cycle's poll advance together before the pipeline, so a
    // long pipeline stage does not leave the dashboard
    // serving the previous cycle's poll beside fresh entries.
    stage_publish_poll(queue, &poll_summary);
    let mut last_cycle_changed = false;
    let pipeline_timer = metrics.timer(STAGE_PIPELINE);
    // A poll auth rejection this cycle stops the pipeline too:
    // discovery and collect would present the same rejected
    // credentials again within the cycle.
    breaker.sync_broker_auth_latch(broker_state, now_unix(), fingerprint, generation_stamp);
    let auth_stopped = breaker.blocks(now_unix(), fingerprint).is_some();
    let mut coverage = None;
    let mut review_classification = None;
    let (pipeline_failed, pipeline_save_failed) = if auth_stopped {
        (true, !reconcile(queue, observer))
    } else {
        match crate::pipeline::run_pipeline_once_with_state(
            geectl_http,
            http,
            obs,
            factory,
            watcher,
            config,
            queue,
            None,
            review_ruleset_path,
            dry_run,
            testing,
            Some(observer),
            crate::pipeline::Sweep::Scheduled,
            down_set,
            metrics,
            &[],
            broker_state,
            &mut review_classification,
        ) {
            Ok(report) => {
                eprintln!(
                    "pipeline: dispatched {} filed {} planned {} skipped {} cap-stopped {} escalated {} stuck {} held {}",
                    report.dispatched,
                    report.filed,
                    report.planned,
                    report.skipped,
                    report.cap_stopped,
                    report.escalated,
                    report.stuck,
                    report.held
                );
                eprintln!("{}", pipeline_by_forge_line(&report.dispatch_by_forge));
                if report.save_failed {
                    eprintln!(
                        "pipeline: a mid-cycle save failed; the cycle-end save takes the rescue path"
                    );
                }
                // The last-cycle record is what the status view shows:
                // record it even when the pass dispatched and skipped
                // nothing, so the view never reads the cycle before. A
                // pass with the same counts as the stored one reports
                // unchanged and skips the cycle-end save (see
                // `record_last_cycle_dispatch`).
                if let Some(reason) = &report.auth_rejected {
                    breaker.trip(now_unix(), fingerprint, reason.clone());
                    eprintln!("pipeline stage auth rejection: auth circuit breaker tripped");
                }
                coverage = report.coverage.clone();
                review_classification = report.review_classification.clone();
                last_cycle_changed =
                    queue.record_last_cycle_dispatch(now_unix(), report.dispatch_by_forge, dry_run);
                (false, report.save_failed)
            }
            Err(e) => {
                // A pipeline auth rejection (discovery/collect
                // presenting rejected credentials the poll did not
                // trip on) opens the breaker the same way.
                if crate::error::auth_rejection_reason(&e).is_some() {
                    breaker.trip(now_unix(), fingerprint, e.clone());
                    eprintln!("pipeline failed ({e}): auth circuit breaker tripped");
                } else {
                    eprintln!("pipeline failed ({e}): continuing next cycle");
                }
                // A failure after the discovery boundary keeps
                // that sweep's coverage; only a failure before
                // it banners as a failed sweep.
                coverage = Some(queue.stage_coverage().cloned().unwrap_or_else(|| {
                    crate::api_dto::CoverageHealthDto::failed_sweep(
                        now_unix(),
                        format!("pipeline failed before coverage could publish: {e}"),
                    )
                }));
                // A classification that ran already recorded
                // its health through the out-param, failure
                // included. Only a pipeline that errored before
                // classify leaves it unset: reload the ruleset
                // so a dead classification banners instead of
                // the retained seed reading healthy while the
                // breaker blocks later cycles.
                if review_classification.is_none() {
                    review_classification = Some(classification_health(review_ruleset_path));
                }
                (true, false)
            }
        }
    };
    drop(pipeline_timer);
    queue.report_progress();
    if let Some(rejection) = crate::error::take_typed_auth_rejection() {
        eprintln!(
            "stage auth rejection ({}): auth circuit breaker tripped",
            rejection.kind_label()
        );
        breaker.trip(now_unix(), fingerprint, rejection.reason);
    }
    let mut cleanup_timer = metrics.timer(STAGE_CLEANUP);
    // Boundary recheck before cleanup enforcement: a safe
    // flip during the pipeline binds cleanup too.
    let cleanup_live = live && broker_state.gate().may_mutate();
    if live && !cleanup_live {
        eprintln!(
            "mode flipped safe mid-cycle ({}): cleanup enforcement held this cycle",
            broker_state.gate().as_str()
        );
    }
    breaker.sync_broker_auth_latch(broker_state, now_unix(), fingerprint, generation_stamp);
    let run = if breaker.blocks(now_unix(), fingerprint).is_some() {
        CleanupRun::not_run(queue, None)
    } else {
        run_cleanup_if_due(
            obs,
            config,
            queue,
            queue_path,
            now,
            broker_state.restrict_may_act(may_act),
            dry_run,
        )
    };
    // A cleanup that never started (no trigger fired) records
    // nothing: a near-zero observation would deflate the average
    // of the cycles that really swept. An attempted cleanup — a
    // trigger fired, even when the sweep failed — is timed: the
    // failure is the signal, and a silent cycle hides it.
    if run.trigger.is_none() {
        cleanup_timer.cancel();
    }
    drop(cleanup_timer);
    queue.report_progress();
    if let Some(rejection) = crate::error::take_typed_auth_rejection() {
        eprintln!(
            "stage auth rejection ({}): auth circuit breaker tripped",
            rejection.kind_label()
        );
        breaker.trip(now_unix(), fingerprint, rejection.reason);
    }
    if let Some(reason) = &run.auth_rejected {
        breaker.trip(now_unix(), fingerprint, reason.clone());
        eprintln!("cleanup auth rejection: auth circuit breaker tripped");
    }
    // The autonomous releaser pass: supersede decisions for
    // the acting login's own duplicate open submits, under
    // the configured releaser mode capped by the operating
    // gate as it stands now (a safe flip during the pipeline
    // binds it, like cleanup). Accept, decline, and
    // accept-staging stay human: the pass refuses every
    // other kind. A blocked auth breaker skips it, like the
    // other forge-touching stages.
    if breaker.blocks(now_unix(), fingerprint).is_none() {
        let gate = crate::live_gate::LiveGate::most_restrictive(
            broker_state.gate(),
            crate::live_gate::LiveGate::resolve(config, dry_run, testing.enabled()),
        );
        let report = run_autonomous_releaser_pass(
            obs,
            config,
            gate,
            queue_path,
            queue.is_shadow(),
            now_unix(),
        );
        if report.recorded > 0 || report.duplicates > 0 || !report.errors.is_empty() {
            eprintln!(
                "releaser: recorded {} autonomous decision(s), {} duplicate(s) held",
                report.recorded, report.duplicates
            );
        }
        for error in &report.errors {
            eprintln!("releaser: autonomous pass: {error}");
        }
        if let Some(rejection) = crate::error::take_typed_auth_rejection() {
            eprintln!(
                "releaser auth rejection ({}): auth circuit breaker tripped",
                rejection.kind_label()
            );
            breaker.trip(now_unix(), fingerprint, rejection.reason);
        }
    }
    let save_timer = metrics.timer(STAGE_SAVE);
    let queue_clean = finish_cycle(
        queue,
        dry_run,
        &run,
        queue_clean,
        poll_failed || pipeline_failed || pipeline_save_failed,
        last_cycle_changed,
    );
    drop(save_timer);
    // The cycle timer drops here, not at function return: the
    // cycle's own duration is recorded (and its log line prints)
    // before the summary below reads it.
    drop(_cycle_timer);
    // The cycle-end summary: the one line a ticket starts from
    // ("spinning machines takes X, the slowest step").
    if let Some((total_ms, slowest, slowest_ms)) = metrics.cycle_summary() {
        eprintln!(
            "metrics cycle={cycle_no} total_ms={total_ms} slowest={slowest} slowest_ms={slowest_ms}"
        );
    }
    (
        CycleOutcome::Continue,
        queue_clean,
        poll_summary,
        coverage,
        review_classification,
    )
}

/// Persist the auth breaker at a cycle end, logging a failure:
/// the in-memory breaker still blocks this process, and the
/// save retries at the next cycle end — including a cycle
/// whose OBS client could not be rebuilt. A mode/namespace
/// mismatch persists nothing: dry-run turned on over the live
/// namespace must not write or clear the live breaker file,
/// and a live gate must never clear the shadow one. The
/// in-memory trip still blocks this process; a restart
/// re-derives the breaker from the namespace it opens.
/// Returns true when the state was persisted.
pub(crate) fn persist_auth_breaker(
    auth_breaker: &AuthBreaker,
    breaker_path: &std::path::Path,
    dry_run: &DryRun,
) -> bool {
    if !dry_run.matches_shadow(crate::dry_run::is_shadow_path(breaker_path)) {
        if auth_breaker.is_tripped() {
            eprintln!(
                "auth circuit breaker trip not persisted: dry-run gate and state namespace differ until a restart; the in-memory breaker still blocks this process"
            );
        }
        return false;
    }
    match auth_breaker.save(breaker_path) {
        Ok(()) => true,
        Err(e) => {
            eprintln!(
                "cannot persist the auth circuit breaker ({e}): the in-memory breaker still blocks this process and the save retries next cycle; a restart before a successful save may re-present rejected credentials once"
            );
            false
        }
    }
}

/// Finish a cycle whose OBS client could not be rebuilt: no
/// forge work is presented, but the cycle still ends like any
/// other — the queue reloads, so external edits are not held
/// hostage to a broken credential resolution; the dashboard
/// publishes a finished cycle instead of showing one in
/// progress until the resolution heals; and the auth-breaker
/// save retries, as its failure log promises. The queue-clean
/// flag is untouched: no save ran, so a dirty queue stays
/// dirty and its reload stays skipped.
#[allow(clippy::too_many_arguments)]
pub(crate) fn finish_cycle_without_obs_client(
    api_state: &Arc<ApiState>,
    mut queue: std::sync::MutexGuard<'_, Queue>,
    queue_clean: bool,
    dry_run: &DryRun,
    ui_base_url: Option<String>,
    trust_notify: crate::config::TrustMode,
    cycle_started: u64,
    auth_breaker: &AuthBreaker,
    breaker_path: &std::path::Path,
    requested: bool,
) {
    let shadow;
    {
        let observer = lock_observer(&api_state.observer);
        let reloaded = maybe_reload_queue(&mut queue, queue_clean, dry_run);
        shadow = queue.is_shadow();
        queue.check_instance = None;
        api_state.watch_cycle(&mut queue, reloaded);
        // The notification link line follows the reloaded
        // config, like a cycle that runs.
        queue.notifier().set_ui_base_url(ui_base_url);
        queue.notifier().set_trust_mode(trust_notify);
        queue.on_progress = None;
        drop(observer);
    }
    // The audit trail loads outside both locks: reading
    // and validating it must never hold queue mutations
    // hostage to disk I/O. A mutation landing during the
    // load rides the publish snapshot below.
    drop(queue);
    let releaser_audit = api_state.load_releaser_audit(shadow);
    {
        let queue = lock_queue(&api_state.queue);
        let observer = lock_observer(&api_state.observer);
        api_state.publish(
            &queue,
            &observer,
            (!requested).then_some(PollAttempt::Skipped {
                at: now_unix(),
                reason: "OBS client unavailable",
            }),
            CycleStatus {
                in_progress: false,
                started_at: Some(cycle_started),
                finished_at: Some(now_unix()),
            },
            releaser_audit,
        );
    }
    persist_auth_breaker(auth_breaker, breaker_path, dry_run);
}

/// Start the daemon's only HTTP listener: the JSON/mutation
/// API on `api_bind:api_port`. Legacy `ui_bind`/`ui_port`
/// config is accepted for migration, warned about once here,
/// and never bound — so a legacy dashboard address that now
/// equals the API address cannot collide with itself.
/// `api_port: 0` is the explicit headless choice and leaves
/// no HTTP listener at all.
pub(crate) fn start_api_listener(
    state: Arc<ApiState>,
    config: &Config,
) -> std::io::Result<Option<JoinHandle<()>>> {
    if let Some(warning) = config.legacy_ui_warning() {
        eprintln!("{warning}");
    }
    if config.api_port == 0 {
        eprintln!("freshcrab-api: disabled (api_port: 0), daemon is headless");
        return Ok(None);
    }
    spawn_api_server(state, &config.api_bind, config.api_port, config.clone()).map(Some)
}

/// The daemon startup budget check: a live run (the MayAct
/// token's `live_run` — kill switch, dry-run and report-only
/// exempt, testing live) refuses an unlimited observer budget
/// before the daemon acts, like the one-shot path and the
/// per-cycle gate. Extracted from `run_daemon` so the
/// kill-switch/Live split is testable without starting the
/// daemon.
pub(crate) fn daemon_startup_budget_check(
    config: &Config,
    dry_run: &DryRun,
    testing: &Testing,
    observer: &Observer,
) -> Result<(), BudgetError> {
    let live = MayAct::resolve(config, dry_run, testing.enabled()).live_run();
    observer.require_finite_for_live(live)
}

/// The daemon startup podman check: a live run with an
/// agent section refuses startup when no `podman` binary
/// resolves, naming the prerequisite. Every backend spawns
/// containers daemon-side — opencode/auto the worker, and
/// every backend the isolated spec-cleaner container at
/// collect (no worker variant cleans, and no host tool
/// stands in) — so a handover-only section is no exemption.
/// The quadlet deployment is the shape this refuses: its
/// image ships no Podman binary and its units provide no
/// runtime endpoint, and mounting the host runtime socket
/// into the daemon would hand a daemon compromise host
/// container control, so live agent work is explicitly
/// unsupported there — report-only/dry-run, or a daemon
/// where Podman is available to the daemon process, are
/// the supported shapes. Kill switch, dry-run and
/// report-only never spawn and are exempt, like the budget
/// check; testing spawns and is live here. Extracted from
/// `run_daemon` so the mode/backend split is testable
/// without starting the daemon.
pub(crate) fn daemon_startup_podman_check(
    config: &Config,
    dry_run: &DryRun,
    testing: &Testing,
    podman_available: bool,
) -> Result<(), String> {
    if podman_available || !MayAct::resolve(config, dry_run, testing.enabled()).live_run() {
        return Ok(());
    }
    let Some(agent) = &config.agent else {
        return Ok(());
    };
    Err(format!(
        "agent backend {} spawns daemon containers with podman (the isolated spec-cleaner container on every backend, the worker container on opencode/auto), but no podman binary resolves on PATH: live agent work is unsupported in this deployment (the quadlet image ships no Podman binary and no runtime endpoint, and the host runtime socket is not mounted into the daemon); use report-only or dry-run, or run the daemon where Podman is available to the daemon process",
        agent.backend.as_str()
    ))
}

/// The outcome of one Repology dump prefetch attempt and
/// how long the thread sleeps before the next one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PrefetchAttempt {
    Paused,
    Succeeded,
    Failed,
}

/// One bounded prefetch attempt under the shared mode
/// boundary: the gate is read from the boundary itself
/// before the attempt — including the first attempt after
/// spawn, seeded from the startup config — so a dry gate
/// over the live namespace, a live gate over the shadow
/// namespace, or an engaged kill switch pauses
/// prefetching, including a flip an API reload ratcheted
/// between daemon cycles. Dry over shadow downloads into
/// the shadow. A download already running when the gate
/// flips finishes into the startup namespace; the next
/// attempt rechecks the boundary. Success and pause
/// recheck after the recheck interval; failure and panic
/// back off longer.
pub(crate) fn repology_prefetch_attempt(
    handle: &crate::collectors::repology_dump::DumpPrefetch,
    http: &dyn crate::http::HttpClient,
    boundary: &SharedModeBoundary,
    namespace_shadow: bool,
) -> (PrefetchAttempt, std::time::Duration) {
    use crate::collectors::repology_dump::{PREFETCH_FAILURE_BACKOFF, PREFETCH_RECHECK_INTERVAL};
    if !boundary.allows_namespace_writes(namespace_shadow) {
        return (PrefetchAttempt::Paused, PREFETCH_RECHECK_INTERVAL);
    }
    let attempt = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| handle.run(http)));
    match attempt {
        Ok(Ok(())) => (PrefetchAttempt::Succeeded, PREFETCH_RECHECK_INTERVAL),
        Ok(Err(e)) => {
            eprintln!("repology dump prefetch failed: {e}; retrying after backoff");
            (PrefetchAttempt::Failed, PREFETCH_FAILURE_BACKOFF)
        }
        Err(_) => {
            eprintln!("repology dump prefetch panicked; retrying after backoff");
            (PrefetchAttempt::Failed, PREFETCH_FAILURE_BACKOFF)
        }
    }
}

/// Spawn the one background Repology dump prefetch thread:
/// it downloads and scans the daily dump outside the poll
/// cycle, sharing the warmed map with cycle lookups, which
/// defer (fail closed) instead of downloading. Bounded:
/// one thread, one serialized download, and the shared
/// mode boundary checked before every attempt (see
/// `repology_prefetch_attempt`). Detached like the API
/// thread: process exit ends it and a partial download
/// resumes on the next start. A spawn failure is logged
/// and the daemon runs with Repology deferred until a
/// restart, never downloading in-cycle.
pub(crate) fn spawn_repology_dump_prefetch(
    handle: crate::collectors::repology_dump::DumpPrefetch,
    boundary: SharedModeBoundary,
    namespace_shadow: bool,
) -> bool {
    spawn_repology_dump_prefetch_with(handle, boundary, namespace_shadow, |run| {
        std::thread::Builder::new()
            .name("repology-dump-prefetch".to_string())
            .spawn(run)
    })
}

/// `spawn_repology_dump_prefetch` with the thread spawner
/// explicit, so the spawn-failure branch is testable
/// without exhausting real threads. Returns whether the
/// thread spawned.
pub(crate) fn spawn_repology_dump_prefetch_with<F>(
    handle: crate::collectors::repology_dump::DumpPrefetch,
    boundary: SharedModeBoundary,
    namespace_shadow: bool,
    spawn: F,
) -> bool
where
    F: FnOnce(Box<dyn FnOnce() + Send>) -> std::io::Result<std::thread::JoinHandle<()>>,
{
    let spawned = spawn(Box::new(move || {
        let http = crate::http::UreqClient::new();
        loop {
            let (_attempt, sleep) =
                repology_prefetch_attempt(&handle, &http, &boundary, namespace_shadow);
            std::thread::sleep(sleep);
        }
    }));
    match spawned {
        Ok(_handle) => true,
        Err(e) => {
            eprintln!(
                "cannot spawn the repology dump prefetch thread ({e}): Repology dump lookups stay deferred"
            );
            false
        }
    }
}

/// Run the daemon: reclaim stale locks, check the budget is
/// finite for a live run, then loop forever (until the monthly
/// budget is spent). The config is reloaded each cycle, clamped
/// to the mode boundary shared with the API thread (a reload
/// moves only toward safe: dry-run, report-only, the kill
/// switch, and testing may turn on, review stages may turn
/// off, and nothing moves away from safe without a restart —
/// see `SharedModeBoundary`); a
/// reload failure keeps the last good config loaded and pauses
/// the live stages for that cycle (see `cycle`). The queue is
/// reloaded each cycle too, when the previous cycle saved cleanly
/// (see `maybe_reload_queue`), and the dry-run gate is re-resolved
/// from the clamped config unless the CLI or env overrode it at
/// startup (see `effective_dry_run` and `apply_dry_run_reload`:
/// the gate may turn on over the live namespace, the namespace
/// itself never switches in-process). The clients
/// (`geectl_http`, `http`, `obs`, `factory`, `watcher`) are built once by
/// the caller and shared across cycles; the per-cycle registry
/// clients are built fresh each cycle inside [`poll_and_ingest`].
/// Returns 0 when the budget finishes the daemon, 1 on a startup
/// failure (an unreadable queue, a corrupt budget ledger, an
/// unlimited budget on a live run, or an unreclaimable store) or on
/// a mid-run stop failure (a budget gate or budget check failure,
/// `CycleOutcome::StopFailed`). The OBS/factory/watcher
/// clients are rebuilt every cycle from the current credential
/// resolution (see [`build_default_obs_client`]), so credential
/// rotation reaches every stage without a restart.
/// The classification health one ruleset load proves: ok
/// when it loads, the bounded failure when it does not. The
/// startup seed and the pipeline-error arm record it, so a
/// missing or invalid ruleset banners even when no
/// classification ran to report it.
pub(crate) fn classification_health(
    review_ruleset_path: &str,
) -> crate::api_dto::ReviewClassificationHealthDto {
    match crate::review_queue::Ruleset::load(review_ruleset_path) {
        Ok(_) => crate::api_dto::ReviewClassificationHealthDto::ok(review_ruleset_path, now_unix()),
        Err(e) => crate::api_dto::ReviewClassificationHealthDto::failed(
            review_ruleset_path,
            now_unix(),
            e.to_string(),
        ),
    }
}

#[allow(clippy::too_many_arguments)]
pub fn run_daemon(
    geectl_http: &UreqClient,
    http: &crate::http::UreqClient,
    config: Config,
    config_path: &str,
    queue_path: &str,
    review_ruleset_path: &str,
    review_ruleset_explicit: bool,
    dry_run: &DryRun,
    dry_run_override: Option<bool>,
    testing: &Testing,
    testing_override: Option<bool>,
) -> std::process::ExitCode {
    use std::process::ExitCode;
    // Operator configuration validates before any startup side
    // effect: a malformed mutation token refuses startup
    // before the queue opens or the reclaim mutates and
    // notifies, never after.
    let mutation_token = match crate::api::mutation_token_from_env() {
        Ok(token) => token,
        Err(e) => {
            eprintln!("cannot configure the API mutation token ({e})");
            return ExitCode::from(1);
        }
    };
    if mutation_token.is_some() {
        eprintln!(
            "freshcrab-daemon: API mutations accept loopback peers without a presented token, or the configured bearer token"
        );
    }
    if let Err(e) =
        daemon_startup_podman_check(&config, dry_run, testing, podman_binary_available())
    {
        eprintln!("{e}");
        return ExitCode::from(1);
    }
    eprintln!(
        "freshcrab daemon starting: poll interval {}s",
        config.planner.poll_interval_seconds
    );
    let mut queue = match Queue::open_for_mode(queue_path, dry_run) {
        Ok(queue) => queue,
        Err(e) => {
            eprintln!("cannot open the queue ({e})");
            return ExitCode::from(1);
        }
    };
    // The notification sink for the daemon's runs: the review queue
    // and the dispatcher notify it when an item needs human
    // attention. The webhooks come from the environment; without
    // them the sink is a no-op and the run behaves exactly as before.
    // The UI base travels with the notifier from the start:
    // the startup reclaim below flushes
    // escalations, and without the base those notifications go out
    // without the UI link line even when ui_base_url is configured
    // -- the loop sets it again on every cycle from the reloaded
    // config (see below), so this set only covers the reclaim
    // before the loop starts. Same shape as the one-shot runs
    // in main.rs.
    let notifier = Notifier::from_env_with_config(&config);
    queue.set_notifier(notifier);
    let observer = match Observer::initialize_for_writer(&config.observer, queue_path, dry_run) {
        Ok(observer) => observer,
        Err(e) => {
            eprintln!("cannot initialize the budget observer ({e})");
            return ExitCode::from(1);
        }
    };
    if let Err(e) = daemon_startup_budget_check(&config, dry_run, testing, &observer) {
        eprintln!("{e}");
        return ExitCode::from(1);
    }
    // The stage-timing store: one per daemon, passed into every
    // cycle.
    let metrics = Arc::new(Metrics::new());
    // The claim window is the configured per-backend window,
    // the same one backend selection reads: a watcher that touched
    // its marker inside it is live, so the startup reclaim
    // preserves the request it is about to claim.
    let claim_window = |backend: crate::config::AgentBackend| {
        config
            .agent
            .as_ref()
            .map(|agent| agent.claim_window_secs(backend))
            .unwrap_or(crate::config::DEFAULT_CLAIM_WINDOW_SECS)
    };
    // Grader-container recovery at startup: a previous daemon
    // that crashed after a grader launch left its persisted
    // identity record under the workdir root; reconcile
    // exactly those containers (live only) before the first
    // cycle, beside the startup reclaim.
    if dry_run.live()
        && let Some(agent) = &config.agent
    {
        crate::grader::reconcile_grader_containers(
            std::path::Path::new(&agent.workdir_root),
            &PodmanInspector,
        );
    }
    let startup_reclaim_timer = metrics.timer(STAGE_RECLAIM);
    let startup_reclaim = reclaim_at_startup(&mut queue, now_unix(), dry_run, &claim_window);
    drop(startup_reclaim_timer);
    match startup_reclaim {
        Ok(reclaim) => eprintln!(
            "reclaim at startup: queue requeued {} parked {} content-silence {}, review requeued {} parked {} content-silence {}",
            reclaim.queue_requeued,
            reclaim.queue_parked,
            reclaim.queue_content_silence,
            reclaim.review_requeued,
            reclaim.review_parked,
            reclaim.review_content_silence
        ),
        Err(e) => {
            eprintln!("cannot reclaim stale locks at startup ({e})");
            return ExitCode::from(1);
        }
    }
    // The mode boundary shared by the daemon loop, the API
    // thread, and the Repology prefetch thread, seeded from
    // the startup config before any of them spawn: a flip
    // either side ratchets binds the others at once.
    let mode_boundary = SharedModeBoundary::new(&config, dry_run_override, testing_override);
    // The Repology dump handle shared across cycles and with
    // the background prefetch thread: cycle lookups defer to
    // the warmed map and never download in-cycle. The
    // namespace is the startup fork; the prefetch thread
    // checks the shared boundary before every attempt, so
    // a dry gate over the live namespace or an engaged kill
    // switch pauses downloads into the startup namespace
    // as soon as the flip is observed, not next cycle.
    let repology_namespace_shadow = queue.is_shadow();
    let repology_dump = crate::watcher::repology_state_dir(queue_path).map(|dir| {
        let dump = crate::collectors::repology::dump_for_state_dir(
            http,
            dir.clone(),
            repology_namespace_shadow,
        );
        (dir, dump)
    });
    if let Some((_, dump)) = &repology_dump {
        spawn_repology_dump_prefetch(
            dump.prefetch_handle(),
            mode_boundary.clone(),
            repology_namespace_shadow,
        );
    }
    let mut current = config;
    // The queue is shared with the API server thread:
    // the thread serves snapshots of the in-memory queue, never
    // the file, and takes them under a try_lock, so a cycle
    // never blocks on a dashboard request
    // (and a request never blocks on a cycle). The handle is
    // intentionally dropped: the thread is detached and serves
    // until the process exits.
    let (wake, requests) = std::sync::mpsc::sync_channel(32);
    queue.check_wake = Some(wake);
    let shared_queue = Arc::new(Mutex::new(queue));
    // The observer is shared with the API server thread
    // the same way: the thread snapshots the budget from the
    // in-memory observer, never the ledger file, so the panel
    // shows live reservations. The daemon loop locks
    // it per cycle, like the queue.
    let shared_observer = Arc::new(Mutex::new(observer));
    let api_state = Arc::new(ApiState {
        queue: Arc::clone(&shared_queue),
        observer: Arc::clone(&shared_observer),
        published: ArcSwap::from_pointee(PublishedState::default()),
        config_path: config_path.to_string(),
        queue_path: queue_path.to_string(),
        dry_run_override,
        testing_override,
        mode_boundary,
        broker_state: Arc::new(crate::worker_broker::BrokerState::new(
            crate::live_gate::LiveGate::resolve(&current, dry_run, testing.enabled()),
        )),
        metrics: Arc::clone(&metrics),
        mutation_token,
    });
    // Seed the published API state from the freshly loaded
    // queue and observer, so the first request already renders the
    // daemon's state as-is instead of 503ing until a request
    // lands between cycles.
    // Capture the namespace, then load outside the lock:
    // a temporary guard in the load argument would hold
    // the queue lock for the whole trail read.
    let shadow = lock_queue(&shared_queue).is_shadow();
    let releaser_audit = api_state.load_releaser_audit(shadow);
    api_state.publish(
        &lock_queue(&shared_queue),
        &lock_observer(&shared_observer),
        None,
        CycleStatus::default(),
        releaser_audit,
    );
    // Seed the classification health from a ruleset load, so
    // a missing or invalid ruleset banners from startup —
    // including a paused daemon that never reaches the
    // classify stage — instead of only after the first cycle
    // that classifies. Each classification replaces it.
    api_state.record_review_classification(Some(classification_health(
        &crate::review_queue::resolve_review_ruleset_path(
            review_ruleset_path,
            review_ruleset_explicit,
            config_path,
        ),
    )));
    // The daemon API listener (JSON/mutations for the
    // standalone UI): fatal on bind failure when enabled,
    // disabled explicitly by `api_port: 0` (headless).
    let _api_server = match start_api_listener(Arc::clone(&api_state), &current) {
        Ok(handle) => handle,
        Err(e) => {
            eprintln!("cannot start the daemon API ({e})");
            return ExitCode::from(1);
        }
    };
    // Freshly opened, the in-memory queue matches the file.
    let mut queue_clean = true;
    // The auth circuit breaker lives across cycles: a rejected
    // credential stops collect until it changes or the probe
    // interval elapses (see `AuthBreaker`).
    // Restore the persisted breaker: a restart must not
    // re-present rejected credentials (see `AuthBreaker::save`).
    let (mut auth_breaker, breaker_path) =
        AuthBreaker::load_for_mode(queue_path, dry_run.enabled(), now_unix(), &|salt| {
            credential_fingerprint(&current, salt)
        });
    auth_breaker.set_broker_state(api_state.broker_state.clone());
    // A dry-flip drain hold whose save failed: the flip
    // stays held and the save retries every cycle until it
    // lands (see `persist_dry_drain_hold`).
    let mut dry_drain_hold_unsaved = false;
    let mut requested = false;
    let mut last_poll = std::time::Instant::now();
    let mut interval = Duration::ZERO;
    let mut config_current;
    loop {
        // Scope Apply holds this same lock through replacement.
        let mut queue = lock_queue(&shared_queue);
        // Clamp and publish the restriction before the
        // filing-alias lookup and drain-hold persistence
        // below: a running broker must not authorize
        // against the previous gate during that I/O.
        // Capture the switch generation before reading the
        // file: a snapshot read before an operator switch
        // must not undo it when this clamp lands.
        let snapshot_generation = api_state.mode_boundary.releaser_switch_generation();
        let reloaded = load_config(config_path);
        config_current = clamp_cycle_config(
            &api_state.mode_boundary,
            &api_state.broker_state,
            &mut current,
            snapshot_generation,
            reloaded,
        );
        // The dry-run gate follows the clamped config unless the
        // CLI or env overrode it at startup: a reload may turn
        // dry-run on from this cycle, never off. The namespace
        // stays the startup fork (see `apply_dry_run_reload`).
        let effective = effective_dry_run(dry_run_override, current.dry_run);
        // Dry turning on over the live namespace removes the
        // cycle drain-hold (the gate is no longer live), so
        // hold recorded and in-flight work first, while the
        // store still writes live: adding dry-run beside
        // kill/report-only must not release the brake. A
        // daemon that starts dry on the shadow namespace
        // never holds the live store; `holds_filing` covers
        // dry while it runs, and the restart-live residual
        // is the operator's restart decision.
        let mut dry_flip_held = false;
        if effective && dry_run.live() && !queue.is_shadow() {
            let filing_alias = crate::pipeline::filing_alias();
            if persist_dry_drain_hold(
                &mut queue,
                dry_run,
                filing_alias.as_deref(),
                dry_drain_hold_unsaved,
            ) {
                dry_drain_hold_unsaved = false;
            } else {
                dry_drain_hold_unsaved = true;
                dry_flip_held = true;
                queue_clean = false;
                // The operator asked for a safe gate; until
                // the hold persists, the kill switch is that
                // gate for this cycle — never the live
                // snapshot the dry flip was replacing.
                current.kill_switch = true;
            }
        }
        let dry_flipped =
            !dry_flip_held && apply_dry_run_reload(dry_run, effective, queue.is_shadow());
        // No gate publish for the prefetch thread: it reads
        // the shared mode boundary before every attempt, so
        // this cycle's clamp (and any API clamp between
        // cycles) already binds its next attempt.
        // The testing mode follows the clamped config the same way:
        // a reload may turn testing on from this cycle, never
        // off. A flip is logged loudly, like the startup mode.
        let testing_effective = effective_testing(testing_override, current.testing);
        let testing_flipped = testing_effective != testing.enabled();
        if testing_flipped {
            testing.set_enabled(testing_effective);
            eprintln!(
                "testing mode changed from the reloaded config: now {}",
                if testing_effective {
                    "testing"
                } else {
                    "normal"
                }
            );
            testing.log_mode();
        }
        // Either flip can leave the testing hold inert: testing
        // turning on under dry-run, or dry-run turning on while
        // testing stays enabled. Warn once, like at startup.
        if dry_flipped || testing_flipped {
            testing.warn_if_dry_run(dry_run);
        }
        // Publish the cycle's gate to running brokers: the
        // boundary ratchet and the dry/testing flips above
        // bind mutating broker operations from here, and the
        // API reload path tightens between cycles. The cycle
        // reset loosens only the cycle component (a held dry
        // flip's forced kill switch releases once the hold
        // persists); the boundary publishes as a separate
        // tighten-only restriction, so an API clamp landing
        // between the boundary read above and this reset
        // stands at every instant, with no overwrite window.
        api_state
            .broker_state
            .set_gate(crate::live_gate::LiveGate::resolve(
                &current,
                dry_run,
                testing.enabled(),
            ));
        api_state
            .mode_boundary
            .publish_restriction(&api_state.broker_state);
        let cycle_started = now_unix();
        api_state.mark_cycle_started(cycle_started);
        // Rebuild the OBS client from the current credential
        // resolution every cycle: rotation recovery must reach
        // the pipeline and cleanup, not only the poll. A build
        // failure presents nothing; the cycle still finishes
        // (queue reload, finished publish, breaker save) instead
        // of leaving the dashboard showing it in progress.
        let (obs, obs_url) = match default_obs_binding(geectl_http) {
            Ok(obs) => obs,
            Err(e) => {
                eprintln!(
                    "cannot build the OBS client ({e}): skipping this cycle, no forge work presented"
                );
                finish_cycle_without_obs_client(
                    &api_state,
                    queue,
                    queue_clean,
                    dry_run,
                    current.ui_base_url.clone(),
                    current.trust.notify,
                    cycle_started,
                    &auth_breaker,
                    &breaker_path,
                    requested,
                );
                if requested {
                    std::thread::sleep(interval.saturating_sub(last_poll.elapsed()));
                    requested = false;
                } else {
                    std::thread::sleep(Duration::from_secs(current.planner.poll_interval_seconds));
                }
                continue;
            }
        };
        let (outcome, clean) = {
            let mut observer = lock_observer(&shared_observer);
            let reloaded = maybe_reload_queue(&mut queue, queue_clean, dry_run);
            queue.check_instance = verified_check_instance(
                config_current,
                &obs_url,
                crate::queue::checks::current_instance,
            );
            api_state.watch_cycle(&mut queue, reloaded);
            // The notification link line follows the reloaded config:
            // a base-URL change lands this cycle.
            queue
                .notifier()
                .set_ui_base_url(current.ui_base_url.clone());
            queue.notifier().set_trust_mode(current.trust.notify);
            let factory = FactoryClient::new(&obs);
            // The maintained Leap set reads through the
            // maintenance Gitea instance (geectl's
            // `maintained_packages` leaf needs both arms):
            // select it only when a git-maintained Leap
            // target runs, so a Factory-only daemon spends
            // no selection. No client leaves the set
            // unavailable and the Leap scope fails closed on
            // it; the selection error is already logged by
            // the selector.
            let leap_gitea = if current.targets.iter().any(|t| t.is_git_maintained()) {
                let pool_host = (!current.maintenance_gitea_host.is_empty())
                    .then_some(current.maintenance_gitea_host.as_str());
                crate::pipeline::maintenance_gitea_client(geectl_http, pool_host)
                    .client
                    .map(|(_, client)| client)
            } else {
                None
            };
            let mut watcher = Watcher::new(http, FactoryClient::new(&obs), None, dry_run)
                .with_targets(current.targets.clone())
                .with_leap_cves(current.leap_cves.clone())
                .with_testing_mode(testing.enabled())
                .with_leap_scope_bound(crate::watcher::leap_scope_bound(
                    &current.packages,
                    &current.exclusions,
                ))
                .with_leap_gitea_client(leap_gitea);
            if let Some((dir, dump)) = &repology_dump {
                watcher =
                    watcher.with_repology_shared_dump(dir.clone(), repology_namespace_shadow, dump);
            }
            watcher = watcher.with_csaf_discovery_state(
                crate::watcher::csaf_discovery_state_path(queue_path, repology_namespace_shadow),
                repology_namespace_shadow,
            );
            watcher = watcher.with_forge_tokens_from_env();
            let fingerprint = credential_fingerprint(&current, auth_breaker.salt());
            let (outcome, mut clean, poll, coverage, review_classification) = cycle_with_state(
                geectl_http,
                http,
                &obs,
                &factory,
                &watcher,
                &current,
                &mut queue,
                &mut observer,
                queue_path,
                // Resolved per cycle, like status per
                // invocation: a ruleset mounted beside the
                // config after startup classifies without a
                // restart, and the two surfaces never disagree
                // on which file is in force.
                &crate::review_queue::resolve_review_ruleset_path(
                    review_ruleset_path,
                    review_ruleset_explicit,
                    config_path,
                ),
                dry_run,
                testing,
                queue_clean,
                &metrics,
                &mut auth_breaker,
                &fingerprint,
                requested,
                config_current,
                &api_state.broker_state,
            );
            queue.on_progress = None;
            // Publish the cycle-end state before releasing the
            // locks, so the dashboard always has a snapshot to
            // serve — even when no request ever lands between
            // cycles.
            if let Some(summary) = poll
                .as_ref()
                .and_then(|attempt| match attempt {
                    PollAttempt::Succeeded { summary, .. } => Some(summary),
                    _ => None,
                })
                .filter(|_| {
                    !requested
                        && crate::live_gate::MayAct::resolve(&current, dry_run, testing.enabled())
                            .live_run()
                        && !auth_breaker.is_tripped()
                        && queue.entries().iter().any(crate::obs_build::active)
                })
            {
                // Keep both mutexes free during OBS I/O, then publish one coherent take.
                drop(observer);
                drop(queue);
                let changed = crate::obs_build::poll(&shared_queue, &summary.down, dry_run);
                if let Some(rejection) = crate::error::take_typed_auth_rejection() {
                    eprintln!(
                        "OBS build auth rejection ({}): auth circuit breaker tripped",
                        rejection.kind_label()
                    );
                    auth_breaker.trip(now_unix(), &fingerprint, rejection.reason);
                }
                queue = lock_queue(&shared_queue);
                observer = lock_observer(&shared_observer);
                if changed && let Err(e) = queue.save(dry_run) {
                    eprintln!("cannot save OBS build observations: {e}");
                    clean = false;
                }
            }
            api_state.record_coverage(coverage);
            api_state.record_review_classification(review_classification);
            // The audit trail loads outside both locks:
            // reading and validating it must never hold
            // queue mutations hostage to disk I/O. A
            // mutation landing during the load rides the
            // publish snapshot below.
            let shadow = queue.is_shadow();
            drop(observer);
            drop(queue);
            let releaser_audit = api_state.load_releaser_audit(shadow);
            queue = lock_queue(&shared_queue);
            observer = lock_observer(&shared_observer);
            api_state.publish(
                &queue,
                &observer,
                poll,
                CycleStatus {
                    in_progress: false,
                    started_at: Some(cycle_started),
                    finished_at: Some(now_unix()),
                },
                releaser_audit,
            );
            (outcome, clean)
        };
        drop(queue);
        queue_clean = clean;
        persist_auth_breaker(&auth_breaker, &breaker_path, dry_run);
        match outcome {
            CycleOutcome::Continue | CycleOutcome::Paused => {}
            CycleOutcome::Stop(reason) => {
                eprintln!("stopping ({reason}): daemon finishing");
                return ExitCode::from(0);
            }
            CycleOutcome::StopFailed(reason) => {
                eprintln!("stopping ({reason}): daemon finishing");
                return ExitCode::from(1);
            }
        }
        if !requested {
            last_poll = std::time::Instant::now();
            interval = Duration::from_secs(current.planner.poll_interval_seconds);
        }
        let remaining = interval.saturating_sub(last_poll.elapsed());
        requested = !remaining.is_zero()
            && requests.recv_timeout(remaining).is_ok()
            && last_poll.elapsed() < interval;
    }
}
