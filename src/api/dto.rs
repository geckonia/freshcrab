use super::*;

/// API read authorization: loopback peer, or the configured
/// daemon token presented as a bearer; a presented header
/// must validate even from loopback, as mutations judge.
pub(crate) fn read_authorized(
    peer: Option<SocketAddr>,
    authorization: Option<&str>,
    token: Option<&str>,
) -> bool {
    mutation_authorized(peer, authorization, token).is_some()
}

/// Route one parsed request to its response, without writing
/// it: the caller owns the socket write, outside the request
/// timer. `None` drops the connection with no response (the
/// log stream could not be made nonblocking). One published
/// read per request, reused by every branch: the availability
/// check and the dashboard take are the same read, so the
/// published metrics map is cloned once, not once per check.
pub(crate) fn route_connection(
    stream: &TcpStream,
    state: &ApiState,
    fallback: &mut FallbackCache,
    config: &mut Config,
    config_cache: &mut ConfigCache,
    scan_cache: &mut ScanCache,
    request: &HttpRequest,
) -> Option<Response> {
    // API reads carry the queue, logs and spend: a
    // non-loopback peer must present the configured daemon
    // token (the UI forwards its server-side token on the
    // bridge hop), so a bridge neighbour or wrongly published
    // port cannot read them unauthenticated. Loopback
    // without a presented header keeps the local shape; a
    // presented header must validate, exactly as mutations.
    if matches!(route_class(&request.path), Some(RouteClass::ApiRead))
        && !read_authorized(
            attested_peer(request, stream.peer_addr().ok()),
            request.authorization.as_deref(),
            state.mutation_token.as_deref(),
        )
    {
        return Some(Response::forbidden(true));
    }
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

pub(crate) fn refused_request(
    _stream: &TcpStream,
    _target: Option<&str>,
    response: Response,
) -> Response {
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
pub(crate) fn scrub_spawn_identity(spawn: &mut crate::queue::SpawnRecord) {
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

/// The served copy of one incoming escalation: evidence
/// lines scrubbed through the same helper every other
/// served surface uses. `/api/state` and `/api/item` both
/// serve this copy, so the item page never carries evidence
/// the snapshot would have scrubbed.
pub(crate) fn served_incoming(
    escalation: &crate::review_queue::IncomingEscalation,
) -> crate::review_queue::IncomingEscalation {
    let mut served = escalation.clone();
    served.evidence = served
        .evidence
        .iter()
        .map(|line| ocr::scrubbed(line))
        .collect();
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
    if let Some(prepared) = &mut served.prepared_action {
        prepared.body = ocr::scrubbed(&prepared.body);
        prepared.fingerprint = ocr::scrubbed(&prepared.fingerprint);
        prepared.evidence = prepared
            .evidence
            .iter()
            .map(|line| ocr::scrubbed(line))
            .collect();
    }
    served.prepared_dismissed.clear();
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

/// The served copy of one unknown item: every reason-shaped
/// field scrubbed through the same helper the status and UI
/// rows read. `notified_reason` and `pending_reason` are
/// verbatim copies of `reason` (recorded at notify time,
/// promoted on delivery), so scrubbing `reason` alone would
/// carry an OCR NO-GO excerpt across `/api/state` in the
/// notify fields beside the withheld reason. Ordinary
/// reasons cross verbatim, like an entry's.
pub(crate) fn served_unknown_item(
    item: &crate::queue::UnknownItemRecord,
) -> crate::queue::UnknownItemRecord {
    let mut served = item.clone();
    served.reason = crate::worker::public_escalation_reason(&served.reason).to_string();
    served.notified_reason = served
        .notified_reason
        .as_deref()
        .map(|reason| crate::worker::public_escalation_reason(reason).to_string());
    served.pending_reason = served
        .pending_reason
        .as_deref()
        .map(|reason| crate::worker::public_escalation_reason(reason).to_string());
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
pub(crate) fn comparison_view_dto(entry: &QueueEntry) -> ComparisonViewDto {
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
pub(crate) fn entry_view(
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
pub(crate) fn handle_entry_view(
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
    // One scan read for the whole response: `instances.present`
    // and `watch_health` judge the same scan, so a config change
    // between reads cannot make them disagree.
    let scan = scan_cache.current();
    let instances = match &scan {
        Some(scan) => InstancesDto {
            present: Some(
                present_instance_names(scan, config)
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
            unknown_items: snapshot
                .unknown_items
                .iter()
                .map(served_unknown_item)
                .collect(),
            last_cycle_dispatch: snapshot.last_cycle_dispatch.clone(),
            srs_filed_today: snapshot.srs_filed_today,
            reserved_sr_slots: snapshot.reserved_sr_slots,
            hygiene_watched: snapshot.hygiene_watched.iter().cloned().collect(),
            hygiene: {
                // Clone once and scrub each reason in place:
                // a struct-update clone would copy the whole
                // findings vector only to drop it.
                let mut hygiene = snapshot.hygiene.clone();
                for finding in &mut hygiene.findings {
                    finding.reason = ocr::scrubbed(&finding.reason);
                }
                hygiene
            },
            snapshot_at: snapshot.snapshot_at,
            incoming: snapshot.incoming.iter().map(served_incoming).collect(),
            incoming_total: snapshot.incoming_total,
            incoming_warnings: snapshot.incoming_warnings.clone(),
            incoming_last_poll_unix: snapshot.incoming_last_poll_unix,
            incoming_arms_scanned: snapshot.incoming_arms_scanned,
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
            review_comment_stage: config.review_comment_stage,
            review_request_changes_stage: config.review_request_changes_stage,
            review_accept_stage: config.review_accept_stage,
            review_follow_up_stage: config.review_follow_up_stage,
            incoming_poll: config.incoming_poll,
            github_tracking_repos: config.github_queue_repos.clone(),
            github_tracking_repos_by_host: config.github_queue_repos_by_host.clone(),
            watch_warning: config.watch_scope_warning(),
            trust: config.trust,
        },
        instances,
        tool_metrics: dashboard.tool_metrics.clone(),
        efficiency_metrics: dashboard.efficiency_metrics.clone(),
        mutation_token_configured,
        coverage: dashboard.coverage.clone(),
        review_classification: dashboard.review_classification.clone(),
        releaser_audit: dashboard.releaser_audit.clone(),
        watch_health: watch_health(config, config_error, scan.as_deref()),
    }
}

/// The configured forge legs that cannot poll, for the
/// operator banner: direct forges from config plus credential
/// presence, OBS/Gitea legs judged against the instance
/// scan (`geectl_watch_health`). A config naming no forge at
/// all carries one empty-forge entry: nothing is polled, and
/// the banner names that instead of reading the empty leg
/// list as healthy. An unreadable config derives nothing —
/// the config-error banner already names that failure, and
/// defaults must not invent forge legs.
fn watch_health(
    config: &Config,
    config_error: Option<&str>,
    scan: Option<&InstanceScan>,
) -> Vec<crate::api_dto::WatchHealthDto> {
    let mut out: Vec<crate::api_dto::WatchHealthDto> = if config_error.is_some() {
        Vec::<crate::sources::registry::WatchHealth>::new()
    } else {
        crate::sources::registry::configured_watch_health(config, &crate::sources::env_token)
    }
    .into_iter()
    .map(|health| crate::api_dto::WatchHealthDto {
        forge: health.forge.as_str().to_string(),
        instance: health.instance,
        reason: health.reason,
    })
    .collect();
    if config_error.is_none() && crate::sources::registry::no_forge_legs(config) {
        out.push(crate::api_dto::WatchHealthDto {
            forge: String::new(),
            instance: String::new(),
            reason: "no forges configured; no forge leg is polled".to_string(),
        });
    }
    // OBS/Gitea legs judged against the scan: a configured
    // leg with no client on its arm banners by name. Geectl
    // instances the config never names are not a leg.
    if config_error.is_none()
        && let Some(scan) = scan
    {
        for health in crate::sources::registry::geectl_watch_health(config, scan) {
            out.push(crate::api_dto::WatchHealthDto {
                forge: health.forge.as_str().to_string(),
                instance: health.instance,
                reason: health.reason,
            });
        }
    }
    out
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
    if request.path == role_switch::PATH {
        return role_switch::handle(request, config_path, mode_boundary, remote, mutation_token);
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
    if request.path == "/api/prepared-action" {
        if request.method != "POST" {
            return Response::method_not_allowed_post(true);
        }
        return handle_prepared_action(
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
                Ok(Some(Item::Incoming(escalation))) => {
                    Response::json(&ItemResponseDto::Incoming(ItemIncomingResponseDto {
                        snapshot_at: snapshot.snapshot_at,
                        served_at,
                        obs_build: None,
                        kind: IncomingKindDto,
                        item: Box::new(served_incoming(escalation)),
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
