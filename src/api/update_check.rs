use super::*;
use crate::api_dto::{UpdateCheckRequest, UpdateCheckResponse};
use crate::queue::checks::{self, Admission};

pub(super) const PATH: &str = "/api/update-check";

fn reply(status: u16, reason: &'static str, id: Option<u64>, message: &str) -> Response {
    Response {
        status,
        reason,
        ..Response::json(&UpdateCheckResponse {
            id,
            status: message.to_string(),
        })
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn handle(
    request: &HttpRequest,
    queue: &Mutex<Queue>,
    queue_path: &str,
    published: &ArcSwap<PublishedState>,
    dashboard: &DashboardSnapshot,
    config_path: &str,
    config_error: Option<&str>,
    dry_run_override: Option<bool>,
    testing_override: Option<bool>,
    remote: Option<SocketAddr>,
    mutation_token: Option<&str>,
    broker_state: &crate::worker_broker::BrokerState,
    mode_boundary: &crate::config::SharedModeBoundary,
) -> Response {
    handle_with(
        request,
        queue,
        queue_path,
        published,
        dashboard.snapshot.check_instance.as_deref(),
        config_path,
        config_error,
        dry_run_override,
        testing_override,
        remote,
        mutation_token,
        broker_state,
        mode_boundary,
        checks::current_instance,
    )
}

#[allow(clippy::too_many_arguments)]
fn handle_with(
    request: &HttpRequest,
    queue: &Mutex<Queue>,
    queue_path: &str,
    published: &ArcSwap<PublishedState>,
    snapshot_check_instance: Option<&str>,
    config_path: &str,
    config_error: Option<&str>,
    dry_run_override: Option<bool>,
    testing_override: Option<bool>,
    remote: Option<SocketAddr>,
    mutation_token: Option<&str>,
    broker_state: &crate::worker_broker::BrokerState,
    mode_boundary: &crate::config::SharedModeBoundary,
    resolve: impl FnMut() -> Option<String>,
) -> Response {
    let response = post(
        request,
        queue,
        queue_path,
        published,
        snapshot_check_instance,
        config_path,
        config_error,
        dry_run_override,
        testing_override,
        remote,
        mutation_token,
        broker_state,
        mode_boundary,
        resolve,
    );
    crate::api::audit_log_outcome(
        format!(
            "freshcrab-api: update check from {remote:?}: {}",
            response.status
        ),
        response.status,
    );
    response
}

/// Read the disk-refreshed checks back into the publication:
/// overlay on the disk path, refresh on the live path. The
/// act changed no store state, so a live refresh only
/// updates an existing snapshot instead of creating a
/// half-publication with no budget take.
fn read_back_checks(
    published: &ArcSwap<PublishedState>,
    locked: &OperatorQueue<'_>,
    before_checks: &[crate::queue::checks::Check],
) {
    if locked.is_live() {
        if published.load().snapshot.is_some() {
            refresh_published_snapshot(published, locked);
        }
    } else {
        overlay_published_checks(published, before_checks, &locked.update_checks);
    }
}

#[allow(clippy::too_many_arguments)]
fn post(
    request: &HttpRequest,
    queue: &Mutex<Queue>,
    queue_path: &str,
    published: &ArcSwap<PublishedState>,
    snapshot_check_instance: Option<&str>,
    config_path: &str,
    config_error: Option<&str>,
    dry_run_override: Option<bool>,
    testing_override: Option<bool>,
    remote: Option<SocketAddr>,
    mutation_token: Option<&str>,
    broker_state: &crate::worker_broker::BrokerState,
    mode_boundary: &crate::config::SharedModeBoundary,
    mut resolve: impl FnMut() -> Option<String>,
) -> Response {
    // Loopback-only: a loopback peer with no credential, or
    // the UI attesting its validated loopback caller with
    // the server-side token plus the protocol header.
    if let Some(refusal) = loopback_only_attestation_refusal(
        crate::api::attested_peer(request, remote),
        request.authorization.as_deref(),
        mutation_token,
        request.update_check_v1,
        UPDATE_CHECK_PROTOCOL_MESSAGE,
        request.method == "POST",
    ) {
        return refusal;
    }
    if request.method != "POST" {
        return Response::method_not_allowed_post(true);
    }
    // A legacy UI proxy forwards from a loopback peer but
    // cannot send the protocol header: name the upgrade,
    // not the topology rule the operator already satisfies.
    if !request.update_check_v1 {
        return Response::forbidden_message(true, UPDATE_CHECK_PROTOCOL_MESSAGE);
    }
    if !is_json_content_type(request.content_type.as_deref()) {
        return Response::unsupported_media_type(true);
    }
    let Some(body) = parse_mutation_body::<UpdateCheckRequest>(&request.body) else {
        return Response::bad_request(true);
    };
    if !request.query.is_empty() || !checks::valid(&body.package) {
        return Response::bad_request(true);
    }
    // The router already clamped its per-request reload to
    // the shared mode boundary; a failed reload refuses here
    // instead of acting on the last good config.
    // The per-attempt reload below clamps to that same shared
    // boundary — the one seeded with the daemon's dry-run and
    // testing overrides — so a file flip toward live between
    // attempts cannot loosen the mode, and a `--no-testing`
    // daemon never publishes a Testing gate from a file that
    // says `testing: true`.
    if config_error.is_some() {
        return Response::service_unavailable(true, "Cannot verify the current configuration");
    }
    // During a cycle the live queue is held: the check lands on
    // the coordinated disk queue instead of refusing for the
    // cycle's whole length, and the scheduled cycle picks the
    // pending check up (no wake channel crosses to the disk
    // queue). The instance binding validates against the live
    // queue's bound instance, or the published snapshot's while
    // the cycle holds the lock. `request_check` is itself a
    // disk CAS; a `Changed` answer retries on a fresh queue with
    // the whole binding — config, scope, kill switch, resolved
    // instance — re-validated per attempt, so a scope apply or
    // kill switch landing between attempts binds the retry.
    let package = sanitize_for_log(&body.package);
    let instance = sanitize_for_log(&body.instance);
    // The admission outcome rides the outer peer/status
    // line as deferred detail: one combined single-line
    // entry, never a pretty-printed body and never a
    // detail line suppressing the summary.
    let mut outcome = format!("instance={instance} package={package} outcome=changed");
    let mut response = reply(409, "Conflict", None, "Queue changed: retry the check");
    for attempt in 1..=crate::queue::HEARTBEAT_SAVE_ATTEMPTS {
        let snapshot_generation = mode_boundary.releaser_switch_generation();
        let Ok(mut config) = load_config(config_path) else {
            return Response::service_unavailable(true, "Cannot verify the current configuration");
        };
        mode_boundary.clamp_reload(snapshot_generation, &mut config);
        // Publish a safe flip this attempt observed to
        // running brokers now, before the resolve and
        // queue I/O below: the router reload published
        // what it observed, this per-attempt reload may
        // observe a newer flip.
        broker_state.tighten_gate(mode_boundary.gate());
        let resolved = resolve();
        // Dry-run manual checks queue into the shadow fork and
        // run discovery there; the disk fork follows the mode.
        let dry_run = DryRun::new(effective_dry_run(dry_run_override, config.dry_run));
        let mut locked =
            match operator_queue(queue, queue_path, config.ui_base_url.clone(), &dry_run) {
                Ok(locked) => locked,
                Err(response) => return response,
            };
        let bound_instance = if locked.is_live() {
            locked.check_instance.as_deref()
        } else {
            snapshot_check_instance
        };
        if bound_instance != Some(body.instance.as_str())
            || resolved.as_deref() != Some(body.instance.as_str())
            || body.target != "factory"
            || !checks::supported(&config)
        {
            return reply(409, "Conflict", None, "Blocked: refresh the Factory target");
        }
        // Admission refuses on the exact inputs, not the
        // collapsed gate: dry+report resolves to dry-run,
        // but report-only never allowed the shadow queueing
        // a dry-only check gets.
        if crate::live_gate::MayAct::resolve(
            &config,
            &dry_run,
            effective_testing(testing_override, config.testing),
        )
        .paused_or_report_only()
        {
            return reply(409, "Conflict", None, "Blocked: paused or report-only mode");
        }
        // A namespace mismatch (config flipped without restart)
        // blocks instead of queueing on the other fork: the
        // daemon store when the lock is free, the published
        // snapshot's namespace while a cycle holds it.
        if !locked.namespace_matches(&dry_run)
            || published
                .load()
                .snapshot
                .as_ref()
                .is_some_and(|snapshot| snapshot.shadow != dry_run.enabled())
        {
            return reply(
                409,
                "Conflict",
                None,
                "Blocked: dry-run namespace mismatch; restart to change mode",
            );
        }
        if !config.watched(&body.package) {
            return reply(
                409,
                "Conflict",
                None,
                "Blocked: package outside the configured scope",
            );
        }
        let before_checks = locked.update_checks.clone();
        let admission =
            locked.request_check(&body.instance, body.package.clone(), now_unix(), &dry_run);
        let changed = matches!(admission, Ok(Admission::Changed));
        response = match admission {
            Ok(Admission::Queued(id)) => {
                if locked.is_live() {
                    refresh_published_snapshot(published, &locked);
                    if let Some(wake) = &locked.check_wake {
                        let _ = wake.try_send(());
                    }
                } else {
                    overlay_published_checks(published, &before_checks, &locked.update_checks);
                }
                outcome =
                    format!("instance={instance} package={package} outcome=queued id=Some({id})");
                reply(202, "Accepted", Some(id), "queued")
            }
            Ok(Admission::Pending(id)) => {
                // `request_check` refreshed the caller's checks
                // from disk; read that state back on either
                // path, like the queued arm.
                read_back_checks(published, &locked, &before_checks);
                outcome = format!(
                    "instance={instance} package={package} outcome=already pending id=Some({id})"
                );
                reply(200, "OK", Some(id), "already pending")
            }
            Ok(Admission::Limited(id)) => {
                // A cooling-down completed outcome reads back
                // with its disk label, not the stale snapshot
                // label, on either path.
                read_back_checks(published, &locked, &before_checks);
                outcome =
                    format!("instance={instance} package={package} outcome=limited id={id:?}");
                reply(
                    429,
                    "Too Many Requests",
                    id,
                    "Blocked: retry in five minutes",
                )
            }
            Ok(Admission::Changed) => {
                reply(409, "Conflict", None, "Queue changed: retry the check")
            }
            Err(e) => {
                outcome = format!(
                    "instance={instance} package={package} outcome=save failed: {}",
                    sanitize_for_log(&e.to_string())
                );
                Response::service_unavailable(true, "Could not save the check")
            }
        };
        if !changed {
            break;
        }
        if attempt < crate::queue::HEARTBEAT_SAVE_ATTEMPTS {
            std::thread::sleep(crate::queue::HEARTBEAT_SAVE_RETRY_DELAY);
        }
    }
    crate::api::audit_detail(outcome);
    response
}

#[cfg(test)]
mod tests {
    use super::*;
    const INSTANCE: &str = "obs/https/api.opensuse.org";
    const BODY: &str =
        r#"{"instance":"obs/https/api.opensuse.org","target":"factory","package":"foo"}"#;

    #[test]
    fn update_check_outcomes_audit_once_with_peer_and_status() {
        let output = crate::test_support::run_child_test(
            "api::update_check::tests::update_check_audit_child",
        );
        let stderr = String::from_utf8_lossy(&output.stderr);
        let audit: Vec<_> = stderr
            .lines()
            .filter(|line| line.starts_with("freshcrab-api: update check"))
            .collect();
        // Queued, pending, save failure and blocked: one
        // single-line entry each, peer and status included,
        // operation detail on the same line, no pretty JSON.
        assert_eq!(audit.len(), 4, "{stderr}");
        for (line, status, detail) in [
            (audit[0], ": 202;", "outcome=queued"),
            (audit[1], ": 200;", "outcome=already pending"),
            (audit[2], ": 503;", "outcome=save failed"),
            (audit[3], ": 409", ""),
        ] {
            assert!(
                line.contains("from Some(127.0.0.1:1234)") && line.contains(status),
                "{line}"
            );
            assert!(line.contains(detail), "{line}");
        }
        assert!(audit[0].contains("package=foo") && audit[0].contains("id=Some("));
        assert!(!stderr.contains("\"status\": \"queued\""), "{stderr}");
        assert_eq!(stderr.matches("save failed").count(), 1, "{stderr}");
    }

    #[test]
    fn update_check_audit_child() {
        let dir = crate::test_support::test_tempdir().unwrap();
        let path = dir.path().join("queue.json");
        let queue = Mutex::new(Queue::open(path.to_str().unwrap()).unwrap());
        queue.lock().unwrap().check_instance = Some(INSTANCE.into());
        let published = ArcSwap::from_pointee(PublishedState::default());
        let config = dir.path().join("config.yaml");
        std::fs::write(&config, "dry_run: false\nreport_only: false\n").unwrap();
        let loaded = load_config(config.to_str().unwrap()).unwrap();
        let boundary = crate::config::SharedModeBoundary::new(&loaded, None, None);
        let request = HttpRequest {
            update_check_v1: true,
            worker_protocol: false,
            authorization: None,
            cookie: None,
            csrf_token: None,
            forwarded_proto: None,
            path: PATH.into(),
            method: "POST".into(),
            query: vec![],
            content_type: Some("application/json".into()),
            body: BODY.as_bytes().to_vec(),
            loopback_trusted: false,
            forwarded_present: false,
            origin_null: false,
        };
        let send = |queue: &Mutex<Queue>| {
            crate::api::audit_request_reset();
            let response = handle_with(
                &request,
                queue,
                path.to_str().unwrap(),
                &published,
                Some(INSTANCE),
                config.to_str().unwrap(),
                None,
                None,
                None,
                Some("127.0.0.1:1234".parse().unwrap()),
                None,
                &crate::worker_broker::BrokerState::default(),
                &boundary,
                || Some(INSTANCE.into()),
            );
            crate::api::audit_request_end();
            response.status
        };
        assert_eq!(send(&queue), 202);
        assert_eq!(send(&queue), 200);
        // Save failure: the queue store path is a directory.
        let bad = dir.path().join("bad.json");
        let queue = Mutex::new(Queue::open(bad.to_str().unwrap()).unwrap());
        std::fs::create_dir(&bad).unwrap();
        queue.lock().unwrap().check_instance = Some(INSTANCE.into());
        assert_eq!(send(&queue), 503);
        // Blocked: instance no longer resolves.
        crate::api::audit_request_reset();
        let response = handle_with(
            &request,
            &queue,
            path.to_str().unwrap(),
            &published,
            Some(INSTANCE),
            config.to_str().unwrap(),
            None,
            None,
            None,
            Some("127.0.0.1:1234".parse().unwrap()),
            None,
            &crate::worker_broker::BrokerState::default(),
            &boundary,
            || Some("obs/https/other.example".into()),
        );
        crate::api::audit_request_end();
        assert_eq!(response.status, 409);
    }

    #[test]
    fn update_check_dry_plus_report_refuses_admission() {
        // Dry+report resolves to the dry-run gate, whose
        // shadow queueing a dry-only check gets — but
        // report-only admission always refused, so the
        // exact inputs judge here, not the collapsed gate.
        // The shadow queue matches the dry namespace, so
        // only the paused/report-only branch can refuse.
        let dir = crate::test_support::test_tempdir().unwrap();
        let path = dir.path().join("queue.json");
        let dry = crate::dry_run::DryRun::new(true);
        let queue = Mutex::new(Queue::open_for_mode(path.to_str().unwrap(), &dry).unwrap());
        queue.lock().unwrap().check_instance = Some(INSTANCE.into());
        let published = ArcSwap::from_pointee(PublishedState::default());
        let config = dir.path().join("config.yaml");
        std::fs::write(&config, "dry_run: true\nreport_only: true\n").unwrap();
        let loaded = load_config(config.to_str().unwrap()).unwrap();
        let boundary = crate::config::SharedModeBoundary::new(&loaded, None, None);
        let request = HttpRequest {
            update_check_v1: true,
            worker_protocol: false,
            authorization: None,
            cookie: None,
            csrf_token: None,
            forwarded_proto: None,
            path: PATH.into(),
            method: "POST".into(),
            query: vec![],
            content_type: Some("application/json".into()),
            body: BODY.as_bytes().to_vec(),
            loopback_trusted: false,
            forwarded_present: false,
            origin_null: false,
        };
        let response = handle_with(
            &request,
            &queue,
            path.to_str().unwrap(),
            &published,
            Some(INSTANCE),
            config.to_str().unwrap(),
            None,
            None,
            None,
            Some("127.0.0.1:1234".parse().unwrap()),
            None,
            &crate::worker_broker::BrokerState::default(),
            &boundary,
            || Some(INSTANCE.into()),
        );
        assert_eq!(response.status, 409, "{}", response.body);
        assert!(
            response.body.contains("paused or report-only"),
            "{}",
            response.body
        );
    }

    #[test]
    fn parser_does_not_audit_ambiguous_update_checks() {
        let output = crate::test_support::run_child_test(
            "api::update_check::tests::update_check_rejects_foreign_or_ambiguous_origins",
        );
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(
            stderr.matches("refused cross-origin update check").count(),
            0,
            "{stderr}"
        );
        assert!(!stderr.contains("other.example"));
    }

    #[test]
    fn update_check_rejects_foreign_or_ambiguous_origins() {
        for (header, allowed) in [
            ("Origin: http://localhost:8080", true),
            ("Origin: http://localhost:8081", false),
            ("Origin: null", false),
            ("Host: localhost:8080", false),
            (
                "Origin: http://localhost:8080\r\nOrigin: https://other.example",
                false,
            ),
            ("Sec-Fetch-Site: cross-site", false),
            (
                "Sec-Fetch-Site: same-origin\r\nsec-fetch-site: same-origin",
                false,
            ),
        ] {
            let wire = format!(
                "POST {PATH} HTTP/1.1\r\nHost: localhost:8080\r\nFreshcrab-Update-Check: v1\r\n{header}\r\n\r\n"
            );
            assert_eq!(parse_request(wire.as_bytes()).is_ok(), allowed);
        }
    }

    #[test]
    fn disk_check_overlay_survives_progress_and_limited_reads_back() {
        // During a cycle a queued check overlays the published
        // snapshot and a cooling-down completed outcome
        // (Limited) refreshes its stale label; the
        // stage-boundary progress publish rebuilds the
        // snapshot from the live queue, which has not merged
        // either disk write yet, and must not erase them.
        let dir = crate::test_support::test_tempdir().unwrap();
        let path = dir.path().join("queue.json");
        let path = path.to_str().unwrap();
        let queue = Mutex::new(Queue::open(path).unwrap());
        {
            let mut locked = queue.lock().unwrap();
            locked.check_instance = Some(INSTANCE.into());
            locked.update_checks.push(crate::queue::checks::Check {
                id: 1,
                instance: INSTANCE.to_owned(),
                package: "foo".to_string(),
                requested_at: now_unix().saturating_sub(10),
                completed_at: Some(now_unix().saturating_sub(10)),
                outcome: crate::queue::checks::Outcome::Current,
            });
            locked.save(&DryRun::new(false)).unwrap();
        }
        let published = ArcSwap::from_pointee(PublishedState::default());
        refresh_published_snapshot(&published, &queue.lock().unwrap());
        // The published label lags the disk outcome.
        published.rcu(|current| {
            let mut next = (**current).clone();
            let mut snapshot = (**next.snapshot.as_ref().unwrap()).clone();
            snapshot.update_checks[0].label =
                crate::queue::checks::Outcome::Pending.label().to_owned();
            next.snapshot = Some(Arc::new(snapshot));
            Arc::new(next)
        });
        let config = dir.path().join("config.yaml");
        std::fs::write(&config, "dry_run: false\nreport_only: false\n").unwrap();
        let send = |body: &str| {
            let wire = format!(
                "POST {PATH} HTTP/1.1\r\nHost: localhost:8081\r\nConnection: close\r\nContent-Length: {}\r\nContent-Type: application/json\r\nFreshcrab-Update-Check: v1\r\n\r\n{body}",
                body.len()
            );
            let request = read_request(
                &mut wire.as_bytes(),
                Instant::now() + Duration::from_secs(5),
                Some("127.0.0.1:1234".parse().unwrap()),
            )
            .unwrap();
            post(
                &request,
                &queue,
                path,
                &published,
                Some(INSTANCE),
                config.to_str().unwrap(),
                None,
                None,
                None,
                Some("127.0.0.1:1234".parse().unwrap()),
                None,
                &crate::worker_broker::BrokerState::default(),
                &crate::config::SharedModeBoundary::new(
                    &load_config(config.to_str().unwrap()).unwrap(),
                    None,
                    None,
                ),
                || Some(INSTANCE.to_string()),
            )
        };
        let held = queue.lock().unwrap();
        assert_eq!(send(BODY).status, 429);
        let label = |id: u64| {
            published
                .load()
                .snapshot
                .as_ref()
                .unwrap()
                .update_checks
                .iter()
                .find(|check| check.id == id)
                .map(|check| check.label.clone())
        };
        assert_eq!(
            label(1).as_deref(),
            Some(crate::queue::checks::Outcome::Current.label()),
            "Limited outcome stayed stale-labelled in read-back"
        );
        assert_eq!(send(&BODY.replace("foo", "bar")).status, 202);
        assert_eq!(
            label(2).as_deref(),
            Some(crate::queue::checks::Outcome::Pending.label())
        );
        refresh_published_snapshot(&published, &held);
        assert_eq!(
            label(1).as_deref(),
            Some(crate::queue::checks::Outcome::Current.label()),
            "checks overlay erased by progress publish"
        );
        assert_eq!(
            label(2).as_deref(),
            Some(crate::queue::checks::Outcome::Pending.label()),
            "queued check overlay erased by progress publish"
        );
    }

    #[test]
    fn checks_overlay_never_resurrects_merge_pruned_check() {
        // At the cap the disk act prunes id1 to queue id33,
        // but the daemon moved id1 in memory (fresh
        // completion), so its save merge keeps id1, adopts
        // id33, and prunes id2 instead. The retained overlay
        // must not push id2 back or drop id1 on the next
        // snapshot rebuild: read-back ids equal queue ids,
        // on the first rebuild and the second. Pre-merge the
        // transient union may sit past the cap; the
        // overlay never removes a row outside the act diff.
        let dir = crate::test_support::test_tempdir().unwrap();
        let path = dir.path().join("queue.json");
        let path = path.to_str().unwrap();
        let queue = Mutex::new(Queue::open(path).unwrap());
        {
            let mut locked = queue.lock().unwrap();
            locked.check_instance = Some(INSTANCE.into());
            for id in 1..=32u64 {
                locked.update_checks.push(crate::queue::checks::Check {
                    id,
                    instance: INSTANCE.to_owned(),
                    package: format!("pkg{id}"),
                    requested_at: 10,
                    completed_at: Some(20),
                    outcome: crate::queue::checks::Outcome::Current,
                });
            }
            locked.save(&DryRun::new(false)).unwrap();
        }
        let published = ArcSwap::from_pointee(PublishedState::default());
        let config = dir.path().join("config.yaml");
        std::fs::write(&config, "dry_run: false\nreport_only: false\n").unwrap();
        let send = |body: &str| {
            let wire = format!(
                "POST {PATH} HTTP/1.1\r\nHost: localhost:8081\r\nConnection: close\r\nContent-Length: {}\r\nContent-Type: application/json\r\nFreshcrab-Update-Check: v1\r\n\r\n{body}",
                body.len()
            );
            let request = read_request(
                &mut wire.as_bytes(),
                Instant::now() + Duration::from_secs(5),
                Some("127.0.0.1:1234".parse().unwrap()),
            )
            .unwrap();
            post(
                &request,
                &queue,
                path,
                &published,
                Some(INSTANCE),
                config.to_str().unwrap(),
                None,
                None,
                None,
                Some("127.0.0.1:1234".parse().unwrap()),
                None,
                &crate::worker_broker::BrokerState::default(),
                &crate::config::SharedModeBoundary::new(
                    &load_config(config.to_str().unwrap()).unwrap(),
                    None,
                    None,
                ),
                || Some(INSTANCE.to_string()),
            )
        };
        let snapshot_ids = || {
            published
                .load()
                .snapshot
                .as_ref()
                .unwrap()
                .update_checks
                .iter()
                .map(|check| check.id)
                .collect::<Vec<u64>>()
        };
        let mut held = queue.lock().unwrap();
        let moved = held
            .update_checks
            .iter_mut()
            .find(|check| check.id == 1)
            .unwrap();
        moved.outcome = crate::queue::checks::Outcome::Failed;
        moved.completed_at = Some(now_unix());
        refresh_published_snapshot(&published, &held);
        assert_eq!(send(&BODY.replace("foo", "newpkg")).status, 202);
        let read_back = snapshot_ids();
        assert!(
            read_back.contains(&1) && read_back.contains(&33),
            "overlay dropped the fresh completion or the queued check: {read_back:?}"
        );
        held.save(&DryRun::new(false)).unwrap();
        let queue_ids: Vec<u64> = held.update_checks.iter().map(|c| c.id).collect();
        assert!(
            queue_ids.contains(&1) && !queue_ids.contains(&2),
            "{queue_ids:?}"
        );
        refresh_published_snapshot(&published, &held);
        assert_eq!(snapshot_ids(), queue_ids, "overlay diverged after merge");
        refresh_published_snapshot(&published, &held);
        assert_eq!(snapshot_ids(), queue_ids, "overlay re-diverged on rebuild");
        // A no-op read-back overlay (Limited(None) shape)
        // cannot resurrect the merge-pruned check either.
        overlay_published_checks(&published, &held.update_checks, &held.update_checks);
        refresh_published_snapshot(&published, &held);
        assert_eq!(
            snapshot_ids(),
            queue_ids,
            "no-op overlay resurrected a prune"
        );
    }

    #[test]
    fn update_check_no_testing_override_never_publishes_testing_gate() {
        // A daemon pinned `--no-testing` beside a config file
        // saying `testing: true`: the router clamps the served
        // config to the shared boundary (the override pins
        // testing off there), and the per-attempt reload in
        // the check must publish that same effective gate.
        // Publishing Testing would tighten the broker
        // restriction, which no later Live cycle can release.
        let dir = crate::test_support::test_tempdir().unwrap();
        let path = dir.path().join("queue.json");
        let queue = Mutex::new(Queue::open(path.to_str().unwrap()).unwrap());
        queue.lock().unwrap().check_instance = Some(INSTANCE.into());
        let published = ArcSwap::from_pointee(PublishedState::default());
        let config = dir.path().join("config.yaml");
        std::fs::write(
            &config,
            "dry_run: false\nreport_only: false\ntesting: true\n",
        )
        .unwrap();
        let startup = load_config(config.to_str().unwrap()).unwrap();
        let boundary = crate::config::SharedModeBoundary::new(&startup, None, Some(false));
        assert_eq!(boundary.gate(), crate::live_gate::LiveGate::Live);
        // The router reload clamp the request arrives with.
        let mut served = load_config(config.to_str().unwrap()).unwrap();
        boundary.clamp_reload(boundary.releaser_switch_generation(), &mut served);
        let broker_state = crate::worker_broker::BrokerState::default();
        let request = HttpRequest {
            update_check_v1: true,
            worker_protocol: false,
            authorization: None,
            cookie: None,
            csrf_token: None,
            forwarded_proto: None,
            path: PATH.into(),
            method: "POST".into(),
            query: vec![],
            content_type: Some("application/json".into()),
            body: BODY.as_bytes().to_vec(),
            loopback_trusted: false,
            forwarded_present: false,
            origin_null: false,
        };
        let response = handle_with(
            &request,
            &queue,
            path.to_str().unwrap(),
            &published,
            Some(INSTANCE),
            config.to_str().unwrap(),
            None,
            None,
            None,
            Some("127.0.0.1:1234".parse().unwrap()),
            None,
            &broker_state,
            &boundary,
            || Some(INSTANCE.into()),
        );
        assert_eq!(response.status, 202, "{}", response.body);
        assert_eq!(
            broker_state.gate(),
            crate::live_gate::LiveGate::Live,
            "update check published a Testing restriction under --no-testing"
        );
        assert_eq!(boundary.gate(), crate::live_gate::LiveGate::Live);
    }

    #[test]
    fn update_check_authorizes_reloads_and_only_acknowledges_durable_intent() {
        let dir = crate::test_support::test_tempdir().unwrap();
        let path = dir.path().join("queue.json");
        let path = path.to_str().unwrap();
        let queue = Mutex::new(Queue::open(path).unwrap());
        queue.lock().unwrap().check_instance = Some(INSTANCE.into());
        let (wake, requests) = std::sync::mpsc::sync_channel(2);
        queue.lock().unwrap().check_wake = Some(wake);
        let published = ArcSwap::from_pointee(PublishedState::default());
        let config = dir.path().join("config.yaml");
        let live = "dry_run: false\nreport_only: false\n";
        std::fs::write(&config, live).unwrap();
        let resolved = std::cell::Cell::new(INSTANCE);
        // The router reloads the config per request and clamps
        // it to the shared mode boundary; the closure does the
        // same so the test exercises the boundary, not a fresh
        // load.
        let current = std::cell::RefCell::new(load_config(config.to_str().unwrap()).unwrap());
        let boundary = crate::config::SharedModeBoundary::new(&current.borrow(), None, None);
        let send_with_token = |body: &str, peer: &str, headers: &str, token: Option<&str>| {
            let wire = format!(
                "POST {PATH} HTTP/1.1\r\nHost: localhost:8081\r\nConnection: close\r\nContent-Length: {}\r\nContent-Type: application/json\r\n{headers}\r\n{body}",
                body.len()
            );
            let request = match read_request(
                &mut wire.as_bytes(),
                Instant::now() + Duration::from_secs(5),
                Some(peer.parse().unwrap()),
            ) {
                Ok(request) => request,
                Err(ParseError::Forbidden(_, message, _)) => {
                    return Response::forbidden_message(true, message);
                }
                Err(e) => panic!("unexpected parse error: {e:?}"),
            };
            let snapshot_generation = boundary.releaser_switch_generation();
            let config_error = match load_config(config.to_str().unwrap()) {
                Ok(mut reloaded) => {
                    boundary.clamp_reload(snapshot_generation, &mut reloaded);
                    *current.borrow_mut() = reloaded;
                    None
                }
                Err(e) => Some(e.to_string()),
            };
            post(
                &request,
                &queue,
                path,
                &published,
                Some(INSTANCE),
                config.to_str().unwrap(),
                config_error.as_deref(),
                None,
                None,
                Some(peer.parse().unwrap()),
                token,
                &crate::worker_broker::BrokerState::default(),
                &boundary,
                || Some(resolved.get().into()),
            )
        };
        let send_with =
            |body: &str, peer: &str, headers: &str| send_with_token(body, peer, headers, None);
        let local = "127.0.0.1:1234";
        let named = [
            "protocol header",
            "protocol header",
            "protocol header",
            "protocol header",
            "cross-origin",
            "server token mismatch",
        ];
        for (headers, named) in [
            "",
            "Freshcrab-Worker-Control: 1\r\n",
            "Freshcrab-Update-Check: v2\r\n",
            "Freshcrab-Update-Check: v1\r\nfreshcrab-update-check: v1\r\n",
            "Freshcrab-Update-Check: v1\r\nOrigin: https://other.example\r\n",
            "Freshcrab-Update-Check: v1\r\nAuthorization: Bearer 0123456789abcdef0123456789abcdef\r\n",
        ]
        .into_iter()
        .zip(named)
        {
            let response = send_with(BODY, local, headers);
            assert_eq!(response.status, 403, "{headers:?}");
            assert!(
                response.body.contains(named),
                "{headers:?} 403 must name {named:?}, got {}",
                response.body
            );
        }
        let send = |body: &str, peer: &str| send_with(body, peer, "Freshcrab-Update-Check: v1\r\n");
        resolved.set("obs/https/other.example");
        assert_eq!(send(BODY, local).status, 409);
        assert!(!std::path::Path::new(path).exists());
        resolved.set(INSTANCE);
        let remote = send(BODY, "192.0.2.1:1234");
        assert_eq!(remote.status, 403);
        assert!(
            remote
                .body
                .contains("host-loopback published container port"),
            "remote 403 must name the loopback rule, got {}",
            remote.body
        );
        // A legacy proxy from a remote peer is still the
        // topology refusal first; a presented credential is
        // named as such from any peer.
        let legacy_remote = send_with(BODY, "192.0.2.1:1234", "");
        assert_eq!(legacy_remote.status, 403);
        assert!(
            legacy_remote
                .body
                .contains("host-loopback published container port"),
            "legacy remote 403 must name the loopback rule, got {}",
            legacy_remote.body
        );
        let credentialed_remote = send_with(
            BODY,
            "192.0.2.1:1234",
            "Freshcrab-Update-Check: v1\r\nAuthorization: Bearer dummy\r\n",
        );
        assert_eq!(credentialed_remote.status, 403);
        assert!(
            credentialed_remote.body.contains("server token mismatch"),
            "credentialed 403 must name the credential, got {}",
            credentialed_remote.body
        );
        // Combined failures: a credential-free remote peer
        // hears the topology refusal first, which protocol
        // advice cannot fix. A request carrying a bearer
        // token is the UI proxy hop at this daemon boundary
        // (the daemon accepts that bearer; the handler
        // validates it), so its deferred protocol or
        // cross-origin refusal stands instead of advice to
        // remove Authorization. Header order must not
        // matter: the credential may arrive after the
        // offending protocol or origin header.
        for (headers, peer, named) in [
            (
                "Freshcrab-Update-Check: v2\r\n",
                "192.0.2.1:1234",
                "host-loopback published container port",
            ),
            (
                "Freshcrab-Update-Check: v1\r\nfreshcrab-update-check: v1\r\n",
                "192.0.2.1:1234",
                "host-loopback published container port",
            ),
            (
                "Freshcrab-Update-Check: v1\r\nOrigin: https://other.example\r\n",
                "192.0.2.1:1234",
                "host-loopback published container port",
            ),
            (
                "Freshcrab-Update-Check: v2\r\nAuthorization: Bearer x\r\n",
                local,
                "protocol header",
            ),
            (
                "Authorization: Bearer x\r\nFreshcrab-Update-Check: v2\r\n",
                local,
                "protocol header",
            ),
            (
                "Freshcrab-Update-Check: v1\r\nfreshcrab-update-check: v1\r\nAuthorization: Bearer x\r\n",
                local,
                "protocol header",
            ),
            (
                "Freshcrab-Update-Check: v1\r\nOrigin: https://other.example\r\nAuthorization: Bearer x\r\n",
                local,
                "cross-origin",
            ),
            (
                "Freshcrab-Update-Check: v1\r\nOrigin: http://localhost:8081\r\nOrigin: http://localhost:8081\r\nAuthorization: Bearer x\r\n",
                local,
                "cross-origin",
            ),
            (
                "Freshcrab-Update-Check: v1\r\nOrigin: https://other.example\r\nAuthorization: Bearer x\r\n",
                "192.0.2.1:1234",
                "cross-origin",
            ),
        ] {
            let response = send_with(BODY, peer, headers);
            assert_eq!(response.status, 403, "{headers:?} from {peer}");
            assert!(
                response.body.contains(named),
                "{headers:?} from {peer} must name {named:?}, got {}",
                response.body
            );
        }
        // Missing protocol header on the configured-token
        // bearer hop, from a loopback peer and from the
        // bridge peer a published container port presents
        // as: the protocol refusal names the upgrade
        // either way, never advice to remove Authorization.
        for peer in [local, "192.0.2.1:1234"] {
            let response = send_with_token(
                BODY,
                peer,
                "Authorization: Bearer 0123456789abcdef0123456789abcdef\r\n",
                Some("0123456789abcdef0123456789abcdef"),
            );
            assert_eq!(response.status, 403, "{peer}");
            assert!(
                response.body.contains("protocol header"),
                "{peer} 403 must name the protocol header, got {}",
                response.body
            );
        }
        assert!(queue.lock().unwrap().update_checks.is_empty());
        assert!(published.load().snapshot.is_none());
        assert!(requests.try_recv().is_err());
        assert!(!std::path::Path::new(path).exists());
        for bad in [
            r#"{"instance":"obs/https/api.opensuse.org","target":"factory","package":"foo","package":"foo"}"#,
            r#"{"instance":"obs/https/api.opensuse.org","target":"factory","package":"foo","bogus":1}"#,
            r#"["obs/https/api.opensuse.org","factory","foo"]"#,
        ] {
            assert_eq!(send(bad, local).status, 400, "{bad}");
        }
        for bad in [
            "..",
            "prj/foo",
            "https://example.org",
            "foo;ls",
            "foo\",\"force\":\"yes",
        ] {
            assert_eq!(send(&BODY.replace("foo", bad), local).status, 400);
        }
        for bad in [
            BODY.replace("factory", "leap"),
            BODY.replace(INSTANCE, "unknown"),
            BODY.replace(INSTANCE, "obs/default"),
        ] {
            assert_eq!(send(&bad, local).status, 409);
        }
        // During a cycle (the lock held) the check lands on the
        // coordinated disk queue instead of refusing, and a
        // duplicate answers already-pending from disk.
        let guard = queue.lock().unwrap();
        assert_eq!(send(BODY, local).status, 202);
        assert_eq!(send(BODY, local).status, 200);
        drop(guard);
        assert_eq!(Queue::open_read(path).unwrap().update_checks.len(), 1);
        let duplicate = send(BODY, local);
        assert_eq!(duplicate.status, 200);
        assert_eq!(requests.try_iter().count(), 0);
        assert!(published.load().snapshot.is_none());
        let disk = Queue::open_read(path).unwrap();
        assert_eq!(disk.update_checks.len(), 1);
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&duplicate.body).unwrap()["id"],
            disk.update_checks[0].id
        );
        // The body update_check.html reads (`id`, `status`)
        // deserializes into its DTO with no extra keys.
        let dto: crate::api_dto::UpdateCheckResponse =
            serde_json::from_str(&duplicate.body).unwrap();
        assert_eq!(dto.id, Some(disk.update_checks[0].id));
        assert_eq!(dto.status, "already pending");
        let value: serde_json::Value = serde_json::from_str(&duplicate.body).unwrap();
        let mut keys: Vec<&str> = value
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        keys.sort_unstable();
        assert_eq!(keys, ["id", "status"]);
        assert!(disk.entries().is_empty());
        // A broken config refuses with the load error instead
        // of acting on the last good config; restoring the
        // live config resumes (the boundary never moved).
        std::fs::write(&config, "dry_run: maybe\n").unwrap();
        assert_eq!(send(BODY, local).status, 503);
        std::fs::write(&config, live).unwrap();
        assert_eq!(send(BODY, local).status, 200);
        // Safe-mode flips apply on reload; flipping the file
        // back to live does not: the boundary holds until a
        // restart.
        // Non-mode refusals first: once a mode flip ratchets
        // the boundary, every later case would refuse on the
        // mode branch instead of its own.
        // A reload naming other targets is refused by the
        // mode boundary: the startup targets stand, so the
        // check still admits against them.
        std::fs::write(
            &config,
            format!("{live}targets:\n  - factory\n  - factory\n"),
        )
        .unwrap();
        assert_eq!(send(BODY, local).status, 200);
        std::fs::write(&config, live).unwrap();
        for mode in [
            "exclusions:\n  - foo",
            "dry_run: true",
            "report_only: true",
            "kill_switch: true",
        ] {
            let text = if mode.starts_with("dry") || mode.starts_with("report") {
                mode.to_owned()
            } else {
                format!("{live}{mode}\n")
            };
            std::fs::write(&config, text).unwrap();
            assert_eq!(send(BODY, local).status, 409, "{mode}");
        }
        std::fs::write(&config, live).unwrap();
        let refused = send(BODY, local);
        assert_eq!(refused.status, 409, "flip back to live must be refused");
        // Kill/report ratcheted on with dry-run, so the
        // paused branch answers first; the dry-only refusal
        // is the namespace mismatch below.
        assert!(
            refused.body.contains("paused or report-only"),
            "{}",
            refused.body
        );
    }
}

#[cfg(test)]
mod attestation_tests {
    use super::*;

    #[test]
    fn update_check_attested_ui_token_opens_remote_peer() {
        let dir = crate::test_support::test_tempdir().unwrap();
        let queue_path = dir.path().join("queue.json");
        let queue = Mutex::new(Queue::open(queue_path.to_str().unwrap()).unwrap());
        queue.lock().unwrap().check_instance = Some(INSTANCE_FOR_TEST.into());
        let published = ArcSwap::from_pointee(PublishedState::default());
        let config_path = dir.path().join("config.yaml");
        std::fs::write(&config_path, "dry_run: false\nreport_only: false\n").unwrap();
        let loaded = load_config(config_path.to_str().unwrap()).unwrap();
        let boundary = crate::config::SharedModeBoundary::new(&loaded, None, None);
        let token = "test-token-0123456789abcdef0123456789";
        let remote: SocketAddr = "10.89.0.5:1234".parse().unwrap();
        let request = |authorization: Option<&str>, protocol: bool| HttpRequest {
            update_check_v1: protocol,
            worker_protocol: false,
            authorization: authorization.map(str::to_string),
            cookie: None,
            csrf_token: None,
            forwarded_proto: None,
            path: PATH.into(),
            method: "POST".into(),
            query: vec![],
            content_type: Some("application/json".into()),
            body: BODY_FOR_TEST.as_bytes().to_vec(),
            loopback_trusted: false,
            forwarded_present: false,
            origin_null: false,
        };
        let send = |request: &HttpRequest, config_error: Option<&str>| {
            post(
                request,
                &queue,
                queue_path.to_str().unwrap(),
                &published,
                Some(INSTANCE_FOR_TEST),
                config_path.to_str().unwrap(),
                config_error,
                None,
                None,
                Some(remote),
                Some(token),
                &crate::worker_broker::BrokerState::default(),
                &boundary,
                || Some(INSTANCE_FOR_TEST.into()),
            )
        };
        // Attested: passes the loopback gate and queues.
        let response = send(&request(Some(&format!("Bearer {token}")), true), None);
        assert_eq!(response.status, 202, "{}", response.body);
        // Token without protocol header names the protocol.
        let response = send(&request(Some(&format!("Bearer {token}")), false), None);
        assert_eq!(response.status, 403);
        assert!(
            response.body.contains("protocol header"),
            "{}",
            response.body
        );
        // Wrong or absent token stays a topology refusal.
        for authorization in [Some("Bearer wrong-token-0123456789abcdef"), None] {
            let response = send(&request(authorization, true), None);
            assert_eq!(response.status, 403, "{authorization:?} {}", response.body);
        }
        // Attestation opens the peer gate only: the clamped
        // config still governs. A safe mode the boundary
        // ratcheted refuses an attested check, and a failed
        // reload refuses it with 503 instead of acting on the
        // last good config.
        let safe = Config {
            dry_run: true,
            ..loaded.clone()
        };
        // The router clamp that served `safe` ratcheted the
        // shared boundary dry; the per-attempt reload clamps
        // to that same boundary.
        boundary.clamp_reload(boundary.releaser_switch_generation(), &mut safe.clone());
        let response = send(&request(Some(&format!("Bearer {token}")), true), None);
        assert_eq!(response.status, 409, "{}", response.body);
        // Dry-run over the live store is a namespace
        // mismatch: a matching shadow store would queue the
        // check in the preview instead of refusing it.
        assert!(
            response.body.contains("dry-run namespace mismatch"),
            "{}",
            response.body
        );
        let response = send(
            &request(Some(&format!("Bearer {token}")), true),
            Some("config did not load"),
        );
        assert_eq!(response.status, 503, "{}", response.body);
    }

    const INSTANCE_FOR_TEST: &str = "obs/https/api.opensuse.org";
    const BODY_FOR_TEST: &str =
        r#"{"instance":"obs/https/api.opensuse.org","target":"factory","package":"foo"}"#;
}
