use super::*;
use crate::api_dto::{RunControlResponse, WorkerControlDto};
use crate::queue::{RunAction, RunRequest};

pub(super) const CANCEL: &str = "/api/item/cancel";
pub(super) const RETRY: &str = "/api/item/retry";

fn retry_allowed(queue: &Queue, config: &Config, action: RunAction, body: &RunRequest) -> bool {
    queue.retry_watched(config, &body.package) && queue.retry_eligible(action, body)
}

pub(super) fn control(
    entry: &QueueEntry,
    config: &Config,
    queue: &Mutex<Queue>,
    snapshot: &QueueSnapshot,
) -> Option<WorkerControlDto> {
    if entry.cancelling() {
        return None;
    }
    if entry.cancelled() {
        let action = RunAction::Retry(config.handoff_max_respawns);
        let body = entry.run_request(action)?;
        // A published snapshot alone cannot prove current
        // maintained-only membership, so the live queue decides
        // when it is free. During a cycle the control still
        // renders from the snapshot's scope approximation
        // instead of disappearing for the cycle's whole length;
        // the handler re-validates against the coordinated disk
        // queue before anything records.
        match super::try_lock_queue(queue) {
            Some(queue) => retry_allowed(&queue, config, action, &body)
                .then_some(WorkerControlDto::Retry(body)),
            None => {
                let in_flight = snapshot.entries.iter().any(|other| {
                    other.matches_work_item_target(&entry.target, &entry.package, &entry.instance)
                        && (other.status == "pending" || other.status == "in_progress")
                });
                (config.watched(&entry.package) && !in_flight)
                    .then_some(WorkerControlDto::Retry(body))
            }
        }
    } else {
        entry
            .run_request(RunAction::Cancel)
            .map(WorkerControlDto::Cancel)
    }
}

pub(super) fn action(path: &str, config: &Config) -> Option<RunAction> {
    match path {
        CANCEL => Some(RunAction::Cancel),
        RETRY => Some(RunAction::Retry(config.handoff_max_respawns)),
        _ => None,
    }
}

pub(super) fn enabled(
    config: &Config,
    panel: &BudgetPanel,
    dry_run_override: Option<bool>,
    testing_override: Option<bool>,
) -> bool {
    crate::live_gate::MayAct::resolve(
        config,
        &crate::dry_run::DryRun::new(effective_dry_run(dry_run_override, config.dry_run)),
        effective_testing(testing_override, config.testing),
    )
    .live_run()
        && panel.config_warning.is_none()
}

#[allow(clippy::too_many_arguments)]
pub(super) fn handle(
    request: &HttpRequest,
    action: RunAction,
    queue: &Mutex<Queue>,
    queue_path: &str,
    published: &ArcSwap<PublishedState>,
    enabled: bool,
    config: &Config,
    remote: Option<SocketAddr>,
    mutation_token: Option<&str>,
) -> Response {
    let body = validate(request, remote, mutation_token);
    let (response, identity) = match body {
        Err(response) => (response, String::new()),
        Ok(body) => {
            let identity = format!(
                " instance={} package={} run={} generation={}",
                sanitize_for_log(&body.instance),
                sanitize_for_log(&body.package),
                sanitize_for_log(&body.expected_run_id),
                body.expected_generation,
            );
            (
                apply(action, &body, queue, queue_path, published, enabled, config),
                identity,
            )
        }
    };
    crate::api::audit_log_outcome(
        format!(
            "freshcrab-api: {} {action:?}{identity} peer={remote:?} status={}",
            sanitize_for_log(&request.path),
            response.status
        ),
        response.status,
    );
    response
}

fn validate(
    request: &HttpRequest,
    remote: Option<SocketAddr>,
    mutation_token: Option<&str>,
) -> Result<RunRequest, Response> {
    // Worker-control is loopback-only: a loopback peer with
    // no credential, or the UI attesting its validated
    // loopback caller with the server-side token plus the
    // protocol header, exactly like scope and update-check.
    // Topology and credential refusals outrank the method
    // advice.
    if let Some(refusal) = loopback_only_attestation_refusal(
        crate::api::attested_peer(request, remote),
        request.authorization.as_deref(),
        mutation_token,
        request.worker_protocol,
        WORKER_CONTROL_PROTOCOL_MESSAGE,
        request.method == "POST",
    ) {
        return Err(refusal);
    }
    if request.method != "POST" {
        return Err(Response::method_not_allowed_post(true));
    }
    if !request.worker_protocol {
        return Err(Response::forbidden_message(
            true,
            WORKER_CONTROL_PROTOCOL_MESSAGE,
        ));
    }
    if !is_json_content_type(request.content_type.as_deref()) {
        return Err(Response::unsupported_media_type(true));
    }
    let Some(body) = parse_mutation_body::<RunRequest>(&request.body) else {
        return Err(Response::bad_request(true));
    };
    if body.package.trim().is_empty()
        || body.expected_run_id.trim().is_empty()
        || [&body.package, &body.instance, &body.expected_run_id]
            .iter()
            .any(|s| s.chars().any(char::is_control))
    {
        return Err(Response::bad_request(true));
    }
    Ok(body)
}

#[allow(clippy::too_many_arguments)]
fn apply(
    action: RunAction,
    body: &RunRequest,
    queue: &Mutex<Queue>,
    queue_path: &str,
    published: &ArcSwap<PublishedState>,
    enabled: bool,
    config: &Config,
) -> Response {
    if !enabled {
        return Response::service_unavailable(true, "live planner unavailable");
    }
    // Enabled means effective live; a shadow daemon store is a
    // namespace mismatch (config flipped without restart):
    // refuse whole instead of landing the control on the live
    // disk fork beside the preview.
    if published
        .load()
        .snapshot
        .as_ref()
        .is_some_and(|snapshot| snapshot.shadow)
    {
        return Response::namespace_mismatch(true);
    }
    // The published snapshot is the viewed state the control
    // was rendered from. When it already shows a replacement
    // run (or the entry left the actionable state), the click
    // bound to the older run refuses here instead of validating
    // against the older disk row and landing a cancel or retry
    // the merge would have to suppress. A snapshot without the
    // entry says nothing; the act's own validation decides.
    // A retry also refuses when the snapshot shows an
    // in-flight sibling for the work item: the cycle created
    // it in memory, so the disk queue the act validates
    // against cannot see it, and recording the retry would
    // duplicate the in-flight row. The merge backstop covers
    // a sibling created after this snapshot published.
    if matches!(action, RunAction::Retry(_))
        && let Some(snapshot) = published.load().snapshot.clone()
        && snapshot.entries.iter().any(|other| {
            other.matches_work_item(&body.package, &body.instance)
                && (other.status == "pending" || other.status == "in_progress")
        })
    {
        return Response::error(
            409,
            "Conflict",
            true,
            &Response::json_error_body("stale or ineligible run"),
            || "stale or ineligible run".into(),
        );
    }
    if let Some(snapshot) = published.load().snapshot.clone() {
        // Exact-instance rows first, then the work-item match:
        // a restamped row is still this entry, and the click
        // refuses when no candidate binds its run.
        let candidates = snapshot_entry_candidates(&snapshot, &body.package, &body.instance);
        if !candidates.is_empty()
            && !candidates
                .iter()
                .any(|entry| entry.run_request(action).as_ref() == Some(body))
        {
            return Response::error(
                409,
                "Conflict",
                true,
                &Response::json_error_body("stale or ineligible run"),
                || "stale or ineligible run".into(),
            );
        }
    }
    // During a cycle the control lands on the coordinated disk
    // queue; `request_run_action` is itself a disk CAS and the
    // cancel binding (run id + generation) keeps a stale click
    // inert against a newer run. A refusal while the store file
    // moved under the attempt is the CAS losing a race, not a
    // stale binding: reload and re-validate the binding on a
    // fresh queue, bounded like the other coordinated paths,
    // instead of answering 409 for a click that still binds. A
    // refusal on a still file is the binding itself and answers
    // at once.
    let stale = || {
        Response::error(
            409,
            "Conflict",
            true,
            &Response::json_error_body("stale or ineligible run"),
            || "stale or ineligible run".into(),
        )
    };
    for attempt in 1..=crate::queue::HEARTBEAT_SAVE_ATTEMPTS {
        let stamp = store_stamp(queue_path);
        let mut queue = match operator_queue(
            queue,
            queue_path,
            config.ui_base_url.clone(),
            &DryRun::new(false),
        ) {
            Ok(q) => q,
            Err(response) => return response,
        };
        // A shadow daemon store with no snapshot to name it
        // still refuses whole (see the snapshot check above).
        if queue.is_shadow() {
            return Response::namespace_mismatch(true);
        }
        if matches!(action, RunAction::Retry(_)) && !retry_allowed(&queue, config, action, body) {
            if attempt < crate::queue::HEARTBEAT_SAVE_ATTEMPTS && store_stamp(queue_path) != stamp {
                std::thread::sleep(crate::queue::HEARTBEAT_SAVE_RETRY_DELAY);
                continue;
            }
            return stale();
        }
        match queue.request_run_action_rows(action, body, &DryRun::new(false)) {
            Ok(Some((before, after))) => {
                if queue.is_live() {
                    refresh_published_snapshot(published, &queue);
                } else {
                    // The rows bracket the act after its disk
                    // merge, so the overlay diff is act-only.
                    overlay_published_entry(
                        published,
                        &before,
                        &after,
                        &body.package,
                        Some(&body.instance),
                    );
                }
                return Response::json(&RunControlResponse { recorded: true });
            }
            Ok(None) => {
                if attempt < crate::queue::HEARTBEAT_SAVE_ATTEMPTS
                    && store_stamp(queue_path) != stamp
                {
                    std::thread::sleep(crate::queue::HEARTBEAT_SAVE_RETRY_DELAY);
                    continue;
                }
                return stale();
            }
            Err(e) => {
                crate::api::audit_detail(format!(
                    "{action:?} failed: {}",
                    sanitize_for_log(&e.to_string())
                ));
                return Response::internal_error(true);
            }
        }
    }
    stale()
}

/// The store file's content hash: exact evidence whether a
/// writer landed during one control attempt, where a
/// length+mtime stamp misses a same-length write inside the
/// mtime granularity. The CAS inside `request_run_action` is
/// the correctness gate; this only decides whether a refusal
/// is worth one reload-and-revalidate.
fn store_stamp(queue_path: &str) -> Option<u64> {
    let bytes = std::fs::read(queue_path).ok()?;
    Some(crate::atomic::hash_bytes(&bytes))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn store_stamp_is_a_content_hash_not_length_and_mtime() {
        // A same-length writer landing inside the mtime
        // granularity still moves the stamp.
        let dir = crate::test_support::test_tempdir().unwrap();
        let path = dir.path().join("queue.json");
        let path = path.to_str().unwrap();
        std::fs::write(path, b"aaaa").unwrap();
        let before = store_stamp(path);
        std::fs::write(path, b"aaab").unwrap();
        assert_ne!(store_stamp(path), before);
        std::fs::write(path, b"aaab").unwrap();
        assert_eq!(store_stamp(path), store_stamp(path));
        assert_eq!(store_stamp(&format!("{path}.missing")), None);
    }

    fn request(authorization: Option<&str>) -> HttpRequest {
        HttpRequest {
            update_check_v1: false,
            worker_protocol: true,
            authorization: authorization.map(str::to_string),
            cookie: None,
            csrf_token: None,
            forwarded_proto: None,
            path: CANCEL.into(),
            method: "POST".into(),
            query: vec![],
            content_type: Some("application/json".into()),
            body: br#"{"instance":"obs","package":"foo","expected_run_id":"run-1","expected_generation":1}"#
                .to_vec(),
            loopback_trusted: false,
            forwarded_present: false,
            origin_null: false,
        }
    }

    #[test]
    fn worker_control_attested_ui_token_opens_remote_peer() {
        let remote: SocketAddr = "10.89.0.5:1234".parse().unwrap();
        let token = "test-token-0123456789abcdef0123456789";
        assert!(
            validate(
                &request(Some(&format!("Bearer {token}"))),
                Some(remote),
                Some(token)
            )
            .is_ok()
        );
        for authorization in [Some("Bearer wrong-token-0123456789abcdef"), None] {
            let refusal = validate(&request(authorization), Some(remote), Some(token))
                .expect_err("unattested remote peer refuses");
            assert_eq!(refusal.status, 403, "{authorization:?}");
        }
        // Loopback peer with no credential still passes.
        let loopback: SocketAddr = "127.0.0.1:1234".parse().unwrap();
        assert!(validate(&request(None), Some(loopback), Some(token)).is_ok());
    }
}
