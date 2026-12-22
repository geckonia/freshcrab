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
) -> Option<WorkerControlDto> {
    if entry.cancelling() {
        return None;
    }
    if entry.cancelled() {
        let action = RunAction::Retry(config.handoff_max_respawns);
        let body = entry.run_request(action)?;
        // A published snapshot alone cannot prove current maintained-only membership.
        let queue = super::try_lock_queue(queue)?;
        retry_allowed(&queue, config, action, &body).then_some(WorkerControlDto::Retry(body))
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
) -> bool {
    !config.kill_switch
        && !config.report_only
        && !effective_dry_run(dry_run_override, config.dry_run)
        && panel.config_warning.is_none()
}

#[allow(clippy::too_many_arguments)]
pub(super) fn handle(
    request: &HttpRequest,
    action: RunAction,
    queue: &Mutex<Queue>,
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
                apply(action, &body, queue, published, enabled, config),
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

fn apply(
    action: RunAction,
    body: &RunRequest,
    queue: &Mutex<Queue>,
    published: &ArcSwap<PublishedState>,
    enabled: bool,
    config: &Config,
) -> Response {
    if !enabled {
        return Response::service_unavailable(true, "live planner unavailable");
    }
    let mut queue = match lock_queue_or_503(queue, "worker control") {
        Ok(q) => q,
        Err(response) => return response,
    };
    if matches!(action, RunAction::Retry(_)) && !retry_allowed(&queue, config, action, body) {
        return Response::error(
            409,
            "Conflict",
            true,
            &Response::json_error_body("stale or ineligible run"),
            || "".into(),
        );
    }
    match queue.request_run_action(action, body, &DryRun::new(false)) {
        Ok(true) => {
            refresh_published_snapshot(published, &queue);
            Response::json(&RunControlResponse { recorded: true })
        }
        Ok(false) => Response::error(
            409,
            "Conflict",
            true,
            &Response::json_error_body("stale or ineligible run"),
            || "stale or ineligible run".into(),
        ),
        Err(e) => {
            audit_log(format!(
                "freshcrab-api: {action:?} failed: {}",
                sanitize_for_log(&e.to_string())
            ));
            Response::internal_error(true)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
