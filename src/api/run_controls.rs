use super::*;
use crate::api_dto::WorkerControlDto;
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
        let queue = queue.try_lock().ok()?;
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

// Browser requests must originate from the local UI. CLI clients need no Origin.
pub(super) fn local_origin(host: Option<&str>, origin: Option<&str>, site: Option<&str>) -> bool {
    if site.is_some_and(|value| value != "same-origin") {
        return false;
    }
    let Some(origin) = origin else { return true };
    let Some(host) = host else { return false };
    let local = host
        .parse::<SocketAddr>()
        .is_ok_and(|a| a.ip().is_loopback())
        || host
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback())
        || host == "[::1]"
        || host == "localhost"
        || host
            .strip_prefix("localhost:")
            .is_some_and(|port| port.parse::<u16>().is_ok());
    local && origin.strip_prefix("http://") == Some(host)
}

pub(super) fn handle(
    request: &HttpRequest,
    action: RunAction,
    queue: &Mutex<Queue>,
    published: &ArcSwap<PublishedState>,
    enabled: bool,
    config: &Config,
    remote: Option<SocketAddr>,
) -> Response {
    let body = validate(request, remote);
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
    eprintln!(
        "freshcrab-api: {action:?}{identity} peer={remote:?} status={}",
        response.status
    );
    response
}

fn validate(request: &HttpRequest, remote: Option<SocketAddr>) -> Result<RunRequest, Response> {
    if request.method != "POST" {
        return Err(Response::method_not_allowed_post(true));
    }
    if !mutation_authorized(remote) {
        return Err(Response::forbidden(true));
    }
    if !is_json_content_type(request.content_type.as_deref()) {
        return Err(Response::unsupported_media_type(true));
    }
    // Struct deserialization also accepts positional arrays; keep duplicate-key checks.
    if !request.body.trim_ascii_start().starts_with(b"{") {
        return Err(Response::bad_request(true));
    }
    let Ok(body) = serde_json::from_slice::<RunRequest>(&request.body) else {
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
            "",
        );
    }
    match queue.request_run_action(action, body, &DryRun::new(false)) {
        Ok(true) => {
            refresh_published_snapshot(published, &queue);
            Response::json(&serde_json::json!({"recorded":true}))
        }
        Ok(false) => Response::error(
            409,
            "Conflict",
            true,
            &Response::json_error_body("stale or ineligible run"),
            "stale or ineligible run",
        ),
        Err(e) => {
            eprintln!(
                "freshcrab-api: {action:?} failed: {}",
                sanitize_for_log(&e.to_string())
            );
            Response::internal_error(true)
        }
    }
}
