use super::{Item, ItemLookupError, QueueSnapshot, Response, item_from_query};
use crate::api_dto::{WorkerLogEventDto, WorkerLogPageDto};
use crate::config::AgentBackend;
use crate::worker_log::{self, Event, Sample, Samples};

const LIMIT: usize = 200;

/// The internal page selection; the wire shape is
/// [`WorkerLogPageDto`] — this type is never serialized, so a
/// field rename here cannot drift from the DTO or the polling
/// JS.
struct Page<'a> {
    run_id: &'a str,
    source: &'static str,
    events: Vec<&'a Event>,
    next: u64,
    gap: bool,
    terminal: bool,
    more: bool,
    heartbeat: Option<u64>,
}

/// The one wire shape for a worker-log page, whichever route
/// serves it. The destructure is exhaustive: a new page field
/// breaks this conversion until the DTO carries it.
impl From<Page<'_>> for WorkerLogPageDto {
    fn from(page: Page<'_>) -> Self {
        let Page {
            run_id,
            source,
            events,
            next,
            gap,
            terminal,
            more,
            heartbeat,
        } = page;
        Self {
            run_id: run_id.to_string(),
            source: source.to_string(),
            events: events
                .into_iter()
                .map(|event| {
                    // Exhaustive destructure, like the page
                    // above: a new event field breaks this
                    // conversion until the DTO carries it.
                    let Event {
                        seq,
                        time,
                        step,
                        severity,
                        message,
                    } = event;
                    WorkerLogEventDto {
                        seq: *seq,
                        time: *time,
                        step: step.to_string(),
                        severity: severity.to_string(),
                        message: message.to_string(),
                    }
                })
                .collect(),
            next,
            gap,
            terminal,
            more,
            heartbeat,
        }
    }
}

fn page<'a>(
    samples: &'a Samples,
    expected: Option<&str>,
    item: &Item<'a>,
    after: u64,
    limit: usize,
) -> Option<Page<'a>> {
    let Item::Updater(entry) = item else {
        return None;
    };
    let active = entry
        .spawn_record
        .as_ref()
        .filter(|s| expected.is_none_or(|id| id == s.run_id));
    let (id, sample, terminal, source) = if let Some(spawn) = active {
        let id = spawn.run_id.as_str();
        if id.len() > 96
            || id.is_empty()
            || !id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return None;
        }
        if spawn.backend != AgentBackend::Opencode {
            (id, None, false, "heartbeat only")
        } else {
            let sample = samples
                .iter()
                .find(|(key, _)| key == id)
                .map(|(_, s)| s.as_ref());
            (id, sample, sample.is_some_and(|s| s.stopped), "OpenCode")
        }
    } else {
        if expected.is_none() && entry.lock.is_some() {
            return None;
        }
        let (id, sample) = samples.iter().find(|(id, s)| {
            expected.is_none_or(|wanted| wanted == id)
                && s.finished_for
                    .as_ref()
                    .is_some_and(|(package, instance, created)| {
                        package == &entry.package
                            && instance == &entry.instance
                            && created == &entry.created_at
                    })
        })?;
        (id.as_str(), Some(sample.as_ref()), true, "OpenCode")
    };
    let heartbeat = active
        .and(entry.lock.as_ref())
        .and_then(|l| l.last_progress_at.parse().ok());
    let mut result = Page {
        run_id: id,
        source,
        events: Vec::new(),
        next: after,
        gap: sample.is_none() && source == "OpenCode",
        terminal,
        more: false,
        heartbeat,
    };
    if let Some(Sample {
        events,
        last,
        unavailable,
        lost,
        ..
    }) = sample
    {
        let last = *last;
        result.gap = *unavailable
            || *lost
            || (events.is_empty() && after < last)
            || after > last
            || events
                .front()
                .is_some_and(|e| e.seq > after.saturating_add(1));
        result.events = events
            .iter()
            .filter(|e| e.seq > after)
            .take(limit)
            .collect();
        result.next = result.events.last().map_or(after.max(last), |e| e.seq);
        result.more = result.next < last;
    }
    Some(result)
}

pub(crate) fn handle(snapshot: &QueueSnapshot, request: &super::HttpRequest) -> Response {
    if request.method != "GET" {
        return Response::method_not_allowed(true);
    }
    let query = &request.query;
    let get = |key: &str| {
        query
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.as_str())
    };
    let mut seen = std::collections::HashSet::new();
    if query.iter().any(|(key, _)| !seen.insert(key)) {
        return Response::bad_request(true);
    }
    let (Some(id), Ok(after), Ok(limit)) = (
        get("run_id"),
        get("after").unwrap_or("0").parse(),
        get("limit").unwrap_or("100").parse::<usize>(),
    ) else {
        return Response::bad_request(true);
    };
    if id.is_empty() || limit == 0 {
        return Response::bad_request(true);
    }
    let lookup = match (get("kind"), get("package")) {
        (Some("updater"), Some(package)) => {
            super::updater_by_identity(snapshot, package, get("instance"))
        }
        _ => item_from_query(snapshot, query),
    };
    let item = match lookup {
        Ok(Some(item)) => item,
        Ok(None) => return Response::not_found(true),
        Err(ItemLookupError::Ambiguous) => return Response::ambiguous_item(true),
        Err(ItemLookupError::BadRequest) => return Response::bad_request(true),
    };
    match page(
        &worker_log::samples(),
        Some(id),
        &item,
        after,
        limit.min(LIMIT),
    ) {
        Some(p) if p.run_id == id => Response::json(&WorkerLogPageDto::from(p)),
        _ => Response::error(
            409,
            "Conflict",
            true,
            &Response::json_error_body("Run unavailable or replaced; reload the item"),
            || "".into(),
        ),
    }
}

/// The item page's initial worker-activity page for the UI:
/// `GET /api/worker-log?package=<package>&instance=<instance>&created_at=<created_at>`
/// answers 200 with an `Option<WorkerLogPageDto>` JSON body
/// (`null` when no entry matches that identity, or the entry
/// has no page — never 404, so a snapshot that advanced
/// between the UI's state fetch and this fetch yields the
/// no-page fallback). A missing package or created-at, or a
/// duplicated query key, is a 400.
pub fn handle_initial(snapshot: &QueueSnapshot, request: &super::HttpRequest) -> Response {
    let query = &request.query;
    let get = |key: &str| {
        query
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.as_str())
    };
    let mut seen = std::collections::HashSet::new();
    if query.iter().any(|(key, _)| !seen.insert(key)) {
        return Response::bad_request(true);
    }
    let (Some(package), Some(created_at)) = (get("package"), get("created_at")) else {
        return Response::bad_request(true);
    };
    let instance = get("instance").unwrap_or("");
    let Some(entry) = snapshot.entries.iter().find(|entry| {
        entry.package == package && entry.instance == instance && entry.created_at == created_at
    }) else {
        return Response::json(&Option::<WorkerLogPageDto>::None);
    };
    Response::json(&initial_page(entry))
}

/// The initial worker-activity page for one entry as a DTO:
/// the page the item page renders first, or `None` for every
/// no-page case (invalid run id, a lock with no spawn, or no
/// finished sample for the entry).
pub fn initial_page(entry: &crate::queue::QueueEntry) -> Option<WorkerLogPageDto> {
    page(
        &worker_log::samples(),
        None,
        &Item::Updater(entry),
        0,
        LIMIT,
    )
    .map(WorkerLogPageDto::from)
}
