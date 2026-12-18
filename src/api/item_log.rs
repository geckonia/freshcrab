use super::{escape_html, item_from_query, Item, ItemLookupError, QueueSnapshot, Response};
use crate::api_dto::{WorkerLogEventDto, WorkerLogPageDto};
use crate::config::AgentBackend;
use crate::worker_log::{self, Event, Sample, Samples};
use serde::Serialize;
use std::fmt::Write;

const LIMIT: usize = 200;

#[derive(Serialize)]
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
        Some(p) if p.run_id == id => Response::json(&p),
        _ => Response::error(
            409,
            "Conflict",
            true,
            &Response::json_error_body("Run unavailable or replaced; reload the item"),
            "",
        ),
    }
}

pub fn render(out: &mut String, item: &Item<'_>) {
    let samples = worker_log::samples();
    let Some(p) = page(&samples, None, item, 0, LIMIT) else {
        let lock = match item {
            Item::Updater(e) => e.lock.as_ref(),
            Item::Reviewer(r) => r.lock.as_ref(),
        };
        if let Some(lock) = lock {
            let time = lock
                .last_progress_at
                .parse::<u64>()
                .map_or_else(|_| "unknown".into(), |n| n.to_string());
            let _ = write!(out, "<h2>Worker Activity</h2><p>Step stream unsupported or unavailable. Heartbeat only: {time} (Unix time).</p>");
        }
        return;
    };
    let Item::Updater(entry) = item else { return };
    let _ = write!(
        out,
        r#"<section id="worker-log" data-package="{}" data-instance="{}" data-run="{}" data-next="{}" data-ended="{}">
<h2>Worker Activity</h2><p>{} · <code translate="no">{}</code></p>"#,
        escape_html(&entry.package),
        escape_html(&entry.instance),
        escape_html(p.run_id),
        p.next,
        p.terminal && !p.more,
        p.source,
        escape_html(p.run_id)
    );
    if p.source != "OpenCode" {
        let _ = write!(
            out,
            "<p>Step stream unsupported. Last heartbeat (Unix time): {}</p></section>",
            p.heartbeat
                .map_or_else(|| "unknown".into(), |v| v.to_string())
        );
        return;
    }
    const GAP: &str = "Some reports are unavailable (overload, restart, expiry or eviction).";
    let _ = write!(
        out,
        r#"<p class="gap" aria-live="polite" data-message="{GAP}">{}</p>
<ol tabindex="0" aria-label="Recent worker reports">"#,
        if p.gap { GAP } else { "" }
    );
    for event in &p.events {
        let _ = write!(
            out,
            r#"<li><time data-time="{}">{}</time> · {} · <strong>{}</strong> — {}</li>"#,
            event.time,
            event.time,
            event.severity,
            escape_html(event.step),
            escape_html(event.message)
        );
    }
    let status = if p.terminal && !p.more {
        "Run ended"
    } else if p.events.is_empty() {
        "No reports yet"
    } else {
        "Worker reports"
    };
    let _ = write!(
        out,
        r#"</ol><p role="status" aria-live="polite">{status}</p><button hidden type="button">Pause Updates</button></section>"#
    );
    out.push_str(include_str!("item_log.html"));
}

/// `GET /api/worker-log?package=&instance=&created_at=`: the
/// item page's initial worker-activity page as a DTO (200 with
/// `null` when there is no page). The entry is resolved by its
/// generation identity `(package, instance, created_at)` from
/// the published snapshot: no match answers `null`, never 404,
/// so a snapshot that advanced between the UI's state fetch and
/// this fetch yields the no-page fallback instead of a
/// different run's page. A missing package or created_at, or a
/// duplicated query key, is a 400.
pub(crate) fn handle_initial(snapshot: &QueueSnapshot, request: &super::HttpRequest) -> Response {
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
    let page = page(
        &worker_log::samples(),
        None,
        &Item::Updater(entry),
        0,
        LIMIT,
    )
    .map(|p| WorkerLogPageDto {
        run_id: p.run_id.to_string(),
        source: p.source.to_string(),
        events: p
            .events
            .iter()
            .map(|event| WorkerLogEventDto {
                seq: event.seq,
                time: event.time,
                step: event.step.to_string(),
                severity: event.severity.to_string(),
                message: event.message.to_string(),
            })
            .collect(),
        next: p.next,
        gap: p.gap,
        terminal: p.terminal,
        more: p.more,
        heartbeat: p.heartbeat,
    });
    Response::json(&page)
}
