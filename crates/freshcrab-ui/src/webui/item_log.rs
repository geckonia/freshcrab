//! The item page's worker-activity section, rendered from the
//! daemon's worker-log page DTO (the initial page; the browser
//! then polls `/api/item/log` through the UI proxy).

use std::fmt::Write;

use freshcrab::api::{Item, escape_html};
use freshcrab_api::WorkerLogPageDto;

/// Render the worker-activity section for one item from the
/// daemon-fetched initial page. No page renders exactly as the
/// embedded dashboard did: the lock heartbeat line when the
/// entry (or record) carries a lock, nothing otherwise.
pub fn render(out: &mut String, item: &Item<'_>, page: Option<&WorkerLogPageDto>) {
    let Some(p) = page else {
        let lock = match item {
            Item::Updater(e) => e.lock.as_ref(),
            Item::Reviewer(r) => r.lock.as_ref(),
            // Incoming work is not freshcrab-owned: no lock.
            Item::Incoming(_) => None,
        };
        if let Some(lock) = lock {
            let time = lock
                .last_progress_at
                .parse::<u64>()
                .map_or_else(|_| "unknown".into(), |n| n.to_string());
            let _ = write!(
                out,
                "<h2>Worker Activity</h2><p>Step stream unsupported or unavailable. Heartbeat only: {time} (Unix time).</p>"
            );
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
        escape_html(&p.run_id),
        p.next,
        p.terminal && !p.more,
        escape_html(&p.source),
        escape_html(&p.run_id)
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
            escape_html(&event.severity),
            escape_html(&event.step),
            escape_html(&event.message)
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
