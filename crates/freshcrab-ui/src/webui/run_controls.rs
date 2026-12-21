use super::*;
use freshcrab::queue::{CancelPhase, QueueEntry};
use freshcrab_api::WorkerControlDto;

pub(super) fn render(
    out: &mut String,
    entry: &QueueEntry,
    control: Option<&WorkerControlDto>,
    loopback_caller: bool,
) {
    if let Some(c) = &entry.cancellation {
        out.push_str("<dl>");
        item_field(out, "Run", &c.run_id);
        item_field(
            out,
            "Cancellation requested",
            &format_cycle_time(&c.requested_at.to_string()),
        );
        if let Some(at) = c.reconciled_at {
            item_field(out, "Reconciled", &format_cycle_time(&at.to_string()));
        }
        item_field(
            out,
            "Outcome",
            &format!(
                "{:?} · {}",
                c.phase,
                format_cycle_time(&c.updated_at.to_string())
            ),
        );
        if c.phase == CancelPhase::NeedsReview {
            item_field(
                out,
                "Operator review",
                "Exit unconfirmed. Check the worker and watcher; the planner will keep checking for a terminal report.",
            );
        }
        out.push_str("</dl>");
    }
    let (body, path, label, run) = match control {
        Some(WorkerControlDto::Cancel(body)) => (
            body,
            "cancel",
            "Cancel Worker",
            entry.spawn_record.as_ref().map(|s| &s.run_id),
        ),
        Some(WorkerControlDto::Retry(body)) => (
            body,
            "retry",
            "Retry Update",
            entry
                .cancellation
                .as_ref()
                .filter(|c| c.phase == CancelPhase::Cancelled)
                .map(|c| &c.run_id),
        ),
        None => return,
    };
    // The state and item view are separate reads; never offer an action on a replacement run.
    if body.package != entry.package
        || body.instance != entry.instance
        || body.expected_generation != entry.run_generation
        || run != Some(&body.expected_run_id)
    {
        return;
    }
    let Ok(payload) = serde_json::to_string(body) else {
        return;
    };
    let disabled = if loopback_caller { "" } else { " disabled" };
    let note = if loopback_caller {
        "Loopback dashboard only."
    } else {
        "Loopback dashboard only — disabled on this connection."
    };
    out.push_str(&format!(
        r#"<section id="worker-control" aria-label="Worker control">
            <button type="button" data-action="{path}" data-request="{}"{disabled}>{label}</button>
            <code>{}</code> {note} <span role="status" aria-live="polite"></span></section>"#,
        escape_html(&payload),
        escape_html(&body.expected_run_id)
    ));
    out.push_str(include_str!("run_controls.html"));
}
