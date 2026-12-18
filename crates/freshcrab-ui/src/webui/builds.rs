use super::{duration_text, escape_html, format_cycle_time};
use freshcrab::api::builds::{observation, package_url, summary};
use freshcrab::queue::QueueEntry;
use std::fmt::Write;

const STALE: &str = "light-dark(#805000, #ffc66d)";

pub(super) fn running(entry: &QueueEntry, now: u64) -> String {
    let Some(s) = summary(entry, now) else {
        return " · OBS: unknown".into();
    };
    let c = s.counts;
    let revision = escape_html(&s.revision);
    if c == Default::default() {
        return format!(
            " · Last OBS observation · revision <code translate=\"no\" style=\"overflow-wrap:anywhere\">{revision}</code> · <strong style=\"color:{STALE}\">stale · unknown · incomplete read {} ago</strong>",
            duration_text(s.age_secs)
        );
    }
    let warning = if s.incomplete {
        " · stale, incomplete read"
    } else if s.stale {
        " · stale"
    } else {
        ""
    };
    let color = if c.failed > 0 {
        "light-dark(#a21d25, #ff9999)"
    } else if s.stale {
        STALE
    } else {
        "inherit"
    };
    let progress = if s.unbound_progress {
        " (branch activity, revision unverified)"
    } else {
        ""
    };
    format!(
        " · <span style=\"overflow-wrap:anywhere;font-variant-numeric:tabular-nums\">Last OBS observation · revision <code translate=\"no\">{revision}</code> · <strong style=\"color:{color}\">{} failed{warning}</strong> · {} succeeded · {} unknown · {} running · {} pending{progress} · {} ago</span>",
        c.failed,
        c.succeeded,
        c.unknown,
        c.running,
        c.pending,
        duration_text(s.age_secs)
    )
}

pub(super) fn details(entry: &QueueEntry, now: u64) -> String {
    let Some(b) = observation(entry) else {
        return "<h2>OBS Branch Build</h2><p>Unknown — no revision-linked results.</p>".into();
    };
    let mut out = format!(
        "<section style=\"overflow-wrap:anywhere;font-variant-numeric:tabular-nums\"><h2>OBS Branch Build</h2><p><span translate=\"no\">{} · {}/{}</span> · Run <code translate=\"no\">{}</code>{}<br>Updated {}</p>",
        escape_html(&b.instance),
        escape_html(&b.project),
        escape_html(&b.package),
        escape_html(&b.run_id),
        running(entry, now),
        escape_html(&format_cycle_time(&b.observed_at.to_string())),
    );
    if let Some(url) = package_url(entry) {
        let _ = write!(
            out,
            "<p><a href=\"{}\">View branch package on OBS</a></p>",
            escape_html(url)
        );
    }
    if !b.rows.is_empty() {
        out.push_str("<ul>");
        for row in &b.rows {
            let _ = write!(
                out,
                "<li><strong translate=\"no\">{}</strong> · <span translate=\"no\">{} / {}{}</span>{}{}</li>",
                escape_html(&row.state),
                escape_html(&row.repository),
                escape_html(&row.arch),
                if row.flavor.is_empty() {
                    String::new()
                } else {
                    format!(" / :{}", escape_html(&row.flavor))
                },
                if row.revision_bound && row.daemon_verified {
                    " · revision verified"
                } else if row.revision_bound {
                    " · worker-reported, revision unverified"
                } else {
                    " · revision unverified"
                },
                row.stale_observed_at
                    .map(|at| format!(
                        " · stale, last seen {}",
                        escape_html(&format_cycle_time(&at.to_string()))
                    ))
                    .unwrap_or_default()
            );
        }
        out.push_str("</ul>");
    }
    if b.omitted > 0 {
        let _ = write!(out, "<p>{} targets omitted.</p>", b.omitted);
    }
    out.push_str("</section>");
    out
}
