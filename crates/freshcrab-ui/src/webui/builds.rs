use super::{duration_text, escape_html, format_cycle_time};
use freshcrab::api::builds::{observation, package_url, summary};
use freshcrab::queue::QueueEntry;
use std::fmt::Write;

pub(super) fn running(entry: &QueueEntry, now: u64) -> String {
    let Some(s) = summary(entry, now) else {
        return " · OBS: unknown".into();
    };
    let c = s.counts;
    let revision = escape_html(&s.revision);
    if c == Default::default() {
        return format!(
            " · Last OBS observation · revision <code class=\"build-observation\" translate=\"no\">{revision}</code> · <strong class=\"text-warning\">stale · unknown · incomplete read {} ago</strong>",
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
    // The failed count carries the status colour as a
    // theme class; a clean, fresh observation inherits.
    let class = if c.failed > 0 {
        " class=\"text-danger\""
    } else if s.stale {
        " class=\"text-warning\""
    } else {
        ""
    };
    let progress = if s.unbound_progress {
        " (branch activity, revision unverified)"
    } else {
        ""
    };
    format!(
        " · <span class=\"build-observation\">Last OBS observation · revision <code translate=\"no\">{revision}</code> · <strong{class}>{} failed{warning}</strong> · {} succeeded · {} unknown · {} running · {} pending{progress} · {} ago</span>",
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
        "<section class=\"build-observation\"><h2>OBS Branch Build</h2><p><span translate=\"no\">{} · {}/{}</span> · Run <code translate=\"no\">{}</code>{}<br>Updated {}</p>",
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
