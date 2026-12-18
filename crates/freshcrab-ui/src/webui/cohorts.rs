use super::{ActivityStats, DayActivity, day_key, escape_html};
use freshcrab::api::cohorts::{Counts, Coverage, PAGE_SIZE, ResultKind};
use std::fmt::Write;

fn rate(value: Option<f64>) -> String {
    value.map_or_else(|| "Unavailable".into(), |v| format!("{v:.1}%"))
}

fn chart(days: &[DayActivity], label: &str, rate: fn(&Counts) -> Option<f64>) -> String {
    let Some(first) = days.first() else {
        return String::new();
    };
    let mut line = String::new();
    let mut markers = String::new();
    let mut command = 'M';
    for (i, day) in days.iter().enumerate() {
        let Some(pct) = rate(&day.cohorts) else {
            command = 'M';
            continue;
        };
        let x = if days.len() == 1 {
            276.0
        } else {
            80.0 + 392.0 * i as f64 / (days.len() - 1) as f64
        };
        let y = 144.0 - pct * 1.22;
        write!(line, "{command}{x:.1} {y:.1}").unwrap();
        if command == 'M'
            || days
                .get(i + 1)
                .and_then(|next| rate(&next.cohorts))
                .is_none()
        {
            write!(markers, r#"<circle cx="{x:.1}" cy="{y:.1}" r="5"/>"#).unwrap();
        }
        command = 'L';
    }
    if line.is_empty() {
        return String::new();
    }
    let mut svg = format!(
        r#"<svg width="100%" viewBox="0 0 480 184" fill="currentColor" role="img" aria-label="{label}. See Daily Counts for values.">"#
    );
    for pct in [0, 25, 50, 75, 100] {
        let y = 144.0 - f64::from(pct) * 1.22;
        write!(svg, r#"<text x="70" y="{}" text-anchor="end">{pct}%</text><line x1="80" x2="472" y1="{y}" y2="{y}" stroke="var(--pico-muted-border-color,#ccc)"/>"#,y+4.0).unwrap();
    }
    write!(svg, r#"<g fill="var(--pico-primary,#00785a)"><path d="{line}" fill="none" stroke="var(--pico-primary,#00785a)" stroke-width="3"/>{markers}</g><text x="80" y="176">{}</text>"#, escape_html(&first.date)).unwrap();
    if days.len() > 1 {
        write!(
            svg,
            r#"<text x="472" y="176" text-anchor="end">{}</text>"#,
            escape_html(&days[days.len() - 1].date)
        )
        .unwrap();
    }
    svg.push_str("</svg>");
    svg
}

fn identifier(text: &str) -> String {
    let mut html = String::new();
    let mut start = 0;
    for (end, _) in text.char_indices().step_by(16).skip(1) {
        html.push_str(&escape_html(&text[start..end]));
        html.push_str("<wbr>");
        start = end;
    }
    html.push_str(&escape_html(&text[start..]));
    html
}

pub fn render(stats: &ActivityStats) -> String {
    let report = &stats.cohorts;
    let u = &report.totals.updater;
    let f = &report.totals.outgoing_devel;
    let coverage = report.coverage_start.map_or_else(
        || "Coverage unavailable".into(),
        |at| {
            format!(
                "Coverage from {} {:02}:{:02} UTC",
                day_key(at),
                at / 3600 % 24,
                at / 60 % 60
            )
        },
    );
    let mut out = format!(
        r#"<section class="cohorts" aria-labelledby="outcomes">
<h2 id="outcomes">Updater &amp; Outgoing Devel Outcomes</h2>
<p>{coverage}. Dates follow the run start or filing date. Gaps mean no eligible decisions.</p>
<div class="grid"><article><h3>Updater · Ready to File</h3>
<strong>{}</strong> · {} ready of {} ready or failed attempts
<p>{} failed · {} pending · {} cancelled · {} unknown</p>{}</article>
<article><h3>Outgoing Devel · Accepted</h3>
<strong>{}</strong> · {} accepted of {} decided
<p>{} declined · {} open · {} superseded · {} revoked · {} unknown</p>{}</article></div>"#,
        rate(u.ready_pct),
        u.ready,
        u.ready + u.failed,
        u.failed,
        u.pending,
        u.cancelled,
        u.unknown,
        chart(&stats.per_day, "Daily updater readiness", |c| c
            .updater
            .ready_pct),
        rate(f.accepted_pct),
        f.accepted,
        f.accepted + f.declined,
        f.declined,
        f.open,
        f.superseded,
        f.revoked,
        f.unknown,
        chart(&stats.per_day, "Daily devel acceptance", |c| c
            .outgoing_devel
            .accepted_pct)
    );
    out.push_str("<details><summary>Daily Counts (UTC)</summary>");
    for day in &stats.per_day {
        let u = &day.cohorts.updater;
        let f = &day.cohorts.outgoing_devel;
        let date = escape_html(&day.date);
        let coverage = match day.cohort_coverage {
            Coverage::Uncovered if day.unknown_run_start => "Outside coverage · unknown run start",
            Coverage::Partial if day.unknown_run_start => "Partial coverage · unknown run start",
            Coverage::Uncovered if day.cohorts == Counts::default() => {
                write!(out, "<p>{date} · No coverage</p>").unwrap();
                continue;
            }
            Coverage::Uncovered => "Outside coverage · recorded evidence only",
            Coverage::Partial => "Partial coverage",
            Coverage::Full => "Full coverage",
        };
        let runs = u.ready + u.failed + u.pending + u.cancelled + u.unknown;
        let filings = f.accepted + f.declined + f.open + f.superseded + f.revoked + f.unknown;
        write!(out, r##"<p><a href="/activity?from={date}&amp;to={date}&amp;sample={runs}-{filings}#history">{date}</a> · {coverage} · Ready {} ({} ready, {} failed, {} pending, {} cancelled, {} unknown) · Accepted {} ({} accepted, {} declined, {} open, {} superseded, {} revoked, {} unknown)</p>"##,
            rate(u.ready_pct),u.ready,u.failed,u.pending,u.cancelled,u.unknown,
            rate(f.accepted_pct),f.accepted,f.declined,f.open,f.superseded,f.revoked,f.unknown).unwrap();
    }
    write!(
        out,
        "</details><h3 id=\"history\">Runs &amp; Filings ({})</h3>",
        report.cohort_total
    )
    .unwrap();
    if report.cohort_total == 0 {
        out.push_str("<p>No recorded runs or filings in this range.</p>");
    }
    for row in &report.cohort_rows {
        let label = match row.kind {
            ResultKind::Updater(state) => format!("Run · {state:?}"),
            ResultKind::OutgoingDevel(state) => format!(
                "OBS SR · {state:?} · Server {}",
                identifier(row.server_id.as_deref().unwrap_or("unknown"))
            ),
        };
        let instance = if row.instance.is_empty() {
            "Unlabeled instance".to_owned()
        } else {
            identifier(&row.instance)
        };
        write!(out, "<div class=\"history-row\">{} UTC · {label} · <code translate=\"no\">{} / {} / {}</code></div>",
            day_key(row.at), instance, identifier(&row.package), identifier(&row.id)).unwrap();
    }
    let page = report.cohort_page;
    let pages = report.cohort_total.div_ceil(PAGE_SIZE);
    if pages > 1 {
        write!(out, "<p>Page {page} of {pages} ").unwrap();
        for (next, label) in [
            (page.saturating_sub(1), "Previous"),
            (page.saturating_add(1), "Next"),
        ] {
            if (1..=pages).contains(&next) {
                write!(out,r##"<a href="/activity?from={}&amp;to={}&amp;page={next}&amp;sample={}#history">{label}</a> "##,escape_html(&stats.from),escape_html(&stats.to),escape_html(&report.cohort_sample)).unwrap();
            }
        }
        out.push_str("</p>");
    }
    out.push_str("</section>");
    out
}
