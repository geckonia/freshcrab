use super::{BudgetPanel, encode_query_value, escape_html, format_cycle_time};
use crate::api_dto::{AttributionRowDto, CoverageMetaDto};
use crate::observer::{PackageTotal, PackageTotals, TokenAttribution, package_totals};
use std::fmt::Write;

pub(super) const COVERAGE: &str =
    "Attributed metered rows only. Same-name packages combine all runs and instances.";
const SIZE: usize = 25;
const OVERFLOW: &str = "Unavailable (overflow)";
const UNKNOWN: &str = "Unknown (legacy data)";

// Keep the dashboard's compact breakdown only when it can show every row safely.
pub fn inline_breakdown(rows: &[TokenAttribution]) -> bool {
    (1..=5).contains(&rows.len())
        && rows.iter().all(|row| {
            row.overflow_status() == Some(false)
                && row.input.checked_add(row.output).is_some()
                && row.cache_read.checked_add(row.cache_write).is_some()
        })
}

pub(super) struct Query<'a> {
    period: &'static str,
    package: Option<&'a str>,
    page: usize,
    row_limit: Option<usize>,
}

pub(super) struct Meta<'a> {
    status: &'static str,
    has_overflow: bool,
    has_unknown: bool,
    page: usize,
    page_size: usize,
    rows_paged: bool,
    packages: usize,
    overflow_packages: Vec<&'a str>,
    unknown_packages: Vec<&'a str>,
    rows: usize,
}

pub(super) struct Projection<'a> {
    pub totals: Vec<PackageTotal<'a>>,
    pub rows: Vec<&'a TokenAttribution>,
    pub meta: Meta<'a>,
}

impl Meta<'_> {
    /// The wire form of this coverage metadata. The
    /// destructure is exhaustive: a new metadata field breaks
    /// this conversion until the DTO carries it.
    pub(super) fn dto(&self) -> CoverageMetaDto {
        let Meta {
            status,
            has_overflow,
            has_unknown,
            page,
            page_size,
            rows_paged,
            packages,
            overflow_packages,
            unknown_packages,
            rows,
        } = self;
        CoverageMetaDto {
            status: status.to_string(),
            has_overflow: *has_overflow,
            has_unknown: *has_unknown,
            page: *page,
            page_size: *page_size,
            rows_paged: *rows_paged,
            packages: *packages,
            overflow_packages: overflow_packages
                .iter()
                .map(|name| name.to_string())
                .collect(),
            unknown_packages: unknown_packages
                .iter()
                .map(|name| name.to_string())
                .collect(),
            rows: *rows,
        }
    }
}

impl Projection<'_> {
    // Keep ledger-only fields out of the original /api/budget arrays.
    pub(super) fn wire_rows(&self) -> Vec<AttributionRowDto> {
        self.rows
            .iter()
            .map(|row| {
                let overflow_status = row.overflow_status();
                // Exhaustive destructure: a new attribution
                // field breaks this conversion until the DTO
                // carries it. `overflow` itself is the one
                // deliberate omission — the wire carries the
                // derived `overflow_status` verdict instead.
                let TokenAttribution {
                    package,
                    step,
                    model,
                    backend,
                    input,
                    output,
                    cache_read,
                    cache_write,
                    cost_micros,
                    overflow: _,
                    overflow_unknown,
                } = *row;
                AttributionRowDto {
                    package: package.clone(),
                    step: step.clone(),
                    model: model.clone(),
                    backend: backend.clone(),
                    input: *input,
                    output: *output,
                    cache_read: *cache_read,
                    cache_write: *cache_write,
                    cost_micros: *cost_micros,
                    overflow: self.meta.rows_paged && overflow_status == Some(true),
                    overflow_unknown: self.meta.rows_paged
                        && (*overflow_unknown || overflow_status.is_none()),
                }
            })
            .collect()
    }
}

impl<'a> Query<'a> {
    pub(super) fn parse(query: &'a [(String, String)]) -> Self {
        let get = |key| {
            query
                .iter()
                .find(|(k, _)| k == key)
                .map(|(_, v)| v.as_str())
        };
        Self {
            period: if get("period") == Some("today") {
                "today"
            } else {
                "month"
            },
            package: get("package"),
            page: match get("page").unwrap_or("1").parse::<usize>() {
                Ok(page) => page.max(1),
                Err(e) if *e.kind() == std::num::IntErrorKind::PosOverflow => usize::MAX,
                Err(_) => 1,
            },
            row_limit: Some(SIZE),
        }
    }

    pub(super) fn api(params: &'a [(String, String)]) -> Self {
        let mut query = Self::parse(params);
        // Existing clients consume both complete arrays in snapshot order.
        if query.package.is_none() && !params.iter().any(|(key, _)| key == "page") {
            query.row_limit = None;
        }
        query
    }

    pub(super) fn project<'b>(&self, source: &'b [TokenAttribution]) -> Projection<'b> {
        let matching = source
            .iter()
            .filter(|row| self.package.is_none_or(|p| p == row.package));
        let PackageTotals {
            exact: totals,
            overflow,
            unknown,
            has_unknown,
        } = package_totals(matching.clone());
        let has_overflow = !overflow.is_empty();
        let status = if has_overflow {
            "overflow"
        } else if has_unknown {
            "unknown"
        } else if totals.is_empty() {
            "unavailable"
        } else {
            "available"
        };
        let start = (self.page - 1).saturating_mul(SIZE);
        // Keep the selected package's full total above every page of its rows.
        let rows = matching.clone().count();
        let offset = if self.package.is_some() && start < rows {
            0
        } else {
            start
        };
        let packages = totals.len() + overflow.len() + unknown.len();
        let overflow_offset = offset.saturating_sub(totals.len());
        let unknown_offset = overflow_offset.saturating_sub(overflow.len());
        let totals: Vec<_> = totals.into_iter().skip(offset).take(SIZE).collect();
        let overflow_packages: Vec<_> = overflow
            .into_iter()
            .skip(overflow_offset)
            .take(SIZE - totals.len())
            .collect();
        let meta = Meta {
            status,
            has_overflow,
            has_unknown,
            page: self.page,
            page_size: SIZE,
            rows_paged: self.row_limit.is_some(),
            packages,
            unknown_packages: unknown
                .into_iter()
                .skip(unknown_offset)
                .take(SIZE - totals.len() - overflow_packages.len())
                .collect(),
            overflow_packages,
            rows,
        };
        Projection {
            totals,
            rows: matching
                .skip(start)
                .take(self.row_limit.unwrap_or(source.len()))
                .collect(),
            meta,
        }
    }
}

pub fn href(period: &str, package: Option<&str>, page: usize) -> String {
    let mut url = format!("/budget?period={period}");
    if let Some(name) = package {
        write!(url, "&amp;package={}", encode_query_value(name)).unwrap();
    }
    if page > 1 {
        write!(url, "&amp;page={page}").unwrap();
    }
    url
}

fn dollars(micros: u64) -> String {
    format!("${}.{:06}", micros / 1_000_000, micros % 1_000_000)
}

/// The spend sheet, appended after the theme sheet on the
/// spend page. Named so the UI content-security-policy can
/// hash the exact style body the page carries.
pub const SPEND_CSS: &str = include_str!("spend.css");

const COLUMNS: &str = "<th scope=\"col\">Cost (USD)</th><th scope=\"col\">Input</th><th scope=\"col\">Output</th>\
    <th scope=\"col\">Cache read</th><th scope=\"col\">Cache write</th></tr></thead><tbody>";

pub fn render(panel: &BudgetPanel, params: &[(String, String)]) -> String {
    let query = Query::parse(params);
    let snapshot = &panel.snapshot;
    let data = query.project(if query.period == "today" {
        &snapshot.attribution_today
    } else {
        &snapshot.attribution_month
    });
    let mut html = format!(
        "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\">\
         <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\
         <meta name=\"color-scheme\" content=\"light dark\">{}\
         <title>Package Spend · freshcrab</title>\
         <style>{}{}</style></head><body>{skip}<a href=\"/?tab=activity#budget-spend\">← Activity &amp; budget</a><main id=\"main\" tabindex=\"-1\">\
         <h1>Package spend</h1><p>{} · as of {}</p>",
        crate::api::theme::page_head_meta(),
        crate::api::theme::THEME_CSS,
        SPEND_CSS,
        escape_html(&snapshot.month),
        escape_html(&format_cycle_time(&panel.snapshot_at.to_string())),
        skip = crate::api::theme::SKIP_LINK
    );
    for warning in [&panel.degraded, &panel.config_warning]
        .into_iter()
        .flatten()
    {
        write!(
            html,
            "<p><strong>Warning:</strong> {}</p>",
            escape_html(warning)
        )
        .unwrap();
    }
    html.push_str("<nav aria-label=\"Spend period\">");
    for (period, label) in [("today", "Today"), ("month", "This Month")] {
        write!(
            html,
            "<a href=\"{}\" aria-current=\"{}\">{label}</a>",
            href(period, query.package, 1),
            period == query.period
        )
        .unwrap();
    }
    html.push_str("</nav>");
    if let Some(package) = query.package {
        write!(
            html,
            "<h2 translate=\"no\">{}</h2><a href=\"{}\">All Packages</a>",
            escape_html(package),
            href(query.period, None, 1)
        )
        .unwrap();
    }
    write!(html, "<p>{COVERAGE}</p>").unwrap();
    if data.meta.has_overflow {
        html.push_str("<p>Arithmetic overflow: affected package totals are unavailable.</p>");
    }
    if data.meta.has_unknown {
        html.push_str("<p>Some historical rows lack enough evidence to verify exact totals.</p>");
    }
    if data.meta.rows == 0 {
        html.push_str("<p>Attribution unavailable for this period.</p>");
    }
    if !data.totals.is_empty()
        || !data.meta.overflow_packages.is_empty()
        || !data.meta.unknown_packages.is_empty()
    {
        write!(
            html,
            "<section class=\"overflow-auto\" tabindex=\"0\" aria-label=\"Package totals\">\
                <table><thead><tr><th scope=\"col\">Package</th>{COLUMNS}"
        )
        .unwrap();
        let packages = data
            .totals
            .iter()
            .map(|t| (t.package, Ok(t)))
            .chain(
                data.meta
                    .overflow_packages
                    .iter()
                    .map(|&name| (name, Err(OVERFLOW))),
            )
            .chain(
                data.meta
                    .unknown_packages
                    .iter()
                    .map(|&name| (name, Err(UNKNOWN))),
            );
        for (package, total) in packages {
            let mut name = escape_html(package);
            if query.package.is_none() {
                name = format!(
                    "<a href=\"{}\">{name}</a>",
                    href(query.period, Some(package), 1)
                );
            }
            write!(html, "<tr><th scope=\"row\" translate=\"no\">{name}</th>").unwrap();
            let t = match total {
                Ok(t) => t,
                Err(reason) => {
                    write!(html, "<td colspan=\"5\">{reason}</td></tr>").unwrap();
                    continue;
                }
            };
            write!(
                html,
                "<td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
                dollars(t.cost_micros),
                t.input,
                t.output,
                t.cache_read,
                t.cache_write
            )
            .unwrap();
        }
        html.push_str("</tbody></table></section>");
    }
    if query.package.is_some() && !data.rows.is_empty() {
        write!(html, "<h2>Metered Usage</h2><section class=\"overflow-auto\" tabindex=\"0\" aria-label=\"Metered usage\">\
            <table><thead><tr><th scope=\"col\">Step</th><th scope=\"col\">Model</th><th scope=\"col\">Backend</th>{COLUMNS}").unwrap();
        for row in data.rows {
            let (note, cost) = match row.overflow_status() {
                Some(true) if row.overflow_unknown => (
                    " (overflow; values clamped; legacy data; accuracy unknown)",
                    OVERFLOW.to_owned(),
                ),
                Some(true) => (" (overflow; values clamped)", OVERFLOW.to_owned()),
                None => (" (legacy data; accuracy unknown)", UNKNOWN.to_owned()),
                Some(false) => ("", dollars(row.cost_micros)),
            };
            write!(
                html,
                "<tr translate=\"no\"><th scope=\"row\">{}{note}</th><td>{}</td><td>{}</td>\
                 <td>{cost}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
                escape_html(&row.step),
                escape_html(&row.model),
                escape_html(&row.backend),
                row.input,
                row.output,
                row.cache_read,
                row.cache_write
            )
            .unwrap();
        }
        html.push_str("</tbody></table></section>");
    }
    let count = if query.package.is_some() {
        data.meta.rows
    } else {
        data.meta.packages
    };
    let pages = count.div_ceil(SIZE);
    if query.page > pages.max(1) {
        write!(
            html,
            "<p>Page unavailable. <a href=\"{}\">First Page</a></p>",
            href(query.period, query.package, 1)
        )
        .unwrap();
    } else if pages > 1 {
        html.push_str("<nav aria-label=\"Spend pages\">");
        if query.page > 1 {
            write!(
                html,
                "<a href=\"{}\">Previous</a>",
                href(query.period, query.package, query.page - 1)
            )
            .unwrap();
        }
        write!(html, "Page {} of {pages}", query.page).unwrap();
        if query.page < pages {
            write!(
                html,
                "<a href=\"{}\">Next</a>",
                href(query.period, query.package, query.page + 1)
            )
            .unwrap();
        }
        html.push_str("</nav>");
    }
    write!(
        html,
        "<p>Live reservations across packages: {} tokens ({}). \
        Unattributed estimates unavailable separately.</p></main></body></html>",
        snapshot.reserved.0,
        dollars(snapshot.reserved.1)
    )
    .unwrap();
    html
}

#[cfg(test)]
mod tests {
    use crate::api::theme::{assert_has_selectors_stand_alone, css_normalized, rule_present};

    #[test]
    fn spend_sheet_does_not_reset_section_hover() {
        // This sheet is appended after the theme, and
        // `section.overflow-auto` ties `section:hover` on
        // specificity, so a border or background here would
        // reset the theme hover state. The theme section
        // rule already carries both; only the smaller
        // radius is spend-specific.
        let sheet = css_normalized(include_str!("spend.css"));
        // One rule for the selector: a second one later in
        // the sheet could re-add the border and pass a
        // contains check on the radius-only rule.
        assert_eq!(
            sheet.matches("section.overflow-auto").count(),
            1,
            "spend sheet must carry one section.overflow-auto rule"
        );
        assert!(
            rule_present(
                include_str!("spend.css"),
                "section.overflow-auto { border-radius: var(--radius-s); }"
            ),
            "spend scroller keeps only its radius over the theme section rule"
        );
    }

    #[test]
    fn spend_sheet_has_selectors_stand_alone() {
        assert_has_selectors_stand_alone(include_str!("spend.css"));
    }

    #[test]
    fn spend_nav_links_keep_touch_target_minimum() {
        assert!(
            rule_present(
                include_str!("spend.css"),
                "nav[aria-label=\"Spend period\"] a, nav[aria-label=\"Spend pages\"] a { display: inline-flex; align-items: center; min-height: 44px;"
            ),
            "spend nav links must keep the 44px touch-target minimum"
        );
    }
}
