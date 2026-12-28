use super::{DayActivity, bump_day, pct_or_none};
pub use crate::outcomes::{Filing, Outcome, Outcomes, Run};
use serde::{Deserialize, Serialize};

pub const PAGE_SIZE: usize = 50;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Page {
    pub number: usize,
    pub sample: Option<(usize, usize)>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Coverage {
    Uncovered,
    Partial,
    Full,
}

impl Coverage {
    pub(super) fn for_day(day: u64, start: Option<u64>, sampled: u64) -> Self {
        let end = day + super::DAY_SECS;
        match start {
            Some(start) if start < end && sampled >= day => {
                if start > day || sampled < end {
                    Self::Partial
                } else {
                    Self::Full
                }
            }
            _ => Self::Uncovered,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Updater {
    pub ready: u64,
    pub failed: u64,
    pub cancelled: u64,
    pub pending: u64,
    pub unknown: u64,
    pub ready_pct: Option<f64>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Outgoing {
    pub accepted: u64,
    pub declined: u64,
    pub open: u64,
    pub superseded: u64,
    pub revoked: u64,
    pub unknown: u64,
    pub accepted_pct: Option<f64>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Counts {
    pub updater: Updater,
    pub outgoing_devel: Outgoing,
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(tag = "cohort", content = "state", rename_all = "snake_case")]
pub enum ResultKind {
    Updater(Run),
    OutgoingDevel(Filing),
}

impl Counts {
    fn add(&mut self, kind: ResultKind) {
        let u = &mut self.updater;
        let f = &mut self.outgoing_devel;
        match kind {
            ResultKind::Updater(state) => match state {
                Run::Ready => u.ready += 1,
                Run::Failed => u.failed += 1,
                Run::Cancelled => u.cancelled += 1,
                Run::Pending => u.pending += 1,
                Run::Unknown => u.unknown += 1,
            },
            ResultKind::OutgoingDevel(state) => match state {
                Filing::Accepted => f.accepted += 1,
                Filing::Declined => f.declined += 1,
                Filing::Open => f.open += 1,
                Filing::Superseded => f.superseded += 1,
                Filing::Revoked => f.revoked += 1,
                Filing::Unknown => f.unknown += 1,
            },
        }
        u.ready_pct = pct_or_none(u.ready, u.ready + u.failed);
        f.accepted_pct = pct_or_none(f.accepted, f.accepted + f.declined);
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Detail {
    pub at: u64,
    pub package: String,
    pub instance: String,
    pub id: String,
    pub server_id: Option<String>,
    #[serde(flatten)]
    pub kind: ResultKind,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Report {
    pub coverage_start: Option<u64>,
    #[serde(flatten)]
    pub totals: Counts,
    pub cohort_total: usize,
    pub cohort_page: usize,
    pub cohort_sample: String,
    pub cohort_rows: Vec<Detail>,
}

fn bounded(text: &str) -> String {
    match text.char_indices().nth(128) {
        Some((end, _)) => format!("{}…", &text[..end]),
        None => text.to_owned(),
    }
}

fn display_id(id: &str) -> String {
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
    use sha2::{Digest, Sha256};
    if id.chars().nth(crate::queue::EVENT_TEXT_CAP).is_none() {
        return id.to_owned();
    }
    // Legacy IDs may differ only beyond the visible prefix.
    let digest = URL_SAFE_NO_PAD.encode(Sha256::digest(id.as_bytes()));
    format!("{id:.48}… [sha256:{digest}]")
}

type Row<'a> = (u64, &'a str, &'a str, &'a str, ResultKind, Option<&'a str>);

fn row<T>(r: &Outcome<T>, kind: ResultKind) -> Row<'_> {
    (
        r.at,
        &r.package,
        &r.instance,
        &r.id,
        kind,
        r.server.as_deref(),
    )
}

/// The cohort row order: start, updater before filing,
/// instance, id and server, with package and state as the
/// final tie-breaks. The key is a total order over distinct
/// rows, so the unstable partition and sort in [`reduce`]
/// place a row on the same page on every request.
fn order<'a>(
    &(at, package, instance, id, kind, server): &Row<'a>,
) -> (u64, bool, &'a str, &'a str, Option<&'a str>, &'a str, u8) {
    let state = match kind {
        ResultKind::Updater(Run::Pending) => 0,
        ResultKind::Updater(Run::Ready) => 1,
        ResultKind::Updater(Run::Failed) => 2,
        ResultKind::Updater(Run::Cancelled) => 3,
        ResultKind::Updater(Run::Unknown) => 4,
        ResultKind::OutgoingDevel(Filing::Open) => 0,
        ResultKind::OutgoingDevel(Filing::Accepted) => 1,
        ResultKind::OutgoingDevel(Filing::Declined) => 2,
        ResultKind::OutgoingDevel(Filing::Superseded) => 3,
        ResultKind::OutgoingDevel(Filing::Revoked) => 4,
        ResultKind::OutgoingDevel(Filing::Unknown) => 5,
    };
    (
        at,
        matches!(kind, ResultKind::OutgoingDevel(_)),
        instance,
        id,
        server,
        package,
        state,
    )
}

pub(super) fn reduce(
    history: &Outcomes,
    from: u64,
    to: u64,
    days: &mut [DayActivity],
    page: Page,
    coverage_start: Option<u64>,
) -> Report {
    // Both projections append. Pin their in-range prefixes across navigation,
    // even if new evidence arrives backdated or in the same second.
    let (run_limit, filing_limit) = page.sample.unwrap_or((usize::MAX, usize::MAX));
    let runs = history
        .runs
        .iter()
        .filter(|r| (from..to).contains(&r.at))
        .take(run_limit)
        .map(|r| row(r, ResultKind::Updater(r.state)));
    let filings = history
        .obs_submits
        .iter()
        .filter(|r| (from..to).contains(&r.at))
        .take(filing_limit)
        .map(|r| row(r, ResultKind::OutgoingDevel(r.state)));
    let mut rows: Vec<_> = runs.collect();
    let run_count = rows.len();
    rows.extend(filings);
    let total = rows.len();
    let page = page.number.clamp(1, total.div_ceil(PAGE_SIZE).max(1));
    let start = (page - 1) * PAGE_SIZE;
    let mut report = Report {
        coverage_start,
        cohort_sample: format!("{run_count}-{}", total - run_count),
        cohort_page: page,
        cohort_total: total,
        ..Default::default()
    };
    for &(at, _, _, _, kind, _) in &rows {
        report.totals.add(kind);
        bump_day(days, from, at, |day| day.cohorts.add(kind));
    }
    // Partition in linear time; only the visible page needs a total order.
    if start > 0 {
        rows.select_nth_unstable_by_key(start, order);
    }
    let page = &mut rows[start..];
    let visible = if page.len() > PAGE_SIZE {
        page.select_nth_unstable_by_key(PAGE_SIZE, order).0
    } else {
        page
    };
    visible.sort_unstable_by_key(order);
    for &(at, package, instance, id, kind, server) in visible.iter() {
        report.cohort_rows.push(Detail {
            at,
            kind,
            package: bounded(package),
            instance: bounded(instance),
            id: display_id(id),
            server_id: server.map(str::to_owned),
        });
    }
    report
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cohort_order_breaks_package_and_state_ties() {
        // Rows sharing the start, instance, id and server
        // still order by package, then state: an equal key
        // would leave page boundaries to the unstable sort.
        let bar = (
            100,
            "bar",
            "inst",
            "run-1",
            ResultKind::Updater(Run::Ready),
            None,
        );
        let foo = (
            100,
            "foo",
            "inst",
            "run-1",
            ResultKind::Updater(Run::Ready),
            None,
        );
        assert!(order(&bar) < order(&foo));
        let ready = (
            100,
            "foo",
            "inst",
            "run-1",
            ResultKind::Updater(Run::Ready),
            None,
        );
        let failed = (
            100,
            "foo",
            "inst",
            "run-1",
            ResultKind::Updater(Run::Failed),
            None,
        );
        assert!(order(&ready) < order(&failed));
        let accepted = (
            100,
            "foo",
            "inst",
            "7",
            ResultKind::OutgoingDevel(Filing::Accepted),
            None,
        );
        let declined = (
            100,
            "foo",
            "inst",
            "7",
            ResultKind::OutgoingDevel(Filing::Declined),
            None,
        );
        assert!(order(&accepted) < order(&declined));
    }
}
