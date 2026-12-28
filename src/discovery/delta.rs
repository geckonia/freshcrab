//! The delta watch: diff stored SR/PR state against current
//! reads, plus the final-state fetch and render for RESOLVE
//! lines. The parent module re-exports every public name, so
//! callers keep the crate::discovery spelling.

use super::DiscoveryError;
use crate::review_queue::PullRequestSource;
use geectl::error::GeectlError;
use geectl::obs::Request;
use std::collections::{BTreeMap, BTreeSet};

/// The stored (baseline) state for one delta leg, from the queue
/// store: handle to state (`new` / `review` / `open`, …). A
/// maintenance request's handle carries its kind as a prefix —
/// `maintenance_incident:<id>` / `maintenance_release:<id>` — so
/// the watch aggregates them instead of reporting per-request
/// review to-dos.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RefSet {
    pub items: BTreeMap<String, String>,
}

/// One delta line, in the `watch-submissions.sh` vocabulary.
/// `NOCHANGE` stays silent: no lines, `changed` false.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DeltaLine {
    NewSr {
        id: String,
    },
    SrStateChange {
        id: String,
        from: String,
        to: String,
    },
    ResolveSr {
        id: String,
    },
    NewIncomingSr {
        id: String,
    },
    ResolveIncomingSr {
        id: String,
    },
    NewPr {
        reference: String,
    },
    PrStateChange {
        reference: String,
        from: String,
        to: String,
    },
    ResolvePr {
        reference: String,
    },
    /// Maintenance requests aggregate into one counted line,
    /// never per-request review to-dos.
    MaintenanceAggregate {
        new: usize,
        closed: usize,
    },
}

/// The delta between the stored state and the current reads.
#[derive(Debug, Clone, Default)]
pub struct DeltaOutcome {
    pub changed: bool,
    pub lines: Vec<DeltaLine>,
    pub warnings: Vec<String>,
    /// Legs whose diff was skipped (failed, or a full page):
    /// their stored sets stay untouched.
    pub skipped_legs: Vec<String>,
}

/// One leg's current read for the delta diff: failed, complete, or
/// truncated. The distinction is the signal a bare `Option` cannot
/// carry: a complete empty set is a true drain (RESOLVE lines
/// emit), while a truncated read is not proof of anything — the
/// OBS leg hard-fails on it, baseline untouched, like a failed
/// read. The incoming and Gitea legs keep the `Option` shape: a
/// partial read there fills the page and is skipped on the cap,
/// so an empty read is a drain by construction.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum LegRead {
    /// The leg's read failed.
    #[default]
    Failed,
    /// The leg read completely: an empty set is a true drain.
    Complete(RefSet),
    /// The leg read only part of the set.
    Truncated,
}

/// The inputs to one delta diff: the stored sets and the current
/// reads. A `None` current set means that leg's read failed.
#[derive(Debug, Clone)]
pub struct DeltaInput {
    pub stored_outgoing: RefSet,
    pub current_outgoing: LegRead,
    pub stored_incoming: RefSet,
    pub current_incoming: Option<RefSet>,
    pub stored_prs: RefSet,
    pub current_prs: Option<RefSet>,
    /// A full incoming page (default 250) skips that leg's diff
    /// rather than reporting unprovable RESOLVEs.
    pub incoming_cap: usize,
    /// A full PR page (default 50) skips that leg's diff.
    pub pr_cap: usize,
}

impl Default for DeltaInput {
    fn default() -> Self {
        DeltaInput {
            stored_outgoing: RefSet::default(),
            current_outgoing: LegRead::Failed,
            stored_incoming: RefSet::default(),
            current_incoming: None,
            stored_prs: RefSet::default(),
            current_prs: None,
            incoming_cap: 250,
            pr_cap: 50,
        }
    }
}

/// Diff active SRs, incoming requests and open PRs against the
/// stored state. The OBS leg hard-fails (`Err`, baseline
/// untouched; the caller keeps the stored state) on a failed or
/// truncated read; a complete read diffs, and a complete empty
/// read against a non-empty baseline is a true drain — RESOLVE
/// lines emit. The incoming and Gitea legs fail soft (diff
/// skipped, stored set kept, a `! <leg> unavailable` warning — a
/// leg failure never fabricates RESOLVE lines). A full page
/// likewise skips that leg's diff.
pub fn diff_delta(input: DeltaInput) -> Result<DeltaOutcome, DiscoveryError> {
    let mut outcome = DeltaOutcome::default();
    // The OBS leg hard-fails on a failed or truncated read: only a
    // complete read may resolve stored SRs, so a partial read
    // never fabricates a RESOLVE for every stored SR.
    let current_outgoing = match &input.current_outgoing {
        LegRead::Failed => {
            return Err(DiscoveryError(
                "delta watch: OBS leg unavailable, baseline untouched".to_string(),
            ));
        }
        LegRead::Truncated => {
            return Err(DiscoveryError(
                "delta watch: OBS leg truncated, baseline untouched".to_string(),
            ));
        }
        LegRead::Complete(set) => set,
    };
    diff_leg(
        &input.stored_outgoing,
        current_outgoing,
        |id| DeltaLine::NewSr { id },
        |id, from, to| DeltaLine::SrStateChange { id, from, to },
        |id| DeltaLine::ResolveSr { id },
        &mut outcome,
    );
    // The incoming leg fails soft.
    match &input.current_incoming {
        None => {
            outcome.warnings.push("! incoming unavailable".to_string());
            outcome.skipped_legs.push("incoming".to_string());
        }
        Some(current) => {
            if input.incoming_cap > 0 && current.items.len() >= input.incoming_cap {
                outcome.warnings.push(format!(
                    "! incoming unavailable: full page of {} rows, diff skipped rather than reporting unprovable RESOLVEs",
                    input.incoming_cap
                ));
                outcome.skipped_legs.push("incoming".to_string());
            } else {
                diff_incoming(&input.stored_incoming, current, &mut outcome);
            }
        }
    }
    // The Gitea leg fails soft.
    match &input.current_prs {
        None => {
            outcome.warnings.push("! gitea unavailable".to_string());
            outcome.skipped_legs.push("gitea".to_string());
        }
        Some(current) => {
            if input.pr_cap > 0 && current.items.len() >= input.pr_cap {
                outcome.warnings.push(format!(
                    "! gitea unavailable: full page of {} rows, diff skipped rather than reporting unprovable RESOLVEs",
                    input.pr_cap
                ));
                outcome.skipped_legs.push("gitea".to_string());
            } else {
                diff_leg(
                    &input.stored_prs,
                    current,
                    |reference| DeltaLine::NewPr { reference },
                    |reference, from, to| DeltaLine::PrStateChange {
                        reference,
                        from,
                        to,
                    },
                    |reference| DeltaLine::ResolvePr { reference },
                    &mut outcome,
                );
            }
        }
    }
    outcome.changed = !outcome.lines.is_empty();
    Ok(outcome)
}

/// Diff one leg's stored set against its current set, in the
/// NEW / state-change / RESOLVE vocabulary. `new`, `change` and
/// `resolve` build the leg's line shapes.
fn diff_leg(
    stored: &RefSet,
    current: &RefSet,
    new: impl Fn(String) -> DeltaLine,
    change: impl Fn(String, String, String) -> DeltaLine,
    resolve: impl Fn(String) -> DeltaLine,
    outcome: &mut DeltaOutcome,
) {
    for (handle, state) in &current.items {
        match stored.items.get(handle) {
            None => outcome.lines.push(new(handle.clone())),
            Some(previous) if previous != state => {
                outcome
                    .lines
                    .push(change(handle.clone(), previous.clone(), state.clone()))
            }
            _ => {}
        }
    }
    for handle in stored.items.keys() {
        if !current.items.contains_key(handle) {
            outcome.lines.push(resolve(handle.clone()));
        }
    }
}

/// Diff the incoming leg: maintenance requests aggregate into one
/// counted line; the rest diff like any other leg.
fn diff_incoming(stored: &RefSet, current: &RefSet, outcome: &mut DeltaOutcome) {
    let mut stored_plain: BTreeMap<String, String> = BTreeMap::new();
    let mut current_plain: BTreeMap<String, String> = BTreeMap::new();
    let mut stored_maintenance: BTreeSet<String> = BTreeSet::new();
    let mut current_maintenance: BTreeSet<String> = BTreeSet::new();
    for (handle, state) in &stored.items {
        if is_maintenance(handle) {
            stored_maintenance.insert(handle.clone());
        } else {
            stored_plain.insert(handle.clone(), state.clone());
        }
    }
    for (handle, state) in &current.items {
        if is_maintenance(handle) {
            current_maintenance.insert(handle.clone());
        } else {
            current_plain.insert(handle.clone(), state.clone());
        }
    }
    diff_leg(
        &RefSet {
            items: stored_plain,
        },
        &RefSet {
            items: current_plain,
        },
        |id| DeltaLine::NewIncomingSr { id },
        |id, from, to| DeltaLine::SrStateChange { id, from, to },
        |id| DeltaLine::ResolveIncomingSr { id },
        outcome,
    );
    // The counts come from the handle sets, not the sizes: equal
    // counts with different requests still turned over.
    let new = current_maintenance.difference(&stored_maintenance).count();
    let closed = stored_maintenance.difference(&current_maintenance).count();
    if new > 0 || closed > 0 {
        outcome
            .lines
            .push(DeltaLine::MaintenanceAggregate { new, closed });
    }
}

fn is_maintenance(handle: &str) -> bool {
    handle.starts_with("maintenance_incident:") || handle.starts_with("maintenance_release:")
}

/// Fetch the full request for RESOLVE lines, for outgoing and
/// incoming OBS SRs: the structured request the rendered final
/// state comes from, so the caller can read the creator, the
/// actions, and the decline comment instead of parsing the
/// rendered line. A fetch failure for one id reads as an Err,
/// never a fabricated request.
pub fn fetch_final_requests(
    source: &dyn PullRequestSource,
    ids: &[u64],
) -> Vec<(u64, Result<Request, GeectlError>)> {
    let mut results = Vec::with_capacity(ids.len());
    for id in ids {
        if crate::error::auth_rejection_noted() {
            // Not presented: the caller retains the handle as
            // unresolved, exactly like a failed read.
            results.push((
                *id,
                Err(GeectlError::new(
                    geectl::error::ErrorKind::AuthFailed,
                    crate::error::AUTH_REJECTED_MARKER,
                )),
            ));
            continue;
        }
        let result = source.obs_request(*id);
        if let Err(error) = &result {
            crate::error::note_geectl_auth_rejection(error);
        }
        results.push((*id, result));
    }
    results
}

/// Render one fetched request's final state, as the delta watch
/// logs it: `accepted by X` / `declined by X: "…"` /
/// `superseded by #N` / `revoked by X`.
pub fn render_final_state(request: &Request) -> String {
    let state = &request.state;
    match state.name {
        geectl::obs::RequestState::Accepted => {
            format!("accepted by {}", state.who)
        }
        geectl::obs::RequestState::Declined => {
            if state.comment.is_empty() {
                format!("declined by {}", state.who)
            } else {
                format!("declined by {}: {:?}", state.who, state.comment)
            }
        }
        geectl::obs::RequestState::Superseded => match state.superseded_by {
            Some(by) => format!("superseded by #{by}"),
            None => "superseded".to_string(),
        },
        geectl::obs::RequestState::Revoked => {
            format!("revoked by {}", state.who)
        }
        other => format!("state {}", other.as_str()),
    }
}

/// The final state strings for RESOLVE lines, for
/// outgoing OBS SRs only (the script's `--resolve` shape):
/// `accepted by X` / `declined by X: "…"` / `superseded by #N` /
/// `revoked by X`. A fetch failure for one id reads "final state
/// unknown", never a fabricated outcome. PR RESOLVE lines never
/// fetch, and NEW INCOMING lines never fetch anything. The
/// implementation is `fetch_final_requests` +
/// `render_final_state`; the wrapper keeps this exported name
/// working for callers outside the crate.
pub fn fetch_final_states(source: &dyn PullRequestSource, ids: &[u64]) -> Vec<(u64, String)> {
    fetch_final_requests(source, ids)
        .into_iter()
        .map(|(id, result)| {
            (
                id,
                match result {
                    Ok(request) => render_final_state(&request),
                    Err(error) => format!("final state unknown: {error}"),
                },
            )
        })
        .collect()
}
