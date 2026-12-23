//! The submitter queue: the stage that files what the worker planned
//! and evaluates the forward rules on the review records.
//!
//! Two halves, one queue store:
//!
//! * Pending direct filings: the worker records a
//!   `PendingFiling` on an entry when its executor completed; the
//!   submitter files it only while the exact-tree gate stamp still
//!   proves the filing's tree — a GREEN build and a PASS review for
//!   HEAD's exact tree, checked again against a fresh branch listing
//!   so a branch change after the worker recorded the filing drops
//!   it instead of filing a tree nobody gated — and while the
//!   stranded and landed gate legs still pass, re-checked live
//!   before filing: a forward that is DUE now, or a devel already
//!   at the entry's upstream version, drops the filing instead of
//!   filing over it. The candidate build is also judged by
//!   parity against the target (previous-version) build before
//!   filing: a cell broken in both versions moves, a cell the
//!   candidate broke — or a previously-green cell that vanished
//!   from the candidate — is a regression that defers the filing
//!   for determination, and a broken candidate cell with no
//!   settled previous-version evidence, a NoAnswer candidate, or
//!   an unread baseline defers it undetermined: none files. An open
//!   submit request that is exactly the filing — same source
//!   project and package pinned to the filing's checked
//!   revision, same target project and package,
//!   cleanup on accept with no other accept option, the filing's
//!   description, and the acting login as creator (no proven
//!   acting login, no adoption) —
//!   is adopted as filed instead of duplicate-escalating: the
//!   filing landed outside the
//!   submitter (or raced it), and adopting records the sr_id the
//!   delta watch then tracks. A different open request is a
//!   foreign duplicate and still escalates. A maintenance
//!   incident is stricter: 100% 1:1 old/new across
//!   every arch, cell and multibuild flavor of the specified
//!   repository, exact same settled build status, zero
//!   regression — the devel subset sampling never applies
//!   there, on any maintenance arm: a filing with no candidate
//!   or baseline build matrix to compare defers undetermined
//!   instead of filing on the gate stamp alone. The candidate
//!   project's specified-repository definition is re-verified
//!   at filing time on both maintenance arms: drift or a
//!   missing repository escalates naming the gap, however
//!   settled the cells read. The daily SR cap
//!   bounds the run; a filed SR is marked and saved immediately so
//!   a crash after filing cannot lose the id and file the same change
//!   twice next cycle.
//! * Forward evaluation: each own-change review record
//!   is re-evaluated against live OBS state with the forward rules
//!   and the autoforward gate, re-discovered every cycle; DUE files
//!   a forward to Factory, the declined variants ask, and the rest
//!   wait. A forward that fails transiently retries after an hour;
//!   a forward that fails fatally (the payload cannot be built) is
//!   escalated for a human instead of retrying forever.
//!
//! The submitter files nothing on an unreadable input: a gate input
//! that cannot be read is a refusal, never an ELIGIBLE, and a
//! forward whose state cannot be judged is recorded UNKNOWN and
//! re-evaluated next cycle. An authentication failure stops the
//! whole run with an error — every further filing would fail the
//! same way, and the token needs a human — and a failed queue save
//! stops it the same way: a lost save loses a filed decision, an
//! escalation, or a retry, so the run fails loudly instead of
//! exiting 0 with the mutation in memory only.

use crate::config::{Config, DowngradeOverride};
use crate::dispatcher::forge_dispatch_key;
use crate::dry_run::DryRun;
use crate::error::store_error;
use crate::factory::FACTORY_PROJECT;
use crate::forward::{
    DevelRelation, ForwardDecision, ForwardFiling, ForwardInput, ForwardInputs, ForwardProof,
    ForwardState, ForwardVerdict, ReviewerRole, autoforward_gate, evaluate_forward,
    gate_input_from_authority,
};
use crate::gates::{
    GroupLookup, PersonLookup, PoolRoute, pool_gate_input, pool_route, record_pool_stamp_from_gate,
};
use crate::hygiene::is_branch_of;
use crate::ident::split_repository;
use crate::obs_gateway::{FilingError, ObsGateway, group_liveness, person_liveness};
use crate::queue::{
    DecisionRecord, EntryIndex, HandoffKind, HandoffRecord, OCR_REVIEW_STEP, PendingFiling, Queue,
    QueueEntry, ReviewIndex, VerdictProof, graduation_releases, instance_key,
    intent_escalates_on_reconcile, now_iso, now_unix, testing_hold_withholds,
};
use crate::review_queue::{FORWARD_INTENT_PREFIX, ReviewQueue, ReviewRecord, is_forward_intent};
use crate::scope::{ValidationContext, specified_repository};
use crate::sources::ForgeKind;
use crate::target::MaintenanceRoute;
use crate::version::{SpecEvr, landed_at_or_past, parse_spec_evr};
use crate::waits::{BuildMatrix, BuildWaitVerdict, judge_build_parity, judge_maintenance};
use crate::worker::{
    MAINTENANCE_PROJECT, OcrVerdict, cleanup_source_refusal, own_home_project,
    verify_specified_repository,
};
use geectl::error::{ErrorKind, GeectlError};
use geectl::gitea::PrCreateOptions;
use geectl::obs::{
    CveId, ForwardLine, MaintenanceIncidentPayload, NamedRole, Owner, Request, RequestAction,
    RequestSearch, RequestState, RevisionSpec, SourceUpdate, SrPayload,
};
use geectl::pull_request::{MaintenanceTarget, PullRequestRef, Submitted};
use std::collections::BTreeMap;

/// Hours to wait before retrying a filing the server refused
/// transiently: an hour, so a transient outage does not spin the
/// filing every cycle while the cycle still moves on.
const RETRY_DELAY_SECS: u64 = 3600;

/// Consecutive validator refusals before the submitter escalates
/// instead of retrying: the first refusal plus two
/// hourly retries — about three hours for the packager (or the
/// LLM) to unblock the filing on its own. A deterministic refusal
/// never self-heals, so past this point a human owns it.
const VALIDATOR_REFUSAL_ESCALATE_AFTER: u32 = 3;

/// The re-spawn cap for the OCR fix loop: two re-spawns
/// per verdict fingerprint, then a human owns it. The
/// loop's own cap, not the dispatcher's
/// `handoff_max_respawns` (whose default is 1): a GO-with-nits
/// verdict needs its two fix attempts before it escalates.
const OCR_REVIEW_MAX_RESPAWNS: u32 = 2;

/// The lock owner the submitter files under: the filing lock it
/// takes before recording the filing intent.
const SUBMITTER_LOCK_OWNER: &str = "submitter";

/// Persist a mutated review view back into the queue store.
/// `ReviewQueue::new` clones the records, so a mutation is lost
/// unless the view is saved — every block that mutates records
/// calls this before the records go out of scope. A failed save
/// is an error, never a log line: the caller propagates it and
/// the run fails loudly instead of exiting 0 with a DUE,
/// escalation, or retry lost on disk.
fn save_reviews(reviews: &mut ReviewQueue, dry_run: &DryRun) -> Result<(), GeectlError> {
    reviews
        .save(dry_run)
        .map_err(|e| store_error(&format!("cannot save the review queue: {e}")))
}

/// An authentication failure as a loud submitter error: the run
/// stops, nothing further files, and the message names the forge
/// and the remediation — the token is expired or rotated, so a
/// human refreshes the forge credentials and retries.
fn auth_error(forge: &'static str) -> GeectlError {
    GeectlError::new(
        ErrorKind::AuthFailed,
        format!(
            "submitter: authentication failed on the {forge} forge: the token is expired or rotated — refresh the {forge} credentials and retry; no filing was attempted after the failure"
        ),
    )
}

/// The submitter's counts for one run, folded into the pipeline
/// report by the caller.
#[derive(Debug, Default)]
pub struct SubmitterReport {
    pub direct_filed: usize,
    pub direct_planned: usize,
    pub direct_skipped: usize,
    /// Filings held in testing mode (work is real, nothing filed):
    /// counted apart from `direct_skipped`, so a held filing is
    /// visible in the counts instead of reading as a skip.
    pub direct_held: usize,
    pub forwards_evaluated: usize,
    pub forwards_filed: usize,
    pub forwards_planned: usize,
    pub forwards_skipped: usize,
    /// Per-forge skipped counts, keyed `"{forge}/{instance}"`:
    /// the same events the `direct_skipped` /
    /// `forwards_skipped` totals count, broken down by the (forge,
    /// instance) pair. The pipeline fold merges this into the
    /// dispatch report's per-forge map, so the folded map sums
    /// equal the folded `skipped` total.
    pub skipped_by_forge: BTreeMap<String, usize>,
    /// Direct filings stopped by the daily SR cap: counted apart
    /// from `direct_skipped`, so cap exhaustion is visible in the
    /// counts instead of folding into skips. The pipeline fold
    /// carries this into the dispatch report's `cap_stopped`
    /// (see `count_direct_cap_stopped`).
    pub direct_cap_stopped: usize,
    /// Per-forge cap-stop counts, keyed `"{forge}/{instance}"`:
    /// the same events the `direct_cap_stopped`
    /// / `forwards_cap_stopped` totals count, broken down by the
    /// (forge, instance) pair. The pipeline fold merges this into
    /// the dispatch report's per-forge map, so the folded map sums
    /// equal the folded `cap_stopped` total.
    pub cap_stopped_by_forge: BTreeMap<String, usize>,
    /// Forward candidates stopped by the daily SR cap (see
    /// `ForwardOutcome::CapStopped`): counted apart from the hour
    /// deferrals in `forwards_skipped`, so cap exhaustion is
    /// visible in the counts.
    pub forwards_cap_stopped: usize,
    /// Forward evaluations held in testing mode (work is real,
    /// nothing filed): counted apart from `forwards_skipped`, so
    /// a held forward is visible in the counts instead of
    /// vanishing into a silent return.
    pub forwards_held: usize,
    /// Per-entry outcomes, for the pipeline report: the dispatcher
    /// records every handed-off entry as `pending-filing`, so
    /// without these the stdout JSON would keep reporting filed
    /// entries as pending with no SR id.
    pub outcomes: Vec<SubmitterEntryOutcome>,
    /// Direct filings waiting on the OCR fix loop (GO with
    /// nits): parked with a handoff record for re-spawn with
    /// context. Folds into the dispatch report's `stuck`.
    pub direct_waiting_nits: usize,
    /// Entries and forward records the submitter escalated to a
    /// human (a dropped duplicate or unbuildable filing, an Ask
    /// verdict). Folds into the dispatch report's `escalated`.
    pub escalated: usize,
}

/// One entry's outcome in a submitter run, for the pipeline report.
/// The pipeline fold maps these onto the dispatch report's outcomes:
/// a direct filing replaces the dispatcher's `pending-filing`
/// outcome for the same package; a forward filing is appended (a
/// forward is a review record, not a queue entry, so it never
/// replaces a dispatch outcome for the package).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SubmitterEntryOutcome {
    pub package: String,
    /// The forge this outcome's work belongs to (`ForgeKind::Obs`
    /// for direct filings and for forwards, whose candidates are
    /// OBS records only).
    pub forge: String,
    /// The instance this outcome's work belongs to (the entry's
    /// instance for a direct filing, the candidate's instance for
    /// a forward): the (forge, instance) pair is the key the
    /// per-forge counts aggregate on.
    pub instance: String,
    /// `filed`, `planned`, `skipped`, `escalated`, or `held`.
    pub outcome: String,
    /// Why (for skipped/escalated), or the SR id (for filed).
    pub reason: String,
    /// The OBS request id, when an SR was filed.
    pub sr_id: Option<String>,
    /// True for forward filings: appended, never replacing.
    pub forward: bool,
}

impl SubmitterReport {
    /// Count one skipped direct filing, for the (forge, instance)
    /// pair: the `direct_skipped` total and its per-forge count
    /// move together.
    fn count_direct_skipped(&mut self, forge: &str, instance: &str) {
        self.direct_skipped += 1;
        *self
            .skipped_by_forge
            .entry(forge_dispatch_key(forge, instance))
            .or_default() += 1;
    }

    /// Count one direct filing stopped by the daily SR cap, for
    /// the (forge, instance) pair: the `direct_cap_stopped` total
    /// and its per-forge count move together, like the skipped
    /// accounting above.
    fn count_direct_cap_stopped(&mut self, forge: &str, instance: &str) {
        self.direct_cap_stopped += 1;
        *self
            .cap_stopped_by_forge
            .entry(forge_dispatch_key(forge, instance))
            .or_default() += 1;
    }

    /// Count one skipped forward evaluation, for the (forge,
    /// instance) pair: the `forwards_skipped` total and its
    /// per-forge count move together.
    fn count_forward_skipped(&mut self, forge: &str, instance: &str) {
        self.forwards_skipped += 1;
        *self
            .skipped_by_forge
            .entry(forge_dispatch_key(forge, instance))
            .or_default() += 1;
    }
}

/// Run both halves of the submitter queue: file the pending direct
/// filings, then evaluate the forward rules on the review records.
/// Never fails the whole run for one item: a bad filing is dropped,
/// escalated, or deferred, and the run moves on. An authentication
/// failure stops the run with an error (see [`is_auth_error`]),
/// and so does a failed queue save: either way the caller fails
/// loudly (non-zero exit) instead of folding a partial report
/// into an Ok.
#[cfg(test)]
pub fn run_submitter(
    queue: &mut Queue,
    gateway: &dyn ObsGateway,
    config: &Config,
    filing_instance: Option<&str>,
    dry_run: &DryRun,
    testing: bool,
) -> Result<SubmitterReport, GeectlError> {
    run_submitter_in_scope(
        queue,
        gateway,
        config,
        filing_instance,
        dry_run,
        crate::live_gate::MayAct::resolve(config, dry_run, testing),
        None,
    )
}

// One argument per submitter input. The MayAct token is
// the one mode decision: kill/report-only drain, dry-run
// plans, and effective Testing (the resolved gate, never
// the raw flag) judges the per-entry holds alongside the
// sticky entry/record marks. No raw testing flag rides
// beside it, so the loops cannot reconstruct a second,
// divergent Testing decision.
#[cfg(test)]
#[allow(clippy::too_many_arguments)]
pub(crate) fn run_submitter_in_scope(
    queue: &mut Queue,
    gateway: &dyn ObsGateway,
    config: &Config,
    filing_instance: Option<&str>,
    dry_run: &DryRun,
    may_act: crate::live_gate::MayAct,
    membership: Option<&std::collections::BTreeSet<String>>,
) -> Result<SubmitterReport, GeectlError> {
    run_submitter_with_state(
        queue,
        gateway,
        config,
        filing_instance,
        dry_run,
        may_act,
        membership,
        None,
    )
}

/// `run_submitter_in_scope` sharing the daemon's broker
/// state: a mode flip or an auth latch landing mid-loop
/// binds the next filing, not only the next cycle. Each
/// filing rechecks the shared gate before it files.
#[allow(clippy::too_many_arguments)]
pub(crate) fn run_submitter_with_state(
    queue: &mut Queue,
    gateway: &dyn ObsGateway,
    config: &Config,
    filing_instance: Option<&str>,
    dry_run: &DryRun,
    may_act: crate::live_gate::MayAct,
    membership: Option<&std::collections::BTreeSet<String>>,
    broker_state: Option<&std::sync::Arc<crate::worker_broker::BrokerState>>,
) -> Result<SubmitterReport, GeectlError> {
    let mut report = SubmitterReport::default();
    // The one filing gate, carried in as a token by the
    // caller and tightened by the shared broker gate: kill
    // switch / report-only file nothing, whatever surface
    // reached the submitter, and a flip the API published
    // after the cycle snapshot holds filing here too (a
    // Live -> Testing flip engages the testing hold via
    // the restricted token the legs receive). Held filings
    // stay pending (collect already marked drained runs
    // testing-held); a flip back does not file them without
    // the testing review. Per-entry testing holds (and
    // graduation) are judged inside, below.
    let may_act = match broker_state {
        Some(state) => may_act.restrict(state.gate()),
        None => may_act,
    };
    let gate = may_act.gate();
    if may_act.drains() {
        // Already-recorded filings/forwards get the hold now:
        // the spawn stamp is gone once collected, so without
        // this a flip back would file them unreviewed.
        let (direct, forwards) = drain_hold_and_save(queue, dry_run, filing_instance, &mut report)?;
        eprintln!(
            "submitter: {} mode: nothing filed, {direct} direct + {forwards} forward(s) drain-held",
            gate.as_str()
        );
        return Ok(report);
    }
    let snapshot = gate;
    // Eligibility decisions the legs already made, carried to
    // the exit sweep: a filing/forward decided ineligible
    // (outside scope, backoff, unresolved prior, resolved
    // excluded destination) is skipped once, never also held
    // by the sweep recomputing eligibility it cannot see.
    let mut decisions = ExitDecisions::default();
    let result = run_direct_filings(
        queue,
        gateway,
        config,
        filing_instance,
        dry_run,
        may_act,
        membership,
        broker_state,
        &mut report,
        &mut decisions,
    )
    .and_then(|()| {
        run_forward_evaluations(
            queue,
            gateway,
            config,
            filing_instance,
            dry_run,
            may_act,
            membership,
            broker_state,
            &mut report,
            &mut decisions,
        )
    });
    // Exit hold check, covering every leg exit: an auth
    // error (or any early return) beside a safe/testing
    // flip landing during the run must not leave the
    // remaining filings/forwards unheld — the per-filing
    // boundary checks never see another filing, and a
    // restart lifting the brake before the next cycle's
    // drain could file the work unreviewed. The hold
    // persists here; its store failure replaces the leg
    // result, since a lost hold is the worse outcome.
    {
        let gate_now = effective_gate(may_act, broker_state);
        // Testing at entry counts too, not only a flip
        // during the run: a flip landing just before the
        // submitter resolves snapshot Testing, and an early
        // exit then leaves the same unmarked remainder a
        // mid-run flip would. The partition is idempotent,
        // so a completed testing run re-holds nothing.
        if boundary_flip(snapshot, gate_now) != BoundaryFlip::DrainHold
            && (snapshot == crate::live_gate::LiveGate::Testing
                || gate_now == crate::live_gate::LiveGate::Testing)
        {
            exit_testing_hold(
                queue,
                config,
                filing_instance,
                dry_run,
                membership,
                &mut report,
                &decisions,
            )?;
        }
        if boundary_flip(snapshot, gate_now) == BoundaryFlip::DrainHold {
            let (direct, forwards) =
                drain_hold_and_save(queue, dry_run, filing_instance, &mut report)?;
            if direct + forwards > 0 {
                eprintln!(
                    "submitter: mode flipped {} during the run: {direct} direct + {forwards} forward(s) drain-held at exit",
                    gate_now.as_str()
                );
            }
        }
    }
    result?;
    Ok(report)
}

/// Eligibility decisions one submitter run already made,
/// carried to the exit sweep so decided-ineligible work is
/// not re-decided (and double-counted) there. Work the legs
/// never reached — early break, auth error, latch — is
/// absent and the sweep holds it fail-closed.
#[derive(Default)]
struct ExitDecisions {
    /// Direct filings skipped as ineligible: (package, instance).
    direct_ineligible: std::collections::HashSet<(String, String)>,
    /// Forwards resolved to an excluded destination:
    /// (instance, reference).
    forward_ineligible: std::collections::HashSet<(String, String)>,
}

/// Exit testing partition: a Live -> Testing flip landing
/// during a leg that then exits early (auth error, latch
/// break) never reaches a boundary partition, so the
/// remaining work is held here exactly as an initial
/// testing run holds it — direct filings marked where the
/// hold applies, forwards with a bound destination through
/// the shared partition, forwards without one under the
/// mapping hold (never binding an unresolved destination).
/// Graduation and approved releases stand; already-withheld
/// forwards are not re-counted. Holds persist before
/// returning, like every other hold site.
fn exit_testing_hold(
    queue: &mut Queue,
    config: &Config,
    filing_instance: Option<&str>,
    dry_run: &DryRun,
    membership: Option<&std::collections::BTreeSet<String>>,
    report: &mut SubmitterReport,
    decisions: &ExitDecisions,
) -> Result<(), GeectlError> {
    if !dry_run.live() {
        return Ok(());
    }
    let direct: Vec<(String, String)> = queue
        .entries()
        .iter()
        .filter(|entry| {
            entry.status == "pending"
                && !entry.cancelling()
                && entry.pending_filing.is_some()
                && !entry.testing
                && entry.testing_hold_applies(true)
                && !decisions
                    .direct_ineligible
                    .contains(&(entry.package.clone(), entry.instance.clone()))
        })
        .map(|entry| (entry.package.clone(), entry.instance.clone()))
        .collect();
    for (package, instance) in &direct {
        // A held filing spends none of the daily cap: release
        // its reserved slot like the direct loop's hold does,
        // or an early exit leaves the slot reserved and the
        // reported remaining cap shrinks for the run.
        queue.release_sr_slot_for(package, instance);
        queue
            .mark_testing_for(package, instance, dry_run)
            .map_err(|err| {
                store_error(&format!("cannot mark {package} as a testing entry: {err}"))
            })?;
        report.direct_held += 1;
        report.outcomes.push(SubmitterEntryOutcome {
            package: package.clone(),
            forge: ForgeKind::Obs.as_str().to_string(),
            instance: instance.clone(),
            outcome: "held".to_string(),
            reason: "testing mode: filing held for human review".to_string(),
            sr_id: None,
            forward: false,
        });
    }
    if !direct.is_empty() {
        queue
            .save(dry_run)
            .map_err(|e| store_error(&format!("cannot save testing hold: {e}")))?;
    }
    let mut reviews = ReviewIndex::prepare(queue);
    let entries = EntryIndex::prepare(queue);
    let scope = config.prepare_scope(ForgeKind::Obs);
    let facts = ForwardMembershipFacts::prepare(config, &scope, membership);
    let mut resolved = Vec::new();
    let mut mapping_held = false;
    for mut candidate in all_forward_candidates(queue) {
        // A forward the leg judged ineligible — resolved to
        // an excluded destination, or unresolved with no
        // eligible name — was already skipped outside scope;
        // its stale or unbound testing destination is that
        // decision, not a mapping to hold.
        if decisions
            .forward_ineligible
            .contains(&(candidate.instance.clone(), candidate.reference.clone()))
        {
            continue;
        }
        let Some(record) = reviews.get(queue, &candidate.instance, &candidate.reference) else {
            continue;
        };
        if record.forward_withheld()
            || forward_released_by_graduation(queue, &entries, record, filing_instance)
        {
            continue;
        }
        match record.testing_factory_package.clone() {
            Some(destination) => {
                candidate.factory_package = destination;
                resolved.push(candidate);
            }
            None => {
                let target = format!("{}/{}", candidate.devel_project, candidate.package);
                if let Some(record) =
                    reviews.get_mut(queue, &candidate.instance, &candidate.reference)
                {
                    let was = record.testing_mapping_hold;
                    hold_unresolved_forward(record, &scope, &facts, &target, membership);
                    if record.testing_mapping_hold && !was {
                        mapping_held = true;
                        report.forwards_held += 1;
                        report.outcomes.push(SubmitterEntryOutcome {
                            package: candidate.package.clone(),
                            forge: ForgeKind::Obs.as_str().to_string(),
                            instance: candidate.instance.clone(),
                            outcome: "held".to_string(),
                            reason: "testing mode: forward held for human review".to_string(),
                            sr_id: None,
                            forward: true,
                        });
                    }
                }
            }
        }
    }
    if mapping_held {
        queue
            .save(dry_run)
            .map_err(|e| store_error(&format!("cannot save testing hold: {e}")))?;
    }
    if !resolved.is_empty() {
        partition_testing_forwards(
            queue,
            &mut reviews,
            &entries,
            resolved,
            filing_instance,
            dry_run,
            report,
        )?;
    }
    Ok(())
}

/// Drain-hold every pending filing/forward and persist the
/// hold before returning: a hold reported to the caller must
/// survive a reload, and a store failure propagates instead
/// of leaving the hold in memory only. Every drain site
/// (upfront, mid-loop direct, forward boundary, mid-loop
/// forward) goes through here so no site can drain without
/// saving.
fn drain_hold_and_save(
    queue: &mut Queue,
    dry_run: &DryRun,
    filing_instance: Option<&str>,
    report: &mut SubmitterReport,
) -> Result<(usize, usize), GeectlError> {
    let (direct, forwards) = queue.drain_hold_pending(dry_run, filing_instance);
    if direct + forwards > 0 {
        queue
            .save(dry_run)
            .map_err(|e| store_error(&format!("cannot save drain hold: {e}")))?;
    }
    report.direct_held += direct;
    report.forwards_held += forwards;
    Ok((direct, forwards))
}

/// The outcome of filing one pending filing.
enum FileOutcome {
    /// Filed, with the filed id (`1400001`, or
    /// `gitea:owner/repo#12` for a pool pull request).
    Filed(String),
    /// Dry-run: the filing was planned, nothing was filed.
    Planned,
    /// A re-checked leg failed: drop the filing, keep the entry
    /// pending — the worker rebuilds the filing next cycle.
    Stale(String),
    /// The server already holds a different request: drop the
    /// filing and escalate for a human (the open request may be
    /// another maintainer's, or a crash-recovery duplicate). An
    /// open request that is exactly this filing is `Filed`
    /// instead (see `exact_open_submit_request`).
    Duplicate { reason: String },
    /// The payload cannot be built: retrying would fail the same
    /// way forever. Drop the filing and escalate.
    Fatal { reason: String },
    /// The filing landed next to a foreign open duplicate
    /// (geectl's filed-foreign-duplicate), or a residue intent
    /// reconciled to multiple exact open requests: record the
    /// filed id exact reconciliation found — one of the exact
    /// ids when several stand, since one filing landed and the
    /// cap count must not be lost — and escalate for a human to
    /// decline the duplicates. `None` when no exact id can be
    /// recorded for the arm (the Gitea pull request has no
    /// exact lookup; a maintenance incident's pinned revision
    /// cannot be judged, so exact adoption is refused): the
    /// escalation reason carries the filing error, which names
    /// the filed request.
    FiledForeign {
        reason: String,
        filed_id: Option<String>,
    },
    /// The server refused transiently: keep the filing, retry after
    /// an hour. reached_post records whether the filing POST ran:
    /// only a POST failure proves the refusal shape changed, so
    /// only it may reset the validator-refusal streak; a pre-POST
    /// failure (tree re-read, stranded/landed re-check, open-SR
    /// check, intent persist) preserves the streak.
    /// validator_refusal_rule carries the rule the filing error
    /// named, if any — the streak keys on it, never on the reason
    /// text. A pre-POST outcome carries no rule. `unresolved`
    /// marks an ambiguous POST failure (transport, timeout, 5xx):
    /// the filing may have landed server-side, so the durable
    /// intent stays unresolved and the next cycle reconciles
    /// exactly before any re-POST. A proven refusal (validator,
    /// auth, duplicate, invalid input) is not unresolved: the
    /// intent clears with the attempt.
    Retryable {
        reason: String,
        reached_post: bool,
        unresolved: bool,
        validator_refusal_rule: Option<String>,
    },
    /// The recorded verdict is GO with nits: the filing waits for
    /// the OCR fix loop — the submitter routes a handoff to
    /// re-spawn the worker with the nit findings, bounded by
    /// `OCR_REVIEW_MAX_RESPAWNS`, instead of deferring it an hour
    /// like a transient failure.
    WaitNits { reason: String },
    /// The entry is held by another executor: skip without touching
    /// the filing, the lock, or any backoff — the owner rebuilds
    /// the filing when its worker hands one over.
    Skipped { reason: String },
    /// Authentication failed: stop the whole run. `unresolved`
    /// marks an auth failure during the exact lookup after a
    /// known filing (filed-foreign): the filing landed, so the
    /// durable intent stands marked for reconciliation. A POST
    /// auth refusal or a pre-POST auth failure proves nothing
    /// landed and is not unresolved: the intent clears.
    AuthFailed {
        forge: &'static str,
        unresolved: bool,
    },
}

/// Record a landed direct filing and persist it immediately:
/// the filed mark (sr_id, filed evidence, baseline handle), the
/// outcomes-ledger submit row for a submit filing, and the
/// filed decision (the daily-cap count), saved before the next
/// entry — a crash after filing must not lose the id, the cap
/// count or the ledger row and file the same change twice next
/// cycle. The one recording rule the Filed and FiledForeign
/// arms share; `escalate_reason` escalates the entry for the
/// foreign duplicate beside the landed filing instead of
/// marking it done. Both writes propagate: a lost save fails
/// the run loudly instead of refiling next cycle. The open-SR
/// dedup is the backstop, not the plan.
#[allow(clippy::too_many_arguments)]
fn record_direct_filed(
    queue: &mut Queue,
    entries: &mut EntryIndex,
    gateway: &dyn ObsGateway,
    package: &str,
    instance: &str,
    filing: &PendingFiling,
    filing_instance: Option<&str>,
    id: &str,
    escalate_reason: Option<&str>,
    dry_run: &DryRun,
) -> Result<(), GeectlError> {
    // An unresolvable filing alias records "": the delta watch
    // only observes enumerated instances, so a decline on an
    // unlisted URL is never seen on any instance — "" matches
    // no real alias (fail-closed, never a wrong match). The
    // package name as filed is the SR source package (the
    // devel name when renamed).
    let filed_package = filing
        .source_packages
        .first()
        .map(String::as_str)
        .unwrap_or(package);
    match escalate_reason {
        Some(reason) => queue
            .mark_filed_escalated_for(
                package,
                instance,
                id,
                filing_instance.unwrap_or(""),
                filed_package,
                reason,
                dry_run,
            )
            .map_err(|err| {
                store_error(&format!(
                    "cannot record filed-foreign {package} as {id}: {err}"
                ))
            })?,
        None => queue
            .mark_filed_for(
                package,
                instance,
                id,
                filing_instance.unwrap_or(""),
                filed_package,
                dry_run,
            )
            .map_err(|err| store_error(&format!("cannot mark {package} filed as {id}: {err}")))?,
    }
    if filing.kind == "submit" && dry_run.live() {
        // Pin only round-trippable aliases: a synthetic "default" may name another client.
        let resolved = gateway.resolve_instance(instance).ok();
        let alias = resolved
            .as_ref()
            .filter(|target| {
                gateway
                    .resolve_instance(&target.alias)
                    .is_ok_and(|route| route.url == target.url)
            })
            .map_or(instance, |r| r.alias.as_str());
        entries.refresh(queue);
        if let Some(at) = entries
            .get(queue, package, instance)
            .and_then(|e| e.filed_at.as_deref())
            .and_then(|s| s.parse().ok())
        {
            let url = resolved.as_ref().map_or("", |r| r.url.as_str());
            queue.outcomes.submitted(package, alias, id, at, url);
        }
    }
    queue.record_decision(
        DecisionRecord {
            package: package.to_string(),
            decision: "filed".to_string(),
            landed_id: Some(id.to_string()),
            at: now_iso(),
            instance: instance.to_string(),
        },
        dry_run,
    );
    queue.save(dry_run).map_err(|err| {
        store_error(&format!(
            "cannot save the queue after filing {package}: {err}"
        ))
    })
}

#[allow(clippy::too_many_arguments)]
/// The gate one filing judges by right now: the cycle
/// snapshot held to the daemon's shared gate, so a flip
/// published mid-loop binds the next filing.
fn effective_gate(
    may_act: crate::live_gate::MayAct,
    broker_state: Option<&std::sync::Arc<crate::worker_broker::BrokerState>>,
) -> crate::live_gate::LiveGate {
    match broker_state {
        Some(state) => may_act.restrict(state.gate()).gate(),
        None => may_act.gate(),
    }
}

/// What a shared-gate flip binds at a filing boundary: a
/// flip from a mutating snapshot (live or testing) to a
/// mutation-refusing gate drain-holds and stops, a
/// Live -> Testing flip engages the testing hold, and an
/// unchanged gate binds nothing — unchanged testing still
/// files its graduated/approved entries, so the stop check
/// keys on the flip, never on `may_file` (live alone).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BoundaryFlip {
    None,
    DrainHold,
    TestingHold,
}

fn boundary_flip(
    snapshot: crate::live_gate::LiveGate,
    gate_now: crate::live_gate::LiveGate,
) -> BoundaryFlip {
    if crate::live_gate::LiveGate::flipped_safe(snapshot, gate_now) {
        BoundaryFlip::DrainHold
    } else if crate::live_gate::LiveGate::flipped_to_testing(snapshot, gate_now) {
        BoundaryFlip::TestingHold
    } else {
        BoundaryFlip::None
    }
}

#[allow(clippy::too_many_arguments)]
fn run_direct_filings(
    queue: &mut Queue,
    gateway: &dyn ObsGateway,
    config: &Config,
    filing_instance: Option<&str>,
    dry_run: &DryRun,
    may_act: crate::live_gate::MayAct,
    membership: Option<&std::collections::BTreeSet<String>>,
    broker_state: Option<&std::sync::Arc<crate::worker_broker::BrokerState>>,
    report: &mut SubmitterReport,
    decisions: &mut ExitDecisions,
) -> Result<(), GeectlError> {
    // Effective Testing from the resolved token: under
    // dry-run the gate is DryRun and testing has no effect.
    // A mid-loop Live -> Testing flip sets both, so the
    // hold binds this and every later filing.
    let mut testing = may_act.effective_testing();
    let mut effective_testing = testing;
    // Collect the pending filings first: filing mutates the queue,
    // so the iteration cannot borrow it. Only pending entries
    // carry a filing: a filing that survives a terminal transition
    // (escalated, done, blocked) is dropped by the transition
    // itself (see `Queue::set_status`), and this filter is the
    // second half — a stale filing on a non-pending entry is never
    // filed past human triage.
    let pending: Vec<(String, String, PendingFiling)> = queue
        .entries()
        .iter()
        .filter(|entry| entry.status == "pending" && !entry.cancelling())
        .filter_map(|entry| {
            entry
                .pending_filing
                .clone()
                .map(|filing| (entry.package.clone(), entry.instance.clone(), filing))
        })
        .collect();
    // Entry scope and the entry index prepared once: the
    // loop asks per filing, never re-scanning every entry
    // per filing. The index refreshes per filing so entries
    // appended mid-loop index instead of scanning.
    let entry_scope = crate::queue::PreparedEntryScope::new(config).with_queue(queue);
    let mut entries = EntryIndex::prepare(queue);
    for (package, instance, filing) in pending {
        // Per-filing boundary recheck: an auth latch or a
        // mode flip landing during this loop binds the next
        // filing. The flip binds first: a drain/dry flip
        // drain-holds everything pending and persists it
        // even when an auth rejection landed beside it —
        // stopping on auth alone would leave the work
        // unheld for a restart that lifts the brake. The
        // latch then stops presenting the credential; a
        // testing flip engages the testing hold below for
        // this and every later filing.
        // Only an actual flip binds: an unchanged testing
        // snapshot keeps its own machinery below (graduated
        // and approved entries file), but a Testing -> safe
        // flip stops exactly like a Live -> safe flip — the
        // graduated entry the hold would have released must
        // not file past the brake.
        let snapshot = crate::live_gate::LiveGate::resolve(config, dry_run, testing);
        let gate_now = effective_gate(may_act, broker_state);
        if broker_state.is_some() {
            match boundary_flip(snapshot, gate_now) {
                BoundaryFlip::DrainHold => {
                    let (direct, forwards) =
                        drain_hold_and_save(queue, dry_run, filing_instance, report)?;
                    eprintln!(
                        "submitter: mode flipped {} mid-loop: {direct} direct + {forwards} forward(s) drain-held",
                        gate_now.as_str()
                    );
                    break;
                }
                BoundaryFlip::TestingHold => {
                    testing = true;
                    effective_testing = true;
                }
                BoundaryFlip::None => {}
            }
        }
        if crate::error::auth_rejection_noted() {
            break;
        }
        if broker_state.is_some_and(|state| state.auth_latched()) {
            eprintln!(
                "submitter: broker auth latch tripped mid-loop: filing stopped, pending filings stand"
            );
            break;
        }
        entries.refresh(queue);
        let Some(entry) = entries.get(queue, &package, &instance).cloned() else {
            report.count_direct_skipped(ForgeKind::Obs.as_str(), &instance);
            continue;
        };
        // A deferred filing can outlive the scope that admitted its worker.
        if !entry_scope.watches(queue, &entry, membership, Some(gateway)) {
            decisions
                .direct_ineligible
                .insert((package.clone(), instance.clone()));
            queue.release_sr_slot(&entry);
            report.count_direct_skipped(ForgeKind::Obs.as_str(), &instance);
            report.outcomes.push(SubmitterEntryOutcome {
                package,
                forge: ForgeKind::Obs.as_str().to_string(),
                instance,
                outcome: "skipped".into(),
                reason: "outside updater scope".into(),
                sr_id: None,
                forward: false,
            });
            continue;
        }
        // The retry backoff: a filing the server refused transiently
        // waits an hour before the submitter touches it again. An
        // unreadable backoff waits too (see `still_waiting`).
        if crate::queue::still_waiting(filing.retry_after.as_deref(), now_unix()) {
            // An unreadable backoff waits like a live one
            // (fail-closed) — but say so loudly: the filing waits
            // forever on this value until an operator clears it.
            if crate::queue::unreadable_wait(filing.retry_after.as_deref()) {
                crate::review_queue::warn_unreadable_wait_for(
                    &package,
                    "retry backoff",
                    filing.retry_after.as_deref(),
                    Some(&package),
                );
            }
            // A deferred filing holds its dispatch-run cap slot
            // until the submitter decides it: the backoff skip is
            // a decision, so release the slot before continuing —
            // without the release the slot stays reserved for the
            // rest of the run and the cap stops filings that should
            // file. The filing keeps its backoff (see
            // `record_pending_filing_for`): the release frees the
            // slot, never the wait.
            decisions
                .direct_ineligible
                .insert((package.clone(), instance.clone()));
            queue.release_sr_slot(&entry);
            report.count_direct_skipped(ForgeKind::Obs.as_str(), &instance);
            report.outcomes.push(SubmitterEntryOutcome {
                package: package.clone(),
                forge: ForgeKind::Obs.as_str().to_string(),
                instance: instance.clone(),
                outcome: "skipped".to_string(),
                reason: format!(
                    "retry backoff until {}",
                    filing.retry_after.as_deref().unwrap_or_default()
                ),
                sr_id: None,
                forward: false,
            });
            continue;
        }
        // A prior filing whose outcome the delta watch could not
        // read is unresolved: the request left the open list, but
        // its final state is unknown — it may have been declined.
        // Filing this entry now would file the same version blind
        // (#766). The dispatcher skips such entries before the
        // worker runs; this is the backstop for a filing recorded
        // before the read failed. Like the backoff skip, the
        // deferral is a decision, so the cap slot is released.
        if let Some(filed) = &entry.filed_filing {
            let unresolved = queue
                .submission_baseline()
                .is_some_and(|baseline| baseline.filing_unresolved(&filed.instance, &filed.sr_id));
            if unresolved {
                decisions
                    .direct_ineligible
                    .insert((package.clone(), instance.clone()));
                queue.release_sr_slot(&entry);
                report.count_direct_skipped(ForgeKind::Obs.as_str(), &instance);
                report.outcomes.push(SubmitterEntryOutcome {
                    package: package.clone(),
                    forge: ForgeKind::Obs.as_str().to_string(),
                    instance: instance.clone(),
                    outcome: "skipped".to_string(),
                    reason: format!(
                        "prior filing {} on {} unresolved: the delta watch has not read its outcome",
                        filed.sr_id, filed.instance
                    ),
                    sr_id: Some(filed.sr_id.clone()),
                    forward: false,
                });
                continue;
            }
        }
        // Testing mode holds the filing: the work is real, the filing
        // is not filed. The hold reads the run's mode or the entry's
        // mark — a filing recorded in a testing run stays held even
        // when the daemon later runs live, so a reload or a mode
        // flip never turns a held filing into a live one. A held
        // filing spends none of the daily SR cap: it is not filed.
        // Dry-run plans, never holds: in dry-run nothing files, so
        // the hold has nothing to withhold.
        // An approved testing review releases the hold for this
        // filing's tree only: the submitter files it below, and
        // `file_pending_filing` re-checks the stamp — a moved tree
        // goes Stale and the worker rebuilds it. Any other decision
        // (or none) holds, like an unreviewed filing.
        // A graduated package files live in a testing run: the
        // human confirmed graduation, so the hold does not
        // apply to it — every other package is still held.
        // But graduation never overrides an explicit NO on
        // the current tree: a decline recorded for this
        // filing's tree holds the filing even for a graduated
        // package (a declined tree that files
        // anyway was never reviewed). The stamp re-check is not a
        // substitute: a clean-GO declined tree passes it.
        if dry_run.live() && entry.testing_hold_applies(effective_testing) {
            queue
                .mark_testing_for(&package, &instance, dry_run)
                .map_err(|err| {
                    store_error(&format!("cannot mark {package} as a testing entry: {err}"))
                })?;
            eprintln!("submitter: holding the filing for {package} (testing mode)");
            // A held filing spends none of the daily SR cap: release
            // its dispatch-run slot before continuing, like the
            // backoff skip above — without the release the slot
            // stays reserved for the rest of the run.
            queue.release_sr_slot(&entry);
            report.direct_held += 1;
            report.outcomes.push(SubmitterEntryOutcome {
                package: package.clone(),
                forge: ForgeKind::Obs.as_str().to_string(),
                instance: instance.clone(),
                outcome: "held".to_string(),
                reason: "testing mode: filing held for human review".to_string(),
                sr_id: None,
                forward: false,
            });
            continue;
        }
        // The daily SR cap bounds the run: OBS filings stop when
        // the cap is reached. Gitea pull requests are not SRs and
        // do not count against it. Return this filing's reservation
        // first: the check reads the gate, and a filing that
        // already holds a slot must not count against itself.
        queue.release_sr_slot(&entry);
        if Queue::sr_bound(&entry) && queue.no_sr_slot_left(config.daily_sr_cap) {
            report.count_direct_cap_stopped(ForgeKind::Obs.as_str(), &instance);
            report.outcomes.push(SubmitterEntryOutcome {
                package: package.clone(),
                forge: ForgeKind::Obs.as_str().to_string(),
                instance: instance.clone(),
                outcome: "cap-stopped".to_string(),
                reason: crate::queue::DAILY_SR_CAP_REASON.to_string(),
                sr_id: None,
                forward: false,
            });
            continue;
        }
        match file_pending_filing(
            queue,
            gateway,
            config,
            &entry,
            &filing,
            filing_instance,
            dry_run,
        ) {
            FileOutcome::Filed(id) => {
                report.direct_filed += 1;
                report.outcomes.push(SubmitterEntryOutcome {
                    package: package.clone(),
                    forge: ForgeKind::Obs.as_str().to_string(),
                    instance: instance.clone(),
                    outcome: "filed".to_string(),
                    reason: id.clone(),
                    sr_id: Some(id.clone()),
                    forward: false,
                });
                record_direct_filed(
                    queue,
                    &mut entries,
                    gateway,
                    &package,
                    &instance,
                    &filing,
                    filing_instance,
                    &id,
                    None,
                    dry_run,
                )?;
            }
            FileOutcome::Planned => {
                report.direct_planned += 1;
                report.outcomes.push(SubmitterEntryOutcome {
                    package: package.clone(),
                    forge: ForgeKind::Obs.as_str().to_string(),
                    instance: instance.clone(),
                    outcome: "planned".to_string(),
                    reason: "dry-run: plan logged, nothing filed".to_string(),
                    sr_id: None,
                    forward: false,
                });
            }
            FileOutcome::Stale(reason) => {
                queue.clear_pending_filing_for(&package, &instance, dry_run);
                // The leg-specific reason rides through as the
                // message; the fixed message is the fallback for
                // an empty reason.
                let reason = if reason.is_empty() {
                    "the gate stamp no longer proves its tree".to_string()
                } else {
                    reason
                };
                eprintln!("submitter: dropping the filing for {package}: {reason}");
                report.count_direct_skipped(ForgeKind::Obs.as_str(), &instance);
                report.outcomes.push(SubmitterEntryOutcome {
                    package: package.clone(),
                    forge: ForgeKind::Obs.as_str().to_string(),
                    instance: instance.clone(),
                    outcome: "skipped".to_string(),
                    reason,
                    sr_id: None,
                    forward: false,
                });
            }
            FileOutcome::FiledForeign { reason, filed_id } => {
                // The filing landed: record the id like a filed
                // outcome (cap count, filed evidence, baseline
                // handle, outcomes ledger) and persist before
                // the next entry, escalating for the foreign
                // duplicate beside it. A crash before the save
                // would leave only the generic intent on disk,
                // which could later reconcile as an ordinary
                // success. Without an id (no exact lookup for
                // the arm) the escalation alone records it, with
                // the filing error in the reason, likewise saved
                // immediately.
                queue.clear_pending_filing_for(&package, &instance, dry_run);
                if let Some(id) = &filed_id {
                    record_direct_filed(
                        queue,
                        &mut entries,
                        gateway,
                        &package,
                        &instance,
                        &filing,
                        filing_instance,
                        id,
                        Some(&reason),
                        dry_run,
                    )?;
                    report.direct_filed += 1;
                } else {
                    queue
                        .escalate_for(&package, &instance, &reason, dry_run)
                        .map_err(|err| store_error(&format!("cannot escalate {package}: {err}")))?;
                    queue.save(dry_run).map_err(|err| {
                        store_error(&format!(
                            "cannot save the queue after escalating {package}: {err}"
                        ))
                    })?;
                }
                report.escalated += 1;
                report.outcomes.push(SubmitterEntryOutcome {
                    package: package.clone(),
                    forge: ForgeKind::Obs.as_str().to_string(),
                    instance: instance.clone(),
                    outcome: "escalated".to_string(),
                    reason,
                    sr_id: filed_id,
                    forward: false,
                });
            }
            FileOutcome::Duplicate { reason } | FileOutcome::Fatal { reason } => {
                queue.clear_pending_filing_for(&package, &instance, dry_run);
                queue
                    .escalate_for(&package, &instance, &reason, dry_run)
                    .map_err(|err| store_error(&format!("cannot escalate {package}: {err}")))?;
                // An escalation is not a skip: the outcome row reads
                // "escalated", so counting it in `direct_skipped`
                // would leave the folded `skipped` total with no
                // matching row.
                report.escalated += 1;
                report.outcomes.push(SubmitterEntryOutcome {
                    package: package.clone(),
                    forge: ForgeKind::Obs.as_str().to_string(),
                    instance: instance.clone(),
                    outcome: "escalated".to_string(),
                    reason,
                    sr_id: None,
                    forward: false,
                });
            }
            FileOutcome::Skipped { reason } => {
                // A lock held by another executor means a
                // concurrent run owns the item: skip without
                // recording anything — no backoff, no lock touch.
                // Recording a backoff here would drop the owner's
                // lock (`record_pending_filing_for` clears it) and
                // delay the owner's fresh filing by the retry
                // hour; the owner rebuilds the filing when its
                // worker hands one over.
                eprintln!("submitter: skipping the filing for {package}: {reason}");
                report.count_direct_skipped(ForgeKind::Obs.as_str(), &instance);
                report.outcomes.push(SubmitterEntryOutcome {
                    package: package.clone(),
                    forge: ForgeKind::Obs.as_str().to_string(),
                    instance: instance.clone(),
                    outcome: "skipped".to_string(),
                    reason,
                    sr_id: None,
                    forward: false,
                });
            }
            FileOutcome::Retryable {
                reason,
                reached_post,
                unresolved,
                validator_refusal_rule,
            } => {
                // A deterministic validator refusal escalates after
                // the third consecutive refusal (first refusal + 2
                // hourly retries): the same filing refuses
                // identically every hour until the package content
                // changes, and the LLM cannot unblock it on its
                // own — past that point a human owns it. Any other
                // POST failure resets the streak: the refusal shape
                // changed, so the count starts over. A pre-POST
                // failure never reached the validator, so it
                // preserves the streak: alternating refusal and
                // transient pre-POST failure still reaches the
                // third counted refusal, and a persistently failing
                // pre-POST step cannot skip silently forever.
                // Only a POST failure proves the refusal shape
                // changed, so the match below runs only when the
                // POST was reached.
                let mut filing = filing.clone();
                let escalate_reason = if !reached_post {
                    None
                } else {
                    match validator_refusal_rule.as_deref() {
                        Some(rule) => {
                            let count = if filing.validator_refusal_rule.as_deref() == Some(rule) {
                                filing.validator_refusal_count.saturating_add(1)
                            } else {
                                1
                            };
                            filing.validator_refusal_rule = Some(rule.to_string());
                            filing.validator_refusal_count = count;
                            if count >= VALIDATOR_REFUSAL_ESCALATE_AFTER {
                                Some(format!(
                                    "validator refusal for {package}: rule {rule} refused the filing {count} cycles in a row; escalating for a human"
                                ))
                            } else {
                                None
                            }
                        }
                        None => {
                            filing.validator_refusal_rule = None;
                            filing.validator_refusal_count = 0;
                            None
                        }
                    }
                };
                if let Some(reason) = escalate_reason {
                    queue.clear_pending_filing_for(&package, &instance, dry_run);
                    queue
                        .escalate_for(&package, &instance, &reason, dry_run)
                        .map_err(|err| store_error(&format!("cannot escalate {package}: {err}")))?;
                    report.escalated += 1;
                    report.outcomes.push(SubmitterEntryOutcome {
                        package: package.clone(),
                        forge: ForgeKind::Obs.as_str().to_string(),
                        instance: instance.clone(),
                        outcome: "escalated".to_string(),
                        reason,
                        sr_id: None,
                        forward: false,
                    });
                } else {
                    if unresolved {
                        eprintln!(
                            "submitter: deferring the filing for {package} unresolved (the POST may have landed; intent retained for exact reconciliation): {reason}"
                        );
                    } else {
                        eprintln!("submitter: deferring the filing for {package}: {reason}");
                    }
                    let until = (now_unix() + RETRY_DELAY_SECS).to_string();
                    filing.retry_after = Some(until);
                    queue
                        .record_pending_filing_for(&package, &instance, filing, dry_run)
                        .map_err(|err| {
                            store_error(&format!(
                                "cannot record the retry backoff for {package}: {err}"
                            ))
                        })?;
                    report.count_direct_skipped(ForgeKind::Obs.as_str(), &instance);
                    report.outcomes.push(SubmitterEntryOutcome {
                        package: package.clone(),
                        forge: ForgeKind::Obs.as_str().to_string(),
                        instance: instance.clone(),
                        outcome: "skipped".to_string(),
                        reason,
                        sr_id: None,
                        forward: false,
                    });
                }
            }
            FileOutcome::WaitNits { reason } => {
                // A GO with nits waits for the fix loop, bounded
                // by budget: route an ocr-review handoff
                // with the nit findings as context. The handoff
                // builds from the entry as it stands now — the
                // proof run unlocked and unspent it — so the
                // attempt counts from the stored record. While
                // attempts remain and the budget is unspent the
                // entry parks for re-spawn; past the cap a human
                // owns it. No hour backoff: a nit is not a
                // transient failure, and the backoff would stall
                // the fix loop for an hour per nit round.
                entries.refresh(queue);
                let entry = entries
                    .get(queue, &package, &instance)
                    .cloned()
                    .unwrap_or(entry);
                let evidence = entry
                    .ocr_verdict
                    .as_ref()
                    .map(ocr_findings_list)
                    .unwrap_or_default();
                let handoff = HandoffRecord::from_entry(
                    &entry,
                    HandoffKind::Llm,
                    OCR_REVIEW_STEP,
                    vec![],
                    &filing.tree,
                    &evidence,
                    Some(&filing.source_project),
                );
                let respawn = handoff.attempt <= OCR_REVIEW_MAX_RESPAWNS
                    && handoff.time_remaining_secs != Some(0)
                    && handoff.tokens_remaining != Some(0)
                    && handoff.micros_remaining != Some(0);
                if respawn {
                    queue
                        .record_stuck_handoff_for(&package, &instance, handoff, dry_run)
                        .map_err(|err| {
                            store_error(&format!(
                                "cannot park the OCR fix-loop handoff for {package}: {err}"
                            ))
                        })?;
                    report.direct_waiting_nits += 1;
                    report.outcomes.push(SubmitterEntryOutcome {
                        package: package.clone(),
                        forge: ForgeKind::Obs.as_str().to_string(),
                        instance: instance.clone(),
                        outcome: "stuck".to_string(),
                        reason: reason.clone(),
                        sr_id: None,
                        forward: false,
                    });
                } else {
                    queue
                        .escalate_with_handoff_for(
                            &package,
                            &instance,
                            &reason,
                            Some(handoff),
                            dry_run,
                        )
                        .map_err(|err| {
                            store_error(&format!(
                                "cannot escalate the OCR fix-loop handoff for {package}: {err}"
                            ))
                        })?;
                    report.escalated += 1;
                    report.outcomes.push(SubmitterEntryOutcome {
                        package: package.clone(),
                        forge: ForgeKind::Obs.as_str().to_string(),
                        instance: instance.clone(),
                        outcome: "escalated".to_string(),
                        reason,
                        sr_id: None,
                        forward: false,
                    });
                }
            }
            FileOutcome::AuthFailed { forge, .. } => {
                // Auth stops the whole run with an error: every
                // further filing would fail the same way, and the
                // token needs a human. The pending filings stay
                // for the next cycle. The direct phase's outcomes
                // are saved first — but a failed save must not
                // swallow the auth signal: it is logged, and the
                // run still fails with the auth error.
                let error = auth_error(forge);
                crate::error::note_geectl_auth_rejection(&error);
                // The forward pass won't run, and rejected credentials cannot resolve aliases.
                if effective_testing {
                    let mut reviews = ReviewIndex::prepare(queue);
                    let scope = config.prepare_scope(ForgeKind::Obs);
                    let facts = ForwardMembershipFacts::prepare(config, &scope, membership);
                    for candidate in all_forward_candidates(queue) {
                        if let Some(record) =
                            reviews.get_mut(queue, &candidate.instance, &candidate.reference)
                        {
                            let target =
                                format!("{}/{}", candidate.devel_project, candidate.package);
                            hold_unresolved_forward(record, &scope, &facts, &target, membership);
                        }
                    }
                }
                if let Err(err) = save_direct_outcomes(queue, dry_run) {
                    eprintln!("submitter: cannot save the direct outcomes: {err}");
                }
                return Err(error);
            }
        }
    }
    save_direct_outcomes(queue, dry_run)?;
    Ok(())
}

/// Persist the direct phase's outcomes: the Filed arm saves
/// immediately per filing (a crash must not lose a filed id), but
/// the other arms mutate the queue too (a dropped filing, an
/// escalation, a retry backoff) — those reach the store here, so
/// the one-shot path does not silently lose them. A failed save
/// is an error: the run fails loudly instead of exiting 0 with
/// the outcomes in memory only.
fn save_direct_outcomes(queue: &mut Queue, dry_run: &DryRun) -> Result<(), GeectlError> {
    queue.save(dry_run).map_err(|err| {
        store_error(&format!(
            "cannot save the queue after the direct filings: {err}"
        ))
    })
}

/// The shape defect of a pending filing, when the filing is
/// malformed: a filing that names no source package, or a
/// maintenance-gitea filing whose head is not `login:branch` or
/// that names no repo. These reach the submitter only through a
/// corrupted queue file or a worker bug — the worker always
/// records a well-formed filing — so a malformed filing is Fatal
/// (escalate for a human) instead of Stale: the stamp check below
/// returns `Ok(false)` for the same conditions, which would drop
/// the filing silently and rebuild the same broken filing next
/// cycle forever.
fn malformed_filing_reason(entry: &QueueEntry, filing: &PendingFiling) -> Option<String> {
    if filing.source_packages.is_empty() {
        return Some(format!(
            "pending filing for {} names no source package",
            entry.package
        ));
    }
    if filing.kind.as_str() == "maintenance-gitea" {
        let head_ok = filing
            .gitea_head
            .as_deref()
            .and_then(|head| head.split_once(':'))
            .is_some_and(|(login, branch)| !login.is_empty() && !branch.is_empty());
        if !head_ok {
            return Some(format!(
                "maintenance-gitea filing for {} names a malformed head branch {:?}: expected login:branch",
                entry.package, filing.gitea_head
            ));
        }
        if filing.gitea_repo.is_none() {
            return Some(format!(
                "maintenance-gitea filing for {} names no repo",
                entry.package
            ));
        }
    }
    None
}

/// The durable intent the submitter records before a filing POST:
/// what may have landed if the run crashes after the POST. The
/// filed id does not exist yet, so the intent names the filing
/// kind and the package; the landed id is recorded by
/// `mark_filed` on success.
fn filing_intent(package: &str, filing: &PendingFiling) -> String {
    // A submit files the filing's first source package: for a
    // renamed entry that is the devel package, not the entry
    // package — the intent must name what the SR actually
    // targets, or a human triaging the residue looks for the
    // wrong package. Other kinds keep the entry package (the
    // incident covers the filing's packages; the pull request
    // names the repo, which the entry package identifies).
    let filed = match filing.kind.as_str() {
        "submit" => filing
            .source_packages
            .first()
            .map(String::as_str)
            .unwrap_or(package),
        _ => package,
    };
    match filing.kind.as_str() {
        "submit" => format!("file SR for {filed}"),
        "maintenance-obs" => format!("file maintenance incident for {filed}"),
        "maintenance-gitea" => format!("file maintenance pull request for {filed}"),
        // An unknown kind is not a submit: name it, so a crash
        // recovery reads what was actually attempted.
        other => format!("file {other} for {filed}"),
    }
}

/// Record the filing intent and persist it, immediately before
/// the filing POST: a crash after the POST leaves
/// a parked entry the next run escalates instead of re-filing
/// (see `Queue::reclaim_stale`). The filing never goes out
/// without the intent.
///
/// The record runs here — after the pre-POST validation in the
/// `file_*` functions, never before it — so a validation failure
/// (an open SR, an unbuildable payload, a refused pool route)
/// never leaves a durable intent for a filing that never went
/// out. On a failed persist the intent is cleared again in
/// memory, so a later save cannot persist an intent for a filing
/// that never happened.
fn record_filing_intent(
    queue: &mut Queue,
    entry: &QueueEntry,
    filing: &PendingFiling,
    dry_run: &DryRun,
) -> Result<(), String> {
    if let Err(err) = queue.record_action_intent_for(
        &entry.package,
        &entry.instance,
        &filing_intent(&entry.package, filing),
        dry_run,
    ) {
        return Err(format!(
            "cannot record the filing intent for {}: {err}",
            entry.package
        ));
    }
    if let Err(err) = queue.save(dry_run) {
        eprintln!(
            "warning: cannot persist the filing intent for {}; skipping (no write without a durable intent)",
            entry.package
        );
        queue.clear_action_intent_for(&entry.package, &entry.instance, dry_run);
        return Err(format!(
            "cannot persist the filing intent for {}: {err}",
            entry.package
        ));
    }
    Ok(())
}

fn file_pending_filing(
    queue: &mut Queue,
    gateway: &dyn ObsGateway,
    config: &Config,
    entry: &QueueEntry,
    filing: &PendingFiling,
    filing_instance: Option<&str>,
    dry_run: &DryRun,
) -> FileOutcome {
    // The shape check comes first: a malformed filing is Fatal
    // (escalate), never Stale — the stamp check below returns
    // `Ok(false)` for the same conditions, which would drop the
    // filing silently and rebuild the same broken one next cycle.
    if let Some(reason) = malformed_filing_reason(entry, filing) {
        return FileOutcome::Fatal { reason };
    }
    // Route the filing through the entry's own instance client:
    // an instance with no client escalates the filing instead of
    // filing through another instance's credentials, and the
    // resolution happens before the lock take so a missing client
    // never spends a filing attempt.
    let gateway = match gateway.for_instance(&entry.instance) {
        Ok(gateway) => gateway,
        Err(err) => {
            return FileOutcome::Fatal {
                reason: err.to_string(),
            };
        }
    };
    // Take the filing lock BEFORE the re-checks: a filing on an
    // entry held by another executor predates the owner run and
    // must not reach the submitter while the owner may file it
    // too — and the re-checks below can return Retryable
    // (WaitNits, a tree re-read error, a stranded/landed re-check
    // error), whose arm records a retry backoff via
    // `record_pending_filing_for`, which unconditionally clears
    // the entry lock and preserves the backoff for the owner's
    // fresh filing. Taking the lock first makes a lock-held entry
    // return Skipped before any Retryable can be produced; the
    // owner rebuilds the filing when its worker hands one over.
    // Every early return below releases the lock it took (the
    // post-file epilogue already does for the dispatch outcomes);
    // a crash between take and release leaves a submitter lock
    // with no intent, which reclaim returns to pending.
    // The take bumps `attempts` only on a fresh take; a
    // re-acquired submitter lock (heartbeat) takes no attempt.
    // Remember which it was: a pre-failure Retryable must not
    // spend an attempt this call did not take (see the Retryable
    // arms below and in the `file_*` functions), or the schedule
    // prioritises the entry as if it had been attempted.
    let lock_fresh = !matches!(&entry.lock, Some(lock) if lock.locked_by == SUBMITTER_LOCK_OWNER);
    if let Err(err) = queue.lock_entry_for(
        &entry.package,
        &entry.instance,
        SUBMITTER_LOCK_OWNER,
        now_unix(),
        dry_run,
    ) {
        return FileOutcome::Skipped {
            reason: format!("cannot take the filing lock for {}: {err}", entry.package),
        };
    }
    // A residue intent means a previous run may already have
    // filed: an ambiguous POST retained it unresolved, or a
    // crash left it with the lock. Reconcile exactly before
    // any re-POST: an open request that is exactly this filing
    // adopts as filed; anything else escalates with the
    // unreconciled intent instead of re-filing blind — the
    // `has_open_sr` guard cannot be relied on (it checks one
    // name, and the renamed-package fallback misses), and a
    // landed-then-declined request is invisible to the open
    // search, so "no exact open request" never proves nothing
    // landed. A failed reconcile read defers unresolved. Live
    // runs only: in dry-run nothing files, so the check is
    // moot and the filing plans as usual.
    if dry_run.live()
        && let Some(intent) = entry.action_intent.clone()
    {
        return reconcile_residue_intent(
            queue, gateway, entry, filing, &intent, lock_fresh, dry_run,
        );
    }
    // Dispatch-orphan residue beside the filing: a worker may
    // still run uncollected under a distinct intent run and
    // file its own run. Park like the action intent above;
    // reclaim or the dispatch guard resolves the orphan first.
    // An intent naming the spawn record's own run is that
    // spawn's duplicate, not a distinct orphan: collect owns
    // it and the guard does not fire.
    if dry_run.live()
        && let Some(run_id) = entry.first_distinct_orphan_run_id()
    {
        return FileOutcome::Duplicate {
            reason: format!(
                "unreconciled dispatch intent (run {run_id}) distinct from the spawn record"
            ),
        };
    }
    // The exact-tree check: the entry's gate stamp exists, names
    // the filing's tree, and carries a GREEN build + PASS review —
    // and the branch tree as it stands now still hashes to the
    // filing's tree, and the recorded OCR verdict is a clean GO for
    // this tree.
    match stamp_proves_tree(gateway, entry, filing) {
        Ok(StampProof::Proved) => {}
        Ok(StampProof::Unproved(reason)) => {
            let _ = queue.unlock_entry_for(&entry.package, &entry.instance, dry_run);
            return FileOutcome::Stale(reason);
        }
        Ok(StampProof::WaitNits(reason)) => {
            let _ = queue.unlock_entry_for(&entry.package, &entry.instance, dry_run);
            restore_attempt_on_pre_failure(queue, entry, lock_fresh, dry_run);
            return FileOutcome::WaitNits { reason };
        }
        Ok(StampProof::NoGo(reason)) => {
            let _ = queue.unlock_entry_for(&entry.package, &entry.instance, dry_run);
            return FileOutcome::Fatal { reason };
        }
        Ok(StampProof::AttestedGo { reason, nits }) => {
            if dry_run.live() {
                let _ = queue.unlock_entry_for(&entry.package, &entry.instance, dry_run);
                return FileOutcome::Fatal { reason };
            }
            if nits {
                let _ = queue.unlock_entry_for(&entry.package, &entry.instance, dry_run);
                restore_attempt_on_pre_failure(queue, entry, lock_fresh, dry_run);
                return FileOutcome::WaitNits { reason };
            }
            // Dry-run clean attested GO: plan as before.
        }
        Err(err) => {
            return tree_reread_failure(queue, entry, filing, err, lock_fresh, dry_run);
        }
    }
    // The stranded/landed re-check: the dispatch gate judged these
    // legs before the worker recorded this filing, and the stranded
    // leg reads the recorded forward verdict — DUE verdicts are
    // recorded only by the forward evaluation, after the direct
    // filings in the same run. A forward that first becomes DUE in
    // this run cannot stop dispatch, so the submitter re-checks
    // both legs live before filing: a DUE forward, or a devel
    // already at the entry's upstream version, drops the filing
    // like a moved tree.
    match stranded_or_landed(
        queue,
        gateway,
        &config.downgrade_overrides,
        entry,
        filing_instance,
    ) {
        Ok(None) => {}
        Ok(Some(reason)) => {
            let _ = queue.unlock_entry_for(&entry.package, &entry.instance, dry_run);
            return FileOutcome::Stale(reason);
        }
        Err(err) => {
            if is_auth_error(&err) {
                let _ = queue.unlock_entry_for(&entry.package, &entry.instance, dry_run);
                return FileOutcome::AuthFailed {
                    forge: "OBS",
                    unresolved: false,
                };
            }
            let _ = queue.unlock_entry_for(&entry.package, &entry.instance, dry_run);
            restore_attempt_on_pre_failure(queue, entry, lock_fresh, dry_run);
            return FileOutcome::Retryable {
                reason: format!(
                    "cannot re-check the stranded/landed legs for {}: {err}",
                    entry.package
                ),
                validator_refusal_rule: None,
                reached_post: false,
                unresolved: false,
            };
        }
    }
    // The parity re-check: the candidate build judged against
    // the target (previous-version) build, live, before filing.
    // Regression and undetermined defer the filing hourly for
    // determination; a build still in flight defers it until
    // it settles. The filing itself is kept, like a transient
    // refusal: the baseline may settle, the target may break
    // the same way (parity), or the branch may be rebuilt. A
    // specified-repository definition gap on a maintenance
    // filing escalates instead: settled cells built against
    // another definition are wrong-baseline evidence, and a
    // candidate that never got the repository defers
    // undetermined hourly forever if it is only deferred.
    match candidate_parity(gateway, entry, filing) {
        Ok(CandidateParity::Pass) => {}
        Ok(CandidateParity::Defer(reason)) => {
            let _ = queue.unlock_entry_for(&entry.package, &entry.instance, dry_run);
            restore_attempt_on_pre_failure(queue, entry, lock_fresh, dry_run);
            return FileOutcome::Retryable {
                reason,
                validator_refusal_rule: None,
                reached_post: false,
                unresolved: false,
            };
        }
        Ok(CandidateParity::Escalate(reason)) => {
            let _ = queue.unlock_entry_for(&entry.package, &entry.instance, dry_run);
            restore_attempt_on_pre_failure(queue, entry, lock_fresh, dry_run);
            return FileOutcome::Fatal { reason };
        }
        Err(err) => {
            if is_auth_error(&err) {
                let _ = queue.unlock_entry_for(&entry.package, &entry.instance, dry_run);
                return FileOutcome::AuthFailed {
                    forge: "OBS",
                    unresolved: false,
                };
            }
            let _ = queue.unlock_entry_for(&entry.package, &entry.instance, dry_run);
            restore_attempt_on_pre_failure(queue, entry, lock_fresh, dry_run);
            return FileOutcome::Retryable {
                reason: format!(
                    "cannot judge the candidate build parity for {}: {err}",
                    entry.package
                ),
                validator_refusal_rule: None,
                reached_post: false,
                unresolved: false,
            };
        }
    }
    // The pin bracket: parity judged the candidate build live,
    // and the source may have moved while those reads ran —
    // parity evidence for a newer tree must not file the older
    // pinned tree. Re-judge the checked pin against the live
    // source before any POST: a moved pin drops the filing
    // stale like the stamp check's pin leg, a failed re-read
    // defers it pre-POST.
    match checked_pin_live_files(gateway, entry, filing) {
        Ok(Ok(_files)) => {}
        Ok(Err(reason)) => {
            let _ = queue.unlock_entry_for(&entry.package, &entry.instance, dry_run);
            return FileOutcome::Stale(reason);
        }
        Err(err) => {
            return tree_reread_failure(queue, entry, filing, err, lock_fresh, dry_run);
        }
    }
    // The dispatch: each `file_*` validates first, then records
    // the filing intent and persists it immediately before its
    // POST (see `record_filing_intent`) — a validation failure
    // never leaves a durable intent behind. A pre-POST Retryable
    // inside a `file_*` restores the attempt the lock take spent;
    // a POST-failure Retryable keeps it — the POST may have landed.
    // The acting home project the cleanup-carrying builders
    // judge their source against: this instance view's acting
    // login, with config `home_project` accepted only when it
    // names that login's home — the base the worker branched
    // under. An identity mismatch escalates before any filing
    // leg runs.
    let own_home = match own_home_project(&config.home_project, gateway.acting_login().as_deref()) {
        Ok(own_home) => own_home,
        Err(reason) => return FileOutcome::Fatal { reason },
    };
    let outcome = match filing.kind.as_str() {
        "submit" => file_submit(
            queue,
            gateway,
            entry,
            filing,
            own_home.as_deref(),
            lock_fresh,
            dry_run,
        ),
        "maintenance-obs" => {
            file_maintenance_obs(queue, gateway, entry, filing, lock_fresh, dry_run)
        }
        "maintenance-gitea" => {
            file_maintenance_gitea(queue, gateway, entry, filing, lock_fresh, dry_run)
        }
        other => FileOutcome::Fatal {
            reason: format!(
                "unknown pending filing kind {other:?} for {}",
                entry.package
            ),
        },
    };
    match &outcome {
        // Filed: the caller marks it filed, which drops the lock
        // and the intent with it.
        FileOutcome::Filed(_) => {}
        // Ambiguous POST or a filed-foreign landing: the write
        // may have (or did) land, so the intent stays unresolved
        // until exact reconciliation or the caller's filed
        // record consumes it. Release the lock only; persist so
        // a crash cannot resurrect a cleared intent. The next
        // cycle's residue check reconciles before any re-POST.
        FileOutcome::Retryable {
            unresolved: true, ..
        }
        | FileOutcome::AuthFailed {
            unresolved: true, ..
        }
        | FileOutcome::FiledForeign { .. } => {
            let _ = queue.unlock_entry_for(&entry.package, &entry.instance, dry_run);
            if let Err(err) = queue.save(dry_run) {
                eprintln!(
                    "warning: cannot persist the unresolved filing intent for {}; the durable intent may park the entry on the next run: {err}",
                    entry.package
                );
            }
        }
        // Nothing landed (proven refusal or pre-POST failure):
        // the intent must not outlive the attempt, or reclaim
        // would park an entry whose filing never happened. Clear
        // it and release the lock; the filing itself stays for
        // the caller's outcome handling (drop, escalate, or
        // retry). Persist the clear here, with the outcome: the
        // end-of-phase save is not the backstop for it — a crash
        // between the two would leave the durable intent behind
        // and park the entry on the next run for a filing that
        // never went out. A failed save only warns: the outcome
        // stands, and the end-of-phase save retries the same
        // write (and fails the run loudly if it fails too).
        _ => {
            queue.clear_action_intent_for(&entry.package, &entry.instance, dry_run);
            let _ = queue.unlock_entry_for(&entry.package, &entry.instance, dry_run);
            if let Err(err) = queue.save(dry_run) {
                eprintln!(
                    "warning: cannot persist the cleared filing intent for {}; the durable intent may park the entry on the next run: {err}",
                    entry.package
                );
            }
        }
    }
    outcome
}

/// What the exact-tree check proved about a pending filing: the
/// stamp and the branch tree agree and the verdict is a clean GO
/// (file it), a leg failed (drop it), the verdict is GO-with-nits
/// (wait for the fix loop), or the verdict is NO-GO (refuse and
/// escalate with the findings).
enum StampProof {
    /// The stamp exists, names the filing's tree, carries a GREEN
    /// build + PASS review, the branch tree still hashes to the
    /// filing's tree, and the recorded OCR verdict is a clean GO.
    Proved,
    /// A leg failed: the filing drops as Stale, with the reason.
    Unproved(String),
    /// The recorded verdict is GO with nits: the filing waits for
    /// the fix loop instead of filing.
    WaitNits(String),
    /// The recorded verdict is NO-GO: the filing is refused and
    /// escalates with the findings.
    NoGo(String),
    /// The recorded GO is attested only — no daemon grader
    /// stands behind it. Live filing refuses and escalates;
    /// dry-run plans (clean) or waits (nits), like the modes
    /// that produced it.
    AttestedGo { reason: String, nits: bool },
}

/// Why a filing's checked-revision pins prove nothing by
/// shape alone, or `None` when they are well-formed: no
/// duplicated or unfiled source package, every pin present
/// an expanded srcmd5 digest on the OBS arms or a commit
/// SHA on the Gitea arm, and no pin from the other arm. A
/// missing pin is not judged here: the caller drops the
/// filing for it beside the listing it would pin.
fn pin_shape_refusal(entry: &QueueEntry, filing: &PendingFiling) -> Option<String> {
    // The submit and Gitea payloads file one source package: a
    // filing naming more would silently drop the rest at payload
    // build, however well pinned they are.
    if matches!(filing.kind.as_str(), "submit" | "maintenance-gitea")
        && filing.source_packages.len() != 1
    {
        return Some(format!(
            "the {} filing for {} names {} source packages: dropping it to be rebuilt pinned",
            filing.kind,
            entry.package,
            filing.source_packages.len()
        ));
    }
    if filing.kind == "maintenance-gitea" {
        if !filing.identity.source_revs.is_empty() {
            return Some(format!(
                "the maintenance-gitea filing for {} carries OBS revision pins: dropping it to be rebuilt pinned",
                entry.package
            ));
        }
        return match filing.identity.gitea_head_sha.as_deref() {
            Some(pin) if crate::obs_gateway::is_commit_sha(pin) => None,
            Some(pin) => Some(format!(
                "the filing for {} carries a malformed checked head pin {pin:?}: dropping it to be rebuilt pinned",
                entry.package
            )),
            None => None,
        };
    }
    if filing.identity.gitea_head_sha.is_some() {
        return Some(format!(
            "the filing for {} carries a Gitea head pin on an OBS filing: dropping it to be rebuilt pinned",
            entry.package
        ));
    }
    let mut seen = std::collections::BTreeSet::new();
    for package in &filing.source_packages {
        if !seen.insert(package.as_str()) {
            return Some(format!(
                "the filing for {} names source package {package} twice: dropping it to be rebuilt pinned",
                entry.package
            ));
        }
    }
    for (package, pin) in &filing.identity.source_revs {
        if !filing
            .source_packages
            .iter()
            .any(|source| source == package)
        {
            return Some(format!(
                "the filing for {} carries a checked revision pin for {package}, which it does not file: dropping it to be rebuilt pinned",
                entry.package
            ));
        }
        if !crate::obs_gateway::is_srcmd5_digest(pin) {
            return Some(format!(
                "the filing for {} carries a malformed checked revision pin {pin:?} for {package}: dropping it to be rebuilt pinned",
                entry.package
            ));
        }
    }
    None
}

/// The live tree files behind a filing's checked pin, judged
/// against the source as it stands now: `Ok(Ok(files))` when
/// every pin still names the live tree (the first source
/// package's files on the OBS arms, the fork branch's on the
/// Gitea arm), `Ok(Err(reason))` when a pin is missing or the
/// source moved past it, and `Err` when a live read fails.
/// Shared by the stamp check and the post-parity pin bracket,
/// so the pin leg cannot drift between the two reads that
/// bracket the parity evidence.
fn checked_pin_live_files(
    gateway: &dyn ObsGateway,
    entry: &QueueEntry,
    filing: &PendingFiling,
) -> Result<Result<BTreeMap<String, String>, String>, GeectlError> {
    // The Gitea arm's tree is the fork's fix branch, read
    // through the gateway like the worker read it when it
    // stamped the run; its source project names the candidate
    // build project, not the gated tree.
    match filing.kind.as_str() {
        "maintenance-gitea" => {
            let Some((login, branch)) = filing
                .gitea_head
                .as_deref()
                .and_then(|head| head.split_once(':'))
            else {
                return Ok(Err(unproved_reason()));
            };
            // The fork owner is the login in the head label; the
            // `gitea_owner` field names the pool repo's owner and
            // is not the fork.
            let Some(repo) = filing.gitea_repo.as_deref() else {
                return Ok(Err(unproved_reason()));
            };
            let Some(pin) = filing.identity.gitea_head_sha.as_deref() else {
                return Ok(Err(format!(
                    "the filing for {} carries no checked head pin: dropping it to be rebuilt pinned",
                    entry.package
                )));
            };
            let branch_tree = gateway.gitea_branch_tree(login, repo, branch)?;
            if !branch_tree.head_sha.eq_ignore_ascii_case(pin) {
                return Ok(Err(format!(
                    "the fork branch for {} moved past the checked head {pin} (now {}): dropping the filing to be rebuilt on the current tree",
                    entry.package, branch_tree.head_sha
                )));
            }
            Ok(Ok(branch_tree.files))
        }
        _ => {
            // Every source package's pin is judged, not only the
            // first: a multi-package incident files every named
            // package, so an unchecked second package is an
            // unchecked tree in the filing.
            let mut first_files: Option<BTreeMap<String, String>> = None;
            for source_package in &filing.source_packages {
                let Some(pin) = filing.identity.source_revs.get(source_package) else {
                    return Ok(Err(format!(
                        "the filing for {} carries no checked revision pin for {source_package}: dropping it to be rebuilt pinned",
                        entry.package
                    )));
                };
                let source_tree = gateway.source_tree(&filing.source_project, source_package)?;
                match &source_tree.srcmd5 {
                    Some(current) if current.eq_ignore_ascii_case(pin) => {}
                    Some(current) => {
                        return Ok(Err(format!(
                            "the source {}/{source_package} moved past the checked revision {pin} (now {current}): dropping the filing to be rebuilt on the current tree",
                            filing.source_project
                        )));
                    }
                    None => {
                        return Ok(Err(format!(
                            "the source {}/{source_package} listing carries no expanded srcmd5 to prove the checked revision {pin}: dropping the filing",
                            filing.source_project
                        )));
                    }
                }
                if first_files.is_none() {
                    first_files = Some(source_tree.files);
                }
            }
            Ok(match first_files {
                Some(files) => Ok(files),
                None => Err(unproved_reason()),
            })
        }
    }
}

/// The stale-stamp reason: the filing drops as Stale with the
/// long-standing wording.
fn unproved_reason() -> String {
    "the gate stamp no longer proves its tree".to_string()
}

/// The exact-tree check for a pending filing: the stored legs
/// (`QueueEntry::stored_stamp_proves_tree`) plus the branch tree
/// as it stands now still hashing to the filing's tree, the
/// checked-revision pins still naming that tree, and the
/// recorded OCR verdict is a clean GO for this tree.
///
/// A stale stamp returns `Unproved` (drop the filing); a failed
/// branch listing returns `Err` — the caller reads NotFound (a
/// deleted branch project or fork branch) as Stale and any other
/// failure as retryable. A GO with nits returns `WaitNits` (the
/// filing waits for the fix loop); a NO-GO returns `NoGo` (refuse
/// and escalate with the findings); no recorded verdict returns
/// `Unproved`.
fn stamp_proves_tree(
    gateway: &dyn ObsGateway,
    entry: &QueueEntry,
    filing: &PendingFiling,
) -> Result<StampProof, GeectlError> {
    // The pin shape first, so a malformed, cross-arm, extra, or
    // duplicated pin names its own refusal; then the stored
    // legs: a stamp that does not prove the filing's tree in
    // the store cannot prove it live either.
    if let Some(reason) = pin_shape_refusal(entry, filing) {
        return Ok(StampProof::Unproved(reason));
    }
    if !entry.stored_stamp_legs_prove_tree(filing) {
        // A provenance gap names the leg actually at fault; any
        // other stored-leg failure (missing sub-record, wrong
        // tree, invalid kind) is the generic stale reason — a
        // consistent stamp is never blamed for missing provenance
        // it carries.
        if let Some(reason) = entry
            .gate_stamp
            .as_ref()
            .filter(|stamp| stamp.tree == filing.tree)
            .and_then(|stamp| stamp.provenance_gap())
        {
            return Ok(StampProof::Unproved(reason.to_string()));
        }
        return Ok(unproved());
    }
    // The stamp identity leg: the expansion the gate evidence
    // was stamped against must be the filing's checked pin. A
    // legacy stamp carrying no identity, or an identity that
    // moved before the freeze, drops to be rebuilt stamped —
    // never files. A filing carrying no pin falls through to
    // the live pin leg, which names the missing pin.
    let filing_pinned = if filing.kind == "maintenance-gitea" {
        filing.identity.gitea_head_sha.is_some()
    } else {
        !filing.source_packages.is_empty()
            && filing
                .source_packages
                .iter()
                .all(|package| filing.identity.source_revs.contains_key(package))
    };
    if filing_pinned
        && !entry
            .gate_stamp
            .as_ref()
            .is_some_and(|stamp| stamp.identity.matches_filing(filing))
    {
        return Ok(StampProof::Unproved(format!(
            "the gate stamp identity for {} does not match the filing's checked pin: dropping it to be rebuilt stamped",
            entry.package
        )));
    }
    // The branch tree as it stands now: a branch change after the
    // worker recorded the filing drops it, so the worker rebuilds it
    // next cycle instead of filing a tree nobody gated. The
    // checked-revision pin is judged with it: the gate tree key
    // drops `_link` and `_service:*`, so a link retarget or a
    // service rerun leaves the key unchanged — the expanded
    // srcmd5 (OBS) or head commit (Gitea) the worker captured
    // from the stamped listing is what proves the checked tree
    // is still the tree that would file. A filing with no pin
    // (recorded before pins existed) is stale: the worker
    // rebuilds it pinned, it never files unpinned.
    if filing.source_packages.is_empty() {
        return Ok(unproved());
    }
    let mut files = match checked_pin_live_files(gateway, entry, filing)? {
        Ok(files) => files,
        Err(reason) => return Ok(StampProof::Unproved(reason)),
    };
    files.retain(|name, _| name != "_link" && !name.starts_with("_service:"));
    if QueueEntry::gate_tree_key(&files) != filing.tree {
        return Ok(unproved());
    }
    // The verdict leg: the filing files only on a
    // recorded verdict for this tree. A verdict on another tree
    // never binds this filing — the worker rebuilds it next cycle.
    // A daemon-proven verdict must re-bind to this stamp: the
    // evidence digest the stamp's adversarial check and review
    // sub-record carry, and the tree digest recomputed from
    // the stamp's tree, identity and listing. The
    // classification (`ocr_verdict_proof`) already splits the
    // unbound shapes: an unbound daemon GO rebuilds, an
    // attested GO escalates at live filing.
    Ok(match entry.ocr_verdict_proof(filing) {
        VerdictProof::UnboundDaemonGo { .. } => StampProof::Unproved(format!(
            "the daemon grader verdict for {} is not bound to this gate stamp's evidence: dropping it to be rebuilt graded",
            entry.package
        )),
        VerdictProof::CleanGo => StampProof::Proved,
        VerdictProof::AttestedGo { nits } => StampProof::AttestedGo {
            reason: format!(
                "the recorded OCR verdict for {} is attested only: live filing requires a daemon grader verdict over the exact checked tree",
                entry.package
            ),
            nits,
        },
        VerdictProof::GoWithNits => {
            // A waived GO-with-nits proves the tree: a
            // human approved the exact nits on this tree, so the
            // filing files instead of waiting for the fix loop.
            if entry.ocr_nits_waived(filing) {
                return Ok(StampProof::Proved);
            }
            let nits = entry
                .ocr_verdict
                .as_ref()
                .expect("a GO-with-nits proof implies a recorded verdict")
                .findings()
                .len();
            let reason = if nits == 1 {
                format!("OCR GO carries 1 nit for {}", entry.package)
            } else {
                format!("OCR GO carries {nits} nits for {}", entry.package)
            };
            StampProof::WaitNits(reason)
        }
        VerdictProof::NoGo => {
            let verdict = entry
                .ocr_verdict
                .as_ref()
                .expect("a NO-GO proof implies a recorded verdict");
            StampProof::NoGo(ocr_nogo_reason(entry, verdict))
        }
        VerdictProof::UnknownProvenance => StampProof::Unproved(format!(
            "the recorded OCR verdict for {} carries no provenance: unattributed evidence does not file",
            entry.package
        )),
        VerdictProof::NoVerdict => StampProof::Unproved(format!(
            "no OCR verdict recorded for the filing for {}",
            entry.package
        )),
        VerdictProof::WrongTree => {
            let verdict = entry
                .ocr_verdict
                .as_ref()
                .expect("a wrong-tree proof implies a recorded verdict");
            StampProof::Unproved(format!(
                "the recorded OCR verdict judged tree {} but the filing is tree {}",
                verdict.tree(),
                filing.tree
            ))
        }
    })
}

/// The stale-stamp proof: the filing drops as Stale with the
/// long-standing reason.
fn unproved() -> StampProof {
    StampProof::Unproved(unproved_reason())
}

/// The verdict's findings, graded, as one `file:line (grade)`
/// list: the shared rendering for the NO-GO refusal reason and
/// the WaitNits handoff evidence, so both name the same findings
/// in the same shape.
fn ocr_findings_list(verdict: &OcrVerdict) -> String {
    verdict
        .findings()
        .iter()
        .map(|finding| format!("{}:{} ({:?})", finding.file, finding.line, finding.grade))
        .collect::<Vec<_>>()
        .join("; ")
}

/// The refusal reason for a NO-GO verdict: the findings, graded,
/// so the human (and the escalation record) sees what blocks
/// filing without re-reading the queue file.
fn ocr_nogo_reason(entry: &QueueEntry, verdict: &OcrVerdict) -> String {
    format!(
        "OCR NO-GO for {}: {}",
        entry.package,
        ocr_findings_list(verdict)
    )
}

/// Why a maintenance incident is never adopted as filed: the
/// payload pins every source package's revision, but geectl's
/// `RequestAction::MaintenanceIncident` exposes no source
/// revision to judge against the pins, so an otherwise-exact
/// incident may pin an older tree. Exact adoption is refused
/// until the type exposes the revision, and no search can
/// change that answer — the residue and filed-foreign arms
/// escalate on this wording directly instead of searching
/// and deferring on a login, search, or truncation error.
/// One wording for both arms, so neither claims no exact
/// incident stands or that one could be reconciled yet.
const MAINTENANCE_UNADOPTABLE: &str = "an exact maintenance incident may stand, but its pinned source revision cannot be judged: the incident type exposes no source revision to judge against the filing's pins, so no incident is recorded as filed";

/// Reconcile a residue filing intent exactly, before any
/// re-POST: adopt the open request that is exactly this filing
/// as filed, defer unresolved when the reconcile read fails,
/// and escalate (Duplicate) otherwise — including the Gitea
/// arm, which has no exact pull-request lookup in the gateway,
/// so its intent escalates for a human instead of re-POSTing
/// into the head-branch dedup blind, and the maintenance arm,
/// whose exact adoption is refused outright
/// ([`MAINTENANCE_UNADOPTABLE`]) with no search at all.
fn reconcile_residue_intent(
    queue: &mut Queue,
    gateway: &dyn ObsGateway,
    entry: &QueueEntry,
    filing: &PendingFiling,
    intent: &str,
    lock_fresh: bool,
    dry_run: &DryRun,
) -> FileOutcome {
    let exact = match filing.kind.as_str() {
        "submit" => {
            let package = filing
                .source_packages
                .first()
                .map(String::as_str)
                .unwrap_or(entry.package.as_str());
            exact_open_submit_request(gateway, filing, package)
        }
        "maintenance-obs" => {
            // No search: the answer is refused adoption
            // whatever stands, so a login, search, or
            // truncation error must not gate the escalation.
            let _ = queue.unlock_entry_for(&entry.package, &entry.instance, dry_run);
            return FileOutcome::Duplicate {
                reason: format!(
                    "unreconciled action intent: {intent} ({MAINTENANCE_UNADOPTABLE}; a human must check whether it landed)"
                ),
            };
        }
        _ => {
            let _ = queue.unlock_entry_for(&entry.package, &entry.instance, dry_run);
            return FileOutcome::Duplicate {
                reason: format!("unreconciled action intent: {intent}"),
            };
        }
    };
    match exact {
        Ok(ExactOpenSr::Adopted(id)) if intent_escalates_on_reconcile(intent) => {
            // The intent carries the foreign-duplicate
            // condition: adoption records the exact id and
            // escalates for the duplicate beside it instead of
            // filing clean.
            let _ = queue.unlock_entry_for(&entry.package, &entry.instance, dry_run);
            FileOutcome::FiledForeign {
                reason: format!(
                    "filed for {} as {id} but a foreign duplicate stands next to it; unreconciled action intent: {intent}",
                    entry.package
                ),
                filed_id: Some(id),
            }
        }
        Ok(ExactOpenSr::Adopted(id)) => FileOutcome::Filed(id),
        Ok(ExactOpenSr::Ambiguous(ids)) => {
            // One of the exact requests is the possibly-landed
            // POST: record one exact id (cap count, filed
            // evidence) and escalate naming the intent and every
            // exact id, instead of consuming the intent with no
            // filed record.
            let _ = queue.unlock_entry_for(&entry.package, &entry.instance, dry_run);
            let recorded = recorded_exact_id(&ids);
            FileOutcome::FiledForeign {
                reason: format!(
                    "multiple exact open requests for {} after unreconciled intent ({intent}): {}; recording {recorded} as filed and escalating instead of adopting one",
                    entry.package,
                    ids.join(", ")
                ),
                filed_id: Some(recorded),
            }
        }
        Ok(ExactOpenSr::None) => {
            let _ = queue.unlock_entry_for(&entry.package, &entry.instance, dry_run);
            FileOutcome::Duplicate {
                reason: format!(
                    "unreconciled action intent: {intent} (no exact open request stands; a landed-then-closed request cannot be ruled out)"
                ),
            }
        }
        Err(err) => {
            let _ = queue.unlock_entry_for(&entry.package, &entry.instance, dry_run);
            if is_auth_error(&err) {
                return FileOutcome::AuthFailed {
                    forge: "OBS",
                    unresolved: true,
                };
            }
            // A read-only reconciliation failure before any new
            // POST: restore the fresh lock attempt and report
            // reached_post false, so the validator-refusal
            // streak stands. The intent stays unresolved.
            restore_attempt_on_pre_failure(queue, entry, lock_fresh, dry_run);
            FileOutcome::Retryable {
                reason: format!(
                    "cannot reconcile the unreconciled filing intent for {}: {err}",
                    entry.package
                ),
                validator_refusal_rule: None,
                reached_post: false,
                unresolved: true,
            }
        }
    }
}

/// The proven acting login an exact-adoption lookup judges
/// the creator leg against, or the refusal every such lookup
/// defers on: with no proven acting identity the creator leg
/// cannot prove an open request is ours, so nothing is
/// adopted and the caller defers instead of adopting blind.
/// One helper for the direct and forward exact lookups (and
/// the stranded leg's identical refusal), so no sibling
/// abstains loginless. The maintenance arm runs no exact
/// lookup at all ([`MAINTENANCE_UNADOPTABLE`]).
fn require_acting_login(gateway: &dyn ObsGateway, what: &str) -> Result<String, GeectlError> {
    gateway
        .acting_login()
        .map(|login| login.trim().to_string())
        .filter(|login| !login.is_empty())
        .ok_or_else(|| {
            GeectlError::new(
                ErrorKind::InvalidInput,
                format!(
                    "cannot judge {what}: no acting OBS identity is proven \
                     (configure GEECTL_OBS_USERNAME with GEECTL_OBS_SSH_KEY, or the \
                     alias forms)"
                ),
            )
        })
}

/// The exact id recorded when several exact open requests
/// stand and one filing landed among them: the smallest id,
/// deterministically — which of them this POST landed is
/// undecidable, but the cap count and filed evidence must not
/// be lost, and the escalation names every exact id for the
/// human declining the duplicates. `ids` is non-empty by
/// construction (`ExactOpenSr::Ambiguous` carries more than
/// one).
fn recorded_exact_id(ids: &[String]) -> String {
    ids.iter()
        .min_by(|a, b| {
            a.parse::<u64>()
                .unwrap_or(u64::MAX)
                .cmp(&b.parse::<u64>().unwrap_or(u64::MAX))
                .then_with(|| a.cmp(b))
        })
        .cloned()
        .unwrap_or_default()
}

/// A filed-foreign-duplicate outcome with the exact filed id
/// reconciled, or an unresolved retry when the exact lookup
/// cannot find or read it yet: the filing landed, so the
/// intent stays unresolved until the id records — escalating
/// without it would lose the cap count and filed evidence.
/// Multiple exact open requests record one exact id
/// ([`recorded_exact_id`]) and escalate naming them all.
fn filed_foreign_outcome(
    queue: &mut Queue,
    entry: &QueueEntry,
    exact: Result<ExactOpenSr, GeectlError>,
    package: &str,
    what: &str,
    err: &GeectlError,
    dry_run: &DryRun,
) -> FileOutcome {
    match exact {
        Ok(ExactOpenSr::Adopted(id)) => FileOutcome::FiledForeign {
            reason: format!(
                "{what} filed for {package} as {id} but a foreign duplicate stands next to it: {err}"
            ),
            filed_id: Some(id),
        },
        Ok(ExactOpenSr::Ambiguous(ids)) => {
            let recorded = recorded_exact_id(&ids);
            FileOutcome::FiledForeign {
                // Honest recording: which exact request this
                // filing landed as is undecidable, so the reason
                // says recording, never filed-as — the filing
                // error in the same reason may name another id.
                reason: format!(
                    "{what} filed for {package} but a foreign duplicate stands next to it; multiple exact open requests ({}); recording {recorded} as filed (which exact request this filing landed is undecidable): {err}",
                    ids.join(", ")
                ),
                filed_id: Some(recorded),
            }
        }
        Ok(ExactOpenSr::None) => {
            // The duplicate condition rides the retained intent
            // until adoption records the id and escalates.
            queue.note_foreign_duplicate_intent_for(&entry.package, &entry.instance, dry_run);
            FileOutcome::Retryable {
                reason: format!(
                    "{what} filed for {package} but a foreign duplicate stands next to it and no exact open request could be reconciled yet: {err}"
                ),
                validator_refusal_rule: None,
                reached_post: true,
                unresolved: true,
            }
        }
        Err(lookup_err) => {
            queue.note_foreign_duplicate_intent_for(&entry.package, &entry.instance, dry_run);
            if is_auth_error(&lookup_err) {
                return FileOutcome::AuthFailed {
                    forge: "OBS",
                    unresolved: true,
                };
            }
            FileOutcome::Retryable {
                reason: format!(
                    "cannot reconcile the filed {what} for {package}: {lookup_err} (filing error: {err})"
                ),
                validator_refusal_rule: None,
                reached_post: true,
                unresolved: true,
            }
        }
    }
}

fn file_submit(
    queue: &mut Queue,
    gateway: &dyn ObsGateway,
    entry: &QueueEntry,
    filing: &PendingFiling,
    own_home: Option<&str>,
    lock_fresh: bool,
    dry_run: &DryRun,
) -> FileOutcome {
    let package = filing
        .source_packages
        .first()
        .map(String::as_str)
        .unwrap_or(entry.package.as_str());
    // The payload builds first: its cleanup-scope refusal judges
    // the source before any adoption below, so a filing naming a
    // foreign source escalates instead of adopting an open SR
    // filed from that source.
    let payload = match build_submit_payload(filing, own_home) {
        Ok(payload) => payload,
        Err(reason) => return FileOutcome::Fatal { reason },
    };
    // The pre-check: never file a submit when an open SR for the
    // package already exists — the create would fail as a
    // duplicate, and the open SR may be another maintainer's.
    // The check names the devel package recorded in the filing:
    // the SR targets the renamed package, so the Factory name
    // misses it. An open SR that is exactly this filing is
    // adopted as filed instead: it landed outside the submitter,
    // and duplicate-escalating it would drop the filing and lose
    // the sr_id. Live runs only: a dry-run plans, it does not
    // adopt a filing it never made.
    match gateway.has_open_sr(package) {
        Ok(true) => {
            if dry_run.live() {
                match exact_open_submit_request(gateway, filing, package) {
                    Ok(ExactOpenSr::Adopted(id)) => return FileOutcome::Filed(id),
                    Ok(ExactOpenSr::Ambiguous(ids)) => {
                        return FileOutcome::Duplicate {
                            reason: format!(
                                "multiple exact open submit requests for {}: {}; escalating instead of adopting one",
                                entry.package,
                                ids.join(", ")
                            ),
                        };
                    }
                    Ok(ExactOpenSr::None) => {}
                    Err(err) => {
                        if is_auth_error(&err) {
                            return FileOutcome::AuthFailed {
                                forge: "OBS",
                                unresolved: false,
                            };
                        }
                        restore_attempt_on_pre_failure(queue, entry, lock_fresh, dry_run);
                        return FileOutcome::Retryable {
                            reason: format!(
                                "cannot check for an exact open SR for {}: {err}",
                                entry.package
                            ),
                            validator_refusal_rule: None,
                            reached_post: false,
                            unresolved: false,
                        };
                    }
                }
            }
            return FileOutcome::Duplicate {
                reason: format!("submit request already open for {}", entry.package),
            };
        }
        Ok(false) => {}
        Err(err) => {
            if is_auth_error(&err) {
                return FileOutcome::AuthFailed {
                    forge: "OBS",
                    unresolved: false,
                };
            }
            // The check runs before the POST: nothing was
            // attempted, so give back the attempt the lock take
            // spent (see `file_pending_filing`).
            restore_attempt_on_pre_failure(queue, entry, lock_fresh, dry_run);
            return FileOutcome::Retryable {
                reason: format!("cannot check for an open SR for {}: {err}", entry.package),
                validator_refusal_rule: None,
                reached_post: false,
                unresolved: false,
            };
        }
    }
    if let Err(reason) = record_filing_intent(queue, entry, filing, dry_run) {
        // The record runs before the POST: nothing was attempted,
        // so give back the attempt the lock take spent.
        restore_attempt_on_pre_failure(queue, entry, lock_fresh, dry_run);
        return FileOutcome::Retryable {
            reason,
            validator_refusal_rule: None,
            reached_post: false,
            unresolved: false,
        };
    }
    match post_error::post_once(|| gateway.file_submit(&payload, dry_run)) {
        Ok(Some(filed)) => FileOutcome::Filed(filed.id),
        Ok(None) => FileOutcome::Planned,
        Err(err) => {
            if dry_run.live() && is_filed_foreign_duplicate(&err.error().error) {
                return filed_foreign_outcome(
                    queue,
                    entry,
                    exact_open_submit_request(gateway, filing, package),
                    &entry.package,
                    "submit request",
                    &err.error().error,
                    dry_run,
                );
            }
            // The race: the exact SR landed between the pre-check
            // and the POST, and the create refused as a duplicate.
            // Adopt it like the pre-check does; a foreign
            // duplicate keeps the duplicate-escalate below. A
            // filed-foreign-duplicate is not this refusal (its
            // matcher is the kind check in `map_filing_error`),
            // so it never adopts over the foreign request
            // standing next to the filed one.
            if dry_run.live() && is_open_submit_duplicate(&err.error().error) {
                match exact_open_submit_request(gateway, filing, package) {
                    Ok(ExactOpenSr::Adopted(id)) => return FileOutcome::Filed(id),
                    Ok(ExactOpenSr::Ambiguous(ids)) => {
                        return FileOutcome::Duplicate {
                            reason: format!(
                                "multiple exact open submit requests for {}: {}; escalating instead of adopting one",
                                entry.package,
                                ids.join(", ")
                            ),
                        };
                    }
                    Ok(ExactOpenSr::None) => {}
                    Err(lookup_err) => {
                        if is_auth_error(&lookup_err) {
                            return FileOutcome::AuthFailed {
                                forge: "OBS",
                                unresolved: false,
                            };
                        }
                        // The POST was attempted and refused; the
                        // filing stays and the pre-check adopts
                        // the exact SR next cycle.
                        return FileOutcome::Retryable {
                            reason: format!(
                                "cannot check for an exact open SR for {}: {lookup_err}",
                                entry.package
                            ),
                            validator_refusal_rule: None,
                            reached_post: true,
                            unresolved: false,
                        };
                    }
                }
            }
            map_filing_error(
                err,
                &entry.package,
                "OBS",
                "filing the submit",
                "submit request",
                is_open_submit_duplicate,
            )
        }
    }
}

/// What an exact-adoption lookup found.
#[derive(Debug)]
enum ExactOpenSr {
    /// One open request is exactly this filing: adopt it as
    /// filed under its id.
    Adopted(String),
    /// No open request is exactly this filing: the open request
    /// the pre-check saw is foreign, or there is none.
    None,
    /// More than one open request is exactly this filing: which
    /// one the entry tracks is undecidable, so none is adopted
    /// as the filing; a landed filing among them still records
    /// one exact id for the cap (see `recorded_exact_id`).
    Ambiguous(Vec<String>),
}

/// The open submit request that is exactly this filing, if one
/// stands: every leg `exact_submit_source_rev` judges equal, and
/// the pinned source revision still carrying the current source
/// tree. The filing pins the checked revision, so a request
/// pinned to any other tree is not this filing's content —
/// adopting it would mark the stamped update done while
/// cleanup on acceptance deletes the branch package
/// carrying it. An unpinned or non-carrying
/// revision is foreign; a failed carries read is an error, so
/// the caller defers (or stops on auth) instead of adopting
/// blind, exactly like a failed lookup read. Only an
/// otherwise-exact candidate pays the carries read: a foreign
/// request's revision is never judged. The lookup names the
/// filing's source: an exact request carries that source, so
/// the source-scoped search finds it, while a foreign request
/// from another branch never enters the candidate set. The
/// search also returns declined requests, so the state leg is
/// judged here, not by the search.
fn exact_open_submit_request(
    gateway: &dyn ObsGateway,
    filing: &PendingFiling,
    package: &str,
) -> Result<ExactOpenSr, GeectlError> {
    let acting_login = require_acting_login(gateway, "an exact open submit request")?;
    let ids = gateway.open_requests_for_package(&filing.source_project, package)?;
    if ids.len() > 50 {
        // Too many open requests to judge: undecidable, like the
        // forward evaluation's open-request cap. The caller
        // defers instead of adopting or escalating blind.
        return Err(GeectlError::new(
            ErrorKind::ServerError,
            format!(
                "too many open requests for {}/{package} to judge an exact match",
                filing.source_project
            ),
        ));
    }
    let mut exact: Vec<String> = Vec::new();
    let mut seen = std::collections::BTreeSet::new();
    for id in &ids {
        if !seen.insert(id.clone()) {
            continue;
        }
        let request = gateway.show_request(id)?;
        let Some(source_rev) = exact_submit_source_rev(&request, filing, package, &acting_login)
        else {
            continue;
        };
        if gateway.source_revision_carries_current(
            &filing.source_project,
            package,
            Some(source_rev),
        )? {
            let exact_id = request.id.to_string();
            if !exact.contains(&exact_id) {
                exact.push(exact_id);
            }
        }
    }
    Ok(match exact.len() {
        0 => ExactOpenSr::None,
        1 => ExactOpenSr::Adopted(exact.remove(0)),
        _ => ExactOpenSr::Ambiguous(exact),
    })
}

/// The pinned source revision of `request` when it is exactly
/// the submit `filing` would file, else `None`: open, a single
/// submit action, and every identity leg equal. Every `Request`
/// and `RequestAction::Submit` field is judged or named here —
/// no field is discarded unseen:
///
/// * `creator` equals the acting login (the caller refuses
///   the lookup outright with no proven acting identity, so
///   this leg never abstains);
/// * `description` equals the filing's — the text carries the
///   version, changes and CVEs the filing claims;
/// * `title`, `priority` and `accept_at` are unset: the filing
///   sets none of them, so a request carrying one was shaped by
///   someone else and escalates instead of adopting;
/// * the state is new or review and not superseded; who moved
///   it, when, who approved and the state comment are
///   post-filing evolution, not identity;
/// * reviews and history are the server's and reviewers'
///   post-filing record, not identity; the id is the adopted
///   output, any value;
/// * the one submit action names the filing's source project
///   and package, target project and package, cleanup on accept
///   (the payload always carries cleanup; see
///   `build_submit_payload`), neither `updatelink` nor
///   `makeoriginolder` (accept effects the filing never sets),
///   no acceptinfo (an open request was not accepted), and a
///   pinned source revision — returned for the carries-current
///   judgement, since an unpinned request freezes nothing the
///   filing stamped.
fn exact_submit_source_rev<'a>(
    request: &'a Request,
    filing: &PendingFiling,
    package: &str,
    acting_login: &str,
) -> Option<&'a str> {
    let Request {
        id: _,
        creator,
        title,
        description,
        actions,
        priority,
        state,
        reviews: _,
        history: _,
        accept_at,
    } = request;
    if title.is_some()
        || priority.is_some()
        || accept_at.is_some()
        || description != &filing.description
    {
        return None;
    }
    if creator != acting_login {
        return None;
    }
    let geectl::obs::RequestStateInfo {
        name,
        who: _,
        when: _,
        created: _,
        superseded_by,
        approver: _,
        comment: _,
    } = state;
    if !matches!(name, RequestState::New | RequestState::Review) || superseded_by.is_some() {
        return None;
    }
    let [action] = actions.as_slice() else {
        return None;
    };
    let RequestAction::Submit {
        source_project,
        source_package,
        source_rev,
        target_project,
        target_package,
        sourceupdate,
        updatelink,
        makeoriginolder,
        acceptinfo,
    } = action
    else {
        return None;
    };
    if source_project != &filing.source_project
        || source_package != package
        || target_project.as_deref() != Some(filing.target_project.as_str())
        || target_package.as_deref() != Some(package)
        || *sourceupdate != Some(SourceUpdate::Cleanup)
        || *updatelink
        || *makeoriginolder
        || acceptinfo.is_some()
    {
        return None;
    }
    // The pinned revision must be the filing's checked
    // revision: a request pinned elsewhere froze a tree the
    // gate did not stamp, however exact its other legs are.
    let pin = filing.identity.source_revs.get(package)?;
    source_rev
        .as_deref()
        .filter(|rev| rev.eq_ignore_ascii_case(pin))
}

/// The filing's checked revision pin for one OBS source
/// package: the expanded srcmd5 digest, or why it proves
/// nothing. A missing entry and a malformed digest are
/// different records to repair, so the refusal names which
/// one it is; filtering before matching would turn the
/// second into the first.
fn checked_source_pin<'a>(
    filing: &'a PendingFiling,
    package: &str,
    filing_kind: &str,
) -> Result<&'a str, String> {
    match filing.identity.source_revs.get(package) {
        None => Err(format!(
            "{filing_kind} filing for {package} carries no checked revision pin: refusing to file unpinned"
        )),
        Some(pin) if crate::obs_gateway::is_srcmd5_digest(pin) => Ok(pin),
        Some(pin) => Err(format!(
            "{filing_kind} filing for {package} carries a malformed checked revision pin {pin:?}: refusing to file unpinned"
        )),
    }
}

/// The filing's checked head pin on the Gitea arm: the fork
/// head commit SHA, or why it proves nothing — missing and
/// malformed named apart, like [`checked_source_pin`].
fn checked_head_pin<'a>(filing: &'a PendingFiling, package: &str) -> Result<&'a str, String> {
    match filing.identity.gitea_head_sha.as_deref() {
        None => Err(format!(
            "maintenance-gitea filing for {package} carries no checked head pin: refusing to file unpinned"
        )),
        Some(pin) if crate::obs_gateway::is_commit_sha(pin) => Ok(pin),
        Some(pin) => Err(format!(
            "maintenance-gitea filing for {package} carries a malformed checked head pin {pin:?}: refusing to file unpinned"
        )),
    }
}

fn build_submit_payload(
    filing: &PendingFiling,
    own_home: Option<&str>,
) -> Result<SrPayload, String> {
    let Some(package) = filing.source_packages.first() else {
        return Err(format!(
            "submit filing for {} names no source package",
            filing.source_project
        ));
    };
    let mut cves: Vec<CveId> = Vec::new();
    for cve in &filing.cves {
        match CveId::parse(cve) {
            Ok(id) => cves.push(id),
            Err(_) => {
                return Err(format!(
                    "submit filing for {package} names an unparsable CVE {cve:?}: refusing to file without it"
                ));
            }
        }
    }
    // Cleanup is opted into explicitly, never inherited from
    // the payload default alone: the direct submit source is
    // the per-submission branch under the acting home project,
    // and a foreign source refuses (escalates) here instead of
    // filing a request whose acceptance deletes it, or filing
    // silently without cleanup and masking the wrong source.
    // Without a proven acting home the source identity is
    // unproven and the payload refuses outright, never
    // shape-only.
    let Some(own_home) = own_home else {
        return Err(format!(
            "cannot build the submit payload for {package}: no acting OBS identity \
             is proven (configure GEECTL_OBS_USERNAME with GEECTL_OBS_SSH_KEY, or the \
             alias forms), so the branch source cannot be proven the acting user\'s own"
        ));
    };
    if let Some(refusal) = cleanup_source_refusal(&filing.source_project, Some(own_home)) {
        return Err(format!(
            "cannot build the submit payload for {package}: {refusal}"
        ));
    }
    // The checked revision pins the filing: the POST files
    // exactly the tree the gate stamped, and geectl refuses
    // when the source moved past it instead of pinning whatever
    // is current at POST time. No pin, no payload.
    let pin = checked_source_pin(filing, package, "submit")?;
    let payload = SrPayload::new(
        &filing.source_project,
        package,
        &filing.target_project,
        package,
        &filing.description,
        &filing.changes_entry,
        &cves,
    )
    .and_then(|payload| payload.with_source_rev(pin))
    .map_err(|err| format!("cannot build the submit payload for {package}: {err}"))?;
    payload
        .check_cleanup_scope()
        .map_err(|err| format!("cannot build the submit payload for {package}: {err}"))?;
    Ok(payload)
}

fn file_maintenance_obs(
    queue: &mut Queue,
    gateway: &dyn ObsGateway,
    entry: &QueueEntry,
    filing: &PendingFiling,
    lock_fresh: bool,
    dry_run: &DryRun,
) -> FileOutcome {
    let payload = match build_maintenance_payload(entry, filing) {
        Ok(payload) => payload,
        Err(reason) => return FileOutcome::Fatal { reason },
    };
    if let Err(reason) = record_filing_intent(queue, entry, filing, dry_run) {
        // The record runs before the POST: nothing was attempted,
        // so give back the attempt the lock take spent.
        restore_attempt_on_pre_failure(queue, entry, lock_fresh, dry_run);
        return FileOutcome::Retryable {
            reason,
            validator_refusal_rule: None,
            reached_post: false,
            unresolved: false,
        };
    }
    match post_error::post_once(|| {
        gateway
            .file_maintenance_update(&MaintenanceTarget::Obs(payload), dry_run)
            .map_err(FilingError::from_error)
    }) {
        Ok(Some(submitted)) => FileOutcome::Filed(submitted_id(&submitted)),
        Ok(None) => FileOutcome::Planned,
        Err(err) => {
            if dry_run.live() && is_filed_foreign_duplicate(&err.error().error) {
                // No exact lookup: adoption is refused whatever
                // stands ([`MAINTENANCE_UNADOPTABLE`]), so the
                // escalation is immediate with no id recorded,
                // like the Gitea arm — a login, search, or
                // truncation error must not defer it.
                return FileOutcome::FiledForeign {
                    reason: format!(
                        "maintenance incident filed for {} but a foreign duplicate stands next to it; {MAINTENANCE_UNADOPTABLE}: {}",
                        entry.package,
                        err.error().error
                    ),
                    filed_id: None,
                };
            }
            map_filing_error(
                err,
                &entry.package,
                "OBS",
                "filing the maintenance incident",
                "maintenance incident",
                is_open_maintenance_incident_duplicate,
            )
        }
    }
}

fn build_maintenance_payload(
    entry: &QueueEntry,
    filing: &PendingFiling,
) -> Result<MaintenanceIncidentPayload, String> {
    let packages: Vec<&str> = filing.source_packages.iter().map(String::as_str).collect();
    // Cleanup deletes the branch package (and its project when it
    // was the last package) on acceptance; it is opted into
    // explicitly and applies only to a home branch, so a filing
    // naming a devel or shared source refuses here instead of
    // deleting it. The maintenance branch is the server-derived
    // instance target and may be another maintainer's home
    // branch, so no own-home check applies here, unlike the
    // direct submit source.
    if let Some(refusal) = cleanup_source_refusal(&filing.source_project, None) {
        return Err(format!(
            "cannot build the maintenance incident payload for {}: {refusal}",
            filing.source_project
        ));
    }
    // The release project derives from the entry target only
    // (see `maintenance_release_project`): a filing naming a
    // different one refuses instead of filing the incident
    // against the named release.
    let release_project = maintenance_release_project(entry, filing)?;
    // Every package pins its checked revision, all-or-none:
    // the incident files the trees the gate stamped or refuses.
    let pins: Vec<(&str, &str)> = packages
        .iter()
        .map(|package| {
            checked_source_pin(filing, package, "maintenance").map(|pin| (*package, pin))
        })
        .collect::<Result<_, _>>()?;
    MaintenanceIncidentPayload::new(
        &filing.source_project,
        &packages,
        MAINTENANCE_PROJECT,
        &filing.description,
    )
    .and_then(|payload| payload.with_cleanup())
    .and_then(|payload| payload.with_release_project(&release_project))
    .and_then(|payload| payload.with_source_revs(&pins))
    .map_err(|err| {
        format!(
            "cannot build the maintenance incident payload for {}: {err}",
            filing.source_project
        )
    })
}

fn file_maintenance_gitea(
    queue: &mut Queue,
    gateway: &dyn ObsGateway,
    entry: &QueueEntry,
    filing: &PendingFiling,
    lock_fresh: bool,
    dry_run: &DryRun,
) -> FileOutcome {
    let Some(owner) = &filing.gitea_owner else {
        return FileOutcome::Fatal {
            reason: format!(
                "maintenance-gitea filing for {} names no repo owner",
                entry.package
            ),
        };
    };
    let Some(repo) = &filing.gitea_repo else {
        return FileOutcome::Fatal {
            reason: format!(
                "maintenance-gitea filing for {} names no repo",
                entry.package
            ),
        };
    };
    let Some(head) = &filing.gitea_head else {
        return FileOutcome::Fatal {
            reason: format!(
                "maintenance-gitea filing for {} names no head branch",
                entry.package
            ),
        };
    };
    let Some(base) = &filing.gitea_base else {
        return FileOutcome::Fatal {
            reason: format!(
                "maintenance-gitea filing for {} names no base branch",
                entry.package
            ),
        };
    };
    let Some(title) = &filing.gitea_title else {
        return FileOutcome::Fatal {
            reason: format!(
                "maintenance-gitea filing for {} names no title",
                entry.package
            ),
        };
    };
    // The pool route: the stamp the worker bound must still open
    // (or update) a PR on this base; a moved stamp drops the filing
    // instead of opening a PR the gate no longer proves. Live
    // only: the filing itself is external, so dry-run never
    // reaches this bind (a shadow pool stamp would not prove a
    // live filing) and the filing reports Planned, not Stale.
    if dry_run.live() {
        if !record_pool_stamp_from_gate(queue, entry, base, dry_run) {
            return FileOutcome::Stale(format!(
                "the pool stamp no longer proves the maintenance PR on {base}"
            ));
        }
        let Some(input) = pool_gate_input(queue, entry, base, false) else {
            return FileOutcome::Stale(format!("no pool gate input on {base}"));
        };
        match pool_route(&input) {
            PoolRoute::Open | PoolRoute::Update => {}
            PoolRoute::NotReady {
                build_green,
                review_pass,
            } => {
                return FileOutcome::Stale(format!(
                    "pool gate not met on {base} (build_green={build_green}, review_pass={review_pass}, provenance={})",
                    input.provenance.label()
                ));
            }
            PoolRoute::Refused { reasons } => {
                return FileOutcome::Stale(format!(
                    "pool gate refused on {base} ({})",
                    reasons
                        .iter()
                        .map(crate::gates::PoolRefusal::as_str)
                        .collect::<Vec<_>>()
                        .join(", ")
                ));
            }
        }
    }
    let options = match PrCreateOptions::new(head, base, title) {
        Ok(options) => options,
        Err(err) => {
            return FileOutcome::Fatal {
                reason: format!(
                    "cannot build the pull-request options for {}: {err}",
                    entry.package
                ),
            };
        }
    };
    // The checked head pins the pull request: geectl refuses
    // when the fork branch moved past it instead of opening
    // the PR on an unchecked tree. No pin, no filing.
    let pin = match checked_head_pin(filing, &entry.package) {
        Ok(pin) => pin,
        Err(reason) => return FileOutcome::Fatal { reason },
    };
    let mut options = match options.with_expected_head_sha(pin) {
        Ok(options) => options,
        Err(err) => {
            return FileOutcome::Fatal {
                reason: format!(
                    "cannot pin the pull request for {} to the checked head: {err}",
                    entry.package
                ),
            };
        }
    };
    options.body = Some(filing.description.clone());
    let target = MaintenanceTarget::Gitea {
        owner: owner.clone(),
        repo: repo.clone(),
        options,
    };
    if let Err(reason) = record_filing_intent(queue, entry, filing, dry_run) {
        // The record runs before the POST: nothing was attempted,
        // so give back the attempt the lock take spent.
        restore_attempt_on_pre_failure(queue, entry, lock_fresh, dry_run);
        return FileOutcome::Retryable {
            reason,
            validator_refusal_rule: None,
            reached_post: false,
            unresolved: false,
        };
    }
    match post_error::post_once(|| {
        gateway
            .file_maintenance_update(&target, dry_run)
            .map_err(FilingError::from_error)
    }) {
        Ok(Some(submitted)) => FileOutcome::Filed(submitted_id(&submitted)),
        Ok(None) => FileOutcome::Planned,
        Err(err) => map_filing_error(
            err,
            &entry.package,
            "Gitea",
            "creating the maintenance pull request",
            "maintenance pull request",
            is_open_gitea_pr_duplicate,
        ),
    }
}

/// The filed id for the queue: the bare request number for an OBS
/// filing, the `gitea:owner/repo#number` handle for a pull request.
fn submitted_id(submitted: &Submitted) -> String {
    match &submitted.reference {
        PullRequestRef::Obs(id) => id.to_string(),
        PullRequestRef::Gitea { .. } => submitted.reference.to_string(),
    }
}

/// A filing error from a POST that was attempted: the only way to
/// obtain one is `post_once`, which runs the POST. A pre-POST failure
/// (a payload build, the filing-intent record) cannot produce one, so
/// `map_filing_error` can never read a pre-POST error as one that
/// reached the POST.
mod post_error {
    /// An error returned by a filing POST that was attempted.
    pub struct PostError<E>(E);

    impl<E> PostError<E> {
        /// The underlying error.
        pub fn error(&self) -> &E {
            &self.0
        }
    }

    /// Run one filing POST and wrap its error: the only way to obtain
    /// a `PostError`.
    pub fn post_once<T, E, F>(call: F) -> Result<T, PostError<E>>
    where
        F: FnOnce() -> Result<T, E>,
    {
        call().map_err(PostError)
    }
}

/// Map a filing error to the outcome: the one filing-error rule
/// the three filing arms read. It takes a `PostError`, which only
/// `post_once` can produce by running the POST, so the retryable it
/// returns always reached the POST. An auth error stops the whole run;
/// a filed-foreign-duplicate (the filing landed next to a foreign
/// open duplicate) and a filed-unchecked-head (the pull
/// request stands open on an unchecked tree) are FiledForeign,
/// never a retry — the arms
/// intercept it to record the exact filed id, so reaching the
/// map records none (the Gitea arm); a filed-unchecked-head
/// (the pull request stands open on an unchecked tree) is
/// FiledForeign, never a retry, recording no id; a duplicate (per
/// the arm's own matcher) is a duplicate; anything else is
/// retryable, carrying the validator refusal rule the filing error
/// named, if any. The per-arm duplicate matchers stay per-arm: the
/// submit 409, the incident AlreadyExists, and the Gitea 409 key on
/// different signals.
fn map_filing_error(
    err: post_error::PostError<FilingError>,
    package: &str,
    forge: &'static str,
    what: &str,
    duplicate_what: &str,
    duplicate_matcher: fn(&GeectlError) -> bool,
) -> FileOutcome {
    let err = err.error();
    if is_auth_error(&err.error) {
        return FileOutcome::AuthFailed {
            forge,
            unresolved: false,
        };
    }
    if is_filed_foreign_duplicate(&err.error) {
        // The arms intercept this before the map to reconcile
        // the exact filed id; reaching the map means no exact
        // lookup exists for the arm (Gitea), so no id records.
        return FileOutcome::FiledForeign {
            reason: format!(
                "{duplicate_what} filed for {package} but a foreign duplicate stands next to it: {}",
                err.error
            ),
            filed_id: None,
        };
    }
    if err.error.kind() == ErrorKind::FiledUncheckedHead {
        // The pinned filing created a pull request on a head
        // other than the checked commit and closing it failed:
        // it stands open on an unchecked tree, so this never
        // retries and never reads as filed — a human closes
        // it. The reason carries the geectl error, which names
        // the filed pull request; no id records, like the
        // Gitea filed-foreign arm.
        return FileOutcome::FiledForeign {
            reason: format!(
                "{duplicate_what} filed for {package} on an unchecked tree and stands open: {}",
                err.error
            ),
            filed_id: None,
        };
    }
    if duplicate_matcher(&err.error) {
        return FileOutcome::Duplicate {
            reason: format!("{duplicate_what} already open for {package}: {}", err.error),
        };
    }
    FileOutcome::Retryable {
        reason: format!("{what} for {package} failed: {}", err.error),
        validator_refusal_rule: err.validator_refusal_rule.clone(),
        reached_post: true,
        unresolved: post_failure_ambiguous(err),
    }
}

/// Whether a filing POST failure is ambiguous: the request may
/// have landed server-side before the failure surfaced.
/// Ambiguous failures retain the durable intent unresolved; the
/// next cycle reconciles exactly before any re-POST. The match
/// is exhaustive over geectl's kinds, so a new kind forces the
/// audit instead of silently reading as a proven refusal:
/// transport, timeout, 5xx, redirect, internal and TLS
/// failures surface after the request went out, and the
/// response-side kinds — an oversized or undecodable response,
/// a post-create search refusal — mean the filing may have
/// landed while its answer could not be read, and a
/// filed-unchecked-head stands open on an unchecked tree.
/// Everything else
/// is a proven refusal or a local failure that never reached
/// the POST: a validator refusal, auth, duplicate, invalid
/// input, rate limit or permission refusal proves nothing
/// landed.
fn post_failure_ambiguous(err: &FilingError) -> bool {
    if err.validator_refusal_rule.is_some() {
        return false;
    }
    match err.error.kind() {
        ErrorKind::NetworkError
        | ErrorKind::Timeout
        | ErrorKind::ServerError
        | ErrorKind::Redirect
        | ErrorKind::InternalError
        | ErrorKind::TlsError
        | ErrorKind::ContentTooLarge
        | ErrorKind::UndecodableContent
        | ErrorKind::UnsupportedContentEncoding
        | ErrorKind::ResultLimitExceeded
        | ErrorKind::SearchTooBroad
        | ErrorKind::FiledUncheckedHead => true,
        ErrorKind::NotFound
        | ErrorKind::AuthFailed
        | ErrorKind::InvalidInput
        | ErrorKind::UnsupportedFlagForBackend
        | ErrorKind::AlreadyExists
        | ErrorKind::FiledForeignDuplicate
        | ErrorKind::ConfigError
        | ErrorKind::MissingCredentials
        | ErrorKind::RateLimited
        | ErrorKind::CredentialsNotForwarded
        | ErrorKind::ValidationFailed
        | ErrorKind::BuildFailed
        | ErrorKind::BuildTimeout
        | ErrorKind::BuildInProgress
        | ErrorKind::UntrustedProject
        | ErrorKind::MultibuildFlavorRequired
        | ErrorKind::UnsupportedArch
        | ErrorKind::UnsupportedOs
        | ErrorKind::ImageUnavailable
        | ErrorKind::CgroupUnavailable
        | ErrorKind::ProcfsUnavailable
        | ErrorKind::CacheCorrupt
        | ErrorKind::BuildRootInUse
        | ErrorKind::NotAGeectlBuildRoot
        | ErrorKind::ServiceFailed
        | ErrorKind::SpecCleanerFailed
        | ErrorKind::PrecheckinFailed
        | ErrorKind::PrecheckinNotIdempotent
        | ErrorKind::WorkingCopyNotFound
        | ErrorKind::WorkingCopyOutdated
        | ErrorKind::WorkingCopyInconsistent
        | ErrorKind::ProjectMetaChanged
        | ErrorKind::PrePushCheckFailed
        | ErrorKind::FileConflict
        | ErrorKind::NothingToCommit
        | ErrorKind::CommitInputsChanged
        | ErrorKind::NoGit
        | ErrorKind::TooManyRepositories
        | ErrorKind::MaintainedProductWrite
        | ErrorKind::ScmsyncFedTarget
        | ErrorKind::DevelProjectWrite => false,
    }
}

/// The outcome of a failed branch-tree re-read, shared by the
/// stamp check and the post-parity pin bracket so both
/// revision checks handle the same failure the same way: an
/// auth failure names the forge the filing's tree was read
/// from (the Gitea arm's re-read ran against Gitea, so its
/// auth outcome names the Gitea token, not OBS); a missing
/// tree is stale, not retryable — the branch is gone
/// (deleted branch project or fork branch) and the worker
/// rebuilds it next cycle instead of deferring it hourly
/// forever; anything else defers pre-POST with the attempt
/// the lock take spent restored. Every arm releases the
/// filing lock first.
fn tree_reread_failure(
    queue: &mut Queue,
    entry: &QueueEntry,
    filing: &PendingFiling,
    err: GeectlError,
    lock_fresh: bool,
    dry_run: &DryRun,
) -> FileOutcome {
    let _ = queue.unlock_entry_for(&entry.package, &entry.instance, dry_run);
    if is_auth_error(&err) {
        let forge = if filing.kind.as_str() == "maintenance-gitea" {
            "Gitea"
        } else {
            "OBS"
        };
        return FileOutcome::AuthFailed {
            forge,
            unresolved: false,
        };
    }
    if err.kind() == ErrorKind::NotFound {
        return FileOutcome::Stale(format!("the branch tree is gone: {err}"));
    }
    restore_attempt_on_pre_failure(queue, entry, lock_fresh, dry_run);
    FileOutcome::Retryable {
        reason: format!(
            "cannot re-read the branch tree for {}: {err}",
            entry.package
        ),
        validator_refusal_rule: None,
        reached_post: false,
        unresolved: false,
    }
}

/// Give back the attempt the lock take spent, when the filing
/// failed before anything was attempted: the one pre-failure
/// restore the filing arms read. The record (and the open-SR
/// check) runs before the POST, so a failure there attempted
/// nothing.
fn restore_attempt_on_pre_failure(
    queue: &mut Queue,
    entry: &QueueEntry,
    lock_fresh: bool,
    dry_run: &DryRun,
) {
    if lock_fresh {
        let _ = queue.unspend_attempt_for(&entry.package, &entry.instance, dry_run);
    }
}

/// An authentication failure stops the whole run: every further
/// filing would fail the same way, and the token needs a human.
fn is_auth_error(err: &GeectlError) -> bool {
    err.kind() == ErrorKind::AuthFailed
}

/// geectl's filed-foreign-duplicate: the filing landed, but a
/// foreign open duplicate stands next to it for the same hop.
/// The kind alone is the signal — the filing already happened,
/// so this never retries and never reads as a failure.
fn is_filed_foreign_duplicate(err: &GeectlError) -> bool {
    err.kind() == ErrorKind::FiledForeignDuplicate
}

/// A 409 from the submit create is the open-SR dedup refusal: the
/// server already holds a submit for this package. The kind alone
/// is not enough — a 409 whose message says nothing about an
/// existing request is a retryable failure, not a duplicate.
/// The wording anchor reads the error's context, not its Display:
/// Display always carries the kind message ("the resource already
/// exists"), so matching on it would call every AlreadyExists a
/// duplicate.
fn is_open_submit_duplicate(err: &GeectlError) -> bool {
    err.kind() == ErrorKind::AlreadyExists && err.context.contains("already exists")
}

/// The filing-time foreign-open refusal from geectl's
/// `SrFiling::file_forward` guard: a foreign forward opened
/// between the evaluation and the POST. It arrives as
/// AlreadyExists with the guard's wording ("already exists for
/// the same hop"). The wording anchor reads the error's context,
/// not its Display: Display always carries the kind message, so the
/// anchor is what separates it from a submit duplicate, which shares
/// the kind. Any other kind, or an AlreadyExists without the guard
/// wording, is not this refusal.
fn is_foreign_open_forward(err: &GeectlError) -> bool {
    err.kind() == ErrorKind::AlreadyExists
        && err.context.contains("already exists for the same hop")
}

/// The maintenance-incident dedup refusal arrives as
/// AlreadyExists with the incident guard's wording ("an open
/// maintenance_incident request already targets ...; not filing
/// a duplicate"). The kind alone is not enough: the OBS arm
/// passes every error from the whole `file_maintenance_update`
/// call here, so a generic 409 with no evidence of an open
/// incident would otherwise read as an existing incident and
/// escalate instead of retrying. The wording anchor reads the
/// error's context, where the guard wording lives.
fn is_open_maintenance_incident_duplicate(err: &GeectlError) -> bool {
    err.kind() == ErrorKind::AlreadyExists
        && err
            .context
            .contains("an open maintenance_incident request already targets")
}

/// A 409 from the Gitea pull-request create is the open-PR dedup
/// refusal: a pull request already exists for the head branch.
/// The wording anchor reads the error's context, not its Display:
/// Display always carries the kind message ("the resource already
/// exists"), so matching on it would call every AlreadyExists a
/// Gitea duplicate — including the maintenance-incident wording.
fn is_open_gitea_pr_duplicate(err: &GeectlError) -> bool {
    err.kind() == ErrorKind::AlreadyExists && err.context.contains("already exists")
}

// --- Forward evaluation ---

/// The review-record fields the forward evaluation needs, copied
/// out before the evaluation mutates the queue.
struct ForwardCandidate {
    instance: String,
    reference: String,
    package: String,
    factory_package: String,
    mapping: MappingCheck,
    devel_project: String,
    binding_head: Option<String>,
    fingerprint: String,
    hold: bool,
    approver: Option<String>,
    review_id: Option<String>,
    snapshot: Option<String>,
    head: Option<String>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum MappingCheck {
    Unconfirmed,
    Confirmed,
    WrongDevel,
}

enum ForwardMapping {
    WrongDevel,
    Resolved,
    Ambiguous,
    Unresolved,
}

impl ForwardCandidate {
    // Scope may veto a destination, never choose one or hide ambiguity.
    fn resolve_destination(
        &mut self,
        queue: &Queue,
        reviews: &ReviewIndex,
        gateway: &dyn ObsGateway,
    ) -> Result<ForwardMapping, GeectlError> {
        let names = gateway.factory_packages_for_devel(&self.devel_project, &self.package)?;
        if names.len() > 1 {
            return Ok(ForwardMapping::Ambiguous);
        }
        let alias = names.first().filter(|name| **name != self.package);
        let primary = match gateway.devel_project(FACTORY_PROJECT, &self.package) {
            Err(err) if err.kind() == ErrorKind::NotFound && alias.is_some() => None,
            result => result?,
        };
        if let Some(name) = alias {
            if primary.is_some() && self.matches_devel(&self.package, primary.as_ref()) {
                return Ok(ForwardMapping::Ambiguous);
            }
            let mapping = gateway.devel_project(FACTORY_PROJECT, name)?;
            if !self.matches_devel(name, mapping.as_ref()) {
                return Ok(ForwardMapping::Unresolved);
            }
            self.factory_package.clone_from(name);
            self.mapping = MappingCheck::Confirmed;
        } else {
            let previously_renamed = reviews
                .get(queue, &self.instance, &self.reference)
                .is_some_and(|r| {
                    r.testing_factory_package
                        .iter()
                        .chain(&r.forward_factory_package)
                        .any(|name| name != &self.package)
                });
            if !self.matches_devel(&self.package, primary.as_ref()) {
                if !names.is_empty() || previously_renamed {
                    return Ok(ForwardMapping::Unresolved);
                }
                self.mapping = MappingCheck::WrongDevel;
                return Ok(ForwardMapping::WrongDevel);
            }
            if primary.is_none() && (!names.is_empty() || previously_renamed) {
                return Ok(ForwardMapping::Unresolved);
            }
            if primary.is_some() {
                self.mapping = MappingCheck::Confirmed;
            }
        }
        Ok(ForwardMapping::Resolved)
    }

    fn matches_devel(&self, factory: &str, mapping: Option<&(String, String)>) -> bool {
        match mapping {
            Some((project, package)) => project == &self.devel_project && package == &self.package,
            None => self.mapping == MappingCheck::Unconfirmed && factory == self.package,
        }
    }
}

/// The outcome of evaluating one forward candidate.
enum ForwardOutcome {
    /// The forward was filed, with the filed SR id.
    Filed(String),
    /// Dry-run: the forward was planned, nothing was filed.
    Planned,
    /// Evaluated, nothing to file or ask this cycle (waited, held,
    /// or nothing).
    Done,
    /// The verdict asks a human: the record was escalated, with the
    /// escalation reason.
    Asked(String),
    /// The filing could not be built or the server already holds
    /// the request: the record was escalated, with the reason.
    /// Counts as skipped for the filed tally — nothing was filed.
    Escalated(String),
    /// Skipped, with the reason: the read or filing failed and the
    /// candidate waits out its retry.
    Skipped(String),
    /// The daily SR cap is reached: no retry is set — the next
    /// cycle retries once the cap resets. A separate variant from
    /// `Skipped`, so cap exhaustion reads apart from hour
    /// deferrals in the counts instead of hiding inside them.
    CapStopped(String),
    /// Authentication failed: stop the forward evaluations.
    AuthFailed,
}

/// True when the record's waits let its forward be evaluated now:
/// no wait, or a parseable wait already past. A self-filed record
/// cools down for a day before its forward is evaluated again, and a
/// deferred record waits out its retry — and an unreadable wait holds
/// the forward back (see `still_waiting`). The unreadable case warns
/// loudly, naming the record, the field, and the value — and the
/// remedy where the record names a package to clear; a record with
/// no package binding has no clear-backoff invocation, and the
/// warning says so. The forward stays stuck until an operator clears
/// the corrupt wait.
fn forward_waits_ready(record: &ReviewRecord, now: u64) -> bool {
    let mut ready = true;
    for (field, value) in [
        ("cooldown_until", record.cooldown_until.as_deref()),
        (
            "submitter_retry_after",
            record.submitter_retry_after.as_deref(),
        ),
    ] {
        if crate::queue::unreadable_wait(value) {
            crate::review_queue::warn_unreadable_wait(record, field, value);
            ready = false;
        }
    }
    ready
        && !crate::queue::still_waiting(record.cooldown_until.as_deref(), now)
        && !crate::queue::still_waiting(record.submitter_retry_after.as_deref(), now)
}

/// The forward candidates for one instance: the own-change
/// review records on the instance whose forward the submitter
/// evaluates this cycle — open, triaged or actioned, out of
/// cooldown and out of retry. Shared by the forward evaluation
/// and the direct filings' stranded re-check: both judge the same
/// candidates from the same live state.
/// The instances with forward candidates this cycle, in
/// first-seen review order: the forward evaluation judges every
/// instance's candidates, each through its own gateway, instead
/// of only the filing instance's.
fn forward_candidate_instances(queue: &Queue, now: u64) -> Vec<String> {
    let mut instances = Vec::new();
    for record in queue.reviews() {
        if !instances.contains(&record.instance)
            && !forward_candidates(queue, &record.instance, now).is_empty()
        {
            instances.push(record.instance.clone());
        }
    }
    instances
}

// Scope previews include deferred forwards even while their retry clocks run.
pub(crate) fn forward_source(record: &ReviewRecord) -> Option<(&str, &str)> {
    if !matches!(record.status.as_str(), "open" | "triaged" | "actioned") {
        return None;
    }
    forward_source_any_status(record)
}

/// The forward source regardless of record status: an escalated
/// record can clear its escalation on refresh and a terminal
/// one can reopen, so scope preview must surface both before
/// they become forward-eligible again.
pub(crate) fn forward_source_any_status(record: &ReviewRecord) -> Option<(&str, &str)> {
    if record.backend != "obs" || record.verdict_role != "own-change" {
        return None;
    }
    split_repository(ForgeKind::Obs, &record.binding.as_ref()?.target_repository)
}

fn forward_candidates(queue: &Queue, instance: &str, now: u64) -> Vec<ForwardCandidate> {
    queue
        .reviews()
        .iter()
        .filter(|record| record.instance == instance)
        .filter_map(|record| {
            let (devel_project, devel_package) = forward_source(record)?;
            if !forward_waits_ready(record, now) {
                return None;
            }
            let binding = record.binding.as_ref()?;
            Some(ForwardCandidate {
                instance: record.instance.clone(),
                reference: record.reference.clone(),
                package: devel_package.to_string(),
                factory_package: devel_package.to_string(),
                mapping: MappingCheck::Unconfirmed,
                devel_project: devel_project.to_string(),
                binding_head: binding.source_commit.clone(),
                fingerprint: record.forward_fingerprint(),
                hold: record.hold,
                approver: record.approval_approver.clone(),
                review_id: record.approval_review_id.clone(),
                snapshot: record.approval_snapshot.clone(),
                head: record.approval_head.clone(),
            })
        })
        .collect()
}

/// The live forward decision for one candidate, from fresh OBS
/// reads, plus the record's original request for filing: `Ok(Some)`
/// when the state decides, `Ok(None)` when it is genuinely
/// undecidable, `Err` when a read failed. Shared by the forward
/// evaluation and the direct filings' stranded re-check: both judge
/// the same live state, and neither stamps a verdict over an
/// undecidable state or a failed read — the caller defers the
/// candidate and the recorded verdict stands.
fn decide_forward_live(
    gateway: &dyn ObsGateway,
    candidate: &ForwardCandidate,
    acting_login: &str,
    downgrade_overrides: &[DowngradeOverride],
) -> Result<Option<(ForwardDecision, Request, String)>, GeectlError> {
    let Some(read) = build_forward_input(gateway, candidate, acting_login, downgrade_overrides)?
    else {
        return Ok(None);
    };
    let proof = ForwardProof {
        approver: candidate.approver.clone(),
        review_id: candidate.review_id.clone(),
        snapshot: candidate.snapshot.clone(),
        head: candidate.head.clone(),
    };
    let decision = evaluate_forward(
        &read.input,
        &proof,
        &candidate.fingerprint,
        &candidate.binding_head.clone().unwrap_or_default(),
        acting_login,
    );
    Ok(Some((decision, read.original, read.factory_package)))
}

/// The pre-filing build judgement for one pending direct
/// filing: it may file, it defers hourly, or it escalates.
/// Deferral is for evidence that can settle or change — a
/// build in flight, a regression or undetermined cell a
/// determination may resolve, a transient read. Escalation
/// is for a deterministic gap no retry heals: a maintenance
/// candidate whose specified-repository definition drifted
/// or was never there, a filing naming no candidate project
/// or no release baseline, an unknown filing kind.
enum CandidateParity {
    Pass,
    Defer(String),
    Escalate(String),
}

/// The release project a maintenance filing's specified
/// repository and baseline derive from, or the escalation
/// reason when the entry target names none. The entry target's
/// maintenance route decides it — the update project on the
/// OBS arm, the Leap project itself on the Gitea arm — never
/// the filing: a named `target_releaseproject` that differs
/// from the entry-derived project escalates instead of driving
/// the definition re-verification and the 1:1 baseline from a
/// self-consistent wrong baseline, a filing kind that does not
/// match the entry target's route escalates the same way, and
/// an unknown kind escalates here, the same outcome the
/// dispatch gives it, instead of judging cells against a
/// guessed baseline. The OBS filing must name the derived
/// project (production filings carry it); the Gitea filing
/// carries none and derives it.
fn maintenance_release_project(
    entry: &QueueEntry,
    filing: &PendingFiling,
) -> Result<String, String> {
    let (expected, route_kind) = match entry.target.maintenance_route() {
        MaintenanceRoute::Obs { update_project } => (update_project, "maintenance-obs"),
        MaintenanceRoute::Gitea => (entry.target.obs_project(), "maintenance-gitea"),
        MaintenanceRoute::NotMaintained => {
            return Err(format!(
                "candidate build parity escalates filing for {}: {} filing entry target {} names no Leap baseline project; determination required",
                entry.package, filing.kind, entry.target
            ));
        }
    };
    if filing.kind != route_kind {
        return Err(match filing.kind.as_str() {
            "maintenance-obs" | "maintenance-gitea" => format!(
                "candidate build parity escalates filing for {}: {} filing does not match entry target {} maintenance route ({route_kind}); determination required",
                entry.package, filing.kind, entry.target
            ),
            other => format!(
                "candidate build parity escalates filing for {}: unknown pending filing kind {other:?}; determination required",
                entry.package
            ),
        });
    }
    match filing
        .target_releaseproject
        .as_deref()
        .filter(|project| !project.is_empty())
    {
        Some(named) if named != expected => Err(format!(
            "candidate build parity escalates filing for {}: filing names target release project {named} but entry target {} derives {expected}; the named project does not override the entry baseline; determination required",
            entry.package, entry.target
        )),
        Some(_) => Ok(expected),
        None if route_kind == "maintenance-obs" => Err(format!(
            "candidate build parity escalates filing for {}: maintenance-obs filing names no target release project: no specified repository or baseline to verify against; determination required",
            entry.package
        )),
        None => Ok(expected),
    }
}

/// The pre-filing build judgement for a pending direct
/// filing: [`CandidateParity::Pass`] when it may file,
/// `Defer` when it must wait, `Escalate` on a deterministic
/// gap, `Err` when a matrix or definition cannot be read
/// (auth stops the run; a candidate read failure defers
/// through the caller). The filing kind decides the
/// validation context at the shared layer
/// ([`ValidationContext::for_filing_kind`]):
///
/// * `submit` (devel): parity per cell over the judged
///   subset, multibuild flavors included. The candidate is
///   the filing's source project package, the baseline the
///   target project package of the same name. NoAnswer and an
///   unread baseline never file: a candidate with no in-scope
///   cells, or a baseline matrix that cannot be read (auth
///   aside), defers undetermined — the exact-tree gate stamp
///   proves the tree, never that the candidate builds where
///   the previous version did. No repository definition is re-verified
///   here: a devel branch project carries no specified
///   repository contract — its judged repositories are
///   copied shapes with legitimate path variants, and the
///   devel model is the parity subset over the gate stamp,
///   not an exact-definition 1:1 comparison.
/// * Every maintenance kind, `maintenance-gitea` and unknown
///   kinds included: 100% 1:1 old/new across every arch, cell
///   and multibuild flavor of the specified repository, exact
///   same settled build status, zero regression — no subset
///   sampling, and equality of unsettled cells is no
///   evidence. Every source package judges; no source package
///   at all escalates. The release project names the
///   specified repository (the project name with `:` folded
///   to `_`, [`specified_repository`]) and the baseline
///   project; the candidate is the branch package carrying
///   the repository suffix in the specified repository, the
///   baseline the release project's plain package building
///   in that project's `standard` repository — the two
///   exact shapes are one maintenance cell at the shared
///   scope layer, and an alias spelling on either side earns
///   no credit: its definition was never verified.
///   Before any cell judges, the candidate project's
///   specified-repository definition is re-verified at
///   filing time against the release project's `standard`
///   ([`verify_specified_repository`], every definition
///   field): the worker verified it when the run finished,
///   but a definition drifted since — path repointed, arch
///   set changed, a download or release target added — with
///   already-settled equal cells is wrong-baseline evidence,
///   and a legacy pending filing whose candidate never got
///   the repository (or carries only `standard`) has no
///   specified-repository evidence at all. Both escalate
///   naming the gap instead of filing or deferring
///   undetermined hourly forever. Auth reading the
///   definition stops the run; a transient read defers. A
///   filing naming no candidate source project, and a
///   maintenance filing naming no release baseline, escalate
///   the same way. The exact-tree gate stamp alone never
///   files a maintenance update.
fn candidate_parity(
    gateway: &dyn ObsGateway,
    entry: &QueueEntry,
    filing: &PendingFiling,
) -> Result<CandidateParity, GeectlError> {
    match ValidationContext::for_filing_kind(&filing.kind) {
        ValidationContext::Devel => {
            if filing.source_packages.is_empty() {
                return Ok(CandidateParity::Escalate(format!(
                    "candidate build parity escalates filing for {}: devel parity undetermined: no source package names candidate build evidence; determination required",
                    entry.package
                )));
            }
            for package in &filing.source_packages {
                if let Some(reason) = candidate_package_parity(gateway, entry, filing, package)? {
                    return Ok(CandidateParity::Defer(reason));
                }
            }
            Ok(CandidateParity::Pass)
        }
        ValidationContext::Maintenance => {
            if filing.source_packages.is_empty() {
                return Ok(CandidateParity::Escalate(format!(
                    "candidate build parity escalates filing for {}: maintenance 1:1 undetermined: no source package names candidate build evidence; determination required",
                    entry.package
                )));
            }
            let release_project = match maintenance_release_project(entry, filing) {
                Ok(project) => project,
                Err(reason) => return Ok(CandidateParity::Escalate(reason)),
            };
            if filing.source_project.is_empty() {
                return Ok(CandidateParity::Escalate(format!(
                    "candidate build parity escalates filing for {}: maintenance 1:1 undetermined: missing candidate build evidence: the filing names no candidate source project, so no specified repository {} can be verified; determination required",
                    entry.package,
                    specified_repository(&release_project)
                )));
            }
            // Re-verify the definition at filing time, before
            // the cells: settled equal cells under a drifted
            // or missing definition are not 1:1 evidence.
            match verify_specified_repository(gateway, &filing.source_project, &release_project) {
                Ok(()) => {}
                Err(err) if is_auth_error(&err) => return Err(err),
                Err(err) if matches!(err.kind(), ErrorKind::InvalidInput | ErrorKind::NotFound) => {
                    return Ok(CandidateParity::Escalate(format!(
                        "candidate build parity escalates filing for {}: specified-repository definition verification failed at filing time: {err}",
                        entry.package
                    )));
                }
                Err(err) => {
                    return Ok(CandidateParity::Defer(format!(
                        "candidate build parity defers filing for {}: specified-repository definition could not be read ({err}); determination required",
                        entry.package
                    )));
                }
            }
            for package in &filing.source_packages {
                if let Some(reason) =
                    maintenance_package_parity(gateway, entry, filing, package, &release_project)?
                {
                    return Ok(CandidateParity::Defer(reason));
                }
            }
            Ok(CandidateParity::Pass)
        }
    }
}

/// One source package's devel parity judgement; see
/// [`candidate_parity`] for the two validation contexts.
fn candidate_package_parity(
    gateway: &dyn ObsGateway,
    entry: &QueueEntry,
    filing: &PendingFiling,
    package: &str,
) -> Result<Option<String>, GeectlError> {
    let candidate = BuildMatrix::new(
        filing.source_project.clone(),
        gateway.build_results(&filing.source_project, package)?,
    );
    // The baseline reads like the maintenance leg: auth stops
    // the run, any other read failure is undetermined, never a
    // pass on the candidate alone.
    let baseline = match gateway.build_results(&filing.target_project, package) {
        Ok(results) => BuildMatrix::new(filing.target_project.clone(), results),
        Err(err) if is_auth_error(&err) => return Err(err),
        Err(err) => {
            return Ok(Some(format!(
                "candidate build parity defers filing for {}: devel parity undetermined for {package}: baseline build evidence could not be read ({err}); determination required",
                entry.package
            )));
        }
    };
    let (verdict, reason) = judge_build_parity(
        &candidate,
        Some(&baseline),
        package,
        entry.wait.as_ref(),
        now_unix(),
    );
    Ok(match verdict {
        BuildWaitVerdict::Green => None,
        // NoAnswer never files: no judged candidate cell is no
        // build evidence, whatever the gate stamp proved.
        _ => Some(format!(
            "candidate build parity defers filing for {}: {reason}",
            entry.package
        )),
    })
}

/// One source package's maintenance 1:1 judgement; see
/// [`candidate_parity`] for the baseline derivation, the
/// filing-time definition re-verification that runs before
/// this, and the missing-evidence escalations.
fn maintenance_package_parity(
    gateway: &dyn ObsGateway,
    entry: &QueueEntry,
    filing: &PendingFiling,
    package: &str,
    release_project: &str,
) -> Result<Option<String>, GeectlError> {
    let repository = specified_repository(release_project);
    let baseline_package = package
        .strip_suffix(&format!(".{repository}"))
        .or_else(|| {
            entry
                .target
                .leap_version()
                .and_then(|version| package.strip_suffix(&format!(".{version}")))
        })
        .unwrap_or(package)
        .to_string();
    // The baseline reads first: auth stops the run, any other
    // read failure is undetermined, never a pass.
    let baseline = match gateway.build_results(release_project, &baseline_package) {
        Ok(results) => BuildMatrix::new(release_project.to_string(), results),
        Err(err) if is_auth_error(&err) => return Err(err),
        Err(err) => {
            return Ok(Some(format!(
                "candidate build parity defers filing for {}: maintenance 1:1 undetermined for {package}: baseline build evidence could not be read ({err}); determination required",
                entry.package
            )));
        }
    };
    let candidate = BuildMatrix::new(
        filing.source_project.clone(),
        gateway.build_results(&filing.source_project, package)?,
    );
    let (verdict, reason) = judge_maintenance(
        &candidate,
        Some(&baseline),
        package,
        &baseline_package,
        Some(&repository),
    );
    Ok(match verdict {
        BuildWaitVerdict::Green => None,
        _ => Some(format!(
            "candidate build parity defers filing for {}: {reason}",
            entry.package
        )),
    })
}

/// The stranded/landed re-check for a pending direct filing:
/// `Ok(Some(reason))` when the filing must not be filed this
/// cycle, `Ok(None)` when both legs pass, `Err` when a leg cannot
/// be read. The landed leg reads the devel version live: devel
/// already at the entry's upstream version means the update
/// already landed. The stranded leg re-evaluates the forward
/// candidates for the entry's package live: a DUE forward strands
/// the direct filing for the forward to file instead. Candidates
/// match by the entry's package or its devel package, like the
/// gate's target match — a renamed devel package strands under
/// its own name. `gateway` is the entry's resolved view (the
/// caller resolves it before the lock take), so both legs read
/// through that view and the stranded leg's login is the view's
/// own: a view with no proven login cannot judge the leg, so
/// the filing defers instead of filing under an unproven
/// identity or judging under another instance's. Without an
/// instance on the entry or a filing instance to fall back to,
/// no forward is evaluated, so the stranded leg abstains and
/// only the landed leg judges.
fn stranded_or_landed(
    queue: &Queue,
    gateway: &dyn ObsGateway,
    downgrade_overrides: &[DowngradeOverride],
    entry: &QueueEntry,
    filing_instance: Option<&str>,
) -> Result<Option<String>, GeectlError> {
    // Landed: devel already at or past the entry's upstream
    // version (EVR >=, the shared landed predicate). A 404 is
    // a fact (the package is not in devel yet), never an
    // error — like the gate's landed leg.
    match gateway.devel_version(&entry.package) {
        Ok(version) => {
            if let Some(version) = version.as_deref()
                && landed_at_or_past(version, &entry.upstream_version)
            {
                return Ok(Some(format!(
                    "devel is already at {version} for {} (candidate {})",
                    entry.package, entry.upstream_version
                )));
            }
        }
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    // The stranded leg judges the entry's own instance's
    // candidates: an unlabeled entry falls back to the filing
    // instance, and with neither the leg abstains.
    let instance = if entry.instance.is_empty() {
        filing_instance
    } else {
        Some(entry.instance.as_str())
    };
    let Some(instance) = instance else {
        return Ok(None);
    };
    let acting_login = require_acting_login(gateway, "the stranded-forward leg")?;
    let now = now_unix();
    let candidates = forward_candidates(queue, instance, now);
    if candidates.is_empty() {
        return Ok(None);
    }
    // The stranded leg reads the entry's devel project on
    // openSUSE:Factory: a view for another instance has no
    // Factory target, so its devel lookup would error and the
    // direct filing would defer forever. Only the landed leg
    // above judges there; the stranded leg abstains.
    if !forward_target_supported(gateway, &entry.instance) {
        return Ok(None);
    }
    // An explicit devel mapping supersedes a same-named candidate.
    let devel = gateway.devel_project(FACTORY_PROJECT, &entry.package)?;
    let reviews = ReviewIndex::prepare(queue);
    for mut candidate in candidates {
        if !candidate.matches_devel(&entry.package, devel.as_ref()) {
            continue;
        }
        if !matches!(
            candidate.resolve_destination(queue, &reviews, gateway)?,
            ForwardMapping::Resolved
        ) || candidate.factory_package != entry.package
        {
            continue;
        }
        // Undecidable this cycle: the forward evaluation defers
        // it and re-evaluates next cycle; the direct filing is not
        // held on a state nobody can judge.
        if let Some((decision, _, _)) =
            decide_forward_live(gateway, &candidate, &acting_login, downgrade_overrides)?
            && decision.verdict == ForwardVerdict::Due
        {
            return Ok(Some(format!("a forward for {} is due", entry.package)));
        }
    }
    Ok(None)
}

/// Whether this instance can be forwarded at all: a forward
/// files to openSUSE:Factory, which exists only on the
/// openSUSE instance. The resolved URL decides, never the
/// alias — two instances can share an alias on different
/// URLs. An unresolvable instance keeps the existing
/// escalate path instead of being silently dropped, so a
/// resolve failure answers supported here.
fn forward_target_supported(gateway: &dyn ObsGateway, instance: &str) -> bool {
    match gateway.resolve_instance(instance) {
        Ok(resolved) => {
            geectl::auth::same_api_url(&resolved.url, geectl::obs::OBS_API_BASE).unwrap_or(false)
        }
        Err(_) => true,
    }
}

/// Whether the testing hold releases this forward on the
/// package's graduation: the forward half of the direct
/// leg's graduation exemption — a graduated package files live
/// in a testing run — with the same declined-tree carve-out: a
/// decline recorded for this forward holds it even for a
/// graduated package. The entry is found through the record's
/// forward package; a package with no queue entry has no
/// graduation to consult, so the hold applies.
fn forward_released_by_graduation(
    queue: &Queue,
    entries: &EntryIndex,
    record: &ReviewRecord,
    filing_instance: Option<&str>,
) -> bool {
    if record.testing_mapping_hold {
        return false;
    }
    let Some(package) = record.forward_package() else {
        return false;
    };
    // The graduation belongs to the record's own instance: a
    // bare-package lookup would release a tagged forward on
    // another instance's graduation. An untagged record belongs
    // to the filing instance, so it falls back to the unlabeled
    // entry only when the record's instance IS the filing
    // instance — the same entry the filing instance's own work
    // carries. A record labeled anything else never falls back:
    // another instance's graduation must not release it. With
    // no filing instance known, `default` is the fallback, as
    // before: the literal was the filing instance then.
    let entry = entries.get(queue, package, &record.instance).or_else(|| {
        if record.instance == filing_instance.unwrap_or("default") {
            entries.get(queue, package, "")
        } else {
            None
        }
    });
    let Some(entry) = entry else {
        return false;
    };
    graduation_releases(entry.testing_graduated, record.testing_review_declined())
}

fn all_forward_candidates(queue: &Queue) -> Vec<ForwardCandidate> {
    let now = now_unix();
    forward_candidate_instances(queue, now)
        .into_iter()
        .flat_map(|instance| forward_candidates(queue, &instance, now))
        .collect()
}

/// The membership facts `hold_unresolved_forward` reads,
/// prepared once per run, so the per-candidate check is O(1)
/// and never scans the membership or the configured list.
/// Each fact is about a bare name — non-empty, no slash —
/// because the bound package a forward resolves through is a
/// bare package name: an empty or slash-containing name is
/// never eligible, the same shape `repository_in_scope`
/// refuses for a bound package.
struct ForwardMembershipFacts {
    /// Some member name is bare and unexcluded.
    has_bare_unexcluded_member: bool,
    /// Some configured package is both a member and bare and
    /// unexcluded, so the package list names it.
    has_bare_unexcluded_member_package: bool,
    /// Some configured package is bare and unexcluded, so the
    /// package list names it.
    has_bare_unexcluded_configured_package: bool,
}

impl ForwardMembershipFacts {
    fn prepare(
        config: &Config,
        scope: &crate::config::PreparedWatchScope,
        membership: Option<&std::collections::BTreeSet<String>>,
    ) -> Self {
        let bare_unexcluded =
            |name: &str| !name.is_empty() && !name.contains('/') && !scope.excludes_name(name);
        Self {
            has_bare_unexcluded_member: membership
                .is_some_and(|names| names.iter().any(|name| bare_unexcluded(name))),
            has_bare_unexcluded_member_package: membership.is_some_and(|names| {
                config
                    .packages
                    .iter()
                    .any(|name| names.contains(name) && bare_unexcluded(name))
            }),
            has_bare_unexcluded_configured_package: config
                .packages
                .iter()
                .any(|name| bare_unexcluded(name)),
        }
    }
}

/// Whether any name an unresolved forward could resolve to
/// is eligible. Judged independently of whether a testing
/// hold is written beside it, so a Live -> Testing flip
/// landing during mapping still records the eligibility
/// decision the exit sweep reads.
fn unresolved_forward_eligible_any(
    scope: &crate::config::PreparedWatchScope,
    facts: &ForwardMembershipFacts,
    target: &str,
    membership: Option<&std::collections::BTreeSet<String>>,
) -> bool {
    // A name is eligible when the prepared scope admits the
    // target with it as the bound package
    // (`repository_in_scope(target, Some(name))`): the target
    // names an unexcluded package, the name is bare and
    // unexcluded, and the package list is empty, names the
    // target, or names the name. Decided from the prepared
    // facts: a bare configured package is named by the list
    // itself, so with no membership a bare unexcluded
    // configured package is eligible whatever the list names
    // besides; with a membership, a list that is empty or
    // names the target admits any bare unexcluded member,
    // and any other list admits only a member it names.
    scope.repository_target_admissible(target)
        && match membership {
            None => {
                scope.packages_empty()
                    || scope.packages_contain(target)
                    || facts.has_bare_unexcluded_configured_package
            }
            Some(_) if scope.packages_empty() || scope.packages_contain(target) => {
                facts.has_bare_unexcluded_member
            }
            Some(_) => facts.has_bare_unexcluded_member_package,
        }
}

fn hold_unresolved_forward(
    record: &mut ReviewRecord,
    scope: &crate::config::PreparedWatchScope,
    facts: &ForwardMembershipFacts,
    target: &str,
    membership: Option<&std::collections::BTreeSet<String>>,
) {
    if unresolved_forward_eligible_any(scope, facts, target, membership) {
        record.testing_mapping_hold = true;
    }
}

/// The one testing-hold partition for forward candidates,
/// shared by an initial testing run and a Live -> Testing
/// flip between candidates: bind every candidate's resolved
/// destination, decide the graduation release from the
/// pre-hold state, record the hold (or its refusal) on the
/// rest, and commit destination and hold in one save.
/// Returns the graduation-released candidates, which keep
/// evaluating under testing; a graduated forward never takes
/// the sticky flag or a held report graduation releases.
///
/// The destination binding is part of the partition, never a
/// caller pre-step: an alias forward held without it keeps
/// no or a stale `testing_factory_package`, and the approval
/// for the resolved destination neither answers nor releases
/// it. A refused hold is not counted held:
/// `record_testing_held` refuses a record with no forward
/// fingerprint — the hold would be unreleasable, no decision
/// could approve it — so the candidate is escalated, naming
/// the missing fingerprint, and the refusal is recorded on
/// the record so the forward stays withheld instead of
/// filing unreviewed on the next live run.
#[allow(clippy::too_many_arguments)]
fn partition_testing_forwards(
    queue: &mut Queue,
    reviews: &mut ReviewIndex,
    entries: &EntryIndex,
    candidates: Vec<ForwardCandidate>,
    filing_instance: Option<&str>,
    dry_run: &DryRun,
    report: &mut SubmitterReport,
) -> Result<Vec<ForwardCandidate>, GeectlError> {
    for candidate in &candidates {
        if let Some(record) = reviews.get_mut(queue, &candidate.instance, &candidate.reference) {
            record.bind_testing_destination(&candidate.factory_package);
        }
    }
    // Graduation releases the hold, like the direct leg: a
    // graduated package files live in a testing run, unless
    // this forward was declined for its own tree.
    let released: Vec<bool> = candidates
        .iter()
        .map(|candidate| {
            reviews
                .get(queue, &candidate.instance, &candidate.reference)
                .is_some_and(|record| {
                    forward_released_by_graduation(queue, entries, record, filing_instance)
                })
        })
        .collect();
    let mut kept = Vec::new();
    let mut outcomes = Vec::new();
    {
        let mut review_queue = ReviewQueue::new(queue);
        for (candidate, released) in candidates.into_iter().zip(released) {
            if released {
                kept.push(candidate);
                continue;
            }
            if review_queue.record_testing_held(&candidate.instance, &candidate.reference, dry_run)
            {
                outcomes.push(SubmitterEntryOutcome {
                    package: candidate.package,
                    forge: ForgeKind::Obs.as_str().to_string(),
                    instance: candidate.instance,
                    outcome: "held".to_string(),
                    reason: "testing mode: forward held for human review".to_string(),
                    sr_id: None,
                    forward: true,
                });
            } else {
                review_queue.record_testing_hold_refused(
                    &candidate.instance,
                    &candidate.reference,
                    dry_run,
                );
                outcomes.push(SubmitterEntryOutcome {
                    package: candidate.package,
                    forge: ForgeKind::Obs.as_str().to_string(),
                    instance: candidate.instance,
                    outcome: "escalated".to_string(),
                    reason: "testing mode: forward has no forward fingerprint, so the testing hold cannot be recorded; escalated for human review".to_string(),
                    sr_id: None,
                    forward: true,
                });
            }
        }
        // Destination and hold commit together: a save failure
        // leaves neither durable without the other.
        save_reviews(&mut review_queue, dry_run)?;
    }
    for outcome in outcomes {
        if outcome.outcome == "held" {
            report.forwards_held += 1;
        } else {
            report.escalated += 1;
        }
        report.outcomes.push(outcome);
    }
    Ok(kept)
}

#[allow(clippy::too_many_arguments)]
fn run_forward_evaluations(
    queue: &mut Queue,
    gateway: &dyn ObsGateway,
    config: &Config,
    filing_instance: Option<&str>,
    dry_run: &DryRun,
    may_act: crate::live_gate::MayAct,
    membership: Option<&std::collections::BTreeSet<String>>,
    broker_state: Option<&std::sync::Arc<crate::worker_broker::BrokerState>>,
    report: &mut SubmitterReport,
    decisions: &mut ExitDecisions,
) -> Result<(), GeectlError> {
    // Effective Testing from the resolved token, shared by
    // the WrongDevel preview exclusion and every hold path
    // below: under dry-run the gate is DryRun and testing
    // has no effect, so the preview survives toggling it.
    // A flip to Testing sets both, binding every hold path.
    let mut testing = may_act.effective_testing();
    let mut effective_testing = testing;
    // Boundary recheck before the forward leg: a flip or an
    // auth latch landing during the direct leg binds here.
    // The flip binds first, like the direct leg: a drain
    // flip persists its hold even beside an auth latch.
    let snapshot = crate::live_gate::LiveGate::resolve(config, dry_run, testing);
    let gate_now = effective_gate(may_act, broker_state);
    if broker_state.is_some() {
        match boundary_flip(snapshot, gate_now) {
            BoundaryFlip::DrainHold => {
                let (direct, forwards) =
                    drain_hold_and_save(queue, dry_run, filing_instance, report)?;
                eprintln!(
                    "submitter: mode flipped {}: {direct} direct + {forwards} forward(s) drain-held",
                    gate_now.as_str()
                );
                return Ok(());
            }
            BoundaryFlip::TestingHold => {
                testing = true;
                effective_testing = true;
            }
            BoundaryFlip::None => {}
        }
    }
    if broker_state.is_some_and(|state| state.auth_latched()) {
        eprintln!(
            "submitter: broker auth latch tripped: forward evaluations stopped, forwards stand"
        );
        return Ok(());
    }
    // No top-level login guard: each candidate judges through
    // its own gateway view, and a view with no login abstains
    // per candidate in `evaluate_forward_for_record` — one
    // loginless instance must not withhold every other
    // instance's forwards.
    // Collect the candidates first: evaluation mutates the queue,
    // so the iteration cannot borrow it — and the testing hold
    // below counts them without evaluating any. Candidates span
    // every instance with work this cycle; each is judged
    // through its own gateway in the loop below, and the filing
    // instance is only the fallback for a candidate with no
    // instance label.
    let candidates = all_forward_candidates(queue);
    // Indexes and scope prepared once: the candidate loops
    // ask per candidate, never re-scanning records, entries,
    // or the configured lists per candidate.
    let mut reviews = ReviewIndex::prepare(queue);
    let entries = EntryIndex::prepare(queue);
    let scope = config.prepare_scope(ForgeKind::Obs);
    let facts = ForwardMembershipFacts::prepare(config, &scope, membership);
    // A deferred forward can outlive its watch scope. Leave its verdict untouched.
    let mut scoped = Vec::new();
    let mut mapping_auth_failed = false;
    for mut candidate in candidates {
        let target = format!("{}/{}", candidate.devel_project, candidate.package);
        let eligible = |name: &str| {
            membership.is_none_or(|names| names.contains(name))
                && scope.repository_in_scope(&target, Some(name))
        };
        // A missing client or failed lookup cannot rule out an in-scope alias.
        let hold_unresolved = |record: &mut ReviewRecord| {
            if effective_testing {
                hold_unresolved_forward(record, &scope, &facts, &target, membership);
            }
        };
        if crate::error::auth_rejection_noted() {
            if let Some(record) = reviews.get_mut(queue, &candidate.instance, &candidate.reference)
            {
                hold_unresolved(record);
                // Judged ineligible, whether or not a hold was
                // written: a flip landing during mapping is
                // not bound in this loop, so testing can still
                // be false here, and the exit sweep must not
                // partition a stale bound destination into a
                // hold beside the skipped outcome.
                if dry_run.live()
                    && !record.testing_mapping_hold
                    && !unresolved_forward_eligible_any(&scope, &facts, &target, membership)
                {
                    decisions
                        .forward_ineligible
                        .insert((candidate.instance.clone(), candidate.reference.clone()));
                }
            }
            continue;
        }
        let instance = if candidate.instance.is_empty() {
            filing_instance.unwrap_or("")
        } else {
            &candidate.instance
        };
        // The initial basename is not a resolved destination. Never let a
        // missing client or unsupported instance rebind a testing decision.
        let resolution = match gateway.for_instance(instance) {
            Ok(view) if forward_target_supported(gateway, instance) => {
                candidate.resolve_destination(queue, &reviews, view)
            }
            Err(err) if is_auth_error(&err) => Err(err),
            unavailable => {
                let Some(record) =
                    reviews.get_mut(queue, &candidate.instance, &candidate.reference)
                else {
                    continue;
                };
                // Only a bound hold supersedes the last evaluated destination.
                let held = if record.forward_withheld() {
                    record.forward_package()
                } else {
                    None
                };
                let destination = held
                    .or(record.forward_factory_package.as_deref())
                    .or(record.testing_factory_package.as_deref())
                    .unwrap_or(&candidate.package);
                // Cached scope controls escalation, not what a fresh mapping could admit.
                let in_scope = eligible(destination);
                hold_unresolved(record);
                if !in_scope {
                    // The cached destination is out of scope
                    // and no eligible name could resolve,
                    // whether or not a hold was written beside
                    // it: a flip landing during mapping leaves
                    // testing false here, and the exit sweep
                    // must not hold the excluded forward.
                    if dry_run.live()
                        && !record.testing_mapping_hold
                        && !unresolved_forward_eligible_any(&scope, &facts, &target, membership)
                    {
                        decisions
                            .forward_ineligible
                            .insert((candidate.instance.clone(), candidate.reference.clone()));
                    }
                    continue;
                }
                let (outcome, reason) = match unavailable {
                    Ok(_) => {
                        report.escalated += 1;
                        (
                            "escalated",
                            "forward targets openSUSE:Factory, which this instance does not serve"
                                .to_string(),
                        )
                    }
                    // Keep a held review retryable when its client returns.
                    Err(err) if record.forward_withheld() => {
                        report.count_forward_skipped(ForgeKind::Obs.as_str(), &candidate.instance);
                        ("skipped", err.to_string())
                    }
                    Err(err) => {
                        let reason = err.to_string();
                        report.forwards_evaluated += 1;
                        escalate_forward(queue, &candidate, reason.clone(), dry_run)?;
                        report.escalated += 1;
                        ("escalated", reason)
                    }
                };
                report.outcomes.push(SubmitterEntryOutcome {
                    package: candidate.package,
                    forge: ForgeKind::Obs.as_str().into(),
                    instance: candidate.instance,
                    outcome: outcome.into(),
                    reason,
                    sr_id: None,
                    forward: true,
                });
                continue;
            }
        };
        let mut resolved_outside_scope = false;
        let reason = match resolution {
            // An unrestricted pass can diagnose a stale source, never file it.
            // Only effective Testing excludes the diagnosis for
            // the hold path: under dry-run testing has no
            // effect, so the preview survives toggling it.
            Ok(ForwardMapping::WrongDevel)
                if !effective_testing
                    && membership.is_none()
                    && config.packages.is_empty()
                    && config.exclusions.is_empty()
                    && eligible(&candidate.package)
                    && reviews
                        .get(queue, &candidate.instance, &candidate.reference)
                        .is_some_and(|r| {
                            !r.forward_withheld()
                                || (r.has_forward_fingerprint()
                                    && (r.testing_mapping_hold
                                        || r.forward_package() == Some(&candidate.factory_package)))
                        }) =>
            {
                scoped.push(candidate);
                continue;
            }
            Ok(ForwardMapping::Resolved) if eligible(&candidate.factory_package) => {
                scoped.push(candidate);
                continue;
            }
            Ok(ForwardMapping::Resolved) => {
                resolved_outside_scope = true;
                "outside updater scope".to_string()
            }
            unresolved => {
                if let Some(record) =
                    reviews.get_mut(queue, &candidate.instance, &candidate.reference)
                {
                    hold_unresolved(record);
                    // Unresolved and judged ineligible,
                    // whether or not a hold was written: a
                    // flip landing during this lookup leaves
                    // testing false here, and a stale bound
                    // destination is not an exit-sweep hold
                    // beside the skipped outcome.
                    if dry_run.live()
                        && !record.testing_mapping_hold
                        && !unresolved_forward_eligible_any(&scope, &facts, &target, membership)
                    {
                        decisions
                            .forward_ineligible
                            .insert((candidate.instance.clone(), candidate.reference.clone()));
                    }
                }
                if let Err(err) = &unresolved
                    && is_auth_error(err)
                {
                    crate::error::note_geectl_auth_rejection(err);
                    if !effective_testing {
                        return Err(auth_error("OBS"));
                    }
                    // Stop lookups now, but commit testing holds before returning.
                    mapping_auth_failed = true;
                    continue;
                }
                match unresolved {
                    Err(err) => {
                        let reason = format!(
                            "Factory package mapping lookup failed ({:?}); will retry",
                            err.kind()
                        );
                        log_deferring_forward(&candidate.package, &reason);
                        reason
                    }
                    Ok(ForwardMapping::Ambiguous) => {
                        "ambiguous Factory package mapping".to_string()
                    }
                    Ok(_) => "unresolved Factory package mapping".to_string(),
                }
            }
        };
        if resolved_outside_scope {
            decisions
                .forward_ineligible
                .insert((candidate.instance.clone(), candidate.reference.clone()));
        }
        report.count_forward_skipped(ForgeKind::Obs.as_str(), &candidate.instance);
        report.outcomes.push(SubmitterEntryOutcome {
            package: candidate.package.clone(),
            forge: ForgeKind::Obs.as_str().into(),
            instance: candidate.instance.clone(),
            outcome: "skipped".into(),
            reason,
            sr_id: None,
            forward: true,
        });
    }
    let mut candidates = scoped;
    if dry_run.live() && !testing {
        // A withheld forward or a saved refusal remaps to the
        // resolved destination even on a live run, so the
        // decision that answers it names the current Factory
        // package. Testing binds inside the partition below,
        // committing destination and hold together.
        let mut changed = false;
        for candidate in &candidates {
            let Some(record) = reviews.get_mut(queue, &candidate.instance, &candidate.reference)
            else {
                continue;
            };
            if record.forward_withheld() || record.has_saved_refusal(&candidate.factory_package) {
                changed |= record.bind_testing_destination(&candidate.factory_package);
            }
        }
        if changed {
            queue
                .save(dry_run)
                .map_err(|e| store_error(&format!("cannot save the forward destination: {e}")))?;
        }
    }
    // Testing mode holds the forwards too: a testing run files
    // nothing, and a forward is a filing. The hold is recorded
    // on the record — sticky across runs, so a later live run
    // skips the held forward until a human approves the exact
    // forward or it is filed. Dry-run plans, never holds: in
    // dry-run nothing files, so the hold has nothing to
    // withhold.
    if effective_testing {
        candidates = partition_testing_forwards(
            queue,
            &mut reviews,
            &entries,
            candidates,
            filing_instance,
            dry_run,
            report,
        )?;
        if mapping_auth_failed {
            return Err(auth_error("OBS"));
        }
        eprintln!(
            "submitter: {} forward evaluation(s) held in testing mode",
            report.forwards_held
        );
        // Only the graduation-released candidates are evaluated
        // in this testing run: neither a held nor a refused
        // forward may be evaluated here, or the testing run
        // would file what the hold was meant to withhold.
        if candidates.is_empty() {
            return Ok(());
        }
    }
    let mut candidates = candidates.into_iter().peekable();
    while let Some(candidate) = candidates.next() {
        // Per-candidate boundary recheck, like the direct
        // leg: the flip binds first — a drain/dry flip
        // drain-holds, persists and stops even beside an
        // auth latch or a noted rejection — then the latch
        // stops presenting the credential, and a testing
        // flip records the testing hold on the remaining
        // candidates graduation does not release, exactly
        // like an initial testing run.
        let snapshot = crate::live_gate::LiveGate::resolve(config, dry_run, testing);
        let gate_now = effective_gate(may_act, broker_state);
        let flip = if broker_state.is_some() {
            boundary_flip(snapshot, gate_now)
        } else {
            BoundaryFlip::None
        };
        if flip == BoundaryFlip::DrainHold {
            drain_hold_and_save(queue, dry_run, filing_instance, report)?;
            eprintln!(
                "submitter: mode flipped {} mid-loop: forward evaluations held",
                gate_now.as_str()
            );
            break;
        }
        // A rejection noted before or during this leg stops it:
        // evaluating the next candidate would present the same
        // rejected credential again. The note stays for the
        // pipeline/daemon to trip the breaker on.
        if crate::error::auth_rejection_noted() {
            break;
        }
        if broker_state.is_some_and(|state| state.auth_latched()) {
            eprintln!(
                "submitter: broker auth latch tripped mid-loop: forward evaluations stopped, forwards stand"
            );
            break;
        }
        if flip == BoundaryFlip::TestingHold {
            // The flip binds like an initial testing run, through
            // the same partition: destination binding, graduation
            // release and the recorded hold are one decision.
            let remaining: Vec<_> = std::iter::once(candidate).chain(candidates).collect();
            let kept = partition_testing_forwards(
                queue,
                &mut reviews,
                &entries,
                remaining,
                filing_instance,
                dry_run,
                report,
            )?;
            testing = true;
            candidates = kept.into_iter().peekable();
            eprintln!(
                "submitter: mode flipped {} mid-loop: forward evaluations held",
                gate_now.as_str()
            );
            continue;
        }
        // A testing-held forward — or one whose hold was refused
        // for a missing fingerprint — stays held on a later
        // live run until a human approves the exact forward:
        // the hold is sticky, and a live run must not file it
        // unreviewed. An approved hold releases for this run;
        // filing clears the mark (see `record_self_filed`).
        // Graduation releases the hold too, like the
        // direct leg: a graduated package files live, unless this
        // forward was declined for its own tree.
        let held = reviews
            .get(queue, &candidate.instance, &candidate.reference)
            .is_some_and(|record| {
                record.has_saved_refusal(&candidate.factory_package)
                    || testing_hold_withholds(
                        record.forward_withheld(),
                        record.forward_package() == Some(&candidate.factory_package)
                            && record.testing_review_approved(),
                        record.forward_package() == Some(&candidate.factory_package)
                            && forward_released_by_graduation(
                                queue,
                                &entries,
                                record,
                                filing_instance,
                            ),
                    )
            });
        if held {
            report.forwards_held += 1;
            report.outcomes.push(SubmitterEntryOutcome {
                package: candidate.package.clone(),
                forge: ForgeKind::Obs.as_str().to_string(),
                instance: candidate.instance.clone(),
                outcome: "held".to_string(),
                reason: "testing mode: forward held for human review".to_string(),
                sr_id: None,
                forward: true,
            });
            continue;
        }
        report.forwards_evaluated += 1;
        // Each candidate files through its own instance's
        // gateway: an unlabeled candidate falls back to the
        // filing instance, and an instance with no client
        // escalates the candidate instead of filing through
        // another instance's credentials.
        let instance = if candidate.instance.is_empty() {
            filing_instance.unwrap_or("")
        } else {
            candidate.instance.as_str()
        };
        let outcome = match gateway.for_instance(instance) {
            Ok(gateway) => {
                evaluate_forward_for_record(queue, gateway, config, &candidate, dry_run)?
            }
            Err(err) => escalate_forward(queue, &candidate, err.to_string(), dry_run)?,
        };
        match outcome {
            ForwardOutcome::Filed(id) => {
                report.forwards_filed += 1;
                report.outcomes.push(SubmitterEntryOutcome {
                    package: candidate.package.clone(),
                    forge: ForgeKind::Obs.as_str().to_string(),
                    instance: candidate.instance.clone(),
                    outcome: "filed".to_string(),
                    reason: id.clone(),
                    sr_id: Some(id),
                    forward: true,
                });
            }
            ForwardOutcome::Planned => {
                report.forwards_planned += 1;
                report.outcomes.push(SubmitterEntryOutcome {
                    package: candidate.package.clone(),
                    forge: ForgeKind::Obs.as_str().to_string(),
                    instance: candidate.instance.clone(),
                    outcome: "planned".to_string(),
                    reason: "dry-run: plan logged, nothing filed".to_string(),
                    sr_id: None,
                    forward: true,
                });
            }
            ForwardOutcome::Done => {}
            ForwardOutcome::Asked(reason) => {
                report.escalated += 1;
                report.outcomes.push(SubmitterEntryOutcome {
                    package: candidate.package.clone(),
                    forge: ForgeKind::Obs.as_str().to_string(),
                    instance: candidate.instance.clone(),
                    outcome: "escalated".to_string(),
                    reason,
                    sr_id: None,
                    forward: true,
                });
            }
            ForwardOutcome::Escalated(reason) => {
                // An escalation is not a skip: the outcome row reads
                // "escalated", so counting it in `forwards_skipped`
                // would leave the folded `skipped` total with no
                // matching row.
                report.escalated += 1;
                report.outcomes.push(SubmitterEntryOutcome {
                    package: candidate.package.clone(),
                    forge: ForgeKind::Obs.as_str().to_string(),
                    instance: candidate.instance.clone(),
                    outcome: "escalated".to_string(),
                    reason,
                    sr_id: None,
                    forward: true,
                });
            }
            ForwardOutcome::Skipped(reason) => {
                report.count_forward_skipped(ForgeKind::Obs.as_str(), &candidate.instance);
                report.outcomes.push(SubmitterEntryOutcome {
                    package: candidate.package.clone(),
                    forge: ForgeKind::Obs.as_str().to_string(),
                    instance: candidate.instance.clone(),
                    outcome: "skipped".to_string(),
                    reason,
                    sr_id: None,
                    forward: true,
                });
            }
            ForwardOutcome::CapStopped(reason) => {
                report.forwards_cap_stopped += 1;
                *report
                    .cap_stopped_by_forge
                    .entry(forge_dispatch_key(
                        ForgeKind::Obs.as_str(),
                        &candidate.instance,
                    ))
                    .or_default() += 1;
                report.outcomes.push(SubmitterEntryOutcome {
                    package: candidate.package.clone(),
                    forge: ForgeKind::Obs.as_str().to_string(),
                    instance: candidate.instance.clone(),
                    outcome: "cap-stopped".to_string(),
                    reason,
                    sr_id: None,
                    forward: true,
                });
            }
            ForwardOutcome::AuthFailed => {
                // Auth stops the whole run with an error: every
                // further evaluation would fail the same way, and
                // the token needs a human.
                return Err(auth_error("OBS"));
            }
        }
    }
    Ok(())
}

fn evaluate_forward_for_record(
    queue: &mut Queue,
    gateway: &dyn ObsGateway,
    config: &Config,
    candidate: &ForwardCandidate,
    dry_run: &DryRun,
) -> Result<ForwardOutcome, GeectlError> {
    // The acting login for the self-check is the candidate's own
    // gateway view only: the check proves the forward landed on
    // the instance it was filed on, as that instance's user. A
    // view whose selected credentials provide no username
    // abstains — the candidate defers an hour — instead of
    // judging under another instance's login.
    let Some(acting_login) = gateway
        .acting_login()
        .filter(|login| !login.trim().is_empty())
    else {
        let reason = format!(
            "the forward state for {} could not be judged this cycle: the instance carries no acting login (OBS authentication is SSH-only: configure GEECTL_OBS_USERNAME with GEECTL_OBS_SSH_KEY, or the alias forms)",
            candidate.package
        );
        set_submitter_retry(queue, candidate, &reason, dry_run)?;
        return Ok(ForwardOutcome::Skipped(reason));
    };
    // The live decision: the same fresh evaluation the direct
    // filings' stranded re-check judges, so both halves read the
    // same state in the same run.
    let (decision, original, factory_package) = match decide_forward_live(
        gateway,
        candidate,
        &acting_login,
        &config.downgrade_overrides,
    ) {
        Ok(Some((decision, original, factory_package))) => (decision, original, factory_package),
        Ok(None) => {
            // Undecidable is not a verdict: leave the recorded
            // verdict untouched and defer the candidate for an hour,
            // like a failed read — stamping UNKNOWN over a standing
            // DUE would clear the pipeline gate's stranded-forward
            // signal for a state nobody judged.
            let reason = format!(
                "the forward state for {} could not be judged this cycle",
                candidate.package
            );
            set_submitter_retry(queue, candidate, &reason, dry_run)?;
            return Ok(ForwardOutcome::Skipped(reason));
        }
        Err(err) => {
            // A failed read is not a verdict: leave the recorded
            // verdict untouched and defer the candidate for an hour,
            // so a transient failure cannot wipe a DUE verdict and
            // clear the pipeline gate's stranded-forward signal. An
            // authentication failure stops the whole run instead.
            if is_auth_error(&err) {
                return Ok(ForwardOutcome::AuthFailed);
            }
            let reason = format!(
                "cannot read the forward state for {}: {err}",
                candidate.package
            );
            set_submitter_retry(queue, candidate, &reason, dry_run)?;
            return Ok(ForwardOutcome::Skipped(reason));
        }
    };
    {
        let mut reviews = ReviewQueue::new(queue);
        reviews.record_forward_verdict(
            &candidate.instance,
            &candidate.reference,
            &candidate.factory_package,
            &decision,
        );
        save_reviews(&mut reviews, dry_run)?;
    }
    // Reconcile a retained forward intent exactly before the
    // verdict's disposition consumes it, live runs only. The
    // verdicts that consume the intent without a re-POST
    // (MINE-OPEN, FORWARDED, MINE-DECLINED, IN-FACTORY), the
    // Ask verdicts that consume it in the escalation, and a
    // DUE filing that clears and re-records it for the re-POST
    // all reconcile first: the exact forward in the states the
    // verdict can mask (verdict precedence hides an unfixed
    // decline under IN-FACTORY, a fixed decline under
    // MAINTAINERS or DUE, an open or declined exact under
    // FORWARDED) records its id and the daily-cap count, like
    // the
    // submit/maintenance residue arms. No exact forward: the
    // verdict's own disposition stands — the detection clears
    // the intent with no id claimed, IN-FACTORY clears it
    // without claiming the filing, Ask names it in the
    // escalation, DUE clears and re-records it in
    // `file_forward`. Verdicts that leave the intent standing
    // (HOLD, UNKNOWN, NOT-LANDED, …) defer the reconcile to
    // the cycle whose disposition consumes it. A failed exact
    // read defers unresolved: the intent never clears unread.
    let mut reconciled_note: Option<String> = None;
    let intent = if dry_run.live() {
        ReviewQueue::new(queue).action_intent(&candidate.instance, &candidate.reference)
    } else {
        None
    };
    let consumes_intent = matches!(
        decision.verdict,
        ForwardVerdict::MineOpen
            | ForwardVerdict::Forwarded
            | ForwardVerdict::MineDeclined
            | ForwardVerdict::InFactory
    ) || matches!(decision.filing, ForwardFiling::Ask | ForwardFiling::File);
    if let Some(intent) = intent.filter(|intent| consumes_intent && is_forward_intent(Some(intent)))
    {
        // The payload description the ambiguous POST filed,
        // re-derived from the original exactly as
        // `build_forward_payload` derives it — building the
        // payload itself would re-read the tree and `.changes`
        // and could refuse a reconcile that only reads.
        let description = ForwardLine::for_request(original.id, &original.creator)
            .with_body(&original.description);
        // The states the exact forward can stand in under
        // this verdict: FORWARDED masks open and declined
        // exact forwards beside the accepted one, MINE-OPEN
        // masks a declined one, and every other consuming
        // verdict masks only a decline (an own open forward
        // would read MINE-OPEN, an accepted one FORWARDED).
        let states: &[RequestState] = match decision.verdict {
            ForwardVerdict::Forwarded => &[
                RequestState::New,
                RequestState::Review,
                RequestState::Accepted,
                RequestState::Declined,
            ],
            ForwardVerdict::MineOpen => &[
                RequestState::New,
                RequestState::Review,
                RequestState::Declined,
            ],
            _ => &[RequestState::Declined],
        };
        let pin = match forward_expected_pin(gateway, candidate) {
            Ok(pin) => pin,
            Err(ForwardPinError::Unprovable(reason)) => {
                // Deterministic: retrying re-derives the same
                // unprovable pin forever, so escalate like
                // `build_forward_payload`'s Fatal arm instead
                // of deferring with the intent standing. The
                // pin is re-derived from the current binding:
                // a binding changed since the POST re-derives
                // a different pin than the POST filed, which
                // the human checking the escalation must know.
                return escalate_forward(
                    queue,
                    candidate,
                    format!(
                        "{reason}; the expected pin is re-derived from the current review binding, so if the binding changed since the POST the re-derived pin may not be the pin the POST filed — a human must check whether the forward landed"
                    ),
                    dry_run,
                );
            }
            Err(ForwardPinError::Read(err)) => {
                if is_auth_error(&err) {
                    return Ok(ForwardOutcome::AuthFailed);
                }
                let reason = format!(
                    "cannot reconcile the unreconciled forward intent for {}: {err}",
                    candidate.package
                );
                set_submitter_retry(queue, candidate, &reason, dry_run)?;
                return Ok(ForwardOutcome::Skipped(reason));
            }
        };
        let exact = exact_forward(
            gateway,
            candidate,
            &factory_package,
            description.as_str(),
            states,
            &pin,
        );
        match exact {
            Ok(ExactOpenSr::Adopted(id)) => {
                let marked = intent_escalates_on_reconcile(&intent);
                if decision.filing == ForwardFiling::File && !marked {
                    // DUE re-files the changed tree: the landed
                    // exact filing records its filed decision
                    // (the cap count `file_forward`'s cap check
                    // then reads) without the self-filed mark
                    // or cooldown — the re-POST records its own,
                    // and a cooldown here would strand its
                    // retry behind the old filing's day.
                    record_forward_filed_decision(queue, candidate, &id, dry_run)?;
                } else {
                    record_reconciled_forward(queue, candidate, &id, dry_run)?;
                }
                if marked {
                    // The intent carries the foreign-duplicate
                    // condition: the exact id and cap count
                    // recorded above, and the duplicate beside
                    // it escalates instead of reconciling clean
                    // or re-filing over it.
                    let reason = format!(
                        "forward for {} filed as {id} but a foreign duplicate stands next to it; unreconciled action intent: {intent}",
                        candidate.package
                    );
                    let mut reviews = ReviewQueue::new(queue);
                    reviews.escalate(
                        &candidate.instance,
                        &candidate.reference,
                        &reason,
                        None,
                        &candidate.fingerprint,
                    );
                    save_reviews(&mut reviews, dry_run)?;
                    return Ok(ForwardOutcome::Escalated(reason));
                }
                reconciled_note = Some(format!(
                    "unreconciled action intent reconciled as exact forward {id}: {intent}"
                ));
            }
            Ok(ExactOpenSr::Ambiguous(ids)) => {
                // One of the exact forwards is the
                // possibly-landed POST: record one exact id
                // (cap count, filed evidence) and escalate
                // naming the intent and every exact id, instead
                // of consuming the intent with no filed record
                // — the submit-residue rule.
                let recorded = recorded_exact_id(&ids);
                if decision.filing == ForwardFiling::File {
                    record_forward_filed_decision(queue, candidate, &recorded, dry_run)?;
                } else {
                    record_reconciled_forward(queue, candidate, &recorded, dry_run)?;
                }
                let reason = format!(
                    "forward {} for {}: multiple exact forwards ({}); recording {recorded} as filed (which exact forward this filing landed is undecidable); unreconciled action intent: {intent}",
                    decision.verdict.as_str(),
                    candidate.package,
                    ids.join(", ")
                );
                let mut reviews = ReviewQueue::new(queue);
                reviews.escalate(
                    &candidate.instance,
                    &candidate.reference,
                    &reason,
                    None,
                    &candidate.fingerprint,
                );
                save_reviews(&mut reviews, dry_run)?;
                return Ok(ForwardOutcome::Escalated(reason));
            }
            Ok(ExactOpenSr::None) => {
                if intent_escalates_on_reconcile(&intent) {
                    // Known foreign duplicate, exact id still
                    // unreconciled: never clear the marker on a
                    // detection, InFactory, Ask or DUE re-file.
                    let reason = format!(
                        "forward for {} filed but a foreign duplicate stands next to it and no exact forward could be reconciled; unreconciled action intent: {intent}",
                        candidate.package
                    );
                    let mut reviews = ReviewQueue::new(queue);
                    reviews.escalate(
                        &candidate.instance,
                        &candidate.reference,
                        &reason,
                        None,
                        &candidate.fingerprint,
                    );
                    save_reviews(&mut reviews, dry_run)?;
                    return Ok(ForwardOutcome::Escalated(reason));
                }
                let mut reviews = ReviewQueue::new(queue);
                if matches!(
                    decision.verdict,
                    ForwardVerdict::MineOpen
                        | ForwardVerdict::Forwarded
                        | ForwardVerdict::MineDeclined
                ) {
                    // The verdict's forward is not this filing:
                    // the detection records the cooldown and
                    // the intent clears, no id claimed.
                    reviews.record_self_filed_detected(
                        &candidate.instance,
                        &candidate.reference,
                        now_unix(),
                        dry_run,
                    );
                    reviews.clear_forward_intent(
                        &candidate.instance,
                        &candidate.reference,
                        dry_run,
                    );
                } else if decision.verdict == ForwardVerdict::InFactory {
                    // In Factory: nothing left to forward,
                    // whoever landed it. The intent clears
                    // without claiming the filing as ours.
                    reviews.clear_forward_intent(
                        &candidate.instance,
                        &candidate.reference,
                        dry_run,
                    );
                }
                save_reviews(&mut reviews, dry_run)?;
            }
            Err(err) => {
                if is_auth_error(&err) {
                    return Ok(ForwardOutcome::AuthFailed);
                }
                let reason = format!(
                    "cannot reconcile the unreconciled forward intent for {}: {err}",
                    candidate.package
                );
                set_submitter_retry(queue, candidate, &reason, dry_run)?;
                return Ok(ForwardOutcome::Skipped(reason));
            }
        }
    }
    let outcome = match decision.filing {
        ForwardFiling::File => file_forward(
            queue,
            gateway,
            config,
            candidate,
            &original,
            &factory_package,
            dry_run,
        )?,
        ForwardFiling::Ask => {
            let (reason, question) = match decision.verdict {
                ForwardVerdict::ForeignDeclined => (
                    format!(
                        "forward FOREIGN-DECLINED for {}: an older foreign-declined forward exists; ask, never supersede",
                        candidate.package
                    ),
                    format!("Forward {} to Factory?", candidate.package),
                ),
                ForwardVerdict::Declined => (
                    format!(
                        "forward DECLINED for {}: a forward was declined and carries the current revision",
                        candidate.package
                    ),
                    format!("Forward {} to Factory?", candidate.package),
                ),
                ForwardVerdict::Maintainers => (
                    format!(
                        "forward MAINTAINERS for {}: a maintainer decision is needed",
                        candidate.package
                    ),
                    format!("Forward {} to Factory?", candidate.package),
                ),
                ForwardVerdict::NewInFactory => (
                    format!(
                        "forward NEW-IN-FACTORY for {}: the package is new to Factory and its first revision was not an accepted request of yours",
                        candidate.package
                    ),
                    format!("Forward {} to Factory?", candidate.package),
                ),
                // evaluate_forward only asks for these four verdicts:
                // anything else reaching Ask is a mapping bug — ask
                // loudly instead of swallowing it.
                other => (
                    format!(
                        "forward {} for {}: an unexpected verdict asks; a human must decide",
                        other.as_str(),
                        candidate.package
                    ),
                    format!("Forward {} to Factory?", candidate.package),
                ),
            };
            // The escalation consumes a retained forward intent:
            // name it in the reason so the human sees the
            // possibly-landed POST — or, when the exact
            // reconcile already recorded it, name the exact
            // forward it reconciled as.
            let reason = match reconciled_note {
                Some(note) => format!("{reason}; {note}"),
                None => match ReviewQueue::new(queue)
                    .action_intent(&candidate.instance, &candidate.reference)
                {
                    Some(intent) => {
                        format!("{reason}; unreconciled action intent: {intent}")
                    }
                    None => reason,
                },
            };
            let mut reviews = ReviewQueue::new(queue);
            reviews.escalate(
                &candidate.instance,
                &candidate.reference,
                &reason,
                Some(&question),
                &candidate.fingerprint,
            );
            save_reviews(&mut reviews, dry_run)?;
            ForwardOutcome::Asked(reason)
        }
        ForwardFiling::Hold | ForwardFiling::WaitForProof | ForwardFiling::Nothing => {
            ForwardOutcome::Done
        }
    };
    Ok(outcome)
}

/// The forward input, built fresh from live OBS reads, plus the
/// record's original request (its description files the forward)
/// and the Factory package the input was judged under: filing
/// must submit under that name, never re-derive it — the judged
/// alias is what the open/declined/accepted legs matched.
struct ForwardRead {
    input: ForwardInput,
    original: Request,
    factory_package: String,
}

/// The forward input, built fresh from live OBS reads:
/// `Ok(Some)` when the reads succeeded, `Ok(None)` when the state
/// is genuinely undecidable (a malformed reference, an unparsable
/// scmsync URL, over-limit open requests, a truncated declined
/// page, an original forwarding the package under two different
/// Factory names, or a Factory alias the mapping cannot confirm),
/// and `Err` when a read failed — the caller defers the
/// candidate on `Ok(None)` like on `Err` instead of stamping
/// UNKNOWN over its recorded verdict.
fn build_forward_input(
    gateway: &dyn ObsGateway,
    candidate: &ForwardCandidate,
    acting_login: &str,
    downgrade_overrides: &[DowngradeOverride],
) -> Result<Option<ForwardRead>, GeectlError> {
    let Some(id_str) = ForgeKind::Obs.strip_handle_prefix(&candidate.reference) else {
        return Ok(None);
    };
    let Ok(id) = id_str.parse::<u64>() else {
        return Ok(None);
    };
    let original = gateway.show_request(&id.to_string())?;
    // Landed is exactly Accepted: a terminal Superseded, Revoked,
    // or Deleted request never landed, so it reads not-landed like
    // a New or Review one — never as landed.
    let landed = original.state.name == RequestState::Accepted;
    let devel_declined = original.state.name == RequestState::Declined;
    let submitted_not_landed = !landed && !devel_declined;
    // Request evidence must agree with the destination admitted by scope.
    let factory_package = candidate.factory_package.clone();
    let targets = forward_target_packages(&original, &candidate.devel_project, &candidate.package);
    if targets.iter().any(|target| target != &factory_package) {
        return Ok(None);
    }
    let inputs = forward_input_for_project(
        gateway,
        &candidate.devel_project,
        &candidate.package,
        &factory_package,
        acting_login,
        downgrade_overrides,
        submitted_not_landed,
        devel_declined,
        candidate.hold,
    )?;
    Ok(inputs
        .filter(|inputs| match inputs.gate.devel {
            DevelRelation::FactoryDevel => candidate.mapping != MappingCheck::WrongDevel,
            DevelRelation::NoContradiction => {
                candidate.mapping == MappingCheck::Unconfirmed
                    && (!targets.is_empty() || !inputs.forward.in_factory)
            }
            DevelRelation::NotFactoryDevel => {
                candidate.mapping == MappingCheck::WrongDevel
                    && inputs.forward.gate == crate::forward::AutoforwardVerdict::WrongDevel
            }
        })
        .map(|inputs| ForwardRead {
            input: inputs.forward,
            original,
            factory_package,
        }))
}

/// The Factory packages a forward submits as: the effective
/// target package of every submit action that forwards this
/// devel package to Factory — the named target, or the source
/// name when the action names none — deduplicated, in action
/// order. Empty when no action forwards this package.
fn forward_target_packages(
    request: &Request,
    devel_project: &str,
    devel_package: &str,
) -> Vec<String> {
    let mut targets: Vec<String> = Vec::new();
    for action in &request.actions {
        let RequestAction::Submit {
            target_project: Some(target),
            source_project,
            source_package,
            target_package,
            ..
        } = action
        else {
            continue;
        };
        if target != FACTORY_PROJECT
            || source_package != devel_package
            || !is_branch_of(source_project, devel_project)
        {
            continue;
        }
        let target = target_package
            .clone()
            .unwrap_or_else(|| source_package.clone());
        if !targets.contains(&target) {
            targets.push(target);
        }
    }
    targets
}

/// The forward inputs for one package, built fresh from live
/// OBS reads, without a request record: the same reads the
/// submitter builds its candidate input from, minus the original
/// request. `package` is the Factory name and `devel_package`
/// the mapped devel name: the devel-side reads use the mapped
/// name, the Factory-side reads the Factory name. No request is
/// submitted, none declined, and no review record holds the
/// forward — the three request-scoped legs read false, so a
/// package with no request in flight never reads NOT-LANDED or
/// DEVEL-DECLINED, and a FIXABLE hold on a review record is not
/// reflected here (the submitter's verdict is HOLD there; see
/// `forward-check` in docs/runbook.md). `Ok(None)` when the state
/// is genuinely undecidable, `Err` when a read failed — the
/// caller fails closed on both instead of stamping UNKNOWN over a
/// verdict it never judged.
pub fn forward_input_for_package(
    gateway: &dyn ObsGateway,
    devel_project: &str,
    devel_package: &str,
    package: &str,
    acting_login: &str,
    downgrade_overrides: &[DowngradeOverride],
) -> Result<Option<ForwardInputs>, GeectlError> {
    forward_input_for_project(
        gateway,
        devel_project,
        devel_package,
        package,
        acting_login,
        downgrade_overrides,
        false,
        false,
        false,
    )
}

/// The shared core of [`build_forward_input`] and
/// [`forward_input_for_package`]: the package-level reads plus
/// the role-dependent second half, with the request-scoped legs
/// as parameters so both callers judge the same state.
#[allow(clippy::too_many_arguments)]
fn forward_input_for_project(
    gateway: &dyn ObsGateway,
    devel_project: &str,
    devel_package: &str,
    package: &str,
    acting_login: &str,
    downgrade_overrides: &[DowngradeOverride],
    submitted_not_landed: bool,
    devel_declined: bool,
    fixable_hold: bool,
) -> Result<Option<ForwardInputs>, GeectlError> {
    // The devel package as it stands: gone, linked, and the Factory
    // state all come from fresh listings, never from the record.
    let (devel_exists, devel_files) = match gateway.source_files(devel_project, devel_package) {
        Ok(files) => (true, files),
        Err(err) if err.kind() == ErrorKind::NotFound => (false, BTreeMap::new()),
        Err(err) => return Err(err),
    };
    let link_exception = devel_files.contains_key("_link");
    let (in_factory, factory_files) = match gateway.source_files(FACTORY_PROJECT, package) {
        Ok(files) => (true, files),
        Err(err) if err.kind() == ErrorKind::NotFound => (false, BTreeMap::new()),
        Err(err) => return Err(err),
    };
    // Factory holds older files when the devel spec names a newer
    // EVR than the Factory spec: the forward updates Factory. The
    // comparison is the full EVR, never the version alone: an
    // epoch drop under a newer version is a downgrade, and
    // forwarding it would regress Factory. A gone devel package
    // skips the comparison entirely — there is no devel EVR to
    // compare, and the GONE verdict below decides on the
    // package's absence instead of the comparison swallowing it
    // as UNKNOWN. Either spec unreadable on an existing package
    // is an error, not UNKNOWN: the caller defers the candidate
    // and the recorded verdict stands, so a missing spec or a
    // malformed EVR can never wipe a DUE. An epoch+version tie
    // whose release cannot be judged is the same error: the
    // forward never files on an unjudged comparison.
    let factory_files_older = if in_factory && devel_exists {
        let Some(factory_evr) = spec_evr_on(gateway, FACTORY_PROJECT, package)? else {
            return Err(unreadable_spec_evr(FACTORY_PROJECT, package));
        };
        let Some(devel_evr) = spec_evr_on(gateway, devel_project, devel_package)? else {
            return Err(unreadable_spec_evr(devel_project, devel_package));
        };
        match devel_evr.compare(&factory_evr) {
            Some(std::cmp::Ordering::Greater) => true,
            Some(std::cmp::Ordering::Equal) => false,
            // A devel EVR older than Factory never forwards —
            // unless the operator recorded the intentional
            // downgrade for exactly this package, Factory, and
            // EVR pair: then the forward is the recorded
            // decision landing, logged with who and why.
            Some(std::cmp::Ordering::Less) => {
                match downgrade_overrides.iter().find(|entry| {
                    entry.package == package
                        && entry.target_project == FACTORY_PROJECT
                        && entry.filed_evr == devel_evr.to_string()
                        && entry.target_evr == factory_evr.to_string()
                }) {
                    Some(entry) => {
                        eprintln!(
                            "forward: {package} devel EVR {devel_evr} is older than Factory {factory_evr} — an intentional downgrade authorized by {}: {}",
                            entry.decided_by, entry.reason
                        );
                        true
                    }
                    None => false,
                }
            }
            None => return Err(unreadable_spec_evr(devel_project, devel_package)),
        }
    } else {
        false
    };
    // Every spec judges, not only the stem: a second spec
    // downgrading devel-vs-Factory refuses the forward the
    // main spec's verdict would have filed, and an
    // unjudgeable second comparison defers.
    let spec_count = |files: &BTreeMap<String, String>| {
        files
            .keys()
            .filter(|name| crate::gates::is_spec_file(name))
            .count()
    };
    let factory_files_older = if factory_files_older
        && (spec_count(&devel_files) > 1 || spec_count(&factory_files) > 1)
    {
        let read_specs = |project: &str,
                          package: &str,
                          files: &BTreeMap<String, String>|
         -> Result<Vec<(String, String)>, GeectlError> {
            let mut pairs = Vec::new();
            for name in files.keys().filter(|name| crate::gates::is_spec_file(name)) {
                pairs.push((
                    name.clone(),
                    gateway.source_file(project, package, name, None)?,
                ));
            }
            Ok(pairs)
        };
        let devel_specs = read_specs(devel_project, devel_package, &devel_files)?;
        let factory_specs = read_specs(FACTORY_PROJECT, package, &factory_files)?;
        let judgement = crate::downgrade_guard::judge_evr_downgrade_with_overrides(
            &devel_specs,
            Some(&factory_specs),
            Some(package),
            Some(FACTORY_PROJECT),
            downgrade_overrides,
        );
        if !judgement.unknowns.is_empty() {
            return Err(unreadable_spec_evr(devel_project, devel_package));
        }
        if judgement.downgrades.is_empty() {
            for allowed in &judgement.allowed {
                eprintln!("forward: {allowed}");
            }
            true
        } else {
            eprintln!(
                "forward: {package} not forwarded: {}",
                judgement.downgrades.join("; ")
            );
            false
        }
    } else {
        factory_files_older
    };
    // The devel relation: the lookup says which project and
    // package are Factory's devel pair for the package. The full
    // pair is compared here: a submitter candidate may predate a
    // rename (Factory/foo moving from P/bar to P/baz), so a
    // project match alone does not make this candidate Factory's
    // devel package — the mapped package must match too, or the
    // candidate reads NotFactoryDevel and the gate refuses with
    // WrongDevel instead of filing the wrong source. The live
    // filing path never re-reads the mapping, so the check must
    // live here; `forward_check::check_forward` additionally
    // re-reads the mapping after its inputs to catch a change
    // mid-check.
    let devel = match gateway.devel_project(FACTORY_PROJECT, package) {
        Ok(Some((project, mapped_package)))
            if project == devel_project && mapped_package == devel_package =>
        {
            DevelRelation::FactoryDevel
        }
        Ok(Some(_)) => DevelRelation::NotFactoryDevel,
        Ok(None) => DevelRelation::NoContradiction,
        Err(err) => return Err(err),
    };
    // The owners, group-expanded: a group reviewer counts for every
    // member, never for the group id itself (the group-id==login
    // collision grants nothing).
    let owners = expand_owners(gateway, gateway.owners(devel_project, devel_package)?)?;
    // The OBS project maintainers: the project-level maintainer
    // persons of the devel project and its ancestors. The owner
    // search walks the ancestry, so an ancestor project's
    // maintainers maintain this project too: the
    // ancestor-inclusive definition is canonical, matching
    // geectl's `ObsClient::project_maintainers` and discovery's
    // `ProjectMetaRead::project_maintainers`.
    let mut project_maintainers: Vec<String> = owners
        .iter()
        .filter(|owner| owner.package.is_none())
        .flat_map(|owner| owner.persons.iter())
        .filter(|role| role.role == "maintainer")
        .map(|role| role.name.clone())
        .collect();
    // The git leg: the scmsync URL names the repo; a package entry
    // in its _maintainership.json is package maintainership of this
    // package, alongside the OBS package-scoped owners. A missing
    // file abstains; a failed read fails the gate.
    let mut git_package_maintainers = Vec::new();
    if let Some(url) = gateway.package_scmsync(devel_project, devel_package)? {
        // The endpoint binds before any coordinate is read: a
        // malformed endpoint abstains here, so no
        // maintainership read can occur for it. A bare path
        // names no endpoint and is read as-is, like the hygiene
        // leg. The git leg reuses this gateway's Gitea instance:
        // a scmsync URL on another endpoint must not read that
        // instance's maintainership for this repo — and must not
        // 404 into an abstain that silently drops the leg. A
        // mismatch abstains the leg, like an unparsable URL: the
        // forward is deferred, never decided on another
        // instance's maintainership. A named URL with no provable
        // client identity abstains the same way.
        match crate::obs_gateway::scmsync_endpoint(&url) {
            crate::obs_gateway::ScmsyncEndpoint::Malformed => {
                eprintln!(
                    "warning: scmsync URL has a malformed endpoint for {}/{}; git leg abstains",
                    devel_project, devel_package
                );
                return Ok(None);
            }
            crate::obs_gateway::ScmsyncEndpoint::Named(url_endpoint) => {
                // The binding is proven, never assumed: a named
                // URL with no provable client identity abstains
                // the same way a proven mismatch does.
                match crate::obs_gateway::bind_scmsync_endpoint(
                    &url_endpoint,
                    gateway.gitea_endpoint(),
                ) {
                    crate::obs_gateway::ScmsyncBinding::Bound => {}
                    crate::obs_gateway::ScmsyncBinding::Mismatch(gateway_endpoint) => {
                        eprintln!(
                            "warning: scmsync URL endpoint {url_endpoint} does not match Gitea endpoint {gateway_endpoint} for {}/{}; git leg abstains",
                            devel_project, devel_package
                        );
                        return Ok(None);
                    }
                    crate::obs_gateway::ScmsyncBinding::Unproven => {
                        eprintln!(
                            "warning: no provable Gitea endpoint to match scmsync URL endpoint {url_endpoint} for {}/{}; git leg abstains",
                            devel_project, devel_package
                        );
                        return Ok(None);
                    }
                }
            }
            crate::obs_gateway::ScmsyncEndpoint::BarePath => {}
        }
        let Some((owner, repo)) = crate::obs_gateway::scmsync_owner_repo(&url) else {
            return Ok(None);
        };
        match gateway.maintainership(&owner, &repo) {
            Ok(maintainership) => {
                project_maintainers.extend(expand_maintainers(
                    gateway,
                    &maintainership.project_maintainers(),
                )?);
                git_package_maintainers = match maintainership.package_maintainers(devel_package) {
                    Ok(names) => expand_maintainers(gateway, &names)?,
                    Err(err) if err.kind() == ErrorKind::NotFound => Vec::new(),
                    Err(err) => return Err(err),
                };
            }
            Err(err) if err.kind() == ErrorKind::NotFound => {}
            Err(err) => return Err(err),
        }
        // The workflow reviewers decide the reviewer role before
        // the OBS role: a scmsync workflow review is the binding one.
        let workflow_reviewers = gateway.workflow_reviewers(&owner, &repo)?;
        let reviewer_role = if !workflow_reviewers.is_empty() {
            ReviewerRole::ScmsyncWorkflow
        } else {
            gateway.reviewer_role(devel_project, devel_package)?
        };
        return build_forward_input_with_role(
            gateway,
            devel_project,
            devel_package,
            package,
            acting_login,
            submitted_not_landed,
            devel_declined,
            fixable_hold,
            devel_exists,
            in_factory,
            factory_files_older,
            devel,
            link_exception,
            owners,
            project_maintainers,
            git_package_maintainers,
            reviewer_role,
        );
    }
    let reviewer_role = gateway.reviewer_role(devel_project, devel_package)?;
    build_forward_input_with_role(
        gateway,
        devel_project,
        devel_package,
        package,
        acting_login,
        submitted_not_landed,
        devel_declined,
        fixable_hold,
        devel_exists,
        in_factory,
        factory_files_older,
        devel,
        link_exception,
        owners,
        project_maintainers,
        git_package_maintainers,
        reviewer_role,
    )
}

/// Align the forward gate's "has a maintainer" with the
/// ownership leg's liveness rule: a package-scoped maintainer
/// holder counts only when live (a `confirmed` person, or a
/// group with an active member; git-file names are persons).
/// Proven-dead holders are stripped before the gate input is
/// built, so a package whose only maintainer is gone reads as
/// having none and the project-maintainer leg can open —
/// instead of a dead name blocking autoforward here and only
/// refusing at the ownership leg. An unread holder still
/// counts (fail-closed: the maintainer-decision path, never
/// an opened leg on an unread name), and the acting login
/// needs no read: authentication already proves that holder
/// live. Reads stop at the first live-or-unread holder: past
/// it, dead holders beside it change neither gate leg.
fn strip_proven_dead_package_maintainers(
    gateway: &dyn ObsGateway,
    devel_package: &str,
    acting_login: &str,
    owners: &mut [Owner],
    git_package_maintainers: &mut Vec<String>,
) -> Result<(), GeectlError> {
    let mut persons: Vec<String> = Vec::new();
    let mut groups: Vec<String> = Vec::new();
    for owner in owners.iter() {
        if owner.package.as_deref() != Some(devel_package) {
            continue;
        }
        for role in &owner.persons {
            if role.role == "maintainer" && !role.name.trim().is_empty() {
                persons.push(role.name.clone());
            }
        }
        for role in &owner.groups {
            if role.role == "maintainer" && !role.name.trim().is_empty() {
                groups.push(role.name.clone());
            }
        }
    }
    for name in git_package_maintainers.iter() {
        if name.trim().is_empty() {
            continue;
        }
        // An unread git `@group` kept its name through
        // expansion: classify it as the group holder it is.
        match name.strip_prefix('@') {
            Some(group) => groups.push(group.to_string()),
            None => persons.push(name.clone()),
        }
    }
    if persons.iter().any(|name| name == acting_login) {
        return Ok(());
    }
    let mut person_cache: std::collections::BTreeMap<String, PersonLookup> =
        std::collections::BTreeMap::new();
    let mut group_cache: std::collections::BTreeMap<String, GroupLookup> =
        std::collections::BTreeMap::new();
    for name in &persons {
        match person_liveness(gateway, &mut person_cache, name)? {
            PersonLookup::Active | PersonLookup::Unread { .. } => return Ok(()),
            PersonLookup::Inactive { .. } | PersonLookup::Missing => {}
        }
    }
    for name in &groups {
        match group_liveness(gateway, &mut person_cache, &mut group_cache, name)? {
            GroupLookup::Members(n) if n > 0 => return Ok(()),
            GroupLookup::Unread { .. } => return Ok(()),
            GroupLookup::Members(_) | GroupLookup::NoActiveMembers | GroupLookup::Missing => {}
        }
    }
    // Every named package maintainer is proven dead (or none
    // is named): strip them so the gate reads no maintainer.
    for owner in owners.iter_mut() {
        if owner.package.as_deref() != Some(devel_package) {
            continue;
        }
        owner.persons.retain(|role| role.role != "maintainer");
        owner.groups.retain(|role| role.role != "maintainer");
    }
    git_package_maintainers.clear();
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn build_forward_input_with_role(
    gateway: &dyn ObsGateway,
    devel_project: &str,
    devel_package: &str,
    factory_package: &str,
    acting_login: &str,
    submitted_not_landed: bool,
    devel_declined: bool,
    fixable_hold: bool,
    devel_exists: bool,
    in_factory: bool,
    factory_files_older: bool,
    devel: DevelRelation,
    link_exception: bool,
    mut owners: Vec<Owner>,
    project_maintainers: Vec<String>,
    mut git_package_maintainers: Vec<String>,
    reviewer_role: ReviewerRole,
) -> Result<Option<ForwardInputs>, GeectlError> {
    strip_proven_dead_package_maintainers(
        gateway,
        devel_package,
        acting_login,
        &mut owners,
        &mut git_package_maintainers,
    )?;
    let project_maintainers: std::collections::BTreeSet<String> =
        project_maintainers.into_iter().collect();
    let git_package_maintainers: std::collections::BTreeSet<String> =
        git_package_maintainers.into_iter().collect();
    let gate_input = gate_input_from_authority(
        devel_project,
        devel_package,
        true,
        devel,
        link_exception,
        acting_login,
        &owners,
        &project_maintainers,
        &git_package_maintainers,
        reviewer_role,
    );
    let gate = autoforward_gate(&gate_input);
    // The open forwards: the record's own open forward, and any
    // foreign one (which blocks with a maintainer decision).
    let open_ids = gateway.open_requests_for_package(devel_project, devel_package)?;
    if open_ids.len() > 50 {
        // Too many open requests to judge: undecidable — the
        // caller defers the candidate instead of stamping UNKNOWN.
        return Ok(None);
    }
    let mut open_own = false;
    let mut open_foreign = false;
    for open_id in &open_ids {
        let request = gateway.show_request(open_id)?;
        if !is_forward_to_factory(&request, devel_project, devel_package, factory_package) {
            continue;
        }
        if request.creator == acting_login {
            open_own = true;
        } else {
            open_foreign = true;
        }
    }
    // The declined forwards, in the server's order: a declined own
    // forward is MINE-DECLINED, unless the newest one's revision
    // no longer carries the current tree — the package changed
    // since the decline, so the decision folds the fixed decline
    // into DUE. A declined foreign one asks either way: DECLINED
    // when the newest one's revision carries the current tree,
    // FOREIGN-DECLINED when it is older. Own and foreign facts
    // travel separately: collapsing them into one state dropped
    // the foreign decline when the own decline read fixed. A
    // truncated page leaves the state undecidable: the caller
    // defers the candidate instead of stamping UNKNOWN.
    let (declined, declined_truncated) = search_requests(
        gateway,
        devel_project,
        devel_package,
        &[RequestState::Declined],
    )?;
    if declined_truncated {
        return Ok(None);
    }
    let mut declined_own = false;
    let mut declined_foreign = false;
    for request in &declined {
        if !is_forward_to_factory(request, devel_project, devel_package, factory_package) {
            continue;
        }
        if request.creator == acting_login {
            declined_own = true;
        } else {
            declined_foreign = true;
        }
    }
    // The newest own decline's pinned revision: the search
    // returns the server's order, which carries no newest-first
    // promise, so the newest is picked by request number, not by
    // position — an older own decline listed first must not
    // shadow a newer one.
    let declined_own_source_rev = newest_declined_source_rev(
        &declined,
        devel_project,
        devel_package,
        factory_package,
        acting_login,
        true,
    );
    let declined_foreign_source_rev = newest_declined_source_rev(
        &declined,
        devel_project,
        devel_package,
        factory_package,
        acting_login,
        false,
    );
    // The accepted forwards: one accepted forward to Factory means
    // the package was already forwarded. A truncated page leaves
    // `factory_ever_held` unknown (the decision fails closed to
    // UNKNOWN for a package new to Factory); a found forward still
    // counts.
    let (accepted, accepted_truncated) = search_requests(
        gateway,
        devel_project,
        devel_package,
        &[RequestState::Accepted],
    )?;
    let accepted_forward = accepted.iter().any(|request| {
        is_forward_to_factory(request, devel_project, devel_package, factory_package)
    });
    // The ever-held evidence is package-level, not name-level: an
    // accepted forward to Factory under another name, confirmed by
    // the mapping, proves Factory held this package — the judged
    // name is unheld, but the package is not new to Factory, so a
    // first revision of yours no longer reads DUE under it.
    let held_under_other_name = factory_held_under_other_name(
        gateway,
        devel_project,
        devel_package,
        &accepted,
        factory_package,
    )?;
    let factory_ever_held = if held_under_other_name {
        Some(true)
    } else if accepted_truncated {
        None
    } else {
        Some(accepted_forward)
    };
    let declined_fixed = if declined_own && !accepted_forward && !open_own {
        declined_own_fixed(
            gateway,
            devel_project,
            devel_package,
            declined_own_source_rev.as_deref(),
            devel_exists,
        )?
    } else {
        false
    };
    // The foreign decline's current-ness, judged like the own
    // decline's fixed-ness: the newest foreign decline's pinned
    // revision carrying the current tree is DECLINED, an older
    // or unpinned one is FOREIGN-DECLINED. A failed carries read
    // is an error, never older: guessing older would still ask,
    // but with the wrong verdict and reason.
    let declined_foreign_current =
        if declined_foreign && !accepted_forward && !open_own && devel_exists {
            match declined_foreign_source_rev.as_deref() {
                Some(rev) => gateway.source_revision_carries_current(
                    devel_project,
                    devel_package,
                    Some(rev),
                )?,
                None => false,
            }
        } else {
            false
        };
    let forward = if accepted_forward {
        ForwardState::Forwarded
    } else if open_own {
        ForwardState::OpenOwn
    } else if declined_own {
        ForwardState::DeclinedOwn {
            fixed: declined_fixed,
        }
    } else {
        ForwardState::None
    };
    let input = ForwardInput {
        package_exists: devel_exists,
        in_factory,
        factory_files_older,
        // The first devel revision's source history, for
        // new-to-Factory forwards: a failed log or show read is
        // an error, never UNKNOWN and never a guess. A gone devel
        // package skips the lookup entirely — there is no log to
        // read, and a NotFound must not preempt the GONE verdict
        // the absence decides.
        first_revision_by_own_accepted: first_revision_by_own_accepted(
            gateway,
            devel_project,
            devel_package,
            devel_exists,
            in_factory,
            acting_login,
        )?,
        factory_ever_held,
        forward,
        declined_foreign: declined_foreign && !declined_foreign_current,
        declined_foreign_current,
        devel_declined,
        submitted_not_landed,
        maintainer_decision_needed: open_foreign,
        gate,
        fixable_hold,
    };
    Ok(Some(ForwardInputs {
        gate: gate_input,
        forward: input,
    }))
}

/// The source revision a forward's Submit action pins, if any:
/// the revision the decline judged. The package, the project,
/// and the Factory target match together on the same action: a
/// multi-action request can carry another package's forward, and
/// its revision is not this package's decline. The Factory
/// package is the action's target package, the source name when
/// the action names none: a decline for the other alias sharing
/// this devel source must not supply this package's revision. A
/// forward with no pinned revision carries none, and the decline
/// never reads fixed.
fn forward_submit_source_rev(
    request: &Request,
    devel_project: &str,
    devel_package: &str,
    factory_package: &str,
) -> Option<String> {
    request.actions.iter().find_map(|action| match action {
        RequestAction::Submit {
            source_project,
            source_package,
            source_rev,
            target_project: Some(target),
            target_package,
            ..
        } if target == FACTORY_PROJECT
            && source_package == devel_package
            && is_branch_of(source_project, devel_project)
            && target_package.as_deref().unwrap_or(source_package) == factory_package =>
        {
            source_rev.clone()
        }
        _ => None,
    })
}

/// The newest declined forward's pinned source revision, if
/// any, on one side of the history (`own` selects the acting
/// login's declines, otherwise everyone else's): the search
/// returns the server's order, which carries no newest-first
/// promise, so the newest is picked by request number — request
/// numbers grow with creation, so the highest number is the
/// newest decline. An older decline listed first must not
/// shadow a newer one. The newest is picked among the requests
/// that forward this Factory package: a newer decline for
/// another package — or for the other alias sharing this devel
/// source — never supplies this package's pin.
fn newest_declined_source_rev(
    declined: &[Request],
    devel_project: &str,
    devel_package: &str,
    factory_package: &str,
    acting_login: &str,
    own: bool,
) -> Option<String> {
    declined
        .iter()
        .filter(|request| {
            is_forward_to_factory(request, devel_project, devel_package, factory_package)
                && (request.creator == acting_login) == own
        })
        .max_by_key(|request| request.id)
        .and_then(|request| {
            forward_submit_source_rev(request, devel_project, devel_package, factory_package)
        })
}

/// Whether the newest declined own forward's revision still
/// carries the current tree: a revision that no longer carries
/// means the package changed since the decline, so the decline
/// is fixed. A missing revision or an absent devel package reads
/// unfixed: the gateway reports an absent package as not carried
/// (Ok(false)), which is not a change, so the existence the
/// caller already established decides it. A revision that still
/// carries reads unfixed too. A failed carries read is an error,
/// never unfixed: the caller fails closed on it instead of
/// stamping MINE-DECLINED over a decline whose fixed-ness was
/// never read.
fn declined_own_fixed(
    gateway: &dyn ObsGateway,
    devel_project: &str,
    package: &str,
    declined_own_source_rev: Option<&str>,
    devel_exists: bool,
) -> Result<bool, GeectlError> {
    if !devel_exists {
        return Ok(false);
    }
    match declined_own_source_rev {
        Some(rev) => {
            Ok(!gateway.source_revision_carries_current(devel_project, package, Some(rev))?)
        }
        None => Ok(false),
    }
}

/// Whether the first devel revision of a package came from an
/// accepted request of yours: the devel package log's oldest
/// entry names the request that filed it, and the request's
/// state and creator settle it. Only for packages Factory does
/// not hold yet that still exist in devel. The Factory log cannot
/// answer this: a package Factory does not hold has no Factory
/// history to read; a gone devel package has no log to read, and
/// the GONE verdict decides on its absence instead. A failed log
/// or show read is an error, never a guess — the caller fails
/// closed on it instead of stamping UNKNOWN over a verdict it
/// never judged. None when the check does not apply (Factory
/// holds the package, or the devel package is gone) or the devel
/// log is empty; no request id, or a request that is not accepted
/// or not yours, is Some(false).
fn first_revision_by_own_accepted(
    gateway: &dyn ObsGateway,
    devel_project: &str,
    package: &str,
    devel_exists: bool,
    in_factory: bool,
    acting_login: &str,
) -> Result<Option<bool>, GeectlError> {
    if in_factory || !devel_exists {
        return Ok(None);
    }
    let log = gateway.package_log(devel_project, package)?;
    let Some(first) = log.last() else {
        return Ok(None);
    };
    let Some(request_id) = first.request_id.as_deref() else {
        return Ok(Some(false));
    };
    let request = gateway.show_request(request_id)?;
    Ok(Some(
        request.state.name == RequestState::Accepted && request.creator == acting_login,
    ))
}

/// Whether Factory holds this devel source under another Factory
/// name, from two evidence sources. The accepted-forward leg: an
/// accepted forward to that name, confirmed by the mapping
/// answering back this devel pair. The accepted leg matches
/// forwards by the judged Factory name, so a rename — Factory/foo
/// from this source, judged under the unheld name bar — would
/// otherwise read `factory_ever_held` as `Some(false)` while the
/// first revision reads `Some(true)`, and the decision would file
/// a duplicate under bar. The mapping confirmation is the reverse
/// lookup the alias resolver cannot do on its own: a target whose
/// mapping is silent, gone, or remapped is stale rename history,
/// never held evidence — so a legitimate rename re-filing under a
/// new name still reads never-held. A confirmed target is
/// affirmative held evidence even on a truncated page: truncation
/// threatens only the negative claim, never a found forward.
/// The current-reverse-mapping leg: the Factory packages whose
/// devel is this pair right now. A rename from a previous devel
/// name leaves its forward under that name, invisible to the
/// source-package search — Factory/foo forwarded from Q/foo, its
/// devel link since changed to this pair — so the accepted leg
/// never sees it; the live mapping still names the pair, so the
/// source is held under foo and never reads never-held. Either
/// leg confirming is affirmative held evidence.
fn factory_held_under_other_name(
    gateway: &dyn ObsGateway,
    devel_project: &str,
    devel_package: &str,
    accepted: &[Request],
    factory_package: &str,
) -> Result<bool, GeectlError> {
    // The current reverse mapping first: it needs no forward
    // history at all, so a rename whose forward came from a
    // previous devel name is still caught through the live mapping.
    for name in gateway.factory_packages_for_devel(devel_project, devel_package)? {
        if name != factory_package {
            return Ok(true);
        }
    }
    let mut targets: Vec<String> = Vec::new();
    for request in accepted {
        for target in forward_target_packages(request, devel_project, devel_package) {
            if target != factory_package && !targets.contains(&target) {
                targets.push(target);
            }
        }
    }
    for target in targets {
        if gateway.devel_project(FACTORY_PROJECT, &target)?
            == Some((devel_project.to_string(), devel_package.to_string()))
        {
            return Ok(true);
        }
    }
    Ok(false)
}

/// The forward state of one request: a submit action targeting
/// Factory, from the devel project or a branch of it, for this
/// package. Other actions (deletes, role grants) are not
/// forwards, a same-named package forwarded from another devel
/// project is not this package's forward, and a multi-action
/// request's forward for another package is not this package's
/// forward either — the package, the project, and the Factory
/// target match together on the same action. The Factory package
/// is the action's target package: two Factory packages sharing
/// one devel source (aliases) are distinct forwards, so a
/// request forwarding the source to the other alias is not this
/// package's forward. An action naming no target package
/// forwards under the source name, so the omitted target reads
/// as the source package.
fn is_forward_to_factory(
    request: &Request,
    devel_project: &str,
    devel_package: &str,
    factory_package: &str,
) -> bool {
    request.actions.iter().any(|action| {
        matches!(action, RequestAction::Submit { target_project: Some(target), source_project, source_package, target_package, .. } if target == FACTORY_PROJECT && source_package == devel_package && is_branch_of(source_project, devel_project) && target_package.as_deref().unwrap_or(source_package) == factory_package)
    })
}

/// One page of requests for a package in the given states, with its
/// truncation flag. The search scopes by source package and the
/// results filter by source project, like the hygiene
/// ever-integrated check: a same-named package forwarded from
/// another devel project must not poison this package's Forwarded
/// and Declined verdicts. A failed search is an error: the caller
/// decides whether it reads UNKNOWN or defers the candidate.
fn search_requests(
    gateway: &dyn ObsGateway,
    devel_project: &str,
    package: &str,
    states: &[RequestState],
) -> Result<(Vec<Request>, bool), GeectlError> {
    let mut search = RequestSearch::new();
    search = search.source_packages(vec![package.to_string()]);
    search = search.states(states.to_vec());
    search = search.limit(100);
    let found = gateway.search_requests(&search)?;
    let truncated = found.len() >= 100;
    let found = found
        .into_iter()
        .filter(|request| {
            // The server filters by the requested states; narrow
            // client-side too, so a gateway returning unfiltered
            // rows cannot let a declined forward also read as
            // accepted (or the reverse).
            if !states.contains(&request.state.name) {
                return false;
            }
            request.actions.iter().any(|action| match action {
                RequestAction::Submit {
                    source_project,
                    source_package,
                    ..
                } => source_package == package && is_branch_of(source_project, devel_project),
                _ => false,
            })
        })
        .collect();
    Ok((found, truncated))
}

/// The owners with their groups expanded into persons: a group
/// maintainer counts for every member, with the group's role, and
/// the group id itself never appears as a person. A missing
/// group is proven-dead and expands to nobody — the liveness
/// rule the ownership leg judges by. An unread group stays
/// unexpanded in the groups list: it still counts as a named
/// holder (fail-closed), grants no identity, and the forward
/// strip classifies it unread. An auth failure propagates.
fn expand_owners(gateway: &dyn ObsGateway, owners: Vec<Owner>) -> Result<Vec<Owner>, GeectlError> {
    let mut expanded = Vec::new();
    for mut owner in owners {
        for group in owner.groups.clone() {
            let members = match gateway.group_members(&group.name) {
                Ok(members) => members,
                Err(err) if err.kind() == ErrorKind::AuthFailed => return Err(err),
                Err(_) => continue,
            };
            for member in members {
                owner.persons.push(NamedRole {
                    name: member,
                    role: group.role.clone(),
                    email: None,
                    realname: None,
                });
            }
        }
        expanded.push(owner);
    }
    Ok(expanded)
}

/// A maintainership name list with its `@group` entries expanded
/// into members. A missing group is proven-dead and expands to
/// nobody; an unread group keeps its `@group` name, which
/// grants no identity and which the forward liveness strip
/// classifies as an unread group holder. An auth failure
/// propagates.
fn expand_maintainers(
    gateway: &dyn ObsGateway,
    names: &[String],
) -> Result<Vec<String>, GeectlError> {
    let mut expanded = Vec::new();
    for name in names {
        if let Some(group) = name.strip_prefix('@') {
            match gateway.group_members(group) {
                Ok(members) => expanded.extend(members),
                Err(err) if err.kind() == ErrorKind::NotFound => {}
                Err(err) if err.kind() == ErrorKind::AuthFailed => return Err(err),
                Err(_) => expanded.push(name.clone()),
            }
        } else {
            expanded.push(name.clone());
        }
    }
    Ok(expanded)
}

/// The EVR of a package's spec file on the server. `Ok(None)`
/// when the file is missing or carries no judgeable EVR; a
/// failed read is an error. The EVR comes from the one
/// canonical reader (`crate::version::parse_spec_evr`): a
/// trailing comment is never part of a tag value, and a macro
/// reference resolves against the spec's own definitions or
/// reads as no EVR — never the literal through rpmvercmp.
fn spec_evr_on(
    gateway: &dyn ObsGateway,
    project: &str,
    package: &str,
) -> Result<Option<SpecEvr>, GeectlError> {
    // The stem spec first; a renamed spec (file name differs
    // from the package) is found by listing: the spec whose
    // Name: is the package, or the only spec standing.
    // Several specs with none naming the package is
    // unjudgeable here, never a guess.
    let stem = format!("{package}.spec");
    match gateway.source_file(project, package, &stem, None) {
        Ok(text) => return Ok(parse_spec_evr(&text).ok()),
        Err(err) if err.kind() == ErrorKind::NotFound => {}
        Err(err) => return Err(err),
    }
    let listing = match gateway.source_files(project, package) {
        Ok(listing) => listing,
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(err),
    };
    let mut candidates = Vec::new();
    for name in listing
        .keys()
        .filter(|name| crate::gates::is_spec_file(name))
    {
        let text = gateway.source_file(project, package, name, None)?;
        candidates.push(text);
    }
    let named: Vec<&String> = candidates
        .iter()
        .filter(|text| crate::version::parse_spec_name(text).as_deref() == Some(package))
        .collect();
    let chosen = match named.as_slice() {
        [text] => Some(*text),
        [] if candidates.len() == 1 => candidates.first(),
        _ => None,
    };
    Ok(chosen.and_then(|text| parse_spec_evr(text).ok()))
}

/// The error for a package whose spec carries no judgeable
/// EVR: the spec file is missing, or its epoch/version is
/// missing or malformed, or an epoch+version tie leaves the
/// release unjudgeable, so the forward input cannot be built.
/// The caller defers the candidate (the recorded verdict
/// stands) instead of stamping UNKNOWN over it.
fn unreadable_spec_evr(project: &str, package: &str) -> GeectlError {
    store_error(&format!(
        "cannot read the spec EVR for {package} in {project}: the spec carries no judgeable Epoch:/Version:/Release:"
    ))
}

/// Escalate a forward candidate: record the escalation on the
/// review record and save it. The one forward-escalation rule
/// the three `file_forward` escalate sites read — a fatal build
/// error, an open-submit duplicate, and a foreign-open forward
/// all escalate the same way.
fn escalate_forward(
    queue: &mut Queue,
    candidate: &ForwardCandidate,
    reason: String,
    dry_run: &DryRun,
) -> Result<ForwardOutcome, GeectlError> {
    // The escalation consumes a standing forward intent, so the
    // reason names it: the human sees the possibly-landed POST
    // the intent recorded, on every escalate site.
    let reason =
        match ReviewQueue::new(queue).action_intent(&candidate.instance, &candidate.reference) {
            Some(intent) => format!("{reason}; unreconciled action intent: {intent}"),
            None => reason,
        };
    let mut reviews = ReviewQueue::new(queue);
    reviews.escalate(
        &candidate.instance,
        &candidate.reference,
        &reason,
        None,
        &candidate.fingerprint,
    );
    save_reviews(&mut reviews, dry_run)?;
    Ok(ForwardOutcome::Escalated(reason))
}

/// Record the filed decision for a reconciled exact forward:
/// the audit trail of what landed where, and a cap-count leg
/// beside the review record's durable mark. A decision for the
/// same (instance_key, id) already in the ledger is not recorded
/// again: the DUE reconcile can re-read the same exact filing
/// on a later cycle (the re-POST cap-stopped, the intent still
/// standing), and re-recording would re-date the filing into
/// that cycle's cap day. The save propagates: a lost save
/// loses the cap count the reconcile just proved.
fn record_forward_filed_decision(
    queue: &mut Queue,
    candidate: &ForwardCandidate,
    id: &str,
    dry_run: &DryRun,
) -> Result<(), GeectlError> {
    let recorded = queue.decisions().iter().any(|decision| {
        decision.decision == "filed"
            && decision.landed_id.as_deref() == Some(id)
            && instance_key(&decision.instance) == instance_key(&candidate.instance)
    });
    if recorded {
        return Ok(());
    }
    queue.record_decision(
        DecisionRecord {
            package: candidate.package.clone(),
            decision: "filed".to_string(),
            landed_id: Some(id.to_string()),
            at: now_iso(),
            instance: candidate.instance.clone(),
        },
        dry_run,
    );
    queue.save(dry_run).map_err(|err| {
        store_error(&format!(
            "cannot save the queue after reconciling the forward for {}: {err}",
            candidate.package
        ))
    })
}

/// Record a reconciled exact forward on the review record
/// (self-filed id, cap count, cooldown, intent cleared) and
/// its filed decision: the one recording rule the ambiguous
/// reconcile's verdicts share.
fn record_reconciled_forward(
    queue: &mut Queue,
    candidate: &ForwardCandidate,
    id: &str,
    dry_run: &DryRun,
) -> Result<(), GeectlError> {
    {
        let mut reviews = ReviewQueue::new(queue);
        reviews.record_self_filed_reconciled(
            &candidate.instance,
            &candidate.reference,
            id,
            now_unix(),
            dry_run,
        );
        save_reviews(&mut reviews, dry_run)?;
    }
    record_forward_filed_decision(queue, candidate, id, dry_run)
}

/// The forward that is exactly this filing in one of `states`,
/// if one stands: a single submit action matching the generated
/// forward payload — source the devel project itself (never a
/// branch of it) and package, target Factory under the judged
/// Factory name, no cleanup or other accept option the payload
/// never sets — created by the acting login (no proven login
/// refuses the lookup), carrying the filing's description,
/// no title/priority/
/// accept-at metadata, not superseded. The general
/// `is_forward_to_factory` verdict detection stays loose (a
/// hand-filed branch forward still reads as a forward); exact
/// adoption does not. The filed-foreign arm judges the open
/// states; the ambiguous reconcile judges the states its
/// verdict can mask. More than one exact match is ambiguous:
/// which one this POST landed is undecidable, but one filing
/// landed, so the caller records one exact id for the cap and
/// escalates naming them all.
/// Whether `request` is exactly the forward filing the payload
/// generates: every `Request` and `RequestAction::Submit` field
/// judged or named — creator (the acting login; the caller
/// refuses the lookup outright with no proven acting
/// identity, so this leg never abstains), description, no
/// title/priority/accept-at, state in `states` and not
/// superseded (who/when/approver/comment and reviews/history
/// are post-filing evolution, the id is the adopted output),
/// and the one submit action: source the devel project and
/// package exactly, target Factory and the judged Factory
/// package, sourceupdate unset or update (the payload files
/// without cleanup), neither updatelink nor makeoriginolder,
/// no acceptinfo, and the pinned source revision equal to
/// `expected_source_rev`: the payload pins the reviewed tree's
/// expanded identity, so an otherwise-exact forward pinning an
/// older tree — or no revision — is a lookalike, never this
/// filing adopted as done (the direct-submit sibling judges
/// its pin the same way).
#[allow(clippy::too_many_arguments)]
fn exact_forward_request(
    request: &Request,
    devel_project: &str,
    devel_package: &str,
    factory_package: &str,
    description: &str,
    acting_login: &str,
    states: &[RequestState],
    expected_source_rev: &str,
) -> bool {
    let Request {
        id: _,
        creator,
        title,
        description: request_description,
        actions,
        priority,
        state,
        reviews: _,
        history: _,
        accept_at,
    } = request;
    if title.is_some()
        || priority.is_some()
        || accept_at.is_some()
        || request_description != description
        || !states.contains(&state.name)
        || state.superseded_by.is_some()
    {
        return false;
    }
    if creator != acting_login {
        return false;
    }
    let [action] = actions.as_slice() else {
        return false;
    };
    let RequestAction::Submit {
        source_project,
        source_package,
        source_rev,
        target_project,
        target_package,
        sourceupdate,
        updatelink,
        makeoriginolder,
        acceptinfo,
    } = action
    else {
        return false;
    };
    source_rev
        .as_deref()
        .is_some_and(|rev| rev.eq_ignore_ascii_case(expected_source_rev))
        && source_project == devel_project
        && source_package == devel_package
        && target_project.as_deref() == Some(FACTORY_PROJECT)
        && target_package.as_deref() == Some(factory_package)
        && matches!(sourceupdate, None | Some(SourceUpdate::Update))
        && !*updatelink
        && !*makeoriginolder
        && acceptinfo.is_none()
}

/// Why the expected forward pin could not be re-derived.
enum ForwardPinError {
    /// Deterministic: no binding revision, a git SHA, an
    /// unparsable or floating binding, or the pinned revision
    /// gone. Retrying re-derives the same answer forever, so
    /// the reconcile escalates like `build_forward_payload`'s
    /// Fatal arm instead of deferring.
    Unprovable(String),
    /// A read failed, or the pinned listing carries no
    /// expanded digest yet (an unsettled service can settle,
    /// as in `build_forward_payload`'s Retryable arm): the
    /// reconcile defers with the intent standing, and an auth
    /// failure stops the run.
    Read(GeectlError),
}

/// The source revision pin the ambiguous forward POST filed,
/// re-derived from the candidate's current binding for the
/// reconcile: a digest binding is the pin itself (the payload
/// pins the expanded identity the digest names); a numeric
/// binding pins the expanded identity of the tree at that
/// revision, read back from the pinned listing — only while
/// that listing's expansion does not float, since a floating
/// expansion's identity at POST time cannot be re-derived.
/// The re-derivation reads the current binding, so a binding
/// changed since the POST re-derives a different pin than
/// the POST filed: no exact match then proves only that no
/// forward pins the new binding's tree. Deterministic
/// failures are [`ForwardPinError::Unprovable`] and escalate;
/// read failures and a listing with no digest yet defer
/// with the intent standing instead of adopting a lookalike
/// blind or consuming the intent unread.
fn forward_expected_pin(
    gateway: &dyn ObsGateway,
    candidate: &ForwardCandidate,
) -> Result<String, ForwardPinError> {
    let unprovable = |detail: String| {
        ForwardPinError::Unprovable(format!(
            "cannot judge an exact forward for {}: {detail}",
            candidate.package
        ))
    };
    let head = candidate
        .binding_head
        .as_deref()
        .filter(|head| !head.is_empty())
        .ok_or_else(|| unprovable("the review binding names no source revision".to_string()))?;
    match RevisionSpec::parse(head) {
        Ok(RevisionSpec::Md5(_)) => Ok(head.to_string()),
        Ok(rev @ RevisionSpec::Rev(_)) => {
            let pinned = match gateway.source_tree_at_rev(
                &candidate.devel_project,
                &candidate.package,
                &rev,
            ) {
                Ok(pinned) => pinned,
                // The pinned revision is gone: deterministic,
                // like `build_forward_payload`'s Fatal arm.
                Err(err) if err.kind() == ErrorKind::NotFound => {
                    return Err(unprovable(format!(
                        "the devel tree at the binding revision {head} is gone"
                    )));
                }
                Err(err) => return Err(ForwardPinError::Read(err)),
            };
            if pinned.expansion_floats {
                return Err(unprovable(format!(
                    "the binding revision {head} expands through a link or service, so the pin the POST filed cannot be re-derived"
                )));
            }
            match pinned.srcmd5 {
                Some(srcmd5) if crate::obs_gateway::is_srcmd5_digest(&srcmd5) => Ok(srcmd5),
                // No digest yet can settle: defer, as in
                // `build_forward_payload`'s Retryable arm.
                _ => Err(ForwardPinError::Read(GeectlError::new(
                    ErrorKind::InvalidInput,
                    format!(
                        "cannot judge an exact forward for {}: the devel tree at the binding revision {head} carries no expanded srcmd5",
                        candidate.package
                    ),
                ))),
            }
        }
        Ok(RevisionSpec::Sha(_)) => Err(unprovable(format!(
            "the binding revision {head:?} is a git SHA, not an OBS revision"
        ))),
        Err(_) => Err(unprovable(format!(
            "the binding revision {head:?} does not parse"
        ))),
    }
}

fn exact_forward(
    gateway: &dyn ObsGateway,
    candidate: &ForwardCandidate,
    factory_package: &str,
    description: &str,
    states: &[RequestState],
    expected_source_rev: &str,
) -> Result<ExactOpenSr, GeectlError> {
    let acting_login = require_acting_login(gateway, "an exact forward")?;
    // The search narrows on exact legs only (source package,
    // Factory target, creator) so a long forward history
    // cannot truncate the exact forward out of the page; the
    // client filter below re-judges every leg.
    let search = RequestSearch::new()
        .source_packages(vec![candidate.package.clone()])
        .target_projects(vec![FACTORY_PROJECT.to_string()])
        .creators(vec![acting_login.clone()])
        .states(states.to_vec())
        .limit(100);
    let found = gateway.search_requests(&search)?;
    if found.len() >= 100 {
        return Err(GeectlError::new(
            ErrorKind::ServerError,
            format!(
                "too many requests for {}/{} to judge an exact forward",
                candidate.devel_project, candidate.package
            ),
        ));
    }
    let mut exact: Vec<String> = Vec::new();
    for request in &found {
        if !exact_forward_request(
            request,
            &candidate.devel_project,
            &candidate.package,
            factory_package,
            description,
            &acting_login,
            states,
            expected_source_rev,
        ) {
            continue;
        }
        let exact_id = request.id.to_string();
        if !exact.contains(&exact_id) {
            exact.push(exact_id);
        }
    }
    Ok(match exact.len() {
        0 => ExactOpenSr::None,
        1 => ExactOpenSr::Adopted(exact.remove(0)),
        _ => ExactOpenSr::Ambiguous(exact),
    })
}

fn file_forward(
    queue: &mut Queue,
    gateway: &dyn ObsGateway,
    config: &Config,
    candidate: &ForwardCandidate,
    original: &Request,
    factory_package: &str,
    dry_run: &DryRun,
) -> Result<ForwardOutcome, GeectlError> {
    // The daily SR cap bounds the run: forwards stop when the cap
    // is reached. The gate counts the dispatcher's reservations
    // too, so a forward never takes a slot a direct filing holds.
    if queue.no_sr_slot_left(config.daily_sr_cap) {
        return Ok(ForwardOutcome::CapStopped(
            crate::queue::DAILY_SR_CAP_REASON.to_string(),
        ));
    }
    // The payload files under the Factory name the live decision
    // judged — a renamed devel package submits under the Factory
    // name, never under the devel name the verdict never checked.
    let payload = match build_forward_payload(gateway, candidate, original, factory_package) {
        Ok(payload) => payload,
        Err(ForwardBuildError::Retryable(reason)) => {
            set_submitter_retry(queue, candidate, &reason, dry_run)?;
            return Ok(ForwardOutcome::Skipped(reason));
        }
        Err(ForwardBuildError::Fatal(reason)) => {
            return escalate_forward(queue, candidate, reason, dry_run);
        }
        Err(ForwardBuildError::AuthFailed) => return Err(auth_error("OBS")),
    };
    // Record the durable filing intent immediately before the
    // POST, persisted: an ambiguous POST failure (or a crash)
    // retains it unresolved, and the next cycle's live
    // re-evaluation reconciles before any re-POST. A retained
    // intent from a previous ambiguous POST clears first: the
    // evaluation already reconciled it exactly (a fixed exact
    // decline records its cap count there), and the DUE verdict
    // proved no own open/accepted/declined-current forward
    // stands. No POST
    // without a durable intent. Dry-run plans, records nothing.
    if dry_run.live() {
        let mut reviews = ReviewQueue::new(queue);
        reviews.clear_forward_intent(&candidate.instance, &candidate.reference, dry_run);
        let recorded = reviews.record_forward_intent(
            &candidate.instance,
            &candidate.reference,
            &format!("{FORWARD_INTENT_PREFIX} for {}", candidate.package),
            dry_run,
        );
        if !recorded {
            let reason = format!(
                "cannot record the forward filing intent for {}; not filing without a durable intent",
                candidate.package
            );
            set_submitter_retry(queue, candidate, &reason, dry_run)?;
            return Ok(ForwardOutcome::Skipped(reason));
        }
        save_reviews(&mut reviews, dry_run)?;
    }
    // Forwards file through the forward entry point: its
    // supersede is scoped to the payload's hop, and a foreign
    // open forward for the same hop is refused live, naming the
    // open request — the plain submit entry point runs neither
    // guard, so a forward never files through it.
    match gateway.file_forward(&payload, dry_run) {
        Ok(Some(filed)) => {
            let mut reviews = ReviewQueue::new(queue);
            reviews.record_self_filed(
                &candidate.instance,
                &candidate.reference,
                &filed.id,
                now_unix(),
                dry_run,
            );
            save_reviews(&mut reviews, dry_run)?;
            // A filed forward counts toward the daily SR cap like a
            // direct filing: the count reads the durable mark
            // `record_self_filed` just wrote on the review record,
            // so a flooded decision ledger cannot drain it out of
            // the count. The `filed` decision below stays as the
            // audit trail of what landed where. The save
            // propagates: a lost save loses the filed decision,
            // the `srs_filed_today` count, and the cooldown, so
            // the same forward would refile next cycle.
            queue.record_decision(
                DecisionRecord {
                    package: candidate.package.clone(),
                    decision: "filed".to_string(),
                    landed_id: Some(filed.id.clone()),
                    at: now_iso(),
                    instance: candidate.instance.clone(),
                },
                dry_run,
            );
            queue.save(dry_run).map_err(|err| {
                store_error(&format!(
                    "cannot save the queue after forwarding {}: {err}",
                    candidate.package
                ))
            })?;
            eprintln!(
                "submitter: forwarded {} to Factory as {}",
                candidate.package, filed.id
            );
            Ok(ForwardOutcome::Filed(filed.id.clone()))
        }
        Ok(None) => Ok(ForwardOutcome::Planned),
        Err(err) => {
            let geectl_err = &err.error;
            if is_auth_error(geectl_err) {
                // A definite POST auth rejection proves nothing
                // landed: clear and save the forward intent
                // before stopping. An auth failure during the
                // post-filing lookup below retains it marked.
                let mut reviews = ReviewQueue::new(queue);
                reviews.clear_forward_intent(&candidate.instance, &candidate.reference, dry_run);
                save_reviews(&mut reviews, dry_run)?;
                return Err(auth_error("OBS"));
            }
            if is_filed_foreign_duplicate(geectl_err) {
                // The forward filed, but a foreign open duplicate
                // stands next to it: reconcile the exact filed id
                // and record it (cap count, self-filed mark)
                // before escalating for a human to decline one of
                // the two. Multiple exact open forwards record
                // one exact id and escalate naming them all: one
                // filing landed, and retrying into the live
                // evaluation would reconcile the exact id but
                // never escalate the foreign duplicate beside
                // it. When the exact
                // lookup cannot find or read it yet, retain the
                // intent unresolved and retry: the next live
                // evaluation reconciles.
                // The payload pins the reviewed tree: the exact
                // lookup judges that pin, so an older-tree
                // lookalike beside the foreign duplicate is
                // never recorded as this filing. A payload with
                // no pin cannot be judged exactly and defers
                // like a failed lookup.
                let exact = match payload.source_rev() {
                    Some(pin) => exact_forward(
                        gateway,
                        candidate,
                        factory_package,
                        payload.description(),
                        &[RequestState::New, RequestState::Review],
                        pin,
                    ),
                    None => Err(GeectlError::new(
                        ErrorKind::InvalidInput,
                        format!(
                            "cannot judge an exact forward for {}: the payload pins no source revision",
                            candidate.package
                        ),
                    )),
                };
                match exact {
                    Ok(exact) => {
                        let (id, reason) = match exact {
                            ExactOpenSr::Adopted(id) => {
                                let reason = format!(
                                    "forward for {} filed as {id} but a foreign duplicate stands next to it: {geectl_err}",
                                    candidate.package
                                );
                                (id, reason)
                            }
                            ExactOpenSr::Ambiguous(ids) => {
                                let recorded = recorded_exact_id(&ids);
                                // Honest recording, like the
                                // direct arms: which exact
                                // forward this filing landed as
                                // is undecidable.
                                let reason = format!(
                                    "forward for {} filed but a foreign duplicate stands next to it; multiple exact open forwards ({}); recording {recorded} as filed (which exact forward this filing landed is undecidable): {geectl_err}",
                                    candidate.package,
                                    ids.join(", ")
                                );
                                (recorded, reason)
                            }
                            ExactOpenSr::None => {
                                let reason = format!(
                                    "forward for {} filed but a foreign duplicate stands next to it and no exact open forward could be reconciled yet: {geectl_err}",
                                    candidate.package
                                );
                                // The duplicate condition rides the
                                // retained intent until adoption
                                // records the id and escalates.
                                ReviewQueue::new(queue).note_forward_foreign_duplicate(
                                    &candidate.instance,
                                    &candidate.reference,
                                    dry_run,
                                );
                                set_submitter_retry(queue, candidate, &reason, dry_run)?;
                                return Ok(ForwardOutcome::Skipped(reason));
                            }
                        };
                        let mut reviews = ReviewQueue::new(queue);
                        reviews.record_self_filed(
                            &candidate.instance,
                            &candidate.reference,
                            &id,
                            now_unix(),
                            dry_run,
                        );
                        save_reviews(&mut reviews, dry_run)?;
                        queue.record_decision(
                            DecisionRecord {
                                package: candidate.package.clone(),
                                decision: "filed".to_string(),
                                landed_id: Some(id.clone()),
                                at: now_iso(),
                                instance: candidate.instance.clone(),
                            },
                            dry_run,
                        );
                        queue.save(dry_run).map_err(|err| {
                            store_error(&format!(
                                "cannot save the queue after forwarding {}: {err}",
                                candidate.package
                            ))
                        })?;
                        return escalate_forward(queue, candidate, reason, dry_run);
                    }
                    Err(lookup_err) => {
                        let mut reviews = ReviewQueue::new(queue);
                        reviews.note_forward_foreign_duplicate(
                            &candidate.instance,
                            &candidate.reference,
                            dry_run,
                        );
                        if is_auth_error(&lookup_err) {
                            save_reviews(&mut reviews, dry_run)?;
                            return Err(auth_error("OBS"));
                        }
                        drop(reviews);
                        let reason = format!(
                            "cannot reconcile the filed forward for {}: {lookup_err} (filing error: {geectl_err})",
                            candidate.package
                        );
                        set_submitter_retry(queue, candidate, &reason, dry_run)?;
                        return Ok(ForwardOutcome::Skipped(reason));
                    }
                }
            }
            if is_foreign_open_forward(geectl_err) || is_open_submit_duplicate(geectl_err) {
                // Proven POST refusals: nothing landed, so the
                // forward intent clears before the escalation
                // instead of standing as unresolved evidence.
                let mut reviews = ReviewQueue::new(queue);
                reviews.clear_forward_intent(&candidate.instance, &candidate.reference, dry_run);
                save_reviews(&mut reviews, dry_run)?;
            }
            if is_foreign_open_forward(geectl_err) {
                // The filing-time guard refused: a foreign forward
                // opened between the evaluation and the POST. The
                // evaluation would have asked a maintainer; the
                // race refuses the same way — escalate with the
                // named open request, never retry hourly. Checked
                // before the submit duplicate: both arrive as
                // AlreadyExists, and only the guard wording tells
                // them apart.
                return escalate_forward(
                    queue,
                    candidate,
                    format!("forward for {} refused: {geectl_err}", candidate.package),
                    dry_run,
                );
            }
            if is_open_submit_duplicate(geectl_err) {
                return escalate_forward(
                    queue,
                    candidate,
                    format!(
                        "submit request already open for {}: {geectl_err}",
                        candidate.package
                    ),
                    dry_run,
                );
            }
            let reason = format!(
                "filing the forward for {} failed: {geectl_err}",
                candidate.package
            );
            // A proven refusal clears the intent; an ambiguous
            // POST failure retains it unresolved for the next
            // cycle's live reconciliation.
            if !post_failure_ambiguous(&err) {
                let mut reviews = ReviewQueue::new(queue);
                reviews.clear_forward_intent(&candidate.instance, &candidate.reference, dry_run);
                save_reviews(&mut reviews, dry_run)?;
            }
            // A deterministic validator refusal escalates after the
            // third consecutive refusal — the same rule as the
            // submit arm, keyed on the rule the filing error
            // carries. Any other filing failure resets the streak:
            // the refusal shape changed.
            let mut reviews = ReviewQueue::new(queue);
            let escalate_reason = match err.validator_refusal_rule.as_deref() {
                Some(rule) => {
                    let (prev_rule, prev_count) =
                        reviews.validator_refusal(&candidate.instance, &candidate.reference);
                    let count = if prev_rule.as_deref() == Some(rule) {
                        prev_count.saturating_add(1)
                    } else {
                        1
                    };
                    if count >= VALIDATOR_REFUSAL_ESCALATE_AFTER {
                        Some(format!(
                            "validator refusal for {}: rule {rule} refused the filing {count} cycles in a row; escalating for a human",
                            candidate.package
                        ))
                    } else {
                        reviews.set_validator_refusal(
                            &candidate.instance,
                            &candidate.reference,
                            Some(rule),
                            count,
                        );
                        None
                    }
                }
                None => {
                    reviews.set_validator_refusal(
                        &candidate.instance,
                        &candidate.reference,
                        None,
                        0,
                    );
                    None
                }
            };
            if let Some(reason) = escalate_reason {
                reviews.escalate(
                    &candidate.instance,
                    &candidate.reference,
                    &reason,
                    None,
                    &candidate.fingerprint,
                );
                save_reviews(&mut reviews, dry_run)?;
                return Ok(ForwardOutcome::Escalated(reason));
            }
            // One save for the streak and the retry: the view
            // carries both, so a failure between two saves cannot
            // persist the streak without its backoff.
            log_deferring_forward(&candidate.package, &reason);
            let until = (now_unix() + RETRY_DELAY_SECS).to_string();
            reviews.set_submitter_retry_after(&candidate.instance, &candidate.reference, &until);
            save_reviews(&mut reviews, dry_run)?;
            Ok(ForwardOutcome::Skipped(reason))
        }
    }
}

/// Why a forward payload could not be built.
enum ForwardBuildError {
    /// Transient (a read failed): retry after an hour.
    Retryable(String),
    /// Permanent (the binding names no usable revision, the payload
    /// does not validate): escalate for a human — retrying reads
    /// the same immutable revision and fails the same way.
    Fatal(String),
    /// Authentication failed: stop the run.
    AuthFailed,
}

fn build_forward_payload(
    gateway: &dyn ObsGateway,
    candidate: &ForwardCandidate,
    original: &Request,
    factory_package: &str,
) -> Result<SrPayload, ForwardBuildError> {
    // The changes entry comes from the devel `.changes` file at the
    // binding revision, and the tree check below refuses when the
    // current devel tree moved since that revision: the forward
    // files the reviewed revision, not whatever the branch holds now.
    let Some(head) = candidate
        .binding_head
        .as_deref()
        .filter(|head| !head.is_empty())
    else {
        return Err(ForwardBuildError::Fatal(format!(
            "cannot build the forward for {}: the review binding names no source revision",
            candidate.package
        )));
    };
    let rev = match RevisionSpec::parse(head) {
        Ok(RevisionSpec::Sha(_)) => {
            return Err(ForwardBuildError::Fatal(format!(
                "cannot build the forward for {}: the binding revision {head:?} is a git SHA, not an OBS revision",
                candidate.package
            )));
        }
        Ok(rev) => rev,
        Err(_) => {
            return Err(ForwardBuildError::Fatal(format!(
                "cannot build the forward for {}: the binding revision {head:?} does not parse",
                candidate.package
            )));
        }
    };
    // The forward files the reviewed revision: re-list the devel
    // tree now and refuse when it moved since the review — filing
    // current devel content under a stale approval would file
    // unreviewed content with stale .changes/CVE metadata. A
    // failed listing defers (retryable); a moved tree escalates
    // (the binding is stale for this revision, and a human or a
    // new review decides).
    let current = match gateway.source_tree(&candidate.devel_project, &candidate.package) {
        Ok(files) => files,
        Err(err) => {
            if is_auth_error(&err) {
                return Err(ForwardBuildError::AuthFailed);
            }
            return Err(ForwardBuildError::Retryable(format!(
                "cannot build the forward for {}: cannot re-list the devel tree in {}: {err}",
                candidate.package, candidate.devel_project
            )));
        }
    };
    let pinned = match gateway.source_tree_at_rev(
        &candidate.devel_project,
        &candidate.package,
        &rev,
    ) {
        Ok(files) => files,
        Err(err) => {
            if is_auth_error(&err) {
                return Err(ForwardBuildError::AuthFailed);
            }
            if err.kind() == ErrorKind::NotFound {
                // The pinned revision is gone: retrying reads the
                // same immutable revision and fails the same way
                // forever, so the forward escalates like the
                // missing `.changes` arm below.
                return Err(ForwardBuildError::Fatal(format!(
                    "cannot build the forward for {}: the devel tree at the reviewed revision {head} is gone",
                    candidate.package
                )));
            }
            return Err(ForwardBuildError::Retryable(format!(
                "cannot build the forward for {}: cannot list the devel tree in {} at the reviewed revision {head}: {err}",
                candidate.package, candidate.devel_project
            )));
        }
    };
    // The plain listings cannot see a link target move (the
    // `_link` entry stands still) or a service rerun the tree
    // key drops: the expanded identities must also agree, and
    // both must be provable, or the approval does not cover
    // the tree that would file.
    let expanded_pin = match (&current.srcmd5, &pinned.srcmd5) {
        (Some(current), Some(pinned))
            if current.eq_ignore_ascii_case(pinned)
                && crate::obs_gateway::is_srcmd5_digest(pinned) =>
        {
            pinned.clone()
        }
        (Some(_), Some(_)) => {
            return Err(ForwardBuildError::Fatal(format!(
                "cannot build the forward for {}: the devel tree moved since the reviewed revision {head} — the approval no longer covers the current tree",
                candidate.package
            )));
        }
        // No expanded identity to judge (a broken link, an
        // unsettled service, a listing with no digest) is not a
        // moved tree: the state can settle, so the forward
        // defers instead of escalating on it.
        _ => {
            return Err(ForwardBuildError::Retryable(format!(
                "cannot build the forward for {}: the devel tree in {} carries no expanded srcmd5 to prove the reviewed revision {head}",
                candidate.package, candidate.devel_project
            )));
        }
    };
    // The binding itself must prove the reviewed expansion,
    // not only the two listings agreeing today: a linked or
    // serviced package's expansion is recomputed whenever it
    // is read, so the current and pinned expanded identities
    // agree even when the link target moved since the
    // review. A digest binding proves the tree only when it
    // names the expanded identity being filed — the
    // unexpanded digest and a stale expanded digest both
    // name another tree. A numeric binding freezes the
    // plain revision alone, so it proves the tree only when
    // neither listing is linked or serviced. Anything else
    // escalates: the binding is immutable, so retrying
    // proves nothing new.
    let binding_proves = match &rev {
        RevisionSpec::Md5(_) => head.eq_ignore_ascii_case(&expanded_pin),
        RevisionSpec::Rev(_) => !current.expansion_floats && !pinned.expansion_floats,
        RevisionSpec::Sha(_) => false,
    };
    if !binding_proves {
        return Err(ForwardBuildError::Fatal(format!(
            "cannot build the forward for {}: the binding revision {head} does not prove the expanded devel tree {expanded_pin} — a linked or serviced devel package's expansion floats with its target, so only a binding naming the expanded digest proves the reviewed tree",
            candidate.package
        )));
    }
    if !trees_equal(&current.files, &pinned.files) {
        return Err(ForwardBuildError::Fatal(format!(
            "cannot build the forward for {}: the devel tree moved since the reviewed revision {head} — the approval no longer covers the current tree",
            candidate.package
        )));
    }
    // The devel `.changes` read goes through geectl's retry
    // layer like the two listings above it; a failure past
    // that layer defers the forward on the `Retryable`
    // backoff instead of re-issuing inline here. It reads at
    // the pinned expanded revision, not the unexpanded binding
    // revision: the entry and CVEs the forward claims come
    // from exactly the tree the POST pins.
    let expanded_rev = RevisionSpec::parse(&expanded_pin).map_err(|err| {
        ForwardBuildError::Fatal(format!(
            "cannot build the forward for {}: the expanded identity {expanded_pin:?} does not parse: {err}",
            candidate.package
        ))
    })?;
    let changes = match gateway.source_file(
        &candidate.devel_project,
        &candidate.package,
        &format!("{}.changes", candidate.package),
        Some(expanded_rev),
    ) {
        Ok(changes) => changes,
        Err(err) if err.kind() == ErrorKind::NotFound => {
            return Err(ForwardBuildError::Fatal(format!(
                "cannot build the forward for {}: the devel package has no .changes file",
                candidate.package
            )));
        }
        Err(err) => {
            if is_auth_error(&err) {
                return Err(ForwardBuildError::AuthFailed);
            }
            return Err(ForwardBuildError::Retryable(format!(
                "cannot build the forward for {}: cannot read the devel .changes file in {} at the pinned expanded revision {expanded_pin}: {err}",
                candidate.package, candidate.devel_project
            )));
        }
    };
    let Some(entry) = latest_changes_entry(&changes) else {
        return Err(ForwardBuildError::Fatal(format!(
            "cannot build the forward for {}: the devel .changes file has no entry",
            candidate.package
        )));
    };
    let cves = cves_in_changes_entry(&entry);
    let description =
        ForwardLine::for_request(original.id, &original.creator).with_body(&original.description);
    // The target is the judged Factory name: the source stays the
    // devel package, the target the name the forward-check legs
    // matched — filing bar to Factory/bar after judging
    // Factory/foo would submit a package nobody checked.
    SrPayload::new_forward(
        &candidate.devel_project,
        &candidate.package,
        FACTORY_PROJECT,
        factory_package,
        &description,
        &entry,
        &cves,
    )
    // The reviewed tree's expanded identity pins the forward:
    // the POST files exactly that tree even when the devel
    // tree moves between the tree check above and the POST.
    // Pinning the binding revision alone would file whatever
    // a link target move expanded it to by POST time.
    .and_then(|payload| payload.without_cleanup().with_source_rev(&expanded_pin))
    .map_err(|err| {
        ForwardBuildError::Fatal(format!(
            "cannot build the forward payload for {}: {err}",
            candidate.package
        ))
    })
}

/// Defer a forward's filing by an hour: record the retry on the
/// review record so the next cycle skips it until then.
/// Log a forward deferral: the one deferral line the forward paths
/// share, so the text cannot drift between the two sites. A shared
/// const cannot carry it: `eprintln!` needs a literal format string.
fn log_deferring_forward(package: &str, reason: &str) {
    eprintln!("submitter: deferring the forward for {package}: {reason}");
}

fn set_submitter_retry(
    queue: &mut Queue,
    candidate: &ForwardCandidate,
    reason: &str,
    dry_run: &DryRun,
) -> Result<(), GeectlError> {
    log_deferring_forward(&candidate.package, reason);
    let until = (now_unix() + RETRY_DELAY_SECS).to_string();
    let mut reviews = ReviewQueue::new(queue);
    reviews.set_submitter_retry_after(&candidate.instance, &candidate.reference, &until);
    save_reviews(&mut reviews, dry_run)
}

/// True when two devel listings name the same plain tree:
/// every entry equal, `_link` and `_service:*` included. The
/// expanded identities are judged beside this in
/// `build_forward_payload`: a link target move leaves the
/// `_link` entry itself unchanged.
fn trees_equal(current: &BTreeMap<String, String>, pinned: &BTreeMap<String, String>) -> bool {
    current == pinned
}

/// The latest entry of a `.changes` file: the first block, from its
/// separator line to the separator line of the next entry (or the
/// end of the file). None when the file carries no entry.
pub fn latest_changes_entry(changes: &str) -> Option<String> {
    let mut entry = String::new();
    let mut started = false;
    for line in changes.lines() {
        if line.starts_with("---") {
            if started {
                break;
            }
            started = true;
        }
        if started {
            entry.push_str(line);
            entry.push('\n');
        }
    }
    if started {
        Some(entry.trim_end().to_string())
    } else {
        None
    }
}

/// The CVE ids named in a `.changes` entry, in order, deduplicated.
pub fn cves_in_changes_entry(entry: &str) -> Vec<CveId> {
    let mut cves = Vec::new();
    for token in entry.split(|c: char| !c.is_ascii_alphanumeric() && c != '-') {
        // The prefix folds case: a lowercase `cve-` id names the
        // same CVE the canonical parser normalizes (see
        // `CveId::parse`), so forwards keep their CVE metadata.
        let Some(rest) = token
            .get(..4)
            .filter(|prefix| prefix.eq_ignore_ascii_case("cve-"))
            .map(|_| &token[4..])
        else {
            continue;
        };
        let Some((year, number)) = rest.split_once('-') else {
            continue;
        };
        if year.len() == 4
            && year.bytes().all(|b| b.is_ascii_digit())
            && number.len() >= 4
            && number.bytes().all(|b| b.is_ascii_digit())
            && let Ok(cve) = CveId::parse(token)
            && !cves.contains(&cve)
        {
            cves.push(cve);
        }
    }
    cves
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::obs_gateway::FakeObsGateway;
    use crate::queue::{DedupChecks, HandoffDecision, HandoffKind, HandoffProgress, HandoffRecord};
    use crate::target::Target;
    use crate::worker::{OcrFinding, OcrGrade};
    use geectl::obs::{SourceUpdate, parse_request};

    fn test_queue() -> Queue {
        use std::sync::atomic::{AtomicU64, Ordering};
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let n = COUNTER.fetch_add(1, Ordering::SeqCst);
        let path = format!(
            "{}/freshcrab-submitter-test-queue-{}-{n}.json",
            crate::test_support::test_tmp_root().display(),
            std::process::id()
        );
        Queue::open(&path).expect("test queue")
    }

    use crate::test_support::live;

    fn config(daily_sr_cap: Option<u32>) -> Config {
        // Submitter tests judge live filing: report-only would
        // drain at the LiveGate and file nothing.
        Config {
            daily_sr_cap,
            report_only: false,
            ..Config::default()
        }
    }

    #[test]
    fn hold_unresolved_forward_requires_a_bare_eligible_name() {
        // The bound name a forward resolves through is a bare
        // package name: an empty or slash-containing membership
        // name is never eligible, even under the broad package
        // list with a valid unexcluded target.
        let hold = |packages: &[&str], exclusions: &[&str], membership: Option<&[&str]>| -> bool {
            let config = Config {
                packages: packages.iter().map(|name| name.to_string()).collect(),
                exclusions: exclusions.iter().map(|name| name.to_string()).collect(),
                ..Config::default()
            };
            let scope = config.prepare_scope(ForgeKind::Obs);
            let membership: Option<std::collections::BTreeSet<String>> =
                membership.map(|names| names.iter().map(|name| name.to_string()).collect());
            let facts = ForwardMembershipFacts::prepare(&config, &scope, membership.as_ref());
            let mut record = crate::review_queue::ReviewRecord::new(
                "obs:1001",
                "default",
                "obs",
                "Update foo to 2.0",
                "alice",
                None,
            );
            hold_unresolved_forward(
                &mut record,
                &scope,
                &facts,
                "devel:languages:python/foo",
                membership.as_ref(),
            );
            record.testing_mapping_hold
        };
        // Broad packages: only a bare unexcluded member holds.
        assert!(!hold(&[], &[], Some(&["a/b"])));
        assert!(!hold(&[], &[], Some(&[""])));
        assert!(hold(&[], &[], Some(&["bar"])));
        assert!(!hold(&[], &["bar"], Some(&["bar"])));
        assert!(!hold(&[], &[], Some(&[])));
        // A package list naming neither target nor member: the
        // member must be a configured bare package.
        assert!(hold(&["bar"], &[], Some(&["bar"])));
        assert!(!hold(&["bar"], &[], Some(&["baz"])));
        assert!(!hold(&["a/b"], &[], Some(&["a/b"])));
        // A package list naming the target: a bare member holds,
        // a slash member does not.
        assert!(hold(&["devel:languages:python/foo"], &[], Some(&["bar"])));
        assert!(!hold(&["devel:languages:python/foo"], &[], Some(&["a/b"])));
        // No membership: the target alone, or a bare configured
        // package, holds; a slash configured entry does not.
        assert!(hold(&[], &[], None));
        assert!(hold(&["bar"], &[], None));
        assert!(!hold(&["a/b"], &[], None));
        assert!(!hold(&[""], &[], None));
        // An excluded target package never holds.
        assert!(!hold(&[], &["foo"], Some(&["bar"])));
        assert!(!hold(&["bar"], &["foo"], None));
    }

    fn gate_files() -> BTreeMap<String, String> {
        BTreeMap::from([
            (
                "foo.spec".to_string(),
                "d41d8cd98f00b204e9800998ecf8427e".to_string(),
            ),
            (
                "foo.changes".to_string(),
                "d41d8cd98f00b204e9800998ecf8427e".to_string(),
            ),
        ])
    }

    /// A stamped entry for `foo`: a GREEN gate stamp (build `obs` +
    /// PASS review) over `gate_files`.
    fn stamped_entry() -> QueueEntry {
        let mut entry = QueueEntry::new(
            "foo",
            "1.9",
            "2.0",
            "repology",
            &Target::Factory,
            crate::queue::UpdateKind::Routine,
        );
        let files = gate_files();
        assert!(entry.record_gate_green_stamped(
            files,
            crate::provenance::EvidenceProvenance::Attested,
            crate::test_support::attested_gate_checks()
        ));
        assert!(
            entry.record_gate_identity(&crate::queue::StampIdentity::obs(
                "foo",
                crate::test_support::TEST_SOURCE_SRCMD5,
            ))
        );
        let tree = entry.gate_stamp.as_ref().unwrap().tree.clone();
        assert!(
            entry.record_gate_build_stamped("obs", crate::provenance::EvidenceProvenance::Attested)
        );
        assert!(entry.record_gate_review_stamped(
            &tree[..12],
            crate::test_support::TEST_GRADER_EVIDENCE_DIGEST,
            crate::provenance::EvidenceProvenance::Proven
        ));
        entry
    }

    fn submit_filing(tree: String) -> PendingFiling {
        submit_filing_for("foo", tree)
    }

    fn submit_filing_for(package: &str, tree: String) -> PendingFiling {
        PendingFiling {
            kind: "submit".to_string(),
            source_project: "home:alice:branches:devel:languages:python".to_string(),
            source_packages: vec![package.to_string()],
            target_project: "devel:languages:python".to_string(),
            target_releaseproject: None,
            description: format!("Update {package} to 2.0"),
            changes_entry: "- Update to 2.0".to_string(),
            cves: Vec::new(),
            tree,
            identity: crate::queue::StampIdentity {
                source_revs: [(
                    package.to_string(),
                    crate::test_support::TEST_SOURCE_SRCMD5.to_string(),
                )]
                .into_iter()
                .collect(),
                gitea_head_sha: None,
            },
            gitea_owner: None,
            gitea_repo: None,
            gitea_head: None,
            gitea_base: None,
            gitea_title: None,
            retry_after: None,
            validator_refusal_rule: None,
            validator_refusal_count: 0,
        }
    }

    fn maintenance_obs_filing(tree: String) -> PendingFiling {
        PendingFiling {
            kind: "maintenance-obs".to_string(),
            source_project: "home:scarabeus_iv:branches:OBS_Maintained:foo".to_string(),
            source_packages: vec!["foo.openSUSE_Leap_15.6_Update".to_string()],
            target_project: "openSUSE:Maintenance".to_string(),
            target_releaseproject: Some("openSUSE:Leap:15.6:Update".to_string()),
            description: "Update foo to 2.0".to_string(),
            changes_entry: "- Update to 2.0".to_string(),
            cves: vec!["CVE-2026-12345".to_string()],
            tree,
            identity: crate::queue::StampIdentity {
                source_revs: [(
                    "foo.openSUSE_Leap_15.6_Update".to_string(),
                    crate::test_support::TEST_SOURCE_SRCMD5.to_string(),
                )]
                .into_iter()
                .collect(),
                gitea_head_sha: None,
            },
            gitea_owner: None,
            gitea_repo: None,
            gitea_head: None,
            gitea_base: None,
            gitea_title: None,
            retry_after: None,
            validator_refusal_rule: None,
            validator_refusal_count: 0,
        }
    }

    #[test]
    fn filed_payloads_clean_up_branch_on_acceptance() {
        // OBS deletes the source branch package (and its project
        // when it was the last package) on acceptance when the
        // payload carries cleanup; both filing kinds must carry it.
        let submit =
            build_submit_payload(&submit_filing("tree".to_string()), Some("home:alice")).unwrap();
        assert_eq!(submit.source_update(), SourceUpdate::Cleanup);
        let entry = QueueEntry::new(
            "foo",
            "1.9",
            "2.0",
            "repology",
            &Target::Leap {
                version: "15.6".to_string(),
            },
            crate::queue::UpdateKind::Routine,
        );
        let incident =
            build_maintenance_payload(&entry, &maintenance_obs_filing("tree".to_string())).unwrap();
        assert_eq!(incident.source_update(), Some(SourceUpdate::Cleanup));
    }

    #[test]
    fn submit_cleanup_refuses_foreign_source() {
        // Cleanup deletes the source on acceptance and the direct
        // submit source is the per-submission home branch: a
        // filing naming a devel project, another user's home
        // branch, or a shared top-level home refuses instead of
        // deleting that source (or masking a wrong source behind
        // a silent no-cleanup filing).
        for source in [
            "devel:languages:python",
            "home:someoneelse:branches:foo",
            "home:alice",
        ] {
            let mut filing = submit_filing("tree".to_string());
            filing.source_project = source.to_string();
            let err = build_submit_payload(&filing, Some("home:alice")).unwrap_err();
            assert!(err.contains("cleanup"), "{source}: {err}");
        }
    }

    #[test]
    fn maintenance_named_release_project_must_match_entry_target() {
        // The release project derives from the entry target only:
        // a filing naming a different one escalates on both
        // maintenance arms instead of driving the definition
        // re-verification and the 1:1 baseline from the named
        // (wrong) project, and a kind that does not match the
        // entry target's route escalates the same way.
        let entry_for = |target: Target| {
            QueueEntry::new(
                "foo",
                "1.9",
                "2.0",
                "repology",
                &target,
                crate::queue::UpdateKind::Routine,
            )
        };
        let leap16 = entry_for(Target::Leap {
            version: "16.0".to_string(),
        });
        let mut filing = maintenance_gitea_filing("tree".to_string());
        assert_eq!(
            maintenance_release_project(&leap16, &filing).unwrap(),
            "openSUSE:Leap:16.0"
        );
        filing.target_releaseproject = Some("openSUSE:Leap:16.0".to_string());
        assert_eq!(
            maintenance_release_project(&leap16, &filing).unwrap(),
            "openSUSE:Leap:16.0"
        );
        filing.target_releaseproject = Some("openSUSE:Leap:15.6:Update".to_string());
        let err = maintenance_release_project(&leap16, &filing).unwrap_err();
        assert!(err.contains("openSUSE:Leap:15.6:Update"), "{err}");
        assert!(err.contains("openSUSE:Leap:16.0"), "{err}");

        let leap156 = entry_for(Target::Leap {
            version: "15.6".to_string(),
        });
        let mut filing = maintenance_obs_filing("tree".to_string());
        assert_eq!(
            maintenance_release_project(&leap156, &filing).unwrap(),
            "openSUSE:Leap:15.6:Update"
        );
        filing.target_releaseproject = Some("openSUSE:Leap:16.0".to_string());
        assert!(maintenance_release_project(&leap156, &filing).is_err());
        filing.target_releaseproject = None;
        assert!(maintenance_release_project(&leap156, &filing).is_err());

        // Kind/route mismatches and unmaintained targets name no
        // baseline, whatever the filing names.
        let factory = entry_for(Target::Factory);
        let mut filing = maintenance_gitea_filing("tree".to_string());
        filing.target_releaseproject = Some("openSUSE:Leap:15.6:Update".to_string());
        assert!(maintenance_release_project(&factory, &filing).is_err());
        assert!(
            maintenance_release_project(&leap16, &maintenance_obs_filing("tree".into())).is_err()
        );
        assert!(
            maintenance_release_project(&leap156, &maintenance_gitea_filing("tree".into()))
                .is_err()
        );
    }

    #[test]
    fn maintenance_gitea_named_release_override_escalates() {
        // Exact wrong-baseline shape: a Leap 16.0 entry whose
        // maintenance-gitea filing names the 15.6 update project,
        // with the definition and cells pinned for 15.6:Update.
        // The named project must not drive the judgement: the
        // filing escalates instead of filing on self-consistent
        // wrong-baseline evidence.
        let dry = live();
        let mut queue = test_queue();
        let tree = add_stamped_leap_entry(&mut queue);
        let mut filing = maintenance_gitea_filing(tree);
        filing.source_project = "home:scarabeus_iv:branches:OBS_Maintained:foo".to_string();
        filing.source_packages = vec!["foo.openSUSE_Leap_15.6_Update".to_string()];
        filing.target_releaseproject = Some("openSUSE:Leap:15.6:Update".to_string());
        queue
            .record_pending_filing("foo", filing, &dry)
            .expect("record filing");
        let mut gateway = FakeObsGateway::new();
        gateway.gitea_branch_files = Ok(gate_files());
        gateway.file_maintenance_update = Ok(Some(geectl::pull_request::Submitted {
            reference: geectl::pull_request::PullRequestRef::Gitea {
                owner: "pool".to_string(),
                repo: "foo".to_string(),
                number: 7,
            },
            superseded: Vec::new(),
            warnings: Vec::new(),
            validator_findings: Vec::new(),
            validator_skipped: Vec::new(),
            provenance: None,
            freshness: None,
        }));
        pin_maintenance_builds(&mut gateway);
        let report = run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, false)
            .expect("submitter run");
        assert_eq!(report.direct_filed, 0, "{:?}", report.outcomes);
        assert_eq!(report.escalated, 1, "{:?}", report.outcomes);
        assert!(
            report.outcomes[0]
                .reason
                .contains("openSUSE:Leap:15.6:Update"),
            "{}",
            report.outcomes[0].reason
        );
        assert!(queue.find("foo").unwrap().pending_filing.is_none());
    }

    #[test]
    fn maintenance_cleanup_refuses_foreign_source() {
        // Cleanup deletes the source on acceptance and applies to
        // home projects only: a filing naming a foreign source
        // refuses instead of deleting someone else's branch.
        let mut filing = maintenance_obs_filing("tree".to_string());
        filing.source_project = "devel:languages:python".to_string();
        let entry = QueueEntry::new(
            "foo",
            "1.9",
            "2.0",
            "repology",
            &Target::Leap {
                version: "15.6".to_string(),
            },
            crate::queue::UpdateKind::Routine,
        );
        let err = build_maintenance_payload(&entry, &filing).unwrap_err();
        assert!(err.contains("cleanup"), "{err}");
    }

    fn maintenance_gitea_filing(tree: String) -> PendingFiling {
        PendingFiling {
            kind: "maintenance-gitea".to_string(),
            source_project: "home:scarabeus_iv:branches:openSUSE:Leap:16.0:foo".to_string(),
            source_packages: vec!["foo".to_string()],
            target_project: "pool/foo".to_string(),
            target_releaseproject: None,
            description: "Update foo to 2.0".to_string(),
            changes_entry: "- Update to 2.0".to_string(),
            cves: vec!["CVE-2026-12345".to_string()],
            tree,
            identity: crate::queue::StampIdentity {
                source_revs: Default::default(),
                gitea_head_sha: Some(crate::test_support::TEST_GITEA_HEAD_SHA.to_string()),
            },
            gitea_owner: Some("pool".to_string()),
            gitea_repo: Some("foo".to_string()),
            gitea_head: Some("scarabeus_iv:foo-leap-16.0".to_string()),
            gitea_base: Some("slfo-1.2".to_string()),
            gitea_title: Some("Update foo to 2.0".to_string()),
            retry_after: None,
            validator_refusal_rule: None,
            validator_refusal_count: 0,
        }
    }

    fn stamped_entry_for(package: &str) -> QueueEntry {
        let mut entry = QueueEntry::new(
            package,
            "1.9",
            "2.0",
            "repology",
            &Target::Factory,
            crate::queue::UpdateKind::Routine,
        );
        let files = gate_files();
        assert!(entry.record_gate_green_stamped(
            files,
            crate::provenance::EvidenceProvenance::Attested,
            crate::test_support::attested_gate_checks()
        ));
        assert!(
            entry.record_gate_identity(&crate::queue::StampIdentity::obs(
                package,
                crate::test_support::TEST_SOURCE_SRCMD5,
            ))
        );
        let tree = entry.gate_stamp.as_ref().unwrap().tree.clone();
        assert!(
            entry.record_gate_build_stamped("obs", crate::provenance::EvidenceProvenance::Attested)
        );
        assert!(entry.record_gate_review_stamped(
            &tree[..12],
            crate::test_support::TEST_GRADER_EVIDENCE_DIGEST,
            crate::provenance::EvidenceProvenance::Proven
        ));
        entry
    }

    use crate::test_support::go_verdict;

    fn record_verdict(
        queue: &mut Queue,
        package: &str,
        verdict: OcrVerdict,
        tree: &str,
        dry: &DryRun,
    ) {
        if verdict.is_daemon_proven() {
            queue
                .record_daemon_ocr_verdict(package, "", verdict, tree, dry)
                .expect("record daemon verdict");
        } else {
            queue
                .record_ocr_verdict(package, "", verdict, tree, dry)
                .expect("record verdict");
        }
    }

    fn record_go_verdict(queue: &mut Queue, package: &str, tree: &str, dry: &DryRun) {
        // The stamped filing's verdict is the daemon grader's,
        // bound to the stamp — the shape the dispatcher records.
        let entry = queue.find(package).expect("entry").clone();
        let verdict = crate::test_support::daemon_go_verdict(&entry);
        record_verdict(queue, package, verdict, tree, dry);
    }

    fn daemon_nits(queue: &Queue, package: &str) -> OcrVerdict {
        crate::test_support::daemon_nits_verdict(queue.find(package).expect("entry"))
    }

    fn add_stamped_entry(queue: &mut Queue) -> String {
        // A stamped entry carries the clean GO verdict the
        // dispatcher records beside a filing: the
        // submitter's verdict leg passes, so tests that file a
        // stamped filing exercise the filing, not the verdict.
        // Tests that pin the verdict leg itself build the entry
        // without the verdict (see `add_unjudged_entry`).
        let entry = stamped_entry();
        let tree = entry.gate_stamp.as_ref().unwrap().tree.clone();
        queue
            .add(entry, DedupChecks::none(), &live())
            .expect("add entry");
        record_go_verdict(queue, "foo", &tree, &live());
        tree
    }

    /// A stamped entry with no recorded verdict: the verdict leg
    /// pins (absent, mismatched, GO-with-nits, NO-GO) start here.
    fn add_unjudged_entry(queue: &mut Queue) -> String {
        let entry = stamped_entry();
        let tree = entry.gate_stamp.as_ref().unwrap().tree.clone();
        queue
            .add(entry, DedupChecks::none(), &live())
            .expect("add entry");
        tree
    }

    #[test]
    fn deferred_routed_fix_checks_factory_scope_before_retry() {
        let mut queue = test_queue();
        crate::review_queue::route_obs_fix(&mut queue, "bar");
        let mut filing = submit_filing_for("bar", "tree".into());
        filing.target_project = "devel:tools".into();
        filing.retry_after = Some("9999999999".into());
        queue
            .record_pending_filing_for("bar", "default", filing, &live())
            .unwrap();
        let mut gateway = FakeObsGateway::new();
        gateway.obs_url = geectl::obs::OBS_API_BASE.into();
        gateway.devel_project = Ok(None);
        gateway
            .devel_project_by_key
            .insert("foo".into(), ("devel:tools".into(), "bar".into()));
        let mut retry = |cfg: &Config, name: Option<&str>| {
            let names = name.map(|n| std::collections::BTreeSet::from([n.to_string()]));
            let mut report = SubmitterReport::default();
            run_direct_filings(
                &mut queue,
                &gateway,
                cfg,
                Some("default"),
                &live(),
                crate::live_gate::MayAct::resolve(cfg, &live(), false),
                names.as_ref(),
                None,
                &mut report,
                &mut ExitDecisions::default(),
            )
            .unwrap();
            report.outcomes[0].reason.starts_with("retry backoff")
        };
        let mut cfg = Config::default();
        assert!(retry(&cfg, Some("foo")));
        assert!(!retry(&cfg, Some("bar")));
        cfg.packages = vec!["foo".into()];
        assert!(retry(&cfg, None));
        cfg.packages = vec!["bar".into()];
        assert!(!retry(&cfg, None));
        cfg.packages = vec!["devel:tools/bar".into()];
        assert!(retry(&cfg, None));
        cfg.exclusions.push("foo".into());
        assert!(!retry(&cfg, None));
    }

    #[test]
    fn excluded_direct_filing_waits_without_holding_a_slot() {
        let dry = live();
        let mut queue = test_queue();
        let tree = add_stamped_entry(&mut queue);
        queue
            .record_pending_filing("foo", submit_filing(tree), &dry)
            .unwrap();
        let entry = queue.find("foo").unwrap().clone();
        assert!(queue.reserve_sr_slot(Some(10), &entry));
        let mut gateway = FakeObsGateway::new();
        gateway.source_files = Ok(gate_files());
        gateway.file_submit = Ok(Some(("1400001".to_string(), Vec::new())));
        let mut cfg = config(Some(10));
        cfg.exclusions.push("foo".into());
        let report = run_submitter(&mut queue, &gateway, &cfg, None, &dry, false).unwrap();
        assert_eq!(report.direct_filed, 0);
        assert_eq!(report.direct_skipped, 1);
        assert_eq!(queue.sr_slots_remaining(Some(10)), Some(10));
        assert_eq!(
            queue.find("foo").unwrap().pending_filing,
            entry.pending_filing
        );
        cfg.exclusions.clear();
        let report = run_submitter_in_scope(
            &mut queue,
            &gateway,
            &cfg,
            None,
            &dry,
            crate::live_gate::MayAct::resolve(&cfg, &dry, false),
            Some(&Default::default()),
        )
        .unwrap();
        assert_eq!(report.direct_skipped, 1);
        assert_eq!(
            queue.find("foo").unwrap().pending_filing,
            entry.pending_filing
        );
        let report = run_submitter(&mut queue, &gateway, &cfg, None, &dry, false).unwrap();
        assert_eq!(report.direct_filed, 1);
    }

    fn parity_matrix(project: &str, cells: Vec<(&str, &str, &str)>) -> geectl::obs::BuildResults {
        geectl::obs::BuildResults {
            state: None,
            results: cells
                .into_iter()
                .map(|(repository, arch, code)| geectl::obs::BuildResult {
                    project: project.to_string(),
                    repository: repository.to_string(),
                    arch: arch.to_string(),
                    code: "published".to_string(),
                    state: "published".to_string(),
                    dirty: false,
                    details: None,
                    statuses: vec![geectl::obs::PackageBuildStatus {
                        package: "foo".to_string(),
                        code: code.to_string(),
                        details: None,
                    }],
                })
                .collect(),
        }
    }

    fn parity_gateway(
        candidate: geectl::obs::BuildResults,
        baseline: geectl::obs::BuildResults,
    ) -> FakeObsGateway {
        let mut gateway = FakeObsGateway::new();
        gateway.source_files = Ok(gate_files());
        gateway.file_submit = Ok(Some(("1400001".to_string(), Vec::new())));
        gateway.build_results_by_key.insert(
            (
                "home:alice:branches:devel:languages:python".to_string(),
                "foo".to_string(),
            ),
            Ok(candidate),
        );
        gateway.build_results_by_key.insert(
            ("devel:languages:python".to_string(), "foo".to_string()),
            Ok(baseline),
        );
        gateway
    }

    #[test]
    fn candidate_regression_defers_filing_for_determination() {
        // Candidate Leap unresolvable, previous version built
        // there: the filing defers hourly instead of filing,
        // and the pending filing is kept for the retry.
        let dry = live();
        let mut queue = test_queue();
        let tree = add_stamped_entry(&mut queue);
        queue
            .record_pending_filing("foo", submit_filing(tree), &dry)
            .expect("record filing");
        let gateway = parity_gateway(
            parity_matrix(
                "home:alice:branches:devel:languages:python",
                vec![
                    ("openSUSE_Tumbleweed", "x86_64", "succeeded"),
                    ("openSUSE_Leap_16.0", "x86_64", "unresolvable"),
                ],
            ),
            parity_matrix(
                "devel:languages:python",
                vec![
                    ("openSUSE_Factory", "x86_64", "succeeded"),
                    ("16.0", "x86_64", "succeeded"),
                ],
            ),
        );
        let report = run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, false)
            .expect("submitter run");
        assert_eq!(report.direct_filed, 0);
        assert!(
            report.outcomes[0].reason.contains("build regression"),
            "{}",
            report.outcomes[0].reason
        );
        assert!(queue.find("foo").unwrap().pending_filing.is_some());
    }

    #[test]
    fn pin_moving_after_parity_drops_the_filing_before_post() {
        // The bracket: the stamp check reads the pin current,
        // parity passes, and the source moves before the POST.
        // The filing drops stale and nothing posts — parity
        // evidence for the newer tree must not file the older
        // pinned tree.
        let dry = live();
        let mut queue = test_queue();
        let tree = add_stamped_entry(&mut queue);
        queue
            .record_pending_filing("foo", submit_filing(tree), &dry)
            .expect("record filing");
        let gateway = parity_gateway(
            parity_matrix(
                "home:alice:branches:devel:languages:python",
                vec![
                    ("openSUSE_Tumbleweed", "x86_64", "succeeded"),
                    ("openSUSE_Leap_16.0", "x86_64", "succeeded"),
                ],
            ),
            parity_matrix(
                "devel:languages:python",
                vec![
                    ("openSUSE_Factory", "x86_64", "succeeded"),
                    ("16.0", "x86_64", "succeeded"),
                ],
            ),
        );
        gateway.source_srcmd5_sequence.borrow_mut().extend([
            Some(crate::test_support::TEST_SOURCE_SRCMD5.to_string()),
            Some("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string()),
        ]);
        let report = run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, false)
            .expect("submitter run");
        assert_eq!(report.direct_filed, 0, "{:?}", report.outcomes);
        assert!(
            report.outcomes[0]
                .reason
                .contains("moved past the checked revision"),
            "{}",
            report.outcomes[0].reason
        );
        assert!(
            gateway.file_submit_payloads.borrow().is_empty(),
            "no POST on a moved pin"
        );
    }

    #[test]
    fn candidate_parity_broken_both_versions_files() {
        // Leap unresolvable in both versions is parity: the
        // filing files.
        let dry = live();
        let mut queue = test_queue();
        let tree = add_stamped_entry(&mut queue);
        queue
            .record_pending_filing("foo", submit_filing(tree), &dry)
            .expect("record filing");
        let gateway = parity_gateway(
            parity_matrix(
                "home:alice:branches:devel:languages:python",
                vec![
                    ("openSUSE_Tumbleweed", "x86_64", "succeeded"),
                    ("openSUSE_Leap_16.0", "x86_64", "unresolvable"),
                ],
            ),
            parity_matrix(
                "devel:languages:python",
                vec![
                    ("openSUSE_Factory", "x86_64", "succeeded"),
                    ("16.0", "x86_64", "unresolvable"),
                ],
            ),
        );
        let report = run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, false)
            .expect("submitter run");
        assert_eq!(report.direct_filed, 1);
    }

    #[test]
    fn candidate_undetermined_and_pending_defer_filing() {
        // Broken candidate with no baseline evidence defers
        // undetermined; a candidate still building defers
        // until it settles. Neither files.
        for (candidate_code, baseline_cells, needle) in [
            (
                "unresolvable",
                vec![("openSUSE_Factory", "x86_64", "succeeded")],
                "parity undetermined",
            ),
            (
                "building",
                vec![
                    ("openSUSE_Factory", "x86_64", "succeeded"),
                    ("16.0", "x86_64", "succeeded"),
                ],
                "build in flight",
            ),
        ] {
            let dry = live();
            let mut queue = test_queue();
            let tree = add_stamped_entry(&mut queue);
            queue
                .record_pending_filing("foo", submit_filing(tree), &dry)
                .expect("record filing");
            let gateway = parity_gateway(
                parity_matrix(
                    "home:alice:branches:devel:languages:python",
                    vec![
                        ("openSUSE_Tumbleweed", "x86_64", "succeeded"),
                        ("openSUSE_Leap_16.0", "x86_64", candidate_code),
                    ],
                ),
                parity_matrix("devel:languages:python", baseline_cells),
            );
            let report = run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, false)
                .expect("submitter run");
            assert_eq!(report.direct_filed, 0, "{candidate_code}");
            assert!(
                report.outcomes[0].reason.contains(needle),
                "{}",
                report.outcomes[0].reason
            );
            assert!(queue.find("foo").unwrap().pending_filing.is_some());
        }
    }

    #[test]
    fn candidate_no_answer_and_unread_baseline_never_file() {
        // No judged candidate cell (NoAnswer) and a baseline
        // matrix that cannot be read both defer undetermined:
        // the gate stamp proves the tree, never the build.
        for (candidate, baseline, needle) in [
            (
                Ok(parity_matrix(
                    "home:alice:branches:devel:languages:python",
                    vec![],
                )),
                Ok(parity_matrix("devel:languages:python", vec![])),
                "no build cells",
            ),
            (
                Ok(parity_matrix(
                    "home:alice:branches:devel:languages:python",
                    vec![("openSUSE_Tumbleweed", "x86_64", "succeeded")],
                )),
                Err(GeectlError::new(ErrorKind::NetworkError, "offline")),
                "baseline build evidence could not be read",
            ),
        ] {
            let dry = live();
            let mut queue = test_queue();
            let tree = add_stamped_entry(&mut queue);
            queue
                .record_pending_filing("foo", submit_filing(tree), &dry)
                .expect("record filing");
            let mut gateway = FakeObsGateway::new();
            gateway.source_files = Ok(gate_files());
            gateway.file_submit = Ok(Some(("1400001".to_string(), Vec::new())));
            gateway.build_results_by_key.insert(
                (
                    "home:alice:branches:devel:languages:python".to_string(),
                    "foo".to_string(),
                ),
                candidate,
            );
            gateway.build_results_by_key.insert(
                ("devel:languages:python".to_string(), "foo".to_string()),
                baseline,
            );
            let report = run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, false)
                .expect("submitter run");
            assert_eq!(report.direct_filed, 0, "{needle}");
            assert!(
                report.outcomes[0].reason.contains(needle),
                "{}",
                report.outcomes[0].reason
            );
            assert!(queue.find("foo").unwrap().pending_filing.is_some());
        }
    }

    fn maintenance_build_matrix(
        project: &str,
        package: &str,
        cells: Vec<(&str, &str)>,
    ) -> geectl::obs::BuildResults {
        // Production shape: the candidate branch project
        // carries the specified repository, the release
        // (update) project builds in `standard`.
        let repository = if project == "openSUSE:Leap:15.6:Update" {
            "standard"
        } else {
            "openSUSE_Leap_15.6_Update"
        };
        geectl::obs::BuildResults {
            state: None,
            results: cells
                .into_iter()
                .map(|(arch, code)| geectl::obs::BuildResult {
                    project: project.to_string(),
                    repository: repository.to_string(),
                    arch: arch.to_string(),
                    code: "published".to_string(),
                    state: "published".to_string(),
                    dirty: false,
                    details: None,
                    statuses: vec![geectl::obs::PackageBuildStatus {
                        package: package.to_string(),
                        code: code.to_string(),
                        details: None,
                    }],
                })
                .collect(),
        }
    }

    /// Pin identical 1:1 maintenance build matrices (candidate
    /// branch package against release-project package, every
    /// arch succeeded) so a maintenance filing test exercises
    /// its own leg, not the parity leg.
    fn pin_maintenance_builds(gateway: &mut FakeObsGateway) {
        pin_maintenance_repositories(gateway);
        let archs = vec![
            ("x86_64", "succeeded"),
            ("aarch64", "succeeded"),
            ("ppc64le", "succeeded"),
            ("s390x", "succeeded"),
        ];
        gateway.build_results_by_key.insert(
            (
                "home:scarabeus_iv:branches:OBS_Maintained:foo".to_string(),
                "foo.openSUSE_Leap_15.6_Update".to_string(),
            ),
            Ok(maintenance_build_matrix(
                "home:scarabeus_iv:branches:OBS_Maintained:foo",
                "foo.openSUSE_Leap_15.6_Update",
                archs.clone(),
            )),
        );
        gateway.build_results_by_key.insert(
            ("openSUSE:Leap:15.6:Update".to_string(), "foo".to_string()),
            Ok(maintenance_build_matrix(
                "openSUSE:Leap:15.6:Update",
                "foo",
                archs,
            )),
        );
    }

    /// A stamped entry on the Leap 16.0 target, with the clean
    /// GO verdict recorded beside it.
    /// A stamped entry on the Leap 15.6 target (the OBS
    /// maintenance route), with the clean GO verdict recorded
    /// beside it.
    fn add_stamped_leap156_entry(queue: &mut Queue) -> String {
        let mut entry = stamped_entry();
        entry.target = Target::Leap {
            version: "15.6".to_string(),
        };
        assert!(
            entry.record_gate_identity(&crate::queue::StampIdentity::obs(
                "foo.openSUSE_Leap_15.6_Update",
                crate::test_support::TEST_SOURCE_SRCMD5,
            ))
        );
        let tree = entry.gate_stamp.as_ref().unwrap().tree.clone();
        queue
            .add(entry, DedupChecks::none(), &live())
            .expect("add entry");
        record_go_verdict(queue, "foo", &tree, &live());
        tree
    }

    fn add_stamped_leap_entry(queue: &mut Queue) -> String {
        let mut entry = stamped_entry();
        entry.target = Target::Leap {
            version: "16.0".to_string(),
        };
        assert!(
            entry.record_gate_identity(&crate::queue::StampIdentity::gitea(
                crate::test_support::TEST_GITEA_HEAD_SHA,
            ))
        );
        let tree = entry.gate_stamp.as_ref().unwrap().tree.clone();
        queue
            .add(entry, DedupChecks::none(), &live())
            .expect("add entry");
        record_go_verdict(queue, "foo", &tree, &live());
        tree
    }

    fn gitea_build_matrix(
        project: &str,
        repository: &str,
        cells: Vec<(&str, Vec<(&str, &str)>)>,
    ) -> geectl::obs::BuildResults {
        geectl::obs::BuildResults {
            state: None,
            results: cells
                .into_iter()
                .map(|(arch, statuses)| geectl::obs::BuildResult {
                    project: project.to_string(),
                    repository: repository.to_string(),
                    arch: arch.to_string(),
                    code: "published".to_string(),
                    state: "published".to_string(),
                    dirty: false,
                    details: None,
                    statuses: statuses
                        .into_iter()
                        .map(|(package, code)| geectl::obs::PackageBuildStatus {
                            package: package.to_string(),
                            code: code.to_string(),
                            details: None,
                        })
                        .collect(),
                })
                .collect(),
        }
    }

    /// Pin identical 1:1 Leap 16.0 build matrices for the
    /// maintenance-gitea leg: candidate branch package against
    /// the Leap project package, main and flavor succeeded on
    /// x86_64, aarch64 and ppc64le, in production shape: the
    /// candidate in the specified repository, the Leap
    /// release project in `standard`.
    fn pin_gitea_builds(gateway: &mut FakeObsGateway) {
        pin_gitea_repositories(gateway);
        let cells = vec![
            (
                "x86_64",
                vec![("foo", "succeeded"), ("foo:flavor", "succeeded")],
            ),
            (
                "aarch64",
                vec![("foo", "succeeded"), ("foo:flavor", "succeeded")],
            ),
            (
                "ppc64le",
                vec![("foo", "succeeded"), ("foo:flavor", "succeeded")],
            ),
        ];
        gateway.build_results_by_key.insert(
            (
                "home:scarabeus_iv:branches:openSUSE:Leap:16.0:foo".to_string(),
                "foo".to_string(),
            ),
            Ok(gitea_build_matrix(
                "home:scarabeus_iv:branches:openSUSE:Leap:16.0:foo",
                "openSUSE_Leap_16.0",
                cells.clone(),
            )),
        );
        gateway.build_results_by_key.insert(
            ("openSUSE:Leap:16.0".to_string(), "foo".to_string()),
            Ok(gitea_build_matrix("openSUSE:Leap:16.0", "standard", cells)),
        );
    }

    #[test]
    fn maintenance_regression_on_unsampled_arch_defers_filing() {
        // Maintenance is 100% 1:1: ppc64le breaking blocks the
        // incident even with x86_64/aarch64 green. Exact 1:1
        // files.
        for (ppc_code, filed) in [("unresolvable", 0), ("succeeded", 1)] {
            let dry = live();
            let mut queue = test_queue();
            let tree = add_stamped_leap156_entry(&mut queue);
            queue
                .record_pending_filing("foo", maintenance_obs_filing(tree), &dry)
                .expect("record filing");
            let mut gateway = FakeObsGateway::new();
            gateway.source_files = Ok(gate_files());
            gateway.file_maintenance_update = Ok(Some(geectl::pull_request::Submitted {
                reference: geectl::pull_request::PullRequestRef::Obs(1400002),
                superseded: Vec::new(),
                warnings: Vec::new(),
                validator_findings: Vec::new(),
                validator_skipped: Vec::new(),
                provenance: None,
                freshness: None,
            }));
            pin_maintenance_builds(&mut gateway);
            gateway.build_results_by_key.insert(
                (
                    "home:scarabeus_iv:branches:OBS_Maintained:foo".to_string(),
                    "foo.openSUSE_Leap_15.6_Update".to_string(),
                ),
                Ok(maintenance_build_matrix(
                    "home:scarabeus_iv:branches:OBS_Maintained:foo",
                    "foo.openSUSE_Leap_15.6_Update",
                    vec![
                        ("x86_64", "succeeded"),
                        ("aarch64", "succeeded"),
                        ("ppc64le", ppc_code),
                        ("s390x", "succeeded"),
                    ],
                )),
            );
            let report = run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, false)
                .expect("submitter run");
            assert_eq!(
                report.direct_filed,
                filed,
                "{ppc_code}: {:?}",
                report
                    .outcomes
                    .iter()
                    .map(|o| o.reason.clone())
                    .collect::<Vec<_>>()
            );
            if filed == 0 {
                assert!(
                    report.outcomes[0].reason.contains("maintenance regression"),
                    "{}",
                    report.outcomes[0].reason
                );
                assert!(queue.find("foo").unwrap().pending_filing.is_some());
            }
        }
    }

    /// Pin the exact specified-repository definitions for the
    /// maintenance-obs fixture: the release project's
    /// `standard` and the candidate's specified repository
    /// against it, every arch.
    fn pin_maintenance_repositories(gateway: &mut FakeObsGateway) {
        let archs = ["x86_64", "aarch64", "ppc64le", "s390x"];
        gateway.repositories_by_project.borrow_mut().insert(
            "openSUSE:Leap:15.6:Update".to_string(),
            Ok(vec![crate::test_support::repository(
                "standard",
                &archs,
                &[("openSUSE:Leap:15.6:Update", "standard")],
            )]),
        );
        gateway.repositories_by_project.borrow_mut().insert(
            "home:scarabeus_iv:branches:OBS_Maintained:foo".to_string(),
            Ok(vec![crate::test_support::repository(
                "openSUSE_Leap_15.6_Update",
                &archs,
                &[("openSUSE:Leap:15.6:Update", "standard")],
            )]),
        );
    }

    /// Pin the exact specified-repository definitions for the
    /// maintenance-gitea fixture.
    fn pin_gitea_repositories(gateway: &mut FakeObsGateway) {
        let archs = ["x86_64", "aarch64", "ppc64le"];
        gateway.repositories_by_project.borrow_mut().insert(
            "openSUSE:Leap:16.0".to_string(),
            Ok(vec![crate::test_support::repository(
                "standard",
                &archs,
                &[("openSUSE:Leap:16.0", "standard")],
            )]),
        );
        gateway.repositories_by_project.borrow_mut().insert(
            "home:scarabeus_iv:branches:openSUSE:Leap:16.0:foo".to_string(),
            Ok(vec![crate::test_support::repository(
                "openSUSE_Leap_16.0",
                &archs,
                &[("openSUSE:Leap:16.0", "standard")],
            )]),
        );
    }

    #[test]
    fn maintenance_filing_reverifies_specified_repository_definition() {
        // Settled exact 1:1 cells are not filing evidence when
        // the candidate repository definition drifted after
        // the worker finished, or was never there (a legacy
        // pending filing): both maintenance arms escalate
        // naming the gap instead of filing on wrong-baseline
        // cells or deferring undetermined hourly forever.
        let submitted = || {
            Ok(Some(geectl::pull_request::Submitted {
                reference: geectl::pull_request::PullRequestRef::Obs(1400002),
                superseded: Vec::new(),
                warnings: Vec::new(),
                validator_findings: Vec::new(),
                validator_skipped: Vec::new(),
                provenance: None,
                freshness: None,
            }))
        };
        // Gitea arm: definition repointed at Factory.
        {
            let dry = live();
            let mut queue = test_queue();
            let tree = add_stamped_leap_entry(&mut queue);
            queue
                .record_pending_filing("foo", maintenance_gitea_filing(tree), &dry)
                .expect("record filing");
            let mut gateway = FakeObsGateway::new();
            gateway.gitea_branch_files = Ok(gate_files());
            gateway.file_maintenance_update = submitted();
            pin_gitea_builds(&mut gateway);
            pin_gitea_repositories(&mut gateway);
            gateway.repositories_by_project.borrow_mut().insert(
                "home:scarabeus_iv:branches:openSUSE:Leap:16.0:foo".to_string(),
                Ok(vec![crate::test_support::repository(
                    "openSUSE_Leap_16.0",
                    &["x86_64", "aarch64", "ppc64le"],
                    &[("openSUSE:Factory", "standard")],
                )]),
            );
            let report = run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, false)
                .expect("submitter run");
            assert_eq!(report.direct_filed, 0, "{:?}", report.outcomes);
            assert_eq!(report.escalated, 1, "{:?}", report.outcomes);
            assert!(
                report.outcomes[0].reason.contains("openSUSE_Leap_16.0"),
                "{}",
                report.outcomes[0].reason
            );
            assert!(queue.find("foo").unwrap().pending_filing.is_none());
            assert!(gateway.file_maintenance_update_calls.borrow().is_empty());
        }
        // OBS arm: candidate never got the specified
        // repository; stale settled cells do not file.
        {
            let dry = live();
            let mut queue = test_queue();
            let tree = add_stamped_leap156_entry(&mut queue);
            queue
                .record_pending_filing("foo", maintenance_obs_filing(tree), &dry)
                .expect("record filing");
            let mut gateway = FakeObsGateway::new();
            gateway.source_files = Ok(gate_files());
            gateway.file_maintenance_update = submitted();
            pin_maintenance_builds(&mut gateway);
            pin_maintenance_repositories(&mut gateway);
            gateway.repositories_by_project.borrow_mut().insert(
                "home:scarabeus_iv:branches:OBS_Maintained:foo".to_string(),
                Ok(Vec::new()),
            );
            let report = run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, false)
                .expect("submitter run");
            assert_eq!(report.direct_filed, 0, "{:?}", report.outcomes);
            assert_eq!(report.escalated, 1, "{:?}", report.outcomes);
            assert!(
                report.outcomes[0]
                    .reason
                    .contains("openSUSE_Leap_15.6_Update"),
                "{}",
                report.outcomes[0].reason
            );
            assert!(queue.find("foo").unwrap().pending_filing.is_none());
            assert!(gateway.file_maintenance_update_calls.borrow().is_empty());
        }
        // OBS arm: exact path/archs plus a download-on-demand
        // source is another definition at filing time too.
        {
            let dry = live();
            let mut queue = test_queue();
            let tree = add_stamped_leap156_entry(&mut queue);
            queue
                .record_pending_filing("foo", maintenance_obs_filing(tree), &dry)
                .expect("record filing");
            let mut gateway = FakeObsGateway::new();
            gateway.source_files = Ok(gate_files());
            gateway.file_maintenance_update = submitted();
            pin_maintenance_builds(&mut gateway);
            pin_maintenance_repositories(&mut gateway);
            let mut repository = crate::test_support::repository(
                "openSUSE_Leap_15.6_Update",
                &["x86_64", "aarch64", "ppc64le", "s390x"],
                &[("openSUSE:Leap:15.6:Update", "standard")],
            );
            repository.downloads.push(geectl::obs::RepositoryDownload {
                arch: Some("x86_64".to_string()),
                url: "https://example.com/repo".to_string(),
                repotype: Some("rpmmd".to_string()),
                archfilter: None,
                pubkey: None,
                master: None,
            });
            gateway.repositories_by_project.borrow_mut().insert(
                "home:scarabeus_iv:branches:OBS_Maintained:foo".to_string(),
                Ok(vec![repository]),
            );
            let report = run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, false)
                .expect("submitter run");
            assert_eq!(report.direct_filed, 0, "{:?}", report.outcomes);
            assert_eq!(report.escalated, 1, "{:?}", report.outcomes);
            assert!(
                report.outcomes[0].reason.contains("downloads"),
                "{}",
                report.outcomes[0].reason
            );
            assert!(queue.find("foo").unwrap().pending_filing.is_none());
        }
        // Auth reading the definition stops the run; the
        // filing stays pending and nothing files.
        {
            let dry = live();
            let mut queue = test_queue();
            let tree = add_stamped_leap_entry(&mut queue);
            queue
                .record_pending_filing("foo", maintenance_gitea_filing(tree), &dry)
                .expect("record filing");
            let mut gateway = FakeObsGateway::new();
            gateway.gitea_branch_files = Ok(gate_files());
            gateway.file_maintenance_update = submitted();
            pin_gitea_builds(&mut gateway);
            pin_gitea_repositories(&mut gateway);
            gateway.repositories_by_project.borrow_mut().insert(
                "home:scarabeus_iv:branches:openSUSE:Leap:16.0:foo".to_string(),
                Err(GeectlError::new(ErrorKind::AuthFailed, "unauthorized")),
            );
            let err = run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, false)
                .expect_err("auth stops the run");
            assert!(err.to_string().contains("authentication"), "{err}");
            let _ = crate::error::take_auth_rejection();
            assert!(queue.find("foo").unwrap().pending_filing.is_some());
            assert!(gateway.file_maintenance_update_calls.borrow().is_empty());
        }
        // A transient definition read defers hourly, filing
        // kept: it is not a definition gap to escalate.
        {
            let dry = live();
            let mut queue = test_queue();
            let tree = add_stamped_leap_entry(&mut queue);
            queue
                .record_pending_filing("foo", maintenance_gitea_filing(tree), &dry)
                .expect("record filing");
            let mut gateway = FakeObsGateway::new();
            gateway.gitea_branch_files = Ok(gate_files());
            gateway.file_maintenance_update = submitted();
            pin_gitea_builds(&mut gateway);
            pin_gitea_repositories(&mut gateway);
            gateway.repositories_by_project.borrow_mut().insert(
                "openSUSE:Leap:16.0".to_string(),
                Err(GeectlError::new(ErrorKind::ServerError, "boom")),
            );
            let report = run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, false)
                .expect("submitter run");
            assert_eq!(report.direct_filed, 0, "{:?}", report.outcomes);
            assert_eq!(report.escalated, 0, "{:?}", report.outcomes);
            assert!(
                queue
                    .find("foo")
                    .unwrap()
                    .pending_filing
                    .as_ref()
                    .is_some_and(|filing| filing.retry_after.is_some()),
                "transient read defers with backoff"
            );
        }
    }

    #[test]
    fn maintenance_missing_cell_and_no_baseline_defer_filing() {
        // A missing candidate arch and a missing baseline both
        // defer: maintenance never files without exact 1:1.
        for pin_baseline in [true, false] {
            let dry = live();
            let mut queue = test_queue();
            let tree = add_stamped_leap156_entry(&mut queue);
            queue
                .record_pending_filing("foo", maintenance_obs_filing(tree), &dry)
                .expect("record filing");
            let mut gateway = FakeObsGateway::new();
            gateway.source_files = Ok(gate_files());
            pin_maintenance_builds(&mut gateway);
            if pin_baseline {
                // Candidate missing s390x.
                gateway.build_results_by_key.insert(
                    (
                        "home:scarabeus_iv:branches:OBS_Maintained:foo".to_string(),
                        "foo.openSUSE_Leap_15.6_Update".to_string(),
                    ),
                    Ok(maintenance_build_matrix(
                        "home:scarabeus_iv:branches:OBS_Maintained:foo",
                        "foo.openSUSE_Leap_15.6_Update",
                        vec![
                            ("x86_64", "succeeded"),
                            ("aarch64", "succeeded"),
                            ("ppc64le", "succeeded"),
                        ],
                    )),
                );
            } else {
                gateway
                    .build_results_by_key
                    .remove(&("openSUSE:Leap:15.6:Update".to_string(), "foo".to_string()));
            }
            let report = run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, false)
                .expect("submitter run");
            assert_eq!(report.direct_filed, 0, "pin_baseline={pin_baseline}");
            assert!(queue.find("foo").unwrap().pending_filing.is_some());
        }
    }

    #[test]
    fn maintenance_gitea_without_candidate_source_defers() {
        // No candidate OBS build matrix exists for the filing:
        // it escalates naming the missing candidate evidence
        // instead of deferring undetermined hourly forever.
        // The gate stamp alone never files a maintenance
        // update.
        let dry = live();
        let mut queue = test_queue();
        let tree = add_stamped_leap_entry(&mut queue);
        let mut filing = maintenance_gitea_filing(tree);
        filing.source_project = String::new();
        queue
            .record_pending_filing("foo", filing, &dry)
            .expect("record filing");
        let mut gateway = FakeObsGateway::new();
        gateway.gitea_branch_files = Ok(gate_files());
        gateway.file_maintenance_update = Ok(None);
        pin_gitea_builds(&mut gateway);
        let report = run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, false)
            .expect("submitter run");
        assert_eq!(report.direct_filed, 0);
        assert_eq!(report.direct_planned, 0);
        assert_eq!(report.escalated, 1, "{:?}", report.outcomes);
        assert!(
            report.outcomes[0]
                .reason
                .contains("missing candidate build evidence"),
            "{}",
            report.outcomes[0].reason
        );
        assert!(
            gateway.build_results_calls.borrow().is_empty(),
            "no matrix judges without a candidate project: {:?}",
            gateway.build_results_calls.borrow()
        );
        assert!(queue.find("foo").unwrap().pending_filing.is_none());
    }

    #[test]
    fn maintenance_gitea_without_leap_baseline_defers() {
        // A maintenance-gitea filing whose entry target is not
        // Leap names no baseline project to compare against:
        // escalate naming the gap, read nothing, never file
        // on the stamp alone or defer undetermined forever.
        let dry = live();
        let mut queue = test_queue();
        let mut entry = stamped_entry();
        assert!(
            entry.record_gate_identity(&crate::queue::StampIdentity::gitea(
                crate::test_support::TEST_GITEA_HEAD_SHA,
            ))
        );
        let tree = entry.gate_stamp.as_ref().unwrap().tree.clone();
        queue.add(entry, DedupChecks::none(), &dry).expect("add");
        record_go_verdict(&mut queue, "foo", &tree, &dry);
        queue
            .record_pending_filing("foo", maintenance_gitea_filing(tree), &dry)
            .expect("record filing");
        let mut gateway = FakeObsGateway::new();
        gateway.gitea_branch_files = Ok(gate_files());
        gateway.file_maintenance_update = Ok(None);
        pin_gitea_builds(&mut gateway);
        let report = run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, false)
            .expect("submitter run");
        assert_eq!(report.direct_filed, 0);
        assert_eq!(report.direct_planned, 0);
        assert_eq!(report.escalated, 1, "{:?}", report.outcomes);
        assert!(
            report.outcomes[0]
                .reason
                .contains("no Leap baseline project"),
            "{}",
            report.outcomes[0].reason
        );
        assert!(gateway.build_results_calls.borrow().is_empty());
        assert!(queue.find("foo").unwrap().pending_filing.is_none());
    }

    #[test]
    fn maintenance_gitea_judged_exact_1to1_files_and_plans() {
        // Exact 1:1 candidate/baseline matrices, flavor
        // included: the live run files the pull request, the
        // dry run plans it.
        for dry_run in [false, true] {
            let dry = live();
            let mut queue = test_queue();
            let tree = add_stamped_leap_entry(&mut queue);
            queue
                .record_pending_filing("foo", maintenance_gitea_filing(tree), &dry)
                .expect("record filing");
            let mut gateway = FakeObsGateway::new();
            gateway.gitea_branch_files = Ok(gate_files());
            gateway.file_maintenance_update = Ok(Some(geectl::pull_request::Submitted {
                reference: geectl::pull_request::PullRequestRef::Gitea {
                    owner: "pool".to_string(),
                    repo: "foo".to_string(),
                    number: 7,
                },
                superseded: Vec::new(),
                warnings: Vec::new(),
                validator_findings: Vec::new(),
                validator_skipped: Vec::new(),
                provenance: None,
                freshness: None,
            }));
            pin_gitea_builds(&mut gateway);
            if dry_run {
                gateway.file_maintenance_update = Ok(None);
            }
            let run_dry = DryRun::new(dry_run);
            let report = run_submitter(
                &mut queue,
                &gateway,
                &config(Some(10)),
                None,
                &run_dry,
                false,
            )
            .expect("submitter run");
            if dry_run {
                assert_eq!(report.direct_filed, 0);
                assert_eq!(report.direct_planned, 1);
            } else {
                assert_eq!(report.direct_filed, 1, "{:?}", report.outcomes);
                assert_eq!(report.direct_planned, 0);
                // The pull request pins the checked head: the
                // options the gateway received carry it, so
                // geectl refuses a fork branch that moved past
                // the stamped tree instead of opening the PR
                // on it.
                let calls = gateway.file_maintenance_update_calls();
                assert_eq!(calls.len(), 1);
                match &calls[0] {
                    MaintenanceTarget::Gitea { options, .. } => assert_eq!(
                        options.expected_head_sha.as_deref(),
                        Some(crate::test_support::TEST_GITEA_HEAD_SHA)
                    ),
                    other => panic!("expected a Gitea target, got {other:?}"),
                }
            }
        }
    }

    #[test]
    fn worker_produced_maintenance_gitea_filing_files_through_submission() {
        // The worker resolves the candidate build project for
        // the Gitea route and carries it in the filing, so the
        // submitter can read the candidate matrix and judge it
        // 1:1 against the Leap baseline instead of deferring
        // forever on missing candidate evidence.
        struct CompletedExecutor;
        impl crate::worker::UpdateExecutor for CompletedExecutor {
            fn execute(
                &self,
                _plan: &crate::worker::UpdatePlan,
                _gateway: &dyn ObsGateway,
                _dry_run: &DryRun,
                _report: &mut dyn FnMut(&str, crate::queue::HandoffProgress) -> Result<(), String>,
                _handoff: Option<&HandoffRecord>,
                _handoff_decision: Option<&crate::queue::HandoffDecision>,
            ) -> Result<crate::worker::Execution, String> {
                Ok(crate::worker::Execution::Completed(
                    crate::worker::CompletedSteps::all(),
                    OcrVerdict::go(
                        "abc123".to_string(),
                        "ocr-run-1".to_string(),
                        Some("ocr-model".to_string()),
                        "2026-12-09T17:30:00Z".to_string(),
                    )
                    .expect("grader names the OCR run"),
                    crate::worker::CompletedEvidence::clean(),
                ))
            }

            fn stop_spawn(&self, _spawn: &crate::queue::SpawnRecord) -> bool {
                // Fake confirmer: this stub spawns no container,
                // so no orphan stands — never shell host podman.
                true
            }

            fn spawn_backend(&self) -> Option<crate::config::AgentBackend> {
                // Spawns nothing: the intent names no backend.
                None
            }
        }
        let dry = live();
        let mut queue = test_queue();
        let mut entry = QueueEntry::new(
            "foo",
            "1.9",
            "2.0",
            "repology",
            &Target::Leap {
                version: "16.0".to_string(),
            },
            crate::queue::UpdateKind::Security,
        );
        entry.cves = vec!["CVE-2026-12345".to_string()];
        queue
            .add(entry.clone(), DedupChecks::none(), &dry)
            .expect("queue add");
        let mut gateway = crate::test_support::gateway_for_leap_16_foo();
        let spec = "Name:           foo\nVersion:        1.9\nRelease:        0\nSummary:        Foo test package\nLicense:        MIT\nSource0:        foo-1.9.tar.gz\n\n%description\nFoo test package.\n\n%changelog\n".to_string();
        let branch_changes = "-------------------------------------------------------------------\nSun Dec  6 12:00:00 UTC 2026 - Tomas Chvatal <tomas.chvatal@gmail.com>\n\n- Backport the upstream fix (Release bump, no version change).\n  * Fix CVE-2026-12345.\n\n-------------------------------------------------------------------\nTue Dec  1 12:00:00 UTC 2026 - Tomas Chvatal <tomas.chvatal@gmail.com>\n\n- Update to 1.9.\n".to_string();
        let target_changes = "-------------------------------------------------------------------\nTue Dec  1 12:00:00 UTC 2026 - Tomas Chvatal <tomas.chvatal@gmail.com>\n\n- Update to 1.9.\n".to_string();
        for (owner, branch, changes) in [
            ("scarabeus_iv", "foo-leap-16.0", branch_changes.clone()),
            ("pool", "slfo-1.2", target_changes.clone()),
        ] {
            gateway.gitea_file_by_key.insert(
                (
                    owner.to_string(),
                    "foo".to_string(),
                    branch.to_string(),
                    "foo.spec".to_string(),
                ),
                spec.clone(),
            );
            gateway.gitea_file_by_key.insert(
                (
                    owner.to_string(),
                    "foo".to_string(),
                    branch.to_string(),
                    "foo.changes".to_string(),
                ),
                changes,
            );
        }
        gateway.gitea_branch_files = Ok(BTreeMap::from([
            ("foo.spec".to_string(), crate::worker::gitea_blob_sha(&spec)),
            (
                "foo.changes".to_string(),
                crate::worker::gitea_blob_sha(&branch_changes),
            ),
            (
                "foo-1.9.tar.gz".to_string(),
                crate::worker::gitea_blob_sha("tarball"),
            ),
        ]));
        // The pool base listing, keyed apart from the fix
        // branch listing: the grader verifies the base
        // snapshot against it.
        gateway.gitea_branch_files_by_key.insert(
            (
                "pool".to_string(),
                "foo".to_string(),
                "slfo-1.2".to_string(),
            ),
            BTreeMap::from([
                ("foo.spec".to_string(), crate::worker::gitea_blob_sha(&spec)),
                (
                    "foo.changes".to_string(),
                    crate::worker::gitea_blob_sha(&target_changes),
                ),
                (
                    "foo-1.9.tar.gz".to_string(),
                    crate::worker::gitea_blob_sha("tarball"),
                ),
            ]),
        );
        let executor = CompletedExecutor;
        let worker = crate::worker::Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
        let filing = match worker.run(&entry, &mut queue) {
            crate::worker::WorkerOutcome::ReadyToFile { plan, filing, .. } => {
                assert_eq!(
                    plan.branch_project.as_deref(),
                    Some("home:scarabeus_iv:branches:foo-2.0")
                );
                *filing
            }
            other => panic!("expected ReadyToFile, got {other:?}"),
        };
        assert_eq!(filing.kind, "maintenance-gitea");
        assert_eq!(
            filing.source_project, "home:scarabeus_iv:branches:foo-2.0",
            "the filing carries the candidate build project"
        );
        let tree = filing.tree.clone();
        queue
            .record_pending_filing("foo", filing, &dry)
            .expect("record filing");
        record_go_verdict(&mut queue, "foo", &tree, &dry);
        let cells = vec![
            (
                "x86_64",
                vec![("foo", "succeeded"), ("foo:flavor", "succeeded")],
            ),
            (
                "aarch64",
                vec![("foo", "succeeded"), ("foo:flavor", "succeeded")],
            ),
            (
                "ppc64le",
                vec![("foo", "succeeded"), ("foo:flavor", "succeeded")],
            ),
        ];
        gateway.build_results_by_key.insert(
            (
                "home:scarabeus_iv:branches:foo-2.0".to_string(),
                "foo".to_string(),
            ),
            Ok(gitea_build_matrix(
                "home:scarabeus_iv:branches:foo-2.0",
                "openSUSE_Leap_16.0",
                cells.clone(),
            )),
        );
        gateway.build_results_by_key.insert(
            ("openSUSE:Leap:16.0".to_string(), "foo".to_string()),
            Ok(gitea_build_matrix("openSUSE:Leap:16.0", "standard", cells)),
        );
        gateway.file_maintenance_update = Ok(Some(geectl::pull_request::Submitted {
            reference: geectl::pull_request::PullRequestRef::Gitea {
                owner: "pool".to_string(),
                repo: "foo".to_string(),
                number: 7,
            },
            superseded: Vec::new(),
            warnings: Vec::new(),
            validator_findings: Vec::new(),
            validator_skipped: Vec::new(),
            provenance: None,
            freshness: None,
        }));
        let report = run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, false)
            .expect("submitter run");
        assert_eq!(report.direct_filed, 1, "{:?}", report.outcomes);
        assert!(
            gateway.build_results_calls.borrow().contains(&(
                "home:scarabeus_iv:branches:foo-2.0".to_string(),
                "foo".to_string()
            )),
            "candidate matrix read from the carried project: {:?}",
            gateway.build_results_calls.borrow()
        );
    }

    #[test]
    fn maintenance_gitea_flavor_and_arch_regression_defers() {
        // A flavor regression and an unsampled-arch regression
        // both defer the pull request: maintenance is 100% 1:1
        // on the Gitea arm too.
        for (arch, package) in [("aarch64", "foo:flavor"), ("ppc64le", "foo")] {
            let dry = live();
            let mut queue = test_queue();
            let tree = add_stamped_leap_entry(&mut queue);
            queue
                .record_pending_filing("foo", maintenance_gitea_filing(tree), &dry)
                .expect("record filing");
            let mut gateway = FakeObsGateway::new();
            gateway.gitea_branch_files = Ok(gate_files());
            gateway.file_maintenance_update = Ok(None);
            pin_gitea_builds(&mut gateway);
            let mut cells = vec![
                (
                    "x86_64",
                    vec![("foo", "succeeded"), ("foo:flavor", "succeeded")],
                ),
                (
                    "aarch64",
                    vec![("foo", "succeeded"), ("foo:flavor", "succeeded")],
                ),
                (
                    "ppc64le",
                    vec![("foo", "succeeded"), ("foo:flavor", "succeeded")],
                ),
            ];
            for (cell_arch, statuses) in &mut cells {
                if *cell_arch == arch {
                    for (status_package, code) in statuses.iter_mut() {
                        if *status_package == package {
                            *code = "failed";
                        }
                    }
                }
            }
            gateway.build_results_by_key.insert(
                (
                    "home:scarabeus_iv:branches:openSUSE:Leap:16.0:foo".to_string(),
                    "foo".to_string(),
                ),
                Ok(gitea_build_matrix(
                    "home:scarabeus_iv:branches:openSUSE:Leap:16.0:foo",
                    "openSUSE_Leap_16.0",
                    cells,
                )),
            );
            let report = run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, false)
                .expect("submitter run");
            assert_eq!(report.direct_filed, 0, "{arch} {package}");
            assert_eq!(report.direct_planned, 0, "{arch} {package}");
            assert!(
                report.outcomes[0].reason.contains("maintenance regression"),
                "{arch} {package}: {}",
                report.outcomes[0].reason
            );
            assert!(queue.find("foo").unwrap().pending_filing.is_some());
        }
    }

    #[test]
    fn maintenance_baseline_and_candidate_read_failures() {
        // Baseline auth stops the run; a baseline read failure
        // defers undetermined; a candidate read failure defers;
        // candidate auth stops the run. None files.
        for (leg, kind, stops) in [
            ("baseline", ErrorKind::AuthFailed, true),
            ("baseline", ErrorKind::InternalError, false),
            ("candidate", ErrorKind::InternalError, false),
            ("candidate", ErrorKind::AuthFailed, true),
        ] {
            // Each leg is its own cycle: drain the auth circuit
            // breaker a stopping leg notes.
            let _ = crate::error::take_auth_rejection();
            let dry = live();
            let mut queue = test_queue();
            let tree = add_stamped_leap_entry(&mut queue);
            queue
                .record_pending_filing("foo", maintenance_gitea_filing(tree), &dry)
                .expect("record filing");
            let mut gateway = FakeObsGateway::new();
            gateway.gitea_branch_files = Ok(gate_files());
            gateway.file_maintenance_update = Ok(None);
            pin_gitea_builds(&mut gateway);
            let key = if leg == "baseline" {
                ("openSUSE:Leap:16.0".to_string(), "foo".to_string())
            } else {
                (
                    "home:scarabeus_iv:branches:openSUSE:Leap:16.0:foo".to_string(),
                    "foo".to_string(),
                )
            };
            gateway
                .build_results_by_key
                .insert(key, Err(GeectlError::new(kind, "read failed")));
            let result = run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, false);
            if stops {
                let err = result.expect_err("an auth failure must fail the run");
                assert_eq!(err.kind(), ErrorKind::AuthFailed, "{leg}");
            } else {
                let report = result.expect("submitter run");
                assert_eq!(report.direct_filed, 0, "{leg}");
                assert_eq!(report.direct_planned, 0, "{leg}");
                assert!(
                    queue.find("foo").unwrap().pending_filing.is_some(),
                    "{leg} filing kept"
                );
            }
        }
    }

    #[test]
    fn maintenance_second_source_package_regression_defers() {
        // Every source package judges 1:1: the second package
        // regressing on an unsampled arch defers the incident
        // even with the first package exact.
        let dry = live();
        let mut queue = test_queue();
        let mut entry = stamped_entry();
        entry.target = Target::Leap {
            version: "15.6".to_string(),
        };
        assert!(
            entry.record_gate_identity(&crate::queue::StampIdentity {
                source_revs: [
                    (
                        "foo.openSUSE_Leap_15.6_Update".to_string(),
                        crate::test_support::TEST_SOURCE_SRCMD5.to_string(),
                    ),
                    (
                        "bar.openSUSE_Leap_15.6_Update".to_string(),
                        crate::test_support::TEST_SOURCE_SRCMD5.to_string(),
                    ),
                ]
                .into_iter()
                .collect(),
                gitea_head_sha: None,
            })
        );
        let tree = entry.gate_stamp.as_ref().unwrap().tree.clone();
        queue.add(entry, DedupChecks::none(), &dry).expect("add");
        record_go_verdict(&mut queue, "foo", &tree, &dry);
        let mut filing = maintenance_obs_filing(tree);
        filing
            .source_packages
            .push("bar.openSUSE_Leap_15.6_Update".to_string());
        filing.identity.source_revs.insert(
            "bar.openSUSE_Leap_15.6_Update".to_string(),
            crate::test_support::TEST_SOURCE_SRCMD5.to_string(),
        );
        queue
            .record_pending_filing("foo", filing, &dry)
            .expect("record filing");
        let mut gateway = FakeObsGateway::new();
        gateway.source_files = Ok(gate_files());
        gateway.file_maintenance_update = Ok(None);
        pin_maintenance_builds(&mut gateway);
        gateway.build_results_by_key.insert(
            (
                "home:scarabeus_iv:branches:OBS_Maintained:foo".to_string(),
                "bar.openSUSE_Leap_15.6_Update".to_string(),
            ),
            Ok(maintenance_build_matrix(
                "home:scarabeus_iv:branches:OBS_Maintained:foo",
                "bar.openSUSE_Leap_15.6_Update",
                vec![
                    ("x86_64", "succeeded"),
                    ("aarch64", "succeeded"),
                    ("ppc64le", "unresolvable"),
                    ("s390x", "succeeded"),
                ],
            )),
        );
        gateway.build_results_by_key.insert(
            ("openSUSE:Leap:15.6:Update".to_string(), "bar".to_string()),
            Ok(maintenance_build_matrix(
                "openSUSE:Leap:15.6:Update",
                "bar",
                vec![
                    ("x86_64", "succeeded"),
                    ("aarch64", "succeeded"),
                    ("ppc64le", "succeeded"),
                    ("s390x", "succeeded"),
                ],
            )),
        );
        let report = run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, false)
            .expect("submitter run");
        assert_eq!(report.direct_filed, 0);
        assert!(
            report.outcomes[0].reason.contains("maintenance regression"),
            "{}",
            report.outcomes[0].reason
        );
        assert!(queue.find("foo").unwrap().pending_filing.is_some());
    }

    #[test]
    fn maintenance_empty_source_packages_defers_undetermined() {
        // No source package names no candidate matrix to judge:
        // both contexts escalate undetermined (the shape check
        // escalates it before parity in the filing path).
        let entry = stamped_entry();
        let gateway = FakeObsGateway::new();
        let mut filing = maintenance_obs_filing("tree".to_string());
        filing.source_packages.clear();
        match candidate_parity(&gateway, &entry, &filing).expect("parity judgement") {
            CandidateParity::Escalate(reason) => {
                assert!(reason.contains("undetermined"), "{reason}");
            }
            _ => panic!("maintenance escalates on no source package"),
        }
        let mut filing = submit_filing("tree".to_string());
        filing.source_packages.clear();
        match candidate_parity(&gateway, &entry, &filing).expect("parity judgement") {
            CandidateParity::Escalate(reason) => {
                assert!(reason.contains("undetermined"), "{reason}");
            }
            _ => panic!("devel escalates on no source package"),
        }
    }

    #[test]
    fn direct_submit_files_and_marks_done() {
        let dry = live();
        let mut queue = test_queue();
        let tree = add_stamped_entry(&mut queue);
        queue
            .record_pending_filing("foo", submit_filing(tree), &dry)
            .expect("record filing");
        let mut gateway = FakeObsGateway::new();
        gateway.source_files = Ok(gate_files());
        gateway.file_submit = Ok(Some(("1400001".to_string(), Vec::new())));
        let report = run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, false)
            .expect("submitter run");
        assert_eq!(report.direct_filed, 1);
        assert_eq!(report.direct_skipped, 0);
        let entry = queue
            .entries()
            .iter()
            .find(|entry| entry.package == "foo")
            .expect("entry");
        assert_eq!(entry.status, "done");
        assert_eq!(entry.sr_id.as_deref(), Some("1400001"));
        assert!(entry.pending_filing.is_none());
        let original = queue.outcomes.obs_submits[0].clone();
        assert_eq!(original.instance, "default");
        assert_eq!(original.id, "1400001");
        assert_eq!(original.at.to_string(), *entry.filed_at.as_ref().unwrap());
        assert_eq!(original.state, crate::outcomes::Filing::Open);
        queue.load().unwrap();
        queue.outcomes.reconcile(&gateway, original.at);
        assert_eq!(
            queue.outcomes.obs_submits[0].state,
            crate::outcomes::Filing::Unknown
        );
        gateway.show_request =
            Ok(parse_request(&accepted_request_xml().replace("1001", "1400001")).unwrap());
        queue.outcomes.reconcile(&gateway, original.at + 86_400);
        queue.save(&dry).unwrap();
        queue.load().unwrap();
        queue.outcomes.reconcile(&gateway, original.at + 86_400);
        assert_eq!(
            queue.outcomes.obs_submits,
            vec![crate::outcomes::Outcome {
                state: crate::outcomes::Filing::Accepted,
                ..original
            }]
        );
    }

    #[test]
    fn filing_cannot_follow_default_to_another_obs_server() {
        use crate::outcomes::Filing;
        let mut queue = test_queue();
        let tree = add_stamped_entry(&mut queue);
        queue
            .record_pending_filing("foo", submit_filing(tree), &live())
            .unwrap();
        let mut gateway = FakeObsGateway::new();
        gateway.source_files = Ok(gate_files());
        gateway.file_submit = Ok(Some(("1001".into(), Vec::new())));
        gateway.show_request = Ok(parse_request(accepted_request_xml()).unwrap());
        run_submitter(
            &mut queue,
            &gateway,
            &config(Some(10)),
            None,
            &live(),
            false,
        )
        .unwrap();
        queue.load().unwrap();
        let mut reassigned = FakeObsGateway::new();
        reassigned.obs_url = "https://other.example.org".into();
        reassigned.show_request = gateway.show_request.clone();
        gateway.by_instance.insert("default".into(), reassigned);
        queue.outcomes.reconcile(&gateway, now_unix());
        assert_eq!(queue.outcomes.obs_submits[0].state, Filing::Unknown);
        let fallback = gateway.by_instance.remove("default").unwrap();
        queue.outcomes.reconcile(&fallback, now_unix());
        assert_eq!(queue.outcomes.obs_submits[0].state, Filing::Unknown);
        queue.outcomes.reconcile(&gateway, now_unix());
        assert_eq!(queue.outcomes.obs_submits[0].state, Filing::Accepted);
    }

    #[test]
    fn root_submit_polls_the_filing_client_without_a_default_alias() {
        for alias in ["other", "default"] {
            let mut queue = test_queue();
            let tree = add_stamped_entry(&mut queue);
            queue
                .record_pending_filing("foo", submit_filing(tree), &live())
                .unwrap();
            let mut gateway = FakeObsGateway::new();
            gateway.source_files = Ok(gate_files());
            gateway.file_submit = Ok(Some(("1001".into(), Vec::new())));
            gateway.show_request = Ok(parse_request(accepted_request_xml()).unwrap());
            let mut other = FakeObsGateway::new();
            other.obs_url = "https://api.other.example.org".into();
            gateway.by_instance.insert(alias.into(), other);
            let report = run_submitter(
                &mut queue,
                &gateway,
                &config(Some(10)),
                None,
                &live(),
                false,
            )
            .unwrap();
            assert_eq!(report.direct_filed, 1);
            queue.load().unwrap();
            queue.outcomes.reconcile(&gateway, now_unix());
            let row = &queue.outcomes.obs_submits[0];
            assert_eq!(row.state, crate::outcomes::Filing::Accepted, "{alias}");
            assert_eq!(row.instance, "");
        }
    }

    #[test]
    fn direct_submit_routes_by_entry_instance() {
        let dry = live();
        let mut queue = test_queue();
        let mut entry = stamped_entry();
        entry.instance = "suse".to_string();
        let tree = entry.gate_stamp.as_ref().unwrap().tree.clone();
        let verdict = crate::test_support::daemon_go_verdict(&entry);
        queue
            .add(entry, DedupChecks::none(), &dry)
            .expect("add entry");
        queue
            .record_daemon_ocr_verdict("foo", "suse", verdict, &tree, &dry)
            .expect("record verdict");
        queue
            .record_pending_filing_for("foo", "suse", submit_filing(tree), &dry)
            .expect("record filing");
        let mut default_gateway = FakeObsGateway::new();
        default_gateway.source_files = Ok(gate_files());
        default_gateway.file_submit = Ok(Some(("1400001".to_string(), Vec::new())));
        let mut suse_gateway = FakeObsGateway::new();
        suse_gateway.source_files = Ok(gate_files());
        suse_gateway.file_submit = Ok(Some(("1400002".to_string(), Vec::new())));
        let mut gateway = FakeObsGateway::new();
        gateway.source_files = Ok(gate_files());
        gateway
            .by_instance
            .insert("default".to_string(), default_gateway);
        gateway.by_instance.insert("suse".to_string(), suse_gateway);
        let report = run_submitter(
            &mut queue,
            &gateway,
            &config(Some(10)),
            Some("default"),
            &dry,
            false,
        )
        .expect("submitter run");
        assert_eq!(report.direct_filed, 1);
        let entry = queue
            .entries()
            .iter()
            .find(|entry| entry.package == "foo")
            .expect("entry");
        assert_eq!(entry.status, "done");
        // The filed id is the suse fake's, not the default fake's:
        // the filing went through the entry's instance client.
        assert_eq!(entry.sr_id.as_deref(), Some("1400002"));
        assert_eq!(queue.outcomes.obs_submits[0].instance, "suse");
        assert!(entry.pending_filing.is_none());
    }

    #[test]
    fn direct_submit_escalates_when_the_entry_instance_has_no_client() {
        let dry = live();
        let mut queue = test_queue();
        let mut entry = stamped_entry();
        entry.instance = "missing".to_string();
        let tree = entry.gate_stamp.as_ref().unwrap().tree.clone();
        queue
            .add(entry, DedupChecks::none(), &dry)
            .expect("add entry");
        queue
            .record_ocr_verdict("foo", "missing", go_verdict(&tree), &tree, &dry)
            .expect("record verdict");
        queue
            .record_pending_filing_for("foo", "missing", submit_filing(tree), &dry)
            .expect("record filing");
        let mut default_gateway = FakeObsGateway::new();
        default_gateway.source_files = Ok(gate_files());
        default_gateway.file_submit = Ok(Some(("1400001".to_string(), Vec::new())));
        let mut gateway = FakeObsGateway::new();
        gateway.source_files = Ok(gate_files());
        gateway
            .by_instance
            .insert("default".to_string(), default_gateway);
        let report = run_submitter(
            &mut queue,
            &gateway,
            &config(Some(10)),
            Some("default"),
            &dry,
            false,
        )
        .expect("submitter run");
        assert_eq!(report.direct_filed, 0);
        assert_eq!(report.escalated, 1);
        let entry = queue
            .entries()
            .iter()
            .find(|entry| entry.package == "foo")
            .expect("entry");
        // The filing is dropped and the entry escalated, naming
        // the missing instance; nothing was filed through any
        // client, so no sr id is recorded.
        assert!(entry.pending_filing.is_none());
        assert_eq!(entry.status, "escalated");
        assert!(entry.sr_id.is_none());
        assert_eq!(report.outcomes.len(), 1);
        assert_eq!(report.outcomes[0].outcome, "escalated");
        assert!(
            report.outcomes[0]
                .reason
                .contains("no OBS client for instance \"missing\""),
            "wrong escalation reason: {}",
            report.outcomes[0].reason
        );
    }

    #[test]
    fn direct_submit_files_with_unlimited_cap() {
        // A 0 daily SR cap is unlimited (None): the live run files
        // the stamped filing instead of stopping at the cap.
        let dry = live();
        let mut queue = test_queue();
        let tree = add_stamped_entry(&mut queue);
        queue
            .record_pending_filing("foo", submit_filing(tree), &dry)
            .expect("record filing");
        let mut gateway = FakeObsGateway::new();
        gateway.source_files = Ok(gate_files());
        gateway.file_submit = Ok(Some(("1400001".to_string(), Vec::new())));
        let report = run_submitter(&mut queue, &gateway, &config(None), None, &dry, false)
            .expect("submitter run");
        assert_eq!(report.direct_filed, 1);
        assert_eq!(report.direct_skipped, 0);
        let entry = queue
            .entries()
            .iter()
            .find(|entry| entry.package == "foo")
            .expect("entry");
        assert_eq!(entry.status, "done");
        assert_eq!(entry.sr_id.as_deref(), Some("1400001"));
        assert!(entry.pending_filing.is_none());
    }

    #[test]
    fn direct_backoff_filing_releases_reserved_slot() {
        // A filing waiting out its retry backoff holds its
        // dispatch-run cap slot until the submitter decides it:
        // the backoff skip is a decision, so the slot is released
        // before continuing — without the release the slot stays
        // reserved for the rest of the run and the cap stops
        // filings that should file.
        let dry = live();
        let mut queue = test_queue();
        let tree = add_stamped_entry(&mut queue);
        let mut filing = submit_filing(tree);
        filing.retry_after = Some((crate::queue::now_unix() + 3600).to_string());
        queue
            .record_pending_filing("foo", filing, &dry)
            .expect("record filing");
        let entry = queue.find("foo").expect("entry").clone();
        assert!(queue.reserve_sr_slot(Some(10), &entry));
        assert_eq!(queue.sr_slots_remaining(Some(10)), Some(9));
        let gateway = FakeObsGateway::new();
        let report = run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, false)
            .expect("submitter run");
        assert_eq!(report.direct_skipped, 1);
        assert_eq!(report.outcomes[0].outcome, "skipped");
        assert!(
            report.outcomes[0].reason.contains("retry backoff"),
            "the skip names the backoff: {}",
            report.outcomes[0].reason
        );
        assert_eq!(queue.sr_slots_remaining(Some(10)), Some(10));
    }

    #[test]
    fn direct_testing_hold_releases_reserved_slot() {
        // A filing held in testing mode spends none of the daily
        // SR cap: its dispatch-run slot is released before the
        // hold continues, like the backoff skip above.
        let dry = live();
        let mut queue = test_queue();
        let tree = add_stamped_entry(&mut queue);
        queue
            .record_pending_filing("foo", submit_filing(tree), &dry)
            .expect("record filing");
        let entry = queue.find("foo").expect("entry").clone();
        assert!(queue.reserve_sr_slot(Some(10), &entry));
        assert_eq!(queue.sr_slots_remaining(Some(10)), Some(9));
        let gateway = FakeObsGateway::new();
        let report = run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, true)
            .expect("submitter run");
        assert_eq!(report.direct_held, 1);
        assert_eq!(report.outcomes[0].outcome, "held");
        assert_eq!(queue.sr_slots_remaining(Some(10)), Some(10));
    }

    #[test]
    fn direct_testing_flip_on_shared_gate_holds_filing() {
        // Live snapshot, testing on the shared gate: the
        // submitter holds the filing instead of filing live
        // under a testing gate.
        let dry = live();
        let mut queue = test_queue();
        let tree = add_stamped_entry(&mut queue);
        queue
            .record_pending_filing("foo", submit_filing(tree), &dry)
            .expect("record filing");
        let gateway = FakeObsGateway::new();
        let state = std::sync::Arc::new(crate::worker_broker::BrokerState::new(
            crate::live_gate::LiveGate::Testing,
        ));
        let report = run_submitter_with_state(
            &mut queue,
            &gateway,
            &config(Some(10)),
            None,
            &dry,
            crate::live_gate::MayAct::resolve(&config(Some(10)), &dry, false),
            None,
            Some(&state),
        )
        .expect("submitter run");
        assert_eq!(report.direct_held, 1);
        assert_eq!(report.direct_filed, 0);
        assert!(queue.find("foo").unwrap().testing);
    }

    #[test]
    fn direct_graduated_testing_entry_stops_on_safe_flip() {
        // A graduated entry files in unchanged testing, but a
        // Testing -> kill/report/dry flip on the shared gate
        // drain-holds it like a live filing: graduation
        // releases the testing hold, never the brake.
        for gate in [
            crate::live_gate::LiveGate::KillSwitch,
            crate::live_gate::LiveGate::ReportOnly,
            crate::live_gate::LiveGate::DryRun,
        ] {
            let dry = live();
            let mut queue = test_queue();
            let mut entry = stamped_entry();
            entry.testing_graduated = true;
            let tree = entry.gate_stamp.as_ref().unwrap().tree.clone();
            queue.add(entry, DedupChecks::none(), &dry).expect("add");
            record_go_verdict(&mut queue, "foo", &tree, &dry);
            queue
                .record_pending_filing("foo", submit_filing(tree), &dry)
                .expect("record filing");
            let mut gateway = FakeObsGateway::new();
            gateway.source_files = Ok(gate_files());
            gateway.file_submit = Ok(Some(("1400001".to_string(), Vec::new())));
            let state = std::sync::Arc::new(crate::worker_broker::BrokerState::new(gate));
            let report = run_submitter_with_state(
                &mut queue,
                &gateway,
                &config(Some(10)),
                None,
                &dry,
                crate::live_gate::MayAct::resolve(&config(Some(10)), &dry, true),
                None,
                Some(&state),
            )
            .expect("submitter run");
            assert_eq!(report.direct_filed, 0, "{gate:?}");
            assert_eq!(report.direct_held, 1, "{gate:?}");
            assert!(queue.find("foo").unwrap().sr_id.is_none(), "{gate:?}");
        }
        // Unchanged testing on the shared gate binds nothing:
        // the graduated entry still files.
        let dry = live();
        let mut queue = test_queue();
        let mut entry = stamped_entry();
        entry.testing_graduated = true;
        let tree = entry.gate_stamp.as_ref().unwrap().tree.clone();
        queue.add(entry, DedupChecks::none(), &dry).expect("add");
        record_go_verdict(&mut queue, "foo", &tree, &dry);
        queue
            .record_pending_filing("foo", submit_filing(tree), &dry)
            .expect("record filing");
        let mut gateway = FakeObsGateway::new();
        gateway.source_files = Ok(gate_files());
        gateway.file_submit = Ok(Some(("1400001".to_string(), Vec::new())));
        let state = std::sync::Arc::new(crate::worker_broker::BrokerState::new(
            crate::live_gate::LiveGate::Testing,
        ));
        let report = run_submitter_with_state(
            &mut queue,
            &gateway,
            &config(Some(10)),
            None,
            &dry,
            crate::live_gate::MayAct::resolve(&config(Some(10)), &dry, true),
            None,
            Some(&state),
        )
        .expect("submitter run");
        assert_eq!(report.direct_filed, 1);
    }

    #[test]
    fn direct_auth_latch_on_shared_gate_stops_filing() {
        // A broker auth failure latched the shared state:
        // the submitter presents nothing further and the
        // pending filing stands for the breaker probe.
        let dry = live();
        let mut queue = test_queue();
        let tree = add_stamped_entry(&mut queue);
        queue
            .record_pending_filing("foo", submit_filing(tree), &dry)
            .expect("record filing");
        let gateway = FakeObsGateway::new();
        let state = std::sync::Arc::new(crate::worker_broker::BrokerState::default());
        state.trip_auth_latch();
        let report = run_submitter_with_state(
            &mut queue,
            &gateway,
            &config(Some(10)),
            None,
            &dry,
            crate::live_gate::MayAct::resolve(&config(Some(10)), &dry, false),
            None,
            Some(&state),
        )
        .expect("submitter run");
        assert_eq!(report.direct_filed, 0);
        assert!(queue.find("foo").unwrap().pending_filing.is_some());
    }

    #[test]
    fn direct_mid_loop_drain_hold_survives_reload_without_forwards() {
        // A safe flip landing while the first filing files
        // drain-holds the remaining filing mid-loop. The hold
        // must persist even when the forward pass then sees
        // nothing left to hold: a reload must not restore the
        // held filing as unheld work.
        let dry = live();
        let dir = crate::test_support::test_tempdir().unwrap();
        let path = dir.path().join("queue.json");
        let path = path.to_str().unwrap().to_string();
        let mut queue = Queue::open(&path).unwrap();
        let tree = add_stamped_entry(&mut queue);
        queue
            .record_pending_filing("foo", submit_filing(tree), &dry)
            .expect("record filing");
        let bar = stamped_entry_for("bar");
        let bar_tree = bar.gate_stamp.as_ref().unwrap().tree.clone();
        queue.add(bar, DedupChecks::none(), &dry).expect("add bar");
        queue
            .record_pending_filing("bar", submit_filing_for("bar", bar_tree.clone()), &dry)
            .expect("record bar filing");
        record_go_verdict(&mut queue, "bar", &bar_tree, &dry);
        queue.save(&dry).unwrap();
        let mut gateway = FakeObsGateway::new();
        gateway.source_files = Ok(gate_files());
        gateway.file_submit = Ok(Some(("1400001".to_string(), Vec::new())));
        let state = std::sync::Arc::new(crate::worker_broker::BrokerState::new(
            crate::live_gate::LiveGate::Live,
        ));
        let flip_state = state.clone();
        *gateway.file_submit_hook.borrow_mut() = Some(std::rc::Rc::new(move || {
            flip_state.tighten_gate(crate::live_gate::LiveGate::KillSwitch);
        }));
        let report = run_submitter_with_state(
            &mut queue,
            &gateway,
            &config(Some(10)),
            None,
            &dry,
            crate::live_gate::MayAct::resolve(&config(Some(10)), &dry, false),
            None,
            Some(&state),
        )
        .expect("submitter run");
        assert_eq!(report.direct_filed, 1, "{report:?}");
        assert_eq!(report.direct_held, 1, "{report:?}");
        assert_eq!(report.forwards_held, 0, "{report:?}");
        drop(queue);
        let queue = Queue::open(&path).unwrap();
        let bar = queue.find("bar").expect("bar entry");
        assert!(bar.testing, "mid-loop drain hold lost on reload");
        assert!(bar.pending_filing.is_some(), "held filing stands");
    }

    #[test]
    fn direct_mid_loop_flip_beside_auth_latch_still_drain_holds() {
        // A safe flip and an auth latch landing together
        // mid-loop: the flip binds first, so the remaining
        // filing is drain-held and persisted. Stopping on
        // the latch alone would leave it unheld for a
        // restart that lifts the brake before the next
        // cycle drains.
        let dry = live();
        let dir = crate::test_support::test_tempdir().unwrap();
        let path = dir.path().join("queue.json");
        let path = path.to_str().unwrap().to_string();
        let mut queue = Queue::open(&path).unwrap();
        let tree = add_stamped_entry(&mut queue);
        queue
            .record_pending_filing("foo", submit_filing(tree), &dry)
            .expect("record filing");
        let bar = stamped_entry_for("bar");
        let bar_tree = bar.gate_stamp.as_ref().unwrap().tree.clone();
        queue.add(bar, DedupChecks::none(), &dry).expect("add bar");
        queue
            .record_pending_filing("bar", submit_filing_for("bar", bar_tree.clone()), &dry)
            .expect("record bar filing");
        record_go_verdict(&mut queue, "bar", &bar_tree, &dry);
        queue.save(&dry).unwrap();
        let mut gateway = FakeObsGateway::new();
        gateway.source_files = Ok(gate_files());
        gateway.file_submit = Ok(Some(("1400001".to_string(), Vec::new())));
        let state = std::sync::Arc::new(crate::worker_broker::BrokerState::new(
            crate::live_gate::LiveGate::Live,
        ));
        let flip_state = state.clone();
        *gateway.file_submit_hook.borrow_mut() = Some(std::rc::Rc::new(move || {
            flip_state.tighten_gate(crate::live_gate::LiveGate::KillSwitch);
            flip_state.trip_auth_latch();
        }));
        let report = run_submitter_with_state(
            &mut queue,
            &gateway,
            &config(Some(10)),
            None,
            &dry,
            crate::live_gate::MayAct::resolve(&config(Some(10)), &dry, false),
            None,
            Some(&state),
        )
        .expect("submitter run");
        assert_eq!(report.direct_filed, 1, "{report:?}");
        assert_eq!(report.direct_held, 1, "{report:?}");
        drop(queue);
        let queue = Queue::open(&path).unwrap();
        let bar = queue.find("bar").expect("bar entry");
        assert!(bar.testing, "drain hold beside auth latch lost on reload");
        assert!(bar.pending_filing.is_some(), "held filing stands");
    }

    #[test]
    fn auth_error_beside_flip_drain_holds_at_exit() {
        // A safe flip landing during an auth-failing filing:
        // the run exits on the auth error and never reaches
        // another boundary check, so the exit drain check
        // holds and persists the remaining filing. Without
        // it a restart lifting the brake could file the
        // remaining work unreviewed.
        let dry = live();
        let dir = crate::test_support::test_tempdir().unwrap();
        let path = dir.path().join("queue.json");
        let path = path.to_str().unwrap().to_string();
        let mut queue = Queue::open(&path).unwrap();
        let tree = add_stamped_entry(&mut queue);
        queue
            .record_pending_filing("foo", submit_filing(tree), &dry)
            .expect("record filing");
        let bar = stamped_entry_for("bar");
        let bar_tree = bar.gate_stamp.as_ref().unwrap().tree.clone();
        queue.add(bar, DedupChecks::none(), &dry).expect("add bar");
        queue
            .record_pending_filing("bar", submit_filing_for("bar", bar_tree.clone()), &dry)
            .expect("record bar filing");
        record_go_verdict(&mut queue, "bar", &bar_tree, &dry);
        queue.save(&dry).unwrap();
        let mut gateway = FakeObsGateway::new();
        gateway.source_files = Ok(gate_files());
        gateway.file_submit = Err(GeectlError::new(ErrorKind::AuthFailed, "unauthorized"));
        let state = std::sync::Arc::new(crate::worker_broker::BrokerState::new(
            crate::live_gate::LiveGate::Live,
        ));
        let flip_state = state.clone();
        *gateway.file_submit_hook.borrow_mut() = Some(std::rc::Rc::new(move || {
            flip_state.tighten_gate(crate::live_gate::LiveGate::KillSwitch);
        }));
        let err = run_submitter_with_state(
            &mut queue,
            &gateway,
            &config(Some(10)),
            None,
            &dry,
            crate::live_gate::MayAct::resolve(&config(Some(10)), &dry, false),
            None,
            Some(&state),
        )
        .expect_err("auth stops the run");
        assert!(err.to_string().contains("authentication"), "{err}");
        let _ = crate::error::take_auth_rejection();
        drop(queue);
        let queue = Queue::open(&path).unwrap();
        let bar = queue.find("bar").expect("bar entry");
        assert!(bar.testing, "exit drain hold lost on reload");
        assert!(bar.pending_filing.is_some(), "held filing stands");
    }

    #[test]
    fn auth_error_beside_testing_flip_holds_at_exit() {
        // A Live -> Testing flip during an auth-failing
        // filing: the exit partition marks and persists the
        // remaining filing, like an initial testing run.
        // Without it a flip back to Live before the next
        // testing cycle files it unreviewed.
        let dry = live();
        let dir = crate::test_support::test_tempdir().unwrap();
        let path = dir.path().join("queue.json");
        let path = path.to_str().unwrap().to_string();
        let mut queue = Queue::open(&path).unwrap();
        let tree = add_stamped_entry(&mut queue);
        queue
            .record_pending_filing("foo", submit_filing(tree), &dry)
            .expect("record filing");
        let bar = stamped_entry_for("bar");
        let bar_tree = bar.gate_stamp.as_ref().unwrap().tree.clone();
        queue.add(bar, DedupChecks::none(), &dry).expect("add bar");
        queue
            .record_pending_filing("bar", submit_filing_for("bar", bar_tree.clone()), &dry)
            .expect("record bar filing");
        record_go_verdict(&mut queue, "bar", &bar_tree, &dry);
        queue.save(&dry).unwrap();
        let mut gateway = FakeObsGateway::new();
        gateway.source_files = Ok(gate_files());
        gateway.file_submit = Err(GeectlError::new(ErrorKind::AuthFailed, "unauthorized"));
        let state = std::sync::Arc::new(crate::worker_broker::BrokerState::new(
            crate::live_gate::LiveGate::Live,
        ));
        let flip_state = state.clone();
        *gateway.file_submit_hook.borrow_mut() = Some(std::rc::Rc::new(move || {
            flip_state.tighten_gate(crate::live_gate::LiveGate::Testing);
        }));
        let err = run_submitter_with_state(
            &mut queue,
            &gateway,
            &config(Some(10)),
            None,
            &dry,
            crate::live_gate::MayAct::resolve(&config(Some(10)), &dry, false),
            None,
            Some(&state),
        )
        .expect_err("auth stops the run");
        assert!(err.to_string().contains("authentication"), "{err}");
        let _ = crate::error::take_auth_rejection();
        drop(queue);
        let queue = Queue::open(&path).unwrap();
        let bar = queue.find("bar").expect("bar entry");
        assert!(bar.testing, "exit testing hold lost on reload");
        assert!(bar.pending_filing.is_some(), "held filing stands");
    }

    #[test]
    fn forward_auth_error_beside_testing_flip_holds_at_exit() {
        // A Live -> Testing flip during an auth-failing
        // forward: the remaining forward is held at exit,
        // a graduated forward is not.
        for graduated in [false, true] {
            let dry = live();
            let mut queue = test_queue();
            let mut entry = stamped_entry();
            entry.testing_graduated = graduated;
            queue.add(entry, DedupChecks::none(), &dry).expect("add");
            for reference in ["obs:1001", "obs:1002"] {
                let mut record = forward_record();
                record.reference = reference.to_string();
                record.forward_verdict = Some("DUE".to_string());
                record.signal_snapshot = Some(serde_json::json!({}));
                queue.reviews_mut().push(record);
            }
            let mut gateway = forward_filing_gateway();
            gateway.file_forward = Err(GeectlError::new(ErrorKind::AuthFailed, "unauthorized"));
            let state = std::sync::Arc::new(crate::worker_broker::BrokerState::new(
                crate::live_gate::LiveGate::Live,
            ));
            let flip_state = state.clone();
            *gateway.file_forward_hook.borrow_mut() = Some(std::rc::Rc::new(move || {
                flip_state.tighten_gate(crate::live_gate::LiveGate::Testing);
            }));
            let result = run_submitter_with_state(
                &mut queue,
                &gateway,
                &config(Some(10)),
                Some("default"),
                &dry,
                crate::live_gate::MayAct::resolve(&config(Some(10)), &dry, false),
                None,
                Some(&state),
            );
            assert!(result.is_err(), "auth stops the run: {result:?}");
            let _ = crate::error::take_auth_rejection();
            for record in queue.reviews() {
                assert_eq!(
                    record.forward_withheld(),
                    !graduated,
                    "graduated={graduated} record {record:?}"
                );
            }
        }
    }

    #[test]
    fn start_testing_latch_break_holds_at_exit() {
        // Testing already on at entry (a flip landing just
        // before the submitter) with the auth latch tripped:
        // the direct loop breaks at the latch before marking
        // anything, so the exit partition marks and persists
        // the pending filing like a mid-run flip would.
        let dry = live();
        let dir = crate::test_support::test_tempdir().unwrap();
        let path = dir.path().join("queue.json");
        let path = path.to_str().unwrap().to_string();
        let mut queue = Queue::open(&path).unwrap();
        let tree = add_stamped_entry(&mut queue);
        queue
            .record_pending_filing("foo", submit_filing(tree), &dry)
            .expect("record filing");
        queue.save(&dry).unwrap();
        let gateway = FakeObsGateway::new();
        let state = std::sync::Arc::new(crate::worker_broker::BrokerState::new(
            crate::live_gate::LiveGate::Testing,
        ));
        state.trip_auth_latch();
        run_submitter_with_state(
            &mut queue,
            &gateway,
            &config(Some(10)),
            None,
            &dry,
            crate::live_gate::MayAct::resolve(&config(Some(10)), &dry, true),
            None,
            Some(&state),
        )
        .expect("submitter run");
        drop(queue);
        let queue = Queue::open(&path).unwrap();
        let foo = queue.find("foo").expect("foo entry");
        assert!(foo.testing, "start-testing exit hold lost on reload");
        assert!(foo.pending_filing.is_some(), "held filing stands");
    }

    #[test]
    fn testing_exit_sweep_skips_decided_ineligible_filings() {
        // A normal Testing pass already decided these filings:
        // foo outside updater scope, bar still waiting out its
        // backoff. The exit sweep must not mark either held or
        // add a held outcome beside the skipped one.
        let dry = live();
        let mut queue = test_queue();
        let tree = add_stamped_entry(&mut queue);
        queue
            .record_pending_filing("foo", submit_filing(tree), &dry)
            .expect("record foo filing");
        let bar = stamped_entry_for("bar");
        let bar_tree = bar.gate_stamp.as_ref().unwrap().tree.clone();
        queue.add(bar, DedupChecks::none(), &dry).expect("add bar");
        let mut filing = submit_filing_for("bar", bar_tree);
        filing.retry_after = Some((crate::queue::now_unix() + 3600).to_string());
        queue
            .record_pending_filing("bar", filing, &dry)
            .expect("record bar filing");
        let mut cfg = config(Some(10));
        cfg.exclusions.push("foo".to_string());
        let gateway = FakeObsGateway::new();
        let report =
            run_submitter(&mut queue, &gateway, &cfg, None, &dry, true).expect("submitter run");
        assert_eq!(report.direct_held, 0, "{:?}", report.outcomes);
        assert_eq!(report.direct_skipped, 2, "{:?}", report.outcomes);
        assert!(
            report.outcomes.iter().all(|o| o.outcome == "skipped"),
            "skipped filing also held: {:?}",
            report.outcomes
        );
        assert!(!queue.find("foo").unwrap().testing);
        assert!(!queue.find("bar").unwrap().testing);
    }

    #[test]
    fn testing_exit_sweep_skips_resolved_excluded_forward() {
        // The forward resolves to foo, but the package list
        // names only bar: outside updater scope, skipped, and
        // no testing destination bound. The exit sweep must
        // preserve that eligibility decision instead of
        // treating the unbound destination as an unresolved
        // mapping and holding it.
        let dry = live();
        let mut queue = test_queue();
        let mut record = forward_record();
        record.signal_snapshot = Some(serde_json::json!({}));
        queue.reviews_mut().push(record);
        let mut cfg = config(Some(10));
        cfg.packages.push("bar".to_string());
        let gateway = forward_filing_gateway();
        let report = run_submitter(&mut queue, &gateway, &cfg, Some("default"), &dry, true)
            .expect("submitter run");
        assert_eq!(report.forwards_skipped, 1, "{:?}", report.outcomes);
        assert_eq!(report.forwards_held, 0, "{:?}", report.outcomes);
        assert!(
            !queue.reviews()[0].forward_withheld(),
            "resolved excluded forward held at exit: {:?}",
            queue.reviews()[0]
        );
    }

    #[test]
    fn testing_exit_sweep_skips_unresolved_bound_excluded_forward() {
        // Unresolved mapping, scope excludes the target, no
        // mapping hold — but a stale bound destination stands
        // from an earlier binding. The leg skipped it; the
        // exit sweep must not partition the stale destination
        // into a hold beside the skipped outcome.
        let dry = live();
        let mut queue = test_queue();
        let mut record = forward_record();
        record.signal_snapshot = Some(serde_json::json!({}));
        record.testing_factory_package = Some("foo".to_string());
        queue.reviews_mut().push(record);
        let mut cfg = config(Some(10));
        cfg.exclusions.push("foo".to_string());
        let mut gateway = forward_filing_gateway();
        gateway.devel_project = Ok(None);
        gateway.factory_packages_for_devel = Ok(vec!["foo".to_string()]);
        let report = run_submitter(&mut queue, &gateway, &cfg, Some("default"), &dry, true)
            .expect("submitter run");
        assert_eq!(report.forwards_skipped, 1, "{:?}", report.outcomes);
        assert_eq!(report.forwards_held, 0, "{:?}", report.outcomes);
        assert!(
            !queue.reviews()[0].forward_withheld(),
            "unresolved excluded forward held at exit: {:?}",
            queue.reviews()[0]
        );

        // Same candidate, Live at entry: the flip to Testing
        // lands during the mapping lookup, so the leg judges
        // eligibility with testing still false and writes no
        // hold. The exit sweep must still skip it: the
        // eligibility decision stands whether or not a hold
        // was written beside it.
        let mut queue = test_queue();
        let mut record = forward_record();
        record.signal_snapshot = Some(serde_json::json!({}));
        record.testing_factory_package = Some("foo".to_string());
        queue.reviews_mut().push(record);
        let mut cfg = config(Some(10));
        cfg.exclusions.push("foo".to_string());
        let mut gateway = forward_filing_gateway();
        gateway.devel_project = Ok(None);
        gateway.factory_packages_for_devel = Ok(vec!["foo".to_string()]);
        let state = std::sync::Arc::new(crate::worker_broker::BrokerState::new(
            crate::live_gate::LiveGate::Live,
        ));
        let flip_state = state.clone();
        *gateway.factory_packages_hook.borrow_mut() = Some(std::rc::Rc::new(move || {
            flip_state.tighten_gate(crate::live_gate::LiveGate::Testing);
        }));
        let report = run_submitter_with_state(
            &mut queue,
            &gateway,
            &cfg,
            Some("default"),
            &dry,
            crate::live_gate::MayAct::resolve(&cfg, &dry, false),
            None,
            Some(&state),
        )
        .expect("submitter run");
        assert_eq!(report.forwards_skipped, 1, "{:?}", report.outcomes);
        assert_eq!(report.forwards_held, 0, "{:?}", report.outcomes);
        assert!(
            !queue.reviews()[0].forward_withheld(),
            "flip during mapping held the excluded forward at exit: {:?}",
            queue.reviews()[0]
        );
    }

    #[test]
    fn exit_testing_hold_releases_reserved_slot() {
        // Testing at entry with the auth latch tripped: the
        // direct loop breaks before deciding the filing, the
        // exit hold marks it, and its reserved SR slot is
        // released so reported remaining cap is whole again.
        let dry = live();
        let mut queue = test_queue();
        let tree = add_stamped_entry(&mut queue);
        queue
            .record_pending_filing("foo", submit_filing(tree), &dry)
            .expect("record filing");
        let entry = queue.find("foo").expect("entry").clone();
        assert!(queue.reserve_sr_slot(Some(10), &entry));
        assert_eq!(queue.sr_slots_remaining(Some(10)), Some(9));
        let gateway = FakeObsGateway::new();
        let state = std::sync::Arc::new(crate::worker_broker::BrokerState::new(
            crate::live_gate::LiveGate::Testing,
        ));
        state.trip_auth_latch();
        let report = run_submitter_with_state(
            &mut queue,
            &gateway,
            &config(Some(10)),
            None,
            &dry,
            crate::live_gate::MayAct::resolve(&config(Some(10)), &dry, true),
            None,
            Some(&state),
        )
        .expect("submitter run");
        assert_eq!(report.direct_held, 1, "{:?}", report.outcomes);
        assert!(queue.find("foo").unwrap().testing);
        assert_eq!(
            queue.sr_slots_remaining(Some(10)),
            Some(10),
            "exit-held filing still spends a cap slot"
        );
    }

    #[test]
    fn drain_hold_save_failure_propagates_and_counts_nothing() {
        // The drain hold persists at the drain point: a store
        // failure propagates as the drain-hold error and the
        // report counts no hold that never reached the store.
        let dry = live();
        let dir = crate::test_support::test_tempdir().unwrap();
        let path = dir.path().join("queue.json");
        let mut queue = Queue::open(path.to_str().unwrap()).unwrap();
        let tree = add_stamped_entry(&mut queue);
        queue
            .record_pending_filing("foo", submit_filing(tree), &dry)
            .expect("record filing");
        queue.save(&dry).unwrap();
        std::fs::remove_dir_all(dir.path()).unwrap();
        let mut report = SubmitterReport::default();
        let err = drain_hold_and_save(&mut queue, &dry, None, &mut report)
            .expect_err("a drain hold that cannot persist must fail");
        assert!(
            err.to_string().contains("cannot save drain hold"),
            "error names the drain hold: {err}"
        );
        assert_eq!(report.direct_held, 0);
        assert_eq!(report.forwards_held, 0);
    }

    #[test]
    fn direct_mid_loop_drain_hold_store_failure_names_the_drain() {
        // A safe flip landing while the first filing is
        // re-read drain-holds the second filing at its
        // boundary, and the hold persists there: with the
        // store broken by the flip, the run fails naming the
        // drain hold, not the end-of-loop outcome save. An
        // unsaved mid-loop drain would break to that later
        // save and fail with its message instead.
        let dry = live();
        let dir = crate::test_support::test_tempdir().unwrap();
        let path = dir.path().join("queue.json");
        let mut queue = Queue::open(path.to_str().unwrap()).unwrap();
        let tree = add_stamped_entry(&mut queue);
        queue
            .record_pending_filing("foo", submit_filing(tree), &dry)
            .expect("record filing");
        let bar = stamped_entry_for("bar");
        let bar_tree = bar.gate_stamp.as_ref().unwrap().tree.clone();
        queue.add(bar, DedupChecks::none(), &dry).expect("add bar");
        queue
            .record_pending_filing("bar", submit_filing_for("bar", bar_tree.clone()), &dry)
            .expect("record bar filing");
        record_go_verdict(&mut queue, "bar", &bar_tree, &dry);
        queue.save(&dry).unwrap();
        // The first filing's tree no longer proves: it drops
        // stale and the loop reaches the second filing.
        let mut gateway = FakeObsGateway::new();
        gateway.source_files = Ok(BTreeMap::new());
        let state = std::sync::Arc::new(crate::worker_broker::BrokerState::new(
            crate::live_gate::LiveGate::Live,
        ));
        let flip_state = state.clone();
        let flip_dir = dir.path().to_path_buf();
        *gateway.source_files_hook.borrow_mut() = Some(std::rc::Rc::new(move || {
            flip_state.tighten_gate(crate::live_gate::LiveGate::KillSwitch);
            let _ = std::fs::remove_dir_all(&flip_dir);
        }));
        let err = run_submitter_with_state(
            &mut queue,
            &gateway,
            &config(Some(10)),
            None,
            &dry,
            crate::live_gate::MayAct::resolve(&config(Some(10)), &dry, false),
            None,
            Some(&state),
        )
        .expect_err("the drain hold cannot persist to a broken store");
        assert!(
            err.to_string().contains("cannot save drain hold"),
            "error names the drain hold: {err}"
        );
    }

    #[test]
    fn direct_no_verdict_refuses_as_stale() {
        // No verdict recorded beside the filing: the submitter
        // refuses it as Stale — the worker rebuilds the filing
        // next cycle, with a verdict.
        let dry = live();
        let mut queue = test_queue();
        let tree = add_unjudged_entry(&mut queue);
        queue
            .record_pending_filing("foo", submit_filing(tree), &dry)
            .expect("record filing");
        let mut gateway = FakeObsGateway::new();
        gateway.source_files = Ok(gate_files());
        gateway.file_submit = Ok(Some(("1400001".to_string(), Vec::new())));
        let report = run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, false)
            .expect("submitter run");
        assert_eq!(report.direct_filed, 0);
        assert_eq!(report.direct_skipped, 1);
        assert_eq!(report.outcomes[0].outcome, "skipped");
        assert!(
            report.outcomes[0].reason.contains("no OCR verdict"),
            "the skip names the missing verdict: {}",
            report.outcomes[0].reason
        );
        let entry = queue
            .entries()
            .iter()
            .find(|entry| entry.package == "foo")
            .expect("entry");
        assert!(entry.pending_filing.is_none());
        assert_eq!(entry.status, "pending");
    }

    #[test]
    fn direct_no_go_refuses_and_escalates_with_findings() {
        // A NO-GO is never Stale: the filing is refused and the
        // entry escalates with the findings attached.
        let dry = live();
        let mut queue = test_queue();
        let tree = add_unjudged_entry(&mut queue);
        let verdict = OcrVerdict::no_go(
            tree.clone(),
            "ocr-run-1".to_string(),
            None,
            "2026-12-09T17:30:00Z".to_string(),
            vec![
                OcrFinding {
                    file: "foo.spec".to_string(),
                    line: 10,
                    evidence: "unresolved macro".to_string(),
                    grade: OcrGrade::Low,
                },
                OcrFinding {
                    file: "foo.changes".to_string(),
                    line: 3,
                    evidence: "trailing whitespace".to_string(),
                    grade: OcrGrade::Nit,
                },
            ],
        )
        .expect("a Low builds a NO-GO");
        record_verdict(&mut queue, "foo", verdict, &tree, &dry);
        queue
            .record_pending_filing("foo", submit_filing(tree), &dry)
            .expect("record filing");
        let mut gateway = FakeObsGateway::new();
        gateway.source_files = Ok(gate_files());
        gateway.file_submit = Ok(Some(("1400001".to_string(), Vec::new())));
        let report = run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, false)
            .expect("submitter run");
        assert_eq!(report.direct_filed, 0);
        assert_eq!(report.direct_skipped, 0);
        assert_eq!(report.escalated, 1);
        assert_eq!(report.outcomes[0].outcome, "escalated");
        assert!(
            report.outcomes[0].reason.contains("OCR NO-GO for foo"),
            "the escalation names the verdict: {}",
            report.outcomes[0].reason
        );
        assert!(
            report.outcomes[0].reason.contains("foo.spec:10 (Low)"),
            "the escalation carries the findings: {}",
            report.outcomes[0].reason
        );
        let entry = queue
            .entries()
            .iter()
            .find(|entry| entry.package == "foo")
            .expect("entry");
        assert!(entry.pending_filing.is_none());
        assert_eq!(entry.status, "escalated");
    }

    #[test]
    fn direct_stamp_proves_tree_no_go_returns_no_go() {
        // The verdict leg pins directly: a NO-GO returns NoGo out
        // of stamp_proves_tree, with the graded findings in the
        // reason — not just through the dispatcher.
        let dry = live();
        let mut queue = test_queue();
        let tree = add_unjudged_entry(&mut queue);
        let verdict = OcrVerdict::no_go(
            tree.clone(),
            "ocr-run-1".to_string(),
            None,
            "2026-12-09T17:30:00Z".to_string(),
            vec![
                OcrFinding {
                    file: "foo.spec".to_string(),
                    line: 10,
                    evidence: "unresolved macro".to_string(),
                    grade: OcrGrade::Low,
                },
                OcrFinding {
                    file: "foo.changes".to_string(),
                    line: 3,
                    evidence: "trailing whitespace".to_string(),
                    grade: OcrGrade::Nit,
                },
            ],
        )
        .expect("a Low builds a NO-GO");
        record_verdict(&mut queue, "foo", verdict, &tree, &dry);
        let entry = queue
            .entries()
            .iter()
            .find(|entry| entry.package == "foo")
            .expect("entry");
        let filing = submit_filing(tree);
        let mut gateway = FakeObsGateway::new();
        gateway.source_files = Ok(gate_files());
        match stamp_proves_tree(&gateway, entry, &filing).expect("proof") {
            StampProof::NoGo(reason) => {
                assert!(
                    reason.contains("OCR NO-GO for foo"),
                    "the reason names the verdict: {reason}"
                );
                assert!(
                    reason.contains("foo.spec:10 (Low)"),
                    "the reason carries the findings: {reason}"
                );
            }
            StampProof::Proved => panic!("a NO-GO must not prove the tree"),
            StampProof::Unproved(_) => panic!("a NO-GO is not a failed leg"),
            StampProof::WaitNits(_) => panic!("a NO-GO is not a GO with nits"),
            StampProof::AttestedGo { .. } => panic!("a NO-GO is not an attested GO"),
        }
    }

    #[test]
    fn direct_stamp_proves_tree_stale_reason_names_the_actual_gap() {
        let gateway = FakeObsGateway::new();
        // Consistent attested stamp, build sub-record missing: the
        // stale reason is the generic proof failure, never a
        // provenance claim about a stamp that carries provenance.
        let mut entry = stamped_entry();
        let tree = entry.gate_stamp.as_ref().unwrap().tree.clone();
        entry.gate_stamp.as_mut().unwrap().build = None;
        let filing = submit_filing(tree.clone());
        match stamp_proves_tree(&gateway, &entry, &filing).expect("proof") {
            StampProof::Unproved(reason) => {
                assert_eq!(reason, "the gate stamp no longer proves its tree");
            }
            _ => panic!("a missing build leg must not prove the tree"),
        }
        // Build present but unattributed: the reason names the build.
        let mut entry = stamped_entry();
        entry
            .gate_stamp
            .as_mut()
            .unwrap()
            .build
            .as_mut()
            .unwrap()
            .provenance = crate::provenance::EvidenceProvenance::Unknown;
        match stamp_proves_tree(&gateway, &entry, &filing).expect("proof") {
            StampProof::Unproved(reason) => {
                assert!(
                    reason.contains("recorded build carries no provenance"),
                    "the reason names the build leg: {reason}"
                );
            }
            _ => panic!("an unattributed build must not prove the tree"),
        }
        // RPM sub-record present but unattributed: named likewise.
        let mut entry = stamped_entry();
        assert!(entry.record_gate_rpms("/tmp/rpms"));
        match stamp_proves_tree(&gateway, &entry, &filing).expect("proof") {
            StampProof::Unproved(reason) => {
                assert!(
                    reason.contains("recorded RPM check carries no provenance"),
                    "the reason names the RPM leg: {reason}"
                );
            }
            _ => panic!("an unattributed RPM check must not prove the tree"),
        }
    }

    #[test]
    fn direct_stamp_proves_tree_go_with_nits_returns_wait_nits() {
        // The verdict leg pins directly: a GO with nits returns
        // WaitNits out of stamp_proves_tree, with the nit count in
        // the reason — not just through the dispatcher.
        let dry = live();
        let mut queue = test_queue();
        let tree = add_unjudged_entry(&mut queue);
        let verdict = daemon_nits(&queue, "foo");
        record_verdict(&mut queue, "foo", verdict, &tree, &dry);
        let entry = queue
            .entries()
            .iter()
            .find(|entry| entry.package == "foo")
            .expect("entry");
        let filing = submit_filing(tree);
        let mut gateway = FakeObsGateway::new();
        gateway.source_files = Ok(gate_files());
        match stamp_proves_tree(&gateway, entry, &filing).expect("proof") {
            StampProof::WaitNits(reason) => {
                assert_eq!(reason, "OCR GO carries 1 nit for foo");
            }
            StampProof::Proved => panic!("a GO with nits must not prove the tree"),
            StampProof::Unproved(_) => panic!("a GO with nits is not a failed leg"),
            StampProof::NoGo(_) => panic!("a GO with nits is not a NO-GO"),
            StampProof::AttestedGo { .. } => panic!("daemon nits are not an attested GO"),
        }
    }

    #[test]
    fn direct_submit_payload_pins_the_checked_revision() {
        // The filing POST pins the checked revision: the payload
        // the gateway receives carries it, so the server files
        // exactly the stamped tree.
        let dry = live();
        let mut queue = test_queue();
        let tree = add_stamped_entry(&mut queue);
        queue
            .record_pending_filing("foo", submit_filing(tree), &dry)
            .expect("record filing");
        let mut gateway = FakeObsGateway::new();
        gateway.source_files = Ok(gate_files());
        gateway.file_submit = Ok(Some(("1400001".to_string(), Vec::new())));
        let report = run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, false)
            .expect("submitter run");
        assert_eq!(report.direct_filed, 1);
        let payloads = gateway.file_submit_payloads.borrow();
        assert_eq!(payloads.len(), 1);
        assert_eq!(
            payloads[0].source_rev(),
            Some(crate::test_support::TEST_SOURCE_SRCMD5)
        );
    }

    #[test]
    fn direct_submit_without_a_pin_drops_as_stale() {
        // A filing recorded before pins existed carries none:
        // it drops as Stale to be rebuilt pinned, never files
        // unpinned.
        let dry = live();
        let mut queue = test_queue();
        let tree = add_stamped_entry(&mut queue);
        let mut filing = submit_filing(tree);
        filing.identity.source_revs.clear();
        queue
            .record_pending_filing("foo", filing, &dry)
            .expect("record filing");
        let mut gateway = FakeObsGateway::new();
        gateway.source_files = Ok(gate_files());
        gateway.file_submit = Ok(Some(("1400001".to_string(), Vec::new())));
        let report = run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, false)
            .expect("submitter run");
        assert_eq!(report.direct_filed, 0);
        assert_eq!(report.direct_skipped, 1);
        assert!(
            report.outcomes[0]
                .reason
                .contains("no checked revision pin"),
            "{}",
            report.outcomes[0].reason
        );
        assert!(gateway.file_submit_payloads.borrow().is_empty());
        let entry = queue.find("foo").expect("entry");
        assert!(entry.pending_filing.is_none());
    }

    #[test]
    fn direct_submit_moved_source_drops_as_stale_even_when_tree_key_holds() {
        // A `_link` retarget leaves the gate tree key unchanged
        // (the key drops `_link`) but moves the expanded
        // srcmd5: the pin leg drops the filing instead of
        // filing the retargeted tree nobody gated.
        let dry = live();
        let mut queue = test_queue();
        let tree = add_stamped_entry(&mut queue);
        queue
            .record_pending_filing("foo", submit_filing(tree), &dry)
            .expect("record filing");
        let mut gateway = FakeObsGateway::new();
        let mut files = gate_files();
        files.insert(
            "_link".to_string(),
            "ffffffffffffffffffffffffffffffff".to_string(),
        );
        gateway.source_files = Ok(files);
        gateway.source_srcmd5 = Some("ffffffffffffffffffffffffffffffff".to_string());
        gateway.file_submit = Ok(Some(("1400001".to_string(), Vec::new())));
        let report = run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, false)
            .expect("submitter run");
        assert_eq!(report.direct_filed, 0);
        assert_eq!(report.direct_skipped, 1);
        assert!(
            report.outcomes[0]
                .reason
                .contains("moved past the checked revision"),
            "{}",
            report.outcomes[0].reason
        );
        assert!(gateway.file_submit_payloads.borrow().is_empty());
    }

    #[test]
    fn direct_submit_malformed_or_extra_pin_drops_as_stale() {
        // A stored pin that is not an expanded srcmd5 digest —
        // or a pin naming a package the filing does not carry —
        // proves nothing, even when the listing echoes the same
        // malformed value: the filing drops to be rebuilt, it
        // never files on a pin nobody can judge.
        for (label, mutate) in [
            ("malformed", 0),
            ("extra", 1),
            ("cross-arm", 2),
            ("extra-package", 3),
        ] {
            let dry = live();
            let mut queue = test_queue();
            let tree = add_stamped_entry(&mut queue);
            let mut filing = submit_filing(tree);
            let mut gateway = FakeObsGateway::new();
            gateway.source_files = Ok(gate_files());
            gateway.file_submit = Ok(Some(("1400001".to_string(), Vec::new())));
            match mutate {
                0 => {
                    filing
                        .identity
                        .source_revs
                        .insert("foo".to_string(), "not-a-digest".to_string());
                    gateway.source_srcmd5 = Some("not-a-digest".to_string());
                }
                1 => {
                    filing.identity.source_revs.insert(
                        "bar".to_string(),
                        crate::test_support::TEST_SOURCE_SRCMD5.to_string(),
                    );
                }
                2 => {
                    filing.identity.gitea_head_sha =
                        Some(crate::test_support::TEST_GITEA_HEAD_SHA.to_string());
                }
                _ => {
                    // A submit payload files one source package:
                    // a second named package would be silently
                    // ignored by the payload builder.
                    filing.source_packages.push("bar".to_string());
                    filing.identity.source_revs.insert(
                        "bar".to_string(),
                        crate::test_support::TEST_SOURCE_SRCMD5.to_string(),
                    );
                }
            }
            queue
                .record_pending_filing("foo", filing, &dry)
                .expect("record filing");
            let report = run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, false)
                .expect("submitter run");
            assert_eq!(report.direct_filed, 0, "{label}");
            assert_eq!(report.direct_skipped, 1, "{label}");
            assert!(gateway.file_submit_payloads.borrow().is_empty(), "{label}");
        }
    }

    #[test]
    fn maintenance_payloads_pin_the_checked_revisions() {
        // The incident payload carries the checked revision
        // per package and refuses without one, like the
        // submit payload. The Gitea options' checked head is
        // asserted where the filing files
        // (`maintenance_gitea_judged_exact_1to1_files_and_plans`).
        let entry = QueueEntry::new(
            "foo",
            "1.9",
            "2.0",
            "repology",
            &Target::Leap {
                version: "15.6".to_string(),
            },
            crate::queue::UpdateKind::Routine,
        );
        let incident =
            build_maintenance_payload(&entry, &maintenance_obs_filing("tree".to_string())).unwrap();
        assert_eq!(
            incident.source_revs(),
            [(
                "foo.openSUSE_Leap_15.6_Update".to_string(),
                crate::test_support::TEST_SOURCE_SRCMD5.to_string()
            )]
            .as_slice()
        );
        let mut filing = maintenance_obs_filing("tree".to_string());
        filing.identity.source_revs.clear();
        let err = build_maintenance_payload(&entry, &filing).unwrap_err();
        assert!(err.contains("no checked revision pin"), "{err}");
        let mut filing = submit_filing("tree".to_string());
        filing.identity.source_revs.clear();
        let err = build_submit_payload(&filing, Some("home:alice")).unwrap_err();
        assert!(err.contains("no checked revision pin"), "{err}");
        // A malformed pin is not a missing pin: the refusal
        // names the invalid digest so the operator can tell
        // which record needs repair.
        let mut filing = submit_filing("tree".to_string());
        filing
            .identity
            .source_revs
            .insert("foo".to_string(), "not-a-digest".to_string());
        let err = build_submit_payload(&filing, Some("home:alice")).unwrap_err();
        assert!(err.contains("malformed checked revision pin"), "{err}");
        assert!(!err.contains("no checked revision pin"), "{err}");
        let mut filing = maintenance_obs_filing("tree".to_string());
        filing.identity.source_revs.insert(
            "foo.openSUSE_Leap_15.6_Update".to_string(),
            "not-a-digest".to_string(),
        );
        let err = build_maintenance_payload(&entry, &filing).unwrap_err();
        assert!(err.contains("malformed checked revision pin"), "{err}");
        assert!(!err.contains("no checked revision pin"), "{err}");
    }

    #[test]
    fn stamp_proves_tree_judges_the_gitea_head_pin() {
        // The Gitea arm's pin leg, directly: no pin, a malformed
        // pin, an OBS pin on a Gitea filing, a second source
        // package, and a fork branch that moved past the
        // checked head all leave the tree unproved — the filing
        // drops to be rebuilt pinned, never files on an
        // unchecked head. The matching pin proves the tree.
        let mut queue = test_queue();
        let tree = add_stamped_leap_entry(&mut queue);
        let entry = queue.find("foo").expect("entry").clone();
        for (label, mutate, needle) in [
            ("matching", 0, ""),
            ("no pin", 1, "no checked head pin"),
            ("malformed", 2, "malformed checked head pin"),
            ("cross-arm", 3, "carries OBS revision pins"),
            ("extra package", 4, "names 2 source packages"),
            ("moved head", 5, "moved past the checked head"),
        ] {
            let mut filing = maintenance_gitea_filing(tree.clone());
            let mut gateway = FakeObsGateway::new();
            gateway.gitea_branch_files = Ok(gate_files());
            match mutate {
                0 => {}
                1 => filing.identity.gitea_head_sha = None,
                2 => filing.identity.gitea_head_sha = Some("not-a-sha".to_string()),
                3 => {
                    filing.identity.source_revs.insert(
                        "foo".to_string(),
                        crate::test_support::TEST_SOURCE_SRCMD5.to_string(),
                    );
                }
                4 => filing.source_packages.push("bar".to_string()),
                _ => gateway.gitea_head_sha = "f".repeat(40),
            }
            match stamp_proves_tree(&gateway, &entry, &filing).expect("proof") {
                StampProof::Proved => assert_eq!(label, "matching"),
                StampProof::Unproved(reason) => {
                    assert_ne!(label, "matching", "the matching pin must prove");
                    assert!(reason.contains(needle), "{label}: {reason}");
                }
                StampProof::WaitNits(reason)
                | StampProof::NoGo(reason)
                | StampProof::AttestedGo { reason, .. } => {
                    panic!("{label}: verdict leg answered a pin case: {reason}")
                }
            }
        }
    }

    #[test]
    fn stamp_proves_tree_judges_every_obs_pin() {
        // Every source package's pin is judged, not only the
        // first: a second package with no pin, a duplicated
        // source package, and a listing carrying no expanded
        // srcmd5 all leave the tree unproved. Pin digests
        // compare case-insensitively, like the listings that
        // carry them.
        let mut queue = test_queue();
        let mut stamped = stamped_entry();
        assert!(
            stamped.record_gate_identity(&crate::queue::StampIdentity {
                source_revs: [
                    (
                        "foo.openSUSE_Leap_15.6_Update".to_string(),
                        crate::test_support::TEST_SOURCE_SRCMD5.to_string(),
                    ),
                    (
                        "bar.openSUSE_Leap_15.6_Update".to_string(),
                        crate::test_support::TEST_SOURCE_SRCMD5.to_string(),
                    ),
                ]
                .into_iter()
                .collect(),
                gitea_head_sha: None,
            })
        );
        let tree = stamped.gate_stamp.as_ref().unwrap().tree.clone();
        queue
            .add(stamped, DedupChecks::none(), &live())
            .expect("add");
        record_go_verdict(&mut queue, "foo", &tree, &live());
        let entry = queue.find("foo").expect("entry").clone();
        let two_package_filing = |tree: String| {
            let mut filing = maintenance_obs_filing(tree);
            filing
                .source_packages
                .push("bar.openSUSE_Leap_15.6_Update".to_string());
            filing.identity.source_revs.insert(
                "bar.openSUSE_Leap_15.6_Update".to_string(),
                crate::test_support::TEST_SOURCE_SRCMD5.to_string(),
            );
            filing
        };
        for (label, mutate, needle) in [
            ("matching", 0, ""),
            ("uppercase pins", 1, ""),
            ("second pin missing", 2, "no checked revision pin for bar"),
            ("duplicated package", 3, "twice: dropping it"),
            ("no expanded srcmd5", 4, "no expanded srcmd5"),
        ] {
            let mut filing = two_package_filing(tree.clone());
            let mut gateway = FakeObsGateway::new();
            gateway.source_files = Ok(gate_files());
            match mutate {
                0 => {}
                1 => {
                    for pin in filing.identity.source_revs.values_mut() {
                        *pin = pin.to_uppercase();
                    }
                }
                2 => {
                    filing
                        .identity
                        .source_revs
                        .remove("bar.openSUSE_Leap_15.6_Update");
                }
                3 => filing
                    .source_packages
                    .push("foo.openSUSE_Leap_15.6_Update".to_string()),
                _ => gateway.source_srcmd5 = None,
            }
            match stamp_proves_tree(&gateway, &entry, &filing).expect("proof") {
                StampProof::Proved => {
                    assert!(matches!(label, "matching" | "uppercase pins"), "{label}")
                }
                StampProof::Unproved(reason) => {
                    assert!(
                        !matches!(label, "matching" | "uppercase pins"),
                        "{label}: {reason}"
                    );
                    assert!(reason.contains(needle), "{label}: {reason}");
                }
                StampProof::WaitNits(reason)
                | StampProof::NoGo(reason)
                | StampProof::AttestedGo { reason, .. } => {
                    panic!("{label}: verdict leg answered a pin case: {reason}")
                }
            }
        }
    }

    #[test]
    fn malformed_gitea_head_empty_login_or_branch_is_malformed() {
        // `login:branch` needs both legs: an empty login or an
        // empty branch is the same malformed head as no colon.
        let entry = stamped_entry();
        for head in [":foo-leap-16.0", "scarabeus_iv:", ":"] {
            let mut filing = maintenance_gitea_filing("tree".to_string());
            filing.gitea_head = Some(head.to_string());
            let reason = malformed_filing_reason(&entry, &filing)
                .unwrap_or_else(|| panic!("{head:?} must be malformed"));
            assert!(reason.contains("malformed head branch"), "{head}: {reason}");
        }
        let filing = maintenance_gitea_filing("tree".to_string());
        assert_eq!(malformed_filing_reason(&entry, &filing), None);
    }

    #[test]
    fn checked_head_pin_refuses_missing_and_malformed_pins() {
        // The Gitea head pin proves nothing unless it is a
        // commit SHA: missing and malformed are named apart,
        // and neither files unpinned.
        let mut filing = maintenance_gitea_filing("tree".to_string());
        assert_eq!(
            checked_head_pin(&filing, "foo").expect("valid pin"),
            crate::test_support::TEST_GITEA_HEAD_SHA
        );
        filing.identity.gitea_head_sha = Some("not-a-sha".to_string());
        let err = checked_head_pin(&filing, "foo").unwrap_err();
        assert!(err.contains("malformed checked head pin"), "{err}");
        filing.identity.gitea_head_sha = None;
        let err = checked_head_pin(&filing, "foo").unwrap_err();
        assert!(err.contains("no checked head pin"), "{err}");
    }

    #[test]
    fn stamp_proves_tree_judges_obs_stamp_identity() {
        // The stamp identity leg on the OBS arm: a filing pinned
        // to a revision the stamp was not taken against drops
        // to be rebuilt stamped, even when the live tree still
        // matches — the gate evidence never judged that pin.
        let mut queue = test_queue();
        let tree = add_stamped_entry(&mut queue);
        let entry = queue.find("foo").expect("entry").clone();
        let mut filing = submit_filing(tree);
        filing.identity.source_revs.insert(
            "foo".to_string(),
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string(),
        );
        let mut gateway = FakeObsGateway::new();
        gateway.source_files = Ok(gate_files());
        match stamp_proves_tree(&gateway, &entry, &filing).expect("proof") {
            StampProof::Unproved(reason) => {
                assert!(
                    reason.contains("gate stamp identity for foo does not match"),
                    "{reason}"
                );
            }
            StampProof::Proved => panic!("a mismatched stamp identity must not prove"),
            StampProof::WaitNits(reason)
            | StampProof::NoGo(reason)
            | StampProof::AttestedGo { reason, .. } => {
                panic!("verdict leg answered an identity case: {reason}")
            }
        }
    }

    #[test]
    fn stamp_proves_tree_ignores_link_and_service_files() {
        // The gate tree key drops `_link` and `_service:*`: a
        // live listing carrying only those beside the stamped
        // files still proves the stamped tree.
        let mut queue = test_queue();
        let tree = add_stamped_entry(&mut queue);
        let entry = queue.find("foo").expect("entry").clone();
        let filing = submit_filing(tree);
        let mut files = gate_files();
        files.insert(
            "_link".to_string(),
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string(),
        );
        files.insert(
            "_service:set_version".to_string(),
            "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".to_string(),
        );
        let mut gateway = FakeObsGateway::new();
        gateway.source_files = Ok(files);
        match stamp_proves_tree(&gateway, &entry, &filing).expect("proof") {
            StampProof::Proved => {}
            StampProof::Unproved(reason) => {
                panic!("link/service files must not unprove the tree: {reason}")
            }
            StampProof::WaitNits(reason)
            | StampProof::NoGo(reason)
            | StampProof::AttestedGo { reason, .. } => {
                panic!("verdict leg answered a tree case: {reason}")
            }
        }
    }

    #[test]
    fn exact_open_submit_request_cap_boundary() {
        // The open-request cap is exclusive: 50 open requests
        // are judged, 51 are undecidable and defer.
        let filing = submit_filing("tree".to_string());
        for (count, judged) in [(50usize, true), (51, false)] {
            let mut gateway = FakeObsGateway::new();
            gateway.acting_login = Some("alice".to_string());
            gateway.open_requests_for_package = Ok((1..=count).map(|id| id.to_string()).collect());
            gateway.show_request = Ok(open_submit_request(
                "1",
                "home:bob:branches:devel:languages:python",
                "devel:languages:python",
                true,
                "new",
            ));
            match super::exact_open_submit_request(&gateway, &filing, "foo") {
                Ok(ExactOpenSr::None) => assert!(judged, "{count} must not be judged"),
                Ok(_) => panic!("{count}: foreign requests are never exact"),
                Err(err) => {
                    assert!(!judged, "{count} must be judged: {err}");
                    assert!(err.to_string().contains("too many open requests"), "{err}");
                }
            }
        }
    }

    #[test]
    fn candidate_package_parity_baseline_auth_stops() {
        // Auth reading the devel baseline stops the run; it
        // never defers as undetermined parity.
        let entry = stamped_entry();
        let filing = submit_filing("tree".to_string());
        let mut gateway = FakeObsGateway::new();
        gateway.build_results_by_key.insert(
            (filing.target_project.clone(), "foo".to_string()),
            Err(GeectlError::new(ErrorKind::AuthFailed, "401")),
        );
        let err = candidate_package_parity(&gateway, &entry, &filing, "foo").unwrap_err();
        assert_eq!(err.kind(), ErrorKind::AuthFailed);
    }

    #[test]
    fn maintenance_package_parity_baseline_transient_defers() {
        // A transient baseline read failure is undetermined
        // 1:1 evidence: it defers, it does not stop the run
        // like an auth failure.
        let entry = stamped_entry();
        let filing = maintenance_obs_filing("tree".to_string());
        let mut gateway = FakeObsGateway::new();
        gateway.build_results_by_key.insert(
            ("openSUSE:Leap:15.6:Update".to_string(), "foo".to_string()),
            Err(GeectlError::new(ErrorKind::NetworkError, "boom")),
        );
        let reason = maintenance_package_parity(
            &gateway,
            &entry,
            &filing,
            "foo.openSUSE_Leap_15.6_Update",
            "openSUSE:Leap:15.6:Update",
        )
        .expect("transient baseline failure defers")
        .expect("defer reason");
        assert!(reason.contains("baseline build evidence"), "{reason}");
    }

    #[test]
    fn stranded_or_landed_devel_not_found_is_a_fact() {
        // A 404 reading the devel version means the package is
        // not in devel yet: the landed leg passes, it does not
        // error the filing.
        let queue = test_queue();
        let entry = stamped_entry();
        let mut gateway = FakeObsGateway::new();
        gateway.devel_version = Err(GeectlError::new(ErrorKind::NotFound, "404"));
        assert_eq!(
            stranded_or_landed(&queue, &gateway, &entry, None).expect("404 is a fact"),
            None
        );
    }

    #[test]
    fn direct_verdict_on_other_tree_refuses_as_stale() {
        // The verdict judged another tree: it never binds this
        // filing, so the filing drops as Stale.
        let dry = live();
        let mut queue = test_queue();
        let tree = add_unjudged_entry(&mut queue);
        record_verdict(&mut queue, "foo", go_verdict("other"), "other", &dry);
        queue
            .record_pending_filing("foo", submit_filing(tree), &dry)
            .expect("record filing");
        let mut gateway = FakeObsGateway::new();
        gateway.source_files = Ok(gate_files());
        gateway.file_submit = Ok(Some(("1400001".to_string(), Vec::new())));
        let report = run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, false)
            .expect("submitter run");
        assert_eq!(report.direct_filed, 0);
        assert_eq!(report.direct_skipped, 1);
        assert_eq!(report.outcomes[0].outcome, "skipped");
        assert!(
            report.outcomes[0].reason.contains("judged tree other"),
            "the skip names the mismatch: {}",
            report.outcomes[0].reason
        );
        let entry = queue
            .entries()
            .iter()
            .find(|entry| entry.package == "foo")
            .expect("entry");
        assert!(entry.pending_filing.is_none());
        assert_eq!(entry.status, "pending");
    }

    #[test]
    fn direct_maintenance_obs_no_go_refuses_and_escalates() {
        // The verdict leg applies to every filing kind: a NO-GO
        // on a maintenance filing refuses and escalates the same
        // way, before any maintenance call.
        let dry = live();
        let mut queue = test_queue();
        let mut entry = stamped_entry();
        assert!(
            entry.record_gate_identity(&crate::queue::StampIdentity::obs(
                "foo.openSUSE_Leap_15.6_Update",
                crate::test_support::TEST_SOURCE_SRCMD5,
            ))
        );
        let tree = entry.gate_stamp.as_ref().unwrap().tree.clone();
        queue.add(entry, DedupChecks::none(), &dry).expect("add");
        let verdict = OcrVerdict::no_go(
            tree.clone(),
            "ocr-run-1".to_string(),
            None,
            "2026-12-09T17:30:00Z".to_string(),
            vec![OcrFinding {
                file: "foo.spec".to_string(),
                line: 10,
                evidence: "unresolved macro".to_string(),
                grade: OcrGrade::Low,
            }],
        )
        .expect("a Low builds a NO-GO");
        record_verdict(&mut queue, "foo", verdict, &tree, &dry);
        queue
            .record_pending_filing("foo", maintenance_obs_filing(tree), &dry)
            .expect("record filing");
        let mut gateway = FakeObsGateway::new();
        gateway.source_files = Ok(gate_files());
        let report = run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, false)
            .expect("submitter run");
        assert_eq!(report.direct_filed, 0);
        assert_eq!(report.escalated, 1);
        assert_eq!(report.outcomes[0].outcome, "escalated");
        assert!(
            report.outcomes[0].reason.contains("OCR NO-GO for foo"),
            "the escalation names the verdict: {}",
            report.outcomes[0].reason
        );
        let entry = queue
            .entries()
            .iter()
            .find(|entry| entry.package == "foo")
            .expect("entry");
        assert!(entry.pending_filing.is_none());
        assert_eq!(entry.status, "escalated");
    }

    #[test]
    fn direct_duplicate_escalates_without_counting_a_skip() {
        // An open SR already targets the package: the filing
        // escalates instead of filing a duplicate — and the
        // escalation is not a skip, so the skipped total stays 0
        // and the one outcome row reads "escalated".
        let dry = live();
        let mut queue = test_queue();
        let tree = add_stamped_entry(&mut queue);
        queue
            .record_pending_filing("foo", submit_filing(tree), &dry)
            .expect("record filing");
        let mut gateway = FakeObsGateway::new();
        gateway.source_files = Ok(gate_files());
        gateway.has_open_sr = Ok(true);
        let report = run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, false)
            .expect("submitter run");
        assert_eq!(report.direct_filed, 0);
        assert_eq!(report.direct_skipped, 0);
        assert_eq!(report.escalated, 1);
        assert_eq!(report.outcomes.len(), 1);
        assert_eq!(report.outcomes[0].outcome, "escalated");
        assert_eq!(
            report.outcomes[0].reason,
            "submit request already open for foo"
        );
        assert!(!report.outcomes[0].forward);
    }

    /// One open submit request document for the `submit_filing`
    /// hop, with the legs a case varies: id, source project,
    /// target project, cleanup, and state. The exact match is
    /// id 1407813 from the filing's own branch to the filing's
    /// target with cleanup, still open.
    fn open_submit_request(
        id: &str,
        source_project: &str,
        target_project: &str,
        cleanup: bool,
        state: &str,
    ) -> Request {
        let options = if cleanup {
            "<options><sourceupdate>cleanup</sourceupdate></options>"
        } else {
            ""
        };
        parse_request(&format!(
            "<request id=\"{id}\" creator=\"alice\">\
               <action type=\"submit\">\
                 <source project=\"{source_project}\" package=\"foo\" rev=\"0123456789abcdef0123456789abcdef\" />\
                 <target project=\"{target_project}\" package=\"foo\" />\
                 {options}\
               </action>\
               <state name=\"{state}\" who=\"alice\" when=\"2026-12-21T00:00:00\" />\
               <description>Update foo to 2.0</description>\
             </request>"
        ))
        .expect("parse open submit request")
    }

    fn exact_open_submit_request(id: &str) -> Request {
        open_submit_request(
            id,
            "home:alice:branches:devel:languages:python",
            "devel:languages:python",
            true,
            "new",
        )
    }

    #[test]
    fn direct_exact_open_sr_without_acting_login_is_not_adopted() {
        // Identity fail-closed: with no acting login the
        // creator leg cannot prove the open SR is ours, so an
        // otherwise-exact request is never adopted as filed.
        let dry = live();
        let mut queue = test_queue();
        let tree = add_stamped_entry(&mut queue);
        queue
            .record_pending_filing("foo", submit_filing(tree), &dry)
            .expect("record filing");
        let mut gateway = FakeObsGateway::new();
        gateway.source_files = Ok(gate_files());
        gateway.has_open_sr = Ok(true);
        gateway.acting_login = None;
        gateway.open_requests_for_package = Ok(vec!["1407813".to_string()]);
        gateway.show_request = Ok(exact_open_submit_request("1407813"));
        let report = run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, false)
            .expect("submitter run");
        assert_eq!(report.direct_filed, 0, "loginless adoption must not file");
        assert!(
            report.outcomes.iter().all(|o| o.outcome != "filed"),
            "{:?}",
            report.outcomes
        );
    }

    #[test]
    fn direct_exact_open_sr_is_adopted_as_filed() {
        // The SR was filed outside the submitter from the
        // filing's own branch to the filing's target with
        // cleanup: it is this filing, already landed. The
        // submitter adopts it as filed (sr_id recorded, entry
        // done) instead of duplicate-escalating and losing the
        // id, and never POSTs a second request.
        let dry = live();
        let mut queue = test_queue();
        let tree = add_stamped_entry(&mut queue);
        queue
            .record_pending_filing("foo", submit_filing(tree), &dry)
            .expect("record filing");
        let mut gateway = FakeObsGateway::new();
        gateway.source_files = Ok(gate_files());
        gateway.has_open_sr = Ok(true);
        gateway.acting_login = Some("alice".to_string());
        gateway.open_requests_for_package = Ok(vec!["1407813".to_string()]);
        gateway.show_request = Ok(exact_open_submit_request("1407813"));
        gateway.file_submit = Ok(Some(("9999999".to_string(), Vec::new())));
        use std::cell::Cell;
        use std::rc::Rc;
        let posted = Rc::new(Cell::new(false));
        let posted_hook = posted.clone();
        *gateway.file_submit_hook.borrow_mut() = Some(Rc::new(move || {
            posted_hook.set(true);
        }) as Rc<dyn Fn()>);
        let report = run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, false)
            .expect("submitter run");
        assert_eq!(report.direct_filed, 1);
        assert_eq!(report.escalated, 0);
        assert_eq!(report.outcomes.len(), 1);
        assert_eq!(report.outcomes[0].outcome, "filed");
        assert_eq!(report.outcomes[0].sr_id.as_deref(), Some("1407813"));
        assert!(!posted.get(), "adoption never POSTs a second SR");
        assert_eq!(
            gateway.open_requests_calls.borrow().clone(),
            vec![(
                "home:alice:branches:devel:languages:python".to_string(),
                "foo".to_string()
            )],
            "the adoption lookup names the filing source"
        );
        assert_eq!(
            gateway.source_revision_carries_calls.borrow().clone(),
            vec![(
                "home:alice:branches:devel:languages:python".to_string(),
                "foo".to_string(),
                Some("0123456789abcdef0123456789abcdef".to_string())
            )],
            "the pinned revision is judged against the filing source"
        );
        let entry = queue.find("foo").expect("entry");
        assert_eq!(entry.status, "done");
        assert_eq!(entry.sr_id.as_deref(), Some("1407813"));
        assert!(entry.pending_filing.is_none());
    }

    #[test]
    fn direct_foreign_open_sr_still_escalates() {
        // An open SR that is not this filing — another source, a
        // different target, no cleanup, or no longer open — is a
        // foreign duplicate: escalate, record no sr_id.
        let cases = [
            (
                "foreign source",
                open_submit_request(
                    "1407814",
                    "home:bob:branches:devel:languages:python",
                    "devel:languages:python",
                    true,
                    "new",
                ),
            ),
            (
                "different target",
                open_submit_request(
                    "1407814",
                    "home:alice:branches:devel:languages:python",
                    "devel:tools",
                    true,
                    "new",
                ),
            ),
            (
                "no cleanup",
                open_submit_request(
                    "1407814",
                    "home:alice:branches:devel:languages:python",
                    "devel:languages:python",
                    false,
                    "new",
                ),
            ),
            (
                "declined",
                open_submit_request(
                    "1407814",
                    "home:alice:branches:devel:languages:python",
                    "devel:languages:python",
                    true,
                    "declined",
                ),
            ),
        ];
        for (label, request) in cases {
            let dry = live();
            let mut queue = test_queue();
            let tree = add_stamped_entry(&mut queue);
            queue
                .record_pending_filing("foo", submit_filing(tree), &dry)
                .expect("record filing");
            let mut gateway = FakeObsGateway::new();
            gateway.source_files = Ok(gate_files());
            gateway.has_open_sr = Ok(true);
            gateway.open_requests_for_package = Ok(vec!["1407814".to_string()]);
            gateway.show_request = Ok(request);
            let report = run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, false)
                .expect("submitter run");
            assert_eq!(report.direct_filed, 0, "{label}");
            assert_eq!(report.escalated, 1, "{label}");
            assert_eq!(report.outcomes[0].outcome, "escalated", "{label}");
            assert_eq!(
                report.outcomes[0].reason, "submit request already open for foo",
                "{label}"
            );
            let entry = queue.find("foo").expect("entry");
            assert_eq!(entry.status, "escalated", "{label}");
            assert!(entry.sr_id.is_none(), "{label}");
        }
    }

    /// One otherwise-exact open SR varied on a single exactness
    /// leg, with the carries-current answer its pinned revision
    /// reads: every case differs from the filing the submitter
    /// would POST, so none may be adopted.
    fn inexact_open_submit_requests() -> Vec<(&'static str, Request, Result<bool, GeectlError>)> {
        fn varied(
            label: &'static str,
            mutate: impl FnOnce(&mut Request),
        ) -> (&'static str, Request, Result<bool, GeectlError>) {
            let mut request = exact_open_submit_request("1407814");
            mutate(&mut request);
            (label, request, Ok(true))
        }
        fn action(request: &mut Request) -> &mut RequestAction {
            &mut request.actions[0]
        }
        let mut stale = exact_open_submit_request("1407814");
        if let RequestAction::Submit { source_rev, .. } = action(&mut stale) {
            *source_rev = Some("oldrev123".to_string());
        }
        vec![
            // The pin names an older tree than the branch now
            // carries: adopting it would mark the stamped update
            // done while cleanup deletes the branch carrying it.
            ("stale pinned revision", stale, Ok(false)),
            varied("unpinned source", |request| {
                if let RequestAction::Submit { source_rev, .. } = action(request) {
                    *source_rev = None;
                }
            }),
            varied("wrong description", |request| {
                request.description = "Update foo to 1.9".to_string();
            }),
            varied("foreign creator", |request| {
                request.creator = "mallory".to_string();
            }),
            varied("updatelink", |request| {
                if let RequestAction::Submit { updatelink, .. } = action(request) {
                    *updatelink = true;
                }
            }),
            varied("makeoriginolder", |request| {
                if let RequestAction::Submit {
                    makeoriginolder, ..
                } = action(request)
                {
                    *makeoriginolder = true;
                }
            }),
            varied("title", |request| {
                request.title = Some("Update foo".to_string());
            }),
            varied("priority", |request| {
                request.priority = Some(geectl::obs::RequestPriority::Important);
            }),
            varied("scheduled acceptance", |request| {
                request.accept_at = Some("2026-12-22T00:00:00".to_string());
            }),
            varied("acceptinfo", |request| {
                if let RequestAction::Submit { acceptinfo, .. } = action(request) {
                    *acceptinfo = Some(geectl::obs::AcceptInfo {
                        rev: "0123456789abcdef0123456789abcdef".to_string(),
                        srcmd5: "a".repeat(32),
                        oproject: None,
                        opackage: None,
                        osrcmd5: None,
                        xsrcmd5: None,
                        oxsrcmd5: None,
                    });
                }
            }),
            varied("superseded", |request| {
                request.state.superseded_by = Some(1407815);
            }),
        ]
    }

    #[test]
    fn direct_inexact_open_sr_is_never_adopted() {
        // A stale pin, an unpinned source, edited text, another
        // creator, or an accept option the filing never sets is
        // a foreign duplicate on both adoption paths — the
        // pre-check and the POST duplicate race — never this
        // filing adopted as done.
        for (label, request, carries) in inexact_open_submit_requests() {
            for post_race in [false, true] {
                let dry = live();
                let mut queue = test_queue();
                let tree = add_stamped_entry(&mut queue);
                queue
                    .record_pending_filing("foo", submit_filing(tree), &dry)
                    .expect("record filing");
                let mut gateway = FakeObsGateway::new();
                gateway.source_files = Ok(gate_files());
                gateway.acting_login = Some("alice".to_string());
                gateway.source_revision_carries_current = carries.clone();
                gateway.open_requests_for_package = Ok(vec!["1407814".to_string()]);
                gateway.show_request = Ok(request.clone());
                if post_race {
                    gateway.has_open_sr = Ok(false);
                    gateway.file_submit = Err(GeectlError::new(
                        ErrorKind::AlreadyExists,
                        "submit request already exists",
                    ));
                } else {
                    gateway.has_open_sr = Ok(true);
                }
                let report =
                    run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, false)
                        .expect("submitter run");
                assert_eq!(report.direct_filed, 0, "{label} post_race={post_race}");
                assert_eq!(report.escalated, 1, "{label} post_race={post_race}");
                assert_eq!(
                    report.outcomes[0].outcome, "escalated",
                    "{label} post_race={post_race}"
                );
                assert!(
                    report.outcomes[0]
                        .reason
                        .contains("submit request already open for foo"),
                    "{label} post_race={post_race}: {}",
                    report.outcomes[0].reason
                );
                let entry = queue.find("foo").expect("entry");
                assert_eq!(entry.status, "escalated", "{label} post_race={post_race}");
                assert!(entry.sr_id.is_none(), "{label} post_race={post_race}");
            }
        }
    }

    #[test]
    fn direct_exact_open_sr_carries_failure_defers_or_stops() {
        // The pinned revision's carries-current read fails: a
        // transient failure defers with the filing kept (the
        // pre-check gives back the attempt, the POST race keeps
        // it), and an auth failure stops the run — on both
        // adoption paths, never an adoption judged blind.
        for post_race in [false, true] {
            for auth in [false, true] {
                let dry = live();
                let mut queue = test_queue();
                let tree = add_stamped_entry(&mut queue);
                queue
                    .record_pending_filing("foo", submit_filing(tree), &dry)
                    .expect("record filing");
                let mut gateway = FakeObsGateway::new();
                gateway.source_files = Ok(gate_files());
                gateway.acting_login = Some("alice".to_string());
                gateway.source_revision_carries_current = Err(GeectlError::new(
                    if auth {
                        ErrorKind::AuthFailed
                    } else {
                        ErrorKind::ServerError
                    },
                    "boom",
                ));
                gateway.open_requests_for_package = Ok(vec!["1407813".to_string()]);
                gateway.show_request = Ok(exact_open_submit_request("1407813"));
                if post_race {
                    gateway.has_open_sr = Ok(false);
                    gateway.file_submit = Err(GeectlError::new(
                        ErrorKind::AlreadyExists,
                        "submit request already exists",
                    ));
                } else {
                    gateway.has_open_sr = Ok(true);
                }
                let result =
                    run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, false);
                if auth {
                    assert!(result.is_err(), "post_race={post_race}: auth stops the run");
                    // Each iteration is its own cycle: drain the
                    // noted rejection the daemon cycle drains, so
                    // the next iteration presents credentials again.
                    let _ = crate::error::take_auth_rejection();
                    continue;
                }
                let report = result.expect("submitter run");
                assert_eq!(report.direct_filed, 0, "post_race={post_race}");
                assert_eq!(report.escalated, 0, "post_race={post_race}");
                assert_eq!(
                    report.outcomes[0].outcome, "skipped",
                    "post_race={post_race}"
                );
                assert!(
                    report.outcomes[0]
                        .reason
                        .contains("cannot check for an exact open SR for foo"),
                    "post_race={post_race}: {}",
                    report.outcomes[0].reason
                );
                let entry = queue.find("foo").expect("entry");
                assert_eq!(entry.status, "pending", "post_race={post_race}");
                assert!(entry.pending_filing.is_some(), "post_race={post_race}");
                assert!(entry.sr_id.is_none(), "post_race={post_race}");
                assert_eq!(
                    entry.attempts,
                    u32::from(post_race),
                    "post_race={post_race}"
                );
            }
        }
    }

    #[test]
    fn direct_exact_open_sr_next_to_foreign_is_adopted() {
        // The exact SR and a foreign one stand open together:
        // this filing landed, so it is adopted; the foreign
        // request is not this entry's to escalate over.
        let dry = live();
        let mut queue = test_queue();
        let tree = add_stamped_entry(&mut queue);
        queue
            .record_pending_filing("foo", submit_filing(tree), &dry)
            .expect("record filing");
        let mut gateway = FakeObsGateway::new();
        gateway.source_files = Ok(gate_files());
        gateway.has_open_sr = Ok(true);
        gateway.acting_login = Some("alice".to_string());
        gateway.open_requests_for_package = Ok(vec!["1407814".to_string(), "1407813".to_string()]);
        gateway.show_request_by_id.insert(
            "1407814".to_string(),
            Ok(open_submit_request(
                "1407814",
                "home:bob:branches:devel:languages:python",
                "devel:languages:python",
                true,
                "review",
            )),
        );
        gateway.show_request_by_id.insert(
            "1407813".to_string(),
            Ok(exact_open_submit_request("1407813")),
        );
        let report = run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, false)
            .expect("submitter run");
        assert_eq!(report.direct_filed, 1);
        assert_eq!(report.escalated, 0);
        assert_eq!(queue.find("foo").unwrap().sr_id.as_deref(), Some("1407813"));
    }

    #[test]
    fn direct_two_exact_open_srs_escalate_as_ambiguous() {
        // Two exact open SRs: which one is this filing is
        // undecidable, so neither is adopted — a human owns the
        // duplicate pair.
        let dry = live();
        let mut queue = test_queue();
        let tree = add_stamped_entry(&mut queue);
        queue
            .record_pending_filing("foo", submit_filing(tree), &dry)
            .expect("record filing");
        let mut gateway = FakeObsGateway::new();
        gateway.source_files = Ok(gate_files());
        gateway.has_open_sr = Ok(true);
        gateway.acting_login = Some("alice".to_string());
        gateway.open_requests_for_package = Ok(vec!["1407813".to_string(), "1407815".to_string()]);
        gateway.show_request_by_id.insert(
            "1407813".to_string(),
            Ok(exact_open_submit_request("1407813")),
        );
        gateway.show_request_by_id.insert(
            "1407815".to_string(),
            Ok(exact_open_submit_request("1407815")),
        );
        let report = run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, false)
            .expect("submitter run");
        assert_eq!(report.direct_filed, 0);
        assert_eq!(report.escalated, 1);
        assert!(queue.find("foo").unwrap().sr_id.is_none());
    }

    #[test]
    fn direct_submit_post_duplicate_adopts_exact_open_sr() {
        // The race: no open SR at the pre-check, the exact SR
        // lands before the POST, and the create refuses as a
        // duplicate. The exact open SR is adopted instead of
        // duplicate-escalating the filing that landed.
        let dry = live();
        let mut queue = test_queue();
        let tree = add_stamped_entry(&mut queue);
        queue
            .record_pending_filing("foo", submit_filing(tree), &dry)
            .expect("record filing");
        let mut gateway = FakeObsGateway::new();
        gateway.source_files = Ok(gate_files());
        gateway.has_open_sr = Ok(false);
        gateway.acting_login = Some("alice".to_string());
        gateway.file_submit = Err(GeectlError::new(
            ErrorKind::AlreadyExists,
            "submit request already exists",
        ));
        gateway.open_requests_for_package = Ok(vec!["1407813".to_string()]);
        gateway.show_request = Ok(exact_open_submit_request("1407813"));
        let report = run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, false)
            .expect("submitter run");
        assert_eq!(report.direct_filed, 1);
        assert_eq!(report.escalated, 0);
        let entry = queue.find("foo").expect("entry");
        assert_eq!(entry.status, "done");
        assert_eq!(entry.sr_id.as_deref(), Some("1407813"));
    }

    #[test]
    fn direct_exact_open_sr_is_not_adopted_in_dry_run() {
        // A dry-run plans, it does not adopt: the exact open SR
        // keeps the duplicate outcome and the lookup never runs,
        // so a dry-run report never claims a filing it did not
        // make.
        let dry = DryRun::new(true);
        let mut queue = test_queue();
        let tree = add_stamped_entry(&mut queue);
        queue
            .record_pending_filing("foo", submit_filing(tree), &live())
            .expect("record filing");
        let mut gateway = FakeObsGateway::new();
        gateway.source_files = Ok(gate_files());
        gateway.has_open_sr = Ok(true);
        gateway.open_requests_for_package = Ok(vec!["1407813".to_string()]);
        gateway.show_request = Ok(exact_open_submit_request("1407813"));
        let report = run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, false)
            .expect("submitter run");
        assert_eq!(report.direct_filed, 0);
        assert_eq!(report.escalated, 1);
        assert!(gateway.open_requests_calls.borrow().is_empty());
        assert!(queue.find("foo").unwrap().sr_id.is_none());
    }

    #[test]
    fn direct_exact_open_sr_lookup_failure_retries() {
        // The adoption lookup cannot read the open requests:
        // defer hourly with the filing kept, never escalate a
        // filing that may already have landed, and give back
        // the attempt the lock take spent.
        let dry = live();
        let mut queue = test_queue();
        let tree = add_stamped_entry(&mut queue);
        queue
            .record_pending_filing("foo", submit_filing(tree), &dry)
            .expect("record filing");
        let mut gateway = FakeObsGateway::new();
        gateway.source_files = Ok(gate_files());
        gateway.has_open_sr = Ok(true);
        gateway.open_requests_for_package = Err(GeectlError::new(ErrorKind::ServerError, "boom"));
        let report = run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, false)
            .expect("submitter run");
        assert_eq!(report.direct_filed, 0);
        assert_eq!(report.escalated, 0);
        assert_eq!(report.outcomes[0].outcome, "skipped");
        assert!(
            report.outcomes[0]
                .reason
                .contains("cannot check for an exact open SR for foo"),
            "{}",
            report.outcomes[0].reason
        );
        let entry = queue.find("foo").expect("entry");
        assert_eq!(entry.status, "pending");
        assert!(entry.pending_filing.is_some());
        assert_eq!(entry.attempts, 0);
    }

    #[test]
    fn exact_submit_request_rejects_extra_actions() {
        // A request carrying the exact submit plus another
        // action does more than this filing: never adopted.
        let request = parse_request(
            "<request id=\"1407816\" creator=\"alice\">\
               <action type=\"submit\">\
                 <source project=\"home:alice:branches:devel:languages:python\" package=\"foo\" rev=\"0123456789abcdef0123456789abcdef\" />\
                 <target project=\"devel:languages:python\" package=\"foo\" />\
                 <options><sourceupdate>cleanup</sourceupdate></options>\
               </action>\
               <action type=\"delete\">\
                 <target project=\"devel:languages:python\" package=\"bar\" />\
               </action>\
               <state name=\"new\" who=\"alice\" when=\"2026-12-21T00:00:00\" />\
               <description>Update foo to 2.0</description>\
             </request>",
        )
        .expect("parse multi-action request");
        assert!(
            exact_submit_source_rev(&request, &submit_filing("tree".to_string()), "foo", "alice",)
                .is_none()
        );
        // The creator leg always decides: the exact request
        // reads exact only under its creator as the acting
        // login, and foreign under another login. With no
        // proven login the caller refuses the lookup outright
        // (see direct_exact_open_sr_without_acting_login_is_not_adopted).
        let exact = exact_open_submit_request("1407813");
        let filing = submit_filing("tree".to_string());
        assert_eq!(
            exact_submit_source_rev(&exact, &filing, "foo", "alice"),
            Some("0123456789abcdef0123456789abcdef")
        );
        assert!(exact_submit_source_rev(&exact, &filing, "foo", "mallory").is_none());
        // A request pinned to any revision but the filing's
        // checked one is foreign, however exact its other legs
        // are, and a filing carrying no pin adopts nothing.
        let mut moved = submit_filing("tree".to_string());
        moved
            .identity
            .source_revs
            .insert("foo".to_string(), "f".repeat(32));
        assert!(exact_submit_source_rev(&exact, &moved, "foo", "alice").is_none());
        let mut unpinned = submit_filing("tree".to_string());
        unpinned.identity.source_revs.clear();
        assert!(exact_submit_source_rev(&exact, &unpinned, "foo", "alice").is_none());
    }

    #[test]
    fn file_submit_open_sr_check_names_renamed_devel_package() {
        // The pre-check names the devel package recorded in the
        // filing: the SR targets the renamed package, so the
        // Factory name misses it.
        let dry = live();
        let mut queue = test_queue();
        let mut gateway = FakeObsGateway::new();
        gateway.has_open_sr = Ok(true);
        let filing = submit_filing_for("foo-renamed", "tree".to_string());
        let entry = QueueEntry::new(
            "foo",
            "1.9",
            "2.0",
            "repology",
            &Target::Factory,
            crate::queue::UpdateKind::Routine,
        );
        assert!(
            matches!(
                // No lock was taken for this direct call, so no
                // attempt is owed back on a pre-failure Retryable.
                file_submit(
                    &mut queue,
                    &gateway,
                    &entry,
                    &filing,
                    Some("home:alice"),
                    false,
                    &dry,
                ),
                FileOutcome::Duplicate { .. }
            ),
            "expected Duplicate"
        );
        assert_eq!(gateway.has_open_sr_calls(), vec!["foo-renamed".to_string()]);
    }

    #[test]
    fn map_filing_error_maps_auth_duplicate_and_retryable() {
        // The one filing-error rule: auth stops the run, a
        // duplicate (per the arm's matcher) is a duplicate with
        // the arm's wording, anything else is retryable with the
        // arm's wording. All three arms read this, so a
        // re-spelled arm breaks its own wording here.
        let auth = GeectlError::new(ErrorKind::AuthFailed, "bad token");
        assert!(matches!(
            map_filing_error(
                post_error::post_once(|| Err::<(), _>(FilingError::from_error(auth))).unwrap_err(),
                "foo",
                "OBS",
                "filing the submit",
                "submit request",
                is_open_submit_duplicate
            ),
            FileOutcome::AuthFailed {
                forge: "OBS",
                unresolved: false,
            }
        ));
        let dup = GeectlError::new(ErrorKind::AlreadyExists, "already exists");
        match map_filing_error(
            post_error::post_once(|| Err::<(), _>(FilingError::from_error(dup.clone())))
                .unwrap_err(),
            "foo",
            "OBS",
            "filing the submit",
            "submit request",
            is_open_submit_duplicate,
        ) {
            FileOutcome::Duplicate { reason } => {
                assert_eq!(
                    reason,
                    "submit request already open for foo: already_exists: the resource already exists (already exists)"
                )
            }
            _ => panic!("expected Duplicate"),
        }
        let incident = GeectlError::new(
            ErrorKind::AlreadyExists,
            "an open maintenance_incident request already targets foo",
        );
        match map_filing_error(
            post_error::post_once(|| Err::<(), _>(FilingError::from_error(incident.clone())))
                .unwrap_err(),
            "foo",
            "OBS",
            "filing the maintenance incident",
            "maintenance incident",
            is_open_maintenance_incident_duplicate,
        ) {
            FileOutcome::Duplicate { reason } => assert_eq!(
                reason,
                "maintenance incident already open for foo: already_exists: the resource already exists (an open maintenance_incident request already targets foo)"
            ),
            _ => panic!("expected Duplicate"),
        }
        // An unrelated 409 on the incident arm is retryable:
        // the AlreadyExists kind alone carries no evidence of
        // an open incident.
        match map_filing_error(
            post_error::post_once(|| Err::<(), _>(FilingError::from_error(dup.clone())))
                .unwrap_err(),
            "foo",
            "OBS",
            "filing the maintenance incident",
            "maintenance incident",
            is_open_maintenance_incident_duplicate,
        ) {
            FileOutcome::Retryable {
                reason,
                reached_post,
                unresolved,
                validator_refusal_rule: None,
            } => {
                assert!(reached_post, "map_filing_error only maps POST errors");
                assert!(!unresolved, "a 409 refusal proves nothing landed");
                assert_eq!(
                    reason,
                    "filing the maintenance incident for foo failed: already_exists: the resource already exists (already exists)"
                )
            }
            _ => panic!("expected Retryable"),
        }
        let other = GeectlError::new(ErrorKind::ServerError, "boom");
        match map_filing_error(
            post_error::post_once(|| Err::<(), _>(FilingError::from_error(other))).unwrap_err(),
            "foo",
            "Gitea",
            "creating the maintenance pull request",
            "maintenance pull request",
            is_open_gitea_pr_duplicate,
        ) {
            FileOutcome::Retryable {
                reason,
                reached_post,
                unresolved,
                validator_refusal_rule: None,
            } => {
                assert!(reached_post, "map_filing_error only maps POST errors");
                assert!(unresolved, "a 5xx POST failure may have landed");
                assert_eq!(
                    reason,
                    "creating the maintenance pull request for foo failed: server_error: the server returned an error (boom)"
                )
            }
            _ => panic!("expected Retryable"),
        }
        // A filed-foreign-duplicate is FiledForeign, never a
        // retry: the filing landed, and the reason names the
        // filed request id the geectl error carries. The map
        // itself records no id: the arms reconcile it exactly.
        let filed_foreign = GeectlError::new(
            ErrorKind::FiledForeignDuplicate,
            "filed submit request 1005: duplicates foreign open submit request 1003 for the same hop; the duplicate stands, do not retry",
        );
        match map_filing_error(
            post_error::post_once(|| Err::<(), _>(FilingError::from_error(filed_foreign)))
                .unwrap_err(),
            "foo",
            "OBS",
            "filing the submit",
            "submit request",
            is_open_submit_duplicate,
        ) {
            FileOutcome::FiledForeign {
                reason,
                filed_id: None,
            } => {
                assert_eq!(
                    reason,
                    "submit request filed for foo but a foreign duplicate stands next to it: filed_foreign_duplicate: the request filed but a foreign duplicate stands next to it (filed submit request 1005: duplicates foreign open submit request 1003 for the same hop; the duplicate stands, do not retry)"
                )
            }
            _ => panic!("expected FiledForeign"),
        }
        // A filed-unchecked-head is FiledForeign, never a
        // retry: the pull request stands open on an unchecked
        // tree and a human closes it; the reason names it.
        let filed_unchecked = GeectlError::new(
            ErrorKind::FiledUncheckedHead,
            "filed pull request gitea:pool/foo#7: head moved past the checked commit and closing it failed",
        );
        match map_filing_error(
            post_error::post_once(|| Err::<(), _>(FilingError::from_error(filed_unchecked)))
                .unwrap_err(),
            "foo",
            "Gitea",
            "creating the maintenance pull request",
            "maintenance pull request",
            is_open_gitea_pr_duplicate,
        ) {
            FileOutcome::FiledForeign {
                reason,
                filed_id: None,
            } => {
                assert!(
                    reason.contains("unchecked tree"),
                    "reason names the unchecked tree: {reason}"
                );
                assert!(reason.contains("gitea:pool/foo#7"), "{reason}");
            }
            _ => panic!("expected FiledForeign"),
        }
        // The incident matcher keys on the kind AND the guard
        // wording in the context: a generic AlreadyExists with
        // no evidence of an open incident is retryable, not a
        // duplicate — the OBS arm passes every error from the
        // whole file_maintenance_update call here.
        assert!(!is_open_gitea_pr_duplicate(&incident));
        assert!(!is_open_maintenance_incident_duplicate(&dup));
        // The submit matcher reads the context, not Display: an
        // AlreadyExists whose context says nothing about an
        // existing request is retryable, not a duplicate.
        let no_request = GeectlError::new(ErrorKind::AlreadyExists, "quota exceeded");
        assert!(!is_open_submit_duplicate(&no_request));
        let old_wording = GeectlError::new(
            ErrorKind::InvalidInput,
            "an open maintenance_incident request already targets foo",
        );
        assert!(!is_open_maintenance_incident_duplicate(&old_wording));
    }

    #[test]
    fn foreign_open_forward_matcher_reads_context() {
        // The fourth AlreadyExists matcher follows the rule the
        // other three state: the wording anchor reads the error's
        // context, not its Display.
        let forward = GeectlError::new(
            ErrorKind::AlreadyExists,
            "an open submit request already exists for the same hop",
        );
        assert!(is_foreign_open_forward(&forward));
        // The guard wording is what separates it from a submit
        // duplicate, which shares the kind.
        let submit = GeectlError::new(ErrorKind::AlreadyExists, "already exists");
        assert!(!is_foreign_open_forward(&submit));
        let other_kind = GeectlError::new(
            ErrorKind::InvalidInput,
            "an open submit request already exists for the same hop",
        );
        assert!(!is_foreign_open_forward(&other_kind));
    }

    #[test]
    fn restore_attempt_on_pre_failure_gives_back_one_attempt_when_fresh() {
        // The one pre-failure restore: a fresh lock gives back
        // the attempt the lock take spent; a stale lock gives
        // back nothing.
        let dry = live();
        let mut queue = test_queue();
        let mut entry = QueueEntry::new(
            "foo",
            "1.9",
            "2.0",
            "repology",
            &Target::Factory,
            crate::queue::UpdateKind::Routine,
        );
        entry.attempts = 1;
        queue
            .add(entry.clone(), DedupChecks::none(), &dry)
            .expect("queue add");
        restore_attempt_on_pre_failure(&mut queue, &entry, true, &dry);
        assert_eq!(queue.find("foo").unwrap().attempts, 0);
        let mut queue = test_queue();
        let mut entry = QueueEntry::new(
            "foo",
            "1.9",
            "2.0",
            "repology",
            &Target::Factory,
            crate::queue::UpdateKind::Routine,
        );
        entry.attempts = 1;
        queue
            .add(entry.clone(), DedupChecks::none(), &dry)
            .expect("queue add");
        restore_attempt_on_pre_failure(&mut queue, &entry, false, &dry);
        assert_eq!(queue.find("foo").unwrap().attempts, 1);
    }

    #[test]
    fn pending_filing_pre_failure_arms_restore_the_attempt() {
        // The three pre-failure arms in `file_pending_filing`
        // — GO-with-nits, branch-tree re-read error, stranded/landed
        // re-check error — read the shared restore, like the
        // post-validation arms: a fresh lock's spent attempt comes
        // back, the lock is released, and the outcome is the arm's
        // own. The helper itself is pinned by
        // `restore_attempt_on_pre_failure_gives_back_one_attempt_when_fresh`;
        // this pins the three arms to it.
        let dry = live();

        // WaitNits: a GO with nits waits instead of filing.
        let mut queue = test_queue();
        let tree = add_unjudged_entry(&mut queue);
        let verdict = daemon_nits(&queue, "foo");
        record_verdict(&mut queue, "foo", verdict, &tree, &dry);
        queue
            .record_pending_filing("foo", submit_filing(tree), &dry)
            .expect("record filing");
        let entry = queue.find("foo").expect("entry").clone();
        let filing = entry.pending_filing.clone().expect("filing");
        let mut gateway = FakeObsGateway::new();
        gateway.source_files = Ok(gate_files());
        let outcome = file_pending_filing(
            &mut queue,
            &gateway,
            &config(None),
            &entry,
            &filing,
            None,
            &dry,
        );
        assert!(
            matches!(outcome, FileOutcome::WaitNits { .. }),
            "expected WaitNits for a GO with nits"
        );
        let entry = queue.find("foo").expect("entry");
        assert_eq!(entry.attempts, 0, "the fresh lock's attempt comes back");
        assert!(entry.lock.is_none(), "the lock is released");

        // Branch-tree re-read error: the tree cannot be re-read.
        let mut queue = test_queue();
        let tree = add_stamped_entry(&mut queue);
        queue
            .record_pending_filing("foo", submit_filing(tree), &dry)
            .expect("record filing");
        let entry = queue.find("foo").expect("entry").clone();
        let filing = entry.pending_filing.clone().expect("filing");
        let mut gateway = FakeObsGateway::new();
        gateway.source_files = Err(GeectlError::new(ErrorKind::InternalError, "boom"));
        let outcome = file_pending_filing(
            &mut queue,
            &gateway,
            &config(None),
            &entry,
            &filing,
            None,
            &dry,
        );
        match outcome {
            FileOutcome::Retryable {
                reason,
                reached_post,
                unresolved,
                validator_refusal_rule: None,
            } => {
                assert!(!reached_post, "the tree re-read runs before the POST");
                assert!(!unresolved, "a pre-POST failure is never unresolved");
                assert!(
                    reason.contains("cannot re-read the branch tree for foo"),
                    "the Retryable names the re-read failure: {reason}"
                )
            }
            _ => panic!("expected Retryable for a tree re-read error"),
        }
        let entry = queue.find("foo").expect("entry");
        assert_eq!(entry.attempts, 0, "the fresh lock's attempt comes back");
        assert!(entry.lock.is_none(), "the lock is released");

        // Stranded/landed re-check error: the devel lookup fails.
        let mut queue = test_queue();
        let tree = add_stamped_entry(&mut queue);
        queue
            .record_pending_filing("foo", submit_filing(tree), &dry)
            .expect("record filing");
        let entry = queue.find("foo").expect("entry").clone();
        let filing = entry.pending_filing.clone().expect("filing");
        let mut gateway = FakeObsGateway::new();
        gateway.source_files = Ok(gate_files());
        gateway.devel_version = Err(GeectlError::new(ErrorKind::NetworkError, "transport error"));
        let outcome = file_pending_filing(
            &mut queue,
            &gateway,
            &config(None),
            &entry,
            &filing,
            None,
            &dry,
        );
        match outcome {
            FileOutcome::Retryable {
                reason,
                reached_post,
                unresolved,
                validator_refusal_rule: None,
            } => {
                assert!(
                    !reached_post,
                    "the stranded/landed re-check runs before the POST"
                );
                assert!(!unresolved, "a pre-POST failure is never unresolved");
                assert!(
                    reason.contains("cannot re-check the stranded/landed legs for foo"),
                    "the Retryable names the re-check failure: {reason}"
                )
            }
            _ => panic!("expected Retryable for a stranded re-check error"),
        }
        let entry = queue.find("foo").expect("entry");
        assert_eq!(entry.attempts, 0, "the fresh lock's attempt comes back");
        assert!(entry.lock.is_none(), "the lock is released");

        // The atom: the shared restore is the sole spelling of the
        // inline restore in this file — the three arms above read
        // it instead of spelling it. The needle is built from
        // parts so this assertion does not count itself.
        let source = include_str!("submitter.rs");
        let inline = ["unspend", "_attempt_for"].concat();
        assert_eq!(
            source.matches(inline.as_str()).count(),
            1,
            "the shared restore is the only inline-restore spelling left"
        );
    }

    #[test]
    fn validator_refusal_maps_to_retryable_submit() {
        // A validator error finding refuses the filing inside
        // geectl as InvalidInput; the submit arm maps every
        // filing error to Retryable, so the filing is deferred an
        // hour instead of failing the cycle.
        let dry = live();
        let mut queue = test_queue();
        let entry = stamped_entry();
        let tree = entry.gate_stamp.as_ref().unwrap().tree.clone();
        queue
            .add(entry, DedupChecks::none(), &dry)
            .expect("add entry");
        let entry = queue.find("foo").expect("entry").clone();
        let mut gateway = FakeObsGateway::new();
        gateway.file_submit = Err(GeectlError::new(
            ErrorKind::InvalidInput,
            "refusing to submit home:alice:branches:devel:languages:python/foo to devel:languages:python: error: version-downgrade: foo.spec: filed version 1.0 is older than 2.0 in the target — a downgrade",
        ));
        let filing = submit_filing(tree);
        assert!(
            matches!(
                file_submit(
                    &mut queue,
                    &gateway,
                    &entry,
                    &filing,
                    Some("home:alice"),
                    false,
                    &dry,
                ),
                FileOutcome::Retryable { .. }
            ),
            "expected Retryable"
        );
    }

    #[test]
    fn validator_refusal_maps_to_skipped_forward_with_hourly_retry() {
        // The forward arm maps a filing error to Skipped and
        // records an hourly retry on the review record, so the
        // next cycle skips it until then.
        let dry = live();
        let mut queue = test_queue();
        queue.reviews_mut().push(forward_record());
        let mut gateway = forward_filing_gateway();
        gateway.file_forward = Err(GeectlError::new(
            ErrorKind::InvalidInput,
            "refusing to submit devel:languages:python/foo to openSUSE:Factory: error: version-downgrade: foo.spec: filed version 1.0 is older than 2.0 in the target — a downgrade",
        ));
        gateway.file_forward_refusal_rule = Some("version-downgrade".to_string());
        let candidate = ForwardCandidate {
            factory_package: "foo".into(),
            mapping: MappingCheck::Unconfirmed,
            instance: "default".to_string(),
            reference: "obs:1001".to_string(),
            package: "foo".to_string(),
            devel_project: "devel:languages:python".to_string(),
            binding_head: Some("1".to_string()),
            fingerprint: "test".to_string(),
            hold: false,
            approver: None,
            review_id: None,
            snapshot: None,
            head: None,
        };
        let original = parse_request(accepted_request_xml()).expect("parse request");
        let before = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("system time")
            .as_secs();
        let outcome = file_forward(
            &mut queue,
            &gateway,
            &config(Some(10)),
            &candidate,
            &original,
            &candidate.package,
            &dry,
        )
        .expect("forward call");
        assert!(
            matches!(outcome, ForwardOutcome::Skipped(_)),
            "expected Skipped"
        );
        let record = queue
            .reviews()
            .iter()
            .find(|r| r.reference == "obs:1001")
            .expect("review record");
        let until: u64 = record
            .submitter_retry_after
            .as_ref()
            .expect("retry recorded")
            .parse()
            .expect("retry is a unix timestamp");
        assert!(until > before, "retry lies in the future");
        assert!(
            until <= before + RETRY_DELAY_SECS + 5,
            "retry is hourly, not unbounded"
        );
        // The streak lands in the same save as the retry: one
        // forward refusal records both together.
        assert_eq!(
            record.validator_refusal_rule.as_deref(),
            Some("version-downgrade")
        );
        assert_eq!(record.validator_refusal_count, 1);
    }

    /// A past timestamp for expiring a filing's retry backoff in
    /// tests (the next cycle after the hour).
    fn past_timestamp() -> String {
        (std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("system time")
            .as_secs()
            - 60)
            .to_string()
    }

    /// Expire the filing's retry backoff — the next cycle after the
    /// hour, with the worker's rebuild (a fresh filing for the same
    /// tree) in between. The streak must survive the rebuild.
    fn expire_filing_backoff(queue: &mut Queue, tree: &str, dry: &DryRun) {
        // Time passes first: the stored backoff expires. Re-record
        // the stored filing as it stands (streak included), so only
        // the backoff moves — a fresh filing here would let the
        // streak gate read the wrong signal.
        let mut filing = pending_filing(queue, "foo");
        filing.retry_after = Some(past_timestamp());
        queue
            .record_pending_filing("foo", filing, dry)
            .expect("expire backoff");
        // Then the worker rebuilds the filing for the same tree: no
        // streak, no backoff — the live streak must survive it.
        let filing = submit_filing(tree.to_string());
        queue
            .record_pending_filing("foo", filing, dry)
            .expect("re-record filing");
    }

    fn pending_filing(queue: &Queue, package: &str) -> PendingFiling {
        queue
            .entries()
            .iter()
            .find(|entry| entry.package == package)
            .expect("entry")
            .pending_filing
            .clone()
            .expect("pending filing")
    }

    #[test]
    fn forward_submit_source_rev_reads_the_pinned_revision() {
        let request = parse_request(declined_request_xml()).expect("parse request");
        assert_eq!(
            forward_submit_source_rev(&request, "devel:languages:python", "foo", "foo").as_deref(),
            Some("abc123")
        );
        // A submit to the devel project is not a forward.
        let accepted = parse_request(accepted_request_xml()).expect("parse request");
        assert_eq!(
            forward_submit_source_rev(&accepted, "devel:languages:python", "foo", "foo"),
            None
        );
        // A forward with no pinned revision carries none.
        let unpinned = parse_request(&declined_request_xml().replace(" rev=\"abc123\"", ""))
            .expect("parse request");
        assert_eq!(
            forward_submit_source_rev(&unpinned, "devel:languages:python", "foo", "foo"),
            None
        );
        assert!(!is_forward_to_factory(
            &request,
            "devel:languages:python",
            "foo",
            "factory-name"
        ));
        let renamed = parse_request(&declined_request_xml().replace(
            "Factory\" package=\"foo\"",
            "Factory\" package=\"factory-name\"",
        ))
        .unwrap();
        assert_eq!(
            forward_submit_source_rev(&renamed, "devel:languages:python", "foo", "factory-name")
                .as_deref(),
            Some("abc123")
        );
    }

    #[test]
    fn forward_submit_source_rev_matches_package_on_the_same_action() {
        // A multi-action request can carry another package's
        // forward: the revision must come from the candidate
        // package's own Factory action, never from the other
        // package's action in the same request.
        let multi = parse_request(
            r#"<request id="1003" creator="alice">
  <action type="submit">
    <source project="home:alice:branches:devel:languages:python" package="foo" rev="abc123" />
    <target project="openSUSE:Factory" package="foo" />
  </action>
  <action type="submit">
    <source project="home:alice:branches:devel:languages:python" package="bar" rev="xyz999" />
    <target project="openSUSE:Factory" package="bar" />
  </action>
  <state name="declined" who="bob" when="2026-12-01T00:00:00" />
  <description>Update foo and bar</description>
</request>"#,
        )
        .expect("parse request");
        assert_eq!(
            forward_submit_source_rev(&multi, "devel:languages:python", "foo", "foo").as_deref(),
            Some("abc123")
        );
        assert_eq!(
            forward_submit_source_rev(&multi, "devel:languages:python", "bar", "bar").as_deref(),
            Some("xyz999")
        );
        // The other package's forward alone is not this
        // package's forward.
        let foreign = parse_request(
            r#"<request id="1004" creator="alice">
  <action type="submit">
    <source project="home:alice:branches:devel:languages:python" package="foo" />
    <target project="devel:languages:python" package="foo" />
  </action>
  <action type="submit">
    <source project="home:alice:branches:devel:languages:python" package="bar" rev="xyz999" />
    <target project="openSUSE:Factory" package="bar" />
  </action>
  <state name="declined" who="bob" when="2026-12-01T00:00:00" />
  <description>Update foo and bar</description>
</request>"#,
        )
        .expect("parse request");
        assert!(!is_forward_to_factory(
            &foreign,
            "devel:languages:python",
            "foo",
            "foo"
        ));
        assert!(is_forward_to_factory(
            &foreign,
            "devel:languages:python",
            "bar",
            "bar"
        ));
        assert_eq!(
            forward_submit_source_rev(&foreign, "devel:languages:python", "foo", "foo"),
            None
        );
    }

    #[test]
    fn forward_builder_keeps_a_foreign_decline_beside_a_fixed_own_one() {
        // Combined history through the builder: the own decline
        // reads fixed (its revision no longer carries) and an
        // older foreign decline exists beside it. The decision
        // asks FOREIGN-DECLINED instead of filing the fixed
        // fold over the foreign decline. A sole foreign decline
        // whose revision still carries reads DECLINED.
        let own = parse_request(declined_request_xml()).expect("parse own declined");
        let foreign = parse_request(
            &declined_request_xml()
                .replace("id=\"1002\"", "id=\"1001\"")
                .replace("creator=\"alice\"", "creator=\"mallory\"")
                .replace("rev=\"abc123\"", "rev=\"old999\""),
        )
        .expect("parse foreign declined");
        let build = |declined: Vec<Request>, carries: bool| {
            let mut gateway = FakeObsGateway::new();
            gateway.search_requests = Ok(declined);
            gateway.source_revision_carries_current = Ok(carries);
            build_forward_input_with_role(
                &gateway,
                "devel:languages:python",
                "foo",
                "foo",
                "alice",
                false,
                false,
                false,
                true,
                true,
                true,
                DevelRelation::FactoryDevel,
                false,
                Vec::new(),
                vec!["alice".to_string()],
                Vec::new(),
                ReviewerRole::None,
            )
            .expect("build forward input")
            .expect("decidable")
            .forward
        };
        let input = build(vec![own.clone(), foreign.clone()], false);
        assert_eq!(
            input.forward,
            ForwardState::DeclinedOwn { fixed: true },
            "input was: {input:?}"
        );
        assert!(input.declined_foreign, "input was: {input:?}");
        assert!(!input.declined_foreign_current, "input was: {input:?}");
        let decision = evaluate_forward(&input, &ForwardProof::default(), "", "", "alice");
        assert_eq!(decision.verdict, ForwardVerdict::ForeignDeclined);
        assert_eq!(decision.filing, ForwardFiling::Ask);
        // Sole foreign decline carrying the current revision.
        let input = build(vec![foreign], true);
        assert!(input.declined_foreign_current, "input was: {input:?}");
        assert!(!input.declined_foreign, "input was: {input:?}");
        let decision = evaluate_forward(&input, &ForwardProof::default(), "", "", "alice");
        assert_eq!(decision.verdict, ForwardVerdict::Declined);
        assert_eq!(decision.filing, ForwardFiling::Ask);
        // Sole fixed own decline still files.
        let input = build(vec![own], false);
        let decision = evaluate_forward(&input, &ForwardProof::default(), "", "", "alice");
        assert_eq!(decision.verdict, ForwardVerdict::Due);
    }

    #[test]
    fn forward_builder_dead_package_maintainer_opens_project_leg() {
        // The ownership leg's liveness rule in the forward
        // gate: a package whose only maintainer does not exist
        // (person read 404s in the fake) has no maintainer, so
        // the project-maintainer caller is eligible; a live
        // package maintainer still blocks that leg.
        let owner = |login: &str| geectl::obs::Owner {
            root_project: "openSUSE:Factory".to_string(),
            project: "devel:languages:python".to_string(),
            package: Some("foo".to_string()),
            persons: vec![geectl::obs::NamedRole {
                name: login.to_string(),
                role: "maintainer".to_string(),
                email: None,
                realname: None,
            }],
            groups: Vec::new(),
        };
        let build = |gateway: &FakeObsGateway, owners: Vec<geectl::obs::Owner>| {
            build_forward_input_with_role(
                gateway,
                "devel:languages:python",
                "foo",
                "foo",
                "alice",
                false,
                false,
                false,
                true,
                true,
                true,
                DevelRelation::FactoryDevel,
                false,
                owners,
                vec!["alice".to_string()],
                Vec::new(),
                ReviewerRole::None,
            )
            .expect("build forward input")
            .expect("decidable")
            .gate
        };
        let gateway = FakeObsGateway::new();
        let gate = build(&gateway, vec![owner("ghost")]);
        assert!(!gate.package_has_any_maintainer, "gate was: {gate:?}");
        assert!(gate.caller_project_maintainer, "gate was: {gate:?}");
        let mut gateway = FakeObsGateway::new();
        gateway.persons.insert(
            "bob".to_string(),
            Ok(geectl::obs::Person {
                login: "bob".to_string(),
                email: None,
                realname: None,
                state: "confirmed".to_string(),
            }),
        );
        let gate = build(&gateway, vec![owner("bob")]);
        assert!(gate.package_has_any_maintainer, "gate was: {gate:?}");
    }

    #[test]
    fn forward_group_maintainer_missing_or_unread_never_errors() {
        // Production path: owners are group-expanded before the
        // forward input is built. A missing package-maintainer
        // group is proven-dead (expands to nobody, has-any
        // false); an unread group still counts (has-any true,
        // fail-closed); neither errors the build, beside a live
        // holder or alone.
        let owner = |persons: &[&str]| geectl::obs::Owner {
            root_project: "openSUSE:Factory".to_string(),
            project: "devel:languages:python".to_string(),
            package: Some("foo".to_string()),
            persons: persons
                .iter()
                .map(|login| geectl::obs::NamedRole {
                    name: login.to_string(),
                    role: "maintainer".to_string(),
                    email: None,
                    realname: None,
                })
                .collect(),
            groups: vec![geectl::obs::NamedRole {
                name: "team".to_string(),
                role: "maintainer".to_string(),
                email: None,
                realname: None,
            }],
        };
        let build = |gateway: &FakeObsGateway, owners: Vec<geectl::obs::Owner>| {
            let owners = expand_owners(gateway, owners).expect("expand owners");
            build_forward_input_with_role(
                gateway,
                "devel:languages:python",
                "foo",
                "foo",
                "alice",
                false,
                false,
                false,
                true,
                true,
                true,
                DevelRelation::FactoryDevel,
                false,
                owners,
                vec!["alice".to_string()],
                Vec::new(),
                ReviewerRole::None,
            )
            .expect("build forward input")
            .expect("decidable")
            .gate
        };
        // Sole maintainer group missing: no maintainer.
        let mut gateway = FakeObsGateway::new();
        gateway.group_members = Err(GeectlError::new(ErrorKind::NotFound, "no group"));
        let gate = build(&gateway, vec![owner(&[])]);
        assert!(!gate.package_has_any_maintainer, "gate was: {gate:?}");
        // Missing group beside a live direct maintainer: counts.
        gateway.persons.insert(
            "bob".to_string(),
            Ok(geectl::obs::Person {
                login: "bob".to_string(),
                email: None,
                realname: None,
                state: "confirmed".to_string(),
            }),
        );
        let gate = build(&gateway, vec![owner(&["bob"])]);
        assert!(gate.package_has_any_maintainer, "gate was: {gate:?}");
        // Sole maintainer group unread: counts, never errors.
        let mut gateway = FakeObsGateway::new();
        gateway.group_members = Err(GeectlError::new(ErrorKind::ServerError, "boom"));
        let gate = build(&gateway, vec![owner(&[])]);
        assert!(gate.package_has_any_maintainer, "gate was: {gate:?}");
        // Git @group missing expands to nobody; unread keeps
        // the group name for the liveness strip to count.
        let mut gateway = FakeObsGateway::new();
        gateway.group_members = Err(GeectlError::new(ErrorKind::NotFound, "no group"));
        assert_eq!(
            expand_maintainers(&gateway, &["@team".to_string()]).unwrap(),
            Vec::<String>::new()
        );
        gateway.group_members = Err(GeectlError::new(ErrorKind::ServerError, "boom"));
        assert_eq!(
            expand_maintainers(&gateway, &["@team".to_string()]).unwrap(),
            vec!["@team".to_string()]
        );
        // The git leg through expansion, strip and gate: a
        // missing @group leaves no maintainer, an unread one
        // counts as a group holder.
        let build_git = |gateway: &FakeObsGateway| {
            let git = expand_maintainers(gateway, &["@team".to_string()])
                .expect("expand git maintainers");
            build_forward_input_with_role(
                gateway,
                "devel:languages:python",
                "foo",
                "foo",
                "alice",
                false,
                false,
                false,
                true,
                true,
                true,
                DevelRelation::FactoryDevel,
                false,
                Vec::new(),
                vec!["alice".to_string()],
                git,
                ReviewerRole::None,
            )
            .expect("build forward input")
            .expect("decidable")
            .gate
        };
        let mut gateway = FakeObsGateway::new();
        gateway.group_members = Err(GeectlError::new(ErrorKind::NotFound, "no group"));
        let gate = build_git(&gateway);
        assert!(!gate.package_has_any_maintainer, "gate was: {gate:?}");
        gateway.group_members = Err(GeectlError::new(ErrorKind::ServerError, "boom"));
        let gate = build_git(&gateway);
        assert!(gate.package_has_any_maintainer, "gate was: {gate:?}");
    }

    #[test]
    fn newest_declined_source_rev_ignores_other_package_declines() {
        // A newer decline for another package must not shadow
        // the candidate package's own decline: the newest is
        // picked among the requests that forward this package.
        let older = parse_request(
            &declined_request_xml()
                .replace("id=\"1002\"", "id=\"1001\"")
                .replace("rev=\"abc123\"", "rev=\"old999\""),
        )
        .expect("parse request");
        let newer_other =
            parse_request(&declined_request_xml().replace("package=\"foo\"", "package=\"bar\""))
                .expect("parse request");
        assert_eq!(
            newest_declined_source_rev(
                &[older, newer_other],
                "devel:languages:python",
                "foo",
                "foo",
                "alice",
                true,
            )
            .as_deref(),
            Some("old999")
        );
    }

    #[test]
    fn newest_declined_source_rev_picks_the_highest_request_number() {
        // The search returns the server's order, which carries no
        // newest-first promise: an older own decline listed first
        // must not shadow a newer one — the newest is picked by
        // request number.
        let older = parse_request(
            &declined_request_xml()
                .replace("id=\"1002\"", "id=\"1001\"")
                .replace("rev=\"abc123\"", "rev=\"old999\""),
        )
        .expect("parse request");
        let newer = parse_request(declined_request_xml()).expect("parse request");
        assert_eq!(
            newest_declined_source_rev(
                &[older, newer],
                "devel:languages:python",
                "foo",
                "foo",
                "alice",
                true,
            )
            .as_deref(),
            Some("abc123")
        );
    }

    #[test]
    fn forward_to_factory_ignores_the_other_alias() {
        // Two Factory packages share one devel source: a request
        // forwarding the source to the other alias is not this
        // package's forward, and a decline for the other alias
        // must not supply this package's revision.
        let open_other = parse_request(
            r#"<request id="2001" creator="alice">
  <action type="submit">
    <source project="home:alice:branches:devel:languages:python" package="bar" />
    <target project="openSUSE:Factory" package="bar" />
  </action>
  <state name="review" who="alice" when="2026-12-01T00:00:00" />
  <description>Forward bar to Factory as bar</description>
</request>"#,
        )
        .expect("parse request");
        assert!(!is_forward_to_factory(
            &open_other,
            "devel:languages:python",
            "bar",
            "foo"
        ));
        assert!(is_forward_to_factory(
            &open_other,
            "devel:languages:python",
            "bar",
            "bar"
        ));
        let declined_other = parse_request(
            r#"<request id="2002" creator="alice">
  <action type="submit">
    <source project="home:alice:branches:devel:languages:python" package="bar" rev="revbar" />
    <target project="openSUSE:Factory" package="bar" />
  </action>
  <state name="declined" who="bob" when="2026-12-01T00:00:00" />
  <description>Forward bar to Factory as bar</description>
</request>"#,
        )
        .expect("parse request");
        assert_eq!(
            forward_submit_source_rev(&declined_other, "devel:languages:python", "bar", "foo"),
            None
        );
        assert_eq!(
            forward_submit_source_rev(&declined_other, "devel:languages:python", "bar", "bar")
                .as_deref(),
            Some("revbar")
        );
        assert_eq!(
            newest_declined_source_rev(
                std::slice::from_ref(&declined_other),
                "devel:languages:python",
                "bar",
                "foo",
                "alice",
                true,
            ),
            None
        );
        assert_eq!(
            newest_declined_source_rev(
                std::slice::from_ref(&declined_other),
                "devel:languages:python",
                "bar",
                "bar",
                "alice",
                true,
            )
            .as_deref(),
            Some("revbar")
        );
    }

    #[test]
    fn forward_to_factory_uses_the_source_name_for_an_omitted_target() {
        // An action naming no target package forwards under the
        // source name: it counts for the Factory package of the
        // same name, and for no alias.
        let request = parse_request(
            r#"<request id="2003" creator="alice">
  <action type="submit">
    <source project="home:alice:branches:devel:languages:python" package="bar" rev="revbar" />
    <target project="openSUSE:Factory" />
  </action>
  <state name="declined" who="bob" when="2026-12-01T00:00:00" />
  <description>Forward bar to Factory</description>
</request>"#,
        )
        .expect("parse request");
        assert!(is_forward_to_factory(
            &request,
            "devel:languages:python",
            "bar",
            "bar"
        ));
        assert!(!is_forward_to_factory(
            &request,
            "devel:languages:python",
            "bar",
            "foo"
        ));
        assert_eq!(
            forward_submit_source_rev(&request, "devel:languages:python", "bar", "bar").as_deref(),
            Some("revbar")
        );
        assert_eq!(
            forward_submit_source_rev(&request, "devel:languages:python", "bar", "foo"),
            None
        );
    }

    #[test]
    fn forward_input_ignores_the_other_alias_requests() {
        // Two Factory packages share devel source bar: an open
        // forward of bar to bar and a declined one must not make
        // foo look forwarded or declined — while bar itself still
        // reads open.
        let open_other = parse_request(
            r#"<request id="2001" creator="alice">
  <action type="submit">
    <source project="home:alice:branches:devel:languages:python" package="bar" />
    <target project="openSUSE:Factory" package="bar" />
  </action>
  <state name="review" who="alice" when="2026-12-01T00:00:00" />
  <description>Forward bar to Factory as bar</description>
</request>"#,
        )
        .expect("parse request");
        let declined_other = parse_request(
            r#"<request id="2002" creator="alice">
  <action type="submit">
    <source project="home:alice:branches:devel:languages:python" package="bar" rev="revbar" />
    <target project="openSUSE:Factory" package="bar" />
  </action>
  <state name="declined" who="bob" when="2026-12-01T00:00:00" />
  <description>Forward bar to Factory as bar</description>
</request>"#,
        )
        .expect("parse request");
        let mut gateway = FakeObsGateway::new();
        gateway.acting_login = Some("alice".to_string());
        gateway.devel_project = Ok(Some((
            "devel:languages:python".to_string(),
            "bar".to_string(),
        )));
        gateway.source_files_err_by_key.insert(
            ("openSUSE:Factory".to_string(), "foo".to_string()),
            GeectlError::new(ErrorKind::NotFound, "no such package"),
        );
        gateway.source_files_err_by_key.insert(
            ("openSUSE:Factory".to_string(), "bar".to_string()),
            GeectlError::new(ErrorKind::NotFound, "no such package"),
        );
        gateway.open_requests_for_package = Ok(vec!["2001".to_string()]);
        gateway.show_request = Ok(open_other);
        gateway.search_requests = Ok(vec![declined_other]);
        let inputs = forward_input_for_package(
            &gateway,
            "devel:languages:python",
            "bar",
            "foo",
            "alice",
            &[],
        )
        .expect("forward input")
        .expect("judgeable");
        assert!(matches!(inputs.forward.forward, ForwardState::None));
        // Bar itself still reads open on the same requests, with
        // no declined page in play.
        gateway.search_requests = Ok(Vec::new());
        let inputs = forward_input_for_package(
            &gateway,
            "devel:languages:python",
            "bar",
            "bar",
            "alice",
            &[],
        )
        .expect("forward input")
        .expect("judgeable");
        assert!(matches!(inputs.forward.forward, ForwardState::OpenOwn));
    }

    #[test]
    fn declined_own_fixed_reads_the_carries_answer() {
        let mut gateway = FakeObsGateway::new();
        gateway.source_revision_carries_current = Ok(false);
        assert!(
            declined_own_fixed(
                &gateway,
                "devel:languages:python",
                "foo",
                Some("abc123"),
                true
            )
            .expect("carries read")
        );
        // An absent devel package never reads fixed: the gateway
        // reports an absent package as not carried (Ok(false)),
        // which is not a change — the decline stands.
        assert!(
            !declined_own_fixed(
                &gateway,
                "devel:languages:python",
                "foo",
                Some("abc123"),
                false
            )
            .expect("carries read")
        );
        // The tree is unchanged: the decline is not fixed.
        gateway.source_revision_carries_current = Ok(true);
        assert!(
            !declined_own_fixed(
                &gateway,
                "devel:languages:python",
                "foo",
                Some("abc123"),
                true
            )
            .expect("carries read")
        );
        // A failed carries read is an error, never unfixed: the
        // caller fails closed on it.
        gateway.source_revision_carries_current =
            Err(GeectlError::new(ErrorKind::ServerError, "boom"));
        assert!(
            declined_own_fixed(
                &gateway,
                "devel:languages:python",
                "foo",
                Some("abc123"),
                true
            )
            .is_err()
        );
        // No pinned revision: unfixed without asking.
        assert!(
            !declined_own_fixed(&gateway, "devel:languages:python", "foo", None, true)
                .expect("carries read")
        );
    }

    #[test]
    fn forward_input_errors_on_a_failed_carries_read() {
        // The carries failure propagates out of the shared input
        // core instead of stamping MINE-DECLINED: the CLI reads
        // UNREADABLE on it, and the submitter defers the candidate
        // instead of filing.
        let mut gateway = FakeObsGateway::new();
        gateway.acting_login = Some("alice".to_string());
        gateway.devel_project = Ok(Some((
            "devel:languages:python".to_string(),
            "foo".to_string(),
        )));
        gateway.source_files_err_by_key.insert(
            ("openSUSE:Factory".to_string(), "foo".to_string()),
            GeectlError::new(ErrorKind::NotFound, "no such package"),
        );
        gateway.search_requests = Ok(vec![
            parse_request(declined_request_xml()).expect("parse request"),
        ]);
        gateway.source_revision_carries_current =
            Err(GeectlError::new(ErrorKind::ServerError, "boom"));
        let err = forward_input_for_package(
            &gateway,
            "devel:languages:python",
            "foo",
            "foo",
            "alice",
            &[],
        )
        .expect_err("carries failure is an error");
        assert_eq!(err.kind(), ErrorKind::ServerError);
    }

    #[test]
    fn first_revision_by_own_accepted_reads_the_oldest_log_entry() {
        fn history_entry(request_id: Option<&str>) -> geectl::obs::HistoryEntry {
            geectl::obs::HistoryEntry {
                rev: 1,
                vrev: 1,
                srcmd5: Some("abc".to_string()),
                version: Some("2.0".to_string()),
                time: Some(1_700_000_000),
                user: Some("alice".to_string()),
                comment: Some("Update".to_string()),
                request_id: request_id.map(str::to_string),
            }
        }
        let mut gateway = FakeObsGateway::new();
        // Newest first: the oldest entry is the first revision.
        gateway.package_log = Ok(vec![
            history_entry(Some("1002")),
            history_entry(Some("1001")),
        ]);
        gateway.show_request = Ok(parse_request(accepted_request_xml()).expect("parse request"));
        assert_eq!(
            first_revision_by_own_accepted(
                &gateway,
                "devel:languages:python",
                "foo",
                true,
                false,
                "alice"
            )
            .expect("the read succeeds"),
            Some(true)
        );
        assert_eq!(
            gateway.package_log_calls(),
            vec![("devel:languages:python".to_string(), "foo".to_string())],
            "the first-revision read queries the devel log, never Factory's"
        );
        // A package Factory already holds never reads the log.
        assert_eq!(
            first_revision_by_own_accepted(
                &gateway,
                "devel:languages:python",
                "foo",
                true,
                true,
                "alice"
            )
            .expect("the read succeeds"),
            None
        );
        // A failed log read is an error, never UNKNOWN.
        gateway.package_log = Err(GeectlError::new(ErrorKind::NotFound, "gone"));
        assert!(
            first_revision_by_own_accepted(
                &gateway,
                "devel:languages:python",
                "foo",
                true,
                false,
                "alice"
            )
            .is_err(),
            "a failed log read is an error, never UNKNOWN"
        );
        // No request id on the first entry: not yours.
        gateway.package_log = Ok(vec![history_entry(None)]);
        assert_eq!(
            first_revision_by_own_accepted(
                &gateway,
                "devel:languages:python",
                "foo",
                true,
                false,
                "alice"
            )
            .expect("the read succeeds"),
            Some(false)
        );
        // A first revision filed by someone else: not yours.
        gateway.package_log = Ok(vec![history_entry(Some("1001"))]);
        let foreign =
            parse_request(&accepted_request_xml().replace("creator=\"alice\"", "creator=\"bob\""))
                .expect("parse request");
        gateway.show_request = Ok(foreign);
        assert_eq!(
            first_revision_by_own_accepted(
                &gateway,
                "devel:languages:python",
                "foo",
                true,
                false,
                "alice"
            )
            .expect("the read succeeds"),
            Some(false)
        );
        // A first revision that was declined, not accepted: not yours.
        gateway.show_request = Ok(parse_request(declined_request_xml()).expect("parse request"));
        assert_eq!(
            first_revision_by_own_accepted(
                &gateway,
                "devel:languages:python",
                "foo",
                true,
                false,
                "alice"
            )
            .expect("the read succeeds"),
            Some(false)
        );
        // A failed show read is an error too.
        gateway.package_log = Ok(vec![history_entry(Some("1001"))]);
        gateway.show_request = Err(GeectlError::new(ErrorKind::ServerError, "boom"));
        assert!(
            first_revision_by_own_accepted(
                &gateway,
                "devel:languages:python",
                "foo",
                true,
                false,
                "alice"
            )
            .is_err(),
            "a failed show read is an error, never UNKNOWN"
        );
        // A gone devel package never reads the log: the GONE
        // verdict decides on the absence, not on a failed read.
        let log_calls_before = gateway.package_log_calls().len();
        assert_eq!(
            first_revision_by_own_accepted(
                &gateway,
                "devel:languages:python",
                "foo",
                false,
                false,
                "alice"
            )
            .expect("the read succeeds"),
            None
        );
        assert_eq!(
            gateway.package_log_calls().len(),
            log_calls_before,
            "no log is read for a gone devel package"
        );
    }

    fn forward_to_factory_request_xml() -> &'static str {
        r#"<request id="1001" creator="alice">
  <action type="submit">
    <source project="devel:languages:python" package="bar" />
    <target project="openSUSE:Factory" package="foo" />
  </action>
  <state name="new" who="alice" when="2026-12-01T00:00:00" />
  <description>Forward bar to Factory as foo</description>
</request>"#
    }

    #[test]
    fn forward_target_packages_reads_the_factory_name_off_the_submit_action() {
        let request = parse_request(forward_to_factory_request_xml()).expect("parse request");
        assert_eq!(
            forward_target_packages(&request, "devel:languages:python", "bar"),
            vec!["foo".to_string()]
        );
        // No submit action forwards this package to Factory:
        // the caller falls back to the devel name.
        assert_eq!(
            forward_target_packages(&request, "devel:languages:python", "other"),
            Vec::<String>::new()
        );
        // A submit to another target is not a Factory forward.
        let request = parse_request(accepted_request_xml()).expect("parse request");
        assert_eq!(
            forward_target_packages(&request, "devel:languages:python", "foo"),
            Vec::<String>::new()
        );
    }

    /// An original forwarding devel `bar` to Factory under two
    /// different names: no single alias binds it.
    fn forward_to_factory_ambiguous_request_xml() -> &'static str {
        r#"<request id="1001" creator="alice">
  <action type="submit">
    <source project="devel:languages:python" package="bar" />
    <target project="openSUSE:Factory" package="foo" />
  </action>
  <action type="submit">
    <source project="devel:languages:python" package="bar" />
    <target project="openSUSE:Factory" package="baz" />
  </action>
  <state name="accepted" who="alice" when="2026-12-01T00:00:00" />
  <description>Forward bar to Factory</description>
</request>"#
    }

    #[test]
    fn forward_target_packages_reports_each_distinct_factory_name() {
        let request =
            parse_request(forward_to_factory_ambiguous_request_xml()).expect("parse request");
        assert_eq!(
            forward_target_packages(&request, "devel:languages:python", "bar"),
            vec!["foo".to_string(), "baz".to_string()]
        );
        // The same target twice is one binding, not ambiguity.
        let request = parse_request(
            r#"<request id="1001" creator="alice">
  <action type="submit">
    <source project="devel:languages:python" package="bar" />
    <target project="openSUSE:Factory" package="foo" />
  </action>
  <action type="submit">
    <source project="devel:languages:python" package="bar" />
    <target project="openSUSE:Factory" package="foo" />
  </action>
  <state name="accepted" who="alice" when="2026-12-01T00:00:00" />
  <description>Forward bar to Factory as foo</description>
</request>"#,
        )
        .expect("parse request");
        assert_eq!(
            forward_target_packages(&request, "devel:languages:python", "bar"),
            vec!["foo".to_string()]
        );
        // An action naming no target package forwards under the
        // source name.
        let request = parse_request(
            r#"<request id="1001" creator="alice">
  <action type="submit">
    <source project="devel:languages:python" package="bar" />
    <target project="openSUSE:Factory" />
  </action>
  <state name="accepted" who="alice" when="2026-12-01T00:00:00" />
  <description>Forward bar to Factory</description>
</request>"#,
        )
        .expect("parse request");
        assert_eq!(
            forward_target_packages(&request, "devel:languages:python", "bar"),
            vec!["bar".to_string()]
        );
        // No action forwards this package to Factory.
        assert_eq!(
            forward_target_packages(&request, "devel:languages:python", "other"),
            Vec::<String>::new()
        );
    }

    /// A branch-to-devel original for devel `bar`: the request a
    /// real accepted branch-to-devel SR carries — its source is the
    /// branch project, its target the devel package, and it has no
    /// Factory action at all. The binding and the original agree on
    /// that target, so the two pieces of evidence are compatible.
    fn accepted_branch_to_devel_bar_request_xml() -> &'static str {
        r#"<request id="1001" creator="alice">
  <action type="submit">
    <source project="home:alice:branches:devel:languages:python" package="bar" />
    <target project="devel:languages:python" package="bar" />
  </action>
  <state name="accepted" who="alice" when="2026-12-01T00:00:00" />
  <description>Update bar to 2.0</description>
</request>"#
    }

    /// The `bar` forward candidate on a gateway staged for the
    /// alias tests: the record is bound to an incoming SR targeting
    /// devel:languages:python/bar, the owners name alice as the
    /// bar maintainer, and the devel spec names 2.0 — so a Factory
    /// 1.9 reads older wherever the candidate is judged. The caller
    /// stages the mapping, the original, and the Factory files.
    fn bar_forward_setup() -> (Queue, FakeObsGateway) {
        use crate::review_queue::ReviewBinding;

        let mut queue = test_queue();
        let mut record = forward_record();
        record.binding = Some(ReviewBinding {
            source_repository: "home:alice:branches:devel:languages:python/bar".to_string(),
            source_commit: Some("1".to_string()),
            target_repository: "devel:languages:python/bar".to_string(),
            target_commit: None,
        });
        queue.reviews_mut().push(record);
        let mut gateway = forward_gateway();
        gateway.owners = Ok(vec![Owner {
            root_project: "devel:languages:python".to_string(),
            project: "devel:languages:python".to_string(),
            package: Some("bar".to_string()),
            persons: vec![NamedRole {
                name: "alice".to_string(),
                role: "maintainer".to_string(),
                email: None,
                realname: None,
            }],
            groups: Vec::new(),
        }]);
        gateway.source_file_by_key.insert(
            (
                "devel:languages:python".to_string(),
                "bar".to_string(),
                "bar.spec".to_string(),
            ),
            "Name: bar\nVersion: 2.0\n".to_string(),
        );
        gateway.source_file_by_key.insert(
            (
                "devel:languages:python".to_string(),
                "bar".to_string(),
                "bar.changes".to_string(),
            ),
            "-------------------------------------------------------------------\nWed Dec 2 07:00:00 UTC 2026 - alice@example.com\n\n- Update to 2.0\n"
                .to_string(),
        );
        (queue, gateway)
    }

    /// An unconfirmed alias over a Factory package that exists
    /// defers: the original is a branch-to-devel request, so it
    /// names no Factory target; Factory/bar exists with older
    /// files, and the mapping records no devel for bar — so `bar`
    /// is unestablished as the Factory name, and the candidate
    /// defers instead of filing under a name the verdict never
    /// judged. The end-to-end assertion is on the filing, not the
    /// canned filed id: nothing is submitted at all.
    #[test]
    fn forward_unconfirmed_alias_over_existing_factory_package_defers() {
        let dry = live();
        let (mut queue, mut gateway) = bar_forward_setup();
        // The mapping is silent for bar: Factory/bar records no
        // devel for this pair. (The rename to Factory/foo is live,
        // but the mapping answers Factory-to-devel only, so it
        // cannot name foo from the devel side.)
        gateway.devel_project = Ok(None);
        gateway.show_request =
            Ok(parse_request(accepted_branch_to_devel_bar_request_xml()).expect("parse request"));
        gateway.source_file_by_key.insert(
            (
                "openSUSE:Factory".to_string(),
                "bar".to_string(),
                "bar.spec".to_string(),
            ),
            "Name: bar\nVersion: 1.9\n".to_string(),
        );
        gateway.file_forward = Ok(Some(("1400001".to_string(), Vec::new())));
        let report = run_submitter(
            &mut queue,
            &gateway,
            &config(Some(10)),
            Some("default"),
            &dry,
            false,
        )
        .expect("submitter run");
        assert_eq!(report.forwards_filed, 0);
        assert_eq!(report.outcomes.len(), 1);
        let outcome = &report.outcomes[0];
        assert_eq!(outcome.package, "bar");
        assert_eq!(outcome.outcome, "skipped");
        assert!(outcome.forward);
        assert!(
            gateway.file_forward_payloads().is_empty(),
            "nothing files under an unconfirmed alias"
        );
    }

    /// A mapping-confirmed alias files under the devel name: the
    /// original is a branch-to-devel request, but the mapping
    /// records Factory/bar's devel as this pair, so `bar` is
    /// established as the Factory name and the forward files under
    /// it — the end-to-end fake gateway assertion on the submitted
    /// source and target, not the canned filed id.
    #[test]
    fn forward_confirmed_alias_files_under_the_devel_name() {
        let dry = live();
        let (mut queue, mut gateway) = bar_forward_setup();
        gateway.devel_project = Ok(Some((
            "devel:languages:python".to_string(),
            "bar".to_string(),
        )));
        gateway.show_request =
            Ok(parse_request(accepted_branch_to_devel_bar_request_xml()).expect("parse request"));
        gateway.source_file_by_key.insert(
            (
                "openSUSE:Factory".to_string(),
                "bar".to_string(),
                "bar.spec".to_string(),
            ),
            "Name: bar\nVersion: 1.9\n".to_string(),
        );
        gateway.file_forward = Ok(Some(("1400001".to_string(), Vec::new())));
        let report = run_submitter(
            &mut queue,
            &gateway,
            &config(Some(10)),
            Some("default"),
            &dry,
            false,
        )
        .expect("submitter run");
        assert_eq!(report.forwards_evaluated, 1);
        assert_eq!(report.forwards_filed, 1);
        assert_eq!(report.outcomes.len(), 1);
        let outcome = &report.outcomes[0];
        assert_eq!(outcome.package, "bar");
        assert_eq!(outcome.outcome, "filed");
        assert_eq!(outcome.sr_id.as_deref(), Some("1400001"));
        assert!(outcome.forward);
        let payloads = gateway.file_forward_payloads();
        assert_eq!(payloads.len(), 1);
        let payload = &payloads[0];
        assert_eq!(payload.source_project(), "devel:languages:python");
        assert_eq!(payload.source_package(), "bar");
        assert_eq!(payload.target_project(), "openSUSE:Factory");
        assert_eq!(payload.target_package(), "bar");
        // The forward pins the reviewed tree's expanded
        // identity, not the binding revision alone.
        assert_eq!(
            payload.source_rev(),
            Some(crate::test_support::TEST_SOURCE_SRCMD5)
        );
    }

    /// A renamed package with no same-name Factory package files
    /// nothing under the devel name: the binding and the original
    /// agree on the branch-to-devel target, the mapping is silent
    /// for bar, and Factory holds no bar — so nothing is submitted
    /// against Factory/bar. The candidate waits for proof under the
    /// judged name instead of filing: no filing, no payload.
    #[test]
    fn forward_rename_without_factory_namesake_files_nothing() {
        let dry = live();
        let (mut queue, mut gateway) = bar_forward_setup();
        gateway.devel_project = Ok(None);
        gateway.show_request =
            Ok(parse_request(accepted_branch_to_devel_bar_request_xml()).expect("parse request"));
        gateway.source_files_err_by_key.insert(
            ("openSUSE:Factory".to_string(), "bar".to_string()),
            GeectlError::new(ErrorKind::NotFound, "no such package"),
        );
        // The first devel revision came from the accepted
        // branch-to-devel request, so the candidate reads DUE and
        // waits for proof — it still files nothing.
        gateway.package_log = Ok(vec![geectl::obs::HistoryEntry {
            rev: 1,
            vrev: 1,
            srcmd5: Some("abc".to_string()),
            version: Some("2.0".to_string()),
            time: Some(1_700_000_000),
            user: Some("alice".to_string()),
            comment: Some("Update".to_string()),
            request_id: Some("1001".to_string()),
        }]);
        gateway.file_forward = Ok(Some(("1400001".to_string(), Vec::new())));
        let report = run_submitter(
            &mut queue,
            &gateway,
            &config(Some(10)),
            Some("default"),
            &dry,
            false,
        )
        .expect("submitter run");
        assert_eq!(report.forwards_filed, 0);
        assert!(
            report
                .outcomes
                .iter()
                .all(|outcome| outcome.outcome != "filed"),
            "nothing files against Factory/bar: {report:?}"
        );
        assert!(
            gateway.file_forward_payloads().is_empty(),
            "nothing files under the devel name"
        );
    }

    /// An accepted forward of devel `bar` to Factory under the
    /// renamed name `foo`: the request the accepted search returns
    /// for the rename case — its source is this devel package, its
    /// target the Factory name the package already lives under.
    fn accepted_forward_bar_to_factory_foo_request_xml() -> &'static str {
        r#"<request id="1002" creator="alice">
  <action type="submit">
    <source project="devel:languages:python" package="bar" />
    <target project="openSUSE:Factory" package="foo" />
  </action>
  <state name="accepted" who="alice" when="2026-12-01T00:00:00" />
  <description>Forward bar to Factory as foo</description>
</request>"#
    }

    #[test]
    fn forward_rename_already_in_factory_under_other_name_judges_factory_name() {
        let dry = live();
        let (mut queue, mut gateway) = bar_forward_setup();
        gateway.devel_project = Ok(None);
        gateway.show_request =
            Ok(parse_request(accepted_branch_to_devel_bar_request_xml()).expect("parse request"));
        gateway.source_files_err_by_key.insert(
            ("openSUSE:Factory".to_string(), "bar".to_string()),
            GeectlError::new(ErrorKind::NotFound, "no such package"),
        );
        // The first devel revision came from the accepted
        // branch-to-devel request, so the candidate reads DUE
        // without the other-name evidence.
        gateway.package_log = Ok(vec![geectl::obs::HistoryEntry {
            rev: 1,
            vrev: 1,
            srcmd5: Some("abc".to_string()),
            version: Some("2.0".to_string()),
            time: Some(1_700_000_000),
            user: Some("alice".to_string()),
            comment: Some("Update".to_string()),
            request_id: Some("1001".to_string()),
        }]);
        // The accepted history forwards this source to Factory/foo,
        // and the mapping confirms foo is this package's Factory
        // name: Factory held it, so it is not new to Factory.
        gateway.search_requests = Ok(vec![
            parse_request(accepted_forward_bar_to_factory_foo_request_xml())
                .expect("parse request"),
        ]);
        gateway.devel_project_by_key.insert(
            "foo".to_string(),
            ("devel:languages:python".to_string(), "bar".to_string()),
        );
        let stale = forward_input_for_package(
            &gateway,
            "devel:languages:python",
            "bar",
            "bar",
            "alice",
            &[],
        )
        .unwrap()
        .unwrap();
        assert_eq!(
            crate::forward::decide_forward(&stale.forward),
            ForwardVerdict::NewInFactory
        );
        gateway.source_file_by_key.insert(
            (FACTORY_PROJECT.into(), "foo".into(), "foo.spec".into()),
            "Name: foo\nVersion: 2.0\n".into(),
        );
        gateway.file_forward = Ok(Some(("1400001".to_string(), Vec::new())));
        let report = run_submitter(
            &mut queue,
            &gateway,
            &config(Some(10)),
            Some("default"),
            &dry,
            false,
        )
        .expect("submitter run");
        assert_eq!(report.forwards_filed, 0);
        assert_eq!(report.escalated, 0);
        assert!(gateway.file_forward_payloads().is_empty());
        let record = &queue.reviews()[0];
        assert_eq!(record.forward_factory_package.as_deref(), Some("foo"));
        assert_eq!(record.forward_verdict.as_deref(), Some("FORWARDED"));
    }

    #[test]
    fn forward_rename_current_mapping_without_forward_judges_factory_name() {
        let dry = live();
        let (mut queue, mut gateway) = bar_forward_setup();
        gateway.devel_project = Ok(None);
        gateway.show_request =
            Ok(parse_request(accepted_branch_to_devel_bar_request_xml()).expect("parse request"));
        gateway.source_files_err_by_key.insert(
            ("openSUSE:Factory".to_string(), "bar".to_string()),
            GeectlError::new(ErrorKind::NotFound, "no such package"),
        );
        // The first devel revision came from the accepted
        // branch-to-devel request, so the candidate reads DUE
        // without the other-name evidence.
        gateway.package_log = Ok(vec![geectl::obs::HistoryEntry {
            rev: 1,
            vrev: 1,
            srcmd5: Some("abc".to_string()),
            version: Some("2.0".to_string()),
            time: Some(1_700_000_000),
            user: Some("alice".to_string()),
            comment: Some("Update".to_string()),
            request_id: Some("1001".to_string()),
        }]);
        // No accepted forward in the history: the last forward
        // came from Q/foo, under another source name. The live
        // foo mapping still answers foo back to this pair, and
        // the current reverse mapping names foo as this source's
        // Factory package: Factory held it, so it is not new to
        // Factory.
        gateway.devel_project_by_key.insert(
            "foo".to_string(),
            ("devel:languages:python".to_string(), "bar".to_string()),
        );
        gateway.factory_packages_for_devel = Ok(vec!["foo".to_string()]);
        let stale = forward_input_for_package(
            &gateway,
            "devel:languages:python",
            "bar",
            "bar",
            "alice",
            &[],
        )
        .unwrap()
        .unwrap();
        assert_eq!(
            crate::forward::decide_forward(&stale.forward),
            ForwardVerdict::NewInFactory
        );
        gateway.source_file_by_key.insert(
            (FACTORY_PROJECT.into(), "foo".into(), "foo.spec".into()),
            "Name: foo\nVersion: 2.0\n".into(),
        );
        gateway.file_forward = Ok(Some(("1400001".to_string(), Vec::new())));
        let report = run_submitter(
            &mut queue,
            &gateway,
            &config(Some(10)),
            Some("default"),
            &dry,
            false,
        )
        .expect("submitter run");
        assert_eq!(report.forwards_filed, 0);
        assert_eq!(report.escalated, 0);
        assert!(gateway.file_forward_payloads().is_empty());
        let record = &queue.reviews()[0];
        assert_eq!(record.forward_factory_package.as_deref(), Some("foo"));
        assert_eq!(record.forward_verdict.as_deref(), Some("IN-FACTORY"));
    }

    /// A stale accepted forward under another name does not block
    /// the rename re-filing: the old forward to Factory/foo is in
    /// the accepted history, but the mapping no longer answers foo
    /// back to this pair — foo is gone or remapped — so the
    /// candidate still reads DUE under the devel name and waits
    /// for proof instead of filing.
    #[test]
    fn forward_stale_other_name_forward_still_reads_due() {
        let dry = live();
        let (mut queue, mut gateway) = bar_forward_setup();
        gateway.devel_project = Ok(None);
        gateway.show_request =
            Ok(parse_request(accepted_branch_to_devel_bar_request_xml()).expect("parse request"));
        gateway.source_files_err_by_key.insert(
            ("openSUSE:Factory".to_string(), "bar".to_string()),
            GeectlError::new(ErrorKind::NotFound, "no such package"),
        );
        gateway.package_log = Ok(vec![geectl::obs::HistoryEntry {
            rev: 1,
            vrev: 1,
            srcmd5: Some("abc".to_string()),
            version: Some("2.0".to_string()),
            time: Some(1_700_000_000),
            user: Some("alice".to_string()),
            comment: Some("Update".to_string()),
            request_id: Some("1001".to_string()),
        }]);
        // The accepted history holds the old forward to foo, but
        // the mapping is silent for foo: unconfirmed, so the
        // forward is stale rename history, never held evidence.
        gateway.search_requests = Ok(vec![
            parse_request(accepted_forward_bar_to_factory_foo_request_xml())
                .expect("parse request"),
        ]);
        gateway.file_forward = Ok(Some(("1400001".to_string(), Vec::new())));
        let report = run_submitter(
            &mut queue,
            &gateway,
            &config(Some(10)),
            Some("default"),
            &dry,
            false,
        )
        .expect("submitter run");
        assert_eq!(report.forwards_filed, 0);
        assert!(
            gateway.file_forward_payloads().is_empty(),
            "nothing files under the devel name"
        );
        let record = queue
            .reviews()
            .iter()
            .find(|record| record.reference == "obs:1001")
            .expect("record");
        assert_eq!(record.forward_verdict.as_deref(), Some("DUE"));
    }

    #[test]
    fn forward_ambiguous_multi_action_original_defers() {
        // An original forwarding devel `bar` to Factory under two
        // names binds no single alias: the candidate defers with
        // its verdict untouched instead of filing under a name
        // the verdict never judged — and nothing is submitted.
        use crate::review_queue::ReviewBinding;

        let dry = live();
        let mut queue = test_queue();
        let mut record = forward_record();
        record.binding = Some(ReviewBinding {
            source_repository: "home:alice:branches:devel:languages:python/bar".to_string(),
            source_commit: Some("1".to_string()),
            target_repository: "devel:languages:python/bar".to_string(),
            target_commit: None,
        });
        queue.reviews_mut().push(record);
        let mut gateway = forward_gateway();
        gateway.devel_project = Ok(Some(("devel:languages:python".into(), "bar".into())));
        gateway.show_request =
            Ok(parse_request(forward_to_factory_ambiguous_request_xml()).expect("parse request"));
        // The full DUE setup, like the alias test: without the
        // ambiguity deferral this candidate would file, so the
        // deferral below pins the check itself and not a missing
        // read or a blocked gate.
        gateway.owners = Ok(vec![Owner {
            root_project: "devel:languages:python".to_string(),
            project: "devel:languages:python".to_string(),
            package: Some("bar".to_string()),
            persons: vec![NamedRole {
                name: "alice".to_string(),
                role: "maintainer".to_string(),
                email: None,
                realname: None,
            }],
            groups: Vec::new(),
        }]);
        gateway.source_file_by_key.insert(
            (
                "openSUSE:Factory".to_string(),
                "foo".to_string(),
                "foo.spec".to_string(),
            ),
            "Name: foo\nVersion: 1.9\n".to_string(),
        );
        gateway.source_file_by_key.insert(
            (
                "devel:languages:python".to_string(),
                "bar".to_string(),
                "bar.spec".to_string(),
            ),
            "Name: bar\nVersion: 2.0\n".to_string(),
        );
        gateway.source_file_by_key.insert(
            (
                "devel:languages:python".to_string(),
                "bar".to_string(),
                "bar.changes".to_string(),
            ),
            "-------------------------------------------------------------------\nWed Dec 2 07:00:00 UTC 2026 - alice@example.com\n\n- Update to 2.0\n"
                .to_string(),
        );
        gateway.file_forward = Ok(Some(("1400001".to_string(), Vec::new())));
        let report = run_submitter(
            &mut queue,
            &gateway,
            &config(Some(10)),
            Some("default"),
            &dry,
            false,
        )
        .expect("submitter run");
        assert_eq!(report.forwards_filed, 0);
        assert_eq!(report.outcomes.len(), 1);
        assert_eq!(report.outcomes[0].package, "bar");
        assert_eq!(report.outcomes[0].outcome, "skipped");
        assert!(gateway.file_forward_payloads().is_empty());
        let record = queue
            .reviews()
            .iter()
            .find(|record| record.reference == "obs:1001")
            .expect("record");
        assert_eq!(record.forward_verdict.as_deref(), None);
        assert!(record.submitter_retry_after.is_some());
    }

    /// A gateway whose submit always refuses with the geectl
    /// validator error (version-downgrade), plus the reads the
    /// stamp re-check needs.
    fn refusing_gateway() -> FakeObsGateway {
        let mut gateway = FakeObsGateway::new();
        gateway.source_files = Ok(gate_files());
        gateway.file_submit = Err(GeectlError::new(
            ErrorKind::InvalidInput,
            "refusing to submit home:alice:branches:devel:languages:python/foo to devel:languages:python: error: version-downgrade: foo.spec: filed version 1.0 is older than 2.0 in the target — a downgrade",
        ));
        gateway.file_submit_refusal_rule = Some("version-downgrade".to_string());
        gateway
    }

    fn refusing_gateway_changelog() -> FakeObsGateway {
        let mut gateway = FakeObsGateway::new();
        gateway.source_files = Ok(gate_files());
        gateway.file_submit = Err(GeectlError::new(
            ErrorKind::InvalidInput,
            "refusing to submit home:alice:branches:devel:languages:python/foo to devel:languages:python: error: spec-has-changes-file: foo.spec:0: no matching foo.changes file for this spec",
        ));
        gateway.file_submit_refusal_rule = Some("spec-has-changes-file".to_string());
        gateway
    }

    #[test]
    fn validator_refusal_escalates_submit_on_third_consecutive_refusal() {
        // #563 item 4: a deterministic validator refusal escalates
        // after the third consecutive refusal (first refusal + 2
        // hourly retries) instead of retrying forever.
        let dry = live();
        let mut queue = test_queue();
        let tree = add_stamped_entry(&mut queue);
        queue
            .record_pending_filing("foo", submit_filing(tree.clone()), &dry)
            .expect("record filing");
        let gateway = refusing_gateway();
        // First refusal: deferred an hour, streak at 1.
        let report = run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, false)
            .expect("submitter run");
        assert_eq!(report.escalated, 0);
        assert_eq!(report.direct_skipped, 1);
        let filing = pending_filing(&queue, "foo");
        assert_eq!(
            filing.validator_refusal_rule.as_deref(),
            Some("version-downgrade")
        );
        assert_eq!(filing.validator_refusal_count, 1);
        // Second refusal, an hour later: the worker's rebuild kept
        // the streak (same tree), so the count reaches 2.
        expire_filing_backoff(&mut queue, &tree, &dry);
        assert_eq!(
            pending_filing(&queue, "foo").validator_refusal_count,
            1,
            "the streak survives the worker's rebuild"
        );
        let report = run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, false)
            .expect("submitter run");
        assert_eq!(report.escalated, 0);
        assert_eq!(pending_filing(&queue, "foo").validator_refusal_count, 2);
        // Third refusal: escalated, filing dropped.
        expire_filing_backoff(&mut queue, &tree, &dry);
        let report = run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, false)
            .expect("submitter run");
        assert_eq!(report.escalated, 1);
        assert_eq!(
            report
                .outcomes
                .iter()
                .filter(|outcome| outcome.outcome == "escalated")
                .count(),
            1
        );
        let entry = queue
            .entries()
            .iter()
            .find(|entry| entry.package == "foo")
            .expect("entry");
        assert_eq!(entry.status, "escalated");
        assert!(entry.pending_filing.is_none());
    }

    #[test]
    fn validator_refusal_escalates_changelog_submit_on_third_consecutive_refusal() {
        // #575 OCR low: a changelog refusal renders a PascalCase
        // rule id (geectl 0.3.8 `Rule::id()`), so the kebab-only
        // matcher parsed it as None and the streak reset as a
        // transient failure — retrying forever instead of
        // escalating. A changelog refusal escalates after the
        // third consecutive refusal, like any other rule.
        let dry = live();
        let mut queue = test_queue();
        let tree = add_stamped_entry(&mut queue);
        queue
            .record_pending_filing("foo", submit_filing(tree.clone()), &dry)
            .expect("record filing");
        let gateway = refusing_gateway_changelog();
        // First refusal: deferred an hour, streak at 1.
        let report = run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, false)
            .expect("submitter run");
        assert_eq!(report.escalated, 0);
        assert_eq!(report.direct_skipped, 1);
        let filing = pending_filing(&queue, "foo");
        assert_eq!(
            filing.validator_refusal_rule.as_deref(),
            Some("spec-has-changes-file")
        );
        assert_eq!(filing.validator_refusal_count, 1);
        // Second refusal, an hour later: the worker's rebuild kept
        // the streak (same tree), so the count reaches 2.
        expire_filing_backoff(&mut queue, &tree, &dry);
        assert_eq!(
            pending_filing(&queue, "foo").validator_refusal_count,
            1,
            "the streak survives the worker's rebuild"
        );
        let report = run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, false)
            .expect("submitter run");
        assert_eq!(report.escalated, 0);
        assert_eq!(pending_filing(&queue, "foo").validator_refusal_count, 2);
        // Third refusal: escalated, filing dropped.
        expire_filing_backoff(&mut queue, &tree, &dry);
        let report = run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, false)
            .expect("submitter run");
        assert_eq!(report.escalated, 1);
        assert_eq!(
            report
                .outcomes
                .iter()
                .filter(|outcome| outcome.outcome == "escalated")
                .count(),
            1
        );
        let entry = queue
            .entries()
            .iter()
            .find(|entry| entry.package == "foo")
            .expect("entry");
        assert_eq!(entry.status, "escalated");
        assert!(entry.pending_filing.is_none());
    }

    #[test]
    fn validator_refusal_two_submit_refusals_do_not_escalate() {
        // Two consecutive refusals stay deferred: the third is
        // the escalation point.
        let dry = live();
        let mut queue = test_queue();
        let tree = add_stamped_entry(&mut queue);
        queue
            .record_pending_filing("foo", submit_filing(tree.clone()), &dry)
            .expect("record filing");
        let gateway = refusing_gateway();
        let report = run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, false)
            .expect("submitter run");
        assert_eq!(report.escalated, 0);
        expire_filing_backoff(&mut queue, &tree, &dry);
        let report = run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, false)
            .expect("submitter run");
        assert_eq!(report.escalated, 0);
        let filing = pending_filing(&queue, "foo");
        assert_eq!(filing.validator_refusal_count, 2);
        let entry = queue
            .entries()
            .iter()
            .find(|entry| entry.package == "foo")
            .expect("entry");
        assert_eq!(entry.status, "pending");
    }

    #[test]
    fn transient_submit_failure_never_escalates_on_count() {
        // A transient InvalidInput is not a validator refusal:
        // three of them in a row still defer, never escalate, and
        // carry no streak.
        let dry = live();
        let mut queue = test_queue();
        let tree = add_stamped_entry(&mut queue);
        queue
            .record_pending_filing("foo", submit_filing(tree.clone()), &dry)
            .expect("record filing");
        let mut gateway = FakeObsGateway::new();
        gateway.source_files = Ok(gate_files());
        gateway.file_submit = Err(GeectlError::new(
            ErrorKind::InvalidInput,
            "cannot reach OBS: connection refused",
        ));
        for _ in 0..3 {
            let report = run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, false)
                .expect("submitter run");
            assert_eq!(report.escalated, 0);
            let filing = pending_filing(&queue, "foo");
            assert_eq!(filing.validator_refusal_rule, None);
            assert_eq!(filing.validator_refusal_count, 0);
            expire_filing_backoff(&mut queue, &tree, &dry);
        }
    }

    #[test]
    fn transient_submit_failure_between_refusals_resets_the_streak() {
        // #563 item 4 (plusky round-1 review): a transient failure
        // between two same-rule refusals resets the streak — the
        // submitter's reset must stick across the worker's rebuild,
        // so the later same-rule refusal counts from 1, not 2.
        let dry = live();
        let mut queue = test_queue();
        let tree = add_stamped_entry(&mut queue);
        queue
            .record_pending_filing("foo", submit_filing(tree.clone()), &dry)
            .expect("record filing");
        let gateway = refusing_gateway();
        let report = run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, false)
            .expect("submitter run");
        assert_eq!(report.escalated, 0);
        let filing = pending_filing(&queue, "foo");
        assert_eq!(
            filing.validator_refusal_rule.as_deref(),
            Some("version-downgrade")
        );
        assert_eq!(filing.validator_refusal_count, 1);
        // An hour later, the worker's rebuild kept the streak.
        expire_filing_backoff(&mut queue, &tree, &dry);
        assert_eq!(
            pending_filing(&queue, "foo").validator_refusal_count,
            1,
            "the streak survives the worker's rebuild"
        );
        // A transient failure now: the shape changed, so the streak
        // resets.
        let mut gateway = FakeObsGateway::new();
        gateway.source_files = Ok(gate_files());
        gateway.file_submit = Err(GeectlError::new(
            ErrorKind::InvalidInput,
            "cannot reach OBS: connection refused",
        ));
        let report = run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, false)
            .expect("submitter run");
        assert_eq!(report.escalated, 0);
        let filing = pending_filing(&queue, "foo");
        assert_eq!(filing.validator_refusal_rule, None);
        assert_eq!(filing.validator_refusal_count, 0);
        // An hour later, the worker's rebuild must not resurrect it.
        expire_filing_backoff(&mut queue, &tree, &dry);
        let filing = pending_filing(&queue, "foo");
        assert_eq!(
            filing.validator_refusal_rule, None,
            "the submitter's reset sticks across the worker's rebuild"
        );
        assert_eq!(filing.validator_refusal_count, 0);
        // The next same-rule refusal counts from 1 — no early
        // escalation.
        let gateway = refusing_gateway();
        let report = run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, false)
            .expect("submitter run");
        assert_eq!(report.escalated, 0);
        let filing = pending_filing(&queue, "foo");
        assert_eq!(
            filing.validator_refusal_rule.as_deref(),
            Some("version-downgrade")
        );
        assert_eq!(filing.validator_refusal_count, 1);
    }

    #[test]
    fn pre_post_transient_failure_between_refusals_preserves_the_streak() {
        // Round-2 review (plusky): a transient failure that never
        // reached the filing POST preserves the streak — only a
        // POST failure proves the refusal shape changed. An
        // alternating refusal / pre-POST transient sequence still
        // reaches the third counted refusal and escalates.
        let dry = live();
        let mut queue = test_queue();
        let tree = add_stamped_entry(&mut queue);
        queue
            .record_pending_filing("foo", submit_filing(tree.clone()), &dry)
            .expect("record filing");
        let gateway = refusing_gateway();
        let report = run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, false)
            .expect("submitter run");
        assert_eq!(report.escalated, 0);
        let filing = pending_filing(&queue, "foo");
        assert_eq!(
            filing.validator_refusal_rule.as_deref(),
            Some("version-downgrade")
        );
        assert_eq!(filing.validator_refusal_count, 1);
        // An hour later, the worker's rebuild kept the streak.
        expire_filing_backoff(&mut queue, &tree, &dry);
        // A pre-POST transient failure now: the open-SR check
        // fails before the POST runs, so the streak survives.
        let mut gateway = FakeObsGateway::new();
        gateway.source_files = Ok(gate_files());
        gateway.has_open_sr = Err(GeectlError::new(
            ErrorKind::InternalError,
            "connection reset",
        ));
        let report = run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, false)
            .expect("submitter run");
        assert_eq!(report.escalated, 0);
        let filing = pending_filing(&queue, "foo");
        assert_eq!(
            filing.validator_refusal_rule.as_deref(),
            Some("version-downgrade"),
            "a pre-POST transient failure preserves the streak"
        );
        assert_eq!(filing.validator_refusal_count, 1);
        // An hour later, the next same-rule refusal counts from
        // 2 — and the one after it escalates.
        expire_filing_backoff(&mut queue, &tree, &dry);
        let gateway = refusing_gateway();
        let report = run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, false)
            .expect("submitter run");
        assert_eq!(report.escalated, 0);
        assert_eq!(pending_filing(&queue, "foo").validator_refusal_count, 2);
        expire_filing_backoff(&mut queue, &tree, &dry);
        let gateway = refusing_gateway();
        let report = run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, false)
            .expect("submitter run");
        assert_eq!(report.escalated, 1);
    }

    #[test]
    fn submit_success_after_refusals_clears_the_streak() {
        // A filing that lands after two refusals drops the pending
        // filing, so the streak dies with it.
        let dry = live();
        let mut queue = test_queue();
        let tree = add_stamped_entry(&mut queue);
        queue
            .record_pending_filing("foo", submit_filing(tree.clone()), &dry)
            .expect("record filing");
        let gateway = refusing_gateway();
        for _ in 0..2 {
            run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, false)
                .expect("submitter run");
            expire_filing_backoff(&mut queue, &tree, &dry);
        }
        assert_eq!(pending_filing(&queue, "foo").validator_refusal_count, 2);
        let mut gateway = FakeObsGateway::new();
        gateway.source_files = Ok(gate_files());
        gateway.file_submit = Ok(Some(("1400001".to_string(), Vec::new())));
        let report = run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, false)
            .expect("submitter run");
        assert_eq!(report.direct_filed, 1);
        let entry = queue
            .entries()
            .iter()
            .find(|entry| entry.package == "foo")
            .expect("entry");
        assert_eq!(entry.status, "done");
        assert!(entry.pending_filing.is_none());
    }

    /// A forward candidate for `foo`, as in the #563 refusal test.
    fn refusal_candidate() -> ForwardCandidate {
        ForwardCandidate {
            factory_package: "foo".into(),
            mapping: MappingCheck::Unconfirmed,
            instance: "default".to_string(),
            reference: "obs:1001".to_string(),
            package: "foo".to_string(),
            devel_project: "devel:languages:python".to_string(),
            binding_head: Some("1".to_string()),
            fingerprint: "test".to_string(),
            hold: false,
            approver: None,
            review_id: None,
            snapshot: None,
            head: None,
        }
    }

    /// A gateway whose forward always refuses with the geectl
    /// validator error (version-downgrade).
    fn refusing_forward_gateway() -> FakeObsGateway {
        let mut gateway = forward_filing_gateway();
        gateway.file_forward = Err(GeectlError::new(
            ErrorKind::InvalidInput,
            "refusing to submit devel:languages:python/foo to openSUSE:Factory: error: version-downgrade: foo.spec: filed version 1.0 is older than 2.0 in the target — a downgrade",
        ));
        gateway.file_forward_refusal_rule = Some("version-downgrade".to_string());
        gateway
    }

    fn forward_record_streak(queue: &Queue) -> (Option<String>, u32) {
        let record = queue
            .find_review("default", "obs:1001")
            .expect("review record");
        (
            record.validator_refusal_rule.clone(),
            record.validator_refusal_count,
        )
    }

    #[test]
    fn validator_refusal_escalates_forward_on_third_consecutive_refusal() {
        // #563 item 4, forward arm: three consecutive validator
        // refusals escalate the review record to the human tier.
        let dry = live();
        let mut queue = test_queue();
        queue.reviews_mut().push(forward_record());
        let gateway = refusing_forward_gateway();
        let original = parse_request(accepted_request_xml()).expect("parse request");
        let candidate = refusal_candidate();
        let outcome = file_forward(
            &mut queue,
            &gateway,
            &config(Some(10)),
            &candidate,
            &original,
            &candidate.package,
            &dry,
        )
        .expect("forward call");
        assert!(
            matches!(outcome, ForwardOutcome::Skipped(_)),
            "first refusal skips"
        );
        assert_eq!(
            forward_record_streak(&queue),
            (Some("version-downgrade".to_string()), 1)
        );
        let outcome = file_forward(
            &mut queue,
            &gateway,
            &config(Some(10)),
            &candidate,
            &original,
            &candidate.package,
            &dry,
        )
        .expect("forward call");
        assert!(
            matches!(outcome, ForwardOutcome::Skipped(_)),
            "second refusal skips"
        );
        assert_eq!(
            forward_record_streak(&queue),
            (Some("version-downgrade".to_string()), 2)
        );
        let outcome = file_forward(
            &mut queue,
            &gateway,
            &config(Some(10)),
            &candidate,
            &original,
            &candidate.package,
            &dry,
        )
        .expect("forward call");
        assert!(
            matches!(outcome, ForwardOutcome::Escalated(_)),
            "third refusal escalates"
        );
        let record = queue
            .find_review("default", "obs:1001")
            .expect("review record");
        assert_eq!(record.status, "escalated");
        // Escalation consumes the streak: the record carries no
        // count into whatever attempt follows the human's action.
        assert_eq!(forward_record_streak(&queue), (None, 0));
        // Reopened (the server state changed), the next refusal
        // starts a fresh count — it must skip, not re-escalate
        // on the first refusal after the escalation.
        let mut reviews = ReviewQueue::new(&mut queue);
        assert!(reviews.clear_escalation("default", "obs:1001"));
        reviews.save(&dry).unwrap();
        drop(reviews);
        let outcome = file_forward(
            &mut queue,
            &gateway,
            &config(Some(10)),
            &candidate,
            &original,
            &candidate.package,
            &dry,
        )
        .expect("forward call");
        assert!(
            matches!(outcome, ForwardOutcome::Skipped(_)),
            "first refusal after reopening skips"
        );
        assert_eq!(
            forward_record_streak(&queue),
            (Some("version-downgrade".to_string()), 1)
        );
    }

    #[test]
    fn validator_refusal_two_forward_refusals_do_not_escalate() {
        // Two consecutive forward refusals stay skipped: the third
        // is the escalation point.
        let dry = live();
        let mut queue = test_queue();
        queue.reviews_mut().push(forward_record());
        let gateway = refusing_forward_gateway();
        let original = parse_request(accepted_request_xml()).expect("parse request");
        let candidate = refusal_candidate();
        for _ in 0..2 {
            let outcome = file_forward(
                &mut queue,
                &gateway,
                &config(Some(10)),
                &candidate,
                &original,
                &candidate.package,
                &dry,
            )
            .expect("forward call");
            assert!(matches!(outcome, ForwardOutcome::Skipped(_)));
        }
        assert_eq!(
            forward_record_streak(&queue),
            (Some("version-downgrade".to_string()), 2)
        );
        let record = queue
            .find_review("default", "obs:1001")
            .expect("review record");
        assert_ne!(record.status, "escalated");
    }

    #[test]
    fn transient_forward_failure_never_escalates_on_count() {
        // A transient forward failure is not a validator refusal:
        // three of them in a row still skip, never escalate, and
        // carry no streak.
        let dry = live();
        let mut queue = test_queue();
        queue.reviews_mut().push(forward_record());
        let mut gateway = forward_filing_gateway();
        gateway.file_forward = Err(GeectlError::new(
            ErrorKind::InvalidInput,
            "cannot reach OBS: connection refused",
        ));
        let original = parse_request(accepted_request_xml()).expect("parse request");
        let candidate = refusal_candidate();
        for _ in 0..3 {
            let outcome = file_forward(
                &mut queue,
                &gateway,
                &config(Some(10)),
                &candidate,
                &original,
                &candidate.package,
                &dry,
            )
            .expect("forward call");
            assert!(matches!(outcome, ForwardOutcome::Skipped(_)));
            assert_eq!(forward_record_streak(&queue), (None, 0));
        }
    }

    #[test]
    fn forward_success_after_refusals_clears_the_streak() {
        // A forward that files after two refusals clears the
        // streak with the filing, so a later forward for new
        // content starts its count at zero.
        let dry = live();
        let mut queue = test_queue();
        queue.reviews_mut().push(forward_record());
        let gateway = refusing_forward_gateway();
        let original = parse_request(accepted_request_xml()).expect("parse request");
        let candidate = refusal_candidate();
        for _ in 0..2 {
            let outcome = file_forward(
                &mut queue,
                &gateway,
                &config(Some(10)),
                &candidate,
                &original,
                &candidate.package,
                &dry,
            )
            .expect("forward call");
            assert!(matches!(outcome, ForwardOutcome::Skipped(_)));
        }
        assert_eq!(
            forward_record_streak(&queue),
            (Some("version-downgrade".to_string()), 2)
        );
        let gateway = forward_filing_gateway();
        let outcome = file_forward(
            &mut queue,
            &gateway,
            &config(Some(10)),
            &candidate,
            &original,
            &candidate.package,
            &dry,
        )
        .expect("forward call");
        assert!(matches!(outcome, ForwardOutcome::Filed(_)));
        assert_eq!(forward_record_streak(&queue), (None, 0));
    }

    fn stuck_handoff() -> HandoffRecord {
        HandoffRecord::new(
            HandoffKind::Llm,
            "build",
            HandoffProgress::default(),
            vec!["ran the OBS build".to_string()],
            "is this build failure mechanical?",
            "build log line 42",
            1,
            "dispatcher",
            Some(3000),
        )
    }

    #[test]
    fn submitter_does_not_file_stale_filing_cleared_by_stuck_park() {
        // The worker parks stuck without handing a fresh filing:
        // the park clears the stale one, so the same-run submitter
        // has nothing to file.
        let dry = live();
        let mut queue = test_queue();
        let tree = add_stamped_entry(&mut queue);
        queue
            .record_pending_filing("foo", submit_filing(tree), &dry)
            .expect("record filing");
        queue
            .record_stuck_handoff("foo", stuck_handoff(), &dry)
            .expect("park stuck");
        assert!(queue.find("foo").unwrap().pending_filing.is_none());
        let mut gateway = FakeObsGateway::new();
        gateway.source_files = Ok(gate_files());
        gateway.file_submit = Ok(Some(("1400001".to_string(), Vec::new())));
        let report = run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, false)
            .expect("submitter run");
        assert_eq!(report.direct_filed, 0);
        assert_eq!(report.direct_skipped, 0);
        assert!(report.outcomes.is_empty());
        assert_eq!(queue.find("foo").unwrap().status, "pending");
    }

    #[test]
    fn submitter_defers_filing_with_unresolved_prior_filing() {
        // #766 (backstop): a filing recorded before the delta
        // watch failed to read the prior filing's outcome is
        // not executed — the same version is never re-filed
        // blind while the outcome is unknown.
        let dry = live();
        let mut queue = test_queue();
        let tree = add_stamped_entry(&mut queue);
        queue
            .mark_filed_for("foo", "", "1400001", "api", "foo", &dry)
            .unwrap();
        // The poll refreshes the done entry to pending (clearing
        // the SR id) before the submitter runs.
        queue
            .add(
                QueueEntry::new(
                    "foo",
                    "1.9",
                    "2.0",
                    "repology",
                    &Target::Factory,
                    crate::queue::UpdateKind::Routine,
                ),
                DedupChecks::none(),
                &dry,
            )
            .unwrap();
        queue
            .record_pending_filing("foo", submit_filing(tree), &dry)
            .expect("record filing");
        let mut unresolved = std::collections::BTreeSet::new();
        unresolved.insert("api::obs:1400001".to_string());
        queue.set_submission_baseline(
            crate::queue::SubmissionBaseline {
                outgoing: std::collections::BTreeMap::new(),
                incoming: std::collections::BTreeMap::new(),
                prs: std::collections::BTreeMap::new(),
                unresolved_obs: unresolved,
                updated_at: "2026-12-02T00:00:00Z".to_string(),
                ..Default::default()
            },
            &dry,
        );
        let mut gateway = FakeObsGateway::new();
        gateway.source_files = Ok(gate_files());
        gateway.file_submit = Ok(Some(("1400002".to_string(), Vec::new())));
        let report = run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, false)
            .expect("submitter run");
        assert_eq!(report.direct_filed, 0);
        assert_eq!(report.direct_skipped, 1);
        assert_eq!(report.outcomes.len(), 1);
        assert_eq!(report.outcomes[0].outcome, "skipped");
        assert!(report.outcomes[0].reason.contains("unresolved"));
        let stored = queue.find("foo").unwrap();
        assert_eq!(stored.status, "pending");
        assert!(stored.pending_filing.is_some());
        assert_eq!(stored.sr_id, None);
    }

    #[test]
    fn submitter_save_failure_fails_the_run() {
        // The queue directory disappears after open: the save
        // fails, and the run returns the error instead of
        // reporting the filing as done — a lost save loses the
        // filed decision, so the same forward would refile.
        let dry = live();
        let dir = crate::test_support::test_tmp_fixture_dir("freshcrab-144-save-fail")
            .expect("create temp dir");
        let path = dir.join("queue.json");
        let mut queue =
            Queue::open(path.to_str().expect("temp path")).expect("open queue in temp dir");
        let tree = add_stamped_entry(&mut queue);
        queue
            .record_pending_filing("foo", submit_filing(tree), &dry)
            .expect("record filing");
        let mut gateway = FakeObsGateway::new();
        gateway.source_files = Ok(gate_files());
        gateway.file_submit = Ok(Some(("1400001".to_string(), Vec::new())));
        std::fs::remove_dir_all(&dir).expect("remove temp dir");
        let err = run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, false)
            .expect_err("a failed save must fail the run");
        assert_eq!(err.kind(), ErrorKind::InternalError);
        assert!(
            err.to_string().contains("cannot save"),
            "the error names the failed save: {err}"
        );
    }

    /// A queue in its own temp dir, for tests that need the queue
    /// path (a gateway hook reading the file at POST time). The
    /// caller removes the dir.
    fn temp_queue_dir(name: &str) -> (std::path::PathBuf, String) {
        let dir = crate::test_support::test_tmp_fixture_dir(&format!("freshcrab-leaf6-{name}"))
            .expect("create temp dir");
        let path = dir.join("queue.json");
        (dir, path.to_str().expect("temp path").to_string())
    }

    #[test]
    fn filing_intent_names_the_filing_kind() {
        assert_eq!(
            filing_intent("foo", &submit_filing("a".repeat(64))),
            "file SR for foo"
        );
        assert_eq!(
            filing_intent("foo", &maintenance_obs_filing("a".repeat(64))),
            "file maintenance incident for foo"
        );
        assert_eq!(
            filing_intent("foo", &maintenance_gitea_filing("a".repeat(64))),
            "file maintenance pull request for foo"
        );
        let mut unknown = submit_filing("a".repeat(64));
        unknown.kind = "frobnicate".to_string();
        assert_eq!(filing_intent("foo", &unknown), "file frobnicate for foo");
    }

    #[test]
    fn filing_intent_names_the_filed_package_for_a_renamed_submit() {
        // The SR targets the filing's first source package, not
        // the entry package: for a renamed entry the intent must
        // name the devel package, or triage looks for the wrong SR.
        assert_eq!(
            filing_intent("foo", &submit_filing_for("foo-renamed", "a".repeat(64))),
            "file SR for foo-renamed"
        );
    }

    #[test]
    fn submitter_records_filing_intent_before_post() {
        // The intent is durable on disk when the POST runs: a
        // gateway hook reads the queue file at POST time and the
        // intent is already there.
        use std::cell::Cell;
        use std::rc::Rc;
        let dry = live();
        let (dir, path) = temp_queue_dir("intent-before-post");
        let mut queue = Queue::open(&path).expect("open queue in temp dir");
        let tree = add_stamped_entry(&mut queue);
        queue
            .record_pending_filing("foo", submit_filing(tree), &dry)
            .expect("record filing");
        let observed = Rc::new(Cell::new(false));
        let observed_hook = observed.clone();
        let path_hook = path.clone();
        let mut gateway = FakeObsGateway::new();
        gateway.source_files = Ok(gate_files());
        gateway.file_submit = Ok(Some(("1400001".to_string(), Vec::new())));
        *gateway.file_submit_hook.borrow_mut() = Some(Rc::new(move || {
            if let Ok(contents) = std::fs::read_to_string(&path_hook)
                && contents.contains("file SR for foo")
            {
                observed_hook.set(true);
            }
        }) as Rc<dyn Fn()>);
        let report = run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, false)
            .expect("submitter run");
        assert_eq!(report.direct_filed, 1);
        assert!(observed.get(), "the intent was durable before the POST");
        let entry = queue.find("foo").unwrap();
        assert_eq!(entry.status, "done");
        assert_eq!(entry.sr_id.as_deref(), Some("1400001"));
        assert!(entry.lock.is_none());
        drop(queue);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn submitter_records_no_intent_when_open_sr_check_refuses() {
        // Pre-POST validation runs before the intent is recorded:
        // an open SR refuses the filing, so no durable intent may
        // exist for a filing that never went out. The queue file
        // is read without a further save: a later save would mask
        // the residue, which is exactly the crash window the
        // ordering must close.
        let dry = live();
        let (dir, path) = temp_queue_dir("intent-validation-refusal");
        let mut queue = Queue::open(&path).expect("open queue in temp dir");
        let tree = add_stamped_entry(&mut queue);
        queue
            .record_pending_filing("foo", submit_filing(tree), &dry)
            .expect("record filing");
        queue.save(&dry).expect("save baseline");
        let entry = queue.find("foo").expect("entry").clone();
        let filing = entry.pending_filing.clone().expect("filing");
        let mut gateway = FakeObsGateway::new();
        gateway.source_files = Ok(gate_files());
        gateway.has_open_sr = Ok(true);
        gateway.file_submit = Ok(Some(("1400001".to_string(), Vec::new())));
        let outcome = file_pending_filing(
            &mut queue,
            &gateway,
            &config(None),
            &entry,
            &filing,
            None,
            &dry,
        );
        assert!(
            matches!(outcome, FileOutcome::Duplicate { .. }),
            "expected Duplicate, got a filing attempt"
        );
        let contents = std::fs::read_to_string(&path).expect("read queue file");
        assert!(
            !contents.contains("file SR for foo"),
            "no durable intent for a refused filing: {contents}"
        );
        drop(queue);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn submitter_refuses_filing_beside_dispatch_intent_orphan() {
        // Intent-only crash residue beside a pending filing: the
        // orphan worker may still file its own run, so the
        // submitter parks like an unreconciled action intent
        // instead of filing beside it.
        let dry = live();
        let (dir, path) = temp_queue_dir("dispatch-intent-orphan");
        let mut queue = Queue::open(&path).expect("open queue in temp dir");
        let tree = add_stamped_entry(&mut queue);
        queue
            .record_pending_filing("foo", submit_filing(tree), &dry)
            .expect("record filing");
        queue.lock_entry("foo", "dispatcher", 1000, &dry).unwrap();
        queue
            .record_dispatch_intent_for("foo", "", "orphan-run", 1000, &dry)
            .unwrap();
        queue.unlock_entry("foo", &dry).unwrap();
        let entry = queue.find("foo").expect("entry").clone();
        let filing = entry.pending_filing.clone().expect("filing");
        let mut gateway = FakeObsGateway::new();
        gateway.source_files = Ok(gate_files());
        gateway.file_submit = Ok(Some(("1400001".to_string(), Vec::new())));
        let outcome = file_pending_filing(
            &mut queue,
            &gateway,
            &config(None),
            &entry,
            &filing,
            None,
            &dry,
        );
        match outcome {
            FileOutcome::Duplicate { reason } => {
                assert!(reason.contains("orphan-run"), "unexpected: {reason}");
            }
            _ => panic!("expected Duplicate, got a filing attempt"),
        }
        drop(queue);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn submitter_dispatch_intent_guard_non_firing_conditions() {
        // Matching intent+spawn is the spawn's duplicate, not a
        // distinct orphan: the guard does not fire. A distinct
        // intent beside the spawn fires. Dry-run never fires.
        for (case, distinct, dry_run) in [
            ("matching", false, false),
            ("distinct", true, false),
            ("dry-run", true, true),
        ] {
            let dry = if dry_run { DryRun::new(true) } else { live() };
            let live_dry = live();
            let (dir, path) = temp_queue_dir(&format!("dispatch-intent-{case}"));
            let mut queue = Queue::open(&path).expect("open queue in temp dir");
            let tree = add_stamped_entry(&mut queue);
            queue
                .record_pending_filing("foo", submit_filing(tree), &live_dry)
                .expect("record filing");
            queue
                .lock_entry("foo", "dispatcher", 1000, &live_dry)
                .unwrap();
            queue
                .record_dispatch_intent_for(
                    "foo",
                    "",
                    if distinct { "orphan-run" } else { "run-1" },
                    1000,
                    &live_dry,
                )
                .unwrap();
            queue
                .record_spawn_for(
                    "foo",
                    "",
                    crate::queue::SpawnRecord::new(
                        "run-1",
                        "cid-1",
                        "freshcrab-worker-run-1",
                        "/srv/work/run-1",
                    ),
                    &live_dry,
                )
                .unwrap();
            queue.unlock_entry("foo", &live_dry).unwrap();
            let entry = queue.find("foo").expect("entry").clone();
            let filing = entry.pending_filing.clone().expect("filing");
            let mut gateway = FakeObsGateway::new();
            gateway.source_files = Ok(gate_files());
            gateway.file_submit = Ok(Some(("1400001".to_string(), Vec::new())));
            let outcome = file_pending_filing(
                &mut queue,
                &gateway,
                &config(None),
                &entry,
                &filing,
                None,
                &dry,
            );
            if distinct && !dry_run {
                assert!(
                    matches!(outcome, FileOutcome::Duplicate { .. }),
                    "{case}: distinct orphan must park the filing"
                );
            } else {
                assert!(
                    !matches!(outcome, FileOutcome::Duplicate { .. }),
                    "{case}: guard must not fire"
                );
            }
            drop(queue);
            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    #[test]
    fn submitter_hook_may_clear_itself() {
        // A hook that touches its own cell must not panic: the
        // borrow ends before the hook runs, so a one-shot hook
        // clearing itself from inside does not hit a borrow
        // already held while it runs.
        use std::rc::Rc;
        let dry = live();
        let mut queue = test_queue();
        let tree = add_stamped_entry(&mut queue);
        queue
            .record_pending_filing("foo", submit_filing(tree), &dry)
            .expect("record filing");
        let mut gateway = FakeObsGateway::new();
        gateway.source_files = Ok(gate_files());
        gateway.file_submit = Ok(Some(("1400001".to_string(), Vec::new())));
        let gateway = Rc::new(gateway);
        let gateway_hook = gateway.clone();
        *gateway.file_submit_hook.borrow_mut() = Some(Rc::new(move || {
            *gateway_hook.file_submit_hook.borrow_mut() = None;
        }) as Rc<dyn Fn()>);
        let report = run_submitter(
            &mut queue,
            gateway.as_ref(),
            &config(Some(10)),
            None,
            &dry,
            false,
        )
        .expect("submitter run");
        assert_eq!(report.direct_filed, 1);
    }

    #[test]
    fn submitter_persists_intent_clear_when_post_fails() {
        // The epilogue clears the intent with the outcome and
        // persists the clear: a crash after the POST failure must
        // not leave the durable intent behind to park the entry
        // on the next run for a filing that never went out. The
        // queue file is read without a further save: the
        // end-of-phase save would mask the residue.
        let dry = live();
        let (dir, path) = temp_queue_dir("intent-clear-persisted");
        let mut queue = Queue::open(&path).expect("open queue in temp dir");
        let tree = add_stamped_entry(&mut queue);
        queue
            .record_pending_filing("foo", submit_filing(tree), &dry)
            .expect("record filing");
        queue.save(&dry).expect("save baseline");
        let entry = queue.find("foo").expect("entry").clone();
        let filing = entry.pending_filing.clone().expect("filing");
        let mut gateway = FakeObsGateway::new();
        gateway.source_files = Ok(gate_files());
        // A proven refusal (429: nothing landed) clears the
        // intent; an ambiguous kind would retain it unresolved.
        gateway.file_submit = Err(GeectlError::new(ErrorKind::RateLimited, "rate limited"));
        let outcome = file_pending_filing(
            &mut queue,
            &gateway,
            &config(None),
            &entry,
            &filing,
            None,
            &dry,
        );
        assert!(
            matches!(outcome, FileOutcome::Retryable { .. }),
            "expected Retryable for a transient POST failure"
        );
        let contents = std::fs::read_to_string(&path).expect("read queue file");
        assert!(
            !contents.contains("file SR for foo"),
            "the cleared intent must not survive on disk: {contents}"
        );
        drop(queue);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn submitter_clears_intent_when_post_fails_transiently() {
        // The POST fails with a proven transient refusal (429:
        // nothing landed), so the intent must not outlive the
        // attempt — the entry is unlocked with no intent, and
        // the filing stays for the retry backoff instead of
        // parking on reclaim. An ambiguous failure retains the
        // intent instead (see the ambiguous-POST tests).
        let dry = live();
        let (dir, path) = temp_queue_dir("intent-post-fails");
        let mut queue = Queue::open(&path).expect("open queue in temp dir");
        let tree = add_stamped_entry(&mut queue);
        queue
            .record_pending_filing("foo", submit_filing(tree), &dry)
            .expect("record filing");
        let mut gateway = FakeObsGateway::new();
        gateway.source_files = Ok(gate_files());
        gateway.file_submit = Err(GeectlError::new(ErrorKind::RateLimited, "rate limited"));
        let report = run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, false)
            .expect("submitter run");
        assert_eq!(report.direct_filed, 0);
        assert_eq!(report.direct_skipped, 1);
        let entry = queue.find("foo").unwrap();
        assert_eq!(entry.status, "pending");
        assert!(entry.lock.is_none());
        let filing = entry.pending_filing.as_ref().expect("filing kept");
        assert!(filing.retry_after.is_some());
        drop(queue);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn submitter_parks_residue_intent_instead_of_refiling() {
        // A previous run took the lock, recorded the intent, and
        // persisted it, then crashed after the POST: the next run
        // re-acquires the lock by heartbeat (same owner) and must
        // park the residue intent instead of filing again. The
        // has_open_sr guard sees nothing, and the POST is canned
        // to succeed, so without the up-front check the run would
        // re-file. The park happens before the re-checks: the
        // gateway is never consulted at all.
        let dry = live();
        let mut queue = test_queue();
        let tree = add_stamped_entry(&mut queue);
        queue
            .record_pending_filing("foo", submit_filing(tree), &dry)
            .expect("record filing");
        queue
            .lock_entry_for("foo", "", SUBMITTER_LOCK_OWNER, now_unix(), &dry)
            .expect("lock entry");
        queue
            .record_action_intent_for("foo", "", "file SR for foo", &dry)
            .expect("record residue intent");
        let mut gateway = FakeObsGateway::new();
        gateway.source_files = Err(GeectlError::new(
            ErrorKind::InternalError,
            "must not be consulted",
        ));
        gateway.has_open_sr = Ok(false);
        gateway.file_submit = Ok(Some(("1400001".to_string(), Vec::new())));
        use std::cell::Cell;
        use std::rc::Rc;
        let posted = Rc::new(Cell::new(false));
        let posted_hook = posted.clone();
        *gateway.file_submit_hook.borrow_mut() = Some(Rc::new(move || {
            posted_hook.set(true);
        }) as Rc<dyn Fn()>);
        let report = run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, false)
            .expect("submitter run");
        assert_eq!(report.direct_filed, 0);
        assert_eq!(report.escalated, 1);
        assert_eq!(report.outcomes.len(), 1);
        assert_eq!(report.outcomes[0].outcome, "escalated");
        assert_eq!(
            report.outcomes[0].reason,
            "unreconciled action intent: file SR for foo (no exact open request stands; a landed-then-closed request cannot be ruled out)"
        );
        assert!(!posted.get(), "the POST never ran");
        assert!(
            gateway.has_open_sr_calls().is_empty(),
            "the open-SR guard was never consulted: the park is up front"
        );
        let entry = queue
            .entries()
            .iter()
            .find(|entry| entry.package == "foo")
            .expect("entry");
        assert!(entry.pending_filing.is_none());
        assert_eq!(entry.status, "escalated");
        assert!(entry.lock.is_none());
    }

    #[test]
    fn submitter_parks_residue_intent_when_open_sr_check_misses_renamed_package() {
        // The renamed-package case: the filing names the devel
        // package `foo-renamed` while the entry is `foo`, and the
        // open-SR guard — asked about the renamed name — reports
        // nothing, so the duplicate SR the crashed run filed is
        // invisible to it. The residue intent is the only guard,
        // and it parks the entry before the guard is even asked.
        let dry = live();
        let mut queue = test_queue();
        let tree = add_stamped_entry(&mut queue);
        queue
            .record_pending_filing("foo", submit_filing_for("foo-renamed", tree), &dry)
            .expect("record filing");
        queue
            .lock_entry_for("foo", "", SUBMITTER_LOCK_OWNER, now_unix(), &dry)
            .expect("lock entry");
        queue
            .record_action_intent_for("foo", "", "file SR for foo-renamed", &dry)
            .expect("record residue intent");
        let mut gateway = FakeObsGateway::new();
        gateway.source_files = Err(GeectlError::new(
            ErrorKind::InternalError,
            "must not be consulted",
        ));
        gateway.has_open_sr = Ok(false);
        gateway.file_submit = Ok(Some(("1400001".to_string(), Vec::new())));
        use std::cell::Cell;
        use std::rc::Rc;
        let posted = Rc::new(Cell::new(false));
        let posted_hook = posted.clone();
        *gateway.file_submit_hook.borrow_mut() = Some(Rc::new(move || {
            posted_hook.set(true);
        }) as Rc<dyn Fn()>);
        let report = run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, false)
            .expect("submitter run");
        assert_eq!(report.direct_filed, 0);
        assert_eq!(report.escalated, 1);
        assert_eq!(report.outcomes[0].outcome, "escalated");
        assert_eq!(
            report.outcomes[0].reason,
            "unreconciled action intent: file SR for foo-renamed (no exact open request stands; a landed-then-closed request cannot be ruled out)"
        );
        assert!(!posted.get(), "the POST never ran");
        assert!(
            gateway.has_open_sr_calls().is_empty(),
            "the open-SR guard was never consulted: the park is up front"
        );
        let entry = queue
            .entries()
            .iter()
            .find(|entry| entry.package == "foo")
            .expect("entry");
        assert!(entry.pending_filing.is_none());
        assert_eq!(entry.status, "escalated");
        assert!(entry.lock.is_none());
    }

    #[test]
    fn submitter_recheck_failure_does_not_spend_an_attempt() {
        // The lock take before the re-checks bumps `attempts`;
        // a re-check failure must give it back: nothing was
        // attempted, so the schedule must not prioritise the
        // entry as if it had been.
        let dry = live();
        let mut queue = test_queue();
        let tree = add_stamped_entry(&mut queue);
        queue
            .record_pending_filing("foo", submit_filing(tree), &dry)
            .expect("record filing");
        let mut gateway = FakeObsGateway::new();
        gateway.source_files = Err(GeectlError::new(
            ErrorKind::InternalError,
            "cannot re-read the branch tree",
        ));
        gateway.has_open_sr = Ok(false);
        gateway.file_submit = Ok(Some(("1400001".to_string(), Vec::new())));
        let report = run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, false)
            .expect("submitter run");
        assert_eq!(report.direct_skipped, 1);
        assert_eq!(report.outcomes[0].outcome, "skipped");
        assert_eq!(queue.find("foo").unwrap().attempts, 0);
    }

    #[test]
    fn submitter_defers_on_an_incomplete_gitea_tree() {
        // geectl's complete tree read refuses a partial listing
        // with a server error instead of returning the entries so
        // far. At the caller boundary that is a defer, never a
        // stale drop and never a filing on a cut tree: the filing
        // is kept with a retry backoff, the lock attempt comes
        // back, and no maintenance update is posted. Transport
        // pagination itself is pinned in geectl, not here.
        let dry = live();
        let mut queue = test_queue();
        let mut entry = stamped_entry();
        assert!(
            entry.record_gate_identity(&crate::queue::StampIdentity::gitea(
                crate::test_support::TEST_GITEA_HEAD_SHA,
            ))
        );
        let tree = entry.gate_stamp.as_ref().unwrap().tree.clone();
        queue.add(entry, DedupChecks::none(), &dry).expect("add");
        record_go_verdict(&mut queue, "foo", &tree, &dry);
        queue
            .record_pending_filing("foo", maintenance_gitea_filing(tree), &dry)
            .expect("record filing");
        let mut gateway = FakeObsGateway::new();
        gateway.gitea_branch_files = Err(GeectlError::new(
            ErrorKind::ServerError,
            "Gitea tree listing for pool/foo@d0c6c7f90b3073d4768ae8eebb4fb2431e467c4 does not match the advertised total: \
             the server advertises 2 entries but 1 were read; refusing a partial listing",
        ));
        gateway.file_maintenance_update = Ok(None);
        let report = run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, false)
            .expect("submitter run");
        assert_eq!(report.direct_filed, 0);
        assert_eq!(report.direct_skipped, 1);
        assert_eq!(report.escalated, 0);
        assert_eq!(report.outcomes[0].outcome, "skipped");
        assert!(
            report.outcomes[0]
                .reason
                .contains("cannot re-read the branch tree for foo"),
            "the defer names the tree re-read: {}",
            report.outcomes[0].reason
        );
        assert!(
            report.outcomes[0]
                .reason
                .contains("refusing a partial listing"),
            "the defer carries the incomplete-tree refusal: {}",
            report.outcomes[0].reason
        );
        assert!(
            gateway.file_maintenance_update_calls().is_empty(),
            "no update is posted on a cut tree"
        );
        let entry = queue.find("foo").expect("entry");
        assert_eq!(entry.attempts, 0, "the fresh lock's attempt comes back");
        assert!(entry.lock.is_none(), "the lock is released");
        assert_eq!(entry.status, "pending");
        let filing = entry.pending_filing.as_ref().expect("filing kept");
        assert!(filing.retry_after.is_some(), "the filing defers");
    }

    #[test]
    fn submitter_recheck_failure_keeps_an_attempt_from_a_reacquired_lock() {
        // A re-acquired submitter lock (heartbeat) takes no
        // attempt, so a re-check failure must not give one back:
        // restoring here would spend an attempt from an earlier run.
        let dry = live();
        let mut queue = test_queue();
        let tree = add_stamped_entry(&mut queue);
        queue
            .record_pending_filing("foo", submit_filing(tree), &dry)
            .expect("record filing");
        queue
            .lock_entry_for("foo", "", SUBMITTER_LOCK_OWNER, now_unix(), &dry)
            .expect("lock entry");
        assert_eq!(queue.find("foo").unwrap().attempts, 1);
        let mut gateway = FakeObsGateway::new();
        gateway.source_files = Err(GeectlError::new(
            ErrorKind::InternalError,
            "cannot re-read the branch tree",
        ));
        gateway.has_open_sr = Ok(false);
        gateway.file_submit = Ok(Some(("1400001".to_string(), Vec::new())));
        let report = run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, false)
            .expect("submitter run");
        assert_eq!(report.direct_skipped, 1);
        assert_eq!(queue.find("foo").unwrap().attempts, 1);
    }

    #[test]
    fn submitter_open_sr_check_failure_does_not_spend_an_attempt() {
        // The open-SR check runs before the POST: a failed check
        // must give back the attempt the lock take spent, like a
        // re-check failure — nothing was attempted, so the
        // schedule must not prioritise the entry as if it had been.
        let dry = live();
        let mut queue = test_queue();
        let tree = add_stamped_entry(&mut queue);
        queue
            .record_pending_filing("foo", submit_filing(tree), &dry)
            .expect("record filing");
        let mut gateway = FakeObsGateway::new();
        gateway.source_files = Ok(gate_files());
        gateway.has_open_sr = Err(GeectlError::new(
            ErrorKind::InternalError,
            "cannot reach OBS",
        ));
        gateway.file_submit = Ok(Some(("1400001".to_string(), Vec::new())));
        use std::cell::Cell;
        use std::rc::Rc;
        let posted = Rc::new(Cell::new(false));
        let posted_hook = posted.clone();
        *gateway.file_submit_hook.borrow_mut() = Some(Rc::new(move || {
            posted_hook.set(true);
        }) as Rc<dyn Fn()>);
        let report = run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, false)
            .expect("submitter run");
        assert_eq!(report.direct_skipped, 1);
        assert_eq!(report.outcomes[0].outcome, "skipped");
        assert!(
            report.outcomes[0]
                .reason
                .contains("cannot check for an open SR"),
            "the skip names the failed check: {}",
            report.outcomes[0].reason
        );
        assert!(!posted.get(), "the POST never ran");
        assert_eq!(queue.find("foo").unwrap().attempts, 0);
    }

    #[test]
    fn submitter_open_sr_check_failure_keeps_an_attempt_from_a_reacquired_lock() {
        // A re-acquired submitter lock (heartbeat) takes no
        // attempt, so a failed open-SR check must not give one
        // back: restoring here would spend an attempt from an
        // earlier run.
        let dry = live();
        let mut queue = test_queue();
        let tree = add_stamped_entry(&mut queue);
        queue
            .record_pending_filing("foo", submit_filing(tree), &dry)
            .expect("record filing");
        queue
            .lock_entry_for("foo", "", SUBMITTER_LOCK_OWNER, now_unix(), &dry)
            .expect("lock entry");
        assert_eq!(queue.find("foo").unwrap().attempts, 1);
        let mut gateway = FakeObsGateway::new();
        gateway.source_files = Ok(gate_files());
        gateway.has_open_sr = Err(GeectlError::new(
            ErrorKind::InternalError,
            "cannot reach OBS",
        ));
        gateway.file_submit = Ok(Some(("1400001".to_string(), Vec::new())));
        let report = run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, false)
            .expect("submitter run");
        assert_eq!(report.direct_skipped, 1);
        assert_eq!(queue.find("foo").unwrap().attempts, 1);
    }

    #[test]
    fn submitter_intent_record_failure_does_not_spend_an_attempt() {
        // The filing intent is recorded before the POST: a failed
        // persist must give back the attempt the lock take spent —
        // the filing never went out. The queue directory is removed
        // after the baseline save, so every save from here on fails.
        let dry = live();
        let (dir, path) = temp_queue_dir("intent-unspend-submit");
        let mut queue = Queue::open(&path).expect("open queue in temp dir");
        let tree = add_stamped_entry(&mut queue);
        queue
            .record_pending_filing("foo", submit_filing(tree), &dry)
            .expect("record filing");
        queue.save(&dry).expect("save baseline");
        let entry = queue.find("foo").expect("entry").clone();
        let filing = entry.pending_filing.clone().expect("filing");
        let mut gateway = FakeObsGateway::new();
        gateway.source_files = Ok(gate_files());
        gateway.has_open_sr = Ok(false);
        gateway.file_submit = Ok(Some(("1400001".to_string(), Vec::new())));
        use std::cell::Cell;
        use std::rc::Rc;
        let posted = Rc::new(Cell::new(false));
        let posted_hook = posted.clone();
        *gateway.file_submit_hook.borrow_mut() = Some(Rc::new(move || {
            posted_hook.set(true);
        }) as Rc<dyn Fn()>);
        std::fs::remove_dir_all(&dir).expect("remove temp dir");
        let outcome = file_pending_filing(
            &mut queue,
            &gateway,
            &config(None),
            &entry,
            &filing,
            None,
            &dry,
        );
        let FileOutcome::Retryable {
            reason,
            reached_post,
            unresolved,
            validator_refusal_rule: None,
        } = outcome
        else {
            panic!("expected Retryable for a failed intent persist");
        };
        assert!(!reached_post, "the intent persist runs before the POST");
        assert!(!unresolved, "a pre-POST failure is never unresolved");
        assert!(
            reason.contains("cannot persist the filing intent"),
            "the Retryable names the failed intent persist: {reason}"
        );
        assert!(!posted.get(), "the POST never ran");
        assert_eq!(queue.find("foo").unwrap().attempts, 0);
    }

    #[test]
    fn submitter_intent_record_failure_does_not_spend_an_attempt_for_maintenance_obs() {
        // The maintenance-obs arm records the same pre-POST intent:
        // a failed persist must give back the attempt too.
        let dry = live();
        let (dir, path) = temp_queue_dir("intent-unspend-maintenance-obs");
        let mut queue = Queue::open(&path).expect("open queue in temp dir");
        let tree = add_stamped_leap156_entry(&mut queue);
        queue
            .record_pending_filing("foo", maintenance_obs_filing(tree), &dry)
            .expect("record filing");
        queue.save(&dry).expect("save baseline");
        let entry = queue.find("foo").expect("entry").clone();
        let filing = entry.pending_filing.clone().expect("filing");
        let mut gateway = FakeObsGateway::new();
        gateway.source_files = Ok(gate_files());
        gateway.file_maintenance_update = Ok(None);
        pin_maintenance_builds(&mut gateway);
        std::fs::remove_dir_all(&dir).expect("remove temp dir");
        let outcome = file_pending_filing(
            &mut queue,
            &gateway,
            &config(None),
            &entry,
            &filing,
            None,
            &dry,
        );
        let FileOutcome::Retryable {
            reason,
            reached_post,
            unresolved,
            validator_refusal_rule: None,
        } = outcome
        else {
            panic!("expected Retryable for a failed intent persist");
        };
        assert!(!reached_post, "the intent persist runs before the POST");
        assert!(!unresolved, "a pre-POST failure is never unresolved");
        assert!(
            reason.contains("cannot persist the filing intent"),
            "the Retryable names the failed intent persist: {reason}"
        );
        assert!(
            gateway.file_maintenance_update_calls.borrow().is_empty(),
            "the POST never ran"
        );
        assert_eq!(queue.find("foo").unwrap().attempts, 0);
    }

    #[test]
    fn submitter_intent_record_failure_does_not_spend_an_attempt_for_maintenance_gitea() {
        // The maintenance-gitea arm records the same pre-POST
        // intent: a failed persist must give back the attempt too.
        let dry = live();
        let (dir, path) = temp_queue_dir("intent-unspend-maintenance-gitea");
        let mut queue = Queue::open(&path).expect("open queue in temp dir");
        let tree = add_stamped_leap_entry(&mut queue);
        queue
            .record_pending_filing("foo", maintenance_gitea_filing(tree), &dry)
            .expect("record filing");
        queue.save(&dry).expect("save baseline");
        let entry = queue.find("foo").expect("entry").clone();
        let filing = entry.pending_filing.clone().expect("filing");
        let mut gateway = FakeObsGateway::new();
        gateway.source_files = Ok(gate_files());
        gateway.gitea_branch_files = Ok(gate_files());
        gateway.file_maintenance_update = Ok(None);
        pin_gitea_builds(&mut gateway);
        std::fs::remove_dir_all(&dir).expect("remove temp dir");
        let outcome = file_pending_filing(
            &mut queue,
            &gateway,
            &config(None),
            &entry,
            &filing,
            None,
            &dry,
        );
        let FileOutcome::Retryable {
            reason,
            reached_post,
            unresolved,
            validator_refusal_rule: None,
        } = outcome
        else {
            panic!("expected Retryable for a failed intent persist");
        };
        assert!(!reached_post, "the intent persist runs before the POST");
        assert!(!unresolved, "a pre-POST failure is never unresolved");
        assert!(
            reason.contains("cannot persist the filing intent"),
            "the Retryable names the failed intent persist: {reason}"
        );
        assert!(
            gateway.file_maintenance_update_calls.borrow().is_empty(),
            "the POST never ran"
        );
        assert_eq!(queue.find("foo").unwrap().attempts, 0);
    }

    #[test]
    fn submitter_post_failure_keeps_the_attempt() {
        // The other side of the rule: a POST failure keeps the
        // attempt the lock take spent — the POST may have landed,
        // so the schedule must keep prioritising the entry as if
        // it had been attempted.
        let dry = live();
        let mut queue = test_queue();
        let tree = add_stamped_entry(&mut queue);
        queue
            .record_pending_filing("foo", submit_filing(tree), &dry)
            .expect("record filing");
        let mut gateway = FakeObsGateway::new();
        gateway.source_files = Ok(gate_files());
        gateway.has_open_sr = Ok(false);
        gateway.file_submit = Err(GeectlError::new(
            ErrorKind::InternalError,
            "connection reset",
        ));
        let report = run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, false)
            .expect("submitter run");
        assert_eq!(report.direct_skipped, 1);
        assert_eq!(report.outcomes[0].outcome, "skipped");
        assert_eq!(queue.find("foo").unwrap().attempts, 1);
    }

    #[test]
    fn submitter_skips_filing_when_lock_held() {
        // The entry is held by a worker: the submitter cannot
        // take the filing lock, so it never files without the
        // durable intent — and it records nothing for the skip:
        // no backoff, no lock touch. The owner's lock stays, so
        // no concurrent dispatcher assigns the entry twice, and
        // the owner's fresh filing inherits no hour-long wait.
        let dry = live();
        let mut queue = test_queue();
        let tree = add_stamped_entry(&mut queue);
        queue
            .record_pending_filing("foo", submit_filing(tree), &dry)
            .expect("record filing");
        queue
            .lock_entry_for("foo", "", "worker-1", now_unix(), &dry)
            .expect("lock entry");
        let mut gateway = FakeObsGateway::new();
        gateway.source_files = Ok(gate_files());
        gateway.file_submit = Ok(Some(("1400001".to_string(), Vec::new())));
        let report = run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, false)
            .expect("submitter run");
        assert_eq!(report.direct_filed, 0);
        assert_eq!(report.direct_skipped, 1);
        assert_eq!(
            report.skipped_by_forge.get("obs/"),
            Some(&1),
            "the lock-held skip counts in the per-forge map too"
        );
        assert!(
            report.outcomes[0]
                .reason
                .contains("cannot take the filing lock"),
            "the skip names the lock: {}",
            report.outcomes[0].reason
        );
        let entry = queue.find("foo").unwrap();
        assert_eq!(entry.status, "pending");
        assert!(entry.pending_filing.is_some());
        assert_eq!(
            entry.lock.as_ref().map(|lock| lock.locked_by.as_str()),
            Some("worker-1"),
            "the skip leaves the owner's lock alone"
        );
        assert!(
            entry
                .pending_filing
                .as_ref()
                .is_some_and(|filing| filing.retry_after.is_none()),
            "the skip records no backoff"
        );
        // The owner rebuilds the filing when its worker hands one
        // over — and the rebuild inherits no wait from the skip.
        // (Recording the fresh filing clears the lock: the
        // dispatcher's assignment marker is released by the
        // handoff, not re-taken by the record.)
        queue
            .record_pending_filing("foo", submit_filing("a".repeat(64)), &dry)
            .expect("owner records its fresh filing");
        let entry = queue.find("foo").unwrap();
        assert!(
            entry
                .pending_filing
                .as_ref()
                .is_some_and(|filing| filing.retry_after.is_none()),
            "the owner's fresh filing waits for nothing the skip recorded"
        );
        assert!(
            entry.lock.is_none(),
            "recording the fresh filing clears the lock"
        );
    }

    fn go_with_nits_queue(dry: &DryRun) -> (Queue, String) {
        // A pending filing whose recorded verdict is GO with one
        // nit: the WaitNits trigger, shared by the fix-loop tests.
        let mut queue = test_queue();
        let tree = add_unjudged_entry(&mut queue);
        let verdict = daemon_nits(&queue, "foo");
        record_verdict(&mut queue, "foo", verdict, &tree, dry);
        queue
            .record_pending_filing("foo", submit_filing(tree.clone()), dry)
            .expect("record filing");
        (queue, tree)
    }

    #[test]
    fn direct_wait_nits_parks_a_fix_loop_handoff() {
        // A GO-with-nits filing parks with an ocr-review
        // handoff for re-spawn — attempt 1, the nit findings as
        // evidence — instead of deferring an hour like a transient
        // failure. No backoff is recorded: the filing is dropped
        // by the park, and the re-spawn rebuilds it.
        let dry = live();
        let (mut queue, tree) = go_with_nits_queue(&dry);
        let mut gateway = FakeObsGateway::new();
        gateway.source_files = Ok(gate_files());
        let report = run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, false)
            .expect("submitter run");
        assert_eq!(report.direct_filed, 0);
        assert_eq!(report.direct_waiting_nits, 1);
        assert_eq!(report.direct_skipped, 0);
        assert_eq!(report.outcomes.len(), 1);
        assert_eq!(report.outcomes[0].outcome, "stuck");
        assert_eq!(report.outcomes[0].reason, "OCR GO carries 1 nit for foo");
        let entry = queue.find("foo").unwrap();
        assert_eq!(entry.status, "pending");
        assert!(entry.pending_filing.is_none());
        let handoff = entry.handoff.as_ref().expect("handoff parked");
        assert_eq!(handoff.step, "ocr-review");
        assert_eq!(handoff.attempt, 1);
        assert_eq!(handoff.fingerprint, format!("ocr-review:{tree}"));
        assert!(
            handoff.evidence.contains("foo.changes:3 (Nit)"),
            "the handoff carries the nit findings: {}",
            handoff.evidence
        );
        assert_eq!(entry.handoff_decision, None);
    }

    #[test]
    fn direct_wait_nits_escalates_past_the_respawn_cap() {
        // Two fix rounds already ran for this tree, so the
        // next WaitNits escalates with the handoff instead of
        // parking a third re-spawn.
        let dry = live();
        let (mut queue, tree) = go_with_nits_queue(&dry);
        for _ in 0..2 {
            let entry = queue.find("foo").unwrap().clone();
            let handoff = HandoffRecord::from_entry(
                &entry,
                HandoffKind::Llm,
                OCR_REVIEW_STEP,
                vec![],
                &tree,
                "foo.changes:3 (Nit)",
                Some("devel:languages:python"),
            );
            queue
                .record_stuck_handoff_for("foo", "", handoff, &dry)
                .unwrap();
        }
        let stored = queue.find("foo").unwrap().handoff.clone().unwrap();
        assert_eq!(stored.attempt, 2);
        queue
            .record_pending_filing("foo", submit_filing(tree.clone()), &dry)
            .expect("record filing");
        let mut gateway = FakeObsGateway::new();
        gateway.source_files = Ok(gate_files());
        let report = run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, false)
            .expect("submitter run");
        assert_eq!(report.direct_waiting_nits, 0);
        assert_eq!(report.escalated, 1);
        assert_eq!(report.outcomes.len(), 1);
        assert_eq!(report.outcomes[0].outcome, "escalated");
        let entry = queue.find("foo").unwrap();
        assert_eq!(entry.status, "escalated");
        assert_eq!(entry.handoff.as_ref().unwrap().attempt, 3);
    }

    #[test]
    fn attested_go_never_proves_a_live_filing() {
        // A worker-attested clean GO over a daemon-graded stamp
        // is AttestedGo, never Proved: live filing refuses and
        // only the daemon grader can prove the tree. The same
        // holds for attested nits even when waived.
        let dry = live();
        for nits in [false, true] {
            let mut queue = test_queue();
            let tree = add_unjudged_entry(&mut queue);
            let verdict = if nits {
                OcrVerdict::go_with_nits(
                    tree.clone(),
                    "ocr-run-1".to_string(),
                    None,
                    "2026-12-09T17:30:00Z".to_string(),
                    vec![crate::worker::OcrFinding {
                        file: "foo.changes".to_string(),
                        line: 3,
                        evidence: "trailing whitespace".to_string(),
                        grade: crate::worker::OcrGrade::Nit,
                    }],
                )
                .unwrap()
            } else {
                go_verdict(&tree)
            };
            record_verdict(&mut queue, "foo", verdict, &tree, &dry);
            let filing = submit_filing(tree.clone());
            if nits {
                // Waive the nits for real: an approval recorded
                // for the filing's ocr-review fingerprint, so
                // the waiver the comment claims is effective —
                // and still cannot prove an attested GO.
                let entry = queue.find("foo").unwrap().clone();
                let handoff = HandoffRecord::from_entry(
                    &entry,
                    HandoffKind::Llm,
                    OCR_REVIEW_STEP,
                    vec![],
                    &tree,
                    "foo.changes:3 (Nit)",
                    Some("devel:languages:python"),
                );
                let fingerprint = handoff.fingerprint.clone();
                queue
                    .record_stuck_handoff_for("foo", "", handoff, &dry)
                    .unwrap();
                queue
                    .record_pending_filing("foo", filing.clone(), &dry)
                    .expect("record filing");
                queue
                    .record_handoff_decision(
                        "foo",
                        HandoffDecision::new(&fingerprint, "approve", "tom", None, None),
                        &dry,
                    )
                    .unwrap();
                assert!(
                    queue.find("foo").unwrap().ocr_nits_waived(&filing),
                    "the recorded approval waives the nits"
                );
            }
            let entry = queue.find("foo").unwrap().clone();
            let mut gateway = FakeObsGateway::new();
            gateway.source_files = Ok(gate_files());
            match stamp_proves_tree(&gateway, &entry, &filing).expect("proof") {
                StampProof::AttestedGo { reason, nits: got } => {
                    assert_eq!(got, nits);
                    assert!(reason.contains("daemon grader"), "{reason}");
                }
                _ => panic!("attested GO must not prove"),
            }
        }
    }

    #[test]
    fn daemon_go_with_mismatched_evidence_digest_does_not_prove() {
        // A daemon-proven GO whose evidence digest does not
        // match the stamp's adversarial-audit digest proves
        // nothing: the verdict and stamp must name the same
        // graded evidence.
        let dry = live();
        let mut queue = test_queue();
        let tree = add_unjudged_entry(&mut queue);
        let entry = queue.find("foo").unwrap().clone();
        let mut verdict = crate::test_support::daemon_go_verdict(&entry);
        // Rebind with a different evidence digest via a fresh
        // verdict carrying forged-but-shaped evidence.
        let evidence = crate::grader::DaemonGraderEvidence {
            evidence_digest: "9".repeat(64),
            ..verdict.daemon_evidence().unwrap().clone()
        };
        verdict = OcrVerdict::go(
            tree.clone(),
            evidence.grader.clone(),
            Some("test/model".to_string()),
            "2026-12-23T00:00:00Z".to_string(),
        )
        .unwrap()
        .with_daemon_evidence(evidence)
        .unwrap();
        // Recording refuses the unbound GO outright.
        assert!(
            queue
                .record_daemon_ocr_verdict("foo", "", verdict.clone(), &tree, &dry)
                .is_err(),
            "unbound daemon GO must not record as proven"
        );
        // Standing on the entry beside a stamp it does not
        // bind (the stamp moved after grading), the explicit
        // policy is rebuild: Unproved, dropping the filing to
        // be rebuilt graded — never the attested-GO fatal
        // escalation, and never Proved.
        let mut entry = entry;
        entry.ocr_verdict = Some(verdict);
        let filing = submit_filing(tree);
        assert_eq!(
            entry.ocr_verdict_proof(&filing),
            crate::queue::VerdictProof::UnboundDaemonGo { nits: false }
        );
        let mut gateway = FakeObsGateway::new();
        gateway.source_files = Ok(gate_files());
        match stamp_proves_tree(&gateway, &entry, &filing).expect("proof") {
            StampProof::Unproved(reason) => {
                assert!(reason.contains("rebuilt graded"), "{reason}");
            }
            _ => panic!("unbound daemon GO must rebuild, not prove or escalate"),
        }
    }

    #[test]
    fn direct_stamp_proves_tree_waived_nits_prove_the_tree() {
        // A human approval for the exact ocr-review
        // fingerprint waives the GO-with-nits verdict — the filing
        // proves its tree. Any other decision value waives
        // nothing.
        let dry = live();
        let (mut queue, tree) = go_with_nits_queue(&dry);
        let entry = queue.find("foo").unwrap().clone();
        let handoff = HandoffRecord::from_entry(
            &entry,
            HandoffKind::Llm,
            OCR_REVIEW_STEP,
            vec![],
            &tree,
            "foo.changes:3 (Nit)",
            Some("devel:languages:python"),
        );
        let fingerprint = handoff.fingerprint.clone();
        queue
            .record_stuck_handoff_for("foo", "", handoff, &dry)
            .unwrap();
        queue
            .record_pending_filing("foo", submit_filing(tree.clone()), &dry)
            .expect("record filing");
        queue
            .record_handoff_decision(
                "foo",
                HandoffDecision::new(&fingerprint, "approve", "tom", None, None),
                &dry,
            )
            .unwrap();
        let entry = queue
            .entries()
            .iter()
            .find(|entry| entry.package == "foo")
            .expect("entry");
        let filing = submit_filing(tree.clone());
        let mut gateway = FakeObsGateway::new();
        gateway.source_files = Ok(gate_files());
        assert!(matches!(
            stamp_proves_tree(&gateway, entry, &filing).expect("proof"),
            StampProof::Proved
        ));
        // A decline waives nothing: the same tree waits again.
        queue
            .record_handoff_decision(
                "foo",
                HandoffDecision::new(&fingerprint, "decline", "tom", None, None),
                &dry,
            )
            .unwrap();
        let entry = queue
            .entries()
            .iter()
            .find(|entry| entry.package == "foo")
            .expect("entry");
        assert!(matches!(
            stamp_proves_tree(&gateway, entry, &filing).expect("proof"),
            StampProof::WaitNits(_)
        ));
    }

    #[test]
    fn submitter_skips_wait_nits_filing_when_lock_held() {
        // The re-checks run after the lock take now: a filing
        // whose stamp is WaitNits, on an entry held by another
        // executor, skips without recording anything — the
        // WaitNits outcome is never produced, so the owner's lock
        // stays and its fresh filing inherits no hour-long wait
        // (and no fix-loop handoff either). WaitNits is the
        // routine trigger: it is the normal state during every
        // nit fix loop.
        let dry = live();
        let mut queue = test_queue();
        let tree = add_unjudged_entry(&mut queue);
        let verdict = daemon_nits(&queue, "foo");
        record_verdict(&mut queue, "foo", verdict, &tree, &dry);
        queue
            .record_pending_filing("foo", submit_filing(tree), &dry)
            .expect("record filing");
        queue
            .lock_entry_for("foo", "", "worker-1", now_unix(), &dry)
            .expect("lock entry");
        let mut gateway = FakeObsGateway::new();
        gateway.source_files = Ok(gate_files());
        gateway.file_submit = Ok(Some(("1400001".to_string(), Vec::new())));
        let report = run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, false)
            .expect("submitter run");
        assert_eq!(report.direct_filed, 0);
        assert_eq!(report.direct_skipped, 1);
        assert!(
            report.outcomes[0]
                .reason
                .contains("cannot take the filing lock"),
            "the skip names the lock: {}",
            report.outcomes[0].reason
        );
        let entry = queue.find("foo").unwrap();
        assert_eq!(entry.status, "pending");
        assert!(entry.pending_filing.is_some());
        assert_eq!(
            entry.lock.as_ref().map(|lock| lock.locked_by.as_str()),
            Some("worker-1"),
            "the skip leaves the owner's lock alone"
        );
        assert!(
            entry
                .pending_filing
                .as_ref()
                .is_some_and(|filing| filing.retry_after.is_none()),
            "the skip records no backoff"
        );
        // The owner rebuilds the filing when its worker hands one
        // over — and the rebuild inherits no wait from the skip.
        queue
            .record_pending_filing("foo", submit_filing("a".repeat(64)), &dry)
            .expect("owner records its fresh filing");
        let entry = queue.find("foo").unwrap();
        assert!(
            entry
                .pending_filing
                .as_ref()
                .is_some_and(|filing| filing.retry_after.is_none()),
            "the owner's fresh filing waits for nothing the skip recorded"
        );
    }

    #[test]
    fn stale_filing_records_no_intent() {
        // The re-checks run after the lock take now: a filing the
        // stamp no longer proves drops as Stale and releases the
        // lock — and it never records an intent for it.
        let dry = live();
        let mut queue = test_queue();
        add_stamped_entry(&mut queue);
        queue
            .record_pending_filing("foo", submit_filing("0".repeat(64)), &dry)
            .expect("record filing");
        let mut gateway = FakeObsGateway::new();
        gateway.source_files = Ok(gate_files());
        gateway.file_submit = Ok(Some(("1400001".to_string(), Vec::new())));
        let report = run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, false)
            .expect("submitter run");
        assert_eq!(report.direct_filed, 0);
        assert_eq!(report.direct_skipped, 1);
        let entry = queue.find("foo").unwrap();
        assert!(entry.pending_filing.is_none());
        assert_eq!(entry.status, "pending");
        assert!(entry.lock.is_none());
    }

    #[test]
    fn direct_submit_with_moved_tree_drops_the_filing() {
        let dry = live();
        let mut queue = test_queue();
        add_stamped_entry(&mut queue);
        queue
            .record_pending_filing("foo", submit_filing("0".repeat(64)), &dry)
            .expect("record filing");
        let mut gateway = FakeObsGateway::new();
        gateway.source_files = Ok(gate_files());
        gateway.file_submit = Ok(Some(("1400001".to_string(), Vec::new())));
        let report = run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, false)
            .expect("submitter run");
        assert_eq!(report.direct_filed, 0);
        assert_eq!(report.direct_skipped, 1);
        let entry = queue
            .entries()
            .iter()
            .find(|entry| entry.package == "foo")
            .expect("entry");
        assert!(entry.pending_filing.is_none());
        assert_eq!(entry.status, "pending");
    }

    #[test]
    fn direct_malformed_filing_escalates_instead_of_dropping() {
        // A filing that names no source package is malformed, not
        // stale: it escalates for a human instead of dropping
        // silently and rebuilding the same broken filing next cycle.
        let dry = live();
        let mut queue = test_queue();
        let tree = add_stamped_entry(&mut queue);
        let mut filing = submit_filing(tree);
        filing.source_packages = Vec::new();
        queue
            .record_pending_filing("foo", filing, &dry)
            .expect("record filing");
        let mut gateway = FakeObsGateway::new();
        gateway.source_files = Ok(gate_files());
        gateway.file_submit = Ok(Some(("1400001".to_string(), Vec::new())));
        let report = run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, false)
            .expect("submitter run");
        assert_eq!(report.direct_filed, 0);
        assert_eq!(report.escalated, 1);
        assert_eq!(report.outcomes.len(), 1);
        assert_eq!(report.outcomes[0].outcome, "escalated");
        assert!(
            report.outcomes[0].reason.contains("no source package"),
            "escalation names the defect: {}",
            report.outcomes[0].reason
        );
        let entry = queue
            .entries()
            .iter()
            .find(|entry| entry.package == "foo")
            .expect("entry");
        assert!(entry.pending_filing.is_none());
        assert_eq!(entry.status, "escalated");
    }

    #[test]
    fn direct_malformed_gitea_head_escalates_instead_of_dropping() {
        // A maintenance-gitea filing whose head is not
        // `login:branch` is malformed, not stale: it escalates
        // instead of dropping silently.
        let dry = live();
        let mut queue = test_queue();
        let tree = add_stamped_entry(&mut queue);
        let mut filing = maintenance_gitea_filing(tree);
        filing.gitea_head = Some("no-colon".to_string());
        queue
            .record_pending_filing("foo", filing, &dry)
            .expect("record filing");
        let gateway = FakeObsGateway::new();
        let report = run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, false)
            .expect("submitter run");
        assert_eq!(report.direct_filed, 0);
        assert_eq!(report.escalated, 1);
        assert_eq!(report.outcomes.len(), 1);
        assert_eq!(report.outcomes[0].outcome, "escalated");
        assert!(
            report.outcomes[0].reason.contains("malformed head branch"),
            "escalation names the defect: {}",
            report.outcomes[0].reason
        );
        let entry = queue
            .entries()
            .iter()
            .find(|entry| entry.package == "foo")
            .expect("entry");
        assert!(entry.pending_filing.is_none());
        assert_eq!(entry.status, "escalated");
    }

    #[test]
    fn direct_gitea_filing_without_repo_escalates_instead_of_dropping() {
        // A maintenance-gitea filing that names no repo is
        // malformed, not stale: it escalates instead of dropping
        // silently.
        let dry = live();
        let mut queue = test_queue();
        let tree = add_stamped_entry(&mut queue);
        let mut filing = maintenance_gitea_filing(tree);
        filing.gitea_repo = None;
        queue
            .record_pending_filing("foo", filing, &dry)
            .expect("record filing");
        let gateway = FakeObsGateway::new();
        let report = run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, false)
            .expect("submitter run");
        assert_eq!(report.direct_filed, 0);
        assert_eq!(report.escalated, 1);
        assert_eq!(report.outcomes.len(), 1);
        assert_eq!(report.outcomes[0].outcome, "escalated");
        assert!(
            report.outcomes[0].reason.contains("names no repo"),
            "escalation names the defect: {}",
            report.outcomes[0].reason
        );
        let entry = queue
            .entries()
            .iter()
            .find(|entry| entry.package == "foo")
            .expect("entry");
        assert!(entry.pending_filing.is_none());
        assert_eq!(entry.status, "escalated");
    }

    #[test]
    fn direct_submit_at_spent_cap_keeps_the_filing() {
        // A 0 cap is unlimited, so the spent cap is made with a
        // filing from earlier today: one SR filed against a cap
        // of 1, so the live run stops at the cap and keeps the
        // filing instead of submitting it.
        let _clock = crate::observer::PinnedToday::pin();
        let dry = live();
        let mut queue = test_queue();
        let tree = add_stamped_entry(&mut queue);
        queue
            .record_pending_filing("foo", submit_filing(tree), &dry)
            .expect("record filing");
        let bar = stamped_entry_for("bar");
        let bar_tree = bar.gate_stamp.as_ref().unwrap().tree.clone();
        queue
            .add(bar, DedupChecks::none(), &dry)
            .expect("add entry");
        record_go_verdict(&mut queue, "bar", &bar_tree, &dry);
        queue
            .mark_filed("bar", "1400001", &dry)
            .expect("mark filed");
        let gateway = FakeObsGateway::new();
        let report = run_submitter(&mut queue, &gateway, &config(Some(1)), None, &dry, false)
            .expect("submitter run");
        assert_eq!(report.direct_filed, 0);
        assert_eq!(report.direct_skipped, 0);
        assert_eq!(report.direct_cap_stopped, 1);
        assert_eq!(report.outcomes[0].outcome, "cap-stopped");
        let entry = queue
            .entries()
            .iter()
            .find(|entry| entry.package == "foo")
            .expect("entry");
        assert!(entry.pending_filing.is_some());
    }

    #[test]
    fn submitter_loops_judge_testing_by_the_token_alone() {
        // No raw testing flag rides beside the MayAct token:
        // a Testing token holds the direct filing and takes
        // the WrongDevel forward down the hold path, while a
        // DryRun token (raw testing collapsed by precedence)
        // keeps the WrongDevel diagnosis preview.
        let dry = live();
        let mut queue = test_queue();
        let tree = add_stamped_entry(&mut queue);
        queue
            .record_pending_filing("foo", submit_filing(tree), &dry)
            .expect("record filing");
        let mut gateway = FakeObsGateway::new();
        gateway.source_files = Ok(gate_files());
        gateway.file_submit = Ok(Some(("1400001".to_string(), Vec::new())));
        let cfg = config(Some(10));
        let report = run_submitter_in_scope(
            &mut queue,
            &gateway,
            &cfg,
            None,
            &dry,
            crate::live_gate::MayAct::resolve(&cfg, &dry, true),
            None,
        )
        .unwrap();
        assert_eq!(report.direct_held, 1, "{report:?}");
        assert_eq!(report.direct_filed, 0);

        for (dry_run, testing, skipped, evaluated) in
            [(live(), true, 1, 0), (DryRun::new(true), true, 0, 1)]
        {
            let mut queue = test_queue();
            let mut record = forward_record();
            record.signal_snapshot = Some(serde_json::json!({}));
            queue.reviews_mut().push(record);
            let mut gateway = forward_filing_gateway();
            gateway.devel_project = Ok(Some(("devel:languages:python".into(), "bar".into())));
            let cfg = config(Some(10));
            let report = run_submitter_in_scope(
                &mut queue,
                &gateway,
                &cfg,
                Some("default"),
                &dry_run,
                crate::live_gate::MayAct::resolve(&cfg, &dry_run, testing),
                None,
            )
            .unwrap();
            assert_eq!(report.forwards_skipped, skipped, "{report:?}");
            assert_eq!(report.forwards_evaluated, evaluated, "{report:?}");
            assert!(gateway.file_forward_payloads().is_empty());
        }
    }

    #[test]
    fn testing_run_holds_the_filing_and_files_nothing() {
        let dry = live();
        let mut queue = test_queue();
        let tree = add_stamped_entry(&mut queue);
        queue
            .record_pending_filing("foo", submit_filing(tree), &dry)
            .expect("record filing");
        let mut gateway = FakeObsGateway::new();
        gateway.source_files = Ok(gate_files());
        // The gateway would file if reached: the hold must keep the
        // run out of the filing path entirely.
        gateway.file_submit = Ok(Some(("1400001".to_string(), Vec::new())));
        let report = run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, true)
            .expect("submitter run");
        assert_eq!(report.direct_filed, 0);
        assert_eq!(report.direct_held, 1);
        assert_eq!(report.direct_skipped, 0);
        assert_eq!(report.outcomes.len(), 1);
        assert_eq!(report.outcomes[0].outcome, "held");
        assert_eq!(
            report.outcomes[0].reason,
            "testing mode: filing held for human review"
        );
        let entry = queue
            .entries()
            .iter()
            .find(|entry| entry.package == "foo")
            .expect("entry");
        assert!(entry.pending_filing.is_some());
        assert!(entry.testing);
        assert_eq!(entry.status, "pending");
        // A held filing spends none of the daily SR cap.
        assert_eq!(queue.srs_filed_today(), 0);
    }

    /// Build a testing-held entry for `foo` with a stamped filing and
    /// a clean GO verdict, and record a testing-review decision for
    /// its tree. Returns the filing's tree.
    fn add_approved_held(queue: &mut Queue, decision: &str) -> String {
        let dry = live();
        let tree = add_stamped_entry(queue);
        queue
            .record_pending_filing("foo", submit_filing(tree.clone()), &dry)
            .expect("record filing");
        queue
            .mark_testing_for("foo", "", &dry)
            .expect("mark testing");
        let fingerprint = queue
            .find("foo")
            .unwrap()
            .testing_review_fingerprint()
            .expect("filing present");
        queue
            .record_handoff_decision(
                "foo",
                HandoffDecision::new(&fingerprint, decision, "tom", None, None),
                &dry,
            )
            .expect("record decision");
        tree
    }

    #[test]
    fn testing_approved_filing_files_in_testing_mode() {
        // Approve arm: the submitter files the held filing in a
        // testing run — no worker re-run — once the stamp still
        // proves the tree.
        let dry = live();
        let mut queue = test_queue();
        let _tree = add_approved_held(&mut queue, "approve");
        let mut gateway = FakeObsGateway::new();
        gateway.source_files = Ok(gate_files());
        gateway.file_submit = Ok(Some(("1400001".to_string(), Vec::new())));
        let report = run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, true)
            .expect("submitter run");
        assert_eq!(report.direct_filed, 1);
        assert_eq!(report.direct_held, 0);
        assert_eq!(report.outcomes.len(), 1);
        assert_eq!(report.outcomes[0].outcome, "filed");
        let entry = queue
            .entries()
            .iter()
            .find(|entry| entry.package == "foo")
            .expect("entry");
        assert_eq!(entry.status, "done");
        assert_eq!(entry.sr_id.as_deref(), Some("1400001"));
        assert!(entry.pending_filing.is_none());
    }

    #[test]
    fn testing_graduated_filing_with_declined_tree_stays_held() {
        // HIGH 2 (plusky round 1): graduation never overrides an
        // explicit NO on the current tree. The entry graduates
        // through the real path (clean GO, approve, graduation
        // decision), then a decline answers the same held filing:
        // the decline resets the streak but does not revoke
        // graduation — and the filing stays held anyway, because
        // the human just refused this tree.
        let dry = live();
        let mut queue = test_queue();
        let tree = add_stamped_entry(&mut queue);
        queue
            .record_pending_filing("foo", submit_filing(tree.clone()), &dry)
            .expect("record filing");
        queue
            .mark_testing_for("foo", "", &dry)
            .expect("mark testing");
        let fingerprint = queue
            .find("foo")
            .unwrap()
            .testing_review_fingerprint()
            .expect("filing present");
        queue
            .record_handoff_decision(
                "foo",
                HandoffDecision::new(&fingerprint, "approve", "tom", None, None),
                &dry,
            )
            .expect("approve records");
        assert_eq!(queue.find("foo").unwrap().testing_graduation_streak, 1);
        let graduation = queue.find("foo").unwrap().testing_graduation_fingerprint();
        queue
            .record_graduation_decision(
                "foo",
                HandoffDecision::new(&graduation, "approve", "tom", None, None),
                None,
                &dry,
            )
            .expect("graduation records");
        assert!(queue.find("foo").unwrap().testing_graduated);
        queue
            .record_handoff_decision(
                "foo",
                HandoffDecision::new(&fingerprint, "rework the bump", "tom", None, None),
                &dry,
            )
            .expect("decline records");
        let entry = queue.find("foo").unwrap();
        assert_eq!(entry.testing_graduation_streak, 0);
        assert!(!entry.testing_review_approved());
        assert!(entry.testing_review_declined());
        assert!(entry.testing_graduated);
        let mut gateway = FakeObsGateway::new();
        gateway.source_files = Ok(gate_files());
        gateway.file_submit = Ok(Some(("1400001".to_string(), Vec::new())));
        let report = run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, true)
            .expect("submitter run");
        assert_eq!(report.direct_filed, 0);
        assert_eq!(report.direct_held, 1);
        assert_eq!(report.outcomes.len(), 1);
        assert_eq!(report.outcomes[0].outcome, "held");
        assert_eq!(queue.srs_filed_today(), 0);
    }

    #[test]
    fn testing_graduated_filing_with_declined_new_tree_stays_held() {
        // HIGH 2, plusky's scenario: graduate on old trees, a new
        // tree T2 is held, the human declines T2 — the next cycle
        // must hold T2, not file it live on graduation alone.
        let dry = live();
        let mut queue = test_queue();
        let tree = add_stamped_entry(&mut queue);
        queue
            .record_pending_filing("foo", submit_filing(tree.clone()), &dry)
            .expect("record filing");
        queue
            .mark_testing_for("foo", "", &dry)
            .expect("mark testing");
        let fingerprint = queue
            .find("foo")
            .unwrap()
            .testing_review_fingerprint()
            .expect("filing present");
        queue
            .record_handoff_decision(
                "foo",
                HandoffDecision::new(&fingerprint, "approve", "tom", None, None),
                &dry,
            )
            .expect("approve records");
        assert_eq!(queue.find("foo").unwrap().testing_graduation_streak, 1);
        let graduation = queue.find("foo").unwrap().testing_graduation_fingerprint();
        queue
            .record_graduation_decision(
                "foo",
                HandoffDecision::new(&graduation, "approve", "tom", None, None),
                None,
                &dry,
            )
            .expect("graduation records");
        assert!(queue.find("foo").unwrap().testing_graduated);
        // A new tree arrives and is held; the human declines it.
        let tree2 = "c".repeat(64);
        queue
            .record_pending_filing("foo", submit_filing(tree2), &dry)
            .expect("record new filing");
        queue
            .mark_testing_for("foo", "", &dry)
            .expect("mark testing");
        let fingerprint2 = queue
            .find("foo")
            .unwrap()
            .testing_review_fingerprint()
            .expect("filing present");
        queue
            .record_handoff_decision(
                "foo",
                HandoffDecision::new(&fingerprint2, "rework the bump", "tom", None, None),
                &dry,
            )
            .expect("decline records");
        assert!(queue.find("foo").unwrap().testing_review_declined());
        let mut gateway = FakeObsGateway::new();
        gateway.source_files = Ok(gate_files());
        gateway.file_submit = Ok(Some(("1400001".to_string(), Vec::new())));
        let report = run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, true)
            .expect("submitter run");
        assert_eq!(report.direct_filed, 0);
        assert_eq!(report.direct_held, 1);
        assert_eq!(report.outcomes.len(), 1);
        assert_eq!(report.outcomes[0].outcome, "held");
        assert_eq!(queue.srs_filed_today(), 0);
    }

    #[test]
    fn testing_graduated_filing_files_without_decline() {
        // The graduation exemption still releases an unreviewed
        // tree: a graduated package whose held filing carries no
        // decision files live in a testing run. The state is
        // reached through the real path — graduate, then a refresh
        // for a new update drops the review decision and the
        // filing but keeps the graduation, and the same stamped
        // filing is recorded again as the new update's work.
        let dry = live();
        let mut queue = test_queue();
        let tree = add_stamped_entry(&mut queue);
        queue
            .record_pending_filing("foo", submit_filing(tree.clone()), &dry)
            .expect("record filing");
        queue
            .mark_testing_for("foo", "", &dry)
            .expect("mark testing");
        let fingerprint = queue
            .find("foo")
            .unwrap()
            .testing_review_fingerprint()
            .expect("filing present");
        queue
            .record_handoff_decision(
                "foo",
                HandoffDecision::new(&fingerprint, "approve", "tom", None, None),
                &dry,
            )
            .expect("approve records");
        assert_eq!(queue.find("foo").unwrap().testing_graduation_streak, 1);
        let graduation = queue.find("foo").unwrap().testing_graduation_fingerprint();
        queue
            .record_graduation_decision(
                "foo",
                HandoffDecision::new(&graduation, "approve", "tom", None, None),
                None,
                &dry,
            )
            .expect("graduation records");
        assert!(queue.find("foo").unwrap().testing_graduated);
        queue
            .escalate_with_handoff("foo", "build failure needs judgment", None, &dry)
            .expect("escalate");
        let refreshed = queue
            .add(
                QueueEntry::new(
                    "foo",
                    "2.0",
                    "2.1",
                    "repology",
                    &Target::Factory,
                    crate::queue::UpdateKind::Routine,
                ),
                DedupChecks::none(),
                &dry,
            )
            .unwrap()
            .unwrap();
        assert!(refreshed.testing_graduated);
        assert!(refreshed.handoff_decision.is_none());
        assert!(refreshed.pending_filing.is_none());
        queue
            .record_pending_filing("foo", submit_filing(tree.clone()), &dry)
            .expect("record filing");
        queue
            .mark_testing_for("foo", "", &dry)
            .expect("mark testing");
        assert!(!queue.find("foo").unwrap().testing_review_approved());
        assert!(!queue.find("foo").unwrap().testing_review_declined());
        let mut gateway = FakeObsGateway::new();
        gateway.source_files = Ok(gate_files());
        gateway.file_submit = Ok(Some(("1400001".to_string(), Vec::new())));
        let report = run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, true)
            .expect("submitter run");
        assert_eq!(report.direct_filed, 1);
        assert_eq!(report.direct_held, 0);
        assert_eq!(queue.srs_filed_today(), 1);
    }

    #[test]
    fn testing_approved_filing_with_moved_tree_goes_stale() {
        // Moved-tree refusal: the approval answers the recorded
        // tree, so a branch tree that no longer hashes to it drops
        // the filing — the worker rebuilds it next cycle.
        let dry = live();
        let mut queue = test_queue();
        let _tree = add_approved_held(&mut queue, "approve");
        let mut gateway = FakeObsGateway::new();
        gateway.source_files = Ok(BTreeMap::from([
            (
                "foo.spec".to_string(),
                "098f6bcd4621d373cade4e832627b4f6".to_string(),
            ),
            (
                "foo.changes".to_string(),
                "d41d8cd98f00b204e9800998ecf8427e".to_string(),
            ),
        ]));
        gateway.file_submit = Ok(Some(("1400001".to_string(), Vec::new())));
        let report = run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, true)
            .expect("submitter run");
        assert_eq!(report.direct_filed, 0);
        assert_eq!(report.direct_skipped, 1);
        assert_eq!(report.outcomes.len(), 1);
        assert_eq!(report.outcomes[0].outcome, "skipped");
        let entry = queue
            .entries()
            .iter()
            .find(|entry| entry.package == "foo")
            .expect("entry");
        assert!(entry.pending_filing.is_none());
        assert_eq!(entry.status, "pending");
    }

    #[test]
    fn testing_declined_filing_stays_held() {
        // A decline is feedback, never a release: the filing stays
        // held for the worker's rework.
        let dry = live();
        let mut queue = test_queue();
        let _tree = add_approved_held(&mut queue, "rework the bump: version is wrong");
        let mut gateway = FakeObsGateway::new();
        gateway.source_files = Ok(gate_files());
        gateway.file_submit = Ok(Some(("1400001".to_string(), Vec::new())));
        let report = run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, true)
            .expect("submitter run");
        assert_eq!(report.direct_filed, 0);
        assert_eq!(report.direct_held, 1);
        assert_eq!(report.outcomes.len(), 1);
        assert_eq!(report.outcomes[0].outcome, "held");
        let entry = queue
            .entries()
            .iter()
            .find(|entry| entry.package == "foo")
            .expect("entry");
        assert!(entry.pending_filing.is_some());
        assert!(entry.testing);
        assert_eq!(entry.status, "pending");
    }

    #[test]
    fn testing_approval_for_another_tree_stays_held() {
        // An approval fingerprinted for another tree approves
        // nothing: the worker rebuilt the filing for a new tree
        // after the review, so the old approval releases nothing
        // and the new filing stays held.
        let dry = live();
        let mut queue = test_queue();
        let _tree = add_approved_held(&mut queue, "approve");
        queue
            .record_pending_filing("foo", submit_filing("1".repeat(64)), &dry)
            .expect("record rebuilt filing");
        let mut gateway = FakeObsGateway::new();
        gateway.source_files = Ok(gate_files());
        gateway.file_submit = Ok(Some(("1400001".to_string(), Vec::new())));
        let report = run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, true)
            .expect("submitter run");
        assert_eq!(report.direct_filed, 0);
        assert_eq!(report.direct_held, 1);
        assert_eq!(report.outcomes.len(), 1);
        assert_eq!(report.outcomes[0].outcome, "held");
        let entry = queue
            .entries()
            .iter()
            .find(|entry| entry.package == "foo")
            .expect("entry");
        assert!(entry.pending_filing.is_some());
        assert!(entry.testing);
    }

    #[test]
    fn testing_hold_does_not_consume_the_daily_cap() {
        // Cap spent (one SR filed today against a cap of 1): a
        // live run would stop at the cap and keep the filing. The
        // testing hold runs first and never touches it, so the
        // filed-today count stays at the one earlier filing.
        let _clock = crate::observer::PinnedToday::pin();
        let dry = live();
        let mut queue = test_queue();
        let tree = add_stamped_entry(&mut queue);
        queue
            .record_pending_filing("foo", submit_filing(tree), &dry)
            .expect("record filing");
        let bar = stamped_entry_for("bar");
        let bar_tree = bar.gate_stamp.as_ref().unwrap().tree.clone();
        queue
            .add(bar, DedupChecks::none(), &dry)
            .expect("add entry");
        record_go_verdict(&mut queue, "bar", &bar_tree, &dry);
        queue
            .mark_filed("bar", "1400001", &dry)
            .expect("mark filed");
        let gateway = FakeObsGateway::new();
        let report = run_submitter(&mut queue, &gateway, &config(Some(1)), None, &dry, true)
            .expect("submitter run");
        assert_eq!(report.direct_filed, 0);
        assert_eq!(report.direct_held, 1);
        assert_eq!(report.direct_skipped, 0);
        let entry = queue
            .entries()
            .iter()
            .find(|entry| entry.package == "foo")
            .expect("entry");
        assert!(entry.pending_filing.is_some());
        assert!(entry.testing);
        assert_eq!(queue.srs_filed_today(), 1);
    }

    #[test]
    fn testing_run_holds_forward_evaluations() {
        let dry = live();
        let mut queue = test_queue();
        // A DUE record: the hold must leave the verdict and the
        // retry untouched — the record is re-evaluated live.
        let mut record = forward_record();
        record.forward_verdict = Some("DUE".to_string());
        // The hold needs a forward fingerprint: give the record a
        // snapshot, or the hold is refused and the candidate is
        // escalated instead.
        record.signal_snapshot = Some(serde_json::json!({}));
        queue.reviews_mut().push(record);
        let mut gateway = forward_gateway();
        gateway.file_forward = Ok(Some(("1400001".to_string(), Vec::new())));
        let report = run_submitter(
            &mut queue,
            &gateway,
            &config(Some(10)),
            Some("default"),
            &dry,
            true,
        )
        .expect("submitter run");
        assert_eq!(report.forwards_evaluated, 0);
        assert_eq!(report.forwards_filed, 0);
        // The held evaluation is counted and recorded per record:
        // a testing run must not swallow it into a silent return.
        assert_eq!(report.forwards_held, 1);
        assert_eq!(report.outcomes.len(), 1);
        assert_eq!(report.outcomes[0].package, "foo");
        assert_eq!(report.outcomes[0].outcome, "held");
        assert_eq!(
            report.outcomes[0].reason,
            "testing mode: forward held for human review"
        );
        assert!(report.outcomes[0].forward);
        let record = queue
            .reviews()
            .iter()
            .find(|record| record.reference == "obs:1001")
            .expect("record");
        // The record stays DUE for the next cycle: evaluation waits
        // with it instead of filing in testing mode.
        assert_eq!(record.status, "open");
        assert!(!record.self_filed);
        // The hold landed on the record: the report and the record
        // agree the forward is held.
        assert!(record.testing_held);
        // The verdict and the retry survive the hold untouched:
        // stamping or deferring here would break the live run's
        // held-then-live path.
        assert_eq!(record.forward_verdict.as_deref(), Some("DUE"));
        assert!(record.submitter_retry_after.is_none());
    }

    #[test]
    fn testing_run_escalates_forward_without_a_fingerprint() {
        // A refused testing hold is not a held forward — a
        // record with no forward fingerprint takes no hold, so the
        // candidate is escalated, naming the missing fingerprint,
        // instead of counted held and then filed unreviewed on the
        // next live run.
        let dry = live();
        let mut queue = test_queue();
        let mut record = forward_record();
        record.forward_verdict = Some("DUE".to_string());
        queue.reviews_mut().push(record);
        let mut gateway = forward_gateway();
        gateway.file_forward = Ok(Some(("1400001".to_string(), Vec::new())));
        let report = run_submitter(
            &mut queue,
            &gateway,
            &config(Some(10)),
            Some("default"),
            &dry,
            true,
        )
        .expect("submitter run");
        assert_eq!(report.forwards_evaluated, 0);
        assert_eq!(report.forwards_filed, 0);
        assert_eq!(report.forwards_held, 0);
        assert_eq!(report.escalated, 1);
        assert_eq!(report.outcomes.len(), 1);
        assert_eq!(report.outcomes[0].package, "foo");
        assert_eq!(report.outcomes[0].outcome, "escalated");
        assert!(
            report.outcomes[0].reason.contains("no forward fingerprint"),
            "{}",
            report.outcomes[0].reason
        );
        assert!(report.outcomes[0].forward);
        let record = queue
            .reviews()
            .iter()
            .find(|record| record.reference == "obs:1001")
            .expect("record");
        assert!(!record.testing_held);
        // The refusal is recorded on the record, so the
        // next live run withholds the forward — see the test below.
        assert!(record.testing_hold_refused);
        assert_eq!(record.forward_verdict.as_deref(), Some("DUE"));
    }

    #[test]
    fn escalated_fingerprintless_forward_stays_held_on_the_next_live_run() {
        // The escalation is durable — the testing run
        // records the refusal on the record, so the next live run
        // withholds the fingerprint-less forward instead of filing
        // it unreviewed on gate ELIGIBLE alone.
        let dry = live();
        let mut queue = test_queue();
        let mut record = forward_record();
        record.forward_verdict = Some("DUE".to_string());
        queue.reviews_mut().push(record);
        let mut gateway = forward_gateway();
        gateway.file_forward = Ok(Some(("1400001".to_string(), Vec::new())));
        let report = run_submitter(
            &mut queue,
            &gateway,
            &config(Some(10)),
            Some("default"),
            &dry,
            true,
        )
        .expect("submitter run");
        assert_eq!(report.escalated, 1);
        assert_eq!(report.forwards_filed, 0);
        let record = queue
            .reviews()
            .iter()
            .find(|record| record.reference == "obs:1001")
            .expect("record");
        assert!(record.testing_hold_refused);
        // The next live run: the same forward, a gateway that would
        // file it — the refusal withholds it instead.
        let gateway = forward_filing_gateway();
        let report = run_submitter(
            &mut queue,
            &gateway,
            &config(Some(10)),
            Some("default"),
            &dry,
            false,
        )
        .expect("submitter run");
        assert_eq!(report.forwards_filed, 0);
        assert_eq!(report.forwards_held, 1);
        assert_eq!(report.outcomes.len(), 1);
        assert_eq!(report.outcomes[0].outcome, "held");
        assert!(report.outcomes[0].forward);
    }

    #[test]
    fn deferred_forward_waits_for_repository_and_pass_membership() {
        let mut queue = test_queue();
        let mut record = forward_record();
        record.forward_verdict = Some("DUE".into());
        queue.reviews_mut().push(record.clone());
        let mut gateway = forward_filing_gateway();
        gateway.devel_project = Ok(Some(("other".into(), "foo".into())));
        let mut cfg = config(Some(10));
        let repository = "devel:languages:python/foo";
        let names = std::collections::BTreeSet::from(["bar".to_string()]);
        let empty = std::collections::BTreeSet::new();
        for (selector, excluded, membership) in [
            ("other/foo", false, None),
            ("foo", true, None),
            (repository, true, None),
            (repository, false, Some(&names)),
            (repository, false, Some(&empty)),
        ] {
            cfg.packages = vec![selector.into()];
            cfg.exclusions = if excluded { vec!["foo".into()] } else { vec![] };
            let report = run_submitter_in_scope(
                &mut queue,
                &gateway,
                &cfg,
                Some("default"),
                &live(),
                crate::live_gate::MayAct::resolve(&cfg, &live(), false),
                membership,
            )
            .unwrap();
            assert_eq!(report.forwards_filed, 0);
            assert_eq!(report.forwards_evaluated, 0);
            assert_eq!(report.forwards_skipped, 1);
            assert_eq!(queue.reviews(), std::slice::from_ref(&record));
        }
        let names = std::collections::BTreeSet::from(["foo".to_string()]);
        gateway.devel_project = Ok(Some(("devel:languages:python".into(), "foo".into())));
        let report = run_submitter_in_scope(
            &mut queue,
            &gateway,
            &cfg,
            Some("default"),
            &live(),
            crate::live_gate::MayAct::resolve(&cfg, &live(), false),
            Some(&names),
        )
        .unwrap();
        assert_eq!(report.forwards_filed, 1);
    }

    #[test]
    fn same_name_forward_rejects_another_package_in_the_same_project() {
        let mut queue = test_queue();
        let record = forward_record();
        queue.reviews_mut().push(record.clone());
        let mut cfg = config(Some(10));
        cfg.packages = vec!["foo".into()];
        let mut gateway = forward_filing_gateway();
        gateway.devel_project = Ok(Some(("devel:languages:python".into(), "bar".into())));
        let report =
            run_submitter(&mut queue, &gateway, &cfg, Some("default"), &live(), false).unwrap();
        assert!(gateway.file_forward_payloads.borrow().is_empty());
        assert_eq!(report.forwards_evaluated, 0);
        assert_eq!(queue.reviews(), &[record]);
    }

    #[test]
    fn same_name_forward_rechecks_mapping_after_selection() {
        for mapping in [
            Some(("devel:languages:python".into(), "bar".into())),
            Some(("other".into(), "foo".into())),
            None,
        ] {
            let mut queue = test_queue();
            let mut record = forward_record();
            record.forward_verdict = Some("DUE".into());
            queue.reviews_mut().push(record);
            let mut gateway = forward_filing_gateway();
            gateway
                .devel_project_staged
                .borrow_mut()
                .push_back(Some(("devel:languages:python".into(), "foo".into())));
            gateway.devel_project = Ok(mapping);
            let report = run_submitter(
                &mut queue,
                &gateway,
                &config(Some(10)),
                Some("default"),
                &live(),
                false,
            )
            .unwrap();
            assert!(gateway.file_forward_payloads.borrow().is_empty());
            assert_eq!(report.forwards_evaluated, 1);
            assert_eq!(queue.reviews()[0].forward_verdict.as_deref(), Some("DUE"));
            assert!(!queue.reviews()[0].self_filed);
        }
    }

    #[test]
    fn renamed_forward_without_queue_entry_requires_exact_devel_mapping() {
        let mut queue = test_queue();
        queue.reviews_mut().push(forward_record());
        let mut cfg = config(Some(10));
        cfg.packages = vec!["factory-name".into()];
        let names = std::collections::BTreeSet::from(["factory-name".to_string()]);
        let mut gateway = forward_filing_gateway();
        gateway.devel_project = Ok(None);
        gateway.source_file_by_key.remove(&(
            FACTORY_PROJECT.into(),
            "foo".into(),
            "foo.spec".into(),
        ));
        gateway.source_file_by_key.insert(
            (
                FACTORY_PROJECT.into(),
                "factory-name".into(),
                "factory-name.spec".into(),
            ),
            "Name: factory-name\nVersion: 1.9\n".into(),
        );
        for (project, package, filed) in [
            ("other", "foo", 0),
            ("devel:languages:python", "other", 0),
            ("devel:languages:python", "foo", 1),
        ] {
            gateway
                .devel_project_by_key
                .insert("factory-name".into(), (project.into(), package.into()));
            let report = run_submitter_in_scope(
                &mut queue,
                &gateway,
                &cfg,
                Some("default"),
                &live(),
                crate::live_gate::MayAct::resolve(&cfg, &live(), false),
                Some(&names),
            )
            .unwrap();
            assert_eq!(report.forwards_filed, filed);
        }
        let payloads = gateway.file_forward_payloads.borrow();
        assert_eq!(payloads.len(), 1);
        let payload = &payloads[0];
        assert_eq!(
            (payload.source_project(), payload.source_package()),
            ("devel:languages:python", "foo")
        );
        assert_eq!(
            (payload.target_project(), payload.target_package()),
            ("openSUSE:Factory", "factory-name")
        );
    }

    #[test]
    fn missing_client_preserves_renamed_forward_refusal_across_graduation() {
        let dir = crate::test_support::test_tempdir().unwrap();
        let path = dir.path().join("queue.json");
        let path = path.to_str().unwrap();
        let mut queue = Queue::open(path).unwrap();
        let mut record = forward_record();
        record.instance = "production".into();
        record.forward_factory_package = Some("old-alias".into());
        record.forward_verdict = Some("DUE".into());
        record.signal_snapshot = Some(serde_json::json!({}));
        queue.reviews_mut().push(record);
        let mut client = forward_filing_gateway();
        client.devel_project = Ok(None);
        client.devel_project_by_key.insert(
            "factory-alias".into(),
            ("devel:languages:python".into(), "foo".into()),
        );
        client.source_file_by_key.insert(
            (
                FACTORY_PROJECT.into(),
                "factory-alias".into(),
                "factory-alias.spec".into(),
            ),
            "Name: factory-alias\nVersion: 1.9\n".into(),
        );
        let mut gateway = FakeObsGateway::new();
        gateway.by_instance.insert("production".into(), client);
        let mut cfg = config(Some(10));
        let report =
            run_submitter(&mut queue, &gateway, &cfg, Some("default"), &live(), true).unwrap();
        assert_eq!(report.forwards_held, 1);
        let fingerprint = queue.reviews()[0].testing_review_fingerprint().unwrap();
        let refusal = HandoffDecision::new(&fingerprint, "rework", "tom", None, None);
        queue
            .record_handoff_decision("factory-alias", refusal.clone(), &live())
            .unwrap();
        queue.save(&live()).unwrap();
        drop(queue);

        let client = gateway.by_instance.remove("production").unwrap();
        let mut queue = Queue::open(path).unwrap();
        assert!(queue.reviews()[0].testing_review_declined());
        assert_eq!(
            queue.reviews()[0].forward_factory_package.as_deref(),
            Some("old-alias")
        );
        cfg.exclusions.push("factory-alias".into());
        let excluded =
            run_submitter(&mut queue, &gateway, &cfg, Some("default"), &live(), false).unwrap();
        assert_eq!(excluded.escalated, 0);
        cfg.exclusions.clear();
        for testing in [false, true] {
            let missing = run_submitter(
                &mut queue,
                &gateway,
                &cfg,
                Some("default"),
                &live(),
                testing,
            )
            .unwrap();
            assert_eq!(missing.escalated, 0);
            assert_eq!(missing.forwards_evaluated, 0);
            assert_eq!(missing.forwards_skipped, 1);
            assert_eq!(missing.skipped_by_forge.get("obs/production"), Some(&1));
            assert_eq!(missing.outcomes.len(), 1);
            assert_eq!(missing.outcomes[0].outcome, "skipped");
            assert!(missing.outcomes[0].reason.contains("no OBS client"));
            assert!(queue.reviews()[0].escalation_reason.is_none());
            assert!(queue.reviews()[0].forward_withheld());
        }
        queue.save(&live()).unwrap();
        drop(queue);

        let mut queue = Queue::open(path).unwrap();
        let record = &queue.reviews()[0];
        assert_eq!(
            record.testing_factory_package.as_deref(),
            Some("factory-alias")
        );
        assert_eq!(record.testing_review_decision.as_ref(), Some(&refusal));
        assert!(gateway.file_forward_payloads.borrow().is_empty());
        gateway.by_instance.insert("production".into(), client);
        let mut entry = stamped_entry_for("factory-alias");
        entry.instance = "production".into();
        entry.testing_graduated = true;
        queue.add(entry, DedupChecks::none(), &live()).unwrap();
        for testing in [true, false] {
            let report = run_submitter(
                &mut queue,
                &gateway,
                &cfg,
                Some("default"),
                &live(),
                testing,
            )
            .unwrap();
            assert_eq!(report.forwards_held, 1);
            assert_eq!(report.forwards_filed, 0);
            assert!(queue.reviews()[0].testing_review_declined());
            assert_eq!(
                queue.reviews()[0].testing_review_decision.as_ref(),
                Some(&refusal)
            );
            assert!(
                gateway.by_instance["production"]
                    .file_forward_payloads
                    .borrow()
                    .is_empty()
            );
        }
    }

    #[test]
    fn filing_another_alias_preserves_a_decline_until_the_binding_changes() {
        for (testing, new_binding) in [(false, false), (true, false), (false, true)] {
            let dir = crate::test_support::test_tempdir().unwrap();
            let path = dir.path().join("queue.json");
            let path = path.to_str().unwrap();
            let mut queue = Queue::open(path).unwrap();
            let mut record = forward_record();
            record.signal_snapshot = Some(serde_json::json!({}));
            queue.reviews_mut().push(record);
            let mut cfg = config(Some(10));
            cfg.watch_all_packages = true;
            let mut gateway = forward_filing_gateway();
            gateway.devel_project = Ok(None);
            let select = |gateway: &mut FakeObsGateway, alias: &str| {
                gateway.devel_project_by_key.clear();
                gateway.devel_project_by_key.insert(
                    alias.into(),
                    ("devel:languages:python".into(), "foo".into()),
                );
                gateway.source_file_by_key.insert(
                    (
                        FACTORY_PROJECT.into(),
                        alias.into(),
                        format!("{alias}.spec"),
                    ),
                    format!("Name: {alias}\nVersion: 1.9\n"),
                );
            };
            select(&mut gateway, "alias-a");
            let report =
                run_submitter(&mut queue, &gateway, &cfg, Some("default"), &live(), true).unwrap();
            assert_eq!(report.forwards_held, 1);
            let fingerprint = queue.reviews()[0].testing_review_fingerprint().unwrap();
            let refusal = HandoffDecision::new(&fingerprint, "rework", "tom", None, None);
            queue
                .record_handoff_decision("alias-a", refusal.clone(), &live())
                .unwrap();
            for alias in ["alias-a", "alias-b"] {
                let mut entry = stamped_entry_for(alias);
                entry.testing_graduated = true;
                queue.add(entry, DedupChecks::none(), &live()).unwrap();
            }
            select(&mut gateway, "alias-b");
            let report =
                run_submitter(&mut queue, &gateway, &cfg, Some("default"), &live(), false).unwrap();
            assert_eq!(report.forwards_filed, 1);
            assert_eq!(
                gateway.file_forward_payloads()[0].target_package(),
                "alias-b"
            );
            drop(queue);

            let mut queue = Queue::open(path).unwrap();
            assert!(!queue.reviews()[0].forward_withheld());
            select(&mut gateway, "alias-a");
            let report = run_submitter(
                &mut queue,
                &gateway,
                &cfg,
                Some("default"),
                &live(),
                testing,
            )
            .unwrap();
            assert_eq!(report.forwards_evaluated, 0);
            assert_eq!(report.forwards_held, 0);
            queue.reviews_mut()[0].cooldown_until = Some(past_timestamp());
            if new_binding {
                let mut next = forward_record();
                next.binding.as_mut().unwrap().source_commit = Some("2".into());
                let mut reviews = ReviewQueue::new(&mut queue);
                reviews.upsert(next);
                save_reviews(&mut reviews, &live()).unwrap();
                let record = &mut queue.reviews_mut()[0];
                assert_eq!(
                    record.binding.as_ref().unwrap().source_commit.as_deref(),
                    Some("2")
                );
                record.verdict_role = "own-change".into();
                record.signal_snapshot = Some(serde_json::json!({}));
            }
            queue.save(&live()).unwrap();
            drop(queue);
            let mut queue = Queue::open(path).unwrap();
            if !new_binding {
                let before = queue.reviews()[0].clone();
                let plan = run_submitter(
                    &mut queue,
                    &gateway,
                    &cfg,
                    Some("default"),
                    &DryRun::new(true),
                    testing,
                )
                .unwrap();
                assert_eq!(plan.forwards_held, 1);
                assert_eq!(queue.reviews()[0], before);
            }
            let report = run_submitter(
                &mut queue,
                &gateway,
                &cfg,
                Some("default"),
                &live(),
                testing,
            )
            .unwrap();
            if new_binding {
                assert_eq!(report.forwards_filed, 1, "{:?}", report.outcomes);
                assert_eq!(
                    gateway.file_forward_payloads()[1].target_package(),
                    "alias-a"
                );
            } else {
                assert_eq!(report.forwards_held, 1, "{:?}", report.outcomes);
                assert_eq!(gateway.file_forward_payloads().len(), 1);
                drop(queue);
                let queue = Queue::open(path).unwrap();
                let record = &queue.reviews()[0];
                assert!(record.testing_review_declined());
                assert_eq!(record.testing_review_decision.as_ref(), Some(&refusal));
                assert!(record.answers_forward_decision("alias-a", &fingerprint));
            }
        }
    }

    #[test]
    fn restored_destination_keeps_its_refusal_after_another_alias_was_held() {
        let dir = crate::test_support::test_tempdir().unwrap();
        let path = dir.path().join("queue.json");
        let path = path.to_str().unwrap();
        let mut queue = Queue::open(path).unwrap();
        let mut record = forward_record();
        record.signal_snapshot = Some(serde_json::json!({}));
        queue.reviews_mut().push(record);
        let mut gateway = forward_filing_gateway();
        gateway.devel_project = Ok(None);
        let mut cfg = config(Some(10));
        cfg.watch_all_packages = true;
        let mut refusals = BTreeMap::new();
        for (alias, decline) in [
            ("alias-a", true),
            ("alias-b", false),
            ("alias-a", false),
            ("alias-b", true),
            ("alias-a", false),
            ("alias-b", false),
        ] {
            gateway.devel_project_by_key.clear();
            gateway.devel_project_by_key.insert(
                alias.into(),
                ("devel:languages:python".into(), "foo".into()),
            );
            gateway.source_file_by_key.insert(
                (
                    FACTORY_PROJECT.into(),
                    alias.into(),
                    format!("{alias}.spec"),
                ),
                format!("Name: {alias}\nVersion: 1.9\n"),
            );
            let report = run_submitter(
                &mut queue,
                &gateway,
                &cfg,
                Some("default"),
                &live(),
                refusals.is_empty(),
            )
            .unwrap();
            assert_eq!(report.forwards_held, 1, "{alias}: {:?}", report.outcomes);
            assert!(gateway.file_forward_payloads().is_empty());
            let record = &queue.reviews()[0];
            assert_eq!(record.forward_package(), Some(alias));
            assert_eq!(
                record.testing_review_declined(),
                refusals.contains_key(alias)
            );
            assert_eq!(record.testing_review_decision.as_ref(), refusals.get(alias));
            if decline {
                let fingerprint = record.testing_review_fingerprint().unwrap();
                let refusal = HandoffDecision::new(&fingerprint, "rework", "tom", None, None);
                queue
                    .record_handoff_decision(alias, refusal.clone(), &live())
                    .unwrap();
                refusals.insert(alias, refusal);
                let mut entry = stamped_entry_for(alias);
                entry.testing_graduated = true;
                queue.add(entry, DedupChecks::none(), &live()).unwrap();
            }
            queue.save(&live()).unwrap();
            drop(queue);
            queue = Queue::open(path).unwrap();
        }
    }

    #[test]
    fn renamed_forward_hold_follows_factory_identity_and_invalidates_drift() {
        let dir = crate::test_support::test_tempdir().unwrap();
        let path = dir.path().join("queue.json");
        let path = path.to_str().unwrap();
        let mut queue = Queue::open(path).unwrap();
        let mut entry = stamped_entry();
        entry.testing_graduated = true;
        queue.add(entry, DedupChecks::none(), &live()).unwrap();
        let mut record = forward_record();
        record.signal_snapshot = Some(serde_json::json!({}));
        queue.reviews_mut().push(record);
        let mut cfg = config(Some(10));
        cfg.packages = vec!["alias-a".into()];
        let mut gateway = forward_filing_gateway();
        gateway.devel_project = Ok(None);
        let source = ("devel:languages:python".into(), "foo".into());
        gateway
            .devel_project_by_key
            .insert("alias-a".into(), source.clone());
        let report =
            run_submitter(&mut queue, &gateway, &cfg, Some("default"), &live(), true).unwrap();
        assert_eq!(report.forwards_held, 1);
        let record = &mut queue.reviews_mut()[0];
        assert_eq!(record.forward_package(), Some("alias-a"));
        let fingerprint = record.testing_review_fingerprint().unwrap();
        record.testing_review_decision = Some(HandoffDecision::new(
            &fingerprint,
            "approve",
            "tom",
            None,
            None,
        ));
        assert!(record.testing_review_approved());
        queue.save(&live()).unwrap();
        drop(queue);
        let mut queue = Queue::open(path).unwrap();
        assert!(queue.reviews()[0].testing_review_approved());
        gateway.devel_project_by_key.clear();
        gateway
            .devel_project_by_key
            .insert("alias-b".into(), source);
        cfg.packages = vec!["alias-b".into()];
        let report =
            run_submitter(&mut queue, &gateway, &cfg, Some("default"), &live(), false).unwrap();
        assert_eq!(report.forwards_held, 1);
        assert_eq!(report.forwards_evaluated, 0);
        drop(queue);
        let queue = Queue::open(path).unwrap();
        let record = &queue.reviews()[0];
        assert_eq!(record.forward_package(), Some("alias-b"));
        assert!(!record.testing_review_approved());
        assert!(!record.answers_forward_decision("alias-b", &fingerprint));
        assert!(gateway.file_forward_payloads.borrow().is_empty());
    }

    #[test]
    fn large_membership_does_not_probe_unrelated_factory_packages() {
        let mut queue = test_queue();
        queue.reviews_mut().push(forward_record());
        let mut gateway = forward_filing_gateway();
        gateway.devel_project = Err(GeectlError::new(ErrorKind::ServerError, "unrelated"));
        gateway.devel_project_by_key.insert(
            "foo".into(),
            ("devel:languages:python".into(), "foo".into()),
        );
        let mut names: std::collections::BTreeSet<_> =
            (0..10000).map(|i| format!("other-{i}")).collect();
        names.insert("foo".into());
        let report = run_submitter_in_scope(
            &mut queue,
            &gateway,
            &config(Some(10)),
            Some("default"),
            &live(),
            crate::live_gate::MayAct::resolve(&config(Some(10)), &live(), false),
            Some(&names),
        )
        .unwrap();
        assert_eq!(report.forwards_filed, 1);
        let probes = gateway.devel_project_calls.borrow();
        assert!(probes.len() <= 3);
        assert!(probes.iter().all(|name| name == "foo"));
    }

    #[test]
    fn filtered_factory_destination_never_redirects_to_the_devel_name() {
        let restricted = std::collections::BTreeSet::from(["foo".to_string()]);
        for (exclude, explicit, membership) in [
            (true, false, None),
            (false, false, Some(&restricted)),
            (false, true, None),
        ] {
            for primary in [
                Ok(None),
                Err(GeectlError::new(ErrorKind::NotFound, "404")),
                Ok(Some(("devel:languages:python".into(), "foo".into()))),
            ] {
                let mut queue = test_queue();
                let record = forward_record();
                queue.reviews_mut().push(record.clone());
                let mut cfg = config(Some(10));
                cfg.watch_all_packages = true;
                if exclude {
                    cfg.exclusions = vec!["factory-name".into()];
                }
                if explicit {
                    cfg.packages = vec!["foo".into()];
                }
                let mut gateway = forward_filing_gateway();
                gateway.devel_project = primary;
                gateway.devel_project_by_key.insert(
                    "factory-name".into(),
                    ("devel:languages:python".into(), "foo".into()),
                );
                let report = run_submitter_in_scope(
                    &mut queue,
                    &gateway,
                    &cfg,
                    Some("default"),
                    &live(),
                    crate::live_gate::MayAct::resolve(&cfg, &live(), false),
                    membership,
                )
                .unwrap();
                assert!(gateway.file_forward_payloads.borrow().is_empty());
                assert_eq!(report.forwards_evaluated, 0);
                assert_eq!(report.forwards_skipped, 1);
                assert_eq!(queue.reviews(), std::slice::from_ref(&record));
            }
        }
    }

    #[test]
    fn original_cannot_redirect_a_scoped_forward_to_an_excluded_target() {
        let mut queue = test_queue();
        queue.reviews_mut().push(forward_record());
        let mut gateway = forward_filing_gateway();
        let mut cfg = config(Some(10));
        cfg.exclusions.push("alias".into());
        let xml = accepted_request_xml().replace(
            "target project=\"devel:languages:python\" package=\"foo\"",
            "target project=\"openSUSE:Factory\" package=\"alias\"",
        );
        gateway.show_request = Ok(parse_request(&xml).unwrap());
        let report =
            run_submitter(&mut queue, &gateway, &cfg, Some("default"), &live(), false).unwrap();
        assert_eq!(report.forwards_skipped, 1);
        assert!(gateway.file_forward_payloads().is_empty());
        assert!(queue.reviews()[0].forward_verdict.is_none());
    }

    #[test]
    fn explicit_forward_mapping_beats_unmapped_same_name() {
        for configured in [true, false] {
            let mut queue = test_queue();
            queue.reviews_mut().push(forward_record());
            let mut cfg = config(Some(10));
            let names =
                std::collections::BTreeSet::from(["foo".to_string(), "factory-name".to_string()]);
            if configured {
                cfg.packages = names.iter().cloned().collect();
            }
            let mut gateway = forward_filing_gateway();
            gateway.devel_project = Ok(None);
            gateway.devel_project_by_key.insert(
                "factory-name".into(),
                ("devel:languages:python".into(), "foo".into()),
            );
            gateway.source_file_by_key.insert(
                (
                    FACTORY_PROJECT.into(),
                    "factory-name".into(),
                    "factory-name.spec".into(),
                ),
                "Name: factory-name\nVersion: 1.9\n".into(),
            );
            run_submitter_in_scope(
                &mut queue,
                &gateway,
                &cfg,
                Some("default"),
                &live(),
                crate::live_gate::MayAct::resolve(&cfg, &live(), false),
                (!configured).then_some(&names),
            )
            .unwrap();
            let payloads = gateway.file_forward_payloads.borrow();
            assert_eq!(payloads.len(), 1);
            assert_eq!(payloads[0].source_package(), "foo");
            assert_eq!(payloads[0].target_package(), "factory-name");
        }
    }

    #[test]
    fn later_mapping_auth_failure_preserves_testing_holds_across_restart() {
        let dir = crate::test_support::test_tempdir().unwrap();
        let path = dir.path().join("queue.json");
        let path = path.to_str().unwrap();
        let mut queue = Queue::open(path).unwrap();
        for instance in ["default", "second"] {
            let mut record = forward_record();
            record.instance = instance.into();
            record.signal_snapshot = Some(serde_json::json!({}));
            queue.reviews_mut().push(record);
        }
        queue.save(&live()).unwrap();
        let mut gateway = FakeObsGateway::new();
        gateway
            .by_instance
            .insert("default".into(), forward_filing_gateway());
        let mut rejected = forward_filing_gateway();
        rejected.devel_project = Err(GeectlError::new(ErrorKind::AuthFailed, "401"));
        gateway.by_instance.insert("second".into(), rejected);
        let cfg = config(Some(10));
        let err =
            run_submitter(&mut queue, &gateway, &cfg, Some("default"), &live(), true).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::AuthFailed);
        assert!(crate::error::auth_rejection_noted());
        assert!(
            !gateway.by_instance["default"]
                .devel_project_calls
                .borrow()
                .is_empty()
        );
        assert!(
            gateway
                .by_instance
                .values()
                .all(|g| g.file_forward_payloads().is_empty())
        );
        drop(queue);

        let _ = crate::error::take_auth_rejection();
        gateway
            .by_instance
            .insert("second".into(), forward_filing_gateway());
        let mut queue = Queue::open(path).unwrap();
        let saved = queue.reviews().to_vec();
        let report =
            run_submitter(&mut queue, &gateway, &cfg, Some("default"), &live(), false).unwrap();
        assert_eq!(report.forwards_filed, 0, "{:?}", report.outcomes);
        assert_eq!(report.forwards_held, 2);
        assert_eq!(saved[0].testing_factory_package.as_deref(), Some("foo"));
        assert!(saved[0].testing_review_fingerprint().is_some());
        assert!(saved[1].testing_mapping_hold);
        assert!(saved[1].testing_factory_package.is_none());
        assert!(
            gateway
                .by_instance
                .values()
                .all(|g| g.file_forward_payloads().is_empty())
        );
    }

    #[test]
    fn forward_mapping_auth_failure_stops_the_run() {
        let mut queue = test_queue();
        let record = forward_record();
        queue.reviews_mut().push(record.clone());
        let mut gateway = forward_filing_gateway();
        gateway.devel_project = Err(GeectlError::new(ErrorKind::AuthFailed, "401"));
        let err = run_submitter(
            &mut queue,
            &gateway,
            &config(Some(10)),
            Some("default"),
            &live(),
            false,
        )
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::AuthFailed);
        assert_eq!(queue.reviews(), &[record]);
        assert!(gateway.file_forward_payloads.borrow().is_empty());
    }

    #[test]
    fn testing_destination_and_hold_share_the_first_durable_save() {
        for fingerprint in [true, false] {
            let dir = crate::test_support::test_tempdir().unwrap();
            let path = dir.path().join("queue.json");
            let mut queue = Queue::open(path.to_str().unwrap()).unwrap();
            let mut record = forward_record();
            record.signal_snapshot = fingerprint.then(|| serde_json::json!({}));
            queue.reviews_mut().push(record);
            queue.save(&live()).unwrap();
            queue.on_progress = Some(Box::new(move |queue| {
                let saved = Queue::open_read(queue.path()).unwrap();
                let record = &saved.reviews()[0];
                if record.testing_factory_package.is_some() {
                    assert_eq!(record.testing_held, fingerprint);
                    assert_eq!(record.testing_hold_refused, !fingerprint);
                }
            }));
            let gateway = forward_filing_gateway();
            let cfg = config(Some(10));
            run_submitter(&mut queue, &gateway, &cfg, Some("default"), &live(), true).unwrap();
            drop(queue);
            let mut queue = Queue::open(path.to_str().unwrap()).unwrap();
            assert_eq!(
                queue.reviews()[0].testing_factory_package.as_deref(),
                Some("foo")
            );
            let report =
                run_submitter(&mut queue, &gateway, &cfg, Some("default"), &live(), false).unwrap();
            assert_eq!(report.forwards_held, 1);
            assert!(gateway.file_forward_payloads().is_empty());
        }
    }

    #[test]
    fn failed_testing_save_cannot_leave_a_destination_without_its_hold() {
        let dir = crate::test_support::test_tempdir().unwrap();
        let path = dir.path().join("queue.json");
        let mut queue = Queue::open(path.to_str().unwrap()).unwrap();
        let mut record = forward_record();
        record.signal_snapshot = Some(serde_json::json!({}));
        queue.reviews_mut().push(record);
        queue.save(&live()).unwrap();
        let original = std::fs::read(&path).unwrap();
        let gateway = forward_filing_gateway();
        let cfg = config(Some(10));
        crate::atomic::FAIL_RENAME.set(Some(path.clone()));
        run_submitter(&mut queue, &gateway, &cfg, Some("default"), &live(), true).unwrap_err();
        assert!(crate::atomic::FAIL_RENAME.take().is_none());
        assert_eq!(std::fs::read(&path).unwrap(), original);
        // A later daemon save can publish the in-memory state left by a failed write.
        queue.save(&live()).unwrap();
        drop(queue);
        let mut queue = Queue::open(path.to_str().unwrap()).unwrap();
        let report =
            run_submitter(&mut queue, &gateway, &cfg, Some("default"), &live(), false).unwrap();
        assert_eq!(report.forwards_held, 1, "{:?}", report.outcomes);
        assert!(gateway.file_forward_payloads().is_empty());
    }

    #[test]
    fn mapping_read_error_reports_only_the_kind_and_retries_next_pass() {
        let mut queue = test_queue();
        let record = forward_record();
        queue.reviews_mut().push(record.clone());
        let mut gateway = forward_filing_gateway();
        gateway.factory_packages_for_devel = Err(GeectlError::new(
            ErrorKind::NetworkError,
            "secret upstream detail",
        ));
        let run = |queue: &mut Queue, gateway: &FakeObsGateway| {
            run_submitter(
                queue,
                gateway,
                &config(Some(10)),
                Some("default"),
                &live(),
                false,
            )
            .unwrap()
        };
        let report = run(&mut queue, &gateway);
        assert_eq!(report.forwards_skipped, 1);
        assert_eq!(report.escalated, 0);
        assert_eq!(
            report.outcomes[0].reason,
            "Factory package mapping lookup failed (NetworkError); will retry"
        );
        assert_eq!(queue.reviews(), std::slice::from_ref(&record));
        gateway.factory_packages_for_devel = Ok(Vec::new());
        assert_eq!(run(&mut queue, &gateway).forwards_filed, 1);
    }

    #[test]
    fn testing_mapping_failure_requires_review_after_live_recovery() {
        for failure in ["missing client", "ambiguous", "lookup error"] {
            let dir = crate::test_support::test_tempdir().unwrap();
            let path = dir.path().join("queue.json");
            let path = path.to_str().unwrap();
            let mut queue = Queue::open(path).unwrap();
            let mut record = forward_record();
            record.signal_snapshot = Some(serde_json::json!({}));
            queue.reviews_mut().push(record);
            let mut cfg = config(Some(10));
            cfg.packages = vec!["alias".into()];
            let mut gateway = forward_filing_gateway();
            gateway.devel_project = Ok(None);
            gateway.devel_project_by_key.insert(
                "alias".into(),
                ("devel:languages:python".into(), "foo".into()),
            );
            gateway.source_file_by_key.insert(
                (FACTORY_PROJECT.into(), "alias".into(), "alias.spec".into()),
                "Name: alias\nVersion: 1.9\n".into(),
            );
            gateway.factory_packages_for_devel = match failure {
                "missing client" => {
                    gateway
                        .by_instance
                        .insert("other".into(), FakeObsGateway::new());
                    Ok(Vec::new())
                }
                "ambiguous" => Ok(vec!["other".into()]),
                _ => Err(GeectlError::new(
                    ErrorKind::ServerError,
                    "temporary lookup error",
                )),
            };
            queue.save(&live()).unwrap();
            let original = queue.reviews()[0].clone();
            for (dry, membership) in [
                (DryRun::new(true), None),
                (live(), Some(std::collections::BTreeSet::new())),
            ] {
                run_submitter_in_scope(
                    &mut queue,
                    &gateway,
                    &cfg,
                    Some("default"),
                    &dry,
                    crate::live_gate::MayAct::resolve(&cfg, &dry, true),
                    membership.as_ref(),
                )
                .unwrap();
                assert_eq!(queue.reviews()[0], original);
            }
            let run = |queue: &mut Queue, gateway: &FakeObsGateway, testing| {
                run_submitter(queue, gateway, &cfg, Some("default"), &live(), testing).unwrap()
            };
            let report = run(&mut queue, &gateway, true);
            assert_eq!(report.forwards_evaluated, 0);
            if failure == "lookup error" {
                assert_eq!(
                    report.outcomes[0].reason,
                    "Factory package mapping lookup failed (ServerError); will retry"
                );
            }
            drop(queue);
            let mut queue = Queue::open(path).unwrap();
            let unresolved = queue.reviews()[0].clone();
            let mut entry = stamped_entry_for("alias");
            entry.testing_graduated = true;
            queue.add(entry, DedupChecks::none(), &live()).unwrap();
            gateway.by_instance.clear();
            gateway.factory_packages_for_devel = Ok(Vec::new());
            let report = run(&mut queue, &gateway, false);
            assert_eq!(report.forwards_held, 1, "{:?}", report.outcomes);
            assert!(gateway.file_forward_payloads().is_empty());
            assert!(unresolved.forward_withheld());
            assert!(unresolved.testing_factory_package.is_none());
            assert!(unresolved.forward_package().is_none());
            assert!(unresolved.testing_review_fingerprint().is_none());
            assert_eq!(run(&mut queue, &gateway, true).forwards_held, 1);
            drop(queue);
            let mut queue = Queue::open(path).unwrap();
            let record = &queue.reviews()[0];
            assert_eq!(record.forward_package(), Some("alias"));
            let key = record.testing_review_fingerprint().unwrap();
            assert!(!record.answers_forward_decision("foo", &key));
            queue
                .record_handoff_decision(
                    "alias",
                    HandoffDecision::new(&key, "approve", "tom", None, None),
                    &live(),
                )
                .unwrap();
            assert_eq!(run(&mut queue, &gateway, false).forwards_filed, 1);
            assert_eq!(gateway.file_forward_payloads()[0].target_package(), "alias");
            assert!(!queue.reviews()[0].forward_withheld());
        }
    }

    #[test]
    fn ambiguous_forward_mapping_leaves_the_review_untouched() {
        let mut queue = test_queue();
        let record = forward_record();
        queue.reviews_mut().push(record.clone());
        let mut cfg = config(Some(10));
        let mut gateway = forward_filing_gateway();
        for name in ["alias-a", "alias-b"] {
            gateway
                .devel_project_by_key
                .insert(name.into(), ("devel:languages:python".into(), "foo".into()));
        }
        for first in ["alias-a", "foo"] {
            cfg.packages = vec![first.into(), "alias-b".into()];
            let report =
                run_submitter(&mut queue, &gateway, &cfg, Some("default"), &live(), false).unwrap();
            assert!(gateway.file_forward_payloads.borrow().is_empty());
            assert_eq!(report.forwards_evaluated, 0);
            assert_eq!(report.forwards_skipped, 1);
            assert_eq!(
                report.outcomes[0].reason,
                "ambiguous Factory package mapping"
            );
            assert_eq!(queue.reviews(), std::slice::from_ref(&record));
        }
    }

    #[test]
    fn bare_package_requires_confirmation_over_existing_factory_name() {
        for (mapped, named) in [(false, false), (true, false), (false, true)] {
            let mut queue = test_queue();
            let mut record = forward_record();
            record.forward_verdict = Some("DUE".into());
            queue.reviews_mut().push(record);
            let mut cfg = config(Some(10));
            cfg.packages = vec!["foo".into()];
            let mut gateway = forward_filing_gateway();
            gateway.devel_project =
                Ok(mapped.then(|| ("devel:languages:python".into(), "foo".into())));
            if named {
                let xml = accepted_request_xml().replace(
                    "target project=\"devel:languages:python\"",
                    "target project=\"openSUSE:Factory\"",
                );
                gateway.show_request = Ok(parse_request(&xml).unwrap());
            }
            let report =
                run_submitter(&mut queue, &gateway, &cfg, Some("default"), &live(), false).unwrap();
            if !mapped && !named {
                assert_eq!(report.forwards_filed, 0);
                assert!(gateway.file_forward_payloads().is_empty());
                assert_eq!(queue.reviews()[0].forward_verdict.as_deref(), Some("DUE"));
                continue;
            }
            assert_eq!(report.forwards_filed, 1);
            let payloads = gateway.file_forward_payloads.borrow();
            assert_eq!(payloads.len(), 1);
            assert_eq!(payloads[0].source_package(), "foo");
            assert_eq!(payloads[0].target_package(), "foo");
        }
    }

    #[test]
    fn testing_graduated_forward_files_in_testing_mode() {
        // The graduation exemption releases the forward
        // hold like the direct hold — a graduated package's
        // forward is evaluated, not held, in a testing run.
        let dry = live();
        let mut queue = test_queue();
        let mut entry = stamped_entry();
        entry.testing_graduated = true;
        queue
            .add(entry, DedupChecks::none(), &dry)
            .expect("add entry");
        assert!(queue.find("foo").unwrap().testing_graduated);
        let mut record = forward_record();
        record.forward_verdict = Some("DUE".to_string());
        queue.reviews_mut().push(record);
        let gateway = forward_filing_gateway();
        let report = run_submitter(
            &mut queue,
            &gateway,
            &config(Some(10)),
            Some("default"),
            &dry,
            true,
        )
        .expect("submitter run");
        assert_eq!(report.forwards_held, 0);
        assert_eq!(report.forwards_filed, 1);
        assert_eq!(report.outcomes.len(), 1);
        assert_eq!(report.outcomes[0].outcome, "filed");
        assert!(report.outcomes[0].forward);
    }

    #[test]
    fn testing_graduated_forward_stops_on_safe_flip() {
        // The forward half: graduation releases a forward in
        // unchanged testing, but a Testing -> safe flip stops
        // it before evaluation instead of filing past the
        // brake.
        for gate in [
            crate::live_gate::LiveGate::KillSwitch,
            crate::live_gate::LiveGate::ReportOnly,
            crate::live_gate::LiveGate::DryRun,
        ] {
            let dry = live();
            let mut queue = test_queue();
            let mut entry = stamped_entry();
            entry.testing_graduated = true;
            queue.add(entry, DedupChecks::none(), &dry).expect("add");
            let mut record = forward_record();
            record.forward_verdict = Some("DUE".to_string());
            queue.reviews_mut().push(record);
            let gateway = forward_filing_gateway();
            let state = std::sync::Arc::new(crate::worker_broker::BrokerState::new(gate));
            let report = run_submitter_with_state(
                &mut queue,
                &gateway,
                &config(Some(10)),
                Some("default"),
                &dry,
                crate::live_gate::MayAct::resolve(&config(Some(10)), &dry, true),
                None,
                Some(&state),
            )
            .expect("submitter run");
            assert_eq!(report.forwards_filed, 0, "{gate:?}");
            assert!(
                gateway.file_forward_payloads.borrow().is_empty(),
                "{gate:?}"
            );
        }
    }

    #[test]
    fn graduated_forward_files_when_testing_flip_lands_between_candidates() {
        // A Live -> Testing flip between forward candidates
        // holds the remaining forwards like an initial testing
        // run: a graduated forward is released by the same
        // decision and still files, a declined one stays held.
        // Holding the graduated forward would set its sticky
        // testing flag and report a hold graduation releases.
        let dry = live();
        let mut queue = test_queue();
        let mut entry = stamped_entry();
        entry.testing_graduated = true;
        queue.add(entry, DedupChecks::none(), &dry).expect("add");
        for reference in ["obs:1001", "obs:1002"] {
            let mut record = forward_record();
            record.reference = reference.to_string();
            record.forward_verdict = Some("DUE".to_string());
            record.signal_snapshot = Some(serde_json::json!({}));
            queue.reviews_mut().push(record);
        }
        // The third forward was declined for its own tree:
        // graduation does not release it.
        let mut declined = forward_record();
        declined.reference = "obs:1003".to_string();
        declined.forward_verdict = Some("DUE".to_string());
        declined.signal_snapshot = Some(serde_json::json!({}));
        declined.testing_held = true;
        let fingerprint = declined
            .testing_review_fingerprint()
            .expect("held forward has a fingerprint");
        declined.testing_review_decision = Some(HandoffDecision::new(
            &fingerprint,
            "rework the forward",
            "tom",
            None,
            None,
        ));
        queue.reviews_mut().push(declined);
        let state = std::sync::Arc::new(crate::worker_broker::BrokerState::new(
            crate::live_gate::LiveGate::Live,
        ));
        let gateway = forward_filing_gateway();
        let flip_state = state.clone();
        *gateway.file_forward_hook.borrow_mut() = Some(std::rc::Rc::new(move || {
            flip_state.tighten_gate(crate::live_gate::LiveGate::Testing);
        }));
        let report = run_submitter_with_state(
            &mut queue,
            &gateway,
            &config(Some(10)),
            Some("default"),
            &dry,
            crate::live_gate::MayAct::resolve(&config(Some(10)), &dry, false),
            None,
            Some(&state),
        )
        .expect("submitter run");
        // The first forward filed live, the graduated second
        // filed under the flip, the declined third held.
        assert_eq!(report.forwards_filed, 2, "{report:?}");
        assert_eq!(report.forwards_held, 1, "{report:?}");
        let graduated = queue
            .reviews()
            .iter()
            .find(|record| record.reference == "obs:1002")
            .expect("graduated record");
        assert!(graduated.self_filed);
        assert!(
            !graduated.testing_held,
            "graduated forward took the testing hold"
        );
        let declined = queue
            .reviews()
            .iter()
            .find(|record| record.reference == "obs:1003")
            .expect("declined record");
        assert!(declined.testing_held);
        assert!(!declined.self_filed);
    }

    #[test]
    fn testing_flip_hold_binds_the_alias_destination() {
        // A Live -> Testing flip between forward candidates
        // holds the remaining forwards like an initial testing
        // run, destination binding included: an alias forward
        // held by the flip records the resolved Factory name,
        // never no destination or a stale one, so the approval
        // for that destination answers and releases it.
        let dry = live();
        let mut queue = test_queue();
        for (reference, stale) in [
            ("obs:1001", None),
            ("obs:1002", None),
            ("obs:1003", Some("old-alias")),
        ] {
            let mut record = forward_record();
            record.reference = reference.to_string();
            record.forward_verdict = Some("DUE".to_string());
            record.signal_snapshot = Some(serde_json::json!({}));
            record.testing_factory_package = stale.map(str::to_string);
            queue.reviews_mut().push(record);
        }
        let mut gateway = forward_filing_gateway();
        gateway.devel_project = Ok(None);
        gateway.devel_project_by_key.insert(
            "alias".into(),
            ("devel:languages:python".into(), "foo".into()),
        );
        gateway.source_file_by_key.insert(
            (FACTORY_PROJECT.into(), "alias".into(), "alias.spec".into()),
            "Name: alias\nVersion: 1.9\n".into(),
        );
        let mut cfg = config(Some(10));
        cfg.packages = vec!["alias".into()];
        let state = std::sync::Arc::new(crate::worker_broker::BrokerState::new(
            crate::live_gate::LiveGate::Live,
        ));
        let flip_state = state.clone();
        *gateway.file_forward_hook.borrow_mut() = Some(std::rc::Rc::new(move || {
            flip_state.tighten_gate(crate::live_gate::LiveGate::Testing);
        }));
        let report = run_submitter_with_state(
            &mut queue,
            &gateway,
            &cfg,
            Some("default"),
            &dry,
            crate::live_gate::MayAct::resolve(&cfg, &dry, false),
            None,
            Some(&state),
        )
        .expect("submitter run");
        assert_eq!(report.forwards_filed, 1, "{report:?}");
        assert_eq!(report.forwards_held, 2, "{report:?}");
        for reference in ["obs:1002", "obs:1003"] {
            let record = queue
                .reviews()
                .iter()
                .find(|record| record.reference == reference)
                .expect("held record");
            assert!(record.testing_held, "{reference}");
            assert_eq!(
                record.testing_factory_package.as_deref(),
                Some("alias"),
                "{reference}: flip hold kept no/stale destination"
            );
            assert_eq!(record.forward_package(), Some("alias"), "{reference}");
            let key = record
                .testing_review_fingerprint()
                .expect("held forward has a fingerprint");
            assert!(
                record.answers_forward_decision("alias", &key),
                "{reference}: approval for the bound destination does not answer"
            );
        }
        // The approval for the bound destination releases both
        // held forwards on the next live run.
        for reference in ["obs:1002", "obs:1003"] {
            let key = queue
                .reviews()
                .iter()
                .find(|record| record.reference == reference)
                .and_then(|record| record.testing_review_fingerprint())
                .expect("held forward has a fingerprint");
            queue
                .record_handoff_decision(
                    "alias",
                    HandoffDecision::new(&key, "approve", "tom", None, None),
                    &dry,
                )
                .expect("record approval");
        }
        let report = run_submitter(&mut queue, &gateway, &cfg, Some("default"), &dry, false)
            .expect("submitter run");
        assert_eq!(report.forwards_filed, 2, "{report:?}");
    }

    #[test]
    fn legacy_forward_refusal_survives_reload_and_graduation_until_reviewed() {
        for destination in ["foo", "alias"] {
            let dir = crate::test_support::test_tempdir().unwrap();
            let path = dir.path().join("queue.json");
            let path = path.to_str().unwrap();
            let mut queue = Queue::open(path).unwrap();
            let mut entry = stamped_entry_for(destination);
            entry.testing_graduated = true;
            queue.add(entry, DedupChecks::none(), &live()).unwrap();
            let mut record = forward_record();
            record.signal_snapshot = Some(serde_json::json!({}));
            record.testing_held = true;
            let old = format!("testing-review:{}", record.forward_fingerprint());
            record.testing_review_decision =
                Some(HandoffDecision::new(&old, "approve", "tom", None, None));
            assert!(!record.testing_review_approved());
            record.testing_review_decision =
                Some(HandoffDecision::new(&old, "rework", "tom", None, None));
            queue.reviews_mut().push(record);
            queue.save(&live()).unwrap();
            drop(queue);
            let saved = std::fs::read_to_string(path).unwrap();
            assert!(saved.contains(&old));
            assert!(!saved.contains("testing_factory_package"));
            let mut queue = Queue::open(path).unwrap();
            let mut gateway = forward_filing_gateway();
            gateway.devel_project = Ok(None);
            gateway.devel_project_by_key.insert(
                destination.into(),
                ("devel:languages:python".into(), "foo".into()),
            );
            gateway.source_file_by_key.insert(
                (
                    FACTORY_PROJECT.into(),
                    destination.into(),
                    format!("{destination}.spec"),
                ),
                format!("Name: {destination}\nVersion: 1.9\n"),
            );
            let cfg = config(Some(10));
            let report =
                run_submitter(&mut queue, &gateway, &cfg, Some("default"), &live(), true).unwrap();
            assert_eq!(report.forwards_held, 1);
            assert!(gateway.file_forward_payloads.borrow().is_empty());
            drop(queue);
            let mut queue = Queue::open(path).unwrap();
            assert!(queue.reviews()[0].testing_review_declined());
            let current = queue.reviews()[0].testing_review_fingerprint().unwrap();
            assert_ne!(old, current);
            queue
                .record_handoff_decision(
                    destination,
                    HandoffDecision::new(&current, "approve", "tom", None, None),
                    &live(),
                )
                .unwrap();
            assert!(queue.reviews()[0].testing_review_approved());
            let report =
                run_submitter(&mut queue, &gateway, &cfg, Some("default"), &live(), false).unwrap();
            assert_eq!(report.forwards_filed, 1);
        }
    }

    #[test]
    fn testing_graduated_forward_with_declined_forward_stays_held() {
        // Graduation never overrides an explicit NO on the
        // current forward — a declined forward stays held even
        // for a graduated package, the same carve-out as the
        // direct leg.
        let dry = live();
        let mut queue = test_queue();
        let mut entry = stamped_entry();
        entry.testing_graduated = true;
        queue
            .add(entry, DedupChecks::none(), &dry)
            .expect("add entry");
        let mut record = forward_record();
        record.forward_verdict = Some("DUE".to_string());
        record.signal_snapshot = Some(serde_json::json!({}));
        record.testing_held = true;
        let fingerprint = record
            .testing_review_fingerprint()
            .expect("held forward has a fingerprint");
        record.testing_review_decision = Some(HandoffDecision::new(
            &fingerprint,
            "rework the forward",
            "tom",
            None,
            None,
        ));
        queue.reviews_mut().push(record);
        let mut gateway = forward_gateway();
        gateway.file_forward = Ok(Some(("1400001".to_string(), Vec::new())));
        let report = run_submitter(
            &mut queue,
            &gateway,
            &config(Some(10)),
            Some("default"),
            &dry,
            true,
        )
        .expect("submitter run");
        assert_eq!(report.forwards_held, 1);
        assert_eq!(report.forwards_filed, 0);
        assert_eq!(report.outcomes.len(), 1);
        assert_eq!(report.outcomes[0].outcome, "held");
    }

    #[test]
    fn testing_graduated_forward_with_capitalized_approve_is_not_declined() {
        // The forward declined mirror folds case like the
        // direct leg — a capitalized "Approve" is an approval
        // attempt, not a refusal, so graduation releases the
        // forward instead of holding it over a decline.
        let dry = live();
        let mut queue = test_queue();
        let mut entry = stamped_entry();
        entry.testing_graduated = true;
        queue
            .add(entry, DedupChecks::none(), &dry)
            .expect("add entry");
        let mut record = forward_record();
        record.forward_verdict = Some("DUE".to_string());
        record.signal_snapshot = Some(serde_json::json!({}));
        record.testing_held = true;
        let fingerprint = record
            .testing_review_fingerprint()
            .expect("held forward has a fingerprint");
        record.testing_review_decision = Some(HandoffDecision::new(
            &fingerprint,
            "Approve",
            "tom",
            None,
            None,
        ));
        queue.reviews_mut().push(record);
        let gateway = forward_filing_gateway();
        let report = run_submitter(
            &mut queue,
            &gateway,
            &config(Some(10)),
            Some("default"),
            &dry,
            true,
        )
        .expect("submitter run");
        assert_eq!(report.forwards_held, 0);
        assert_eq!(report.forwards_filed, 1);
        assert_eq!(report.outcomes.len(), 1);
        assert_eq!(report.outcomes[0].outcome, "filed");
    }

    #[test]
    fn testing_graduated_held_forward_files_in_a_live_run() {
        // A forward held in an earlier testing run is
        // released by graduation on a later live run — the sticky
        // skip consults the package entry, like the direct hold.
        let dry = live();
        let mut queue = test_queue();
        let mut entry = stamped_entry();
        entry.testing_graduated = true;
        queue
            .add(entry, DedupChecks::none(), &dry)
            .expect("add entry");
        let mut record = forward_record();
        record.forward_verdict = Some("DUE".to_string());
        record.signal_snapshot = Some(serde_json::json!({}));
        record.testing_held = true;
        queue.reviews_mut().push(record);
        let gateway = forward_filing_gateway();
        let report = run_submitter(
            &mut queue,
            &gateway,
            &config(Some(10)),
            Some("default"),
            &dry,
            false,
        )
        .expect("submitter run");
        assert_eq!(report.forwards_held, 0);
        assert_eq!(report.forwards_filed, 1);
    }

    #[test]
    fn marked_entry_stays_held_in_a_live_run() {
        let dry = live();
        let mut queue = test_queue();
        let tree = add_stamped_entry(&mut queue);
        queue
            .record_pending_filing("foo", submit_filing(tree), &dry)
            .expect("record filing");
        queue.mark_testing_for("foo", "", &dry).unwrap();
        let mut gateway = FakeObsGateway::new();
        gateway.source_files = Ok(gate_files());
        gateway.file_submit = Ok(Some(("1400001".to_string(), Vec::new())));
        // Testing off: the mark alone holds the filing.
        let report = run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, false)
            .expect("submitter run");
        assert_eq!(report.direct_filed, 0);
        assert_eq!(report.direct_held, 1);
        let entry = queue
            .entries()
            .iter()
            .find(|entry| entry.package == "foo")
            .expect("entry");
        assert!(entry.pending_filing.is_some());
        assert!(entry.testing);
        // A second live run holds it again: a held filing never
        // files itself.
        let report = run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, false)
            .expect("submitter run");
        assert_eq!(report.direct_filed, 0);
        assert_eq!(report.direct_held, 1);
        let entry = queue
            .entries()
            .iter()
            .find(|entry| entry.package == "foo")
            .expect("entry");
        assert!(entry.pending_filing.is_some());
        assert!(entry.testing);
    }

    #[test]
    fn direct_submit_duplicate_drops_and_escalates() {
        let dry = live();
        let mut queue = test_queue();
        let tree = add_stamped_entry(&mut queue);
        queue
            .record_pending_filing("foo", submit_filing(tree), &dry)
            .expect("record filing");
        let mut gateway = FakeObsGateway::new();
        gateway.source_files = Ok(gate_files());
        gateway.file_submit = Err(GeectlError::new(
            ErrorKind::AlreadyExists,
            "a submit request already exists for foo",
        ));
        let report = run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, false)
            .expect("submitter run");
        assert_eq!(report.direct_filed, 0);
        // An escalation is not a skip.
        assert_eq!(report.direct_skipped, 0);
        assert_eq!(report.escalated, 1);
        let entry = queue
            .entries()
            .iter()
            .find(|entry| entry.package == "foo")
            .expect("entry");
        assert!(entry.pending_filing.is_none());
        assert_eq!(entry.status, "escalated");
    }

    #[test]
    fn direct_mapping_auth_failure_holds_forwards_across_restart() {
        let dir = crate::test_support::test_tempdir().unwrap();
        let path = dir.path().join("queue.json");
        let path = path.to_str().unwrap();
        let mut queue = Queue::open(path).unwrap();
        let mut entry = stamped_entry();
        entry.testing_graduated = true;
        let tree = entry.gate_stamp.as_ref().unwrap().tree.clone();
        queue.add(entry, DedupChecks::none(), &live()).unwrap();
        record_go_verdict(&mut queue, "foo", &tree, &live());
        queue
            .record_pending_filing("foo", submit_filing(tree), &live())
            .unwrap();
        let mut record = forward_record();
        record.signal_snapshot = Some(serde_json::json!({}));
        let mut refused = record.clone();
        refused.reference = "obs:1002".into();
        refused.testing_held = true;
        refused.bind_testing_destination("foo");
        let key = refused.testing_review_fingerprint().unwrap();
        let decision = HandoffDecision::new(&key, "rework", "tom", None, None);
        refused.testing_review_decision = Some(decision.clone());
        queue.reviews_mut().push(record);
        queue.reviews_mut().push(refused);
        queue.save(&live()).unwrap();
        let cfg = config(Some(10));
        let mut gateway = forward_filing_gateway();
        gateway.factory_packages_for_devel = Err(GeectlError::new(ErrorKind::AuthFailed, "401"));
        let err =
            run_submitter(&mut queue, &gateway, &cfg, Some("default"), &live(), true).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::AuthFailed);
        assert_eq!(gateway.devel_project_calls.borrow().as_slice(), ["foo"]);
        assert_eq!(gateway.factory_packages_for_devel_calls.get(), 1);
        assert!(gateway.file_forward_payloads().is_empty());
        drop(queue);
        let noted = crate::error::take_auth_rejection();
        let mut queue = Queue::open(path).unwrap();
        let saved = queue.reviews()[0].clone();
        let gateway = forward_filing_gateway();
        let report =
            run_submitter(&mut queue, &gateway, &cfg, Some("default"), &live(), false).unwrap();
        assert_eq!(report.forwards_held, 2, "{:?}", report.outcomes);
        assert!(gateway.file_forward_payloads().is_empty());
        assert!(noted.is_some());
        assert!(saved.testing_mapping_hold);
        assert!(saved.testing_factory_package.is_none());
        assert!(saved.testing_review_fingerprint().is_none());
        assert!(queue.reviews()[0].testing_review_fingerprint().is_some());
        assert_eq!(
            queue.reviews()[1].testing_review_decision.as_ref(),
            Some(&decision)
        );
        assert!(queue.reviews()[1].testing_review_declined());
    }

    #[test]
    fn direct_submit_auth_stops_the_run() {
        // An auth failure stops the run with an error: the filing
        // stays for the next cycle, and a later filing is never
        // attempted.
        let dry = live();
        let mut queue = test_queue();
        let tree = add_stamped_entry(&mut queue);
        queue
            .record_pending_filing("foo", submit_filing(tree), &dry)
            .expect("record filing");
        let bar = stamped_entry_for("bar");
        let bar_tree = bar.gate_stamp.as_ref().unwrap().tree.clone();
        queue.add(bar, DedupChecks::none(), &dry).expect("add bar");
        queue
            .record_pending_filing("bar", submit_filing_for("bar", bar_tree.clone()), &dry)
            .expect("record bar filing");
        record_go_verdict(&mut queue, "bar", &bar_tree, &dry);
        let mut gateway = FakeObsGateway::new();
        gateway.source_files = Ok(gate_files());
        gateway.file_submit = Err(GeectlError::new(ErrorKind::AuthFailed, "unauthorized"));
        let err = run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, false)
            .expect_err("an auth failure must fail the run");
        assert_eq!(err.kind(), ErrorKind::AuthFailed);
        assert!(
            err.to_string().contains("OBS"),
            "the error names the forge: {err}"
        );
        assert!(
            err.to_string().contains("refresh"),
            "the error names the remediation: {err}"
        );
        for package in ["foo", "bar"] {
            let entry = queue
                .entries()
                .iter()
                .find(|entry| entry.package == package)
                .expect("entry");
            assert!(entry.pending_filing.is_some(), "{package} filing kept");
            assert_eq!(entry.status, "pending");
        }
    }

    #[test]
    fn direct_maintenance_obs_duplicate_drops_and_escalates() {
        // An open incident already targets this package: the filing
        // is dropped and the entry escalated — the open incident may
        // be another maintainer's or for a different CVE.
        let dry = live();
        let mut queue = test_queue();
        let tree = add_stamped_leap156_entry(&mut queue);
        queue
            .record_pending_filing("foo", maintenance_obs_filing(tree), &dry)
            .expect("record filing");
        let mut gateway = FakeObsGateway::new();
        gateway.source_files = Ok(gate_files());
        pin_maintenance_builds(&mut gateway);
        gateway.file_maintenance_update = Err(GeectlError::new(
            ErrorKind::AlreadyExists,
            "an open maintenance_incident request already targets openSUSE:Maintenance for foo.openSUSE_Leap_15.6_Update (1399001); not filing a duplicate",
        ));
        let report = run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, false)
            .expect("submitter run");
        assert_eq!(report.direct_filed, 0);
        // An escalation is not a skip.
        assert_eq!(report.direct_skipped, 0);
        assert_eq!(report.escalated, 1);
        let entry = queue
            .entries()
            .iter()
            .find(|entry| entry.package == "foo")
            .expect("entry");
        assert!(entry.pending_filing.is_none());
        assert_eq!(entry.status, "escalated");
        assert!(
            entry
                .escalation_reason
                .as_deref()
                .unwrap_or_default()
                .contains("already open"),
            "escalation names the open incident: {:?}",
            entry.escalation_reason
        );
    }

    #[test]
    fn direct_maintenance_obs_unrelated_409_retries() {
        // A generic 409 with no evidence of an open incident is
        // a retryable failure, not a duplicate: the filing is
        // kept and retried after an hour instead of escalated.
        let dry = live();
        let mut queue = test_queue();
        let tree = add_stamped_leap156_entry(&mut queue);
        queue
            .record_pending_filing("foo", maintenance_obs_filing(tree), &dry)
            .expect("record filing");
        let mut gateway = FakeObsGateway::new();
        gateway.source_files = Ok(gate_files());
        pin_maintenance_builds(&mut gateway);
        gateway.file_maintenance_update = Err(GeectlError::new(
            ErrorKind::AlreadyExists,
            "quota exceeded for openSUSE:Maintenance",
        ));
        let report = run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, false)
            .expect("submitter run");
        assert_eq!(report.direct_filed, 0);
        assert_eq!(report.direct_skipped, 1);
        assert_eq!(report.escalated, 0);
        let entry = queue
            .entries()
            .iter()
            .find(|entry| entry.package == "foo")
            .expect("entry");
        let filing = entry.pending_filing.as_ref().expect("filing kept");
        assert!(filing.retry_after.is_some());
        assert_eq!(entry.status, "pending");
    }

    #[test]
    fn direct_maintenance_gitea_duplicate_drops_and_escalates() {
        // A 409 from the Gitea create is the open-PR dedup refusal:
        // drop the filing and escalate, as on the OBS arm.
        let dry = live();
        let mut queue = test_queue();
        let tree = add_stamped_leap_entry(&mut queue);
        queue
            .record_pending_filing("foo", maintenance_gitea_filing(tree), &dry)
            .expect("record filing");
        let mut gateway = FakeObsGateway::new();
        gateway.gitea_branch_files = Ok(gate_files());
        pin_gitea_builds(&mut gateway);
        gateway.file_maintenance_update = Err(GeectlError::new(
            ErrorKind::AlreadyExists,
            "https://src.opensuse.org/api/v1/repos/pool/foo/pulls returned 409: a pull request already exists for scarabeus_iv:foo-leap-16.0",
        ));
        let report = run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, false)
            .expect("submitter run");
        assert_eq!(report.direct_filed, 0);
        // An escalation is not a skip.
        assert_eq!(report.direct_skipped, 0);
        assert_eq!(report.escalated, 1);
        let entry = queue
            .entries()
            .iter()
            .find(|entry| entry.package == "foo")
            .expect("entry");
        assert!(entry.pending_filing.is_none());
        assert_eq!(entry.status, "escalated");
    }

    #[test]
    fn direct_maintenance_transient_error_retries() {
        // A transient filing failure keeps the filing and retries
        // after an hour — the matcher keys on the dedup wording,
        // not on the kind alone, so a non-duplicate InvalidInput
        // would retry the same way.
        let dry = live();
        let mut queue = test_queue();
        let tree = add_stamped_leap156_entry(&mut queue);
        queue
            .record_pending_filing("foo", maintenance_obs_filing(tree), &dry)
            .expect("record filing");
        let mut gateway = FakeObsGateway::new();
        gateway.source_files = Ok(gate_files());
        pin_maintenance_builds(&mut gateway);
        gateway.file_maintenance_update =
            Err(GeectlError::new(ErrorKind::NetworkError, "transport error"));
        let report = run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, false)
            .expect("submitter run");
        assert_eq!(report.direct_filed, 0);
        assert_eq!(report.direct_skipped, 1);
        let entry = queue
            .entries()
            .iter()
            .find(|entry| entry.package == "foo")
            .expect("entry");
        let filing = entry.pending_filing.as_ref().expect("filing kept");
        assert!(filing.retry_after.is_some());
        assert_eq!(entry.status, "pending");
    }

    #[test]
    fn ambiguous_maintenance_post_keeps_action_intent_unresolved() {
        // A transport error after the filing POST may have
        // landed server-side; the durable intent must survive
        // unresolved until exact reconciliation, not be cleared
        // as "nothing landed".
        let dry = live();
        let mut queue = test_queue();
        let tree = add_stamped_leap156_entry(&mut queue);
        queue
            .record_pending_filing("foo", maintenance_obs_filing(tree), &dry)
            .expect("record filing");
        let mut gateway = FakeObsGateway::new();
        gateway.source_files = Ok(gate_files());
        pin_maintenance_builds(&mut gateway);
        gateway.file_maintenance_update =
            Err(GeectlError::new(ErrorKind::NetworkError, "transport error"));
        let report = run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, false)
            .expect("submitter run");
        assert_eq!(report.direct_filed, 0);
        let entry = queue
            .entries()
            .iter()
            .find(|entry| entry.package == "foo")
            .expect("entry");
        assert!(
            entry.action_intent.is_some(),
            "ambiguous POST cleared the durable filing intent"
        );
    }

    #[test]
    fn ambiguous_submit_residue_adopts_exact_open_without_repost() {
        // Cycle 1: the POST fails ambiguously, intent retained.
        // Cycle 2: residue reconciliation finds the exact open
        // request and adopts it as filed — no second POST.
        let dry = live();
        let mut queue = test_queue();
        let tree = add_stamped_entry(&mut queue);
        queue
            .record_pending_filing("foo", submit_filing(tree.clone()), &dry)
            .expect("record filing");
        let mut gateway = FakeObsGateway::new();
        gateway.source_files = Ok(gate_files());
        gateway.acting_login = Some("alice".to_string());
        gateway.file_submit = Err(GeectlError::new(ErrorKind::NetworkError, "transport error"));
        let report = run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, false)
            .expect("submitter run");
        assert_eq!(report.direct_filed, 0);
        assert!(queue.find("foo").expect("entry").action_intent.is_some());
        // Expire the retry backoff; the intent stands.
        let mut filing = submit_filing(tree);
        filing.retry_after = Some("1".to_string());
        queue
            .record_pending_filing("foo", filing, &dry)
            .expect("re-record filing");
        assert!(queue.find("foo").expect("entry").action_intent.is_some());
        gateway.open_requests_for_package = Ok(vec!["1407813".to_string()]);
        gateway.show_request = Ok(exact_open_submit_request("1407813"));
        gateway.file_submit = Ok(Some(("9999999".to_string(), Vec::new())));
        let report = run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, false)
            .expect("submitter run");
        assert_eq!(report.direct_filed, 1, "{:?}", report.outcomes);
        assert_eq!(report.outcomes[0].sr_id.as_deref(), Some("1407813"));
        let entry = queue.find("foo").expect("entry");
        assert_eq!(entry.sr_id.as_deref(), Some("1407813"));
        assert!(entry.action_intent.is_none());
    }

    #[test]
    fn ambiguous_submit_residue_without_exact_open_escalates_without_repost() {
        // No exact open request stands: a landed-then-closed
        // request cannot be ruled out, so the residue escalates
        // for a human instead of clearing the intent and
        // re-POSTing a possible duplicate.
        let dry = live();
        let mut queue = test_queue();
        let tree = add_stamped_entry(&mut queue);
        queue
            .record_pending_filing("foo", submit_filing(tree.clone()), &dry)
            .expect("record filing");
        let mut gateway = FakeObsGateway::new();
        gateway.source_files = Ok(gate_files());
        gateway.acting_login = Some("alice".to_string());
        gateway.file_submit = Err(GeectlError::new(ErrorKind::NetworkError, "transport error"));
        run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, false)
            .expect("submitter run");
        let mut filing = submit_filing(tree);
        filing.retry_after = Some("1".to_string());
        queue
            .record_pending_filing("foo", filing, &dry)
            .expect("re-record filing");
        gateway.file_submit = Ok(Some(("9999999".to_string(), Vec::new())));
        let report = run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, false)
            .expect("submitter run");
        assert_eq!(report.direct_filed, 0, "{:?}", report.outcomes);
        assert_eq!(report.escalated, 1, "{:?}", report.outcomes);
        assert!(
            report.outcomes[0]
                .reason
                .contains("unreconciled action intent"),
            "{}",
            report.outcomes[0].reason
        );
        assert!(queue.find("foo").expect("entry").sr_id.is_none());
    }

    #[test]
    fn filed_foreign_submit_records_exact_id_and_escalates() {
        // The submit filed next to a foreign duplicate: the exact
        // filed id records (sr_id, cap count) and the entry
        // escalates for a human to decline one of the two.
        let dry = live();
        let mut queue = test_queue();
        let tree = add_stamped_entry(&mut queue);
        queue
            .record_pending_filing("foo", submit_filing(tree), &dry)
            .expect("record filing");
        let mut gateway = FakeObsGateway::new();
        gateway.source_files = Ok(gate_files());
        gateway.acting_login = Some("alice".to_string());
        gateway.open_requests_for_package = Ok(vec!["1407813".to_string()]);
        gateway.show_request = Ok(exact_open_submit_request("1407813"));
        gateway.file_submit = Err(GeectlError::new(
            ErrorKind::FiledForeignDuplicate,
            "filed submit request 1407813: duplicates foreign open submit request 1407000 for the same hop; the duplicate stands, do not retry",
        ));
        let report = run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, false)
            .expect("submitter run");
        assert_eq!(report.direct_filed, 1, "{:?}", report.outcomes);
        assert_eq!(report.escalated, 1, "{:?}", report.outcomes);
        assert_eq!(report.outcomes[0].outcome, "escalated");
        assert_eq!(report.outcomes[0].sr_id.as_deref(), Some("1407813"));
        let entry = queue.find("foo").expect("entry");
        assert_eq!(entry.status, "escalated");
        assert_eq!(entry.sr_id.as_deref(), Some("1407813"));
        assert!(entry.action_intent.is_none());
        assert_eq!(queue.srs_filed_today(), 1);
    }

    #[test]
    fn filed_foreign_lookup_miss_persists_duplicate_until_adoption_escalates() {
        // Cycle 1: filed-foreign, exact lookup misses. The
        // retained intent must carry the foreign-duplicate
        // condition, not a generic unresolved marker. Cycle 2:
        // one exact request is visible; adoption records the id
        // and escalates for the duplicate instead of filing
        // clean.
        let dry = live();
        let mut queue = test_queue();
        let tree = add_stamped_entry(&mut queue);
        queue
            .record_pending_filing("foo", submit_filing(tree.clone()), &dry)
            .expect("record filing");
        let mut gateway = FakeObsGateway::new();
        gateway.source_files = Ok(gate_files());
        gateway.acting_login = Some("alice".to_string());
        gateway.file_submit = Err(GeectlError::new(
            ErrorKind::FiledForeignDuplicate,
            "filed submit request 1407813: duplicates foreign open submit request 1407000 for the same hop; the duplicate stands, do not retry",
        ));
        let report = run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, false)
            .expect("submitter run");
        assert_eq!(report.direct_filed, 0, "{:?}", report.outcomes);
        let intent = queue
            .find("foo")
            .expect("entry")
            .action_intent
            .clone()
            .expect("intent retained");
        assert!(
            intent.contains("foreign duplicate"),
            "intent carries the duplicate condition: {intent}"
        );
        let mut filing = submit_filing(tree);
        filing.retry_after = Some("1".to_string());
        queue
            .record_pending_filing("foo", filing, &dry)
            .expect("re-record filing");
        gateway.open_requests_for_package = Ok(vec!["1407813".to_string()]);
        gateway.show_request = Ok(exact_open_submit_request("1407813"));
        gateway.file_submit = Ok(Some(("9999999".to_string(), Vec::new())));
        let report = run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, false)
            .expect("submitter run");
        assert_eq!(report.direct_filed, 1, "{:?}", report.outcomes);
        assert_eq!(report.escalated, 1, "{:?}", report.outcomes);
        assert_eq!(report.outcomes[0].sr_id.as_deref(), Some("1407813"));
        assert!(
            report.outcomes[0].reason.contains("foreign duplicate"),
            "{}",
            report.outcomes[0].reason
        );
        let entry = queue.find("foo").expect("entry");
        assert_eq!(entry.status, "escalated");
        assert_eq!(entry.sr_id.as_deref(), Some("1407813"));
        assert_eq!(queue.srs_filed_today(), 1);
        assert!(
            queue
                .outcomes
                .obs_submits
                .iter()
                .any(|row| row.id == "1407813"),
            "outcomes ledger records the landed SR"
        );
    }

    #[test]
    fn filed_foreign_lookup_auth_retains_marked_intent() {
        // The auth error is from the lookup after a known
        // filing, not a refused POST: stop for auth while
        // retaining the durable marker.
        let dry = live();
        let mut queue = test_queue();
        let tree = add_stamped_entry(&mut queue);
        queue
            .record_pending_filing("foo", submit_filing(tree), &dry)
            .expect("record filing");
        let mut gateway = FakeObsGateway::new();
        gateway.source_files = Ok(gate_files());
        gateway.acting_login = Some("alice".to_string());
        gateway.open_requests_for_package =
            Err(GeectlError::new(ErrorKind::AuthFailed, "unauthorized"));
        gateway.file_submit = Err(GeectlError::new(
            ErrorKind::FiledForeignDuplicate,
            "filed submit request 1407813: duplicates foreign open submit request 1407000 for the same hop; the duplicate stands, do not retry",
        ));
        let err = run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, false)
            .expect_err("auth stops the run");
        assert_eq!(err.kind(), ErrorKind::AuthFailed);
        let intent = queue
            .find("foo")
            .expect("entry")
            .action_intent
            .clone()
            .expect("intent retained through auth stop");
        assert!(intent.contains("foreign duplicate"), "{intent}");
    }

    #[test]
    fn residue_reconcile_read_failure_preserves_streak_and_attempt() {
        // Read-only reconciliation failure before any new POST:
        // the validator-refusal streak stands and the fresh
        // lock attempt is restored.
        let dry = live();
        let mut queue = test_queue();
        let tree = add_stamped_entry(&mut queue);
        let mut filing = submit_filing(tree);
        filing.validator_refusal_rule = Some("version-downgrade".to_string());
        filing.validator_refusal_count = 2;
        queue
            .record_pending_filing("foo", filing, &dry)
            .expect("record filing");
        queue
            .lock_entry("foo", "submitter", now_unix(), &dry)
            .unwrap();
        queue
            .record_action_intent("foo", "file SR for foo", &dry)
            .unwrap();
        queue.unlock_entry("foo", &dry).unwrap();
        let attempts_before = queue.find("foo").expect("entry").attempts;
        let mut gateway = FakeObsGateway::new();
        gateway.source_files = Ok(gate_files());
        gateway.acting_login = Some("alice".to_string());
        gateway.open_requests_for_package =
            Err(GeectlError::new(ErrorKind::NetworkError, "transport error"));
        let report = run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, false)
            .expect("submitter run");
        assert_eq!(report.escalated, 0, "{:?}", report.outcomes);
        let entry = queue.find("foo").expect("entry");
        assert!(entry.action_intent.is_some(), "intent retained");
        assert_eq!(entry.attempts, attempts_before, "fresh attempt restored");
        let filing = entry.pending_filing.as_ref().expect("filing kept");
        assert_eq!(filing.validator_refusal_count, 2, "streak preserved");
        assert_eq!(
            filing.validator_refusal_rule.as_deref(),
            Some("version-downgrade")
        );
    }

    #[test]
    fn post_failure_ambiguous_kinds_retain_intent() {
        // Every kind that can surface after the POST may have
        // landed — transport, timeout, 5xx, redirect, internal,
        // TLS, and the response-side kinds (an unreadable or
        // oversized response, a post-create search refusal) —
        // is ambiguous: the intent stays unresolved. Proven
        // refusals clear it. A validator refusal proves nothing
        // landed whatever kind carries it.
        for kind in [
            ErrorKind::NetworkError,
            ErrorKind::Timeout,
            ErrorKind::ServerError,
            ErrorKind::Redirect,
            ErrorKind::InternalError,
            ErrorKind::TlsError,
            ErrorKind::ContentTooLarge,
            ErrorKind::UndecodableContent,
            ErrorKind::UnsupportedContentEncoding,
            ErrorKind::ResultLimitExceeded,
            ErrorKind::SearchTooBroad,
        ] {
            let err = FilingError::from_error(GeectlError::new(kind, "post failed"));
            assert!(post_failure_ambiguous(&err), "{kind:?} must be ambiguous");
        }
        for kind in [
            ErrorKind::InvalidInput,
            ErrorKind::AuthFailed,
            ErrorKind::AlreadyExists,
            ErrorKind::RateLimited,
            ErrorKind::NotFound,
            ErrorKind::ValidationFailed,
            ErrorKind::ConfigError,
            ErrorKind::MissingCredentials,
            ErrorKind::CredentialsNotForwarded,
            ErrorKind::UnsupportedFlagForBackend,
        ] {
            let err = FilingError::from_error(GeectlError::new(kind, "post refused"));
            assert!(!post_failure_ambiguous(&err), "{kind:?} must be a refusal");
        }
        let mut err =
            FilingError::from_error(GeectlError::new(ErrorKind::ServerError, "validator"));
        err.validator_refusal_rule = Some("version-downgrade".to_string());
        assert!(!post_failure_ambiguous(&err));
    }

    #[test]
    fn filed_foreign_submit_ambiguous_exact_records_one_id_and_escalates() {
        // The submit filed next to a foreign duplicate and two
        // exact open requests stand: which one this POST landed
        // is undecidable, but one filing landed, so one exact id
        // records (sr_id, cap count) and the escalation names
        // every exact id for the human declining the duplicates.
        // Escalating with no id would lose the cap count.
        let dry = live();
        let mut queue = test_queue();
        let tree = add_stamped_entry(&mut queue);
        queue
            .record_pending_filing("foo", submit_filing(tree), &dry)
            .expect("record filing");
        let mut gateway = FakeObsGateway::new();
        gateway.source_files = Ok(gate_files());
        gateway.acting_login = Some("alice".to_string());
        gateway.open_requests_for_package = Ok(vec!["1407814".to_string(), "1407813".to_string()]);
        gateway.show_request_by_id.insert(
            "1407813".to_string(),
            Ok(exact_open_submit_request("1407813")),
        );
        gateway.show_request_by_id.insert(
            "1407814".to_string(),
            Ok(exact_open_submit_request("1407814")),
        );
        gateway.file_submit = Err(GeectlError::new(
            ErrorKind::FiledForeignDuplicate,
            "filed submit request 1407814: duplicates foreign open submit request 1407000 for the same hop; the duplicate stands, do not retry",
        ));
        let report = run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, false)
            .expect("submitter run");
        assert_eq!(report.direct_filed, 1, "{:?}", report.outcomes);
        assert_eq!(report.escalated, 1, "{:?}", report.outcomes);
        assert_eq!(report.outcomes[0].sr_id.as_deref(), Some("1407813"));
        assert!(
            report.outcomes[0].reason.contains("1407813")
                && report.outcomes[0].reason.contains("1407814"),
            "{}",
            report.outcomes[0].reason
        );
        // Honest recording wording: the geectl error names
        // 1407814 as the filed request, so the reason must not
        // assert the recorded 1407813 is the one this filing
        // landed as — it records one exact id, undecidably.
        assert!(
            report.outcomes[0]
                .reason
                .contains("recording 1407813 as filed")
                && !report.outcomes[0].reason.contains("filed as 1407813"),
            "{}",
            report.outcomes[0].reason
        );
        let entry = queue.find("foo").expect("entry");
        assert_eq!(entry.status, "escalated");
        assert_eq!(entry.sr_id.as_deref(), Some("1407813"));
        assert!(entry.action_intent.is_none());
        assert_eq!(queue.srs_filed_today(), 1);
    }

    #[test]
    fn ambiguous_submit_residue_multiple_exact_records_one_id_and_escalates() {
        // Residue intent with multiple exact open requests: one
        // of them is the possibly-landed POST, so one exact id
        // records for the cap and the escalation names the
        // intent and every exact id instead of consuming the
        // intent with no filed evidence.
        let dry = live();
        let mut queue = test_queue();
        let tree = add_stamped_entry(&mut queue);
        queue
            .record_pending_filing("foo", submit_filing(tree.clone()), &dry)
            .expect("record filing");
        let mut gateway = FakeObsGateway::new();
        gateway.source_files = Ok(gate_files());
        gateway.acting_login = Some("alice".to_string());
        gateway.file_submit = Err(GeectlError::new(ErrorKind::NetworkError, "transport error"));
        run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, false)
            .expect("submitter run");
        assert!(queue.find("foo").expect("entry").action_intent.is_some());
        let mut filing = submit_filing(tree);
        filing.retry_after = Some("1".to_string());
        queue
            .record_pending_filing("foo", filing, &dry)
            .expect("re-record filing");
        gateway.open_requests_for_package = Ok(vec!["1407814".to_string(), "1407813".to_string()]);
        gateway.show_request_by_id.insert(
            "1407813".to_string(),
            Ok(exact_open_submit_request("1407813")),
        );
        gateway.show_request_by_id.insert(
            "1407814".to_string(),
            Ok(exact_open_submit_request("1407814")),
        );
        gateway.file_submit = Ok(Some(("9999999".to_string(), Vec::new())));
        let report = run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, false)
            .expect("submitter run");
        assert_eq!(report.direct_filed, 1, "{:?}", report.outcomes);
        assert_eq!(report.escalated, 1, "{:?}", report.outcomes);
        assert_eq!(report.outcomes[0].sr_id.as_deref(), Some("1407813"));
        assert!(
            report.outcomes[0].reason.contains("1407813")
                && report.outcomes[0].reason.contains("1407814")
                && report.outcomes[0].reason.contains("unreconciled intent"),
            "{}",
            report.outcomes[0].reason
        );
        let entry = queue.find("foo").expect("entry");
        assert_eq!(entry.status, "escalated");
        assert_eq!(entry.sr_id.as_deref(), Some("1407813"));
        assert!(entry.action_intent.is_none());
        assert_eq!(queue.srs_filed_today(), 1);
    }

    #[test]
    fn ambiguous_maintenance_residue_escalates_without_adopting_a_lookalike() {
        let dry = live();
        let mut queue = test_queue();
        let tree = add_stamped_leap156_entry(&mut queue);
        queue
            .record_pending_filing("foo", maintenance_obs_filing(tree.clone()), &dry)
            .expect("record filing");
        let mut gateway = FakeObsGateway::new();
        gateway.source_files = Ok(gate_files());
        gateway.acting_login = Some("alice".to_string());
        pin_maintenance_builds(&mut gateway);
        gateway.file_maintenance_update =
            Err(GeectlError::new(ErrorKind::NetworkError, "transport error"));
        run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, false)
            .expect("submitter run");
        assert!(queue.find("foo").expect("entry").action_intent.is_some());
        let mut filing = maintenance_obs_filing(tree);
        filing.retry_after = Some("1".to_string());
        queue
            .record_pending_filing("foo", filing, &dry)
            .expect("re-record filing");
        gateway.search_requests = Ok(vec![parse_request(
            r#"<request id="1407900" creator="alice">
  <action type="maintenance_incident">
    <source project="home:scarabeus_iv:branches:OBS_Maintained:foo" package="foo.openSUSE_Leap_15.6_Update" />
    <target project="openSUSE:Maintenance" package="foo" />
    <options><sourceupdate>cleanup</sourceupdate></options>
  </action>
  <state name="new" who="alice" when="2026-12-02T00:00:00" />
  <description>Update foo to 2.0</description>
</request>"#,
        )
        .expect("parse exact incident")]);
        gateway.file_maintenance_update = Ok(Some(geectl::pull_request::Submitted {
            reference: geectl::pull_request::PullRequestRef::Obs(9999999),
            superseded: Vec::new(),
            warnings: Vec::new(),
            validator_findings: Vec::new(),
            validator_skipped: Vec::new(),
            provenance: None,
            freshness: None,
        }));
        let report = run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, false)
            .expect("submitter run");
        // The incident type exposes no pinned revision, so the
        // otherwise-exact incident may pin an older tree: it is
        // never adopted or recorded as filed, and the residue
        // escalates for a human instead of re-posting.
        assert_eq!(report.direct_filed, 0, "{:?}", report.outcomes);
        assert_eq!(report.escalated, 1, "{:?}", report.outcomes);
        assert_eq!(report.outcomes[0].sr_id, None);
        assert!(
            report.outcomes[0]
                .reason
                .contains("unreconciled action intent"),
            "{}",
            report.outcomes[0].reason
        );
        assert_eq!(queue.find("foo").expect("entry").status, "escalated");
    }

    #[test]
    fn ambiguous_maintenance_residue_escalates_despite_dead_search() {
        // Maintenance exact adoption is refused outright (the
        // incident type exposes no pinned revision), so the
        // search outcome cannot change the answer: a missing
        // acting login, a failed search, or a truncated search
        // must not defer the residue forever. The escalation
        // reason says an exact incident may stand but its pin
        // cannot be judged — never that no exact request stands.
        for (login, search) in [
            (
                None,
                Err(GeectlError::new(ErrorKind::NetworkError, "search down")),
            ),
            (
                Some("alice".to_string()),
                Err(GeectlError::new(ErrorKind::NetworkError, "search down")),
            ),
            (Some("alice".to_string()), Ok(Vec::new())),
        ] {
            let dry = live();
            let mut queue = test_queue();
            let tree = add_stamped_leap156_entry(&mut queue);
            queue
                .record_pending_filing("foo", maintenance_obs_filing(tree.clone()), &dry)
                .expect("record filing");
            let mut gateway = FakeObsGateway::new();
            gateway.source_files = Ok(gate_files());
            gateway.acting_login = Some("alice".to_string());
            pin_maintenance_builds(&mut gateway);
            gateway.file_maintenance_update =
                Err(GeectlError::new(ErrorKind::NetworkError, "transport error"));
            run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, false)
                .expect("submitter run");
            assert!(queue.find("foo").expect("entry").action_intent.is_some());
            let mut filing = maintenance_obs_filing(tree);
            filing.retry_after = Some("1".to_string());
            queue
                .record_pending_filing("foo", filing, &dry)
                .expect("re-record filing");
            gateway.acting_login = login;
            gateway.search_requests = search;
            gateway.file_maintenance_update = Ok(Some(geectl::pull_request::Submitted {
                reference: geectl::pull_request::PullRequestRef::Obs(9999999),
                superseded: Vec::new(),
                warnings: Vec::new(),
                validator_findings: Vec::new(),
                validator_skipped: Vec::new(),
                provenance: None,
                freshness: None,
            }));
            let report = run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, false)
                .expect("submitter run");
            assert_eq!(report.direct_filed, 0, "{:?}", report.outcomes);
            assert_eq!(report.escalated, 1, "{:?}", report.outcomes);
            assert_eq!(report.outcomes[0].sr_id, None);
            let reason = &report.outcomes[0].reason;
            assert!(reason.contains("may stand"), "{reason}");
            assert!(reason.contains("pinned source revision"), "{reason}");
            assert!(!reason.contains("no exact open request stands"), "{reason}");
            assert_eq!(queue.find("foo").expect("entry").status, "escalated");
        }
    }

    #[test]
    fn filed_foreign_maintenance_escalates_despite_dead_search() {
        // The incident filed beside a foreign duplicate: the
        // exact id cannot be adopted (its pin cannot be
        // judged), so the escalation is immediate with no id
        // recorded — a dead search or missing login must not
        // defer it, and the reason must not claim no exact
        // incident could be reconciled yet.
        let dry = live();
        let mut queue = test_queue();
        let tree = add_stamped_leap156_entry(&mut queue);
        queue
            .record_pending_filing("foo", maintenance_obs_filing(tree), &dry)
            .expect("record filing");
        let mut gateway = FakeObsGateway::new();
        gateway.source_files = Ok(gate_files());
        gateway.acting_login = None;
        pin_maintenance_builds(&mut gateway);
        gateway.search_requests = Err(GeectlError::new(ErrorKind::NetworkError, "search down"));
        gateway.file_maintenance_update = Err(GeectlError::new(
            ErrorKind::FiledForeignDuplicate,
            "filed maintenance incident 1407900: duplicates foreign open maintenance incident 1407000; the duplicate stands, do not retry",
        ));
        let report = run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, false)
            .expect("submitter run");
        assert_eq!(report.direct_filed, 0, "{:?}", report.outcomes);
        assert_eq!(report.escalated, 1, "{:?}", report.outcomes);
        assert_eq!(report.outcomes[0].sr_id, None);
        let reason = &report.outcomes[0].reason;
        assert!(reason.contains("may stand"), "{reason}");
        assert!(reason.contains("pinned source revision"), "{reason}");
        assert!(reason.contains("foreign duplicate"), "{reason}");
        assert!(!reason.contains("could be reconciled yet"), "{reason}");
        assert_eq!(queue.find("foo").expect("entry").status, "escalated");
    }

    #[test]
    fn exact_forward_without_acting_login_is_not_adopted() {
        // Identity fail-closed, the forward sibling: with no
        // acting login a foreign creator's exact forward is
        // never adopted, and the lookup refuses before
        // searching.
        for login in [None, Some("  ".to_string())] {
            let mut gateway = forward_filing_gateway();
            gateway.acting_login = login;
            gateway.search_requests = Ok(vec![forward_request_xml(
                "1005",
                "new",
                "mallory",
                "Forwarded request #1001 from alice\n\nUpdate foo to 2.0",
            )]);
            let candidate = refusal_candidate();
            let err = match exact_forward(
                &gateway,
                &candidate,
                "foo",
                "Forwarded request #1001 from alice\n\nUpdate foo to 2.0",
                &[RequestState::New, RequestState::Review],
                crate::test_support::TEST_SOURCE_SRCMD5,
            ) {
                Ok(_) => panic!("loginless exact forward must not adopt"),
                Err(err) => err,
            };
            assert!(err.to_string().contains("no acting OBS identity"), "{err}");
        }
    }

    #[test]
    fn forward_ambiguous_post_retains_intent_proven_refusal_clears() {
        let dry = live();
        let original = parse_request(accepted_request_xml()).expect("parse request");
        let candidate = refusal_candidate();
        // Ambiguous: intent retained unresolved.
        let mut queue = test_queue();
        queue.reviews_mut().push(forward_record());
        let mut gateway = forward_filing_gateway();
        gateway.file_forward = Err(GeectlError::new(ErrorKind::NetworkError, "transport error"));
        let outcome = file_forward(
            &mut queue,
            &gateway,
            &config(Some(10)),
            &candidate,
            &original,
            &candidate.package,
            &dry,
        )
        .expect("forward call");
        assert!(matches!(outcome, ForwardOutcome::Skipped(_)));
        let record = queue.find_review("default", "obs:1001").expect("record");
        assert_eq!(
            record.pending_action_intent.as_deref(),
            Some("file forward for foo"),
            "ambiguous forward POST cleared the durable intent"
        );
        // Proven refusal: intent clears.
        let mut queue = test_queue();
        queue.reviews_mut().push(forward_record());
        let gateway = refusing_forward_gateway();
        let outcome = file_forward(
            &mut queue,
            &gateway,
            &config(Some(10)),
            &candidate,
            &original,
            &candidate.package,
            &dry,
        )
        .expect("forward call");
        assert!(matches!(outcome, ForwardOutcome::Skipped(_)));
        let record = queue.find_review("default", "obs:1001").expect("record");
        assert!(record.pending_action_intent.is_none());
    }

    #[test]
    fn forward_filed_foreign_miss_persists_duplicate_until_reconcile_escalates() {
        let dry = live();
        let original = parse_request(accepted_request_xml()).expect("parse request");
        let candidate = refusal_candidate();
        let mut queue = test_queue();
        queue.reviews_mut().push(forward_record());
        let mut gateway = forward_filing_gateway();
        gateway.file_forward = Err(GeectlError::new(
            ErrorKind::FiledForeignDuplicate,
            "filed submit request 1005: duplicates foreign open submit request 1003 for the same hop; the duplicate stands, do not retry",
        ));
        gateway.search_requests = Ok(Vec::new());
        let outcome = file_forward(
            &mut queue,
            &gateway,
            &config(Some(10)),
            &candidate,
            &original,
            &candidate.package,
            &dry,
        )
        .expect("forward call");
        assert!(matches!(outcome, ForwardOutcome::Skipped(_)));
        let intent = queue
            .find_review("default", "obs:1001")
            .expect("record")
            .pending_action_intent
            .clone()
            .expect("intent retained");
        assert!(intent.contains("foreign duplicate"), "{intent}");
        // Later live evaluation: one exact MineOpen forward.
        // Adoption records the id and escalates for the
        // duplicate instead of a normal reconciliation.
        let mut gateway = forward_filing_gateway();
        gateway.open_requests_for_package = Ok(vec!["1005".to_string()]);
        gateway
            .show_request_by_id
            .insert("1005".to_string(), Ok(exact_forward_request("1005", "new")));
        gateway.search_requests = Ok(vec![exact_forward_request("1005", "new")]);
        let outcome =
            evaluate_forward_for_record(&mut queue, &gateway, &config(Some(10)), &candidate, &dry)
                .expect("forward evaluation");
        let ForwardOutcome::Escalated(reason) = outcome else {
            panic!("marked reconcile escalates");
        };
        assert!(reason.contains("foreign duplicate"), "{reason}");
        assert!(reason.contains("1005"), "{reason}");
        let record = queue.find_review("default", "obs:1001").expect("record");
        assert_eq!(record.self_filed_id.as_deref(), Some("1005"));
        assert_eq!(queue.srs_filed_today(), 1);
    }

    #[test]
    fn forward_unprovable_pin_escalates_instead_of_deferring() {
        // A deterministic unprovable pin (no binding revision, a
        // git SHA, an unparsable binding, a floating expansion)
        // can never reconcile on retry: like build_forward_payload's
        // Fatal arm it escalates, naming the intent and noting
        // the pin is re-derived from the current binding.
        for (binding, floats) in [
            (None, false),
            (
                Some("0123456789abcdef0123456789abcdef01234567".to_string()),
                false,
            ),
            (Some("not a revision!!".to_string()), false),
            (Some("1".to_string()), true),
        ] {
            let dry = live();
            let mut queue = test_queue();
            let mut record = forward_record();
            record.pending_action_intent = Some("file forward for foo".to_string());
            queue.reviews_mut().push(record);
            let mut candidate = refusal_candidate();
            candidate.binding_head = binding.clone();
            let mut gateway = forward_filing_gateway();
            gateway.source_expansion_floats = floats;
            gateway.open_requests_for_package = Ok(vec!["1005".to_string()]);
            gateway
                .show_request_by_id
                .insert("1005".to_string(), Ok(exact_forward_request("1005", "new")));
            gateway.search_requests = Ok(vec![exact_forward_request("1005", "new")]);
            let outcome = evaluate_forward_for_record(
                &mut queue,
                &gateway,
                &config(Some(10)),
                &candidate,
                &dry,
            )
            .expect("forward evaluation");
            let ForwardOutcome::Escalated(reason) = outcome else {
                panic!("binding {binding:?} floats {floats}: unprovable pin must escalate");
            };
            assert!(reason.contains("cannot judge an exact forward"), "{reason}");
            assert!(reason.contains("unreconciled action intent"), "{reason}");
            assert!(reason.contains("re-derived from the current"), "{reason}");
        }
    }

    #[test]
    fn forward_post_auth_clears_intent_lookup_auth_retains_marked() {
        let dry = live();
        let original = parse_request(accepted_request_xml()).expect("parse request");
        let candidate = refusal_candidate();
        // Definite POST auth rejection: proven refusal, clear.
        let mut queue = test_queue();
        queue.reviews_mut().push(forward_record());
        let mut gateway = forward_filing_gateway();
        gateway.file_forward = Err(GeectlError::new(ErrorKind::AuthFailed, "unauthorized"));
        let err = file_forward(
            &mut queue,
            &gateway,
            &config(Some(10)),
            &candidate,
            &original,
            &candidate.package,
            &dry,
        )
        .err()
        .expect("auth stops");
        assert_eq!(err.kind(), ErrorKind::AuthFailed);
        assert!(
            queue
                .find_review("default", "obs:1001")
                .expect("record")
                .pending_action_intent
                .is_none(),
            "POST auth refusal clears the forward intent"
        );
        // Auth during the post-filing exact lookup: retain marked.
        let mut queue = test_queue();
        queue.reviews_mut().push(forward_record());
        let mut gateway = forward_filing_gateway();
        gateway.file_forward = Err(GeectlError::new(
            ErrorKind::FiledForeignDuplicate,
            "filed submit request 1005: duplicates foreign open submit request 1003 for the same hop; the duplicate stands, do not retry",
        ));
        gateway.search_requests = Err(GeectlError::new(ErrorKind::AuthFailed, "unauthorized"));
        let err = file_forward(
            &mut queue,
            &gateway,
            &config(Some(10)),
            &candidate,
            &original,
            &candidate.package,
            &dry,
        )
        .err()
        .expect("auth stops");
        assert_eq!(err.kind(), ErrorKind::AuthFailed);
        let intent = queue
            .find_review("default", "obs:1001")
            .expect("record")
            .pending_action_intent
            .clone()
            .expect("intent retained");
        assert!(intent.contains("foreign duplicate"), "{intent}");
    }

    #[test]
    fn forward_with_foreign_intent_defers_without_erasing_it() {
        let dry = live();
        let original = parse_request(accepted_request_xml()).expect("parse request");
        let candidate = refusal_candidate();
        let mut queue = test_queue();
        let mut record = forward_record();
        record.pending_action_intent = Some("follow-up write on obs:1001".to_string());
        queue.reviews_mut().push(record);
        let gateway = forward_filing_gateway();
        let outcome = file_forward(
            &mut queue,
            &gateway,
            &config(Some(10)),
            &candidate,
            &original,
            &candidate.package,
            &dry,
        )
        .expect("forward call");
        assert!(matches!(outcome, ForwardOutcome::Skipped(_)));
        assert!(gateway.file_forward_payloads().is_empty(), "no POST");
        assert_eq!(
            queue
                .find_review("default", "obs:1001")
                .expect("record")
                .pending_action_intent
                .as_deref(),
            Some("follow-up write on obs:1001")
        );
    }

    #[test]
    fn exact_forward_rejects_an_old_revision_lookalike() {
        // Otherwise exact, but pinning an older tree (or no
        // revision): never adopted as this filing. The correct
        // pin adopts, and ambiguity counts only correct pins.
        let candidate = refusal_candidate();
        let description = "Forwarded request #1001 from alice\n\nUpdate foo to 2.0";
        let pin = crate::test_support::TEST_SOURCE_SRCMD5;
        let varied = |id: &str, rev: Option<&str>| {
            let mut request = exact_forward_request(id, "new");
            if let RequestAction::Submit { source_rev, .. } = &mut request.actions[0] {
                *source_rev = rev.map(str::to_string);
            }
            request
        };
        for (label, requests, adopted) in [
            (
                "old revision",
                vec![varied("1005", Some("oldrev123"))],
                None,
            ),
            ("unpinned", vec![varied("1005", None)], None),
            ("correct pin", vec![varied("1005", Some(pin))], Some("1005")),
            (
                "old beside correct",
                vec![varied("1006", Some("oldrev123")), varied("1005", Some(pin))],
                Some("1005"),
            ),
        ] {
            let mut gateway = forward_filing_gateway();
            gateway.search_requests = Ok(requests);
            let exact = exact_forward(
                &gateway,
                &candidate,
                "foo",
                description,
                &[RequestState::New, RequestState::Review],
                pin,
            )
            .expect("exact read");
            match adopted {
                Some(id) => assert!(
                    matches!(&exact, ExactOpenSr::Adopted(found) if found == id),
                    "{label}: {exact:?}"
                ),
                None => assert!(matches!(exact, ExactOpenSr::None), "{label}: {exact:?}"),
            }
        }
    }

    #[test]
    fn exact_forward_rejects_multi_action_branch_and_metadata() {
        let dry = live();
        let candidate = refusal_candidate();
        let description = "Forwarded request #1001 from alice\n\nUpdate foo to 2.0";
        for (label, xml) in [
            (
                "multi-action",
                format!(
                    r#"<request id="1005" creator="alice">
  <action type="submit">
    <source project="devel:languages:python" package="foo" rev="0123456789abcdef0123456789abcdef" />
    <target project="openSUSE:Factory" package="foo" rev="0123456789abcdef0123456789abcdef" />
  </action>
  <action type="submit">
    <source project="devel:languages:python" package="bar" />
    <target project="openSUSE:Factory" package="bar" />
  </action>
  <state name="new" who="alice" when="2026-12-02T00:00:00" />
  <description>{description}</description>
</request>"#
                ),
            ),
            (
                "branch source",
                format!(
                    r#"<request id="1005" creator="alice">
  <action type="submit">
    <source project="home:alice:branches:devel:languages:python" package="foo" rev="0123456789abcdef0123456789abcdef" />
    <target project="openSUSE:Factory" package="foo" rev="0123456789abcdef0123456789abcdef" />
  </action>
  <state name="new" who="alice" when="2026-12-02T00:00:00" />
  <description>{description}</description>
</request>"#
                ),
            ),
            (
                "cleanup option",
                format!(
                    r#"<request id="1005" creator="alice">
  <action type="submit">
    <source project="devel:languages:python" package="foo" rev="0123456789abcdef0123456789abcdef" />
    <target project="openSUSE:Factory" package="foo" rev="0123456789abcdef0123456789abcdef" />
    <options><sourceupdate>cleanup</sourceupdate></options>
  </action>
  <state name="new" who="alice" when="2026-12-02T00:00:00" />
  <description>{description}</description>
</request>"#
                ),
            ),
            (
                "title metadata",
                format!(
                    r#"<request id="1005" creator="alice">
  <action type="submit">
    <source project="devel:languages:python" package="foo" rev="0123456789abcdef0123456789abcdef" />
    <target project="openSUSE:Factory" package="foo" rev="0123456789abcdef0123456789abcdef" />
  </action>
  <state name="new" who="alice" when="2026-12-02T00:00:00" />
  <title>hand shaped</title>
  <description>{description}</description>
</request>"#
                ),
            ),
        ] {
            let mut gateway = forward_filing_gateway();
            gateway.search_requests = Ok(vec![parse_request(&xml).expect("parse request")]);
            let exact = exact_forward(
                &gateway,
                &candidate,
                "foo",
                description,
                &[RequestState::New, RequestState::Review],
                crate::test_support::TEST_SOURCE_SRCMD5,
            )
            .expect("exact read");
            assert!(
                matches!(exact, ExactOpenSr::None),
                "{label} must not adopt as exact"
            );
        }
        let _ = dry;
    }

    /// One forward request to Factory for foo, in `state`, by
    /// `creator`, carrying `description` — the exact forward the
    /// ambiguous POST filed when the description is the payload's
    /// (`Forwarded request #1001 from alice` over the original).
    fn forward_request_xml(id: &str, state: &str, creator: &str, description: &str) -> Request {
        parse_request(&format!(
            r#"<request id="{id}" creator="{creator}">
  <action type="submit">
    <source project="devel:languages:python" package="foo" rev="0123456789abcdef0123456789abcdef" />
    <target project="openSUSE:Factory" package="foo" />
  </action>
  <state name="{state}" who="{creator}" when="2026-12-02T00:00:00" />
  <description>{description}</description>
</request>"#
        ))
        .expect("parse forward request")
    }

    fn exact_forward_request(id: &str, state: &str) -> Request {
        forward_request_xml(
            id,
            state,
            "alice",
            "Forwarded request #1001 from alice\n\nUpdate foo to 2.0",
        )
    }

    /// A queue whose forward record carries the retained intent
    /// an ambiguous forward POST leaves behind.
    fn intent_queue() -> Queue {
        let mut queue = test_queue();
        let mut record = forward_record();
        record.pending_action_intent = Some("file forward for foo".to_string());
        queue.reviews_mut().push(record);
        queue
    }

    #[test]
    fn forward_filed_decision_dedup_normalizes_instance_both_sides() {
        // "" and "default" are one instance in the (instance, id)
        // key, on both sides of the dedup: a legacy empty-instance
        // decision is the default instance's filing, never a
        // wildcard matching any candidate instance, and a
        // "default" decision dedups an unlabeled candidate
        // instead of re-dating a duplicate into today's cap.
        let dry = live();
        let yesterday = (now_unix() - 86_400).to_string();
        let seed = |queue: &mut Queue, instance: &str| {
            queue.record_decision(
                DecisionRecord {
                    package: "foo".to_string(),
                    decision: "filed".to_string(),
                    landed_id: Some("1005".to_string()),
                    at: yesterday.clone(),
                    instance: instance.to_string(),
                },
                &dry,
            );
        };
        // Legacy "" decision, candidate on another instance:
        // distinct (instance, id), so the decision records and
        // the cap counts it today.
        let mut queue = test_queue();
        seed(&mut queue, "");
        let mut candidate = refusal_candidate();
        candidate.instance = "other".to_string();
        record_forward_filed_decision(&mut queue, &candidate, "1005", &dry)
            .expect("record decision");
        assert_eq!(queue.decisions().len(), 2, "other instance records its own");
        assert_eq!(queue.srs_filed_today(), 1, "the cap counts it today");
        // "default" decision, unlabeled candidate: the same
        // (instance, id), so nothing re-records or re-dates.
        let mut queue = test_queue();
        seed(&mut queue, "default");
        let mut candidate = refusal_candidate();
        candidate.instance = String::new();
        record_forward_filed_decision(&mut queue, &candidate, "1005", &dry)
            .expect("record decision");
        assert_eq!(queue.decisions().len(), 1, "same instance dedups");
        assert_eq!(queue.srs_filed_today(), 0, "no re-dated duplicate");
        // Legacy "" decision, "default" candidate: the same
        // (instance, id) the other way round.
        let mut queue = test_queue();
        seed(&mut queue, "");
        record_forward_filed_decision(&mut queue, &refusal_candidate(), "1005", &dry)
            .expect("record decision");
        assert_eq!(
            queue.decisions().len(),
            1,
            "legacy row is the default filing"
        );
        assert_eq!(queue.srs_filed_today(), 0, "no re-dated duplicate");
    }

    #[test]
    fn forward_ambiguous_reconcile_records_exact_id_and_cap_per_verdict() {
        // The retained intent reconciles on live re-evaluation:
        // MineOpen, Forwarded and MineDeclined each prove the
        // ambiguous POST landed, so the exact forward in that
        // verdict's state records its id and the daily-cap count
        // — clearing the intent with a no-id detection loses
        // both, unlike the submit/maintenance residue arms.
        let dry = live();
        for (state, verdict) in [
            ("new", "MINE-OPEN"),
            ("accepted", "FORWARDED"),
            ("declined", "MINE-DECLINED"),
        ] {
            let mut queue = intent_queue();
            let mut gateway = forward_filing_gateway();
            let exact = exact_forward_request("1005", state);
            if state == "new" {
                gateway.open_requests_for_package = Ok(vec!["1005".to_string()]);
                gateway
                    .show_request_by_id
                    .insert("1005".to_string(), Ok(exact.clone()));
            }
            gateway.search_requests = Ok(vec![exact]);
            let outcome = evaluate_forward_for_record(
                &mut queue,
                &gateway,
                &config(Some(10)),
                &refusal_candidate(),
                &dry,
            )
            .expect("forward evaluation");
            assert!(
                matches!(outcome, ForwardOutcome::Done),
                "{verdict}: nothing re-files"
            );
            assert!(
                gateway.file_forward_payloads().is_empty(),
                "{verdict}: the reconcile never re-POSTs"
            );
            let record = queue.find_review("default", "obs:1001").expect("record");
            assert_eq!(
                record.forward_verdict.as_deref(),
                Some(verdict),
                "{verdict} verdict stands"
            );
            assert!(record.self_filed, "{verdict}: self-filed marks");
            assert_eq!(
                record.self_filed_id.as_deref(),
                Some("1005"),
                "{verdict}: the exact id records"
            );
            assert!(
                record.pending_action_intent.is_none(),
                "{verdict}: the intent reconciles"
            );
            assert_eq!(queue.srs_filed_today(), 1, "{verdict}: the cap counts it");
            assert!(
                queue.decisions().iter().any(|decision| {
                    decision.decision == "filed" && decision.landed_id.as_deref() == Some("1005")
                }),
                "{verdict}: the filed decision records the exact id"
            );
        }
    }

    #[test]
    fn forward_ambiguous_reconcile_multiple_exact_records_one_and_escalates() {
        // Two exact open forwards stand after the ambiguous
        // POST: one filing landed among them, so one exact id
        // records (cap count) and the escalation names them all
        // and the intent — the submit-residue rule.
        let dry = live();
        let mut queue = intent_queue();
        let mut gateway = forward_filing_gateway();
        gateway.open_requests_for_package = Ok(vec!["1006".to_string(), "1005".to_string()]);
        for id in ["1005", "1006"] {
            gateway
                .show_request_by_id
                .insert(id.to_string(), Ok(exact_forward_request(id, "new")));
        }
        gateway.search_requests = Ok(vec![
            exact_forward_request("1006", "new"),
            exact_forward_request("1005", "new"),
        ]);
        let outcome = evaluate_forward_for_record(
            &mut queue,
            &gateway,
            &config(Some(10)),
            &refusal_candidate(),
            &dry,
        )
        .expect("forward evaluation");
        let ForwardOutcome::Escalated(reason) = outcome else {
            panic!("multiple exact forwards escalate");
        };
        assert!(
            reason.contains("1005") && reason.contains("1006"),
            "the escalation names every exact forward: {reason}"
        );
        assert!(
            reason.contains("recording 1005 as filed"),
            "honest recording wording: {reason}"
        );
        assert!(
            reason.contains("file forward for foo"),
            "the escalation names the intent: {reason}"
        );
        let record = queue.find_review("default", "obs:1001").expect("record");
        assert_eq!(record.status, "escalated");
        assert_eq!(record.self_filed_id.as_deref(), Some("1005"));
        assert!(record.pending_action_intent.is_none());
        assert_eq!(queue.srs_filed_today(), 1);
    }

    #[test]
    fn forward_ambiguous_reconcile_no_exact_claims_no_id() {
        // No exact forward stands: the verdict's forward is not
        // this filing (a foreign accepted forward, an own open
        // forward under another description), so the intent
        // clears on the detection with no id and no cap count —
        // never claim another filing as ours.
        let dry = live();
        for (state, verdict, request) in [
            (
                "accepted",
                "FORWARDED",
                forward_request_xml(
                    "1005",
                    "accepted",
                    "bob",
                    "Forwarded request #1001 from alice\n\nUpdate foo to 2.0",
                ),
            ),
            (
                "new",
                "MINE-OPEN",
                forward_request_xml("1005", "new", "alice", "Forward foo by hand"),
            ),
        ] {
            let mut queue = intent_queue();
            let mut gateway = forward_filing_gateway();
            if state == "new" {
                gateway.open_requests_for_package = Ok(vec!["1005".to_string()]);
                gateway
                    .show_request_by_id
                    .insert("1005".to_string(), Ok(request.clone()));
            }
            gateway.search_requests = Ok(vec![request]);
            let outcome = evaluate_forward_for_record(
                &mut queue,
                &gateway,
                &config(Some(10)),
                &refusal_candidate(),
                &dry,
            )
            .expect("forward evaluation");
            assert!(matches!(outcome, ForwardOutcome::Done), "{verdict}");
            let record = queue.find_review("default", "obs:1001").expect("record");
            assert_eq!(record.forward_verdict.as_deref(), Some(verdict));
            assert_eq!(record.self_filed_id, None, "{verdict}: no id claimed");
            assert!(record.pending_action_intent.is_none(), "{verdict}");
            assert_eq!(queue.srs_filed_today(), 0, "{verdict}: no cap claimed");
        }
    }

    #[test]
    fn forward_ambiguous_reconcile_in_factory_exact_declined_records() {
        // IN-FACTORY masks an unfixed own decline: Factory holds
        // current files, whoever landed them — but the exact
        // declined forward proves our ambiguous POST landed, so
        // its id and cap count record before the intent clears.
        let dry = live();
        let mut queue = intent_queue();
        let mut gateway = forward_filing_gateway();
        gateway.source_file_by_key.insert(
            (
                "openSUSE:Factory".to_string(),
                "foo".to_string(),
                "foo.spec".to_string(),
            ),
            "Name: foo\nVersion: 2.0\n".to_string(),
        );
        gateway.search_requests = Ok(vec![exact_forward_request("1005", "declined")]);
        let outcome = evaluate_forward_for_record(
            &mut queue,
            &gateway,
            &config(Some(10)),
            &refusal_candidate(),
            &dry,
        )
        .expect("forward evaluation");
        assert!(matches!(outcome, ForwardOutcome::Done));
        let record = queue.find_review("default", "obs:1001").expect("record");
        assert_eq!(record.forward_verdict.as_deref(), Some("IN-FACTORY"));
        assert_eq!(record.self_filed_id.as_deref(), Some("1005"));
        assert!(record.pending_action_intent.is_none());
        assert_eq!(queue.srs_filed_today(), 1);
    }

    #[test]
    fn forward_ambiguous_reconcile_ask_exact_records_before_escalating() {
        // An Ask verdict consumes the intent in the escalation:
        // a foreign open forward asks MAINTAINERS over a fixed
        // exact decline, and the exact id and cap count record
        // before the escalation consumes the intent.
        let dry = live();
        let mut queue = intent_queue();
        let mut gateway = forward_filing_gateway();
        gateway.open_requests_for_package = Ok(vec!["1006".to_string()]);
        gateway.show_request_by_id.insert(
            "1006".to_string(),
            Ok(forward_request_xml(
                "1006",
                "new",
                "bob",
                "Forward foo by hand",
            )),
        );
        let mut declined = exact_forward_request("1005", "declined");
        for action in &mut declined.actions {
            if let RequestAction::Submit { source_rev, .. } = action {
                *source_rev = Some(crate::test_support::TEST_SOURCE_SRCMD5.to_string());
            }
        }
        gateway.search_requests = Ok(vec![declined]);
        gateway.source_revision_carries_current = Ok(false);
        let outcome = evaluate_forward_for_record(
            &mut queue,
            &gateway,
            &config(Some(10)),
            &refusal_candidate(),
            &dry,
        )
        .expect("forward evaluation");
        let ForwardOutcome::Asked(reason) = outcome else {
            panic!("the foreign open forward asks");
        };
        assert!(
            reason.contains("1005") && reason.contains("file forward for foo"),
            "the escalation names the exact id and the intent: {reason}"
        );
        let record = queue.find_review("default", "obs:1001").expect("record");
        assert_eq!(record.status, "escalated");
        assert_eq!(record.self_filed_id.as_deref(), Some("1005"));
        assert!(record.pending_action_intent.is_none());
        assert_eq!(queue.srs_filed_today(), 1);
    }

    #[test]
    fn forward_ambiguous_reconcile_due_exact_declined_counts_beside_refile() {
        // A fixed exact decline folds to DUE and the forward
        // re-files the changed tree: the landed declined filing
        // counts beside the new one — clearing the retained
        // intent for the re-POST must not lose its cap count.
        let dry = live();
        let mut queue = intent_queue();
        let mut gateway = forward_filing_gateway();
        let mut declined = exact_forward_request("1005", "declined");
        for action in &mut declined.actions {
            if let RequestAction::Submit { source_rev, .. } = action {
                *source_rev = Some(crate::test_support::TEST_SOURCE_SRCMD5.to_string());
            }
        }
        gateway.search_requests = Ok(vec![declined]);
        gateway.source_revision_carries_current = Ok(false);
        let outcome = evaluate_forward_for_record(
            &mut queue,
            &gateway,
            &config(Some(10)),
            &refusal_candidate(),
            &dry,
        )
        .expect("forward evaluation");
        assert!(
            matches!(&outcome, ForwardOutcome::Filed(id) if id == "1400001"),
            "the changed tree re-files"
        );
        let record = queue.find_review("default", "obs:1001").expect("record");
        assert_eq!(record.self_filed_id.as_deref(), Some("1400001"));
        assert!(record.pending_action_intent.is_none());
        assert_eq!(
            queue.srs_filed_today(),
            2,
            "the declined exact filing and the re-file both count"
        );
    }

    #[test]
    fn direct_submit_unparsable_cve_drops_and_escalates() {
        // An unparsable CVE fails the filing instead of vanishing
        // from the filed SR: the filing is dropped and escalated.
        let dry = live();
        let mut queue = test_queue();
        let tree = add_stamped_entry(&mut queue);
        let mut filing = submit_filing(tree);
        filing.cves = vec!["CVE-2026-12345".to_string(), "not-a-cve".to_string()];
        queue
            .record_pending_filing("foo", filing, &dry)
            .expect("record filing");
        let mut gateway = FakeObsGateway::new();
        gateway.source_files = Ok(gate_files());
        gateway.file_submit = Ok(Some(("1400001".to_string(), Vec::new())));
        let report = run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, false)
            .expect("submitter run");
        assert_eq!(report.direct_filed, 0);
        // An escalation is not a skip.
        assert_eq!(report.direct_skipped, 0);
        assert_eq!(report.escalated, 1);
        let entry = queue
            .entries()
            .iter()
            .find(|entry| entry.package == "foo")
            .expect("entry");
        assert!(entry.pending_filing.is_none());
        assert_eq!(entry.status, "escalated");
        assert!(
            entry
                .escalation_reason
                .as_deref()
                .unwrap_or_default()
                .contains("unparsable CVE"),
            "escalation names the bad CVE: {:?}",
            entry.escalation_reason
        );
    }

    #[test]
    fn direct_maintenance_gitea_dry_run_plans() {
        // Dry-run never records a pool stamp, so the pool-gate
        // re-check is skipped: the filing reports Planned, not
        // Stale.
        let live_dry = live();
        let mut queue = test_queue();
        let tree = add_stamped_leap_entry(&mut queue);
        queue
            .record_pending_filing("foo", maintenance_gitea_filing(tree), &live_dry)
            .expect("record filing");
        let mut gateway = FakeObsGateway::new();
        gateway.gitea_branch_files = Ok(gate_files());
        gateway.file_maintenance_update = Ok(None);
        pin_gitea_builds(&mut gateway);
        let dry = DryRun::new(true);
        let report = run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, false)
            .expect("submitter run");
        assert_eq!(report.direct_filed, 0);
        assert_eq!(report.direct_planned, 1);
        assert_eq!(report.direct_skipped, 0);
        let entry = queue
            .entries()
            .iter()
            .find(|entry| entry.package == "foo")
            .expect("entry");
        assert!(entry.pending_filing.is_some());
    }

    #[test]
    fn direct_maintenance_gitea_auth_stops_the_run() {
        // An auth failure on the Gitea arm stops the run with an
        // error: the filing stays for the next cycle, and a later
        // filing is never attempted.
        let dry = live();
        let mut queue = test_queue();
        let tree = add_stamped_leap_entry(&mut queue);
        queue
            .record_pending_filing("foo", maintenance_gitea_filing(tree), &dry)
            .expect("record filing");
        let bar = stamped_entry_for("bar");
        let bar_tree = bar.gate_stamp.as_ref().unwrap().tree.clone();
        queue.add(bar, DedupChecks::none(), &dry).expect("add bar");
        queue
            .record_pending_filing("bar", submit_filing_for("bar", bar_tree.clone()), &dry)
            .expect("record bar filing");
        record_go_verdict(&mut queue, "bar", &bar_tree, &dry);
        let mut gateway = FakeObsGateway::new();
        gateway.gitea_branch_files = Ok(gate_files());
        gateway.source_files = Ok(gate_files());
        pin_gitea_builds(&mut gateway);
        gateway.file_maintenance_update =
            Err(GeectlError::new(ErrorKind::AuthFailed, "unauthorized"));
        gateway.file_submit = Ok(Some(("1400001".to_string(), Vec::new())));
        let err = run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, false)
            .expect_err("an auth failure must fail the run");
        assert_eq!(err.kind(), ErrorKind::AuthFailed);
        assert!(
            err.to_string().contains("Gitea"),
            "the error names the forge: {err}"
        );
        assert!(
            err.to_string().contains("refresh"),
            "the error names the remediation: {err}"
        );
        for package in ["foo", "bar"] {
            let entry = queue
                .entries()
                .iter()
                .find(|entry| entry.package == package)
                .expect("entry");
            assert!(entry.pending_filing.is_some(), "{package} filing kept");
            assert_eq!(entry.status, "pending");
        }
    }

    #[test]
    fn direct_maintenance_invalid_input_retries() {
        // A non-duplicate InvalidInput is a transient failure, not
        // a duplicate: the filing is kept and retried after an hour.
        let dry = live();
        let mut queue = test_queue();
        let tree = add_stamped_leap156_entry(&mut queue);
        queue
            .record_pending_filing("foo", maintenance_obs_filing(tree), &dry)
            .expect("record filing");
        let mut gateway = FakeObsGateway::new();
        gateway.source_files = Ok(gate_files());
        pin_maintenance_builds(&mut gateway);
        gateway.file_maintenance_update = Err(GeectlError::new(
            ErrorKind::InvalidInput,
            "maintenance incident payload failed validation: unknown field",
        ));
        let report = run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, false)
            .expect("submitter run");
        assert_eq!(report.direct_filed, 0);
        assert_eq!(report.direct_skipped, 1);
        let entry = queue
            .entries()
            .iter()
            .find(|entry| entry.package == "foo")
            .expect("entry");
        let filing = entry.pending_filing.as_ref().expect("filing kept");
        assert!(filing.retry_after.is_some());
        assert_eq!(entry.status, "pending");
    }

    #[test]
    fn direct_filed_and_escalated_record_outcomes() {
        // Filed and escalated direct filings land in the report's
        // outcomes (with the SR id for the filed one) so the
        // pipeline fold can replace the dispatcher's pending-filing
        // outcomes in the stdout JSON.
        let dry = live();
        let mut queue = test_queue();
        let tree = add_stamped_entry(&mut queue);
        queue
            .record_pending_filing("foo", submit_filing(tree), &dry)
            .expect("record foo filing");
        let mut bar = stamped_entry_for("bar");
        bar.target = Target::Leap {
            version: "15.6".to_string(),
        };
        assert!(bar.record_gate_identity(&crate::queue::StampIdentity::obs(
            "foo.openSUSE_Leap_15.6_Update",
            crate::test_support::TEST_SOURCE_SRCMD5,
        )));
        let bar_tree = bar.gate_stamp.as_ref().unwrap().tree.clone();
        queue.add(bar, DedupChecks::none(), &dry).expect("add bar");
        queue
            .record_pending_filing("bar", maintenance_obs_filing(bar_tree.clone()), &dry)
            .expect("record bar filing");
        record_go_verdict(&mut queue, "bar", &bar_tree, &dry);
        let mut gateway = FakeObsGateway::new();
        gateway.source_files = Ok(gate_files());
        pin_maintenance_builds(&mut gateway);
        gateway.file_submit = Ok(Some(("1400001".to_string(), Vec::new())));
        gateway.file_maintenance_update = Err(GeectlError::new(
            ErrorKind::AlreadyExists,
            "an open maintenance_incident request already targets openSUSE:Maintenance for foo.openSUSE_Leap_15.6_Update (1399001); not filing a duplicate",
        ));
        let report = run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, false)
            .expect("submitter run");
        assert_eq!(report.direct_filed, 1);
        // The escalated bar filing is not a skip.
        assert_eq!(report.direct_skipped, 0);
        assert_eq!(report.escalated, 1);
        assert_eq!(report.outcomes.len(), 2);
        let foo = report
            .outcomes
            .iter()
            .find(|outcome| outcome.package == "foo")
            .expect("foo outcome");
        assert_eq!(foo.outcome, "filed");
        assert_eq!(foo.sr_id.as_deref(), Some("1400001"));
        assert!(!foo.forward);
        let bar = report
            .outcomes
            .iter()
            .find(|outcome| outcome.package == "bar")
            .expect("bar outcome");
        assert_eq!(bar.outcome, "escalated");
        assert!(bar.reason.contains("already targets"), "{}", bar.reason);
        assert!(!bar.forward);
    }

    #[test]
    fn forward_maintainers_asks_and_records_escalation() {
        // A caller with no maintainership gets MAINTAINERS: the
        // record escalates with the Ask reason, and the report
        // carries the escalated forward outcome.
        let dry = live();
        let mut queue = test_queue();
        queue.reviews_mut().push(forward_record());
        let mut gateway = forward_gateway();
        // Mallory holds no maintainership anywhere: the view's
        // login is the caller the gate judges.
        gateway.acting_login = Some("mallory".to_string());
        // Factory holds 1.9, devel holds 2.0: the forward would be
        // DUE on the gate alone, so the NOT_YOURS gate is what asks.
        gateway.source_file_by_key.insert(
            (
                "openSUSE:Factory".to_string(),
                "foo".to_string(),
                "foo.spec".to_string(),
            ),
            "Name: foo\nVersion: 1.9\n".to_string(),
        );
        gateway.source_file_by_key.insert(
            (
                "devel:languages:python".to_string(),
                "foo".to_string(),
                "foo.spec".to_string(),
            ),
            "Name: foo\nVersion: 2.0\n".to_string(),
        );
        let report = run_submitter(
            &mut queue,
            &gateway,
            &config(Some(10)),
            Some("default"),
            &dry,
            false,
        )
        .expect("submitter run");
        assert_eq!(report.forwards_evaluated, 1);
        assert_eq!(report.forwards_filed, 0);
        assert_eq!(report.escalated, 1);
        assert_eq!(report.outcomes.len(), 1);
        let outcome = &report.outcomes[0];
        assert_eq!(outcome.package, "foo");
        assert_eq!(outcome.outcome, "escalated");
        assert!(outcome.reason.contains("MAINTAINERS"), "{}", outcome.reason);
        assert!(outcome.forward);
        let record = queue
            .reviews()
            .iter()
            .find(|record| record.reference == "obs:1001")
            .expect("record");
        assert_eq!(record.forward_verdict.as_deref(), Some("MAINTAINERS"));
        assert!(
            record
                .escalation_reason
                .as_deref()
                .unwrap_or_default()
                .contains("MAINTAINERS"),
            "escalation names the verdict: {:?}",
            record.escalation_reason
        );
    }

    #[test]
    fn latest_changes_entry_takes_the_first_block() {
        let changes = "-------------------------------------------------------------------\nWed Dec 2 07:00:00 UTC 2026 - alice@example.com\n\n- Update to 2.0\n\n-------------------------------------------------------------------\nTue Dec 1 07:00:00 UTC 2026 - alice@example.com\n\n- Update to 1.9\n";
        let entry = latest_changes_entry(changes).expect("entry");
        assert!(entry.contains("Update to 2.0"), "{entry}");
        assert!(!entry.contains("Update to 1.9"), "{entry}");
        assert!(latest_changes_entry("no entries here").is_none());
    }

    #[test]
    fn cves_in_changes_entry_deduplicates() {
        let entry = "- Fix CVE-2026-12345 and CVE-2026-12345, see CVE-2026-99999.";
        let cves = cves_in_changes_entry(entry);
        assert_eq!(cves.len(), 2);
        assert_eq!(cves[0].to_string(), "CVE-2026-12345");
        assert_eq!(cves[1].to_string(), "CVE-2026-99999");
        assert!(cves_in_changes_entry("- No CVEs here.").is_empty());
    }

    #[test]
    fn cves_in_changes_entry_folds_lowercase_cve() {
        // A lowercase id names the same CVE the canonical parser
        // normalizes: forwards keep their CVE metadata instead of
        // dropping the id at the prefix check.
        let entry = "- Fix cve-2026-12345 and CVE-2026-12345, see Cve-2026-99999.";
        let cves = cves_in_changes_entry(entry);
        assert_eq!(cves.len(), 2);
        assert_eq!(cves[0].to_string(), "CVE-2026-12345");
        assert_eq!(cves[1].to_string(), "CVE-2026-99999");
    }

    #[test]
    fn spec_version_uses_the_canonical_parser() {
        // The forward path reads versions through the one canonical
        // reader now: a trailing comment is never part of the
        // version, and an unresolvable macro reads as no version
        // instead of the literal `%{version}` through rpmvercmp.
        // (The parser itself is covered in factory.rs.)
        assert_eq!(
            crate::factory::parse_spec_version("Name: foo\nVersion:    2.0 # hotfix\nRelease: 1\n"),
            Some("2.0".to_string())
        );
        assert_eq!(crate::factory::parse_spec_version("Name: foo\n"), None);
        assert_eq!(
            crate::factory::parse_spec_version("Name: foo\nVersion: %{version}\nRelease: 1\n"),
            None
        );
    }

    /// The scmsync forward fixture: a queue holding the
    /// forward record and a gateway canned with the Factory
    /// and devel source files every scmsync case reads. Each
    /// case sets only `package_scmsync` and `gitea_endpoint`
    /// — the variable under test — then runs
    /// `run_scmsync_case`; assertions stay per-case.
    fn scmsync_fixture() -> (Queue, FakeObsGateway) {
        let mut queue = test_queue();
        queue.reviews_mut().push(forward_record());
        let mut gateway = forward_gateway();
        gateway.source_file_by_key.insert(
            (
                "openSUSE:Factory".to_string(),
                "foo".to_string(),
                "foo.spec".to_string(),
            ),
            "Name: foo\nVersion: 1.9\n".to_string(),
        );
        gateway.source_file_by_key.insert(
            (
                "devel:languages:python".to_string(),
                "foo".to_string(),
                "foo.spec".to_string(),
            ),
            "Name: foo\nVersion: 2.0\n".to_string(),
        );
        gateway.source_file_by_key.insert(
            (
                "devel:languages:python".to_string(),
                "foo".to_string(),
                "foo.changes".to_string(),
            ),
            "-------------------------------------------------------------------\nWed Dec 2 07:00:00 UTC 2026 - alice@example.com\n\n- Update to 2.0\n"
                .to_string(),
        );
        (queue, gateway)
    }

    /// Finish the scmsync fixture (maintainership naming
    /// `carol`, no workflow reviewers, forward filing
    /// `1400001`) and run the submitter live over it.
    fn run_scmsync_case(queue: &mut Queue, gateway: &mut FakeObsGateway) -> SubmitterReport {
        use geectl::maintainership::{MaintainerInfo, Maintainership};
        gateway.maintainership = Ok(Maintainership {
            version: "1.0".to_string(),
            project: MaintainerInfo {
                users: vec!["carol".to_string()],
                groups: Vec::new(),
            },
            packages: BTreeMap::new(),
        });
        gateway.workflow_reviewers = Ok(Vec::new());
        gateway.file_forward = Ok(Some(("1400001".to_string(), Vec::new())));
        run_submitter(
            queue,
            gateway,
            &config(Some(10)),
            Some("default"),
            &live(),
            false,
        )
        .expect("submitter run")
    }

    /// The scmsync owner/repo reaches the gateway verbatim: a
    /// colon project (`devel:languages:python`) is the owner, not
    /// flattened to its last segment. The fake returns canned
    /// answers whatever it is called with, so the test pins the
    /// recorded call instead — a parser regression must fail here,
    /// not pass on the canned maintainership.
    #[test]
    fn scmsync_colon_project_reaches_the_gateway_verbatim() {
        let (mut queue, mut gateway) = scmsync_fixture();
        gateway.package_scmsync = Ok(Some(
            "https://src.opensuse.org/devel:languages:python/foo".to_string(),
        ));
        gateway.gitea_endpoint = Some(crate::obs_gateway::ScmsyncEndpoint::Named(
            "https://src.opensuse.org:443".to_string(),
        ));
        let report = run_scmsync_case(&mut queue, &mut gateway);
        assert_eq!(report.forwards_filed, 1);
        assert_eq!(
            gateway.maintainership_calls(),
            vec![("devel:languages:python".to_string(), "foo".to_string())]
        );
        assert_eq!(
            gateway.workflow_reviewers_calls(),
            vec![("devel:languages:python".to_string(), "foo".to_string())]
        );
    }

    /// A scmsync URL on another endpoint than the gateway's
    /// Gitea instance abstains the git leg: the forward is
    /// deferred, and neither the maintainership nor the workflow
    /// reviewers are read through the wrong instance.
    #[test]
    fn scmsync_foreign_host_abstains_without_reading_maintainership() {
        let (mut queue, mut gateway) = scmsync_fixture();
        gateway.package_scmsync = Ok(Some(
            "https://src.opensuse.org/devel:languages:python/foo".to_string(),
        ));
        gateway.gitea_endpoint = Some(crate::obs_gateway::ScmsyncEndpoint::Named(
            "https://other.example.com:443".to_string(),
        ));
        let report = run_scmsync_case(&mut queue, &mut gateway);
        assert_eq!(report.forwards_filed, 0);
        assert!(
            gateway.maintainership_calls().is_empty(),
            "foreign-host maintainership must not be read"
        );
        assert!(
            gateway.workflow_reviewers_calls().is_empty(),
            "foreign-host workflow reviewers must not be read"
        );
    }

    /// A named scmsync endpoint with no provable client identity
    /// abstains the git leg: the forward is deferred, and neither
    /// the maintainership nor the workflow reviewers are read
    /// through an unproven client. No client, a malformed client
    /// base, and a base naming no endpoint all refuse the same
    /// way -- none of them proves the URL's endpoint.
    #[test]
    fn scmsync_named_endpoint_without_client_identity_abstains_without_reading() {
        for client_endpoint in [
            None,
            Some(crate::obs_gateway::ScmsyncEndpoint::Malformed),
            Some(crate::obs_gateway::ScmsyncEndpoint::BarePath),
        ] {
            let (mut queue, mut gateway) = scmsync_fixture();
            gateway.package_scmsync = Ok(Some(
                "https://src.opensuse.org/devel:languages:python/foo".to_string(),
            ));
            gateway.gitea_endpoint = client_endpoint.clone();
            let report = run_scmsync_case(&mut queue, &mut gateway);
            assert_eq!(report.forwards_filed, 0, "{client_endpoint:?}");
            assert!(
                gateway.maintainership_calls().is_empty(),
                "unproven-endpoint maintainership must not be read for {client_endpoint:?}"
            );
            assert!(
                gateway.workflow_reviewers_calls().is_empty(),
                "unproven-endpoint workflow reviewers must not be read for {client_endpoint:?}"
            );
        }
    }

    /// A scmsync URL with a malformed explicit host abstains the
    /// git leg before any read: the endpoint check runs before
    /// the coordinates are used, so neither the maintainership
    /// nor the workflow reviewers are read through any client.
    /// `git@host/...` has no separator colon, so its coordinates
    /// still parse through the bare-path rule — the endpoint
    /// check, not the coordinate parse, is what stops the read.
    /// A bracketed garbage host never parses coordinates at all,
    /// and abstains the same way.
    #[test]
    fn scmsync_malformed_host_abstains_without_reading_maintainership() {
        for url in [
            "git@host/devel:languages:python/foo",
            "git@[::1]garbage/devel:languages:python/foo",
            "https://[::1]garbage/devel:languages:python/foo",
        ] {
            let (mut queue, mut gateway) = scmsync_fixture();
            gateway.package_scmsync = Ok(Some(url.to_string()));
            gateway.gitea_endpoint = Some(crate::obs_gateway::ScmsyncEndpoint::Named(
                "https://src.opensuse.org:443".to_string(),
            ));
            let report = run_scmsync_case(&mut queue, &mut gateway);
            assert_eq!(report.forwards_filed, 0, "{url}");
            assert!(
                gateway.maintainership_calls().is_empty(),
                "malformed-host maintainership must not be read for {url}"
            );
            assert!(
                gateway.workflow_reviewers_calls().is_empty(),
                "malformed-host workflow reviewers must not be read for {url}"
            );
        }
    }

    /// The same URL on the gateway's own Gitea endpoint reads
    /// the git leg through it: the endpoint check passes and
    /// the forward files as before.
    #[test]
    fn scmsync_matching_host_reads_maintainership() {
        let (mut queue, mut gateway) = scmsync_fixture();
        gateway.package_scmsync = Ok(Some(
            "https://src.opensuse.org/devel:languages:python/foo".to_string(),
        ));
        gateway.gitea_endpoint = Some(crate::obs_gateway::ScmsyncEndpoint::Named(
            "https://src.opensuse.org:443".to_string(),
        ));
        let report = run_scmsync_case(&mut queue, &mut gateway);
        assert_eq!(report.forwards_filed, 1);
        assert_eq!(
            gateway.maintainership_calls(),
            vec![("devel:languages:python".to_string(), "foo".to_string())]
        );
        assert_eq!(
            gateway.workflow_reviewers_calls(),
            vec![("devel:languages:python".to_string(), "foo".to_string())]
        );
    }

    /// The same host over http against the gateway's https
    /// endpoint is a different service: the git leg abstains
    /// and neither the maintainership nor the workflow
    /// reviewers are read through the https instance.
    #[test]
    fn scmsync_scheme_mismatch_abstains_without_reading_maintainership() {
        let (mut queue, mut gateway) = scmsync_fixture();
        gateway.package_scmsync = Ok(Some(
            "http://src.opensuse.org:80/devel:languages:python/foo".to_string(),
        ));
        gateway.gitea_endpoint = Some(crate::obs_gateway::ScmsyncEndpoint::Named(
            "https://src.opensuse.org:443".to_string(),
        ));
        let report = run_scmsync_case(&mut queue, &mut gateway);
        assert_eq!(report.forwards_filed, 0);
        assert!(
            gateway.maintainership_calls().is_empty(),
            "scheme-mismatched maintainership must not be read"
        );
        assert!(
            gateway.workflow_reviewers_calls().is_empty(),
            "scheme-mismatched workflow reviewers must not be read"
        );
    }

    /// A default https port spelled out is the same endpoint as
    /// the bare host: a scmsync URL on `https://forge:443`
    /// reads through a client on `https://forge`.
    #[test]
    fn scmsync_default_https_port_reads_maintainership() {
        let (mut queue, mut gateway) = scmsync_fixture();
        gateway.package_scmsync = Ok(Some(
            "https://src.opensuse.org:443/devel:languages:python/foo".to_string(),
        ));
        gateway.gitea_endpoint = Some(crate::obs_gateway::ScmsyncEndpoint::Named(
            "https://src.opensuse.org:443".to_string(),
        ));
        let report = run_scmsync_case(&mut queue, &mut gateway);
        assert_eq!(report.forwards_filed, 1);
        assert_eq!(
            gateway.maintainership_calls(),
            vec![("devel:languages:python".to_string(), "foo".to_string())]
        );
        assert_eq!(
            gateway.workflow_reviewers_calls(),
            vec![("devel:languages:python".to_string(), "foo".to_string())]
        );
    }

    fn foreign_request_xml(state: &str) -> String {
        format!(
            r#"<request id="2001" creator="bob">
  <action type="submit">
    <source project="devel:other" package="foo" />
    <target project="openSUSE:Factory" package="foo" />
  </action>
  <state name="{state}" who="bob" when="2026-12-01T00:00:00" />
  <description>Update foo to 2.0</description>
</request>"#
        )
    }

    #[test]
    fn forward_foreign_same_name_forward_does_not_poison() {
        // A same-named package forwarded from another devel
        // project — one accepted, one declined — must not poison
        // this package's Forwarded and Declined verdicts: the
        // forward still files.
        let dry = live();
        let mut queue = test_queue();
        queue.reviews_mut().push(forward_record());
        let mut gateway = forward_gateway();
        gateway.source_file_by_key.insert(
            (
                "openSUSE:Factory".to_string(),
                "foo".to_string(),
                "foo.spec".to_string(),
            ),
            "Name: foo\nVersion: 1.9\n".to_string(),
        );
        gateway.source_file_by_key.insert(
            (
                "devel:languages:python".to_string(),
                "foo".to_string(),
                "foo.spec".to_string(),
            ),
            "Name: foo\nVersion: 2.0\n".to_string(),
        );
        gateway.source_file_by_key.insert(
            (
                "devel:languages:python".to_string(),
                "foo".to_string(),
                "foo.changes".to_string(),
            ),
            "-------------------------------------------------------------------\nWed Dec 2 07:00:00 UTC 2026 - alice@example.com\n\n- Update to 2.0\n"
                .to_string(),
        );
        gateway.file_forward = Ok(Some(("1400001".to_string(), Vec::new())));
        gateway.search_requests = Ok(vec![
            parse_request(&foreign_request_xml("accepted")).expect("parse foreign accepted"),
            parse_request(&foreign_request_xml("declined")).expect("parse foreign declined"),
        ]);
        let report = run_submitter(
            &mut queue,
            &gateway,
            &config(Some(10)),
            Some("default"),
            &dry,
            false,
        )
        .expect("submitter run");
        assert_eq!(report.forwards_evaluated, 1);
        assert_eq!(report.forwards_filed, 1);
    }

    #[test]
    fn forward_unparsable_cooldown_and_retry_wait() {
        // An unreadable cooldown or retry waits (fail-closed):
        // the candidate is not evaluated this cycle.
        let dry = live();
        let mut queue = test_queue();
        let mut record = forward_record();
        record.cooldown_until = Some("not-a-number".to_string());
        record.submitter_retry_after = Some("also-not-a-number".to_string());
        queue.reviews_mut().push(record);
        let gateway = forward_gateway();
        let report = run_submitter(
            &mut queue,
            &gateway,
            &config(Some(10)),
            Some("default"),
            &dry,
            false,
        )
        .expect("submitter run");
        assert_eq!(report.forwards_evaluated, 0);
        assert_eq!(report.forwards_filed, 0);
    }

    #[test]
    fn direct_unparsable_retry_after_waits() {
        // An unreadable direct backoff waits (fail-closed): the
        // filing is not filed this cycle, and the skip is recorded
        // as an outcome row so the pipeline fold counts it.
        let dry = live();
        let mut queue = test_queue();
        let tree = add_stamped_entry(&mut queue);
        let mut filing = submit_filing(tree);
        filing.retry_after = Some("not-a-number".to_string());
        queue
            .record_pending_filing("foo", filing, &dry)
            .expect("record filing");
        let mut gateway = FakeObsGateway::new();
        gateway.source_files = Ok(gate_files());
        gateway.file_submit = Ok(Some(("1400001".to_string(), Vec::new())));
        let report = run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, false)
            .expect("submitter run");
        assert_eq!(report.direct_filed, 0);
        assert_eq!(report.direct_skipped, 1);
        assert_eq!(report.outcomes.len(), 1);
        assert_eq!(report.outcomes[0].outcome, "skipped");
        assert!(
            report.outcomes[0].reason.contains("retry backoff"),
            "skip names the backoff: {}",
            report.outcomes[0].reason
        );
        assert!(
            queue
                .entries()
                .iter()
                .find(|entry| entry.package == "foo")
                .expect("entry")
                .pending_filing
                .is_some(),
            "the filing stays for the next run"
        );
    }

    #[test]
    fn direct_deleted_branch_listing_drops_filing_as_stale() {
        // A deleted branch project or fork branch (NotFound on the
        // tree re-read) drops the filing as Stale, so the worker
        // rebuilds it next cycle instead of deferring hourly
        // forever.
        let dry = live();
        let mut queue = test_queue();
        let tree = add_stamped_entry(&mut queue);
        queue
            .record_pending_filing("foo", submit_filing(tree), &dry)
            .expect("record filing");
        let mut gateway = FakeObsGateway::new();
        gateway.source_files = Err(GeectlError::new(ErrorKind::NotFound, "no such package"));
        let report = run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, false)
            .expect("submitter run");
        assert_eq!(report.direct_filed, 0);
        assert_eq!(report.direct_skipped, 1);
        assert_eq!(report.outcomes.len(), 1);
        assert_eq!(report.outcomes[0].outcome, "skipped");
        let entry = queue
            .entries()
            .iter()
            .find(|entry| entry.package == "foo")
            .expect("entry");
        assert!(
            entry.pending_filing.is_none(),
            "the filing drops so the worker rebuilds it"
        );
        assert_eq!(entry.status, "pending");
    }

    #[test]
    fn forward_pinned_rev_gone_escalates() {
        // The devel tree at the reviewed revision is gone
        // (NotFound on the pinned re-read): the forward escalates
        // as Fatal instead of retrying a tree that no longer
        // exists.
        let dry = live();
        let mut queue = test_queue();
        queue.reviews_mut().push(forward_record());
        let mut gateway = forward_gateway();
        gateway.source_file_by_key.insert(
            (
                "openSUSE:Factory".to_string(),
                "foo".to_string(),
                "foo.spec".to_string(),
            ),
            "Name: foo\nVersion: 1.9\n".to_string(),
        );
        gateway.source_file_by_key.insert(
            (
                "devel:languages:python".to_string(),
                "foo".to_string(),
                "foo.spec".to_string(),
            ),
            "Name: foo\nVersion: 2.0\n".to_string(),
        );
        gateway.source_file_by_key.insert(
            (
                "devel:languages:python".to_string(),
                "foo".to_string(),
                "foo.changes".to_string(),
            ),
            "-------------------------------------------------------------------\nWed Dec 2 07:00:00 UTC 2026 - alice@example.com\n\n- Update to 2.0\n"
                .to_string(),
        );
        gateway.source_files_at_rev_err_by_key.insert(
            (
                "devel:languages:python".to_string(),
                "foo".to_string(),
                "1".to_string(),
            ),
            GeectlError::new(ErrorKind::NotFound, "no such revision"),
        );
        let report = run_submitter(
            &mut queue,
            &gateway,
            &config(Some(10)),
            Some("default"),
            &dry,
            false,
        )
        .expect("submitter run");
        assert_eq!(report.forwards_evaluated, 1);
        assert_eq!(report.forwards_filed, 0);
        assert_eq!(report.escalated, 1);
        assert_eq!(report.outcomes.len(), 1);
        assert_eq!(report.outcomes[0].outcome, "escalated");
        assert!(
            report.outcomes[0].forward,
            "the escalation carries the forward marker"
        );
    }

    #[test]
    fn forward_evaluation_escalates_when_the_candidate_instance_has_no_client() {
        let dry = live();
        let mut queue = test_queue();
        let mut record = forward_record();
        record.instance = "missing".to_string();
        queue.reviews_mut().push(record);
        let mut gateway = FakeObsGateway::new();
        gateway
            .by_instance
            .insert("default".to_string(), forward_gateway());
        let report = run_submitter(
            &mut queue,
            &gateway,
            &config(Some(10)),
            Some("default"),
            &dry,
            false,
        )
        .expect("submitter run");
        assert_eq!(report.forwards_evaluated, 1);
        assert_eq!(report.forwards_filed, 0);
        assert_eq!(report.escalated, 1);
        assert_eq!(report.outcomes.len(), 1);
        assert_eq!(report.outcomes[0].outcome, "escalated");
        assert_eq!(
            queue.reviews()[0].escalation_reason.as_deref(),
            Some(report.outcomes[0].reason.as_str())
        );
        assert!(
            report.outcomes[0].forward,
            "the escalation carries the forward marker"
        );
        assert!(
            report.outcomes[0]
                .reason
                .contains("no OBS client for instance \"missing\""),
            "wrong escalation reason: {}",
            report.outcomes[0].reason
        );
    }

    fn accepted_request_xml() -> &'static str {
        r#"<request id="1001" creator="alice">
  <action type="submit">
    <source project="home:alice:branches:devel:languages:python" package="foo" />
    <target project="devel:languages:python" package="foo" />
  </action>
  <state name="accepted" who="alice" when="2026-12-01T00:00:00" />
  <description>Update foo to 2.0</description>
</request>"#
    }

    fn declined_request_xml() -> &'static str {
        r#"<request id="1002" creator="alice">
  <action type="submit">
    <source project="home:alice:branches:devel:languages:python" package="foo" rev="abc123" />
    <target project="openSUSE:Factory" package="foo" />
  </action>
  <state name="declined" who="bob" when="2026-12-01T00:00:00" />
  <description>Update foo to 2.0</description>
</request>"#
    }

    fn superseded_request_xml() -> &'static str {
        r#"<request id="1001" creator="alice">
  <action type="submit">
    <source project="home:alice:branches:devel:languages:python" package="foo" />
    <target project="devel:languages:python" package="foo" />
  </action>
  <state name="superseded" who="alice" when="2026-12-01T00:00:00" />
  <description>Update foo to 2.0</description>
</request>"#
    }

    fn forward_record() -> crate::review_queue::ReviewRecord {
        use crate::review_queue::{ReviewBinding, ReviewRecord};
        let mut record = ReviewRecord::new(
            "obs:1001",
            "default",
            "obs",
            "Update foo to 2.0",
            "alice",
            Some(ReviewBinding {
                source_repository: "home:alice:branches:devel:languages:python/foo".to_string(),
                source_commit: Some("1".to_string()),
                target_repository: "devel:languages:python/foo".to_string(),
                target_commit: None,
            }),
        );
        record.verdict_role = "own-change".to_string();
        record
    }

    #[test]
    fn graduation_release_is_keyed_by_the_record_instance() {
        // Another instance's graduation must not release a tagged
        // forward: the release consults the entry for the record's
        // own instance only. A `default` record falls back to the
        // unlabeled entry — the same entry the default instance's
        // own work carries. (One queue per case: an unlabeled
        // Routine entry covers every instance, so a tagged entry
        // for the same package never coexists with one.)
        let dry = live();
        let mut suse_record = forward_record();
        suse_record.instance = "suse".to_string();
        // A graduated entry on the default instance only.
        let mut queue = test_queue();
        let mut default_entry = QueueEntry::new(
            "foo",
            "1.9",
            "2.0",
            "repology",
            &Target::Factory,
            crate::queue::UpdateKind::Routine,
        );
        default_entry.testing_graduated = true;
        queue
            .add(default_entry, DedupChecks::none(), &dry)
            .expect("queue add");
        assert!(
            !forward_released_by_graduation(
                &queue,
                &EntryIndex::prepare(&queue),
                &suse_record,
                None
            ),
            "a default-instance graduation releases no suse forward"
        );
        assert!(forward_released_by_graduation(
            &queue,
            &EntryIndex::prepare(&queue),
            &forward_record(),
            None
        ));
        // A graduated entry on the suse instance only.
        let mut queue = test_queue();
        let mut suse_entry = QueueEntry::new(
            "foo",
            "1.9",
            "2.0",
            "repology",
            &Target::Factory,
            crate::queue::UpdateKind::Routine,
        );
        suse_entry.instance = "suse".to_string();
        suse_entry.testing_graduated = true;
        queue
            .add(suse_entry, DedupChecks::none(), &dry)
            .expect("queue add");
        assert!(forward_released_by_graduation(
            &queue,
            &EntryIndex::prepare(&queue),
            &suse_record,
            None
        ));
        assert!(
            !forward_released_by_graduation(
                &queue,
                &EntryIndex::prepare(&queue),
                &forward_record(),
                None
            ),
            "a suse graduation releases no default forward"
        );
    }

    #[test]
    fn graduation_release_follows_the_filing_instance() {
        // An untagged record belongs to the filing instance,
        // whatever its alias: with the filing alias
        // `production`, a `production` record falls back to the
        // unlabeled entry and a `default` record does not — the
        // literal `default` must not hand another instance's
        // graduation to it. (One queue per case: an unlabeled
        // Routine entry covers every instance, so a tagged entry
        // for the same package never coexists with one.)
        let dry = live();
        let mut production_record = forward_record();
        production_record.instance = "production".to_string();
        let mut queue = test_queue();
        let mut entry = QueueEntry::new(
            "foo",
            "1.9",
            "2.0",
            "repology",
            &Target::Factory,
            crate::queue::UpdateKind::Routine,
        );
        entry.testing_graduated = true;
        queue
            .add(entry, DedupChecks::none(), &dry)
            .expect("queue add");
        assert!(
            forward_released_by_graduation(
                &queue,
                &EntryIndex::prepare(&queue),
                &production_record,
                Some("production")
            ),
            "a production record falls back to the unlabeled entry on the filing instance"
        );
        assert!(
            !forward_released_by_graduation(
                &queue,
                &EntryIndex::prepare(&queue),
                &forward_record(),
                Some("production")
            ),
            "a default record takes no graduation from the filing instance's unlabeled entry"
        );
        // A tagged graduation still releases its own record.
        let mut queue = test_queue();
        let mut production_entry = QueueEntry::new(
            "foo",
            "1.9",
            "2.0",
            "repology",
            &Target::Factory,
            crate::queue::UpdateKind::Routine,
        );
        production_entry.instance = "production".to_string();
        production_entry.testing_graduated = true;
        queue
            .add(production_entry, DedupChecks::none(), &dry)
            .expect("queue add");
        assert!(forward_released_by_graduation(
            &queue,
            &EntryIndex::prepare(&queue),
            &production_record,
            Some("production")
        ));
    }

    #[test]
    fn forward_evaluation_skips_a_non_factory_instance() {
        // A forward files to openSUSE:Factory, which exists
        // only on the openSUSE instance: a candidate on another
        // instance's URL is not evaluated at all, and the skip
        // is reported instead of vanishing. The same candidate
        // on the production URL is evaluated.
        let dry = live();
        let mut queue = test_queue();
        queue.reviews_mut().push(forward_record());
        let mut gateway = forward_gateway();
        gateway.obs_url = "https://api.other.example.org".to_string();
        let mut report = SubmitterReport::default();
        run_forward_evaluations(
            &mut queue,
            &gateway,
            &config(Some(10)),
            None,
            &dry,
            crate::live_gate::MayAct::resolve(&config(Some(10)), &dry, false),
            None,
            None,
            &mut report,
            &mut ExitDecisions::default(),
        )
        .unwrap();
        assert_eq!(
            report.forwards_evaluated, 0,
            "a foreign instance evaluates no forward"
        );
        assert_eq!(report.escalated, 1);
        assert!(
            report.outcomes.iter().any(|outcome| outcome.forward
                && outcome.outcome == "escalated"
                && outcome.reason.contains("openSUSE:Factory")),
            "the skip names the Factory target: {report:?}"
        );
        // Control: the same candidate on the production URL is evaluated.
        let mut queue = test_queue();
        queue.reviews_mut().push(forward_record());
        let gateway = forward_gateway();
        let mut report = SubmitterReport::default();
        run_forward_evaluations(
            &mut queue,
            &gateway,
            &config(Some(10)),
            None,
            &dry,
            crate::live_gate::MayAct::resolve(&config(Some(10)), &dry, false),
            None,
            None,
            &mut report,
            &mut ExitDecisions::default(),
        )
        .unwrap();
        assert_eq!(
            report.forwards_evaluated, 1,
            "the production instance evaluates its forward"
        );
    }

    #[test]
    fn forward_evaluation_stops_when_auth_already_rejected() {
        // A rejection noted before the forward leg (dispatcher
        // or direct filings) stops it: no candidate is
        // evaluated with the rejected credential.
        let _ = crate::error::take_auth_rejection();
        crate::error::note_auth_rejection("rejected".to_string());
        let dry = live();
        let mut queue = test_queue();
        queue.reviews_mut().push(forward_record());
        let gateway = forward_gateway();
        let mut report = SubmitterReport::default();
        run_forward_evaluations(
            &mut queue,
            &gateway,
            &config(Some(10)),
            None,
            &dry,
            crate::live_gate::MayAct::resolve(&config(Some(10)), &dry, false),
            None,
            None,
            &mut report,
            &mut ExitDecisions::default(),
        )
        .unwrap();
        assert_eq!(report.forwards_evaluated, 0);
        assert!(gateway.devel_project_calls.borrow().is_empty());
        assert!(
            crate::error::auth_rejection_noted(),
            "the note survives for the pipeline/daemon to trip on"
        );
        let _ = crate::error::take_auth_rejection();
    }

    #[test]
    fn forward_evaluation_abstains_without_a_view_login() {
        // A candidate whose gateway view carries no login defers
        // for an hour instead of judging under another instance's
        // login.
        let dry = live();
        let mut queue = test_queue();
        queue.reviews_mut().push(forward_record());
        let mut gateway = forward_gateway();
        gateway.acting_login = None;
        let outcome = evaluate_forward_for_record(
            &mut queue,
            &gateway,
            &config(Some(10)),
            &refusal_candidate(),
            &dry,
        )
        .unwrap();
        let ForwardOutcome::Skipped(reason) = outcome else {
            panic!("a loginless view abstains");
        };
        assert!(reason.contains("no acting login"), "{reason}");
        assert!(reason.contains("SSH-only"), "{reason}");
        assert!(reason.contains("GEECTL_OBS_SSH_KEY"), "{reason}");
    }

    fn forward_gateway() -> FakeObsGateway {
        let mut gateway = FakeObsGateway::new();
        // The forward tests' acting user: the view carries the
        // login the evaluation judges under (the submitter no
        // longer takes a login argument).
        gateway.acting_login = Some("alice".to_string());
        gateway.devel_project = Ok(Some((
            "devel:languages:python".to_string(),
            "foo".to_string(),
        )));
        gateway.owners = Ok(vec![Owner {
            root_project: "devel:languages:python".to_string(),
            project: "devel:languages:python".to_string(),
            package: Some("foo".to_string()),
            persons: vec![NamedRole {
                name: "alice".to_string(),
                role: "maintainer".to_string(),
                email: None,
                realname: None,
            }],
            groups: Vec::new(),
        }]);
        gateway.show_request = Ok(parse_request(accepted_request_xml()).expect("parse request"));
        gateway.source_files = Ok(gate_files());
        gateway
    }

    /// A gateway whose forward reads judge DUE with an older
    /// Factory and file the forward: the spec reads the live
    /// evaluation needs, plus a successful file.
    fn forward_filing_gateway() -> FakeObsGateway {
        let mut gateway = forward_gateway();
        gateway.source_file_by_key.insert(
            (
                "openSUSE:Factory".to_string(),
                "foo".to_string(),
                "foo.spec".to_string(),
            ),
            "Name: foo\nVersion: 1.9\n".to_string(),
        );
        gateway.source_file_by_key.insert(
            (
                "devel:languages:python".to_string(),
                "foo".to_string(),
                "foo.spec".to_string(),
            ),
            "Name: foo\nVersion: 2.0\n".to_string(),
        );
        gateway.source_file_by_key.insert(
            (
                "devel:languages:python".to_string(),
                "foo".to_string(),
                "foo.changes".to_string(),
            ),
            "-------------------------------------------------------------------\nWed Dec 2 07:00:00 UTC 2026 - alice@example.com\n\n- Update to 2.0\n"
                .to_string(),
        );
        gateway.file_forward = Ok(Some(("1400001".to_string(), Vec::new())));
        gateway
    }

    #[test]
    fn forward_due_with_older_factory_files_files() {
        let dry = live();
        let mut queue = test_queue();
        queue.reviews_mut().push(forward_record());
        let mut gateway = forward_gateway();
        gateway.source_file_by_key.insert(
            (
                "openSUSE:Factory".to_string(),
                "foo".to_string(),
                "foo.spec".to_string(),
            ),
            "Name: foo\nVersion: 1.9\n".to_string(),
        );
        gateway.source_file_by_key.insert(
            (
                "devel:languages:python".to_string(),
                "foo".to_string(),
                "foo.spec".to_string(),
            ),
            "Name: foo\nVersion: 2.0\n".to_string(),
        );
        gateway.source_file_by_key.insert(
            (
                "devel:languages:python".to_string(),
                "foo".to_string(),
                "foo.changes".to_string(),
            ),
            "-------------------------------------------------------------------\nWed Dec 2 07:00:00 UTC 2026 - alice@example.com\n\n- Update to 2.0\n"
                .to_string(),
        );
        gateway.file_forward = Ok(Some(("1400001".to_string(), Vec::new())));
        let report = run_submitter(
            &mut queue,
            &gateway,
            &config(Some(10)),
            Some("default"),
            &dry,
            false,
        )
        .expect("submitter run");
        assert_eq!(report.forwards_evaluated, 1);
        assert_eq!(report.forwards_filed, 1);
        assert_eq!(report.outcomes.len(), 1);
        let outcome = &report.outcomes[0];
        assert_eq!(outcome.package, "foo");
        assert_eq!(outcome.outcome, "filed");
        assert_eq!(outcome.sr_id.as_deref(), Some("1400001"));
        assert!(outcome.forward);
        let record = queue
            .reviews()
            .iter()
            .find(|record| record.reference == "obs:1001")
            .expect("record");
        // Filing clears the spent verdict: a DUE left standing
        // would keep the pipeline gate's stranded-forward signal
        // set for the whole 24h cooldown.
        assert_eq!(record.forward_verdict.as_deref(), None);
        assert!(record.self_filed);
    }

    #[test]
    fn forward_eligible_on_ancestor_project_maintainership() {
        // The project-maintainer definition is ancestor-inclusive:
        // the owner search walks the devel ancestry, so a
        // maintainer of the ancestor project maintains this
        // project too. The package has no maintainer of its own, so
        // the second eligibility leg turns on the caller holding
        // project maintainership — through the ancestor entry.
        let dry = live();
        let mut queue = test_queue();
        queue.reviews_mut().push(forward_record());
        let mut gateway = forward_gateway();
        // Carol maintains the ancestor project: the view's login
        // is the caller the gate judges.
        gateway.acting_login = Some("carol".to_string());
        gateway.owners = Ok(vec![Owner {
            root_project: "devel:languages:python".to_string(),
            project: "devel:languages".to_string(),
            package: None,
            persons: vec![NamedRole {
                name: "carol".to_string(),
                role: "maintainer".to_string(),
                email: None,
                realname: None,
            }],
            groups: Vec::new(),
        }]);
        gateway.source_file_by_key.insert(
            (
                "openSUSE:Factory".to_string(),
                "foo".to_string(),
                "foo.spec".to_string(),
            ),
            "Name: foo\nVersion: 1.9\n".to_string(),
        );
        gateway.source_file_by_key.insert(
            (
                "devel:languages:python".to_string(),
                "foo".to_string(),
                "foo.spec".to_string(),
            ),
            "Name: foo\nVersion: 2.0\n".to_string(),
        );
        gateway.source_file_by_key.insert(
            (
                "devel:languages:python".to_string(),
                "foo".to_string(),
                "foo.changes".to_string(),
            ),
            "-------------------------------------------------------------------\nWed Dec 2 07:00:00 UTC 2026 - alice@example.com\n\n- Update to 2.0\n"
                .to_string(),
        );
        gateway.file_forward = Ok(Some(("1400001".to_string(), Vec::new())));
        let report = run_submitter(
            &mut queue,
            &gateway,
            &config(Some(10)),
            Some("default"),
            &dry,
            false,
        )
        .expect("submitter run");
        assert_eq!(report.forwards_evaluated, 1);
        assert_eq!(report.forwards_filed, 1);
        assert_eq!(report.outcomes.len(), 1);
        assert_eq!(report.outcomes[0].outcome, "filed");
    }

    #[test]
    fn forward_gone_devel_with_factory_holding_is_gone() {
        // The devel package is gone while Factory still holds it:
        // the version comparison is skipped, so the GONE verdict
        // decides instead of the comparison swallowing it as
        // UNKNOWN over a recorded DUE.
        let dry = live();
        let mut queue = test_queue();
        let mut record = forward_record();
        record.forward_verdict = Some("DUE".to_string());
        queue.reviews_mut().push(record);
        let mut gateway = forward_gateway();
        gateway.source_files_err_by_key.insert(
            ("devel:languages:python".to_string(), "foo".to_string()),
            GeectlError::new(ErrorKind::NotFound, "no such package"),
        );
        let report = run_submitter(
            &mut queue,
            &gateway,
            &config(Some(10)),
            Some("default"),
            &dry,
            false,
        )
        .expect("submitter run");
        assert_eq!(report.forwards_evaluated, 1);
        assert_eq!(report.forwards_filed, 0);
        let record = queue
            .reviews()
            .iter()
            .find(|record| record.reference == "obs:1001")
            .expect("record");
        assert_eq!(record.forward_verdict.as_deref(), Some("GONE"));
    }

    #[test]
    fn released_testing_hold_diagnoses_moved_devel_without_filing() {
        for graduated in [false, true] {
            let mut queue = test_queue();
            let mut record = forward_record();
            record.signal_snapshot = Some(serde_json::json!({}));
            queue.reviews_mut().push(record);
            let mut gateway = forward_filing_gateway();
            let run = |queue: &mut Queue, gateway: &FakeObsGateway, testing| {
                run_submitter(
                    queue,
                    gateway,
                    &config(Some(10)),
                    Some("default"),
                    &live(),
                    testing,
                )
                .unwrap()
            };
            assert_eq!(run(&mut queue, &gateway, true).forwards_held, 1);
            assert!(!queue.reviews()[0].testing_mapping_hold);
            gateway.devel_project = Ok(Some(("other".into(), "foo".into())));
            assert_eq!(run(&mut queue, &gateway, false).forwards_held, 1);
            if graduated {
                let mut entry = stamped_entry();
                entry.testing_graduated = true;
                queue.add(entry, DedupChecks::none(), &live()).unwrap();
            } else {
                let key = queue.reviews()[0].testing_review_fingerprint().unwrap();
                queue
                    .record_handoff_decision(
                        "foo",
                        HandoffDecision::new(&key, "approve", "tom", None, None),
                        &live(),
                    )
                    .unwrap();
            }
            assert_eq!(run(&mut queue, &gateway, false).forwards_evaluated, 1);
            assert_eq!(
                queue.reviews()[0].forward_verdict.as_deref(),
                Some("WRONG-DEVEL")
            );
            assert!(gateway.file_forward_payloads().is_empty());
        }
    }

    #[test]
    fn testing_wrong_devel_becomes_reviewable_but_cannot_file() {
        let mut queue = test_queue();
        let mut record = forward_record();
        record.signal_snapshot = Some(serde_json::json!({}));
        queue.reviews_mut().push(record);
        let mut gateway = forward_filing_gateway();
        gateway.devel_project = Ok(Some(("devel:languages:python".into(), "bar".into())));
        let run = |queue: &mut Queue, testing| {
            run_submitter(
                queue,
                &gateway,
                &config(Some(10)),
                Some("default"),
                &live(),
                testing,
            )
            .unwrap()
        };
        assert_eq!(run(&mut queue, true).forwards_skipped, 1);
        assert!(queue.reviews()[0].testing_mapping_hold);
        assert!(queue.reviews()[0].testing_review_fingerprint().is_none());
        assert_eq!(run(&mut queue, false).forwards_held, 1);
        let key = queue.reviews()[0].testing_review_fingerprint().unwrap();
        queue
            .record_handoff_decision(
                "foo",
                HandoffDecision::new(&key, "decline", "tom", None, None),
                &live(),
            )
            .unwrap();
        assert_eq!(run(&mut queue, false).forwards_held, 1);
        assert!(queue.reviews()[0].testing_review_declined());
        queue
            .record_handoff_decision(
                "foo",
                HandoffDecision::new(&key, "approve", "tom", None, None),
                &live(),
            )
            .unwrap();
        assert_eq!(run(&mut queue, false).forwards_evaluated, 1);
        assert_eq!(
            queue.reviews()[0].forward_verdict.as_deref(),
            Some("WRONG-DEVEL")
        );
        assert!(gateway.file_forward_payloads().is_empty());
    }

    #[test]
    fn dry_testing_diagnoses_wrong_devel_like_dry() {
        // Under dry-run the effective gate is DryRun and
        // testing has no effect, so toggling testing must not
        // drop the WrongDevel diagnosis preview: the stale
        // candidate is scoped and evaluated exactly as in a
        // dry run without testing, and nothing files. Only
        // effective Testing (live + testing) excludes it for
        // the hold path.
        for testing in [false, true] {
            let mut queue = test_queue();
            queue.reviews_mut().push(forward_record());
            let mut gateway = forward_filing_gateway();
            gateway.devel_project = Ok(Some((
                "devel:languages:python".to_string(),
                "bar".to_string(),
            )));
            let report = run_submitter(
                &mut queue,
                &gateway,
                &config(Some(10)),
                Some("default"),
                &DryRun::new(true),
                testing,
            )
            .expect("submitter run");
            assert_eq!(
                report.forwards_evaluated, 1,
                "testing={testing}: {report:?}"
            );
            assert_eq!(report.forwards_filed, 0);
            assert!(gateway.file_forward_payloads().is_empty());
            let record = queue
                .reviews()
                .iter()
                .find(|record| record.reference == "obs:1001")
                .expect("record");
            assert_eq!(
                record.forward_verdict.as_deref(),
                Some("WRONG-DEVEL"),
                "testing={testing}"
            );
        }
    }

    #[test]
    fn filed_approval_survives_mapping_retry_only_for_the_same_work() {
        let mut queue = test_queue();
        let mut record = forward_record();
        record.signal_snapshot = Some(serde_json::json!({}));
        queue.reviews_mut().push(record);
        let mut gateway = forward_filing_gateway();
        let run = |queue: &mut Queue, gateway: &FakeObsGateway, testing| {
            run_submitter(
                queue,
                gateway,
                &config(Some(10)),
                Some("default"),
                &live(),
                testing,
            )
            .unwrap()
        };
        assert_eq!(run(&mut queue, &gateway, true).forwards_held, 1);
        let key = queue.reviews()[0].testing_review_fingerprint().unwrap();
        queue
            .record_handoff_decision(
                "foo",
                HandoffDecision::new(&key, "approve", "tom", None, None),
                &live(),
            )
            .unwrap();
        assert_eq!(run(&mut queue, &gateway, false).forwards_filed, 1);
        assert!(!queue.reviews()[0].forward_withheld());
        assert!(queue.reviews()[0].cooldown_until.is_some());
        queue.reviews_mut()[0].cooldown_until = Some("1".into());
        gateway.factory_packages_for_devel =
            Err(GeectlError::new(ErrorKind::NetworkError, "offline"));
        assert_eq!(run(&mut queue, &gateway, true).forwards_skipped, 1);
        assert!(queue.reviews()[0].testing_mapping_hold);
        assert!(queue.reviews()[0].forward_package().is_none());
        assert!(!queue.reviews()[0].testing_review_approved());
        gateway.factory_packages_for_devel = Ok(Vec::new());
        assert_eq!(run(&mut queue, &gateway, true).forwards_held, 1);
        let record = &queue.reviews()[0];
        assert_eq!(record.testing_review_fingerprint().as_ref(), Some(&key));
        assert!(record.testing_review_approved());
        queue.reviews_mut()[0]
            .binding
            .as_mut()
            .unwrap()
            .source_commit = Some("2".into());
        assert!(!queue.reviews()[0].testing_review_approved());
        assert_eq!(run(&mut queue, &gateway, false).forwards_held, 1);
        assert_eq!(gateway.file_forward_payloads().len(), 1);
    }

    #[test]
    fn forward_moved_devel_package_is_wrong_devel_and_files_nothing() {
        // Factory/foo's devel package moved from foo to bar in the
        // same project: the stale candidate for devel foo still
        // passes the project check, but the mapped package no
        // longer matches — the gate refuses WrongDevel and no
        // payload is filed, instead of filing foo's content under
        // a mapping that now names bar.
        let dry = live();
        let mut queue = test_queue();
        queue.reviews_mut().push(forward_record());
        let mut gateway = forward_filing_gateway();
        gateway.devel_project = Ok(Some((
            "devel:languages:python".to_string(),
            "bar".to_string(),
        )));
        let report = run_submitter(
            &mut queue,
            &gateway,
            &config(Some(10)),
            Some("default"),
            &dry,
            false,
        )
        .expect("submitter run");
        assert_eq!(report.forwards_evaluated, 1);
        assert_eq!(report.forwards_filed, 0);
        assert!(
            gateway.file_forward_payloads().is_empty(),
            "no payload is sent for a stale devel package"
        );
        let record = queue
            .reviews()
            .iter()
            .find(|record| record.reference == "obs:1001")
            .expect("record");
        assert_eq!(record.forward_verdict.as_deref(), Some("WRONG-DEVEL"));
    }

    #[test]
    fn forward_gone_devel_with_factory_absent_is_gone_without_a_log_read() {
        // The devel package is gone and Factory does not hold it
        // either: the GONE verdict decides on the absence, and the
        // first-revision log lookup is skipped — a NotFound from
        // the log must not preempt GONE by failing the input build
        // and leaving the recorded DUE standing.
        let dry = live();
        let mut queue = test_queue();
        let mut record = forward_record();
        record.forward_verdict = Some("DUE".to_string());
        queue.reviews_mut().push(record);
        let mut gateway = forward_gateway();
        gateway.source_files_err_by_key.insert(
            ("devel:languages:python".to_string(), "foo".to_string()),
            GeectlError::new(ErrorKind::NotFound, "no such package"),
        );
        gateway.source_files_err_by_key.insert(
            ("openSUSE:Factory".to_string(), "foo".to_string()),
            GeectlError::new(ErrorKind::NotFound, "no such package"),
        );
        gateway.package_log = Err(GeectlError::new(ErrorKind::NotFound, "no such package"));
        let report = run_submitter(
            &mut queue,
            &gateway,
            &config(Some(10)),
            Some("default"),
            &dry,
            false,
        )
        .expect("submitter run");
        assert_eq!(report.forwards_evaluated, 1);
        assert_eq!(report.forwards_filed, 0);
        assert!(
            gateway.package_log_calls().is_empty(),
            "no log is read for a gone devel package"
        );
        let record = queue
            .reviews()
            .iter()
            .find(|record| record.reference == "obs:1001")
            .expect("record");
        assert_eq!(record.forward_verdict.as_deref(), Some("GONE"));
    }

    #[test]
    fn forward_missing_spec_version_keeps_due_verdict_and_defers() {
        // The devel spec names no Version: on an existing package:
        // the input cannot be built, so the candidate defers like
        // a failed read — the recorded DUE stays instead of
        // stamping UNKNOWN over it.
        let dry = live();
        let mut queue = test_queue();
        let mut record = forward_record();
        record.forward_verdict = Some("DUE".to_string());
        queue.reviews_mut().push(record);
        let mut gateway = forward_gateway();
        gateway.source_file_by_key.insert(
            (
                "openSUSE:Factory".to_string(),
                "foo".to_string(),
                "foo.spec".to_string(),
            ),
            "Name: foo\nVersion: 1.9\n".to_string(),
        );
        gateway.source_file_by_key.insert(
            (
                "devel:languages:python".to_string(),
                "foo".to_string(),
                "foo.spec".to_string(),
            ),
            "Name: foo\nRelease: 1\n".to_string(),
        );
        let report = run_submitter(
            &mut queue,
            &gateway,
            &config(Some(10)),
            Some("default"),
            &dry,
            false,
        )
        .expect("submitter run");
        assert_eq!(report.forwards_evaluated, 1);
        assert_eq!(report.forwards_filed, 0);
        assert_eq!(report.forwards_skipped, 1);
        let record = queue
            .reviews()
            .iter()
            .find(|record| record.reference == "obs:1001")
            .expect("record");
        assert_eq!(record.forward_verdict.as_deref(), Some("DUE"));
        let until = record
            .submitter_retry_after
            .as_deref()
            .and_then(|until| until.parse::<u64>().ok())
            .expect("retry set");
        assert!(until > now_unix());
    }

    #[test]
    fn forward_version_with_trailing_comment_still_compares() {
        // A trailing comment on the devel `Version:` line is never
        // part of the version: 2.0 still reads newer than Factory's
        // 1.9, so the forward is DUE and files.
        let dry = live();
        let mut queue = test_queue();
        queue.reviews_mut().push(forward_record());
        let mut gateway = forward_gateway();
        gateway.source_file_by_key.insert(
            (
                "openSUSE:Factory".to_string(),
                "foo".to_string(),
                "foo.spec".to_string(),
            ),
            "Name: foo\nVersion: 1.9\n".to_string(),
        );
        gateway.source_file_by_key.insert(
            (
                "devel:languages:python".to_string(),
                "foo".to_string(),
                "foo.spec".to_string(),
            ),
            "Name: foo\nVersion: 2.0 # hotfix\n".to_string(),
        );
        gateway.source_file_by_key.insert(
            (
                "devel:languages:python".to_string(),
                "foo".to_string(),
                "foo.changes".to_string(),
            ),
            "-------------------------------------------------------------------\nWed Dec 2 07:00:00 UTC 2026 - alice@example.com\n\n- Update to 2.0\n"
                .to_string(),
        );
        gateway.file_forward = Ok(Some(("1400001".to_string(), Vec::new())));
        let report = run_submitter(
            &mut queue,
            &gateway,
            &config(Some(10)),
            Some("default"),
            &dry,
            false,
        )
        .expect("submitter run");
        assert_eq!(report.forwards_evaluated, 1);
        assert_eq!(report.forwards_filed, 1);
        assert_eq!(report.outcomes.len(), 1);
        assert_eq!(report.outcomes[0].sr_id.as_deref(), Some("1400001"));
        assert!(report.outcomes[0].forward);
    }

    #[test]
    fn forward_version_compares_by_rpmvercmp_not_lexicographic() {
        // The forward comparison runs through the shared RPM layer
        // (`SpecEvr::compare` -> `rpmvercmp`): 1.10 is newer than
        // 1.9, so the forward is DUE and files. A lexicographic
        // compare would read 1.10 as older than 1.9 and miss the
        // forward.
        let dry = live();
        let mut queue = test_queue();
        queue.reviews_mut().push(forward_record());
        let mut gateway = forward_gateway();
        gateway.source_file_by_key.insert(
            (
                "openSUSE:Factory".to_string(),
                "foo".to_string(),
                "foo.spec".to_string(),
            ),
            "Name: foo\nVersion: 1.9\n".to_string(),
        );
        gateway.source_file_by_key.insert(
            (
                "devel:languages:python".to_string(),
                "foo".to_string(),
                "foo.spec".to_string(),
            ),
            "Name: foo\nVersion: 1.10\n".to_string(),
        );
        gateway.source_file_by_key.insert(
            (
                "devel:languages:python".to_string(),
                "foo".to_string(),
                "foo.changes".to_string(),
            ),
            "-------------------------------------------------------------------\nWed Dec 2 07:00:00 UTC 2026 - alice@example.com\n\n- Update to 1.10\n"
                .to_string(),
        );
        gateway.file_forward = Ok(Some(("1400001".to_string(), Vec::new())));
        let report = run_submitter(
            &mut queue,
            &gateway,
            &config(Some(10)),
            Some("default"),
            &dry,
            false,
        )
        .expect("submitter run");
        assert_eq!(report.forwards_evaluated, 1);
        assert_eq!(report.forwards_filed, 1);
        assert_eq!(report.outcomes.len(), 1);
        assert_eq!(report.outcomes[0].sr_id.as_deref(), Some("1400001"));
        assert!(report.outcomes[0].forward);
    }

    #[test]
    fn forward_epoch_drop_under_newer_version_never_files() {
        // Devel dropped the epoch under a newer version: the
        // EVR is older than Factory's, so forwarding would
        // regress Factory. The version alone reads newer; the
        // EVR guard is what refuses the forward.
        let dry = live();
        let mut queue = test_queue();
        queue.reviews_mut().push(forward_record());
        let mut gateway = forward_gateway();
        gateway.source_file_by_key.insert(
            (
                "openSUSE:Factory".to_string(),
                "foo".to_string(),
                "foo.spec".to_string(),
            ),
            "Name: foo\nEpoch: 1\nVersion: 1.9\nRelease: 0\n".to_string(),
        );
        gateway.source_file_by_key.insert(
            (
                "devel:languages:python".to_string(),
                "foo".to_string(),
                "foo.spec".to_string(),
            ),
            "Name: foo\nVersion: 2.0\nRelease: 0\n".to_string(),
        );
        gateway.source_file_by_key.insert(
            (
                "devel:languages:python".to_string(),
                "foo".to_string(),
                "foo.changes".to_string(),
            ),
            "-------------------------------------------------------------------\nWed Dec 2 07:00:00 UTC 2026 - alice@example.com\n\n- Update to 2.0\n"
                .to_string(),
        );
        gateway.file_forward = Ok(Some(("1400001".to_string(), Vec::new())));
        let report = run_submitter(
            &mut queue,
            &gateway,
            &config(Some(10)),
            Some("default"),
            &dry,
            false,
        )
        .expect("submitter run");
        assert_eq!(report.forwards_filed, 0, "{report:?}");
    }

    #[test]
    fn forward_recorded_override_files_intentional_downgrade() {
        // The epoch-drop case with the operator's recorded
        // decision naming exactly this package, Factory, and
        // EVR pair: the forward files. Without the entry it
        // never files (the test above).
        let dry = live();
        let mut queue = test_queue();
        queue.reviews_mut().push(forward_record());
        let mut gateway = forward_gateway();
        gateway.source_file_by_key.insert(
            (
                "openSUSE:Factory".to_string(),
                "foo".to_string(),
                "foo.spec".to_string(),
            ),
            "Name: foo\nEpoch: 1\nVersion: 1.9\nRelease: 0\n".to_string(),
        );
        gateway.source_file_by_key.insert(
            (
                "devel:languages:python".to_string(),
                "foo".to_string(),
                "foo.spec".to_string(),
            ),
            "Name: foo\nVersion: 2.0\nRelease: 0\n".to_string(),
        );
        gateway.source_file_by_key.insert(
            (
                "devel:languages:python".to_string(),
                "foo".to_string(),
                "foo.changes".to_string(),
            ),
            "-------------------------------------------------------------------\nWed Dec 2 07:00:00 UTC 2026 - alice@example.com\n\n- Update to 2.0\n"
                .to_string(),
        );
        gateway.file_forward = Ok(Some(("1400001".to_string(), Vec::new())));
        let mut cfg = config(Some(10));
        cfg.downgrade_overrides = vec![DowngradeOverride {
            package: "foo".to_string(),
            target_project: "openSUSE:Factory".to_string(),
            filed_evr: "2.0-0".to_string(),
            target_evr: "1:1.9-0".to_string(),
            decided_by: "tom".to_string(),
            reason: "coordinated epoch removal".to_string(),
        }];
        let report = run_submitter(&mut queue, &gateway, &cfg, Some("default"), &dry, false)
            .expect("submitter run");
        assert_eq!(report.forwards_filed, 1, "{report:?}");
    }

    #[test]
    fn forward_superseded_original_is_not_landed() {
        // A superseded original is not landed: the verdict is
        // NOT-LANDED and nothing files: a read matching only
        // New|Review would let Superseded fall through as
        // landed.
        let dry = live();
        let mut queue = test_queue();
        queue.reviews_mut().push(forward_record());
        let mut gateway = forward_gateway();
        gateway.show_request = Ok(parse_request(superseded_request_xml()).expect("parse request"));
        gateway.source_file_by_key.insert(
            (
                "openSUSE:Factory".to_string(),
                "foo".to_string(),
                "foo.spec".to_string(),
            ),
            "Name: foo\nVersion: 1.9\n".to_string(),
        );
        gateway.source_file_by_key.insert(
            (
                "devel:languages:python".to_string(),
                "foo".to_string(),
                "foo.spec".to_string(),
            ),
            "Name: foo\nVersion: 2.0\n".to_string(),
        );
        gateway.source_file_by_key.insert(
            (
                "devel:languages:python".to_string(),
                "foo".to_string(),
                "foo.changes".to_string(),
            ),
            "-------------------------------------------------------------------\nWed Dec 2 07:00:00 UTC 2026 - alice@example.com\n\n- Update to 2.0\n"
                .to_string(),
        );
        gateway.file_forward = Ok(Some(("1400001".to_string(), Vec::new())));
        let report = run_submitter(
            &mut queue,
            &gateway,
            &config(Some(10)),
            Some("default"),
            &dry,
            false,
        )
        .expect("submitter run");
        assert_eq!(report.forwards_evaluated, 1);
        assert_eq!(report.forwards_filed, 0);
        let record = queue
            .reviews()
            .iter()
            .find(|record| record.reference == "obs:1001")
            .expect("record");
        assert_eq!(record.forward_verdict.as_deref(), Some("NOT-LANDED"));
        assert!(!record.self_filed);
    }

    #[test]
    fn forward_moved_tree_escalates_without_filing() {
        // The devel tree moved since the reviewed revision: the
        // forward escalates with the stale-binding reason and
        // files nothing — the reviewed revision, not current
        // devel, is what the approval covers.
        let dry = live();
        let mut queue = test_queue();
        queue.reviews_mut().push(forward_record());
        let mut gateway = forward_gateway();
        gateway.source_file_by_key.insert(
            (
                "openSUSE:Factory".to_string(),
                "foo".to_string(),
                "foo.spec".to_string(),
            ),
            "Name: foo\nVersion: 1.9\n".to_string(),
        );
        gateway.source_file_by_key.insert(
            (
                "devel:languages:python".to_string(),
                "foo".to_string(),
                "foo.spec".to_string(),
            ),
            "Name: foo\nVersion: 2.0\n".to_string(),
        );
        gateway.source_file_by_key.insert(
            (
                "devel:languages:python".to_string(),
                "foo".to_string(),
                "foo.changes".to_string(),
            ),
            "-------------------------------------------------------------------\nWed Dec 2 07:00:00 UTC 2026 - alice@example.com\n\n- Update to 2.0\n"
                .to_string(),
        );
        // The pinned tree at the reviewed revision (rev 1) differs
        // from the current tree: one file's md5 moved.
        let mut pinned = gate_files();
        pinned.insert(
            "foo.spec".to_string(),
            "00000000000000000000000000000000".to_string(),
        );
        gateway.source_files_by_rev.insert(
            (
                "devel:languages:python".to_string(),
                "foo".to_string(),
                "1".to_string(),
            ),
            pinned,
        );
        gateway.file_forward = Ok(Some(("1400001".to_string(), Vec::new())));
        let report = run_submitter(
            &mut queue,
            &gateway,
            &config(Some(10)),
            Some("default"),
            &dry,
            false,
        )
        .expect("submitter run");
        assert_eq!(report.forwards_evaluated, 1);
        assert_eq!(report.forwards_filed, 0);
        let record = queue
            .reviews()
            .iter()
            .find(|record| record.reference == "obs:1001")
            .expect("record");
        // The verdict is recorded before the payload build: DUE
        // stands, and the escalation names the moved tree.
        assert_eq!(record.forward_verdict.as_deref(), Some("DUE"));
        let reason = record.escalation_reason.as_deref().expect("escalated");
        assert!(
            reason.contains("moved"),
            "the escalation names the moved tree: {reason}"
        );
        assert!(!record.self_filed);
    }

    #[test]
    fn forward_files_through_file_forward_not_file_submit() {
        // The routing proof: the plain submit entry point errors
        // loudly if called, and the forward still files — a
        // forward files through `file_forward` only, never
        // through `file_submit`.
        let dry = live();
        let mut queue = test_queue();
        queue.reviews_mut().push(forward_record());
        let mut gateway = forward_gateway();
        gateway.source_file_by_key.insert(
            (
                "openSUSE:Factory".to_string(),
                "foo".to_string(),
                "foo.spec".to_string(),
            ),
            "Name: foo\nVersion: 1.9\n".to_string(),
        );
        gateway.source_file_by_key.insert(
            (
                "devel:languages:python".to_string(),
                "foo".to_string(),
                "foo.spec".to_string(),
            ),
            "Name: foo\nVersion: 2.0\n".to_string(),
        );
        gateway.source_file_by_key.insert(
            (
                "devel:languages:python".to_string(),
                "foo".to_string(),
                "foo.changes".to_string(),
            ),
            "-------------------------------------------------------------------\nWed Dec 2 07:00:00 UTC 2026 - alice@example.com\n\n- Update to 2.0\n"
                .to_string(),
        );
        gateway.file_submit = Err(GeectlError::new(
            ErrorKind::NetworkError,
            "file_submit must not be called for a forward",
        ));
        gateway.file_forward = Ok(Some(("1400001".to_string(), Vec::new())));
        let report = run_submitter(
            &mut queue,
            &gateway,
            &config(Some(10)),
            Some("default"),
            &dry,
            false,
        )
        .expect("submitter run");
        assert_eq!(report.forwards_evaluated, 1);
        assert_eq!(report.forwards_filed, 1);
        let record = queue
            .reviews()
            .iter()
            .find(|record| record.reference == "obs:1001")
            .expect("record");
        assert!(record.self_filed);
    }

    #[test]
    fn escalate_forward_escalates_the_record_with_the_reason() {
        // The one forward-escalation rule: the candidate's review
        // record carries the escalation with the reason, and the
        // outcome is Escalated with the same reason. All three
        // file_forward escalate sites read this, so a site that
        // re-spelled the escalation breaks this.
        let dry = live();
        let mut queue = test_queue();
        queue.reviews_mut().push(forward_record());
        let candidate = ForwardCandidate {
            factory_package: "foo".into(),
            mapping: MappingCheck::Unconfirmed,
            instance: "default".to_string(),
            reference: "obs:1001".to_string(),
            package: "foo".to_string(),
            devel_project: "devel:languages:python".to_string(),
            binding_head: None,
            fingerprint: "fp-1".to_string(),
            hold: false,
            approver: None,
            review_id: None,
            snapshot: None,
            head: None,
        };
        let outcome = escalate_forward(&mut queue, &candidate, "test reason".to_string(), &dry)
            .expect("escalate saves");
        match outcome {
            ForwardOutcome::Escalated(reason) => assert_eq!(reason, "test reason"),
            _ => panic!("expected Escalated"),
        }
        let record = queue
            .reviews()
            .iter()
            .find(|record| record.reference == "obs:1001")
            .expect("record");
        assert_eq!(record.escalation_reason.as_deref(), Some("test reason"));
        // A standing forward intent is consumed by the
        // escalation, so the reason names it: the human sees
        // the possibly-landed POST the intent recorded.
        let mut queue = test_queue();
        let mut record = forward_record();
        record.pending_action_intent = Some("file forward for foo".to_string());
        queue.reviews_mut().push(record);
        let outcome = escalate_forward(&mut queue, &candidate, "test reason".to_string(), &dry)
            .expect("escalate saves");
        match outcome {
            ForwardOutcome::Escalated(reason) => {
                assert!(reason.contains("test reason"), "{reason}");
                assert!(
                    reason.contains("unreconciled action intent: file forward for foo"),
                    "{reason}"
                );
            }
            _ => panic!("expected Escalated"),
        }
        let record = queue
            .reviews()
            .iter()
            .find(|record| record.reference == "obs:1001")
            .expect("record");
        assert!(record.pending_action_intent.is_none());
        assert!(
            record
                .escalation_reason
                .as_deref()
                .is_some_and(|reason| reason.contains("file forward for foo")),
            "{:?}",
            record.escalation_reason
        );
    }

    #[test]
    fn forward_foreign_open_refusal_escalates_without_retry() {
        // The filing-time guard refused: a foreign forward opened
        // between the evaluation and the POST. The refusal names
        // the open request, so the forward escalates for a human
        // instead of retrying hourly — the evaluation would have
        // asked a maintainer the same way.
        let dry = live();
        let mut queue = test_queue();
        queue.reviews_mut().push(forward_record());
        let mut gateway = forward_gateway();
        gateway.source_file_by_key.insert(
            (
                "openSUSE:Factory".to_string(),
                "foo".to_string(),
                "foo.spec".to_string(),
            ),
            "Name: foo\nVersion: 1.9\n".to_string(),
        );
        gateway.source_file_by_key.insert(
            (
                "devel:languages:python".to_string(),
                "foo".to_string(),
                "foo.spec".to_string(),
            ),
            "Name: foo\nVersion: 2.0\n".to_string(),
        );
        gateway.source_file_by_key.insert(
            (
                "devel:languages:python".to_string(),
                "foo".to_string(),
                "foo.changes".to_string(),
            ),
            "-------------------------------------------------------------------\nWed Dec 2 07:00:00 UTC 2026 - alice@example.com\n\n- Update to 2.0\n"
                .to_string(),
        );
        gateway.file_forward = Err(GeectlError::new(
            ErrorKind::AlreadyExists,
            "cannot file a forward from home:alice:branches:devel:languages:python/foo to devel:languages:python/foo: open forward 1002 by bob already exists for the same hop; file against it or wait for it to resolve instead of filing a duplicate",
        ));
        let report = run_submitter(
            &mut queue,
            &gateway,
            &config(Some(10)),
            Some("default"),
            &dry,
            false,
        )
        .expect("submitter run");
        assert_eq!(report.forwards_evaluated, 1);
        assert_eq!(report.forwards_filed, 0);
        let record = queue
            .reviews()
            .iter()
            .find(|record| record.reference == "obs:1001")
            .expect("record");
        assert_eq!(record.forward_verdict.as_deref(), Some("DUE"));
        let reason = record.escalation_reason.as_deref().expect("escalated");
        assert!(
            reason.contains("already exists for the same hop"),
            "the escalation names the refused hop: {reason}"
        );
        assert!(
            reason.starts_with("forward for foo refused"),
            "the guard refusal escalates as a refused forward, not a submit duplicate: {reason}"
        );
        assert!(
            reason.contains("1002"),
            "the escalation names the open request: {reason}"
        );
        assert_eq!(record.submitter_retry_after, None);
        assert!(!record.self_filed);
        // The escalation is not a skip: the skipped total stays 0
        // and the one outcome row reads "escalated".
        assert_eq!(report.forwards_skipped, 0);
        assert_eq!(report.escalated, 1);
        assert_eq!(report.outcomes.len(), 1);
        assert_eq!(report.outcomes[0].outcome, "escalated");
        assert!(report.outcomes[0].forward);
    }

    #[test]
    fn forward_filed_foreign_duplicate_escalates_without_retry() {
        // The forward filed, but a foreign open duplicate stands
        // next to it: the filing already landed, so there is
        // nothing to retry — the escalation names the filed
        // request, and a human declines it or coordinates with
        // the other filer.
        let dry = live();
        let mut queue = test_queue();
        queue.reviews_mut().push(forward_record());
        let mut gateway = forward_gateway();
        gateway.source_file_by_key.insert(
            (
                "openSUSE:Factory".to_string(),
                "foo".to_string(),
                "foo.spec".to_string(),
            ),
            "Name: foo\nVersion: 1.9\n".to_string(),
        );
        gateway.source_file_by_key.insert(
            (
                "devel:languages:python".to_string(),
                "foo".to_string(),
                "foo.spec".to_string(),
            ),
            "Name: foo\nVersion: 2.0\n".to_string(),
        );
        gateway.source_file_by_key.insert(
            (
                "devel:languages:python".to_string(),
                "foo".to_string(),
                "foo.changes".to_string(),
            ),
            "-------------------------------------------------------------------\nWed Dec 2 07:00:00 UTC 2026 - alice@example.com\n\n- Update to 2.0\n"
                .to_string(),
        );
        gateway.file_forward = Err(GeectlError::new(
            ErrorKind::FiledForeignDuplicate,
            "filed submit request 1005: duplicates foreign open submit request 1003 for the same hop; the duplicate stands, do not retry",
        ));
        // The exact filed forward stands open for reconciliation.
        gateway.search_requests = Ok(vec![
            parse_request(
                r#"<request id="1005" creator="alice">
  <action type="submit">
    <source project="devel:languages:python" package="foo" rev="0123456789abcdef0123456789abcdef" />
    <target project="openSUSE:Factory" package="foo" />
  </action>
  <state name="new" who="alice" when="2026-12-02T00:00:00" />
  <description>Forwarded request #1001 from alice

Update foo to 2.0</description>
</request>"#,
            )
            .expect("parse exact forward"),
        ]);
        let report = run_submitter(
            &mut queue,
            &gateway,
            &config(Some(10)),
            Some("default"),
            &dry,
            false,
        )
        .expect("submitter run");
        assert_eq!(report.forwards_evaluated, 1);
        assert_eq!(report.forwards_filed, 0);
        let record = queue
            .reviews()
            .iter()
            .find(|record| record.reference == "obs:1001")
            .expect("record");
        // Recording the filed id spends the DUE verdict.
        assert_eq!(record.forward_verdict, None);
        let reason = record.escalation_reason.as_deref().expect("escalated");
        assert!(
            reason.starts_with(
                "forward for foo filed as 1005 but a foreign duplicate stands next to it"
            ),
            "the filed-foreign duplicate escalates as filed, not failed: {reason}"
        );
        assert!(
            reason.contains("1005"),
            "the escalation names the filed request: {reason}"
        );
        assert_eq!(record.submitter_retry_after, None);
        // The exact filed id records before the escalation.
        assert!(record.self_filed);
        assert_eq!(record.self_filed_id.as_deref(), Some("1005"));
        assert!(record.pending_action_intent.is_none());
        assert_eq!(report.forwards_skipped, 0);
        assert_eq!(report.escalated, 1);
        assert_eq!(report.outcomes.len(), 1);
        assert_eq!(report.outcomes[0].outcome, "escalated");
        assert!(report.outcomes[0].forward);
    }

    #[test]
    fn forward_filed_foreign_ambiguous_exact_records_one_id_and_escalates() {
        // The forward filed next to a foreign duplicate and two
        // exact open forwards stand: one filing landed, so one
        // exact id records (self-filed id, cap count) and the
        // escalation names every exact id. Retrying into the
        // live evaluation would reconcile the exact id but
        // never escalate the foreign duplicate beside it.
        let dry = live();
        let mut queue = test_queue();
        queue.reviews_mut().push(forward_record());
        let mut gateway = forward_gateway();
        gateway.source_file_by_key.insert(
            (
                "openSUSE:Factory".to_string(),
                "foo".to_string(),
                "foo.spec".to_string(),
            ),
            "Name: foo\nVersion: 1.9\n".to_string(),
        );
        gateway.source_file_by_key.insert(
            (
                "devel:languages:python".to_string(),
                "foo".to_string(),
                "foo.spec".to_string(),
            ),
            "Name: foo\nVersion: 2.0\n".to_string(),
        );
        gateway.source_file_by_key.insert(
            (
                "devel:languages:python".to_string(),
                "foo".to_string(),
                "foo.changes".to_string(),
            ),
            "-------------------------------------------------------------------\nWed Dec 2 07:00:00 UTC 2026 - alice@example.com\n\n- Update to 2.0\n"
                .to_string(),
        );
        gateway.file_forward = Err(GeectlError::new(
            ErrorKind::FiledForeignDuplicate,
            "filed submit request 1006: duplicates foreign open submit request 1003 for the same hop; the duplicate stands, do not retry",
        ));
        gateway.search_requests = Ok(vec![
            parse_request(
                r#"<request id="1006" creator="alice">
  <action type="submit">
    <source project="devel:languages:python" package="foo" rev="0123456789abcdef0123456789abcdef" />
    <target project="openSUSE:Factory" package="foo" />
  </action>
  <state name="new" who="alice" when="2026-12-02T00:00:00" />
  <description>Forwarded request #1001 from alice

Update foo to 2.0</description>
</request>"#,
            )
            .expect("parse exact forward"),
            parse_request(
                r#"<request id="1005" creator="alice">
  <action type="submit">
    <source project="devel:languages:python" package="foo" rev="0123456789abcdef0123456789abcdef" />
    <target project="openSUSE:Factory" package="foo" />
  </action>
  <state name="new" who="alice" when="2026-12-02T00:00:00" />
  <description>Forwarded request #1001 from alice

Update foo to 2.0</description>
</request>"#,
            )
            .expect("parse exact forward"),
        ]);
        let report = run_submitter(
            &mut queue,
            &gateway,
            &config(Some(10)),
            Some("default"),
            &dry,
            false,
        )
        .expect("submitter run");
        assert_eq!(report.forwards_evaluated, 1);
        assert_eq!(report.forwards_filed, 0);
        assert_eq!(report.forwards_skipped, 0, "{:?}", report.outcomes);
        assert_eq!(report.escalated, 1, "{:?}", report.outcomes);
        let record = queue
            .reviews()
            .iter()
            .find(|record| record.reference == "obs:1001")
            .expect("record");
        assert!(record.self_filed);
        assert_eq!(record.self_filed_id.as_deref(), Some("1005"));
        assert!(record.pending_action_intent.is_none());
        assert_eq!(record.submitter_retry_after, None);
        let reason = record.escalation_reason.as_deref().expect("escalated");
        assert!(
            reason.contains("1005") && reason.contains("1006"),
            "the escalation names every exact forward: {reason}"
        );
        // Honest recording wording: the geectl error names 1006
        // as the filed forward, so the reason must not assert
        // the recorded 1005 is the one this filing landed as.
        assert!(
            reason.contains("recording 1005 as filed") && !reason.contains("filed as 1005"),
            "the escalation records one exact id undecidably: {reason}"
        );
        assert_eq!(queue.srs_filed_today(), 1);
    }

    #[test]
    fn forward_generic_already_exists_escalates_as_submit_duplicate() {
        // A generic AlreadyExists — no guard wording — routes to
        // the submit-duplicate branch, not the foreign-guard
        // branch: the open request is a submit for this package,
        // so the forward escalates as a submit duplicate instead
        // of a refused forward, and never retries.
        let dry = live();
        let mut queue = test_queue();
        queue.reviews_mut().push(forward_record());
        let mut gateway = forward_gateway();
        gateway.source_file_by_key.insert(
            (
                "openSUSE:Factory".to_string(),
                "foo".to_string(),
                "foo.spec".to_string(),
            ),
            "Name: foo\nVersion: 1.9\n".to_string(),
        );
        gateway.source_file_by_key.insert(
            (
                "devel:languages:python".to_string(),
                "foo".to_string(),
                "foo.spec".to_string(),
            ),
            "Name: foo\nVersion: 2.0\n".to_string(),
        );
        gateway.source_file_by_key.insert(
            (
                "devel:languages:python".to_string(),
                "foo".to_string(),
                "foo.changes".to_string(),
            ),
            "-------------------------------------------------------------------\nWed Dec 2 07:00:00 UTC 2026 - alice@example.com\n\n- Update to 2.0\n"
                .to_string(),
        );
        gateway.file_forward = Err(GeectlError::new(ErrorKind::AlreadyExists, "already exists"));
        let report = run_submitter(
            &mut queue,
            &gateway,
            &config(Some(10)),
            Some("default"),
            &dry,
            false,
        )
        .expect("submitter run");
        assert_eq!(report.forwards_evaluated, 1);
        assert_eq!(report.forwards_filed, 0);
        let record = queue
            .reviews()
            .iter()
            .find(|record| record.reference == "obs:1001")
            .expect("record");
        assert_eq!(record.forward_verdict.as_deref(), Some("DUE"));
        let reason = record.escalation_reason.as_deref().expect("escalated");
        assert!(
            reason.starts_with("submit request already open for foo"),
            "the generic duplicate escalates as a submit duplicate, not a refused forward: {reason}"
        );
        assert_eq!(record.submitter_retry_after, None);
        assert!(!record.self_filed);
        assert_eq!(report.forwards_skipped, 0);
        assert_eq!(report.escalated, 1);
        assert_eq!(report.outcomes.len(), 1);
        assert_eq!(report.outcomes[0].outcome, "escalated");
        assert!(report.outcomes[0].forward);
    }

    fn cap_stopped_alias(queue: &mut Queue) -> (FakeObsGateway, Config) {
        let mut record = forward_record();
        record.instance = "production".into();
        record.signal_snapshot = Some(serde_json::json!({}));
        queue.reviews_mut().push(record);
        let mut client = forward_filing_gateway();
        client.devel_project = Ok(None);
        client.devel_project_by_key.insert(
            "alias".into(),
            ("devel:languages:python".into(), "foo".into()),
        );
        client.source_file_by_key.insert(
            (FACTORY_PROJECT.into(), "alias".into(), "alias.spec".into()),
            "Name: alias\nVersion: 1.9\n".into(),
        );
        let mut gateway = FakeObsGateway::new();
        gateway.by_instance.insert("production".into(), client);
        let mut cfg = config(Some(0));
        cfg.watch_all_packages = true;
        let report = run_submitter(queue, &gateway, &cfg, Some("default"), &live(), false).unwrap();
        assert_eq!(report.forwards_cap_stopped, 1);
        cfg.daily_sr_cap = Some(10);
        (gateway, cfg)
    }

    #[test]
    fn excluded_cap_stopped_alias_cannot_hide_a_new_destination_during_client_loss() {
        let dir = crate::test_support::test_tempdir().unwrap();
        let path = dir.path().join("queue.json");
        let path = path.to_str().unwrap();
        let mut queue = Queue::open(path).unwrap();
        let (mut gateway, mut cfg) = cap_stopped_alias(&mut queue);
        let mut client = gateway.by_instance.remove("production").unwrap();
        cfg.exclusions.push("alias".into());
        let cached = queue.reviews()[0].clone();
        assert_eq!(cached.forward_factory_package.as_deref(), Some("alias"));
        assert_eq!(cached.forward_verdict.as_deref(), Some("DUE"));
        let excluded = std::collections::BTreeSet::from(["alias".to_string()]);
        run_submitter_in_scope(
            &mut queue,
            &gateway,
            &cfg,
            Some("default"),
            &live(),
            crate::live_gate::MayAct::resolve(&cfg, &live(), true),
            Some(&excluded),
        )
        .unwrap();
        assert_eq!(queue.reviews()[0], cached);

        for testing in [true, false] {
            let report = run_submitter(
                &mut queue,
                &gateway,
                &cfg,
                Some("default"),
                &live(),
                testing,
            )
            .unwrap();
            assert_eq!(report.escalated, 0);
            assert_eq!(report.forwards_evaluated, 0);
            drop(queue);
            queue = Queue::open(path).unwrap();
        }
        let unresolved = queue.reviews()[0].clone();
        let mapping = client.devel_project_by_key.remove("alias").unwrap();
        client
            .devel_project_by_key
            .insert("replacement".into(), mapping);
        client.source_file_by_key.insert(
            (
                FACTORY_PROJECT.into(),
                "replacement".into(),
                "replacement.spec".into(),
            ),
            "Name: replacement\nVersion: 1.9\n".into(),
        );
        gateway.by_instance.insert("production".into(), client);
        let report =
            run_submitter(&mut queue, &gateway, &cfg, Some("default"), &live(), false).unwrap();
        assert_eq!(report.forwards_held, 1, "{:?}", report.outcomes);
        assert!(
            gateway.by_instance["production"]
                .file_forward_payloads()
                .is_empty()
        );
        assert!(unresolved.testing_mapping_hold);
        assert_eq!(
            unresolved.forward_factory_package,
            cached.forward_factory_package
        );
        assert!(unresolved.testing_factory_package.is_none());
        assert!(unresolved.testing_review_fingerprint().is_none());
        let record = &queue.reviews()[0];
        let key = record.testing_review_fingerprint().unwrap();
        assert!(!record.answers_forward_decision("alias", &key));
        queue
            .record_handoff_decision(
                "replacement",
                HandoffDecision::new(&key, "approve", "tom", None, None),
                &live(),
            )
            .unwrap();
        let report =
            run_submitter(&mut queue, &gateway, &cfg, Some("default"), &live(), false).unwrap();
        assert_eq!(report.forwards_filed, 1);
        assert_eq!(
            gateway.by_instance["production"].file_forward_payloads()[0].target_package(),
            "replacement"
        );
    }

    #[test]
    fn testing_basename_supersedes_cap_held_alias_when_client_is_missing() {
        let dir = crate::test_support::test_tempdir().unwrap();
        let path = dir.path().join("queue.json");
        let path = path.to_str().unwrap();
        let mut queue = Queue::open(path).unwrap();
        let (mut gateway, mut cfg) = cap_stopped_alias(&mut queue);
        let client = gateway.by_instance.get_mut("production").unwrap();
        let mapping = client.devel_project_by_key.remove("alias").unwrap();
        client.devel_project_by_key.insert("foo".into(), mapping);
        let report =
            run_submitter(&mut queue, &gateway, &cfg, Some("default"), &live(), true).unwrap();
        assert_eq!(report.forwards_held, 1);
        drop(queue);
        let client = gateway.by_instance.remove("production").unwrap();
        let mut queue = Queue::open(path).unwrap();
        let held = queue.reviews()[0].clone();
        assert_eq!(held.forward_factory_package.as_deref(), Some("alias"));
        cfg.exclusions.push("alias".into());
        let report =
            run_submitter(&mut queue, &gateway, &cfg, Some("default"), &live(), false).unwrap();
        assert_eq!(report.escalated, 0);
        assert_eq!(report.forwards_skipped, 1);
        assert_eq!(held.testing_factory_package.as_deref(), Some("foo"));
        cfg.exclusions.clear();
        for (name, skipped) in [("alias", 0), ("foo", 1)] {
            let names = std::collections::BTreeSet::from([name.to_string()]);
            let report = run_submitter_in_scope(
                &mut queue,
                &gateway,
                &cfg,
                Some("default"),
                &live(),
                crate::live_gate::MayAct::resolve(&cfg, &live(), false),
                Some(&names),
            )
            .unwrap();
            assert_eq!(report.escalated, 0);
            assert_eq!(report.forwards_skipped, skipped);
            assert_eq!(queue.reviews()[0], held);
        }
        gateway.by_instance.insert("production".into(), client);
        let report =
            run_submitter(&mut queue, &gateway, &cfg, Some("default"), &live(), false).unwrap();
        assert_eq!(report.forwards_held, 1);
        assert!(
            gateway.by_instance["production"]
                .file_forward_payloads()
                .is_empty()
        );
    }

    #[test]
    fn excluded_cap_held_alias_waits_for_client_and_scope_without_escalating() {
        check_excluded_cap_held_alias(false);
    }

    #[test]
    fn graduated_forward_defers_on_the_later_cap_held_alias_without_a_client() {
        check_excluded_cap_held_alias(true);
    }

    fn check_excluded_cap_held_alias(graduated: bool) {
        let dir = crate::test_support::test_tempdir().unwrap();
        let path = dir.path().join("queue.json");
        let path = path.to_str().unwrap();
        let mut queue = Queue::open(path).unwrap();
        let mut record = forward_record();
        record.instance = "production".into();
        queue.reviews_mut().push(record);
        let mut client = forward_filing_gateway();
        client.devel_project = Ok(None);
        let initial = if graduated { "old-alias" } else { "alias" };
        client.devel_project_by_key.insert(
            initial.into(),
            ("devel:languages:python".into(), "foo".into()),
        );
        client.source_file_by_key.insert(
            (FACTORY_PROJECT.into(), "alias".into(), "alias.spec".into()),
            "Name: alias\nVersion: 1.9\n".into(),
        );
        let mut gateway = FakeObsGateway::new();
        gateway.by_instance.insert("production".into(), client);
        let mut cfg = config(Some(0));
        cfg.watch_all_packages = true;
        if graduated {
            let mut entry = stamped_entry_for("old-alias");
            entry.instance = "production".into();
            entry.testing_graduated = true;
            queue.add(entry, DedupChecks::none(), &live()).unwrap();
            let client = gateway.by_instance.get_mut("production").unwrap();
            client.source_file_by_key.insert(
                (
                    FACTORY_PROJECT.into(),
                    "old-alias".into(),
                    "old-alias.spec".into(),
                ),
                "Name: old-alias\nVersion: 1.9\n".into(),
            );
            let report =
                run_submitter(&mut queue, &gateway, &cfg, Some("default"), &live(), true).unwrap();
            assert_eq!(report.forwards_cap_stopped, 1);
            assert!(!queue.reviews()[0].forward_withheld());
            let client = gateway.by_instance.get_mut("production").unwrap();
            let mapping = client.devel_project_by_key.remove(initial).unwrap();
            client.devel_project_by_key.insert("alias".into(), mapping);
        }
        let report =
            run_submitter(&mut queue, &gateway, &cfg, Some("default"), &live(), false).unwrap();
        assert_eq!(report.forwards_cap_stopped, 1);
        drop(queue);

        cfg.daily_sr_cap = Some(10);
        cfg.exclusions.push("alias".into());
        let client = gateway.by_instance.remove("production").unwrap();
        let mut queue = Queue::open(path).unwrap();
        let deferred = queue.reviews()[0].clone();
        assert_eq!(deferred.forward_verdict.as_deref(), Some("DUE"));
        assert_eq!(deferred.forward_factory_package.as_deref(), Some("alias"));
        assert_eq!(
            deferred.testing_factory_package.as_deref(),
            graduated.then_some("old-alias")
        );
        assert!(!deferred.forward_withheld());
        queue.set_notifier(crate::notify::Notifier::with_urls(
            Some("https://discord.example/hook".into()),
            None,
            std::sync::Arc::new(crate::http::FakeHttpClient::new()),
        ));
        let report =
            run_submitter(&mut queue, &gateway, &cfg, Some("default"), &live(), false).unwrap();
        assert_eq!(report.escalated, 0);
        assert_eq!(report.forwards_evaluated, 0);
        assert_eq!(queue.notifier().pending_len(), 0);
        assert_eq!(queue.reviews()[0], deferred);
        drop(queue);

        gateway.by_instance.insert("production".into(), client);
        let mut queue = Queue::open(path).unwrap();
        assert_eq!(queue.reviews()[0], deferred);
        cfg.exclusions.clear();
        let report =
            run_submitter(&mut queue, &gateway, &cfg, Some("default"), &live(), false).unwrap();
        assert_eq!(report.forwards_filed, 1);
        let payloads = gateway.by_instance["production"]
            .file_forward_payloads
            .borrow();
        assert_eq!(payloads.len(), 1);
        assert_eq!(payloads[0].target_package(), "alias");
    }

    #[test]
    fn cap_held_forward_keeps_its_factory_destination_after_exclusion() {
        let dir = crate::test_support::test_tempdir().unwrap();
        let path = dir.path().join("queue.json");
        let path = path.to_str().unwrap();
        let mut queue = Queue::open(path).unwrap();
        queue.reviews_mut().push(forward_record());
        let mut gateway = forward_filing_gateway();
        gateway.devel_project = Ok(None);
        gateway.devel_project_by_key.insert(
            "alias".into(),
            ("devel:languages:python".into(), "foo".into()),
        );
        gateway.source_file_by_key.insert(
            (FACTORY_PROJECT.into(), "alias".into(), "alias.spec".into()),
            "Name: alias\nVersion: 1.9\n".into(),
        );
        let mut cfg = config(Some(0));
        cfg.watch_all_packages = true;
        let report =
            run_submitter(&mut queue, &gateway, &cfg, Some("default"), &live(), false).unwrap();
        assert_eq!(report.forwards_cap_stopped, 1);
        drop(queue);
        let mut queue = Queue::open(path).unwrap();
        cfg.exclusions.push("alias".into());
        let report =
            run_submitter(&mut queue, &gateway, &cfg, Some("default"), &live(), false).unwrap();
        assert_eq!(report.forwards_evaluated, 0);
        let record = &queue.reviews()[0];
        assert_eq!(record.forward_verdict.as_deref(), Some("DUE"));
        assert_eq!(record.forward_factory_package.as_deref(), Some("alias"));
        assert!(record.testing_factory_package.is_none());
        drop(queue);

        cfg.daily_sr_cap = Some(10);
        gateway.devel_project_by_key.clear();
        for _ in 0..3 {
            let mut queue = Queue::open(path).unwrap();
            let report =
                run_submitter(&mut queue, &gateway, &cfg, Some("default"), &live(), false).unwrap();
            assert!(gateway.file_forward_payloads.borrow().is_empty());
            assert_eq!(report.forwards_evaluated, 0);
            assert_eq!(report.forwards_skipped, 1);
            assert_eq!(
                queue.reviews()[0].forward_factory_package.as_deref(),
                Some("alias")
            );
            queue.save(&live()).unwrap();
        }

        // A fresh mapping can prove either a rename or a return to the devel name.
        for name in ["replacement", "foo"] {
            let copy = dir.path().join(format!("{name}.json"));
            std::fs::copy(path, &copy).unwrap();
            let mut queue = Queue::open(copy.to_str().unwrap()).unwrap();
            gateway.devel_project_by_key.clear();
            gateway
                .devel_project_by_key
                .insert(name.into(), ("devel:languages:python".into(), "foo".into()));
            gateway.source_file_by_key.insert(
                (FACTORY_PROJECT.into(), name.into(), format!("{name}.spec")),
                format!("Name: {name}\nVersion: 1.9\n"),
            );
            let report =
                run_submitter(&mut queue, &gateway, &cfg, Some("default"), &live(), false).unwrap();
            assert_eq!(report.forwards_filed, 1);
            let payloads = gateway.file_forward_payloads.take();
            assert_eq!(payloads.len(), 1);
            assert_eq!(payloads[0].target_package(), name);
        }
    }

    #[test]
    fn forward_filings_count_toward_the_daily_cap() {
        let _clock = crate::observer::PinnedToday::pin();
        // Two DUE forwards, cap 1: the first files, the second is
        // skipped — a filed forward counts toward the cap through
        // its `filed` decision, since it has no queue entry to mark.
        let dry = live();
        let mut queue = test_queue();
        queue.reviews_mut().push(forward_record());
        let mut second = forward_record();
        second.reference = "obs:1002".to_string();
        queue.reviews_mut().push(second);
        let mut gateway = forward_gateway();
        gateway.source_file_by_key.insert(
            (
                "openSUSE:Factory".to_string(),
                "foo".to_string(),
                "foo.spec".to_string(),
            ),
            "Name: foo\nVersion: 1.9\n".to_string(),
        );
        gateway.source_file_by_key.insert(
            (
                "devel:languages:python".to_string(),
                "foo".to_string(),
                "foo.spec".to_string(),
            ),
            "Name: foo\nVersion: 2.0\n".to_string(),
        );
        gateway.source_file_by_key.insert(
            (
                "devel:languages:python".to_string(),
                "foo".to_string(),
                "foo.changes".to_string(),
            ),
            "-------------------------------------------------------------------\nWed Dec 2 07:00:00 UTC 2026 - alice@example.com\n\n- Update to 2.0\n"
                .to_string(),
        );
        gateway.file_forward = Ok(Some(("1400001".to_string(), Vec::new())));
        let report = run_submitter(
            &mut queue,
            &gateway,
            &config(Some(1)),
            Some("default"),
            &dry,
            false,
        )
        .expect("submitter run");
        assert_eq!(report.forwards_evaluated, 2);
        assert_eq!(report.forwards_filed, 1);
        assert_eq!(report.forwards_skipped, 0);
        assert_eq!(report.forwards_cap_stopped, 1);
        assert_eq!(
            report
                .outcomes
                .iter()
                .filter(|outcome| outcome.outcome == "cap-stopped")
                .count(),
            1
        );
        assert_eq!(
            queue
                .decisions()
                .iter()
                .filter(|decision| decision.decision == "filed")
                .count(),
            1
        );
        assert_eq!(queue.srs_filed_today(), 1);
        assert_eq!(
            queue
                .reviews()
                .iter()
                .filter(|record| record.self_filed)
                .count(),
            1
        );
    }

    #[test]
    fn forward_filings_file_with_unlimited_cap() {
        let _clock = crate::observer::PinnedToday::pin();
        // A 0 daily SR cap is unlimited (None): the live run files
        // both DUE forwards instead of stopping at the cap — the
        // forward half of the direct-submit pin above, which files
        // with the same unlimited cap.
        let dry = live();
        let mut queue = test_queue();
        queue.reviews_mut().push(forward_record());
        let mut second = forward_record();
        second.reference = "obs:1002".to_string();
        queue.reviews_mut().push(second);
        let gateway = forward_filing_gateway();
        let report = run_submitter(
            &mut queue,
            &gateway,
            &config(None),
            Some("default"),
            &dry,
            false,
        )
        .expect("submitter run");
        assert_eq!(report.forwards_evaluated, 2);
        assert_eq!(report.forwards_filed, 2);
        assert_eq!(report.forwards_skipped, 0);
        assert_eq!(report.forwards_cap_stopped, 0);
        assert_eq!(
            queue
                .decisions()
                .iter()
                .filter(|decision| decision.decision == "filed")
                .count(),
            2
        );
        // No srs_filed_today assertion: the fake files both
        // forwards under the same SR id, so the distinct-id tally
        // stays 1 — the filed decisions and self_filed marks above
        // are the pins that both forwards filed.
        assert_eq!(
            queue
                .reviews()
                .iter()
                .filter(|record| record.self_filed)
                .count(),
            2
        );
    }

    #[test]
    fn forward_filings_see_a_reserved_slot() {
        let _clock = crate::observer::PinnedToday::pin();
        // Cap 1, and the dispatcher has already reserved the only
        // slot for a direct filing still in flight: a forward must
        // not take it — the submitter's refusal reads the same gate
        // the dispatcher reserves from, not just the filed count.
        // With the filed count alone the forward would file here
        // (nothing filed yet) and steal the direct filing's slot.
        let dry = live();
        let mut queue = test_queue();
        let entry = QueueEntry::new(
            "foo",
            "1.9",
            "2.0",
            "repology",
            &Target::Factory,
            crate::queue::UpdateKind::Routine,
        );
        assert!(queue.reserve_sr_slot(Some(1), &entry));
        let gateway = forward_gateway();
        let candidate = ForwardCandidate {
            factory_package: "foo".into(),
            mapping: MappingCheck::Unconfirmed,
            instance: "default".to_string(),
            reference: "obs:1001".to_string(),
            package: "foo".to_string(),
            devel_project: "devel:languages:python".to_string(),
            binding_head: None,
            fingerprint: "fp".to_string(),
            hold: false,
            approver: None,
            review_id: None,
            snapshot: None,
            head: None,
        };
        let original = geectl::obs::Request {
            id: 1001,
            creator: "alice".to_string(),
            title: None,
            description: String::new(),
            actions: Vec::new(),
            priority: None,
            state: geectl::obs::RequestStateInfo {
                name: geectl::obs::RequestState::New,
                who: "alice".to_string(),
                when: String::new(),
                created: None,
                superseded_by: None,
                approver: None,
                comment: String::new(),
            },
            reviews: Vec::new(),
            history: Vec::new(),
            accept_at: None,
        };
        let outcome = file_forward(
            &mut queue,
            &gateway,
            &config(Some(1)),
            &candidate,
            &original,
            &candidate.package,
            &dry,
        )
        .expect("forward filing");
        assert!(matches!(
            outcome,
            ForwardOutcome::CapStopped(reason)
                if reason == crate::queue::DAILY_SR_CAP_REASON
        ));
        // Once the direct filing's reservation is released the slot
        // is free again — it was held, not spent.
        queue.release_sr_slot(&entry);
        assert_eq!(queue.sr_slots_remaining(Some(1)), Some(1));
    }

    #[test]
    fn forward_changes_read_failure_defers_without_inline_retry() {
        // No freshcrab-side retry layer: one failed devel
        // `.changes` read (past geectl's own retry layer) defers
        // the forward as Retryable instead of re-issuing inline.
        let mut gateway = FakeObsGateway::new();
        gateway.source_files = Ok(gate_files());
        gateway.source_file = Ok(
            "-------------------------------------------------------------------\nWed Dec 2 07:00:00 UTC 2026 - alice@example.com\n\n- Update to 2.0\n"
                .to_string(),
        );
        gateway.source_file_failures = std::cell::RefCell::new(1);
        let candidate = ForwardCandidate {
            factory_package: "foo".into(),
            mapping: MappingCheck::Unconfirmed,
            instance: "default".to_string(),
            reference: "obs:1001".to_string(),
            package: "foo".to_string(),
            devel_project: "devel:languages:python".to_string(),
            binding_head: Some("1".to_string()),
            fingerprint: String::new(),
            hold: false,
            approver: None,
            review_id: None,
            snapshot: None,
            head: None,
        };
        let original = parse_request(accepted_request_xml()).expect("parse request");
        assert!(matches!(
            build_forward_payload(&gateway, &candidate, &original, &candidate.package),
            Err(ForwardBuildError::Retryable(_))
        ));
        // The injected failure was consumed by the single read.
        assert_eq!(*gateway.source_file_failures.borrow(), 0);
    }

    #[test]
    fn forward_expanded_move_refuses_and_expanded_identity_pins() {
        // The plain listings agree (a link target move leaves
        // the `_link` entry standing) but the expanded identity
        // moved since the reviewed revision: the forward
        // refuses instead of filing the retargeted tree. When
        // the expanded identities agree, the payload pins the
        // expanded identity, not the binding revision.
        let mut gateway = FakeObsGateway::new();
        gateway.source_files = Ok(gate_files());
        gateway.source_file = Ok(
            "-------------------------------------------------------------------\nWed Dec 2 07:00:00 UTC 2026 - alice@example.com\n\n- Update to 2.0\n"
                .to_string(),
        );
        gateway.source_srcmd5 = Some("ffffffffffffffffffffffffffffffff".to_string());
        gateway.source_srcmd5_by_rev.insert(
            (
                "devel:languages:python".to_string(),
                "foo".to_string(),
                "1".to_string(),
            ),
            Some(crate::test_support::TEST_SOURCE_SRCMD5.to_string()),
        );
        let candidate = ForwardCandidate {
            factory_package: "foo".into(),
            mapping: MappingCheck::Unconfirmed,
            instance: "default".to_string(),
            reference: "obs:1001".to_string(),
            package: "foo".to_string(),
            devel_project: "devel:languages:python".to_string(),
            binding_head: Some("1".to_string()),
            fingerprint: String::new(),
            hold: false,
            approver: None,
            review_id: None,
            snapshot: None,
            head: None,
        };
        let original = parse_request(accepted_request_xml()).expect("parse request");
        assert!(matches!(
            build_forward_payload(&gateway, &candidate, &original, &candidate.package),
            Err(ForwardBuildError::Fatal(_))
        ));
        gateway.source_srcmd5 = Some(crate::test_support::TEST_SOURCE_SRCMD5.to_string());
        let Ok(payload) =
            build_forward_payload(&gateway, &candidate, &original, &candidate.package)
        else {
            panic!("forward payload");
        };
        assert_eq!(
            payload.source_rev(),
            Some(crate::test_support::TEST_SOURCE_SRCMD5)
        );
        // The `.changes` entry and CVEs come from the pinned
        // expanded tree, not the unexpanded binding revision.
        assert_eq!(
            gateway.source_file_revs.borrow().as_slice(),
            [Some(crate::test_support::TEST_SOURCE_SRCMD5.to_string())]
        );
        // A linked devel package under a numeric binding: the
        // expansion floats with the link target, and both
        // expanded identities are recomputed now, so their
        // agreement does not prove the reviewed expansion.
        // Fail closed instead of filing today's expansion
        // under the old approval.
        gateway.source_files = Ok(BTreeMap::from([
            (
                "_link".to_string(),
                "cccccccccccccccccccccccccccccccc".to_string(),
            ),
            (
                "foo.changes".to_string(),
                "dddddddddddddddddddddddddddddddd".to_string(),
            ),
        ]));
        gateway.source_expansion_floats = true;
        assert!(
            matches!(
                build_forward_payload(&gateway, &candidate, &original, &candidate.package),
                Err(ForwardBuildError::Fatal(_))
            ),
            "numeric binding on a linked devel package must refuse"
        );
        // A digest binding naming a different tree than the
        // expanded identity being filed (the unexpanded
        // revision, or a stale expanded one) refuses the same
        // way, linked or not.
        gateway.source_expansion_floats = false;
        gateway.source_files = Ok(gate_files());
        let mut digest_candidate = ForwardCandidate {
            factory_package: candidate.factory_package.clone(),
            mapping: candidate.mapping,
            instance: candidate.instance.clone(),
            reference: candidate.reference.clone(),
            package: candidate.package.clone(),
            devel_project: candidate.devel_project.clone(),
            binding_head: Some("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string()),
            fingerprint: candidate.fingerprint.clone(),
            hold: candidate.hold,
            approver: candidate.approver.clone(),
            review_id: candidate.review_id.clone(),
            snapshot: candidate.snapshot.clone(),
            head: candidate.head.clone(),
        };
        assert!(
            matches!(
                build_forward_payload(
                    &gateway,
                    &digest_candidate,
                    &original,
                    &digest_candidate.package
                ),
                Err(ForwardBuildError::Fatal(_))
            ),
            "digest binding naming another tree must refuse"
        );
        // The digest binding naming exactly the expanded
        // identity being filed proves the reviewed expansion,
        // even on a linked devel package.
        gateway.source_expansion_floats = true;
        digest_candidate.binding_head = Some(crate::test_support::TEST_SOURCE_SRCMD5.to_string());
        let Ok(payload) = build_forward_payload(
            &gateway,
            &digest_candidate,
            &original,
            &digest_candidate.package,
        ) else {
            panic!("forward payload on an expanded-digest binding");
        };
        assert_eq!(
            payload.source_rev(),
            Some(crate::test_support::TEST_SOURCE_SRCMD5)
        );
        gateway.source_expansion_floats = false;
        // An unprovable expanded identity (an unsettled service,
        // a broken link) is not a moved tree: the forward defers
        // instead of escalating on a transient state.
        gateway.source_srcmd5 = None;
        assert!(matches!(
            build_forward_payload(&gateway, &candidate, &original, &candidate.package),
            Err(ForwardBuildError::Retryable(_))
        ));
    }

    #[test]
    fn forward_read_failure_keeps_due_verdict_and_defers() {
        // A failed read is not a verdict: the recorded DUE verdict
        // stays, the candidate is deferred for an hour, and the run
        // skips it instead of stamping UNKNOWN over it.
        let dry = live();
        let mut queue = test_queue();
        let mut record = forward_record();
        record.forward_verdict = Some("DUE".to_string());
        queue.reviews_mut().push(record);
        let mut gateway = forward_gateway();
        gateway.show_request = Err(GeectlError::new(ErrorKind::NetworkError, "transport error"));
        let report = run_submitter(
            &mut queue,
            &gateway,
            &config(Some(10)),
            Some("default"),
            &dry,
            false,
        )
        .expect("submitter run");
        assert_eq!(report.forwards_evaluated, 1);
        assert_eq!(report.forwards_filed, 0);
        assert_eq!(report.forwards_skipped, 1);
        let record = queue
            .reviews()
            .iter()
            .find(|record| record.reference == "obs:1001")
            .expect("record");
        assert_eq!(record.forward_verdict.as_deref(), Some("DUE"));
        let until = record
            .submitter_retry_after
            .as_deref()
            .and_then(|until| until.parse::<u64>().ok())
            .expect("retry set");
        assert!(until > now_unix());
        // The retry is honored: the next cycle skips the candidate
        // until the hour is up.
        let report = run_submitter(
            &mut queue,
            &gateway,
            &config(Some(10)),
            Some("default"),
            &dry,
            false,
        )
        .expect("submitter run");
        assert_eq!(report.forwards_evaluated, 0);
    }

    #[test]
    fn forward_undecidable_state_keeps_due_verdict_and_defers() {
        // An undecidable read is not a verdict either: over-limit
        // open requests leave the recorded DUE standing, defer the
        // candidate for an hour, and skip it instead of stamping
        // UNKNOWN over it — like a failed read.
        let dry = live();
        let mut queue = test_queue();
        let mut record = forward_record();
        record.forward_verdict = Some("DUE".to_string());
        queue.reviews_mut().push(record);
        let mut gateway = forward_gateway();
        gateway.source_file_by_key.insert(
            (
                "openSUSE:Factory".to_string(),
                "foo".to_string(),
                "foo.spec".to_string(),
            ),
            "Name: foo\nVersion: 1.9\n".to_string(),
        );
        gateway.source_file_by_key.insert(
            (
                "devel:languages:python".to_string(),
                "foo".to_string(),
                "foo.spec".to_string(),
            ),
            "Name: foo\nVersion: 2.0\n".to_string(),
        );
        gateway.open_requests_for_package = Ok((0..51).map(|id| id.to_string()).collect());
        let report = run_submitter(
            &mut queue,
            &gateway,
            &config(Some(10)),
            Some("default"),
            &dry,
            false,
        )
        .expect("submitter run");
        assert_eq!(report.forwards_evaluated, 1);
        assert_eq!(report.forwards_filed, 0);
        assert_eq!(report.forwards_skipped, 1);
        let record = queue
            .reviews()
            .iter()
            .find(|record| record.reference == "obs:1001")
            .expect("record");
        assert_eq!(record.forward_verdict.as_deref(), Some("DUE"));
        let until = record
            .submitter_retry_after
            .as_deref()
            .and_then(|until| until.parse::<u64>().ok())
            .expect("retry set");
        assert!(until > now_unix());
        // The retry is honored: the next cycle skips the candidate
        // until the hour is up.
        let report = run_submitter(
            &mut queue,
            &gateway,
            &config(Some(10)),
            Some("default"),
            &dry,
            false,
        )
        .expect("submitter run");
        assert_eq!(report.forwards_evaluated, 0);
    }

    #[test]
    fn forward_read_auth_failure_stops_the_run() {
        // An authentication failure on the read phase stops the
        // whole forward run with an error: the second candidate is
        // never evaluated and no verdict is touched.
        let dry = live();
        let mut queue = test_queue();
        queue.reviews_mut().push(forward_record());
        let mut second = forward_record();
        second.reference = "obs:1002".to_string();
        queue.reviews_mut().push(second);
        let mut gateway = forward_gateway();
        gateway.show_request = Err(GeectlError::new(ErrorKind::AuthFailed, "401"));
        let err = run_submitter(
            &mut queue,
            &gateway,
            &config(Some(10)),
            Some("default"),
            &dry,
            false,
        )
        .expect_err("an auth failure must fail the run");
        assert_eq!(err.kind(), ErrorKind::AuthFailed);
        for record in queue.reviews() {
            assert_eq!(record.forward_verdict, None);
            assert_eq!(record.submitter_retry_after, None);
        }
    }

    #[test]
    fn forward_in_factory_with_current_files_is_in_factory() {
        // Factory already holds 2.0, the devel version: the change
        // already landed, so the verdict is IN-FACTORY and nothing
        // files — not DUE. DUE without proof or older files is
        // reachable only for a package Factory does not hold, and
        // this build reads that case UNKNOWN (no source-history
        // leaf in geectl exposes the first revision).
        let dry = live();
        let mut queue = test_queue();
        queue.reviews_mut().push(forward_record());
        let mut gateway = forward_gateway();
        gateway.source_file_by_key.insert(
            (
                "openSUSE:Factory".to_string(),
                "foo".to_string(),
                "foo.spec".to_string(),
            ),
            "Name: foo\nVersion: 2.0\n".to_string(),
        );
        gateway.source_file_by_key.insert(
            (
                "devel:languages:python".to_string(),
                "foo".to_string(),
                "foo.spec".to_string(),
            ),
            "Name: foo\nVersion: 2.0\n".to_string(),
        );
        gateway.file_submit = Ok(Some(("1400001".to_string(), Vec::new())));
        let report = run_submitter(
            &mut queue,
            &gateway,
            &config(Some(10)),
            Some("default"),
            &dry,
            false,
        )
        .expect("submitter run");
        assert_eq!(report.forwards_evaluated, 1);
        assert_eq!(report.forwards_filed, 0);
        let record = queue
            .reviews()
            .iter()
            .find(|record| record.reference == "obs:1001")
            .expect("record");
        assert_eq!(record.forward_verdict.as_deref(), Some("IN-FACTORY"));
        assert!(!record.self_filed);
    }

    #[test]
    fn unrelated_alias_forward_never_strands_a_direct_filing() {
        for (excluded, ambiguous) in [(false, false), (true, false), (false, true)] {
            let mut queue = test_queue();
            let tree = add_stamped_entry(&mut queue);
            queue
                .record_pending_filing("foo", submit_filing(tree), &live())
                .unwrap();
            queue.reviews_mut().push(forward_record());
            let mut gateway = forward_filing_gateway();
            gateway.file_submit = Ok(Some(("1400002".into(), Vec::new())));
            gateway.devel_project = Ok(None);
            let source = ("devel:languages:python".into(), "foo".into());
            gateway
                .devel_project_by_key
                .insert("alias".into(), source.clone());
            if ambiguous {
                gateway
                    .devel_project_by_key
                    .insert("another".into(), source);
            }
            gateway.source_file_by_key.insert(
                (FACTORY_PROJECT.into(), "alias".into(), "alias.spec".into()),
                "Name: alias\nVersion: 1.9\n".into(),
            );
            let mut cfg = config(Some(10));
            if excluded {
                cfg.exclusions.push("alias".into());
            }
            let report =
                run_submitter(&mut queue, &gateway, &cfg, Some("default"), &live(), false).unwrap();
            assert_eq!(report.direct_filed, 1, "{:?}", report.outcomes);
            assert_eq!(report.forwards_filed, usize::from(!excluded && !ambiguous));
        }
    }

    #[test]
    fn direct_blocked_when_forward_becomes_due_in_the_same_run() {
        // The stranded-forward gate reads the recorded verdict, and
        // DUE verdicts are recorded only by the forward evaluation
        // after the direct filings — so without the submitter's
        // stranded re-check, the direct filing for foo would file
        // in this run and the forward only after it.
        let dry = live();
        let mut queue = test_queue();
        let tree = add_stamped_entry(&mut queue);
        queue
            .record_pending_filing("foo", submit_filing(tree), &dry)
            .expect("record filing");
        queue.reviews_mut().push(forward_record());
        let mut gateway = forward_gateway();
        gateway.source_file_by_key.insert(
            (
                "openSUSE:Factory".to_string(),
                "foo".to_string(),
                "foo.spec".to_string(),
            ),
            "Name: foo\nVersion: 1.9\n".to_string(),
        );
        gateway.source_file_by_key.insert(
            (
                "devel:languages:python".to_string(),
                "foo".to_string(),
                "foo.spec".to_string(),
            ),
            "Name: foo\nVersion: 2.0\n".to_string(),
        );
        gateway.source_file_by_key.insert(
            (
                "devel:languages:python".to_string(),
                "foo".to_string(),
                "foo.changes".to_string(),
            ),
            "-------------------------------------------------------------------\nWed Dec 2 07:00:00 UTC 2026 - alice@example.com\n\n- Update to 2.0\n"
                .to_string(),
        );
        gateway.file_submit = Ok(Some(("1400002".to_string(), Vec::new())));
        gateway.file_forward = Ok(Some(("1400001".to_string(), Vec::new())));
        let report = run_submitter(
            &mut queue,
            &gateway,
            &config(Some(10)),
            Some("default"),
            &dry,
            false,
        )
        .expect("submitter run");
        assert_eq!(report.direct_filed, 0);
        assert_eq!(report.direct_skipped, 1);
        assert_eq!(report.forwards_evaluated, 1);
        assert_eq!(report.forwards_filed, 1);
        let entry = queue
            .entries()
            .iter()
            .find(|entry| entry.package == "foo")
            .expect("entry");
        assert!(entry.pending_filing.is_none());
        assert_eq!(entry.status, "pending");
        let outcome = report
            .outcomes
            .iter()
            .find(|outcome| !outcome.forward)
            .expect("direct outcome");
        assert_eq!(outcome.outcome, "skipped");
        assert!(
            outcome.reason.contains("forward"),
            "the skip names the forward: {}",
            outcome.reason
        );
        let record = queue
            .reviews()
            .iter()
            .find(|record| record.reference == "obs:1001")
            .expect("record");
        assert!(record.self_filed);
    }

    #[test]
    fn direct_blocked_when_forward_becomes_due_under_renamed_devel_package() {
        // The devel package is renamed (bar for Factory foo): the
        // gate matches the record by the devel package name, so the
        // submitter's stranded re-check does too.
        let dry = live();
        let mut queue = test_queue();
        let tree = add_stamped_entry(&mut queue);
        queue
            .record_pending_filing("foo", submit_filing(tree), &dry)
            .expect("record filing");
        {
            use crate::review_queue::{ReviewBinding, ReviewRecord};
            let mut record = ReviewRecord::new(
                "obs:1001",
                "default",
                "obs",
                "Update bar to 2.0",
                "alice",
                Some(ReviewBinding {
                    source_repository: "home:alice:branches:devel:languages:python/bar".to_string(),
                    source_commit: Some("1".to_string()),
                    target_repository: "devel:languages:python/bar".to_string(),
                    target_commit: None,
                }),
            );
            record.verdict_role = "own-change".to_string();
            queue.reviews_mut().push(record);
        }
        let mut gateway = forward_gateway();
        gateway.devel_project = Ok(None);
        gateway.devel_project_by_key.insert(
            "foo".into(),
            ("devel:languages:python".into(), "bar".into()),
        );
        gateway.owners = Ok(vec![Owner {
            root_project: "devel:languages:python".to_string(),
            project: "devel:languages:python".to_string(),
            package: Some("bar".to_string()),
            persons: vec![NamedRole {
                name: "alice".to_string(),
                role: "maintainer".to_string(),
                email: None,
                realname: None,
            }],
            groups: Vec::new(),
        }]);
        gateway.source_file_by_key.insert(
            (
                "openSUSE:Factory".to_string(),
                "foo".to_string(),
                "foo.spec".to_string(),
            ),
            "Name: foo\nVersion: 1.9\n".to_string(),
        );
        gateway.source_file_by_key.insert(
            (
                "devel:languages:python".to_string(),
                "bar".to_string(),
                "bar.spec".to_string(),
            ),
            "Name: bar\nVersion: 2.0\n".to_string(),
        );
        gateway.source_file_by_key.insert(
            (
                "devel:languages:python".to_string(),
                "bar".to_string(),
                "bar.changes".to_string(),
            ),
            "-------------------------------------------------------------------\nWed Dec 2 07:00:00 UTC 2026 - alice@example.com\n\n- Update to 2.0\n"
                .to_string(),
        );
        gateway.file_submit = Ok(Some(("1400002".to_string(), Vec::new())));
        gateway.file_forward = Ok(Some(("1400001".to_string(), Vec::new())));
        let mut cfg = config(Some(10));
        cfg.packages = vec!["foo".into()];
        let names = std::collections::BTreeSet::from(["foo".to_string()]);
        let report = run_submitter_in_scope(
            &mut queue,
            &gateway,
            &cfg,
            Some("default"),
            &dry,
            crate::live_gate::MayAct::resolve(&cfg, &dry, false),
            Some(&names),
        )
        .expect("submitter run");
        assert_eq!(report.direct_filed, 0);
        assert_eq!(report.direct_skipped, 1);
        assert_eq!(report.forwards_evaluated, 1);
        assert_eq!(report.forwards_filed, 1);
        assert_eq!(
            gateway.file_forward_payloads.borrow()[0].target_package(),
            "foo"
        );
        let entry = queue
            .entries()
            .iter()
            .find(|entry| entry.package == "foo")
            .expect("entry");
        assert!(entry.pending_filing.is_none());
        assert_eq!(entry.status, "pending");
    }

    #[test]
    fn direct_blocked_when_renamed_devel_forward_is_due_beside_factory_name_candidate() {
        // The devel package is renamed (bar for Factory foo) and a
        // Factory-name candidate coexists: the renamed forward is
        // DUE while the Factory-name candidate is stale — the live
        // mapping names bar, so it reads WRONG-DEVEL, never
        // IN-FACTORY — and the stranded re-check must judge both
        // and block the direct filing on the renamed one.
        let dry = live();
        let mut queue = test_queue();
        let tree = add_stamped_entry(&mut queue);
        queue
            .record_pending_filing("foo", submit_filing(tree), &dry)
            .expect("record filing");
        queue.reviews_mut().push(forward_record());
        {
            use crate::review_queue::{ReviewBinding, ReviewRecord};
            let mut record = ReviewRecord::new(
                "obs:1002",
                "default",
                "obs",
                "Update bar to 2.0",
                "alice",
                Some(ReviewBinding {
                    source_repository: "home:alice:branches:devel:languages:python/bar".to_string(),
                    source_commit: Some("1".to_string()),
                    target_repository: "devel:languages:python/bar".to_string(),
                    target_commit: None,
                }),
            );
            record.verdict_role = "own-change".to_string();
            queue.reviews_mut().push(record);
        }
        let mut gateway = forward_gateway();
        gateway.devel_project = Err(GeectlError::new(ErrorKind::NotFound, "404"));
        gateway.devel_project_by_key.insert(
            "foo".into(),
            ("devel:languages:python".into(), "bar".into()),
        );
        gateway.owners = Ok(vec![
            Owner {
                root_project: "devel:languages:python".to_string(),
                project: "devel:languages:python".to_string(),
                package: Some("foo".to_string()),
                persons: vec![NamedRole {
                    name: "alice".to_string(),
                    role: "maintainer".to_string(),
                    email: None,
                    realname: None,
                }],
                groups: Vec::new(),
            },
            Owner {
                root_project: "devel:languages:python".to_string(),
                project: "devel:languages:python".to_string(),
                package: Some("bar".to_string()),
                persons: vec![NamedRole {
                    name: "alice".to_string(),
                    role: "maintainer".to_string(),
                    email: None,
                    realname: None,
                }],
                groups: Vec::new(),
            },
        ]);
        gateway.source_file_by_key.insert(
            (
                "openSUSE:Factory".to_string(),
                "foo".to_string(),
                "foo.spec".to_string(),
            ),
            "Name: foo\nVersion: 2.0\n".to_string(),
        );
        gateway.source_file_by_key.insert(
            (
                "devel:languages:python".to_string(),
                "foo".to_string(),
                "foo.spec".to_string(),
            ),
            "Name: foo\nVersion: 2.0\n".to_string(),
        );
        gateway.source_file_by_key.insert(
            (
                "openSUSE:Factory".to_string(),
                "bar".to_string(),
                "bar.spec".to_string(),
            ),
            "Name: bar\nVersion: 1.9\n".to_string(),
        );
        gateway.source_file_by_key.insert(
            (
                "devel:languages:python".to_string(),
                "bar".to_string(),
                "bar.spec".to_string(),
            ),
            "Name: bar\nVersion: 2.1\n".to_string(),
        );
        gateway.source_file_by_key.insert(
            (
                "devel:languages:python".to_string(),
                "bar".to_string(),
                "bar.changes".to_string(),
            ),
            "-------------------------------------------------------------------\nWed Dec 2 07:00:00 UTC 2026 - alice@example.com\n\n- Update to 2.0\n"
                .to_string(),
        );
        gateway.file_submit = Ok(Some(("1400002".to_string(), Vec::new())));
        gateway.file_forward = Ok(Some(("1400001".to_string(), Vec::new())));
        let mut cfg = config(Some(10));
        cfg.packages = vec!["foo".into()];
        let report = run_submitter(&mut queue, &gateway, &cfg, Some("default"), &dry, false)
            .expect("submitter run");
        assert_eq!(report.direct_filed, 0);
        assert_eq!(report.direct_skipped, 1);
        assert_eq!(report.forwards_evaluated, 1);
        assert_eq!(report.forwards_skipped, 1);
        assert_eq!(report.forwards_filed, 1);
        let payloads = gateway.file_forward_payloads.borrow();
        assert_eq!(payloads.len(), 1);
        assert_eq!(payloads[0].source_package(), "bar");
        assert_eq!(payloads[0].target_package(), "foo");
        let entry = queue
            .entries()
            .iter()
            .find(|entry| entry.package == "foo")
            .expect("entry");
        assert!(entry.pending_filing.is_none());
        assert_eq!(entry.status, "pending");
        let record = queue
            .reviews()
            .iter()
            .find(|record| record.reference == "obs:1002")
            .expect("record");
        assert!(record.self_filed);
        let record = queue
            .reviews()
            .iter()
            .find(|record| record.reference == "obs:1001")
            .expect("record");
        assert_eq!(record.forward_verdict, None);
    }

    #[test]
    fn direct_blocked_when_devel_already_at_upstream() {
        // Devel already holds the entry's upstream version: the
        // update already landed, so the direct filing drops instead
        // of filing over it. The landed leg needs no forward
        // evaluation, so it judges with no acting login or filing
        // instance either.
        let dry = live();
        let mut queue = test_queue();
        let tree = add_stamped_entry(&mut queue);
        queue
            .record_pending_filing("foo", submit_filing(tree), &dry)
            .expect("record filing");
        let mut gateway = FakeObsGateway::new();
        gateway.source_files = Ok(gate_files());
        gateway.file_submit = Ok(Some(("1400001".to_string(), Vec::new())));
        gateway.devel_version = Ok(Some("2.0".to_string()));
        let report = run_submitter(&mut queue, &gateway, &config(Some(10)), None, &dry, false)
            .expect("submitter run");
        assert_eq!(report.direct_filed, 0);
        assert_eq!(report.direct_skipped, 1);
        let entry = queue
            .entries()
            .iter()
            .find(|entry| entry.package == "foo")
            .expect("entry");
        assert!(entry.pending_filing.is_none());
        assert_eq!(entry.status, "pending");
        let outcome = &report.outcomes[0];
        assert_eq!(outcome.outcome, "skipped");
        assert!(
            outcome.reason.contains("devel"),
            "the skip names devel: {}",
            outcome.reason
        );
    }

    #[test]
    fn direct_files_when_forward_is_not_due() {
        // Factory already holds 2.0, the devel version: the forward
        // is IN-FACTORY, not DUE, so the stranded leg passes and
        // the direct filing files.
        let dry = live();
        let mut queue = test_queue();
        let tree = add_stamped_entry(&mut queue);
        queue
            .record_pending_filing("foo", submit_filing(tree), &dry)
            .expect("record filing");
        queue.reviews_mut().push(forward_record());
        let mut gateway = forward_gateway();
        gateway.source_file_by_key.insert(
            (
                "openSUSE:Factory".to_string(),
                "foo".to_string(),
                "foo.spec".to_string(),
            ),
            "Name: foo\nVersion: 2.0\n".to_string(),
        );
        gateway.source_file_by_key.insert(
            (
                "devel:languages:python".to_string(),
                "foo".to_string(),
                "foo.spec".to_string(),
            ),
            "Name: foo\nVersion: 2.0\n".to_string(),
        );
        gateway.file_submit = Ok(Some(("1400001".to_string(), Vec::new())));
        let report = run_submitter(
            &mut queue,
            &gateway,
            &config(Some(10)),
            Some("default"),
            &dry,
            false,
        )
        .expect("submitter run");
        assert_eq!(report.direct_filed, 1);
        assert_eq!(report.direct_skipped, 0);
        assert_eq!(report.forwards_filed, 0);
        let record = queue
            .reviews()
            .iter()
            .find(|record| record.reference == "obs:1001")
            .expect("record");
        assert_eq!(record.forward_verdict.as_deref(), Some("IN-FACTORY"));
    }

    #[test]
    fn direct_defers_when_forward_state_cannot_be_read() {
        // The forward state cannot be read: the direct filing
        // defers for an hour instead of filing over a forward
        // nobody can judge, and the forward evaluation defers the
        // candidate the same way.
        let dry = live();
        let mut queue = test_queue();
        let tree = add_stamped_entry(&mut queue);
        queue
            .record_pending_filing("foo", submit_filing(tree), &dry)
            .expect("record filing");
        queue.reviews_mut().push(forward_record());
        let mut gateway = forward_gateway();
        gateway.show_request = Err(GeectlError::new(ErrorKind::InternalError, "boom"));
        let report = run_submitter(
            &mut queue,
            &gateway,
            &config(Some(10)),
            Some("default"),
            &dry,
            false,
        )
        .expect("submitter run");
        assert_eq!(report.direct_filed, 0);
        assert_eq!(report.direct_skipped, 1);
        assert_eq!(report.forwards_skipped, 1);
        let entry = queue
            .entries()
            .iter()
            .find(|entry| entry.package == "foo")
            .expect("entry");
        let filing = entry.pending_filing.as_ref().expect("filing kept");
        assert!(filing.retry_after.is_some());
        assert_eq!(entry.status, "pending");
    }
}
