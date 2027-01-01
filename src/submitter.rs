//! The submitter queue: files what the worker planned and
//! evaluates forward rules on review records, one queue store.
//! A pending filing files only while the exact-tree gate stamp
//! still proves its tree against a fresh branch listing, the
//! stranded/landed legs still pass live, and candidate build
//! parity holds: broken in both moves, a candidate regression
//! defers for determination, no settled previous evidence defers
//! undetermined. An open request exactly matching the filing is
//! adopted as filed; a different open request escalates as a
//! foreign duplicate. Maintenance is stricter: 100% 1:1 across
//! the specified repository, definition re-verified at filing
//! time, no matrix defers undetermined. The daily SR cap bounds
//! the run; a filed SR marks and saves immediately.
//!
//! Forward evaluation re-judges own-change records against live
//! state every cycle: DUE files, declined variants ask, the rest
//! wait; transient failure retries after an hour, fatal failure
//! escalates. Unreadable input files nothing; unjudgeable forward
//! state records UNKNOWN. Auth failure or a failed queue save
//! stops the whole run loudly.

use crate::config::{Config, DowngradeOverride};
use crate::dispatcher::forge_dispatch_key;
use crate::dry_run::DryRun;
use crate::error::store_error;
use crate::factory::FACTORY_PROJECT;
use crate::forward::{
    DevelRelation, ForwardDecision, ForwardFiling, ForwardInput, ForwardInputs, ForwardOwnership,
    ForwardProof, ForwardState, ForwardVerdict, ReviewerRole, autoforward_gate, evaluate_forward,
    forward_reason, gate_input_from_authority,
};
use crate::gates::{
    CheckOutcome, GroupLookup, PersonLookup, PoolRoute, pool_gate_input, pool_route,
    record_pool_stamp_from_gate,
};
use crate::hygiene::is_branch_of;
use crate::ident::split_repository;
use crate::obs_gateway::{
    FilingError, ObsGateway, group_liveness, ownership_outcome_for_owners, person_liveness,
};
use crate::queue::{
    DecisionRecord, EntryIndex, HandoffKind, HandoffRecord, OCR_REVIEW_STEP, PendingFiling, Queue,
    QueueEntry, ReviewIndex, VerdictProof, graduation_releases, instance_key,
    intent_escalates_on_reconcile, now_iso, now_unix, testing_hold_withholds,
};
use crate::review_queue::{FORWARD_INTENT_PREFIX, ReviewQueue, ReviewRecord, is_forward_intent};
use crate::scope::{ValidationContext, specified_repository};
use crate::sources::ForgeKind;
use crate::target::{
    MaintenanceRoute, SleRouting, is_sle_update_project, sle_refusal_reason, sle_routing,
};
use crate::version::landed_at_or_past;
use crate::waits::{BuildMatrix, BuildWaitVerdict, judge_build_parity, judge_maintenance};
use crate::worker::{
    OcrVerdict, SleProofFailure, cleanup_source_refusal, judge_sle_incident_proofs,
    own_home_project, sle_maintenance_target_unproven, verify_specified_repository,
};
use geectl::error::{ErrorKind, GeectlError};
use geectl::gitea::PrCreateOptions;
use geectl::obs::{
    CveId, ForwardLine, MaintenanceIncidentPayload, NamedRole, Owner, Request, RequestAction,
    RequestSearch, RequestState, RevisionSpec, SourceUpdate, SrPayload,
};
use geectl::pull_request::{MaintenanceTarget, PullRequestRef, Submitted};
use std::collections::BTreeMap;

mod filing;
mod forward;
pub(crate) use forward::post_error;
mod changes;

pub(crate) use changes::{bug_refs_in_changes_entry, forward_input_for_package};
pub(crate) use changes::{
    build_forward_input, escalate_forward, evaluate_forward_for_record, log_deferring_forward,
};
#[cfg(test)]
pub use filing::run_submitter;
#[cfg(test)]
pub(crate) use filing::run_submitter_in_scope;
pub(crate) use filing::{
    AppliedTrust, BoundaryFlip, ExitDecisions, FileOutcome, RETRY_DELAY_SECS,
    VALIDATOR_REFUSAL_ESCALATE_AFTER, auth_error, boundary_flip, drain_hold_and_save,
    effective_gate, effective_updater_trust, flip_cause, record_filing_intent,
    run_submitter_with_state, save_reviews, save_reviews_durable,
};
pub use filing::{SubmitterEntryOutcome, SubmitterReport};
pub(crate) use forward::{
    CandidateParity, ExactOpenSr, ForwardCandidate, ForwardMembershipFacts, ForwardOutcome,
    MappingCheck, StampProof, all_forward_candidates, build_submit_payload, candidate_parity,
    checked_pin_live_files, decide_forward_live, file_maintenance_gitea, file_maintenance_obs,
    file_submit, forward_released_by_graduation, forward_source_any_status,
    hold_unresolved_forward, is_auth_error, is_filed_foreign_duplicate, is_foreign_open_forward,
    is_open_submit_duplicate, judge_sle_filing, ocr_findings_list, partition_testing_forwards,
    post_failure_ambiguous, proven_maintenance_target, reconcile_residue_intent, recorded_exact_id,
    require_acting_login, restore_attempt_on_pre_failure, run_forward_evaluations,
    stamp_proves_tree, stranded_or_landed, tree_reread_failure,
};

#[cfg(test)]
mod tests;

#[cfg(test)]
pub(crate) use changes::{
    ForwardBuildError, ForwardFiledMark, ForwardPinError, build_forward_input_with_role,
    build_forward_payload, cves_in_changes_entry, declined_own_fixed, exact_forward,
    exact_forward_request, expand_maintainers, expand_owners, factory_held_under_other_name,
    file_forward, first_revision_by_own_accepted, forward_expected_pin, forward_submit_source_rev,
    forward_target_packages, is_forward_to_factory, latest_changes_entry,
    newest_declined_source_rev, search_requests, stage_forward_filed,
};

#[cfg(test)]
pub(crate) use filing::{
    SUBMITTER_LOCK_OWNER, defer_batch_filing, embargo_alias_hold, exact_batch_request,
    exact_open_batch_request, file_batch_filing, file_pending_filing, filing_intent,
    malformed_filing_reason, run_batch_filings, run_direct_filings, sle_routing_refusal,
};

#[cfg(test)]
pub(crate) use forward::{
    ForwardMapping, build_maintenance_payload, candidate_package_parity, checked_head_pin,
    exact_open_submit_request, exact_submit_source_rev, forward_candidates, forward_source,
    is_open_gitea_pr_duplicate, maintenance_package_parity, maintenance_release_project,
    map_filing_error, submitted_id,
};
