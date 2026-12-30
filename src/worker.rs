//! The update worker: drive one queued package through the update
//! pipeline (branch, bump, build, validate, audit, file).
//!
//! The worker follows `worker/brief.md`. For one queue entry it:
//!
//! 1. resolves the devel project (via the OBS public API),
//! 2. re-checks the deduplication rules (devel already has the version?
//!    open SR already targets the package?) — the queue entry may be
//!    stale, so the checks run again at dispatch time, fail-closed,
//! 3. resolves the branch project (the per-submission branch
//!    subproject the branch lives in: `home:{acting login}` — a
//!    configured `home_project` is accepted only when it names
//!    that same home — plus `:branches:<package>-<upstream
//!    version>` — one subproject per submission, holding only that
//!    one package; see `resolve_branch_project`),
//! 4. builds the [`UpdatePlan`] — the structured, validated plan for
//!    the update, including the one `.changes` entry and the SR
//!    description — and enforces the changelog rules (a security entry
//!    must name its CVE; see `docs/leap-and-cve.md`),
//! 5. builds the [`SrPayload`](geectl::obs::SrPayload) for the submission,
//! 6. executes the update steps through the [`UpdateExecutor`], and
//! 7. files the SR through the [`ObsGateway`](crate::obs_gateway::ObsGateway)
//!    (geectl's `SrFiling` behind it).
//!
//! A Leap entry takes a different path (`Worker::run_maintenance`):
//! the forge is routed by release (`Target::maintenance_route`, one
//! helper shared by the filing and the executor's branch step) — a
//! Gitea pull request for a git-maintained release (the pool repo
//! and fix branch name the target), and NotMaintained for anything
//! else, refused before any forge read; no Leap release routes
//! to an OBS incident. Before the filing, the SLE/SLFO membership
//! of the package in the Leap target is consulted (geectl's
//! `sle_membership` leaf). An SLFO package refuses with the
//! feature-request redirect named. An SLE-base package takes the
//! SLE OBS incident arm: SLE 12/15 are supported and still use
//! OBS Maintenance workflows, so Leap 15.6 reaching end-of-life
//! removes Leap's use of the arm, not the arm's merit. The arm
//! judges its proof chain live — the server-recorded
//! `OBS:UpdateProject` of the SLE project, then exactly one
//! maintained instance on that proven update project — and
//! escalates while the incident's maintenance target has no
//! proven source, never falling back to the community Leap
//! route. An unjudgeable membership escalates. There is no devel
//! project, no devel-version check, and no open-SR check on that
//! path — the open-pull-request dedup lives in geectl's filing
//! path.
//!
//! The update steps themselves (branch, bump, OBS build, rpmcrab,
//! adversarial audit) are performed by the executor; spec cleaning
//! is not an executor step — the daemon runs it at collect in the
//! configured container image and judges it as a gate leg, so no
//! executor performs or attests it. Only the
//! [`DryRunExecutor`] is shipped: in dry-run it logs the would-do steps
//! and returns `Planned`; in live mode it refuses, so an SR is filed
//! only on a plan that was actually executed. The live executor (the
//! agent/CI step, per `worker/brief.md`) is the remaining work. Filing a
//! live SR for an update that never happened would file a bogus request,
//! so the pipeline stops and escalates instead.
//!
//! Dry-run / live boundary: external steps go through
//! `DryRun::allow`, state mutations through the shadow state
//! gate. In dry-run the worker logs the full plan and the exact
//! SR payload and files nothing; the shadow queue entry stays
//! `pending`. In live mode (only reachable with a live executor)
//! the worker records the gate run for the completed plan and hands
//! the filing to the submitter queue (`ReadyToFile`): the worker
//! never files inline. The submitter files it, after re-checking
//! the gate stamp for the filing's exact tree.

use crate::abi_symbols::{
    MAX_JUDGED_SONAMES_PER_BINARY, MAX_LEG_DOWNLOAD_BYTES, MAX_LEG_EXTRACTED_BYTES,
    MAX_LEG_SYMBOL_BINARIES, MAX_TOTAL_ENTRIES, MAX_TOTAL_SYMBOL_BYTES, MAX_TOTAL_SYMBOLS,
    PreviousSymbols, SymbolSurface, abi_symbols_outcome, bounded_join, canonical_soname,
    canonical_sonames_bounded, symbol_name_bytes,
};
use crate::build_cycle::build_cycle_outcome;
use crate::config::PackageOverride;
use crate::cve::changelog_names_cve;
use crate::digest::{is_gate_tree_key, is_gate_tree_prefix};
use crate::dry_run::DryRun;
use crate::duplicated_binaries::{
    CandidateBinaries, PublishedBinaryRow, RepoListing, duplicated_binaries_outcome,
};
use crate::gates::{
    CheckOutcome, DaemonGateEvidence, GateCheck, GateRecord, GateVerdict, LegEvidence, PreviousAbi,
    RpmcrabRunner, SpecCleanerRunner, build_gate_outcome, daemon_adversarial_outcome,
    daemon_gate_outcomes, daemon_spec_notices_evidence, daemon_spec_notices_outcome, evaluate_gate,
    is_changes_file, is_non_abi_binary, is_rpmlintrc_file, is_spec_file, is_text_file,
    soname_abi_outcome, spec_cleaner_outcome, validate_changelog_snapshots,
};
use crate::grader::{DaemonGrader, GraderRequest};
pub use crate::live_executor::CompletionFile;
use crate::live_executor::{VERDICT_FILE, WorkdirReadError, read_workdir_file};
use crate::metrics::{Metrics, STAGE_DAEMON_GRADER, STAGE_SPAWN};
use crate::obs_gateway::{ObsGateway, is_missing_gitea_arm, ownership_outcome_for_owners};
use crate::provenance::EvidenceProvenance;
use crate::queue::{
    HandoffDecision, HandoffKind, HandoffProgress, HandoffRecord, OCR_REVIEW_STEP, PendingFiling,
    Queue, QueueEntry, SpawnRecord, StampIdentity, UpdateKind, now_unix,
};
use crate::rdeps::dropped_names;
use crate::scope::{
    RepositoryArm, ValidationContext, repository_arm, repository_identity, specified_repository,
};
use crate::signing_delta::SigningState;
use crate::target::{
    MaintenanceRoute, SleRouting, Target, is_sle_update_project, select_sle_instance,
    sle_incident_target, sle_routing,
};
use crate::version::landed_at_or_past;
use crate::waits::{BuildMatrix, JudgedCellDisposition, judged_main_cells};
use geectl::changelog::{ExpectedRefs, PackageSnapshot, ValidateOptions};
use geectl::error::{ErrorKind, GeectlError};
use geectl::gitea::{GiteaMaintenanceBranchOptions, PrCreateOptions};
use geectl::obs::{
    CveId, MaintainedInstance, MaintenanceBranchOptions, MaintenanceIncidentPayload, PackageDeps,
    Repository, SrPayload,
};
use geectl::pull_request::MaintenanceTarget;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::path::Path;

mod branch;
mod executor;
mod executor_grader;
mod plan;

pub use branch::branch_subproject_name;
#[cfg(test)]
pub(crate) use branch::factory_gateway;
pub(crate) use branch::{
    ByteEvidenceArm, ChangelogOutcome, CheckedPin, SigningArm, SubprojectOccupancy,
    TargetListingRead, audit_sha_for_plan, branch_subproject_fallback_suffix, byte_judged_name,
    changes_entry_for, cleanup_source_refusal, description_for, filing_for_maintenance_gitea,
    filing_for_maintenance_obs, filing_for_submit, gate_verdict_reason, gitea_blob_sha,
    gitea_fix_branch_name, grader_text_file, has_stem_changes, installcheck_leg,
    installcheck_mappings, listing_text_files, maintenance_incident_payload_from_plan,
    obs_content_md5, own_home_project, payload_from_plan, pending_filing_mismatch,
    read_byte_evidence, read_target_signing_state, signing_state_from_target_listing,
    snapshot_mismatch, snapshot_read_names, target_snapshot_mismatch,
};
pub use executor::{AuthForge, GraderBudget, GraderSpend, Worker, WorkerError, WorkerOutcome};
pub(crate) use executor::{
    SleProofFailure, judge_sle_incident_proofs, sle_maintenance_target_unproven,
};
pub use plan::{
    BatchDrive, BatchPlan, CHANGELOG_AUTHOR, CompletedEvidence, CompletedSteps, DryRunExecutor,
    Execution, FilingPayload,
};
pub(crate) use plan::{
    CandidateGraphEvidenceOutcome, GateRecordFailure, GraderExtraFiles, build_cycle_gate_verdict,
    candidate_graph_evidence, carries_no_go_excerpt, gate_target_project, judged_sle_incident,
    maintenance_release_project, muse_delegate_grader, ownership_gate_outcome,
    public_escalation_reason, rdeps_gate_outcome, sensitive_evidence, soname_and_symbol_legs,
    soname_previous_projects, stable_merge_escalation_reason, valid_gate_stamp_tree,
    validate_external_completion, validate_muse_completion, verify_specified_repository,
};
pub use plan::{
    GraderStagedFiles, MuseCompletion, MuseProofFailure, MuseVerdictMerge, OcrFinding, OcrGrade,
    OcrSummary, OcrVerdict,
};
pub use plan::{
    OcrVerdictKind, SkillVerdict, SkillVerdictKind, SkillVerdictSource, SleIncidentPlan,
    UpdateExecutor, UpdatePlan, merge_handover_verdict,
};
pub use plan::{
    merge_muse_verdict, muse_completion_proof_failure, muse_completion_proven, no_go_reason,
    ocr_no_go_handoff, parse_skill_verdict, read_verdict_sidecar, tree_mismatch_reason,
};

#[cfg(test)]
mod tests;

#[cfg(test)]
pub(crate) use branch::{MAX_BYTE_EVIDENCE_FILES, format_changes_date, gitea_blob_sha_bytes};

#[cfg(test)]
pub(crate) use executor::{
    duplicated_binaries_search_outcome, effective_manifest, map_failure_to_outcome,
};

#[cfg(test)]
pub(crate) use plan::{
    SKILL_FINDING_EVIDENCE_CAP, SymbolDownloads, ensure_specified_repository,
    repository_definition_matches, valid_branch_project,
};
