//! The gateway: the seam between freshcrab and geectl.
//!
//! The worker drives the forges through this trait, never through geectl's
//! types directly and never through raw HTTP: every forge operation the
//! worker needs is a typed method here. The shipped implementation
//! delegates to freshcrab's `SshObsClient`, geectl's `SrFiling`, and the unified
//! pull-request surface for maintenance filing; tests use a fake
//! that returns canned values, so no test pins geectl's HTTP shapes
//! (URLs, bodies) — geectl's behaviour is tested in geectl, and
//! freshcrab tests only its own logic.

use crate::abi_symbols::{
    MAX_SYMBOL_BINARIES, MAX_TOTAL_ENTRIES, SymbolSurface, canonical_sonames_bounded,
    symbols_from_rpm,
};
use crate::config::DowngradeOverride;
use crate::credential_policy::{SshObsClient, SshPullRequestClient};
use crate::dry_run::DryRun;
use crate::duplicated_binaries::{CandidateBinaries, PublishedBinaryRow, parse_rpm_file_name};
use crate::forward::ReviewerRole;
use crate::gates::{
    BinaryAbi, CandidateRpm, CandidateRpms, CheckOutcome, GroupLookup, OwnershipHolder,
    OwnershipRead, PersonLookup, is_non_abi_binary, judged_soname, ownership_outcome,
};
use geectl::error::{ErrorKind, GeectlError};
use geectl::gitea::{
    GiteaClient, GiteaMaintenanceBranchOptions, GiteaMaintenanceBranchResult, PoolResolution,
};
use geectl::maintainership::Maintainership;
use geectl::obs::{
    AddRepositoryOutcome, BuildResults, ChangeDevelPayload, CreateRequestPayload, DeletePayload,
    FiledRequest, HistoryEntry, MaintainedInstance, MaintenanceBranchOptions,
    MaintenanceBranchResult, NamedRole, Owner, PackageDeps, Person, Repository, Request,
    RequestSearch, ResultsQuery, RevisionSpec, SleMembershipKind, SrFiling, SrPayload,
};
use geectl::pull_request::{MaintenanceTarget, Submitted};
use std::collections::{BTreeMap, BTreeSet};

// Forge reads carry no freshcrab-side retry layer: geectl's
// HTTP client is the one retry layer (idempotent methods,
// transient statuses, `Retry-After` honoured on 429/503).
// An outer retry here stacked multiplicatively on geectl's
// (up to 12 HTTP attempts per logical read) and re-asked a
// throttling server on a 100/200 ms cadence. Callers that
// can defer do so on the returned error (queue backoff,
// next daemon cycle); they do not re-issue inline.

mod gateway;
mod workflow;

#[cfg(test)]
pub(crate) use gateway::FakeObsGateway;
pub use gateway::{
    FilingError, GeectlObsGateway, GiteaBranchTree, OBS_CREDENTIAL_SOURCES, ObsGateway,
    PublicDisplayFile, ResolvedInstance, ScmsyncBinding,
};
pub use gateway::{
    ScmsyncEndpoint, SourceTree, bind_scmsync_endpoint, scmsync_endpoint, scmsync_owner_repo,
    with_devel_gitea_credentials,
};
pub(crate) use gateway::{
    ambiguous_filing_error_kind, group_liveness, is_commit_sha, is_missing_gitea_arm,
    is_srcmd5_digest, ownership_outcome_for_owners, person_liveness, service_settled,
};
pub(crate) use workflow::parse_workflow_reviewers;

#[cfg(test)]
mod tests;
#[cfg(test)]
mod workflow_reviewers_tests;

#[cfg(any(test, feature = "test-support"))]
pub(crate) use gateway::{missing_gitea_arm, no_obs_client_error, view_answers_label};

#[cfg(test)]
pub(crate) use gateway::{
    BinaryAbiCellCounts, ambiguous_filing_error, authorized_downgrade_finding, binary_abi_arches,
    binary_abi_surface, binary_listing, candidate_cells, downgrade_waiver_for,
    filing_refusal_rule_for, filing_warning_lines, forced_unwaived_error, is_installed_binary_rpm,
    refusal_is_only_authorized_downgrade, surface_filing_warnings, unwaived_forced_findings,
    validator_warnings,
};
