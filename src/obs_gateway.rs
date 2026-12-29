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

/// The forge operations the worker needs, as typed methods. The filing
/// methods take freshcrab's [`DryRun`]: in dry-run they record the
/// would-do plan (via geectl's own dry-run guard) and file nothing;
/// in live mode they file and return the filed submission. Maintenance
/// filing has two arms, named by the caller's target and filed
/// through geectl's unified maintenance submission: a Leap 16
/// Gitea pull request, and an SLE 12/15 OBS incident behind the
/// fail-closed proof chain (filing escalates while the SLE
/// maintenance target is unproven; see `docs/leap-and-cve.md`).
/// There is no fallback between the forges: a target shape that
/// names neither arm is refused, never filed through the other.
/// The instance a label resolves to, stamped into the worker
mod gateway;
mod workflow;

#[allow(unused_imports, ambiguous_import_visibilities)]
pub(crate) use gateway::*;
pub use gateway::{
    FilingError, GeectlObsGateway, GiteaBranchTree, OBS_CREDENTIAL_SOURCES, ObsGateway,
    PublicDisplayFile, ResolvedInstance, ScmsyncBinding,
};
pub use gateway::{
    ScmsyncEndpoint, SourceTree, bind_scmsync_endpoint, scmsync_endpoint, scmsync_owner_repo,
    with_devel_gitea_credentials,
};
#[allow(unused_imports, ambiguous_import_visibilities)]
pub(crate) use workflow::*;

#[cfg(test)]
mod tests;
#[cfg(test)]
mod workflow_reviewers_tests;
