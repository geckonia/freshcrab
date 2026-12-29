use super::*;

mod instances;
mod scmsync;

pub use instances::with_devel_gitea_credentials;
pub use instances::{
    FilingError, GeectlObsGateway, GiteaBranchTree, OBS_CREDENTIAL_SOURCES, ObsGateway,
    PublicDisplayFile, ResolvedInstance, SourceTree,
};
pub(crate) use instances::{
    ambiguous_filing_error_kind, filing_refusal_rule_for, group_liveness, guarded_filing,
    is_commit_sha, is_srcmd5_digest, no_obs_client_error, ownership_outcome_for_owners,
    person_liveness, service_settled, view_answers_label,
};
#[cfg(test)]
pub(crate) use scmsync::FakeObsGateway;
pub use scmsync::{
    ScmsyncBinding, ScmsyncEndpoint, bind_scmsync_endpoint, scmsync_endpoint, scmsync_owner_repo,
};
pub(crate) use scmsync::{
    filing_refusal_rule, is_missing_gitea_arm, listing_expansion_floats, surface_filing_warnings,
};

#[cfg(test)]
pub(crate) use instances::{
    ambiguous_filing_error, authorized_downgrade_finding, downgrade_waiver_for,
    forced_unwaived_error, refusal_is_only_authorized_downgrade, unwaived_forced_findings,
};

#[cfg(any(test, feature = "test-support"))]
pub(crate) use scmsync::missing_gitea_arm;

#[cfg(test)]
pub(crate) use scmsync::{
    BinaryAbiCellCounts, binary_abi_arches, binary_abi_surface, binary_listing, candidate_cells,
    filing_warning_lines, is_installed_binary_rpm, validator_warnings,
};
