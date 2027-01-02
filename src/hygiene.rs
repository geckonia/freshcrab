//! Project hygiene sweeps: report-only detection of obsolete
//! platforms and long-broken never-integrated packages in OBS
//! devel and home projects. Both sweeps list findings with
//! evidence and change nothing; the long-broken sweep also lists
//! packages failing in some or all counting repositories, with
//! why, so broken packages surface and age in the report.
//! Enforcement comes only once detection is trusted, for notified
//! entries still qualifying after the grace period.
//!
//! Policy: 90-day threshold; broken means failing in every
//! repository that counts (Tumbleweed counts for Factory
//! packages, not devel-only ones); never-integrated means no
//! accepted submit request ever; scope is own devel and home
//! projects. All OBS reads go through geectl's library; a missing
//! surface is a geectl gap. Without credentials the sweeps fail
//! closed; a project the credentials cannot see fails the sweep
//! rather than reporting unchecked.

use crate::credential_policy::SshObsClient;
use crate::factory::FACTORY_PROJECT;
use geectl::error::{ErrorKind, GeectlError};
use geectl::gitea::GiteaClient;
use geectl::membership::{
    MembershipClient, MembershipKind, MembershipsByPerson, SkippedMembership,
};
use geectl::obs::{
    BuildResult, JobHistoryEntry, PackageBuildStatus, ProjectMeta, Repository, Request,
    RequestAction, RequestSearch, RequestState, ResultsQuery,
};
use geectl::person::PersonBackend;
use serde::Serialize;
use std::collections::{BTreeMap, HashMap, HashSet};

mod core;

#[cfg(test)]
pub(crate) use core::git_scope_server_error;
#[cfg(test)]
pub(crate) use core::repo_is_tumbleweed;
pub use core::{
    AMBIGUOUS_TARGET_PROJECT_REASON, BROKEN_DURATION_DAYS, BROKEN_DURATION_SECS,
    BrokenAgingBuckets, BrokenAgingEntry, BrokenAgingReport, BrokenDisposition, BrokenPackage,
};
pub use core::{
    GitMaintainedScope, GitScopeFailure, HygieneReport, LongBrokenPackage,
    MAINTAINED_PROJECTS_LOOKUP_FAILED, MAX_INTEGRATED_BROKEN_DATED_PER_PROJECT,
    MAX_NOT_SUSTAINED_BROKEN_DATED_PER_PROJECT, MAX_PARTIAL_BROKEN_DATED_PER_PROJECT,
};
pub use core::{
    MISSING_LOGIN_FOR_MAINTAINED_PROJECT_DISCOVERY, ObsoleteRepository, ProjectHygiene,
    RepoFailure, is_branch_of, is_failure_code, is_success_code, is_tumbleweed_path_project,
};
pub(crate) use core::{base_package, git_scope_failure_line};
pub use core::{
    lookup_git_maintained_packages, lookup_git_maintained_packages_with_deadline,
    lookup_maintained_packages, request_integrated_package, resolve_hygiene_projects,
    resolve_hygiene_projects_for_obs, run_hygiene, run_hygiene_with_deadline, sustained_broken,
};
pub use core::{
    sweep_long_broken, sweep_obsolete_repositories, sweep_project,
    validate_explicit_hygiene_projects,
};

#[cfg(test)]
mod tests;

#[cfg(test)]
pub(crate) use core::{
    DevelNameCache, GitPassCaches, GitRepoGroup, MetaCache, SearchCache, SettledRepoState,
    SweepCaches, affected_factory_packages, cell_is_settled, devel_name_for_factory,
    ever_integrated, factory_name_for_devel, git_maintained_packages_for_group,
    git_scope_skipped_project_line, lookup_maintained_projects, reject_skipped_auth,
    repo_is_tumbleweed_resolved, require_credentials, resolve_git_repo_groups,
    settled_failure_codes, settled_repo_state, skipped_maintained_package_line,
    skipped_maintained_project_line, sweep_long_broken_with_meta,
    sweep_obsolete_repositories_with_meta,
};
