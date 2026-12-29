//! Project hygiene sweeps: report-only detection of
//! obsolete platforms and long-broken never-integrated packages in
//! OBS devel and home projects.
//!
//! Two sweeps, both report-only: they list findings with the evidence
//! for each entry and change nothing. The long-broken sweep also
//! lists every package currently failing in every repository that
//! counts for it, with why it is or is not long-broken, plus
//! packages failing in only some counting repositories while
//! still building in the rest, so broken and unresolvable
//! packages surface and age in the report even when they were
//! integrated once, succeeded recently, or still build somewhere
//! that counts.
//! Automatic enforcement (removing a repository from a project
//! meta, deleting a package) comes later,
//! only once detection is trusted, and only for entries the maintainer
//! was notified about that stayed qualifying through the grace period.
//!
//! Policy:
//! - Duration threshold: 90 days.
//! - Broken means not building anywhere: the package fails in every
//!   repository that counts for it. For a package in Factory, that
//!   includes Tumbleweed. For a package only in devel, failing on
//!   Tumbleweed is fine as long as it builds on the older releases —
//!   Tumbleweed does not count toward broken for devel-only packages.
//! - Never-integrated means no accepted submit request ever: the
//!   update queue tries to integrate every package it watches, so a
//!   package that never got in was never meant to be in our projects,
//!   which points to deletion.
//! - Scope: both own devel projects and home projects.
//!
//! All OBS reads go through geectl's library (see
//! docs/architecture.md for the rule): project meta, build results,
//! job history, and the request search. A missing geectl surface is
//! a geectl gap, not new OBS logic here. Both sweeps need OBS
//! credentials: without them the calls fail closed instead of
//! reading anonymously or reporting an unchecked result.
//!
//! The package list comes from geectl's authenticated read, so a
//! project that is not publicly visible lists as the credentials
//! see it and is swept like any other. A project the credentials
//! cannot see fails the sweep instead of reporting an unchecked
//! result.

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

pub(crate) use core::git_scope_failure_line;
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
pub use core::{
    lookup_git_maintained_packages, lookup_maintained_packages, request_integrated_package,
    resolve_hygiene_projects, resolve_hygiene_projects_for_obs, run_hygiene,
    run_hygiene_with_deadline, sustained_broken,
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
    SweepCaches, affected_factory_packages, base_package, cell_is_settled, devel_name_for_factory,
    ever_integrated, factory_name_for_devel, git_maintained_packages_for_group,
    git_scope_skipped_project_line, lookup_maintained_projects, reject_skipped_auth,
    repo_is_tumbleweed_resolved, require_credentials, resolve_git_repo_groups,
    settled_failure_codes, settled_repo_state, skipped_maintained_package_line,
    skipped_maintained_project_line, sweep_long_broken_with_meta,
    sweep_obsolete_repositories_with_meta,
};
