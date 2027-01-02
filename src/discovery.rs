//! Observer discovery, coverage, and the dispatch gate.
//!
//! A Rust reimplementation of the packaging skill's discovery
//! behaviour (`incoming-requests.py`, `outdated.py`,
//! `watch-submissions.sh`, `sr-status.py`, `preflight.sh` — see
//! `docs/skill-takeover-review.md`): what transfers is the
//! behaviour and the guard semantics; what is dropped is the shell
//! harness, the per-user state files, and the `osc`/`git-obs`/`tea`
//! calls. Every forge read goes through geectl's library —
//! `crate::review_queue::PullRequestSource` over geectl's unified
//! pull-request surface — and freshcrab implements no forge logic
//! of its own.
//!
//! The shell/exit-code shape does NOT transfer: verdicts are
//! daemon-side states, not exit codes. A failed forge leg reads
//! UNKNOWN, a lost updater source degrades with a WARNING and a
//! coverage verdict, and a dispatch gate that cannot read its
//! inputs fails closed. A cap on listed rows is disclosed, never
//! silent.
//!
//! This module computes reports and verdicts from fakes and geectl
//! reads. It does NOT persist to the queue store itself: the daemon
//! core wires discovery output into the store at integration time
//! (it has the queue area's APIs). Updater coverage yields typed
//! `SourceStateUpdate`s for `Queue::set_source_state`; reviewer
//! discovery yields buckets the daemon core turns into queue
//! items; the delta watch diffs stored state the core reads from
//! the store; the status view is a read over the store; the
//! dispatch gate takes its inputs from the store and the forge
//! reads and returns a verdict the core applies.

use crate::collectors::Collector;
use crate::collectors::VersionOutcome;
use crate::credential_policy::SshObsClient;
use crate::ident::{QueuedPackageMembership, identity_name, split_repository};
use crate::review_queue::{PullRequestSource, same_reference};
use crate::sources::github::GitHubSource;
use crate::sources::{ForgeKind, RowDedup, RowVerdict, SourceItem, summary_is_open_on_arm};
use geectl::error::GeectlError;
use geectl::obs::{NamedRole, RevisionSpec};
use geectl::pull_request::{
    OpinionState, PullRequestBackend, PullRequestRef, PullRequestSearch, PullRequestStatus,
    PullRequestSummary,
};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt;
use std::str::FromStr;

mod delta;

pub use delta::{
    DeltaInput, DeltaLine, DeltaOutcome, LegRead, RefSet, diff_delta, fetch_final_requests,
    fetch_final_states, render_final_state,
};
mod gate;
mod legs;

pub use gate::dispatch_gate;
pub use legs::{
    CollectorProbe, CoverageVerdict, DiscoveryError, GateError, GateInput, GateKind, GateVerdict,
    GroupDirectory,
};
pub use legs::{
    GroupMembershipCache, LegOutcome, PackageCoverage, ProjectMetaRead, ReviewRow,
    ReviewerDiscovery, ReviewerRoleRead, STATUS_DETAIL_DEADLINE_SECS,
};
pub use legs::{
    STATUS_ROW_LIMIT_DEFAULT, SourceHead, SourceListing, SourceProbe, SourceRead, SourceState,
    SourceStateUpdate, StaleState, StatusOpts,
};
pub use legs::{
    StatusRow, StatusView, TeamMembershipCache, UnknownItem, UpdaterDiscovery, reviewer_discovery,
    reviewer_discovery_split, status_view,
};
pub(crate) use legs::{
    classify_github, classify_gitlab, discover_leg, expand_maintainer_logins, is_decline,
    lost_source_warnings, select_status_summaries, unchecked_stale_reason, warning_examples,
};

#[cfg(test)]
mod tests;

#[cfg(test)]
pub(crate) use legs::{
    DiscoveryRow, LegRowState, groups_of_user, in_scope, user_maintains_package,
};
