//! One full pipeline pass: watcher, queue, review queue, dispatcher.
//!
//! The one-shot CLI runs this once; the daemon loop (`crate::daemon`)
//! runs it once per poll cycle with the reloaded config. The pipeline
//! owns no long-lived state: the clients are built by the caller and
//! passed in, the queue is opened by the caller and passed in, and
//! the config is the caller's (reloaded) one — so a cycle that
//! reloads the config picks up new forges and priority overrides
//! without a restart; the mode boundary clamps the reload toward
//! safe, so the kill switch may engage on reload but never lift
//! (it is checked by the caller before the pipeline runs, never
//! inside it).
//!
//! The return is the outcome, not an exit code: `Ok` carries the
//! dispatch counts (for the daemon's per-cycle log line) and the
//! stdout JSON the one-shot path prints (the dispatch report, or
//! the watcher entries in report-only mode). `Err` is a fatal
//! failure — an OBS auth rejection, a Factory list failure, a
//! queue save or serialization failure — carrying the message
//! for the caller: the daemon logs it and retries on the next
//! cycle, the one-shot prints it and exits 1. The pipeline's
//! own progress logging stays on stderr
//! in both paths, so stdout stays machine-readable JSON.

use std::collections::BTreeSet;

use crate::config::{AgentBackend, AgentSettings, Config, DEFAULT_AGENT_MAX_RUN_SECS};
use crate::discovery::{
    GateError, GateInput, GroupMembershipCache, LegOutcome, ProjectMetaRead, ReviewRow,
    ReviewerDiscovery, ReviewerRoleRead, UnknownItem, classify_github, classify_gitlab,
    discover_leg, fetch_final_requests, render_final_state, reviewer_discovery_split,
};
use crate::dispatcher::GateSource;
use crate::dispatcher::{
    CollectRouter, DispatchEntryOutcome, DispatchReport, Dispatcher, drain_grader_spends,
    record_dispatch_outcome, reserve_grader_budget,
};
use crate::dry_run::DryRun;
use crate::factory::FACTORY_PROJECT;
use crate::factory::FactoryClient;
use crate::forward::ForwardVerdict;
mod cancellation;
mod maintenance_gitea;

use crate::handover::{
    HANDOVER_STATE_COLLECTED, HANDOVER_STATE_COMPLETED, HANDOVER_STATE_FAILED,
    HANDOVER_STATE_REQUESTED, HANDOVER_STATE_REVOKED, HandoverExecutor, HandoverFile,
    HandoverReadError, MarkCollectedOutcome, absolute_queue_dir, handover_data_dir,
    mark_handover_collected,
};
use crate::ident::{
    QueuedPackageMembership, forge_of_backend, identity_reference, package_of_target,
    split_repository,
};
use crate::live_executor::{
    CompletionFile, ContainerInspector, ContainerState, LOG_FILE, LiveExecutor, PodmanInspector,
    WorkdirReadError, reports_missing_container,
};
use crate::metrics::{
    Metrics, STAGE_COLLECT, STAGE_DELTA_WATCH, STAGE_DISPATCH, STAGE_INCOMING_POLL, STAGE_RECLAIM,
    STAGE_RECONCILE, STAGE_REVIEW_CLASSIFY, STAGE_REVIEW_COMMENT, STAGE_REVIEW_DISCOVERY,
    STAGE_REVIEW_FOLLOWUP, STAGE_REVIEW_REQUEST_CHANGES, STAGE_REVIEW_SIGNALS,
    STAGE_REVIEW_TRIVIAL, STAGE_REVIEWER_DISCOVERY, STAGE_REVIEWER_VERDICT, STAGE_SPAWN_TO_COLLECT,
    STAGE_UPDATE_DISCOVERY, STAGE_WORKER_RUN,
};
use crate::notify::strip_newlines;
use crate::obs_gateway::OBS_CREDENTIAL_SOURCES;
use crate::observer::Observer;
use crate::queue::checks::{self, Outcome};
use crate::queue::{
    DAILY_SR_CAP_REASON, DedupChecks, EntryIndex, HandoffKind, HandoffProgress, HandoffRecord,
    IdentityResolution, Queue, QueueEntry, QueueError, ReclaimSummary, ReviewerDiscoveryBucketItem,
    ReviewerDiscoveryInstance, ReviewerDiscoveryRecord, SpawnRecord, StoredUnknownItem,
    SubmissionBaseline, UnknownItemRecord, devel_credentials_unavailable, now_iso, now_unix,
};
use crate::review_queue::{
    ActionBudget, Instance, InstanceScan, PullRequestSource, ReviewActionKind, ReviewQueue,
    ReviewQueueError, ReviewRecord, ReviewStage, Ruleset, act_accept_trivial, act_follow_up,
    acting_login, classify_records, direct_live_arms, direct_stage, discover,
    dispatch_review_handovers, effective_obs_url_and_instances, enumerate_instances,
    filing_obs_instance, format_cap, freshness_token, human_handoff_report, instance_clients,
    is_maintenance_target, notify_expired_cooldowns, notify_hotfix_arrivals, notify_unknown_items,
    own_filings, poll_incoming, post_comments, reconcile_parked, record_pending_verdicts,
    refresh_direct_signals, refresh_signals, request_changes, review_stage_ready,
    route_hotfix_fix_work, verify_direct_canaries,
};
use crate::sources::github::GitHubSource;
use crate::sources::gitlab::GitLabSource;
use crate::sources::registry::DownSet;
use crate::sources::{ForgeKind, ForgeSource, PollScope, env_token};
use crate::testing::Testing;
use crate::watcher::{WatchCoverage, Watcher};
use crate::worker::{
    DryRunExecutor, MuseCompletion, MuseVerdictMerge, UpdateExecutor, Worker, WorkerOutcome,
    merge_handover_verdict, merge_muse_verdict, read_verdict_sidecar,
    stable_merge_escalation_reason, validate_external_completion, validate_muse_completion,
};
use geectl::error::{ErrorKind, GeectlError};
use geectl::obs::{BuildResults, DevelRecord};
use geectl::pull_request::PullRequestBackend;
pub use maintenance_gitea::{
    MaintenanceGiteaSelection, maintenance_gitea_client, select_maintenance_gitea_client,
};

mod gate;
mod resolve;
mod stages;

#[cfg(test)]
pub(crate) use gate::run_pipeline_once_with_state_and_tokens;
pub(crate) use gate::{
    DevelCache, drain_in_flight, filing_instance_for, reconcile_cancellations_only,
};
pub use gate::{
    InstanceIdentities, filing_alias, filing_obs_client, filing_obs_client_from_scan,
    run_pipeline_once, run_pipeline_once_with_state,
};
pub use resolve::Sweep;
pub(crate) use resolve::{PipelineGateSource, UpdateDiscovery, discover_updates, run_delta_watch};
#[cfg(test)]
pub(crate) use resolve::{baseline_previous, baseline_still_present, key_skipped};
pub use stages::PipelineReport;
#[cfg(test)]
pub(crate) use stages::{MUSE_CLAIM_WINDOW_SECS, executor_for_dispatch};
pub(crate) use stages::{
    cap_tail, collect_finished_runs, collect_runs, executor_for_dispatch_with_state,
    filing_alias_for, fold_collect_report, fold_submitter_report, reclaim_for_cycle,
    record_coverage_states, review_handover_dir, run_direct_stage,
    verify_direct_canary_before_stage,
};

#[cfg(test)]
mod delta_watch_tests;

#[cfg(test)]
mod discovery_tests;

#[cfg(test)]
mod gate_tests;

#[cfg(test)]
pub(crate) mod tests;

#[cfg(test)]
pub(crate) use gate::{
    PolledForgeRows, QueuedPackageScope, ReviewerDiscoveryRun, acting_config, auth_stop,
    bucket_items, cancellation_work, collect_binding, devel_project_lookup, discovery_for_gate,
    finish_observation, github_discovery_sources_with, github_scope_repositories,
    gitlab_discovery_sources_with, merge_collect_save_failed, note_ruleset_stage_failure,
    poll_forge_rows, poll_or_reconcile, queued_package_set, reconcile_outcomes,
    review_bucket_items, run_direct_forge_legs, run_reviewer_discovery_with,
    scoped_discovery_budgets, scoped_report_only_drain, unknown_discovery_instance,
};

#[cfg(test)]
pub(crate) use resolve::{
    MAINTAINED_PACKAGES_LOOKUP_FAILED, MaintenanceIndex, PreparedGateReviews, baseline_display,
    baseline_key, git_failure_affected_packages, key_deferred, log_discovery_coverage,
    obs_key_unknown, poll_in_scope, poll_maintained_login,
    resolve_poll_maintained_packages_for_obs,
};

#[cfg(test)]
pub(crate) use stages::{
    CollectedRunTiming, SpawnStart, SpawnToCollectTiming, collected_run_timing,
    convert_handover_completion, finish_pending_collection, handover_backend_down,
    record_collected_run, route_and_clear_spawn, route_collected_outcome, spawn_start,
    spawn_to_collect_timing, stable_crash_unknown, still_running_why,
};
