//! The daemon core: the central queue planner's run loop.
//!
//! One long-running loop, one queue, one poll interval. Each cycle:
//!
//! 1. Reload the config (a new forge, a priority override, or a
//!    new poll interval is picked up without a restart; the mode
//!    boundary clamps the reload toward safe — the kill switch
//!    may engage on reload, never lift).
//! 2. The kill switch pauses everything: no poll, no filing.
//! 3. The budget headroom probe: a zero-token `check` (which costs
//!    nothing and needs no model price) decides whether this cycle
//!    may act. Exhausted finishes the daemon; throttled skips the
//!    cycle until tomorrow.
//! 4. Poll the forges through the registry and ingest the
//!    submissions as review records (see [`ingest_poll_items`]).
//! 5. Run one pipeline pass over the queue with the reloaded
//!    config ([`crate::pipeline`]).
//! 6. Run the cleanup sweeps when a trigger fires: newly
//!    qualified entries are notified and first-seen, due entries
//!    are enforced when live (see [`run_cleanup_if_due`]).
//! 7. Run the autonomous releaser pass: supersede decisions
//!    for the acting login's own duplicate open submits,
//!    under the releaser mode and caps (see
//!    [`releaser::run_autonomous_releaser_pass`]). Accept,
//!    decline, and accept-staging stay human decisions.
//!
//! A cycle that fails does not kill the daemon: a failed poll keeps
//! the queue as-is, a failed pipeline is logged and retried next
//! cycle, a failed cleanup is retried next cycle. Only a corrupt
//! budget ledger at startup, or a spent monthly budget, finishes
//! the run — the observer is fail-closed by design.
//!
//! The daemon keeps no state of its own: the queue store holds the
//! items and the review records, the observer ledger holds the
//! spend, the config holds the schedule — and the queue store holds
//! the cleanup last-run time too, so a restart does not re-run a
//! sweep on the first cycle.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::str::FromStr;
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::Duration;

use arc_swap::ArcSwap;

use crate::api::{
    ApiState, CycleStatus, PublishedState, lock_observer, lock_queue, spawn_api_server,
};
use crate::cleanup::{
    CleanupState, CleanupTrigger, ExecutionFailure, ExecutionReport, HygienePartition,
    cleanup_retry_after, execute_cleanup, obsolete_notify_reason, obsolete_repository_key,
    partition_qualified, plan_cleanup, run_sweeps, should_run, stale_package_key, stale_reason,
};
use crate::config::{Config, ForgeScope, SharedModeBoundary, load_config};
use crate::credential_policy::{SshObsClient, SshPullRequestClient};
use crate::dry_run::DryRun;
use crate::factory::FactoryClient;
use crate::hygiene::resolve_hygiene_projects_for_obs;
use crate::ident::identity_reference;
use crate::live_executor::{PodmanInspector, podman_binary_available};
use crate::live_gate::MayAct;
use crate::metrics::{
    Metrics, STAGE_CLEANUP, STAGE_CYCLE, STAGE_PIPELINE, STAGE_POLL, STAGE_RECLAIM, STAGE_SAVE,
};
use crate::notify::{Notifier, NotifyEvent, NotifyOutcome};
use crate::observer::{BudgetClient, BudgetDecision, BudgetError, Observer, TokenUsage};
use crate::pipeline::reclaim_for_cycle;
use crate::queue::{
    CleanupBackoff, HygieneFirstSeen, Queue, ReclaimSummary, StageProgress, now_unix,
};
use crate::review_queue::{
    CheckEntry, Instance, ReviewEntry, ReviewQueue, ReviewQueueError, ReviewRecord,
    credential_ref_for, enumerate_instances,
};
use crate::sources::registry::{DownSet, ForgePoll, PollOutcome, build_registry};
use crate::sources::{ForgeKind, HostTokens, PollScope, SourceItem, env_token, tokens_for_hosts};
use crate::testing::Testing;
use crate::watcher::Watcher;
use geectl::auth::ResolvedCredential;
use geectl::gitea::GiteaClient;
use geectl::http::UreqClient;
use serde::{Deserialize, Serialize};

mod cycle;
mod releaser;
mod verify;

pub use cycle::save_after_cleanup;
pub use cycle::{
    AUTH_BREAKER_PROBE_SECONDS, AuthBreaker, CleanupRun, CycleOutcome, EnforcementReport,
    IngestReport, PollAttempt, PollAttemptRecord,
};
pub use cycle::{
    PollCounters, PollError, PollLatest, PollLatestOutcome, PollState, PollSuccess, PollSummary,
    auth_breaker_state_path,
};
pub use cycle::{
    budget_headroom, build_default_obs_client, ingest_poll_items, poll_and_ingest,
    reclaim_at_startup, record_cleanup_failure, run_cleanup_if_due, run_cleanup_manual,
};
pub(crate) use cycle::{credential_fingerprint, default_obs_binding, maybe_reload_queue};
pub(crate) use releaser::run_autonomous_releaser_pass;
#[cfg(test)]
pub(crate) use verify::run_cycle;
pub use verify::run_daemon;
pub(crate) use verify::{effective_dry_run, effective_testing};

#[cfg(test)]
mod tests;

#[cfg(test)]
pub(crate) use cycle::{
    OutcomeCounts, built_label_keys, client_labels, credential_fingerprint_of,
    descriptor_file_fingerprint_inputs, descriptor_fingerprint_bytes, descriptors_by_forge_url,
    fold_poll_outcomes, ingest_key, ingest_poll_items_with_vars, is_credential_env_name,
    item_is_open, poll_and_ingest_with_tokens, rollback_hygiene_first_seen, scope_for_forge,
    watch_scope,
};

#[cfg(test)]
pub(crate) use verify::{
    PrefetchAttempt, apply_dry_run_reload, clamp_cycle_config, classification_health,
    clear_breaker_after_poll, daemon_startup_budget_check, daemon_startup_podman_check,
    finish_cycle, finish_cycle_without_obs_client, persist_auth_breaker, persist_dry_drain_hold,
    pipeline_by_forge_line, repology_prefetch_attempt, spawn_repology_dump_prefetch_with,
    start_api_listener, verified_check_instance,
};
