//! Review queue: triage state for OBS submit requests and Gitea
//! pull requests, read through geectl's unified pull-request
//! surface. Records live in the single queue store, one per ref;
//! `ReviewQueue` views them, not a second file. Watch scope
//! names whole repositories; empty means broad. Discovery and
//! signal readers are report-only.
//! Verdicts bind to reviewed content by sha256 `stamp_key` with
//! `hold` and `binding`; own-change verdicts are PASS/BLOCK,
//! contributor verdicts PASS/FIXABLE/BLOCK, never collapsed.
//!
//! Classification evaluates `review_ruleset.json` in file
//! order (signals include bounded `diff.text_checks` and
//! validator), first match wins, no match is human tier;
//! tier, action, ruleset version record together; a ruleset
//! load failure refuses the run. `decline` normalizes to `comment`:
//! declining stays human-only. Human-tier records escalate in
//! place with fingerprint and question, stay parked while the
//! fingerprint is unchanged, and a human decision moves them
//! terminal. Acting stages (comment, request-changes,
//! accept-trivial grace, follow-up write) are stage-gated off by
//! default, bounded by the shared action budget, and re-read the
//! request right before acting: only Open with the exact recorded
//! binding acts, idempotency is fingerprint plus recorded action,
//! and existing server actions adopt only when provably ours.
//! Request-changes verifies reviewer authority; the follow-up
//! write needs a human approval of the exact revision on the
//! fresh snapshot and writes only the re-derived trivial diff.
//! Comment bodies never carry the ruleset version or a line
//! starting with an approval trigger.
//!
//! Discovery runs across configured instances with usable
//! credentials; unusable instances are named, failed searches
//! recorded against the instance, and the run continues.
//! OBS/Gitea access and credentials are geectl's. The incoming
//! poll (`incoming`) reads ownership-scoped OBS/GitHub queues,
//! escalates new findings only, and dedupes on a persisted
//! watermark.
//! Fail-closed: a failed search or show is never green and never
//! drops a record; absence re-checks with `show` before terminal.

use crate::config::{Config, DowngradeOverride, PreparedWatchScope, Priority};
use crate::credential_policy::{SshObsClient, SshPullRequestClient};
use crate::discovery::{
    GroupDirectory, GroupMembershipCache, TeamMembershipCache, expand_maintainer_logins,
};
use crate::downgrade_policy::judge_downgrade;
use crate::dry_run::DryRun;
use crate::factory::FACTORY_PROJECT;
use crate::forward::ForwardDecision;
use crate::gates::{is_spec_file, is_text_file};
use crate::handover::{
    HANDOVER_STATE_COMPLETED, HANDOVER_STATE_FAILED, HandoverReadError, ReviewHandoverFile,
    reap_superseded_review_handovers, retire_unclaimed_review_handovers,
    review_handover_belongs_to_review, review_handover_path, write_review_handover,
};
use crate::ident::{
    IdentityMembership, forge_of_backend, identity_equal, identity_reference, package_of_target,
    split_repository,
};
use crate::notify::{Notifier, NotifyEvent, strip_newlines};
#[cfg(test)]
use crate::queue::now_unix;
use crate::queue::{
    BucketIndex, DedupChecks, EntryIndex, GuardedSave, HandoffDecision, HandoffKind,
    HandoffProgress, HandoffRecord, ItemLock, Queue, QueueEntry, ReclaimReport, ReviewIndex,
    ReviewerDiscoveryRecord, TESTING_REVIEW_STEP, UpdateKind, now_iso, unreadable_wait,
};
#[cfg(test)]
use crate::scope::repository_in_scope;
use crate::signing_delta::{SigningState, judge_signing_delta};
#[cfg(test)]
use crate::sources::DirectDetail;
#[cfg(test)]
use crate::sources::github::GitHubSource;
#[cfg(test)]
use crate::sources::gitlab::GitLabSource;
use crate::sources::{BatchedSummaries, ForgeKind, RowDedup, RowVerdict, summary_is_open_on_arm};
use crate::target::Target;
use geectl::auth::{Credentials, ResolvedCredential, same_api_url};
use geectl::config as geectl_config;
use geectl::error::{ErrorKind, GeectlError};
use geectl::gitea::{GiteaClient, GiteaUser};
use geectl::maintainership::Maintainership;
use geectl::obs::{
    BuildResults, DevelGuardBypass, DirectoryListing, ExpandedLink, NamedRole, Request,
    RequestAction, ResultsQuery, RevisionSpec,
};
#[cfg(test)]
use geectl::pull_request::OpinionState;
use geectl::pull_request::{
    PullRequest, PullRequestActionDiff, PullRequestBackend, PullRequestClient, PullRequestRef,
    PullRequestSearch, PullRequestSearchResult, PullRequestStatus, PullRequestSummary,
    ReviewComment, ReviewOpinion,
};
use geectl::validators::{
    BaselibsValidator, ByteContentValidator, EffectivePackage, NameTargetValidator,
    SourceValidator, ValidationCtx, ValidatorRegistry, target_kind_for,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
#[cfg(test)]
use std::fs;
use std::path::{Path, PathBuf};
use tempfile::TempDir;

mod signal_types;
pub use signal_types::{
    ActionDiffBinding, AuthorSignal, BuildCell, BuildSignal, CheckEntry, DiffSignal, PackageSignal,
    ReviewEntry, ReviewQueueError, ReviewSignal, ServerSignal, SignalSnapshot, ValidatorFinding,
    ValidatorSignal,
};
mod instances;
mod record_repair;
pub use instances::{
    ArmBuildError, ArmClient, Instance, InstanceScan, OwnFiling, PairedResolver, PullRequestSource,
    UnscannableInstance, arm_buildable, build_arm_client, client_labels,
    effective_obs_url_and_instances, enumerate_instances, enumerate_instances_with, own_filings,
};
mod action_budget;
mod build_diff;
mod fingerprint;
mod review_state;
mod ruleset;
mod triage;
pub use action_budget::{
    ActionBudget, ActionCapRow, ActionCapSummary, GateHit, ReviewActionKind, TodayActionUsage,
    action_cap_rows, cap_reached, format_cap, format_cap_with, today_action_usage,
    today_action_usage_at,
};
mod actor_identity;
mod autonomous;
mod canary;
mod direct;
pub use direct::{
    DIRECT_DETAIL_BUDGET, direct_live_arms, direct_stage, refresh_direct_signals,
    verify_direct_canaries,
};

use actor_identity::{
    asked_reviewer_for, comment_is_ours, holds_asked_review, named_human_approver,
    review_action_id, review_is_ours, reviewer_names,
};
pub use autonomous::{
    AUTONOMOUS_ACT_CAP, ApprovedPrepared, AutonomousGate, TrustCheckpoint, adoption_may_record,
    apply_autonomous_gate, approved_prepared, audit_autonomous_act, autonomous_gate,
    budget_evidence, escalate_autonomous, finish_prepared_after_act, follow_up_write_gate,
    prepared_evidence, trust_checkpoint,
};
use autonomous::{embargoed_title, ocr_state};
#[cfg(test)]
use build_diff::classify_build;
use build_diff::{MAX_CVE_IDS, MAX_DIFF_FILES, build_signal, cve_ids_in, parse_diff};
#[cfg(test)]
use build_diff::{
    MAX_DIFF_LINES, build_cells_for, classify_build_parity, classify_build_raw,
    dedupe_candidate_cells, version_line,
};
use canary::{CanaryAction, arm_has_work, verify_canary, verify_canary_on_scan};
#[cfg(test)]
use canary::{CanaryArm, verify_canary_action, verify_canary_for_arms};
#[cfg(test)]
use direct::{apply_direct_detail, direct_snapshot};
#[cfg(test)]
use fingerprint::classification_fingerprint_matches;
use fingerprint::{binding_without_target_pin, content_fingerprint_matches, record_is_parked};
pub use fingerprint::{classification_fingerprint, content_fingerprint};
#[cfg(test)]
use record_repair::MAX_GRACE_SEEDS;
pub(crate) use record_repair::{
    FORWARD_INTENT_PREFIX, TERMINAL_RETENTION_DAYS, compact_review_records, is_forward_intent,
    repair_review_records,
};
use record_repair::{clear_intent_unless_forward, retain_recent_grace_seeds};
use review_state::{review_state, review_state_raw};
#[cfg(test)]
use ruleset::resolve_review_ruleset_path_with;
pub use ruleset::{
    Classification, DEFAULT_REVIEW_RULESET_PATH, RULESET_ACTIONS, RuleCondition, Ruleset,
    RulesetRule, classify, resolve_review_ruleset_path,
};
#[cfg(test)]
use triage::{MAX_TRIAGE_FINDING_CHARS, MAX_TRIAGE_FINDING_LINES};
use triage::{check_body_size, compose_grace_body, grace_sentence};
pub use triage::{check_comment_body, triage_comment_body};

mod incoming;
mod records;
pub use incoming::{
    GitHubIncomingArm, GitHubQueueSource, IncomingArm, IncomingEscalation, IncomingPollReport,
    IncomingPollState, IncomingSource, PendingCommentCheck, poll_incoming, poll_incoming_on,
};
#[macro_use]
mod discovery;
mod actions;
mod request_changes;

pub use actions::{
    AcceptInstanceReport, AcceptReport, ArmSetup, ClassifyReport, CommentInstanceReport,
    CommentReport, FixWorkRouteReport, FollowUpInstanceReport,
};
pub(crate) use actions::{
    FOLLOW_UP_FAILED_PREFIX, FOLLOW_UP_FAILED_SUFFIX, LockFlow, LockOutcome,
    RECLAIMED_INTENT_PREFIX, UNRECONCILED_INTENT_PREFIX, ValidatorFreshness, acting_login,
    acting_login_result, check_validator_freshness, follow_up_intent, recheck_action_diffs,
    reconcile_on, refuse_stale_grade_stamp, run_stage, run_stage_entry, stamp_key_revalidates,
    with_record_lock,
};
pub use actions::{
    FollowUpReport, HumanHandoffItem, OpenBinding, PreAct, PreActSkip, RecheckContext,
    ReviewHandoverDispatchReport, ReviewStage,
};
pub use actions::{
    VerdictStageReport, classify_records, comment_on, dispatch_review_handovers,
    human_handoff_report, notify_expired_cooldowns, notify_hotfix_arrivals, notify_unknown_items,
    parked_follow_up_intent,
};
pub use actions::{
    post_comments, pre_act_check, recheck_open_binding, record_pending_verdicts,
    review_stage_ready, route_hotfix_fix_work, select_approval_for_write,
};
pub(crate) use discovery::{
    ArmReport, ArmSummary, InstanceClients, PreparedReviewActionScope, filing_obs_instance,
    instance_clients, is_maintenance_target, obs_action_discovery_endpoints,
    obs_action_target_repository, record_forge, record_judged_targets, reference_target_number,
    run_arms, same_reference, warn_unreadable_wait, warn_unreadable_wait_for,
};
pub use discovery::{
    DiscoveryReport, InstanceReport, OwnFilingIdentities, ReconcileInstanceReport, ReconcileReport,
    SignalInstanceReport, SignalReport, discover,
};
pub use discovery::{
    discover_on, freshness_token, read_signals, reconcile_parked, refresh_signals,
};
pub use records::{
    ApprovalEvidence, COOLDOWN_SECS, CredentialRef, GracePeriods, GradedVerdictOutcome,
    HUMAN_DECISIONS, ObsStampAction, ObsStampInputs,
};
pub(crate) use records::{
    NO_TARGET_PROJECT, SubmitEndpoints, action_diff_bindings, aggregate_build_signals,
    aggregate_validator_signals, bindings_from_diffs, capture_obs_stamp_inputs, listing_is_link,
    obs_action_endpoints, obs_submit_endpoints, read_validator_signal,
};
pub use records::{
    PendingGrade, PreparedReviewAction, REVIEW_STATUSES, ReviewAction, ReviewBinding, ReviewQueue,
    ReviewRecord, VERDICT_GRADES, VERDICTS,
};
pub use records::{
    VERDICT_ROLES, VerdictFinding, credential_ref_for, fixable_holds, gitea_stamp_key,
    obs_stamp_key,
};
#[cfg(test)]
pub(crate) use records::{effective_read, unjudged_validator_skip};
#[cfg(test)]
pub(crate) use request_changes::route_obs_fix;
pub(crate) use request_changes::{
    LandedProof, binding_matches_fresh, follow_up_landed, non_self_approvals, select_fresh_approval,
};
pub use request_changes::{
    RequestChangesInstanceReport, RequestChangesReport, accept_trivial_on, act_accept_trivial,
    act_follow_up, follow_up_trivial_on, request_changes, request_changes_on,
};

#[cfg(test)]
mod tests;

#[cfg(test)]
pub(crate) use actions::{
    REVIEWER_EXECUTOR, StoredGradeIndex, dispatch_review_handovers_with_guard_hook,
    stored_grade_is_pending_now,
};

#[cfg(test)]
pub(crate) use discovery::{
    DiscoverySearchPlan, discover_bugwarden, discover_with_scan, discovery_search_plan,
    discovery_search_queries, is_pool_target, queued_repositories, refresh_on, search_summaries,
};

#[cfg(test)]
pub(crate) use records::{
    MAX_VALIDATOR_FILE_BYTES, canonical_json, drop_differing_duplicate_byte_files,
    listing_link_broken, obs_stamp_action, panic_payload_message, read_effective_package,
    registry_downgrade_error_authorized,
};

#[cfg(test)]
pub(crate) use request_changes::{
    FollowUpWriteError, GroupMemberships, MAX_FOLLOW_UP_FILE_BYTES, approval_fresh,
    check_follow_up_file_sizes, follow_up_write_obs, grace_deadline, grace_started_at,
    parse_approval_timestamp, read_follow_up_file, resolve_grace_tier, resolve_grace_tier_gitea,
    resolve_write_revision, validate_follow_up_inputs, validate_gitea_follow_up_inputs,
};
