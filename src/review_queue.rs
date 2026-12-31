//! Review queue: triage state for OBS submit requests and Gitea pull
//! requests, read through geectl's unified pull-request surface.
//!
//! Step 1 (this module): the review records and discovery — a
//! pull-request search on both arms, scoped to the watch scope,
//! deduplicated, one record per ref. The records live in the
//! single queue store (`queue.json`, one record per
//! pull-request ref — see `crate::queue::Queue`); the review
//! queue (`ReviewQueue`) is a view over the records in that
//! store, not a second state file. The watch scope is qualified:
//! a watch entry names the whole repository (`project/package`
//! on OBS, `owner/repo` on Gitea), so the same basename in
//! another project is never in scope; an empty watch list is
//! the broad default. Report-only: discovery reads and records;
//! it posts nothing, changes no review state, files nothing,
//! and merges nothing. The ruleset (step 3), the human handoff
//! (step 4) and the actions (steps 5-7) are not built here.
//!
//! Stamp fields: a recorded review verdict
//! (`verdict`, bound by the sha256 `stamp_key` over the reviewed
//! content) and its `hold` live on the queue record, with the
//! `binding` — the same stamp semantics as the skill's
//! `incoming-review.sh` verdict record and `gate.sh` pre-submit
//! stamp (see `obs_stamp_key`, `gitea_stamp_key`,
//! `record_verdict`, `fixable_holds`, and the gate stamp on
//! `crate::queue::QueueEntry`). Two reviewer roles, two verdict
//! shapes, never collapsed: the own-change review is binary
//! PASS/BLOCK, the contributor-submission review is ternary
//! PASS/FIXABLE/BLOCK (`verdict_role`).
//!
//! Step 2 (this module): the signal readers — build status, review
//! state, diff scope, author trust, package risk, server state —
//! read for every non-terminal record on every run and recorded on
//! the record as its signal snapshot. Report-only, like discovery:
//! the readers read and record; they post nothing, change no
//! review state, file nothing, and merge nothing. The tier stays
//! empty until the ruleset (step 3) classifies the snapshot.
//!
//! Step 3 (this module): the ruleset file (`review_ruleset.json`,
//! a separate declarative file in the repo, versioned with the
//! code — not a section of `config.yaml`) and the evaluator.
//! A rule names its signal pattern (`when`: conditions over the
//! step-2 signal snapshot) and its action (`comment`,
//! `request-changes`, `decline`, `escalate-human`, `hold`,
//! `accept-trivial`). Rules are evaluated in file order; the first
//! matching rule wins; no rule matching means the human tier.
//! The tier and the decided action are recorded on the record
//! together with the ruleset version that produced them; a comment
//! body never carries the version. Fail-closed: anything the
//! ruleset does not cover goes to the human tier, and a ruleset
//! that fails to load refuses the run (classify returns the error;
//! the run classifies nothing). `decline` is normalized to
//! `comment` at evaluation: OBS decline is human-only, so the
//! queue comments in the ruleset cases instead of declining.
//! Report-only, like steps 1-2: classification records the
//! tier and action; it posts nothing. The human handoff (step 4)
//! and the actions (steps 5-7) are not built here.
//!
//! The initial rule set encodes only the clear cases the step-2
//! snapshot supports: signal statuses (build, review, server),
//! file names from the diff (risk-flag files), and the bumped
//! version string (pre-release markers). The rest of the
//! ruleset signals needs diff text the snapshot does not carry
//! (changelog wording and format, `%check` changes, spec findings,
//! patch-to-changelog naming, tarball equality, `setBadness`);
//! those cases match no rule and fall through to the human tier
//! until diff-text signals land. `validator-errors` yields
//! `request-changes` over the `validator.status` signal; the
//! diff-text case still needs diff-text signals the step-2
//! snapshot does not capture, so it matches no rule.
//! `accept-trivial` is yielded by
//! `trivial-changelog-only`, over the `diff.trivial_only` signal
//! (changelog-only, derived in `parse_diff`).
//!
//! Step 4 (this module): the human handoff. A human-tier verdict
//! escalates the record in place: `escalation_reason` /
//! `escalated_at` / `escalation_question` are persisted on the
//! record (like the update queue's escalation), with the
//! fingerprint of the snapshot that produced them, so triage never
//! depends on a captured run log. An escalated item stays parked:
//! classification skips it while the fingerprint is unchanged,
//! and re-classifies it only when its server state changes (a
//! different fingerprint clears the escalation and re-opens the
//! record). Learning the target pin is not a server-state change:
//! the parked record stays parked when the pin is first learned
//! (see `classification_fingerprint_matches`). A human decision
//! (`approved` | `declined` |
//! `dismissed`) is recorded on the item and moves it to
//! `terminal`, so a re-run never re-escalates the same
//! submission. The run report lists the human-tier items with
//! ref, tier, signal snapshot, ruleset version, and the exact
//! question for the human; the human acts through the geectl
//! `pull-request` CLI or the web UI.
//!
//! Step 5 (this module): the comment action (comment-only stage).
//! Triage comments post on auto-actionable and mid-confidence
//! items (records whose decided action is `comment`), via
//! geectl's `PullRequestClient::comment` library call; no
//! review-state changes. The pull request is re-read right
//! before acting and must be Open with the exact recorded
//! binding, so a head or base change or a close between
//! classify and post produces a stale verdict, never a stale
//! comment. Idempotency: each posted comment is recorded with
//! the server-side comment id and the fingerprint of the
//! snapshot it was raised on; a re-run acts only on change,
//! never double-posts, and adopts a comment already on the
//! server instead of posting it again — adoption needs the body
//! and the actor (the comment must be freshcrab's own, carry
//! the `freshcrab triage:` marker, and be top-level), so a
//! participant who posts the deterministic body first does not
//! suppress ours. A shared per-run/daily action budget with
//! pacing bounds both acting stages. Stage-gated: the
//! comment-only stage is off by default and starts only on an
//! explicit go-ahead (`review_comment_stage` in the config); the
//! kill switch pauses every stage; dry-run posts nothing and
//! records planned actions in the shadow preview; `report_only`
//! suppresses all reviewer
//! writes — comments, review-state changes, and follow-up writes
//! — as well as filing. A comment body never carries the ruleset
//! version, and never carries a line starting with `merge ok` or
//! `@group : approve` (checked before posting, including any
//! quoted submission text — the body quotes no submission text,
//! so the check covers the composed lines; a future step that
//! quotes text must indent the quote so no quoted line starts
//! with a trigger).
//!
//! Step 6 (this module): the request-changes action (reject
//! stage). Changes are requested on records whose decided action
//! is `request-changes`, via geectl's
//! `PullRequestClient::request_changes` library call — a
//! review-level act, never the PR-level decline (declining the
//! request itself stays human-only, and a ruleset `decline`
//! normalizes to a comment). The binding is re-checked right
//! before acting: the pull request is re-read and its fresh
//! binding compared with the recorded one; a mismatch, a missing
//! binding, a failed re-read, or a no-longer-open request fails
//! closed and the item is skipped. Authority is checked too:
//! the token owner acts only when a review is outstanding for
//! the acting identity (the OBS Signature username — OBS
//! authentication is SSH-only — or the Gitea token owner via
//! `whoami`); a team or group ask
//! authorizes
//! when a membership read proves the acting identity holds it
//! (`team_member_get` on Gitea, `group_members` on OBS).
//! The review state is re-read too: changes already requested
//! (by anyone) mean the item is skipped, never re-requested —
//! and when the server review is ours, on the pinned head, with
//! this body, it is adopted into the action history instead
//! (recovery for a post whose local record was lost). The
//! durable checkpoint is the reviewer at the pinned head
//! (`reviewer@commit`); after a successful post the request is
//! re-read and the review verified visible on the pinned head,
//! and a definite mismatch escalates the record instead of
//! recording the action. Idempotency is the fingerprint plus
//! the recorded action, like the comment stage. On a Gitea
//! ref the review is pinned to the fresh head commit (geectl
//! re-checks the head itself); on OBS no pin is passed (geectl
//! refuses one). Stage-gated like step 5: off by default, and
//! the reject stage needs the comment stage on. `validator-errors`
//! yields `request-changes` over the `validator.status` signal,
//! so the stage acts on validator errors; the spec's diff-text
//! case (a `%check` change without a reason in a spec comment
//! and a changelog line) still needs diff-text signals the step-2
//! snapshot does not capture. (An OBS source with no pinned rev
//! carries no
//! revision in the binding, so the re-check compares
//! repositories only there; the snapshot fingerprint is the
//! (An OBS source with no pinned rev carries no revision in the
//! binding, so the re-check compares repositories only there; the
//! snapshot fingerprint is the remaining guard.)
//!
//! Step 7 (this module): the trivial-fix accept action (accept
//! stage). Grace periods start on records whose decided action
//! is `accept-trivial`, via geectl's
//! `PullRequestClient::comment` library call plus a grace record
//! on the queue record — a comment and a deadline, never a
//! merge: the owner gets the grace period to fix the trivial
//! finding. Stage 7b (the follow-up stage, below) consumes
//! `grace_until`: once the grace expires, and only after a human
//! approved the exact reviewed revision, the follow-up writes
//! the submission's trivial diff into the target package through
//! geectl's working-copy `commit` — freshcrab builds no
//! working-copy layer and no live executor of its own. The write
//! applies the submission's own trivial diff (a changelog-only
//! change, re-derived trivial-only from a fresh read): the
//! changed files are read whole from the source package at the
//! reviewed revision and written into a target checkout at the
//! recorded target revision, then committed. No build-green gate:
//! the pre-submit gate suite has no Rust runner yet, so the
//! verification is the rule's already-required
//! green build plus `commit`'s own service and changelog
//! gates. An approval authorizes only on the fresh snapshot:
//! an Approved review by a reviewer other than the acting
//! identity, on a request still Open with the exact recorded
//! binding — the binding check is the exact-revision binding,
//! since the head commit is the binding's source commit. The
//! approval evidence is recorded on the record (approver,
//! snapshot, head, review time, and the server-side
//! review-event id when the backend supplies one); the id is
//! never invented. Without a verifiable approval the item
//! waits — skipped, never written. A group or project approval
//! names the addressee, not the person who accepted — geectl
//! exposes no acceptor identity for those. The reviewer-role
//! authority gate is not consulted here (nor in the accept
//! stage): whether the acting account holds an explicit
//! reviewer role on the package or project is not read — the
//! discovery read exists, the stage never uses it. The tier is a
//! read, not a guess: the maintainers of the target package
//! (`maintainers(project, package)`, the union of the OBS
//! `_meta` and git `_maintainership.json` indexes) and of the
//! target project (`project_maintainers(project)`) — the
//! package tier (7 days) when the expanded package logins hold
//! a login the expanded project logins do not; the project tier
//! (3 days) when every expanded package login is also an
//! expanded project login and the expanded project logins are
//! non-empty; the factory tier (1 day) when both expanded
//! login lists are empty; a failed maintainer read fails closed
//! and the item is skipped. On Gitea the same tiers resolve from
//! the target repo's `_maintainership.json` (the package names
//! against the project names, unexpanded); a repo with no file
//! proves nothing and the item is skipped. The follow-up write
//! lands the same way on both arms: the changed files read from
//! the source at the reviewed revision into a target checkout at
//! the recorded target revision, committed through geectl's
//! working-copy `commit` — on Gitea the source read is the head
//! commit's raw file and the target checkout must prove it is
//! the scmsync-backed target repo on the pull request's target
//! branch. The pull request is re-read right
//! before acting and must be Open with the exact recorded
//! binding, like the comment stage. Idempotency is the
//! fingerprint plus the recorded action, like the comment
//! stage — and the grace itself: a grace already running for
//! the current content fingerprint is never restarted, and a
//! content move starts a fresh grace. Learning the target pin is
//! not a content move: a grace seeded before the pin was learned
//! keeps its deadline. The comment carries
//! the grace (tier and days, never the absolute deadline, so
//! the body stays deterministic across runs); the deadline
//! lives on the record (`grace_until`, `grace_tier`,
//! `grace_fingerprint`). Stage-gated like step 5: off by
//! default, and the accept stage needs the comment and
//! request-changes stages on.
//!
//! Discovery runs across ALL configured instances: every OBS
//! instance and every Gitea instance in the geectl config, not just
//! the default. Instances come from geectl's config file
//! (`[instances]` plus the effective `obs_url` / `gitea_url`); an
//! instance is scannable on a backend when credentials resolve for
//! it on that backend and pass the SSH-only policy (OBS
//! username/SSH key; Gitea Bearer token — see `geectl::auth` and
//! `crate::credential_policy`). An instance with no usable
//! credentials on either backend is skipped and named in the report,
//! never silently dropped. A failed search on one instance is
//! recorded on that instance and the run continues with the rest.
//!
//! All OBS and Gitea reads go through the geectl library
//! (`PullRequestClient` — search and show). freshcrab implements no
//! OBS or Gitea logic of its own here: no client, no endpoint
//! construction, no wire parsing. A new need goes to geectl first.
//!
//! Credentials for the review queue come from geectl's own model
//! (`GEECTL_OBS_*` / `GEECTL_GITEA_TOKEN*` variables, resolved
//! per instance from the geectl config): the instances themselves
//! are defined in geectl's config, so the credentials that address
//! them are geectl's.
//!
//! Fail-closed: a search or show that fails is never read as green
//! and never drops a record. A record the search did not return is
//! re-checked with `show` before it is marked terminal, and a
//! failed re-check leaves the record as it is.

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
    AUTONOMOUS_ACT_CAP, AutonomousGate, apply_autonomous_gate, audit_autonomous_act,
    autonomous_gate, escalate_autonomous, follow_up_write_gate,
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
use triage::check_body_size;
#[cfg(test)]
use triage::{MAX_TRIAGE_FINDING_CHARS, MAX_TRIAGE_FINDING_LINES};
pub use triage::{check_comment_body, triage_comment_body};

mod records;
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
    obs_action_target_repository, record_forge, reference_target_number, run_arms,
    warn_unreadable_wait, warn_unreadable_wait_for,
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
    PendingGrade, REVIEW_STATUSES, ReviewAction, ReviewBinding, ReviewQueue, ReviewRecord,
    VERDICT_GRADES, VERDICTS,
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
