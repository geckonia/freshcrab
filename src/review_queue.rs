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
//! Stamp fields (issue #41): a recorded review verdict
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
//! version string (pre-release markers). The rest of #21's
//! ruleset signals needs diff text the snapshot does not carry
//! (changelog wording and format, `%check` changes, spec findings,
//! patch-to-changelog naming, tarball equality, `setBadness`);
//! those cases match no rule and fall through to the human tier
//! until diff-text signals land. No rule yields `request-changes`
//! yet: its case needs diff-text signals the step-2 snapshot does
//! not capture. `accept-trivial` is yielded by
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
//! record). A human decision (`approved` | `declined` |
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
//! kill switch pauses every stage; dry-run prints what it would
//! do and writes nothing; `report_only` suppresses all reviewer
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
//! the acting identity (the OBS Basic username, or the Gitea
//! token owner via `whoami`); a team or group ask authorizes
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
//! the reject stage needs the comment stage on. No shipped
//! ruleset rule yields `request-changes` yet — the spec's case
//! (a `%check` change without a reason in a spec comment and a
//! changelog line) needs diff-text signals the step-2 snapshot
//! does not capture — so the stage is live-inert until such a
//! rule exists; the driver is complete and tested, waiting on
//! the rule. (An OBS source with no pinned rev carries no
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
//! the pre-submit gate suite has no Rust runner yet (issue
//! #42), so the verification is the rule's already-required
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
//! discovery read exists, the stage never uses it. On Gitea
//! the follow-up cannot run at all (the accept stage escalates
//! every Gitea record), so a Gitea record that reaches the
//! stage is escalated for a human. The tier is a
//! read, not a guess: the maintainers of the target package
//! (`maintainers(project, package)`, the union of the OBS
//! `_meta` and git `_maintainership.json` indexes) — a
//! non-empty list is the package tier (7 days), an empty list
//! the factory tier (1 day); a failed maintainer read fails
//! closed and the item is skipped. The project tier (3 days)
//! is unreachable through this read — the read cannot tell a
//! project maintainer from a package one — so a
//! project-maintained package gets the package tier, never a
//! shorter grace. On Gitea the tier cannot be resolved through
//! the existing reads at all, so the record is escalated for a
//! human instead of acted on. The pull request is re-read right
//! before acting and must be Open with the exact recorded
//! binding, like the comment stage. Idempotency is the
//! fingerprint plus the recorded action, like the comment
//! stage — and the grace itself: a grace already running for
//! the current content fingerprint is never restarted, and a
//! content move starts a fresh grace. The comment carries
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
//! it on that backend (OBS username/password or token, Gitea
//! Bearer <redacted> — see `geectl::auth`). An instance with no usable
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
//! per instance from the geectl config), not from freshcrab's
//! `OSC_*` variables: the instances themselves are defined in
//! geectl's config, so the credentials that address them are
//! geectl's. The update pipeline keeps its own `OSC_*` credentials.
//!
//! Fail-closed: a search or show that fails is never read as green
//! and never drops a record. A record the search did not return is
//! re-checked with `show` before it is marked terminal, and a
//! failed re-check leaves the record as it is.

use crate::config::{Config, Priority};
use crate::dry_run::DryRun;
use crate::forward::ForwardDecision;
use crate::notify::{strip_newlines, Notifier, NotifyEvent};
use crate::queue::{now_unix, unreadable_wait, ItemLock, Queue, QueueEntry, ReclaimReport};
use geectl::auth::{same_api_url, Credentials, EnvGiteaAuth, EnvObsAuth};
use geectl::config as geectl_config;
use geectl::error::{ErrorKind, GeectlError};
use geectl::gitea::{GiteaClient, GiteaUser};
use geectl::obs::{
    BuildResults, CveId, DevelGuardBypass, NamedRole, ObsClient, Request, ResultsQuery,
    RevisionSpec, OBS_API_BASE,
};
use geectl::pull_request::{
    OpinionState, PullRequest, PullRequestBackend, PullRequestClient, PullRequestRef,
    PullRequestSearch, PullRequestStatus, PullRequestSummary, ReviewComment, ReviewOpinion,
};
use percent_encoding::{utf8_percent_encode, AsciiSet, NON_ALPHANUMERIC};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashSet};
use std::fs;
use tempfile::TempDir;

/// Seconds since the epoch, as a plain string. The queue files are
/// machine-read first, so an epoch timestamp is enough for ordering
/// (same convention as `crate::queue`).
fn now_iso() -> String {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    format!("{secs}")
}

/// Grace periods for the trivial-fix tiers, decided 2026-11-27:
/// package maintainer 7 days, project maintainer 3 days, factory
/// maintainer 1 day. Carried on the record so the state names the
/// values the ruleset (step 3) enforces; this step does not enforce
/// them — it is report-only.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GracePeriods {
    pub package_maintainer_days: u64,
    pub project_maintainer_days: u64,
    pub factory_maintainer_days: u64,
}

impl Default for GracePeriods {
    fn default() -> Self {
        GracePeriods {
            package_maintainer_days: 7,
            project_maintainer_days: 3,
            factory_maintainer_days: 1,
        }
    }
}

/// The binding recorded at classification: the source and target
/// endpoints (the OBS source srcmd5 at a pinned rev and the target
/// srcmd5, or the Gitea PR head and base SHAs). Re-checked right
/// before acting, so an accept never copies content nobody looked at.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ReviewBinding {
    #[serde(default)]
    pub source_repository: String,
    #[serde(default)]
    pub source_commit: Option<String>,
    #[serde(default)]
    pub target_repository: String,
    #[serde(default)]
    pub target_commit: Option<String>,
}

/// One recorded action on a review item (a posted comment or a
/// review-state change), with the server-side id it produced, so a
/// re-run never double-posts. Empty until step 5 acts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReviewAction {
    pub action: String,
    pub id: String,
    /// When the action was recorded (epoch seconds, like `updated_at`).
    pub at: String,
    /// The fingerprint of the snapshot (and ruleset version) the
    /// action was raised on (step 5): a re-run posts again only
    /// when the fingerprint changed. Empty for actions recorded
    /// before fingerprints existed.
    #[serde(default)]
    pub fingerprint: String,
}

/// The review-record statuses (see the design's Queue state).
pub const REVIEW_STATUSES: &[&str] = &["open", "triaged", "actioned", "escalated", "terminal"];

/// The human decisions recordable on a review item (step 4):
/// `approved` (the human approved the submission), `declined`
/// (the human declined it), `dismissed` (dismissed as not a
/// queue item).
pub const HUMAN_DECISIONS: &[&str] = &["approved", "declined", "dismissed"];

/// The recorded review verdicts (incoming-review.sh stamp
/// semantics): `PASS` | `FIXABLE` | `BLOCK`.
pub const VERDICTS: &[&str] = &["PASS", "FIXABLE", "BLOCK"];

/// The reviewer roles a verdict is recorded under. Two roles, two
/// verdict shapes, never collapsed: the own-change review is binary
/// PASS/BLOCK; the contributor-submission review is ternary
/// PASS/FIXABLE/BLOCK.
pub const VERDICT_ROLES: &[&str] = &["own-change", "contributor"];

/// The grades a FIXABLE verdict carries: an OCR/review-graded low
/// or nit. The grade is the criterion (gap-1 design §1.7): a
/// FIXABLE verdict without a grade is not a graded finding, so
/// the producer refuses it.
pub const VERDICT_GRADES: &[&str] = &["low", "nit"];

/// One graded finding behind a FIXABLE verdict: the grade the
/// independent OCR or review gave, the §1.7 exclusions it was
/// checked against, and whether the grade is borderline. The
/// producer refuses a FIXABLE whose finding touches secrets,
/// auth, or the secrecy rule, and escalates a borderline finding
/// to the human reviewer instead of recording it — the grade
/// that lands is the one a human or the independent OCR gave,
/// never the fixing agent's own call.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerdictFinding {
    /// `low` | `nit`.
    #[serde(default)]
    pub grade: String,
    /// The finding touches secrets.
    #[serde(default)]
    pub touches_secrets: bool,
    /// The finding touches auth.
    #[serde(default)]
    pub touches_auth: bool,
    /// The finding touches the secrecy rule.
    #[serde(default)]
    pub touches_secrecy: bool,
    /// The grade is borderline: escalate for a human grade,
    /// never record it as given.
    #[serde(default)]
    pub borderline: bool,
}

/// A verdict grade waiting for the daemon reviewer stage to
/// record it: the role, the verdict, the grader, the finding,
/// and the stamp key the grader derived from fresh forge reads
/// contemporaneous with the grade. The stage records it through
/// `record_graded_verdict` on the next cycle; the key is never
/// re-derived by the stage (the pull-request surface carries no
/// request actions, so the daemon cannot re-derive it live) —
/// a moved key refuses the re-recording, and a grade for content
/// that moved is re-graded, never recorded onto the new content.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingGrade {
    #[serde(default)]
    pub role: String,
    #[serde(default)]
    pub verdict: String,
    #[serde(default)]
    pub grader: String,
    #[serde(default)]
    pub finding: VerdictFinding,
    /// The sha256 hex key the verdict binds to (see `obs_stamp_key`
    /// / `gitea_stamp_key`).
    #[serde(default)]
    pub stamp_key: String,
}

/// The outcome of recording a graded verdict: recorded (with
/// whether a record existed), or escalated as borderline (no
/// verdict recorded; the escalation is the durable state).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GradedVerdictOutcome {
    Recorded(bool),
    BorderlineEscalated,
}

/// The cooldown on a self-owned submission (24 hours): a
/// self-filed submission is re-discovered, not handed off, and the
/// reviewer acts on it only after this long. A hotfix record
/// bypasses the cooldown; the cooldown is a timer, not
/// authorization.
pub const COOLDOWN_SECS: u64 = 24 * 60 * 60;

/// One triaged submission.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ReviewRecord {
    /// The pull-request handle: `obs:<id>` or
    /// `gitea:<owner>/<repo>#<number>`.
    pub reference: String,
    /// The instance the handle lives on: the geectl config alias, or
    /// `default`. The handle carries no host, so the instance is part
    /// of the record key — the same ref on two instances is two
    /// records.
    pub instance: String,
    /// The API base the handle lives on (the instance's URL). The
    /// alias is not an identity: an alias rebound to another URL
    /// is another instance, so the URL is persisted with the
    /// record and a rebind resets the record (see `upsert`).
    /// Empty for records written before the URL was stored.
    #[serde(default)]
    pub instance_url: String,
    /// `obs` or `gitea` (the backend the handle came from).
    #[serde(default)]
    pub backend: String,
    #[serde(default)]
    pub title: String,
    #[serde(default)]
    pub author: String,
    /// `open` | `triaged` | `actioned` | `escalated` | `terminal`.
    pub status: String,
    /// The triage tier: empty means unclassified (steps 2-3 set it);
    /// `auto` | `mid` | `human` once classified.
    #[serde(default)]
    pub tier: String,
    /// The signal snapshot (step 2). None until signals are read.
    #[serde(default)]
    pub signal_snapshot: Option<serde_json::Value>,
    /// The ruleset version that produced the tier (step 3). None
    /// until a ruleset exists.
    #[serde(default)]
    pub ruleset_version: Option<String>,
    /// The rule that classified this record (step 3). None until
    /// a rule matches; a record that matched no rule (human tier
    /// by fail-closed default) carries None.
    #[serde(default)]
    pub matched_rule: Option<String>,
    /// The action the ruleset decided for this record (step 3):
    /// `comment` | `request-changes` | `escalate-human` | `hold` |
    /// `accept-trivial`. None until classified. This is the decided
    /// next action, not a posted one — posted actions live in
    /// `action_history` (steps 5-7).
    #[serde(default)]
    pub action: Option<String>,
    /// Why this record was escalated to a human, if it was (step
    /// 4). Persisted on the record, like the update queue's
    /// `escalation_reason`, so triage never depends on a captured
    /// run log. Records without an escalation carry None.
    #[serde(default)]
    pub escalation_reason: Option<String>,
    /// When the record was escalated (epoch seconds, like
    /// `updated_at`). None when never escalated.
    #[serde(default)]
    pub escalated_at: Option<String>,
    /// The exact question for the human (step 4), from the
    /// matching rule. None when never escalated, or when the rule
    /// carries no question.
    #[serde(default)]
    pub escalation_question: Option<String>,
    /// The fingerprint of the snapshot (and ruleset version) the
    /// escalation was raised on (step 4). Classification skips an
    /// escalated record while this still matches the current
    /// snapshot, and re-opens it when the snapshot changes.
    #[serde(default)]
    pub escalation_fingerprint: Option<String>,
    /// The human decision on this item, if a human acted (step
    /// 4): `approved` | `declined` | `dismissed` (dismissed as
    /// not a queue item). A decision moves the record to
    /// `terminal`, so a re-run never re-escalates it.
    #[serde(default)]
    pub human_decision: Option<String>,
    /// When the human decision was recorded (epoch seconds, like
    /// `updated_at`). None when no human has acted.
    #[serde(default)]
    pub human_decision_at: Option<String>,
    /// The human approval read from the server for the follow-up
    /// write (stage 7b): the login that approved on the forge.
    /// None until the follow-up stage reads an approval. This is
    /// the forge approval, not the operator's `--review-decide`:
    /// a CLI decision moves the record to terminal, while a
    /// server approval authorizes the follow-up and the record
    /// stays actionable for it.
    #[serde(default)]
    pub approval_approver: Option<String>,
    /// The server-side review-event id of the approval, from
    /// `ReviewOpinion.event_id` when the backend supplies one
    /// (the Gitea review id; always None on OBS, whose reviews
    /// carry no id). Never invented: this stays None when the
    /// approval carries none, and the stage authorizes on
    /// approver + state + exact-revision binding + fresh snapshot
    /// instead.
    #[serde(default)]
    pub approval_review_id: Option<String>,
    /// The snapshot hash (classification fingerprint) of the exact
    /// reviewed revision the approval was read at. None until the
    /// follow-up stage reads an approval. An approval whose
    /// snapshot does not match the current fingerprint authorizes
    /// nothing: the head moved since the approval.
    #[serde(default)]
    pub approval_snapshot: Option<String>,
    /// The head commit the approval was read at. Must equal the
    /// recorded binding's source commit: the approval binds to
    /// the exact reviewed revision, never to a later head.
    #[serde(default)]
    pub approval_head: Option<String>,
    /// When the approval was given (the review's server
    /// timestamp). Together with the approver, the head, and the
    /// review-event id when one is recorded, this is the
    /// approval's event key.
    #[serde(default)]
    pub approval_at: Option<String>,
    #[serde(default)]
    pub binding: Option<ReviewBinding>,
    /// The recorded review verdict (incoming-review.sh stamp
    /// semantics): `PASS` | `FIXABLE` | `BLOCK`. None until a
    /// verdict is recorded. The verdict is bound by `stamp_key`:
    /// recording re-derives the key from the reviewed content and
    /// refuses a key that moved (see `ReviewQueue::record_verdict`).
    #[serde(default)]
    pub verdict: Option<String>,
    /// Which review this verdict is: `own-change` (binary
    /// PASS/BLOCK) or `contributor` (ternary PASS/FIXABLE/BLOCK).
    /// Empty until a verdict is recorded. The shapes are not
    /// collapsed: an own-change record never carries FIXABLE.
    #[serde(default)]
    pub verdict_role: String,
    /// Who graded this verdict: the OCR run or the review identity
    /// that graded it. Empty until a verdict is recorded. A FIXABLE
    /// verdict is refused when the grader is the submission's
    /// author (see `ReviewQueue::record_verdict`): the grade comes
    /// from the independent OCR or review, never self-graded by
    /// the fixing agent.
    #[serde(default)]
    pub verdict_grader: String,
    /// The sha256 key the verdict is bound to: the canonical-JSON
    /// digest over the reviewed content (see `obs_stamp_key` /
    /// `gitea_stamp_key`). None until a verdict is recorded.
    #[serde(default)]
    pub stamp_key: Option<String>,
    /// The verdict grade waiting for the daemon reviewer stage
    /// to record it (see `PendingGrade`). None when no grade is
    /// staged. A binding change clears it with the verdict: a
    /// grade for content nobody reviewed never records onto the
    /// new binding.
    #[serde(default)]
    pub pending_grade: Option<PendingGrade>,
    /// Whether this record's FIXABLE verdict currently holds the
    /// Factory forward: the target still equals the reviewed
    /// source (an OBS FIXABLE), or always (a PR FIXABLE — see
    /// `fixable_holds`). Only set with a FIXABLE verdict; a record
    /// that holds is exempt from terminal pruning on save, so the
    /// hold outlives the record's terminal state.
    #[serde(default)]
    pub hold: bool,
    /// The forward verdict decided for this record's package
    /// (issue #43): the `ForwardVerdict` spelling (`DUE`,
    /// `HOLD`, `FOREIGN-DECLINED`, ...). None until the submitter
    /// wiring evaluates it. The verdict is submitter input, not
    /// an act: a DUE here files nothing by itself — the submitter
    /// queue files on it, and only with the filing proof (see
    /// `forward::evaluate_forward`).
    #[serde(default)]
    pub forward_verdict: Option<String>,
    /// When the forward verdict was decided (epoch seconds, like
    /// `updated_at`). None until a verdict is recorded.
    #[serde(default)]
    pub forward_decided_at: Option<String>,
    /// Epoch seconds before which the submitter must not retry
    /// filing this record's forward (a failed filing attempt backs
    /// off an hour). None means no backoff: the submitter evaluates
    /// it every cycle.
    #[serde(default)]
    pub submitter_retry_after: Option<String>,
    /// The audit trail for state resets on this record (a binding
    /// change resetting the classification, an alias rebind
    /// dropping the record): `"<epoch>: <what happened>"` entries,
    /// newest last. Empty for records that never reset.
    #[serde(default)]
    pub audit_log: Vec<String>,
    /// The grace periods for the trivial-fix tiers (decided
    /// 2026-11-27). Carried on the record; enforced by step 7.
    #[serde(default)]
    pub grace_periods: GracePeriods,
    /// When the record was last checked against the server (epoch
    /// seconds, like `updated_at`). Empty when never checked.
    #[serde(default)]
    pub last_checked: String,
    /// The assignment lock for this record (the daemon's item
    /// locking, see `crate::queue::ItemLock`): who holds it, since
    /// when, and when it last made progress. None when unassigned.
    /// Records without a `lock` field load with `None`.
    #[serde(default)]
    pub lock: Option<ItemLock>,
    /// The mutating action the lock holder recorded before acting
    /// (see `record_action_intent`): the durable record of a
    /// possibly-landed write. It lives on the record, not on the
    /// lock: unlocking (or a crash that leaves the lock behind)
    /// must never lose the only guard against re-committing the
    /// same follow-up. Only a reconciled action (`record_action`)
    /// or a human handoff (`escalate`) clears it; a binding
    /// change or a classification leaving `accept-trivial` drops
    /// it with the grace it belonged to.
    #[serde(default)]
    pub pending_action_intent: Option<String>,
    /// How many times this record was assigned to a worker.
    /// Survives reclaim: an already-attempted record is
    /// prioritised in the processing schedule. Records without an
    /// `attempts` field load with 0.
    #[serde(default)]
    pub attempts: u32,
    /// True when this submission was filed by freshcrab itself. A
    /// self-filed submission gets a cooldown before the reviewer
    /// acts on it (see `cooldown_until`); re-discovery never
    /// clears it.
    #[serde(default)]
    pub self_filed: bool,
    /// The reviewer must not act on this record before this time
    /// (epoch seconds, like `updated_at`): 24 hours after a
    /// self-filed submission. None when the record was never
    /// self-filed. A hotfix record bypasses the cooldown
    /// (`cooldown_active` is false for hotfix records), but the
    /// time is still recorded.
    #[serde(default)]
    pub cooldown_until: Option<String>,
    /// Whether the cooldown-expiry notification has been sent
    /// for the current cooldown period. The expiry is a
    /// persistent state, not a transition, so the marker is
    /// what makes the notification fire once (see
    /// `notify_cooldown_expired_for`); a new cooldown period
    /// re-arms it (see `record_self_filed`).
    #[serde(default)]
    pub cooldown_expired_notified: bool,
    /// The trivial-fix grace deadline for this record (epoch
    /// seconds, like `updated_at`): the owner has until then to
    /// fix the trivial finding. Nothing consumes the deadline yet
    /// (the follow-up is stage 7b).
    /// None until the Accept stage starts a grace period for an
    /// `accept-trivial` classification. The grace restarts only
    /// when the content fingerprint moves (see
    /// `content_fingerprint`): a review-only change reposts the
    /// comment but never re-seeds the grace.
    #[serde(default)]
    pub grace_until: Option<String>,
    /// Which tier the running grace period belongs to:
    /// `package` (7 days), `project` (3 days), `factory` (1 day).
    /// None until a grace period starts.
    #[serde(default)]
    pub grace_tier: Option<String>,
    /// The content fingerprint (see `content_fingerprint`) the
    /// running grace period was started for. A fingerprint move
    /// re-opens the grace: the record re-classifies and the stage
    /// starts a fresh grace for the new classification instead of
    /// honouring the old one.
    #[serde(default)]
    pub grace_fingerprint: Option<String>,
    /// The time the running grace period started (epoch seconds,
    /// like `grace_until`): the Accept run that seeded the grace.
    /// Stored at `set_grace` time so the approval-freshness gate
    /// reads the seed the grace was seeded with, never one
    /// re-derived from the hand-editable grace periods (see
    /// `grace_started_at`). None until a grace period starts.
    #[serde(default)]
    pub grace_started: Option<String>,
    /// True when this record is a hotfix (an agent-found small fix,
    /// quick commit and forward): it is processed first, ahead of
    /// the normal queue and behind security, and it bypasses the
    /// cooldown on self-owned submissions. Priority is scheduling
    /// only — it never changes authorization, accept, or
    /// direct-commit rules. Membership is the live FIXABLE verdict:
    /// `record_verdict` sets it exactly when the verdict is FIXABLE
    /// (contributor role) and clears it when the verdict leaves
    /// FIXABLE or the stamp key moves. A hotfix sighting sticks:
    /// once true, later sightings never un-hotfix a record (see
    /// `upsert`).
    #[serde(default)]
    pub hotfix: bool,
    /// How many times this record has arrived in the hotfix
    /// queue: every transition into hotfix membership bumps it.
    /// The hotfix-arrived event's fingerprint carries it (see
    /// `NotifyEvent::hotfix_arrived`), so a re-arrival in the
    /// same second as the previous one — `updated_at` is
    /// second-resolution — is still a new occurrence and
    /// notifies again, while a repeat of the same arrival
    /// dedups.
    #[serde(default)]
    pub hotfix_arrivals: u64,
    /// Whether the latest hotfix arrival has been notified.
    /// The arrival is a persistent state, not a transition:
    /// `record_verdict` bumps `hotfix_arrivals` and clears
    /// this on the transition into membership, and the
    /// `notify_hotfix_arrivals` sweep is what sets it — only
    /// when the sink actually records the event. A disabled
    /// sink or a failed save leaves it unset, so the next
    /// sweep retries instead of dropping the arrival. Leaving
    /// hotfix membership does not clear it either way: an
    /// arrival that happened stays pending for the sweep even
    /// when the membership was transient.
    #[serde(default)]
    pub hotfix_arrival_notified: bool,
    #[serde(default)]
    pub action_history: Vec<ReviewAction>,
    pub created_at: String,
    pub updated_at: String,
}

impl ReviewRecord {
    pub fn new(
        reference: &str,
        instance: &str,
        backend: &str,
        title: &str,
        author: &str,
        binding: Option<ReviewBinding>,
    ) -> Self {
        let now = now_iso();
        ReviewRecord {
            reference: reference.to_string(),
            instance: instance.to_string(),
            instance_url: String::new(),
            backend: backend.to_string(),
            title: title.to_string(),
            author: author.to_string(),
            status: "open".to_string(),
            tier: String::new(),
            signal_snapshot: None,
            ruleset_version: None,
            matched_rule: None,
            action: None,
            escalation_reason: None,
            escalated_at: None,
            escalation_question: None,
            escalation_fingerprint: None,
            human_decision: None,
            human_decision_at: None,
            approval_approver: None,
            approval_review_id: None,
            approval_snapshot: None,
            approval_head: None,
            approval_at: None,
            binding,
            verdict: None,
            verdict_role: String::new(),
            verdict_grader: String::new(),
            stamp_key: None,
            pending_grade: None,
            hold: false,
            forward_verdict: None,
            forward_decided_at: None,
            submitter_retry_after: None,
            audit_log: Vec::new(),
            grace_periods: GracePeriods::default(),
            last_checked: now.clone(),
            lock: None,
            pending_action_intent: None,
            attempts: 0,
            self_filed: false,
            cooldown_until: None,
            cooldown_expired_notified: false,
            grace_until: None,
            grace_tier: None,
            grace_fingerprint: None,
            grace_started: None,
            hotfix: false,
            hotfix_arrivals: 0,
            hotfix_arrival_notified: false,
            action_history: Vec::new(),
            created_at: now.clone(),
            updated_at: now,
        }
    }

    /// The record's location in human-readable form: `<instance>
    /// <reference>` (`default obs:42`). The instance is part of
    /// the record key, so the reference alone does not identify
    /// the record; every human-facing rendering of a record uses
    /// this form. The `::`-separated baseline key is a different
    /// format for machine matching, not this one.
    pub(crate) fn location(&self) -> String {
        format!("{} {}", self.instance, self.reference)
    }
}

/// The canonical JSON for a stamp key: sorted keys, compact
/// separators — the skill's `digest()` (`json.dumps(sort_keys=True,
/// separators=(",", ":"))` in `incoming-review.sh`). `serde_json`
/// without the `preserve_order` feature stores objects in a
/// `BTreeMap`, so `to_string` emits sorted keys; the unit test
/// pins that (keys inserted out of order still serialize sorted).
fn canonical_json(value: &serde_json::Value) -> String {
    serde_json::to_string(value).unwrap_or_default()
}

/// One action of an OBS request, as the stamp key covers it
/// (`incoming-review.sh` `derive_obs`): the action type, the
/// source and target attributes (sorted by key in the JSON), and
/// the options as `[tag, text]` pairs in document order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObsStampAction {
    pub action_type: String,
    pub source: BTreeMap<String, String>,
    pub target: BTreeMap<String, String>,
    pub options: Vec<(String, String)>,
}

/// One forge stamp key: sha256 over the canonical JSON of the
/// payload, hex-encoded. The payload construction differs per
/// forge (mirroring `incoming-review.sh` `derive_obs` /
/// `derive_gitea`); the kind tag and the hash-and-hex step are
/// one. The key must stay byte-identical to the skill's vectors
/// (see `stamp_keys_match_skill_vectors`).
fn stamp_key(kind: &str, payload: serde_json::Value) -> String {
    let mut payload = payload;
    if let Some(obj) = payload.as_object_mut() {
        obj.insert("kind".to_string(), serde_json::json!(kind));
    }
    let mut hasher = Sha256::new();
    hasher.update(canonical_json(&payload).as_bytes());
    hasher
        .finalize()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// The OBS stamp key (`incoming-review.sh` `derive_obs`): sha256
/// over canonical JSON of kind, id, creator, actions, source
/// (srcmd5, files with md5s) and target (exists, files with
/// md5s). It does not cover build, findings, description or diff.
///
/// The forge reads that feed it — the source listing's srcmd5 and
/// file md5s at the pinned rev, and the target's file md5s — come
/// from geectl: `ObsClient::list_files` carries the file md5s but
/// drops the listing's srcmd5, so the daemon cannot re-derive the
/// key live until geectl exposes it (tracked as a geectl issue);
/// until then the caller supplies the inputs it already holds.
pub fn obs_stamp_key(
    id: &str,
    creator: &str,
    actions: &[ObsStampAction],
    source_srcmd5: &str,
    source_files: &BTreeMap<String, String>,
    target_exists: bool,
    target_files: &BTreeMap<String, String>,
) -> String {
    let actions: Vec<serde_json::Value> = actions
        .iter()
        .map(|a| {
            serde_json::json!({
                "type": a.action_type,
                "source": a.source,
                "target": a.target,
                "options": a.options.iter().map(|(tag, text)| vec![tag, text]).collect::<Vec<_>>(),
            })
        })
        .collect();
    let payload = serde_json::json!({
        "id": id,
        "creator": creator,
        "actions": actions,
        "source": {"srcmd5": source_srcmd5, "files": source_files},
        "target": {"exists": target_exists, "files": target_files},
    });
    stamp_key("obs", payload)
}

/// The Gitea stamp key (`incoming-review.sh` `derive_gitea`):
/// sha256 over canonical JSON of kind, id, creator, head, base,
/// base ref, merge base, files (path to sha and mode, from the
/// head tree) and base files (path to sha and mode, from the
/// merge-base tree, not the base branch).
///
/// The forge reads that feed it — the head-tree and merge-base-tree
/// file lists — are not re-derived live: the daemon lists no trees
/// itself, so the caller supplies the inputs it already holds.
#[allow(clippy::too_many_arguments)]
pub fn gitea_stamp_key(
    id: &str,
    creator: &str,
    head: &str,
    base: &str,
    base_ref: &str,
    merge_base: &str,
    files: &BTreeMap<String, (String, String)>,
    base_files: &BTreeMap<String, (String, String)>,
) -> String {
    let tree = |map: &BTreeMap<String, (String, String)>| {
        map.iter()
            .map(|(path, (sha, mode))| (path.clone(), serde_json::json!([sha, mode])))
            .collect::<BTreeMap<String, serde_json::Value>>()
    };
    let payload = serde_json::json!({
        "id": id,
        "creator": creator,
        "head": head,
        "base": base,
        "base_ref": base_ref,
        "merge_base": merge_base,
        "files": tree(files),
        "base_files": tree(base_files),
    });
    stamp_key("gitea", payload)
}

/// Whether a FIXABLE stamp still holds the Factory forward
/// (`incoming-review.sh` `holds()`): the target's files, minus
/// `_link`, still equal the stamp's recorded source files. A PR
/// FIXABLE always holds — its hold reads the commit OBS synced,
/// which this function does not check, so it stays. A verdict
/// other than FIXABLE never holds. A target that cannot be read
/// (`None`) holds: the skill's fail-safe is to keep the hold when
/// the comparison cannot be made, never to drop it on an
/// unreadable target.
pub fn fixable_holds(
    backend: &str,
    verdict: Option<&str>,
    target_files_now: Option<&BTreeMap<String, String>>,
    source_files: &BTreeMap<String, String>,
) -> bool {
    if verdict != Some("FIXABLE") {
        return false;
    }
    if backend == "gitea" {
        return true;
    }
    let Some(now) = target_files_now else {
        return true;
    };
    let now: BTreeMap<String, String> = now
        .iter()
        .filter(|(name, _)| name.as_str() != "_link")
        .map(|(name, md5)| (name.clone(), md5.clone()))
        .collect();
    let want: BTreeMap<String, String> = source_files
        .iter()
        .filter(|(name, _)| name.as_str() != "_link")
        .map(|(name, md5)| (name.clone(), md5.clone()))
        .collect();
    now == want
}

/// The signal snapshot (step 2): the confidence signals read for one
/// review record, stored as JSON on the record. Report-only: the
/// snapshot describes the submission; it changes no review state and
/// files nothing. A failed read is never green: the failing signal
/// reads `unknown` and the failure is named in `read_errors`, so the
/// item goes to the human tier (step 3) instead of being silently
/// skipped. Unknown fields default on load, like the record itself.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignalSnapshot {
    /// When the signals were read (epoch seconds, like `updated_at`).
    #[serde(default)]
    pub read_at: String,
    /// The per-run freshness token of the refresh that read this
    /// snapshot (see `refresh_signals`): classification only
    /// trusts a snapshot whose token matches the current run, so
    /// a failed refresh can never hand an old clean snapshot to
    /// the ruleset. Empty for snapshots written before the token
    /// existed.
    #[serde(default)]
    pub freshness: String,
    /// The target repository and branch the signals were read for
    /// (the PR's target at read time): refresh re-checks the watch
    /// scope from these before storing, so a retargeted PR stops
    /// refreshing instead of carrying stale in-scope signals.
    /// Empty for snapshots written before they were recorded.
    #[serde(default)]
    pub target_repository: String,
    #[serde(default)]
    pub target_branch: Option<String>,
    #[serde(default)]
    pub build: BuildSignal,
    #[serde(default)]
    pub review: ReviewSignal,
    #[serde(default)]
    pub diff: DiffSignal,
    #[serde(default)]
    pub author: AuthorSignal,
    #[serde(default)]
    pub package: PackageSignal,
    #[serde(default)]
    pub server: ServerSignal,
    /// Signal reads that failed, in the form `signal: error`.
    #[serde(default)]
    pub read_errors: Vec<String>,
}

impl SignalSnapshot {
    /// A snapshot where every signal is unknown: used when the
    /// record cannot be read at all (its ref does not parse, or the
    /// `show` fails). The failures are named, never silent.
    pub fn unknown(read_errors: Vec<String>) -> Self {
        SignalSnapshot {
            read_at: now_iso(),
            freshness: String::new(),
            target_repository: String::new(),
            target_branch: None,
            build: BuildSignal::unknown(None),
            review: ReviewSignal::unknown(None),
            diff: DiffSignal::unknown(None),
            author: AuthorSignal {
                author: String::new(),
                is_own_filing: None,
                is_package_maintainer: None,
                first_time_submitter: None,
            },
            package: PackageSignal {
                package: String::new(),
                is_excluded: None,
                is_core: None,
                is_security: None,
                cve_ids: Vec::new(),
            },
            server: ServerSignal::unknown(),
            read_errors,
        }
    }
}

/// The build-status signal: the build of the request's current
/// sources, on Tumbleweed and Leap 16, x86_64 and aarch64. `status`
/// is `all_green` | `any_failed` | `building` | `unknown`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BuildSignal {
    #[serde(default = "default_unknown")]
    pub status: String,
    /// The per-cell build codes behind `status`, one per
    /// (repository, arch) cell the signal read.
    #[serde(default)]
    pub cells: Vec<BuildCell>,
    /// The target (devel) package's build status, same vocabulary
    /// as `status`: a failure the devel project already has is not
    /// the submitter's.
    #[serde(default = "default_unknown")]
    pub target_status: String,
    /// Why the target status is `unknown`, when it is: a failed
    /// target read is named here, never silent.
    #[serde(default)]
    pub target_reason: Option<String>,
    /// Why the status is `unknown`, when it is.
    #[serde(default)]
    pub reason: Option<String>,
}

impl BuildSignal {
    pub fn unknown(reason: Option<String>) -> Self {
        BuildSignal {
            status: "unknown".to_string(),
            cells: Vec::new(),
            target_status: "unknown".to_string(),
            target_reason: None,
            reason,
        }
    }
}

impl Default for BuildSignal {
    fn default() -> Self {
        Self::unknown(None)
    }
}

fn default_unknown() -> String {
    "unknown".to_string()
}

/// One (repository, arch) cell of the build-status signal.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BuildCell {
    pub repository: String,
    pub arch: String,
    pub code: String,
    /// True when the cell is marked for re-scheduling: its state
    /// may already be stale, so a `succeeded` here is not green
    /// evidence. False for cells written before the flag existed.
    #[serde(default)]
    pub dirty: bool,
    /// The repository's own state (`published`, `broken`, ...):
    /// a `broken` repository is not green evidence either, even
    /// when the package code still reads `succeeded`. Empty for
    /// cells written before the field existed.
    #[serde(default)]
    pub repository_code: String,
}

/// The review-state signal: the reviews on the submission.
/// `state` is `approved` | `changes_requested` | `asked_pending` |
/// `none` | `unknown`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReviewSignal {
    #[serde(default = "default_unknown")]
    pub state: String,
    /// One entry per review, in server order.
    #[serde(default)]
    pub reviews: Vec<ReviewEntry>,
    /// The head commit the reviews were read at (the PR's source
    /// commit). Recorded for future use; the state does not
    /// re-check it, because no commit is carried on a
    /// review and approvals persist across pushes. None for
    /// snapshots written before the head was recorded.
    #[serde(default)]
    pub head_commit: Option<String>,
    /// Why the state is `unknown`, when it is.
    #[serde(default)]
    pub reason: Option<String>,
}

impl ReviewSignal {
    pub fn unknown(reason: Option<String>) -> Self {
        ReviewSignal {
            state: "unknown".to_string(),
            reviews: Vec::new(),
            head_commit: None,
            reason,
        }
    }
}

impl Default for ReviewSignal {
    fn default() -> Self {
        Self::unknown(None)
    }
}

/// One review on the submission.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReviewEntry {
    pub reviewer: String,
    pub state: String,
    /// When the review was given (the server timestamp, as geectl
    /// reads it). None for snapshots written before the field
    /// existed, or when the server carries none. Together with
    /// the reviewer, the review-event id, and the head commit the
    /// review was read at, this is the approval's event key (see
    /// the approval evidence on the record).
    #[serde(default)]
    pub when: Option<String>,
    /// The server-side review-event id (`ReviewOpinion.event_id`):
    /// the Gitea review id. None on OBS, whose reviews carry no
    /// id, and for snapshots written before the field existed.
    #[serde(default)]
    pub event_id: Option<i64>,
}

/// The diff-scope signal: what the submission changes, parsed from
/// the diff text (git-style or OBS plain text). `version_bump_only`
/// is true only when the diff touches nothing but the spec
/// (version/release lines) and the changelog (a new entry).
/// `trivial_only` is true only when the diff touches nothing but
/// the changelog (`.changes` files), names no CVE, changed no
/// tarball contents, and hit no parse cap.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiffSignal {
    /// The files the diff touches, in diff order.
    #[serde(default)]
    pub files: Vec<String>,
    #[serde(default)]
    pub spec_changed: bool,
    #[serde(default)]
    pub version_bump_only: bool,
    #[serde(default)]
    pub patches_changed: bool,
    /// Files the diff adds.
    #[serde(default)]
    pub new_files: Vec<String>,
    #[serde(default)]
    pub changelog_changed: bool,
    /// The new version, when the diff bumps the spec's `Version:`.
    #[serde(default)]
    pub new_version: Option<String>,
    /// The CVE ids the added changelog lines name.
    #[serde(default)]
    pub cve_ids: Vec<String>,
    /// True when the diff changed tarball contents the parser
    /// skipped uninspected (a `++++++` tarball marker): the
    /// change is not just a version bump, and the skipped files
    /// are recorded here instead of silently dropped. False for
    /// snapshots written before the flag existed.
    #[serde(default)]
    pub tarball_changed: bool,
    /// True when the diff hit a parse cap (lines or files) and
    /// the tail went uninspected: the signal is a lower bound,
    /// never a clean bill. False for snapshots written before
    /// the flag existed.
    #[serde(default)]
    pub truncated: bool,
    /// True when the diff is trivial-only: it touches nothing but
    /// the changelog (`.changes` files), names no CVE, changed no
    /// tarball contents, and hit no parse cap. Derived in
    /// `parse_diff` from the same fields; a truncated diff is
    /// never trivial-only, since the uninspected tail may hold
    /// anything. False for snapshots written before the flag
    /// existed.
    #[serde(default)]
    pub trivial_only: bool,
    /// Why the diff is empty, when it is (the diff could not be read).
    #[serde(default)]
    pub reason: Option<String>,
}

impl DiffSignal {
    pub fn unknown(reason: Option<String>) -> Self {
        DiffSignal {
            files: Vec::new(),
            spec_changed: false,
            version_bump_only: false,
            patches_changed: false,
            new_files: Vec::new(),
            changelog_changed: false,
            new_version: None,
            cve_ids: Vec::new(),
            tarball_changed: false,
            truncated: false,
            trivial_only: false,
            reason,
        }
    }
}

impl Default for DiffSignal {
    fn default() -> Self {
        Self::unknown(None)
    }
}

/// The author-trust signal: the submission author. `is_own_filing`
/// is true for freshcrab's own filings (matched by `sr_id`).
/// `is_package_maintainer` is `Some` on the OBS arm (read via
/// geectl's `ObsClient::maintainers` for the target package) and
/// `None` on Gitea or when the read fails. `first_time_submitter`
/// is `None` (unknown): it needs the author's submission history,
/// which step 2 does not read. The bools are `Option` so a failed
/// read is unknown, never a false claim.
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthorSignal {
    #[serde(default)]
    pub author: String,
    #[serde(default)]
    pub is_own_filing: Option<bool>,
    #[serde(default)]
    pub is_package_maintainer: Option<bool>,
    #[serde(default)]
    pub first_time_submitter: Option<bool>,
}

/// The package-risk signal: the target package. `is_excluded` is
/// true for the config's exclusions (hand-maintained or special
/// packages). `is_core` is `None` (unknown): no core-package list
/// lives in the config. `is_security` is true when the submission
/// names CVE ids. The bools are `Option` so a failed read is
/// unknown, never a false claim.
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackageSignal {
    #[serde(default)]
    pub package: String,
    #[serde(default)]
    pub is_excluded: Option<bool>,
    #[serde(default)]
    pub is_core: Option<bool>,
    #[serde(default)]
    pub is_security: Option<bool>,
    #[serde(default)]
    pub cve_ids: Vec<String>,
}

/// The server-state signal: the submission's state on the server.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServerSignal {
    #[serde(default = "default_unknown")]
    pub status: String,
    #[serde(default)]
    pub draft: bool,
    #[serde(default)]
    pub mergeable: Option<bool>,
}

impl ServerSignal {
    pub fn unknown() -> Self {
        ServerSignal {
            status: "unknown".to_string(),
            draft: false,
            mergeable: None,
        }
    }
}

impl Default for ServerSignal {
    fn default() -> Self {
        Self::unknown()
    }
}

/// Error from review-queue operations.
#[derive(Debug)]
pub struct ReviewQueueError(pub String);

impl std::fmt::Display for ReviewQueueError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "review queue error: {}", self.0)
    }
}

impl std::error::Error for ReviewQueueError {}

/// One record per (instance, ref): keep the most recently updated
/// record for each key (latest `updated_at`, later position wins
/// ties). Order follows first appearance, so a compacted file stays
/// stable. Same convention as `crate::queue::compact`.
pub(crate) fn compact_review_records(records: Vec<ReviewRecord>) -> Vec<ReviewRecord> {
    use std::collections::HashMap;
    let mut best: HashMap<(String, String), usize> = HashMap::new();
    let mut order: Vec<(String, String)> = Vec::new();
    for (i, r) in records.iter().enumerate() {
        let key = (r.instance.clone(), r.reference.clone());
        let ts = r.updated_at.parse::<u64>().unwrap_or(0);
        match best.get(&key) {
            Some(&j) => {
                let prev = records[j].updated_at.parse::<u64>().unwrap_or(0);
                if ts >= prev {
                    best.insert(key, i);
                }
            }
            None => {
                best.insert(key.clone(), i);
                order.push(key);
            }
        }
    }
    order.iter().map(|key| records[best[key]].clone()).collect()
}

/// Repair legacy records on load: a record without a backend gets
/// it inferred from its reference prefix (`obs:` / `gitea:`);
/// a record whose reference names neither backend is dropped
/// with a warning, never carried as an orphan no arm can act on.
/// A grace on a terminal record, or on a record whose action is
/// not `accept-trivial`, is dropped: the follow-up stage only
/// enforces graces on live `accept-trivial` records, and the
/// write path drops the grace when the action leaves
/// `accept-trivial` — a stale or hand-edited file must not
/// carry one forward.
/// A record whose instance or reference contains the baseline
/// separator `::` is dropped the same way: it cannot key a
/// baseline entry (see `baseline_key`), and carrying it would
/// panic the delta watch on every daemon cycle — a stale queue
/// file from before enumeration rejected `::` aliases, or a hand
/// edit, must degrade to a warning, never a crash loop.
pub(crate) fn repair_review_records(records: Vec<ReviewRecord>) -> Vec<ReviewRecord> {
    records
        .into_iter()
        .filter_map(|mut record| {
            if record.instance.contains("::") || record.reference.contains("::") {
                eprintln!(
                    "warning: dropping review record {:?} / {:?} with '::' in instance or reference (cannot key a baseline entry)",
                    record.instance, record.reference
                );
                return None;
            }
            if record.backend.is_empty() {
                if let Some(backend) = record
                    .reference
                    .split_once(':')
                    .map(|(prefix, _)| prefix)
                {
                    match backend {
                        "obs" | "gitea" => record.backend = backend.to_string(),
                        _ => {
                            eprintln!(
                                "warning: dropping review record {:?} with unparsable reference (no backend)",
                                record.reference
                            );
                            return None;
                        }
                    }
                } else {
                    eprintln!(
                        "warning: dropping review record {:?} with unparsable reference (no backend)",
                        record.reference
                    );
                    return None;
                }
            }
            // A grace on a terminal record, or on a record whose
            // action is not accept-trivial, is dead state — and so
            // are the intent and approval that belonged to it:
            // normalize on load so a stale or hand-edited file
            // cannot carry one forward. Inert as stored (the
            // follow-up needs accept-trivial plus a live grace),
            // but a dead record must not keep a live-looking
            // intent or approval.
            if record.status == "terminal"
                || record.action.as_deref() != Some("accept-trivial")
            {
                record.grace_until = None;
                record.grace_tier = None;
                record.grace_fingerprint = None;
                record.grace_started = None;
                record.pending_action_intent = None;
                record.approval_approver = None;
                record.approval_review_id = None;
                record.approval_snapshot = None;
                record.approval_head = None;
                record.approval_at = None;
            }
            Some(record)
        })
        .collect()
}

/// Terminal records older than this are pruned on save: the
/// queue is a working set, not an archive — a terminal record
/// nobody touched for 90 days is gone from the file on the next
/// save (the in-memory queue keeps it until reopened). A record
/// whose FIXABLE verdict still holds the Factory forward is
/// exempt: the hold outlives terminal pruning (see
/// `crate::queue::Queue::save`).
pub(crate) const TERMINAL_RETENTION_DAYS: u64 = 90;

/// The review queue: a view over the review records in the single
/// queue store (`crate::queue::Queue`).
///
/// The records live in the store file (`queue.json`) alongside the
/// updater entries, under the store's lock, saved atomically
/// together — there is no second state file. The view holds a
/// working copy of the records; `save` writes it back into the
/// store and persists the whole file. A view borrows the store
/// mutably, so at most one view is live at a time, and the store
/// is never read in two generations at once.
/// The approval evidence `record_approval` stores (stage 7b):
/// the approver identity, the snapshot hash of the exact reviewed
/// revision, the head commit it was read at, and the review's
/// timestamp. The server-side review-event id comes from the
/// approval's `ReviewOpinion.event_id` when the backend supplies
/// one; None otherwise, never invented.
pub struct ApprovalEvidence<'a> {
    pub approver: &'a str,
    pub review_id: Option<&'a str>,
    pub snapshot: &'a str,
    pub head: Option<&'a str>,
    pub at: Option<&'a str>,
}

pub struct ReviewQueue<'a> {
    store: &'a mut Queue,
    records: Vec<ReviewRecord>,
    /// The position of each record by (instance, reference), so
    /// lookups are indexed instead of a linear scan. Rebuilt on
    /// construction and maintained on every insert/drop; `save`
    /// never mutates `records`, so pruning there cannot stale it.
    index: std::collections::HashMap<(String, String), usize>,
    /// The notification sink: cloned from the store on
    /// construction, so every view over one store notifies from
    /// the same sink (and the same dedup set).
    notifier: Notifier,
}

impl<'a> ReviewQueue<'a> {
    /// Open the review queue over the already-open store: the
    /// records are copied out of the store, and `save` writes them
    /// back. The store holds the lock; the view borrows it until
    /// dropped.
    pub fn new(store: &'a mut Queue) -> Self {
        let notifier = store.notifier().clone();
        let mut queue = ReviewQueue {
            records: store.reviews().to_vec(),
            store,
            index: std::collections::HashMap::new(),
            notifier,
        };
        queue.rebuild_index();
        queue
    }

    /// Open the review queue with an explicit notification sink,
    /// instead of the store's sink. Tests use this to attach a
    /// recording sink without configuring the store.
    pub fn with_notifier(store: &'a mut Queue, notifier: Notifier) -> Self {
        let mut queue = Self::new(store);
        queue.notifier = notifier;
        queue
    }

    /// The notification sink this view records into: the store's
    /// sink, cloned on construction, so every view over one store
    /// flushes the same pending set.
    pub fn notifier(&self) -> &Notifier {
        &self.notifier
    }

    /// Rebuild the (instance, reference) index from `records`.
    fn rebuild_index(&mut self) {
        self.index.clear();
        for (i, record) in self.records.iter().enumerate() {
            self.index
                .insert((record.instance.clone(), record.reference.clone()), i);
        }
    }

    /// The position of the record for (`instance`, `reference`),
    /// or None. The index is the lookup; a record with no index
    /// entry does not exist.
    fn position(&self, instance: &str, reference: &str) -> Option<usize> {
        self.index
            .get(&(instance.to_string(), reference.to_string()))
            .copied()
    }

    /// The record for (`instance`, `reference`), if the queue holds
    /// one. The daemon's ingest uses it to carry the existing
    /// binding into an upsert: upserting with no binding would reset
    /// the classification of a record discovery already bound.
    pub fn record(&self, instance: &str, reference: &str) -> Option<&ReviewRecord> {
        self.position(instance, reference).map(|i| &self.records[i])
    }

    /// Write the records back into the store and save the whole
    /// store file atomically. In dry-run, prints what it WOULD
    /// write and writes nothing. Terminal pruning (records older
    /// than `TERMINAL_RETENTION_DAYS`, except holds) happens in
    /// the store's save, on the written copy only.
    pub fn save(&mut self, dry_run: &DryRun) -> Result<(), ReviewQueueError> {
        *self.store.reviews_mut() = self.records.clone();
        self.store.save(dry_run).map_err(|e| ReviewQueueError(e.0))
    }

    /// Clear the cooldown-expiry marker on the given records, in
    /// this view and in the store behind it. `save` copies the
    /// view's records into the store before writing, so a failed
    /// save leaves the markers in the store's memory: without
    /// this a later stage's successful save would persist markers
    /// for events that were discarded (see
    /// `notify_expired_cooldowns`).
    fn clear_cooldown_expired_notified(&mut self, keys: &[(String, String)]) {
        for (instance, reference) in keys {
            if let Some(i) = self.position(instance, reference) {
                self.records[i].cooldown_expired_notified = false;
            }
        }
        for record in self.store.reviews_mut() {
            if keys.iter().any(|(instance, reference)| {
                *instance == record.instance && *reference == record.reference
            }) {
                record.cooldown_expired_notified = false;
            }
        }
    }

    /// Clear the hotfix-arrival marker on the given records,
    /// in this view and in the store behind it. `save` copies the
    /// view's records into the store before writing, so a failed
    /// save leaves the markers in the store's memory: without
    /// this a later stage's successful save would persist markers
    /// for events that were discarded (see
    /// `notify_hotfix_arrivals`). The arrival count is a sequence
    /// number, not a notification claim, so it needs no rollback:
    /// the unset marker is what makes the sweep retry the arrival.
    fn clear_hotfix_arrival_notified(&mut self, keys: &[(String, String)]) {
        for (instance, reference) in keys {
            if let Some(i) = self.position(instance, reference) {
                self.records[i].hotfix_arrival_notified = false;
            }
        }
        for record in self.store.reviews_mut() {
            if keys.iter().any(|(instance, reference)| {
                *instance == record.instance && *reference == record.reference
            }) {
                record.hotfix_arrival_notified = false;
            }
        }
    }

    /// Clear the pending action intent on the given record, in
    /// this view and in the store behind it. `save` copies the
    /// view's records into the store before writing, so a failed
    /// save leaves the intent in the store's memory: without
    /// this a later stage's successful save would persist an
    /// intent for a write that never happened (see
    /// `follow_up_trivial_on`).
    fn clear_action_intent(&mut self, instance: &str, reference: &str) {
        if let Some(i) = self.position(instance, reference) {
            self.records[i].pending_action_intent = None;
        }
        for record in self.store.reviews_mut() {
            if record.instance == instance && record.reference == reference {
                record.pending_action_intent = None;
            }
        }
    }

    /// Return the record for (`instance`, `reference`), or None.
    pub fn find(&self, instance: &str, reference: &str) -> Option<&ReviewRecord> {
        self.position(instance, reference)
            .and_then(|i| self.records.get(i))
    }

    /// Mutable access to the stored record for (`instance`,
    /// `reference`), for tests that need to construct states no
    /// queue method can produce (an unparsable deadline, a grace
    /// with no fingerprint). Upsert cannot build them: on an
    /// unchanged binding it refreshes server-derived fields only
    /// and never copies grace fields from the handed-in record.
    #[cfg(test)]
    fn record_mut(&mut self, instance: &str, reference: &str) -> Option<&mut ReviewRecord> {
        let i = self.position(instance, reference)?;
        Some(&mut self.records[i])
    }

    /// Insert a record, or refresh the existing one in place.
    /// Returns true when the record is new.
    ///
    /// Discovery never resets triage work: a record that was
    /// triaged, actioned, or escalated keeps its status; only a
    /// terminal record whose ref is open again returns to `open`.
    /// A reopened record leaves hotfix membership behind: its
    /// arrival was never sent — a terminal record never
    /// notifies — so the next FIXABLE verdict is a new arrival.
    /// Leaving it past the deadline consumes the expiry marker
    /// without notifying, like the other exits: the period was
    /// never waited out.
    /// A record handed in with status `terminal` marks the existing
    /// record terminal (the ref left the server). Server-derived
    /// fields (title, author, binding, last_checked) refresh on
    /// every sighting. Two exceptions: a human decision is final
    /// (a human-decided record is never reopened or refreshed),
    /// and a changed binding resets the classification explicitly
    /// (tier, action, rule, ruleset version, snapshot, escalation,
    /// the lock, and the attempt count are cleared, with an audit
    /// event). An alias
    /// rebound to another URL is another instance: the stored
    /// record is dropped and the fresh one inserted instead. The
    /// self-filed cooldown carries across the rebind, so a rebound
    /// alias never skips it. The cooldown-expiry marker carries
    /// with it — consumed without notifying when the dropped
    /// record was hotfix past its deadline — so a rebind never
    /// re-emits an expiry already notified for the period.
    pub fn upsert(&mut self, record: ReviewRecord) -> bool {
        let now = now_iso();
        if let Some(i) = self.position(&record.instance, &record.reference) {
            let stored_url = self.records[i].instance_url.clone();
            // Rebind only on a definite mismatch: an error
            // comparing the URLs keeps the record (with its
            // history and any human decision) instead of
            // dropping it on an unproven difference.
            if !stored_url.is_empty()
                && !record.instance_url.is_empty()
                && matches!(same_api_url(&stored_url, &record.instance_url), Ok(false))
            {
                let self_filed = self.records[i].self_filed;
                let cooldown_until = self.records[i].cooldown_until.clone();
                // The marker carries across — consumed without
                // notifying when the dropped record was hotfix
                // past its deadline: the period was never waited
                // out, so the fresh record must not emit for it.
                let notified = self.records[i].cooldown_expired_notified
                    || (self.records[i].hotfix
                        && Self::cooldown_deadline_passed(
                            &self.records[i],
                            now.parse::<u64>().unwrap_or(0),
                            false,
                        ));
                self.records.remove(i);
                let mut record = record;
                record.self_filed = self_filed;
                record.cooldown_until = cooldown_until;
                record.cooldown_expired_notified = notified;
                record.audit_log.push(format!(
                    "{now}: instance alias rebound from {stored_url} to {}; record reset",
                    record.instance_url
                ));
                if self_filed {
                    record.audit_log.push(format!(
                        "{now}: self-filed cooldown carried across the rebind"
                    ));
                }
                self.records.push(record);
                self.rebuild_index();
                return true;
            }
        }
        match self.position(&record.instance, &record.reference) {
            Some(i) => {
                let existing = &mut self.records[i];
                // A human decision is final: never reopen a
                // human-decided record, and never refresh its
                // triage state — the decision was made on the
                // binding it was recorded for.
                if existing.human_decision.is_some() {
                    existing.last_checked = now.clone();
                    existing.updated_at = now;
                    return false;
                }
                // A changed binding invalidates the
                // classification: reset the tier, the decided
                // action, the matching rule, the ruleset version,
                // the snapshot (it describes the old binding),
                // the escalation, the forward verdict (it was
                // decided for the old content), the lock (it
                // belongs to the old content's worker, not the
                // new binding), and the attempt count (it was
                // earned on the old content), and record the
                // reset as an audit event. A legacy record with
                // no binding that discovery first supplies one
                // for is a change too.
                if existing.binding != record.binding {
                    // A changed binding is a moved key: the stamp
                    // was bound to the old content, so it goes with
                    // the classification — a verdict never survives
                    // onto content nobody reviewed.
                    let had_stamp = existing.stamp_key.is_some();
                    existing.tier = String::new();
                    existing.action = None;
                    existing.matched_rule = None;
                    existing.ruleset_version = None;
                    existing.signal_snapshot = None;
                    existing.escalation_reason = None;
                    existing.escalated_at = None;
                    existing.escalation_question = None;
                    existing.escalation_fingerprint = None;
                    existing.verdict = None;
                    existing.verdict_role = String::new();
                    existing.verdict_grader = String::new();
                    existing.stamp_key = None;
                    // A pending grade was graded for the old
                    // content, so it goes with the verdict: a
                    // grade for content nobody reviewed must
                    // never record onto the new binding.
                    existing.pending_grade = None;
                    // The forward verdict was decided for the old
                    // content, so it goes with the classification:
                    // a DUE decided for content nobody reviewed
                    // must never survive onto the new binding for
                    // the submitter queue to read. The decision
                    // time goes with it.
                    let had_forward_verdict = existing.forward_verdict.is_some();
                    existing.forward_verdict = None;
                    existing.forward_decided_at = None;
                    // The grace was started for the old content's
                    // classification, so it goes with it: a
                    // deadline for content nobody reviewed must
                    // never survive onto the new binding for the
                    // stage-7b enforcer to read.
                    let had_grace = existing.grace_until.is_some()
                        || existing.grace_tier.is_some()
                        || existing.grace_fingerprint.is_some()
                        || existing.grace_started.is_some();
                    existing.grace_until = None;
                    existing.grace_tier = None;
                    existing.grace_fingerprint = None;
                    existing.grace_started = None;
                    // The intent was recorded for the old
                    // binding's write, so it goes with the grace:
                    // it must never escalate a follow-up on the
                    // new binding.
                    existing.pending_action_intent = None;
                    // The approval was read for the old content's
                    // snapshot, so it goes with the grace: an
                    // approval for content nobody reviewed must
                    // never authorize a follow-up on the new
                    // binding.
                    existing.approval_approver = None;
                    existing.approval_review_id = None;
                    existing.approval_snapshot = None;
                    existing.approval_head = None;
                    existing.approval_at = None;
                    existing.hold = false;
                    // The hotfix membership rested on the dropped
                    // verdict, so it goes with it. Leaving it past
                    // the deadline consumes the expiry marker
                    // without notifying: the period was never
                    // waited out.
                    if existing.hotfix
                        && Self::cooldown_deadline_passed(
                            existing,
                            now.parse::<u64>().unwrap_or(0),
                            false,
                        )
                    {
                        existing.cooldown_expired_notified = true;
                    }
                    existing.hotfix = false;
                    existing.status = "open".to_string();
                    let had_lock = existing.lock.is_some();
                    existing.lock = None;
                    existing.attempts = 0;
                    existing
                        .audit_log
                        .push(format!("{now}: binding changed; classification reset"));
                    if had_lock {
                        existing
                            .audit_log
                            .push(format!("{now}: binding changed; lock dropped"));
                    }
                    if had_stamp {
                        existing
                            .audit_log
                            .push(format!("{now}: binding changed; stamp dropped (key moved)"));
                    }
                    if had_forward_verdict {
                        existing.audit_log.push(format!(
                            "{now}: binding changed; forward verdict dropped (decided for the old content)"
                        ));
                    }
                    if had_grace {
                        existing.audit_log.push(format!(
                            "{now}: binding changed; grace dropped (deadline belonged to the old content)"
                        ));
                    }
                }
                // A record without a backend gets it inferred
                // from its reference (a legacy record refreshed
                // in place), like `repair_records` on load.
                if existing.backend.is_empty() {
                    if let Some((prefix, _)) = record.reference.split_once(':') {
                        if prefix == "obs" || prefix == "gitea" {
                            existing.backend = prefix.to_string();
                        }
                    }
                }
                existing.title = record.title;
                existing.author = record.author;
                existing.binding = record.binding;
                if !record.instance_url.is_empty() {
                    existing.instance_url = record.instance_url;
                }
                existing.last_checked = now.clone();
                existing.updated_at = now.clone();
                // A hotfix sighting sticks: once an item is a
                // hotfix, later sightings that do not say so never
                // un-hotfix it. (The cooldown and the self-filed
                // flag are never refreshed here — they are
                // queue-side state, not server-derived.)
                if record.hotfix {
                    existing.hotfix = true;
                }
                // Going terminal or re-opening releases the lock:
                // a dead worker's lock never survives onto the
                // record's next life.
                if record.status == "terminal" {
                    existing.status = "terminal".to_string();
                    existing.lock = None;
                    existing.grace_until = None;
                    existing.grace_tier = None;
                    existing.grace_fingerprint = None;
                    existing.grace_started = None;
                } else if existing.status == "terminal" {
                    existing.status = "open".to_string();
                    existing.lock = None;
                    // A reopened record leaves hotfix membership
                    // behind, so the next FIXABLE verdict is a new
                    // arrival — whether the earlier arrival was
                    // sent (verdict while open) or not (verdict
                    // while terminal, which never notifies). A live
                    // hotfix sighting still sticks (see above).
                    // Leaving it past the deadline consumes the
                    // expiry marker without notifying, like the
                    // other exits: the period was never waited out.
                    if !record.hotfix {
                        if existing.hotfix
                            && Self::cooldown_deadline_passed(
                                existing,
                                now.parse::<u64>().unwrap_or(0),
                                false,
                            )
                        {
                            existing.cooldown_expired_notified = true;
                        }
                        existing.hotfix = false;
                    }
                }
                false
            }
            None => {
                self.records.push(record);
                let i = self.records.len() - 1;
                self.index.insert(
                    (
                        self.records[i].instance.clone(),
                        self.records[i].reference.clone(),
                    ),
                    i,
                );
                true
            }
        }
    }

    /// Mark the record for (`instance`, `reference`) terminal: the
    /// ref left the server. Only the status and the check
    /// timestamps change; the title, author, and binding are kept
    /// (the server no longer serves them). A running grace is
    /// dropped with the record: a terminal record has no live
    /// deadline for any stage to enforce. Returns false when no
    /// such record exists.
    pub fn mark_terminal(&mut self, instance: &str, reference: &str) -> bool {
        let now = now_iso();
        match self.position(instance, reference) {
            Some(i) => {
                let existing = &mut self.records[i];
                existing.status = "terminal".to_string();
                existing.lock = None;
                existing.grace_until = None;
                existing.grace_tier = None;
                existing.grace_fingerprint = None;
                existing.grace_started = None;
                existing.last_checked = now.clone();
                existing.updated_at = now;
                true
            }
            None => false,
        }
    }

    /// Record a fresh signal snapshot on the record for
    /// (`instance`, `reference`): only the snapshot and the check
    /// timestamps change; the status, tier, binding, and action
    /// history are kept. Returns false when no such record exists.
    pub fn set_signal_snapshot(
        &mut self,
        instance: &str,
        reference: &str,
        snapshot: serde_json::Value,
    ) -> bool {
        let now = now_iso();
        match self.position(instance, reference) {
            Some(i) => {
                let existing = &mut self.records[i];
                existing.signal_snapshot = Some(snapshot);
                existing.last_checked = now.clone();
                existing.updated_at = now;
                true
            }
            None => false,
        }
    }

    /// Record a classification on the record for (`instance`,
    /// `reference`): the tier, the decided action, the matching
    /// rule, and the ruleset version that produced them. An `open`
    /// record becomes `triaged`; any other status is kept (an
    /// escalated record is re-classified only after step 4
    /// re-opens it on a server-state change). When the tier
    /// becomes `mid` or `human` — first classification, or a
    /// transition from `auto` (or unclassified) into `mid`/`human`
    /// — the record lands in the human review queue and notifies.
    /// An `auto` verdict notifies nothing: the ruleset handles
    /// it. A record already at `mid`/`human` stays silent on
    /// re-classification.
    /// Returns false when no such record exists.
    pub fn set_classification(
        &mut self,
        instance: &str,
        reference: &str,
        tier: &str,
        action: &str,
        rule: Option<&str>,
        ruleset_version: &str,
    ) -> bool {
        let now = now_iso();
        match self.position(instance, reference) {
            Some(i) => {
                let event = {
                    let existing = &mut self.records[i];
                    let was_human_review = matches!(existing.tier.as_str(), "mid" | "human");
                    existing.tier = tier.to_string();
                    existing.action = Some(action.to_string());
                    existing.matched_rule = rule.map(str::to_string);
                    existing.ruleset_version = Some(ruleset_version.to_string());
                    // A record that leaves `accept-trivial` drops
                    // its grace with the verdict: the deadline was
                    // started for the old classification, and a
                    // stale deadline for content nobody reviewed
                    // must never reach the stage-7b enforcer. A
                    // record re-classified as `accept-trivial`
                    // keeps its grace — the fingerprint check in
                    // the Accept stage restarts it on a move.
                    if action != "accept-trivial"
                        && (existing.grace_until.is_some()
                            || existing.grace_tier.is_some()
                            || existing.grace_fingerprint.is_some()
                            || existing.grace_started.is_some()
                            || existing.pending_action_intent.is_some()
                            || existing.approval_approver.is_some())
                    {
                        existing.grace_until = None;
                        existing.grace_tier = None;
                        existing.grace_fingerprint = None;
                        existing.grace_started = None;
                        existing.pending_action_intent = None;
                        existing.approval_approver = None;
                        existing.approval_review_id = None;
                        existing.approval_snapshot = None;
                        existing.approval_head = None;
                        existing.approval_at = None;
                        existing.audit_log.push(format!(
                            "{now}: classification left accept-trivial; grace dropped"
                        ));
                    }
                    if existing.status == "open" {
                        existing.status = "triaged".to_string();
                    }
                    existing.last_checked = now.clone();
                    existing.updated_at = now;
                    if matches!(tier, "mid" | "human") && !was_human_review {
                        Some(NotifyEvent::review_queue_item(existing))
                    } else {
                        None
                    }
                };
                if let Some(event) = event {
                    self.notifier.notify(&event);
                }
                true
            }
            None => false,
        }
    }

    /// Start the trivial-fix grace period on the record for
    /// (`instance`, `reference`) (step 7): `grace_until` is the
    /// deadline (epoch seconds, as a string, like `updated_at`),
    /// `grace_tier` the tier the grace belongs to, and
    /// `grace_fingerprint` the content fingerprint the
    /// grace was started for. A fingerprint move re-opens the
    /// grace: the Accept stage starts a fresh grace for the new
    /// classification instead of honouring the old one.
    /// `started` is the seed time (epoch seconds, the Accept run
    /// that seeded the grace), stored alongside the deadline so
    /// the approval-freshness gate reads the seed the grace was
    /// seeded with (see `grace_started_at`).
    /// Returns false when no such record exists.
    pub fn set_grace(
        &mut self,
        instance: &str,
        reference: &str,
        grace_until: u64,
        tier: &str,
        fingerprint: &str,
        started: u64,
    ) -> bool {
        let now = now_iso();
        match self.position(instance, reference) {
            Some(i) => {
                let existing = &mut self.records[i];
                existing.grace_until = Some(grace_until.to_string());
                existing.grace_tier = Some(tier.to_string());
                existing.grace_fingerprint = Some(fingerprint.to_string());
                existing.grace_started = Some(started.to_string());
                // A fresh grace starts a fresh cycle: an approval
                // recorded for the old content must not survive
                // onto the new grace for the follow-up stage to
                // read. The evidence is re-recorded from the fresh
                // snapshot when the follow-up acts; the cleared
                // fields are never gating state (see
                // `record_approval`). The grace is cleared, not
                // the approval, once the follow-up lands: the
                // evidence is the audit trail of that write.
                existing.approval_approver = None;
                existing.approval_review_id = None;
                existing.approval_snapshot = None;
                existing.approval_head = None;
                existing.approval_at = None;
                existing.last_checked = now.clone();
                existing.updated_at = now;
                true
            }
            None => false,
        }
    }

    /// Clear the grace on the record for (`instance`, `reference`):
    /// the follow-up landed, so the deadline must not keep the
    /// record a follow-up target. The audit line keeps the
    /// record of when the grace was spent; the follow-up itself
    /// is in the action history. Returns false when no such
    /// record exists.
    pub fn clear_grace(&mut self, instance: &str, reference: &str) -> bool {
        let now = now_iso();
        match self.position(instance, reference) {
            Some(i) => {
                let existing = &mut self.records[i];
                existing.grace_until = None;
                existing.grace_tier = None;
                existing.grace_fingerprint = None;
                existing.grace_started = None;
                existing
                    .audit_log
                    .push(format!("{now}: grace cleared (follow-up landed)"));
                existing.last_checked = now.clone();
                existing.updated_at = now;
                true
            }
            None => false,
        }
    }

    /// Escalate the record for (`instance`, `reference`) to a
    /// human (step 4): status `escalated`, with the reason, the
    /// exact question, and the fingerprint of the snapshot the
    /// escalation was raised on. Returns false when no such
    /// record exists.
    pub fn escalate(
        &mut self,
        instance: &str,
        reference: &str,
        reason: &str,
        question: Option<&str>,
        fingerprint: &str,
    ) -> bool {
        let now = now_iso();
        match self.position(instance, reference) {
            Some(i) => {
                let existing = &mut self.records[i];
                existing.status = "escalated".to_string();
                existing.escalation_reason = Some(reason.to_string());
                existing.escalated_at = Some(now.clone());
                existing.escalation_question = question.map(str::to_string);
                existing.escalation_fingerprint = Some(fingerprint.to_string());
                existing.lock = None;
                // The human owns the record now: the intent is
                // consumed by this handoff, so a later run never
                // re-escalates over it.
                existing.pending_action_intent = None;
                existing.last_checked = now.clone();
                existing.updated_at = now;
                let event = NotifyEvent::blocked_escalated(existing, reason, fingerprint);
                self.notifier.notify(&event);
                true
            }
            None => false,
        }
    }

    /// Clear the escalation on the record for (`instance`,
    /// `reference`) and re-open it (step 4): the server state
    /// changed, so the old escalation no longer describes the
    /// item. The human decision, if one was recorded, is kept.
    /// Returns false when no such record exists.
    pub fn clear_escalation(&mut self, instance: &str, reference: &str) -> bool {
        let now = now_iso();
        match self.position(instance, reference) {
            Some(i) => {
                let existing = &mut self.records[i];
                if existing.status == "escalated" {
                    existing.status = "open".to_string();
                }
                existing.escalation_reason = None;
                existing.escalated_at = None;
                existing.escalation_question = None;
                existing.escalation_fingerprint = None;
                existing.last_checked = now.clone();
                existing.updated_at = now;
                true
            }
            None => false,
        }
    }

    /// Mark the record for (`instance`, `reference`) as filed by
    /// freshcrab itself, and start its 24-hour cooldown: the
    /// reviewer acts on it only after `cooldown_until`. A hotfix
    /// record still gets the cooldown recorded, but
    /// `cooldown_active` is false for it (hotfixes bypass the
    /// cooldown). Returns false when no such record exists. In
    /// dry-run, logs the would-do and changes nothing.
    ///
    /// The filed path: the forward was filed, so the recorded
    /// forward verdict is spent — a DUE left standing would keep
    /// the pipeline gate's stranded-forward signal set for the
    /// whole 24h cooldown and gate new updates for the package.
    /// The verdict is cleared alongside the verdict time; the next
    /// evaluation after the cooldown re-decides from the live
    /// state. A detection (see `record_self_filed_detected`)
    /// never clears it: the verdict was not spent, only observed.
    pub fn record_self_filed(
        &mut self,
        instance: &str,
        reference: &str,
        now: u64,
        dry_run: &DryRun,
    ) -> bool {
        self.record_self_filed_inner(instance, reference, now, dry_run, true)
    }

    /// Mark the record as self-filed from a server-confirmed
    /// detection (refresh): the filing exists on the server, so
    /// the 24h cooldown starts — but the recorded forward verdict
    /// is NOT spent, only observed. Clearing it here would drop a
    /// valid DUE and hide the stranded-forward signal for the
    /// cooldown, letting dispatch file over a stranded update.
    /// Only the filed path (`record_self_filed`) clears it.
    pub fn record_self_filed_detected(
        &mut self,
        instance: &str,
        reference: &str,
        now: u64,
        dry_run: &DryRun,
    ) -> bool {
        self.record_self_filed_inner(instance, reference, now, dry_run, false)
    }

    fn record_self_filed_inner(
        &mut self,
        instance: &str,
        reference: &str,
        now: u64,
        dry_run: &DryRun,
        clear_verdict: bool,
    ) -> bool {
        if !dry_run.allow(&format!("record {reference} as self-filed")) {
            return false;
        }
        let Some(i) = self.position(instance, reference) else {
            return false;
        };
        let record = &mut self.records[i];
        record.self_filed = true;
        if clear_verdict {
            record.forward_verdict = None;
            record.forward_decided_at = None;
        }
        // Saturating: `now` is clock-derived, so overflow needs a
        // clock within a day of u64::MAX; saturating avoids an
        // unchecked addition here.
        record.cooldown_until = Some((now.saturating_add(COOLDOWN_SECS)).to_string());
        // A new cooldown period re-arms the expiry
        // notification: the marker only ever covers the period
        // it was set for.
        record.cooldown_expired_notified = false;
        record.updated_at = now_iso();
        true
    }

    /// True when the reviewer must not act on `record` yet: the
    /// record is self-filed and its cooldown has not expired. A
    /// hotfix record never has an active cooldown (it bypasses it),
    /// and a record that was never self-filed has none either. The
    /// cooldown is a timer, not authorization: a self-authored
    /// submission still requires an independent human approval bound
    /// to the exact reviewed revision, cooldown or no cooldown. An
    /// unreadable cooldown time counts as still active (fail-closed:
    /// the reviewer waits).
    pub fn cooldown_active(record: &ReviewRecord, now: u64) -> bool {
        // The hotfix guard stays here, not in the helper: active
        // is the negation of passed, so the helper's hotfix
        // exclusion would invert into an active cooldown for
        // hotfix records.
        if record.hotfix || !record.self_filed {
            return false;
        }
        record.cooldown_until.is_some() && !Self::cooldown_deadline_passed(record, now, true)
    }

    /// True when the record's cooldown has run out: it was
    /// self-filed, a cooldown was recorded, and `now` is at or past
    /// it. This is the state the cooldown-expired notification
    /// event reads. A hotfix record never counts as expired (its
    /// cooldown never held it back).
    pub fn cooldown_expired(&self, instance: &str, reference: &str, now: u64) -> bool {
        let Some(record) = self.find(instance, reference) else {
            return false;
        };
        Self::cooldown_deadline_passed(record, now, true)
    }

    /// Notify once when the record's cooldown has expired, if
    /// it has not been notified for this cooldown period yet.
    /// The expiry is a persistent state, not a transition, so
    /// the marker (`cooldown_expired_notified`) is what makes
    /// it fire once: without it the event would re-fire on
    /// every sweep — and on every daemon restart, where the
    /// sink's in-memory dedup starts empty — for as long as
    /// the cooldown stayed expired. A new cooldown period
    /// re-arms the marker (see `record_self_filed`). A hotfix
    /// record never notifies: hotfix membership bypasses the
    /// cooldown, so there is no waiting-out to report. A terminal
    /// record never notifies: the ref is gone from the server, so
    /// there is no submission left to report on. A disabled
    /// sink records nothing, so the marker stays unset then:
    /// setting it would lose the event for the period — the sweep
    /// would report it notified while nothing was ever delivered
    /// — and the marker is what makes the event fire once a sink
    /// is configured. Returns true when a notification was
    /// recorded. The caller saves and flushes after (see
    /// `notify_expired_cooldowns`).
    pub fn notify_cooldown_expired_for(
        &mut self,
        instance: &str,
        reference: &str,
        now: u64,
    ) -> bool {
        let Some(i) = self.position(instance, reference) else {
            return false;
        };
        if self.records[i].cooldown_expired_notified
            || !self.cooldown_expired(instance, reference, now)
        {
            return false;
        }
        // A terminal record never notifies: the ref left the
        // server, so there is no submission left to report on.
        if self.records[i].status == "terminal" {
            return false;
        }
        // A disabled sink records nothing: leave the marker
        // unset, or the event would be lost for the period.
        if !self.notifier.enabled() {
            return false;
        }
        let existing = &mut self.records[i];
        let Some(event) = NotifyEvent::cooldown_expired(existing) else {
            return false;
        };
        // The marker is set only when the sink records the
        // event: a dedup hit leaves it unset, so the sweep
        // retries instead of persisting a marker for an event
        // that was never recorded.
        if self.notifier.notify(&event) {
            existing.cooldown_expired_notified = true;
            true
        } else {
            false
        }
    }

    /// Notify once for a hotfix arrival that has not been
    /// notified yet (see `hotfix_arrival_notified`): the record
    /// arrived in the hotfix queue and the sweep has not emitted
    /// it. The arrival is a persistent state, not a transition,
    /// so this re-checks every sweep — a disabled sink records
    /// nothing, so the marker stays unset then and the next
    /// sweep retries; a dedup hit likewise leaves it unset. A
    /// terminal record never notifies. Returns true when a
    /// notification was recorded. The caller saves and flushes
    /// after (see `notify_hotfix_arrivals`).
    pub fn notify_hotfix_arrival_for(&mut self, instance: &str, reference: &str) -> bool {
        let Some(i) = self.position(instance, reference) else {
            return false;
        };
        if self.records[i].hotfix_arrivals == 0
            || self.records[i].hotfix_arrival_notified
            || self.records[i].status == "terminal"
        {
            return false;
        }
        // A disabled sink records nothing: leave the marker
        // unset, or the arrival would be lost for the period.
        if !self.notifier.enabled() {
            return false;
        }
        let existing = &mut self.records[i];
        let event = NotifyEvent::hotfix_arrived(existing);
        // The marker is set only when the sink records the
        // event: a dedup hit leaves it unset, so the sweep
        // retries instead of persisting a marker for an event
        // that was never recorded.
        if self.notifier.notify(&event) {
            existing.hotfix_arrival_notified = true;
            true
        } else {
            false
        }
    }

    /// Take the assignment lock on the record for (`instance`,
    /// `reference`): the daemon assigns the item to one executor.
    /// Same rules as `Queue::lock_entry` (the same executor
    /// re-locking its own lock refreshes progress; a different
    /// executor errors naming the holder; locking bumps the attempt
    /// count). Locking a terminal record is refused: reclaim
    /// never looks at terminal records, so the lock would pin
    /// until the prune. Returns Ok(false) when no such record
    /// exists. In dry-run, logs the would-do and changes nothing
    /// (returns Ok(false): nothing was locked).
    pub fn lock_record(
        &mut self,
        instance: &str,
        reference: &str,
        executor: &str,
        now: u64,
        dry_run: &DryRun,
    ) -> Result<bool, ReviewQueueError> {
        if !dry_run.allow(&format!("lock {reference} for {executor}")) {
            return Ok(false);
        }
        let Some(i) = self.position(instance, reference) else {
            return Ok(false);
        };
        if self.records[i].status == "terminal" {
            return Err(ReviewQueueError(format!(
                "cannot lock {reference}: record is terminal"
            )));
        }
        let record = &mut self.records[i];
        match &mut record.lock {
            Some(lock) if lock.locked_by == executor => {
                lock.heartbeat(now);
            }
            Some(lock) => {
                return Err(ReviewQueueError(format!(
                    "{reference} is already locked by {}",
                    lock.locked_by
                )));
            }
            None => {
                record.lock = Some(ItemLock::new(executor, now));
                record.attempts += 1;
            }
        }
        record.updated_at = now_iso();
        Ok(true)
    }

    /// Report progress on the locked record for (`instance`,
    /// `reference`): refreshes the lock's progress timestamp, so a
    /// long-running worker is never reclaimed while it reports.
    /// Returns false when no such record exists or it holds no lock.
    /// In dry-run, logs the would-do and changes nothing.
    pub fn heartbeat_record(
        &mut self,
        instance: &str,
        reference: &str,
        now: u64,
        dry_run: &DryRun,
    ) -> bool {
        if !dry_run.allow(&format!("heartbeat {reference}")) {
            return false;
        }
        let Some(i) = self.position(instance, reference) else {
            return false;
        };
        match &mut self.records[i].lock {
            Some(lock) => {
                lock.heartbeat(now);
                self.records[i].updated_at = now_iso();
                true
            }
            None => false,
        }
    }

    /// Release the assignment lock on the record for (`instance`,
    /// `reference`). Idempotent: an unlocked record stays unlocked.
    /// A pending action intent survives the unlock: it is the
    /// durable guard against re-committing a possibly-landed
    /// write, cleared only by a reconciled action or an
    /// escalation. Returns false when no such record exists. In
    /// dry-run, logs the would-do and changes nothing.
    pub fn unlock_record(&mut self, instance: &str, reference: &str, dry_run: &DryRun) -> bool {
        if !dry_run.allow(&format!("unlock {reference}")) {
            return false;
        }
        let Some(i) = self.position(instance, reference) else {
            return false;
        };
        self.records[i].lock = None;
        self.records[i].updated_at = now_iso();
        true
    }

    /// Record the mutating action the lock holder is about to take:
    /// the durable action intent reclaim checks before
    /// auto-retrying. The intent lives on the record, not on the
    /// lock: unlocking must never lose the only guard against
    /// re-committing a possibly-landed write. Returns false when
    /// no such record exists or it holds no lock. A record that
    /// already carries an intent keeps it: an intent means a
    /// previous run may already have acted, so overwriting it
    /// would lose the only record of a possibly-landed write.
    /// Callers check `action_intent` first and escalate instead
    /// of re-acting. In dry-run, logs the would-do and changes
    /// nothing.
    pub fn record_action_intent(
        &mut self,
        instance: &str,
        reference: &str,
        intent: &str,
        dry_run: &DryRun,
    ) -> bool {
        if !dry_run.allow(&format!("record action intent for {reference}: {intent}")) {
            return false;
        }
        let Some(i) = self.position(instance, reference) else {
            return false;
        };
        if self.records[i].lock.is_none() {
            return false;
        }
        if self.records[i].pending_action_intent.is_some() {
            return false;
        }
        self.records[i].pending_action_intent = Some(intent.to_string());
        self.records[i].updated_at = now_iso();
        true
    }

    /// The pending action intent on the record, if one was
    /// recorded: the durable record that a previous run may already
    /// have acted (see `record_action_intent`). The follow-up arm
    /// checks this before recording a fresh intent.
    pub fn action_intent(&self, instance: &str, reference: &str) -> Option<String> {
        self.find(instance, reference)
            .and_then(|record| record.pending_action_intent.clone())
    }

    /// Reclaim locks that are old and stale (see
    /// `ItemLock::reclaimable`) on records, mirroring
    /// `Queue::reclaim_stale`: a record with no mutating intent
    /// has its lock cleared (its stage is kept — the next sweep
    /// re-reads signals and re-classifies); a record carrying a
    /// pending action intent is escalated for manual handling
    /// instead — never auto-retried. An intent-carrying record is
    /// parked under the fingerprint of its stored snapshot and
    /// stored ruleset version (see `reclaim_fingerprint`), so the
    /// next classify run sees it as unchanged and keeps it parked;
    /// a changed snapshot or ruleset re-opens it. Terminal records
    /// are never reclaimed. The records are mutated in memory; the
    /// caller saves. Returns what happened (in dry-run the report
    /// is all zeros: nothing was reclaimed, only planned).
    pub fn reclaim_stale_records(&mut self, now: u64, dry_run: &DryRun) -> ReclaimReport {
        let reclaimable: Vec<(String, String, Option<String>, String)> = self
            .records
            .iter()
            .filter(|r| r.status != "terminal")
            .filter_map(|r| {
                r.lock
                    .as_ref()
                    .filter(|lock| lock.reclaimable(now))
                    .map(|_| {
                        (
                            r.instance.clone(),
                            r.reference.clone(),
                            r.pending_action_intent.clone(),
                            Self::reclaim_fingerprint(r),
                        )
                    })
            })
            .collect();
        let mut report = ReclaimReport::default();
        for (instance, reference, intent, fingerprint) in reclaimable {
            match intent {
                Some(intent) => {
                    if dry_run.allow(&format!(
                        "reclaim {reference}: escalate with unreconciled action intent"
                    )) {
                        self.escalate(
                            &instance,
                            &reference,
                            &format!("reclaimed with unreconciled action intent: {intent}"),
                            None,
                            &fingerprint,
                        );
                        report.parked += 1;
                    }
                }
                None => {
                    if dry_run.allow(&format!("reclaim {reference}: requeue")) {
                        if let Some(i) = self.position(&instance, &reference) {
                            self.records[i].lock = None;
                            self.records[i].updated_at = now_iso();
                        }
                        report.requeued += 1;
                    }
                }
            }
        }
        report
    }

    /// The fingerprint a reclaimed record is parked under: the
    /// fingerprint `classify_records` would compute over the stored
    /// snapshot and the stored ruleset version, so the next
    /// classify run sees the parked record as unchanged and keeps
    /// it parked. A record with no stored snapshot is parked under
    /// an empty fingerprint (classify parks snapshot-less records
    /// regardless of it); a record with an unparsable snapshot, or
    /// no stored ruleset version, cannot prove its park, so the
    /// next classify run re-opens it instead.
    fn reclaim_fingerprint(record: &ReviewRecord) -> String {
        match &record.signal_snapshot {
            Some(stored) => match serde_json::from_value::<SignalSnapshot>(stored.clone()) {
                Ok(snapshot) => classification_fingerprint(
                    record.ruleset_version.as_deref().unwrap_or(""),
                    &snapshot,
                    &record.binding,
                ),
                Err(_) => String::new(),
            },
            None => String::new(),
        }
    }

    /// Records the reviewer may act on now, with no overrides
    /// configured (see `actionable_prioritized`).
    pub fn actionable(&self, now: u64) -> Vec<&ReviewRecord> {
        self.actionable_prioritized(&Config::default(), now)
    }

    /// Records the reviewer may act on now: status `open` or
    /// `triaged` (discovered, or classified and awaiting action),
    /// no active cooldown (see `cooldown_active`), ordered by
    /// effective priority, already-attempted records first within
    /// each rank (they are prioritised in the processing
    /// schedule), then file order. The effective priority is the
    /// override for the record's reference, if one is configured,
    /// else the record's own class: a hotfix record is Hotfix, any
    /// other record is Routine — with no overrides configured this
    /// is exactly the hotfix-first order `actionable` gives. An
    /// override can promote or demote a record, like on the queue
    /// side. The daemon core dispatches from this list.
    pub fn actionable_prioritized(&self, config: &Config, now: u64) -> Vec<&ReviewRecord> {
        let mut records: Vec<&ReviewRecord> = self
            .records
            .iter()
            .filter(|r| {
                (r.status == "open" || r.status == "triaged") && !Self::cooldown_active(r, now)
            })
            .collect();
        records.sort_by_key(|r| {
            let default = if r.hotfix {
                Priority::Hotfix
            } else {
                Priority::Routine
            };
            (
                config.effective_priority(&r.reference, default).rank(),
                r.attempts == 0,
            )
        });
        records
    }

    /// Record a human decision on the record for (`instance`,
    /// `reference`) (step 4): `approved` | `declined` |
    /// `dismissed` (dismissed as not a queue item). A decision
    /// moves the record to `terminal`, so a re-run never
    /// re-escalates the same submission. A running grace is
    /// dropped with the record. Returns Ok(false) when
    /// no such record exists, and an error for any other
    /// decision string.
    pub fn record_human_decision(
        &mut self,
        instance: &str,
        reference: &str,
        decision: &str,
    ) -> Result<bool, ReviewQueueError> {
        if !HUMAN_DECISIONS.contains(&decision) {
            return Err(ReviewQueueError(format!(
                "invalid human decision {decision:?} (expected one of {})",
                HUMAN_DECISIONS.join(", ")
            )));
        }
        let now = now_iso();
        match self.position(instance, reference) {
            Some(i) => {
                let existing = &mut self.records[i];
                existing.human_decision = Some(decision.to_string());
                existing.human_decision_at = Some(now.clone());
                existing.status = "terminal".to_string();
                existing.lock = None;
                existing.grace_until = None;
                existing.grace_tier = None;
                existing.grace_fingerprint = None;
                existing.grace_started = None;
                existing.last_checked = now.clone();
                existing.updated_at = now;
                Ok(true)
            }
            None => Ok(false),
        }
    }

    /// Record a human approval read from the server on a review
    /// item (stage 7b): the approver identity, the snapshot hash
    /// of the exact reviewed revision, the head commit it was read
    /// at, and the review's timestamp. The server-side review-
    /// event id, when the approval carries one
    /// (`ReviewOpinion.event_id`); None otherwise, never invented
    /// (see the field doc). The record
    /// stays actionable: the approval authorizes the follow-up
    /// stage, it does not close the item. The caller saves after
    /// recording (the evidence is queue state). Returns false
    /// when the record does not exist.
    pub fn record_approval(
        &mut self,
        instance: &str,
        reference: &str,
        evidence: ApprovalEvidence<'_>,
    ) -> Result<bool, ReviewQueueError> {
        let now = now_iso();
        match self.position(instance, reference) {
            Some(i) => {
                let existing = &mut self.records[i];
                existing.approval_approver = Some(evidence.approver.to_string());
                existing.approval_review_id = evidence.review_id.map(str::to_string);
                existing.approval_snapshot = Some(evidence.snapshot.to_string());
                existing.approval_head = evidence.head.map(str::to_string);
                existing.approval_at = evidence.at.map(str::to_string);
                existing.last_checked = now.clone();
                existing.updated_at = now;
                Ok(true)
            }
            None => Ok(false),
        }
    }

    /// True when the record's cooldown deadline has passed: the
    /// record was self-filed, a cooldown was recorded, and `now`
    /// is at or past it. An unreadable cooldown time counts as
    /// not passed. When `exclude_hotfix` is set, a hotfix record
    /// never counts as passed (its cooldown never held it back);
    /// when clear, the hotfix flag is ignored — the leave-hotfix
    /// call sites already guard on it, and the helper must not
    /// check the flag it is clearing. Used when a record leaves
    /// hotfix membership: the period was never waited out, so the
    /// expiry marker is consumed without notifying (see
    /// `record_verdict`).
    fn cooldown_deadline_passed(record: &ReviewRecord, now: u64, exclude_hotfix: bool) -> bool {
        if !record.self_filed {
            return false;
        }
        if exclude_hotfix && record.hotfix {
            return false;
        }
        record
            .cooldown_until
            .as_ref()
            .is_some_and(|until| until.parse::<u64>().is_ok_and(|t| now >= t))
    }

    /// Record a review verdict on the record for (`instance`,
    /// `reference`): the role, the verdict, the grader that graded
    /// it (the OCR run or the review identity), and the stamp key
    /// re-derived from the reviewed content (see `obs_stamp_key` /
    /// `gitea_stamp_key` — the caller derives it from fresh forge
    /// reads). The two shapes are not collapsed: an own-change
    /// verdict is binary PASS/BLOCK, so FIXABLE is refused there;
    /// a contributor verdict is ternary PASS/FIXABLE/BLOCK. A
    /// FIXABLE verdict sets the hold (see `fixable_holds`) and the
    /// hotfix membership; any other verdict clears both. A FIXABLE
    /// verdict is refused when the grader is the submission's
    /// author: the grade comes from the independent OCR or review,
    /// never self-graded by the fixing agent. The refusal records
    /// nothing — no verdict, no hold, no hotfix membership — and
    /// leaves any earlier verdict in place.
    /// Becoming a hotfix marks the arrival un-notified (see
    /// `hotfix_arrival_notified`); the `notify_hotfix_arrivals`
    /// sweep is what emits it, once per arrival (see
    /// `NotifyEvent::hotfix_arrived`): a repeat FIXABLE verdict
    /// is not a new arrival, but a re-arrival after a PASS is —
    /// even in the same second as the previous arrival. A
    /// terminal record never notifies on becoming a hotfix:
    /// the ref is gone from the server, so there is no
    /// submission left to prioritize — the verdict and the flag
    /// are still recorded, and no arrival is counted for it.
    /// Leaving hotfix membership past the cooldown deadline
    /// consumes the expiry marker without notifying: the period
    /// was never waited out, so there is no waiting-out to
    /// report. Leaving membership does not clear the arrival
    /// marker: an arrival that happened stays pending for the
    /// sweep even when the membership was transient.
    ///
    /// The caller saves after recording (the membership and the
    /// arrival count are queue state); the sweep notifies.
    ///
    /// A key that moved refuses the verdict: when the record
    /// already carries a stamp key and the re-derived key differs,
    /// the old stamp is dropped and an error is returned — a moved
    /// key never re-binds silently (incoming-review.sh: KEY MOVED,
    /// exit 3, earlier stamp deleted). Recording again under the
    /// same key replaces the verdict. Returns Ok(false) when no
    /// such record exists.
    pub fn record_verdict(
        &mut self,
        instance: &str,
        reference: &str,
        role: &str,
        verdict: &str,
        grader: &str,
        key: &str,
    ) -> Result<bool, ReviewQueueError> {
        if !VERDICT_ROLES.contains(&role) {
            return Err(ReviewQueueError(format!(
                "invalid verdict role {role:?} (expected one of {})",
                VERDICT_ROLES.join(", ")
            )));
        }
        if !VERDICTS.contains(&verdict) {
            return Err(ReviewQueueError(format!(
                "invalid verdict {verdict:?} (expected one of {})",
                VERDICTS.join(", ")
            )));
        }
        if role == "own-change" && verdict == "FIXABLE" {
            return Err(ReviewQueueError(
                "an own-change verdict is binary PASS/BLOCK: FIXABLE is a contributor verdict"
                    .to_string(),
            ));
        }
        let now = now_iso();
        match self.position(instance, reference) {
            Some(i) => {
                let existing = &mut self.records[i];
                if verdict == "FIXABLE" && grader == existing.author {
                    return Err(ReviewQueueError(format!(
                        "self-graded FIXABLE refused for {reference} ({instance}): the grader {grader:?} is the submission's author; the grade comes from the independent OCR or review"
                    )));
                }
                if let Some(stored) = &existing.stamp_key {
                    if stored != key {
                        existing.verdict = None;
                        existing.verdict_role = String::new();
                        existing.verdict_grader = String::new();
                        existing.stamp_key = None;
                        existing.hold = false;
                        // The verdict the membership rested on is
                        // gone, so the hotfix flag goes with it.
                        // Leaving it past the deadline consumes
                        // the expiry marker without notifying,
                        // like the normal exit: the period was
                        // never waited out.
                        if existing.hotfix
                            && Self::cooldown_deadline_passed(
                                existing,
                                now.parse::<u64>().unwrap_or(0),
                                false,
                            )
                        {
                            existing.cooldown_expired_notified = true;
                        }
                        existing.hotfix = false;
                        existing
                            .audit_log
                            .push(format!("{now}: stamp key moved; verdict dropped"));
                        existing.last_checked = now.clone();
                        existing.updated_at = now;
                        return Err(ReviewQueueError(format!(
                            "stamp key moved for {reference} ({instance}): the review named a key the content no longer has; re-review what changed"
                        )));
                    }
                }
                existing.verdict = Some(verdict.to_string());
                existing.verdict_role = role.to_string();
                existing.verdict_grader = grader.to_string();
                existing.stamp_key = Some(key.to_string());
                existing.hold = verdict == "FIXABLE";
                // Hotfix membership follows the live verdict
                // exactly, like `hold`: a FIXABLE verdict is an
                // OCR/review-graded low or nit confined to the
                // item under review, with no behaviour change
                // beyond the finding; anything touching secrets,
                // auth, or the secrecy rule is never a hotfix.
                // The record is the hotfix queue's record —
                // processed first and bypassing the cooldown so
                // the finding is quick-fixed and forwarded as
                // priority. A superseding PASS/BLOCK ends the
                // membership.
                let was_hotfix = existing.hotfix;
                existing.hotfix = verdict == "FIXABLE";
                // Leaving hotfix membership past the cooldown
                // deadline consumes the expiry marker without
                // notifying: the period was never waited out, so
                // there is no waiting-out to report.
                if was_hotfix && !existing.hotfix {
                    let now_secs = now.parse::<u64>().unwrap_or(0);
                    if Self::cooldown_deadline_passed(existing, now_secs, false) {
                        existing.cooldown_expired_notified = true;
                    }
                }
                existing.last_checked = now.clone();
                existing.updated_at = now;
                // A hotfix arrival is a persistent state, not
                // a notification: the transition bumps the arrival
                // count and clears the marker, and the
                // `notify_hotfix_arrivals` sweep is what emits it.
                // A repeat FIXABLE verdict is not a new arrival,
                // and a superseding PASS/BLOCK followed by FIXABLE
                // is. A terminal record never notifies: the verdict
                // and the flag are still recorded, but there is no
                // submission left to prioritize — so no arrival is
                // counted for it either. A disabled sink cannot
                // drop the transition: the marker stays unset and
                // the sweep retries. A failed save cannot strand
                // the count: the marker is what gates the retry,
                // and it is only set when the sweep records the
                // event.
                if !was_hotfix && existing.hotfix && existing.status != "terminal" {
                    existing.hotfix_arrivals += 1;
                    existing.hotfix_arrival_notified = false;
                }
                Ok(true)
            }
            None => Ok(false),
        }
    }

    /// Record a graded verdict on the record for (`instance`,
    /// `reference`) through `record_verdict`: the grade bundle
    /// (`PendingGrade` — the role, the verdict, the grader, the
    /// finding behind it, and the stamp key the grader derived
    /// from fresh forge reads contemporaneous with the grade).
    /// The producer's checks
    /// live here, not in the caller: a FIXABLE verdict needs a
    /// grade (`low` | `nit`); a FIXABLE whose finding touches
    /// secrets, auth, or the secrecy rule is refused and records
    /// nothing; a borderline FIXABLE is escalated to the human
    /// reviewer for the grade (see `escalate`) and records no
    /// verdict — the grade that lands is the one a human or the
    /// independent OCR gave, never the fixing agent's own call.
    /// The `escalation_fingerprint` is the classification
    /// fingerprint of the record's current snapshot (see
    /// `classification_fingerprint`): the escalation parks the
    /// record until the server state changes, like any step-4
    /// escalation. Returns `Recorded(false)` when no such record
    /// exists, `BorderlineEscalated` when the finding escalated.
    /// The caller saves after recording, like `record_verdict`.
    pub fn record_graded_verdict(
        &mut self,
        instance: &str,
        reference: &str,
        grade: &PendingGrade,
        escalation_fingerprint: &str,
    ) -> Result<GradedVerdictOutcome, ReviewQueueError> {
        if grade.verdict == "FIXABLE" {
            if !VERDICT_GRADES.contains(&grade.finding.grade.as_str()) {
                return Err(ReviewQueueError(format!(
                    "FIXABLE needs a grade (expected one of {}); got {:?}",
                    VERDICT_GRADES.join(", "),
                    grade.finding.grade
                )));
            }
            if grade.finding.touches_secrets {
                return Err(ReviewQueueError(format!(
                    "FIXABLE refused for {reference} ({instance}): the finding touches secrets; anything touching secrets, auth, or the secrecy rule is never a hotfix"
                )));
            }
            if grade.finding.touches_auth {
                return Err(ReviewQueueError(format!(
                    "FIXABLE refused for {reference} ({instance}): the finding touches auth; anything touching secrets, auth, or the secrecy rule is never a hotfix"
                )));
            }
            if grade.finding.touches_secrecy {
                return Err(ReviewQueueError(format!(
                    "FIXABLE refused for {reference} ({instance}): the finding touches the secrecy rule; anything touching secrets, auth, or the secrecy rule is never a hotfix"
                )));
            }
            if grade.finding.borderline {
                if self.position(instance, reference).is_none() {
                    return Ok(GradedVerdictOutcome::Recorded(false));
                }
                let question = format!(
                    "Grade this {}: is it a FIXABLE low/nit, or does it need a different verdict?",
                    grade.finding.grade
                );
                self.escalate(
                    instance,
                    reference,
                    "borderline FIXABLE grade needs a human grade",
                    Some(&question),
                    escalation_fingerprint,
                );
                return Ok(GradedVerdictOutcome::BorderlineEscalated);
            }
        } else if grade.finding.borderline {
            return Err(ReviewQueueError(
                "borderline applies to a FIXABLE grade only".to_string(),
            ));
        }
        Ok(GradedVerdictOutcome::Recorded(self.record_verdict(
            instance,
            reference,
            &grade.role,
            &grade.verdict,
            &grade.grader,
            &grade.stamp_key,
        )?))
    }

    /// Stage a verdict grade on the record for (`instance`,
    /// `reference`) for the daemon reviewer stage to record on
    /// the next cycle (see `PendingGrade`): the role, the
    /// verdict, the grader, the finding, and the stamp key the
    /// grader derived from fresh forge reads. Shape only — the
    /// semantic checks (exclusions, borderline, self-grading,
    /// moved key) run in the stage through
    /// `record_graded_verdict`, when the record is there to
    /// check them against. A staged grade replaces any earlier
    /// staged grade for the record: the latest grade is the one
    /// the stage records. Returns false when no such record
    /// exists. The caller saves after staging.
    pub fn stage_pending_grade(
        &mut self,
        instance: &str,
        reference: &str,
        grade: PendingGrade,
    ) -> Result<bool, ReviewQueueError> {
        if !VERDICT_ROLES.contains(&grade.role.as_str()) {
            return Err(ReviewQueueError(format!(
                "invalid verdict role {:?} (expected one of {})",
                grade.role,
                VERDICT_ROLES.join(", ")
            )));
        }
        if !VERDICTS.contains(&grade.verdict.as_str()) {
            return Err(ReviewQueueError(format!(
                "invalid verdict {:?} (expected one of {})",
                grade.verdict,
                VERDICTS.join(", ")
            )));
        }
        if grade.grader.is_empty() {
            return Err(ReviewQueueError(
                "grader is required: the grade comes from the independent OCR or review"
                    .to_string(),
            ));
        }
        if grade.verdict == "FIXABLE" {
            if !VERDICT_GRADES.contains(&grade.finding.grade.as_str()) {
                return Err(ReviewQueueError(format!(
                    "FIXABLE needs a grade (expected one of {}); got {:?}",
                    VERDICT_GRADES.join(", "),
                    grade.finding.grade
                )));
            }
        } else {
            if !grade.finding.grade.is_empty() {
                return Err(ReviewQueueError(
                    "grade applies to a FIXABLE verdict only".to_string(),
                ));
            }
            if grade.finding.touches_secrets
                || grade.finding.touches_auth
                || grade.finding.touches_secrecy
            {
                return Err(ReviewQueueError(
                    "exclusion flags apply to a FIXABLE finding only".to_string(),
                ));
            }
            if grade.finding.borderline {
                return Err(ReviewQueueError(
                    "borderline applies to a FIXABLE grade only".to_string(),
                ));
            }
        }
        if grade.stamp_key.len() != 64
            || !grade
                .stamp_key
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err(ReviewQueueError(
                "invalid stamp key: expected 64 lowercase hex characters".to_string(),
            ));
        }
        let now = now_iso();
        match self.position(instance, reference) {
            Some(i) => {
                let existing = &mut self.records[i];
                existing.pending_grade = Some(grade);
                existing
                    .audit_log
                    .push(format!("{now}: pending grade staged"));
                existing.last_checked = now.clone();
                existing.updated_at = now;
                Ok(true)
            }
            None => Ok(false),
        }
    }

    /// Clear the staged grade on the record for (`instance`,
    /// `reference`), recording why in the audit log. Returns
    /// false when no such record exists.
    pub fn clear_pending_grade(&mut self, instance: &str, reference: &str, audit: &str) -> bool {
        let now = now_iso();
        match self.position(instance, reference) {
            Some(i) => {
                let existing = &mut self.records[i];
                existing.pending_grade = None;
                existing.audit_log.push(format!("{now}: {audit}"));
                existing.last_checked = now.clone();
                existing.updated_at = now;
                true
            }
            None => false,
        }
    }

    /// Record the submitter's retry backoff for (`instance`,
    /// `reference`): no filing retry before `until` (epoch seconds).
    /// Returns false when no such record exists.
    pub fn set_submitter_retry_after(
        &mut self,
        instance: &str,
        reference: &str,
        until: &str,
    ) -> bool {
        match self.position(instance, reference) {
            Some(i) => {
                self.records[i].submitter_retry_after = Some(until.to_string());
                self.records[i].updated_at = now_iso();
                true
            }
            None => false,
        }
    }

    /// Record the forward verdict decided for a review item
    /// (issue #43): the `ForwardDecision` from
    /// `forward::evaluate_forward`, stored as its spelling with
    /// the decision time. The verdict is submitter input, not an
    /// act: recording files nothing, and a recorded DUE is never
    /// acted on without a fresh evaluation — the submitter queue
    /// re-evaluates from the live state before filing. The caller
    /// saves after recording (the verdict is queue state).
    /// Returns false when no such record exists.
    pub fn record_forward_verdict(
        &mut self,
        instance: &str,
        reference: &str,
        decision: &ForwardDecision,
    ) -> bool {
        let now = now_iso();
        match self.position(instance, reference) {
            Some(i) => {
                let existing = &mut self.records[i];
                existing.forward_verdict = Some(decision.verdict.as_str().to_string());
                existing.forward_decided_at = Some(now.clone());
                existing.last_checked = now.clone();
                existing.updated_at = now;
                true
            }
            None => false,
        }
    }

    /// Record a posted action on the record for (`instance`,
    /// `reference`) (step 5): the action name (`comment`,
    /// `request-changes`), the server-side id it produced, and
    /// the fingerprint of the snapshot it was raised on. The
    /// record becomes `actioned` and the lock is released: the
    /// action is recorded, so a later reclaim must not park it as
    /// unreconciled intent. Returns false when no such record
    /// exists.
    pub fn record_action(
        &mut self,
        instance: &str,
        reference: &str,
        action: &str,
        id: &str,
        fingerprint: &str,
    ) -> bool {
        let now = now_iso();
        match self.position(instance, reference) {
            Some(i) => {
                let existing = &mut self.records[i];
                existing.action_history.push(ReviewAction {
                    action: action.to_string(),
                    id: id.to_string(),
                    at: now.clone(),
                    fingerprint: fingerprint.to_string(),
                });
                existing.status = "actioned".to_string();
                existing.lock = None;
                // The action landed and is in the history: the
                // intent it was recorded under is reconciled, so
                // a later run never escalates over it.
                existing.pending_action_intent = None;
                existing.last_checked = now.clone();
                existing.updated_at = now;
                true
            }
            None => false,
        }
    }

    /// True when the record for (`instance`, `reference`) already
    /// carries an action named `action` raised on `fingerprint`
    /// (step 5): a re-run skips it instead of acting again.
    /// False when no such record exists.
    pub fn action_recorded(
        &self,
        instance: &str,
        reference: &str,
        action: &str,
        fingerprint: &str,
    ) -> bool {
        self.find(instance, reference).is_some_and(|record| {
            record
                .action_history
                .iter()
                .any(|a| a.action == action && a.fingerprint == fingerprint)
        })
    }

    /// The records, in file order.
    pub fn entries(&self) -> &[ReviewRecord] {
        &self.records
    }
}

/// One of freshcrab's own filings, from a queue entry's `sr_id`,
/// keyed by the instance it was filed to. An OBS id is never an
/// identity on its own — the same number on another OBS instance
/// is another request entirely — and a Gitea number is never an
/// identity without its repo, so discovery only treats a request
/// as freshcrab's own when its identity AND its instance match.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OwnFiling {
    /// An OBS submit request: the filing instance URL and the id.
    Obs { filing_url: String, id: u64 },
    /// A Gitea pull request: the instance URL and the repo/number.
    Gitea {
        instance_url: String,
        owner: String,
        repo: String,
        number: u64,
    },
}

impl OwnFiling {
    /// Whether this own filing is `reference` on the instance at
    /// `instance_url`: the OBS arm compares id and instance, the
    /// Gitea arm compares owner/repo/number and instance.
    pub fn matches(&self, reference: &PullRequestRef, instance_url: &str) -> bool {
        match self {
            OwnFiling::Obs { filing_url, id } => match reference {
                PullRequestRef::Obs(ref_id) => {
                    *id == *ref_id && same_api_url(filing_url, instance_url).unwrap_or(false)
                }
                PullRequestRef::Gitea { .. } => false,
            },
            OwnFiling::Gitea {
                instance_url: filing_instance_url,
                owner,
                repo,
                number,
            } => match reference {
                PullRequestRef::Gitea {
                    owner: ref_owner,
                    repo: ref_repo,
                    number: ref_number,
                } => {
                    owner == ref_owner
                        && repo == ref_repo
                        && number == ref_number
                        && same_api_url(filing_instance_url, instance_url).unwrap_or(false)
                }
                PullRequestRef::Obs(_) => false,
            },
        }
    }
}

/// The filings freshcrab filed, from the update queue entries
/// (their `sr_id`), each keyed by the instance it was filed to.
/// `filing_url` is the effective OBS URL (the pipeline files to
/// one OBS); `gitea_url` is the maintenance Gitea instance URL
/// ("" when no Gitea client is configured — the Gitea arm then
/// stays unavailable, and an own Gitea filing keyed to "" matches
/// nothing, as an own OBS filing keyed to an unknown URL would).
/// An `sr_id` is parsed as a bare OBS number (the form the worker
/// stores, and the form the base stored), or as geectl's
/// backend-neutral handle (`obs:<id>`, `gitea:<owner>/<repo>#<n>`,
/// parsed by geectl's own `PullRequestRef` parser); anything else
/// is ignored.
pub fn own_filings(entries: &[QueueEntry], filing_url: &str, gitea_url: &str) -> Vec<OwnFiling> {
    entries
        .iter()
        .filter_map(|e| e.sr_id.as_deref())
        .filter_map(|s| {
            if let Ok(id) = s.parse::<u64>() {
                Some(OwnFiling::Obs {
                    filing_url: filing_url.to_string(),
                    id,
                })
            } else {
                match s.parse::<PullRequestRef>() {
                    Ok(PullRequestRef::Obs(id)) => Some(OwnFiling::Obs {
                        filing_url: filing_url.to_string(),
                        id,
                    }),
                    Ok(PullRequestRef::Gitea {
                        owner,
                        repo,
                        number,
                    }) => Some(OwnFiling::Gitea {
                        instance_url: gitea_url.to_string(),
                        owner,
                        repo,
                        number,
                    }),
                    Err(_) => None,
                }
            }
        })
        .collect()
}

/// The OBS URL the update pipeline files submit requests to.
/// That is always the production API base: the pipeline builds
/// its `ObsClient` with no base override (`ObsClient::new` /
/// `with_credentials` hardcode `OBS_API_BASE`), so a custom
/// `obs_url` in the geectl config is NOT where the pipeline
/// files — keying filings, or the filing alias, by the configured
/// URL points them at the wrong instance while the SRs land on
/// production, and the gate then scopes to the wrong alias.
/// Used to key freshcrab's own filings by filing instance (see
/// `own_filings`).
pub fn effective_obs_url() -> Result<String, GeectlError> {
    Ok(OBS_API_BASE.to_string())
}

/// One scannable instance: a geectl config instance (alias + URL)
/// with the credentials that resolved for it, per backend. An
/// instance is scannable on a backend when credentials resolve for
/// it there; the backends are independent — one instance can be an
/// OBS instance, a Gitea instance, or (when both credential sets
/// resolve) both, and each arm fails closed on its own when it hits
/// the wrong service. A backend whose credential set is
/// misconfigured carries its error here so the skipped arm is
/// named in the report, never silently dropped.
#[derive(Debug, Clone)]
pub struct Instance {
    /// The geectl config alias, or `default` for the effective
    /// `obs_url` / `gitea_url`.
    pub alias: String,
    /// The API base (OBS) or host (Gitea).
    pub url: String,
    pub obs_credentials: Option<Credentials>,
    pub gitea_credentials: Option<Credentials>,
    /// A real credential misconfiguration for the OBS arm (a
    /// half-configured pair, both credential types set, an
    /// unreadable file). None when the arm has no credentials, or
    /// when the resolver refused only because the default
    /// instance's credentials are never forwarded here.
    pub obs_error: Option<String>,
    /// The same, for the Gitea arm.
    pub gitea_error: Option<String>,
}

/// The outcome of enumerating instances: the scannable ones plus
/// the ones that could not be scanned, each with its reason. An
/// unscannable instance is skipped, never silently dropped: it is
/// named in the discovery report.
#[derive(Debug, Default, Clone)]
pub struct InstanceScan {
    pub instances: Vec<Instance>,
    /// (alias, reason) for each instance with no usable credentials
    /// on either backend, or a misconfigured credential set.
    pub unscannable: Vec<(String, String)>,
}

/// Enumerate the configured instances from the geectl config file
/// (`[instances]` plus the effective `obs_url` / `gitea_url`).
/// A missing config file is an empty config: only the two defaults.
pub fn enumerate_instances() -> Result<InstanceScan, GeectlError> {
    let file_config = geectl_config::load_config()?;
    let effective = geectl_config::effective_config(&file_config)?;
    let obs_default = effective.config.obs_url.as_deref().unwrap_or(OBS_API_BASE);
    let gitea_default = effective
        .config
        .gitea_url
        .as_deref()
        .unwrap_or(geectl_config::DEFAULT_GITEA_URL);
    Ok(enumerate_instances_with(
        &file_config,
        obs_default,
        gitea_default,
        &|url| EnvObsAuth::credentials_for_url(url, obs_default, &file_config.instances),
        &|url| EnvGiteaAuth::credentials_for_url(url, gitea_default, &file_config.instances),
    ))
}

/// Enumerate instances with injectable credential resolvers, so
/// tests control the environment without touching process env vars.
/// `resolve_obs` / `resolve_gitea` resolve credentials for a URL
/// the way `EnvObsAuth::credentials_for_url` /
/// `EnvGiteaAuth::credentials_for_url` do: `Ok(Credentials::None)`
/// when nothing is configured, `Ok` with real credentials when the
/// instance is scannable on that backend, `Err` when the credential
/// set is misconfigured.
/// True when a credential error is a real misconfiguration worth
/// surfacing. Geectl refuses to forward the default instance's
/// credentials to another URL ("never forwarded to another
/// instance") — that is expected safety behaviour for the other
/// backend on every URL, not a misconfiguration, so it stays
/// silent. Any other credential error (a half-configured pair,
/// both credential types set, an unreadable token file) names
/// something to fix.
fn is_credential_misconfiguration(message: &str) -> bool {
    !message.contains("never forwarded to another instance")
}

pub fn enumerate_instances_with(
    file_config: &geectl_config::Config,
    obs_default: &str,
    gitea_default: &str,
    resolve_obs: &dyn Fn(&str) -> Result<Credentials, GeectlError>,
    resolve_gitea: &dyn Fn(&str) -> Result<Credentials, GeectlError>,
) -> InstanceScan {
    // Candidates: every named alias, then the two effective
    // defaults. Aliases come first so a named alias wins the
    // dedup when its URL is also a default.
    let mut candidates: Vec<(String, String)> = file_config
        .instances
        .iter()
        .map(|(alias, url)| (alias.clone(), url.clone()))
        .collect();
    candidates.push(("default".to_string(), obs_default.to_string()));
    candidates.push(("default".to_string(), gitea_default.to_string()));
    // Dedup by URL: one URL is one instance, whatever alias names
    // it. A URL that cannot be compared is kept as its own entry;
    // the client construction fails closed on it later.
    let mut unique: Vec<(String, String)> = Vec::new();
    for (alias, url) in candidates {
        let duplicate = unique
            .iter()
            .any(|(_, kept)| same_api_url(&url, kept).unwrap_or(false));
        if !duplicate {
            unique.push((alias, url));
        }
    }
    let mut scan = InstanceScan::default();
    for (alias, url) in unique {
        // An alias containing "::" is unusable: the submission
        // baseline keys join instance and reference with "::", so
        // such an alias would misparse in `baseline_instance` /
        // `baseline_display` and attribute entries to the wrong
        // instance. The instance is unscannable, never silently
        // miskeyed.
        if alias.contains("::") {
            scan.unscannable.push((
                alias,
                "instance alias contains '::', which the submission-baseline key separator reserves"
                    .to_string(),
            ));
            continue;
        }
        let mut reasons: Vec<String> = Vec::new();
        let mut obs_error: Option<String> = None;
        let obs_credentials = match resolve_obs(&url) {
            Ok(Credentials::None) => None,
            Ok(creds) => Some(creds),
            Err(e) => {
                let message = e.to_string();
                // A never-forwarded refusal is expected safety
                // behaviour, not a reason the instance is
                // unscannable: it stays out of the reasons so the
                // fallback "no credentials configured" message is
                // used instead.
                if is_credential_misconfiguration(&message) {
                    reasons.push(format!("OBS credentials unusable: {message}"));
                    obs_error = Some(message);
                }
                None
            }
        };
        let mut gitea_error: Option<String> = None;
        let gitea_credentials = match resolve_gitea(&url) {
            Ok(Credentials::None) => None,
            Ok(creds) => Some(creds),
            Err(e) => {
                let message = e.to_string();
                if is_credential_misconfiguration(&message) {
                    reasons.push(format!("Gitea token unusable: {message}"));
                    gitea_error = Some(message);
                }
                None
            }
        };
        if obs_credentials.is_none() && gitea_credentials.is_none() {
            if reasons.is_empty() {
                reasons.push(
                    "no OBS credentials and no Gitea token configured for this instance"
                        .to_string(),
                );
            }
            scan.unscannable.push((alias, reasons.join("; ")));
        } else {
            scan.instances.push(Instance {
                alias,
                url,
                obs_credentials,
                gitea_credentials,
                obs_error,
                gitea_error,
            });
        }
    }
    scan
}

/// The pull-request reads discovery and the signal readers need, as
/// a trait so tests inject a fake. Production passes
/// `PullRequestClient`.
pub trait PullRequestSource {
    fn search(&self, query: &PullRequestSearch) -> Result<Vec<PullRequestSummary>, GeectlError>;
    fn show(&self, reference: &PullRequestRef) -> Result<PullRequest, GeectlError>;
    /// The unified diff of the pull request (plain text, not XML).
    fn diff(&self, reference: &PullRequestRef) -> Result<String, GeectlError>;
    /// The build-results matrix for `package` in `project`
    /// (all repositories and architectures). The caller filters to
    /// the repositories and architectures the signal needs.
    fn build_results(&self, project: &str, package: &str) -> Result<BuildResults, GeectlError>;
    /// The maintainers of `package` in `project`, as `(name, role)`
    /// pairs (persons and groups flattened).
    fn maintainers(&self, project: &str, package: &str) -> Result<Vec<NamedRole>, GeectlError>;
    /// Post a comment on the pull request (step 5), through
    /// geectl's `PullRequestClient::comment`. Returns the created
    /// comment, or `None` in dry-run.
    fn comment(
        &self,
        reference: &PullRequestRef,
        body: &str,
        dry_run: &geectl::obs::DryRun,
    ) -> Result<Option<ReviewComment>, GeectlError>;
    /// List the comments on the pull request, oldest first (step
    /// 5), through geectl's `PullRequestClient::comments`.
    fn comments(&self, reference: &PullRequestRef) -> Result<Vec<ReviewComment>, GeectlError>;
    /// Request changes on the pull request (step 6), through
    /// geectl's `PullRequestClient::request_changes`. This is a
    /// review-level act: on OBS it declines the review asked of
    /// the acting user, never the request itself — declining the
    /// request is the PR-level act and stays human-only. `message`
    /// is the review text; `commit` pins the review to that head
    /// on a Gitea ref (refused on OBS) and is re-checked against
    /// the live head inside geectl. Returns the recorded review
    /// opinion, or `None` in dry-run.
    fn request_changes(
        &self,
        reference: &PullRequestRef,
        message: Option<&str>,
        commit: Option<&str>,
        dry_run: &geectl::obs::DryRun,
    ) -> Result<Option<ReviewOpinion>, GeectlError>;
    /// The raw OBS submit request for an OBS id, through geectl's
    /// `ObsClient::show_request` — the full action list, not the
    /// unified first-action view. The signal readers fail closed
    /// on a request with anything but exactly one supported
    /// submit action (see `read_signals`).
    fn obs_request(&self, id: u64) -> Result<Request, GeectlError>;
    /// The Gitea token owner, through geectl's
    /// `GiteaClient::whoami` — the acting identity for the Gitea
    /// arm. The OBS arm has no such read: its acting identity is
    /// the Basic username of the instance's OBS credentials.
    fn whoami(&self) -> Result<GiteaUser, GeectlError>;
    /// Whether `login` is a member of Gitea team `team_id`,
    /// through geectl's `GiteaClient::team_member_get`. A
    /// non-member answers `Ok(false)` (geectl reads the 404 as
    /// `NotFound`); any other failure is an error and the caller
    /// fails closed.
    fn is_team_member(&self, team_id: i64, login: &str) -> Result<bool, GeectlError>;
    /// The member logins of OBS group `group`, through geectl's
    /// `ObsClient::group_members`. The caller checks whether the
    /// acting login is in the list; a failed read is an error
    /// and the caller fails closed.
    fn group_members(&self, group: &str) -> Result<Vec<String>, GeectlError>;
}

impl<'a> PullRequestSource for PullRequestClient<'a> {
    fn search(&self, query: &PullRequestSearch) -> Result<Vec<PullRequestSummary>, GeectlError> {
        // Skipped read-back items are dropped: a pull request
        // deleted mid-search is marked terminal by the record
        // re-check, and a skipped arm errors inside the search.
        PullRequestClient::search(self, query).map(|result| result.summaries)
    }

    fn show(&self, reference: &PullRequestRef) -> Result<PullRequest, GeectlError> {
        PullRequestClient::show(self, reference)
    }

    fn diff(&self, reference: &PullRequestRef) -> Result<String, GeectlError> {
        PullRequestClient::diff(self, reference, false)
    }

    fn build_results(&self, project: &str, package: &str) -> Result<BuildResults, GeectlError> {
        let obs = self.obs().ok_or_else(|| {
            GeectlError::new(
                ErrorKind::InvalidInput,
                "build results need the OBS arm: this client has no OBS backend",
            )
        })?;
        obs.results(
            project,
            &ResultsQuery {
                package: Some(package.to_string()),
                ..ResultsQuery::default()
            },
        )
    }

    fn maintainers(&self, project: &str, package: &str) -> Result<Vec<NamedRole>, GeectlError> {
        let obs = self.obs().ok_or_else(|| {
            GeectlError::new(
                ErrorKind::InvalidInput,
                "maintainers need the OBS arm: this client has no OBS backend",
            )
        })?;
        obs.maintainers(project, package)
    }

    fn comment(
        &self,
        reference: &PullRequestRef,
        body: &str,
        dry_run: &geectl::obs::DryRun,
    ) -> Result<Option<ReviewComment>, GeectlError> {
        PullRequestClient::comment(self, reference, body, None, dry_run)
    }

    fn comments(&self, reference: &PullRequestRef) -> Result<Vec<ReviewComment>, GeectlError> {
        PullRequestClient::comments(self, reference)
    }

    fn request_changes(
        &self,
        reference: &PullRequestRef,
        message: Option<&str>,
        commit: Option<&str>,
        dry_run: &geectl::obs::DryRun,
    ) -> Result<Option<ReviewOpinion>, GeectlError> {
        PullRequestClient::request_changes(self, reference, None, message, commit, dry_run)
    }

    fn obs_request(&self, id: u64) -> Result<Request, GeectlError> {
        let obs = self.obs().ok_or_else(|| {
            GeectlError::new(
                ErrorKind::InvalidInput,
                "the raw OBS request needs the OBS arm: this client has no OBS backend",
            )
        })?;
        obs.show_request(&id.to_string())
    }

    fn whoami(&self) -> Result<GiteaUser, GeectlError> {
        let gitea = self.gitea().ok_or_else(|| {
            GeectlError::new(
                ErrorKind::InvalidInput,
                "the Gitea token owner needs the Gitea arm: this client has no Gitea backend",
            )
        })?;
        gitea.whoami()
    }

    fn is_team_member(&self, team_id: i64, login: &str) -> Result<bool, GeectlError> {
        let gitea = self.gitea().ok_or_else(|| {
            GeectlError::new(
                ErrorKind::InvalidInput,
                "the team membership read needs the Gitea arm: this client has no Gitea backend",
            )
        })?;
        match gitea.team_member_get(team_id, login) {
            Ok(_) => Ok(true),
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(false),
            Err(e) => Err(e),
        }
    }

    fn group_members(&self, group: &str) -> Result<Vec<String>, GeectlError> {
        let obs = self.obs().ok_or_else(|| {
            GeectlError::new(
                ErrorKind::InvalidInput,
                "the group membership read needs the OBS arm: this client has no OBS backend",
            )
        })?;
        obs.group_members(group)
    }
}

/// The outcome of scanning one instance on one backend.
#[derive(Debug, Default)]
pub struct InstanceReport {
    pub alias: String,
    pub url: String,
    pub backend: String,
    /// Summaries the search returned.
    pub searched: usize,
    /// Summaries that passed the watch-scope filter.
    pub in_scope: usize,
    pub new_records: usize,
    pub updated_records: usize,
    pub terminal_marked: usize,
    /// Results whose target could not be read (a Gitea `show`
    /// failed), so scope could not be decided: skipped, fail-closed.
    pub unresolved: usize,
    /// The search itself failed: no records from this arm.
    pub error: Option<String>,
    /// The arm was skipped before any search ran (a misconfigured
    /// credential set): the error names the skipped arm, not a
    /// search failure.
    pub skipped: bool,
}

/// The outcome of a discovery run across all instances.
#[derive(Debug, Default)]
pub struct DiscoveryReport {
    pub instances: Vec<InstanceReport>,
    pub unscannable: Vec<(String, String)>,
    pub discovered: usize,
    pub new_records: usize,
    pub updated_records: usize,
    pub terminal_marked: usize,
    pub unresolved: usize,
}

/// Warn about an unreadable wait on a review record: names the
/// record, the field, and the value, plus the clear-backoff remedy
/// when the record is addressable by package (its binding names a
/// target package). A record with no package binding — no binding
/// at all, or a project-only target — names the record and field
/// only: no clear-backoff invocation can address it, and the
/// warning says so instead of promising a remedy that does not
/// exist. The wait still holds (fail-closed); this only surfaces it.
pub(crate) fn warn_unreadable_wait(record: &ReviewRecord, field: &str, value: Option<&str>) {
    let package = record
        .binding
        .as_ref()
        .and_then(|binding| target_package(&binding.target_repository));
    match package {
        Some(package) => eprintln!(
            "warning: {field} unreadable for {}: {:?}; waiting (fail-closed), clear with freshcrab --live clear-backoff --package {package}",
            record.location(),
            value.unwrap_or_default()
        ),
        None => eprintln!(
            "warning: {field} unreadable for {}: {:?}; waiting (fail-closed); this record names no package, so clear-backoff cannot address it",
            record.location(),
            value.unwrap_or_default()
        ),
    }
}

/// The target package of a pull request, if the target names one:
/// the part after the last `/` in the target repository
/// (`project/package` on OBS, `owner/repo` on Gitea). None when the
/// target names no package (a project-only OBS action).
pub(crate) fn target_package(repository: &str) -> Option<&str> {
    repository
        .rsplit_once('/')
        .map(|(_, package)| package)
        .filter(|package| !package.is_empty())
}

/// True when the target is a maintenance request: the OBS target
/// project carries `:Update` or `:Maintenance` as a full segment
/// (`openSUSE:Leap:15.6:Update`, `openSUSE:Maintenance:1234`).
/// A segment that merely starts with those words
/// (`home:alice:UpdateTools`) is not a maintenance request.
/// Maintenance requests follow other rules and are never queue
/// items.
pub(crate) fn is_maintenance_target(repository: &str) -> bool {
    let project = repository.split('/').next().unwrap_or(repository);
    project
        .split(':')
        .any(|segment| segment == "Update" || segment == "Maintenance")
}

/// True when the target is a Leap pool pull request: the Gitea
/// target branch starts with `pool/`. Pool PRs follow other rules.
fn is_pool_target(branch: &Option<String>) -> bool {
    branch.as_deref().is_some_and(|b| b.starts_with("pool/"))
}

/// True when a submission is in the watch scope: its target
/// repository is watched (qualified: the whole `project/package`
/// or `owner/repo`, never a bare package name), or it is one of
/// freshcrab's own filings (by filing instance and filing id).
/// The maintenance and pool exclusions always win.
/// `instance_url` is the URL of the instance being scanned: an own
/// filing matches only on the instance it was filed to.
fn in_scope(
    target_repository: &str,
    target_branch: &Option<String>,
    reference: &PullRequestRef,
    config: &Config,
    own_filings: &[OwnFiling],
    instance_url: &str,
) -> bool {
    if is_pool_target(target_branch) {
        return false;
    }
    if is_maintenance_target(target_repository) {
        return false;
    }
    if config.watched_repository(target_repository) {
        return true;
    }
    if own_filings
        .iter()
        .any(|f| f.matches(reference, instance_url))
    {
        return true;
    }
    false
}

/// A discovered submission, with its endpoints resolved: the OBS
/// summary carries them; a Gitea global-search summary does not, so
/// the endpoints come from a `show`.
struct DiscoveredItem {
    reference: PullRequestRef,
    title: String,
    author: String,
    source_repository: String,
    source_commit: Option<String>,
    target_repository: String,
    target_commit: Option<String>,
    target_branch: Option<String>,
}

/// Scan one instance on one backend: search open submissions,
/// resolve each result's target, filter to the watch scope, upsert
/// the records, and re-check the records this search did not
/// return. Returns the per-instance report.
pub fn discover_on(
    source: &dyn PullRequestSource,
    backend: PullRequestBackend,
    instance: &Instance,
    config: &Config,
    own_filings: &[OwnFiling],
    queue: &mut ReviewQueue,
    _dry_run: &DryRun,
) -> InstanceReport {
    let instance_alias = &instance.alias;
    let mut report = InstanceReport {
        alias: instance_alias.to_string(),
        backend: backend.as_str().to_string(),
        ..InstanceReport::default()
    };
    let query = PullRequestSearch {
        backend: Some(backend),
        states: vec![PullRequestStatus::Open],
        ..PullRequestSearch::default()
    };
    let summaries = match source.search(&query) {
        Ok(summaries) => summaries,
        Err(e) => {
            report.error = Some(e.to_string());
            return report;
        }
    };
    report.searched = summaries.len();
    let mut seen: HashSet<String> = HashSet::new();
    // Refs the search returned but that are out of scope: they are
    // not upserted, but they are still live refs, so the re-check
    // below still asks the server about them — a ref that later
    // merges or declines is marked terminal instead of staying open
    // forever because it stopped being in scope.
    let mut out_of_scope_seen: HashSet<String> = HashSet::new();
    for summary in &summaries {
        // Resolve the endpoints. The OBS summary carries them; the
        // Gitea global search does not, so read the PR.
        let item = match backend {
            PullRequestBackend::Obs => DiscoveredItem {
                reference: summary.reference.clone(),
                title: summary.title.clone(),
                author: summary.author.clone(),
                source_repository: summary.source.repository.clone(),
                source_commit: summary.source.commit.clone(),
                target_repository: summary.target.repository.clone(),
                target_commit: summary.target.commit.clone(),
                target_branch: summary.target.branch.clone(),
            },
            PullRequestBackend::Gitea => match source.show(&summary.reference) {
                Ok(pr) => DiscoveredItem {
                    reference: pr.reference.clone(),
                    title: pr.title.clone(),
                    author: pr.author.clone(),
                    source_repository: pr.source.repository.clone(),
                    source_commit: pr.source.commit.clone(),
                    target_repository: pr.target.repository.clone(),
                    target_commit: pr.target.commit.clone(),
                    target_branch: pr.target.branch.clone(),
                },
                Err(e) => {
                    // The target cannot be read, so scope cannot be
                    // decided: skip the item, fail-closed, and say so.
                    report.unresolved += 1;
                    eprintln!(
                        "warning: cannot read {} on {}: {e}; skipping (scope undecidable)",
                        summary.reference, instance_alias
                    );
                    continue;
                }
            },
        };
        seen.insert(item.reference.to_string());
        if !in_scope(
            &item.target_repository,
            &item.target_branch,
            &item.reference,
            config,
            own_filings,
            &instance.url,
        ) {
            out_of_scope_seen.insert(item.reference.to_string());
            continue;
        }
        report.in_scope += 1;
        let mut record = ReviewRecord::new(
            &item.reference.to_string(),
            instance_alias,
            backend.as_str(),
            &item.title,
            &item.author,
            Some(ReviewBinding {
                source_repository: item.source_repository,
                source_commit: item.source_commit,
                target_repository: item.target_repository,
                target_commit: item.target_commit,
            }),
        );
        record.instance_url = instance.url.clone();
        if queue.upsert(record) {
            report.new_records += 1;
        } else {
            report.updated_records += 1;
        }
    }
    // Re-check the records this search did not return, plus the
    // records it returned out of scope: a record whose ref left the
    // server (merged, declined, superseded, deleted) is marked
    // terminal from the server state, never deleted locally. A
    // failed re-check leaves the record as it is — a failed read
    // never marks anything terminal. An out-of-scope ref is only
    // ever terminal-marked, never refreshed: its title and binding
    // are not rewritten, whether the search returned it or omitted
    // it.
    let recheck: Vec<String> = queue
        .entries()
        .iter()
        .filter(|r| {
            r.instance.as_str() == instance_alias
                && r.backend == backend.as_str()
                && r.status != "terminal"
                && (!seen.contains(&r.reference) || out_of_scope_seen.contains(&r.reference))
        })
        .map(|r| r.reference.clone())
        .collect();
    for reference in recheck {
        let parsed: PullRequestRef = match reference.parse() {
            Ok(parsed) => parsed,
            Err(e) => {
                eprintln!(
                    "warning: cannot parse stored review ref {reference:?} on {instance_alias}: {e}; leaving it as is"
                );
                continue;
            }
        };
        match source.show(&parsed) {
            Ok(pr) => {
                if pr.status == PullRequestStatus::Open {
                    // Still open. Refresh it in place only when it
                    // is in scope — an out-of-scope ref (whether
                    // the search returned it or omitted it) is left
                    // untouched; only its terminal state is tracked.
                    if !in_scope(
                        &pr.target.repository,
                        &pr.target.branch,
                        &pr.reference,
                        config,
                        own_filings,
                        &instance.url,
                    ) {
                        continue;
                    }
                    let mut record = ReviewRecord::new(
                        &pr.reference.to_string(),
                        instance_alias,
                        backend.as_str(),
                        &pr.title,
                        &pr.author,
                        Some(ReviewBinding {
                            source_repository: pr.source.repository.clone(),
                            source_commit: pr.source.commit.clone(),
                            target_repository: pr.target.repository.clone(),
                            target_commit: pr.target.commit.clone(),
                        }),
                    );
                    record.instance_url = instance.url.clone();
                    if !queue.upsert(record) {
                        report.updated_records += 1;
                    }
                } else {
                    // Merged, declined, or otherwise no longer open:
                    // mark terminal, keeping the stored title and
                    // binding (the same as the NotFound arm below).
                    if queue.mark_terminal(instance_alias, &reference) {
                        report.terminal_marked += 1;
                    }
                }
            }
            Err(e) if e.kind() == ErrorKind::NotFound => {
                // The ref left the server: mark terminal, keeping
                // the stored title and binding (the server no
                // longer serves them).
                if queue.mark_terminal(instance_alias, &reference) {
                    report.terminal_marked += 1;
                }
            }
            Err(e) => {
                eprintln!(
                    "warning: cannot re-check {reference} on {instance_alias}: {e}; leaving it as is"
                );
            }
        }
    }
    report
}

/// Run discovery across all configured instances: enumerate, search
/// each scannable instance on each backend it has credentials for,
/// filter to the watch scope, upsert records, re-check records the
/// searches did not return, and save the review queue
/// (DryRun-guarded). Report-only: no posts, no review-state
/// changes, no filings. A failed search on one instance is recorded
/// on that instance and the run continues with the rest; a failure
/// to enumerate instances or to open/save the queue is returned to
/// the caller (main logs it and continues — the review queue is
/// sidecar state and must not break the update pipeline).
pub fn discover(
    config: &Config,
    own_filings: &[OwnFiling],
    http: &dyn geectl::http::HttpClient,
    queue: &mut Queue,
    dry_run: &DryRun,
) -> Result<DiscoveryReport, ReviewQueueError> {
    // A bare package name scopes nothing in the review queue:
    // scope needs a qualified `project/package` (OBS) or
    // `owner/repo` (Gitea). Warn once when the configured
    // packages carry no qualified entry, instead of silently
    // watching nothing.
    if !config.packages.is_empty() && !config.packages.iter().any(|p| p.contains('/')) {
        eprintln!(
            "warning: review queue packages {:?} carry no qualified project/package or owner/repo entry; the queue watches nothing",
            config.packages
        );
    }
    let mut queue = ReviewQueue::new(queue);
    let scan = enumerate_instances()
        .map_err(|e| ReviewQueueError(format!("cannot enumerate geectl instances: {e}")))?;
    discover_with_scan(config, own_filings, http, &mut queue, dry_run, scan)
}

/// Run discovery over an already-enumerated scan, so tests drive
/// the per-arm report construction (including skipped arms) without
/// touching the real geectl config or environment. The queue is
/// opened by the caller, before enumeration, so the lock is held
/// and the error precedence match `discover`'s original order.
/// A per-arm report: the fields discovery and refresh share, so
/// one driver runs the instance/arm loop for both.
trait ArmReport: Default {
    /// A report for an arm that could not run: the client build
    /// failed, or the arm was skipped (a misconfigured credential
    /// set). `error` names the failure; `skipped` marks the arm
    /// skipped before any work ran.
    fn failed(alias: String, url: String, backend: String, error: String, skipped: bool) -> Self;
    /// The API base the arm ran against (set by the driver after
    /// the per-arm work returns, which does not know it).
    fn set_url(&mut self, url: String);
}

impl ArmReport for InstanceReport {
    fn failed(alias: String, url: String, backend: String, error: String, skipped: bool) -> Self {
        InstanceReport {
            alias,
            url,
            backend,
            error: Some(error),
            skipped,
            ..InstanceReport::default()
        }
    }

    fn set_url(&mut self, url: String) {
        self.url = url;
    }
}

impl ArmReport for SignalInstanceReport {
    fn failed(alias: String, url: String, backend: String, error: String, skipped: bool) -> Self {
        SignalInstanceReport {
            alias,
            url,
            backend,
            error: Some(error),
            skipped,
            ..SignalInstanceReport::default()
        }
    }

    fn set_url(&mut self, url: String) {
        self.url = url;
    }
}

/// The summary a driver run produces: the per-arm reports plus
/// the per-arm totals.
trait ArmSummary<R: ArmReport>: Default {
    fn set_unscannable(&mut self, unscannable: Vec<(String, String)>);
    fn push_instance(&mut self, report: R);
    fn accumulate(&mut self, report: &R);
}

impl ArmSummary<InstanceReport> for DiscoveryReport {
    fn set_unscannable(&mut self, unscannable: Vec<(String, String)>) {
        self.unscannable = unscannable;
    }

    fn push_instance(&mut self, report: InstanceReport) {
        self.instances.push(report);
    }

    fn accumulate(&mut self, report: &InstanceReport) {
        self.discovered += report.in_scope;
        self.new_records += report.new_records;
        self.updated_records += report.updated_records;
        self.terminal_marked += report.terminal_marked;
        self.unresolved += report.unresolved;
    }
}

impl ArmSummary<SignalInstanceReport> for SignalReport {
    fn set_unscannable(&mut self, unscannable: Vec<(String, String)>) {
        self.unscannable = unscannable;
    }

    fn push_instance(&mut self, report: SignalInstanceReport) {
        self.instances.push(report);
    }

    fn accumulate(&mut self, report: &SignalInstanceReport) {
        self.refreshed += report.refreshed;
        self.failed += report.failed;
        self.skipped_out_of_scope += report.skipped_out_of_scope;
    }
}

/// The per-arm clients for one instance (issue #40): the OBS
/// and Gitea clients from whatever arms have credentials,
/// mirroring `run_arms`. An arm without credentials yields None —
/// its leg reads UNKNOWN from the search error, never "nothing
/// pending". A client that fails to build logs loudly and yields
/// None, so the caller still sees the other arm. A struct, not a
/// 4-tuple: two trailing `Option<String>` errors invite reading one
/// as the other (an OBS error taken for a Gitea one).
pub(crate) struct InstanceClients<'a> {
    /// The OBS client, when the instance carries OBS credentials
    /// and the client built.
    pub obs: Option<ObsClient<'a>>,
    /// The Gitea client, when the instance carries Gitea
    /// credentials and the client built.
    pub gitea: Option<GiteaClient<'a>>,
    /// The OBS client build error, when credentials were present
    /// but no client could be built.
    pub obs_error: Option<String>,
    /// The Gitea client build error, when credentials were present
    /// but no client could be built.
    pub gitea_error: Option<String>,
}

/// Build the OBS and Gitea clients for an instance. A client that
/// fails to build is None, and the build error is returned alongside
/// (not just logged): the status view warns in the view itself when
/// credentials are present but no client could be built, so a bad
/// instance URL never renders as a bare `0 row(s)` with no warning.
pub(crate) fn instance_clients<'a>(
    http: &'a dyn geectl::http::HttpClient,
    instance: &Instance,
) -> InstanceClients<'a> {
    let (obs, obs_error) = match &instance.obs_credentials {
        Some(creds) => {
            match ObsClient::with_base_and_credentials(http, &instance.url, creds.clone()) {
                Ok(obs) => (Some(obs), None),
                Err(e) => {
                    eprintln!(
                        "instance {}: obs client failed: {}",
                        strip_newlines(&instance.alias),
                        strip_newlines(&e.to_string())
                    );
                    (None, Some(e.to_string()))
                }
            }
        }
        None => (None, None),
    };
    let (gitea, gitea_error) = match &instance.gitea_credentials {
        Some(creds) => match GiteaClient::with_base(http, &instance.url, creds.clone()) {
            Ok(gitea) => (Some(gitea), None),
            Err(e) => {
                eprintln!(
                    "instance {}: gitea client failed: {}",
                    strip_newlines(&instance.alias),
                    strip_newlines(&e.to_string())
                );
                (None, Some(e.to_string()))
            }
        },
        None => (None, None),
    };
    InstanceClients {
        obs,
        gitea,
        obs_error,
        gitea_error,
    }
}

/// Run one per-arm function over every instance arm: build the
/// client for the arm (or record the arm skipped/failed), run the
/// work, and fold the per-arm report into the summary. Shared by
/// discovery and signal refresh so the instance/arm loop lives in
/// one place.
fn run_arms<R, S>(
    http: &dyn geectl::http::HttpClient,
    scan: InstanceScan,
    config: &Config,
    own_filings: &[OwnFiling],
    queue: &mut ReviewQueue,
    dry_run: &DryRun,
    work: impl Fn(
        &dyn PullRequestSource,
        PullRequestBackend,
        &Instance,
        &Config,
        &[OwnFiling],
        &mut ReviewQueue,
        &DryRun,
    ) -> R,
) -> Result<S, ReviewQueueError>
where
    R: ArmReport,
    S: ArmSummary<R>,
{
    let InstanceScan {
        instances,
        unscannable,
    } = scan;
    let mut summary = S::default();
    summary.set_unscannable(unscannable);
    for instance in &instances {
        for backend in [PullRequestBackend::Obs, PullRequestBackend::Gitea] {
            let (credentials, credential_error) = match backend {
                PullRequestBackend::Obs => {
                    (instance.obs_credentials.clone(), instance.obs_error.clone())
                }
                PullRequestBackend::Gitea => (
                    instance.gitea_credentials.clone(),
                    instance.gitea_error.clone(),
                ),
            };
            let Some(creds) = credentials else {
                // No credentials for this arm. A real
                // misconfiguration is named in the report so the
                // skipped arm is never silent; the expected
                // "never forwarded" refusal carries no error and
                // stays silent.
                if let Some(error) = credential_error {
                    summary.push_instance(R::failed(
                        instance.alias.clone(),
                        instance.url.clone(),
                        backend.as_str().to_string(),
                        error,
                        true,
                    ));
                }
                continue;
            };
            let mut instance_report = match backend {
                PullRequestBackend::Obs => {
                    match ObsClient::with_base_and_credentials(http, &instance.url, creds) {
                        Ok(obs) => {
                            let client = PullRequestClient::new(Some(&obs), None);
                            work(
                                &client,
                                backend,
                                instance,
                                config,
                                own_filings,
                                queue,
                                dry_run,
                            )
                        }
                        Err(e) => R::failed(
                            instance.alias.clone(),
                            instance.url.clone(),
                            backend.as_str().to_string(),
                            e.to_string(),
                            false,
                        ),
                    }
                }
                PullRequestBackend::Gitea => {
                    match GiteaClient::with_base(http, &instance.url, creds) {
                        Ok(gitea) => {
                            let client = PullRequestClient::new(None, Some(&gitea));
                            work(
                                &client,
                                backend,
                                instance,
                                config,
                                own_filings,
                                queue,
                                dry_run,
                            )
                        }
                        Err(e) => R::failed(
                            instance.alias.clone(),
                            instance.url.clone(),
                            backend.as_str().to_string(),
                            e.to_string(),
                            false,
                        ),
                    }
                }
            };
            instance_report.set_url(instance.url.clone());
            summary.accumulate(&instance_report);
            summary.push_instance(instance_report);
        }
    }
    if let Err(e) = queue.save(dry_run) {
        // The save failed: drop the notifications the stage
        // recorded — the pending set is shared across views of
        // the store, so without the drop the next stage's
        // successful save and flush would send them for state
        // that never landed.
        queue.notifier().discard_pending();
        return Err(e);
    }
    // The save succeeded: send the notifications the stage
    // recorded (a failed save means nothing was sent, so no
    // notification goes out for state that did not land).
    queue.notifier().flush(dry_run);
    Ok(summary)
}

fn discover_with_scan(
    config: &Config,
    own_filings: &[OwnFiling],
    http: &dyn geectl::http::HttpClient,
    queue: &mut ReviewQueue,
    dry_run: &DryRun,
    scan: InstanceScan,
) -> Result<DiscoveryReport, ReviewQueueError> {
    run_arms(http, scan, config, own_filings, queue, dry_run, discover_on)
}

/// The outcome of a signal-refresh run across all instances.
#[derive(Debug, Default)]
pub struct SignalReport {
    pub instances: Vec<SignalInstanceReport>,
    pub unscannable: Vec<(String, String)>,
    /// Records whose snapshot was refreshed (including ones whose
    /// reads failed and were recorded as unknown).
    pub refreshed: usize,
    /// Records whose snapshot carries a failed read.
    pub failed: usize,
    /// Records whose fresh snapshot is out of scope (a retargeted
    /// submission): not stored.
    pub skipped_out_of_scope: usize,
}

/// The outcome of refreshing one instance on one backend.
#[derive(Debug, Default)]
pub struct SignalInstanceReport {
    pub alias: String,
    pub url: String,
    pub backend: String,
    pub refreshed: usize,
    pub failed: usize,
    /// Records whose fresh snapshot is out of scope (a retargeted
    /// submission): not stored, so the record keeps its last
    /// in-scope signals.
    pub skipped_out_of_scope: usize,
    /// The refresh itself failed (no records refreshed on this arm).
    pub error: Option<String>,
    /// The arm was skipped before any refresh ran (a misconfigured
    /// credential set).
    pub skipped: bool,
}

/// Read the signal snapshot for one record through `source`.
/// Never fails the run: every failed read is recorded as `unknown`
/// with the failure named in `read_errors`, so the item goes to the
/// human tier (step 3) instead of being silently skipped. The
/// snapshot is the record's state at read time; a re-run re-reads
/// it. `freshness` is the per-run token (see `refresh_signals`):
/// every snapshot this read returns carries it, including unknown
/// ones, so classification can tell a snapshot this run read from
/// one an earlier run left behind.
pub fn read_signals(
    source: &dyn PullRequestSource,
    record: &ReviewRecord,
    config: &Config,
    own_filings: &[OwnFiling],
    freshness: &str,
) -> SignalSnapshot {
    let reference: PullRequestRef = match record.reference.parse() {
        Ok(reference) => reference,
        Err(e) => {
            let mut snapshot = SignalSnapshot::unknown(vec![format!(
                "show: cannot parse stored review ref {:?}: {e}",
                record.reference
            )]);
            snapshot.freshness = freshness.to_string();
            return snapshot;
        }
    };
    let pr = match source.show(&reference) {
        Ok(pr) => pr,
        Err(e) => {
            let mut snapshot = SignalSnapshot::unknown(vec![format!("show: {e}")]);
            snapshot.freshness = freshness.to_string();
            return snapshot;
        }
    };
    let mut read_errors: Vec<String> = Vec::new();

    // The unified pull-request view reads only the first action:
    // a request whose first action is a clean submit can hide a
    // second add_role, delete, or other-target action. Read the
    // raw request and fail closed unless it carries exactly one
    // supported submit action — anything else is unknown, never
    // classified from the first action's endpoints. (A geectl
    // issue is owed for the unified surface silently taking the
    // first action.)
    if let PullRequestRef::Obs(id) = &reference {
        let action_error = match source.obs_request(*id) {
            Ok(request) => {
                let types: Vec<&str> = request
                    .actions
                    .iter()
                    .map(|action| action.type_name())
                    .collect();
                if request.actions.len() == 1 && types.first() == Some(&"submit") {
                    None
                } else {
                    Some(format!(
                        "request carries {} action(s) ({}); only a single submit action is supported",
                        request.actions.len(),
                        types.join(", ")
                    ))
                }
            }
            Err(e) => Some(format!("obs_request: {e}")),
        };
        if let Some(reason) = action_error {
            let mut snapshot = SignalSnapshot::unknown(vec![reason]);
            snapshot.freshness = freshness.to_string();
            snapshot.target_repository = pr.target.repository.clone();
            snapshot.target_branch = pr.target.branch.clone();
            return snapshot;
        }
    }

    let review = review_state(&pr);
    if let Some(reason) = &review.reason {
        read_errors.push(format!("review: {reason}"));
    }

    let diff = match source.diff(&reference) {
        Ok(text) => parse_diff(&text),
        Err(e) => {
            read_errors.push(format!("diff: {e}"));
            DiffSignal::unknown(Some(e.to_string()))
        }
    };
    // CVE ids named by the title and description as well as the diff.
    // The diff list is already capped, but the title and description
    // each add up to MAX_CVE_IDS more: cap the combined list too.
    let mut cve_ids = diff.cve_ids.clone();
    let mut seen_cves: HashSet<String> = cve_ids.iter().cloned().collect();
    for found in cve_ids_in(&pr.title)
        .into_iter()
        .chain(cve_ids_in(&pr.description))
    {
        if cve_ids.len() >= MAX_CVE_IDS {
            break;
        }
        if seen_cves.insert(found.clone()) {
            cve_ids.push(found);
        }
    }
    cve_ids.sort();

    let build = match record.backend.as_str() {
        "obs" => build_signal(source, &pr),
        _ => BuildSignal::unknown(Some("Gitea pull requests are not built".to_string())),
    };
    // A failed OBS build read is named; the Gitea "not built" is
    // expected, not a failed read, so it is not counted as one.
    if record.backend == "obs" {
        if let Some(reason) = &build.reason {
            read_errors.push(format!("build: {reason}"));
        }
        if let Some(target_reason) = &build.target_reason {
            read_errors.push(format!("target_build: {target_reason}"));
        }
    }

    // An own filing is one freshcrab filed on this instance: the
    // filing identity AND the filing instance must match. The same
    // number on another OBS instance is another request entirely,
    // and a Gitea number without its repo and instance is not an
    // identity at all.
    let is_own = own_filings
        .iter()
        .any(|f| f.matches(&reference, &record.instance_url));
    // The author maintains the target package when their login is
    // among its maintainers (OBS arm, via geectl's
    // `ObsClient::maintainers`). Membership can only be proven,
    // never disproven: the list flattens persons and groups with
    // no discriminator, so a group-member author who matches no
    // name reads as unknown, not as a non-maintainer. An empty
    // list proves no maintainer in the package/project ancestry
    // the owner search walks. Gitea has no such read here.
    let is_package_maintainer = match record.backend.as_str() {
        "obs" => match split_project_package(&pr.target.repository) {
            Some((target_project, target_package)) => {
                match source.maintainers(target_project, target_package) {
                    Ok(maintainers) => {
                        if maintainers.iter().any(|m| m.name == pr.author) {
                            Some(true)
                        } else if maintainers.is_empty() {
                            Some(false)
                        } else {
                            None
                        }
                    }
                    Err(e) => {
                        read_errors.push(format!("maintainers: {e}"));
                        None
                    }
                }
            }
            None => None,
        },
        _ => None,
    };
    let author = AuthorSignal {
        author: pr.author.clone(),
        is_own_filing: Some(is_own),
        is_package_maintainer,
        first_time_submitter: None,
    };

    let package_name = target_package(&pr.target.repository).unwrap_or("");
    let package = PackageSignal {
        package: package_name.to_string(),
        is_excluded: Some(config.exclusions.iter().any(|e| e == package_name)),
        is_core: None,
        is_security: Some(!cve_ids.is_empty()),
        cve_ids,
    };

    let server = ServerSignal {
        status: pr.status.as_str().to_string(),
        draft: pr.draft,
        mergeable: pr.mergeable,
    };

    SignalSnapshot {
        read_at: now_iso(),
        freshness: freshness.to_string(),
        target_repository: pr.target.repository.clone(),
        target_branch: pr.target.branch.clone(),
        build,
        review,
        diff,
        author,
        package,
        server,
        read_errors,
    }
}

/// The review-state signal from a read pull request. A review that
/// requests changes dominates: one `changes_requested` is the state
/// even beside approvals. An outstanding ask dominates an approval
/// too: an old approval does not answer a new ask. Note the state
/// is NOT head-aware: no commit is carried on a review,
/// and both Gitea approvals and OBS reviews persist across pushes,
/// so an approval recorded on an old head still reads `approved`
/// at the new head. `head_commit` records the head the reviews
/// were read at for future use, but nothing re-checks it here.
/// A reviews fetch that fails fails the `show` read, so a pull
/// request in hand always carries its reviews;
/// the unknown-on-unreadable case lives at the call site, never
/// here.
fn review_state(pr: &PullRequest) -> ReviewSignal {
    let reviews: Vec<ReviewEntry> = pr
        .reviews
        .iter()
        .map(|r| ReviewEntry {
            reviewer: r.reviewer.clone(),
            state: r.state.as_str().to_string(),
            when: r.when.clone(),
            event_id: r.event_id,
        })
        .collect();
    let state = if reviews
        .iter()
        .any(|r| r.state == OpinionState::ChangesRequested.as_str())
    {
        "changes_requested"
    } else if reviews
        .iter()
        .any(|r| r.state == OpinionState::Asked.as_str())
    {
        "asked_pending"
    } else if reviews
        .iter()
        .any(|r| r.state == OpinionState::Approved.as_str())
    {
        "approved"
    } else {
        "none"
    };
    ReviewSignal {
        state: state.to_string(),
        reviews,
        head_commit: pr.source.commit.clone(),
        reason: None,
    }
}

/// The build-status signal for an OBS pull request: the build of
/// the request's current sources (the source package in its source
/// project), on Tumbleweed and Leap 16, x86_64 and aarch64, plus
/// the target (devel) package's build in the target project. A
/// failure the devel project already has is not the submitter's.
/// A read failure is `unknown`, never green.
fn build_signal(source: &dyn PullRequestSource, pr: &PullRequest) -> BuildSignal {
    let (source_project, source_package) = match split_project_package(&pr.source.repository) {
        Some((project, package)) => (project, package),
        None => {
            return BuildSignal::unknown(Some(
                "source names no project/package to build".to_string(),
            ));
        }
    };
    let (status, cells, reason) = match build_status_for(source, source_project, source_package) {
        Ok((status, cells)) => (status, cells, None),
        Err(e) => ("unknown".to_string(), Vec::new(), Some(e.to_string())),
    };
    let (target_status, target_reason) = match split_project_package(&pr.target.repository) {
        Some((target_project, target_package)) => {
            match build_status_for(source, target_project, target_package) {
                Ok((target_status, _)) => (target_status, None),
                Err(e) => ("unknown".to_string(), Some(e.to_string())),
            }
        }
        None => (
            "unknown".to_string(),
            Some("target names no project/package to build".to_string()),
        ),
    };
    BuildSignal {
        status,
        cells,
        target_status,
        target_reason,
        reason,
    }
}

/// The build status of one package in one project, restricted to
/// the Tumbleweed and Leap 16 repositories and the x86_64 and
/// aarch64 architectures. Returns the aggregate status and the
/// per-cell codes behind it. The build is the package's current
/// status in the project: the read surface does not tie
/// a build to the request's exact source revision, so an older
/// green build cannot be told from a current one here — that needs
/// the build-test flow, not this read.
fn build_status_for(
    source: &dyn PullRequestSource,
    project: &str,
    package: &str,
) -> Result<(String, Vec<BuildCell>), GeectlError> {
    let matrix = source.build_results(project, package)?;
    let mut cells: Vec<BuildCell> = Vec::new();
    for cell in &matrix.results {
        if !is_signal_repo(&cell.repository) {
            continue;
        }
        if cell.arch != "x86_64" && cell.arch != "aarch64" {
            continue;
        }
        for status in &cell.statuses {
            if status.package == package {
                cells.push(BuildCell {
                    repository: cell.repository.clone(),
                    arch: cell.arch.clone(),
                    code: status.code.clone(),
                    dirty: cell.dirty,
                    repository_code: cell.code.clone(),
                });
            }
        }
    }
    Ok((classify_build(&cells), cells))
}

/// The aggregate build status over the cells the signal read:
/// any failure dominates, then any in-progress build, then all
/// green; no evidence at all is `unknown`. All green needs a
/// settled clean cell on Tumbleweed and on Leap 16, on BOTH
/// required arches (x86_64 and aarch64): a dirty cell or a cell
/// in a broken repository is stale evidence, not green, so a
/// matrix missing a settled clean cell for any of the four
/// combos is unknown, not green.
fn classify_build(cells: &[BuildCell]) -> String {
    let mut tw_x86 = false;
    let mut tw_aarch64 = false;
    let mut leap_x86 = false;
    let mut leap_aarch64 = false;
    let mut any_building = false;
    for cell in cells {
        match build_code_kind(&cell.code) {
            BuildCodeKind::Failed => return "any_failed".to_string(),
            BuildCodeKind::Building => any_building = true,
            BuildCodeKind::Green => {
                // A green code in a dirty cell or a broken
                // repository is stale, not settled: it earns no
                // green credit.
                if cell.dirty || cell.repository_code == "broken" {
                    continue;
                }
                if is_tumbleweed_repo(&cell.repository) {
                    if cell.arch == "x86_64" {
                        tw_x86 = true;
                    } else if cell.arch == "aarch64" {
                        tw_aarch64 = true;
                    }
                } else if is_leap16_repo(&cell.repository) {
                    if cell.arch == "x86_64" {
                        leap_x86 = true;
                    } else if cell.arch == "aarch64" {
                        leap_aarch64 = true;
                    }
                }
            }
            BuildCodeKind::NoEvidence => {}
        }
    }
    if any_building {
        return "building".to_string();
    }
    if tw_x86 && tw_aarch64 && leap_x86 && leap_aarch64 {
        return "all_green".to_string();
    }
    "unknown".to_string()
}

enum BuildCodeKind {
    Green,
    Failed,
    Building,
    NoEvidence,
}

/// The kind of one OBS package build code. The in-progress set
/// mirrors geectl's waiting set (and hygiene's `WAITING_BUILD_CODES`):
/// a `scheduling` cell still carries the previous build's statuses
/// and a `finished` cell is built but not yet published, so both are
/// a build in flight. `finishing` is not an OBS code — it appears in
/// no authoritative enumeration — so it earns no signal. `disabled`,
/// `excluded`, and `locked` carry no evidence either way: the package
/// is not built in that cell, which is neither green nor failed.
fn build_code_kind(code: &str) -> BuildCodeKind {
    match code {
        "succeeded" => BuildCodeKind::Green,
        "failed" | "unresolvable" | "broken" => BuildCodeKind::Failed,
        "building" | "scheduled" | "scheduling" | "dispatching" | "signing" | "finished"
        | "blocked" => BuildCodeKind::Building,
        _ => BuildCodeKind::NoEvidence,
    }
}

/// True for a repository the build signal reads: Tumbleweed or
/// Leap 16, matched by exact repository name. A home or devel
/// project that builds against other repositories contributes no
/// cells, so the signal reads `unknown` there. The match is
/// anchored — a substring match would let a staging repository
/// whose name merely contains `tumbleweed` earn green credit.
fn is_signal_repo(name: &str) -> bool {
    is_tumbleweed_repo(name) || is_leap16_repo(name)
}

fn is_tumbleweed_repo(name: &str) -> bool {
    name.eq_ignore_ascii_case("openSUSE_Tumbleweed")
}

fn is_leap16_repo(name: &str) -> bool {
    // Anchored to the Leap 16 series: `openSUSE_Leap_16.0`,
    // `16.1`, and later minors — but not a staging repository
    // whose name merely starts with one (`16.0_staging`).
    let lower = name.to_lowercase();
    if lower == "opensuse_leap_16" {
        return true;
    }
    lower.strip_prefix("opensuse_leap_16.").is_some_and(|rest| {
        !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit() || b == b'.')
    })
}

/// Split a `project/package` repository into its project and
/// package. None when there is no `/` or either half is empty:
/// `/foo` names no project, so it is malformed, not a read
/// against an empty project.
fn split_project_package(repository: &str) -> Option<(&str, &str)> {
    repository
        .rsplit_once('/')
        .filter(|(project, package)| !project.is_empty() && !package.is_empty())
}

/// The CVE ids named in `text`, normalized and deduplicated.
/// Uses geectl's `CveId::parse` as the validator, so the format
/// is geectl's, not a copy of it here. A single pass over the
/// bytes, ASCII-casefolded in place: the text is never lowercased
/// (a non-ASCII letter such as Turkish İ expands under
/// `to_lowercase`, so byte offsets from the lowercased copy can
/// exceed the original and slice it out of bounds — this scan
/// only ever indexes the original bytes). Inputs are capped:
/// only the first `MAX_CVE_SCAN_BYTES` bytes are scanned and at
/// most `MAX_CVE_IDS` ids are collected, so an attacker-controlled
/// title or diff cannot grow the snapshot without bound.
const MAX_CVE_SCAN_BYTES: usize = 1_000_000;
const MAX_CVE_IDS: usize = 1_000;

/// The most diff lines `parse_diff` reads, and the most files it
/// tracks: a diff is attacker-controlled text, so an unbounded
/// parse would let one submission grow the snapshot without bound.
/// Past the line cap the parse stops (the diff is not a version
/// bump — the uninspected tail may hold anything); past the file
/// cap new files are no longer recorded.
const MAX_DIFF_LINES: usize = 200_000;
const MAX_DIFF_FILES: usize = 10_000;

fn cve_ids_in(text: &str) -> Vec<String> {
    let mut found: Vec<String> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    let bytes = text.as_bytes();
    let limit = bytes.len().min(MAX_CVE_SCAN_BYTES);
    let mut i = 0;
    while i + 4 <= limit {
        // ASCII-casefold "cve-" in place: only the four letters
        // are compared, so the offsets are the original's.
        if bytes[i].eq_ignore_ascii_case(&b'c')
            && bytes[i + 1].eq_ignore_ascii_case(&b'v')
            && bytes[i + 2].eq_ignore_ascii_case(&b'e')
            && bytes[i + 3] == b'-'
        {
            let start = i;
            let mut end = start;
            while end < limit && (bytes[end].is_ascii_alphanumeric() || bytes[end] == b'-') {
                end += 1;
            }
            let mut candidate = &text[start..end];
            // A token may carry a dash suffix
            // (`CVE-2026-12345-fixed`): retry the longest
            // dash-truncated prefix that parses, so the embedded
            // CVE is not missed entirely.
            while !candidate.is_empty() {
                if let Ok(parsed) = CveId::parse(candidate) {
                    let id = parsed.to_string();
                    if seen.insert(id.clone()) {
                        found.push(id);
                    }
                    break;
                }
                match candidate.rfind('-') {
                    Some(idx) => candidate = &candidate[..idx],
                    None => break,
                }
            }
            if found.len() >= MAX_CVE_IDS {
                break;
            }
            i = end.max(start + 1);
        } else {
            i += 1;
        }
    }
    found
}

/// Parse a diff into the diff-scope signal. The diff is
/// caller-consumed text (geectl returns it unparsed); the parsing
/// here is freshcrab's own read of the text, not an OBS or Gitea
/// API call. Two formats arrive: git-style (Gitea; `diff --git`,
/// `a/`/`b/` prefixes) and OBS plain text (sectioned:
/// `changes files:`, `spec files:`, `other changes:`, with bare
/// `---`/`+++` lines and `++++++ new ... file:` markers). Under
/// `other changes:` a `++++++` marker decides what follows: an
/// archive (or an `old -> new` tarball change) means tarball
/// contents to skip, while a plain file (`_patchinfo`, a service
/// file) is a package file to parse — the section label alone
/// cannot tell them apart. `version_bump_only` is a heuristic:
/// every file is a spec or a changelog, every changed spec line
/// is a version or release line (or a changelog entry line), and
/// the changelog only gains lines.
fn parse_diff(text: &str) -> DiffSignal {
    let mut files: Vec<String> = Vec::new();
    let mut seen_files: HashSet<String> = HashSet::new();
    let mut new_files: Vec<String> = Vec::new();
    let mut seen_new_files: HashSet<String> = HashSet::new();
    let mut current: Option<String> = None;
    // True once a `diff --git` header set `current`: the `---`/`+++`
    // lines then carry `a/`/`b/` prefixes to strip. OBS plain-text
    // diffs have no `diff --git` lines and bare paths.
    let mut current_git_style = false;
    // Set by a `++++++ new ... file:` marker or `--- /dev/null`:
    // the next file header is a new file.
    let mut pending_new = false;
    // True while the hunks after a `++++++` marker are tarball
    // contents: an archive (or an `old -> new` tarball change)
    // names tarball contents to skip; a plain file names a package
    // file to parse. Reset by every section header, so a new
    // section starts with package files.
    let mut in_tarball_contents = false;
    // True when the diff changed tarball contents the parser
    // skipped uninspected: the change is not just a version bump,
    // and the skipped files are recorded here instead of silently
    // dropped.
    let mut tarball_changed = false;
    // True inside a spec `%changelog` section (per file): only
    // there is a `- ` bullet a changelog entry line.
    let mut in_changelog = false;
    let mut spec_changed = false;
    let mut patches_changed = false;
    let mut changelog_changed = false;
    // True when the diff adds a version: a `Version:` tag or a
    // `%define` / `%global` whose macro name is exactly `version`.
    // A bump must add one; a Release-only change is not a bump.
    let mut version_changed = false;
    let mut new_version: Option<String> = None;
    let mut cve_ids: Vec<String> = Vec::new();
    let mut seen_cves: HashSet<String> = HashSet::new();
    // (file, added, content, changelog line) for the changed
    // lines, so the version-bump check runs after the whole diff
    // is read.
    let mut changed: Vec<(String, bool, String, bool)> = Vec::new();
    // A diff is attacker-controlled text: cap what is parsed, so
    // a huge diff cannot grow the snapshot without bound. Past
    // the cap the parse stops and the diff is not a version bump
    // (the uninspected tail may hold anything).
    let mut lines_seen = 0usize;
    let mut truncated = false;

    for line in text.lines() {
        lines_seen += 1;
        if lines_seen > MAX_DIFF_LINES {
            truncated = true;
            break;
        }
        // OBS section headers reset the tarball-contents state: a
        // new section starts with package files. A bare `other
        // changes:` line can only be a section header: hunk lines
        // carry a `+`, `-`, ` `, or `@@` prefix.
        match line {
            "changes files:" | "spec files:" | "dsc files:" | "old:" | "new:"
            | "other changes:" => {
                in_tarball_contents = false;
            }
            _ => {}
        }
        // A `++++++` marker names what follows: an archive (or an
        // `old -> new` tarball change) means tarball contents to
        // skip; a plain file means a package file to parse, and a
        // ` (new)` suffix (or a `new ... file:` marker) marks it
        // new.
        if let Some(marker) = line.strip_prefix("++++++ ") {
            if is_tarball_marker(marker) {
                in_tarball_contents = true;
                tarball_changed = true;
            } else {
                in_tarball_contents = false;
                if marker.ends_with(" (new)") || marker.starts_with("new ") {
                    pending_new = true;
                }
            }
            continue;
        }
        if in_tarball_contents {
            continue;
        }
        if let Some(rest) = line.strip_prefix("diff --git ") {
            let path = rest
                .rsplit_once(" b/")
                .map(|(_, path)| path)
                .unwrap_or(rest);
            current = Some(path.to_string());
            current_git_style = true;
            in_changelog = false;
            pending_new = false;
            if seen_files.insert(path.to_string()) {
                if files.len() < MAX_DIFF_FILES {
                    files.push(path.to_string());
                } else {
                    truncated = true;
                }
            }
            continue;
        }
        if line.starts_with("new file mode") {
            if let Some(path) = &current {
                if seen_new_files.insert(path.clone()) {
                    if new_files.len() < MAX_DIFF_FILES {
                        new_files.push(path.clone());
                    } else {
                        truncated = true;
                    }
                }
            }
            continue;
        }
        if let Some(rest) = line.strip_prefix("--- ") {
            let path = header_path(rest, if current_git_style { Some("a/") } else { None });
            if path == "/dev/null" {
                pending_new = true;
            } else {
                current = Some(path.clone());
                in_changelog = false;
                if seen_files.insert(path.clone()) {
                    if files.len() < MAX_DIFF_FILES {
                        files.push(path);
                    } else {
                        truncated = true;
                    }
                }
            }
            continue;
        }
        if let Some(rest) = line.strip_prefix("+++ ") {
            let path = header_path(rest, if current_git_style { Some("b/") } else { None });
            if path != "/dev/null" {
                current = Some(path.clone());
                in_changelog = false;
                if seen_files.insert(path.clone()) {
                    if files.len() < MAX_DIFF_FILES {
                        files.push(path.clone());
                    } else {
                        truncated = true;
                    }
                }
                if pending_new {
                    if seen_new_files.insert(path.clone()) {
                        if new_files.len() < MAX_DIFF_FILES {
                            new_files.push(path);
                        } else {
                            truncated = true;
                        }
                    }
                    pending_new = false;
                }
            }
            // `+++ /dev/null`: a deleted file; `current` stays
            // from the `---` line.
            continue;
        }
        if line.starts_with("@@ ") {
            continue;
        }
        let Some(path) = &current else {
            continue;
        };
        // Context lines carry the spec section state.
        if let Some(context) = line.strip_prefix(' ') {
            if let Some(is_changelog) = section_header(context) {
                in_changelog = is_changelog;
            }
            continue;
        }
        if let Some(added) = line.strip_prefix('+') {
            if line.starts_with("+++") {
                continue;
            }
            if let Some(is_changelog) = section_header(added) {
                in_changelog = is_changelog;
            }
            let is_changelog_line = path.ends_with(".changes") || in_changelog;
            changed.push((path.clone(), true, added.to_string(), is_changelog_line));
        } else if let Some(removed) = line.strip_prefix('-') {
            if line.starts_with("---") {
                continue;
            }
            if let Some(is_changelog) = section_header(removed) {
                in_changelog = is_changelog;
            }
            let is_changelog_line = path.ends_with(".changes") || in_changelog;
            changed.push((path.clone(), false, removed.to_string(), is_changelog_line));
        }
    }

    for (path, added, content, _) in &changed {
        if path.ends_with(".spec") {
            spec_changed = true;
            if *added && new_version.is_none() {
                new_version = version_line(content);
            }
            if *added && is_version_definition(content) {
                version_changed = true;
            }
        } else if path.ends_with(".changes") {
            changelog_changed = true;
        }
        if path.ends_with(".patch") || path.ends_with(".diff") {
            patches_changed = true;
        }
        // Each `cve_ids_in` call caps at MAX_CVE_IDS, but the
        // call runs per added line: without a total cap the list
        // grows with the diff. Stop collecting at the cap instead.
        if *added && cve_ids.len() < MAX_CVE_IDS {
            for found in cve_ids_in(content) {
                if seen_cves.insert(found.clone()) {
                    cve_ids.push(found);
                    if cve_ids.len() >= MAX_CVE_IDS {
                        break;
                    }
                }
            }
        }
    }
    cve_ids.sort();

    // A bump touches the spec (the Version: line) and the changelog
    // (a new entry); a changelog-only change is not a bump. A bump
    // must add a Version: (a Release-only change is not one), must
    // not change tarball contents the parser skipped, and must not
    // have been truncated at the parse cap (the uninspected tail
    // may hold anything).
    let version_bump_only = !files.is_empty()
        && spec_changed
        && version_changed
        && !tarball_changed
        && !truncated
        && files
            .iter()
            .all(|f| f.ends_with(".spec") || f.ends_with(".changes"))
        && changed.iter().all(|(path, added, content, is_changelog)| {
            if path.ends_with(".changes") {
                // A bump only adds changelog entries.
                *added
            } else {
                // .spec: only version, release, and changelog lines.
                is_version_line(content, *is_changelog)
            }
        });

    // Trivial-only: the diff touches nothing but the changelog,
    // and only adds to it. A changelog-only diff changes wording
    // and format only, by construction — but only when the whole
    // diff was inspected (a truncated diff may hide anything in
    // its tail), no CVE is named (a changelog entry naming a CVE
    // it does not fix is a content claim, not wording), and every
    // changed changelog line is an addition: a deletion removes
    // content, it does not reword it — and a removed line naming
    // a CVE is never scanned (CVEs are collected from added
    // lines only). The `files` check covers spec and patch
    // changes; a new `.changes` file is not trivial-only either
    // (its content is new, not a wording tweak of existing
    // entries).
    let trivial_only = changelog_changed
        && !files.is_empty()
        && files.iter().all(|f| f.ends_with(".changes"))
        && !new_files.iter().any(|f| f.ends_with(".changes"))
        && changed
            .iter()
            .filter(|(path, _, _, _)| path.ends_with(".changes"))
            .all(|(_, added, _, _)| *added)
        && cve_ids.is_empty()
        && !tarball_changed
        && !truncated;

    DiffSignal {
        files,
        spec_changed,
        version_bump_only,
        patches_changed,
        new_files,
        changelog_changed,
        new_version,
        cve_ids,
        tarball_changed,
        truncated,
        trivial_only,
        reason: truncated
            .then_some("diff truncated at the parse cap; uninspected tail".to_string()),
    }
}

/// True for a `++++++` marker naming tarball contents. OBS's
/// diff generator (`BSSrcServer::Srcdiff::srcdiff`, the `doarchive`
/// regex) tardiffs exactly `.tar`, `.tgz`, `.tar.gz`,
/// `.tar.bz2`, `.tbz`, `.tar.xz`, `.tar.zst`, `.tar.zstd`,
/// `.gem`, `.obscpio`, `.livebuild`, `.zip`; everything else gets
/// a plain filediff — including bare `.gz`/`.bz2`/`.xz`/`.zst`
/// (decompressed and diffed) and `.tbz2`/`.txz`/`.tzst`/`.7z`/`.rar`.
/// A `old -> new` rename marker is a tardiff only when the new
/// side is an archive; a renamed plain file gets a plain filediff.
fn is_tarball_marker(marker: &str) -> bool {
    // A rename names tarball contents only when the new side is
    // an archive.
    let name = match marker.split_once(" -> ") {
        Some((_, new)) => new,
        None => marker,
    };
    // A new archive is still an archive. No lowercasing: OBS's
    // regex is case-sensitive, so an uppercase extension is a
    // plain filediff there too.
    let name = name.strip_suffix(" (new)").unwrap_or(name);
    name.ends_with(".tar")
        || name.ends_with(".tgz")
        || name.ends_with(".tar.gz")
        || name.ends_with(".tar.bz2")
        || name.ends_with(".tbz")
        || name.ends_with(".tar.xz")
        || name.ends_with(".tar.zst")
        || name.ends_with(".tar.zstd")
        || name.ends_with(".gem")
        || name.ends_with(".obscpio")
        || name.ends_with(".livebuild")
        || name.ends_with(".zip")
}

/// The file path from a `---`/`+++` header line: strip a trailing
/// tab + revision/timestamp, and the `a/`/`b/` prefix of a
/// git-style diff (OBS plain-text diffs carry bare paths).
fn header_path(raw: &str, prefix: Option<&str>) -> String {
    let path = raw.split('\t').next().unwrap_or(raw).trim_end();
    match prefix {
        Some(prefix) => path.strip_prefix(prefix).unwrap_or(path).to_string(),
        None => path.to_string(),
    }
}

/// A spec section header line (`%description`, `%changelog`,
/// ...): `Some(true)` for `%changelog`, `Some(false)` for any
/// other section, `None` when the line is not a section header.
/// Section headers reset the `%changelog` tracking in
/// `parse_diff`, so a `%description` bullet is not read as a
/// changelog entry.
fn section_header(content: &str) -> Option<bool> {
    let trimmed = content.trim();
    if !trimmed.starts_with('%') || trimmed.starts_with("%{") {
        return None;
    }
    let name = trimmed[1..].split_whitespace().next().unwrap_or("");
    match name {
        "changelog" => Some(true),
        "description"
        | "prep"
        | "build"
        | "install"
        | "check"
        | "files"
        | "post"
        | "pre"
        | "preun"
        | "postun"
        | "pretrans"
        | "posttrans"
        | "package"
        | "triggerin"
        | "triggerun"
        | "triggerpostun"
        | "verifyscript"
        | "clean"
        | "generate_buildrequires" => Some(false),
        _ => None,
    }
}

/// The `Version:` of an added spec line, when the line sets it.
/// A trailing comment is not part of the version. A value that
/// names the `version` macro (`%{version}`) is not a version on
/// its own — the macro definition carries it — so it yields None
/// here; the bump classifier still sees the line as setting the
/// version through `is_version_definition`.
fn version_line(content: &str) -> Option<String> {
    let version = crate::version::spec_version_line(content)?;
    if crate::version::is_version_macro_reference(&version) {
        return None;
    }
    Some(version)
}

/// True for an added spec line that sets the version: a `Version:`
/// tag, or a `%define` / `%global` whose macro name is exactly
/// `version`. The `Version:` side reads through the shared
/// extractor (a macro reference still counts as setting the
/// version — the tag changed, even if the value lives in the
/// macro); the macro side reads through the shared matcher.
fn is_version_definition(content: &str) -> bool {
    crate::version::spec_version_line(content).is_some()
        || crate::version::is_spec_version_macro(content)
}

/// True for a changed spec line a version bump may touch: a
/// `Version:` or `Release:` tag, a version macro definition, or a
/// changelog entry line (`* date ...` header or `- ...` bullet).
/// Anything else (a dependency, a patch line, a build flag) makes
/// the change more than a bump. The `- ` bullet only counts inside
/// a changelog: a `%description` bullet is not one. The `* date`
/// header is distinctive enough (it needs a weekday) to count on
/// its own, even when the `%changelog` header sits outside the
/// hunk.
fn is_version_line(content: &str, is_changelog: bool) -> bool {
    let trimmed = content.trim_start();
    // A blank separator line carries no change.
    if trimmed.is_empty() {
        return true;
    }
    if trimmed.starts_with("Version:") || trimmed.starts_with("Release:") {
        return true;
    }
    if crate::version::is_spec_version_macro(content) {
        return true;
    }
    if is_changelog_header(trimmed) {
        return true;
    }
    if is_changelog && trimmed.starts_with("- ") {
        return true;
    }
    false
}

/// True for a `%changelog` entry header: `* <weekday> <month>
/// <day> <year> ...`. The weekday pins it to a changelog header
/// rather than any other `*` line in the spec.
fn is_changelog_header(line: &str) -> bool {
    let Some(rest) = line.strip_prefix("* ") else {
        return false;
    };
    let mut words = rest.split_whitespace();
    matches!(
        words.next(),
        Some("Mon" | "Tue" | "Wed" | "Thu" | "Fri" | "Sat" | "Sun")
    )
}

/// Refresh the signal snapshots for every non-terminal record, on
/// every run: read the signals for each record through the
/// per-instance client, record the snapshot on the record, and
/// save the review queue (DryRun-guarded). Report-only: no posts,
/// no review-state changes, no filings. A failed read on one
/// record is recorded as `unknown` on that record and the run
/// continues with the rest; a failure to enumerate instances or to
/// open/save the queue is returned to the caller (main logs it and
/// continues — the review queue is sidecar state and must not
/// break the update pipeline).
/// The per-run freshness token: unique to this run (process id
/// plus the nanosecond clock), so a snapshot a run read carries
/// the token of its own run and classification can tell it from a
/// snapshot an earlier run left behind. One token per run, shared
/// by the refresh and the classification of that run.
pub fn freshness_token() -> String {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    format!("run-{}-{nanos}", std::process::id())
}

pub fn refresh_signals(
    config: &Config,
    own_filings: &[OwnFiling],
    http: &dyn geectl::http::HttpClient,
    queue: &mut Queue,
    dry_run: &DryRun,
    freshness: &str,
    now: u64,
) -> Result<SignalReport, ReviewQueueError> {
    let mut queue = ReviewQueue::new(queue);
    let scan = enumerate_instances()
        .map_err(|e| ReviewQueueError(format!("cannot enumerate geectl instances: {e}")))?;
    refresh_with_scan(
        config,
        own_filings,
        http,
        &mut queue,
        dry_run,
        scan,
        freshness,
        now,
    )
}

/// Run the refresh over an already-enumerated scan, so tests drive
/// the per-arm report construction without touching the real geectl
/// config or environment.
//
// The arm drivers take their inputs flat, like the other drivers
// here; the clock pushes this one past clippy's argument count.
#[allow(clippy::too_many_arguments)]
fn refresh_with_scan(
    config: &Config,
    own_filings: &[OwnFiling],
    http: &dyn geectl::http::HttpClient,
    queue: &mut ReviewQueue,
    dry_run: &DryRun,
    scan: InstanceScan,
    freshness: &str,
    now: u64,
) -> Result<SignalReport, ReviewQueueError> {
    run_arms(
        http,
        scan,
        config,
        own_filings,
        queue,
        dry_run,
        |source, backend, instance, config, own_filings, queue, dry_run| {
            refresh_on(
                source,
                backend,
                instance,
                config,
                own_filings,
                freshness,
                queue,
                dry_run,
                now,
            )
        },
    )
}

/// Refresh the snapshots for the non-terminal records on one
/// instance arm. Terminal records are skipped: their refs left the
/// server, so there is nothing to read. A failed read is recorded
/// as `unknown` on the record (never green) and counted, and the
/// refresh continues with the next record. A fresh snapshot whose
/// target is out of scope (the submission retargeted) is not
/// stored: the record keeps its last in-scope signals, so a
/// retargeted submission never carries fresh signals for a target
/// the queue no longer watches. A server-confirmed own filing
/// starts the 24h self-filed cooldown (`record_self_filed`): the
/// reviewer does not act on its own submissions for a day. Once
/// only — re-arming on every refresh would make the cooldown
/// never expire — and only on a snapshot that actually refreshed,
/// so a failed read never arms anything.
//
// The arm drivers take their inputs flat, like the other drivers
// here; the freshness token and the budget push this one past
// clippy's argument count.
#[allow(clippy::too_many_arguments)]
fn refresh_on(
    source: &dyn PullRequestSource,
    backend: PullRequestBackend,
    instance: &Instance,
    config: &Config,
    own_filings: &[OwnFiling],
    freshness: &str,
    queue: &mut ReviewQueue,
    dry_run: &DryRun,
    now: u64,
) -> SignalInstanceReport {
    let instance_alias = &instance.alias;
    let mut report = SignalInstanceReport {
        alias: instance_alias.to_string(),
        backend: backend.as_str().to_string(),
        ..SignalInstanceReport::default()
    };
    let targets: Vec<ReviewRecord> = queue
        .entries()
        .iter()
        .filter(|r| {
            r.instance == *instance_alias && r.backend == backend.as_str() && r.status != "terminal"
        })
        .cloned()
        .collect();
    for mut record in targets {
        // A legacy record carries no instance URL: stamp the
        // arm's URL on the owned record so the own-filing check
        // reads it, instead of misclassifying own filings as
        // third-party until discovery re-saves the record.
        if record.instance_url.is_empty() {
            record.instance_url = instance.url.clone();
        }
        let snapshot = read_signals(source, &record, config, own_filings, freshness);
        if !snapshot.target_repository.is_empty() {
            if let Ok(reference) = record.reference.parse::<PullRequestRef>() {
                if !in_scope(
                    &snapshot.target_repository,
                    &snapshot.target_branch,
                    &reference,
                    config,
                    own_filings,
                    &instance.url,
                ) {
                    report.skipped_out_of_scope += 1;
                    continue;
                }
            }
        }
        let failed = !snapshot.read_errors.is_empty();
        let json = match serde_json::to_value(&snapshot) {
            Ok(json) => json,
            Err(e) => {
                eprintln!(
                    "warning: cannot serialize signal snapshot for {} on {instance_alias}: {e}; leaving it as is",
                    record.reference
                );
                report.failed += 1;
                continue;
            }
        };
        if queue.set_signal_snapshot(instance_alias, &record.reference, json) {
            report.refreshed += 1;
            if failed {
                report.failed += 1;
            }
            // A server-confirmed own filing starts the 24h
            // self-filed cooldown, once only: without the guard a
            // re-arm on every refresh would make the cooldown
            // never expire. The snapshot read is the authority —
            // a failed own-filing read leaves `is_own_filing`
            // unknown, never `true` — so a failed read arms
            // nothing, and an out-of-scope snapshot never reaches
            // here at all.
            if snapshot.author.is_own_filing == Some(true) && !record.self_filed {
                // Detection only: the filing exists on the server,
                // so the cooldown starts — but the recorded
                // forward verdict is not spent, so it stays.
                queue.record_self_filed_detected(instance_alias, &record.reference, now, dry_run);
            }
        }
    }
    report
}

/// The actions a ruleset rule can decide. `decline` is normalized
/// to `comment` by the evaluator: OBS decline is human-only, so
/// the queue comments in the ruleset cases instead of declining.
pub const RULESET_ACTIONS: &[&str] = &[
    "comment",
    "request-changes",
    "decline",
    "escalate-human",
    "hold",
    "accept-trivial",
];

/// The signal-snapshot paths a rule condition may name. A path
/// outside this set is a load error, never a silent never-match:
/// a typo'd path must refuse the run, not misclassify every item.
const RULESET_PATHS: &[&str] = &[
    "read_errors",
    "build.status",
    "build.target_status",
    "review.state",
    "diff.files",
    "diff.spec_changed",
    "diff.version_bump_only",
    "diff.patches_changed",
    "diff.new_files",
    "diff.changelog_changed",
    "diff.new_version",
    "diff.cve_ids",
    "diff.tarball_changed",
    "diff.truncated",
    "diff.trivial_only",
    "author.is_own_filing",
    "author.is_package_maintainer",
    "author.first_time_submitter",
    "package.package",
    "package.is_excluded",
    "package.is_core",
    "package.is_security",
    "package.cve_ids",
    "server.status",
    "server.draft",
    "server.mergeable",
];

/// The condition operators. `eq` / `ne` compare a scalar;
/// `in` tests membership in an array of scalars; `contains`
/// is a string substring (or an array element, exact);
/// `contains_any` is a string substring against any of an array
/// of strings; `starts_with` is a string prefix;
/// `any_basename_in` matches when any file in an array has a
/// basename in the array of names; `any_ends_with` matches when
/// any string in an array ends with any of an array of suffixes;
/// `is_empty` / `is_non_empty` match an absent, null, empty
/// string, or empty array (and its negation).
const RULESET_OPS: &[&str] = &[
    "eq",
    "ne",
    "in",
    "contains",
    "contains_any",
    "starts_with",
    "any_basename_in",
    "any_ends_with",
    "is_empty",
    "is_non_empty",
];

/// One condition in a ruleset rule's signal pattern: all of a
/// rule's conditions must match for the rule to match. The fields
/// are private on purpose: a condition only ever reaches the
/// evaluator through `Ruleset::load_text`, which deserializes it
/// and validates it first, so a hand-built condition can never
/// reach the evaluator's `unreachable!` arms.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuleCondition {
    path: String,
    op: String,
    /// The compared value. Absent for `is_empty` /
    /// `is_non_empty`; anything else is a load error.
    #[serde(default)]
    value: Option<serde_json::Value>,
}

/// One rule in the ruleset file: its signal pattern, its action,
/// the finding text, and — for human-tier rules — the exact
/// question for the human (step 4). The fields are private on
/// purpose: a rule only ever reaches the evaluator through
/// `Ruleset::load_text`, which deserializes it and validates it
/// first, so a hand-built rule can never reach the evaluator's
/// `unreachable!` arms.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RulesetRule {
    name: String,
    #[serde(default)]
    when: Vec<RuleCondition>,
    action: String,
    message: String,
    #[serde(default)]
    question: Option<String>,
}

/// The ruleset file shape (`review_ruleset.json`): a version
/// plus the rules in evaluation order. Unknown fields are
/// rejected, like the config file's unknown keys: a typo'd field
/// must refuse the run, not be silently ignored.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RulesetFile {
    pub version: String,
    pub rules: Vec<RulesetRule>,
}

/// A loaded, validated ruleset.
#[derive(Debug, Clone, PartialEq)]
pub struct Ruleset {
    pub version: String,
    pub rules: Vec<RulesetRule>,
}

impl Ruleset {
    /// Load and validate the ruleset file at `path`. Any failure
    /// (missing file, invalid JSON, unknown field, unknown action,
    /// unknown path or operator, bad condition value) refuses the
    /// run: the caller gets the error and classifies nothing,
    /// never a default-allow fallback.
    pub fn load(path: &str) -> Result<Self, ReviewQueueError> {
        let text = fs::read_to_string(path)
            .map_err(|e| ReviewQueueError(format!("cannot read ruleset file {path}: {e}")))?;
        Self::load_text(&text)
    }

    /// Load and validate a ruleset from its JSON text (used by the
    /// tests; `load` is the file entry point).
    pub fn load_text(text: &str) -> Result<Self, ReviewQueueError> {
        let file: RulesetFile = serde_json::from_str(text)
            .map_err(|e| ReviewQueueError(format!("invalid ruleset file: {e}")))?;
        Self::validate(file)
    }

    /// Validate a parsed ruleset file: a non-empty version, unique
    /// non-empty rule names, non-empty messages, known actions,
    /// and well-formed conditions (known path and operator, a
    /// value of the shape the operator needs).
    fn validate(file: RulesetFile) -> Result<Self, ReviewQueueError> {
        if file.version.trim().is_empty() {
            return Err(ReviewQueueError(
                "invalid ruleset file: version must be a non-empty string".to_string(),
            ));
        }
        let mut names: HashSet<&str> = HashSet::new();
        for rule in &file.rules {
            if rule.name.trim().is_empty() {
                return Err(ReviewQueueError(
                    "invalid ruleset file: every rule needs a non-empty name".to_string(),
                ));
            }
            if !names.insert(rule.name.as_str()) {
                return Err(ReviewQueueError(format!(
                    "invalid ruleset file: duplicate rule name {:?}",
                    rule.name
                )));
            }
            if !RULESET_ACTIONS.contains(&rule.action.as_str()) {
                return Err(ReviewQueueError(format!(
                    "invalid ruleset file: rule {:?} has unknown action {:?} (expected one of {})",
                    rule.name,
                    rule.action,
                    RULESET_ACTIONS.join(", ")
                )));
            }
            if rule.message.trim().is_empty() {
                return Err(ReviewQueueError(format!(
                    "invalid ruleset file: rule {:?} needs a non-empty message",
                    rule.name
                )));
            }
            for condition in &rule.when {
                Self::validate_condition(&rule.name, condition)?;
            }
        }
        Ok(Ruleset {
            version: file.version,
            rules: file.rules,
        })
    }

    /// Validate one condition: a known path, a known operator,
    /// and a value of the shape the operator needs (absent for
    /// `is_empty` / `is_non_empty`, a scalar for `eq` / `ne`, a
    /// non-empty string for `contains` / `starts_with`, a
    /// non-empty array of strings for the rest).
    fn validate_condition(rule: &str, condition: &RuleCondition) -> Result<(), ReviewQueueError> {
        let invalid = |what: &str| {
            ReviewQueueError(format!(
                "invalid ruleset file: rule {rule:?} condition {:?} {}: {what}",
                condition.path, condition.op
            ))
        };
        if !RULESET_PATHS.contains(&condition.path.as_str()) {
            return Err(invalid(&format!(
                "unknown signal path (expected one of {})",
                RULESET_PATHS.join(", ")
            )));
        }
        if !RULESET_OPS.contains(&condition.op.as_str()) {
            return Err(invalid(&format!(
                "unknown operator (expected one of {})",
                RULESET_OPS.join(", ")
            )));
        }
        match condition.op.as_str() {
            "is_empty" | "is_non_empty" => {
                if condition.value.is_some() {
                    return Err(invalid("takes no value"));
                }
            }
            "eq" | "ne" => match &condition.value {
                Some(value) if value.is_string() || value.is_boolean() || value.is_number() => {}
                _ => return Err(invalid("needs a string, boolean, or number value")),
            },
            "contains" | "starts_with" => match &condition.value {
                Some(serde_json::Value::String(s)) if !s.is_empty() => {}
                _ => return Err(invalid("needs a non-empty string value")),
            },
            "in" => match &condition.value {
                Some(serde_json::Value::Array(items))
                    if !items.is_empty()
                        && items.iter().all(|item| {
                            item.is_boolean()
                                || item.is_number()
                                || item.as_str().is_some_and(|s| !s.is_empty())
                        }) => {}
                _ => {
                    return Err(invalid(
                        "needs a non-empty array of scalars (strings must be non-empty)",
                    ));
                }
            },
            "contains_any" | "any_basename_in" | "any_ends_with" => match &condition.value {
                Some(serde_json::Value::Array(items))
                    if !items.is_empty()
                        && items
                            .iter()
                            .all(|item| item.as_str().is_some_and(|s| !s.is_empty())) => {}
                _ => {
                    return Err(invalid("needs a non-empty array of non-empty strings"));
                }
            },
            _ => unreachable!("operator validated above"),
        }
        Ok(())
    }
}

/// The evaluator's verdict for one record: the tier, the decided
/// action, the matching rule (None when no rule matched), the
/// finding text, and — for human-tier verdicts — the exact
/// question for the human (step 4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Classification {
    pub tier: String,
    pub action: String,
    pub rule: Option<String>,
    pub reason: String,
    pub question: Option<String>,
}

/// Classify one signal snapshot against the ruleset, in file
/// order: the first matching rule wins. No rule matching means
/// the human tier (fail-closed). A `decline` rule is normalized
/// to `comment`: OBS decline is human-only, so the queue comments
/// in the ruleset cases instead of declining.
pub fn classify(ruleset: &Ruleset, snapshot: &SignalSnapshot) -> Classification {
    let json = match serde_json::to_value(snapshot) {
        Ok(json) => json,
        Err(_) => {
            // The snapshot is freshcrab's own serialization, so
            // this is unreachable in practice; fail closed to the
            // human tier rather than guessing a verdict.
            return Classification {
                tier: "human".to_string(),
                action: "escalate-human".to_string(),
                rule: None,
                reason: "The signal snapshot cannot be read; fail-closed to the human tier."
                    .to_string(),
                question: Some(
                    "The signal snapshot cannot be read — what does the server actually say for this submission?"
                        .to_string(),
                ),
            };
        }
    };
    for rule in &ruleset.rules {
        if rule
            .when
            .iter()
            .all(|condition| condition_matches(condition, &json))
        {
            return classification_for(rule);
        }
    }
    Classification {
        tier: "human".to_string(),
        action: "escalate-human".to_string(),
        rule: None,
        reason: "No ruleset rule covers this item; fail-closed to the human tier.".to_string(),
        question: Some("No ruleset rule covers this item — what should happen to it?".to_string()),
    }
}

/// The verdict for one matching rule: the tier follows the
/// action (`comment` / `request-changes` / `accept-trivial` are
/// auto; `hold` is mid; `escalate-human` is human).
fn classification_for(rule: &RulesetRule) -> Classification {
    match rule.action.as_str() {
        "comment" | "request-changes" | "accept-trivial" => Classification {
            tier: "auto".to_string(),
            action: rule.action.clone(),
            rule: Some(rule.name.clone()),
            reason: rule.message.clone(),
            question: rule.question.clone(),
        },
        "hold" => Classification {
            tier: "mid".to_string(),
            action: "hold".to_string(),
            rule: Some(rule.name.clone()),
            reason: rule.message.clone(),
            question: rule.question.clone(),
        },
        "decline" => Classification {
            tier: "auto".to_string(),
            action: "comment".to_string(),
            rule: Some(rule.name.clone()),
            reason: format!(
                "{} (Rule {:?} says decline; OBS decline is human-only, so the queue comments instead.)",
                rule.message, rule.name
            ),
            question: rule.question.clone(),
        },
        "escalate-human" => Classification {
            tier: "human".to_string(),
            action: "escalate-human".to_string(),
            rule: Some(rule.name.clone()),
            reason: rule.message.clone(),
            question: rule.question.clone(),
        },
        _ => unreachable!("rule actions are validated at load"),
    }
}

/// True when one condition matches the snapshot (as JSON): the
/// condition's path resolves into the snapshot, and the operator
/// holds. A null or missing value matches only `is_empty`
/// (absence is empty); every other operator needs a real value.
fn condition_matches(condition: &RuleCondition, snapshot: &serde_json::Value) -> bool {
    let resolved = snapshot_value(snapshot, &condition.path);
    match condition.op.as_str() {
        "is_empty" => is_empty_value(resolved),
        "is_non_empty" => !is_empty_value(resolved),
        "eq" => {
            matches!(resolved, Some(value) if !value.is_null() && Some(value) == condition.value.as_ref())
        }
        "ne" => {
            matches!(resolved, Some(value) if !value.is_null() && Some(value) != condition.value.as_ref())
        }
        "in" => match (resolved, &condition.value) {
            (Some(value), Some(serde_json::Value::Array(items)))
                if !value.is_null() && !value.is_array() && !value.is_object() =>
            {
                items.iter().any(|item| item == value)
            }
            _ => false,
        },
        "contains" => match (resolved, &condition.value) {
            (
                Some(serde_json::Value::String(haystack)),
                Some(serde_json::Value::String(needle)),
            ) => haystack.contains(needle.as_str()),
            (Some(serde_json::Value::Array(items)), Some(needle)) => {
                items.iter().any(|item| item == needle)
            }
            _ => false,
        },
        "contains_any" => match (resolved, &condition.value) {
            (
                Some(serde_json::Value::String(haystack)),
                Some(serde_json::Value::Array(needles)),
            ) => needles.iter().any(|needle| {
                needle
                    .as_str()
                    .is_some_and(|needle| haystack.contains(needle))
            }),
            _ => false,
        },
        "starts_with" => match (resolved, &condition.value) {
            (
                Some(serde_json::Value::String(haystack)),
                Some(serde_json::Value::String(prefix)),
            ) => haystack.starts_with(prefix.as_str()),
            _ => false,
        },
        "any_basename_in" => match (resolved, &condition.value) {
            (Some(serde_json::Value::Array(files)), Some(serde_json::Value::Array(names))) => {
                files.iter().any(|file| {
                    file.as_str().is_some_and(|file| {
                        let basename = file.rsplit('/').next().unwrap_or(file);
                        names
                            .iter()
                            .any(|name| name.as_str().is_some_and(|name| name == basename))
                    })
                })
            }
            _ => false,
        },
        "any_ends_with" => match (resolved, &condition.value) {
            (Some(serde_json::Value::Array(items)), Some(serde_json::Value::Array(suffixes))) => {
                items.iter().any(|item| {
                    item.as_str().is_some_and(|item| {
                        suffixes.iter().any(|suffix| {
                            suffix.as_str().is_some_and(|suffix| item.ends_with(suffix))
                        })
                    })
                })
            }
            _ => false,
        },
        _ => unreachable!("operators are validated at load"),
    }
}

/// True for an absent, null, empty-string, or empty-array value.
fn is_empty_value(value: Option<&serde_json::Value>) -> bool {
    match value {
        None => true,
        Some(serde_json::Value::Null) => true,
        Some(serde_json::Value::String(s)) => s.is_empty(),
        Some(serde_json::Value::Array(items)) => items.is_empty(),
        Some(_) => false,
    }
}

/// Resolve a dotted path (`build.status`, `read_errors`) into the
/// snapshot JSON. None when any step is missing.
fn snapshot_value<'a>(
    snapshot: &'a serde_json::Value,
    path: &str,
) -> Option<&'a serde_json::Value> {
    let mut current = snapshot;
    for part in path.split('.') {
        current = current.get(part)?;
    }
    Some(current)
}

/// The outcome of a classification run over the queue file.
#[derive(Debug, Default)]
pub struct ClassifyReport {
    pub classified: usize,
    pub auto: usize,
    pub mid: usize,
    pub human: usize,
    /// Terminal records: classified never; the ref left the server.
    pub skipped_terminal: usize,
    /// Escalated records whose server state is unchanged:
    /// classification leaves them parked (step 4 re-opens them
    /// only when the state changes).
    pub skipped_escalated: usize,
    /// Records with no signal snapshot yet (an unscannable
    /// instance, or a record discovery just wrote): nothing to
    /// classify.
    pub skipped_no_snapshot: usize,
    /// Records whose snapshot says the ref is no longer open
    /// (merged, declined): discovery marks them terminal on its
    /// next pass; classification leaves them alone.
    pub skipped_not_open: usize,
    /// Records whose snapshot was not refreshed by this run's
    /// refresh (its freshness token differs): an old snapshot —
    /// however clean — is never classified after a failed
    /// refresh. Only counted when a freshness token is given.
    pub skipped_not_refreshed: usize,
}

/// Classify every classifiable record in the queue file against
/// the ruleset at `ruleset_path`, record the tier, the decided
/// action, the matching rule, and the ruleset version, and save
/// the queue (DryRun-guarded). Report-only: it records the
/// verdict; it posts nothing. A ruleset that fails to load
/// refuses the run: the error is returned and nothing is
/// classified. Terminal records are skipped. An escalated record
/// is skipped while its server state is unchanged (step 4 parks
/// it); when the state changes, the escalation is cleared and
/// the record is re-classified, and a human verdict escalates it
/// again with the new fingerprint. Records with no snapshot yet
/// and records whose snapshot says the ref is no longer open are
/// skipped. A snapshot that cannot be parsed is classified from
/// an unknown snapshot, so the `failed-read` rule escalates it
/// instead of dropping it. `freshness` is the per-run token of
/// the refresh that ran before this classification (see
/// `freshness_token`): when given, only snapshots carrying that
/// token are classified, so a failed refresh never hands an old
/// clean snapshot to the ruleset. `None` classifies whatever is
/// stored (the standalone and test behaviour).
pub fn classify_records(
    ruleset_path: &str,
    queue: &mut Queue,
    dry_run: &DryRun,
    freshness: Option<&str>,
) -> Result<ClassifyReport, ReviewQueueError> {
    let ruleset = Ruleset::load(ruleset_path)?;
    let mut queue = ReviewQueue::new(queue);
    let mut report = ClassifyReport::default();
    // Stream the records one at a time by key (instance, ref):
    // the queue is never cloned whole, so a large queue costs
    // one record at a time, not a full copy per run.
    let keys: Vec<(String, String)> = queue
        .entries()
        .iter()
        .map(|r| (r.instance.clone(), r.reference.clone()))
        .collect();
    for (instance, reference) in &keys {
        let Some(record) = queue.find(instance, reference).cloned() else {
            continue;
        };
        if record.status == "terminal" {
            report.skipped_terminal += 1;
            continue;
        }
        if record.status == "escalated" {
            // Parked (step 4): re-classify only when the server
            // state changed. The fingerprint is over the current
            // snapshot and the LOADED ruleset version, so a new
            // ruleset re-opens the record too (the stored
            // version is the old one — using it would park the
            // record under the new ruleset forever). No snapshot
            // cannot prove a change, so the record stays parked;
            // an unparsable snapshot cannot prove the state is
            // unchanged, so it re-opens.
            let parked = match &record.signal_snapshot {
                None => true,
                Some(stored) => match serde_json::from_value::<SignalSnapshot>(stored.clone()) {
                    Ok(snapshot) => {
                        let fingerprint = classification_fingerprint(
                            &ruleset.version,
                            &snapshot,
                            &record.binding,
                        );
                        record.escalation_fingerprint.as_deref() == Some(fingerprint.as_str())
                    }
                    Err(_) => false,
                },
            };
            if parked {
                report.skipped_escalated += 1;
                continue;
            }
            // The server state changed: the record re-opens and
            // is re-classified below. The escalation itself is
            // cleared only once the record actually reaches
            // classification (after the freshness and
            // server-status gates), so a gate that skips it does
            // not leave it open with no escalation.
        }
        let Some(stored) = &record.signal_snapshot else {
            report.skipped_no_snapshot += 1;
            continue;
        };
        // A snapshot that cannot be parsed is classified from an
        // unknown snapshot, so the `failed-read` rule escalates it
        // instead of dropping it: the unknown snapshot carries no
        // freshness token, so the gate below must not skip it as
        // not-refreshed.
        let (snapshot, unparsable) = match serde_json::from_value(stored.clone()) {
            Ok(snapshot) => (snapshot, false),
            Err(e) => (
                SignalSnapshot::unknown(vec![format!("cannot parse stored signal snapshot: {e}")]),
                true,
            ),
        };
        // A snapshot this run did not refresh is stale: skip it
        // rather than classifying an old clean state after a
        // failed refresh.
        if let Some(token) = freshness {
            if !unparsable && snapshot.freshness != token {
                report.skipped_not_refreshed += 1;
                continue;
            }
        }
        if snapshot.server.status != "open" && snapshot.server.status != "unknown" {
            report.skipped_not_open += 1;
            continue;
        }
        // The record reached classification: clear any
        // escalation it carried (a no-op when it was not
        // escalated).
        queue.clear_escalation(&record.instance, &record.reference);
        let verdict = classify(&ruleset, &snapshot);
        match verdict.tier.as_str() {
            "auto" => report.auto += 1,
            "mid" => report.mid += 1,
            _ => report.human += 1,
        }
        if queue.set_classification(
            &record.instance,
            &record.reference,
            &verdict.tier,
            &verdict.action,
            verdict.rule.as_deref(),
            &ruleset.version,
        ) {
            report.classified += 1;
        }
        if verdict.tier == "human" {
            // Escalate in place (step 4): the reason, the
            // question, and the fingerprint of the snapshot this
            // verdict was raised on, so the next run can tell a
            // changed item from an unchanged one.
            let fingerprint =
                classification_fingerprint(&ruleset.version, &snapshot, &record.binding);
            queue.escalate(
                &record.instance,
                &record.reference,
                &verdict.reason,
                verdict.question.as_deref(),
                &fingerprint,
            );
        }
    }
    if let Err(e) = queue.save(dry_run) {
        // The save failed: drop the notifications the stage
        // recorded (see `run_arms`: the pending set is shared
        // across views of the store, so without the drop the
        // next stage's flush would send them for state that
        // never landed).
        queue.notifier().discard_pending();
        return Err(e);
    }
    // The save succeeded: send the notifications the stage
    // recorded (see `run_arms`: a failed save means nothing was
    // sent).
    queue.notifier().flush(dry_run);
    Ok(report)
}

/// Notify once for every self-owned submission whose 24-hour
/// cooldown has expired (see
/// `ReviewQueue::notify_cooldown_expired_for`). Runs once per
/// pipeline run, after classification: the expiry is read
/// from the current queue state, and the notification rides
/// the same save-then-flush contract as classification — a
/// failed save drops the recorded events and clears the markers
/// the sweep set, a successful save sends them. Returns the
/// number of records notified.
pub fn notify_expired_cooldowns(
    queue: &mut Queue,
    dry_run: &DryRun,
    now: u64,
) -> Result<usize, ReviewQueueError> {
    let mut queue = ReviewQueue::new(queue);
    let keys: Vec<(String, String)> = queue
        .entries()
        .iter()
        .map(|r| (r.instance.clone(), r.reference.clone()))
        .collect();
    let mut notified = 0;
    let mut marked: Vec<(String, String)> = Vec::new();
    for (instance, reference) in &keys {
        if queue.notify_cooldown_expired_for(instance, reference, now) {
            marked.push((instance.clone(), reference.clone()));
            notified += 1;
        }
    }
    if notified == 0 {
        // Nothing new expired, but a retry from an earlier
        // failed send may still be queued: flush it instead of
        // leaving it a full poll interval, like the dispatcher
        // failure-path flush.
        queue.notifier().flush(dry_run);
        return Ok(0);
    }
    if let Err(e) = queue.save(dry_run) {
        // The save failed: the markers were already copied into
        // the store (see `save`), so clear them there and here —
        // a later stage's successful save would otherwise persist
        // markers for events that were discarded.
        queue.clear_cooldown_expired_notified(&marked);
        queue.notifier().discard_pending();
        return Err(e);
    }
    queue.notifier().flush(dry_run);
    Ok(notified)
}

/// Notify once for every hotfix arrival not yet notified (see
/// `ReviewQueue::notify_hotfix_arrival_for`). Runs once per
/// pipeline run, after classification, next to
/// `notify_expired_cooldowns`: the arrival is read from the
/// current queue state, and the notification rides the same
/// save-then-flush contract as classification — a failed save
/// drops the recorded events and clears the markers the sweep
/// set, a successful save sends them. Like its sibling it takes
/// the store and builds its view internally, so the sweep always
/// reads fresh state: a caller-owned view could be stale, and a
/// stale view's save would overwrite the store and clobber
/// just-persisted cooldown markers. Returns the number of
/// records notified.
pub fn notify_hotfix_arrivals(
    queue: &mut Queue,
    dry_run: &DryRun,
) -> Result<usize, ReviewQueueError> {
    let mut queue = ReviewQueue::new(queue);
    let keys: Vec<(String, String)> = queue
        .entries()
        .iter()
        .map(|r| (r.instance.clone(), r.reference.clone()))
        .collect();
    let mut notified = 0;
    let mut marked: Vec<(String, String)> = Vec::new();
    for (instance, reference) in &keys {
        if queue.notify_hotfix_arrival_for(instance, reference) {
            marked.push((instance.clone(), reference.clone()));
            notified += 1;
        }
    }
    if notified == 0 {
        // Nothing new arrived, but a retry from an earlier
        // failed send may still be queued: flush it instead of
        // leaving it a full poll interval, like the dispatcher
        // failure-path flush.
        queue.notifier().flush(dry_run);
        return Ok(0);
    }
    if let Err(e) = queue.save(dry_run) {
        // The save failed: the markers were already copied into
        // the store (see `save`), so clear them there and here —
        // a later stage's successful save would otherwise persist
        // markers for events that were discarded.
        queue.clear_hotfix_arrival_notified(&marked);
        queue.notifier().discard_pending();
        return Err(e);
    }
    queue.notifier().flush(dry_run);
    Ok(notified)
}

/// The fingerprint of the snapshot a verdict was raised on: the
/// ruleset version, the snapshot with its read time blanked (the
/// read time changes on every run and is not server state), and
/// the binding. Two runs over unchanged server state produce the
/// same fingerprint; any server change — or a new ruleset
/// version — produces a different one. Step 4 parks escalated
/// records on it; steps 5-6 use it to tell a changed item (act
/// again) from an unchanged one (skip).
pub fn classification_fingerprint(
    ruleset_version: &str,
    snapshot: &SignalSnapshot,
    binding: &Option<ReviewBinding>,
) -> String {
    let mut snapshot = scrubbed_snapshot(snapshot);
    // `when` and `event_id` on each review are the same class:
    // the server timestamp and id of a review event, not the
    // content it classified. They must be blanked too, or the
    // first serialization after a field was introduced flips
    // every fingerprint at once (old files lack the key; new
    // ones emit `"when":null`) and reposts every comment. This
    // fingerprint is the comment and escalation identity, not
    // the grace identity (see `content_fingerprint`), so the
    // blanking never restarts a grace.
    snapshot.review.reviews.iter_mut().for_each(|review| {
        review.when = None;
        review.event_id = None;
    });
    hash_fingerprint(ruleset_version, &snapshot, binding)
}

/// The content fingerprint: the classification fingerprint with
/// the review signal blanked whole (reviewer, state, timestamps).
/// This is the identity a grace period is seeded for: an approval
/// arrival must not move it, or the Accept stage restarts the
/// grace on every approval and the approval-freshness gate —
/// which requires the approval to postdate the grace seed — can
/// never pass, deadlocking the stage fail-closed. Approval
/// presence is gated separately by the when-check in the
/// follow-up arm, so excluding the signal here loses no binding:
/// heads and content moves still restart the grace through the
/// binding and the snapshot. The comment dedup and the escalation
/// fingerprint keep the full classification fingerprint: the
/// triage comment body names the review state, so a review change
/// reposts it.
pub fn content_fingerprint(
    ruleset_version: &str,
    snapshot: &SignalSnapshot,
    binding: &Option<ReviewBinding>,
) -> String {
    let mut snapshot = scrubbed_snapshot(snapshot);
    snapshot.review = ReviewSignal::default();
    hash_fingerprint(ruleset_version, &snapshot, binding)
}

/// The snapshot with its per-run fields blanked: the read time
/// changes on every run and is not server state, and the
/// freshness token is per-run too — either would flip the
/// fingerprint on every run and an escalated record would never
/// stay parked.
fn scrubbed_snapshot(snapshot: &SignalSnapshot) -> SignalSnapshot {
    let mut snapshot = snapshot.clone();
    snapshot.read_at = String::new();
    snapshot.freshness = String::new();
    snapshot
}

/// Hash a prepared snapshot with the ruleset version and the
/// binding. The snapshot and binding are freshcrab's own
/// serialization, so this cannot fail in practice; a failure
/// hashes the empty string instead of refusing the run.
fn hash_fingerprint(
    ruleset_version: &str,
    snapshot: &SignalSnapshot,
    binding: &Option<ReviewBinding>,
) -> String {
    let text = serde_json::to_string(&(ruleset_version, snapshot, binding)).unwrap_or_default();
    // FNV-1a, not std's DefaultHasher: the fingerprint is
    // persisted, and std does not guarantee its hash algorithm
    // across releases — a toolchain bump must not flip every
    // fingerprint at once.
    format!("{:016x}", fnv1a_64(text.as_bytes()))
}

/// FNV-1a 64-bit: a stable hash for persisted fingerprints.
fn fnv1a_64(bytes: &[u8]) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for &byte in bytes {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    hash
}

/// The daemon reviewer stage's per-run counts.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct VerdictStageReport {
    /// Staged grades seen this run.
    pub pending: usize,
    /// Grades recorded as verdicts.
    pub recorded: usize,
    /// Borderline grades escalated to a human.
    pub escalated: usize,
    /// Grades refused (exclusion, self-graded, moved key,
    /// invalid shape) and cleared.
    pub refused: usize,
    /// Borderline grades left staged: no readable snapshot to
    /// fingerprint the escalation with.
    pub deferred: usize,
    /// Grades whose record vanished mid-run.
    pub not_found: usize,
}

/// The daemon reviewer stage (gap 1, leaf 3): record the verdict
/// grades staged on review records (see `PendingGrade`), one
/// cycle after they were staged. It runs after classification,
/// so the records it records on are current, and before the
/// hotfix-arrival notifications, so a newly recorded FIXABLE
/// notifies in the same run. A staged grade records through
/// `record_graded_verdict` with the stamp key the grader
/// derived from fresh forge reads; the stage never re-derives
/// the key. A borderline grade escalates to the human reviewer
/// for the grade (the escalation fingerprint is the
/// classification fingerprint of the record's current snapshot,
/// so the escalation parks until the server state changes); a
/// grade that cannot be fingerprinted — no readable snapshot —
/// stays staged for the next cycle, never escalates on a
/// fingerprint the next classification would clear. A refused
/// grade is cleared with a loud log: the refusal is final for
/// that grade, and re-grading stages a new one. A ruleset that
/// fails to load refuses the run, like classification: the
/// failure is logged loudly by the caller and the grades stay
/// staged. A failure is logged loudly and the run continues,
/// like the other review stages.
pub fn record_pending_verdicts(
    queue: &mut Queue,
    dry_run: &DryRun,
    ruleset_path: &str,
) -> Result<VerdictStageReport, ReviewQueueError> {
    let mut queue = ReviewQueue::new(queue);
    let mut report = VerdictStageReport::default();
    let keys: Vec<(String, String, PendingGrade)> = queue
        .entries()
        .iter()
        .filter_map(|r| {
            r.pending_grade
                .clone()
                .map(|grade| (r.instance.clone(), r.reference.clone(), grade))
        })
        .collect();
    report.pending = keys.len();
    if keys.is_empty() {
        return Ok(report);
    }
    let ruleset = Ruleset::load(ruleset_path)?;
    for (instance, reference, grade) in &keys {
        let (snapshot, binding) = match queue.find(instance, reference) {
            Some(record) => (record.signal_snapshot.clone(), record.binding.clone()),
            None => {
                report.not_found += 1;
                continue;
            }
        };
        let finding = grade.finding.clone();
        // The escalation fingerprint is the classification
        // fingerprint of the record's current snapshot, so a
        // borderline escalation parks until the server state
        // changes. Without a readable snapshot no fingerprint
        // can be formed: leave the grade staged for the next
        // cycle rather than escalating on a fingerprint the next
        // classification would clear.
        let fingerprint = if finding.borderline && grade.verdict == "FIXABLE" {
            match &snapshot {
                Some(stored) => match serde_json::from_value::<SignalSnapshot>(stored.clone()) {
                    Ok(snapshot) => Some(classification_fingerprint(
                        &ruleset.version,
                        &snapshot,
                        &binding,
                    )),
                    Err(_) => None,
                },
                None => None,
            }
        } else {
            Some(String::new())
        };
        let Some(fingerprint) = fingerprint else {
            eprintln!(
                "review queue: pending grade for {reference} ({instance}) is borderline but the record has no readable snapshot; leaving it staged"
            );
            report.deferred += 1;
            continue;
        };
        match queue.record_graded_verdict(instance, reference, grade, &fingerprint) {
            Ok(GradedVerdictOutcome::Recorded(true)) => {
                queue.clear_pending_grade(
                    instance,
                    reference,
                    &format!("pending grade recorded as {}", grade.verdict),
                );
                if dry_run.enabled() {
                    eprintln!(
                        "review queue: would record {} verdict for {reference} ({instance})",
                        grade.verdict
                    );
                } else {
                    eprintln!(
                        "review queue: recorded {} verdict for {reference} ({instance})",
                        grade.verdict
                    );
                }
                report.recorded += 1;
            }
            Ok(GradedVerdictOutcome::Recorded(false)) => {
                report.not_found += 1;
            }
            Ok(GradedVerdictOutcome::BorderlineEscalated) => {
                queue.clear_pending_grade(
                    instance,
                    reference,
                    "pending grade escalated as borderline",
                );
                if dry_run.enabled() {
                    eprintln!(
                        "review queue: would escalate borderline {} grade for {reference} ({instance})",
                        finding.grade
                    );
                } else {
                    eprintln!(
                        "review queue: escalated borderline {} grade for {reference} ({instance})",
                        finding.grade
                    );
                }
                report.escalated += 1;
            }
            Err(e) => {
                queue.clear_pending_grade(
                    instance,
                    reference,
                    &format!("pending grade refused: {e}"),
                );
                eprintln!("review queue: pending grade refused for {reference} ({instance}): {e}");
                report.refused += 1;
            }
        }
    }
    if let Err(e) = queue.save(dry_run) {
        // The save failed: drop the notifications the stage
        // recorded (see `classify_records`: the pending set is
        // shared across views of the store, so without the drop
        // the next stage's flush would send them for state that
        // never landed).
        queue.notifier().discard_pending();
        return Err(e);
    }
    // The save succeeded: send the notifications the stage
    // recorded.
    queue.notifier().flush(dry_run);
    Ok(report)
}

/// One human-tier item in the run report (step 4): the ref, the
/// tier, the signal snapshot, the ruleset version, and the exact
/// question for the human.
#[derive(Debug, Clone, PartialEq)]
pub struct HumanHandoffItem {
    pub instance: String,
    pub reference: String,
    pub tier: String,
    pub ruleset_version: Option<String>,
    pub signal_snapshot: Option<serde_json::Value>,
    pub question: String,
}

/// The human-tier items in the queue file at `queue_path` (step
/// 4): every escalated record, with its snapshot and question.
/// The report is the handoff; the human acts through the geectl
/// `pull-request` CLI or the web UI.
pub fn human_handoff_report(queue: &Queue) -> Result<Vec<HumanHandoffItem>, ReviewQueueError> {
    Ok(queue
        .reviews()
        .iter()
        .filter(|r| r.status == "escalated")
        .map(|r| HumanHandoffItem {
            instance: r.instance.clone(),
            reference: r.reference.clone(),
            tier: r.tier.clone(),
            ruleset_version: r.ruleset_version.clone(),
            signal_snapshot: r.signal_snapshot.clone(),
            question: r
                .escalation_question
                .clone()
                .or_else(|| r.escalation_reason.clone())
                .unwrap_or_else(|| "No ruleset rule covers this item.".to_string()),
        })
        .collect())
}

/// A review-queue action stage (steps 5-7): comment-only, then
/// request-changes, then trivial-fix accept. Each stage starts
/// only on an explicit go-ahead, in order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReviewStage {
    Comment,
    RequestChanges,
    Accept,
    /// The grace-expiry follow-up (stage 7b): acts on records
    /// whose trivial-fix grace expired, after a human approved
    /// the exact reviewed revision.
    FollowUp,
}

impl ReviewStage {
    /// The stage's name, as the config key spells it.
    pub fn name(&self) -> &'static str {
        match self {
            ReviewStage::Comment => "comment",
            ReviewStage::RequestChanges => "request-changes",
            ReviewStage::Accept => "accept",
            ReviewStage::FollowUp => "follow-up",
        }
    }
}

/// True when a review stage is ready to run: its config flag is
/// on, every earlier stage is on too (stages start in order:
/// comment, then request-changes, then accept, then follow-up),
/// and `report_only` is off. Off is the normal state, not an
/// error: it returns
/// `Ok(false)` and the caller runs nothing. A later stage on
/// while an earlier one is off is a misconfiguration: it refuses
/// the run with an error — and the ordering check runs before the
/// `report_only` check, so a misordered config still errors in
/// report-only mode. The kill switch is the caller's gate (main
/// returns before the stages); the stage flags are the per-stage
/// go-ahead, and `report_only` suppresses all reviewer writes.
pub fn review_stage_ready(config: &Config, stage: ReviewStage) -> Result<bool, ReviewQueueError> {
    let (on, earlier_on, earlier) = match stage {
        ReviewStage::Comment => (config.review_comment_stage, true, ""),
        ReviewStage::RequestChanges => (
            config.review_request_changes_stage,
            config.review_comment_stage,
            "comment",
        ),
        ReviewStage::Accept => (
            config.review_accept_stage,
            config.review_comment_stage && config.review_request_changes_stage,
            if config.review_comment_stage {
                "request-changes"
            } else {
                "comment"
            },
        ),
        ReviewStage::FollowUp => (
            config.review_follow_up_stage,
            config.review_comment_stage
                && config.review_request_changes_stage
                && config.review_accept_stage,
            if !config.review_comment_stage {
                "comment"
            } else if !config.review_request_changes_stage {
                "request-changes"
            } else {
                "accept"
            },
        ),
    };
    if !on {
        return Ok(false);
    }
    if !earlier_on {
        return Err(ReviewQueueError(format!(
            "review {} stage is on but the {earlier} stage is off: stages start in order (comment, then request-changes, then accept, then follow-up); switch the {earlier} stage on first",
            stage.name()
        )));
    }
    // `report_only` suppresses all reviewer writes: a stage
    // whose flag is on still does not act while it is on.
    if config.report_only {
        return Ok(false);
    }
    Ok(true)
}

/// The triage comment body for one snapshot (step 5): the tier,
/// the matching rule, the finding, and one line per signal. The
/// body never carries the ruleset version, and it quotes no
/// submission text — the signals are summarized, never pasted —
/// so no quoted line can start with an approval trigger;
/// `check_comment_body` still verifies the composed lines before
/// posting.
pub fn triage_comment_body(snapshot: &SignalSnapshot, verdict: &Classification) -> String {
    let mut lines: Vec<String> = Vec::new();
    lines.push(format!(
        "freshcrab triage: {} — {}: {}",
        verdict.tier,
        verdict.rule.as_deref().unwrap_or("unclassified"),
        verdict.reason
    ));
    lines.push(format!(
        "build: {} (target: {})",
        snapshot.build.status, snapshot.build.target_status
    ));
    lines.push(format!("review: {}", snapshot.review.state));
    let diff = if snapshot.diff.version_bump_only {
        "version bump only".to_string()
    } else if snapshot.diff.spec_changed {
        format!("spec changed, {} file(s)", snapshot.diff.files.len())
    } else {
        format!("{} file(s)", snapshot.diff.files.len())
    };
    let changelog = if snapshot.diff.changelog_changed {
        ", changelog updated"
    } else {
        ""
    };
    let version = snapshot
        .diff
        .new_version
        .as_deref()
        // The version is submission text reaching a trusted bot
        // comment: code-format it and cap it, so a crafted
        // version cannot smuggle Markdown or a wall of text into
        // the body.
        .map_or_else(String::new, |v| {
            // Strip backticks so the version cannot close the
            // code span it is wrapped in.
            let capped: String = v
                .chars()
                .filter(|c| *c != '`')
                .take(MAX_TRIAGE_VERSION_CHARS)
                .collect();
            format!(", version `{capped}`")
        });
    lines.push(format!("diff: {diff}{changelog}{version}"));
    let author = match (
        snapshot.author.is_own_filing,
        snapshot.author.is_package_maintainer,
    ) {
        (Some(true), _) => format!("{} (freshcrab's own filing)", snapshot.author.author),
        (_, Some(true)) => format!("{} (package maintainer)", snapshot.author.author),
        _ => snapshot.author.author.clone(),
    };
    lines.push(format!("author: {author}"));
    let package = if snapshot.package.is_security == Some(true) {
        format!("{} (security update)", snapshot.package.package)
    } else if snapshot.package.is_excluded == Some(true) {
        format!("{} (excluded)", snapshot.package.package)
    } else {
        snapshot.package.package.clone()
    };
    lines.push(format!("package: {package}"));
    let server = if snapshot.server.draft {
        "draft".to_string()
    } else {
        snapshot.server.status.clone()
    };
    lines.push(format!("server: {server}"));
    lines.join("\n")
}

/// Refuse a comment body carrying a line that would read as an
/// approval on the server: a line starting with `merge ok` or
/// `@group : approve` (case-insensitive, after leading
/// whitespace — the server may trim the line before matching).
/// The check runs before posting, on the composed body.
pub fn check_comment_body(body: &str) -> Result<(), ReviewQueueError> {
    for line in body.lines() {
        let trimmed = line.trim_start().to_lowercase();
        if trimmed.starts_with("merge ok") || trimmed.starts_with("@group : approve") {
            return Err(ReviewQueueError(format!(
                "refusing to post a comment carrying a line starting with {line:?}: it would read as an approval"
            )));
        }
    }
    Ok(())
}

/// The most characters of a submission version the triage comment
/// carries (code-formatted): a crafted version cannot smuggle
/// Markdown or a wall of text into a trusted bot comment.
const MAX_TRIAGE_VERSION_CHARS: usize = 64;

/// The most characters a triage comment or request-changes body
/// may carry: a body past this is skipped, never posted.
const MAX_TRIAGE_BODY_CHARS: usize = 8_000;

/// Refuse a body past the size cap: a runaway body (a huge
/// version, a long reason) is skipped, never posted.
fn check_body_size(body: &str) -> Result<(), ReviewQueueError> {
    if body.chars().count() > MAX_TRIAGE_BODY_CHARS {
        return Err(ReviewQueueError(format!(
            "refusing to post a {}-character body (cap {MAX_TRIAGE_BODY_CHARS})",
            body.chars().count()
        )));
    }
    Ok(())
}

/// The shared per-run and per-day budget for review actions
/// (comments and request-changes, steps 5-6): the concurrency and
/// daily SR caps govern SR filing only, so a PR flood could
/// otherwise spam comments and reviews and exhaust the forge
/// limits. One budget is shared across both stages in a run
/// (main creates it and passes it to both), with pacing between
/// posts and a stop after repeated failures. Interior mutability
/// so the budget can be shared as `&ActionBudget` through the
/// arm drivers.
pub struct ActionBudget {
    per_run_limit: usize,
    per_day_limit: usize,
    delay_ms: u64,
    used_this_run: std::cell::Cell<usize>,
    consecutive_failures: std::cell::Cell<usize>,
}

/// The most review actions one run may post, across both stages.
const MAX_REVIEW_ACTIONS_PER_RUN: usize = 25;
/// The most review actions one day may post, across all runs.
const MAX_REVIEW_ACTIONS_PER_DAY: usize = 100;
/// The pacing delay between two posted actions.
const REVIEW_ACTION_PACING_MS: u64 = 250;
/// Stop the arm after this many consecutive failed actions.
const MAX_CONSECUTIVE_ACTION_FAILURES: usize = 3;

impl ActionBudget {
    /// The production budget: 25 actions per run, 100 per day,
    /// 250 ms pacing between posts.
    pub fn new() -> Self {
        ActionBudget {
            per_run_limit: MAX_REVIEW_ACTIONS_PER_RUN,
            per_day_limit: MAX_REVIEW_ACTIONS_PER_DAY,
            delay_ms: REVIEW_ACTION_PACING_MS,
            used_this_run: std::cell::Cell::new(0),
            consecutive_failures: std::cell::Cell::new(0),
        }
    }

    /// A budget for tests: the same limits, no pacing delay.
    pub fn for_tests() -> Self {
        ActionBudget {
            per_run_limit: MAX_REVIEW_ACTIONS_PER_RUN,
            per_day_limit: MAX_REVIEW_ACTIONS_PER_DAY,
            delay_ms: 0,
            used_this_run: std::cell::Cell::new(0),
            consecutive_failures: std::cell::Cell::new(0),
        }
    }

    /// A budget for tests with a chosen per-run limit: the same
    /// per-day limit, no pacing delay. A one-unit budget lets a
    /// test pin whether a dry-run plan spends — a spending plan
    /// exhausts it, a free one leaves room for the next action.
    pub fn for_tests_with_run_limit(per_run_limit: usize) -> Self {
        ActionBudget {
            per_run_limit,
            per_day_limit: MAX_REVIEW_ACTIONS_PER_DAY,
            delay_ms: 0,
            used_this_run: std::cell::Cell::new(0),
            consecutive_failures: std::cell::Cell::new(0),
        }
    }

    /// True when another action may be spent: the per-run cap and
    /// the per-day cap (counted from the queue's action history,
    /// this UTC day) both still have room.
    pub fn can_spend(&self, queue: &ReviewQueue) -> bool {
        if self.used_this_run.get() >= self.per_run_limit {
            return false;
        }
        let now = now_unix();
        let day_start = now - (now % 86_400);
        let today = queue
            .entries()
            .iter()
            .flat_map(|r| r.action_history.iter())
            // An unparsable timestamp counts as today's: the
            // cap fails closed, like the retention rule keeps
            // unparsable `updated_at`.
            .filter(|a| a.at.parse::<u64>().map_or(true, |ts| ts >= day_start))
            .count();
        today < self.per_day_limit
    }

    /// Record a spent action (a posted comment or review): the
    /// per-run count grows and the failure streak resets.
    pub fn spend(&self) {
        self.used_this_run.set(self.used_this_run.get() + 1);
        self.consecutive_failures.set(0);
    }

    /// Record a failed action. True when the failure streak hit
    /// the threshold: the arm stops, so a broken forge or a
    /// systematic refusal does not burn the run on retries.
    pub fn note_failed(&self) -> bool {
        let failures = self.consecutive_failures.get() + 1;
        self.consecutive_failures.set(failures);
        failures >= MAX_CONSECUTIVE_ACTION_FAILURES
    }

    /// Sleep the pacing delay before the next post. A no-op when
    /// the delay is zero (tests).
    pub fn pace(&self) {
        if self.delay_ms > 0 {
            std::thread::sleep(std::time::Duration::from_millis(self.delay_ms));
        }
    }
}

impl Default for ActionBudget {
    fn default() -> Self {
        Self::new()
    }
}

/// The acting identity for a review action on one arm: the login
/// that would post the comment or request the changes. OBS has no
/// token-owner read, so the identity is the Basic username of the
/// instance's OBS credentials; Gitea resolves it from the token
/// owner (`whoami`). None when it cannot be resolved (an OBS
/// token with no username, a failed `whoami`): the caller fails
/// closed on any check that needs the identity.
pub(crate) fn acting_login(
    source: &dyn PullRequestSource,
    backend: PullRequestBackend,
    instance: &Instance,
) -> Option<String> {
    match backend {
        PullRequestBackend::Obs => match &instance.obs_credentials {
            Some(Credentials::Basic { username, .. }) => Some(username.clone()),
            _ => None,
        },
        PullRequestBackend::Gitea => source.whoami().ok().map(|user| user.login),
    }
}

/// The reviewer string an outstanding ask must carry for the
/// acting identity to hold it: geectl reads an OBS review's
/// asked-of target as `user <login>` (see
/// `ReviewTarget::describe`), and a Gitea review's as the login
/// (`@team` for a team review, which no login matches — a team
/// ask authorizes through a membership read, not a direct match).
fn asked_reviewer_for(backend: PullRequestBackend, login: &str) -> String {
    match backend {
        PullRequestBackend::Obs => format!("user {login}"),
        PullRequestBackend::Gitea => login.to_string(),
    }
}

/// True when a reviewer string names `asked`: the string is
/// `ReviewTarget::describe`, whose parts are joined with ", ", so
/// one ask can name several targets ("user freshcrab, group foo").
/// Every part is evaluated, exactly — a part naming the identity
/// matches, nothing else does. The server re-reads a declined
/// review with the element's full describe() string (the post flips
/// the state on the existing element, keeping its other by_*), so
/// this match is used wherever a re-read review is compared with
/// the acting identity or the posted opinion.
fn reviewer_names(reviewer: &str, asked: &str) -> bool {
    reviewer.split(", ").any(|part| part == asked)
}

/// Whether the acting identity holds an outstanding asked review
/// on the fresh pull request: a direct ask of the login (alone, or
/// as one target among several in a multi-target ask), or a team
/// (Gitea) or group (OBS) ask proven by a membership read.
/// A membership read that fails is an error: the caller fails
/// closed and the record is skipped, never acted on without
/// proven authority.
fn holds_asked_review(
    source: &dyn PullRequestSource,
    backend: PullRequestBackend,
    login: &str,
    fresh: &PullRequest,
) -> Result<bool, GeectlError> {
    let asked_reviewer = asked_reviewer_for(backend, login);
    if fresh
        .reviews
        .iter()
        .any(|r| r.state == OpinionState::Asked && reviewer_names(&r.reviewer, &asked_reviewer))
    {
        return Ok(true);
    }
    match backend {
        PullRequestBackend::Gitea => {
            for review in fresh
                .reviews
                .iter()
                .filter(|r| r.state == OpinionState::Asked)
            {
                if let Some(team_id) = review.team_id {
                    if source.is_team_member(team_id, login)? {
                        return Ok(true);
                    }
                }
            }
            Ok(false)
        }
        PullRequestBackend::Obs => {
            for review in fresh
                .reviews
                .iter()
                .filter(|r| r.state == OpinionState::Asked)
            {
                if let Some(group) = &review.group {
                    if source
                        .group_members(group)?
                        .iter()
                        .any(|member| member == login)
                    {
                        return Ok(true);
                    }
                }
            }
            Ok(false)
        }
    }
}

/// The durable id of a recorded request-changes action: the
/// reviewer's server-side name plus the head it was pinned to.
/// No server review id is carried on a review, so this composite
/// is the identity the recovery path matches on (actor + commit
/// + body).
fn review_action_id(reviewer: &str, commit: Option<&str>) -> String {
    match commit {
        Some(commit) => format!("{reviewer}@{commit}"),
        None => reviewer.to_string(),
    }
}

/// The outcome of a comment run across all instances.
#[derive(Debug, Default)]
pub struct CommentReport {
    pub instances: Vec<CommentInstanceReport>,
    pub unscannable: Vec<(String, String)>,
    /// Comments posted.
    pub posted: usize,
    /// Items whose comment was already recorded for the current
    /// fingerprint: skipped, never double-posted.
    pub skipped_unchanged: usize,
    /// Items whose comment was already on the server: adopted
    /// into the action history, not posted again.
    pub skipped_adopted: usize,
    /// Items whose snapshot this run did not refresh: skipped,
    /// never acted on a stale snapshot.
    pub skipped_not_refreshed: usize,
    /// Items that would post in dry-run: planned, nothing written.
    pub planned: usize,
    /// Items skipped for another reason (not actionable, a stale
    /// verdict, a body the guard refused, a failed server read):
    /// counted, never posted.
    pub skipped: usize,
    /// Items whose post failed.
    pub failed: usize,
}

/// The outcome of commenting on one instance on one backend.
#[derive(Debug, Default)]
pub struct CommentInstanceReport {
    pub alias: String,
    pub url: String,
    pub backend: String,
    pub posted: usize,
    pub skipped_unchanged: usize,
    pub skipped_adopted: usize,
    pub skipped_not_refreshed: usize,
    pub planned: usize,
    /// Items skipped for another reason (not actionable, a stale
    /// verdict, a body the guard refused, a failed server read):
    /// counted, never posted.
    pub skipped_other: usize,
    pub failed: usize,
    /// The comment run itself failed (no records commented on
    /// this arm).
    pub error: Option<String>,
    /// The arm was skipped before any comment ran (a misconfigured
    /// credential set).
    pub skipped: bool,
}

impl ArmReport for CommentInstanceReport {
    fn failed(alias: String, url: String, backend: String, error: String, skipped: bool) -> Self {
        CommentInstanceReport {
            alias,
            url,
            backend,
            error: Some(error),
            skipped,
            ..CommentInstanceReport::default()
        }
    }

    fn set_url(&mut self, url: String) {
        self.url = url;
    }
}

impl ArmSummary<CommentInstanceReport> for CommentReport {
    fn set_unscannable(&mut self, unscannable: Vec<(String, String)>) {
        self.unscannable = unscannable;
    }

    fn push_instance(&mut self, report: CommentInstanceReport) {
        self.instances.push(report);
    }

    fn accumulate(&mut self, report: &CommentInstanceReport) {
        self.posted += report.posted;
        self.skipped_unchanged += report.skipped_unchanged;
        self.skipped_adopted += report.skipped_adopted;
        self.skipped_not_refreshed += report.skipped_not_refreshed;
        self.planned += report.planned;
        self.skipped += report.skipped_other;
        self.failed += report.failed;
    }
}

/// The outcome of the trivial-fix grace stage (step 7, accept
/// stage) over all instances.
#[derive(Debug, Default)]
pub struct AcceptReport {
    pub instances: Vec<AcceptInstanceReport>,
    pub unscannable: Vec<(String, String)>,
    /// Triage comments posted.
    pub posted: usize,
    /// Grace periods started.
    pub graces_started: usize,
    /// Items whose comment was already recorded for the current
    /// fingerprint and whose grace already runs for it: skipped,
    /// never double-posted, never double-started.
    pub skipped_unchanged: usize,
    /// Items whose comment was already on the server: adopted
    /// into the action history, not posted again.
    pub skipped_adopted: usize,
    /// Items whose snapshot this run did not refresh: skipped,
    /// never acted on a stale snapshot.
    pub skipped_not_refreshed: usize,
    /// Items that would post in dry-run: planned, nothing written.
    pub planned: usize,
    /// Items skipped for another reason (not actionable, a stale
    /// verdict, a body the guard refused, a failed server read,
    /// an unresolvable grace tier): counted, never posted.
    pub skipped: usize,
    /// Items whose post failed.
    pub failed: usize,
    /// Items escalated because the grace tier could not be
    /// resolved on this backend (Gitea: no maintainer read).
    pub escalated: usize,
}

/// The outcome of the accept stage on one instance on one backend.
#[derive(Debug, Default)]
pub struct AcceptInstanceReport {
    pub alias: String,
    pub url: String,
    pub backend: String,
    pub posted: usize,
    pub graces_started: usize,
    pub skipped_unchanged: usize,
    pub skipped_adopted: usize,
    pub skipped_not_refreshed: usize,
    pub planned: usize,
    /// Items skipped for another reason (not actionable, a stale
    /// verdict, a body the guard refused, a failed server read,
    /// an unresolvable grace tier): counted, never posted.
    pub skipped_other: usize,
    pub failed: usize,
    pub escalated: usize,
    /// The accept run itself failed (no records acted on this arm).
    pub error: Option<String>,
    /// The arm was skipped before any accept ran (a misconfigured
    /// credential set).
    pub skipped: bool,
}

impl ArmReport for AcceptInstanceReport {
    fn failed(alias: String, url: String, backend: String, error: String, skipped: bool) -> Self {
        AcceptInstanceReport {
            alias,
            url,
            backend,
            error: Some(error),
            skipped,
            ..AcceptInstanceReport::default()
        }
    }

    fn set_url(&mut self, url: String) {
        self.url = url;
    }
}

impl ArmSummary<AcceptInstanceReport> for AcceptReport {
    fn set_unscannable(&mut self, unscannable: Vec<(String, String)>) {
        self.unscannable = unscannable;
    }

    fn push_instance(&mut self, report: AcceptInstanceReport) {
        self.instances.push(report);
    }

    fn accumulate(&mut self, report: &AcceptInstanceReport) {
        self.posted += report.posted;
        self.graces_started += report.graces_started;
        self.skipped_unchanged += report.skipped_unchanged;
        self.skipped_adopted += report.skipped_adopted;
        self.skipped_not_refreshed += report.skipped_not_refreshed;
        self.planned += report.planned;
        self.skipped += report.skipped_other;
        self.failed += report.failed;
        self.escalated += report.escalated;
    }
}

/// The outcome of a follow-up run across all instances.
#[derive(Debug, Default)]
pub struct FollowUpReport {
    pub instances: Vec<FollowUpInstanceReport>,
    pub unscannable: Vec<(String, String)>,
    /// Follow-up writes landed.
    pub followed_up: usize,
    /// Items whose follow-up was already recorded for the current
    /// fingerprint: skipped, never written twice.
    pub skipped_unchanged: usize,
    /// Items whose grace expired but no verifiable approval was
    /// read on the fresh snapshot: skipped, never written without
    /// an approval. The item waits for the next run, when a human
    /// may have approved.
    pub awaiting_approval: usize,
    /// Items whose snapshot this run did not refresh: skipped,
    /// never acted on a stale snapshot.
    pub skipped_not_refreshed: usize,
    /// Items whose write would land in dry-run: planned, nothing
    /// written.
    pub planned: usize,
    /// Items skipped for another reason (not actionable, a stale
    /// verdict, a fresh diff that is no longer trivial-only, a
    /// failed server read): counted, never written.
    pub skipped: usize,
    /// Items whose write failed.
    pub failed: usize,
    /// Items escalated for a human: a Gitea record the follow-up
    /// cannot run on (the accept stage escalates every Gitea
    /// record, so a Gitea record with an expired grace needs a
    /// human), an unreconciled action intent, or a failed write
    /// (validation: deterministic, needs repair; commit: ambiguous,
    /// may have landed). A failed commit counts in both `failed`
    /// and `escalated`: it failed and a human owns it now.
    pub escalated: usize,
}

/// The outcome of the follow-up stage on one instance on one backend.
#[derive(Debug, Default)]
pub struct FollowUpInstanceReport {
    pub alias: String,
    pub url: String,
    pub backend: String,
    pub followed_up: usize,
    pub skipped_unchanged: usize,
    pub awaiting_approval: usize,
    pub skipped_not_refreshed: usize,
    pub planned: usize,
    /// Items skipped for another reason (not actionable, a stale
    /// verdict, a fresh diff that is no longer trivial-only, a
    /// failed server read): counted, never written.
    pub skipped_other: usize,
    pub failed: usize,
    pub escalated: usize,
    /// The follow-up run itself failed (no records acted on this arm).
    pub error: Option<String>,
    /// The arm was skipped before any follow-up ran (a misconfigured
    /// credential set).
    pub skipped: bool,
}

impl ArmReport for FollowUpInstanceReport {
    fn failed(alias: String, url: String, backend: String, error: String, skipped: bool) -> Self {
        FollowUpInstanceReport {
            alias,
            url,
            backend,
            error: Some(error),
            skipped,
            ..FollowUpInstanceReport::default()
        }
    }

    fn set_url(&mut self, url: String) {
        self.url = url;
    }
}

impl ArmSummary<FollowUpInstanceReport> for FollowUpReport {
    fn set_unscannable(&mut self, unscannable: Vec<(String, String)>) {
        self.unscannable = unscannable;
    }

    fn push_instance(&mut self, report: FollowUpInstanceReport) {
        self.instances.push(report);
    }

    fn accumulate(&mut self, report: &FollowUpInstanceReport) {
        self.followed_up += report.followed_up;
        self.skipped_unchanged += report.skipped_unchanged;
        self.awaiting_approval += report.awaiting_approval;
        self.skipped_not_refreshed += report.skipped_not_refreshed;
        self.planned += report.planned;
        self.skipped += report.skipped_other;
        self.failed += report.failed;
        self.escalated += report.escalated;
    }
}

/// The executor id the review stages lock records under: the
/// assignment lock names the executor holding the item.
const REVIEWER_EXECUTOR: &str = "reviewer";

/// Post triage comments (step 5, comment-only stage): records
/// whose decided action is `comment`, on every scannable
/// instance arm, through geectl's `PullRequestClient::comment`.
/// No review-state changes. The stage must be ready
/// (`review_stage_ready`): off runs nothing, a misordered stage
/// refuses the run. A ruleset that fails to load refuses the run.
/// In dry-run the run prints what it would do and writes nothing
/// (no posts, no state file). A failure on one arm is recorded on
/// that arm and the run continues with the rest; a failure to
/// enumerate instances or to open/save the queue is returned to
/// the caller.
// The arm drivers take their inputs flat, like the other drivers
// here; the budget and the freshness token push this one past
// clippy's argument count.
#[allow(clippy::too_many_arguments)]
pub fn post_comments(
    config: &Config,
    own_filings: &[OwnFiling],
    http: &dyn geectl::http::HttpClient,
    queue: &mut Queue,
    ruleset_path: &str,
    dry_run: &DryRun,
    budget: &ActionBudget,
    freshness: Option<&str>,
    now: u64,
) -> Result<CommentReport, ReviewQueueError> {
    if !review_stage_ready(config, ReviewStage::Comment)? {
        return Ok(CommentReport::default());
    }
    let ruleset = Ruleset::load(ruleset_path)?;
    let mut queue = ReviewQueue::new(queue);
    let scan = enumerate_instances()
        .map_err(|e| ReviewQueueError(format!("cannot enumerate geectl instances: {e}")))?;
    post_comments_with_scan(
        config,
        own_filings,
        http,
        &mut queue,
        dry_run,
        scan,
        &ruleset,
        budget,
        freshness,
        now,
    )
}

/// Run the comment stage over an already-enumerated scan, so
/// tests drive the per-arm report construction without touching
/// the real geectl config or environment.
//
// The arm drivers take their inputs flat, like the other drivers
// here; the budget pushes this one past clippy's argument count.
#[allow(clippy::too_many_arguments)]
fn post_comments_with_scan(
    config: &Config,
    own_filings: &[OwnFiling],
    http: &dyn geectl::http::HttpClient,
    queue: &mut ReviewQueue,
    dry_run: &DryRun,
    scan: InstanceScan,
    ruleset: &Ruleset,
    budget: &ActionBudget,
    freshness: Option<&str>,
    now: u64,
) -> Result<CommentReport, ReviewQueueError> {
    run_arms(
        http,
        scan,
        config,
        own_filings,
        queue,
        dry_run,
        |source, backend, instance, config, _own_filings, queue, dry_run| {
            comment_on(
                source, backend, instance, queue, config, now, dry_run, ruleset, budget, freshness,
            )
        },
    )
}

/// Post triage comments for the records on one instance arm whose
/// decided action is `comment`. Each record's verdict is
/// re-derived from its snapshot and the ruleset: a record whose
/// stored verdict no longer matches the re-derived one is stale
/// (the ruleset changed since classification) and is skipped,
/// never acted on. The pull request is re-read right before
/// acting: only an Open request with the exact recorded binding
/// gets a comment, so a head or base change or a close between
/// classify and post produces a stale verdict, never a stale
/// comment. A re-run acts only on change: a comment already
/// recorded for the current fingerprint is skipped, and a comment
/// already on the server is adopted into the action history
/// instead of posted again — but only when it is ours (posted by
/// the acting identity, carrying the `freshcrab triage:` marker,
/// top-level). A failed server read fails closed: the item is
/// skipped, never posted blind. The shared action budget caps
/// the run and paces the posts; repeated failures stop the arm.
/// A snapshot this run did not refresh is stale: the acting stage
/// skips it, like classification does, so a refresh outage for an
/// instance never leaves last run's signals driving an action.
/// The stage dispatches from the actionable list (see
/// `ReviewQueue::actionable_prioritized`): targets run in
/// effective-priority order, and a record still in its self-filed
/// cooldown is never acted on — the cooldown is a timer before
/// the reviewer acts. Records already actioned still re-scan:
/// their skip/adopt accounting is re-verification, not a new
/// action. The stage takes the assignment lock on each record
/// before the server act (`lock_record`, executor `reviewer`)
/// and releases it once the outcome is recorded, mirroring the
/// dispatcher's queue-item locking: a record locked by another
/// executor is skipped, never stolen. Stale record locks are
/// reclaimed at the start of the arm, like the dispatcher's
/// per-run reclaim.
//
// The arm drivers take their inputs flat, like the other drivers
// here; the budget and the freshness token push this one past
// clippy's argument count.
#[allow(clippy::too_many_arguments)]
pub fn comment_on(
    source: &dyn PullRequestSource,
    backend: PullRequestBackend,
    instance: &Instance,
    queue: &mut ReviewQueue,
    config: &Config,
    now: u64,
    dry_run: &DryRun,
    ruleset: &Ruleset,
    budget: &ActionBudget,
    freshness: Option<&str>,
) -> CommentInstanceReport {
    let instance_alias = &instance.alias;
    let mut report = CommentInstanceReport {
        alias: instance_alias.to_string(),
        backend: backend.as_str().to_string(),
        ..CommentInstanceReport::default()
    };
    // Lock recovery, like the dispatcher's per-run reclaim: locks
    // a crashed run left behind are reclaimed (requeued, or parked
    // when they carry an unreconciled action intent) before the arm
    // acts, so a stale lock never pins a record past a restart.
    let reclaimed = queue.reclaim_stale_records(now, dry_run);
    if dry_run.live() && (reclaimed.requeued > 0 || reclaimed.parked > 0) {
        eprintln!(
            "reclaimed {} stale record locks ({} requeued, {} parked with unreconciled intent)",
            reclaimed.requeued + reclaimed.parked,
            reclaimed.requeued,
            reclaimed.parked
        );
    }
    let geectl_dry = geectl::obs::DryRun::new(dry_run.enabled());
    // The acting identity is resolved once per arm, not once per
    // record, so a flaky `whoami` cannot change the adoption
    // decision mid-arm.
    let acting = acting_login(source, backend, instance);
    // The daemon core dispatches from `actionable_prioritized`
    // (see `ReviewQueue::actionable_prioritized`): the stage
    // takes its targets in that order — effective priority,
    // already-attempted first, hotfix first behind security — so
    // the shared action budget is spent on the highest-priority
    // items first. Records already actioned still re-scan, in
    // queue order after the actionable ones: their skip/adopt
    // accounting is re-verification, not a new action.
    let actionable: Vec<ReviewRecord> = queue
        .actionable_prioritized(config, now)
        .into_iter()
        .cloned()
        .collect();
    let mut targets: Vec<ReviewRecord> = queue
        .entries()
        .iter()
        .filter(|r| {
            r.instance == *instance_alias
                && r.backend == backend.as_str()
                && r.status != "terminal"
                && r.status != "escalated"
                && r.action.as_deref() == Some("comment")
        })
        .cloned()
        .collect();
    targets.sort_by_key(|r| {
        actionable
            .iter()
            .position(|a| a.instance == r.instance && a.reference == r.reference)
            .unwrap_or(usize::MAX)
    });
    for (i, record) in targets.iter().enumerate() {
        // A record still in its self-filed cooldown is never
        // acted on: the cooldown is a timer before the reviewer
        // acts, and the actionable list excludes it. Records
        // already actioned re-scan regardless: the cooldown
        // expired before they were acted on (or a hotfix
        // bypassed it), and their skip/adopt accounting is
        // re-verification, not a new action.
        if record.status != "actioned" && ReviewQueue::cooldown_active(record, now) {
            // An unreadable cooldown waits like a live one
            // (fail-closed) — but say so loudly: the record waits
            // forever on this value until an operator clears it.
            if unreadable_wait(record.cooldown_until.as_deref()) {
                warn_unreadable_wait(record, "cooldown_until", record.cooldown_until.as_deref());
            }
            report.skipped_other += 1;
            continue;
        }
        let Some(stored) = &record.signal_snapshot else {
            report.skipped_other += 1;
            continue;
        };
        let snapshot: SignalSnapshot = match serde_json::from_value(stored.clone()) {
            Ok(snapshot) => snapshot,
            Err(e) => {
                eprintln!(
                    "warning: cannot parse stored signal snapshot for {} on {instance_alias}: {e}; skipping",
                    record.reference
                );
                report.skipped_other += 1;
                continue;
            }
        };
        // A snapshot this run did not refresh is stale: skip it
        // rather than acting on last run's signals after a
        // failed refresh.
        if let Some(token) = freshness {
            if snapshot.freshness != token {
                eprintln!(
                    "warning: snapshot for {} on {instance_alias} was not refreshed this run; skipping",
                    record.reference
                );
                report.skipped_not_refreshed += 1;
                continue;
            }
        }
        let reference: PullRequestRef = match record.reference.parse() {
            Ok(reference) => reference,
            Err(e) => {
                eprintln!(
                    "warning: cannot parse stored review ref {:?} on {instance_alias}: {e}; skipping",
                    record.reference
                );
                report.skipped_other += 1;
                continue;
            }
        };
        // Re-derive the verdict: the stored one may be stale.
        let verdict = classify(ruleset, &snapshot);
        if verdict.action != "comment"
            || verdict.tier != record.tier
            || verdict.rule.as_deref() != record.matched_rule.as_deref()
        {
            eprintln!(
                "warning: stored verdict for {} on {instance_alias} no longer matches the ruleset; skipping",
                record.reference
            );
            report.skipped_other += 1;
            continue;
        }
        let body = triage_comment_body(&snapshot, &verdict);
        if let Err(e) = check_comment_body(&body).and_then(|()| check_body_size(&body)) {
            eprintln!(
                "warning: refusing to comment on {} on {instance_alias}: {e}",
                record.reference
            );
            report.skipped_other += 1;
            continue;
        }
        let fingerprint = classification_fingerprint(&ruleset.version, &snapshot, &record.binding);
        if queue.action_recorded(instance_alias, &record.reference, "comment", &fingerprint) {
            report.skipped_unchanged += 1;
            continue;
        }
        // Live binding and status re-check, right before acting:
        // the pull request is re-read and its fresh binding
        // compared with the recorded one — a head or base change
        // or a close between classify and post produces a stale
        // verdict, so anything but Open with the exact recorded
        // binding fails closed and the item is skipped.
        let Some(stored_binding) = &record.binding else {
            eprintln!(
                "warning: no binding recorded for {} on {instance_alias}; skipping (cannot re-check before acting)",
                record.reference
            );
            report.skipped_other += 1;
            continue;
        };
        let fresh = match source.show(&reference) {
            Ok(pr) => pr,
            Err(e) => {
                eprintln!(
                    "warning: cannot re-read {} on {instance_alias}: {e}; skipping (never act unverified)",
                    record.reference
                );
                report.skipped_other += 1;
                continue;
            }
        };
        if fresh.status != PullRequestStatus::Open {
            eprintln!(
                "warning: {} on {instance_alias} is no longer open ({}); skipping",
                record.reference,
                fresh.status.as_str()
            );
            report.skipped_other += 1;
            continue;
        }
        if binding_of(&fresh) != *stored_binding {
            eprintln!(
                "warning: binding for {} on {instance_alias} changed since classification; skipping",
                record.reference
            );
            report.skipped_other += 1;
            continue;
        }
        let server_comments = match source.comments(&reference) {
            Ok(comments) => comments,
            Err(e) => {
                eprintln!(
                    "warning: cannot list comments on {} on {instance_alias}: {e}; skipping (never post blind)",
                    record.reference
                );
                report.skipped_other += 1;
                continue;
            }
        };
        // Adoption needs more than the body: the comment must be
        // ours — posted by the acting identity, carrying the
        // stable `freshcrab triage:` marker, and top-level (not a
        // diff or threaded reply). A body anyone can predict is
        // not an identity: without the actor, a participant who
        // posts the deterministic body first would suppress ours.
        // An unresolvable acting identity never adopts: the
        // comment is posted instead.
        if let Some(existing) = server_comments.iter().find(|c| {
            c.body == body
                && c.body.starts_with("freshcrab triage: ")
                && c.parent_id.is_none()
                && c.diff_target.is_none()
                && acting.as_deref().is_some_and(|login| c.author == login)
        }) {
            queue.record_action(
                instance_alias,
                &record.reference,
                "comment",
                &existing.id.to_string(),
                &fingerprint,
            );
            report.skipped_adopted += 1;
            continue;
        }
        // Take the assignment lock before the server act: the
        // reviewer owns the record while it posts, and a record
        // locked by another executor is skipped, never stolen
        // (mirroring the dispatcher's queue-item lock). The
        // adoption check above needed no lock: it only records
        // what the server already shows.
        match queue.lock_record(
            instance_alias,
            &record.reference,
            REVIEWER_EXECUTOR,
            now,
            dry_run,
        ) {
            Ok(true) => {}
            Ok(false) => {
                // No such record or dry-run (no lock taken). In
                // live mode the record is gone from the queue —
                // the target came from it, so this is unreachable
                // in practice — and the write below must not run
                // without the lock: skip it. In dry-run the
                // planned path below records nothing either way.
                if dry_run.live() {
                    eprintln!(
                        "warning: record {} on {instance_alias} is gone from the queue; skipping",
                        record.reference
                    );
                    report.skipped_other += 1;
                    continue;
                }
            }
            Err(e) => {
                eprintln!(
                    "warning: cannot lock {} on {instance_alias}: {e}; skipping",
                    record.reference
                );
                report.skipped_other += 1;
                continue;
            }
        }
        if !budget.can_spend(queue) {
            eprintln!(
                "warning: review action budget exhausted; skipping comment on {} on {instance_alias}",
                record.reference
            );
            queue.unlock_record(instance_alias, &record.reference, dry_run);
            report.skipped_other += 1;
            continue;
        }
        if !dry_run.allow(&format!(
            "comment on {} on {instance_alias}",
            record.reference
        )) {
            queue.unlock_record(instance_alias, &record.reference, dry_run);
            budget.spend();
            report.planned += 1;
            continue;
        }
        budget.pace();
        let mut stop_arm = false;
        match source.comment(&reference, &body, &geectl_dry) {
            Ok(Some(comment)) => {
                queue.record_action(
                    instance_alias,
                    &record.reference,
                    "comment",
                    &comment.id.to_string(),
                    &fingerprint,
                );
                budget.spend();
                report.posted += 1;
            }
            Ok(None) => {
                eprintln!(
                    "warning: comment on {} on {instance_alias} returned no comment in live mode; skipping",
                    record.reference
                );
                report.failed += 1;
                if budget.note_failed() {
                    report.skipped_other += targets.len() - i - 1;
                    stop_arm = true;
                }
            }
            Err(e) => {
                eprintln!(
                    "warning: cannot comment on {} on {instance_alias}: {e}",
                    record.reference
                );
                report.failed += 1;
                if budget.note_failed() {
                    report.skipped_other += targets.len() - i - 1;
                    stop_arm = true;
                }
            }
        }
        // Release the lock once the outcome is recorded: the lock
        // is the assignment marker while the reviewer acts, not a
        // status — a recorded outcome needs no lock.
        queue.unlock_record(instance_alias, &record.reference, dry_run);
        if stop_arm {
            break;
        }
    }
    report
}

/// The binding of a freshly read pull request (step 6): the
/// source and target repositories and their commits — the OBS
/// source revision when the action pins one, the PR head and
/// base on Gitea. Compared with the record's stored binding
/// right before acting.
fn binding_of(pr: &PullRequest) -> ReviewBinding {
    ReviewBinding {
        source_repository: pr.source.repository.clone(),
        source_commit: pr.source.commit.clone(),
        target_repository: pr.target.repository.clone(),
        target_commit: pr.target.commit.clone(),
    }
}

/// The outcome of a request-changes run across all instances.
#[derive(Debug, Default)]
pub struct RequestChangesReport {
    pub instances: Vec<RequestChangesInstanceReport>,
    pub unscannable: Vec<(String, String)>,
    /// Changes requested.
    pub requested: usize,
    /// Items whose request-changes was already recorded for the
    /// current fingerprint: skipped, never re-requested.
    pub skipped_unchanged: usize,
    /// Items whose review state is already changes-requested on
    /// the server: skipped, never re-requested.
    pub skipped_already_requested: usize,
    /// Items whose snapshot this run did not refresh: skipped,
    /// never acted on a stale snapshot.
    pub skipped_not_refreshed: usize,
    /// Items that would request changes in dry-run: planned,
    /// nothing written.
    pub planned: usize,
    /// Items skipped for another reason (not actionable, a stale
    /// verdict, a body the guard refused, a binding mismatch, a
    /// failed server read): counted, never acted on.
    pub skipped: usize,
    /// Items whose request failed.
    pub failed: usize,
}

/// The outcome of requesting changes on one instance on one
/// backend.
#[derive(Debug, Default)]
pub struct RequestChangesInstanceReport {
    pub alias: String,
    pub url: String,
    pub backend: String,
    pub requested: usize,
    pub skipped_unchanged: usize,
    pub skipped_already_requested: usize,
    pub skipped_not_refreshed: usize,
    pub planned: usize,
    /// Items skipped for another reason (not actionable, a stale
    /// verdict, a body the guard refused, a binding mismatch, a
    /// failed server read): counted, never acted on.
    pub skipped_other: usize,
    pub failed: usize,
    /// The request-changes run itself failed (no records acted
    /// on this arm).
    pub error: Option<String>,
    /// The arm was skipped before any request ran (a
    /// misconfigured credential set).
    pub skipped: bool,
}

impl ArmReport for RequestChangesInstanceReport {
    fn failed(alias: String, url: String, backend: String, error: String, skipped: bool) -> Self {
        RequestChangesInstanceReport {
            alias,
            url,
            backend,
            error: Some(error),
            skipped,
            ..RequestChangesInstanceReport::default()
        }
    }

    fn set_url(&mut self, url: String) {
        self.url = url;
    }
}

impl ArmSummary<RequestChangesInstanceReport> for RequestChangesReport {
    fn set_unscannable(&mut self, unscannable: Vec<(String, String)>) {
        self.unscannable = unscannable;
    }

    fn push_instance(&mut self, report: RequestChangesInstanceReport) {
        self.instances.push(report);
    }

    fn accumulate(&mut self, report: &RequestChangesInstanceReport) {
        self.requested += report.requested;
        self.skipped_unchanged += report.skipped_unchanged;
        self.skipped_already_requested += report.skipped_already_requested;
        self.skipped_not_refreshed += report.skipped_not_refreshed;
        self.planned += report.planned;
        self.skipped += report.skipped_other;
        self.failed += report.failed;
    }
}

/// Request changes (step 6, reject stage): records whose decided
/// action is `request-changes`, on every scannable instance arm,
/// through geectl's `PullRequestClient::request_changes`. A
/// review-level act only: it never declines the request itself.
/// The stage must be ready (`review_stage_ready`): off runs
/// nothing, a misordered stage refuses the run. A ruleset that
/// fails to load refuses the run. In dry-run the run prints what
/// it would do and writes nothing (no requests, no state file).
/// A failure on one arm is recorded on that arm and the run
/// continues with the rest; a failure to enumerate instances or
/// to open/save the queue is returned to the caller.
// The arm drivers take their inputs flat, like the other drivers
// here; the budget and the freshness token push this one past
// clippy's argument count.
#[allow(clippy::too_many_arguments)]
pub fn request_changes(
    config: &Config,
    own_filings: &[OwnFiling],
    http: &dyn geectl::http::HttpClient,
    queue: &mut Queue,
    ruleset_path: &str,
    dry_run: &DryRun,
    budget: &ActionBudget,
    freshness: Option<&str>,
    now: u64,
) -> Result<RequestChangesReport, ReviewQueueError> {
    if !review_stage_ready(config, ReviewStage::RequestChanges)? {
        return Ok(RequestChangesReport::default());
    }
    let ruleset = Ruleset::load(ruleset_path)?;
    let mut queue = ReviewQueue::new(queue);
    let scan = enumerate_instances()
        .map_err(|e| ReviewQueueError(format!("cannot enumerate geectl instances: {e}")))?;
    request_changes_with_scan(
        config,
        own_filings,
        http,
        &mut queue,
        dry_run,
        scan,
        &ruleset,
        budget,
        freshness,
        now,
    )
}

/// Run the request-changes stage over an already-enumerated
/// scan, so tests drive the per-arm report construction without
/// touching the real geectl config or environment.
//
// The arm drivers take their inputs flat, like the other drivers
// here; the budget pushes this one past clippy's argument count.
#[allow(clippy::too_many_arguments)]
fn request_changes_with_scan(
    config: &Config,
    own_filings: &[OwnFiling],
    http: &dyn geectl::http::HttpClient,
    queue: &mut ReviewQueue,
    dry_run: &DryRun,
    scan: InstanceScan,
    ruleset: &Ruleset,
    budget: &ActionBudget,
    freshness: Option<&str>,
    now: u64,
) -> Result<RequestChangesReport, ReviewQueueError> {
    run_arms(
        http,
        scan,
        config,
        own_filings,
        queue,
        dry_run,
        |source, backend, instance, config, _own_filings, queue, dry_run| {
            request_changes_on(
                source, backend, instance, queue, config, now, dry_run, ruleset, budget, freshness,
            )
        },
    )
}

/// Request changes on the records on one instance arm whose
/// decided action is `request-changes`. Each record's verdict is
/// re-derived from its snapshot and the ruleset: a record whose
/// stored verdict no longer matches the re-derived one is stale
/// (the ruleset changed since classification) and is skipped,
/// never acted on. The binding is re-checked right before acting:
/// the pull request is re-read and its fresh binding compared
/// with the recorded one — a mismatch, a missing binding, a
/// failed re-read, or a no-longer-open request fails closed and
/// the item is skipped. The review state is re-read too: changes
/// already requested mean the item is skipped, never re-requested
/// — and when the server's changes-requested review is ours (the
/// acting identity, on the pinned head, with this body) it is
/// adopted into the action history, so a post whose local record
/// was lost is recovered instead of re-requested. Authority is
/// verified, not assumed: the acting identity must hold an
/// outstanding asked review — a direct user ask, or a team or
/// group ask proven by a membership read (`team_member_get` on
/// Gitea, `group_members` on OBS). A membership read that fails
/// fails closed: the record is skipped. A re-run acts
/// only on change: a request already
/// recorded for the current fingerprint is skipped. On a Gitea
/// ref the review is pinned to the fresh head commit; on OBS no
/// pin is passed. The review text is the triage comment body,
/// checked by the same guard as a posted comment. After a post,
/// the request is re-read and the review verified on the pinned
/// head: a definite mismatch escalates the record for a human,
/// and a failed re-read records nothing (the next run recovers
/// it). The shared action budget caps the run and paces the
/// posts; repeated failures stop the arm. A snapshot this run
/// did not refresh is stale: the acting stage skips it, like
/// classification does, so a refresh outage for an instance
/// never leaves last run's signals driving an action. The stage
/// dispatches from the actionable list (see
/// `ReviewQueue::actionable_prioritized`): targets run in
/// effective-priority order, and a record still in its self-filed
/// cooldown is never acted on — the cooldown is a timer before
/// the reviewer acts. Records already actioned still re-scan:
/// their skip/adopt accounting is re-verification, not a new
/// action. The stage takes the assignment lock on each record
/// before the server act (`lock_record`, executor `reviewer`)
/// and releases it once the outcome is recorded, mirroring the
/// dispatcher's queue-item locking: a record locked by another
/// executor is skipped, never stolen. Stale record locks are
/// reclaimed at the start of the arm, like the dispatcher's
/// per-run reclaim.
//
// The arm drivers take their inputs flat, like the other drivers
// here; the budget and the freshness token push this one past
// clippy's argument count.
#[allow(clippy::too_many_arguments)]
pub fn request_changes_on(
    source: &dyn PullRequestSource,
    backend: PullRequestBackend,
    instance: &Instance,
    queue: &mut ReviewQueue,
    config: &Config,
    now: u64,
    dry_run: &DryRun,
    ruleset: &Ruleset,
    budget: &ActionBudget,
    freshness: Option<&str>,
) -> RequestChangesInstanceReport {
    let instance_alias = &instance.alias;
    let mut report = RequestChangesInstanceReport {
        alias: instance_alias.to_string(),
        backend: backend.as_str().to_string(),
        ..RequestChangesInstanceReport::default()
    };
    // Lock recovery, like the dispatcher's per-run reclaim: locks
    // a crashed run left behind are reclaimed (requeued, or parked
    // when they carry an unreconciled action intent) before the arm
    // acts, so a stale lock never pins a record past a restart.
    let reclaimed = queue.reclaim_stale_records(now, dry_run);
    if dry_run.live() && (reclaimed.requeued > 0 || reclaimed.parked > 0) {
        eprintln!(
            "reclaimed {} stale record locks ({} requeued, {} parked with unreconciled intent)",
            reclaimed.requeued + reclaimed.parked,
            reclaimed.requeued,
            reclaimed.parked
        );
    }
    let geectl_dry = geectl::obs::DryRun::new(dry_run.enabled());
    // The acting identity is resolved once per arm, not once per
    // record, so a flaky `whoami` cannot change the adoption or
    // authority decision mid-arm.
    let acting = acting_login(source, backend, instance);
    // The daemon core dispatches from `actionable_prioritized`
    // (see `ReviewQueue::actionable_prioritized`): the stage
    // takes its targets in that order — effective priority,
    // already-attempted first, hotfix first behind security — so
    // the shared action budget is spent on the highest-priority
    // items first. Records already actioned still re-scan, in
    // queue order after the actionable ones: their skip/adopt
    // accounting is re-verification, not a new action.
    let actionable: Vec<ReviewRecord> = queue
        .actionable_prioritized(config, now)
        .into_iter()
        .cloned()
        .collect();
    let mut targets: Vec<ReviewRecord> = queue
        .entries()
        .iter()
        .filter(|r| {
            r.instance == *instance_alias
                && r.backend == backend.as_str()
                && r.status != "terminal"
                && r.status != "escalated"
                && r.action.as_deref() == Some("request-changes")
        })
        .cloned()
        .collect();
    targets.sort_by_key(|r| {
        actionable
            .iter()
            .position(|a| a.instance == r.instance && a.reference == r.reference)
            .unwrap_or(usize::MAX)
    });
    for (i, record) in targets.iter().enumerate() {
        // A record still in its self-filed cooldown is never
        // acted on: the cooldown is a timer before the reviewer
        // acts, and the actionable list excludes it. Records
        // already actioned re-scan regardless: the cooldown
        // expired before they were acted on (or a hotfix
        // bypassed it), and their skip/adopt accounting is
        // re-verification, not a new action.
        if record.status != "actioned" && ReviewQueue::cooldown_active(record, now) {
            // An unreadable cooldown waits like a live one
            // (fail-closed) — but say so loudly: the record waits
            // forever on this value until an operator clears it.
            if unreadable_wait(record.cooldown_until.as_deref()) {
                warn_unreadable_wait(record, "cooldown_until", record.cooldown_until.as_deref());
            }
            report.skipped_other += 1;
            continue;
        }
        let Some(stored) = &record.signal_snapshot else {
            report.skipped_other += 1;
            continue;
        };
        let snapshot: SignalSnapshot = match serde_json::from_value(stored.clone()) {
            Ok(snapshot) => snapshot,
            Err(e) => {
                eprintln!(
                    "warning: cannot parse stored signal snapshot for {} on {instance_alias}: {e}; skipping",
                    record.reference
                );
                report.skipped_other += 1;
                continue;
            }
        };
        // A snapshot this run did not refresh is stale: skip it
        // rather than acting on last run's signals after a
        // failed refresh.
        if let Some(token) = freshness {
            if snapshot.freshness != token {
                eprintln!(
                    "warning: snapshot for {} on {instance_alias} was not refreshed this run; skipping",
                    record.reference
                );
                report.skipped_not_refreshed += 1;
                continue;
            }
        }
        let reference: PullRequestRef = match record.reference.parse() {
            Ok(reference) => reference,
            Err(e) => {
                eprintln!(
                    "warning: cannot parse stored review ref {:?} on {instance_alias}: {e}; skipping",
                    record.reference
                );
                report.skipped_other += 1;
                continue;
            }
        };
        // Re-derive the verdict: the stored one may be stale.
        let verdict = classify(ruleset, &snapshot);
        if verdict.action != "request-changes"
            || verdict.tier != record.tier
            || verdict.rule.as_deref() != record.matched_rule.as_deref()
        {
            eprintln!(
                "warning: stored verdict for {} on {instance_alias} no longer matches the ruleset; skipping",
                record.reference
            );
            report.skipped_other += 1;
            continue;
        }
        let body = triage_comment_body(&snapshot, &verdict);
        if let Err(e) = check_comment_body(&body).and_then(|()| check_body_size(&body)) {
            eprintln!(
                "warning: refusing to request changes on {} on {instance_alias}: {e}",
                record.reference
            );
            report.skipped_other += 1;
            continue;
        }
        let fingerprint = classification_fingerprint(&ruleset.version, &snapshot, &record.binding);
        if queue.action_recorded(
            instance_alias,
            &record.reference,
            "request-changes",
            &fingerprint,
        ) {
            report.skipped_unchanged += 1;
            continue;
        }
        // No binding recorded: nothing to re-check against —
        // fail closed, never act unpinned.
        let Some(stored_binding) = &record.binding else {
            eprintln!(
                "warning: no binding recorded for {} on {instance_alias}; skipping (cannot re-check before acting)",
                record.reference
            );
            report.skipped_other += 1;
            continue;
        };
        // Binding re-check, right before acting: re-read the
        // pull request and compare its fresh binding with the
        // recorded one.
        let fresh = match source.show(&reference) {
            Ok(pr) => pr,
            Err(e) => {
                eprintln!(
                    "warning: cannot re-read {} on {instance_alias}: {e}; skipping (never act unverified)",
                    record.reference
                );
                report.skipped_other += 1;
                continue;
            }
        };
        if fresh.status != PullRequestStatus::Open {
            eprintln!(
                "warning: {} on {instance_alias} is no longer open ({}); skipping",
                record.reference,
                fresh.status.as_str()
            );
            report.skipped_other += 1;
            continue;
        }
        if binding_of(&fresh) != *stored_binding {
            eprintln!(
                "warning: binding for {} on {instance_alias} changed since classification; skipping",
                record.reference
            );
            report.skipped_other += 1;
            continue;
        }
        // The head the review would pin to: the Gitea head, or
        // the OBS binding's source revision (None when the
        // request carries no pinned rev).
        let expected_head: Option<&str> = match backend {
            PullRequestBackend::Obs => stored_binding.source_commit.as_deref(),
            PullRequestBackend::Gitea => fresh.source.commit.as_deref(),
        };
        let fresh_review = review_state(&fresh);
        if fresh_review.state == "changes_requested" {
            // Already requested on the server. Adopt it when it
            // is ours — the acting identity, with this body —
            // so a post whose local record was lost (a crash
            // between the post and the save) is recovered
            // instead of re-requested. Anyone else's
            // changes-requested review is just skipped, never
            // adopted. The head check below is vacuous by
            // construction — on Gitea the expected head IS the
            // fresh head, on OBS the binding-equality check
            // above already implies it — because no commit is carried
            // on a review: adoption matches
            // on (reviewer, state, body) only, and the durable
            // id records the head the review was read at.
            let adopted = match &acting {
                Some(login) => {
                    let reviewer = asked_reviewer_for(backend, login);
                    let head_ok = match expected_head {
                        Some(head) => fresh.source.commit.as_deref() == Some(head),
                        None => true,
                    };
                    head_ok
                        && fresh.reviews.iter().any(|r| {
                            r.state == OpinionState::ChangesRequested
                                && reviewer_names(&r.reviewer, &reviewer)
                                && r.comment == body
                        })
                }
                None => false,
            };
            if adopted {
                let reviewer = asked_reviewer_for(backend, acting.as_deref().unwrap_or_default());
                queue.record_action(
                    instance_alias,
                    &record.reference,
                    "request-changes",
                    &review_action_id(&reviewer, expected_head),
                    &fingerprint,
                );
            }
            report.skipped_already_requested += 1;
            continue;
        }
        // Authority: only act when a review is outstanding for
        // the acting identity. The token owner can act without
        // one; the aggregate state does not prove assignment.
        // A team or group ask authorizes only when a membership
        // read proves the acting identity holds it; a failed
        // read fails closed and the record is skipped.
        let Some(login) = &acting else {
            eprintln!(
                "warning: cannot resolve the acting identity for {} on {instance_alias}; skipping (authority unverifiable)",
                record.reference
            );
            report.skipped_other += 1;
            continue;
        };
        match holds_asked_review(source, backend, login, &fresh) {
            Ok(true) => {}
            Ok(false) => {
                eprintln!(
                    "warning: no review is asked of {} for {} on {instance_alias}; skipping (no authority to request changes)",
                    asked_reviewer_for(backend, login),
                    record.reference
                );
                report.skipped_other += 1;
                continue;
            }
            Err(e) => {
                eprintln!(
                    "warning: cannot prove a team or group ask for {login} for {} on {instance_alias}: {e}; skipping (authority unverifiable)",
                    record.reference
                );
                report.skipped_other += 1;
                continue;
            }
        }
        // Take the assignment lock before the server act: the
        // reviewer owns the record while it requests changes, and
        // a record locked by another executor is skipped, never
        // stolen (mirroring the dispatcher's queue-item lock). The
        // adoption check above needed no lock: it only records
        // what the server already shows.
        match queue.lock_record(
            instance_alias,
            &record.reference,
            REVIEWER_EXECUTOR,
            now,
            dry_run,
        ) {
            Ok(true) => {}
            Ok(false) => {
                // No such record or dry-run (no lock taken). In
                // live mode the record is gone from the queue —
                // the target came from it, so this is unreachable
                // in practice — and the write below must not run
                // without the lock: skip it. In dry-run the
                // planned path below records nothing either way.
                if dry_run.live() {
                    eprintln!(
                        "warning: record {} on {instance_alias} is gone from the queue; skipping",
                        record.reference
                    );
                    report.skipped_other += 1;
                    continue;
                }
            }
            Err(e) => {
                eprintln!(
                    "warning: cannot lock {} on {instance_alias}: {e}; skipping",
                    record.reference
                );
                report.skipped_other += 1;
                continue;
            }
        }
        if !budget.can_spend(queue) {
            eprintln!(
                "warning: review action budget exhausted; skipping request-changes on {} on {instance_alias}",
                record.reference
            );
            queue.unlock_record(instance_alias, &record.reference, dry_run);
            report.skipped_other += 1;
            continue;
        }
        if !dry_run.allow(&format!(
            "request changes on {} on {instance_alias}",
            record.reference
        )) {
            queue.unlock_record(instance_alias, &record.reference, dry_run);
            budget.spend();
            report.planned += 1;
            continue;
        }
        // On Gitea the review is pinned to the fresh head commit
        // (geectl re-checks the head itself); on OBS no pin is
        // passed — geectl refuses one.
        let commit = match backend {
            PullRequestBackend::Obs => None,
            PullRequestBackend::Gitea => fresh.source.commit.as_deref(),
        };
        budget.pace();
        let mut stop_arm = false;
        match source.request_changes(&reference, Some(&body), commit, &geectl_dry) {
            Ok(Some(opinion)) => {
                // Post-read verification: the pin is
                // best-effort — a push landing between the
                // re-read and the post attaches the review to
                // the old head. Re-read and verify the review is
                // visible, on the pinned head, by the acting
                // identity, with this body. A failed re-read is
                // not a mismatch: the action is not recorded and
                // the next run recovers it through the
                // already-requested adoption above. A definite
                // mismatch escalates the record for a human.
                match source.show(&reference) {
                    Ok(post) => {
                        let head_ok = post.source.commit.as_deref() == expected_head;
                        let review_visible = post.reviews.iter().any(|r| {
                            r.state == OpinionState::ChangesRequested
                                && reviewer_names(&r.reviewer, &opinion.reviewer)
                                && r.comment == body
                        });
                        if post.status == PullRequestStatus::Open && head_ok && review_visible {
                            queue.record_action(
                                instance_alias,
                                &record.reference,
                                "request-changes",
                                &review_action_id(&opinion.reviewer, expected_head),
                                &fingerprint,
                            );
                            budget.spend();
                            report.requested += 1;
                        } else {
                            eprintln!(
                                "warning: request-changes posted for {} on {instance_alias} but the post-read does not show it on the pinned head; escalating",
                                record.reference
                            );
                            queue.escalate(
                                instance_alias,
                                &record.reference,
                                "Request-changes was posted but the post-read does not show it on the pinned head.",
                                Some(
                                    "Did the request-changes review land on the right commit?",
                                ),
                                &fingerprint,
                            );
                            report.failed += 1;
                            if budget.note_failed() {
                                report.skipped_other += targets.len() - i - 1;
                                stop_arm = true;
                            }
                        }
                    }
                    Err(e) => {
                        eprintln!(
                            "warning: cannot re-read {} on {instance_alias} after requesting changes ({e}); not recording the action",
                            record.reference
                        );
                        report.failed += 1;
                        if budget.note_failed() {
                            report.skipped_other += targets.len() - i - 1;
                            stop_arm = true;
                        }
                    }
                }
            }
            Ok(None) => {
                eprintln!(
                    "warning: request changes on {} on {instance_alias} returned no review in live mode; skipping",
                    record.reference
                );
                report.failed += 1;
                if budget.note_failed() {
                    report.skipped_other += targets.len() - i - 1;
                    stop_arm = true;
                }
            }
            Err(e) => {
                eprintln!(
                    "warning: cannot request changes on {} on {instance_alias}: {e}",
                    record.reference
                );
                report.failed += 1;
                if budget.note_failed() {
                    report.skipped_other += targets.len() - i - 1;
                    stop_arm = true;
                }
            }
        }
        // Release the lock once the outcome is recorded: the lock
        // is the assignment marker while the reviewer acts, not a
        // status — a recorded outcome needs no lock.
        queue.unlock_record(instance_alias, &record.reference, dry_run);
        if stop_arm {
            break;
        }
    }
    report
}

/// Start trivial-fix grace periods (step 7, accept stage):
/// records whose decided action is `accept-trivial`. For each,
/// the stage posts the triage comment — with the grace period
/// the owner gets — and records the grace on the record: the
/// tier resolved from the authority indexes
/// (`maintainers(project, package)`), the deadline `now` plus
/// the tier's days. The tier is a read, not a guess: a
/// non-empty maintainer list is the package tier (7 days); an
/// empty list is the factory tier (1 day); a failed maintainer
/// read fails closed and the item is skipped, retried next run.
/// The project tier (3 days) is unreachable through this read —
/// the maintainer read cannot tell a project maintainer from a
/// package one — so a project-maintained package gets the
/// package tier, never a shorter grace. On Gitea the tier
/// cannot be resolved through the existing reads at all, so the
/// record is escalated for a human instead of acted on. A
/// re-run acts only on change: a comment already recorded for
/// the current fingerprint skips, and a comment already on the
/// server is adopted — but a grace already running for the same
/// content fingerprint is never restarted, and a content move
/// starts a fresh grace. The stage takes the assignment lock on
/// each record before the server act and releases it once the
/// outcome is recorded. The shared action budget caps the run
/// and paces the posts; repeated failures stop the arm. A
/// snapshot this run did not refresh is stale: the acting stage
/// skips it, like classification does.
//
// The arm drivers take their inputs flat, like the other drivers
// here; the budget and the freshness token push this one past
// clippy's argument count.
#[allow(clippy::too_many_arguments)]
pub fn act_accept_trivial(
    config: &Config,
    own_filings: &[OwnFiling],
    http: &dyn geectl::http::HttpClient,
    queue: &mut Queue,
    ruleset_path: &str,
    dry_run: &DryRun,
    budget: &ActionBudget,
    freshness: Option<&str>,
    now: u64,
) -> Result<AcceptReport, ReviewQueueError> {
    if !review_stage_ready(config, ReviewStage::Accept)? {
        return Ok(AcceptReport::default());
    }
    let ruleset = Ruleset::load(ruleset_path)?;
    let mut queue = ReviewQueue::new(queue);
    let scan = enumerate_instances()
        .map_err(|e| ReviewQueueError(format!("cannot enumerate geectl instances: {e}")))?;
    act_accept_trivial_with_scan(
        config,
        own_filings,
        http,
        &mut queue,
        dry_run,
        scan,
        &ruleset,
        budget,
        freshness,
        now,
    )
}

/// Run the accept stage over an already-enumerated scan, so
/// tests drive the per-arm report construction without touching
/// the real geectl config or environment.
//
// The arm drivers take their inputs flat, like the other drivers
// here; the budget and the freshness token push this one past
// clippy's argument count.
#[allow(clippy::too_many_arguments)]
fn act_accept_trivial_with_scan(
    config: &Config,
    own_filings: &[OwnFiling],
    http: &dyn geectl::http::HttpClient,
    queue: &mut ReviewQueue,
    dry_run: &DryRun,
    scan: InstanceScan,
    ruleset: &Ruleset,
    budget: &ActionBudget,
    freshness: Option<&str>,
    now: u64,
) -> Result<AcceptReport, ReviewQueueError> {
    run_arms(
        http,
        scan,
        config,
        own_filings,
        queue,
        dry_run,
        |source, backend, instance, config, _own_filings, queue, dry_run| {
            accept_trivial_on(
                source, backend, instance, queue, config, now, dry_run, ruleset, budget, freshness,
            )
        },
    )
}

/// Resolve the trivial-fix grace tier for a snapshot from the
/// authority indexes: the maintainers of the target package.
/// Returns the tier and its days from the record's
/// `GracePeriods` (package 7, project 3, factory 1): a
/// non-empty maintainer list is the package tier, an empty list
/// the factory tier. The days live in one place — the record's
/// grace periods — never in stage constants. The project tier
/// (3 days) is unreachable through this read — the maintainer
/// read cannot tell a project maintainer from a package one —
/// so a project-maintained package gets the package tier, never
/// a shorter grace. The error names why the tier could not be
/// resolved: a target that does not split into project/package,
/// or a failed maintainer read. Both fail closed in the caller.
fn resolve_grace_tier(
    source: &dyn PullRequestSource,
    snapshot: &SignalSnapshot,
    grace_periods: &GracePeriods,
) -> Result<(&'static str, u64), String> {
    let Some((project, package)) = split_project_package(&snapshot.target_repository) else {
        return Err(format!(
            "target repository {:?} does not split into project/package",
            snapshot.target_repository
        ));
    };
    match source.maintainers(project, package) {
        Ok(maintainers) => {
            if maintainers.is_empty() {
                Ok(("factory", grace_periods.factory_maintainer_days))
            } else {
                Ok(("package", grace_periods.package_maintainer_days))
            }
        }
        Err(e) => Err(format!("maintainer read failed: {e}")),
    }
}

/// The grace deadline `days` after `now`: `now + days * 86_400`,
/// checked. The days come from the record's grace periods, which
/// are deserialized from the hand-editable queue store, so an
/// unchecked multiply/add wraps to a wrong (possibly
/// immediately-due) deadline in release and panics in debug.
/// None on overflow: the caller fails closed.
fn grace_deadline(now: u64, days: u64) -> Option<u64> {
    days.checked_mul(86_400)?.checked_add(now)
}

/// The time the running grace period started: the seed stored at
/// `set_grace` time. A stored seed is read, never re-derived from
/// the hand-editable grace periods — a days edit after seeding
/// must not shift or reactivate the deadline (fail-open
/// direction). The stored seed counts only alongside a readable
/// deadline it precedes; an incoherent pair fails closed. Only a
/// grace seeded before the seed was recorded (old queue files,
/// which carry no seed) falls back to the deadline minus the
/// tier's days. None when neither yields a seed. An
/// approval given before this time may have been given for an
/// earlier head — the grace restarts on a fingerprint move, so
/// the seed is when the current head was classified — but a fast
/// approval of the current head can predate it too; either way it
/// cannot be proven to target the current head. The caller fails
/// closed on None.
fn grace_started_at(record: &ReviewRecord) -> Option<u64> {
    let until = record.grace_until.as_deref()?.parse::<u64>().ok()?;
    if let Some(stored) = record
        .grace_started
        .as_deref()
        .and_then(|seed| seed.parse::<u64>().ok())
    {
        if stored <= until {
            return Some(stored);
        }
        return None;
    }
    let days = match record.grace_tier.as_deref() {
        Some("package") => record.grace_periods.package_maintainer_days,
        Some("project") => record.grace_periods.project_maintainer_days,
        Some("factory") => record.grace_periods.factory_maintainer_days,
        _ => return None,
    };
    until.checked_sub(days.checked_mul(86_400)?)
}

/// Parse an approval timestamp to epoch seconds: strict RFC 3339
/// first, then OBS's naive UTC form (a missing offset means UTC).
/// OBS review timestamps carry no offset (`2010-12-28T00:11:22`
/// in geectl's fixtures), while the strict parser refuses them —
/// every real OBS approval would take the no-timestamp arm and
/// wait forever. Appending `Z` to a naive value is exact: only a
/// value with no offset parses after the append, and a value
/// malformed any other way still fails.
fn parse_approval_timestamp(value: &str) -> Option<i64> {
    crate::version::parse_rfc3339_to_epoch(value)
        .or_else(|| crate::version::parse_rfc3339_to_epoch(&format!("{value}Z")))
}

/// The clock-skew margin between the forge clock (which stamps
/// approval times) and the host clock (which stamps the grace
/// seed and `now`): an approval timestamp within this margin of
/// either bound is still the approval for the current head.
const APPROVAL_CLOCK_SKEW_SECS: i64 = 300;

/// The largest single file the follow-up write reads: a
/// `.changes` file is small text, and an unbounded `cat_bytes`
/// would let a hostile submission exhaust memory on the read.
/// Enforced twice: the source listing at the resolved revision
/// is checked before any byte is read
/// (`check_follow_up_file_sizes`), and the read itself is
/// bounded to this cap plus one byte (`read_follow_up_file`),
/// so an unlisted or unsized file never materializes whole —
/// the listing is a pre-check, the bounded read is the
/// enforcement, and the post-read check
/// (`check_follow_up_file_size`) stays as the authority for a
/// server that ignores the range.
const MAX_FOLLOW_UP_FILE_BYTES: usize = 1_048_576;

/// Bytes percent-encoding encodes in an OBS path segment:
/// everything non-alphanumeric except `-_.~:` — geectl's
/// path-segment set, so the bounded read builds the same public
/// source URL `cat_bytes` builds (`:` is the OBS project
/// separator; `+` is encoded, unlike freshcrab's own
/// `encode_path`, which passes it through).
const OBS_PATH_SEGMENT_ENCODE_SET: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'_')
    .remove(b'.')
    .remove(b'~')
    .remove(b':');

/// The non-self approvals in `review`: approved reviews whose
/// reviewer is not the asked reviewer (the acting identity's own
/// approval never authorizes its own write), in server order.
fn non_self_approvals<'a>(review: &'a ReviewSignal, asked: &str) -> Vec<&'a ReviewEntry> {
    review
        .reviews
        .iter()
        .filter(|r| r.state == "approved" && !reviewer_names(&r.reviewer, asked))
        .collect()
}

/// Whether an approval timestamp binds to the running grace: the
/// approval must postdate the grace seed (an approval given for
/// an earlier head cannot authorize this one) and must not lie in
/// the future past the skew margin (the forge clock runs ahead of
/// the host clock by at most the margin). A missing timestamp or
/// a missing seed binds nothing.
fn approval_fresh(at: Option<i64>, seed: Option<u64>, now: u64) -> bool {
    match (at, seed) {
        (Some(at), Some(seed)) => {
            at >= seed as i64 - APPROVAL_CLOCK_SKEW_SECS
                && at <= now as i64 + APPROVAL_CLOCK_SKEW_SECS
        }
        _ => false,
    }
}

/// The freshest usable approval in `review`: the first non-self
/// approval whose timestamp binds to the running grace. A stale
/// first approval never shadows a fresh later one from another
/// reviewer, or the record waits forever for a re-approval
/// nothing prompts. `None` when no approval qualifies.
fn select_fresh_approval<'a>(
    review: &'a ReviewSignal,
    asked: &str,
    seed: Option<u64>,
    now: u64,
) -> Option<&'a ReviewEntry> {
    non_self_approvals(review, asked).into_iter().find(|r| {
        approval_fresh(
            r.when.as_deref().and_then(parse_approval_timestamp),
            seed,
            now,
        )
    })
}

/// Start trivial-fix grace periods on the records on one
/// instance arm whose decided action is `accept-trivial`. Each
/// record's verdict is re-derived from its snapshot and the
/// ruleset: a record whose stored verdict no longer matches the
/// re-derived one is stale (the ruleset changed since
/// classification) and is skipped, never acted on. The pull
/// request is re-read right before acting: only an Open request
/// with the exact recorded binding gets a comment, so a head or
/// base change or a close between classify and post produces a
/// stale verdict, never a stale comment. The grace tier is
/// resolved from the authority indexes
/// (`maintainers(project, package)`): a non-empty list is the
/// package tier (7 days), an empty list the factory tier (1
/// day); a failed maintainer read fails closed and the item is
/// skipped. The project tier (3 days) is unreachable through
/// this read, so a project-maintained package gets the package
/// tier, never a shorter grace. On Gitea the tier cannot be
/// resolved through the existing reads at all, so the record is
/// escalated for a human instead of acted on. A re-run acts only
/// on change: a comment already recorded for the current
/// fingerprint is skipped, and a comment already on the server
/// is adopted into the action history instead of posted again —
/// but only when it is ours (posted by the acting identity,
/// carrying the `freshcrab triage:` marker, top-level). The
/// adoption match is a prefix match on the full body, grace line
/// included: the grace line carries the tier and days, resolved
/// from a live read, so a posted comment carrying an older tier
/// is not adopted — a fresh comment posts with the current
/// duration instead of seeding a grace the owner was never told.
/// A grace already running for the
/// current content fingerprint is never restarted; a content move
/// starts a fresh grace. The stage takes the assignment lock on
/// each record before the server act (`lock_record`, executor
/// `reviewer`) and releases it once the outcome is recorded,
/// mirroring the dispatcher's queue-item locking: a record
/// locked by another executor is skipped, never stolen. Stale
/// record locks are reclaimed at the start of the arm, like the
/// dispatcher's per-run reclaim. A snapshot this run did not
/// refresh is stale: the acting stage skips it, like
/// classification does, so a refresh outage for an instance
/// never leaves last run's signals driving an action. The stage
/// dispatches from the actionable list (see
/// `ReviewQueue::actionable_prioritized`): targets run in
/// effective-priority order, and a record still in its self-filed
/// cooldown is never acted on — the cooldown is a timer before
/// the reviewer acts. Records already actioned still re-scan:
/// their skip/adopt accounting is re-verification, not a new
/// action. The shared action budget caps the run and paces the
/// posts; repeated failures stop the arm.
//
// The arm drivers take their inputs flat, like the other drivers
// here; the budget and the freshness token push this one past
// clippy's argument count.
#[allow(clippy::too_many_arguments)]
pub fn accept_trivial_on(
    source: &dyn PullRequestSource,
    backend: PullRequestBackend,
    instance: &Instance,
    queue: &mut ReviewQueue,
    config: &Config,
    now: u64,
    dry_run: &DryRun,
    ruleset: &Ruleset,
    budget: &ActionBudget,
    freshness: Option<&str>,
) -> AcceptInstanceReport {
    let instance_alias = &instance.alias;
    let mut report = AcceptInstanceReport {
        alias: instance_alias.to_string(),
        backend: backend.as_str().to_string(),
        ..AcceptInstanceReport::default()
    };
    // Lock recovery, like the dispatcher's per-run reclaim: locks
    // a crashed run left behind are reclaimed (requeued, or parked
    // when they carry an unreconciled action intent) before the arm
    // acts, so a stale lock never pins a record past a restart.
    let reclaimed = queue.reclaim_stale_records(now, dry_run);
    if dry_run.live() && (reclaimed.requeued > 0 || reclaimed.parked > 0) {
        eprintln!(
            "reclaimed {} stale record locks ({} requeued, {} parked with unreconciled intent)",
            reclaimed.requeued + reclaimed.parked,
            reclaimed.requeued,
            reclaimed.parked
        );
    }
    let geectl_dry = geectl::obs::DryRun::new(dry_run.enabled());
    // The acting identity is resolved once per arm, not once per
    // record, so a flaky `whoami` cannot change the adoption
    // decision mid-arm.
    let acting = acting_login(source, backend, instance);
    // The daemon core dispatches from `actionable_prioritized`
    // (see `ReviewQueue::actionable_prioritized`): the stage
    // takes its targets in that order — effective priority,
    // already-attempted first, hotfix first behind security — so
    // the shared action budget is spent on the highest-priority
    // items first. Records already actioned still re-scan, in
    // queue order after the actionable ones: their skip/adopt
    // accounting is re-verification, not a new action.
    let actionable: Vec<ReviewRecord> = queue
        .actionable_prioritized(config, now)
        .into_iter()
        .cloned()
        .collect();
    let mut targets: Vec<ReviewRecord> = queue
        .entries()
        .iter()
        .filter(|r| {
            r.instance == *instance_alias
                && r.backend == backend.as_str()
                && r.status != "terminal"
                && r.status != "escalated"
                && r.action.as_deref() == Some("accept-trivial")
        })
        .cloned()
        .collect();
    targets.sort_by_key(|r| {
        actionable
            .iter()
            .position(|a| a.instance == r.instance && a.reference == r.reference)
            .unwrap_or(usize::MAX)
    });
    for (i, record) in targets.iter().enumerate() {
        // A record still in its self-filed cooldown is never
        // acted on: the cooldown is a timer before the reviewer
        // acts, and the actionable list excludes it. Records
        // already actioned re-scan regardless: the cooldown
        // expired before they were acted on (or a hotfix
        // bypassed it), and their skip/adopt accounting is
        // re-verification, not a new action.
        if record.status != "actioned" && ReviewQueue::cooldown_active(record, now) {
            // An unreadable cooldown waits like a live one
            // (fail-closed) — but say so loudly: the record waits
            // forever on this value until an operator clears it.
            if unreadable_wait(record.cooldown_until.as_deref()) {
                warn_unreadable_wait(record, "cooldown_until", record.cooldown_until.as_deref());
            }
            report.skipped_other += 1;
            continue;
        }
        let Some(stored) = &record.signal_snapshot else {
            report.skipped_other += 1;
            continue;
        };
        let snapshot: SignalSnapshot = match serde_json::from_value(stored.clone()) {
            Ok(snapshot) => snapshot,
            Err(e) => {
                eprintln!(
                    "warning: cannot parse stored signal snapshot for {} on {instance_alias}: {e}; skipping",
                    record.reference
                );
                report.skipped_other += 1;
                continue;
            }
        };
        // A snapshot this run did not refresh is stale: skip it
        // rather than acting on last run's signals after a
        // failed refresh.
        if let Some(token) = freshness {
            if snapshot.freshness != token {
                eprintln!(
                    "warning: snapshot for {} on {instance_alias} was not refreshed this run; skipping",
                    record.reference
                );
                report.skipped_not_refreshed += 1;
                continue;
            }
        }
        let reference: PullRequestRef = match record.reference.parse() {
            Ok(reference) => reference,
            Err(e) => {
                eprintln!(
                    "warning: cannot parse stored review ref {:?} on {instance_alias}: {e}; skipping",
                    record.reference
                );
                report.skipped_other += 1;
                continue;
            }
        };
        // Re-derive the verdict: the stored one may be stale.
        let verdict = classify(ruleset, &snapshot);
        if verdict.action != "accept-trivial"
            || verdict.tier != record.tier
            || verdict.rule.as_deref() != record.matched_rule.as_deref()
        {
            eprintln!(
                "warning: stored verdict for {} on {instance_alias} no longer matches the ruleset; skipping",
                record.reference
            );
            report.skipped_other += 1;
            continue;
        }
        let fingerprint = classification_fingerprint(&ruleset.version, &snapshot, &record.binding);
        // The grace is seeded for the content fingerprint, not
        // the full one (see `content_fingerprint`): a review-only
        // change moves the full fingerprint but never the grace.
        let grace_fingerprint = content_fingerprint(&ruleset.version, &snapshot, &record.binding);
        // A follow-up already recorded for this content is never
        // seeded again: the write landed and the grace was spent,
        // so a fresh grace here would only re-arm a record the
        // follow-up stage has finished with.
        if queue.action_recorded(
            instance_alias,
            &record.reference,
            "follow-up",
            &grace_fingerprint,
        ) {
            report.skipped_unchanged += 1;
            continue;
        }
        // Whether a grace already runs for this content: the seed
        // is only ever written when none runs (below). A
        // review-only change reposts the comment but leaves the
        // seed standing — re-seeding would move the seed past the
        // approval that authorizes the follow-up and stall the
        // record forever.
        // A grace whose deadline does not parse is not running:
        // only a corrupt record can carry one (`set_grace` always
        // writes a parseable deadline), and treating it as running
        // would warn forever instead of re-seeding a valid grace.
        let grace_running = record.grace_fingerprint.as_deref() == Some(grace_fingerprint.as_str())
            && record
                .grace_until
                .as_deref()
                .is_some_and(|until| until.parse::<u64>().is_ok());
        let comment_done =
            queue.action_recorded(instance_alias, &record.reference, "comment", &fingerprint);
        // A grace already running for this content needs
        // nothing: the comment is up and the deadline runs.
        if comment_done && grace_running {
            report.skipped_unchanged += 1;
            continue;
        }
        // Live binding and status re-check, right before acting:
        // the pull request is re-read and its fresh binding
        // compared with the recorded one — a head or base change
        // or a close between classify and post produces a stale
        // verdict, so anything but Open with the exact recorded
        // binding fails closed and the item is skipped.
        let Some(stored_binding) = &record.binding else {
            eprintln!(
                "warning: no binding recorded for {} on {instance_alias}; skipping (cannot re-check before acting)",
                record.reference
            );
            report.skipped_other += 1;
            continue;
        };
        let fresh = match source.show(&reference) {
            Ok(pr) => pr,
            Err(e) => {
                eprintln!(
                    "warning: cannot re-read {} on {instance_alias}: {e}; skipping (never act unverified)",
                    record.reference
                );
                report.skipped_other += 1;
                continue;
            }
        };
        if fresh.status != PullRequestStatus::Open {
            eprintln!(
                "warning: {} on {instance_alias} is no longer open ({}); skipping",
                record.reference,
                fresh.status.as_str()
            );
            report.skipped_other += 1;
            continue;
        }
        if binding_of(&fresh) != *stored_binding {
            eprintln!(
                "warning: binding for {} on {instance_alias} changed since classification; skipping",
                record.reference
            );
            report.skipped_other += 1;
            continue;
        }
        // The grace tier is a read, not a guess. On Gitea no
        // maintainer read covers the arm, so the record is
        // escalated for a human instead of acted on.
        if !matches!(backend, PullRequestBackend::Obs) {
            let reason =
                "cannot resolve the grace tier on Gitea: no maintainer read covers the Gitea arm";
            queue.escalate(
                instance_alias,
                &record.reference,
                reason,
                verdict.question.as_deref(),
                &fingerprint,
            );
            report.escalated += 1;
            continue;
        }
        let (tier, days) = match resolve_grace_tier(source, &snapshot, &record.grace_periods) {
            Ok(tier) => tier,
            Err(reason) => {
                eprintln!(
                    "warning: cannot resolve the grace tier for {} on {instance_alias}: {reason}; skipping",
                    record.reference
                );
                report.skipped_other += 1;
                continue;
            }
        };
        // The deadline is computed before anything posts: a
        // record whose deadline overflows gets no comment and no
        // grace, so the owner is never told a duration the queue
        // cannot seed.
        let deadline = match grace_deadline(now, days) {
            Some(deadline) => deadline,
            None => {
                eprintln!(
                    "warning: grace deadline overflows for {} on {instance_alias} ({days} days); skipping",
                    record.reference
                );
                report.skipped_other += 1;
                continue;
            }
        };
        let base_body = triage_comment_body(&snapshot, &verdict);
        let day_word = if days == 1 { "day" } else { "days" };
        let body = format!(
            "{base_body}\ngrace: the owner has {days} {day_word} ({tier} maintainer) to fix the trivial finding."
        );
        if let Err(e) = check_comment_body(&body).and_then(|()| check_body_size(&body)) {
            eprintln!(
                "warning: refusing to accept-trivial on {} on {instance_alias}: {e}",
                record.reference
            );
            report.skipped_other += 1;
            continue;
        }
        // Adoption, when the comment is not already recorded:
        // a comment already on the server is adopted into the
        // action history instead of posted again — but only
        // when it is ours (posted by the acting identity,
        // carrying the `freshcrab triage:` marker, top-level)
        // and its grace line matches the current tier and days.
        // A tier drift leaves the owner a stale duration in
        // the posted comment, so a comment carrying an older
        // tier is not adopted — a fresh comment posts with the
        // current duration instead.
        let mut adopted = false;
        if !comment_done {
            let server_comments = match source.comments(&reference) {
                Ok(comments) => comments,
                Err(e) => {
                    eprintln!(
                        "warning: cannot list comments on {} on {instance_alias}: {e}; skipping (never post blind)",
                        record.reference
                    );
                    report.skipped_other += 1;
                    continue;
                }
            };
            if let Some(existing) = server_comments.iter().find(|c| {
                c.body.starts_with(&body)
                    && c.body.starts_with("freshcrab triage: ")
                    && c.parent_id.is_none()
                    && c.diff_target.is_none()
                    && acting.as_deref().is_some_and(|login| c.author == login)
            }) {
                queue.record_action(
                    instance_alias,
                    &record.reference,
                    "comment",
                    &existing.id.to_string(),
                    &fingerprint,
                );
                adopted = true;
                report.skipped_adopted += 1;
            }
        }
        // Take the assignment lock before the server act: the
        // reviewer owns the record while it posts, and a record
        // locked by another executor is skipped, never stolen
        // (mirroring the dispatcher's queue-item lock). The
        // adoption check above needed no lock: it only records
        // what the server already shows.
        let mut locked = false;
        let mut stop_arm = false;
        let mut posted_ok = comment_done || adopted;
        if !comment_done && !adopted {
            match queue.lock_record(
                instance_alias,
                &record.reference,
                REVIEWER_EXECUTOR,
                now,
                dry_run,
            ) {
                Ok(true) => {
                    locked = true;
                }
                Ok(false) => {
                    // No lock taken: in live mode the record is
                    // gone from the queue, so the write below must
                    // not run without it; in dry-run the planned
                    // path below records nothing either way.
                    if dry_run.live() {
                        eprintln!(
                            "warning: record {} on {instance_alias} is gone from the queue; skipping",
                            record.reference
                        );
                        report.skipped_other += 1;
                        continue;
                    }
                }
                Err(e) => {
                    eprintln!(
                        "warning: cannot lock {} on {instance_alias}: {e}; skipping",
                        record.reference
                    );
                    report.skipped_other += 1;
                    continue;
                }
            }
            if !budget.can_spend(queue) {
                eprintln!(
                    "warning: review action budget exhausted; skipping accept-trivial on {} on {instance_alias}",
                    record.reference
                );
                queue.unlock_record(instance_alias, &record.reference, dry_run);
                report.skipped_other += 1;
                continue;
            }
            if !dry_run.allow(&format!(
                "comment on {} on {instance_alias}",
                record.reference
            )) {
                queue.unlock_record(instance_alias, &record.reference, dry_run);
                budget.spend();
                report.planned += 1;
                continue;
            }
            budget.pace();
            match source.comment(&reference, &body, &geectl_dry) {
                Ok(Some(comment)) => {
                    queue.record_action(
                        instance_alias,
                        &record.reference,
                        "comment",
                        &comment.id.to_string(),
                        &fingerprint,
                    );
                    budget.spend();
                    report.posted += 1;
                    posted_ok = true;
                }
                Ok(None) => {
                    eprintln!(
                        "warning: comment on {} on {instance_alias} returned no comment in live mode; skipping",
                        record.reference
                    );
                    report.failed += 1;
                    if budget.note_failed() {
                        report.skipped_other += targets.len() - i - 1;
                        stop_arm = true;
                    }
                }
                Err(e) => {
                    eprintln!(
                        "warning: cannot comment on {} on {instance_alias}: {e}",
                        record.reference
                    );
                    report.failed += 1;
                    if budget.note_failed() {
                        report.skipped_other += targets.len() - i - 1;
                        stop_arm = true;
                    }
                }
            }
            if stop_arm {
                queue.unlock_record(instance_alias, &record.reference, dry_run);
                break;
            }
            // A failed post starts no grace: the owner was
            // never told.
            if !posted_ok {
                queue.unlock_record(instance_alias, &record.reference, dry_run);
                continue;
            }
        }
        // Start the grace — unless one already runs for this
        // content (see `grace_running` above): the comment may
        // have reposted on a review-only change, but the seed
        // stands. In dry-run the grace is planned, never started.
        if grace_running {
            // The comment is up (posted this run, adopted from
            // the server, or recorded earlier); the deadline
            // keeps running from its original seed.
            if locked {
                queue.unlock_record(instance_alias, &record.reference, dry_run);
            }
            continue;
        }
        if !dry_run.allow(&format!(
            "accept-trivial grace on {} on {instance_alias}",
            record.reference
        )) {
            if locked {
                queue.unlock_record(instance_alias, &record.reference, dry_run);
            }
            // No budget spend here: starting a grace is a local
            // write, so the live path spends nothing — unlike the
            // comment plan above, which mirrors a live post.
            // Spending on the plan would let dry-run exhaust the
            // shared budget live never spends and under-report
            // what live will post.
            report.planned += 1;
            continue;
        }
        queue.set_grace(
            instance_alias,
            &record.reference,
            deadline,
            tier,
            &grace_fingerprint,
            now,
        );
        report.graces_started += 1;
        // Release the lock once the outcome is recorded: the lock
        // is the assignment marker while the reviewer acts, not a
        // status — a recorded outcome needs no lock.
        if locked {
            queue.unlock_record(instance_alias, &record.reference, dry_run);
        }
    }
    report
}
/// Apply the follow-up write (stage 7b, follow-up stage): records
/// whose trivial-fix grace expired, on every scannable instance
/// arm, through geectl's working-copy `commit`. The stage must be
/// ready (`review_stage_ready`): off runs nothing, a misordered
/// stage refuses the run. A ruleset that fails to load refuses the
/// run. In dry-run the run prints what it would do and writes
/// nothing (no commits, no state file). A failure on one arm is
/// recorded on that arm and the run continues with the rest; a
/// failure to enumerate instances or to open/save the queue is
/// returned to the caller.
//
// The arm drivers take their inputs flat, like the other drivers
// here; the budget and the freshness token push this one past
// clippy's argument count.
#[allow(clippy::too_many_arguments)]
pub fn act_follow_up(
    config: &Config,
    own_filings: &[OwnFiling],
    http: &dyn geectl::http::HttpClient,
    queue: &mut Queue,
    ruleset_path: &str,
    dry_run: &DryRun,
    budget: &ActionBudget,
    freshness: Option<&str>,
    now: u64,
) -> Result<FollowUpReport, ReviewQueueError> {
    if !review_stage_ready(config, ReviewStage::FollowUp)? {
        return Ok(FollowUpReport::default());
    }
    let ruleset = Ruleset::load(ruleset_path)?;
    let mut queue = ReviewQueue::new(queue);
    let scan = enumerate_instances()
        .map_err(|e| ReviewQueueError(format!("cannot enumerate geectl instances: {e}")))?;
    act_follow_up_with_scan(
        config,
        own_filings,
        http,
        &mut queue,
        dry_run,
        scan,
        &ruleset,
        budget,
        freshness,
        now,
    )
}

/// Run the follow-up stage over an already-enumerated scan, so
/// tests drive the per-arm report construction without touching
/// the real geectl config or environment.
//
// The arm drivers take their inputs flat, like the other drivers
// here; the budget and the freshness token push this one past
// clippy's argument count.
#[allow(clippy::too_many_arguments)]
fn act_follow_up_with_scan(
    config: &Config,
    own_filings: &[OwnFiling],
    http: &dyn geectl::http::HttpClient,
    queue: &mut ReviewQueue,
    dry_run: &DryRun,
    scan: InstanceScan,
    ruleset: &Ruleset,
    budget: &ActionBudget,
    freshness: Option<&str>,
    now: u64,
) -> Result<FollowUpReport, ReviewQueueError> {
    run_arms(
        http,
        scan,
        config,
        own_filings,
        queue,
        dry_run,
        |source, backend, instance, config, _own_filings, queue, dry_run| {
            follow_up_trivial_on(
                source, backend, instance, queue, config, now, dry_run, ruleset, budget, freshness,
                http,
            )
        },
    )
}

/// Act on the records on one instance arm whose trivial-fix grace
/// expired. Each record's verdict is re-derived from its snapshot
/// and the ruleset: a record whose stored verdict no longer matches
/// the re-derived one is stale (the ruleset changed since
/// classification) and is skipped, never acted on. The pull request
/// is re-read right before acting: only an Open request with the
/// exact recorded binding gets a follow-up, so a head or base change
/// or a close between classify and write produces a stale verdict,
/// never a stale write. The approval is read from the same fresh
/// snapshot: an Approved review by a reviewer other than the acting
/// identity, with the review signal `approved` (no outstanding ask
/// or changes-requested) — without it the item waits for the next
/// run, never written. The fresh diff is re-derived trivial-only:
/// a diff that is no longer a changelog-only change is skipped,
/// never written. The write goes through geectl's working-copy
/// `commit` (see `follow_up_write_obs`): the changed files are
/// read whole from the source package at the reviewed revision and
/// written into a target checkout at the recorded target revision.
/// On Gitea the follow-up cannot run at all — the accept stage
/// escalates every Gitea record, so a Gitea record that reaches
/// the stage is escalated for a human instead of acted on. The
/// stage takes the assignment lock on each record before the server
/// act (`lock_record`, executor `reviewer`) and releases it once
/// the outcome is recorded, mirroring the dispatcher's queue-item
/// locking: a record locked by another executor is skipped, never
/// stolen. Stale record locks are reclaimed at the start of the arm,
/// like the dispatcher's per-run reclaim. A snapshot this run did
/// not refresh is stale: the acting stage skips it, like
/// classification does, so a refresh outage for an instance never
/// leaves last run's signals driving an action. The stage dispatches
/// from the actionable list (see `ReviewQueue::actionable_prioritized`):
/// targets run in effective-priority order, and a record still in its
/// self-filed cooldown is never acted on — the cooldown is a timer
/// before the reviewer acts. Records already actioned still re-scan:
/// their skip accounting is re-verification, not a new action. The
/// shared action budget caps the run and paces the writes; repeated
/// failures stop the arm. A follow-up already recorded for the
/// current fingerprint is never written twice; the grace is cleared
/// once the write lands, so the record stops being a target.
//
// The arm drivers take their inputs flat, like the other drivers
// here; the budget and the freshness token push this one past
// clippy's argument count.
#[allow(clippy::too_many_arguments)]
pub fn follow_up_trivial_on(
    source: &dyn PullRequestSource,
    backend: PullRequestBackend,
    instance: &Instance,
    queue: &mut ReviewQueue,
    config: &Config,
    now: u64,
    dry_run: &DryRun,
    ruleset: &Ruleset,
    budget: &ActionBudget,
    freshness: Option<&str>,
    http: &dyn geectl::http::HttpClient,
) -> FollowUpInstanceReport {
    let instance_alias = &instance.alias;
    let mut report = FollowUpInstanceReport {
        alias: instance_alias.to_string(),
        backend: backend.as_str().to_string(),
        ..FollowUpInstanceReport::default()
    };
    // Lock recovery, like the dispatcher's per-run reclaim: locks
    // a crashed run left behind are reclaimed (requeued, or parked
    // when they carry an unreconciled action intent) before the arm
    // acts, so a stale lock never pins a record past a restart.
    let reclaimed = queue.reclaim_stale_records(now, dry_run);
    if dry_run.live() && (reclaimed.requeued > 0 || reclaimed.parked > 0) {
        eprintln!(
            "reclaimed {} stale record locks ({} requeued, {} parked with unreconciled intent)",
            reclaimed.requeued + reclaimed.parked,
            reclaimed.requeued,
            reclaimed.parked
        );
    }
    let geectl_dry = geectl::obs::DryRun::new(dry_run.enabled());
    // The acting identity is resolved once per arm, not once per
    // record, so a flaky `whoami` cannot change the approval
    // decision mid-arm.
    let acting = acting_login(source, backend, instance);
    // The daemon core dispatches from `actionable_prioritized`
    // (see `ReviewQueue::actionable_prioritized`): the stage
    // takes its targets in that order — effective priority,
    // already-attempted first, hotfix first behind security — so
    // the shared action budget is spent on the highest-priority
    // items first. Records already actioned still re-scan, in
    // queue order after the actionable ones: their skip
    // accounting is re-verification, not a new action.
    let actionable: Vec<ReviewRecord> = queue
        .actionable_prioritized(config, now)
        .into_iter()
        .cloned()
        .collect();
    let mut targets: Vec<ReviewRecord> = queue
        .entries()
        .iter()
        .filter(|r| {
            r.instance == *instance_alias
                && r.backend == backend.as_str()
                && r.status != "terminal"
                && r.status != "escalated"
                && r.action.as_deref() == Some("accept-trivial")
                && r.grace_until
                    .as_ref()
                    .is_some_and(|until| match until.parse::<u64>() {
                        // Expired: a target. Unparsable: also a target,
                        // so the loop can warn and fail closed instead
                        // of silently dropping the record with no
                        // repair path.
                        Ok(t) => now >= t,
                        Err(_) => true,
                    })
        })
        .cloned()
        .collect();
    targets.sort_by_key(|r| {
        actionable
            .iter()
            .position(|a| a.instance == r.instance && a.reference == r.reference)
            .unwrap_or(usize::MAX)
    });
    for (i, record) in targets.iter().enumerate() {
        // A grace deadline that does not parse is a target (see
        // the filter above), never silently dropped: warn and
        // fail closed.
        let grace_deadline = match record
            .grace_until
            .as_deref()
            .and_then(|until| until.parse::<u64>().ok())
        {
            Some(t) => t,
            None => {
                eprintln!(
                    "warning: unparsable grace_until {:?} for {} on {instance_alias}; skipping",
                    record.grace_until, record.reference
                );
                report.skipped_other += 1;
                continue;
            }
        };
        if now < grace_deadline {
            continue;
        }
        // A record still in its self-filed cooldown is never
        // acted on: the cooldown is a timer before the reviewer
        // acts, and the actionable list excludes it. Records
        // already actioned re-scan regardless: the cooldown
        // expired before they were acted on (or a hotfix
        // bypassed it), and their skip accounting is
        // re-verification, not a new action.
        if record.status != "actioned" && ReviewQueue::cooldown_active(record, now) {
            // An unreadable cooldown waits like a live one
            // (fail-closed) — but say so loudly: the record waits
            // forever on this value until an operator clears it.
            if unreadable_wait(record.cooldown_until.as_deref()) {
                warn_unreadable_wait(record, "cooldown_until", record.cooldown_until.as_deref());
            }
            report.skipped_other += 1;
            continue;
        }
        let Some(stored) = &record.signal_snapshot else {
            report.skipped_other += 1;
            continue;
        };
        let snapshot: SignalSnapshot = match serde_json::from_value(stored.clone()) {
            Ok(snapshot) => snapshot,
            Err(e) => {
                eprintln!(
                    "warning: cannot parse stored signal snapshot for {} on {instance_alias}: {e}; skipping",
                    record.reference
                );
                report.skipped_other += 1;
                continue;
            }
        };
        // A snapshot this run did not refresh is stale: skip it
        // rather than acting on last run's signals after a
        // failed refresh.
        if let Some(token) = freshness {
            if snapshot.freshness != token {
                eprintln!(
                    "warning: snapshot for {} on {instance_alias} was not refreshed this run; skipping",
                    record.reference
                );
                report.skipped_not_refreshed += 1;
                continue;
            }
        }
        let reference: PullRequestRef = match record.reference.parse() {
            Ok(reference) => reference,
            Err(e) => {
                eprintln!(
                    "warning: cannot parse stored review ref {:?} on {instance_alias}: {e}; skipping",
                    record.reference
                );
                report.skipped_other += 1;
                continue;
            }
        };
        // Re-derive the verdict: the stored one may be stale.
        let verdict = classify(ruleset, &snapshot);
        if verdict.action != "accept-trivial"
            || verdict.tier != record.tier
            || verdict.rule.as_deref() != record.matched_rule.as_deref()
        {
            eprintln!(
                "warning: stored verdict for {} on {instance_alias} no longer matches the ruleset; skipping",
                record.reference
            );
            report.skipped_other += 1;
            continue;
        }
        let fingerprint = classification_fingerprint(&ruleset.version, &snapshot, &record.binding);
        // The grace comparison reads the content fingerprint, not
        // the full one: an approval arrival must not move it (see
        // `content_fingerprint`).
        let grace_fingerprint = content_fingerprint(&ruleset.version, &snapshot, &record.binding);
        // The content fingerprint must still match the one the grace was
        // seeded with: a drift that preserves the binding and the
        // verdict is still a content change, and the invariant is
        // that a fingerprint move re-opens grace. Enforcing under
        // the old deadline would write on content the approval
        // never saw. A missing fingerprint is an incomplete grace:
        // fail closed the same way.
        if record.grace_fingerprint.as_deref() != Some(grace_fingerprint.as_str()) {
            if record.grace_fingerprint.is_none() {
                eprintln!(
                    "warning: grace for {} on {instance_alias} has no fingerprint; skipping (incomplete grace)",
                    record.reference
                );
            } else {
                eprintln!(
                    "warning: fingerprint for {} on {instance_alias} moved since grace was seeded; skipping",
                    record.reference
                );
            }
            report.skipped_other += 1;
            continue;
        }
        // A follow-up already recorded for this content
        // fingerprint is never written twice: the dedup key is
        // the content fingerprint, like the grace — a review-only
        // change after the write must not defeat exactly-once.
        if queue.action_recorded(
            instance_alias,
            &record.reference,
            "follow-up",
            &grace_fingerprint,
        ) {
            report.skipped_unchanged += 1;
            continue;
        }
        // Live binding and status re-check, right before acting:
        // the pull request is re-read and its fresh binding
        // compared with the recorded one — a head or base change
        // or a close between classify and write produces a stale
        // verdict, so anything but Open with the exact recorded
        // binding fails closed and the item is skipped. The skip
        // is the whole response: the next refresh re-classifies
        // the new head (a binding move during the cycle is a
        // cancellation, and the new head starts its own grace
        // and approval cycle). The design's "re-classifies and
        // escalates" escalation is not implemented: a
        // post-approval move waits for a fresh approval instead
        // (the approval timestamp gates it below), and escalating
        // every during-grace move would contradict the
        // cancellation rule.
        let Some(stored_binding) = &record.binding else {
            eprintln!(
                "warning: no binding recorded for {} on {instance_alias}; skipping (cannot re-check before acting)",
                record.reference
            );
            report.skipped_other += 1;
            continue;
        };
        let fresh = match source.show(&reference) {
            Ok(pr) => pr,
            Err(e) => {
                eprintln!(
                    "warning: cannot re-read {} on {instance_alias}: {e}; skipping (never act unverified)",
                    record.reference
                );
                report.skipped_other += 1;
                continue;
            }
        };
        if fresh.status != PullRequestStatus::Open {
            eprintln!(
                "warning: {} on {instance_alias} is no longer open ({}); skipping",
                record.reference,
                fresh.status.as_str()
            );
            report.skipped_other += 1;
            continue;
        }
        if binding_of(&fresh) != *stored_binding {
            eprintln!(
                "warning: binding for {} on {instance_alias} changed since classification; skipping",
                record.reference
            );
            report.skipped_other += 1;
            continue;
        }
        // On Gitea the follow-up cannot run: the accept stage
        // escalates every Gitea record, so a Gitea record with
        // an expired grace needs a human, never a write.
        if !matches!(backend, PullRequestBackend::Obs) {
            let reason =
                "cannot apply the follow-up on Gitea: the accept stage escalates every Gitea record, so a Gitea record with an expired grace needs a human";
            queue.escalate(
                instance_alias,
                &record.reference,
                reason,
                verdict.question.as_deref(),
                &fingerprint,
            );
            report.escalated += 1;
            continue;
        }
        // The approval, read from the same fresh snapshot: the
        // review signal must be `approved` (an approval with no
        // outstanding ask or changes-requested) and the approver
        // a reviewer other than the acting identity. The reviewer
        // string is the forge's review addressee (`user <login>`,
        // `group <name>`, `project <p>` on OBS — never a bare
        // login), so the exclusion compares against the asked
        // form (`asked_reviewer_for` + `reviewer_names`), never
        // against the bare login: a bare comparison would let
        // the acting account's own approval authorize the write
        // ("user freshcrab" != "freshcrab"). The acting identity
        // must resolve, or the approval is unverifiable and the
        // item waits. A group or project approval authorizes —
        // the forge names no acceptor for one, so the recorded
        // approver is the addressee, not a person — and the forge
        // carries no bot flag on a review either, so a second
        // automation approving would also authorize. The binding
        // check above is the exact-revision binding — the head
        // commit is the binding's source commit — so an approval
        // on this snapshot approves this revision. OBS reviews
        // carry no revision of their own, so a stale approval
        // (given before the current head) is bound only through
        // its timestamp: the gate below requires the approval to
        // postdate the start of the running grace period, which
        // restarts on a fingerprint move. Without a verifiable
        // approval the item waits for the next run, never written.
        let Some(acting_login) = acting.as_deref() else {
            eprintln!(
                "warning: cannot resolve the acting identity for {instance_alias}; skipping follow-up on {} (approval unverifiable)",
                record.reference
            );
            report.awaiting_approval += 1;
            continue;
        };
        let asked = asked_reviewer_for(backend, acting_login);
        let fresh_review = review_state(&fresh);
        // The gate binds on a timestamp, so several approvals need
        // a fresh one to win: a stale first approval must not shadow
        // a fresh later one from another reviewer, or the record
        // waits forever for a re-approval nothing prompts. Fall back
        // to the first approved review so the staleness warning
        // below still names an approval.
        let grace_seed = grace_started_at(record);
        let approver = if fresh_review.state == "approved" {
            // The gate binds on a timestamp, so several approvals need
            // a fresh one to win: a stale first approval must not shadow
            // a fresh later one from another reviewer, or the record
            // waits forever for a re-approval nothing prompts. Fall back
            // to the first approved review so the staleness warning
            // below still names an approval.
            let approved = non_self_approvals(&fresh_review, &asked);
            select_fresh_approval(&fresh_review, &asked, grace_seed, now)
                .or(approved.first().copied())
        } else {
            None
        };
        let Some(approver) = approver else {
            eprintln!(
                "warning: no verifiable human approval for {} on {instance_alias}; skipping (grace expired, approval pending)",
                record.reference
            );
            report.awaiting_approval += 1;
            continue;
        };
        // The approval must bind to the current head: OBS reviews
        // carry no revision, so the reviewer's timestamp is the
        // only binding. An approval given before the running grace
        // started may have been given for an earlier head — the
        // grace restarts on a fingerprint move, so the seed time
        // is when the current head was classified — but a fast
        // approval of the current head can predate it too; either
        // way it cannot be proven to target the current head, so
        // it cannot authorize this one. An approval with no
        // server timestamp cannot be bound at all. Either way the
        // item waits for a fresh approval, never written on a
        // stale one.
        let approval_at = approver.when.as_deref().and_then(parse_approval_timestamp);
        let (approval_is_fresh, stale_reason) = match (approval_at, grace_seed) {
            (Some(_), Some(_)) if approval_fresh(approval_at, grace_seed, now) => (true, ""),
            (None, _) => (false, "has no usable timestamp"),
            (Some(_), None) => (false, "grace start is underivable"),
            (Some(_), Some(_)) => (
                false,
                "is outside the freshness window for the running grace",
            ),
        };
        if !approval_is_fresh {
            eprintln!(
                "warning: approval for {} on {instance_alias} {stale_reason}; skipping (grace expired, approval pending)",
                record.reference
            );
            report.awaiting_approval += 1;
            continue;
        }
        // The fresh diff is re-derived trivial-only: a diff that
        // is no longer a changelog-only change is skipped, never
        // written — the submission moved past the trivial fix the
        // grace was seeded for.
        let fresh_diff = match source.diff(&reference) {
            Ok(diff) => parse_diff(&diff),
            Err(e) => {
                eprintln!(
                    "warning: cannot re-read the diff for {} on {instance_alias}: {e}; skipping (never write unverified)",
                    record.reference
                );
                report.skipped_other += 1;
                continue;
            }
        };
        if !fresh_diff.trivial_only
            || fresh_diff.files.is_empty()
            || !fresh_diff.files.iter().all(|f| f.ends_with(".changes"))
        {
            eprintln!(
                "warning: fresh diff for {} on {instance_alias} is no longer trivial-only; skipping",
                record.reference
            );
            report.skipped_other += 1;
            continue;
        }
        // Take the assignment lock before the server act: the
        // reviewer owns the record while it writes, and a record
        // locked by another executor is skipped, never stolen
        // (mirroring the dispatcher's queue-item lock).
        let mut locked = false;
        let mut stop_arm = false;
        match queue.lock_record(
            instance_alias,
            &record.reference,
            REVIEWER_EXECUTOR,
            now,
            dry_run,
        ) {
            Ok(true) => {
                locked = true;
            }
            Ok(false) => {
                // No lock taken: in live mode the record is
                // gone from the queue, so the write below must
                // not run without it; in dry-run the planned
                // path below records nothing either way.
                if dry_run.live() {
                    eprintln!(
                        "warning: record {} on {instance_alias} is gone from the queue; skipping",
                        record.reference
                    );
                    report.skipped_other += 1;
                    continue;
                }
            }
            Err(e) => {
                eprintln!(
                    "warning: cannot lock {} on {instance_alias}: {e}; skipping",
                    record.reference
                );
                report.skipped_other += 1;
                continue;
            }
        }
        if !budget.can_spend(queue) {
            eprintln!(
                "warning: review action budget exhausted; skipping follow-up on {} on {instance_alias}",
                record.reference
            );
            queue.unlock_record(instance_alias, &record.reference, dry_run);
            report.skipped_other += 1;
            continue;
        }
        if !dry_run.allow(&format!(
            "follow-up write on {} on {instance_alias}",
            record.reference
        )) {
            queue.unlock_record(instance_alias, &record.reference, dry_run);
            budget.spend();
            report.planned += 1;
            continue;
        }
        budget.pace();
        // A pending intent means a previous run recorded it and
        // may already have committed: the crash window is between
        // the commit and the save below, and the lock is
        // re-heartbeated by the next run long before it is old
        // enough to reclaim. Re-committing would duplicate the
        // follow-up, so the record escalates for manual handling
        // instead — the human checks whether the write landed.
        // (Reclaim parks intent-carrying records the same way
        // once they are old enough; this covers the window
        // before that.)
        if let Some(intent) = queue.action_intent(instance_alias, &record.reference) {
            eprintln!(
                "warning: follow-up on {} on {instance_alias} already has an unreconciled action intent ({intent}); escalating instead of re-committing",
                record.reference
            );
            queue.escalate(
                instance_alias,
                &record.reference,
                &format!("unreconciled action intent: {intent}"),
                verdict.question.as_deref(),
                &fingerprint,
            );
            report.escalated += 1;
            continue;
        }
        // Re-read the request immediately before writing: the
        // first read and the commit are separated by the diff
        // re-read, the lock, the budget, and the intent save, and
        // a close, a head move, or a withdrawn approval in that
        // window would otherwise authorize a write on a request
        // that no longer matches. The re-read must show the same
        // Open request with the exact recorded binding and a fresh
        // non-self approval, or the item waits — a mismatch skips
        // without recording an intent, so the next run re-checks
        // instead of escalating a record nothing wrote.
        let fresh_again = match source.show(&reference) {
            Ok(pr) => pr,
            Err(e) => {
                eprintln!(
                    "warning: cannot re-read {} on {instance_alias} before the write: {e}; skipping (never act unverified)",
                    record.reference
                );
                queue.unlock_record(instance_alias, &record.reference, dry_run);
                report.skipped_other += 1;
                continue;
            }
        };
        if fresh_again.status != PullRequestStatus::Open {
            eprintln!(
                "warning: {} on {instance_alias} is no longer open ({}); skipping before the write",
                record.reference,
                fresh_again.status.as_str()
            );
            queue.unlock_record(instance_alias, &record.reference, dry_run);
            report.skipped_other += 1;
            continue;
        }
        if binding_of(&fresh_again) != *stored_binding {
            eprintln!(
                "warning: binding for {} on {instance_alias} changed since the first read; skipping before the write",
                record.reference
            );
            queue.unlock_record(instance_alias, &record.reference, dry_run);
            report.skipped_other += 1;
            continue;
        }
        let fresh_review_again = review_state(&fresh_again);
        let approver_again = if fresh_review_again.state == "approved" {
            select_fresh_approval(&fresh_review_again, &asked, grace_seed, now)
        } else {
            None
        };
        let Some(approver_again) = approver_again else {
            eprintln!(
                "warning: no fresh non-self approval for {} on {instance_alias} on the re-read; skipping (grace expired, approval pending)",
                record.reference
            );
            queue.unlock_record(instance_alias, &record.reference, dry_run);
            report.awaiting_approval += 1;
            continue;
        };
        // The write is authorized by the re-read approval, not the
        // first read's: the evidence records the head and approver
        // the write actually relied on.
        let approver = approver_again;
        let fresh_review = review_state(&fresh_again);
        // The deterministic checks run before the intent is
        // persisted: a record that would fail them must escalate
        // without leaving an intent for the next run to reconcile.
        // The size cap is not among them — it needs the read, so
        // it fires in the write, and the escalation there consumes
        // the intent.
        if let Err(FollowUpWriteError::Validation(reason)) =
            validate_follow_up_inputs(stored_binding, &fresh_diff.files)
        {
            eprintln!(
                "warning: follow-up on {} on {instance_alias} is invalid: {reason}; escalating",
                record.reference
            );
            queue.unlock_record(instance_alias, &record.reference, dry_run);
            queue.escalate(
                instance_alias,
                &record.reference,
                &format!("follow-up write invalid: {reason}"),
                verdict.question.as_deref(),
                &fingerprint,
            );
            report.escalated += 1;
            continue;
        }
        // Record the intent before writing: a crash between
        // the commit and the save below would otherwise lose the
        // action record, and the next run would commit the same
        // follow-up again. The intent is persisted now, so a crash
        // leaves a parked record the next run escalates instead of
        // re-writing. No write without a durable intent.
        if !queue.record_action_intent(
            instance_alias,
            &record.reference,
            &format!("follow-up write on {}", record.reference),
            dry_run,
        ) {
            eprintln!(
                "warning: cannot record the follow-up intent for {} on {instance_alias}; skipping (no write without a durable intent)",
                record.reference
            );
            queue.unlock_record(instance_alias, &record.reference, dry_run);
            report.skipped_other += 1;
            continue;
        }
        if queue.save(dry_run).is_err() {
            eprintln!(
                "warning: cannot persist the follow-up intent for {} on {instance_alias}; skipping (no write without a durable intent)",
                record.reference
            );
            // The intent was recorded in memory and copied into
            // the store by the failed save: clear it in both, or
            // a later save would persist an intent for a write
            // that never happened, parking the record for
            // escalation instead of letting the next run retry it.
            queue.clear_action_intent(instance_alias, &record.reference);
            queue.unlock_record(instance_alias, &record.reference, dry_run);
            report.skipped_other += 1;
            continue;
        }
        let message = format!(
            "Apply the approved trivial fix for {} (approved by {})",
            record.reference, approver.reviewer
        );
        match follow_up_write_obs(
            http,
            instance,
            stored_binding,
            &fresh_diff.files,
            &message,
            &geectl_dry,
        ) {
            Ok(landed) => {
                // The dedup key is the content fingerprint (see
                // the check above): the write is for this content,
                // whatever the review signal says now.
                if !queue.record_action(
                    instance_alias,
                    &record.reference,
                    "follow-up",
                    &landed,
                    &grace_fingerprint,
                ) {
                    eprintln!(
                        "warning: could not record the landed follow-up for {} on {instance_alias} (record gone)",
                        record.reference
                    );
                }
                queue.clear_grace(instance_alias, &record.reference);
                // Record the approval evidence for the landed
                // write only: the approval was read from the fresh
                // snapshot at this fingerprint and head, and the
                // write above is the act it authorizes. Recording
                // it before the write would leave evidence for a
                // write that never landed. The review-event id
                // comes from the approval itself
                // (`ReviewOpinion.event_id`); None on OBS, whose
                // reviews carry no id.
                let review_id = approver.event_id.map(|id| id.to_string());
                match queue.record_approval(
                    instance_alias,
                    &record.reference,
                    ApprovalEvidence {
                        approver: &approver.reviewer,
                        review_id: review_id.as_deref(),
                        snapshot: &fingerprint,
                        head: fresh_review.head_commit.as_deref(),
                        at: approver.when.as_deref(),
                    },
                ) {
                    Ok(true) => {}
                    Ok(false) => eprintln!(
                        "warning: could not record the approval evidence for {} on {instance_alias} (record gone)",
                        record.reference
                    ),
                    Err(e) => eprintln!(
                        "warning: could not record the approval evidence for {} on {instance_alias}: {e}",
                        record.reference
                    ),
                }
                budget.spend();
                report.followed_up += 1;
            }
            Err(FollowUpWriteError::Validation(reason)) => {
                // Deterministic and pre-write: the record would
                // fail identically on every retry, so it escalates
                // for a human to repair instead of warning forever.
                // The recorded intent is consumed by the escalation.
                eprintln!(
                    "warning: follow-up on {} on {instance_alias} is invalid: {reason}; escalating",
                    record.reference
                );
                queue.escalate(
                    instance_alias,
                    &record.reference,
                    &format!("follow-up write invalid: {reason}"),
                    verdict.question.as_deref(),
                    &fingerprint,
                );
                report.escalated += 1;
            }
            Err(FollowUpWriteError::Commit(reason)) => {
                // Ambiguous: the write may have landed despite the
                // error, so the record must not auto-retry and
                // re-commit. It escalates for a human to check
                // whether the write landed; the recorded intent is
                // consumed by the escalation.
                eprintln!(
                    "warning: cannot apply the follow-up on {} on {instance_alias}: {reason}; escalating",
                    record.reference
                );
                queue.escalate(
                    instance_alias,
                    &record.reference,
                    &format!(
                        "follow-up write failed: {reason} (may have landed; check before retrying)"
                    ),
                    verdict.question.as_deref(),
                    &fingerprint,
                );
                report.escalated += 1;
                report.failed += 1;
                if budget.note_failed() {
                    report.skipped_other += targets.len() - i - 1;
                    stop_arm = true;
                }
            }
        }
        // Release the lock once the outcome is recorded: the lock
        // is the assignment marker while the reviewer acts, not a
        // status — a recorded outcome needs no lock.
        if locked {
            queue.unlock_record(instance_alias, &record.reference, dry_run);
        }
        if stop_arm {
            break;
        }
    }
    report
}

/// The two ways the follow-up write can fail: `Validation` is a
/// deterministic per-record input check (the binding, the
/// revisions, or a file name that escapes the checkout) that will
/// fail the same way on every retry, so the caller escalates it
/// for a human to repair instead of warning forever, and never
/// burns the action budget on it; `Commit` is everything else
/// (credentials, the client, the checkout, the read, or the
/// commit itself) and keeps the existing failed path, budget
/// strike included.
#[derive(Debug)]
enum FollowUpWriteError {
    Validation(String),
    Commit(String),
}

/// The deterministic inputs a follow-up write needs, checked
/// before anything is persisted or read from the server: the two
/// repositories split into project/package, the recorded
/// revisions parsed when the binding carries them, and every diff
/// file name flat (a name with a separator or a leading dot would
/// write outside the checkout). The caller runs this before
/// recording the intent, so a record that fails it escalates
/// without leaving an intent behind; the write runs it again, so
/// it never acts on unvalidated inputs.
#[derive(Debug)]
struct ValidatedWriteInputs {
    source: (String, String),
    target: (String, String),
    source_rev: Option<RevisionSpec>,
    target_rev: Option<RevisionSpec>,
}

fn validate_follow_up_inputs(
    binding: &ReviewBinding,
    files: &[String],
) -> Result<ValidatedWriteInputs, FollowUpWriteError> {
    let Some((source_project, source_package)) = split_project_package(&binding.source_repository)
    else {
        return Err(FollowUpWriteError::Validation(format!(
            "source repository {:?} does not split into project/package",
            binding.source_repository
        )));
    };
    let Some((target_project, target_package)) = split_project_package(&binding.target_repository)
    else {
        return Err(FollowUpWriteError::Validation(format!(
            "target repository {:?} does not split into project/package",
            binding.target_repository
        )));
    };
    let source_rev = match &binding.source_commit {
        Some(commit) => Some(RevisionSpec::parse(commit).map_err(|e| {
            FollowUpWriteError::Validation(format!(
                "cannot parse the source revision {commit:?}: {e}"
            ))
        })?),
        None => None,
    };
    let target_rev = match &binding.target_commit {
        Some(commit) => Some(RevisionSpec::parse(commit).map_err(|e| {
            FollowUpWriteError::Validation(format!(
                "cannot parse the target revision {commit:?}: {e}"
            ))
        })?),
        None => None,
    };
    for file in files {
        if file.contains('/') || file.contains('\\') || file.starts_with('.') || file == ".." {
            return Err(FollowUpWriteError::Validation(format!(
                "refusing a diff file name that escapes the checkout: {file:?}"
            )));
        }
    }
    Ok(ValidatedWriteInputs {
        source: (source_project.to_string(), source_package.to_string()),
        target: (target_project.to_string(), target_package.to_string()),
        source_rev,
        target_rev,
    })
}

/// Resolve the revision a write reads or checks out at: the
/// binding's recorded revision when geectl supplied one, else the
/// package's current expanded revision read live (`list_files`
/// carries the listing's `srcmd5`, the stable tree identity the
/// entries belong to). Geectl never supplies a target revision
/// for an OBS request — the target commit is always `None` — and
/// an unpinned source carries none either, so a write that
/// demanded a recorded revision could never land on a real
/// request. A recorded revision that does not parse is a
/// deterministic `Validation` (see `validate_follow_up_inputs`);
/// a live read that fails or carries no srcmd5 is a `Commit` —
/// the server, not the record, is at fault. The resolved revision
/// pins the read: files read at it are exactly the files listed,
/// never a newer revision that landed between the listing and
/// the read.
fn resolve_write_revision(
    client: &ObsClient,
    project: &str,
    package: &str,
    recorded: Option<RevisionSpec>,
    side: &str,
) -> Result<RevisionSpec, FollowUpWriteError> {
    if let Some(rev) = recorded {
        return Ok(rev);
    }
    let listing = client
        .list_files(project, package, None, false)
        .map_err(|e| {
            FollowUpWriteError::Commit(format!(
                "cannot list {project}/{package} to resolve the {side} revision: {e}"
            ))
        })?;
    let Some(srcmd5) = listing.srcmd5 else {
        return Err(FollowUpWriteError::Commit(format!(
            "the {project}/{package} listing carries no srcmd5 to resolve the {side} revision"
        )));
    };
    RevisionSpec::parse(&srcmd5).map_err(|e| {
        FollowUpWriteError::Commit(format!(
            "cannot parse the live {side} revision {srcmd5:?}: {e}"
        ))
    })
}

/// Refuse a follow-up file the source listing already shows
/// over the size cap, before any byte is read: the listing at
/// the resolved revision carries each file's size, so an
/// oversized file never reaches the read. A file the listing
/// omits, or one whose size it does not carry, is left to the
/// bounded read (`read_follow_up_file`), which caps the bytes
/// the server sends — the listing is a pre-check, not the
/// authority. A listing read that fails is a `Commit` (the
/// server, not the record, is at fault).
fn check_follow_up_file_sizes(
    client: &ObsClient,
    project: &str,
    package: &str,
    rev: &RevisionSpec,
    files: &[String],
) -> Result<(), FollowUpWriteError> {
    let listing = client
        .list_files(project, package, Some(rev), false)
        .map_err(|e| {
            FollowUpWriteError::Commit(format!(
                "cannot list {project}/{package} to check the follow-up sizes: {e}"
            ))
        })?;
    for file in files {
        if let Some(entry) = listing.entries.iter().find(|e| e.name == *file) {
            if let Some(size) = entry.size {
                if size > MAX_FOLLOW_UP_FILE_BYTES as u64 {
                    return Err(FollowUpWriteError::Validation(format!(
                        "refusing {file:?} over the 1 MiB follow-up cap ({size} bytes in the source listing)"
                    )));
                }
            }
        }
    }
    Ok(())
}

/// Refuse a follow-up file over the size cap: the backstop for a
/// server that ignores the range the bounded read sends — a
/// `.changes` file is small text, and a body over the cap is
/// refused before any byte is written. Deterministic for the
/// record at this revision, so `Validation`.
fn check_follow_up_file_size(file: &str, bytes: &[u8]) -> Result<(), FollowUpWriteError> {
    if bytes.len() > MAX_FOLLOW_UP_FILE_BYTES {
        return Err(FollowUpWriteError::Validation(format!(
            "refusing {file:?} over the 1 MiB follow-up cap ({} bytes)",
            bytes.len()
        )));
    }
    Ok(())
}

/// Percent-encode a value interpolated into an OBS URL path
/// segment, with geectl's path-segment set (see
/// `OBS_PATH_SEGMENT_ENCODE_SET`): the bounded read builds the
/// same public source URL `cat_bytes` builds, so the encoding
/// must match — freshcrab's own `encode_path` passes `+`
/// through, which would address the same resource under a
/// different URL string.
fn encode_obs_path_segment(value: &str) -> String {
    utf8_percent_encode(value, OBS_PATH_SEGMENT_ENCODE_SET).to_string()
}

/// Read one follow-up file from the source package at `rev`,
/// bounding the read to the size cap plus one byte: the request
/// carries `Range: bytes=0-<cap>` (an inclusive end, so at most
/// cap + 1 bytes cross the wire), and the caller still refuses a
/// body over the cap (`check_follow_up_file_size`) before any
/// byte is written. Geectl 0.3.3 has no bounded byte read —
/// `cat_bytes` reads whole, capped only by the transport's
/// 100 MiB — so the bound lives here, on the only read the
/// follow-up makes. OBS honors Range on the public source route
/// (a ranged read answers 206 with a content-range, verified
/// live); a server that ignored Range would still get its
/// oversized body refused before the write, only after
/// materializing it — the listing pre-check already refuses
/// every oversized file the listing sizes.
///
/// A body that is not valid UTF-8 takes the legacy fallback
/// (`read_legacy_follow_up_file`): the header read is strict
/// UTF-8, but a `.changes` file need not be — the commit
/// normalizes legacy bytes downstream (a Latin-1 entry and its
/// UTF-8 twin read as the same entry), so refusing one here
/// would break a write the old unbounded read landed. Failures
/// other than the UTF-8 refusal are `Commit` (the server, not
/// the record, is at fault).
fn read_follow_up_file(
    http: &dyn geectl::http::HttpClient,
    client: &ObsClient,
    instance_url: &str,
    project: &str,
    package: &str,
    file: &str,
    rev: &RevisionSpec,
) -> Result<Vec<u8>, FollowUpWriteError> {
    let url = format!(
        "{}/public/source/{}/{}/{}?rev={}",
        instance_url.trim_end_matches('/'),
        encode_obs_path_segment(project),
        encode_obs_path_segment(package),
        encode_obs_path_segment(file),
        crate::collectors::encode_query(&rev.to_string()),
    );
    let range = format!("bytes=0-{MAX_FOLLOW_UP_FILE_BYTES}");
    match http.get_with_headers(&url, &[("Range", range.as_str())]) {
        Ok(text) => Ok(text.into_bytes()),
        Err(e) if is_utf8_error(&e) => {
            read_legacy_follow_up_file(client, project, package, file, rev)
        }
        Err(e) => Err(FollowUpWriteError::Commit(format!(
            "cannot read {file} from {project}/{package}: {e}"
        ))),
    }
}

/// Whether `e` is the transport's strict-UTF-8 refusal: geectl's
/// header read fails a body that is not valid UTF-8 with a
/// `ServerError` carrying "not valid UTF-8". Matching on kind
/// plus that text, so a transport failure (any other kind or
/// message) never takes the legacy fallback.
fn is_utf8_error(e: &GeectlError) -> bool {
    e.kind() == ErrorKind::ServerError && e.to_string().contains("not valid UTF-8")
}

/// Read a non-UTF-8 follow-up file as bytes, gated by the
/// listing: the listing at the pinned revision carries the
/// file's size, so a legacy-encoded file that fits the cap reads
/// whole through `cat_bytes` exactly as before (the commit
/// normalizes legacy bytes downstream); a file the listing
/// omits, or one whose size it does not carry, is refused —
/// its size cannot be proven, so the bounded read cannot take
/// it. The size is exact for the pinned revision, so there is no
/// check-then-act window between the listing and the read.
/// Deterministic for the record at this revision, so
/// `Validation` for the refusals; a listing failure is `Commit`.
fn read_legacy_follow_up_file(
    client: &ObsClient,
    project: &str,
    package: &str,
    file: &str,
    rev: &RevisionSpec,
) -> Result<Vec<u8>, FollowUpWriteError> {
    let listing = client
        .list_files(project, package, Some(rev), false)
        .map_err(|e| {
            FollowUpWriteError::Commit(format!(
                "cannot list {project}/{package} to size the non-UTF-8 follow-up file {file:?}: {e}"
            ))
        })?;
    let sized = listing
        .entries
        .iter()
        .find(|e| e.name == *file)
        .and_then(|e| e.size);
    match sized {
        Some(size) if size <= MAX_FOLLOW_UP_FILE_BYTES as u64 => client
            .cat_bytes(project, package, file, Some(rev.clone()))
            .map_err(|e| {
                FollowUpWriteError::Commit(format!(
                    "cannot read {file} from {project}/{package}: {e}"
                ))
            }),
        Some(size) => Err(FollowUpWriteError::Validation(format!(
            "refusing {file:?} over the 1 MiB follow-up cap ({size} bytes in the source listing)"
        ))),
        None => Err(FollowUpWriteError::Validation(format!(
            "refusing non-UTF-8 {file:?}: the source listing carries no size for it, so the bounded read cannot prove it fits the 1 MiB follow-up cap"
        ))),
    }
}

/// Write the submission's trivial diff into the target package
/// through geectl's working-copy `commit`. The changed files are
/// read bounded from the source package at the resolved source
/// revision (`read_follow_up_file`) and written into a target
/// checkout at the resolved target revision, then committed with
/// the service and changelog gates running and the devel guard
/// enforced. A
/// revision is the binding's recorded one when geectl supplied
/// it, else the package's current revision read live just before
/// the checkout (see `resolve_write_revision`): geectl never
/// supplies a target revision for an OBS request, so a write
/// that demanded one could never land. The checkout lives in a
/// scratch dir that is removed when the write returns, landed or
/// not. Returns the landed revision (the new OBS revision, or
/// the pushed head for a git-backed target) for the action
/// history. Failures come in two channels: `Validation` is a
/// deterministic per-record input check — the binding, the
/// revisions, or a file name that escapes the checkout — and
/// will fail the same way on every retry, so the caller
/// escalates it for a human to repair and never burns the action
/// budget on it. `Commit` is everything else — credentials, the
/// client, the checkout, the read, or the commit itself — and
/// keeps the existing failed path, budget strike included. The
/// caller counts either channel, never writes past it.
///
/// A file name from the diff is attacker-controlled text: a name
/// with a separator or a leading dot would write outside the
/// checkout, so only flat OBS file names are accepted — the
/// trivial diff touches `.changes` files only, and those are
/// flat names by construction.
fn follow_up_write_obs(
    http: &dyn geectl::http::HttpClient,
    instance: &Instance,
    binding: &ReviewBinding,
    files: &[String],
    message: &str,
    dry_run: &geectl::obs::DryRun,
) -> Result<String, FollowUpWriteError> {
    let Some(creds) = &instance.obs_credentials else {
        return Err(FollowUpWriteError::Commit(
            "no OBS credentials for the instance".to_string(),
        ));
    };
    let inputs = validate_follow_up_inputs(binding, files)?;
    let client = ObsClient::with_base_and_credentials(http, &instance.url, creds.clone())
        .map_err(|e| FollowUpWriteError::Commit(format!("cannot build the OBS client: {e}")))?;
    // The revisions the write pins: the binding's recorded ones
    // when geectl supplied them, else the packages' current
    // revisions read live just before the checkout — a write that
    // demanded recorded revisions could never land, because
    // geectl never supplies a target revision. The source is
    // resolved after the re-show, so a source move in between
    // reads the newer revision's files; the files are still the
    // request's own `.changes` files, and the target side is
    // pinned by the commit's outdated-base guard.
    let source_rev = resolve_write_revision(
        &client,
        &inputs.source.0,
        &inputs.source.1,
        inputs.source_rev,
        "source",
    )?;
    let target_rev = resolve_write_revision(
        &client,
        &inputs.target.0,
        &inputs.target.1,
        inputs.target_rev,
        "target",
    )?;
    check_follow_up_file_sizes(
        &client,
        &inputs.source.0,
        &inputs.source.1,
        &source_rev,
        files,
    )?;
    let config = geectl_config::load_config()
        .map_err(|e| FollowUpWriteError::Commit(format!("cannot load geectl config: {e}")))?;
    let dir = TempDir::new().map_err(|e| {
        FollowUpWriteError::Commit(format!("cannot create the checkout scratch dir: {e}"))
    })?;
    let mut wc = geectl::working_copy::checkout(
        &client,
        &inputs.target.0,
        &inputs.target.1,
        Some(&target_rev),
        dir.path(),
        None,
        dry_run,
    )
    .map_err(|e| {
        FollowUpWriteError::Commit(format!(
            "cannot check out {}/{}: {e}",
            inputs.target.0, inputs.target.1
        ))
    })?
    .ok_or_else(|| {
        FollowUpWriteError::Commit("checkout returned nothing in live mode".to_string())
    })?;
    for file in files {
        let bytes = read_follow_up_file(
            http,
            &client,
            &instance.url,
            &inputs.source.0,
            &inputs.source.1,
            file,
            &source_rev,
        )?;
        check_follow_up_file_size(file, &bytes)?;
        fs::write(wc.root.join(file), bytes).map_err(|e| {
            FollowUpWriteError::Commit(format!("cannot write {file} into the checkout: {e}"))
        })?;
    }
    let report = geectl::working_copy::commit(
        &mut wc,
        &client,
        &config,
        message,
        geectl::working_copy::ServiceSkips::none(),
        true,
        None,
        dry_run,
        DevelGuardBypass::Enforce,
    )
    .map_err(|e| FollowUpWriteError::Commit(format!("commit failed: {e}")))?
    .ok_or_else(|| {
        FollowUpWriteError::Commit("commit returned nothing in live mode".to_string())
    })?;
    if let Some((rev, _)) = report.landed.as_obs() {
        Ok(rev.to_string())
    } else if let Some(head) = report.landed.as_git() {
        Ok(head.to_string())
    } else {
        Err(FollowUpWriteError::Commit(
            "commit landed on an unknown base".to_string(),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::http::FakeHttpClient;
    use crate::queue::{QueueEntry, UpdateKind};
    use crate::target::Target;
    use geectl::obs::{parse_request, BuildResult, PackageBuildStatus};
    use geectl::pull_request::{PullRequestEndpoint, ReviewOpinion};
    use std::env;
    use std::path::Path;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::Arc;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn tmp_path(suffix: &str) -> String {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let n = COUNTER.fetch_add(1, Ordering::SeqCst);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        format!(
            "{}/freshcrab-test-review-{}-{}-{n}-{nanos}.json",
            env::temp_dir().display(),
            std::process::id(),
            suffix
        )
    }

    fn live() -> DryRun {
        DryRun::new(false)
    }

    fn dry() -> DryRun {
        DryRun::new(true)
    }

    fn test_config() -> Config {
        Config {
            packages: Vec::new(),
            exclusions: vec!["gcc".to_string(), "kernel".to_string()],
            ..Config::default()
        }
    }

    /// The OBS instance the test pipeline files to: own SR ids
    /// are keyed by this URL plus the id.
    const OBS_FILING_URL: &str = "https://api.opensuse.org";

    fn test_instance() -> Instance {
        Instance {
            alias: "default".to_string(),
            url: OBS_FILING_URL.to_string(),
            obs_credentials: Some(Credentials::Basic {
                username: "freshcrab".to_string(),
                password: "test".to_string(),
            }),
            gitea_credentials: Some(Credentials::Bearer {
                token: "test".to_string(),
            }),
            obs_error: None,
            gitea_error: None,
        }
    }

    /// A single-submit OBS request, as `obs_request` returns it.
    fn obs_request_single_submit(id: u64) -> Request {
        let xml = format!(
            r#"<request creator="someone" id="{id}">
  <action type="submit">
    <source package="foo" project="home:alice" rev="srcmd5" />
    <target package="foo" project="devel:foo" />
  </action>
  <state name="review" when="2026-11-28T00:00:00" who="someone" />
</request>"#
        );
        parse_request(&xml).expect("test request XML parses")
    }

    /// An OBS request with two actions: a clean submit plus an
    /// add_role the first-action view would hide.
    fn obs_request_multi_action(id: u64) -> Request {
        let xml = format!(
            r#"<request creator="someone" id="{id}">
  <action type="submit">
    <source package="foo" project="home:alice" rev="srcmd5" />
    <target package="foo" project="devel:foo" />
  </action>
  <action type="add_role">
    <target project="devel:foo" />
    <person name="alice" role="maintainer" />
  </action>
  <state name="review" when="2026-11-28T00:00:00" who="someone" />
</request>"#
        );
        parse_request(&xml).expect("test request XML parses")
    }

    fn summary(
        reference: PullRequestRef,
        title: &str,
        target_repository: &str,
    ) -> PullRequestSummary {
        PullRequestSummary {
            reference,
            title: title.to_string(),
            author: "someone".to_string(),
            status: PullRequestStatus::Open,
            source: PullRequestEndpoint {
                repository: "home:alice/foo".to_string(),
                ..PullRequestEndpoint::default()
            },
            target: PullRequestEndpoint {
                repository: target_repository.to_string(),
                ..PullRequestEndpoint::default()
            },
            action_count: 1,
        }
    }

    fn fake_pr(
        reference: PullRequestRef,
        status: PullRequestStatus,
        target_repository: &str,
        target_branch: Option<&str>,
    ) -> PullRequest {
        PullRequest {
            reference,
            title: "bump foo".to_string(),
            description: String::new(),
            author: "someone".to_string(),
            status,
            draft: false,
            merged: status == PullRequestStatus::Merged,
            mergeable: None,
            merge_base: None,
            source: PullRequestEndpoint {
                repository: "home:alice/foo".to_string(),
                commit: Some("srcmd5".to_string()),
                ..PullRequestEndpoint::default()
            },
            target: PullRequestEndpoint {
                repository: target_repository.to_string(),
                branch: target_branch.map(str::to_string),
                commit: Some("targetmd5".to_string()),
            },
            reviews: Vec::new(),
            action_count: 1,
            actions: Vec::new(),
            labels: Vec::new(),
        }
    }

    /// A fake pull-request source: canned search results and canned
    /// show, diff, build, and maintainer answers (an error is canned
    /// by listing the ref in the matching answers with its kind),
    /// plus a recording comment store for the act methods (step 5):
    /// posted comments land in `posted_comments` with fresh ids,
    /// and `comments_answers` seeds the server-side comments a
    /// `comments` read returns.
    ///
    /// A recorded request-changes call (step 6): ref, message,
    /// commit pin. The opinion it returns is also recorded in
    /// `requested_reviews`, and a later `show` of the same ref
    /// returns the PR with that opinion appended, so the
    /// post-read verification sees the review it posted.
    type RequestedChange = (String, Option<String>, Option<String>);

    struct FakeSource {
        search_results: Vec<PullRequestSummary>,
        search_error: Option<GeectlError>,
        show_answers: Vec<(String, Result<PullRequest, GeectlError>)>,
        diff_answers: Vec<(String, Result<String, GeectlError>)>,
        build_answers: Vec<(String, Result<BuildResults, GeectlError>)>,
        maintainers_answers: Vec<(String, Result<Vec<NamedRole>, GeectlError>)>,
        comments_answers: Vec<(String, Vec<ReviewComment>)>,
        obs_request_answers: Vec<(u64, Result<Request, GeectlError>)>,
        whoami_login: String,
        /// Canned team-membership answers, as ((team id, login),
        /// answer) pairs: a member read the queue performs when
        /// a Gitea review is asked of a team.
        team_member_answers: Vec<((i64, String), Result<bool, GeectlError>)>,
        /// Canned group-member answers, as (group, answer) pairs:
        /// the member logins a group read returns when a review
        /// is asked of an OBS group.
        group_members_answers: Vec<(String, Result<Vec<String>, GeectlError>)>,
        /// When true, `show` does not append the reviews
        /// recorded by `request_changes`: the post-read then
        /// does not see the review that was just posted, which
        /// is how the post-read mismatch path is exercised.
        suppress_posted_reviews: bool,
        posted_comments: std::cell::RefCell<Vec<(String, ReviewComment)>>,
        next_comment_id: std::cell::Cell<u64>,
        /// Request-changes calls, as (ref, message, commit) in
        /// call order (step 6).
        requested_changes: std::cell::RefCell<Vec<RequestedChange>>,
        /// Opinions recorded by `request_changes`, as (ref,
        /// opinion) pairs, appended to later `show` answers.
        requested_reviews: std::cell::RefCell<Vec<(String, ReviewOpinion)>>,
        /// Calls to `show` served so far, and the call number
        /// `show` fails on (if any): the post-read error path is
        /// exercised by failing the second `show` only.
        show_calls: std::cell::Cell<usize>,
        show_on_call_answers: Vec<(usize, String, Result<PullRequest, GeectlError>)>,
        fail_show_on_call: std::cell::Cell<Option<usize>>,
        /// Whether `comment` fails: the failed-post path is
        /// exercised by failing the post itself.
        fail_comment: std::cell::Cell<bool>,
    }

    impl FakeSource {
        fn new(search_results: Vec<PullRequestSummary>) -> Self {
            FakeSource {
                search_results,
                search_error: None,
                show_answers: Vec::new(),
                diff_answers: Vec::new(),
                build_answers: Vec::new(),
                maintainers_answers: Vec::new(),
                comments_answers: Vec::new(),
                obs_request_answers: Vec::new(),
                whoami_login: "freshcrab".to_string(),
                team_member_answers: Vec::new(),
                group_members_answers: Vec::new(),
                suppress_posted_reviews: false,
                posted_comments: std::cell::RefCell::new(Vec::new()),
                next_comment_id: std::cell::Cell::new(0),
                requested_changes: std::cell::RefCell::new(Vec::new()),
                requested_reviews: std::cell::RefCell::new(Vec::new()),
                show_calls: std::cell::Cell::new(0),
                show_on_call_answers: Vec::new(),
                fail_show_on_call: std::cell::Cell::new(None),
                fail_comment: std::cell::Cell::new(false),
            }
        }

        fn with_fail_show_on_call(self, call: usize) -> Self {
            self.fail_show_on_call.set(Some(call));
            self
        }

        /// Answer `show` for one call number only (the generic
        /// `with_show` answer serves every other call): the
        /// follow-up re-show is the second `show` in the arm, so a
        /// test drives it with `call` 2.
        fn with_show_on_call(
            mut self,
            call: usize,
            reference: &str,
            answer: Result<PullRequest, GeectlError>,
        ) -> Self {
            self.show_on_call_answers
                .push((call, reference.to_string(), answer));
            self
        }

        fn with_fail_comment(self) -> Self {
            self.fail_comment.set(true);
            self
        }

        fn with_obs_request(mut self, id: u64, answer: Result<Request, GeectlError>) -> Self {
            self.obs_request_answers.push((id, answer));
            self
        }

        fn with_whoami(mut self, login: &str) -> Self {
            self.whoami_login = login.to_string();
            self
        }

        fn with_team_member(
            mut self,
            team_id: i64,
            login: &str,
            answer: Result<bool, GeectlError>,
        ) -> Self {
            self.team_member_answers
                .push(((team_id, login.to_string()), answer));
            self
        }

        fn with_group_members(
            mut self,
            group: &str,
            answer: Result<Vec<String>, GeectlError>,
        ) -> Self {
            self.group_members_answers.push((group.to_string(), answer));
            self
        }

        fn with_suppressed_posted_reviews(mut self) -> Self {
            self.suppress_posted_reviews = true;
            self
        }

        fn with_show(mut self, reference: &str, answer: Result<PullRequest, GeectlError>) -> Self {
            self.show_answers.push((reference.to_string(), answer));
            self
        }

        fn with_diff(mut self, reference: &str, answer: Result<String, GeectlError>) -> Self {
            self.diff_answers.push((reference.to_string(), answer));
            self
        }

        fn with_build(
            mut self,
            project: &str,
            package: &str,
            answer: Result<BuildResults, GeectlError>,
        ) -> Self {
            self.build_answers
                .push((format!("{project}/{package}"), answer));
            self
        }

        fn with_maintainers(
            mut self,
            project: &str,
            package: &str,
            answer: Result<Vec<NamedRole>, GeectlError>,
        ) -> Self {
            self.maintainers_answers
                .push((format!("{project}/{package}"), answer));
            self
        }

        fn with_comments(mut self, reference: &str, comments: Vec<ReviewComment>) -> Self {
            self.comments_answers
                .push((reference.to_string(), comments));
            self
        }

        /// The comments this fake posted, as (ref, comment) pairs,
        /// in posting order.
        fn posted(&self) -> Vec<(String, ReviewComment)> {
            self.posted_comments.borrow().clone()
        }

        /// The request-changes calls this fake served, as (ref,
        /// message, commit) in call order.
        fn requested(&self) -> Vec<RequestedChange> {
            self.requested_changes.borrow().clone()
        }
    }

    impl PullRequestSource for FakeSource {
        fn search(
            &self,
            _query: &PullRequestSearch,
        ) -> Result<Vec<PullRequestSummary>, GeectlError> {
            match &self.search_error {
                Some(e) => Err(GeectlError::new(e.kind(), e.to_string())),
                None => Ok(self.search_results.clone()),
            }
        }

        fn show(&self, reference: &PullRequestRef) -> Result<PullRequest, GeectlError> {
            let key = reference.to_string();
            self.show_calls.set(self.show_calls.get() + 1);
            if self.fail_show_on_call.get() == Some(self.show_calls.get()) {
                return Err(GeectlError::new(
                    ErrorKind::ServerError,
                    format!(
                        "fake source fails show #{key} on call {}",
                        self.show_calls.get()
                    ),
                ));
            }
            // A per-call answer overrides the generic one for its
            // call: the re-show reads the request a second time,
            // and a test drives the second read with a moved head.
            for (stored_call, stored, answer) in &self.show_on_call_answers {
                if *stored_call == self.show_calls.get() && *stored == key {
                    return match answer {
                        Ok(pr) => {
                            let mut pr = pr.clone();
                            if !self.suppress_posted_reviews {
                                pr.reviews.extend(
                                    self.requested_reviews
                                        .borrow()
                                        .iter()
                                        .filter(|(stored, _)| *stored == key)
                                        .map(|(_, opinion)| opinion.clone()),
                                );
                            }
                            Ok(pr)
                        }
                        Err(e) => Err(GeectlError::new(e.kind(), e.to_string())),
                    };
                }
            }
            for (stored, answer) in &self.show_answers {
                if *stored == key {
                    return match answer {
                        Ok(pr) => {
                            let mut pr = pr.clone();
                            // Reviews recorded by request_changes
                            // on this ref are visible to later
                            // reads, as on the real server, unless
                            // the test suppresses them to exercise
                            // the post-read mismatch path.
                            if !self.suppress_posted_reviews {
                                pr.reviews.extend(
                                    self.requested_reviews
                                        .borrow()
                                        .iter()
                                        .filter(|(stored, _)| *stored == key)
                                        .map(|(_, opinion)| opinion.clone()),
                                );
                            }
                            Ok(pr)
                        }
                        Err(e) => Err(GeectlError::new(e.kind(), e.to_string())),
                    };
                }
            }
            Err(GeectlError::new(
                ErrorKind::NotFound,
                format!("fake source has no show answer for {key}"),
            ))
        }

        fn diff(&self, reference: &PullRequestRef) -> Result<String, GeectlError> {
            let key = reference.to_string();
            for (stored, answer) in &self.diff_answers {
                if *stored == key {
                    return match answer {
                        Ok(text) => Ok(text.clone()),
                        Err(e) => Err(GeectlError::new(e.kind(), e.to_string())),
                    };
                }
            }
            Err(GeectlError::new(
                ErrorKind::NotFound,
                format!("fake source has no diff answer for {key}"),
            ))
        }

        fn build_results(&self, project: &str, package: &str) -> Result<BuildResults, GeectlError> {
            let key = format!("{project}/{package}");
            for (stored, answer) in &self.build_answers {
                if *stored == key {
                    return match answer {
                        Ok(matrix) => Ok(matrix.clone()),
                        Err(e) => Err(GeectlError::new(e.kind(), e.to_string())),
                    };
                }
            }
            Err(GeectlError::new(
                ErrorKind::NotFound,
                format!("fake source has no build answer for {key}"),
            ))
        }

        fn maintainers(&self, project: &str, package: &str) -> Result<Vec<NamedRole>, GeectlError> {
            let key = format!("{project}/{package}");
            for (stored, answer) in &self.maintainers_answers {
                if *stored == key {
                    return match answer {
                        Ok(maintainers) => Ok(maintainers.clone()),
                        Err(e) => Err(GeectlError::new(e.kind(), e.to_string())),
                    };
                }
            }
            Err(GeectlError::new(
                ErrorKind::NotFound,
                format!("fake source has no maintainers answer for {key}"),
            ))
        }

        fn comment(
            &self,
            reference: &PullRequestRef,
            body: &str,
            dry_run: &geectl::obs::DryRun,
        ) -> Result<Option<ReviewComment>, GeectlError> {
            if self.fail_comment.get() {
                return Err(GeectlError::new(
                    ErrorKind::ServerError,
                    "fake source fails comment",
                ));
            }
            if dry_run.enabled() {
                return Ok(None);
            }
            let id = self.next_comment_id.get() + 1;
            self.next_comment_id.set(id);
            let comment = ReviewComment {
                id,
                author: "freshcrab".to_string(),
                created: "0".to_string(),
                body: body.to_string(),
                parent_id: None,
                diff_target: None,
                diff_file: None,
                diff_line: None,
            };
            self.posted_comments
                .borrow_mut()
                .push((reference.to_string(), comment.clone()));
            Ok(Some(comment))
        }

        fn comments(&self, reference: &PullRequestRef) -> Result<Vec<ReviewComment>, GeectlError> {
            let key = reference.to_string();
            let mut comments: Vec<ReviewComment> = self
                .comments_answers
                .iter()
                .find(|(stored, _)| *stored == key)
                .map(|(_, comments)| comments.clone())
                .unwrap_or_default();
            comments.extend(
                self.posted_comments
                    .borrow()
                    .iter()
                    .filter(|(stored, _)| *stored == key)
                    .map(|(_, comment)| comment.clone()),
            );
            Ok(comments)
        }

        fn request_changes(
            &self,
            reference: &PullRequestRef,
            message: Option<&str>,
            commit: Option<&str>,
            dry_run: &geectl::obs::DryRun,
        ) -> Result<Option<ReviewOpinion>, GeectlError> {
            if dry_run.enabled() {
                return Ok(None);
            }
            self.requested_changes.borrow_mut().push((
                reference.to_string(),
                message.map(str::to_string),
                commit.map(str::to_string),
            ));
            // The reviewer is the form geectl returns: `user
            // <login>` on OBS, the bare login on Gitea.
            let reviewer = match reference {
                PullRequestRef::Obs(_) => "user freshcrab".to_string(),
                PullRequestRef::Gitea { .. } => "freshcrab".to_string(),
            };
            let opinion = ReviewOpinion {
                reviewer,
                team_id: None,
                group: None,
                event_id: None,
                state: OpinionState::ChangesRequested,
                comment: message.unwrap_or_default().to_string(),
                when: None,
            };
            // The server flips the state on the existing review
            // element (keeping its other by_*), so a later read
            // shows the element's describe() string, not the
            // single-target reviewer geectl returns. Record the
            // posted review with the ask's full reviewer string
            // when the show answer carries an Asked review naming
            // the acting user as one part among several; the
            // returned opinion keeps geectl's form.
            let mut visible = opinion.clone();
            for (stored, answer) in &self.show_answers {
                if *stored == reference.to_string() {
                    if let Ok(pr) = answer {
                        if let Some(asked) = pr.reviews.iter().find(|r| {
                            r.state == OpinionState::Asked
                                && r.reviewer
                                    .split(", ")
                                    .any(|part| part == visible.reviewer.as_str())
                        }) {
                            visible.reviewer = asked.reviewer.clone();
                        }
                    }
                    break;
                }
            }
            self.requested_reviews
                .borrow_mut()
                .push((reference.to_string(), visible));
            Ok(Some(opinion))
        }

        fn obs_request(&self, id: u64) -> Result<Request, GeectlError> {
            for (stored, answer) in &self.obs_request_answers {
                if *stored == id {
                    return match answer {
                        Ok(request) => Ok(request.clone()),
                        Err(e) => Err(GeectlError::new(e.kind(), e.to_string())),
                    };
                }
            }
            Err(GeectlError::new(
                ErrorKind::NotFound,
                format!("fake source has no obs_request answer for {id}"),
            ))
        }

        fn whoami(&self) -> Result<GiteaUser, GeectlError> {
            Ok(GiteaUser {
                login: self.whoami_login.clone(),
                full_name: String::new(),
                email: String::new(),
            })
        }

        fn is_team_member(&self, team_id: i64, login: &str) -> Result<bool, GeectlError> {
            for ((stored_id, stored_login), answer) in &self.team_member_answers {
                if *stored_id == team_id && *stored_login == login {
                    return match answer {
                        Ok(member) => Ok(*member),
                        Err(e) => Err(GeectlError::new(e.kind(), e.to_string())),
                    };
                }
            }
            Err(GeectlError::new(
                ErrorKind::NotFound,
                format!("fake source has no team member answer for team {team_id} user {login}"),
            ))
        }

        fn group_members(&self, group: &str) -> Result<Vec<String>, GeectlError> {
            for (stored, answer) in &self.group_members_answers {
                if *stored == group {
                    return match answer {
                        Ok(members) => Ok(members.clone()),
                        Err(e) => Err(GeectlError::new(e.kind(), e.to_string())),
                    };
                }
            }
            Err(GeectlError::new(
                ErrorKind::NotFound,
                format!("fake source has no group members answer for {group}"),
            ))
        }
    }

    fn err(kind: ErrorKind, message: &str) -> GeectlError {
        GeectlError::new(kind, message.to_string())
    }

    #[test]
    fn record_serde_roundtrip() {
        let record = ReviewRecord::new(
            "obs:123",
            "api_opensuse_org",
            "obs",
            "bump foo",
            "someone",
            Some(ReviewBinding {
                source_repository: "home:alice/foo".to_string(),
                source_commit: Some("srcmd5".to_string()),
                target_repository: "devel:foo/foo".to_string(),
                target_commit: Some("targetmd5".to_string()),
            }),
        );
        let json = serde_json::to_string(&record).unwrap();
        let back: ReviewRecord = serde_json::from_str(&json).unwrap();
        assert_eq!(record, back);
    }

    #[test]
    fn record_location_names_instance_and_reference() {
        let record = ReviewRecord::new("obs:42", "default", "obs", "bump foo", "someone", None);
        assert_eq!(record.location(), "default obs:42");
    }

    #[test]
    fn warn_unreadable_wait_renders_both_arms() {
        // The rendering half, behaviour: both arms of the warning
        // render the record, field, and value — the package-bound
        // arm names the clear-backoff remedy, the unbound arm says
        // no remedy exists. The rendered bytes are pinned by
        // `warn_unreadable_wait_warning_reaches_stderr` below.
        let bound = ReviewRecord::new(
            "obs:42",
            "default",
            "obs",
            "bump foo",
            "someone",
            Some(ReviewBinding {
                source_repository: "home:alice/foo".to_string(),
                source_commit: None,
                target_repository: "devel:foo/foo".to_string(),
                target_commit: None,
            }),
        );
        assert_eq!(bound.location(), "default obs:42");
        assert_eq!(target_package("devel:foo/foo"), Some("foo"));
        warn_unreadable_wait(&bound, "cooldown_until", Some("garbage"));
        let unbound = ReviewRecord::new("obs:43", "default", "obs", "bump bar", "someone", None);
        assert_eq!(unbound.location(), "default obs:43");
        assert!(unbound.binding.is_none());
        warn_unreadable_wait(&unbound, "cooldown_until", Some("garbage"));
    }

    #[test]
    fn warn_unreadable_wait_warning_reaches_stderr() {
        // The visibility half, pinned on the bytes: there is no
        // in-process stderr capture in std, so run the warning test
        // above in a child process — the test binary itself — and
        // assert its stderr carries both rendered warnings. The
        // child runs exactly one test (substring filter, unique
        // name) with output uncaptured, so the warnings reach its
        // stderr.
        let exe = std::env::current_exe().unwrap();
        let out = std::process::Command::new(exe)
            .arg("warn_unreadable_wait_renders_both_arms")
            .arg("--nocapture")
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .output()
            .unwrap();
        assert!(out.status.success(), "warning test failed in child");
        let stderr = String::from_utf8(out.stderr).unwrap();
        assert!(
            stderr.contains(
                "warning: cooldown_until unreadable for default obs:42: \"garbage\"; waiting (fail-closed), clear with freshcrab --live clear-backoff --package foo"
            ),
            "stderr was: {stderr}"
        );
        assert!(
            stderr.contains(
                "warning: cooldown_until unreadable for default obs:43: \"garbage\"; waiting (fail-closed); this record names no package, so clear-backoff cannot address it"
            ),
            "stderr was: {stderr}"
        );
    }

    #[test]
    fn record_loads_without_newer_fields() {
        // A record written before the grace periods, binding, and
        // tier fields existed loads with the defaults.
        let old = r#"{
            "reference": "obs:123", "instance": "default",
            "status": "open", "created_at": "1", "updated_at": "1"
        }"#;
        let record: ReviewRecord = serde_json::from_str(old).unwrap();
        assert_eq!(record.backend, "");
        assert_eq!(record.tier, "");
        assert_eq!(record.instance_url, "");
        assert!(record.audit_log.is_empty());
        assert_eq!(record.grace_periods.package_maintainer_days, 7);
        assert_eq!(record.grace_periods.project_maintainer_days, 3);
        assert_eq!(record.grace_periods.factory_maintainer_days, 1);
        assert!(record.binding.is_none());
        assert!(record.action_history.is_empty());
        // The stamp fields (issue #41) default too.
        assert_eq!(record.verdict, None);
        assert_eq!(record.verdict_role, "");
        assert_eq!(record.stamp_key, None);
        assert!(!record.hold);
    }

    #[test]
    fn grace_periods_are_the_decided_values() {
        let periods = GracePeriods::default();
        assert_eq!(periods.package_maintainer_days, 7);
        assert_eq!(periods.project_maintainer_days, 3);
        assert_eq!(periods.factory_maintainer_days, 1);
    }

    #[test]
    fn queue_save_and_load_roundtrip() {
        let path = tmp_path("roundtrip");
        let live_run = live();
        {
            let mut store = Queue::open(&path).unwrap();
            let mut q = ReviewQueue::new(&mut store);
            q.upsert(ReviewRecord::new(
                "obs:123", "default", "obs", "bump foo", "someone", None,
            ));
            q.save(&live_run).unwrap();
        }
        let mut store = Queue::open(&path).unwrap();
        let q = ReviewQueue::new(&mut store);
        assert_eq!(q.entries().len(), 1);
        assert_eq!(q.entries()[0].reference, "obs:123");
        assert_eq!(q.entries()[0].status, "open");
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn queue_load_compacts_duplicates_by_instance_and_ref() {
        let path = tmp_path("compact");
        let old = ReviewRecord {
            reference: "obs:123".to_string(),
            instance: "default".to_string(),
            status: "open".to_string(),
            created_at: "1".to_string(),
            updated_at: "1".to_string(),
            ..ReviewRecord::new("obs:123", "default", "obs", "old", "someone", None)
        };
        let new = ReviewRecord {
            title: "new".to_string(),
            updated_at: "2".to_string(),
            ..old.clone()
        };
        // The same ref on another instance is a different record.
        let other = ReviewRecord::new("obs:123", "staging", "obs", "other", "someone", None);
        let text = serde_json::to_string_pretty(&serde_json::json!({
            "entries": [],
            "reviews": [old, new, other],
        }))
        .unwrap();
        fs::write(&path, format!("{text}\n")).unwrap();
        let mut store = Queue::open(&path).unwrap();
        let q = ReviewQueue::new(&mut store);
        assert_eq!(q.entries().len(), 2);
        let kept = q.find("default", "obs:123").unwrap();
        assert_eq!(kept.title, "new");
        assert!(q.find("staging", "obs:123").is_some());
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn queue_load_repairs_legacy_records_without_backend() {
        // A legacy record without a backend gets it inferred
        // from its reference on load; a record whose reference
        // names no backend is dropped, not kept orphaned.
        let path = tmp_path("repair");
        let legacy = ReviewRecord {
            backend: String::new(),
            ..ReviewRecord::new("obs:123", "default", "", "bump foo", "someone", None)
        };
        let orphan = ReviewRecord {
            backend: String::new(),
            ..ReviewRecord::new("garbage", "default", "", "no ref", "someone", None)
        };
        let text = serde_json::to_string_pretty(&serde_json::json!({
            "entries": [],
            "reviews": [legacy, orphan],
        }))
        .unwrap();
        fs::write(&path, format!("{text}\n")).unwrap();
        let mut store = Queue::open(&path).unwrap();
        let q = ReviewQueue::new(&mut store);
        assert_eq!(q.entries().len(), 1);
        assert_eq!(q.find("default", "obs:123").unwrap().backend, "obs");
        assert!(q.find("default", "garbage").is_none());
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn queue_load_drops_records_whose_parts_contain_the_separator() {
        // A stale stored record with `::` in its instance or
        // reference cannot key a baseline entry: it is dropped on
        // load with a warning, never carried into the delta watch
        // where it would crash the daemon loop on every cycle.
        let path = tmp_path("repair-separator");
        let bad_instance =
            ReviewRecord::new("obs:123", "foo::bar", "obs", "stale", "someone", None);
        let bad_reference =
            ReviewRecord::new("obs::124", "default", "obs", "stale", "someone", None);
        let good = ReviewRecord::new("obs:125", "default", "obs", "healthy", "someone", None);
        let text = serde_json::to_string_pretty(&serde_json::json!({
            "entries": [],
            "reviews": [bad_instance, bad_reference, good],
        }))
        .unwrap();
        fs::write(&path, format!("{text}\n")).unwrap();
        let mut store = Queue::open(&path).unwrap();
        let q = ReviewQueue::new(&mut store);
        assert_eq!(q.entries().len(), 1);
        assert!(q.find("default", "obs:125").is_some());
        assert!(q.find("foo::bar", "obs:123").is_none());
        assert!(q.find("default", "obs::124").is_none());
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn queue_save_prunes_terminal_records_older_than_90_days() {
        // A terminal record untouched for 90 days leaves the
        // file on the next save; a recent terminal record stays,
        // and the in-memory queue keeps the pruned one until
        // reopened.
        let path = tmp_path("retention");
        let live_run = live();
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let old = ReviewRecord {
            status: "terminal".to_string(),
            updated_at: (now - 91 * 86_400).to_string(),
            ..ReviewRecord::new("obs:123", "default", "obs", "old", "someone", None)
        };
        let recent = ReviewRecord {
            status: "terminal".to_string(),
            updated_at: now.to_string(),
            ..ReviewRecord::new("obs:124", "default", "obs", "recent", "someone", None)
        };
        // An unparsable `updated_at` is kept: the prune cannot
        // prove it is old, so it fails closed.
        let unparsable = ReviewRecord {
            status: "terminal".to_string(),
            updated_at: "not-a-timestamp".to_string(),
            ..ReviewRecord::new("obs:125", "default", "obs", "unparsable", "someone", None)
        };
        let text = serde_json::to_string_pretty(&serde_json::json!({
            "entries": [],
            "reviews": [old, recent, unparsable],
        }))
        .unwrap();
        fs::write(&path, format!("{text}\n")).unwrap();
        {
            let mut store = Queue::open(&path).unwrap();
            let mut queue = ReviewQueue::new(&mut store);
            assert_eq!(queue.entries().len(), 3);
            queue.save(&live_run).unwrap();
            assert_eq!(queue.entries().len(), 3);
        }
        let mut store = Queue::open(&path).unwrap();
        let reloaded = ReviewQueue::new(&mut store);
        assert_eq!(reloaded.entries().len(), 2);
        assert!(reloaded.find("default", "obs:123").is_none());
        assert!(reloaded.find("default", "obs:124").is_some());
        assert!(reloaded.find("default", "obs:125").is_some());
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn queue_second_open_fails_while_first_is_held() {
        let path = tmp_path("lock");
        let _first = Queue::open(&path).unwrap();
        assert!(Queue::open(&path).is_err());
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn queue_save_in_dry_run_writes_nothing() {
        let path = tmp_path("dryrun");
        let dry_run = dry();
        let mut store = Queue::open(&path).unwrap();
        let mut q = ReviewQueue::new(&mut store);
        q.upsert(ReviewRecord::new(
            "obs:123", "default", "obs", "bump foo", "someone", None,
        ));
        q.save(&dry_run).unwrap();
        assert!(!Path::new(&path).exists());
        assert!(!dry_run.plan().is_empty());
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn stamp_keys_match_skill_vectors() {
        // The vectors are the skill's digest() over the same
        // payloads (incoming-review.sh, openSUSE-packaging-skill
        // a6b1841): sorted keys, compact separators.
        let obs = obs_stamp_key(
            "123",
            "alice",
            &[ObsStampAction {
                action_type: "submit".to_string(),
                source: BTreeMap::from([
                    ("package".to_string(), "foo".to_string()),
                    ("project".to_string(), "home:alice/foo".to_string()),
                    ("rev".to_string(), "5".to_string()),
                ]),
                target: BTreeMap::from([
                    ("package".to_string(), "foo".to_string()),
                    ("project".to_string(), "openSUSE:Factory".to_string()),
                ]),
                options: vec![("sourceupdate".to_string(), "cleanup".to_string())],
            }],
            &"a".repeat(32),
            &BTreeMap::from([
                ("foo.spec".to_string(), "b".repeat(32)),
                ("foo.changes".to_string(), "c".repeat(32)),
            ]),
            true,
            &BTreeMap::from([("foo.spec".to_string(), "d".repeat(32))]),
        );
        assert_eq!(
            obs,
            "9ab76f0133befd242655f61d532e57ce546465ddad1198585a0d5b5ff21aaf15"
        );
        let gitea = gitea_stamp_key(
            "openSUSE/factory#7",
            "bob",
            &"1".repeat(40),
            &"2".repeat(40),
            "master",
            &"3".repeat(40),
            &BTreeMap::from([(
                "foo.spec".to_string(),
                ("4".repeat(40), "100644".to_string()),
            )]),
            &BTreeMap::from([
                (
                    "foo.spec".to_string(),
                    ("5".repeat(40), "100644".to_string()),
                ),
                (
                    "old.txt".to_string(),
                    ("6".repeat(40), "100644".to_string()),
                ),
            ]),
        );
        assert_eq!(
            gitea,
            "7141f95456b301563c578be6586ee9b07d0259be4832ed36733ba3e21c789a7e"
        );
        // Canonical JSON sorts keys whatever order they were built in.
        assert_eq!(
            canonical_json(&serde_json::json!({"b": 1, "a": {"d": 2, "c": 3}})),
            r#"{"a":{"c":3,"d":2},"b":1}"#
        );
    }

    #[test]
    fn record_verdict_records_and_holds_fixable() {
        let path = tmp_path("verdict");
        let mut store = Queue::open(&path).unwrap();
        let mut queue = ReviewQueue::new(&mut store);
        queue.upsert(ReviewRecord::new(
            "obs:42", "default", "obs", "bump foo", "someone", None,
        ));
        // No such record: false, not an error.
        assert!(!queue
            .record_verdict(
                "default",
                "obs:999",
                "contributor",
                "PASS",
                "ocr",
                &"a".repeat(64)
            )
            .unwrap());
        // A contributor FIXABLE sets the hold.
        assert!(queue
            .record_verdict(
                "default",
                "obs:42",
                "contributor",
                "FIXABLE",
                "ocr",
                &"a".repeat(64)
            )
            .unwrap());
        let record = queue.find("default", "obs:42").unwrap();
        assert_eq!(record.verdict.as_deref(), Some("FIXABLE"));
        assert_eq!(record.verdict_role, "contributor");
        assert_eq!(record.verdict_grader, "ocr");
        assert_eq!(record.stamp_key.as_deref(), Some("a".repeat(64).as_str()));
        assert!(record.hold);
        assert!(record.hotfix);
        // Recording again under the same key replaces the verdict
        // and clears the hold.
        assert!(queue
            .record_verdict(
                "default",
                "obs:42",
                "contributor",
                "PASS",
                "ocr",
                &"a".repeat(64)
            )
            .unwrap());
        let record = queue.find("default", "obs:42").unwrap();
        assert_eq!(record.verdict.as_deref(), Some("PASS"));
        assert!(!record.hold);
        assert!(!record.hotfix);
        // The own-change review is binary: FIXABLE is refused.
        assert!(queue
            .record_verdict(
                "default",
                "obs:42",
                "own-change",
                "FIXABLE",
                "ocr",
                &"a".repeat(64)
            )
            .is_err());
        assert!(queue
            .record_verdict(
                "default",
                "obs:42",
                "own-change",
                "BLOCK",
                "ocr",
                &"a".repeat(64)
            )
            .unwrap());
        assert_eq!(
            queue.find("default", "obs:42").unwrap().verdict.as_deref(),
            Some("BLOCK")
        );
        assert!(!queue.find("default", "obs:42").unwrap().hotfix);
        // Unknown roles and verdicts are refused, never stored.
        assert!(queue
            .record_verdict(
                "default",
                "obs:42",
                "reviewer",
                "PASS",
                "ocr",
                &"a".repeat(64)
            )
            .is_err());
        assert!(queue
            .record_verdict(
                "default",
                "obs:42",
                "contributor",
                "MAYBE",
                "ocr",
                &"a".repeat(64)
            )
            .is_err());
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn record_verdict_fixable_accepts_non_changelog_graded_low() {
        let path = tmp_path("verdict-fixable-scope");
        let mut store = Queue::open(&path).unwrap();
        let mut queue = ReviewQueue::new(&mut store);
        queue.upsert(ReviewRecord::new(
            "obs:42", "default", "obs", "bump foo", "someone", None,
        ));
        // The finding under review is a code nit, not changelog
        // wording: the diff touches the spec and adds a patch, so
        // it is not trivial-only.
        let mut snapshot = SignalSnapshot::unknown(vec![]);
        snapshot.diff = parse_diff(PATCH_DIFF);
        assert!(!snapshot.diff.trivial_only);
        assert!(queue.set_signal_snapshot(
            "default",
            "obs:42",
            serde_json::to_value(snapshot).unwrap(),
        ));
        // A contributor FIXABLE for that graded low is accepted:
        // the scope is any OCR/review-graded low or nit, not
        // changelog-wording-only.
        assert!(queue
            .record_verdict(
                "default",
                "obs:42",
                "contributor",
                "FIXABLE",
                "ocr",
                &"a".repeat(64)
            )
            .unwrap());
        let record = queue.find("default", "obs:42").unwrap();
        assert_eq!(record.verdict.as_deref(), Some("FIXABLE"));
        assert!(record.hold);
        assert!(record.hotfix);
        assert_eq!(record.hotfix_arrivals, 1);
        let snapshot: SignalSnapshot =
            serde_json::from_value(record.signal_snapshot.clone().unwrap()).unwrap();
        assert!(!snapshot.diff.trivial_only);
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn record_verdict_refuses_self_graded_fixable() {
        let path = tmp_path("verdict-self-graded");
        let mut store = Queue::open(&path).unwrap();
        let mut queue = ReviewQueue::new(&mut store);
        queue.upsert(ReviewRecord::new(
            "obs:42", "default", "obs", "bump foo", "someone", None,
        ));
        // The grader is the submission's author: a self-graded
        // FIXABLE is refused, and records nothing — no verdict,
        // no hold, no hotfix membership.
        assert!(queue
            .record_verdict(
                "default",
                "obs:42",
                "contributor",
                "FIXABLE",
                "someone",
                &"a".repeat(64)
            )
            .is_err());
        let record = queue.find("default", "obs:42").unwrap();
        assert_eq!(record.verdict, None);
        assert_eq!(record.verdict_role, "");
        assert_eq!(record.verdict_grader, "");
        assert_eq!(record.stamp_key, None);
        assert!(!record.hold);
        assert!(!record.hotfix);
        assert_eq!(record.hotfix_arrivals, 0);
        // The refusal left no state behind: an independent
        // FIXABLE under the same key is still accepted.
        assert!(queue
            .record_verdict(
                "default",
                "obs:42",
                "contributor",
                "FIXABLE",
                "ocr",
                &"a".repeat(64)
            )
            .unwrap());
        let record = queue.find("default", "obs:42").unwrap();
        assert_eq!(record.verdict.as_deref(), Some("FIXABLE"));
        assert_eq!(record.verdict_grader, "ocr");
        assert!(record.hold);
        assert!(record.hotfix);
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    fn pending_grade(verdict: &str, grade: &str) -> PendingGrade {
        PendingGrade {
            role: "contributor".to_string(),
            verdict: verdict.to_string(),
            grader: "ocr".to_string(),
            finding: VerdictFinding {
                grade: grade.to_string(),
                ..VerdictFinding::default()
            },
            stamp_key: "a".repeat(64),
        }
    }

    fn write_ruleset(path: &str) {
        fs::write(path, r#"{"version": "1", "rules": []}"#).unwrap();
    }

    #[test]
    fn record_graded_verdict_refuses_excluded_fixable() {
        let path = tmp_path("verdict-excluded");
        let mut store = Queue::open(&path).unwrap();
        let mut queue = ReviewQueue::new(&mut store);
        for (i, flag) in ["secrets", "auth", "secrecy"].iter().enumerate() {
            let reference = format!("obs:{}", 42 + i);
            queue.upsert(ReviewRecord::new(
                &reference, "default", "obs", "bump foo", "someone", None,
            ));
            let mut grade = pending_grade("FIXABLE", "low");
            match *flag {
                "secrets" => grade.finding.touches_secrets = true,
                "auth" => grade.finding.touches_auth = true,
                _ => grade.finding.touches_secrecy = true,
            }
            assert!(queue
                .record_graded_verdict("default", &reference, &grade, "")
                .is_err());
            let record = queue.find("default", &reference).unwrap();
            assert_eq!(record.verdict, None);
            assert!(!record.hold);
            assert!(!record.hotfix);
        }
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn record_graded_verdict_needs_grade_for_fixable() {
        let path = tmp_path("verdict-grade");
        let mut store = Queue::open(&path).unwrap();
        let mut queue = ReviewQueue::new(&mut store);
        queue.upsert(ReviewRecord::new(
            "obs:42", "default", "obs", "bump foo", "someone", None,
        ));
        // No grade at all.
        assert!(queue
            .record_graded_verdict("default", "obs:42", &pending_grade("FIXABLE", ""), "")
            .is_err());
        // A grade outside low/nit.
        assert!(queue
            .record_graded_verdict("default", "obs:42", &pending_grade("FIXABLE", "medium"), "")
            .is_err());
        assert_eq!(queue.find("default", "obs:42").unwrap().verdict, None);
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn record_graded_verdict_borderline_escalates() {
        let path = tmp_path("verdict-borderline");
        let mut store = Queue::open(&path).unwrap();
        let mut queue = ReviewQueue::new(&mut store);
        queue.upsert(ReviewRecord::new(
            "obs:42", "default", "obs", "bump foo", "someone", None,
        ));
        let mut grade = pending_grade("FIXABLE", "nit");
        grade.finding.borderline = true;
        assert_eq!(
            queue
                .record_graded_verdict("default", "obs:42", &grade, "fp")
                .unwrap(),
            GradedVerdictOutcome::BorderlineEscalated
        );
        let record = queue.find("default", "obs:42").unwrap();
        assert_eq!(record.verdict, None);
        assert!(!record.hold);
        assert!(!record.hotfix);
        assert_eq!(record.status, "escalated");
        assert_eq!(
            record.escalation_reason.as_deref(),
            Some("borderline FIXABLE grade needs a human grade")
        );
        assert!(record
            .escalation_question
            .as_deref()
            .unwrap()
            .contains("Grade this nit"));
        assert_eq!(record.escalation_fingerprint.as_deref(), Some("fp"));
        // The escalation does not block a later human grade: the
        // same key records once the grade is no longer borderline.
        grade.finding.borderline = false;
        assert_eq!(
            queue
                .record_graded_verdict("default", "obs:42", &grade, "fp")
                .unwrap(),
            GradedVerdictOutcome::Recorded(true)
        );
        assert_eq!(
            queue.find("default", "obs:42").unwrap().verdict.as_deref(),
            Some("FIXABLE")
        );
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn record_graded_verdict_borderline_only_fixable() {
        let path = tmp_path("verdict-borderline-pass");
        let mut store = Queue::open(&path).unwrap();
        let mut queue = ReviewQueue::new(&mut store);
        queue.upsert(ReviewRecord::new(
            "obs:42", "default", "obs", "bump foo", "someone", None,
        ));
        let mut grade = pending_grade("PASS", "");
        grade.finding.borderline = true;
        assert!(queue
            .record_graded_verdict("default", "obs:42", &grade, "")
            .is_err());
        assert_eq!(queue.find("default", "obs:42").unwrap().verdict, None);
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn record_graded_verdict_refuses_self_graded_and_moved_key() {
        let path = tmp_path("verdict-core-refusals");
        let mut store = Queue::open(&path).unwrap();
        let mut queue = ReviewQueue::new(&mut store);
        queue.upsert(ReviewRecord::new(
            "obs:42", "default", "obs", "bump foo", "someone", None,
        ));
        let grade = pending_grade("FIXABLE", "low");
        // Self-graded: the grader is the submission's author.
        let mut self_grade = grade.clone();
        self_grade.grader = "someone".to_string();
        assert!(queue
            .record_graded_verdict("default", "obs:42", &self_grade, "")
            .is_err());
        assert_eq!(queue.find("default", "obs:42").unwrap().verdict, None);
        // An independent FIXABLE records under the key.
        assert_eq!(
            queue
                .record_graded_verdict("default", "obs:42", &grade, "")
                .unwrap(),
            GradedVerdictOutcome::Recorded(true)
        );
        // The same grade under a moved key is refused, and the old
        // verdict is dropped with it.
        let mut moved_key = grade.clone();
        moved_key.stamp_key = "b".repeat(64);
        assert!(queue
            .record_graded_verdict("default", "obs:42", &moved_key, "")
            .is_err());
        let record = queue.find("default", "obs:42").unwrap();
        assert_eq!(record.verdict, None);
        assert_eq!(record.stamp_key, None);
        assert!(!record.hotfix);
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn record_graded_verdict_pass_block_record() {
        let path = tmp_path("verdict-core-pass-block");
        let mut store = Queue::open(&path).unwrap();
        let mut queue = ReviewQueue::new(&mut store);
        queue.upsert(ReviewRecord::new(
            "obs:42", "default", "obs", "bump foo", "someone", None,
        ));
        assert_eq!(
            queue
                .record_graded_verdict("default", "obs:42", &pending_grade("PASS", ""), "")
                .unwrap(),
            GradedVerdictOutcome::Recorded(true)
        );
        assert_eq!(
            queue.find("default", "obs:42").unwrap().verdict.as_deref(),
            Some("PASS")
        );
        let mut block_grade = pending_grade("BLOCK", "");
        block_grade.role = "own-change".to_string();
        assert_eq!(
            queue
                .record_graded_verdict("default", "obs:42", &block_grade, "")
                .unwrap(),
            GradedVerdictOutcome::Recorded(true)
        );
        assert_eq!(
            queue.find("default", "obs:42").unwrap().verdict.as_deref(),
            Some("BLOCK")
        );
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn stage_pending_grade_validates_shape() {
        let path = tmp_path("verdict-stage-shape");
        let mut store = Queue::open(&path).unwrap();
        let mut queue = ReviewQueue::new(&mut store);
        queue.upsert(ReviewRecord::new(
            "obs:42", "default", "obs", "bump foo", "someone", None,
        ));
        // No such record: false, not an error.
        assert!(!queue
            .stage_pending_grade("default", "obs:999", pending_grade("FIXABLE", "low"))
            .unwrap());
        // Bad role, bad verdict, missing grade, bad grade, bad
        // key, empty grader: all refused, nothing staged.
        let mut bad = pending_grade("FIXABLE", "low");
        bad.role = "reviewer".to_string();
        assert!(queue.stage_pending_grade("default", "obs:42", bad).is_err());
        let bad = pending_grade("MAYBE", "low");
        assert!(queue.stage_pending_grade("default", "obs:42", bad).is_err());
        let bad = pending_grade("FIXABLE", "");
        assert!(queue.stage_pending_grade("default", "obs:42", bad).is_err());
        let bad = pending_grade("FIXABLE", "medium");
        assert!(queue.stage_pending_grade("default", "obs:42", bad).is_err());
        let mut bad = pending_grade("FIXABLE", "low");
        bad.stamp_key = "zz".to_string();
        assert!(queue.stage_pending_grade("default", "obs:42", bad).is_err());
        let mut bad = pending_grade("FIXABLE", "low");
        bad.grader = String::new();
        assert!(queue.stage_pending_grade("default", "obs:42", bad).is_err());
        // A finding on a non-FIXABLE verdict is refused too.
        let bad = pending_grade("PASS", "low");
        assert!(queue.stage_pending_grade("default", "obs:42", bad).is_err());
        let mut bad = pending_grade("PASS", "");
        bad.finding.borderline = true;
        assert!(queue.stage_pending_grade("default", "obs:42", bad).is_err());
        assert!(queue
            .find("default", "obs:42")
            .unwrap()
            .pending_grade
            .is_none());
        // A good grade stages, and staging again replaces it.
        assert!(queue
            .stage_pending_grade("default", "obs:42", pending_grade("FIXABLE", "low"))
            .unwrap());
        assert_eq!(
            queue
                .find("default", "obs:42")
                .unwrap()
                .pending_grade
                .as_ref()
                .unwrap()
                .finding
                .grade,
            "low"
        );
        assert!(queue
            .stage_pending_grade("default", "obs:42", pending_grade("FIXABLE", "nit"))
            .unwrap());
        assert_eq!(
            queue
                .find("default", "obs:42")
                .unwrap()
                .pending_grade
                .as_ref()
                .unwrap()
                .finding
                .grade,
            "nit"
        );
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn pending_grade_survives_save_and_load() {
        let path = tmp_path("verdict-stage-roundtrip");
        let mut store = Queue::open(&path).unwrap();
        let mut queue = ReviewQueue::new(&mut store);
        queue.upsert(ReviewRecord::new(
            "obs:42", "default", "obs", "bump foo", "someone", None,
        ));
        assert!(queue
            .stage_pending_grade("default", "obs:42", pending_grade("FIXABLE", "nit"))
            .unwrap());
        queue.save(&live()).unwrap();
        drop(queue);
        drop(store);
        let mut store = Queue::open(&path).unwrap();
        let queue = ReviewQueue::new(&mut store);
        let record = queue.find("default", "obs:42").unwrap();
        assert_eq!(record.pending_grade.as_ref().unwrap().finding.grade, "nit");
        // A record written before the field existed loads with no
        // staged grade.
        let value = serde_json::to_value(record).unwrap();
        let mut object = value.as_object().unwrap().clone();
        object.remove("pending_grade");
        let old: ReviewRecord = serde_json::from_value(serde_json::Value::Object(object)).unwrap();
        assert!(old.pending_grade.is_none());
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn record_pending_verdicts_stage_records_and_clears() {
        let path = tmp_path("verdict-stage-records");
        let ruleset_path = tmp_path("verdict-stage-ruleset");
        write_ruleset(&ruleset_path);
        let mut store = Queue::open(&path).unwrap();
        let mut queue = ReviewQueue::new(&mut store);
        queue.upsert(ReviewRecord::new(
            "obs:42", "default", "obs", "bump foo", "someone", None,
        ));
        let snapshot = SignalSnapshot::unknown(vec![]);
        assert!(queue.set_signal_snapshot(
            "default",
            "obs:42",
            serde_json::to_value(snapshot).unwrap(),
        ));
        assert!(queue
            .stage_pending_grade("default", "obs:42", pending_grade("FIXABLE", "low"))
            .unwrap());
        queue.save(&live()).unwrap();
        drop(queue);
        drop(store);
        let mut store = Queue::open(&path).unwrap();
        let report = record_pending_verdicts(&mut store, &live(), &ruleset_path).unwrap();
        assert_eq!(report.pending, 1);
        assert_eq!(report.recorded, 1);
        assert_eq!(report.escalated, 0);
        assert_eq!(report.refused, 0);
        let queue = ReviewQueue::new(&mut store);
        let record = queue.find("default", "obs:42").unwrap();
        assert_eq!(record.verdict.as_deref(), Some("FIXABLE"));
        assert!(record.pending_grade.is_none());
        assert!(record.hold);
        assert!(record.hotfix);
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
        let _ = fs::remove_file(&ruleset_path);
    }

    #[test]
    fn record_pending_verdicts_borderline_escalates_and_defers() {
        let path = tmp_path("verdict-stage-borderline");
        let ruleset_path = tmp_path("verdict-stage-ruleset-2");
        write_ruleset(&ruleset_path);
        let mut store = Queue::open(&path).unwrap();
        let mut queue = ReviewQueue::new(&mut store);
        // With a readable snapshot the borderline grade escalates.
        queue.upsert(ReviewRecord::new(
            "obs:42", "default", "obs", "bump foo", "someone", None,
        ));
        let snapshot = SignalSnapshot::unknown(vec![]);
        assert!(queue.set_signal_snapshot(
            "default",
            "obs:42",
            serde_json::to_value(snapshot).unwrap(),
        ));
        let mut grade = pending_grade("FIXABLE", "nit");
        grade.finding.borderline = true;
        assert!(queue
            .stage_pending_grade("default", "obs:42", grade)
            .unwrap());
        queue.save(&live()).unwrap();
        drop(queue);
        drop(store);
        let mut store = Queue::open(&path).unwrap();
        let report = record_pending_verdicts(&mut store, &live(), &ruleset_path).unwrap();
        assert_eq!(report.pending, 1);
        assert_eq!(report.escalated, 1);
        assert_eq!(report.recorded, 0);
        let queue = ReviewQueue::new(&mut store);
        let record = queue.find("default", "obs:42").unwrap();
        assert_eq!(record.verdict, None);
        assert_eq!(record.status, "escalated");
        assert!(record.pending_grade.is_none());
        assert!(record
            .escalation_question
            .as_deref()
            .unwrap()
            .contains("Grade this nit"));
        drop(queue);
        drop(store);
        // Without a snapshot the borderline grade stays staged.
        let mut store = Queue::open(&path).unwrap();
        let mut queue = ReviewQueue::new(&mut store);
        queue.upsert(ReviewRecord::new(
            "obs:43", "default", "obs", "bump bar", "someone", None,
        ));
        let mut grade = pending_grade("FIXABLE", "nit");
        grade.finding.borderline = true;
        assert!(queue
            .stage_pending_grade("default", "obs:43", grade)
            .unwrap());
        queue.save(&live()).unwrap();
        drop(queue);
        drop(store);
        let mut store = Queue::open(&path).unwrap();
        let report = record_pending_verdicts(&mut store, &live(), &ruleset_path).unwrap();
        assert_eq!(report.pending, 1);
        assert_eq!(report.deferred, 1);
        assert_eq!(report.escalated, 0);
        let queue = ReviewQueue::new(&mut store);
        assert!(queue
            .find("default", "obs:43")
            .unwrap()
            .pending_grade
            .is_some());
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
        let _ = fs::remove_file(&ruleset_path);
    }

    #[test]
    fn record_pending_verdicts_refused_grade_cleared() {
        let path = tmp_path("verdict-stage-refused");
        let ruleset_path = tmp_path("verdict-stage-ruleset-3");
        write_ruleset(&ruleset_path);
        let mut store = Queue::open(&path).unwrap();
        let mut queue = ReviewQueue::new(&mut store);
        queue.upsert(ReviewRecord::new(
            "obs:42", "default", "obs", "bump foo", "someone", None,
        ));
        let mut grade = pending_grade("FIXABLE", "low");
        grade.finding.touches_auth = true;
        assert!(queue
            .stage_pending_grade("default", "obs:42", grade)
            .unwrap());
        queue.save(&live()).unwrap();
        drop(queue);
        drop(store);
        let mut store = Queue::open(&path).unwrap();
        let report = record_pending_verdicts(&mut store, &live(), &ruleset_path).unwrap();
        assert_eq!(report.pending, 1);
        assert_eq!(report.refused, 1);
        assert_eq!(report.recorded, 0);
        let queue = ReviewQueue::new(&mut store);
        let record = queue.find("default", "obs:42").unwrap();
        assert_eq!(record.verdict, None);
        assert!(record.pending_grade.is_none());
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
        let _ = fs::remove_file(&ruleset_path);
    }

    #[test]
    fn binding_change_clears_pending_grade() {
        let path = tmp_path("verdict-binding-clears");
        let mut store = Queue::open(&path).unwrap();
        let mut queue = ReviewQueue::new(&mut store);
        let binding = ReviewBinding {
            source_repository: "home:alice/foo".to_string(),
            source_commit: Some("aaa".to_string()),
            target_repository: "openSUSE:Factory".to_string(),
            target_commit: None,
        };
        queue.upsert(ReviewRecord::new(
            "obs:42",
            "default",
            "obs",
            "bump foo",
            "someone",
            Some(binding.clone()),
        ));
        assert!(queue
            .stage_pending_grade("default", "obs:42", pending_grade("FIXABLE", "low"))
            .unwrap());
        // A re-discovery with a changed binding clears the grade
        // with the verdict: the grade was for content nobody
        // reviewed.
        let changed = Some(ReviewBinding {
            source_commit: Some("bbb".to_string()),
            ..binding
        });
        queue.upsert(ReviewRecord::new(
            "obs:42", "default", "obs", "bump foo", "someone", changed,
        ));
        let record = queue.find("default", "obs:42").unwrap();
        assert!(record.pending_grade.is_none());
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn record_verdict_records_grader_with_the_verdict() {
        let path = tmp_path("verdict-grader");
        let mut store = Queue::open(&path).unwrap();
        let mut queue = ReviewQueue::new(&mut store);
        queue.upsert(ReviewRecord::new(
            "obs:42", "default", "obs", "bump foo", "someone", None,
        ));
        // The grader is recorded with the verdict: an independent
        // FIXABLE carries the OCR run that graded it.
        assert!(queue
            .record_verdict(
                "default",
                "obs:42",
                "contributor",
                "FIXABLE",
                "ocr",
                &"a".repeat(64)
            )
            .unwrap());
        let record = queue.find("default", "obs:42").unwrap();
        assert_eq!(record.verdict.as_deref(), Some("FIXABLE"));
        assert_eq!(record.verdict_grader, "ocr");
        assert!(record.hotfix);
        // Re-recording under the same key replaces the verdict
        // and the grader with it.
        assert!(queue
            .record_verdict(
                "default",
                "obs:42",
                "contributor",
                "PASS",
                "bob",
                &"a".repeat(64)
            )
            .unwrap());
        let record = queue.find("default", "obs:42").unwrap();
        assert_eq!(record.verdict.as_deref(), Some("PASS"));
        assert_eq!(record.verdict_grader, "bob");
        assert!(!record.hotfix);
        // The refusal is FIXABLE-only: a self-graded PASS is
        // accepted — the grade that carries hotfix membership is
        // the one that must come from an independent grader.
        assert!(queue
            .record_verdict(
                "default",
                "obs:42",
                "contributor",
                "PASS",
                "someone",
                &"a".repeat(64)
            )
            .unwrap());
        let record = queue.find("default", "obs:42").unwrap();
        assert_eq!(record.verdict.as_deref(), Some("PASS"));
        assert_eq!(record.verdict_grader, "someone");
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn record_verdict_self_graded_fixable_keeps_prior_verdict() {
        let path = tmp_path("verdict-self-graded-prior");
        let mut store = Queue::open(&path).unwrap();
        let mut queue = ReviewQueue::new(&mut store);
        queue.upsert(ReviewRecord::new(
            "obs:42", "default", "obs", "bump foo", "someone", None,
        ));
        assert!(queue
            .record_verdict(
                "default",
                "obs:42",
                "contributor",
                "FIXABLE",
                "ocr",
                &"a".repeat(64)
            )
            .unwrap());
        assert!(queue.find("default", "obs:42").unwrap().hotfix);
        // A self-graded FIXABLE under the same key is refused,
        // and the earlier verdict stands: the refusal changes
        // nothing, not even the grader.
        assert!(queue
            .record_verdict(
                "default",
                "obs:42",
                "contributor",
                "FIXABLE",
                "someone",
                &"a".repeat(64)
            )
            .is_err());
        let record = queue.find("default", "obs:42").unwrap();
        assert_eq!(record.verdict.as_deref(), Some("FIXABLE"));
        assert_eq!(record.verdict_role, "contributor");
        assert_eq!(record.verdict_grader, "ocr");
        assert_eq!(record.stamp_key.as_deref(), Some("a".repeat(64).as_str()));
        assert!(record.hold);
        assert!(record.hotfix);
        assert_eq!(record.hotfix_arrivals, 1);
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn record_forward_verdict_stores_the_decision_spelling() {
        use crate::forward::{ForwardFiling, ForwardVerdict};
        let path = tmp_path("forward-verdict");
        let mut store = Queue::open(&path).unwrap();
        let mut queue = ReviewQueue::new(&mut store);
        queue.upsert(ReviewRecord::new(
            "obs:42", "default", "obs", "bump foo", "someone", None,
        ));
        // No such record: false, not an error.
        assert!(!queue.record_forward_verdict(
            "default",
            "obs:999",
            &ForwardDecision {
                verdict: ForwardVerdict::Due,
                filing: ForwardFiling::WaitForProof,
            },
        ));
        // The verdict is stored as its spelling with the decision
        // time; a re-decision replaces it.
        assert!(queue.record_forward_verdict(
            "default",
            "obs:42",
            &ForwardDecision {
                verdict: ForwardVerdict::Due,
                filing: ForwardFiling::WaitForProof,
            },
        ));
        let record = queue.find("default", "obs:42").unwrap();
        assert_eq!(record.forward_verdict.as_deref(), Some("DUE"));
        assert!(record.forward_decided_at.is_some());
        assert!(queue.record_forward_verdict(
            "default",
            "obs:42",
            &ForwardDecision {
                verdict: ForwardVerdict::Hold,
                filing: ForwardFiling::Hold,
            },
        ));
        let record = queue.find("default", "obs:42").unwrap();
        assert_eq!(record.forward_verdict.as_deref(), Some("HOLD"));
        // A record that never had a verdict loads with None: the
        // fields default on old queue files.
        let fresh = ReviewRecord::new("obs:43", "default", "obs", "bump bar", "someone", None);
        assert_eq!(fresh.forward_verdict, None);
        assert_eq!(fresh.forward_decided_at, None);
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn record_verdict_refuses_moved_key_and_drops_stamp() {
        let path = tmp_path("verdict-moved");
        let mut store = Queue::open(&path).unwrap();
        let mut queue = ReviewQueue::new(&mut store);
        queue.upsert(ReviewRecord::new(
            "obs:42", "default", "obs", "bump foo", "someone", None,
        ));
        assert!(queue
            .record_verdict(
                "default",
                "obs:42",
                "contributor",
                "FIXABLE",
                "ocr",
                &"a".repeat(64)
            )
            .unwrap());
        // The FIXABLE made it a hotfix; the move must drop that too.
        assert!(queue.find("default", "obs:42").unwrap().hotfix);
        // The content moved: the re-derived key differs, so the
        // verdict is refused and the old stamp is dropped.
        assert!(queue
            .record_verdict(
                "default",
                "obs:42",
                "contributor",
                "PASS",
                "ocr",
                &"b".repeat(64)
            )
            .is_err());
        let record = queue.find("default", "obs:42").unwrap();
        assert_eq!(record.verdict, None);
        assert_eq!(record.verdict_role, "");
        assert_eq!(record.verdict_grader, "");
        assert_eq!(record.stamp_key, None);
        assert!(!record.hold);
        assert!(!record.hotfix);
        assert!(record
            .audit_log
            .iter()
            .any(|e| e.contains("stamp key moved")));
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn fixable_holds_while_target_equals_source() {
        let source = BTreeMap::from([
            ("foo.spec".to_string(), "b".repeat(32)),
            ("foo.changes".to_string(), "c".repeat(32)),
        ]);
        // The target still equals the reviewed source: holds.
        assert!(fixable_holds(
            "obs",
            Some("FIXABLE"),
            Some(&source),
            &source
        ));
        // `_link` is not part of the comparison, on either side.
        let mut now = source.clone();
        now.insert("_link".to_string(), "f".repeat(32));
        assert!(fixable_holds("obs", Some("FIXABLE"), Some(&now), &source));
        let mut with_link = source.clone();
        with_link.insert("_link".to_string(), "f".repeat(32));
        assert!(fixable_holds(
            "obs",
            Some("FIXABLE"),
            Some(&source),
            &with_link
        ));
        // The target moved on: the hold is gone.
        let mut moved = source.clone();
        moved.insert("foo.spec".to_string(), "e".repeat(32));
        assert!(!fixable_holds(
            "obs",
            Some("FIXABLE"),
            Some(&moved),
            &source
        ));
        // An unreadable target holds: the fail-safe keeps the hold.
        assert!(fixable_holds("obs", Some("FIXABLE"), None, &source));
        // A PR FIXABLE always holds.
        assert!(fixable_holds(
            "gitea",
            Some("FIXABLE"),
            Some(&moved),
            &source
        ));
        // Any other verdict never holds.
        assert!(!fixable_holds("obs", Some("PASS"), Some(&source), &source));
        assert!(!fixable_holds("obs", None, Some(&source), &source));
    }

    #[test]
    fn upsert_binding_change_drops_stamp() {
        let path = tmp_path("upsert-stamp");
        let mut store = Queue::open(&path).unwrap();
        let mut queue = ReviewQueue::new(&mut store);
        queue.upsert(ReviewRecord::new(
            "obs:42",
            "default",
            "obs",
            "bump foo",
            "someone",
            Some(ReviewBinding {
                source_repository: "home:alice/foo".to_string(),
                source_commit: Some("srcmd5".to_string()),
                target_repository: "devel:foo/foo".to_string(),
                target_commit: Some("targetmd5".to_string()),
            }),
        ));
        // FIXABLE makes it a hotfix; the binding change must drop
        // the membership with the stamp.
        assert!(queue
            .record_verdict(
                "default",
                "obs:42",
                "contributor",
                "FIXABLE",
                "ocr",
                &"a".repeat(64)
            )
            .unwrap());
        assert!(queue.find("default", "obs:42").unwrap().hotfix);
        // A changed binding is a moved key: the stamp goes with
        // the classification.
        queue.upsert(ReviewRecord::new(
            "obs:42",
            "default",
            "obs",
            "bump foo",
            "someone",
            Some(ReviewBinding {
                source_repository: "home:alice/foo".to_string(),
                source_commit: Some("other".to_string()),
                target_repository: "devel:foo/foo".to_string(),
                target_commit: Some("targetmd5".to_string()),
            }),
        ));
        let record = queue.find("default", "obs:42").unwrap();
        assert_eq!(record.verdict, None);
        assert_eq!(record.verdict_grader, "");
        assert_eq!(record.stamp_key, None);
        assert!(!record.hold);
        assert!(!record.hotfix);
        assert_eq!(record.tier, "");
        assert!(record.audit_log.iter().any(|e| e.contains("stamp dropped")));
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn upsert_keeps_triage_status_and_reopens_terminal() {
        let path = tmp_path("upsert");
        let mut store = Queue::open(&path).unwrap();
        let mut q = ReviewQueue::new(&mut store);
        // A record inserted already triaged keeps its status.
        let mut record = ReviewRecord::new("obs:123", "default", "obs", "t", "a", None);
        record.status = "triaged".to_string();
        assert!(q.upsert(record));
        assert_eq!(q.find("default", "obs:123").unwrap().status, "triaged");
        // Discovery refreshes with "open": the triaged status stands.
        let fresh = ReviewRecord::new("obs:123", "default", "obs", "t2", "a", None);
        assert!(!q.upsert(fresh));
        assert_eq!(q.find("default", "obs:123").unwrap().status, "triaged");
        assert_eq!(q.find("default", "obs:123").unwrap().title, "t2");
        // A terminal record whose ref is open again returns to open.
        let mut terminal = ReviewRecord::new("obs:123", "default", "obs", "t3", "a", None);
        terminal.status = "terminal".to_string();
        q.upsert(terminal);
        assert_eq!(q.find("default", "obs:123").unwrap().status, "terminal");
        let reopened = ReviewRecord::new("obs:123", "default", "obs", "t4", "a", None);
        q.upsert(reopened);
        assert_eq!(q.find("default", "obs:123").unwrap().status, "open");
        // A human decision is final: re-discovery never reopens
        // the record, and never refreshes its triage state.
        q.record_human_decision("default", "obs:123", "approved")
            .unwrap();
        let decided = q.find("default", "obs:123").unwrap();
        assert_eq!(decided.status, "terminal");
        assert_eq!(decided.human_decision.as_deref(), Some("approved"));
        let rediscovered = ReviewRecord::new("obs:123", "default", "obs", "t5", "a", None);
        q.upsert(rediscovered);
        let decided = q.find("default", "obs:123").unwrap();
        assert_eq!(decided.status, "terminal");
        assert_eq!(decided.human_decision.as_deref(), Some("approved"));
        assert_eq!(decided.title, "t4");
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    fn test_notifier() -> (Notifier, Arc<FakeHttpClient>) {
        // Canned 200s, so the posts succeed and the event is marked
        // sent (without them the fake fails the post and the next
        // notify retries it).
        let client = Arc::new(
            FakeHttpClient::new()
                .with_post("https://discord.example/hook", "")
                .with_post("https://slack.example/hook", ""),
        );
        let notifier = Notifier::with_urls(
            Some("https://discord.example/hook".to_string()),
            Some("https://slack.example/hook".to_string()),
            client.clone(),
        );
        (notifier, client)
    }

    #[test]
    fn record_verdict_fixable_on_terminal_notifies_nothing() {
        // A FIXABLE verdict on a terminal record still records
        // the verdict and the hotfix flag, but queues no arrival:
        // the ref is gone from the server, so there is no
        // submission left to prioritize.
        let path = tmp_path("verdict-hotfix-terminal");
        let mut store = Queue::open(&path).unwrap();
        let (notifier, client) = test_notifier();
        let mut queue = ReviewQueue::with_notifier(&mut store, notifier);
        let mut record = ReviewRecord::new("obs:42", "default", "obs", "bump foo", "someone", None);
        record.status = "terminal".to_string();
        queue.upsert(record);
        let key = &"a".repeat(64);
        assert!(queue
            .record_verdict("default", "obs:42", "contributor", "FIXABLE", "ocr", key)
            .unwrap());
        let record = queue.find("default", "obs:42").unwrap();
        assert_eq!(record.verdict.as_deref(), Some("FIXABLE"));
        assert!(record.hotfix);
        assert_eq!(record.hotfix_arrivals, 0);
        queue.notifier().flush(&live());
        assert!(client.posted().is_empty());
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn record_verdict_hotfix_exit_past_deadline_consumes_marker() {
        // Leaving hotfix membership past the cooldown deadline
        // consumes the expiry marker without notifying: the
        // period was never waited out, so there is no
        // waiting-out to report — and the sweep must not emit
        // it later.
        let path = tmp_path("verdict-hotfix-exit-consumes");
        let mut store = Queue::open(&path).unwrap();
        let (notifier, client) = test_notifier();
        store.set_notifier(notifier);
        let mut queue = ReviewQueue::new(&mut store);
        queue.upsert(review_record("obs:123"));
        queue.record_self_filed("default", "obs:123", 1000, &live());
        let key = &"a".repeat(64);
        assert!(queue
            .record_verdict("default", "obs:123", "contributor", "FIXABLE", "ocr", key)
            .unwrap());
        assert!(queue.find("default", "obs:123").unwrap().hotfix);
        assert!(
            !queue
                .find("default", "obs:123")
                .unwrap()
                .cooldown_expired_notified
        );
        // The sweep takes the store, so save the view first.
        queue.save(&live()).unwrap();
        drop(queue);
        assert_eq!(notify_hotfix_arrivals(&mut store, &live()).unwrap(), 1);
        assert_eq!(client.posted().len(), 2);
        let mut queue = ReviewQueue::new(&mut store);
        assert!(queue
            .record_verdict("default", "obs:123", "contributor", "PASS", "ocr", key)
            .unwrap());
        let record = queue.find("default", "obs:123").unwrap();
        assert!(!record.hotfix);
        assert!(record.cooldown_expired_notified);
        // The exit consumed the marker without notifying.
        queue.notifier().flush(&live());
        assert_eq!(client.posted().len(), 2);
        // The consumed marker stays consumed: the sweep never
        // emits for this period.
        assert!(!queue.notify_cooldown_expired_for("default", "obs:123", 2_000_000_000));
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn record_verdict_hotfix_exit_before_deadline_keeps_marker() {
        // Leaving hotfix membership before the deadline leaves
        // the marker unset: the waiting-out still happens, so
        // the expiry notifies when it comes.
        let path = tmp_path("verdict-hotfix-exit-keeps");
        let mut store = Queue::open(&path).unwrap();
        let (notifier, client) = test_notifier();
        store.set_notifier(notifier);
        let mut queue = ReviewQueue::new(&mut store);
        queue.upsert(review_record("obs:123"));
        // 1_900_000_000 is past the wall clock: the deadline
        // (plus 24h) is still in the future at verdict time.
        queue.record_self_filed("default", "obs:123", 1_900_000_000, &live());
        let key = &"a".repeat(64);
        assert!(queue
            .record_verdict("default", "obs:123", "contributor", "FIXABLE", "ocr", key)
            .unwrap());
        assert!(queue
            .record_verdict("default", "obs:123", "contributor", "PASS", "ocr", key)
            .unwrap());
        assert!(
            !queue
                .find("default", "obs:123")
                .unwrap()
                .cooldown_expired_notified
        );
        // The FIXABLE arrival itself still notified: only the
        // cooldown marker is what the exit leaves alone. The
        // arrival stays pending after the PASS (the exit does
        // not clear it), so the sweep emits it.
        // The sweep takes the store, so save the view first.
        queue.save(&live()).unwrap();
        drop(queue);
        assert_eq!(notify_hotfix_arrivals(&mut store, &live()).unwrap(), 1);
        assert_eq!(client.posted().len(), 2);
        let mut queue = ReviewQueue::new(&mut store);
        assert!(queue.notify_cooldown_expired_for("default", "obs:123", 1_900_000_000 + 86_400));
        queue.notifier().flush(&live());
        assert_eq!(client.posted().len(), 4);
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn record_verdict_key_moved_past_deadline_consumes_marker() {
        // A moved stamp key drops the verdict and clears the
        // hotfix flag: leaving hotfix membership past the
        // deadline consumes the expiry marker without
        // notifying, like the normal exit — the period was
        // never waited out.
        let path = tmp_path("verdict-key-moved-consumes");
        let mut store = Queue::open(&path).unwrap();
        let (notifier, client) = test_notifier();
        store.set_notifier(notifier);
        let mut queue = ReviewQueue::new(&mut store);
        queue.upsert(review_record("obs:123"));
        queue.record_self_filed("default", "obs:123", 1000, &live());
        let key = &"a".repeat(64);
        assert!(queue
            .record_verdict("default", "obs:123", "contributor", "FIXABLE", "ocr", key)
            .unwrap());
        assert!(queue.find("default", "obs:123").unwrap().hotfix);
        // The sweep takes the store, so save the view first.
        queue.save(&live()).unwrap();
        drop(queue);
        assert_eq!(notify_hotfix_arrivals(&mut store, &live()).unwrap(), 1);
        assert_eq!(client.posted().len(), 2);
        let mut queue = ReviewQueue::new(&mut store);
        let moved = &"b".repeat(64);
        assert!(queue
            .record_verdict("default", "obs:123", "contributor", "PASS", "ocr", moved)
            .is_err());
        let record = queue.find("default", "obs:123").unwrap();
        assert!(!record.hotfix);
        assert!(record.verdict.is_none());
        assert!(record.cooldown_expired_notified);
        // The exit consumed the marker without notifying.
        queue.notifier().flush(&live());
        assert_eq!(client.posted().len(), 2);
        // The consumed marker stays consumed: the sweep never
        // emits for this period.
        assert!(!queue.notify_cooldown_expired_for("default", "obs:123", 2_000_000_000));
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn record_verdict_fixable_notifies_hotfix_arrival_once() {
        let path = tmp_path("verdict-hotfix-notify");
        let mut store = Queue::open(&path).unwrap();
        let (notifier, client) = test_notifier();
        store.set_notifier(notifier);
        let mut queue = ReviewQueue::new(&mut store);
        queue.upsert(ReviewRecord::new(
            "obs:42", "default", "obs", "bump foo", "someone", None,
        ));
        let key = &"a".repeat(64);
        // The FIXABLE verdict makes the record a hotfix: the
        // sweep notifies once, one post per channel.
        assert!(queue
            .record_verdict("default", "obs:42", "contributor", "FIXABLE", "ocr", key)
            .unwrap());
        // The sweep takes the store, so save the view first.
        queue.save(&live()).unwrap();
        drop(queue);
        assert_eq!(notify_hotfix_arrivals(&mut store, &live()).unwrap(), 1);
        assert_eq!(client.posted().len(), 2);
        let mut queue = ReviewQueue::new(&mut store);
        for (url, body) in client.posted() {
            assert!(body.contains("hotfix-priority"));
            assert!(body.contains("obs:42"));
            // The webhook URL is the destination, never part of
            // the payload.
            assert!(!body.contains("discord.example"));
            assert!(!body.contains("slack.example"));
            assert!(url.contains("discord.example") || url.contains("slack.example"));
        }
        // A repeat FIXABLE verdict is not a new arrival: nothing
        // more is posted.
        assert!(queue
            .record_verdict("default", "obs:42", "contributor", "FIXABLE", "ocr", key)
            .unwrap());
        // The sweep takes the store, so save the view first.
        queue.save(&live()).unwrap();
        drop(queue);
        assert_eq!(notify_hotfix_arrivals(&mut store, &live()).unwrap(), 0);
        assert_eq!(client.posted().len(), 2);
        let mut queue = ReviewQueue::new(&mut store);
        // A superseding PASS ends the membership, so a later
        // FIXABLE is a new arrival and notifies again — the
        // arrival count discriminates it even in the same second
        // as the previous arrival.
        assert!(queue
            .record_verdict("default", "obs:42", "contributor", "PASS", "ocr", key)
            .unwrap());
        assert!(queue
            .record_verdict("default", "obs:42", "contributor", "FIXABLE", "ocr", key)
            .unwrap());
        // The sweep takes the store, so save the view first.
        queue.save(&live()).unwrap();
        drop(queue);
        assert_eq!(notify_hotfix_arrivals(&mut store, &live()).unwrap(), 1);
        assert_eq!(client.posted().len(), 4);
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn notify_cooldown_expired_for_notifies_once_per_period() {
        let path = tmp_path("cooldown-expired-notify");
        let mut store = Queue::open(&path).unwrap();
        let (notifier, client) = test_notifier();
        let mut queue = ReviewQueue::with_notifier(&mut store, notifier);
        queue.upsert(review_record("obs:123"));
        queue.record_self_filed("default", "obs:123", 1000, &live());
        // Still in the cooldown: nothing to notify.
        assert!(!queue.notify_cooldown_expired_for("default", "obs:123", 1000 + 86_399));
        queue.notifier().flush(&live());
        assert!(client.posted().is_empty());
        // Expired: one notification, one post per channel.
        assert!(queue.notify_cooldown_expired_for("default", "obs:123", 1000 + 86_400));
        queue.notifier().flush(&live());
        assert_eq!(client.posted().len(), 2);
        for (url, body) in client.posted() {
            assert!(body.contains("cooldown expired"));
            assert!(body.contains("obs:123"));
            assert!(!body.contains("discord.example"));
            assert!(!body.contains("slack.example"));
            assert!(url.contains("discord.example") || url.contains("slack.example"));
        }
        // The same period never notifies twice, however many
        // sweeps run over it.
        assert!(!queue.notify_cooldown_expired_for("default", "obs:123", 1000 + 86_400));
        assert!(!queue.notify_cooldown_expired_for("default", "obs:123", 1000 + 90_000));
        queue.notifier().flush(&live());
        assert_eq!(client.posted().len(), 2);
        // A new cooldown period re-arms the notification.
        queue.record_self_filed("default", "obs:123", 200_000, &live());
        assert!(!queue.notify_cooldown_expired_for("default", "obs:123", 200_000 + 86_399));
        assert!(queue.notify_cooldown_expired_for("default", "obs:123", 200_000 + 86_400));
        queue.notifier().flush(&live());
        assert_eq!(client.posted().len(), 4);
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn notify_cooldown_expired_for_skips_terminal() {
        // A terminal record never notifies: the ref is gone from
        // the server, so there is no submission left to report
        // on — including a long-expired cooldown on an old
        // terminal record.
        let path = tmp_path("cooldown-expired-terminal");
        let mut store = Queue::open(&path).unwrap();
        let (notifier, client) = test_notifier();
        let mut queue = ReviewQueue::with_notifier(&mut store, notifier);
        let mut record = review_record("obs:123");
        record.status = "terminal".to_string();
        queue.upsert(record);
        queue.record_self_filed("default", "obs:123", 1000, &live());
        assert!(!queue.notify_cooldown_expired_for("default", "obs:123", 1000 + 86_400));
        assert!(
            !queue
                .find("default", "obs:123")
                .unwrap()
                .cooldown_expired_notified
        );
        queue.notifier().flush(&live());
        assert!(client.posted().is_empty());
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn notify_cooldown_expired_for_skips_disabled_sink() {
        // A disabled sink records nothing: the marker must stay
        // unset, or the event would be lost for the period while
        // the sweep reported it notified.
        let path = tmp_path("cooldown-disabled-sink");
        let mut store = Queue::open(&path).unwrap();
        let mut queue = ReviewQueue::new(&mut store);
        queue.upsert(review_record("obs:123"));
        queue.record_self_filed("default", "obs:123", 1000, &live());
        assert!(!queue.notify_cooldown_expired_for("default", "obs:123", 1000 + 86_400));
        assert!(
            !queue
                .find("default", "obs:123")
                .unwrap()
                .cooldown_expired_notified
        );
        // The event is not lost, only deferred: once a sink is
        // attached the same expired cooldown notifies.
        queue.save(&live()).unwrap();
        drop(queue);
        let (notifier, client) = test_notifier();
        let mut queue = ReviewQueue::with_notifier(&mut store, notifier);
        assert!(queue.notify_cooldown_expired_for("default", "obs:123", 1000 + 86_400));
        queue.notifier().flush(&live());
        assert_eq!(client.posted().len(), 2);
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn notify_expired_cooldowns_sweeps_once_and_saves() {
        let path = tmp_path("cooldown-sweep");
        let mut store = Queue::open(&path).unwrap();
        let (notifier, client) = test_notifier();
        // The sweep builds its view with `ReviewQueue::new`, so
        // the sink comes from the store — the same wiring the
        // pipeline uses (see `review_queue_uses_the_store_notifier`).
        store.set_notifier(notifier);
        {
            let mut queue = ReviewQueue::new(&mut store);
            queue.upsert(review_record("obs:123"));
            queue.upsert(review_record("obs:124"));
            queue.upsert(review_record("obs:125"));
            queue.record_self_filed("default", "obs:123", 1000, &live());
            // obs:124 was filed later, so its cooldown has not
            // expired at the sweep time below.
            queue.record_self_filed("default", "obs:124", 2000, &live());
            // obs:125 was never self-filed: no cooldown, no
            // notification.
            queue.save(&live()).unwrap();
        }
        // Only obs:123's cooldown has expired at this time. The
        // sweep notifies once, saves, and posts through the
        // store's sink.
        let notified = notify_expired_cooldowns(&mut store, &live(), 1000 + 86_400).unwrap();
        assert_eq!(notified, 1);
        assert_eq!(client.posted().len(), 2);
        assert!(client.posted()[0].1.contains("cooldown expired"));
        assert!(client.posted()[0].1.contains("obs:123"));
        // A second sweep notifies nothing: the marker persisted.
        let notified = notify_expired_cooldowns(&mut store, &live(), 1000 + 86_400).unwrap();
        assert_eq!(notified, 0);
        assert_eq!(client.posted().len(), 2);
        // The marker survived the save: reopening the store shows it.
        drop(store);
        let mut store = Queue::open(&path).unwrap();
        let queue = ReviewQueue::new(&mut store);
        assert!(
            queue
                .find("default", "obs:123")
                .unwrap()
                .cooldown_expired_notified
        );
        assert!(
            !queue
                .find("default", "obs:124")
                .unwrap()
                .cooldown_expired_notified
        );
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn notify_expired_cooldowns_failed_save_rolls_back_marker() {
        // A failed sweep save must not persist the marker: the
        // events were discarded, so a later stage's successful
        // save would otherwise persist a marker for an
        // undelivered event.
        let path = tmp_path("cooldown-failed-save");
        let mut store = Queue::open(&path).unwrap();
        let (notifier, client) = test_notifier();
        store.set_notifier(notifier);
        {
            let mut queue = ReviewQueue::new(&mut store);
            queue.upsert(review_record("obs:123"));
            queue.record_self_filed("default", "obs:123", 1000, &live());
            queue.save(&live()).unwrap();
        }
        // Force the save to fail: the queue path becomes a
        // directory, so the atomic rename fails. The save above
        // created the file, so remove it first.
        fs::remove_file(&path).unwrap();
        fs::create_dir(&path).unwrap();
        assert!(notify_expired_cooldowns(&mut store, &live(), 1000 + 86_400).is_err());
        assert!(client.posted().is_empty());
        // The marker is cleared in the store, not only in the
        // sweep's view: the failed save copied it there first.
        let queue = ReviewQueue::new(&mut store);
        assert!(
            !queue
                .find("default", "obs:123")
                .unwrap()
                .cooldown_expired_notified
        );
        drop(queue);
        // The event is not lost, only deferred: with the path
        // writable again the same expired cooldown notifies.
        fs::remove_dir(&path).unwrap();
        let notified = notify_expired_cooldowns(&mut store, &live(), 1000 + 86_400).unwrap();
        assert_eq!(notified, 1);
        assert_eq!(client.posted().len(), 2);
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn notify_expired_cooldowns_dry_run_persists_nothing() {
        let path = tmp_path("cooldown-sweep-dry");
        let mut store = Queue::open(&path).unwrap();
        let (notifier, client) = test_notifier();
        store.set_notifier(notifier);
        {
            let mut queue = ReviewQueue::new(&mut store);
            queue.upsert(review_record("obs:123"));
            queue.record_self_filed("default", "obs:123", 1000, &live());
            queue.save(&live()).unwrap();
        }
        // The sweep sees the expired cooldown, but dry-run sends
        // nothing and saves nothing: the would-send is noted in
        // the plan, and the marker must not persist.
        let dry_run = dry();
        let notified = notify_expired_cooldowns(&mut store, &dry_run, 1000 + 86_400).unwrap();
        assert_eq!(notified, 1);
        assert!(client.posted().is_empty());
        assert!(!dry_run.plan().is_empty());
        drop(store);
        let mut store = Queue::open(&path).unwrap();
        let queue = ReviewQueue::new(&mut store);
        assert!(
            !queue
                .find("default", "obs:123")
                .unwrap()
                .cooldown_expired_notified
        );
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn notify_hotfix_arrivals_sweeps_once_and_saves() {
        let path = tmp_path("hotfix-sweep");
        let mut store = Queue::open(&path).unwrap();
        let (notifier, client) = test_notifier();
        // The sweep takes the store, so the sink comes from the
        // store — the same wiring the pipeline uses (see
        // `review_queue_uses_the_store_notifier`).
        store.set_notifier(notifier);
        {
            let mut queue = ReviewQueue::new(&mut store);
            queue.upsert(review_record("obs:123"));
            let key = &"a".repeat(64);
            assert!(queue
                .record_verdict("default", "obs:123", "contributor", "FIXABLE", "ocr", key)
                .unwrap());
            queue.save(&live()).unwrap();
        }
        // The sweep notifies once, saves, and posts through the
        // store's sink.
        let notified = notify_hotfix_arrivals(&mut store, &live()).unwrap();
        assert_eq!(notified, 1);
        assert_eq!(client.posted().len(), 2);
        assert!(client.posted()[0].1.contains("hotfix-priority"));
        assert!(client.posted()[0].1.contains("obs:123"));
        // A second sweep notifies nothing: the marker persisted.
        let notified = notify_hotfix_arrivals(&mut store, &live()).unwrap();
        assert_eq!(notified, 0);
        assert_eq!(client.posted().len(), 2);
        // The marker and the count survived the save: reopening
        // the store shows them.
        drop(store);
        let mut store = Queue::open(&path).unwrap();
        let queue = ReviewQueue::new(&mut store);
        let record = queue.find("default", "obs:123").unwrap();
        assert_eq!(record.hotfix_arrivals, 1);
        assert!(record.hotfix_arrival_notified);
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn notify_hotfix_arrivals_builds_fresh_view() {
        // The sweep takes the store and builds its view
        // internally, so it always reads fresh state: no
        // caller-owned view can go stale between the arrival
        // and the sweep.
        let path = tmp_path("hotfix-sweep-fresh-view");
        let mut store = Queue::open(&path).unwrap();
        let (notifier, client) = test_notifier();
        store.set_notifier(notifier);
        {
            let mut queue = ReviewQueue::new(&mut store);
            queue.upsert(review_record("obs:123"));
            let key = &"a".repeat(64);
            assert!(queue
                .record_verdict("default", "obs:123", "contributor", "FIXABLE", "ocr", key)
                .unwrap());
            queue.save(&live()).unwrap();
        }
        // No view is held here: the sweep reads the store
        // itself and notifies the arrival recorded above.
        assert_eq!(notify_hotfix_arrivals(&mut store, &live()).unwrap(), 1);
        assert_eq!(client.posted().len(), 2);
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn notify_hotfix_arrivals_dry_run_persists_nothing() {
        let path = tmp_path("hotfix-sweep-dry");
        let mut store = Queue::open(&path).unwrap();
        let (notifier, client) = test_notifier();
        store.set_notifier(notifier);
        {
            let mut queue = ReviewQueue::new(&mut store);
            queue.upsert(review_record("obs:123"));
            let key = &"a".repeat(64);
            assert!(queue
                .record_verdict("default", "obs:123", "contributor", "FIXABLE", "ocr", key)
                .unwrap());
            queue.save(&live()).unwrap();
        }
        // The sweep sees the pending arrival, but dry-run sends
        // nothing and saves nothing: the would-send is noted in
        // the plan, and the marker must not persist.
        let dry_run = dry();
        let notified = notify_hotfix_arrivals(&mut store, &dry_run).unwrap();
        assert_eq!(notified, 1);
        assert!(client.posted().is_empty());
        assert!(!dry_run.plan().is_empty());
        drop(store);
        let mut store = Queue::open(&path).unwrap();
        let queue = ReviewQueue::new(&mut store);
        let record = queue.find("default", "obs:123").unwrap();
        assert_eq!(record.hotfix_arrivals, 1);
        assert!(!record.hotfix_arrival_notified);
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn notify_hotfix_arrivals_skips_disabled_sink() {
        // A disabled sink records nothing: the arrival must stay
        // pending, or the transition would be lost for the period
        // while the sweep reported it notified.
        let path = tmp_path("hotfix-disabled-sink");
        let mut store = Queue::open(&path).unwrap();
        let mut queue = ReviewQueue::new(&mut store);
        queue.upsert(review_record("obs:123"));
        let key = &"a".repeat(64);
        assert!(queue
            .record_verdict("default", "obs:123", "contributor", "FIXABLE", "ocr", key)
            .unwrap());
        // The sweep takes the store, so save the view first: the
        // disabled sink must see the arrival and still report
        // nothing, not miss it for want of a record.
        queue.save(&live()).unwrap();
        drop(queue);
        assert_eq!(notify_hotfix_arrivals(&mut store, &live()).unwrap(), 0);
        let queue = ReviewQueue::new(&mut store);
        let record = queue.find("default", "obs:123").unwrap();
        assert_eq!(record.hotfix_arrivals, 1);
        assert!(!record.hotfix_arrival_notified);
        // The arrival is not lost, only deferred: once a sink is
        // attached the same arrival notifies.
        drop(queue);
        let (notifier, client) = test_notifier();
        store.set_notifier(notifier);
        assert_eq!(notify_hotfix_arrivals(&mut store, &live()).unwrap(), 1);
        assert_eq!(client.posted().len(), 2);
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn notify_hotfix_arrivals_failed_save_rolls_back_marker() {
        // A failed sweep save must not persist the marker: the
        // events were discarded, so a later stage's successful
        // save would otherwise persist a marker for an
        // undelivered arrival.
        let path = tmp_path("hotfix-failed-save");
        let mut store = Queue::open(&path).unwrap();
        let (notifier, client) = test_notifier();
        store.set_notifier(notifier);
        {
            let mut queue = ReviewQueue::new(&mut store);
            queue.upsert(review_record("obs:123"));
            let key = &"a".repeat(64);
            assert!(queue
                .record_verdict("default", "obs:123", "contributor", "FIXABLE", "ocr", key)
                .unwrap());
            queue.save(&live()).unwrap();
        }
        // Force the save to fail: the queue path becomes a
        // directory, so the atomic rename fails. The save above
        // created the file, so remove it first.
        fs::remove_file(&path).unwrap();
        fs::create_dir(&path).unwrap();
        assert!(notify_hotfix_arrivals(&mut store, &live()).is_err());
        assert!(client.posted().is_empty());
        // The marker is cleared in the view and in the store,
        // not only in the sweep's view: the failed save copied
        // it there first. The arrival count is a sequence number,
        // not a notification claim, so it stays bumped.
        let queue = ReviewQueue::new(&mut store);
        let record = queue.find("default", "obs:123").unwrap();
        assert_eq!(record.hotfix_arrivals, 1);
        assert!(!record.hotfix_arrival_notified);
        drop(queue);
        // The arrival is not lost, only deferred: with the path
        // writable again the same arrival notifies.
        fs::remove_dir(&path).unwrap();
        assert_eq!(notify_hotfix_arrivals(&mut store, &live()).unwrap(), 1);
        assert_eq!(client.posted().len(), 2);
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn notify_hotfix_arrivals_skips_terminal() {
        // A terminal record never notifies, even with a pending
        // arrival: the ref is gone from the server, so there is
        // no submission left to prioritize.
        let path = tmp_path("hotfix-sweep-terminal");
        let mut store = Queue::open(&path).unwrap();
        let (notifier, client) = test_notifier();
        // The sink lives on the store: the sweep builds its view
        // from the store, so a view-only sink would never see
        // the arrival — and the 0 below would prove nothing
        // about the terminal guard.
        store.set_notifier(notifier);
        let mut queue = ReviewQueue::new(&mut store);
        queue.upsert(review_record("obs:123"));
        let key = &"a".repeat(64);
        assert!(queue
            .record_verdict("default", "obs:123", "contributor", "FIXABLE", "ocr", key)
            .unwrap());
        assert!(queue.mark_terminal("default", "obs:123"));
        queue.save(&live()).unwrap();
        drop(queue);
        assert_eq!(notify_hotfix_arrivals(&mut store, &live()).unwrap(), 0);
        assert!(client.posted().is_empty());
        let queue = ReviewQueue::new(&mut store);
        assert!(
            !queue
                .find("default", "obs:123")
                .unwrap()
                .hotfix_arrival_notified
        );
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn notify_expired_cooldowns_flushes_pending_when_nothing_new() {
        // A send queued by an earlier stage waits a full poll
        // interval when acting stages are off and report_only
        // holds — unless the sweep flushes it even when nothing
        // new notified.
        let path = tmp_path("cooldown-flush-retry");
        let mut store = Queue::open(&path).unwrap();
        let (notifier, client) = test_notifier();
        store.set_notifier(notifier);
        {
            let mut queue = ReviewQueue::new(&mut store);
            queue.upsert(review_record("obs:123"));
            queue.record_self_filed("default", "obs:123", 1000, &live());
            // The expiry notified (recorded into pending) but was
            // never flushed: the marker is set, the send is pending.
            assert!(queue.notify_cooldown_expired_for("default", "obs:123", 1000 + 86_400));
            queue.save(&live()).unwrap();
        }
        // Nothing new expired (the marker is set), but the
        // pending send must still flush instead of waiting a
        // full poll interval.
        let notified = notify_expired_cooldowns(&mut store, &live(), 1000 + 86_400).unwrap();
        assert_eq!(notified, 0);
        assert_eq!(client.posted().len(), 2);
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn upsert_sends_nothing() {
        // Discovery upserts every in-scope open submission before
        // classification runs: notifying here would post for items
        // the ruleset will handle as `auto`. The landing
        // notification fires at classification time instead.
        let path = tmp_path("notify-upsert");
        let mut store = Queue::open(&path).unwrap();
        let (notifier, client) = test_notifier();
        let mut q = ReviewQueue::with_notifier(&mut store, notifier);
        let record = ReviewRecord::new("obs:123", "default", "obs", "Update foo", "alice", None);
        assert!(q.upsert(record));
        // Flush before asserting: recording is not sending, so
        // an empty post list without a flush proves nothing.
        q.notifier().flush(&live());
        assert!(client.posted().is_empty());
        // A refresh of the same record notifies nothing either.
        let fresh = ReviewRecord::new("obs:123", "default", "obs", "Update foo", "alice", None);
        assert!(!q.upsert(fresh));
        q.notifier().flush(&live());
        assert!(client.posted().is_empty());
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn upsert_sends_nothing_when_the_alias_rebounds() {
        // The alias rebound resets the record, but the reset is
        // not a landing: the record notifies only when
        // classification lands it in the `mid`/`human` tier.
        let path = tmp_path("notify-rebind");
        let mut store = Queue::open(&path).unwrap();
        let (notifier, client) = test_notifier();
        let mut q = ReviewQueue::with_notifier(&mut store, notifier);
        let mut record = ReviewRecord::new("obs:123", "default", "obs", "t", "a", None);
        record.instance_url = "https://api.opensuse.org".to_string();
        assert!(q.upsert(record));
        // Flush before asserting: recording is not sending, so
        // an empty post list without a flush proves nothing.
        q.notifier().flush(&live());
        assert!(client.posted().is_empty());
        // The alias now points at another instance: the stored
        // record is dropped and the fresh one inserted.
        let mut rebound = ReviewRecord::new("obs:123", "default", "obs", "t", "a", None);
        rebound.instance_url = "https://api.example.org".to_string();
        assert!(q.upsert(rebound));
        q.notifier().flush(&live());
        assert!(client.posted().is_empty());
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn classification_to_auto_sends_nothing() {
        // The ruleset handles an `auto` verdict: the item never
        // lands in the human review queue, so nothing notifies.
        let path = tmp_path("notify-classify-auto");
        let mut store = Queue::open(&path).unwrap();
        let (notifier, client) = test_notifier();
        let mut q = ReviewQueue::with_notifier(&mut store, notifier);
        assert!(q.upsert(ReviewRecord::new(
            "obs:123", "default", "obs", "t", "a", None
        )));
        q.notifier().flush(&live());
        assert!(client.posted().is_empty());
        assert!(q.set_classification("default", "obs:123", "auto", "comment", None, "1"));
        // Flush before asserting: recording is not sending, so
        // an empty post list without a flush proves nothing.
        q.notifier().flush(&live());
        assert!(client.posted().is_empty());
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn classification_to_mid_sends_once() {
        // First classification to `mid` lands the item in the
        // human review queue; re-classifying to the same tier
        // notifies nothing new.
        let path = tmp_path("notify-classify-mid");
        let mut store = Queue::open(&path).unwrap();
        let (notifier, client) = test_notifier();
        let mut q = ReviewQueue::with_notifier(&mut store, notifier);
        assert!(q.upsert(ReviewRecord::new(
            "obs:123",
            "default",
            "obs",
            "Update foo",
            "alice",
            None
        )));
        assert!(q.set_classification("default", "obs:123", "mid", "hold", None, "1"));
        // Recording is not sending: nothing posts until the flush
        // after the save.
        assert!(client.posted().is_empty());
        q.notifier().flush(&live());
        let posted = client.posted();
        assert_eq!(posted.len(), 2);
        assert!(posted[0].1.contains("obs:123 needs human review"));
        assert!(posted[0].1.contains("Update foo by alice"));
        assert!(posted[0]
            .1
            .contains("https://build.opensuse.org/request/show/123"));
        assert!(q.set_classification("default", "obs:123", "mid", "hold", None, "1"));
        q.notifier().flush(&live());
        assert_eq!(client.posted().len(), 2);
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn classification_to_human_sends_once() {
        // First classification to `human` lands the item in the
        // human review queue; re-classifying to the same tier
        // notifies nothing new.
        let path = tmp_path("notify-classify-human");
        let mut store = Queue::open(&path).unwrap();
        let (notifier, client) = test_notifier();
        let mut q = ReviewQueue::with_notifier(&mut store, notifier);
        assert!(q.upsert(ReviewRecord::new(
            "obs:123",
            "default",
            "obs",
            "Update foo",
            "alice",
            None
        )));
        assert!(q.set_classification("default", "obs:123", "human", "escalate-human", None, "1"));
        q.notifier().flush(&live());
        let posted = client.posted();
        assert_eq!(posted.len(), 2);
        assert!(posted[0].1.contains("obs:123 needs human review"));
        assert!(q.set_classification("default", "obs:123", "human", "escalate-human", None, "1"));
        q.notifier().flush(&live());
        assert_eq!(client.posted().len(), 2);
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn classification_landing_notifies_once() {
        // A tier transition into `mid`/`human` notifies, even
        // when the record was classified before: the item lands
        // in the human review queue only at the transition.
        let path = tmp_path("notify-classify-transition");
        let mut store = Queue::open(&path).unwrap();
        let (notifier, client) = test_notifier();
        let mut q = ReviewQueue::with_notifier(&mut store, notifier);
        assert!(q.upsert(ReviewRecord::new(
            "obs:123", "default", "obs", "t", "a", None
        )));
        assert!(q.set_classification("default", "obs:123", "auto", "comment", None, "1"));
        // Flush before asserting: recording is not sending, so
        // an empty post list without a flush proves nothing.
        q.notifier().flush(&live());
        assert!(client.posted().is_empty());
        assert!(q.set_classification("default", "obs:123", "human", "escalate-human", None, "1"));
        q.notifier().flush(&live());
        assert_eq!(client.posted().len(), 2);
        // A later transition out of the human review queue
        // notifies nothing; the landing already happened.
        assert!(q.set_classification("default", "obs:123", "mid", "hold", None, "1"));
        // Flush before asserting: recording is not sending, so
        // an unchanged post list without a flush proves nothing.
        q.notifier().flush(&live());
        assert_eq!(client.posted().len(), 2);
        // And a transition back into `human` from `mid` notifies
        // nothing either: the human was already pinged at the
        // first landing, and the escalation event carries the
        // human step.
        assert!(q.set_classification("default", "obs:123", "human", "escalate-human", None, "1"));
        q.notifier().flush(&live());
        assert_eq!(client.posted().len(), 2);
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn review_queue_uses_the_store_notifier() {
        // The pipeline functions build their view with
        // `ReviewQueue::new`, so the view must pick the sink up
        // from the store — no notifier is threaded through them.
        // The upsert itself notifies nothing; the classification
        // to the human tier posts through the store's sink.
        let path = tmp_path("notify-store");
        let mut store = Queue::open(&path).unwrap();
        let (notifier, client) = test_notifier();
        store.set_notifier(notifier);
        let mut q = ReviewQueue::new(&mut store);
        assert!(q.upsert(ReviewRecord::new(
            "obs:123", "default", "obs", "t", "a", None
        )));
        // Flush before asserting: recording is not sending, so
        // an empty post list without a flush proves nothing.
        q.notifier().flush(&live());
        assert!(client.posted().is_empty());
        assert!(q.set_classification("default", "obs:123", "human", "escalate-human", None, "1"));
        q.notifier().flush(&live());
        assert_eq!(client.posted().len(), 2);
        assert!(client.posted()[0].1.contains("obs:123 needs human review"));
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn escalate_notifies_once_per_fingerprint() {
        let path = tmp_path("notify-escalate");
        let mut store = Queue::open(&path).unwrap();
        let (notifier, client) = test_notifier();
        let mut q = ReviewQueue::with_notifier(&mut store, notifier);
        q.upsert(ReviewRecord::new(
            "obs:123", "default", "obs", "t", "a", None,
        ));
        // Flush before asserting: recording is not sending, so
        // an empty post list without a flush proves nothing.
        q.notifier().flush(&live());
        assert!(client.posted().is_empty());
        assert!(q.escalate(
            "default",
            "obs:123",
            "build failed",
            Some("What failed?"),
            "fp1"
        ));
        q.notifier().flush(&live());
        assert_eq!(client.posted().len(), 2);
        assert!(client.posted()[0].1.contains("obs:123 escalated"));
        assert!(client.posted()[0].1.contains("build failed"));
        // The same fingerprint again: no new notification.
        assert!(q.escalate(
            "default",
            "obs:123",
            "build failed",
            Some("What failed?"),
            "fp1"
        ));
        q.notifier().flush(&live());
        assert_eq!(client.posted().len(), 2);
        // A new fingerprint (server state changed): notifies again.
        assert!(q.escalate(
            "default",
            "obs:123",
            "build failed",
            Some("What failed?"),
            "fp2"
        ));
        q.notifier().flush(&live());
        assert_eq!(client.posted().len(), 4);
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn classification_to_mid_in_dry_run_notes_would_notify() {
        // In dry-run the landing is recorded but nothing is sent:
        // the flush notes the would-send through the run's DryRun
        // instead.
        let path = tmp_path("notify-dry");
        let mut store = Queue::open(&path).unwrap();
        let client = Arc::new(FakeHttpClient::new());
        let notifier = Notifier::with_urls(
            Some("https://discord.example/hook".to_string()),
            None,
            client.clone(),
        );
        let mut q = ReviewQueue::with_notifier(&mut store, notifier);
        assert!(q.upsert(ReviewRecord::new(
            "obs:123", "default", "obs", "t", "a", None
        )));
        assert!(q.set_classification("default", "obs:123", "mid", "hold", None, "1"));
        let dry_run = dry();
        q.notifier().flush(&dry_run);
        assert!(client.posted().is_empty());
        assert!(dry_run.plan().iter().any(|l| l.contains("would notify")));
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn upsert_binding_change_resets_classification() {
        // A changed binding invalidates the classification: the
        // tier, the decided action, the matching rule, the
        // ruleset version, the snapshot and the escalation are
        // cleared, the status returns to open, and the reset is
        // recorded as an audit event.
        let path = tmp_path("upsert-binding");
        let mut store = Queue::open(&path).unwrap();
        let mut q = ReviewQueue::new(&mut store);
        let mut record = ReviewRecord::new(
            "obs:123",
            "default",
            "obs",
            "bump foo",
            "someone",
            Some(fake_pr_binding()),
        );
        q.upsert(record.clone());
        q.set_signal_snapshot(
            "default",
            "obs:123",
            serde_json::to_value(base_snapshot()).unwrap(),
        );
        assert!(q.set_classification(
            "default",
            "obs:123",
            "auto",
            "comment",
            Some("clean-bump"),
            "1"
        ));
        // A forward verdict decided for the old content must go
        // with the classification.
        use crate::forward::{ForwardDecision, ForwardFiling, ForwardVerdict};
        assert!(q.record_forward_verdict(
            "default",
            "obs:123",
            &ForwardDecision {
                verdict: ForwardVerdict::Due,
                filing: ForwardFiling::WaitForProof,
            },
        ));
        let mut moved = fake_pr_binding();
        moved.source_commit = Some("other-rev".to_string());
        record.binding = Some(moved);
        q.upsert(record);
        let record = q.find("default", "obs:123").unwrap();
        assert_eq!(record.status, "open");
        assert_eq!(record.tier, "");
        assert_eq!(record.action, None);
        assert_eq!(record.matched_rule, None);
        assert_eq!(record.ruleset_version, None);
        assert!(record.signal_snapshot.is_none());
        assert_eq!(record.escalation_reason, None);
        assert_eq!(record.forward_verdict, None);
        assert_eq!(record.forward_decided_at, None);
        assert_eq!(record.audit_log.len(), 2);
        assert!(record.audit_log[0].contains("binding changed"));
        assert!(record.audit_log[1].contains("binding changed; forward verdict dropped"));
        // A legacy record with no binding that discovery first
        // supplies one for resets the same way.
        let mut legacy =
            ReviewRecord::new("obs:124", "default", "obs", "bump bar", "someone", None);
        q.upsert(legacy.clone());
        q.set_signal_snapshot(
            "default",
            "obs:124",
            serde_json::to_value(base_snapshot()).unwrap(),
        );
        assert!(q.set_classification(
            "default",
            "obs:124",
            "auto",
            "comment",
            Some("clean-bump"),
            "1"
        ));
        legacy.binding = Some(fake_pr_binding());
        q.upsert(legacy);
        let record = q.find("default", "obs:124").unwrap();
        assert_eq!(record.status, "open");
        assert_eq!(record.tier, "");
        assert!(record.signal_snapshot.is_none());
        assert_eq!(record.audit_log.len(), 1);
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn target_package_parsing() {
        assert_eq!(target_package("devel:foo/foo"), Some("foo"));
        assert_eq!(target_package("openSUSE:Factory"), None);
        assert_eq!(target_package("owner/repo"), Some("repo"));
        assert_eq!(target_package(""), None);
        assert_eq!(target_package("a:b:c/pkg"), Some("pkg"));
    }

    #[test]
    fn maintenance_and_pool_exclusions() {
        assert!(is_maintenance_target("openSUSE:Maintenance:1234/foo"));
        assert!(is_maintenance_target("openSUSE:Leap:15.6:Update/foo"));
        assert!(!is_maintenance_target("devel:foo/foo"));
        // A segment that merely starts with Update/Maintenance is
        // not a maintenance request.
        assert!(!is_maintenance_target("home:alice:UpdateTools/foo"));
        assert!(!is_maintenance_target("home:alice:MaintenanceHelper/foo"));
        assert!(is_pool_target(&Some("pool/foo".to_string())));
        assert!(!is_pool_target(&Some("factory".to_string())));
        assert!(!is_pool_target(&None));
    }

    #[test]
    fn own_filings_parse() {
        const GITEA_URL: &str = "https://src.opensuse.org";
        let entries = vec![
            QueueEntry::new(
                "foo",
                "1.0",
                "2.0",
                "repology",
                &Target::Factory,
                UpdateKind::Routine,
            )
            .with_sr_id("123"),
            QueueEntry::new(
                "bar",
                "1.0",
                "2.0",
                "repology",
                &Target::Factory,
                UpdateKind::Routine,
            )
            .with_sr_id("obs:1400002"),
            QueueEntry::new(
                "baz",
                "1.0",
                "2.0",
                "repology",
                &Target::Factory,
                UpdateKind::Routine,
            )
            .with_sr_id("gitea:scarabeus_iv/foo#12"),
            QueueEntry::new(
                "qux",
                "1.0",
                "2.0",
                "repology",
                &Target::Factory,
                UpdateKind::Routine,
            )
            .with_sr_id("not-an-id"),
            QueueEntry::new(
                "quux",
                "1.0",
                "2.0",
                "repology",
                &Target::Factory,
                UpdateKind::Routine,
            ),
        ];
        // A bare number, the `obs:` handle, and the `gitea:` handle
        // all parse; anything else is ignored, as is an entry with
        // no `sr_id` at all.
        let filings = own_filings(&entries, OBS_FILING_URL, GITEA_URL);
        assert_eq!(
            filings,
            vec![
                OwnFiling::Obs {
                    filing_url: OBS_FILING_URL.to_string(),
                    id: 123
                },
                OwnFiling::Obs {
                    filing_url: OBS_FILING_URL.to_string(),
                    id: 1400002
                },
                OwnFiling::Gitea {
                    instance_url: GITEA_URL.to_string(),
                    owner: "scarabeus_iv".to_string(),
                    repo: "foo".to_string(),
                    number: 12,
                },
            ]
        );
        // Matching is identity AND instance: the OBS filing matches
        // its own instance and not another, the Gitea filing
        // matches its repo/number/instance and not another repo,
        // number, or instance.
        let obs_ref = PullRequestRef::Obs(123);
        assert!(filings[0].matches(&obs_ref, OBS_FILING_URL));
        assert!(!filings[0].matches(&obs_ref, "https://build.suse.com"));
        assert!(!filings[0].matches(&PullRequestRef::Obs(124), OBS_FILING_URL));
        let gitea_ref = PullRequestRef::Gitea {
            owner: "scarabeus_iv".to_string(),
            repo: "foo".to_string(),
            number: 12,
        };
        assert!(filings[2].matches(&gitea_ref, GITEA_URL));
        assert!(!filings[2].matches(&gitea_ref, "https://gitea.example.com"));
        assert!(!filings[2].matches(
            &PullRequestRef::Gitea {
                owner: "scarabeus_iv".to_string(),
                repo: "foo".to_string(),
                number: 13,
            },
            GITEA_URL
        ));
        assert!(!filings[2].matches(
            &PullRequestRef::Gitea {
                owner: "scarabeus_iv".to_string(),
                repo: "bar".to_string(),
                number: 12,
            },
            GITEA_URL
        ));
        // Cross-backend: an OBS filing never matches a Gitea
        // reference, and vice versa.
        assert!(!filings[0].matches(&gitea_ref, OBS_FILING_URL));
        assert!(!filings[2].matches(&obs_ref, GITEA_URL));
    }

    // QueueEntry has no with_sr_id helper; set the field directly.
    trait WithSrId {
        fn with_sr_id(self, sr_id: &str) -> Self;
    }

    impl WithSrId for QueueEntry {
        fn with_sr_id(mut self, sr_id: &str) -> Self {
            self.sr_id = Some(sr_id.to_string());
            self
        }
    }

    #[test]
    fn enumerate_defaults_only_when_no_aliases() {
        let file_config = geectl_config::Config::default();
        // The fakes model the real resolvers: credentials resolve
        // only for their own default URL, and the OBS resolver
        // errors with the never-forwarded refusal on the other
        // backend's URL when plain credentials exist (the real
        // resolvers never forward plain credentials to a
        // non-default, non-alias URL).
        let scan = enumerate_instances_with(
            &file_config,
            "https://api.opensuse.org",
            "https://src.opensuse.org",
            &|url| {
                if url == "https://api.opensuse.org" {
                    Ok(Credentials::Basic {
                        username: "u".to_string(),
                        password: "p".to_string(),
                    })
                } else {
                    Err(err(
                        ErrorKind::ConfigError,
                        "no credentials configured for https://src.opensuse.org; the credentials configured for the default instance are never forwarded to another instance",
                    ))
                }
            },
            &|url| {
                if url == "https://src.opensuse.org" {
                    Ok(Credentials::Bearer {
                        token: "t".to_string(),
                    })
                } else {
                    Err(err(
                        ErrorKind::ConfigError,
                        "no credentials configured for https://api.opensuse.org; the credentials configured for the default instance are never forwarded to another instance",
                    ))
                }
            },
        );
        // Each default is one instance carrying only its own
        // backend's credentials.
        assert_eq!(scan.instances.len(), 2);
        assert!(scan.unscannable.is_empty());
        let obs = scan
            .instances
            .iter()
            .find(|i| i.url == "https://api.opensuse.org")
            .unwrap();
        assert!(obs.obs_credentials.is_some());
        assert!(obs.gitea_credentials.is_none());
        assert!(obs.gitea_error.is_none());
        let gitea = scan
            .instances
            .iter()
            .find(|i| i.url == "https://src.opensuse.org")
            .unwrap();
        assert!(gitea.obs_credentials.is_none());
        assert!(gitea.obs_error.is_none());
        assert!(gitea.gitea_credentials.is_some());
    }

    #[test]
    fn enumerate_dedups_alias_matching_a_default() {
        let file_config = geectl_config::Config {
            instances: vec![(
                "api_opensuse_org".to_string(),
                "https://api.opensuse.org".to_string(),
            )],
            ..geectl_config::Config::default()
        };
        let scan = enumerate_instances_with(
            &file_config,
            "https://api.opensuse.org",
            "https://src.opensuse.org",
            &|url| {
                if url == "https://api.opensuse.org" {
                    Ok(Credentials::Basic {
                        username: "u".to_string(),
                        password: "p".to_string(),
                    })
                } else {
                    Ok(Credentials::None)
                }
            },
            &|url| {
                if url == "https://src.opensuse.org" {
                    Ok(Credentials::Bearer {
                        token: "t".to_string(),
                    })
                } else {
                    Ok(Credentials::None)
                }
            },
        );
        // The alias URL and the OBS default are the same instance:
        // the alias wins the dedup, so the record carries its name.
        assert_eq!(scan.instances.len(), 2);
        let obs = scan
            .instances
            .iter()
            .find(|i| i.url == "https://api.opensuse.org")
            .unwrap();
        assert_eq!(obs.alias, "api_opensuse_org");
    }

    #[test]
    fn enumerate_marks_instances_without_credentials_unscannable() {
        let file_config = geectl_config::Config {
            instances: vec![(
                "staging".to_string(),
                "https://api.staging.example.org".to_string(),
            )],
            ..geectl_config::Config::default()
        };
        let scan = enumerate_instances_with(
            &file_config,
            "https://api.opensuse.org",
            "https://src.opensuse.org",
            &|_| Ok(Credentials::None),
            &|_| Ok(Credentials::None),
        );
        assert!(scan.instances.is_empty());
        assert_eq!(scan.unscannable.len(), 3);
        assert!(scan.unscannable.iter().any(|(alias, _)| alias == "staging"));
    }

    #[test]
    fn enumerate_marks_separator_alias_unscannable() {
        // An alias containing "::" would misparse the
        // submission-baseline keys (`instance::reference`), so
        // the instance is unscannable, never silently miskeyed —
        // even though it carries credentials.
        let file_config = geectl_config::Config {
            instances: vec![(
                "foo::bar".to_string(),
                "https://api.example.org".to_string(),
            )],
            ..geectl_config::Config::default()
        };
        let scan = enumerate_instances_with(
            &file_config,
            "https://api.opensuse.org",
            "https://src.opensuse.org",
            &|_| {
                Ok(Credentials::Basic {
                    username: "u".to_string(),
                    password: "p".to_string(),
                })
            },
            &|_| Ok(Credentials::None),
        );
        assert!(scan.instances.iter().all(|i| i.alias != "foo::bar"));
        let entry = scan
            .unscannable
            .iter()
            .find(|(alias, _)| alias == "foo::bar")
            .unwrap();
        assert!(entry.1.contains("'::'"));
    }

    #[test]
    fn enumerate_records_a_misconfigured_credential_set() {
        let file_config = geectl_config::Config::default();
        let scan = enumerate_instances_with(
            &file_config,
            "https://api.opensuse.org",
            "https://src.opensuse.org",
            &|url| {
                if url == "https://api.opensuse.org" {
                    Err(err(ErrorKind::ConfigError, "half-configured OBS pair"))
                } else {
                    Ok(Credentials::None)
                }
            },
            &|_| Ok(Credentials::None),
        );
        assert!(scan.instances.is_empty());
        assert_eq!(scan.unscannable.len(), 2);
        let obs = scan
            .unscannable
            .iter()
            .find(|(alias, _)| alias == "default")
            .unwrap();
        assert!(obs.1.contains("half-configured"));
    }

    #[test]
    fn enumerate_records_a_misconfigured_arm_on_a_scannable_instance() {
        let file_config = geectl_config::Config {
            instances: vec![("both".to_string(), "https://both.example.org".to_string())],
            ..geectl_config::Config::default()
        };
        // The instance resolves OBS credentials but its Gitea token
        // is misconfigured: it stays scannable on OBS, and the
        // skipped Gitea arm is named on the instance instead of
        // being silently dropped.
        let scan = enumerate_instances_with(
            &file_config,
            "https://api.opensuse.org",
            "https://src.opensuse.org",
            &|url| {
                if url == "https://both.example.org" {
                    Ok(Credentials::Basic {
                        username: "u".to_string(),
                        password: "p".to_string(),
                    })
                } else {
                    Ok(Credentials::None)
                }
            },
            &|url| {
                if url == "https://both.example.org" {
                    Err(err(
                        ErrorKind::ConfigError,
                        "Gitea token file is unreadable",
                    ))
                } else {
                    Ok(Credentials::None)
                }
            },
        );
        let instance = scan.instances.iter().find(|i| i.alias == "both").unwrap();
        assert!(instance.obs_credentials.is_some());
        assert!(instance.gitea_credentials.is_none());
        assert!(instance.gitea_error.is_some());
        assert!(instance
            .gitea_error
            .as_ref()
            .unwrap()
            .contains("unreadable"));
    }

    #[test]
    fn enumerate_does_not_surface_the_never_forwarded_refusal() {
        let file_config = geectl_config::Config::default();
        // Each resolver refuses the other backend's default URL
        // because the default instance's credentials are never
        // forwarded there. That is expected safety behaviour, not a
        // misconfiguration, so it carries no error on either
        // instance — in both directions.
        let scan = enumerate_instances_with(
            &file_config,
            "https://api.opensuse.org",
            "https://src.opensuse.org",
            &|url| {
                if url == "https://api.opensuse.org" {
                    Ok(Credentials::Basic {
                        username: "u".to_string(),
                        password: "p".to_string(),
                    })
                } else {
                    Err(err(
                        ErrorKind::ConfigError,
                        "no credentials configured for https://src.opensuse.org; the credentials configured for the default instance are never forwarded to another instance",
                    ))
                }
            },
            &|url| {
                if url == "https://src.opensuse.org" {
                    Ok(Credentials::Bearer {
                        token: "t".to_string(),
                    })
                } else {
                    Err(err(
                        ErrorKind::ConfigError,
                        "no credentials configured for https://api.opensuse.org; the credentials configured for the default instance are never forwarded to another instance",
                    ))
                }
            },
        );
        let obs = scan
            .instances
            .iter()
            .find(|i| i.url == "https://api.opensuse.org")
            .unwrap();
        assert!(obs.obs_credentials.is_some());
        assert!(obs.gitea_credentials.is_none());
        assert!(obs.gitea_error.is_none());
        let gitea = scan
            .instances
            .iter()
            .find(|i| i.url == "https://src.opensuse.org")
            .unwrap();
        assert!(gitea.gitea_credentials.is_some());
        assert!(gitea.obs_credentials.is_none());
        assert!(gitea.obs_error.is_none());
    }

    #[test]
    fn enumerate_unscannable_reason_hides_the_never_forwarded_refusal() {
        let file_config = geectl_config::Config::default();
        // Single-backend setup: OBS credentials exist, no Gitea
        // token at all. The Gitea default is unscannable, but its
        // reason must not name the never-forwarded refusal — that
        // is expected safety behaviour, not why it cannot be
        // scanned. The fallback message names the real state.
        let scan = enumerate_instances_with(
            &file_config,
            "https://api.opensuse.org",
            "https://src.opensuse.org",
            &|url| {
                if url == "https://api.opensuse.org" {
                    Ok(Credentials::Basic {
                        username: "u".to_string(),
                        password: "p".to_string(),
                    })
                } else {
                    Err(err(
                        ErrorKind::ConfigError,
                        "no credentials configured for https://src.opensuse.org; the credentials configured for the default instance are never forwarded to another instance",
                    ))
                }
            },
            &|_| Ok(Credentials::None),
        );
        assert_eq!(scan.instances.len(), 1);
        assert_eq!(scan.unscannable.len(), 1);
        let (_, reason) = &scan.unscannable[0];
        assert!(!reason.contains("never forwarded"));
        assert!(reason.contains("no OBS credentials and no Gitea token configured"));
    }

    #[test]
    fn discover_on_obs_filters_to_watch_scope() {
        let path = tmp_path("obs-scope");
        let mut store = Queue::open(&path).unwrap();
        let mut queue = ReviewQueue::new(&mut store);
        let config = test_config();
        let source = FakeSource::new(vec![
            summary(PullRequestRef::Obs(1), "bump foo", "devel:foo/foo"),
            summary(PullRequestRef::Obs(2), "bump gcc", "devel:gcc/gcc"),
            summary(
                PullRequestRef::Obs(3),
                "maintenance",
                "openSUSE:Leap:15.6:Update/foo",
            ),
            summary(PullRequestRef::Obs(4), "no package", "openSUSE:Factory"),
        ]);
        let report = discover_on(
            &source,
            PullRequestBackend::Obs,
            &test_instance(),
            &config,
            &[],
            &mut queue,
            &dry(),
        );
        assert_eq!(report.searched, 4);
        // Only the watched package is in scope: gcc is excluded,
        // the :Update target is maintenance, the project-only target
        // names no package.
        assert_eq!(report.in_scope, 1);
        assert_eq!(report.new_records, 1);
        assert!(queue.find("default", "obs:1").is_some());
        assert!(queue.find("default", "obs:2").is_none());
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn discover_on_obs_keeps_own_filings_by_sr_id() {
        let path = tmp_path("obs-own");
        let mut store = Queue::open(&path).unwrap();
        let mut queue = ReviewQueue::new(&mut store);
        let config = test_config();
        let source = FakeSource::new(vec![summary(
            PullRequestRef::Obs(99),
            "our filing",
            "devel:gcc/gcc",
        )]);
        let report = discover_on(
            &source,
            PullRequestBackend::Obs,
            &test_instance(),
            &config,
            &[OwnFiling::Obs {
                filing_url: OBS_FILING_URL.to_string(),
                id: 99,
            }],
            &mut queue,
            &dry(),
        );
        // gcc is excluded, but the request is freshcrab's own filing.
        assert_eq!(report.in_scope, 1);
        assert!(queue.find("default", "obs:99").is_some());
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn discover_on_gitea_resolves_targets_with_show() {
        let path = tmp_path("gitea-scope");
        let mut store = Queue::open(&path).unwrap();
        let mut queue = ReviewQueue::new(&mut store);
        let config = test_config();
        let source = FakeSource::new(vec![
            summary(
                PullRequestRef::Gitea {
                    owner: "openSUSE".to_string(),
                    repo: "foo".to_string(),
                    number: 7,
                },
                "bump foo",
                "",
            ),
            summary(
                PullRequestRef::Gitea {
                    owner: "openSUSE".to_string(),
                    repo: "bar".to_string(),
                    number: 8,
                },
                "pool work",
                "",
            ),
        ])
        .with_show(
            "gitea:openSUSE/foo#7",
            Ok(fake_pr(
                PullRequestRef::Gitea {
                    owner: "openSUSE".to_string(),
                    repo: "foo".to_string(),
                    number: 7,
                },
                PullRequestStatus::Open,
                "openSUSE/foo",
                Some("factory"),
            )),
        )
        .with_show(
            "gitea:openSUSE/bar#8",
            Ok(fake_pr(
                PullRequestRef::Gitea {
                    owner: "openSUSE".to_string(),
                    repo: "bar".to_string(),
                    number: 8,
                },
                PullRequestStatus::Open,
                "openSUSE/bar",
                Some("pool/foo"),
            )),
        );
        let report = discover_on(
            &source,
            PullRequestBackend::Gitea,
            &test_instance(),
            &config,
            &[],
            &mut queue,
            &dry(),
        );
        assert_eq!(report.searched, 2);
        // foo is watched; bar targets a pool/ branch and is excluded.
        assert_eq!(report.in_scope, 1);
        assert!(queue.find("default", "gitea:openSUSE/foo#7").is_some());
        assert!(queue.find("default", "gitea:openSUSE/bar#8").is_none());
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn discover_on_qualified_scope_only() {
        // A watch entry names the full repository: the same
        // basename in another project is not in scope.
        let mut config = test_config();
        config.packages = vec!["devel:foo/foo".to_string()];
        let path = tmp_path("qualified-scope");
        let mut store = Queue::open(&path).unwrap();
        let mut queue = ReviewQueue::new(&mut store);
        let source = FakeSource::new(vec![
            summary(PullRequestRef::Obs(1), "bump foo", "devel:foo/foo"),
            summary(PullRequestRef::Obs(2), "bump foo", "home:alice/foo"),
            summary(PullRequestRef::Obs(3), "bump bar", "devel:bar/bar"),
        ]);
        let report = discover_on(
            &source,
            PullRequestBackend::Obs,
            &test_instance(),
            &config,
            &[],
            &mut queue,
            &dry(),
        );
        assert_eq!(report.searched, 3);
        assert_eq!(report.in_scope, 1);
        assert!(queue.find("default", "obs:1").is_some());
        assert!(queue.find("default", "obs:2").is_none());
        assert!(queue.find("default", "obs:3").is_none());
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));

        // A bare entry matches no repository: the watch list
        // must be qualified.
        let mut config = test_config();
        config.packages = vec!["foo".to_string()];
        let path = tmp_path("bare-scope");
        let mut store = Queue::open(&path).unwrap();
        let mut queue = ReviewQueue::new(&mut store);
        let source = FakeSource::new(vec![summary(
            PullRequestRef::Obs(1),
            "bump foo",
            "devel:foo/foo",
        )]);
        let report = discover_on(
            &source,
            PullRequestBackend::Obs,
            &test_instance(),
            &config,
            &[],
            &mut queue,
            &dry(),
        );
        assert_eq!(report.in_scope, 0);
        assert!(queue.find("default", "obs:1").is_none());
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn discover_on_own_filing_on_other_instance_not_admitted() {
        // SR 99 is freshcrab's own filing on the filing
        // instance, but the same number on another OBS is not.
        let path = tmp_path("obs-own-other");
        let mut store = Queue::open(&path).unwrap();
        let mut queue = ReviewQueue::new(&mut store);
        let config = test_config();
        let source = FakeSource::new(vec![summary(
            PullRequestRef::Obs(99),
            "our filing",
            "devel:gcc/gcc",
        )]);
        let other = "https://api.other.example";
        let report = discover_on(
            &source,
            PullRequestBackend::Obs,
            &test_instance(),
            &config,
            &[OwnFiling::Obs {
                filing_url: other.to_string(),
                id: 99,
            }],
            &mut queue,
            &dry(),
        );
        // gcc is excluded, and the id is not ours on this
        // instance, so the request is out of scope.
        assert_eq!(report.in_scope, 0);
        assert!(queue.find("default", "obs:99").is_none());
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn discover_on_gitea_show_failure_is_unresolved_not_queued() {
        let path = tmp_path("gitea-unresolved");
        let mut store = Queue::open(&path).unwrap();
        let mut queue = ReviewQueue::new(&mut store);
        let config = test_config();
        let source = FakeSource::new(vec![summary(
            PullRequestRef::Gitea {
                owner: "openSUSE".to_string(),
                repo: "foo".to_string(),
                number: 9,
            },
            "bump foo",
            "",
        )])
        .with_show(
            "gitea:openSUSE/foo#9",
            Err(err(ErrorKind::ServerError, "boom")),
        );
        let report = discover_on(
            &source,
            PullRequestBackend::Gitea,
            &test_instance(),
            &config,
            &[],
            &mut queue,
            &dry(),
        );
        assert_eq!(report.unresolved, 1);
        assert_eq!(report.in_scope, 0);
        assert!(queue.find("default", "gitea:openSUSE/foo#9").is_none());
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn discover_on_search_failure_records_the_error() {
        let path = tmp_path("search-fail");
        let mut store = Queue::open(&path).unwrap();
        let mut queue = ReviewQueue::new(&mut store);
        let config = test_config();
        let mut source = FakeSource::new(vec![]);
        source.search_error = Some(err(ErrorKind::AuthFailed, "bad token"));
        let report = discover_on(
            &source,
            PullRequestBackend::Obs,
            &test_instance(),
            &config,
            &[],
            &mut queue,
            &dry(),
        );
        assert!(report.error.is_some());
        assert_eq!(report.searched, 0);
        // A genuine search failure is not a skipped arm.
        assert!(!report.skipped);
        assert!(queue.entries().is_empty());
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    /// The Gitea arm of discovery searches the instance globally
    /// and must return every open pull request, past geectl's
    /// 500-entry bound (10 pages of 50). The unbounded read
    /// (geectl #492) returns them all; it reads each
    /// item back for its endpoints, so the transport cans those
    /// reads too. The search runs through the real geectl client
    /// over a canned HTTP transport — the transport is the fake,
    /// the search code is real — and drives it with the same query
    /// discovery builds (Gitea backend, open states, no repo scope).
    #[test]
    fn gitea_search_returns_more_than_500_open_pull_requests() {
        // 501 open pull requests: 10 full pages of 50, plus 1 on
        // page 11. The extra item exercises the multi-page read
        // past 10 full pages; geectl caps the read at 100
        // full pages and 1000 read-backs.
        let mut http = crate::http::FakeHttpClient::new();
        for page in 1..=11 {
            let count = if page == 11 { 1 } else { 50 };
            let start = (page - 1) * 50;
            let issues: Vec<String> = (0..count)
                .map(|i| {
                    let number = start + i + 1;
                    format!(
                        r#"{{"number": {number}, "user": {{"login": "someone"}}, "title": "change {number}", "body": "A test PR body.", "labels": [], "state": "open", "pull_request": {{"merged": false, "draft": false}}, "repository": {{"full_name": "openSUSE/factory"}}}}"#
                    )
                })
                .collect();
            http = http.with(
                &format!(
                    "https://src.opensuse.org/api/v1/repos/issues/search?type=pulls&state=open&page={page}&limit=50"
                ),
                &format!("[{}]", issues.join(",")),
            );
            // The search reads each surviving item back for its
            // endpoints, so every item needs its read-back canned
            // too, or the first one fails the search.
            for i in 0..count {
                let number = start + i + 1;
                http = http.with(
                    &format!(
                        "https://src.opensuse.org/api/v1/repos/openSUSE/factory/pulls/{number}"
                    ),
                    &format!(
                        r#"{{"number": {number}, "title": "change {number}", "state": "open", "user": {{"login": "someone"}}, "head": {{"label": "someone:change-{number}", "ref": "change-{number}", "sha": "0000000000000000000000000000000000000001", "repo": {{"full_name": "someone/factory"}}}}, "base": {{"label": "openSUSE:main", "ref": "main", "sha": "0000000000000000000000000000000000000002", "repo": {{"full_name": "openSUSE/factory"}}}}}}"#
                    ),
                );
            }
        }
        let gitea = GiteaClient::with_base(
            &http,
            "https://src.opensuse.org",
            Credentials::Bearer {
                token: "test-token".to_string(),
            },
        )
        .unwrap();
        let client = PullRequestClient::new(None, Some(&gitea));
        let query = PullRequestSearch {
            backend: Some(PullRequestBackend::Gitea),
            states: vec![PullRequestStatus::Open],
            ..PullRequestSearch::default()
        };
        let summaries = PullRequestSource::search(&client, &query).unwrap();
        assert_eq!(summaries.len(), 501);
        assert_eq!(
            summaries[500].reference.to_string(),
            "gitea:openSUSE/factory#501"
        );
        // The read-backs populate the endpoints: the last item's
        // source is the fork, its target the factory repo.
        assert_eq!(summaries[500].source.repository, "someone/factory");
        assert_eq!(summaries[500].source.branch.as_deref(), Some("change-501"));
        assert_eq!(summaries[500].target.repository, "openSUSE/factory");
    }

    /// An HTTP client that fails every request. The skipped-arm
    /// test never reaches it (the arm is skipped before any client
    /// is built), so its methods are never called.
    struct FailingHttp;

    impl geectl::http::HttpClient for FailingHttp {
        fn get(&self, _url: &str) -> Result<String, GeectlError> {
            Err(err(ErrorKind::NetworkError, "failing http client"))
        }

        fn get_with(&self, _url: &str, _credentials: &Credentials) -> Result<String, GeectlError> {
            Err(err(ErrorKind::NetworkError, "failing http client"))
        }

        fn post(
            &self,
            _url: &str,
            _body: &str,
            _credentials: &Credentials,
        ) -> Result<String, GeectlError> {
            Err(err(ErrorKind::NetworkError, "failing http client"))
        }

        fn post_json(&self, _url: &str, _body: &str) -> Result<String, GeectlError> {
            Err(err(ErrorKind::NetworkError, "failing http client"))
        }

        fn post_json_with(
            &self,
            _url: &str,
            _body: &str,
            _credentials: &Credentials,
        ) -> Result<String, GeectlError> {
            Err(err(ErrorKind::NetworkError, "failing http client"))
        }

        fn put_json_with(
            &self,
            _url: &str,
            _body: &str,
            _credentials: &Credentials,
        ) -> Result<String, GeectlError> {
            Err(err(ErrorKind::NetworkError, "failing http client"))
        }

        fn patch_json_with(
            &self,
            _url: &str,
            _body: &str,
            _credentials: &Credentials,
        ) -> Result<String, GeectlError> {
            Err(err(ErrorKind::NetworkError, "failing http client"))
        }

        fn post_text(
            &self,
            _url: &str,
            _body: &str,
            _credentials: &Credentials,
        ) -> Result<String, GeectlError> {
            Err(err(ErrorKind::NetworkError, "failing http client"))
        }

        fn put(
            &self,
            _url: &str,
            _body: &str,
            _credentials: &Credentials,
        ) -> Result<String, GeectlError> {
            Err(err(ErrorKind::NetworkError, "failing http client"))
        }

        fn put_file(
            &self,
            _url: &str,
            _body: &str,
            _credentials: &Credentials,
        ) -> Result<String, GeectlError> {
            Err(err(ErrorKind::NetworkError, "failing http client"))
        }

        fn delete(&self, _url: &str, _credentials: &Credentials) -> Result<String, GeectlError> {
            Err(err(ErrorKind::NetworkError, "failing http client"))
        }

        fn delete_json_with(
            &self,
            _url: &str,
            _body: &str,
            _credentials: &Credentials,
        ) -> Result<String, GeectlError> {
            Err(err(ErrorKind::NetworkError, "failing http client"))
        }
    }

    #[test]
    fn discover_marks_a_misconfigured_arm_skipped() {
        let path = tmp_path("discover-skipped");
        let config = test_config();
        let http = FailingHttp;
        let mut store = Queue::open(&path).unwrap();
        let mut queue = ReviewQueue::new(&mut store);
        // One instance whose OBS arm is misconfigured (credentials
        // unusable) and whose Gitea arm has nothing at all: the OBS
        // arm is reported skipped, the Gitea arm stays silent, and
        // no search runs.
        let scan = InstanceScan {
            instances: vec![Instance {
                alias: "staging".to_string(),
                url: "https://api.staging.example.org".to_string(),
                obs_credentials: None,
                gitea_credentials: None,
                obs_error: Some("half-configured OBS pair".to_string()),
                gitea_error: None,
            }],
            unscannable: Vec::new(),
        };
        let report = discover_with_scan(&config, &[], &http, &mut queue, &dry(), scan).unwrap();
        assert_eq!(report.instances.len(), 1);
        let arm = &report.instances[0];
        assert_eq!(arm.alias, "staging");
        assert_eq!(arm.backend, "obs");
        assert!(arm.error.is_some());
        assert!(arm.error.as_ref().unwrap().contains("half-configured"));
        assert!(arm.skipped);
        assert_eq!(arm.searched, 0);
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn discover_on_recheck_marks_gone_refs_terminal() {
        let path = tmp_path("recheck");
        let mut store = Queue::open(&path).unwrap();
        let mut queue = ReviewQueue::new(&mut store);
        let config = test_config();
        // Seed a record whose ref the search will not return.
        queue.upsert(ReviewRecord::new(
            "obs:55", "default", "obs", "old", "someone", None,
        ));
        queue.upsert(ReviewRecord::new(
            "obs:56", "default", "obs", "old", "someone", None,
        ));
        let source = FakeSource::new(vec![]).with_show(
            "obs:55",
            Ok(fake_pr(
                PullRequestRef::Obs(55),
                PullRequestStatus::Merged,
                "devel:foo/foo",
                None,
            )),
        );
        // obs:56 has no show answer: the fake returns NotFound,
        // which also marks it terminal.
        let report = discover_on(
            &source,
            PullRequestBackend::Obs,
            &test_instance(),
            &config,
            &[],
            &mut queue,
            &dry(),
        );
        assert_eq!(report.terminal_marked, 2);
        assert_eq!(queue.find("default", "obs:55").unwrap().status, "terminal");
        assert_eq!(queue.find("default", "obs:56").unwrap().status, "terminal");
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn discover_on_recheck_leaves_records_alone_on_show_error() {
        let path = tmp_path("recheck-error");
        let mut store = Queue::open(&path).unwrap();
        let mut queue = ReviewQueue::new(&mut store);
        let config = test_config();
        queue.upsert(ReviewRecord::new(
            "obs:57", "default", "obs", "old", "someone", None,
        ));
        let source =
            FakeSource::new(vec![]).with_show("obs:57", Err(err(ErrorKind::ServerError, "boom")));
        let report = discover_on(
            &source,
            PullRequestBackend::Obs,
            &test_instance(),
            &config,
            &[],
            &mut queue,
            &dry(),
        );
        assert_eq!(report.terminal_marked, 0);
        assert_eq!(queue.find("default", "obs:57").unwrap().status, "open");
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn discover_on_recheck_refreshes_a_still_open_miss() {
        let path = tmp_path("recheck-open");
        let mut store = Queue::open(&path).unwrap();
        let mut queue = ReviewQueue::new(&mut store);
        let config = test_config();
        queue.upsert(ReviewRecord::new(
            "obs:58",
            "default",
            "obs",
            "old title",
            "someone",
            None,
        ));
        let source = FakeSource::new(vec![]).with_show(
            "obs:58",
            Ok(fake_pr(
                PullRequestRef::Obs(58),
                PullRequestStatus::Open,
                "devel:foo/foo",
                None,
            )),
        );
        let report = discover_on(
            &source,
            PullRequestBackend::Obs,
            &test_instance(),
            &config,
            &[],
            &mut queue,
            &dry(),
        );
        assert_eq!(report.terminal_marked, 0);
        let record = queue.find("default", "obs:58").unwrap();
        assert_eq!(record.status, "open");
        assert_eq!(record.title, "bump foo");
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn discover_on_recheck_marks_an_out_of_scope_ref_terminal_when_it_merges() {
        let path = tmp_path("recheck-out-of-scope");
        let mut store = Queue::open(&path).unwrap();
        let mut queue = ReviewQueue::new(&mut store);
        let config = test_config();
        // The stored title and binding deliberately differ from the
        // shown PR's ("bump foo" / srcmd5), so the test pins that
        // terminal-marking keeps the stored values instead of
        // rewriting them from the shown PR.
        let stored_binding = ReviewBinding {
            source_repository: "home:alice/foo".to_string(),
            source_commit: Some("old-src".to_string()),
            target_repository: "devel:foo/foo".to_string(),
            target_commit: Some("old-target".to_string()),
        };
        queue.upsert(ReviewRecord::new(
            "obs:60",
            "default",
            "obs",
            "original title",
            "someone",
            Some(stored_binding.clone()),
        ));
        // The search still returns the ref, but it now targets an
        // excluded package, so it is out of scope. Its show says
        // merged: the re-check still marks it terminal instead of
        // leaving it open forever.
        let source = FakeSource::new(vec![summary(
            PullRequestRef::Obs(60),
            "bump gcc",
            "devel:gcc/gcc",
        )])
        .with_show(
            "obs:60",
            Ok(fake_pr(
                PullRequestRef::Obs(60),
                PullRequestStatus::Merged,
                "devel:gcc/gcc",
                None,
            )),
        );
        let report = discover_on(
            &source,
            PullRequestBackend::Obs,
            &test_instance(),
            &config,
            &[],
            &mut queue,
            &dry(),
        );
        assert_eq!(report.terminal_marked, 1);
        let record = queue.find("default", "obs:60").unwrap();
        assert_eq!(record.status, "terminal");
        // Terminal-marking keeps the stored title and binding; only
        // the status changes.
        assert_eq!(record.title, "original title");
        assert_eq!(record.binding, Some(stored_binding));
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn discover_on_leaves_a_still_open_out_of_scope_ref_untouched() {
        let path = tmp_path("recheck-out-of-scope-open");
        let mut store = Queue::open(&path).unwrap();
        let mut queue = ReviewQueue::new(&mut store);
        let config = test_config();
        queue.upsert(ReviewRecord::new(
            "obs:61",
            "default",
            "obs",
            "old title",
            "someone",
            None,
        ));
        // The search returns the ref out of scope and its show says
        // still open: the record is left untouched — its title and
        // binding are not refreshed, and it is not counted updated.
        let source = FakeSource::new(vec![summary(
            PullRequestRef::Obs(61),
            "bump gcc",
            "devel:gcc/gcc",
        )])
        .with_show(
            "obs:61",
            Ok(fake_pr(
                PullRequestRef::Obs(61),
                PullRequestStatus::Open,
                "devel:gcc/gcc",
                None,
            )),
        );
        let report = discover_on(
            &source,
            PullRequestBackend::Obs,
            &test_instance(),
            &config,
            &[],
            &mut queue,
            &dry(),
        );
        assert_eq!(report.terminal_marked, 0);
        assert_eq!(report.updated_records, 0);
        let record = queue.find("default", "obs:61").unwrap();
        assert_eq!(record.status, "open");
        assert_eq!(record.title, "old title");
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn discover_on_leaves_an_omitted_out_of_scope_ref_untouched() {
        let path = tmp_path("recheck-omitted-out-of-scope");
        let mut store = Queue::open(&path).unwrap();
        let mut queue = ReviewQueue::new(&mut store);
        let config = test_config();
        queue.upsert(ReviewRecord::new(
            "obs:62",
            "default",
            "obs",
            "old title",
            "someone",
            None,
        ));
        // The search omits the ref entirely and its show says still
        // open but targeting an excluded package: the record is
        // left untouched, not refreshed as if it were in scope.
        let source = FakeSource::new(vec![]).with_show(
            "obs:62",
            Ok(fake_pr(
                PullRequestRef::Obs(62),
                PullRequestStatus::Open,
                "devel:gcc/gcc",
                None,
            )),
        );
        let report = discover_on(
            &source,
            PullRequestBackend::Obs,
            &test_instance(),
            &config,
            &[],
            &mut queue,
            &dry(),
        );
        assert_eq!(report.terminal_marked, 0);
        assert_eq!(report.updated_records, 0);
        let record = queue.find("default", "obs:62").unwrap();
        assert_eq!(record.status, "open");
        assert_eq!(record.title, "old title");
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    // ---- Step 2: signal readers ----

    fn build_matrix(cells: Vec<(&str, &str, &str)>) -> BuildResults {
        BuildResults {
            state: None,
            results: cells
                .into_iter()
                .map(|(repository, arch, code)| BuildResult {
                    project: "home:alice".to_string(),
                    repository: repository.to_string(),
                    arch: arch.to_string(),
                    code: "published".to_string(),
                    state: "published".to_string(),
                    dirty: false,
                    details: None,
                    statuses: vec![PackageBuildStatus {
                        package: "foo".to_string(),
                        code: code.to_string(),
                        details: None,
                    }],
                })
                .collect(),
        }
    }

    fn signal_record(reference: &str, backend: &str) -> ReviewRecord {
        let mut record =
            ReviewRecord::new(reference, "default", backend, "bump foo", "someone", None);
        // The record lives on the test filing instance, so the
        // own-filing check can match it.
        record.instance_url = OBS_FILING_URL.to_string();
        record
    }

    fn obs_pr_with_reviews(reviews: Vec<ReviewOpinion>) -> PullRequest {
        let mut pr = fake_pr(
            PullRequestRef::Obs(123),
            PullRequestStatus::Open,
            "devel:foo/foo",
            None,
        );
        pr.reviews = reviews;
        pr
    }

    fn review_opinion(reviewer: &str, state: OpinionState) -> ReviewOpinion {
        ReviewOpinion {
            reviewer: reviewer.to_string(),
            team_id: None,
            group: None,
            event_id: None,
            state,
            comment: String::new(),
            when: None,
        }
    }

    /// The same opinion with a server timestamp: the approval the
    /// follow-up gate binds to the current head.
    fn review_opinion_at(reviewer: &str, state: OpinionState, when: &str) -> ReviewOpinion {
        let mut opinion = review_opinion(reviewer, state);
        opinion.when = Some(when.to_string());
        opinion
    }

    const BUMP_DIFF: &str = "diff --git a/foo.spec b/foo.spec\nindex 111..222 100644\n--- a/foo.spec\n+++ b/foo.spec\n@@ -1,4 +1,4 @@\n Name:           foo\n-Version:        1.0\n+Version:        1.1\n Release:        0\n %description\n Some text\ndiff --git a/foo.changes b/foo.changes\nindex 333..444 100644\n--- a/foo.changes\n+++ b/foo.changes\n@@ -1,3 +1,6 @@\n+-------------------------------------------------------------------\n+Tue Nov 24 2026 someone@example.com\n+\n+- Update to 1.1\n+\n -------------------------------------------------------------------\n Tue Nov 17 2026 someone@example.com\n";

    const PATCH_DIFF: &str = "diff --git a/foo.spec b/foo.spec\nindex 111..222 100644\n--- a/foo.spec\n+++ b/foo.spec\n@@ -1,5 +1,6 @@\n Name:           foo\n Version:        1.1\n Release:        0\n+Patch0:         fix-thing.patch\n %description\n Some text\ndiff --git a/fix-thing.patch b/fix-thing.patch\nnew file mode 100644\nindex 000..555\n--- /dev/null\n+++ b/fix-thing.patch\n@@ -0,0 +1,3 @@\n+--- a/foo.c\n++++ b/foo.c\n+@@ -1 +1 @@\n";

    const CVE_DIFF: &str = "diff --git a/foo.changes b/foo.changes\nindex 333..444 100644\n--- a/foo.changes\n+++ b/foo.changes\n@@ -1,3 +1,6 @@\n+-------------------------------------------------------------------\n+Tue Nov 24 2026 someone@example.com\n+\n+- Fix CVE-2026-12345: heap overflow\n+\n -------------------------------------------------------------------\n Tue Nov 17 2026 someone@example.com\n";

    // OBS plain-text diff (obs:1379722, trimmed): sectioned, bare
    // `---`/`+++`, no `diff --git`. The tarball change under
    // `other changes:` is not a package file, so README.md is not
    // in `files` and does not break the scope.
    const OBS_MODIFY_DIFF: &str = "changes files:\n--------------\n--- shadowsocks-v2ray-plugin.changes\n+++ shadowsocks-v2ray-plugin.changes\n@@ -1,0 +2,19 @@\n+Fri May 29 13:26:53 UTC 2026 - Hillwood Yang <hillwoodroc@gmail.com>\n+\n+- Update version to 5.49.0\n+  * Update v2ray-core to 5.49.0\n+  * Update vendor (boo#1260328 and CVE-2026-33186)\n+\n+-------------------------------------------------------------------\n+Thu Feb 12 12:51:31 UTC 2026 - Hillwood Yang <hillwood@opensuse.org>\n+\n+- Update version to 5.44.1\n\nold:\n----\n  v2ray-plugin-5.37.0.tar.gz\n\nnew:\n----\n  v2ray-plugin-5.49.0.tar.gz\n\nspec files:\n-----------\n--- shadowsocks-v2ray-plugin.spec\n+++ shadowsocks-v2ray-plugin.spec\n@@ -1,7 +1,7 @@\n #\n # spec file for package shadowsocks-v2ray-plugin\n #\n-# Copyright (c) 2025 SUSE LLC and contributors\n+# Copyright (c) 2026 SUSE LLC and contributors\n #\n # All modifications and additions to the file contributed by third parties\n # remain the property of their copyright owners, unless otherwise agreed\n@@ -27,7 +27,7 @@\n %define   import_path     %{provider_prefix}\n \n Name:           shadowsocks-v2ray-plugin\n-Version:        5.37.0\n+Version:        5.49.0\n Release:        0\n Summary:        SIP003 plugin for shadowsocks\n License:        MIT\n@@ -36,7 +36,9 @@\n Source0:        https://github.com/teddysun/v2ray-plugin/archive/v%{version}/%{repo}-%{version}.tar.gz\n Source1:        vendor.tar.gz\n BuildRequires:  fdupes\n+# BuildRequires:  golang-github-v2fly-v2ray-core >= 5.44.1\n BuildRequires:  golang-packaging\n+BuildRequires:  golang(API) >= 1.25\n AutoReqProv:    Off\n BuildRoot:      %{_tmppath}/%{name}-%{version}-build\n %{go_provides}\n\nother changes:\n--------------\n\n++++++ v2ray-plugin-5.37.0.tar.gz -> v2ray-plugin-5.49.0.tar.gz\n--- README.md\n+++ README.md\n@@ -2,7 +2,7 @@\n \n [![CircleCI](https://circleci.com/gh/shadowsocks/v2ray-plugin.svg?style=shield)](https://circleci.com/gh/shadowsocks/v2ray-plugin)\n [![Releases](https://img.shields.io/github/downloads/shadowsocks/v2ray-plugin/total.svg)](https://github.com/repo/releases)\n-[![Language: Go](https://img.shields.io/badge/go-1.20+-blue.svg)](https://github.com/repo/search?l=go)\n+[![Language: Go](https://img.shields.io/badge/go-1.25+-blue.svg)](https://github.com/repo/search?l=go)\n [![Go Report Card](https://goreportcard.com/badge/github.com/repo/report)](https://goreportcard.com/report/github.com/repo/report)\n\n++++++ vendor.tar.gz\n(207384 lines skipped)\n\nnew:\n----\n  _patchinfo\n\nother changes:\n--------------\n\n++++++ _patchinfo (new)\n--- _patchinfo\n+++ _patchinfo\n@@ -0,0 +1,20 @@\n+<patchinfo incident=\"19707\">\n+  <issue tracker=\"bnc\" id=\"1260328\">VUL-0: CVE-2026-33186: shadowsocks-v2ray-plugin: google.golang.org/grpc: authorization bypass due to improper validation of the HTTP/2 :path pseudo-header</issue>\n+  <issue tracker=\"cve\" id=\"2026-33186\"/>\n+  <packager>hillwood</packager>\n+  <rating>critical</rating>\n+  <category>security</category>\n+  <summary>Security update for shadowsocks-v2ray-plugin</summary>\n+  <description>This update for shadowsocks-v2ray-plugin fixes the following issues:\n+\n+- Update version to 5.49.0\n+  * Update v2ray-core to 5.49.0\n+  * Update vendor (boo#1260328 and CVE-2026-33186)\n+\n+- Update version to 5.44.1\n+  * Update v2ray-core to v5.44.1\n+\n+- Update version to 5.41.0\n+  * Update v2ray-core to v5.41.0\n+</description>\n+</patchinfo>\n";

    // OBS plain-text diff that is a pure version bump: only the
    // spec `Version:` and a new changelog entry.
    const OBS_BUMP_DIFF: &str = "changes files:\n--------------\n--- foo.changes\n+++ foo.changes\n@@ -1,0 +1,5 @@\n+-------------------------------------------------------------------\n+Tue Nov 24 2026 someone@example.com\n+\n+- Update to 1.1\n+\nspec files:\n-----------\n--- foo.spec\n+++ foo.spec\n@@ -1,4 +1,4 @@\n Name:           foo\n-Version:        1.0\n+Version:        1.1\n Release:        0\n";

    // OBS plain-text diff for a version bump whose tarball
    // changed too: the spec only bumps the version, but the
    // archive was never inspected, so it is not a bump-only
    // change.
    const TARBALL_BUMP_DIFF: &str = "changes files:\n--------------\n--- foo.changes\n+++ foo.changes\n@@ -1,0 +1,5 @@\n+-------------------------------------------------------------------\n+Tue Nov 24 2026 someone@example.com\n+\n+- Update to 1.1\n+\nspec files:\n-----------\n--- foo.spec\n+++ foo.spec\n@@ -1,4 +1,4 @@\n Name:           foo\n-Version:        1.0\n+Version:        1.1\n Release:        0\n\nother changes:\n--------------\n\n++++++ foo-1.0.tar.gz -> foo-1.1.tar.gz\n--- README.md\n+++ README.md\n@@ -1,1 +1,1 @@\n-old\n+new\n";

    // A version bump through a `%define version` macro.
    const VERSION_MACRO_DIFF: &str = "diff --git a/foo.spec b/foo.spec\nindex 111..222 100644\n--- a/foo.spec\n+++ b/foo.spec\n@@ -1,4 +1,4 @@\n Name:           foo\n-%define version 1.0\n+%define version 1.1\n Release:        0\n %description\n Some text\ndiff --git a/foo.changes b/foo.changes\nindex 333..444 100644\n--- a/foo.changes\n+++ b/foo.changes\n@@ -1,3 +1,6 @@\n+-------------------------------------------------------------------\n+Tue Nov 24 2026 someone@example.com\n+\n+- Update to 1.1\n+\n -------------------------------------------------------------------\n Tue Nov 17 2026 someone@example.com\n";

    // The same shape, but the macro is `foo_version`: not a
    // version definition.
    const FOO_VERSION_MACRO_DIFF: &str = "diff --git a/foo.spec b/foo.spec\nindex 111..222 100644\n--- a/foo.spec\n+++ b/foo.spec\n@@ -1,4 +1,4 @@\n Name:           foo\n-%define foo_version 1.0\n+%define foo_version 1.1\n Release:        0\n %description\n Some text\ndiff --git a/foo.changes b/foo.changes\nindex 333..444 100644\n--- a/foo.changes\n+++ b/foo.changes\n@@ -1,3 +1,6 @@\n+-------------------------------------------------------------------\n+Tue Nov 24 2026 someone@example.com\n+\n+- Update to 1.1\n+\n -------------------------------------------------------------------\n Tue Nov 17 2026 someone@example.com\n";

    // A version bump that moves the version into a macro: the
    // `Version:` tag becomes a reference and the define carries
    // the value. Still a bump; the new version is not the
    // literal reference.
    const MACRO_VERSION_TAG_DIFF: &str = "diff --git a/foo.spec b/foo.spec\nindex 111..222 100644\n--- a/foo.spec\n+++ b/foo.spec\n@@ -1,4 +1,4 @@\n Name:           foo\n-Version:        1.0\n+Version:        %{version}\n+%define version 1.1\n Release:        0\n %description\n Some text\ndiff --git a/foo.changes b/foo.changes\nindex 333..444 100644\n--- a/foo.changes\n+++ b/foo.changes\n@@ -1,3 +1,6 @@\n+-------------------------------------------------------------------\n+Tue Nov 24 2026 someone@example.com\n+\n+- Update to 1.1\n+\n -------------------------------------------------------------------\n Tue Nov 17 2026 someone@example.com\n";

    // A Release-only change: not a version bump.
    const RELEASE_ONLY_DIFF: &str = "diff --git a/foo.spec b/foo.spec\nindex 111..222 100644\n--- a/foo.spec\n+++ b/foo.spec\n@@ -1,4 +1,4 @@\n Name:           foo\n Version:        1.1\n-Release:        0\n+Release:        1\n %description\n Some text\ndiff --git a/foo.changes b/foo.changes\nindex 333..444 100644\n--- a/foo.changes\n+++ b/foo.changes\n@@ -1,3 +1,6 @@\n+-------------------------------------------------------------------\n+Tue Nov 24 2026 someone@example.com\n+\n+- Update to 1.1\n+\n -------------------------------------------------------------------\n Tue Nov 17 2026 someone@example.com\n";

    // OBS plain-text diff for a new package (obs:1274565, trimmed):
    // `++++++ new ... file:` markers, no `--- /dev/null`.
    const OBS_NEW_DIFF: &str = "changes files:\n--------------\n\n++++++ new changes file:\n--- python-pyproject-examples.changes\n+++ python-pyproject-examples.changes\n@@ -0,0 +1,9 @@\n+-------------------------------------------------------------------\n+Thu Feb 27 10:00:28 UTC 2025 - ecsos <ecsos@opensuse.org>\n+\n+- Add %{?sle15_python_module_pythons}\n+\n+-------------------------------------------------------------------\n+Fri Jul 26 07:14:39 UTC 2024 - Steve Kowalik <steven.kowalik@suse.com>\n+\n+- Initial release of 2023.6.30\n\nnew:\n----\n  pyproject_examples-2023.6.30.tar.gz\n  python-pyproject-examples.changes\n  python-pyproject-examples.spec\n\nspec files:\n-----------\n\n++++++ new spec file:\n--- python-pyproject-examples.spec\n+++ python-pyproject-examples.spec\n@@ -0,0 +1,61 @@\n+#\n+# spec file for package python-pyproject-examples\n+#\n+# Copyright (c) 2024 SUSE LLC\n+#\n+Name:           python-pyproject-examples\n+Version:        2023.6.30\n+Release:        0\n+Summary:        Example pyproject.toml configs for testing\n+License:        MIT\n";

    // OBS `other changes:` markers: a `.gem` is tarball contents
    // to skip; a `.txz` and a bare `.gz` are not in OBS's tardiff
    // list, so they are parsed as package files; a renamed patch
    // is a plain filediff, not a tardiff.
    const OBS_ARCHIVE_MARKERS_DIFF: &str = "other changes:\n--------------\n\n++++++ foo-1.0.gem\n--- data/foo.rb\n+++ data/foo.rb\n@@ -1 +1 @@\n-old\n+new\n\n++++++ bar-1.0.txz\n--- bar-1.0.txz\n+++ bar-1.0.txz\n@@ -1 +1 @@\n-old\n+new\n\n++++++ data.gz\n--- data.gz\n+++ data.gz\n@@ -1 +1 @@\n-old\n+new\n\n++++++ foo-1.0.patch -> foo-2.0.patch\n--- foo-1.0.patch\n+++ foo-2.0.patch\n@@ -1 +1 @@\n-old\n+new\n";

    // A spec-only `%description` bullet edit: not a version bump.
    // The `- ` bullet counts as a changelog line only inside a
    // `%changelog` section.
    const DESCRIPTION_BULLET_DIFF: &str = "diff --git a/foo.spec b/foo.spec\nindex 111..222 100644\n--- a/foo.spec\n+++ b/foo.spec\n@@ -1,4 +1,4 @@\n Name:           foo\n Version:        1.0\n %description\n-- old bullet\n+- new bullet\n";

    // A spec with an inline `%changelog` section: the version bump
    // plus a new changelog entry, in two hunks.
    const SPEC_CHANGELOG_DIFF: &str = "diff --git a/foo.spec b/foo.spec\nindex 111..222 100644\n--- a/foo.spec\n+++ b/foo.spec\n@@ -1,4 +1,4 @@\n Name:           foo\n-Version:        1.0\n+Version:        1.1\n Release:        0\n %description\n Some text\n@@ -10,3 +10,6 @@\n %changelog\n+* Tue Nov 24 2026 someone@example.com\n+\n+- Update to 1.1\n+\n -------------------------------------------------------------------\n Tue Nov 17 2026 someone@example.com\n";

    #[test]
    fn signal_snapshot_serde_roundtrip() {
        let snapshot = SignalSnapshot {
            read_at: "123".to_string(),
            freshness: "tok".to_string(),
            target_repository: "devel:foo/foo".to_string(),
            target_branch: None,
            build: BuildSignal {
                status: "all_green".to_string(),
                cells: vec![BuildCell {
                    repository: "openSUSE_Tumbleweed".to_string(),
                    arch: "x86_64".to_string(),
                    code: "succeeded".to_string(),
                    dirty: false,
                    repository_code: "published".to_string(),
                }],
                target_status: "all_green".to_string(),
                target_reason: None,
                reason: None,
            },
            review: ReviewSignal {
                state: "approved".to_string(),
                reviews: vec![ReviewEntry {
                    reviewer: "alice".to_string(),
                    state: "approved".to_string(),
                    when: None,
                    event_id: None,
                }],
                head_commit: Some("srcmd5".to_string()),
                reason: None,
            },
            diff: DiffSignal {
                files: vec!["foo.spec".to_string()],
                spec_changed: true,
                version_bump_only: true,
                tarball_changed: false,
                truncated: false,
                trivial_only: false,
                patches_changed: false,
                new_files: Vec::new(),
                changelog_changed: true,
                new_version: Some("1.1".to_string()),
                cve_ids: Vec::new(),
                reason: None,
            },
            author: AuthorSignal {
                author: "someone".to_string(),
                is_own_filing: Some(false),
                is_package_maintainer: None,
                first_time_submitter: None,
            },
            package: PackageSignal {
                package: "foo".to_string(),
                is_excluded: Some(false),
                is_core: None,
                is_security: Some(false),
                cve_ids: Vec::new(),
            },
            server: ServerSignal {
                status: "open".to_string(),
                draft: false,
                mergeable: None,
            },
            read_errors: Vec::new(),
        };
        let json = serde_json::to_string(&snapshot).unwrap();
        let back: SignalSnapshot = serde_json::from_str(&json).unwrap();
        assert_eq!(snapshot, back);
    }

    #[test]
    fn signal_snapshot_loads_without_newer_fields() {
        let old = r#"{"read_at": "1"}"#;
        let snapshot: SignalSnapshot = serde_json::from_str(old).unwrap();
        assert_eq!(snapshot.build.status, "unknown");
        assert_eq!(snapshot.review.state, "unknown");
        assert_eq!(snapshot.server.status, "unknown");
        assert!(snapshot.read_errors.is_empty());
    }

    #[test]
    fn signal_snapshot_old_bool_fields_load() {
        // A snapshot written before the signal bools became
        // `Option<bool>` carries plain `false`: it loads as
        // `Some(false)`, and a snapshot without the fields loads
        // them as unknown.
        let old = r#"{
            "read_at": "1",
            "author": {"author": "someone", "is_own_filing": false},
            "package": {"package": "foo", "is_excluded": false, "is_security": false}
        }"#;
        let snapshot: SignalSnapshot = serde_json::from_str(old).unwrap();
        assert_eq!(snapshot.author.is_own_filing, Some(false));
        assert_eq!(snapshot.package.is_excluded, Some(false));
        assert_eq!(snapshot.package.is_security, Some(false));
        assert_eq!(snapshot.author.is_package_maintainer, None);
        assert_eq!(snapshot.package.is_core, None);
    }

    #[test]
    fn review_state_changes_requested_dominates() {
        let pr = obs_pr_with_reviews(vec![
            review_opinion("alice", OpinionState::Approved),
            review_opinion("bob", OpinionState::ChangesRequested),
        ]);
        let signal = review_state(&pr);
        assert_eq!(signal.state, "changes_requested");
        assert_eq!(signal.reviews.len(), 2);
    }

    #[test]
    fn review_state_approved_and_asked_and_none() {
        let approved = obs_pr_with_reviews(vec![review_opinion("alice", OpinionState::Approved)]);
        assert_eq!(review_state(&approved).state, "approved");
        let asked = obs_pr_with_reviews(vec![review_opinion("alice", OpinionState::Asked)]);
        assert_eq!(review_state(&asked).state, "asked_pending");
        // An outstanding ask dominates a stale approval: the
        // approval predates the current head, the ask does not.
        let approved_and_asked = obs_pr_with_reviews(vec![
            review_opinion("alice", OpinionState::Approved),
            review_opinion("bob", OpinionState::Asked),
        ]);
        let signal = review_state(&approved_and_asked);
        assert_eq!(signal.state, "asked_pending");
        assert_eq!(signal.head_commit.as_deref(), Some("srcmd5"));
        let none = obs_pr_with_reviews(vec![]);
        assert_eq!(review_state(&none).state, "none");
    }

    #[test]
    fn review_state_carries_the_review_timestamp() {
        // The timestamp is the approval's event key component
        // alongside reviewer + head (and the review-event id
        // when one is recorded): dropping it would leave the
        // follow-up stage nothing to key the approval on.
        let mut opinion = review_opinion("alice", OpinionState::Approved);
        opinion.when = Some("2026-12-06T10:00:00Z".to_string());
        let pr = obs_pr_with_reviews(vec![opinion]);
        let signal = review_state(&pr);
        assert_eq!(
            signal.reviews[0].when.as_deref(),
            Some("2026-12-06T10:00:00Z")
        );
        // An opinion without a timestamp keeps None.
        let pr = obs_pr_with_reviews(vec![review_opinion("bob", OpinionState::Approved)]);
        assert_eq!(review_state(&pr).reviews[0].when, None);
    }

    #[test]
    fn review_state_carries_the_review_event_id() {
        // The Gitea review id rides the opinion into the entry;
        // an OBS opinion carries none.
        let mut opinion = review_opinion("alice", OpinionState::Approved);
        opinion.event_id = Some(987654);
        let pr = obs_pr_with_reviews(vec![opinion]);
        let signal = review_state(&pr);
        assert_eq!(signal.reviews[0].event_id, Some(987654));
        // An opinion without an event id keeps None.
        let pr = obs_pr_with_reviews(vec![review_opinion("bob", OpinionState::Approved)]);
        assert_eq!(review_state(&pr).reviews[0].event_id, None);
    }

    #[test]
    fn parse_diff_version_bump_only() {
        let diff = parse_diff(BUMP_DIFF);
        assert_eq!(diff.files, vec!["foo.spec", "foo.changes"]);
        assert!(diff.spec_changed);
        assert!(diff.version_bump_only);
        assert!(!diff.patches_changed);
        assert!(diff.new_files.is_empty());
        assert!(diff.changelog_changed);
        assert_eq!(diff.new_version.as_deref(), Some("1.1"));
        assert!(diff.cve_ids.is_empty());
    }

    #[test]
    fn parse_diff_trivial_only_changes_only() {
        let diff = parse_diff(
            "diff --git a/foo.changes b/foo.changes\nindex 333..444 100644\n--- a/foo.changes\n+++ b/foo.changes\n@@ -1,3 +1,6 @@\n+-------------------------------------------------------------------\n+Tue Nov 24 2026 someone@example.com\n+\n+- Fix a typo in the description.\n+\n -------------------------------------------------------------------\n Tue Nov 17 2026 someone@example.com\n",
        );
        assert_eq!(diff.files, vec!["foo.changes"]);
        assert!(diff.changelog_changed);
        assert!(diff.trivial_only);
        assert!(!diff.version_bump_only);
    }

    #[test]
    fn parse_diff_trivial_only_needs_changes_only() {
        // A spec touch, a named CVE, and a tarball change each
        // defeat trivial-only, even when the changelog changed.
        assert!(!parse_diff(PATCH_DIFF).trivial_only);
        assert!(!parse_diff(CVE_DIFF).trivial_only);
        assert!(!parse_diff(OBS_MODIFY_DIFF).trivial_only);
        assert!(!parse_diff(BUMP_DIFF).trivial_only);
        assert!(!parse_diff("").trivial_only);
    }

    #[test]
    fn parse_diff_trivial_only_needs_full_inspection() {
        // 10,001 changelog-only files hit the file cap: the diff
        // is truncated, so the uninspected tail may hold anything
        // and trivial-only must not fire.
        let mut text = String::new();
        for i in 0..MAX_DIFF_FILES + 1 {
            text.push_str(&format!(
                "diff --git a/f{i}.changes b/f{i}.changes\n--- a/f{i}.changes\n+++ b/f{i}.changes\n@@ -1,3 +1,6 @@\n+-------------------------------------------------------------------\n+Tue Nov 24 2026 someone@example.com\n+\n+- Fix a typo.\n"
            ));
        }
        let diff = parse_diff(&text);
        assert!(diff.truncated);
        assert!(!diff.trivial_only);
    }

    #[test]
    fn parse_diff_trivial_only_needs_added_lines() {
        // A deletion-only changelog diff is not wording/format:
        // it removes content. The CVE named only in a removed
        // line is never scanned, so the added-only arm is what
        // keeps it out of the trivial path.
        let deleted = parse_diff(
            "diff --git a/foo.changes b/foo.changes\nindex 333..444 100644\n--- a/foo.changes\n+++ b/foo.changes\n@@ -1,6 +1,3 @@\n -------------------------------------------------------------------\n Tue Nov 24 2026 someone@example.com\n \n-- Fix CVE-2026-12345: heap overflow\n--\n -------------------------------------------------------------------\n Tue Nov 17 2026 someone@example.com\n",
        );
        assert_eq!(deleted.files, vec!["foo.changes"]);
        assert!(deleted.changelog_changed);
        assert!(!deleted.trivial_only);
    }

    #[test]
    fn parse_diff_trivial_only_excludes_new_changes_file() {
        // A brand-new .changes file is new content, not a wording
        // tweak of existing entries.
        let diff = parse_diff(
            "diff --git a/foo.changes b/foo.changes\nnew file mode 100644\nindex 000..444\n--- /dev/null\n+++ b/foo.changes\n@@ -0,0 +1,6 @@\n+-------------------------------------------------------------------\n+Tue Nov 24 2026 someone@example.com\n+\n+- New package.\n+\n",
        );
        assert_eq!(diff.files, vec!["foo.changes"]);
        assert_eq!(diff.new_files, vec!["foo.changes"]);
        assert!(diff.changelog_changed);
        assert!(!diff.trivial_only);
    }

    #[test]
    fn parse_diff_spec_plus_patch_is_not_a_bump() {
        let diff = parse_diff(PATCH_DIFF);
        assert!(diff.spec_changed);
        assert!(!diff.version_bump_only);
        assert!(diff.patches_changed);
        assert_eq!(diff.new_files, vec!["fix-thing.patch"]);
    }

    #[test]
    fn parse_diff_changelog_names_cve() {
        let diff = parse_diff(CVE_DIFF);
        assert!(diff.changelog_changed);
        assert_eq!(diff.cve_ids, vec!["CVE-2026-12345"]);
        assert!(!diff.version_bump_only);
    }

    #[test]
    fn parse_diff_cve_ids_capped_at_total() {
        let mut text = String::from(
            "diff --git a/foo.changes b/foo.changes\n--- a/foo.changes\n+++ b/foo.changes\n@@ -1,3 +1,6 @@\n",
        );
        for i in 0..MAX_CVE_IDS + 1 {
            text.push_str(&format!("+- Fix CVE-2026-{}: heap overflow\n", 10_000 + i));
        }
        let diff = parse_diff(&text);
        assert_eq!(diff.cve_ids.len(), MAX_CVE_IDS);
        assert_eq!(diff.cve_ids.first().unwrap(), "CVE-2026-10000");
        assert_eq!(diff.cve_ids.last().unwrap(), "CVE-2026-10999");
    }

    #[test]
    fn parse_diff_obs_modify_format() {
        let diff = parse_diff(OBS_MODIFY_DIFF);
        assert_eq!(
            diff.files,
            vec![
                "shadowsocks-v2ray-plugin.changes",
                "shadowsocks-v2ray-plugin.spec",
                "_patchinfo",
            ]
        );
        assert!(diff.spec_changed);
        assert!(diff.changelog_changed);
        // The BuildRequires lines and the _patchinfo file make it
        // more than a bump.
        assert!(!diff.version_bump_only);
        // The tarball change is recorded, not silently skipped.
        assert!(diff.tarball_changed);
        assert_eq!(diff.new_version.as_deref(), Some("5.49.0"));
        assert_eq!(diff.cve_ids, vec!["CVE-2026-33186"]);
        // _patchinfo is a real package file under the second
        // `other changes:` section, not tarball contents.
        assert_eq!(diff.new_files, vec!["_patchinfo"]);
    }

    #[test]
    fn parse_diff_obs_bump_only() {
        let diff = parse_diff(OBS_BUMP_DIFF);
        assert_eq!(diff.files, vec!["foo.changes", "foo.spec"]);
        assert!(diff.spec_changed);
        assert!(diff.version_bump_only);
        assert!(diff.changelog_changed);
        assert_eq!(diff.new_version.as_deref(), Some("1.1"));
        assert!(diff.new_files.is_empty());
    }

    #[test]
    fn parse_diff_obs_new_package() {
        let diff = parse_diff(OBS_NEW_DIFF);
        assert_eq!(
            diff.files,
            vec![
                "python-pyproject-examples.changes",
                "python-pyproject-examples.spec",
            ]
        );
        assert_eq!(
            diff.new_files,
            vec![
                "python-pyproject-examples.changes",
                "python-pyproject-examples.spec",
            ]
        );
        assert!(diff.spec_changed);
        assert!(diff.changelog_changed);
        // A new package is not a version bump.
        assert!(!diff.version_bump_only);
        assert_eq!(diff.new_version.as_deref(), Some("2023.6.30"));
    }

    #[test]
    fn parse_diff_obs_archive_markers() {
        let diff = parse_diff(OBS_ARCHIVE_MARKERS_DIFF);
        // The gem's contents are tarball contents: skipped.
        // The .txz, the bare .gz, and the renamed patch are plain
        // filediffs: parsed.
        assert_eq!(
            diff.files,
            vec!["bar-1.0.txz", "data.gz", "foo-1.0.patch", "foo-2.0.patch"]
        );
        assert!(diff.patches_changed);
        assert!(!diff.version_bump_only);
    }

    #[test]
    fn parse_diff_description_bullet_is_not_a_bump() {
        let diff = parse_diff(DESCRIPTION_BULLET_DIFF);
        assert!(diff.spec_changed);
        assert!(!diff.version_bump_only);
    }

    #[test]
    fn parse_diff_spec_changelog_section_is_a_bump() {
        let diff = parse_diff(SPEC_CHANGELOG_DIFF);
        assert!(diff.spec_changed);
        assert!(diff.version_bump_only);
        assert_eq!(diff.new_version.as_deref(), Some("1.1"));
    }

    #[test]
    fn parse_diff_tarball_bump_is_not_bump_only() {
        // A version bump whose tarball changed is not a
        // bump-only change: the archive contents were never
        // inspected.
        let diff = parse_diff(TARBALL_BUMP_DIFF);
        assert_eq!(diff.files, vec!["foo.changes", "foo.spec"]);
        assert!(diff.spec_changed);
        assert!(diff.tarball_changed);
        assert!(!diff.version_bump_only);
        assert_eq!(diff.new_version.as_deref(), Some("1.1"));
    }

    #[test]
    fn parse_diff_version_macro_name_must_be_exact() {
        // `%define version` is a version definition; a macro
        // merely ending in `_version` is not.
        let diff = parse_diff(VERSION_MACRO_DIFF);
        assert!(diff.version_bump_only);
        let diff = parse_diff(FOO_VERSION_MACRO_DIFF);
        assert!(!diff.version_bump_only);
        // A Release-only change is not a version bump.
        let diff = parse_diff(RELEASE_ONLY_DIFF);
        assert!(!diff.version_bump_only);
    }

    #[test]
    fn parse_diff_macro_version_tag_has_no_literal_new_version() {
        // The `Version:` tag moved into a macro: still a bump, but
        // the new version is not the literal reference.
        let diff = parse_diff(MACRO_VERSION_TAG_DIFF);
        assert!(diff.version_bump_only);
        assert_eq!(diff.new_version, None);
    }

    #[test]
    fn parse_diff_scale_caps() {
        // A diff past the line cap stops, says so, and is never
        // called a bump.
        let mut big =
            String::from("diff --git a/foo.spec b/foo.spec\n--- a/foo.spec\n+++ b/foo.spec\n");
        for _ in 0..=MAX_DIFF_LINES {
            big.push_str(" context\n");
        }
        let diff = parse_diff(&big);
        assert!(diff.truncated);
        assert_eq!(
            diff.reason.as_deref(),
            Some("diff truncated at the parse cap; uninspected tail")
        );
        assert!(!diff.version_bump_only);
        // A diff past the file cap stops the same way.
        let mut many = String::new();
        for i in 0..=MAX_DIFF_FILES {
            many.push_str(&format!("diff --git a/f{i}.spec b/f{i}.spec\n"));
        }
        let diff = parse_diff(&many);
        assert!(diff.truncated);
        assert_eq!(
            diff.reason.as_deref(),
            Some("diff truncated at the parse cap; uninspected tail")
        );
    }

    #[test]
    fn version_line_strips_trailing_comment() {
        assert_eq!(
            version_line("Version:        1.1 # comment").as_deref(),
            Some("1.1")
        );
        assert_eq!(version_line("Version:        1.1").as_deref(), Some("1.1"));
        assert_eq!(version_line("Version:").as_deref(), None);
        // A macro reference is not a version on its own.
        assert_eq!(version_line("Version:        %{version}").as_deref(), None);
    }

    #[test]
    fn cve_ids_scan_retries_dash_suffix() {
        assert_eq!(
            cve_ids_in("Fix CVE-2026-12345-fixed and CVE-2026-99999"),
            vec!["CVE-2026-12345", "CVE-2026-99999"]
        );
    }

    #[test]
    fn cve_ids_scan_validates_and_dedups() {
        let found =
            cve_ids_in("Fix CVE-2026-12345 and cve-2026-12345, not CVE-123 or CVE-2026-12.");
        assert_eq!(found, vec!["CVE-2026-12345"]);
    }

    #[test]
    fn cve_ids_in_turkish_i_does_not_panic() {
        // A Turkish dotted capital I expands to two code points
        // under `to_lowercase`; a byte scan over the original
        // must never slice inside a multi-byte character.
        assert_eq!(
            cve_ids_in("Fix CVE-2026-12345 in İstanbul and CVE-2026-99999"),
            vec!["CVE-2026-12345", "CVE-2026-99999"]
        );
        assert_eq!(cve_ids_in("İCVE-2026-12345"), vec!["CVE-2026-12345"]);
        assert!(cve_ids_in("İstanbul").is_empty());
    }

    #[test]
    fn build_classify_all_green_any_failed_building_unknown() {
        fn cell(repository: &str, arch: &str, code: &str) -> BuildCell {
            BuildCell {
                repository: repository.to_string(),
                arch: arch.to_string(),
                code: code.to_string(),
                dirty: false,
                repository_code: "published".to_string(),
            }
        }
        // All green needs a settled clean cell for every required
        // combination: Tumbleweed and Leap 16, x86_64 and aarch64.
        assert_eq!(
            classify_build(&[
                cell("openSUSE_Tumbleweed", "x86_64", "succeeded"),
                cell("openSUSE_Tumbleweed", "aarch64", "succeeded"),
                cell("openSUSE_Leap_16.0", "x86_64", "succeeded"),
                cell("openSUSE_Leap_16.0", "aarch64", "succeeded"),
            ]),
            "all_green"
        );
        // Three of the four combos is unknown, not all green.
        assert_eq!(
            classify_build(&[
                cell("openSUSE_Tumbleweed", "x86_64", "succeeded"),
                cell("openSUSE_Tumbleweed", "aarch64", "succeeded"),
                cell("openSUSE_Leap_16.0", "x86_64", "succeeded"),
            ]),
            "unknown"
        );
        // Tumbleweed green alone is unknown, not all green.
        assert_eq!(
            classify_build(&[cell("openSUSE_Tumbleweed", "x86_64", "succeeded")]),
            "unknown"
        );
        assert_eq!(
            classify_build(&[
                cell("openSUSE_Tumbleweed", "x86_64", "succeeded"),
                cell("openSUSE_Leap_16.0", "x86_64", "succeeded"),
                cell("openSUSE_Tumbleweed", "aarch64", "failed"),
            ]),
            "any_failed"
        );
        assert_eq!(
            classify_build(&[cell("openSUSE_Tumbleweed", "x86_64", "building")]),
            "building"
        );
        // The in-progress set mirrors geectl's waiting set: a
        // scheduling cell (still carrying the previous build's
        // statuses) and a finished cell (built, not yet published)
        // are a build in flight, not no evidence.
        assert_eq!(
            classify_build(&[cell("openSUSE_Tumbleweed", "x86_64", "scheduling")]),
            "building"
        );
        assert_eq!(
            classify_build(&[cell("openSUSE_Tumbleweed", "x86_64", "finished")]),
            "building"
        );
        // "finishing" is not an OBS code: it appears in no
        // authoritative enumeration (geectl's waiting set, hygiene's),
        // so it earns no signal.
        assert_eq!(
            classify_build(&[cell("openSUSE_Tumbleweed", "x86_64", "finishing")]),
            "unknown"
        );
        assert_eq!(classify_build(&[]), "unknown");
        assert_eq!(
            classify_build(&[cell("openSUSE_Tumbleweed", "x86_64", "disabled")]),
            "unknown"
        );
        // A dirty cell earns no green credit, even when the
        // package built: the result it reports is stale.
        assert_eq!(
            classify_build(&[
                cell("openSUSE_Tumbleweed", "x86_64", "succeeded"),
                cell("openSUSE_Tumbleweed", "aarch64", "succeeded"),
                cell("openSUSE_Leap_16.0", "x86_64", "succeeded"),
                BuildCell {
                    repository: "openSUSE_Leap_16.0".to_string(),
                    arch: "aarch64".to_string(),
                    code: "succeeded".to_string(),
                    dirty: true,
                    repository_code: "published".to_string(),
                },
            ]),
            "unknown"
        );
        // A broken repository earns no green credit either.
        assert_eq!(
            classify_build(&[
                cell("openSUSE_Tumbleweed", "x86_64", "succeeded"),
                cell("openSUSE_Tumbleweed", "aarch64", "succeeded"),
                cell("openSUSE_Leap_16.0", "x86_64", "succeeded"),
                BuildCell {
                    repository: "openSUSE_Leap_16.0".to_string(),
                    arch: "aarch64".to_string(),
                    code: "succeeded".to_string(),
                    dirty: false,
                    repository_code: "broken".to_string(),
                },
            ]),
            "unknown"
        );
    }

    #[test]
    fn signal_repo_matching() {
        assert!(is_signal_repo("openSUSE_Tumbleweed"));
        assert!(is_signal_repo("openSUSE_Leap_16.0"));
        assert!(is_signal_repo("openSUSE_Leap_16.1"));
        assert!(!is_signal_repo("openSUSE_Leap_15.6"));
        assert!(!is_signal_repo("SLE_15_SP6"));
        assert!(!is_signal_repo("openSUSE_Factory"));
        // A staging repository whose name merely starts with a
        // signal repo's name earns no green credit.
        assert!(!is_signal_repo("openSUSE_Tumbleweed_staging"));
        assert!(!is_signal_repo("openSUSE_Leap_16.0_staging"));
    }

    #[test]
    fn build_status_for_filters_to_signal_repos_and_arches() {
        let matrix = build_matrix(vec![
            ("openSUSE_Tumbleweed", "x86_64", "succeeded"),
            ("openSUSE_Tumbleweed", "aarch64", "succeeded"),
            ("openSUSE_Leap_16.0", "x86_64", "succeeded"),
            ("openSUSE_Leap_16.0", "aarch64", "succeeded"),
            ("openSUSE_Leap_15.6", "x86_64", "failed"),
            ("openSUSE_Tumbleweed", "ppc64le", "failed"),
        ]);
        let source = FakeSource::new(vec![]).with_build("home:alice", "foo", Ok(matrix));
        let (status, cells) = build_status_for(&source, "home:alice", "foo").unwrap();
        assert_eq!(status, "all_green");
        // The Leap 15.6 failure and the ppc64le failure are outside
        // the signal's repos/arches, so they do not count.
        assert_eq!(cells.len(), 4);
    }

    #[test]
    fn read_signals_obs_record() {
        let green = build_matrix(vec![
            ("openSUSE_Tumbleweed", "x86_64", "succeeded"),
            ("openSUSE_Tumbleweed", "aarch64", "succeeded"),
            ("openSUSE_Leap_16.0", "x86_64", "succeeded"),
            ("openSUSE_Leap_16.0", "aarch64", "succeeded"),
        ]);
        let source = FakeSource::new(vec![])
            .with_show(
                "obs:123",
                Ok(obs_pr_with_reviews(vec![review_opinion(
                    "alice",
                    OpinionState::Approved,
                )])),
            )
            .with_obs_request(123, Ok(obs_request_single_submit(123)))
            .with_diff("obs:123", Ok(BUMP_DIFF.to_string()))
            .with_build("home:alice", "foo", Ok(green))
            .with_build(
                "devel:foo",
                "foo",
                Ok(build_matrix(vec![
                    ("openSUSE_Tumbleweed", "x86_64", "succeeded"),
                    ("openSUSE_Tumbleweed", "aarch64", "succeeded"),
                    ("openSUSE_Leap_16.0", "x86_64", "succeeded"),
                    ("openSUSE_Leap_16.0", "aarch64", "succeeded"),
                ])),
            )
            .with_maintainers("devel:foo", "foo", Ok(vec![named_role("someone")]));
        let record = signal_record("obs:123", "obs");
        let snapshot = read_signals(
            &source,
            &record,
            &test_config(),
            &[OwnFiling::Obs {
                filing_url: OBS_FILING_URL.to_string(),
                id: 123,
            }],
            "test-token",
        );
        assert!(snapshot.read_errors.is_empty());
        assert_eq!(snapshot.build.status, "all_green");
        assert_eq!(snapshot.build.target_status, "all_green");
        assert_eq!(snapshot.review.state, "approved");
        assert!(snapshot.diff.version_bump_only);
        assert_eq!(snapshot.diff.new_version.as_deref(), Some("1.1"));
        assert_eq!(snapshot.author.is_own_filing, Some(true));
        assert_eq!(snapshot.author.is_package_maintainer, Some(true));
        assert_eq!(snapshot.author.first_time_submitter, None);
        assert_eq!(snapshot.package.package, "foo");
        assert_eq!(snapshot.package.is_excluded, Some(false));
        assert_eq!(snapshot.package.is_security, Some(false));
        assert_eq!(snapshot.server.status, "open");
    }

    fn named_role(name: &str) -> NamedRole {
        NamedRole {
            name: name.to_string(),
            role: "maintainer".to_string(),
            email: None,
            realname: None,
        }
    }

    #[test]
    fn read_signals_maintainer_check() {
        // The author is a maintainer of the target package.
        let maintainer = FakeSource::new(vec![])
            .with_show("obs:123", Ok(obs_pr_with_reviews(vec![])))
            .with_obs_request(123, Ok(obs_request_single_submit(123)))
            .with_diff("obs:123", Ok(BUMP_DIFF.to_string()))
            .with_build(
                "home:alice",
                "foo",
                Ok(build_matrix(vec![(
                    "openSUSE_Tumbleweed",
                    "x86_64",
                    "succeeded",
                )])),
            )
            .with_build(
                "devel:foo",
                "foo",
                Ok(build_matrix(vec![(
                    "openSUSE_Tumbleweed",
                    "x86_64",
                    "succeeded",
                )])),
            )
            .with_maintainers("devel:foo", "foo", Ok(vec![named_role("someone")]));
        let record = signal_record("obs:123", "obs");
        let snapshot = read_signals(&maintainer, &record, &test_config(), &[], "test-token");
        assert_eq!(snapshot.author.is_package_maintainer, Some(true));
        // The author matches no name, but the list is non-empty:
        // a group in the list could hold them, so it is unknown,
        // not a false claim of non-maintainership.
        let not_maintainer = FakeSource::new(vec![])
            .with_show("obs:123", Ok(obs_pr_with_reviews(vec![])))
            .with_obs_request(123, Ok(obs_request_single_submit(123)))
            .with_diff("obs:123", Ok(BUMP_DIFF.to_string()))
            .with_build(
                "home:alice",
                "foo",
                Ok(build_matrix(vec![(
                    "openSUSE_Tumbleweed",
                    "x86_64",
                    "succeeded",
                )])),
            )
            .with_build(
                "devel:foo",
                "foo",
                Ok(build_matrix(vec![(
                    "openSUSE_Tumbleweed",
                    "x86_64",
                    "succeeded",
                )])),
            )
            .with_maintainers("devel:foo", "foo", Ok(vec![named_role("alice")]));
        let snapshot = read_signals(&not_maintainer, &record, &test_config(), &[], "test-token");
        assert_eq!(snapshot.author.is_package_maintainer, None);
        // An empty maintainers list proves there is no maintainer.
        let nobody = FakeSource::new(vec![])
            .with_show("obs:123", Ok(obs_pr_with_reviews(vec![])))
            .with_obs_request(123, Ok(obs_request_single_submit(123)))
            .with_diff("obs:123", Ok(BUMP_DIFF.to_string()))
            .with_build(
                "home:alice",
                "foo",
                Ok(build_matrix(vec![(
                    "openSUSE_Tumbleweed",
                    "x86_64",
                    "succeeded",
                )])),
            )
            .with_build(
                "devel:foo",
                "foo",
                Ok(build_matrix(vec![(
                    "openSUSE_Tumbleweed",
                    "x86_64",
                    "succeeded",
                )])),
            )
            .with_maintainers("devel:foo", "foo", Ok(vec![]));
        let snapshot = read_signals(&nobody, &record, &test_config(), &[], "test-token");
        assert_eq!(snapshot.author.is_package_maintainer, Some(false));
        // A failed maintainers read is unknown, never a false claim.
        let failed = FakeSource::new(vec![])
            .with_show("obs:123", Ok(obs_pr_with_reviews(vec![])))
            .with_obs_request(123, Ok(obs_request_single_submit(123)))
            .with_diff("obs:123", Ok(BUMP_DIFF.to_string()))
            .with_build(
                "home:alice",
                "foo",
                Ok(build_matrix(vec![(
                    "openSUSE_Tumbleweed",
                    "x86_64",
                    "succeeded",
                )])),
            )
            .with_build(
                "devel:foo",
                "foo",
                Ok(build_matrix(vec![(
                    "openSUSE_Tumbleweed",
                    "x86_64",
                    "succeeded",
                )])),
            )
            .with_maintainers("devel:foo", "foo", Err(err(ErrorKind::ServerError, "boom")));
        let snapshot = read_signals(&failed, &record, &test_config(), &[], "test-token");
        assert_eq!(snapshot.author.is_package_maintainer, None);
        assert!(snapshot
            .read_errors
            .iter()
            .any(|e| e.starts_with("maintainers: ")));
    }

    #[test]
    fn read_signals_excluded_package_and_cve() {
        let source = FakeSource::new(vec![])
            .with_obs_request(124, Ok(obs_request_single_submit(124)))
            .with_show(
                "obs:124",
                Ok({
                    let mut pr = fake_pr(
                        PullRequestRef::Obs(124),
                        PullRequestStatus::Open,
                        "devel:gcc/gcc",
                        None,
                    );
                    pr.title = "Fix CVE-2026-99999 in gcc".to_string();
                    pr
                }),
            )
            .with_diff("obs:124", Ok(CVE_DIFF.to_string()))
            .with_maintainers("devel:gcc", "gcc", Ok(vec![]));
        let record = signal_record("obs:124", "obs");
        let snapshot = read_signals(&source, &record, &test_config(), &[], "test-token");
        assert_eq!(snapshot.package.is_excluded, Some(true));
        assert_eq!(snapshot.package.is_security, Some(true));
        assert_eq!(snapshot.author.is_package_maintainer, Some(false));
        assert_eq!(
            snapshot.package.cve_ids,
            vec!["CVE-2026-12345", "CVE-2026-99999"]
        );
        // No build answers: the build reads unknown, never green.
        assert_eq!(snapshot.build.status, "unknown");
        assert!(!snapshot.read_errors.is_empty());
    }

    #[test]
    fn read_signals_merged_cve_ids_capped_at_total() {
        // 600 distinct CVEs in each of the diff, the title, and
        // the description: 1800 distinct ids, capped at 1000.
        let mut diff = String::from(
            "diff --git a/foo.changes b/foo.changes\n--- a/foo.changes\n+++ b/foo.changes\n@@ -1,3 +1,6 @@\n",
        );
        for i in 0..600 {
            diff.push_str(&format!("+- Fix CVE-2026-{}: heap overflow\n", 20_000 + i));
        }
        let title = (0..600)
            .map(|i| format!("CVE-2026-{}", 30_000 + i))
            .collect::<Vec<_>>()
            .join(" ");
        let description = (0..600)
            .map(|i| format!("CVE-2026-{}", 40_000 + i))
            .collect::<Vec<_>>()
            .join(" ");
        let source = FakeSource::new(vec![])
            .with_obs_request(124, Ok(obs_request_single_submit(124)))
            .with_show(
                "obs:124",
                Ok({
                    let mut pr = fake_pr(
                        PullRequestRef::Obs(124),
                        PullRequestStatus::Open,
                        "devel:foo/foo",
                        None,
                    );
                    pr.title = title;
                    pr.description = description;
                    pr
                }),
            )
            .with_diff("obs:124", Ok(diff))
            .with_maintainers("devel:foo", "foo", Ok(vec![]));
        let record = signal_record("obs:124", "obs");
        let snapshot = read_signals(&source, &record, &test_config(), &[], "test-token");
        assert_eq!(snapshot.package.cve_ids.len(), MAX_CVE_IDS);
        assert_eq!(snapshot.package.cve_ids.first().unwrap(), "CVE-2026-20000");
        assert_eq!(snapshot.package.cve_ids.last().unwrap(), "CVE-2026-30399");
    }

    #[test]
    fn read_signals_show_failure_is_unknown() {
        let source =
            FakeSource::new(vec![]).with_show("obs:125", Err(err(ErrorKind::ServerError, "boom")));
        let record = signal_record("obs:125", "obs");
        let snapshot = read_signals(&source, &record, &test_config(), &[], "test-token");
        assert_eq!(snapshot.build.status, "unknown");
        assert_eq!(snapshot.review.state, "unknown");
        assert_eq!(snapshot.server.status, "unknown");
        assert_eq!(snapshot.author.is_own_filing, None);
        assert_eq!(snapshot.author.is_package_maintainer, None);
        assert_eq!(snapshot.package.is_excluded, None);
        assert_eq!(snapshot.package.is_security, None);
        assert!(!snapshot.read_errors.is_empty());
    }

    #[test]
    fn read_signals_gitea_build_is_unknown_not_green() {
        let source = FakeSource::new(vec![])
            .with_show(
                "gitea:alice/foo#7",
                Ok({
                    let mut pr = fake_pr(
                        PullRequestRef::Gitea {
                            owner: "alice".to_string(),
                            repo: "foo".to_string(),
                            number: 7,
                        },
                        PullRequestStatus::Open,
                        "alice/foo",
                        Some("main"),
                    );
                    pr.author = "alice".to_string();
                    pr
                }),
            )
            .with_diff("gitea:alice/foo#7", Ok(BUMP_DIFF.to_string()));
        let record = signal_record("gitea:alice/foo#7", "gitea");
        let snapshot = read_signals(&source, &record, &test_config(), &[], "test-token");
        assert_eq!(snapshot.build.status, "unknown");
        assert!(snapshot.build.reason.is_some());
        assert!(snapshot.diff.version_bump_only);
        // The Gitea "not built" is expected, not a failed read, so
        // no read error is recorded for it.
        assert!(snapshot.read_errors.is_empty());
        assert_eq!(snapshot.author.is_package_maintainer, None);
    }

    #[test]
    fn read_signals_multi_action_obs_fails_closed() {
        // A request with a clean first submit action and a
        // second add_role action is unknown, never classified
        // from the first action's endpoints.
        let source = FakeSource::new(vec![])
            .with_show("obs:123", Ok(obs_pr_with_reviews(vec![])))
            .with_obs_request(123, Ok(obs_request_multi_action(123)))
            .with_diff("obs:123", Ok(BUMP_DIFF.to_string()));
        let record = signal_record("obs:123", "obs");
        let snapshot = read_signals(&source, &record, &test_config(), &[], "test-token");
        assert_eq!(snapshot.build.status, "unknown");
        assert_eq!(snapshot.review.state, "unknown");
        assert_eq!(snapshot.server.status, "unknown");
        assert!(snapshot
            .read_errors
            .iter()
            .any(|e| e.contains("2 action(s) (submit, add_role)")));
    }

    #[test]
    fn set_signal_snapshot_updates_only_snapshot() {
        let path = tmp_path("snapshot");
        let live_run = live();
        let mut store = Queue::open(&path).unwrap();
        let mut queue = ReviewQueue::new(&mut store);
        queue.upsert(ReviewRecord::new(
            "obs:123", "default", "obs", "bump foo", "someone", None,
        ));
        let snapshot = serde_json::to_value(SignalSnapshot::unknown(vec![])).unwrap();
        assert!(queue.set_signal_snapshot("default", "obs:123", snapshot));
        let record = queue.find("default", "obs:123").unwrap();
        assert!(record.signal_snapshot.is_some());
        assert_eq!(record.status, "open");
        assert_eq!(record.tier, "");
        assert!(!queue.set_signal_snapshot("default", "obs:999", serde_json::Value::Null));
        queue.save(&live_run).unwrap();
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn refresh_on_skips_terminal_records() {
        let source = FakeSource::new(vec![]).with_show("obs:123", Ok(obs_pr_with_reviews(vec![])));
        let path = tmp_path("refresh-skip");
        let live_run = live();
        let mut store = Queue::open(&path).unwrap();
        let mut queue = ReviewQueue::new(&mut store);
        queue.upsert(ReviewRecord::new(
            "obs:123", "default", "obs", "bump foo", "someone", None,
        ));
        queue.mark_terminal("default", "obs:123");
        let report = refresh_on(
            &source,
            PullRequestBackend::Obs,
            &test_instance(),
            &test_config(),
            &[],
            "test-token",
            &mut queue,
            &live_run,
            1000,
        );
        assert_eq!(report.refreshed, 0);
        let record = queue.find("default", "obs:123").unwrap();
        assert!(record.signal_snapshot.is_none());
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn refresh_on_records_snapshot_and_failed_reads() {
        let source = FakeSource::new(vec![])
            .with_show(
                "obs:123",
                Ok(obs_pr_with_reviews(vec![review_opinion(
                    "alice",
                    OpinionState::Approved,
                )])),
            )
            .with_obs_request(123, Ok(obs_request_single_submit(123)))
            .with_diff("obs:123", Ok(BUMP_DIFF.to_string()))
            .with_build(
                "home:alice",
                "foo",
                Ok(build_matrix(vec![
                    ("openSUSE_Tumbleweed", "x86_64", "succeeded"),
                    ("openSUSE_Tumbleweed", "aarch64", "succeeded"),
                    ("openSUSE_Leap_16.0", "x86_64", "succeeded"),
                    ("openSUSE_Leap_16.0", "aarch64", "succeeded"),
                ])),
            )
            .with_build(
                "devel:foo",
                "foo",
                Ok(build_matrix(vec![
                    ("openSUSE_Tumbleweed", "x86_64", "succeeded"),
                    ("openSUSE_Tumbleweed", "aarch64", "succeeded"),
                    ("openSUSE_Leap_16.0", "x86_64", "succeeded"),
                    ("openSUSE_Leap_16.0", "aarch64", "succeeded"),
                ])),
            )
            .with_maintainers("devel:foo", "foo", Ok(vec![named_role("someone")]));
        let path = tmp_path("refresh-ok");
        let live_run = live();
        let mut store = Queue::open(&path).unwrap();
        let mut queue = ReviewQueue::new(&mut store);
        queue.upsert(ReviewRecord::new(
            "obs:123", "default", "obs", "bump foo", "someone", None,
        ));
        let report = refresh_on(
            &source,
            PullRequestBackend::Obs,
            &test_instance(),
            &test_config(),
            &[],
            "test-token",
            &mut queue,
            &live_run,
            1000,
        );
        assert_eq!(report.refreshed, 1);
        assert_eq!(report.failed, 0);
        let record = queue.find("default", "obs:123").unwrap();
        let snapshot: SignalSnapshot =
            serde_json::from_value(record.signal_snapshot.clone().unwrap()).unwrap();
        assert_eq!(snapshot.build.status, "all_green");
        assert_eq!(snapshot.review.state, "approved");
        assert!(snapshot.diff.version_bump_only);
        assert_eq!(snapshot.freshness, "test-token");
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    /// A source serving the full successful signal read for
    /// obs:123, as `read_signals_obs_record` builds it: the OBS
    /// request is freshcrab's own filing (id 123 on the filing
    /// URL), so the snapshot marks the author as own.
    fn own_filing_source() -> FakeSource {
        let green = build_matrix(vec![
            ("openSUSE_Tumbleweed", "x86_64", "succeeded"),
            ("openSUSE_Tumbleweed", "aarch64", "succeeded"),
            ("openSUSE_Leap_16.0", "x86_64", "succeeded"),
            ("openSUSE_Leap_16.0", "aarch64", "succeeded"),
        ]);
        FakeSource::new(vec![])
            .with_show(
                "obs:123",
                Ok(obs_pr_with_reviews(vec![review_opinion(
                    "alice",
                    OpinionState::Approved,
                )])),
            )
            .with_obs_request(123, Ok(obs_request_single_submit(123)))
            .with_diff("obs:123", Ok(BUMP_DIFF.to_string()))
            .with_build("home:alice", "foo", Ok(green))
            .with_build(
                "devel:foo",
                "foo",
                Ok(build_matrix(vec![
                    ("openSUSE_Tumbleweed", "x86_64", "succeeded"),
                    ("openSUSE_Tumbleweed", "aarch64", "succeeded"),
                    ("openSUSE_Leap_16.0", "x86_64", "succeeded"),
                    ("openSUSE_Leap_16.0", "aarch64", "succeeded"),
                ])),
            )
            .with_maintainers("devel:foo", "foo", Ok(vec![named_role("someone")]))
    }

    #[test]
    fn refresh_on_marks_an_own_filing_self_filed() {
        let source = own_filing_source();
        let path = tmp_path("refresh-own");
        let live_run = live();
        let mut store = Queue::open(&path).unwrap();
        let mut queue = ReviewQueue::new(&mut store);
        queue.upsert(ReviewRecord::new(
            "obs:123", "default", "obs", "bump foo", "someone", None,
        ));
        let report = refresh_on(
            &source,
            PullRequestBackend::Obs,
            &test_instance(),
            &test_config(),
            &[OwnFiling::Obs {
                filing_url: OBS_FILING_URL.to_string(),
                id: 123,
            }],
            "test-token",
            &mut queue,
            &live_run,
            1000,
        );
        assert_eq!(report.refreshed, 1);
        let record = queue.find("default", "obs:123").unwrap();
        // The server-confirmed own filing starts the 24h cooldown
        // at the refresh time.
        assert!(record.self_filed);
        assert_eq!(record.cooldown_until.as_deref(), Some("87400"));
        queue.save(&live_run).unwrap();
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn refresh_on_does_not_rearm_the_self_filed_cooldown() {
        let source = own_filing_source();
        let path = tmp_path("refresh-own-rearm");
        let live_run = live();
        let mut store = Queue::open(&path).unwrap();
        let mut queue = ReviewQueue::new(&mut store);
        queue.upsert(ReviewRecord::new(
            "obs:123", "default", "obs", "bump foo", "someone", None,
        ));
        // Already self-filed at 1000: the cooldown runs to 87400.
        assert!(queue.record_self_filed("default", "obs:123", 1000, &live_run));
        queue.save(&live_run).unwrap();
        let report = refresh_on(
            &source,
            PullRequestBackend::Obs,
            &test_instance(),
            &test_config(),
            &[OwnFiling::Obs {
                filing_url: OBS_FILING_URL.to_string(),
                id: 123,
            }],
            "test-token",
            &mut queue,
            &live_run,
            2000,
        );
        assert_eq!(report.refreshed, 1);
        let record = queue.find("default", "obs:123").unwrap();
        // A second refresh of the same own filing does not move
        // the cooldown: re-arming every run would make it never
        // expire.
        assert!(record.self_filed);
        assert_eq!(record.cooldown_until.as_deref(), Some("87400"));
        queue.save(&live_run).unwrap();
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn refresh_on_leaves_a_third_party_filing_unmarked() {
        let source = own_filing_source();
        let path = tmp_path("refresh-third-party");
        let live_run = live();
        let mut store = Queue::open(&path).unwrap();
        let mut queue = ReviewQueue::new(&mut store);
        queue.upsert(ReviewRecord::new(
            "obs:123", "default", "obs", "bump foo", "someone", None,
        ));
        // No own SR ids: the same server read is a third-party
        // filing, so no cooldown starts.
        let report = refresh_on(
            &source,
            PullRequestBackend::Obs,
            &test_instance(),
            &test_config(),
            &[],
            "test-token",
            &mut queue,
            &live_run,
            1000,
        );
        assert_eq!(report.refreshed, 1);
        let record = queue.find("default", "obs:123").unwrap();
        assert!(!record.self_filed);
        assert_eq!(record.cooldown_until, None);
        queue.save(&live_run).unwrap();
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn refresh_on_skips_retargeted_out_of_scope() {
        // The record's snapshot targets devel:foo/foo, but the
        // server now shows the request retargeted to
        // home:alice/foo, which the qualified watch list does
        // not cover: the fresh snapshot is not stored and the
        // run counts it as skipped, not refreshed.
        let mut config = test_config();
        config.packages = vec!["devel:foo/foo".to_string()];
        let retargeted = {
            let mut pr = obs_pr_with_reviews(vec![]);
            pr.target.repository = "home:alice/foo".to_string();
            pr
        };
        let source = FakeSource::new(vec![])
            .with_show("obs:123", Ok(retargeted))
            .with_obs_request(123, Ok(obs_request_single_submit(123)))
            .with_diff("obs:123", Ok(BUMP_DIFF.to_string()));
        let path = tmp_path("refresh-retarget");
        let live_run = live();
        let mut store = Queue::open(&path).unwrap();
        let mut queue = ReviewQueue::new(&mut store);
        queue.upsert(ReviewRecord::new(
            "obs:123", "default", "obs", "bump foo", "someone", None,
        ));
        queue.set_signal_snapshot(
            "default",
            "obs:123",
            serde_json::to_value(base_snapshot()).unwrap(),
        );
        queue.save(&live_run).unwrap();
        let report = refresh_on(
            &source,
            PullRequestBackend::Obs,
            &test_instance(),
            &config,
            &[],
            "test-token",
            &mut queue,
            &live_run,
            1000,
        );
        assert_eq!(report.refreshed, 0);
        assert_eq!(report.skipped_out_of_scope, 1);
        // The stored snapshot is the old one, not the
        // retargeted read.
        let record = queue.find("default", "obs:123").unwrap();
        let snapshot: SignalSnapshot =
            serde_json::from_value(record.signal_snapshot.clone().unwrap()).unwrap();
        assert_eq!(snapshot.freshness, "");
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    // Step 3: ruleset and evaluator.

    /// A clean all-green version-bump snapshot: the baseline every
    /// classify test mutates.
    fn base_snapshot() -> SignalSnapshot {
        SignalSnapshot {
            read_at: "0".to_string(),
            freshness: String::new(),
            target_repository: "devel:foo/foo".to_string(),
            target_branch: None,
            build: BuildSignal {
                status: "all_green".to_string(),
                cells: Vec::new(),
                target_status: "all_green".to_string(),
                target_reason: None,
                reason: None,
            },
            review: ReviewSignal {
                state: "none".to_string(),
                reviews: Vec::new(),
                head_commit: Some("srcmd5".to_string()),
                reason: None,
            },
            diff: DiffSignal {
                files: vec!["foo.spec".to_string(), "foo.changes".to_string()],
                spec_changed: true,
                version_bump_only: true,
                tarball_changed: false,
                truncated: false,
                trivial_only: false,
                patches_changed: false,
                new_files: Vec::new(),
                changelog_changed: true,
                new_version: Some("2.0".to_string()),
                cve_ids: Vec::new(),
                reason: None,
            },
            author: AuthorSignal {
                author: "someone".to_string(),
                is_own_filing: Some(false),
                is_package_maintainer: Some(true),
                first_time_submitter: None,
            },
            package: PackageSignal {
                package: "foo".to_string(),
                is_excluded: Some(false),
                is_core: None,
                is_security: Some(false),
                cve_ids: Vec::new(),
            },
            server: ServerSignal {
                status: "open".to_string(),
                draft: false,
                mergeable: None,
            },
            read_errors: Vec::new(),
        }
    }

    fn shipped_ruleset() -> Ruleset {
        // The test runs with the crate root as the working
        // directory, like `repo_config_loads`.
        Ruleset::load("review_ruleset.json").unwrap()
    }

    #[test]
    fn ruleset_load_rejects_bad_files() {
        // No version.
        assert!(Ruleset::load_text(r#"{"rules": []}"#).is_err());
        // Empty version.
        assert!(Ruleset::load_text(r#"{"version": "", "rules": []}"#).is_err());
        // Unknown top-level key.
        assert!(Ruleset::load_text(r#"{"version": "1", "rules": [], "extra": 1}"#).is_err());
        // Unknown action.
        assert!(Ruleset::load_text(
            r#"{"version": "1", "rules": [{"name": "x", "when": [], "action": "merge", "message": "m"}]}"#
        )
        .is_err());
        // Unknown signal path.
        assert!(Ruleset::load_text(
            r#"{"version": "1", "rules": [{"name": "x", "when": [{"path": "build.colour", "op": "eq", "value": "green"}], "action": "hold", "message": "m"}]}"#
        )
        .is_err());
        // Unknown operator.
        assert!(Ruleset::load_text(
            r#"{"version": "1", "rules": [{"name": "x", "when": [{"path": "build.status", "op": "matches", "value": "green"}], "action": "hold", "message": "m"}]}"#
        )
        .is_err());
        // Duplicate rule name.
        assert!(Ruleset::load_text(
            r#"{"version": "1", "rules": [
                {"name": "x", "when": [], "action": "hold", "message": "m"},
                {"name": "x", "when": [], "action": "hold", "message": "m"}]}"#
        )
        .is_err());
        // `eq` with an array value.
        assert!(Ruleset::load_text(
            r#"{"version": "1", "rules": [{"name": "x", "when": [{"path": "build.status", "op": "eq", "value": ["green"]}], "action": "hold", "message": "m"}]}"#
        )
        .is_err());
        // `is_empty` with a value.
        assert!(Ruleset::load_text(
            r#"{"version": "1", "rules": [{"name": "x", "when": [{"path": "read_errors", "op": "is_empty", "value": true}], "action": "hold", "message": "m"}]}"#
        )
        .is_err());
        // Empty message.
        assert!(Ruleset::load_text(
            r#"{"version": "1", "rules": [{"name": "x", "when": [], "action": "hold", "message": "  "}]}"#
        )
        .is_err());
        // Not JSON at all.
        assert!(Ruleset::load_text("not json").is_err());
        // An empty rule list is a valid fail-closed ruleset:
        // everything falls through to the human tier.
        assert!(Ruleset::load_text(r#"{"version": "1", "rules": []}"#).is_ok());
        // `in` accepts booleans as well as strings.
        assert!(Ruleset::load_text(
            r#"{"version": "1", "rules": [{"name": "x", "when": [{"path": "package.is_excluded", "op": "in", "value": [true]}], "action": "hold", "message": "m"}]}"#
        )
        .is_ok());
    }

    #[test]
    fn ruleset_shipped_file_loads() {
        let ruleset = shipped_ruleset();
        assert_eq!(ruleset.version, "2");
        assert!(
            ruleset.rules.iter().any(|r| r.name == "clean-bump"),
            "shipped ruleset carries the clean-bump rule"
        );
        assert!(
            ruleset.rules.iter().any(|r| r.name == "failed-read"),
            "shipped ruleset carries the failed-read rule"
        );
        assert!(
            ruleset
                .rules
                .iter()
                .any(|r| r.name == "trivial-changelog-only"),
            "shipped ruleset carries the trivial-changelog-only rule"
        );
    }

    #[test]
    fn classify_clean_bump_is_auto_comment() {
        let ruleset = shipped_ruleset();
        let verdict = classify(&ruleset, &base_snapshot());
        assert_eq!(verdict.tier, "auto");
        assert_eq!(verdict.action, "comment");
        assert_eq!(verdict.rule.as_deref(), Some("clean-bump"));
        // An approved review is green too.
        let mut approved = base_snapshot();
        approved.review.state = "approved".to_string();
        let verdict = classify(&ruleset, &approved);
        assert_eq!(verdict.tier, "auto");
        assert_eq!(verdict.rule.as_deref(), Some("clean-bump"));
    }

    #[test]
    fn classify_trivial_changelog_only_is_auto_accept_trivial() {
        let ruleset = shipped_ruleset();
        // A changelog-only diff, everything else green: the
        // trivial rule fires, last, with the accept-trivial
        // action — the owner gets the grace period, not a merge.
        let mut snapshot = base_snapshot();
        snapshot.diff.files = vec!["foo.changes".to_string()];
        snapshot.diff.spec_changed = false;
        snapshot.diff.version_bump_only = false;
        snapshot.diff.trivial_only = true;
        snapshot.diff.new_version = None;
        let verdict = classify(&ruleset, &snapshot);
        assert_eq!(verdict.tier, "auto");
        assert_eq!(verdict.action, "accept-trivial");
        assert_eq!(verdict.rule.as_deref(), Some("trivial-changelog-only"));
        assert!(verdict.question.is_some());
    }

    #[test]
    fn classify_trivial_rule_needs_every_signal_green() {
        let ruleset = shipped_ruleset();
        // A trivial diff on a failed build: the failed-build
        // rule fires first and the trivial rule never sees it.
        let mut snapshot = base_snapshot();
        snapshot.diff.files = vec!["foo.changes".to_string()];
        snapshot.diff.spec_changed = false;
        snapshot.diff.version_bump_only = false;
        snapshot.diff.trivial_only = true;
        snapshot.diff.new_version = None;
        snapshot.build.status = "any_failed".to_string();
        snapshot.build.target_status = "all_green".to_string();
        let verdict = classify(&ruleset, &snapshot);
        assert_eq!(verdict.rule.as_deref(), Some("failed-build-submit"));
        // A trivial diff with a review outstanding: no rule
        // covers it, so it escalates to a human.
        let mut snapshot = base_snapshot();
        snapshot.diff.files = vec!["foo.changes".to_string()];
        snapshot.diff.spec_changed = false;
        snapshot.diff.version_bump_only = false;
        snapshot.diff.trivial_only = true;
        snapshot.diff.new_version = None;
        snapshot.review.state = "changes_requested".to_string();
        let verdict = classify(&ruleset, &snapshot);
        assert_eq!(verdict.rule.as_deref(), Some("changes-requested"));
    }

    #[test]
    fn classify_failed_read_is_human_and_wins_over_draft() {
        let ruleset = shipped_ruleset();
        let mut snapshot = base_snapshot();
        snapshot.read_errors = vec!["build: connection refused".to_string()];
        snapshot.server.draft = true;
        let verdict = classify(&ruleset, &snapshot);
        assert_eq!(verdict.tier, "human");
        assert_eq!(verdict.action, "escalate-human");
        assert_eq!(verdict.rule.as_deref(), Some("failed-read"));
        assert!(verdict.question.is_some());
    }

    #[test]
    fn classify_draft_is_mid_hold() {
        let ruleset = shipped_ruleset();
        let mut snapshot = base_snapshot();
        snapshot.server.draft = true;
        let verdict = classify(&ruleset, &snapshot);
        assert_eq!(verdict.tier, "mid");
        assert_eq!(verdict.action, "hold");
        assert_eq!(verdict.rule.as_deref(), Some("draft"));
    }

    #[test]
    fn classify_risk_flag_files_and_versions_are_human() {
        let ruleset = shipped_ruleset();
        // A changed _service, by basename, wherever it sits.
        let mut snapshot = base_snapshot();
        snapshot.diff.files = vec!["foo/_service".to_string()];
        snapshot.diff.version_bump_only = false;
        let verdict = classify(&ruleset, &snapshot);
        assert_eq!(verdict.rule.as_deref(), Some("risk-flag-service-files"));
        assert_eq!(verdict.tier, "human");
        // A pre-release version.
        let mut snapshot = base_snapshot();
        snapshot.diff.new_version = Some("1.0~rc1".to_string());
        let verdict = classify(&ruleset, &snapshot);
        assert_eq!(verdict.rule.as_deref(), Some("pre-release-version"));
        // A leading v.
        let mut snapshot = base_snapshot();
        snapshot.diff.new_version = Some("v2.0".to_string());
        let verdict = classify(&ruleset, &snapshot);
        assert_eq!(verdict.rule.as_deref(), Some("leading-v-version"));
        // No version at all: the version rules need a value, so
        // they do not match on null.
        let mut snapshot = base_snapshot();
        snapshot.diff.new_version = None;
        let verdict = classify(&ruleset, &snapshot);
        assert_eq!(verdict.rule.as_deref(), Some("clean-bump"));
    }

    #[test]
    fn classify_failed_build_depends_on_the_target() {
        let ruleset = shipped_ruleset();
        // The submitter's failure (the target builds): human.
        let mut snapshot = base_snapshot();
        snapshot.build.status = "any_failed".to_string();
        snapshot.build.target_status = "all_green".to_string();
        let verdict = classify(&ruleset, &snapshot);
        assert_eq!(verdict.rule.as_deref(), Some("failed-build-submit"));
        assert_eq!(verdict.tier, "human");
        // The target fails the same way: parked, not the
        // submitter's.
        let mut snapshot = base_snapshot();
        snapshot.build.status = "any_failed".to_string();
        snapshot.build.target_status = "any_failed".to_string();
        let verdict = classify(&ruleset, &snapshot);
        assert_eq!(verdict.rule.as_deref(), Some("failed-build-target"));
        assert_eq!(verdict.tier, "mid");
        assert_eq!(verdict.action, "hold");
    }

    #[test]
    fn classify_no_rule_match_is_human() {
        let ruleset = shipped_ruleset();
        // Green build and no outstanding review, but the diff is
        // more than a bump (a patch changed): no rule covers it.
        let mut snapshot = base_snapshot();
        snapshot.diff.version_bump_only = false;
        snapshot.diff.patches_changed = true;
        snapshot.diff.files.push("fix.patch".to_string());
        snapshot.diff.new_version = None;
        let verdict = classify(&ruleset, &snapshot);
        assert_eq!(verdict.tier, "human");
        assert_eq!(verdict.action, "escalate-human");
        assert_eq!(verdict.rule, None);
    }

    #[test]
    fn classify_decline_normalizes_to_comment() {
        let ruleset = Ruleset::load_text(
            r#"{"version": "1", "rules": [
                {"name": "would-decline", "when": [{"path": "build.status", "op": "eq", "value": "all_green"}], "action": "decline", "message": "Would decline this."}]}"#,
        )
        .unwrap();
        let verdict = classify(&ruleset, &base_snapshot());
        assert_eq!(verdict.tier, "auto");
        assert_eq!(verdict.action, "comment");
        assert_eq!(verdict.rule.as_deref(), Some("would-decline"));
        assert!(verdict.reason.contains("OBS decline is human-only"));
    }

    #[test]
    fn classify_first_match_wins() {
        let ruleset = Ruleset::load_text(
            r#"{"version": "1", "rules": [
                {"name": "first", "when": [{"path": "build.status", "op": "eq", "value": "all_green"}], "action": "escalate-human", "message": "First."},
                {"name": "second", "when": [{"path": "build.status", "op": "eq", "value": "all_green"}], "action": "comment", "message": "Second."}]}"#,
        )
        .unwrap();
        let verdict = classify(&ruleset, &base_snapshot());
        assert_eq!(verdict.rule.as_deref(), Some("first"));
        assert_eq!(verdict.tier, "human");
    }

    #[test]
    fn set_classification_opens_to_triaged() {
        let path = tmp_path("classify-set");
        let live_run = live();
        let mut store = Queue::open(&path).unwrap();
        let mut queue = ReviewQueue::new(&mut store);
        queue.upsert(ReviewRecord::new(
            "obs:123", "default", "obs", "bump foo", "someone", None,
        ));
        assert!(queue.set_classification(
            "default",
            "obs:123",
            "auto",
            "comment",
            Some("clean-bump"),
            "1"
        ));
        let record = queue.find("default", "obs:123").unwrap();
        assert_eq!(record.status, "triaged");
        assert_eq!(record.tier, "auto");
        assert_eq!(record.action.as_deref(), Some("comment"));
        assert_eq!(record.matched_rule.as_deref(), Some("clean-bump"));
        assert_eq!(record.ruleset_version.as_deref(), Some("1"));
        assert!(!queue.set_classification("default", "obs:999", "auto", "comment", None, "1"));
        queue.save(&live_run).unwrap();
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn classify_records_persists_verdicts() {
        let path = tmp_path("classify-run");
        let live_run = live();
        let mut store = Queue::open(&path).unwrap();
        let mut queue = ReviewQueue::new(&mut store);
        queue.upsert(ReviewRecord::new(
            "obs:123", "default", "obs", "bump foo", "someone", None,
        ));
        let clean = serde_json::to_value(base_snapshot()).unwrap();
        queue.set_signal_snapshot("default", "obs:123", clean);
        queue.upsert(ReviewRecord::new(
            "obs:124", "default", "obs", "bump bar", "someone", None,
        ));
        let mut failed = base_snapshot();
        failed.read_errors = vec!["build: connection refused".to_string()];
        queue.set_signal_snapshot("default", "obs:124", serde_json::to_value(failed).unwrap());
        // No snapshot: skipped.
        queue.upsert(ReviewRecord::new(
            "obs:125", "default", "obs", "bump baz", "someone", None,
        ));
        // Terminal: skipped.
        queue.upsert(ReviewRecord::new(
            "obs:126", "default", "obs", "bump qux", "someone", None,
        ));
        queue.mark_terminal("default", "obs:126");
        queue.save(&live_run).unwrap();
        drop(queue);
        drop(store);

        let report = {
            let mut store = Queue::open(&path).unwrap();
            classify_records("review_ruleset.json", &mut store, &live_run, None).unwrap()
        };
        assert_eq!(report.classified, 2);
        assert_eq!(report.auto, 1);
        assert_eq!(report.human, 1);
        assert_eq!(report.skipped_no_snapshot, 1);
        assert_eq!(report.skipped_terminal, 1);

        let mut store = Queue::open(&path).unwrap();
        let queue = ReviewQueue::new(&mut store);
        let clean_record = queue.find("default", "obs:123").unwrap();
        assert_eq!(clean_record.tier, "auto");
        assert_eq!(clean_record.action.as_deref(), Some("comment"));
        assert_eq!(clean_record.matched_rule.as_deref(), Some("clean-bump"));
        assert_eq!(clean_record.ruleset_version.as_deref(), Some("2"));
        assert_eq!(clean_record.status, "triaged");
        let failed_record = queue.find("default", "obs:124").unwrap();
        assert_eq!(failed_record.tier, "human");
        assert_eq!(failed_record.matched_rule.as_deref(), Some("failed-read"));
        let skipped = queue.find("default", "obs:125").unwrap();
        assert_eq!(skipped.tier, "");
        assert_eq!(skipped.ruleset_version, None);
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn classify_records_unparsable_snapshot_escalates_despite_freshness() {
        let path = tmp_path("classify-unparsable");
        let live_run = live();
        let mut store = Queue::open(&path).unwrap();
        let mut queue = ReviewQueue::new(&mut store);
        queue.upsert(ReviewRecord::new(
            "obs:123", "default", "obs", "bump foo", "someone", None,
        ));
        // A stored snapshot that cannot parse: a JSON string where
        // a snapshot object belongs.
        queue.set_signal_snapshot("default", "obs:123", serde_json::json!("corrupt"));
        queue.save(&live_run).unwrap();
        drop(queue);

        let report = classify_records(
            "review_ruleset.json",
            &mut store,
            &live_run,
            Some("current-token"),
        )
        .unwrap();
        assert_eq!(report.skipped_not_refreshed, 0);
        assert_eq!(report.classified, 1);
        assert_eq!(report.human, 1);

        drop(store);
        let mut store = Queue::open(&path).unwrap();
        let queue = ReviewQueue::new(&mut store);
        let record = queue.find("default", "obs:123").unwrap();
        assert_eq!(record.tier, "human");
        assert_eq!(record.matched_rule.as_deref(), Some("failed-read"));
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn classify_records_refuses_a_bad_ruleset() {
        let ruleset_path = tmp_path("bad-ruleset");
        fs::write(&ruleset_path, "not json").unwrap();
        let queue_path = tmp_path("classify-refused");
        let live_run = live();
        {
            let mut store = Queue::open(&queue_path).unwrap();
            let mut queue = ReviewQueue::new(&mut store);
            queue.upsert(ReviewRecord::new(
                "obs:123", "default", "obs", "bump foo", "someone", None,
            ));
            queue.save(&live_run).unwrap();
        }
        assert!({
            let mut store = Queue::open(&queue_path).unwrap();
            classify_records(&ruleset_path, &mut store, &live_run, None).is_err()
        });
        let mut store = Queue::open(&queue_path).unwrap();
        let queue = ReviewQueue::new(&mut store);
        assert_eq!(queue.find("default", "obs:123").unwrap().tier, "");
        let _ = fs::remove_file(&ruleset_path);
        let _ = fs::remove_file(&queue_path);
        let _ = fs::remove_file(format!("{queue_path}.lock"));
    }

    // Step 4: human handoff.

    #[test]
    fn escalate_and_clear_escalation() {
        let path = tmp_path("escalate");
        let live_run = live();
        let mut store = Queue::open(&path).unwrap();
        let mut queue = ReviewQueue::new(&mut store);
        queue.upsert(ReviewRecord::new(
            "obs:123", "default", "obs", "bump foo", "someone", None,
        ));
        let fingerprint = "0123456789abcdef".to_string();
        assert!(queue.escalate(
            "default",
            "obs:123",
            "A signal read failed.",
            Some("What does the server say?"),
            &fingerprint,
        ));
        let record = queue.find("default", "obs:123").unwrap();
        assert_eq!(record.status, "escalated");
        assert_eq!(
            record.escalation_reason.as_deref(),
            Some("A signal read failed.")
        );
        assert_eq!(
            record.escalation_question.as_deref(),
            Some("What does the server say?")
        );
        assert_eq!(
            record.escalation_fingerprint.as_deref(),
            Some("0123456789abcdef")
        );
        assert!(record.escalated_at.is_some());
        assert!(!queue.escalate("default", "obs:999", "r", None, "f"));
        assert!(queue.clear_escalation("default", "obs:123"));
        let record = queue.find("default", "obs:123").unwrap();
        assert_eq!(record.status, "open");
        assert_eq!(record.escalation_reason, None);
        assert_eq!(record.escalated_at, None);
        assert_eq!(record.escalation_question, None);
        assert_eq!(record.escalation_fingerprint, None);
        assert!(!queue.clear_escalation("default", "obs:999"));
        queue.save(&live_run).unwrap();
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn record_human_decision_moves_to_terminal() {
        let path = tmp_path("decide");
        let live_run = live();
        let mut store = Queue::open(&path).unwrap();
        let mut queue = ReviewQueue::new(&mut store);
        queue.upsert(ReviewRecord::new(
            "obs:123", "default", "obs", "bump foo", "someone", None,
        ));
        queue.escalate("default", "obs:123", "No rule covers this.", None, "fp");
        assert!(queue
            .record_human_decision("default", "obs:123", "dismissed")
            .unwrap());
        let record = queue.find("default", "obs:123").unwrap();
        assert_eq!(record.status, "terminal");
        assert_eq!(record.human_decision.as_deref(), Some("dismissed"));
        assert!(record.human_decision_at.is_some());
        // The escalation stays recorded: the decision, not a
        // re-run, closed the item.
        assert_eq!(
            record.escalation_reason.as_deref(),
            Some("No rule covers this.")
        );
        assert!(!queue
            .record_human_decision("default", "obs:999", "approved")
            .unwrap());
        assert!(queue
            .record_human_decision("default", "obs:123", "maybe")
            .is_err());
        queue.save(&live_run).unwrap();
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn mark_terminal_clears_grace() {
        let path = tmp_path("terminal-clears-grace");
        let live_run = live();
        let mut store = Queue::open(&path).unwrap();
        let mut queue = ReviewQueue::new(&mut store);
        queue.upsert(ReviewRecord::new(
            "obs:123", "default", "obs", "bump foo", "someone", None,
        ));
        assert!(queue.set_grace("default", "obs:123", 606800, "package", "fp1", 2000));
        assert!(queue.mark_terminal("default", "obs:123"));
        let record = queue.find("default", "obs:123").unwrap();
        assert_eq!(record.status, "terminal");
        assert!(record.grace_until.is_none());
        assert!(record.grace_tier.is_none());
        assert!(record.grace_fingerprint.is_none());
        assert!(record.grace_started.is_none());
        queue.save(&live_run).unwrap();
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn record_human_decision_clears_grace() {
        let path = tmp_path("decision-clears-grace");
        let live_run = live();
        let mut store = Queue::open(&path).unwrap();
        let mut queue = ReviewQueue::new(&mut store);
        queue.upsert(ReviewRecord::new(
            "obs:123", "default", "obs", "bump foo", "someone", None,
        ));
        assert!(queue.set_grace("default", "obs:123", 606800, "package", "fp1", 2000));
        assert!(queue
            .record_human_decision("default", "obs:123", "dismissed")
            .unwrap());
        let record = queue.find("default", "obs:123").unwrap();
        assert_eq!(record.status, "terminal");
        assert!(record.grace_until.is_none());
        assert!(record.grace_tier.is_none());
        assert!(record.grace_fingerprint.is_none());
        assert!(record.grace_started.is_none());
        queue.save(&live_run).unwrap();
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn record_approval_keeps_the_record_actionable() {
        // Unlike the CLI decision, a server approval does not
        // close the item: it authorizes the follow-up stage, and
        // the record stays actionable for it.
        let path = tmp_path("approval");
        let live_run = live();
        let mut store = Queue::open(&path).unwrap();
        let mut queue = ReviewQueue::new(&mut store);
        queue.upsert(ReviewRecord::new(
            "obs:123", "default", "obs", "bump foo", "someone", None,
        ));
        assert!(queue
            .record_approval(
                "default",
                "obs:123",
                ApprovalEvidence {
                    approver: "alice",
                    review_id: None,
                    snapshot: "fp-snapshot",
                    head: Some("srcmd5"),
                    at: Some("2026-12-06T10:00:00Z"),
                },
            )
            .unwrap());
        let record = queue.find("default", "obs:123").unwrap();
        assert_ne!(record.status, "terminal");
        assert_eq!(record.approval_approver.as_deref(), Some("alice"));
        // No review-event id was supplied: the field stays
        // None and is never invented.
        assert_eq!(record.approval_review_id, None);
        assert_eq!(record.approval_snapshot.as_deref(), Some("fp-snapshot"));
        assert_eq!(record.approval_head.as_deref(), Some("srcmd5"));
        assert_eq!(record.approval_at.as_deref(), Some("2026-12-06T10:00:00Z"));
        // A fresh grace starts a fresh cycle: the approval
        // recorded for the old content goes with the old grace.
        assert!(queue.set_grace("default", "obs:123", 606800, "package", "fp1", 2000));
        let record = queue.find("default", "obs:123").unwrap();
        assert!(record.approval_approver.is_none());
        assert!(record.approval_snapshot.is_none());
        assert!(record.approval_head.is_none());
        assert!(record.approval_at.is_none());
        // A missing head is stored as None, never Some("").
        assert!(queue
            .record_approval(
                "default",
                "obs:123",
                ApprovalEvidence {
                    approver: "alice",
                    review_id: None,
                    snapshot: "fp-snapshot",
                    head: None,
                    at: None,
                },
            )
            .unwrap());
        let record = queue.find("default", "obs:123").unwrap();
        assert_eq!(record.approval_head, None);
        // A supplied review-event id is recorded.
        assert!(queue
            .record_approval(
                "default",
                "obs:123",
                ApprovalEvidence {
                    approver: "alice",
                    review_id: Some("987654"),
                    snapshot: "fp-snapshot",
                    head: Some("srcmd5"),
                    at: Some("2026-12-06T10:00:00Z"),
                },
            )
            .unwrap());
        let record = queue.find("default", "obs:123").unwrap();
        assert_eq!(record.approval_review_id.as_deref(), Some("987654"));
        assert!(!queue
            .record_approval(
                "default",
                "obs:999",
                ApprovalEvidence {
                    approver: "alice",
                    review_id: None,
                    snapshot: "fp-snapshot",
                    head: Some("srcmd5"),
                    at: None,
                },
            )
            .unwrap());
        queue.save(&live_run).unwrap();
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn repair_review_records_normalizes_grace() {
        // A grace on a terminal record, or on a record whose action
        // is not accept-trivial, is dropped on load, with the
        // intent and approval that belonged to it; a live
        // accept-trivial grace survives — including on escalated
        // and actioned records, which the follow-up stage
        // already excludes or has already acted on.
        let mut terminal =
            ReviewRecord::new("obs:123", "default", "obs", "bump foo", "someone", None);
        terminal.status = "terminal".to_string();
        terminal.action = Some("accept-trivial".to_string());
        terminal.grace_until = Some("606800".to_string());
        terminal.grace_tier = Some("package".to_string());
        terminal.grace_fingerprint = Some("fp1".to_string());
        terminal.grace_started = Some("2000".to_string());
        terminal.pending_action_intent = Some("follow-up".to_string());
        terminal.approval_approver = Some("plusky".to_string());
        terminal.approval_review_id = Some("123".to_string());
        terminal.approval_snapshot = Some("snap".to_string());
        terminal.approval_head = Some("abc".to_string());
        terminal.approval_at = Some("2000".to_string());
        let mut no_action =
            ReviewRecord::new("obs:124", "default", "obs", "bump foo", "someone", None);
        no_action.grace_until = Some("606800".to_string());
        no_action.grace_tier = Some("package".to_string());
        no_action.grace_fingerprint = Some("fp1".to_string());
        no_action.grace_started = Some("2000".to_string());
        no_action.pending_action_intent = Some("follow-up".to_string());
        no_action.approval_approver = Some("plusky".to_string());
        no_action.approval_review_id = Some("123".to_string());
        no_action.approval_snapshot = Some("snap".to_string());
        no_action.approval_head = Some("abc".to_string());
        no_action.approval_at = Some("2000".to_string());
        let mut live = ReviewRecord::new("obs:125", "default", "obs", "bump foo", "someone", None);
        live.action = Some("accept-trivial".to_string());
        live.grace_until = Some("606800".to_string());
        live.grace_tier = Some("package".to_string());
        live.grace_fingerprint = Some("fp1".to_string());
        live.grace_started = Some("2000".to_string());
        live.pending_action_intent = Some("follow-up".to_string());
        live.approval_approver = Some("plusky".to_string());
        live.approval_review_id = Some("123".to_string());
        live.approval_snapshot = Some("snap".to_string());
        live.approval_head = Some("abc".to_string());
        live.approval_at = Some("2000".to_string());
        let mut escalated =
            ReviewRecord::new("obs:126", "default", "obs", "bump foo", "someone", None);
        escalated.status = "escalated".to_string();
        escalated.action = Some("accept-trivial".to_string());
        escalated.grace_until = Some("606800".to_string());
        escalated.grace_tier = Some("package".to_string());
        escalated.grace_fingerprint = Some("fp1".to_string());
        escalated.pending_action_intent = Some("follow-up".to_string());
        escalated.approval_approver = Some("plusky".to_string());
        escalated.approval_review_id = Some("123".to_string());
        escalated.approval_snapshot = Some("snap".to_string());
        escalated.approval_head = Some("abc".to_string());
        escalated.approval_at = Some("2000".to_string());
        let mut actioned =
            ReviewRecord::new("obs:127", "default", "obs", "bump foo", "someone", None);
        actioned.status = "actioned".to_string();
        actioned.action = Some("accept-trivial".to_string());
        actioned.grace_until = Some("606800".to_string());
        actioned.grace_tier = Some("package".to_string());
        actioned.grace_fingerprint = Some("fp1".to_string());
        actioned.pending_action_intent = Some("follow-up".to_string());
        actioned.approval_approver = Some("plusky".to_string());
        actioned.approval_review_id = Some("123".to_string());
        actioned.approval_snapshot = Some("snap".to_string());
        actioned.approval_head = Some("abc".to_string());
        actioned.approval_at = Some("2000".to_string());
        let repaired = repair_review_records(vec![terminal, no_action, live, escalated, actioned]);
        assert_eq!(repaired.len(), 5);
        assert!(repaired[0].grace_until.is_none());
        assert!(repaired[0].grace_tier.is_none());
        assert!(repaired[0].grace_fingerprint.is_none());
        assert!(repaired[0].grace_started.is_none());
        assert!(repaired[0].pending_action_intent.is_none());
        assert!(repaired[0].approval_approver.is_none());
        assert!(repaired[0].approval_review_id.is_none());
        assert!(repaired[0].approval_snapshot.is_none());
        assert!(repaired[0].approval_head.is_none());
        assert!(repaired[0].approval_at.is_none());
        assert!(repaired[1].grace_until.is_none());
        assert!(repaired[1].grace_tier.is_none());
        assert!(repaired[1].grace_fingerprint.is_none());
        assert!(repaired[1].grace_started.is_none());
        assert!(repaired[1].pending_action_intent.is_none());
        assert!(repaired[1].approval_approver.is_none());
        assert!(repaired[1].approval_review_id.is_none());
        assert!(repaired[1].approval_snapshot.is_none());
        assert!(repaired[1].approval_head.is_none());
        assert!(repaired[1].approval_at.is_none());
        assert_eq!(repaired[2].grace_until.as_deref(), Some("606800"));
        assert_eq!(repaired[2].grace_tier.as_deref(), Some("package"));
        assert_eq!(repaired[2].grace_fingerprint.as_deref(), Some("fp1"));
        assert_eq!(repaired[2].grace_started.as_deref(), Some("2000"));
        assert_eq!(
            repaired[2].pending_action_intent.as_deref(),
            Some("follow-up")
        );
        assert_eq!(repaired[2].approval_approver.as_deref(), Some("plusky"));
        assert_eq!(repaired[2].approval_review_id.as_deref(), Some("123"));
        assert_eq!(repaired[2].approval_snapshot.as_deref(), Some("snap"));
        assert_eq!(repaired[2].approval_head.as_deref(), Some("abc"));
        assert_eq!(repaired[2].approval_at.as_deref(), Some("2000"));
        assert_eq!(repaired[3].grace_until.as_deref(), Some("606800"));
        assert_eq!(repaired[3].grace_tier.as_deref(), Some("package"));
        assert_eq!(repaired[3].grace_fingerprint.as_deref(), Some("fp1"));
        assert_eq!(
            repaired[3].pending_action_intent.as_deref(),
            Some("follow-up")
        );
        assert_eq!(repaired[3].approval_approver.as_deref(), Some("plusky"));
        assert_eq!(repaired[3].approval_review_id.as_deref(), Some("123"));
        assert_eq!(repaired[3].approval_snapshot.as_deref(), Some("snap"));
        assert_eq!(repaired[3].approval_head.as_deref(), Some("abc"));
        assert_eq!(repaired[3].approval_at.as_deref(), Some("2000"));
        assert_eq!(repaired[4].grace_until.as_deref(), Some("606800"));
        assert_eq!(repaired[4].grace_tier.as_deref(), Some("package"));
        assert_eq!(repaired[4].grace_fingerprint.as_deref(), Some("fp1"));
        assert_eq!(
            repaired[4].pending_action_intent.as_deref(),
            Some("follow-up")
        );
        assert_eq!(repaired[4].approval_approver.as_deref(), Some("plusky"));
        assert_eq!(repaired[4].approval_review_id.as_deref(), Some("123"));
        assert_eq!(repaired[4].approval_snapshot.as_deref(), Some("snap"));
        assert_eq!(repaired[4].approval_head.as_deref(), Some("abc"));
        assert_eq!(repaired[4].approval_at.as_deref(), Some("2000"));
    }

    #[test]
    fn classification_fingerprint_ignores_read_time() {
        let mut first = base_snapshot();
        first.read_at = "111".to_string();
        let mut second = base_snapshot();
        second.read_at = "222".to_string();
        assert_eq!(
            classification_fingerprint("1", &first, &None),
            classification_fingerprint("1", &second, &None)
        );
        // A server change changes the fingerprint.
        second.build.status = "any_failed".to_string();
        assert_ne!(
            classification_fingerprint("1", &first, &None),
            classification_fingerprint("1", &second, &None)
        );
        // So does a new ruleset version.
        assert_ne!(
            classification_fingerprint("1", &first, &None),
            classification_fingerprint("2", &first, &None)
        );
    }

    #[test]
    fn classification_fingerprint_ignores_review_when() {
        // `when` is a server timestamp, not classified content:
        // a snapshot with a review timestamp, the same snapshot
        // with the timestamp removed, and the two serializations
        // an upgrade produces (the old file without the key, the
        // new one with `"when":null`) all hash identically, or
        // the upgrade restarts every grace period at once.
        let mut with_when = trivial_snapshot();
        with_when.review.reviews = vec![ReviewEntry {
            reviewer: "alice".to_string(),
            state: "approved".to_string(),
            when: Some("2025-12-25T00:58:20Z".to_string()),
            event_id: None,
        }];
        let mut without_when = with_when.clone();
        without_when.review.reviews[0].when = None;
        let base = classification_fingerprint("1", &with_when, &None);
        assert_eq!(base, classification_fingerprint("1", &without_when, &None));
        // The old file has no `when` key at all; the new one
        // emits `"when":null`. Both must hash like the snapshot
        // above.
        let serialized = serde_json::to_string(&with_when).unwrap();
        let old_file = serialized.replace(",\"when\":\"2025-12-25T00:58:20Z\"", "");
        assert_ne!(old_file, serialized);
        let from_old: SignalSnapshot = serde_json::from_str(&old_file).unwrap();
        assert_eq!(base, classification_fingerprint("1", &from_old, &None));
        let new_file = serialized.replace("\"when\":\"2025-12-25T00:58:20Z\"", "\"when\":null");
        let from_new: SignalSnapshot = serde_json::from_str(&new_file).unwrap();
        assert_eq!(base, classification_fingerprint("1", &from_new, &None));
    }

    #[test]
    fn classification_fingerprint_ignores_review_event_id() {
        // The event id is the same class as `when`: server
        // metadata, not classified content — a snapshot with an
        // id, the same snapshot without one, and the two
        // serializations an upgrade produces (the old file
        // without the key, the new one with `"event_id":null`)
        // all hash identically, or the upgrade reposts every
        // comment at once.
        let mut with_id = trivial_snapshot();
        with_id.review.reviews = vec![ReviewEntry {
            reviewer: "alice".to_string(),
            state: "approved".to_string(),
            when: None,
            event_id: Some(987654),
        }];
        let mut without_id = with_id.clone();
        without_id.review.reviews[0].event_id = None;
        let base = classification_fingerprint("1", &with_id, &None);
        assert_eq!(base, classification_fingerprint("1", &without_id, &None));
        let serialized = serde_json::to_string(&with_id).unwrap();
        let old_file = serialized.replace(",\"event_id\":987654", "");
        assert_ne!(old_file, serialized);
        let from_old: SignalSnapshot = serde_json::from_str(&old_file).unwrap();
        assert_eq!(base, classification_fingerprint("1", &from_old, &None));
        let new_file = serialized.replace("\"event_id\":987654", "\"event_id\":null");
        let from_new: SignalSnapshot = serde_json::from_str(&new_file).unwrap();
        assert_eq!(base, classification_fingerprint("1", &from_new, &None));
    }

    #[test]
    fn content_fingerprint_ignores_review_signal() {
        // The review signal is not grace content: an approval arrival
        // (new reviewer, new state) must not move the content
        // fingerprint, or the Accept stage restarts the grace on
        // every approval and the follow-up can never fire. The
        // full classification fingerprint still moves on it: the
        // triage comment body names the review state, so a review
        // change reposts it.
        let before = trivial_snapshot();
        let mut after = trivial_snapshot();
        after.review.state = "approved".to_string();
        after.review.reviews = vec![ReviewEntry {
            reviewer: "alice".to_string(),
            state: "approved".to_string(),
            when: Some("2025-12-25T00:58:20Z".to_string()),
            event_id: None,
        }];
        assert_eq!(
            content_fingerprint("1", &before, &None),
            content_fingerprint("1", &after, &None)
        );
        assert_ne!(
            classification_fingerprint("1", &before, &None),
            classification_fingerprint("1", &after, &None)
        );
        // Content still moves both.
        after.diff.files = vec!["other.changes".to_string()];
        assert_ne!(
            content_fingerprint("1", &before, &None),
            content_fingerprint("1", &after, &None)
        );
        assert_ne!(
            classification_fingerprint("1", &before, &None),
            classification_fingerprint("1", &after, &None)
        );
    }

    /// A queue file with one clean record (obs:123) and one
    /// failed-read record (obs:124), snapshots recorded, for the
    /// step-4 classify tests.
    fn handoff_queue(path: &str) {
        let live_run = live();
        let mut store = Queue::open(path).unwrap();
        let mut queue = ReviewQueue::new(&mut store);
        queue.upsert(ReviewRecord::new(
            "obs:123", "default", "obs", "bump foo", "someone", None,
        ));
        queue.set_signal_snapshot(
            "default",
            "obs:123",
            serde_json::to_value(base_snapshot()).unwrap(),
        );
        queue.upsert(ReviewRecord::new(
            "obs:124", "default", "obs", "bump bar", "someone", None,
        ));
        let mut failed = base_snapshot();
        failed.read_errors = vec!["build: connection refused".to_string()];
        queue.set_signal_snapshot("default", "obs:124", serde_json::to_value(failed).unwrap());
        queue.save(&live_run).unwrap();
    }

    #[test]
    fn classify_records_escalates_human_verdicts_and_parks_them() {
        let path = tmp_path("handoff-park");
        let live_run = live();
        handoff_queue(&path);

        let report = {
            let mut store = Queue::open(&path).unwrap();
            classify_records("review_ruleset.json", &mut store, &live_run, None).unwrap()
        };
        assert_eq!(report.classified, 2);
        assert_eq!(report.human, 1);
        let escalated_at = {
            let mut store = Queue::open(&path).unwrap();
            let queue = ReviewQueue::new(&mut store);
            let record = queue.find("default", "obs:124").unwrap();
            assert_eq!(record.status, "escalated");
            assert_eq!(record.tier, "human");
            assert_eq!(record.matched_rule.as_deref(), Some("failed-read"));
            assert!(record.escalation_reason.is_some());
            assert!(record.escalation_question.is_some());
            assert!(record.escalation_fingerprint.is_some());
            assert!(record.escalated_at.is_some());
            record.escalated_at.clone().unwrap()
        };

        // A second run over unchanged state parks the escalated
        // record: it is skipped, not re-escalated, and the
        // escalation timestamp does not move. The clean record
        // re-classifies as before.
        let report = {
            let mut store = Queue::open(&path).unwrap();
            classify_records("review_ruleset.json", &mut store, &live_run, None).unwrap()
        };
        assert_eq!(report.skipped_escalated, 1);
        assert_eq!(report.classified, 1);
        assert_eq!(report.auto, 1);
        let mut store = Queue::open(&path).unwrap();
        let queue = ReviewQueue::new(&mut store);
        assert_eq!(
            queue
                .find("default", "obs:124")
                .unwrap()
                .escalated_at
                .as_deref(),
            Some(escalated_at.as_str())
        );
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn classify_records_reopens_escalated_on_state_change() {
        let path = tmp_path("handoff-reopen");
        let live_run = live();
        handoff_queue(&path);
        {
            let mut store = Queue::open(&path).unwrap();
            classify_records("review_ruleset.json", &mut store, &live_run, None).unwrap();
        }
        {
            let mut store = Queue::open(&path).unwrap();
            let queue = ReviewQueue::new(&mut store);
            assert_eq!(
                queue.find("default", "obs:124").unwrap().status,
                "escalated"
            );
        }
        // The read now succeeds: the snapshot changes, so the
        // record re-opens and re-classifies as a clean bump.
        {
            let mut store = Queue::open(&path).unwrap();
            let mut queue = ReviewQueue::new(&mut store);
            queue.set_signal_snapshot(
                "default",
                "obs:124",
                serde_json::to_value(base_snapshot()).unwrap(),
            );
            queue.save(&live_run).unwrap();
        }
        let report = {
            let mut store = Queue::open(&path).unwrap();
            classify_records("review_ruleset.json", &mut store, &live_run, None).unwrap()
        };
        assert_eq!(report.skipped_escalated, 0);
        // Both records classify: the re-opened one and the clean
        // one, which re-classifies as before.
        assert_eq!(report.classified, 2);
        assert_eq!(report.auto, 2);
        let mut store = Queue::open(&path).unwrap();
        let queue = ReviewQueue::new(&mut store);
        let record = queue.find("default", "obs:124").unwrap();
        assert_eq!(record.status, "triaged");
        assert_eq!(record.tier, "auto");
        assert_eq!(record.escalation_reason, None);
        assert_eq!(record.escalated_at, None);
        assert_eq!(record.escalation_fingerprint, None);
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn classify_records_reopens_escalated_on_ruleset_version_change() {
        let path = tmp_path("handoff-v2");
        let live_run = live();
        handoff_queue(&path);
        {
            let mut store = Queue::open(&path).unwrap();
            classify_records("review_ruleset.json", &mut store, &live_run, None).unwrap();
        }
        {
            let mut store = Queue::open(&path).unwrap();
            let queue = ReviewQueue::new(&mut store);
            assert_eq!(
                queue.find("default", "obs:124").unwrap().status,
                "escalated"
            );
        }
        // The same rules at version 2: the parked fingerprint was
        // computed with the loaded version 1, so the escalated
        // record re-opens and is re-judged under the new ruleset
        // instead of staying parked on the old version's say-so.
        let ruleset_v2_path = tmp_path("ruleset-v2");
        let ruleset_v1 = fs::read_to_string("review_ruleset.json").unwrap();
        let shipped = Ruleset::load_text(&ruleset_v1).unwrap();
        let next = shipped.version.parse::<u64>().unwrap() + 1;
        let next_str = next.to_string();
        fs::write(
            &ruleset_v2_path,
            ruleset_v1.replacen(
                &format!("\"version\": \"{}\"", shipped.version),
                &format!("\"version\": \"{next}\""),
                1,
            ),
        )
        .unwrap();
        let report = {
            let mut store = Queue::open(&path).unwrap();
            classify_records(&ruleset_v2_path, &mut store, &live_run, None).unwrap()
        };
        assert_eq!(report.skipped_escalated, 0);
        assert_eq!(report.classified, 2);
        assert_eq!(report.human, 1);
        let mut store = Queue::open(&path).unwrap();
        let queue = ReviewQueue::new(&mut store);
        let record = queue.find("default", "obs:124").unwrap();
        assert_eq!(record.status, "escalated");
        assert_eq!(record.ruleset_version.as_deref(), Some(next_str.as_str()));
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
        let _ = fs::remove_file(&ruleset_v2_path);
    }

    #[test]
    fn classify_records_skips_not_refreshed() {
        // Only snapshots refreshed by this run are classified:
        // a stale snapshot from an earlier run is skipped, not
        // handed to the ruleset.
        let path = tmp_path("classify-fresh");
        let live_run = live();
        handoff_queue(&path);
        let report = {
            let mut store = Queue::open(&path).unwrap();
            classify_records(
                "review_ruleset.json",
                &mut store,
                &live_run,
                Some("run-token"),
            )
            .unwrap()
        };
        assert_eq!(report.classified, 0);
        assert_eq!(report.skipped_not_refreshed, 2);
        // After the refresh stamps the token, the same run
        // classifies both.
        {
            let mut store = Queue::open(&path).unwrap();
            let mut queue = ReviewQueue::new(&mut store);
            for reference in ["obs:123", "obs:124"] {
                let mut snapshot = base_snapshot();
                if reference == "obs:124" {
                    snapshot.read_errors = vec!["build: connection refused".to_string()];
                }
                snapshot.freshness = "run-token".to_string();
                queue.set_signal_snapshot(
                    "default",
                    reference,
                    serde_json::to_value(snapshot).unwrap(),
                );
            }
            queue.save(&live_run).unwrap();
        }
        let report = {
            let mut store = Queue::open(&path).unwrap();
            classify_records(
                "review_ruleset.json",
                &mut store,
                &live_run,
                Some("run-token"),
            )
            .unwrap()
        };
        assert_eq!(report.classified, 2);
        assert_eq!(report.skipped_not_refreshed, 0);
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn human_handoff_report_lists_escalated_only() {
        let path = tmp_path("handoff-report");
        let live_run = live();
        handoff_queue(&path);
        {
            let mut store = Queue::open(&path).unwrap();
            classify_records("review_ruleset.json", &mut store, &live_run, None).unwrap();
        }

        let items = {
            let store = Queue::open(&path).unwrap();
            human_handoff_report(&store).unwrap()
        };
        assert_eq!(items.len(), 1);
        let item = &items[0];
        assert_eq!(item.reference, "obs:124");
        assert_eq!(item.instance, "default");
        assert_eq!(item.tier, "human");
        assert_eq!(item.ruleset_version.as_deref(), Some("2"));
        assert!(item.signal_snapshot.is_some());
        assert!(item.question.contains("signal read failed"));

        // A recorded decision closes the item: the report empties
        // and a re-run never re-escalates it.
        {
            let mut store = Queue::open(&path).unwrap();
            let mut queue = ReviewQueue::new(&mut store);
            assert!(queue
                .record_human_decision("default", "obs:124", "approved")
                .unwrap());
            queue.save(&live_run).unwrap();
        }
        assert!({
            let store = Queue::open(&path).unwrap();
            human_handoff_report(&store).unwrap().is_empty()
        });
        let report = {
            let mut store = Queue::open(&path).unwrap();
            classify_records("review_ruleset.json", &mut store, &live_run, None).unwrap()
        };
        assert_eq!(report.skipped_terminal, 1);
        // The clean record still classifies; the decided one stays
        // terminal and is never re-escalated.
        assert_eq!(report.classified, 1);
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    // Step 5: comment action.

    #[test]
    fn review_stage_ready_off_on_misordered() {
        let mut config = Config {
            report_only: false,
            ..Config::default()
        };
        assert!(!review_stage_ready(&config, ReviewStage::Comment).unwrap());
        config.review_comment_stage = true;
        assert!(review_stage_ready(&config, ReviewStage::Comment).unwrap());
        assert!(!review_stage_ready(&config, ReviewStage::RequestChanges).unwrap());
        config.review_request_changes_stage = true;
        assert!(review_stage_ready(&config, ReviewStage::RequestChanges).unwrap());
        // Accept on while request-changes is off: refused.
        config.review_request_changes_stage = false;
        config.review_accept_stage = true;
        assert!(review_stage_ready(&config, ReviewStage::Accept).is_err());
        // Request-changes on while comment is off: refused the
        // other way (a later stage needs the earlier one on).
        config.review_request_changes_stage = true;
        config.review_comment_stage = false;
        assert!(review_stage_ready(&config, ReviewStage::RequestChanges).is_err());
        // Accept on while request-changes is on but comment is off:
        // refused too — accept needs both earlier stages, and the
        // error names the first-off stage.
        config.review_accept_stage = true;
        let err = review_stage_ready(&config, ReviewStage::Accept).unwrap_err();
        assert!(err.0.contains("comment stage is off"), "{}", err.0);
        // Follow-up on while accept is on but comment is off:
        // refused — follow-up needs every earlier stage, and the
        // error names the first-off stage.
        config.review_follow_up_stage = true;
        let err = review_stage_ready(&config, ReviewStage::FollowUp).unwrap_err();
        assert!(err.0.contains("comment stage is off"), "{}", err.0);
        // With every earlier stage on, follow-up is ready.
        config.review_comment_stage = true;
        config.review_request_changes_stage = true;
        config.review_accept_stage = true;
        assert!(review_stage_ready(&config, ReviewStage::FollowUp).unwrap());
        // Follow-up on while accept is off: refused, naming accept.
        config.review_accept_stage = false;
        let err = review_stage_ready(&config, ReviewStage::FollowUp).unwrap_err();
        assert!(err.0.contains("accept stage is off"), "{}", err.0);
        // Follow-up on while request-changes is off (accept on):
        // refused, naming request-changes.
        config.review_accept_stage = true;
        config.review_request_changes_stage = false;
        let err = review_stage_ready(&config, ReviewStage::FollowUp).unwrap_err();
        assert!(err.0.contains("request-changes stage is off"), "{}", err.0);
    }

    #[test]
    fn review_stage_ready_suppressed_by_report_only() {
        // `report_only` suppresses all reviewer writes: every
        // stage reads as not ready while it is on, even with its
        // flag on.
        let mut config = Config {
            review_comment_stage: true,
            review_request_changes_stage: true,
            review_accept_stage: true,
            review_follow_up_stage: true,
            ..Config::default()
        };
        assert!(config.report_only);
        assert!(!review_stage_ready(&config, ReviewStage::Comment).unwrap());
        assert!(!review_stage_ready(&config, ReviewStage::RequestChanges).unwrap());
        assert!(!review_stage_ready(&config, ReviewStage::Accept).unwrap());
        assert!(!review_stage_ready(&config, ReviewStage::FollowUp).unwrap());
        // The misorder check still fires under `report_only`:
        // the ordering error is about the config, not the run.
        config.review_comment_stage = false;
        assert!(review_stage_ready(&config, ReviewStage::RequestChanges).is_err());
        // With `report_only` off the flags decide again.
        config.report_only = false;
        config.review_comment_stage = true;
        assert!(review_stage_ready(&config, ReviewStage::Comment).unwrap());
        assert!(review_stage_ready(&config, ReviewStage::RequestChanges).unwrap());
    }

    #[test]
    fn triage_comment_body_has_no_ruleset_version() {
        let ruleset = shipped_ruleset();
        let snapshot = base_snapshot();
        let verdict = classify(&ruleset, &snapshot);
        let body = triage_comment_body(&snapshot, &verdict);
        assert!(body.contains("freshcrab triage: auto — clean-bump"));
        assert!(body.contains("Version bump only"));
        assert!(body.contains("build: all_green"));
        assert!(body.contains("review: none"));
        assert!(body.contains("diff: version bump only, changelog updated, version `2.0`"));
        assert!(body.contains("author: someone (package maintainer)"));
        assert!(body.contains("package: foo"));
        assert!(body.contains("server: open"));
        assert!(!body.contains("ruleset"));
        assert!(check_comment_body(&body).is_ok());
    }

    #[test]
    fn check_comment_body_refuses_approval_lines() {
        assert!(check_comment_body("freshcrab triage: auto\nbuild: all_green").is_ok());
        // Only a line START carries the trigger: mid-line is fine.
        assert!(check_comment_body("the note says merge ok mid-line").is_ok());
        assert!(check_comment_body("merge ok, ship it").is_err());
        assert!(check_comment_body("  merge ok, ship it").is_err());
        assert!(check_comment_body("Merge OK, ship it").is_err());
        assert!(check_comment_body("@group : approve").is_err());
        assert!(check_comment_body("  @group : approve this").is_err());
        assert!(check_comment_body("first line\n@group : approve").is_err());
    }

    #[test]
    fn record_action_marks_actioned() {
        let path = tmp_path("record-action");
        let live_run = live();
        let mut store = Queue::open(&path).unwrap();
        let mut queue = ReviewQueue::new(&mut store);
        queue.upsert(ReviewRecord::new(
            "obs:123", "default", "obs", "bump foo", "someone", None,
        ));
        assert!(queue.record_action("default", "obs:123", "comment", "7", "fp1"));
        let record = queue.find("default", "obs:123").unwrap();
        assert_eq!(record.status, "actioned");
        assert_eq!(record.action_history.len(), 1);
        assert_eq!(record.action_history[0].action, "comment");
        assert_eq!(record.action_history[0].id, "7");
        assert_eq!(record.action_history[0].fingerprint, "fp1");
        assert!(queue.action_recorded("default", "obs:123", "comment", "fp1"));
        assert!(!queue.action_recorded("default", "obs:123", "comment", "fp2"));
        assert!(!queue.action_recorded("default", "obs:123", "request-changes", "fp1"));
        assert!(!queue.record_action("default", "obs:999", "comment", "7", "fp1"));
        assert!(!queue.action_recorded("default", "obs:999", "comment", "fp1"));
        queue.save(&live_run).unwrap();
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    /// A queue file with one clean record (obs:123), snapshot
    /// recorded and classified, for the step-5 comment tests. The
    /// record carries the binding the comment re-check requires:
    /// it matches the PR `obs_pr_with_reviews` returns.
    fn comment_queue(path: &str) {
        let live_run = live();
        {
            let mut store = Queue::open(path).unwrap();
            let mut queue = ReviewQueue::new(&mut store);
            queue.upsert(ReviewRecord::new(
                "obs:123",
                "default",
                "obs",
                "bump foo",
                "someone",
                Some(ReviewBinding {
                    source_repository: "home:alice/foo".to_string(),
                    source_commit: Some("srcmd5".to_string()),
                    target_repository: "devel:foo/foo".to_string(),
                    target_commit: Some("targetmd5".to_string()),
                }),
            ));
            queue.set_signal_snapshot(
                "default",
                "obs:123",
                serde_json::to_value(base_snapshot()).unwrap(),
            );
            queue.save(&live_run).unwrap();
        }
        {
            let mut store = Queue::open(path).unwrap();
            classify_records("review_ruleset.json", &mut store, &live_run, None).unwrap();
        }
    }

    #[test]
    fn comment_on_posts_once_then_skips() {
        let path = tmp_path("comment-once");
        let live_run = live();
        comment_queue(&path);
        let ruleset = shipped_ruleset();
        let source = FakeSource::new(vec![]).with_show("obs:123", Ok(obs_pr_with_reviews(vec![])));
        let mut store = Queue::open(&path).unwrap();
        let mut queue = ReviewQueue::new(&mut store);
        let report = comment_on(
            &source,
            PullRequestBackend::Obs,
            &test_instance(),
            &mut queue,
            &test_config(),
            1000,
            &live_run,
            &ruleset,
            &ActionBudget::for_tests(),
            None,
        );
        assert_eq!(report.posted, 1);
        assert_eq!(source.posted().len(), 1);
        let record = queue.find("default", "obs:123").unwrap();
        assert_eq!(record.status, "actioned");
        assert_eq!(record.action_history.len(), 1);
        assert_eq!(record.action_history[0].action, "comment");
        assert_eq!(record.action_history[0].id, "1");
        // A re-run over the unchanged snapshot posts nothing.
        let report = comment_on(
            &source,
            PullRequestBackend::Obs,
            &test_instance(),
            &mut queue,
            &test_config(),
            1000,
            &live_run,
            &ruleset,
            &ActionBudget::for_tests(),
            None,
        );
        assert_eq!(report.posted, 0);
        assert_eq!(report.skipped_unchanged, 1);
        assert_eq!(source.posted().len(), 1);
        queue.save(&live_run).unwrap();
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn comment_on_skips_record_locked_by_another_executor() {
        let path = tmp_path("comment-locked-other");
        let live_run = live();
        comment_queue(&path);
        let ruleset = shipped_ruleset();
        let source = FakeSource::new(vec![]).with_show("obs:123", Ok(obs_pr_with_reviews(vec![])));
        let mut store = Queue::open(&path).unwrap();
        let mut queue = ReviewQueue::new(&mut store);
        // Another executor holds the record: the stage skips it,
        // never steals the lock, and posts nothing.
        assert!(queue
            .lock_record("default", "obs:123", "other", 1000, &live_run)
            .unwrap());
        let report = comment_on(
            &source,
            PullRequestBackend::Obs,
            &test_instance(),
            &mut queue,
            &test_config(),
            1000,
            &live_run,
            &ruleset,
            &ActionBudget::for_tests(),
            None,
        );
        assert_eq!(report.posted, 0);
        assert_eq!(report.skipped_other, 1);
        assert!(source.posted().is_empty());
        let record = queue.find("default", "obs:123").unwrap();
        assert_eq!(record.lock.as_ref().unwrap().locked_by, "other");
        assert_eq!(record.status, "triaged");
        queue.save(&live_run).unwrap();
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn comment_on_releases_the_lock_after_posting() {
        let path = tmp_path("comment-lock-released");
        let live_run = live();
        comment_queue(&path);
        let ruleset = shipped_ruleset();
        let source = FakeSource::new(vec![]).with_show("obs:123", Ok(obs_pr_with_reviews(vec![])));
        let mut store = Queue::open(&path).unwrap();
        let mut queue = ReviewQueue::new(&mut store);
        let report = comment_on(
            &source,
            PullRequestBackend::Obs,
            &test_instance(),
            &mut queue,
            &test_config(),
            1000,
            &live_run,
            &ruleset,
            &ActionBudget::for_tests(),
            None,
        );
        assert_eq!(report.posted, 1);
        let record = queue.find("default", "obs:123").unwrap();
        assert_eq!(record.status, "actioned");
        // The lock is the assignment marker while the reviewer
        // acts: once the outcome is recorded, nothing holds it.
        assert!(record.lock.is_none());
        queue.save(&live_run).unwrap();
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn comment_on_reclaims_a_stale_lock_then_posts() {
        let path = tmp_path("comment-lock-stale");
        let live_run = live();
        comment_queue(&path);
        let ruleset = shipped_ruleset();
        let source = FakeSource::new(vec![]).with_show("obs:123", Ok(obs_pr_with_reviews(vec![])));
        let mut store = Queue::open(&path).unwrap();
        let mut queue = ReviewQueue::new(&mut store);
        // A lock taken at 100 with no progress is stale by 5000
        // (held over an hour, no progress for over half an hour):
        // the arm reclaims it, then acts on the record.
        assert!(queue
            .lock_record("default", "obs:123", "other", 100, &live_run)
            .unwrap());
        let report = comment_on(
            &source,
            PullRequestBackend::Obs,
            &test_instance(),
            &mut queue,
            &test_config(),
            5000,
            &live_run,
            &ruleset,
            &ActionBudget::for_tests(),
            None,
        );
        assert_eq!(report.posted, 1);
        let record = queue.find("default", "obs:123").unwrap();
        assert_eq!(record.status, "actioned");
        assert!(record.lock.is_none());
        queue.save(&live_run).unwrap();
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn comment_on_skips_record_in_cooldown_then_posts_after() {
        let path = tmp_path("comment-cooldown");
        let live_run = live();
        comment_queue(&path);
        let ruleset = shipped_ruleset();
        let source = FakeSource::new(vec![]).with_show("obs:123", Ok(obs_pr_with_reviews(vec![])));
        let mut store = Queue::open(&path).unwrap();
        let mut queue = ReviewQueue::new(&mut store);
        // Mark the record self-filed at epoch 1000: the reviewer
        // must not act until 87400 (24 hours).
        assert!(queue.record_self_filed("default", "obs:123", 1000, &live_run));
        queue.save(&live_run).unwrap();
        // During the cooldown the stage posts nothing and counts
        // the skip; the record stays open with its action decided.
        let report = comment_on(
            &source,
            PullRequestBackend::Obs,
            &test_instance(),
            &mut queue,
            &test_config(),
            1000,
            &live_run,
            &ruleset,
            &ActionBudget::for_tests(),
            None,
        );
        assert_eq!(report.posted, 0);
        assert_eq!(report.skipped_other, 1);
        assert!(source.posted().is_empty());
        assert_eq!(queue.find("default", "obs:123").unwrap().status, "triaged");
        // After the cooldown the same stage posts.
        let report = comment_on(
            &source,
            PullRequestBackend::Obs,
            &test_instance(),
            &mut queue,
            &test_config(),
            1000 + 86_400,
            &live_run,
            &ruleset,
            &ActionBudget::for_tests(),
            None,
        );
        assert_eq!(report.posted, 1);
        assert_eq!(source.posted().len(), 1);
        queue.save(&live_run).unwrap();
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn comment_on_posts_hotfix_before_routine() {
        let path = tmp_path("comment-order");
        let live_run = live();
        {
            let mut store = Queue::open(&path).unwrap();
            let mut queue = ReviewQueue::new(&mut store);
            // Routine first in the queue, hotfix second: the stage
            // still posts the hotfix first (the actionable order:
            // hotfix ahead of routine, behind security).
            queue.upsert(ReviewRecord::new(
                "obs:123",
                "default",
                "obs",
                "bump foo",
                "someone",
                Some(fake_pr_binding()),
            ));
            let mut hotfix = ReviewRecord::new(
                "obs:124",
                "default",
                "obs",
                "fix typo",
                "someone",
                Some(fake_pr_binding()),
            );
            hotfix.hotfix = true;
            queue.upsert(hotfix);
            for reference in ["obs:123", "obs:124"] {
                queue.set_signal_snapshot(
                    "default",
                    reference,
                    serde_json::to_value(base_snapshot()).unwrap(),
                );
            }
            queue.save(&live_run).unwrap();
        }
        {
            let mut store = Queue::open(&path).unwrap();
            classify_records("review_ruleset.json", &mut store, &live_run, None).unwrap();
        }
        let ruleset = shipped_ruleset();
        let source = FakeSource::new(vec![])
            .with_show("obs:123", Ok(obs_pr_with_reviews(vec![])))
            .with_show(
                "obs:124",
                Ok(fake_pr(
                    PullRequestRef::Obs(124),
                    PullRequestStatus::Open,
                    "devel:foo/foo",
                    None,
                )),
            );
        let mut store = Queue::open(&path).unwrap();
        let mut queue = ReviewQueue::new(&mut store);
        let report = comment_on(
            &source,
            PullRequestBackend::Obs,
            &test_instance(),
            &mut queue,
            &test_config(),
            1000,
            &live_run,
            &ruleset,
            &ActionBudget::for_tests(),
            None,
        );
        assert_eq!(report.posted, 2);
        let posted = source.posted();
        assert_eq!(posted.len(), 2);
        assert_eq!(posted[0].0, "obs:124");
        assert_eq!(posted[1].0, "obs:123");
        queue.save(&live_run).unwrap();
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn comment_on_uses_config_priority_overrides() {
        // The acting stage dispatches from actionable_prioritized
        // with the run's real config, not the default-config
        // actionable(): demoting the hotfix to routine flips the
        // posting order.
        use crate::config::{Priority, PriorityOverride};
        let path = tmp_path("comment-order-override");
        let live_run = live();
        {
            let mut store = Queue::open(&path).unwrap();
            let mut queue = ReviewQueue::new(&mut store);
            queue.upsert(ReviewRecord::new(
                "obs:123",
                "default",
                "obs",
                "bump foo",
                "someone",
                Some(fake_pr_binding()),
            ));
            let mut hotfix = ReviewRecord::new(
                "obs:124",
                "default",
                "obs",
                "fix typo",
                "someone",
                Some(fake_pr_binding()),
            );
            hotfix.hotfix = true;
            queue.upsert(hotfix);
            for reference in ["obs:123", "obs:124"] {
                queue.set_signal_snapshot(
                    "default",
                    reference,
                    serde_json::to_value(base_snapshot()).unwrap(),
                );
            }
            queue.save(&live_run).unwrap();
        }
        {
            let mut store = Queue::open(&path).unwrap();
            classify_records("review_ruleset.json", &mut store, &live_run, None).unwrap();
        }
        let ruleset = shipped_ruleset();
        let source = FakeSource::new(vec![])
            .with_show("obs:123", Ok(obs_pr_with_reviews(vec![])))
            .with_show(
                "obs:124",
                Ok(fake_pr(
                    PullRequestRef::Obs(124),
                    PullRequestStatus::Open,
                    "devel:foo/foo",
                    None,
                )),
            );
        let mut config = test_config();
        config.priority_overrides = vec![PriorityOverride {
            handle: "obs:124".to_string(),
            priority: Priority::Routine,
        }];
        let mut store = Queue::open(&path).unwrap();
        let mut queue = ReviewQueue::new(&mut store);
        let report = comment_on(
            &source,
            PullRequestBackend::Obs,
            &test_instance(),
            &mut queue,
            &config,
            1000,
            &live_run,
            &ruleset,
            &ActionBudget::for_tests(),
            None,
        );
        assert_eq!(report.posted, 2);
        let posted = source.posted();
        assert_eq!(posted.len(), 2);
        assert_eq!(posted[0].0, "obs:123");
        assert_eq!(posted[1].0, "obs:124");
        queue.save(&live_run).unwrap();
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn comment_on_adopts_server_comment() {
        let path = tmp_path("comment-adopt");
        let live_run = live();
        comment_queue(&path);
        let ruleset = shipped_ruleset();
        let snapshot = base_snapshot();
        let verdict = classify(&ruleset, &snapshot);
        let body = triage_comment_body(&snapshot, &verdict);
        let server_comment = ReviewComment {
            id: 99,
            author: "freshcrab".to_string(),
            created: "0".to_string(),
            body,
            parent_id: None,
            diff_target: None,
            diff_file: None,
            diff_line: None,
        };
        let source = FakeSource::new(vec![])
            .with_show("obs:123", Ok(obs_pr_with_reviews(vec![])))
            .with_comments("obs:123", vec![server_comment]);
        let mut store = Queue::open(&path).unwrap();
        let mut queue = ReviewQueue::new(&mut store);
        let report = comment_on(
            &source,
            PullRequestBackend::Obs,
            &test_instance(),
            &mut queue,
            &test_config(),
            1000,
            &live_run,
            &ruleset,
            &ActionBudget::for_tests(),
            None,
        );
        assert_eq!(report.posted, 0);
        assert_eq!(report.skipped_adopted, 1);
        assert!(source.posted().is_empty());
        let record = queue.find("default", "obs:123").unwrap();
        assert_eq!(record.action_history.len(), 1);
        assert_eq!(record.action_history[0].id, "99");
        queue.save(&live_run).unwrap();
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn comment_on_dry_run_plans_only() {
        let path = tmp_path("comment-dry");
        comment_queue(&path);
        let ruleset = shipped_ruleset();
        let source = FakeSource::new(vec![]).with_show("obs:123", Ok(obs_pr_with_reviews(vec![])));
        let mut store = Queue::open(&path).unwrap();
        let mut queue = ReviewQueue::new(&mut store);
        let report = comment_on(
            &source,
            PullRequestBackend::Obs,
            &test_instance(),
            &mut queue,
            &test_config(),
            1000,
            &dry(),
            &ruleset,
            &ActionBudget::for_tests(),
            None,
        );
        assert_eq!(report.posted, 0);
        assert_eq!(report.planned, 1);
        assert!(source.posted().is_empty());
        let record = queue.find("default", "obs:123").unwrap();
        assert!(record.action_history.is_empty());
        assert_eq!(record.status, "triaged");
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn comment_on_dry_run_spends_budget() {
        // A dry-run plan spends a budget slot, so the plan is
        // accurate: with the budget pre-spent to 24, one plan
        // exhausts it and the next plan is skipped.
        let path = tmp_path("comment-dry-budget");
        comment_queue(&path);
        let ruleset = shipped_ruleset();
        let source = FakeSource::new(vec![]).with_show("obs:123", Ok(obs_pr_with_reviews(vec![])));
        let mut store = Queue::open(&path).unwrap();
        let mut queue = ReviewQueue::new(&mut store);
        let budget = ActionBudget::for_tests();
        for _ in 0..24 {
            budget.spend();
        }
        let report = comment_on(
            &source,
            PullRequestBackend::Obs,
            &test_instance(),
            &mut queue,
            &test_config(),
            1000,
            &dry(),
            &ruleset,
            &budget,
            None,
        );
        assert_eq!(report.planned, 1);
        assert!(source.posted().is_empty());
        let report = comment_on(
            &source,
            PullRequestBackend::Obs,
            &test_instance(),
            &mut queue,
            &test_config(),
            1000,
            &dry(),
            &ruleset,
            &budget,
            None,
        );
        assert_eq!(report.planned, 0);
        assert_eq!(report.skipped_other, 1);
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn comment_on_skips_stale_verdict() {
        let path = tmp_path("comment-stale");
        let live_run = live();
        comment_queue(&path);
        // A different ruleset re-derives a different verdict (an
        // empty ruleset: everything falls through to human), so
        // the stored `comment` verdict is stale and skipped.
        let ruleset = Ruleset::load_text(r#"{"version": "2", "rules": []}"#).unwrap();
        let source = FakeSource::new(vec![]);
        let mut store = Queue::open(&path).unwrap();
        let mut queue = ReviewQueue::new(&mut store);
        let report = comment_on(
            &source,
            PullRequestBackend::Obs,
            &test_instance(),
            &mut queue,
            &test_config(),
            1000,
            &live_run,
            &ruleset,
            &ActionBudget::for_tests(),
            None,
        );
        assert_eq!(report.posted, 0);
        assert_eq!(report.skipped_other, 1);
        assert!(source.posted().is_empty());
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn comment_on_reposts_on_change() {
        let path = tmp_path("comment-change");
        let live_run = live();
        comment_queue(&path);
        let ruleset = shipped_ruleset();
        let source = FakeSource::new(vec![]).with_show("obs:123", Ok(obs_pr_with_reviews(vec![])));
        let mut store = Queue::open(&path).unwrap();
        let mut queue = ReviewQueue::new(&mut store);
        let report = comment_on(
            &source,
            PullRequestBackend::Obs,
            &test_instance(),
            &mut queue,
            &test_config(),
            1000,
            &live_run,
            &ruleset,
            &ActionBudget::for_tests(),
            None,
        );
        assert_eq!(report.posted, 1);
        // The review lands (approved): the verdict is still a
        // clean bump, but the snapshot — and the comment body —
        // changed, so the run posts again.
        let mut approved = base_snapshot();
        approved.review.state = "approved".to_string();
        queue.set_signal_snapshot(
            "default",
            "obs:123",
            serde_json::to_value(approved).unwrap(),
        );
        let report = comment_on(
            &source,
            PullRequestBackend::Obs,
            &test_instance(),
            &mut queue,
            &test_config(),
            1000,
            &live_run,
            &ruleset,
            &ActionBudget::for_tests(),
            None,
        );
        assert_eq!(report.posted, 1);
        assert_eq!(source.posted().len(), 2);
        let record = queue.find("default", "obs:123").unwrap();
        assert_eq!(record.action_history.len(), 2);
        queue.save(&live_run).unwrap();
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn comment_on_skips_closed_or_retargeted() {
        // The live re-check fails closed: a closed request, or
        // one whose head moved since classify, is never
        // commented on.
        let path = tmp_path("comment-closed");
        let live_run = live();
        comment_queue(&path);
        let ruleset = shipped_ruleset();
        let closed = fake_pr(
            PullRequestRef::Obs(123),
            PullRequestStatus::Closed,
            "devel:foo/foo",
            None,
        );
        let source = FakeSource::new(vec![]).with_show("obs:123", Ok(closed));
        let mut store = Queue::open(&path).unwrap();
        let mut queue = ReviewQueue::new(&mut store);
        let report = comment_on(
            &source,
            PullRequestBackend::Obs,
            &test_instance(),
            &mut queue,
            &test_config(),
            1000,
            &live_run,
            &ruleset,
            &ActionBudget::for_tests(),
            None,
        );
        assert_eq!(report.posted, 0);
        assert_eq!(report.skipped_other, 1);
        assert!(source.posted().is_empty());
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));

        let path = tmp_path("comment-retarget");
        comment_queue(&path);
        let mut moved = obs_pr_with_reviews(vec![]);
        moved.source.commit = Some("other-rev".to_string());
        let source = FakeSource::new(vec![]).with_show("obs:123", Ok(moved));
        let mut store = Queue::open(&path).unwrap();
        let mut queue = ReviewQueue::new(&mut store);
        let report = comment_on(
            &source,
            PullRequestBackend::Obs,
            &test_instance(),
            &mut queue,
            &test_config(),
            1000,
            &live_run,
            &ruleset,
            &ActionBudget::for_tests(),
            None,
        );
        assert_eq!(report.posted, 0);
        assert_eq!(report.skipped_other, 1);
        assert!(source.posted().is_empty());
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn comment_on_skips_not_refreshed() {
        // A snapshot this run did not refresh is never acted
        // on, even when the verdict and binding are current.
        let path = tmp_path("comment-stale-snapshot");
        let live_run = live();
        comment_queue(&path);
        let ruleset = shipped_ruleset();
        let source = FakeSource::new(vec![]).with_show("obs:123", Ok(obs_pr_with_reviews(vec![])));
        let mut store = Queue::open(&path).unwrap();
        let mut queue = ReviewQueue::new(&mut store);
        let report = comment_on(
            &source,
            PullRequestBackend::Obs,
            &test_instance(),
            &mut queue,
            &test_config(),
            1000,
            &live_run,
            &ruleset,
            &ActionBudget::for_tests(),
            Some("run-token"),
        );
        assert_eq!(report.posted, 0);
        assert_eq!(report.skipped_not_refreshed, 1);
        assert!(source.posted().is_empty());
        // After the refresh stamps the token, the same run
        // posts.
        {
            let mut snapshot = base_snapshot();
            snapshot.freshness = "run-token".to_string();
            queue.set_signal_snapshot(
                "default",
                "obs:123",
                serde_json::to_value(snapshot).unwrap(),
            );
            queue.save(&live_run).unwrap();
        }
        let report = comment_on(
            &source,
            PullRequestBackend::Obs,
            &test_instance(),
            &mut queue,
            &test_config(),
            1000,
            &live_run,
            &ruleset,
            &ActionBudget::for_tests(),
            Some("run-token"),
        );
        assert_eq!(report.posted, 1);
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn comment_on_rejects_foreign_same_body_comment() {
        // The deterministic body alone is not an identity: a
        // comment with the same body posted by someone else is
        // not adopted, and neither is a threaded reply by
        // freshcrab.
        let path = tmp_path("comment-foreign");
        let live_run = live();
        comment_queue(&path);
        let ruleset = shipped_ruleset();
        let snapshot = base_snapshot();
        let verdict = classify(&ruleset, &snapshot);
        let body = triage_comment_body(&snapshot, &verdict);
        let foreign = ReviewComment {
            id: 99,
            author: "mallory".to_string(),
            created: "0".to_string(),
            body: body.clone(),
            parent_id: None,
            diff_target: None,
            diff_file: None,
            diff_line: None,
        };
        let source = FakeSource::new(vec![])
            .with_show("obs:123", Ok(obs_pr_with_reviews(vec![])))
            .with_comments("obs:123", vec![foreign]);
        let mut store = Queue::open(&path).unwrap();
        let mut queue = ReviewQueue::new(&mut store);
        let report = comment_on(
            &source,
            PullRequestBackend::Obs,
            &test_instance(),
            &mut queue,
            &test_config(),
            1000,
            &live_run,
            &ruleset,
            &ActionBudget::for_tests(),
            None,
        );
        assert_eq!(report.posted, 1);
        assert_eq!(report.skipped_adopted, 0);
        assert_eq!(source.posted().len(), 1);
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));

        let path = tmp_path("comment-threaded");
        comment_queue(&path);
        let threaded = ReviewComment {
            id: 100,
            author: "freshcrab".to_string(),
            created: "0".to_string(),
            body: body.clone(),
            parent_id: Some(5),
            diff_target: None,
            diff_file: None,
            diff_line: None,
        };
        let source = FakeSource::new(vec![])
            .with_show("obs:123", Ok(obs_pr_with_reviews(vec![])))
            .with_comments("obs:123", vec![threaded]);
        let mut store = Queue::open(&path).unwrap();
        let mut queue = ReviewQueue::new(&mut store);
        let report = comment_on(
            &source,
            PullRequestBackend::Obs,
            &test_instance(),
            &mut queue,
            &test_config(),
            1000,
            &live_run,
            &ruleset,
            &ActionBudget::for_tests(),
            None,
        );
        assert_eq!(report.posted, 1);
        assert_eq!(report.skipped_adopted, 0);
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));

        // A diff comment by freshcrab with the same body is not
        // adopted either: adoption is top-level comments only.
        let path = tmp_path("comment-diff");
        comment_queue(&path);
        let diff_comment = ReviewComment {
            id: 101,
            author: "freshcrab".to_string(),
            created: "0".to_string(),
            body: body.clone(),
            parent_id: None,
            diff_target: Some("src/foo.spec".to_string()),
            diff_file: Some("foo.spec".to_string()),
            diff_line: Some(1),
        };
        let source = FakeSource::new(vec![])
            .with_show("obs:123", Ok(obs_pr_with_reviews(vec![])))
            .with_comments("obs:123", vec![diff_comment]);
        let mut store = Queue::open(&path).unwrap();
        let mut queue = ReviewQueue::new(&mut store);
        let report = comment_on(
            &source,
            PullRequestBackend::Obs,
            &test_instance(),
            &mut queue,
            &test_config(),
            1000,
            &live_run,
            &ruleset,
            &ActionBudget::for_tests(),
            None,
        );
        assert_eq!(report.posted, 1);
        assert_eq!(report.skipped_adopted, 0);
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    // Step 6: request-changes action.

    /// A ruleset whose one rule matches the clean bump snapshot
    /// and yields `request-changes`: the driver acts on the
    /// decided action, and the rule exists only so the tests can
    /// drive it — no shipped rule yields `request-changes` yet.
    fn test_reject_ruleset() -> Ruleset {
        Ruleset::load_text(
            r#"{"version": "9", "rules": [{"name": "test-reject", "when": [{"path": "diff.files", "op": "contains", "value": "foo.spec"}], "action": "request-changes", "message": "The test rule matches.", "question": "Why does the test rule match?"}]}"#,
        )
        .unwrap()
    }

    /// The binding `fake_pr` serves: source home:alice/foo at
    /// srcmd5, target devel:foo/foo at targetmd5.
    fn fake_pr_binding() -> ReviewBinding {
        ReviewBinding {
            source_repository: "home:alice/foo".to_string(),
            source_commit: Some("srcmd5".to_string()),
            target_repository: "devel:foo/foo".to_string(),
            target_commit: Some("targetmd5".to_string()),
        }
    }

    /// A queue file with one record (obs:123) carrying the
    /// binding `fake_pr` serves, the clean snapshot, and a
    /// `request-changes` verdict from the test ruleset.
    fn request_queue(path: &str) {
        let live_run = live();
        {
            let mut store = Queue::open(path).unwrap();
            let mut queue = ReviewQueue::new(&mut store);
            queue.upsert(ReviewRecord::new(
                "obs:123",
                "default",
                "obs",
                "bump foo",
                "someone",
                Some(fake_pr_binding()),
            ));
            queue.set_signal_snapshot(
                "default",
                "obs:123",
                serde_json::to_value(base_snapshot()).unwrap(),
            );
            assert!(queue.set_classification(
                "default",
                "obs:123",
                "auto",
                "request-changes",
                Some("test-reject"),
                "9"
            ));
            queue.save(&live_run).unwrap();
        }
    }

    // Step 7: accept action.

    /// The trivial snapshot: a changelog-only diff, everything
    /// else green — the `trivial-changelog-only` rule's case.
    fn trivial_snapshot() -> SignalSnapshot {
        let mut snapshot = base_snapshot();
        snapshot.diff.files = vec!["foo.changes".to_string()];
        snapshot.diff.spec_changed = false;
        snapshot.diff.version_bump_only = false;
        snapshot.diff.trivial_only = true;
        snapshot.diff.new_version = None;
        snapshot
    }

    /// A queue file with one record (obs:123) carrying the
    /// binding `fake_pr` serves, the trivial snapshot, and its
    /// `accept-trivial` verdict from the shipped ruleset.
    fn accept_queue(path: &str) {
        let live_run = live();
        {
            let mut store = Queue::open(path).unwrap();
            let mut queue = ReviewQueue::new(&mut store);
            queue.upsert(ReviewRecord::new(
                "obs:123",
                "default",
                "obs",
                "bump foo",
                "someone",
                Some(ReviewBinding {
                    source_repository: "home:alice/foo".to_string(),
                    source_commit: Some("srcmd5".to_string()),
                    target_repository: "devel:foo/foo".to_string(),
                    target_commit: Some("targetmd5".to_string()),
                }),
            ));
            queue.set_signal_snapshot(
                "default",
                "obs:123",
                serde_json::to_value(trivial_snapshot()).unwrap(),
            );
            queue.save(&live_run).unwrap();
        }
        {
            let mut store = Queue::open(path).unwrap();
            classify_records("review_ruleset.json", &mut store, &live_run, None).unwrap();
        }
    }

    // The follow-up tests run at a realistic epoch so the
    // approval timestamp gate can be exercised: the grace seeded
    // at `FOLLOW_UP_GRACE_UNTIL` (package tier, 7 days) started
    // at `FOLLOW_UP_GRACE_STARTED`, and an approval given an hour
    // later (`FOLLOW_UP_APPROVED_AT`) binds to the current head.
    const FOLLOW_UP_NOW: u64 = 1_767_225_600; // 2026-01-01T00:00:00Z
    const FOLLOW_UP_GRACE_UNTIL: u64 = 1_767_225_500; // expired at FOLLOW_UP_NOW
    const FOLLOW_UP_GRACE_FUTURE: u64 = 1_767_225_700; // still running at FOLLOW_UP_NOW
    const FOLLOW_UP_GRACE_STARTED: u64 = 1_766_620_700; // FOLLOW_UP_GRACE_UNTIL minus 7 package days
    const FOLLOW_UP_APPROVED_AT: &str = "2025-12-25T00:58:20Z"; // grace start + 1h
    const FOLLOW_UP_STALE_AT: &str = "2025-12-24T22:58:20Z"; // grace start - 1h

    /// The fingerprint the follow-up grace was seeded with: the
    /// classification of the trivial snapshot under the recorded
    /// binding and the shipped ruleset. Seeding anything else
    /// trips the enforce-path comparison.
    fn follow_up_fingerprint() -> String {
        content_fingerprint(
            &shipped_ruleset().version,
            &trivial_snapshot(),
            &Some(fake_pr_binding()),
        )
    }

    /// A queue file with one record (obs:123) carrying the binding
    /// `fake_pr` serves, the trivial snapshot, its `accept-trivial`
    /// verdict from the shipped ruleset, and a seeded grace
    /// expiring at `grace_until` (epoch seconds).
    fn follow_up_queue(path: &str, grace_until: u64) {
        let live_run = live();
        accept_queue(path);
        let mut store = Queue::open(path).unwrap();
        let mut queue = ReviewQueue::new(&mut store);
        let fingerprint = follow_up_fingerprint();
        assert!(queue.set_grace(
            "default",
            "obs:123",
            grace_until,
            "package",
            &fingerprint,
            FOLLOW_UP_GRACE_STARTED
        ));
        queue.save(&live_run).unwrap();
    }

    /// A changelog-only diff: the trivial fix the follow-up
    /// applies (the changes section of BUMP_DIFF on its own).
    const TRIVIAL_CHANGES_DIFF: &str = "diff --git a/foo.changes b/foo.changes\nindex 333..444 100644\n--- a/foo.changes\n+++ b/foo.changes\n@@ -1,3 +1,6 @@\n+-------------------------------------------------------------------\n+Tue Nov 24 2026 someone@example.com\n+\n+- Update to 1.1\n+\n -------------------------------------------------------------------\n Tue Nov 17 2026 someone@example.com\n";
    /// The same changelog-only diff touching a file name that
    /// escapes the checkout: the follow-up write must refuse it.
    const EVIL_CHANGES_DIFF: &str = "diff --git a/../evil.changes b/../evil.changes\nindex 333..444 100644\n--- a/../evil.changes\n+++ b/../evil.changes\n@@ -1,3 +1,6 @@\n+-------------------------------------------------------------------\n+Tue Nov 24 2026 someone@example.com\n+\n+- Update to 1.1\n+\n -------------------------------------------------------------------\n Tue Nov 17 2026 someone@example.com\n";

    #[test]
    fn parse_diff_trivial_only_escaping_file_name() {
        // The escaping name survives parsing as one file, and the
        // diff is still trivial-only: the escape check lives in
        // the write, not in the parser.
        let diff = parse_diff(EVIL_CHANGES_DIFF);
        assert_eq!(diff.files, vec!["../evil.changes"]);
        assert!(diff.trivial_only);
    }

    #[test]
    fn split_project_package_rejects_empty_halves() {
        assert_eq!(
            split_project_package("devel:foo/foo"),
            Some(("devel:foo", "foo"))
        );
        assert_eq!(split_project_package("/foo"), None);
        assert_eq!(split_project_package("foo/"), None);
        assert_eq!(split_project_package("foo"), None);
        assert_eq!(split_project_package(""), None);
    }

    #[test]
    fn grace_deadline_checked_arithmetic() {
        assert_eq!(grace_deadline(1000, 7), Some(1000 + 7 * 86_400));
        assert_eq!(grace_deadline(0, 0), Some(0));
        assert_eq!(grace_deadline(1000, u64::MAX), None);
        assert_eq!(grace_deadline(u64::MAX, 1), None);
        assert_eq!(grace_deadline(u64::MAX - 86_400 + 1, 1), None);
        assert_eq!(grace_deadline(u64::MAX - 86_400, 1), Some(u64::MAX));
    }

    #[test]
    fn grace_started_at_prefers_the_stored_seed() {
        // The seed stored at set_grace time is what the gate
        // reads: the deadline minus 7 package days is when the
        // running grace started, and a days edit after seeding
        // must not move it — so the stored seed wins even when
        // the tier no longer derives it.
        let path = tmp_path("grace-started-at");
        follow_up_queue(&path, FOLLOW_UP_GRACE_UNTIL);
        let mut store = Queue::open(&path).unwrap();
        let queue = ReviewQueue::new(&mut store);
        let record = queue.find("default", "obs:123").unwrap();
        assert_eq!(grace_started_at(record), Some(FOLLOW_UP_GRACE_STARTED));
        let mut mystery_tier = record.clone();
        mystery_tier.grace_tier = Some("mystery".to_string());
        assert_eq!(
            grace_started_at(&mystery_tier),
            Some(FOLLOW_UP_GRACE_STARTED)
        );
        // A stored seed past its own deadline is incoherent
        // (hand-edited): no seed, and the caller fails closed.
        let mut incoherent = record.clone();
        incoherent.grace_until = Some("100".to_string());
        assert_eq!(grace_started_at(&incoherent), None);
        // Without a stored seed (a grace seeded before the seed
        // was recorded) the seed derives from the deadline minus
        // the tier's days — and unreadable deadline, unknown
        // tier, or a deadline shorter than the tier still yield
        // no seed.
        let mut seedless = record.clone();
        seedless.grace_started = None;
        assert_eq!(grace_started_at(&seedless), Some(FOLLOW_UP_GRACE_STARTED));
        let mut bogus = seedless.clone();
        bogus.grace_until = Some("not-a-number".to_string());
        assert_eq!(grace_started_at(&bogus), None);
        bogus.grace_until = Some("100".to_string());
        assert_eq!(grace_started_at(&bogus), None);
        bogus.grace_until = Some(FOLLOW_UP_GRACE_UNTIL.to_string());
        bogus.grace_tier = Some("mystery".to_string());
        assert_eq!(grace_started_at(&bogus), None);
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn parse_approval_timestamp_accepts_obs_naive_utc() {
        // OBS review timestamps carry no offset; a missing offset
        // means UTC, and the naive form must read exactly like
        // the Z-suffixed one.
        assert_eq!(
            parse_approval_timestamp("2010-12-28T00:11:22"),
            parse_approval_timestamp("2010-12-28T00:11:22Z")
        );
        assert_eq!(
            parse_approval_timestamp("2025-12-25T00:58:20"),
            parse_approval_timestamp("2025-12-25T00:58:20Z")
        );
        assert_eq!(
            parse_approval_timestamp("2025-12-25T00:58:20.123"),
            parse_approval_timestamp("2025-12-25T00:58:20.123Z")
        );
        assert_eq!(parse_approval_timestamp(""), None);
        assert_eq!(parse_approval_timestamp("not-a-time"), None);
        assert_eq!(parse_approval_timestamp("2025-12-25"), None);
    }

    #[test]
    fn accept_trivial_on_skips_overflow_grace_deadline() {
        let path = tmp_path("accept-overflow");
        let live_run = live();
        {
            let mut store = Queue::open(&path).unwrap();
            let mut queue = ReviewQueue::new(&mut store);
            let mut record = ReviewRecord::new(
                "obs:123",
                "default",
                "obs",
                "bump foo",
                "someone",
                Some(ReviewBinding {
                    source_repository: "home:alice/foo".to_string(),
                    source_commit: Some("srcmd5".to_string()),
                    target_repository: "devel:foo/foo".to_string(),
                    target_commit: Some("targetmd5".to_string()),
                }),
            );
            // Days from the hand-editable queue store: large
            // enough that days * 86_400 + now overflows a u64.
            record.grace_periods.package_maintainer_days = u64::MAX;
            queue.upsert(record);
            queue.set_signal_snapshot(
                "default",
                "obs:123",
                serde_json::to_value(trivial_snapshot()).unwrap(),
            );
            queue.save(&live_run).unwrap();
        }
        {
            let mut store = Queue::open(&path).unwrap();
            classify_records("review_ruleset.json", &mut store, &live_run, None).unwrap();
        }
        let ruleset = shipped_ruleset();
        let source = FakeSource::new(vec![])
            .with_show("obs:123", Ok(obs_pr_with_reviews(vec![])))
            .with_maintainers("devel:foo", "foo", Ok(vec![named_role("alice")]));
        let mut store = Queue::open(&path).unwrap();
        let mut queue = ReviewQueue::new(&mut store);
        let report = accept_trivial_on(
            &source,
            PullRequestBackend::Obs,
            &test_instance(),
            &mut queue,
            &test_config(),
            1000,
            &live_run,
            &ruleset,
            &ActionBudget::for_tests(),
            None,
        );
        assert_eq!(report.posted, 0);
        assert_eq!(report.graces_started, 0);
        assert_eq!(report.skipped_other, 1);
        assert!(source.posted().is_empty());
        let record = queue.find("default", "obs:123").unwrap();
        assert!(record.grace_until.is_none());
        queue.save(&live_run).unwrap();
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn accept_trivial_on_skips_malformed_target_repository() {
        let path = tmp_path("accept-malformed-target");
        let live_run = live();
        {
            let mut store = Queue::open(&path).unwrap();
            let mut queue = ReviewQueue::new(&mut store);
            queue.upsert(ReviewRecord::new(
                "obs:123",
                "default",
                "obs",
                "bump foo",
                "someone",
                Some(ReviewBinding {
                    source_repository: "home:alice/foo".to_string(),
                    source_commit: Some("srcmd5".to_string()),
                    target_repository: "devel:foo/foo".to_string(),
                    target_commit: Some("targetmd5".to_string()),
                }),
            ));
            // `/foo` names no project: the tier guard must skip
            // with a clear reason, never read maintainers for an
            // empty project.
            let mut snapshot = trivial_snapshot();
            snapshot.target_repository = "/foo".to_string();
            queue.set_signal_snapshot(
                "default",
                "obs:123",
                serde_json::to_value(snapshot).unwrap(),
            );
            queue.save(&live_run).unwrap();
        }
        {
            let mut store = Queue::open(&path).unwrap();
            classify_records("review_ruleset.json", &mut store, &live_run, None).unwrap();
        }
        let ruleset = shipped_ruleset();
        let source = FakeSource::new(vec![]).with_show("obs:123", Ok(obs_pr_with_reviews(vec![])));
        let mut store = Queue::open(&path).unwrap();
        let mut queue = ReviewQueue::new(&mut store);
        let report = accept_trivial_on(
            &source,
            PullRequestBackend::Obs,
            &test_instance(),
            &mut queue,
            &test_config(),
            1000,
            &live_run,
            &ruleset,
            &ActionBudget::for_tests(),
            None,
        );
        assert_eq!(report.posted, 0);
        assert_eq!(report.graces_started, 0);
        assert_eq!(report.skipped_other, 1);
        assert!(source.posted().is_empty());
        queue.save(&live_run).unwrap();
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn read_signals_malformed_target_names_the_reason() {
        // A target that names no project/package reads unknown with
        // the reason carried, mirroring the source arm. The reason
        // is observability, not a classification input for a
        // third-party submission: refresh drops a malformed-target
        // snapshot as out of scope before classify ever sees it
        // (watched_repository rejects the shape), so the failed-read
        // rule cannot see this reason. An own filing stays in scope
        // on its filing identity — the pool and maintenance
        // exclusions aside, which always win — so the same reason
        // reaches classify there and the failed-read rule escalates it.
        let pr = fake_pr(
            PullRequestRef::Obs(123),
            PullRequestStatus::Open,
            "/foo",
            None,
        );
        let source = FakeSource::new(vec![])
            .with_show("obs:123", Ok(pr))
            .with_obs_request(123, Ok(obs_request_single_submit(123)))
            .with_diff("obs:123", Ok(BUMP_DIFF.to_string()))
            .with_build(
                "home:alice",
                "foo",
                Ok(build_matrix(vec![
                    ("openSUSE_Tumbleweed", "x86_64", "succeeded"),
                    ("openSUSE_Tumbleweed", "aarch64", "succeeded"),
                    ("openSUSE_Leap_16.0", "x86_64", "succeeded"),
                    ("openSUSE_Leap_16.0", "aarch64", "succeeded"),
                ])),
            );
        let record = signal_record("obs:123", "obs");
        let snapshot = read_signals(&source, &record, &test_config(), &[], "test-token");
        assert_eq!(snapshot.build.target_status, "unknown");
        assert_eq!(snapshot.build.status, "all_green");
        assert_eq!(
            snapshot.read_errors,
            vec!["target_build: target names no project/package to build".to_string()]
        );
    }

    #[test]
    fn upsert_binding_change_drops_grace() {
        let path = tmp_path("upsert-grace-drop");
        let live_run = live();
        let mut store = Queue::open(&path).unwrap();
        let mut queue = ReviewQueue::new(&mut store);
        let mut record = ReviewRecord::new(
            "obs:123",
            "default",
            "obs",
            "bump foo",
            "someone",
            Some(fake_pr_binding()),
        );
        queue.upsert(record.clone());
        assert!(queue.set_grace("default", "obs:123", 606800, "package", "fp1", 2000));
        let mut moved = fake_pr_binding();
        moved.source_commit = Some("other-rev".to_string());
        record.binding = Some(moved);
        queue.upsert(record);
        let record = queue.find("default", "obs:123").unwrap();
        assert!(record.grace_until.is_none());
        assert!(record.grace_tier.is_none());
        assert!(record.grace_fingerprint.is_none());
        assert!(record
            .audit_log
            .iter()
            .any(|l| l.contains("binding changed; grace dropped")));
        queue.save(&live_run).unwrap();
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn set_classification_leaving_accept_trivial_drops_grace() {
        let path = tmp_path("classify-grace-drop");
        let live_run = live();
        let mut store = Queue::open(&path).unwrap();
        let mut queue = ReviewQueue::new(&mut store);
        queue.upsert(ReviewRecord::new(
            "obs:123",
            "default",
            "obs",
            "bump foo",
            "someone",
            Some(fake_pr_binding()),
        ));
        assert!(queue.set_grace("default", "obs:123", 606800, "package", "fp1", 2000));
        assert!(queue.set_classification(
            "default",
            "obs:123",
            "auto",
            "comment",
            Some("clean-bump"),
            "1"
        ));
        let record = queue.find("default", "obs:123").unwrap();
        assert!(record.grace_until.is_none());
        assert!(record.grace_tier.is_none());
        assert!(record.grace_fingerprint.is_none());
        assert!(record
            .audit_log
            .iter()
            .any(|l| l.contains("classification left accept-trivial; grace dropped")));
        queue.save(&live_run).unwrap();
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn set_classification_accept_trivial_keeps_grace() {
        let path = tmp_path("classify-grace-keep");
        let live_run = live();
        let mut store = Queue::open(&path).unwrap();
        let mut queue = ReviewQueue::new(&mut store);
        queue.upsert(ReviewRecord::new(
            "obs:123",
            "default",
            "obs",
            "bump foo",
            "someone",
            Some(fake_pr_binding()),
        ));
        assert!(queue.set_grace("default", "obs:123", 606800, "package", "fp1", 2000));
        assert!(queue.set_classification(
            "default",
            "obs:123",
            "auto",
            "accept-trivial",
            Some("trivial-changelog-only"),
            "2"
        ));
        let record = queue.find("default", "obs:123").unwrap();
        assert_eq!(record.grace_until.as_deref(), Some("606800"));
        assert_eq!(record.grace_tier.as_deref(), Some("package"));
        queue.save(&live_run).unwrap();
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn accept_trivial_on_dry_run_grace_plan_spends_no_budget() {
        // The check's power must not depend on processing order:
        // with obs:123 first, a spending grace plan would starve
        // the comment plan; with obs:124 first, a gating grace
        // plan would skip the grace. Both orders assert the
        // designed behaviour — the grace plan neither spends the
        // shared budget nor gates on it (starting a grace is a
        // local write; live spends nothing on it).
        dry_run_grace_plan_budget(["obs:123", "obs:124"]);
        dry_run_grace_plan_budget(["obs:124", "obs:123"]);
    }

    fn dry_run_grace_plan_budget(insertion: [&str; 2]) {
        let path = tmp_path("accept-dry-grace-budget");
        let live_run = live();
        {
            let mut store = Queue::open(&path).unwrap();
            let mut queue = ReviewQueue::new(&mut store);
            for reference in insertion {
                queue.upsert(ReviewRecord::new(
                    reference,
                    "default",
                    "obs",
                    "bump foo",
                    "someone",
                    Some(fake_pr_binding()),
                ));
                queue.set_signal_snapshot(
                    "default",
                    reference,
                    serde_json::to_value(trivial_snapshot()).unwrap(),
                );
            }
            queue.save(&live_run).unwrap();
        }
        {
            let mut store = Queue::open(&path).unwrap();
            classify_records("review_ruleset.json", &mut store, &live_run, None).unwrap();
        }
        let ruleset = shipped_ruleset();
        let snapshot = trivial_snapshot();
        let verdict = classify(&ruleset, &snapshot);
        let body = format!(
            "{}\ngrace: the owner has 7 days (package maintainer) to fix the trivial finding.",
            triage_comment_body(&snapshot, &verdict)
        );
        let server_comment = ReviewComment {
            id: 99,
            author: "freshcrab".to_string(),
            created: "0".to_string(),
            body,
            parent_id: None,
            diff_target: None,
            diff_file: None,
            diff_line: None,
        };
        // obs:123's comment is already on the server, so its
        // grace is planned, never posted; obs:124 still needs
        // its comment planned. A one-unit budget separates the
        // two: if the grace plan spent, the comment plan would
        // not fit — and in the reverse order, if the grace plan
        // gated on the budget, it would not be planned.
        let source = FakeSource::new(vec![])
            .with_show("obs:123", Ok(obs_pr_with_reviews(vec![])))
            .with_show("obs:124", Ok(obs_pr_with_reviews(vec![])))
            .with_comments("obs:123", vec![server_comment])
            .with_maintainers("devel:foo", "foo", Ok(vec![named_role("alice")]));
        let mut store = Queue::open(&path).unwrap();
        let mut queue = ReviewQueue::new(&mut store);
        // The scenarios pin their behaviour only if the arm
        // processes the records in insertion order: assert
        // the premise (the stable sorts preserve it for
        // equal keys) instead of assuming it.
        let order: Vec<&str> = queue
            .actionable_prioritized(&test_config(), 1000)
            .iter()
            .map(|r| r.reference.as_str())
            .collect();
        assert_eq!(order, insertion);
        let report = accept_trivial_on(
            &source,
            PullRequestBackend::Obs,
            &test_instance(),
            &mut queue,
            &test_config(),
            1000,
            &dry(),
            &ruleset,
            &ActionBudget::for_tests_with_run_limit(1),
            None,
        );
        assert_eq!(report.planned, 2);
        assert_eq!(report.skipped_other, 0);
        assert!(source.posted().is_empty());
        queue.save(&live_run).unwrap();
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn accept_trivial_on_reposts_when_adopted_grace_line_is_stale() {
        let path = tmp_path("accept-stale-grace-line");
        let live_run = live();
        accept_queue(&path);
        let ruleset = shipped_ruleset();
        let snapshot = trivial_snapshot();
        let verdict = classify(&ruleset, &snapshot);
        // The server comment carries an older tier (factory, 1
        // day) than the live read (package, 7 days): it must
        // not be adopted — a fresh comment posts with the
        // current duration instead of seeding a grace the owner
        // was never told.
        let body = format!(
            "{}\ngrace: the owner has 1 day (factory maintainer) to fix the trivial finding.",
            triage_comment_body(&snapshot, &verdict)
        );
        let server_comment = ReviewComment {
            id: 99,
            author: "freshcrab".to_string(),
            created: "0".to_string(),
            body,
            parent_id: None,
            diff_target: None,
            diff_file: None,
            diff_line: None,
        };
        let source = FakeSource::new(vec![])
            .with_show("obs:123", Ok(obs_pr_with_reviews(vec![])))
            .with_comments("obs:123", vec![server_comment])
            .with_maintainers("devel:foo", "foo", Ok(vec![named_role("alice")]));
        let mut store = Queue::open(&path).unwrap();
        let mut queue = ReviewQueue::new(&mut store);
        let report = accept_trivial_on(
            &source,
            PullRequestBackend::Obs,
            &test_instance(),
            &mut queue,
            &test_config(),
            1000,
            &live_run,
            &ruleset,
            &ActionBudget::for_tests(),
            None,
        );
        assert_eq!(report.posted, 1);
        assert_eq!(report.skipped_adopted, 0);
        assert_eq!(report.graces_started, 1);
        assert_eq!(source.posted().len(), 1);
        assert!(source.posted()[0]
            .1
            .body
            .contains("grace: the owner has 7 days (package maintainer)"));
        let record = queue.find("default", "obs:123").unwrap();
        assert_eq!(record.grace_tier.as_deref(), Some("package"));
        queue.save(&live_run).unwrap();
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn accept_trivial_on_posts_comment_and_starts_package_grace() {
        let path = tmp_path("accept-package");
        let live_run = live();
        accept_queue(&path);
        let ruleset = shipped_ruleset();
        let source = FakeSource::new(vec![])
            .with_show("obs:123", Ok(obs_pr_with_reviews(vec![])))
            .with_maintainers("devel:foo", "foo", Ok(vec![named_role("alice")]));
        let mut store = Queue::open(&path).unwrap();
        let mut queue = ReviewQueue::new(&mut store);
        let report = accept_trivial_on(
            &source,
            PullRequestBackend::Obs,
            &test_instance(),
            &mut queue,
            &test_config(),
            1000,
            &live_run,
            &ruleset,
            &ActionBudget::for_tests(),
            None,
        );
        assert_eq!(report.posted, 1);
        assert_eq!(report.graces_started, 1);
        assert_eq!(source.posted().len(), 1);
        assert!(source.posted()[0]
            .1
            .body
            .contains("grace: the owner has 7 days (package maintainer)"));
        let record = queue.find("default", "obs:123").unwrap();
        assert_eq!(record.status, "actioned");
        assert_eq!(record.action_history.len(), 1);
        assert_eq!(record.action_history[0].action, "comment");
        assert_eq!(record.grace_tier.as_deref(), Some("package"));
        assert_eq!(record.grace_until.as_deref(), Some("605800"));
        assert!(record.grace_fingerprint.is_some());
        // A re-run over the unchanged snapshot posts nothing and
        // restarts no grace.
        let report = accept_trivial_on(
            &source,
            PullRequestBackend::Obs,
            &test_instance(),
            &mut queue,
            &test_config(),
            1000,
            &live_run,
            &ruleset,
            &ActionBudget::for_tests(),
            None,
        );
        assert_eq!(report.posted, 0);
        assert_eq!(report.graces_started, 0);
        assert_eq!(report.skipped_unchanged, 1);
        assert_eq!(source.posted().len(), 1);
        queue.save(&live_run).unwrap();
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn accept_trivial_on_starts_factory_grace_when_no_maintainers() {
        let path = tmp_path("accept-factory");
        let live_run = live();
        accept_queue(&path);
        let ruleset = shipped_ruleset();
        let source = FakeSource::new(vec![])
            .with_show("obs:123", Ok(obs_pr_with_reviews(vec![])))
            .with_maintainers("devel:foo", "foo", Ok(vec![]));
        let mut store = Queue::open(&path).unwrap();
        let mut queue = ReviewQueue::new(&mut store);
        let report = accept_trivial_on(
            &source,
            PullRequestBackend::Obs,
            &test_instance(),
            &mut queue,
            &test_config(),
            1000,
            &live_run,
            &ruleset,
            &ActionBudget::for_tests(),
            None,
        );
        assert_eq!(report.posted, 1);
        assert_eq!(report.graces_started, 1);
        assert!(source.posted()[0]
            .1
            .body
            .contains("grace: the owner has 1 day (factory maintainer)"));
        let record = queue.find("default", "obs:123").unwrap();
        assert_eq!(record.grace_tier.as_deref(), Some("factory"));
        assert_eq!(record.grace_until.as_deref(), Some("87400"));
        queue.save(&live_run).unwrap();
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn follow_up_trivial_on_plans_the_write_in_dry_run() {
        // Expired grace + a human approval + a trivial fresh
        // diff: the write is planned, nothing written, no
        // approval evidence recorded — dry-run records nothing.
        let path = tmp_path("follow-up-plan");
        let dry_run = dry();
        follow_up_queue(&path, FOLLOW_UP_GRACE_UNTIL);
        let ruleset = shipped_ruleset();
        let source = FakeSource::new(vec![])
            .with_show(
                "obs:123",
                Ok(obs_pr_with_reviews(vec![review_opinion_at(
                    "user alice",
                    OpinionState::Approved,
                    FOLLOW_UP_APPROVED_AT,
                )])),
            )
            .with_diff("obs:123", Ok(TRIVIAL_CHANGES_DIFF.to_string()));
        let http = FakeHttpClient::new();
        let mut store = Queue::open(&path).unwrap();
        let mut queue = ReviewQueue::new(&mut store);
        let report = follow_up_trivial_on(
            &source,
            PullRequestBackend::Obs,
            &test_instance(),
            &mut queue,
            &test_config(),
            FOLLOW_UP_NOW,
            &dry_run,
            &ruleset,
            &ActionBudget::for_tests(),
            None,
            &http,
        );
        assert_eq!(report.planned, 1);
        assert_eq!(report.followed_up, 0);
        assert_eq!(report.awaiting_approval, 0);
        let record = queue.find("default", "obs:123").unwrap();
        assert!(record.approval_approver.is_none());
        assert!(record.grace_until.is_some());
        queue.save(&dry_run).unwrap();
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn follow_up_trivial_on_failed_intent_save_clears_intent() {
        // A follow-up whose intent save fails must not leave the
        // intent in memory: the write never happened, so a later
        // save must not persist an intent for it — the next run
        // retries the follow-up instead of escalating a parked
        // record.
        //
        // The fixture binding carries literal "srcmd5" /
        // "targetmd5" revisions, which are not revision
        // specifiers: the follow-up would fail validation before
        // ever recording an intent. The record's binding and the
        // served PR's binding both carry parseable revisions
        // here, and the grace is re-seeded under the new binding,
        // or the follow-up skips the record for a moved
        // fingerprint or a binding move.
        let path = tmp_path("follow-up-failed-intent-save");
        let live_run = live();
        let source_rev = "0123456789abcdef0123456789abcdef";
        let target_rev = "fedcba9876543210fedcba9876543210";
        follow_up_queue(&path, FOLLOW_UP_GRACE_UNTIL);
        {
            let mut store = Queue::open(&path).unwrap();
            let mut queue = ReviewQueue::new(&mut store);
            let binding = {
                let record = queue.record_mut("default", "obs:123").unwrap();
                let binding = record.binding.as_mut().unwrap();
                binding.source_commit = Some(source_rev.to_string());
                binding.target_commit = Some(target_rev.to_string());
                record.binding.clone()
            };
            let fingerprint =
                content_fingerprint(&shipped_ruleset().version, &trivial_snapshot(), &binding);
            assert!(queue.set_grace(
                "default",
                "obs:123",
                FOLLOW_UP_GRACE_UNTIL,
                "package",
                &fingerprint,
                FOLLOW_UP_GRACE_STARTED
            ));
            queue.save(&live_run).unwrap();
        }
        let ruleset = shipped_ruleset();
        let mut shown = obs_pr_with_reviews(vec![review_opinion_at(
            "user alice",
            OpinionState::Approved,
            FOLLOW_UP_APPROVED_AT,
        )]);
        shown.source.commit = Some(source_rev.to_string());
        shown.target.commit = Some(target_rev.to_string());
        let source = FakeSource::new(vec![])
            .with_show("obs:123", Ok(shown))
            .with_diff("obs:123", Ok(TRIVIAL_CHANGES_DIFF.to_string()));
        let http = FakeHttpClient::new();
        let mut store = Queue::open(&path).unwrap();
        let mut queue = ReviewQueue::new(&mut store);
        // Force the intent save to fail: the queue path becomes a
        // directory, so the atomic rename fails.
        fs::remove_file(&path).unwrap();
        fs::create_dir(&path).unwrap();
        let report = follow_up_trivial_on(
            &source,
            PullRequestBackend::Obs,
            &test_instance(),
            &mut queue,
            &test_config(),
            FOLLOW_UP_NOW,
            &live_run,
            &ruleset,
            &ActionBudget::for_tests(),
            None,
            &http,
        );
        assert_eq!(report.skipped_other, 1);
        assert_eq!(report.followed_up, 0);
        // The intent is cleared in the view: the write never
        // happened, so nothing marks this record as acted on.
        assert!(queue.action_intent("default", "obs:123").is_none());
        // The intent is cleared in the store, not only in the
        // follow-up's view: the failed save copied it there first.
        fs::remove_dir(&path).unwrap();
        queue.save(&live_run).unwrap();
        drop(queue);
        drop(store);
        let mut store = Queue::open(&path).unwrap();
        let queue = ReviewQueue::new(&mut store);
        assert!(queue.action_intent("default", "obs:123").is_none());
        drop(queue);
        drop(store);
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn follow_up_trivial_on_accepts_a_naive_obs_approval_timestamp() {
        // OBS review timestamps carry no offset: the approval
        // gate must read the naive form as UTC, or every real
        // OBS approval waits forever.
        let path = tmp_path("follow-up-naive-approval");
        let dry_run = dry();
        follow_up_queue(&path, FOLLOW_UP_GRACE_UNTIL);
        let ruleset = shipped_ruleset();
        let source = FakeSource::new(vec![])
            .with_show(
                "obs:123",
                Ok(obs_pr_with_reviews(vec![review_opinion_at(
                    "user alice",
                    OpinionState::Approved,
                    "2025-12-25T00:58:20",
                )])),
            )
            .with_diff("obs:123", Ok(TRIVIAL_CHANGES_DIFF.to_string()));
        let http = FakeHttpClient::new();
        let mut store = Queue::open(&path).unwrap();
        let mut queue = ReviewQueue::new(&mut store);
        let report = follow_up_trivial_on(
            &source,
            PullRequestBackend::Obs,
            &test_instance(),
            &mut queue,
            &test_config(),
            FOLLOW_UP_NOW,
            &dry_run,
            &ruleset,
            &ActionBudget::for_tests(),
            None,
            &http,
        );
        assert_eq!(report.planned, 1);
        assert_eq!(report.awaiting_approval, 0);
        assert_eq!(report.followed_up, 0);
        queue.save(&dry_run).unwrap();
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn follow_up_trivial_on_escalates_an_unreconciled_intent() {
        // A pending intent means a previous run recorded it and
        // may already have committed: the arm escalates for
        // manual handling instead of re-committing the follow-up.
        let path = tmp_path("follow-up-unreconciled-intent");
        let live_run = live();
        follow_up_queue(&path, FOLLOW_UP_GRACE_UNTIL);
        {
            let mut store = Queue::open(&path).unwrap();
            let mut queue = ReviewQueue::new(&mut store);
            assert!(queue
                .lock_record(
                    "default",
                    "obs:123",
                    REVIEWER_EXECUTOR,
                    FOLLOW_UP_NOW,
                    &live_run
                )
                .unwrap());
            assert!(queue.record_action_intent(
                "default",
                "obs:123",
                "follow-up write on obs:123",
                &live_run
            ));
            queue.save(&live_run).unwrap();
        }
        let ruleset = shipped_ruleset();
        let source = FakeSource::new(vec![])
            .with_show(
                "obs:123",
                Ok(obs_pr_with_reviews(vec![review_opinion_at(
                    "user alice",
                    OpinionState::Approved,
                    FOLLOW_UP_APPROVED_AT,
                )])),
            )
            .with_diff("obs:123", Ok(TRIVIAL_CHANGES_DIFF.to_string()));
        let http = FakeHttpClient::new();
        let mut store = Queue::open(&path).unwrap();
        let mut queue = ReviewQueue::new(&mut store);
        let report = follow_up_trivial_on(
            &source,
            PullRequestBackend::Obs,
            &test_instance(),
            &mut queue,
            &test_config(),
            FOLLOW_UP_NOW,
            &live_run,
            &ruleset,
            &ActionBudget::for_tests(),
            None,
            &http,
        );
        assert_eq!(report.escalated, 1);
        assert_eq!(report.followed_up, 0);
        let record = queue.find("default", "obs:123").unwrap();
        assert_eq!(record.status, "escalated");
        assert!(record.lock.is_none());
        queue.save(&live_run).unwrap();
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn follow_up_trivial_on_skips_without_an_approval() {
        // Expired grace, no approval on the fresh snapshot: the
        // item waits for the next run, never written.
        let path = tmp_path("follow-up-no-approval");
        let live_run = live();
        follow_up_queue(&path, FOLLOW_UP_GRACE_UNTIL);
        let ruleset = shipped_ruleset();
        let source = FakeSource::new(vec![])
            .with_show("obs:123", Ok(obs_pr_with_reviews(vec![])))
            .with_diff("obs:123", Ok(TRIVIAL_CHANGES_DIFF.to_string()));
        let http = FakeHttpClient::new();
        let mut store = Queue::open(&path).unwrap();
        let mut queue = ReviewQueue::new(&mut store);
        let report = follow_up_trivial_on(
            &source,
            PullRequestBackend::Obs,
            &test_instance(),
            &mut queue,
            &test_config(),
            FOLLOW_UP_NOW,
            &live_run,
            &ruleset,
            &ActionBudget::for_tests(),
            None,
            &http,
        );
        assert_eq!(report.awaiting_approval, 1);
        assert_eq!(report.followed_up, 0);
        assert_eq!(report.planned, 0);
        let record = queue.find("default", "obs:123").unwrap();
        assert!(record.approval_approver.is_none());
        queue.save(&live_run).unwrap();
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn follow_up_trivial_on_skips_when_the_grace_has_not_expired() {
        // The grace still runs: the record is not a target at
        // all, approval or not.
        let path = tmp_path("follow-up-unexpired");
        let live_run = live();
        follow_up_queue(&path, FOLLOW_UP_GRACE_FUTURE);
        let ruleset = shipped_ruleset();
        let source = FakeSource::new(vec![])
            .with_show(
                "obs:123",
                Ok(obs_pr_with_reviews(vec![review_opinion(
                    "user alice",
                    OpinionState::Approved,
                )])),
            )
            .with_diff("obs:123", Ok(TRIVIAL_CHANGES_DIFF.to_string()));
        let http = FakeHttpClient::new();
        let mut store = Queue::open(&path).unwrap();
        let mut queue = ReviewQueue::new(&mut store);
        let report = follow_up_trivial_on(
            &source,
            PullRequestBackend::Obs,
            &test_instance(),
            &mut queue,
            &test_config(),
            FOLLOW_UP_NOW,
            &live_run,
            &ruleset,
            &ActionBudget::for_tests(),
            None,
            &http,
        );
        assert_eq!(report.followed_up, 0);
        assert_eq!(report.planned, 0);
        assert_eq!(report.awaiting_approval, 0);
        let record = queue.find("default", "obs:123").unwrap();
        assert_eq!(record.grace_until.as_deref(), Some("1767225700"));
        queue.save(&live_run).unwrap();
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn follow_up_trivial_on_skips_a_non_trivial_fresh_diff() {
        // The fresh diff moved past the trivial fix (a version
        // bump, not a changelog-only change): skipped, never
        // written — the grace was seeded for the old content.
        let path = tmp_path("follow-up-nontrivial");
        let live_run = live();
        follow_up_queue(&path, FOLLOW_UP_GRACE_UNTIL);
        let ruleset = shipped_ruleset();
        let source = FakeSource::new(vec![])
            .with_show(
                "obs:123",
                Ok(obs_pr_with_reviews(vec![review_opinion_at(
                    "user alice",
                    OpinionState::Approved,
                    FOLLOW_UP_APPROVED_AT,
                )])),
            )
            .with_diff("obs:123", Ok(BUMP_DIFF.to_string()));
        let http = FakeHttpClient::new();
        let mut store = Queue::open(&path).unwrap();
        let mut queue = ReviewQueue::new(&mut store);
        let report = follow_up_trivial_on(
            &source,
            PullRequestBackend::Obs,
            &test_instance(),
            &mut queue,
            &test_config(),
            FOLLOW_UP_NOW,
            &live_run,
            &ruleset,
            &ActionBudget::for_tests(),
            None,
            &http,
        );
        assert_eq!(report.skipped_other, 1);
        assert_eq!(report.followed_up, 0);
        queue.save(&live_run).unwrap();
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn follow_up_trivial_on_skips_an_already_followed_up_record() {
        // A follow-up already recorded for the current
        // fingerprint is never written twice.
        let path = tmp_path("follow-up-twice");
        let dry_run = dry();
        follow_up_queue(&path, FOLLOW_UP_GRACE_UNTIL);
        let ruleset = shipped_ruleset();
        // Recorded under the content fingerprint: the dedup key
        // is the content fingerprint, like the grace.
        let fingerprint = follow_up_fingerprint();
        let source = FakeSource::new(vec![])
            .with_show(
                "obs:123",
                Ok(obs_pr_with_reviews(vec![review_opinion(
                    "user alice",
                    OpinionState::Approved,
                )])),
            )
            .with_diff("obs:123", Ok(TRIVIAL_CHANGES_DIFF.to_string()));
        let http = FakeHttpClient::new();
        let mut store = Queue::open(&path).unwrap();
        let mut queue = ReviewQueue::new(&mut store);
        assert!(queue.record_action("default", "obs:123", "follow-up", "1", &fingerprint));
        let report = follow_up_trivial_on(
            &source,
            PullRequestBackend::Obs,
            &test_instance(),
            &mut queue,
            &test_config(),
            FOLLOW_UP_NOW,
            &dry_run,
            &ruleset,
            &ActionBudget::for_tests(),
            None,
            &http,
        );
        assert_eq!(report.skipped_unchanged, 1);
        assert_eq!(report.planned, 0);
        assert_eq!(report.followed_up, 0);
        queue.save(&dry_run).unwrap();
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn follow_up_trivial_on_skips_a_followed_up_record_after_a_review_change() {
        // The dedup key is the content fingerprint: a review-only
        // change after the write landed must not defeat exactly-once.
        let path = tmp_path("follow-up-twice-review-change");
        let dry_run = dry();
        follow_up_queue(&path, FOLLOW_UP_GRACE_UNTIL);
        let ruleset = shipped_ruleset();
        let source = FakeSource::new(vec![])
            .with_show(
                "obs:123",
                Ok(obs_pr_with_reviews(vec![review_opinion(
                    "user alice",
                    OpinionState::Approved,
                )])),
            )
            .with_diff("obs:123", Ok(TRIVIAL_CHANGES_DIFF.to_string()));
        let http = FakeHttpClient::new();
        let mut store = Queue::open(&path).unwrap();
        let mut queue = ReviewQueue::new(&mut store);
        assert!(queue.record_action(
            "default",
            "obs:123",
            "follow-up",
            "1",
            &follow_up_fingerprint()
        ));
        // The review signal moves after the write: the stored
        // snapshot now carries the approval, so the full
        // fingerprint moved while the content fingerprint stands.
        let mut approved = trivial_snapshot();
        approved.review.state = "approved".to_string();
        approved.review.reviews = vec![ReviewEntry {
            reviewer: "alice".to_string(),
            state: "approved".to_string(),
            when: Some(FOLLOW_UP_APPROVED_AT.to_string()),
            event_id: None,
        }];
        queue.set_signal_snapshot(
            "default",
            "obs:123",
            serde_json::to_value(approved).unwrap(),
        );
        let report = follow_up_trivial_on(
            &source,
            PullRequestBackend::Obs,
            &test_instance(),
            &mut queue,
            &test_config(),
            FOLLOW_UP_NOW,
            &dry_run,
            &ruleset,
            &ActionBudget::for_tests(),
            None,
            &http,
        );
        assert_eq!(report.skipped_unchanged, 1);
        assert_eq!(report.planned, 0);
        assert_eq!(report.followed_up, 0);
        queue.save(&dry_run).unwrap();
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn follow_up_trivial_on_skips_the_acting_accounts_own_approval() {
        // The approval is addressed to the acting account itself
        // ("user freshcrab", the OBS form of the acting login):
        // the acting account never approves its own submissions,
        // so the item waits.
        let path = tmp_path("follow-up-self-approval");
        let live_run = live();
        follow_up_queue(&path, FOLLOW_UP_GRACE_UNTIL);
        let ruleset = shipped_ruleset();
        let source = FakeSource::new(vec![])
            .with_show(
                "obs:123",
                Ok(obs_pr_with_reviews(vec![review_opinion(
                    "user freshcrab",
                    OpinionState::Approved,
                )])),
            )
            .with_diff("obs:123", Ok(TRIVIAL_CHANGES_DIFF.to_string()));
        let http = FakeHttpClient::new();
        let mut store = Queue::open(&path).unwrap();
        let mut queue = ReviewQueue::new(&mut store);
        let report = follow_up_trivial_on(
            &source,
            PullRequestBackend::Obs,
            &test_instance(),
            &mut queue,
            &test_config(),
            FOLLOW_UP_NOW,
            &live_run,
            &ruleset,
            &ActionBudget::for_tests(),
            None,
            &http,
        );
        assert_eq!(report.awaiting_approval, 1);
        assert_eq!(report.followed_up, 0);
        queue.save(&live_run).unwrap();
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn follow_up_trivial_on_skips_when_the_acting_identity_is_unresolvable() {
        // No OBS credentials, so the acting identity does not
        // resolve: the stage cannot tell its own approval from a
        // human's, so the item waits — never written on an
        // unverifiable approval.
        let path = tmp_path("follow-up-no-acting");
        let live_run = live();
        follow_up_queue(&path, FOLLOW_UP_GRACE_UNTIL);
        let ruleset = shipped_ruleset();
        let source = FakeSource::new(vec![])
            .with_show(
                "obs:123",
                Ok(obs_pr_with_reviews(vec![review_opinion(
                    "user alice",
                    OpinionState::Approved,
                )])),
            )
            .with_diff("obs:123", Ok(TRIVIAL_CHANGES_DIFF.to_string()));
        let http = FakeHttpClient::new();
        let mut instance = test_instance();
        instance.obs_credentials = None;
        let mut store = Queue::open(&path).unwrap();
        let mut queue = ReviewQueue::new(&mut store);
        let report = follow_up_trivial_on(
            &source,
            PullRequestBackend::Obs,
            &instance,
            &mut queue,
            &test_config(),
            FOLLOW_UP_NOW,
            &live_run,
            &ruleset,
            &ActionBudget::for_tests(),
            None,
            &http,
        );
        assert_eq!(report.awaiting_approval, 1);
        assert_eq!(report.followed_up, 0);
        queue.save(&live_run).unwrap();
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn follow_up_trivial_on_accepts_a_group_approval() {
        // A group approval authorizes: the forge names no
        // acceptor for one, so the recorded approver is the
        // addressee ("group reviewers"), not a person — the
        // documented residual, not a refusal.
        let path = tmp_path("follow-up-group-approval");
        let dry_run = dry();
        follow_up_queue(&path, FOLLOW_UP_GRACE_UNTIL);
        let ruleset = shipped_ruleset();
        let source = FakeSource::new(vec![])
            .with_show(
                "obs:123",
                Ok(obs_pr_with_reviews(vec![review_opinion_at(
                    "group reviewers",
                    OpinionState::Approved,
                    FOLLOW_UP_APPROVED_AT,
                )])),
            )
            .with_diff("obs:123", Ok(TRIVIAL_CHANGES_DIFF.to_string()));
        let http = FakeHttpClient::new();
        let mut store = Queue::open(&path).unwrap();
        let mut queue = ReviewQueue::new(&mut store);
        let report = follow_up_trivial_on(
            &source,
            PullRequestBackend::Obs,
            &test_instance(),
            &mut queue,
            &test_config(),
            FOLLOW_UP_NOW,
            &dry_run,
            &ruleset,
            &ActionBudget::for_tests(),
            None,
            &http,
        );
        assert_eq!(report.planned, 1);
        assert_eq!(report.awaiting_approval, 0);
        queue.save(&dry_run).unwrap();
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn follow_up_trivial_on_escalates_gitea() {
        // A Gitea record with an expired grace needs a human:
        // the accept stage escalates every Gitea record, so the
        // follow-up never writes on Gitea.
        let path = tmp_path("follow-up-gitea");
        let live_run = live();
        let reference = PullRequestRef::Gitea {
            owner: "someone".to_string(),
            repo: "foo".to_string(),
            number: 7,
        };
        {
            let mut store = Queue::open(&path).unwrap();
            let mut queue = ReviewQueue::new(&mut store);
            queue.upsert(ReviewRecord::new(
                &reference.to_string(),
                "default",
                "gitea",
                "bump foo",
                "someone",
                Some(fake_pr_binding()),
            ));
            queue.set_signal_snapshot(
                "default",
                &reference.to_string(),
                serde_json::to_value(trivial_snapshot()).unwrap(),
            );
            assert!(queue.set_classification(
                "default",
                &reference.to_string(),
                "auto",
                "accept-trivial",
                Some("trivial-changelog-only"),
                "2"
            ));
            let fingerprint = follow_up_fingerprint();
            assert!(queue.set_grace(
                "default",
                &reference.to_string(),
                FOLLOW_UP_GRACE_UNTIL,
                "package",
                &fingerprint,
                FOLLOW_UP_GRACE_STARTED
            ));
            queue.save(&live_run).unwrap();
        }
        let ruleset = shipped_ruleset();
        let pr = fake_pr(
            reference.clone(),
            PullRequestStatus::Open,
            "devel:foo/foo",
            None,
        );
        let source = FakeSource::new(vec![]).with_show(&reference.to_string(), Ok(pr));
        let http = FakeHttpClient::new();
        let mut store = Queue::open(&path).unwrap();
        let mut queue = ReviewQueue::new(&mut store);
        let report = follow_up_trivial_on(
            &source,
            PullRequestBackend::Gitea,
            &test_instance(),
            &mut queue,
            &test_config(),
            FOLLOW_UP_NOW,
            &live_run,
            &ruleset,
            &ActionBudget::for_tests(),
            None,
            &http,
        );
        assert_eq!(report.escalated, 1);
        assert_eq!(report.followed_up, 0);
        let record = queue.find("default", &reference.to_string()).unwrap();
        assert_eq!(record.status, "escalated");
        assert!(record
            .escalation_reason
            .as_deref()
            .unwrap()
            .contains("Gitea"));
        queue.save(&live_run).unwrap();
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn follow_up_trivial_on_skips_a_moved_fingerprint() {
        // The content drifted since the grace was seeded (same
        // binding, same verdict, different fingerprint): the old
        // deadline does not authorize the new content.
        let path = tmp_path("follow-up-moved-fingerprint");
        let live_run = live();
        follow_up_queue(&path, FOLLOW_UP_GRACE_UNTIL);
        {
            let mut store = Queue::open(&path).unwrap();
            let mut queue = ReviewQueue::new(&mut store);
            assert!(queue.set_grace(
                "default",
                "obs:123",
                FOLLOW_UP_GRACE_UNTIL,
                "package",
                "fp1",
                FOLLOW_UP_GRACE_STARTED
            ));
            queue.save(&live_run).unwrap();
        }
        let ruleset = shipped_ruleset();
        let source = FakeSource::new(vec![])
            .with_show(
                "obs:123",
                Ok(obs_pr_with_reviews(vec![review_opinion_at(
                    "user alice",
                    OpinionState::Approved,
                    FOLLOW_UP_APPROVED_AT,
                )])),
            )
            .with_diff("obs:123", Ok(TRIVIAL_CHANGES_DIFF.to_string()));
        let http = FakeHttpClient::new();
        let mut store = Queue::open(&path).unwrap();
        let mut queue = ReviewQueue::new(&mut store);
        let report = follow_up_trivial_on(
            &source,
            PullRequestBackend::Obs,
            &test_instance(),
            &mut queue,
            &test_config(),
            FOLLOW_UP_NOW,
            &live_run,
            &ruleset,
            &ActionBudget::for_tests(),
            None,
            &http,
        );
        assert_eq!(report.skipped_other, 1);
        assert_eq!(report.followed_up, 0);
        queue.save(&live_run).unwrap();
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn follow_up_trivial_on_skips_an_incomplete_grace() {
        // A grace with a deadline but no fingerprint is
        // incomplete: fail closed, never enforced under a
        // deadline seeded for unknown content.
        let path = tmp_path("follow-up-no-fingerprint");
        let live_run = live();
        follow_up_queue(&path, FOLLOW_UP_GRACE_UNTIL);
        {
            let mut store = Queue::open(&path).unwrap();
            let mut queue = ReviewQueue::new(&mut store);
            // Mutate the stored record in place (see the
            // unparsable-deadline test): upsert on an unchanged
            // binding never copies grace fields.
            queue
                .record_mut("default", "obs:123")
                .unwrap()
                .grace_fingerprint = None;
            queue.save(&live_run).unwrap();
        }
        let ruleset = shipped_ruleset();
        let source = FakeSource::new(vec![])
            .with_show(
                "obs:123",
                Ok(obs_pr_with_reviews(vec![review_opinion_at(
                    "user alice",
                    OpinionState::Approved,
                    FOLLOW_UP_APPROVED_AT,
                )])),
            )
            .with_diff("obs:123", Ok(TRIVIAL_CHANGES_DIFF.to_string()));
        let http = FakeHttpClient::new();
        let mut store = Queue::open(&path).unwrap();
        let mut queue = ReviewQueue::new(&mut store);
        let report = follow_up_trivial_on(
            &source,
            PullRequestBackend::Obs,
            &test_instance(),
            &mut queue,
            &test_config(),
            FOLLOW_UP_NOW,
            &live_run,
            &ruleset,
            &ActionBudget::for_tests(),
            None,
            &http,
        );
        assert_eq!(report.skipped_other, 1);
        assert_eq!(report.followed_up, 0);
        queue.save(&live_run).unwrap();
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn follow_up_trivial_on_skips_a_stale_approval() {
        // The approval predates the running grace: it was given
        // for an earlier head, so it cannot authorize this one.
        let path = tmp_path("follow-up-stale-approval");
        let live_run = live();
        follow_up_queue(&path, FOLLOW_UP_GRACE_UNTIL);
        let ruleset = shipped_ruleset();
        let source = FakeSource::new(vec![])
            .with_show(
                "obs:123",
                Ok(obs_pr_with_reviews(vec![review_opinion_at(
                    "user alice",
                    OpinionState::Approved,
                    FOLLOW_UP_STALE_AT,
                )])),
            )
            .with_diff("obs:123", Ok(TRIVIAL_CHANGES_DIFF.to_string()));
        let http = FakeHttpClient::new();
        let mut store = Queue::open(&path).unwrap();
        let mut queue = ReviewQueue::new(&mut store);
        let report = follow_up_trivial_on(
            &source,
            PullRequestBackend::Obs,
            &test_instance(),
            &mut queue,
            &test_config(),
            FOLLOW_UP_NOW,
            &live_run,
            &ruleset,
            &ActionBudget::for_tests(),
            None,
            &http,
        );
        assert_eq!(report.awaiting_approval, 1);
        assert_eq!(report.planned, 0);
        assert_eq!(report.followed_up, 0);
        queue.save(&live_run).unwrap();
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn follow_up_trivial_on_accepts_a_fresh_approval_after_a_stale_one() {
        // Several reviewers approved: the first approval predates
        // the running grace, but a later one from another reviewer
        // is fresh — the gate binds on the fresh one, or the record
        // waits forever for a re-approval nothing prompts.
        let path = tmp_path("follow-up-fresh-after-stale");
        let dry_run = dry();
        follow_up_queue(&path, FOLLOW_UP_GRACE_UNTIL);
        let ruleset = shipped_ruleset();
        let source = FakeSource::new(vec![])
            .with_show(
                "obs:123",
                Ok(obs_pr_with_reviews(vec![
                    review_opinion_at("user alice", OpinionState::Approved, FOLLOW_UP_STALE_AT),
                    review_opinion_at("user bob", OpinionState::Approved, FOLLOW_UP_APPROVED_AT),
                ])),
            )
            .with_diff("obs:123", Ok(TRIVIAL_CHANGES_DIFF.to_string()));
        let http = FakeHttpClient::new();
        let mut store = Queue::open(&path).unwrap();
        let mut queue = ReviewQueue::new(&mut store);
        let report = follow_up_trivial_on(
            &source,
            PullRequestBackend::Obs,
            &test_instance(),
            &mut queue,
            &test_config(),
            FOLLOW_UP_NOW,
            &dry_run,
            &ruleset,
            &ActionBudget::for_tests(),
            None,
            &http,
        );
        assert_eq!(report.planned, 1);
        assert_eq!(report.awaiting_approval, 0);
        assert_eq!(report.followed_up, 0);
        queue.save(&dry_run).unwrap();
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn follow_up_trivial_on_skips_an_approval_without_a_timestamp() {
        // An approval with no server timestamp cannot be bound
        // to the current head at all: it waits for a fresh one.
        let path = tmp_path("follow-up-no-when");
        let live_run = live();
        follow_up_queue(&path, FOLLOW_UP_GRACE_UNTIL);
        let ruleset = shipped_ruleset();
        let source = FakeSource::new(vec![])
            .with_show(
                "obs:123",
                Ok(obs_pr_with_reviews(vec![review_opinion(
                    "user alice",
                    OpinionState::Approved,
                )])),
            )
            .with_diff("obs:123", Ok(TRIVIAL_CHANGES_DIFF.to_string()));
        let http = FakeHttpClient::new();
        let mut store = Queue::open(&path).unwrap();
        let mut queue = ReviewQueue::new(&mut store);
        let report = follow_up_trivial_on(
            &source,
            PullRequestBackend::Obs,
            &test_instance(),
            &mut queue,
            &test_config(),
            FOLLOW_UP_NOW,
            &live_run,
            &ruleset,
            &ActionBudget::for_tests(),
            None,
            &http,
        );
        assert_eq!(report.awaiting_approval, 1);
        assert_eq!(report.planned, 0);
        assert_eq!(report.followed_up, 0);
        queue.save(&live_run).unwrap();
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn follow_up_trivial_on_skips_an_unparsable_grace_deadline() {
        // A grace deadline that does not parse is a target, never
        // silently dropped: warned and skipped, never starved.
        let path = tmp_path("follow-up-bad-grace");
        let live_run = live();
        follow_up_queue(&path, FOLLOW_UP_GRACE_UNTIL);
        {
            let mut store = Queue::open(&path).unwrap();
            let mut queue = ReviewQueue::new(&mut store);
            // Mutate the stored record in place: upsert on an
            // unchanged binding never copies grace fields, so a
            // cloned-and-upserted record would silently keep the
            // valid deadline and the test would pass without ever
            // exercising the unparsable path.
            queue.record_mut("default", "obs:123").unwrap().grace_until =
                Some("not-a-number".to_string());
            queue.save(&live_run).unwrap();
        }
        let ruleset = shipped_ruleset();
        let source = FakeSource::new(vec![])
            .with_show(
                "obs:123",
                Ok(obs_pr_with_reviews(vec![review_opinion_at(
                    "user alice",
                    OpinionState::Approved,
                    FOLLOW_UP_APPROVED_AT,
                )])),
            )
            .with_diff("obs:123", Ok(TRIVIAL_CHANGES_DIFF.to_string()));
        let http = FakeHttpClient::new();
        let mut store = Queue::open(&path).unwrap();
        let mut queue = ReviewQueue::new(&mut store);
        let report = follow_up_trivial_on(
            &source,
            PullRequestBackend::Obs,
            &test_instance(),
            &mut queue,
            &test_config(),
            FOLLOW_UP_NOW,
            &live_run,
            &ruleset,
            &ActionBudget::for_tests(),
            None,
            &http,
        );
        assert_eq!(report.skipped_other, 1);
        assert_eq!(report.followed_up, 0);
        queue.save(&live_run).unwrap();
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn follow_up_trivial_on_skips_an_incoherent_grace_seed() {
        // A stored seed past its own deadline is incoherent: the
        // approval gate cannot derive when the grace started, so
        // the record waits for a fresh approval instead of writing
        // on an unbound one.
        let path = tmp_path("follow-up-incoherent-seed");
        let live_run = live();
        follow_up_queue(&path, FOLLOW_UP_GRACE_UNTIL);
        let ruleset = shipped_ruleset();
        let source = FakeSource::new(vec![])
            .with_show(
                "obs:123",
                Ok(obs_pr_with_reviews(vec![review_opinion_at(
                    "user alice",
                    OpinionState::Approved,
                    FOLLOW_UP_APPROVED_AT,
                )])),
            )
            .with_diff("obs:123", Ok(TRIVIAL_CHANGES_DIFF.to_string()));
        let http = FakeHttpClient::new();
        let mut store = Queue::open(&path).unwrap();
        let mut queue = ReviewQueue::new(&mut store);
        // Re-seed with the seed past the deadline: incoherent.
        assert!(queue.set_grace(
            "default",
            "obs:123",
            FOLLOW_UP_GRACE_UNTIL,
            "package",
            &follow_up_fingerprint(),
            FOLLOW_UP_GRACE_UNTIL + 100,
        ));
        let report = follow_up_trivial_on(
            &source,
            PullRequestBackend::Obs,
            &test_instance(),
            &mut queue,
            &test_config(),
            FOLLOW_UP_NOW,
            &live_run,
            &ruleset,
            &ActionBudget::for_tests(),
            None,
            &http,
        );
        assert_eq!(report.awaiting_approval, 1);
        assert_eq!(report.planned, 0);
        assert_eq!(report.followed_up, 0);
        queue.save(&live_run).unwrap();
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn follow_up_trivial_on_escalates_a_validation_failure_without_burning_the_budget() {
        // The write fails validation: the fake binding's source
        // revision is not a revision specifier, so the write is
        // refused before any checkout. A validation failure is
        // deterministic — it would fail identically on every
        // retry — so the record escalates for a human to repair
        // instead of warning forever. Never a failed action, so
        // the 3-strike budget keeps serving the rest of the arm.
        // (The escaping file name is pinned at unit level, in
        // `follow_up_write_obs_refuses_an_escaping_file_name`:
        // at arm level the revision check fires first.)
        let path = tmp_path("follow-up-evil-file");
        let live_run = live();
        follow_up_queue(&path, FOLLOW_UP_GRACE_UNTIL);
        let ruleset = shipped_ruleset();
        let source = FakeSource::new(vec![])
            .with_show(
                "obs:123",
                Ok(obs_pr_with_reviews(vec![review_opinion_at(
                    "user alice",
                    OpinionState::Approved,
                    FOLLOW_UP_APPROVED_AT,
                )])),
            )
            .with_diff("obs:123", Ok(TRIVIAL_CHANGES_DIFF.to_string()));
        let http = FakeHttpClient::new();
        let mut store = Queue::open(&path).unwrap();
        let mut queue = ReviewQueue::new(&mut store);
        let report = follow_up_trivial_on(
            &source,
            PullRequestBackend::Obs,
            &test_instance(),
            &mut queue,
            &test_config(),
            FOLLOW_UP_NOW,
            &live_run,
            &ruleset,
            &ActionBudget::for_tests(),
            None,
            &http,
        );
        assert_eq!(report.escalated, 1);
        assert_eq!(report.skipped_other, 0);
        assert_eq!(report.failed, 0);
        assert_eq!(report.followed_up, 0);
        let record = queue.find("default", "obs:123").unwrap();
        assert_eq!(record.status, "escalated");
        assert!(record
            .escalation_reason
            .as_deref()
            .unwrap()
            .contains("cannot parse the source revision"));
        queue.save(&live_run).unwrap();
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn follow_up_trivial_on_escalates_a_record_with_a_persisted_follow_up_intent() {
        // The previous run crashed between the commit and the
        // save: the intent it recorded before writing is still
        // on the record, so the next run parks the record instead
        // of committing the same follow-up again.
        let path = tmp_path("follow-up-crashed-intent");
        let live_run = live();
        follow_up_queue(&path, FOLLOW_UP_GRACE_UNTIL);
        {
            let mut store = Queue::open(&path).unwrap();
            let mut queue = ReviewQueue::new(&mut store);
            assert!(queue
                .lock_record("default", "obs:123", REVIEWER_EXECUTOR, 1000, &live_run)
                .unwrap());
            assert!(queue.record_action_intent(
                "default",
                "obs:123",
                "follow-up write on obs:123",
                &live_run
            ));
            queue.save(&live_run).unwrap();
        }
        let ruleset = shipped_ruleset();
        let source = FakeSource::new(vec![]);
        let http = FakeHttpClient::new();
        let mut store = Queue::open(&path).unwrap();
        let mut queue = ReviewQueue::new(&mut store);
        let report = follow_up_trivial_on(
            &source,
            PullRequestBackend::Obs,
            &test_instance(),
            &mut queue,
            &test_config(),
            1000 + 3600,
            &live_run,
            &ruleset,
            &ActionBudget::for_tests(),
            None,
            &http,
        );
        assert_eq!(report.followed_up, 0);
        assert_eq!(report.planned, 0);
        let record = queue.find("default", "obs:123").unwrap();
        assert_eq!(record.status, "escalated");
        assert!(record
            .escalation_reason
            .as_deref()
            .unwrap()
            .contains("follow-up write on obs:123"));
        // The escalation consumed the intent: a later run never
        // re-escalates over it.
        assert_eq!(queue.action_intent("default", "obs:123"), None);
        queue.save(&live_run).unwrap();
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn follow_up_trivial_on_re_show_binding_move_skips_without_intent() {
        // The request's head moved between the first read and the
        // write: the re-show catches it, and the item skips
        // without recording an intent — the next run re-checks
        // instead of escalating a record nothing wrote.
        let path = tmp_path("follow-up-reshow-move");
        let live_run = live();
        follow_up_queue(&path, FOLLOW_UP_GRACE_UNTIL);
        let ruleset = shipped_ruleset();
        let mut moved = obs_pr_with_reviews(vec![review_opinion_at(
            "user alice",
            OpinionState::Approved,
            FOLLOW_UP_APPROVED_AT,
        )]);
        moved.source.commit = Some("movedmd5".to_string());
        let source = FakeSource::new(vec![])
            .with_show(
                "obs:123",
                Ok(obs_pr_with_reviews(vec![review_opinion_at(
                    "user alice",
                    OpinionState::Approved,
                    FOLLOW_UP_APPROVED_AT,
                )])),
            )
            .with_show_on_call(2, "obs:123", Ok(moved))
            .with_diff("obs:123", Ok(TRIVIAL_CHANGES_DIFF.to_string()));
        let http = FakeHttpClient::new();
        let mut store = Queue::open(&path).unwrap();
        let mut queue = ReviewQueue::new(&mut store);
        let report = follow_up_trivial_on(
            &source,
            PullRequestBackend::Obs,
            &test_instance(),
            &mut queue,
            &test_config(),
            FOLLOW_UP_NOW,
            &live_run,
            &ruleset,
            &ActionBudget::for_tests(),
            None,
            &http,
        );
        assert_eq!(report.skipped_other, 1);
        assert_eq!(report.escalated, 0);
        assert_eq!(report.followed_up, 0);
        let record = queue.find("default", "obs:123").unwrap();
        assert_eq!(record.status, "triaged");
        assert!(record.lock.is_none());
        assert_eq!(queue.action_intent("default", "obs:123"), None);
        queue.save(&live_run).unwrap();
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn follow_up_trivial_on_re_show_failure_skips_without_intent() {
        // The re-read itself fails: fail closed, no intent, no
        // write — the next run re-checks.
        let path = tmp_path("follow-up-reshow-fail");
        let live_run = live();
        follow_up_queue(&path, FOLLOW_UP_GRACE_UNTIL);
        let ruleset = shipped_ruleset();
        let source = FakeSource::new(vec![])
            .with_show(
                "obs:123",
                Ok(obs_pr_with_reviews(vec![review_opinion_at(
                    "user alice",
                    OpinionState::Approved,
                    FOLLOW_UP_APPROVED_AT,
                )])),
            )
            .with_fail_show_on_call(2)
            .with_diff("obs:123", Ok(TRIVIAL_CHANGES_DIFF.to_string()));
        let http = FakeHttpClient::new();
        let mut store = Queue::open(&path).unwrap();
        let mut queue = ReviewQueue::new(&mut store);
        let report = follow_up_trivial_on(
            &source,
            PullRequestBackend::Obs,
            &test_instance(),
            &mut queue,
            &test_config(),
            FOLLOW_UP_NOW,
            &live_run,
            &ruleset,
            &ActionBudget::for_tests(),
            None,
            &http,
        );
        assert_eq!(report.skipped_other, 1);
        assert_eq!(report.escalated, 0);
        assert_eq!(report.followed_up, 0);
        let record = queue.find("default", "obs:123").unwrap();
        assert_eq!(record.status, "triaged");
        assert!(record.lock.is_none());
        assert_eq!(queue.action_intent("default", "obs:123"), None);
        queue.save(&live_run).unwrap();
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn follow_up_trivial_on_accepts_an_approval_within_the_skew_margin() {
        // An approval 120 s before the grace seed is still the
        // approval for the current head: the forge clock runs
        // ahead of the host clock by less than the skew margin.
        let path = tmp_path("follow-up-skew-within");
        let dry_run = dry();
        follow_up_queue(&path, FOLLOW_UP_GRACE_UNTIL);
        let ruleset = shipped_ruleset();
        let source = FakeSource::new(vec![])
            .with_show(
                "obs:123",
                Ok(obs_pr_with_reviews(vec![review_opinion_at(
                    "user alice",
                    OpinionState::Approved,
                    "2025-12-24T23:56:20Z",
                )])),
            )
            .with_diff("obs:123", Ok(TRIVIAL_CHANGES_DIFF.to_string()));
        let http = FakeHttpClient::new();
        let mut store = Queue::open(&path).unwrap();
        let mut queue = ReviewQueue::new(&mut store);
        let report = follow_up_trivial_on(
            &source,
            PullRequestBackend::Obs,
            &test_instance(),
            &mut queue,
            &test_config(),
            FOLLOW_UP_NOW,
            &dry_run,
            &ruleset,
            &ActionBudget::for_tests(),
            None,
            &http,
        );
        assert_eq!(report.planned, 1);
        assert_eq!(report.awaiting_approval, 0);
        queue.save(&dry_run).unwrap();
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn follow_up_trivial_on_skips_an_approval_past_the_skew_margin() {
        // An approval 600 s before the grace seed is outside the
        // margin: it cannot be the approval for the current head.
        let path = tmp_path("follow-up-skew-past");
        let live_run = live();
        follow_up_queue(&path, FOLLOW_UP_GRACE_UNTIL);
        let ruleset = shipped_ruleset();
        let source = FakeSource::new(vec![])
            .with_show(
                "obs:123",
                Ok(obs_pr_with_reviews(vec![review_opinion_at(
                    "user alice",
                    OpinionState::Approved,
                    "2025-12-24T23:48:20Z",
                )])),
            )
            .with_diff("obs:123", Ok(TRIVIAL_CHANGES_DIFF.to_string()));
        let http = FakeHttpClient::new();
        let mut store = Queue::open(&path).unwrap();
        let mut queue = ReviewQueue::new(&mut store);
        let report = follow_up_trivial_on(
            &source,
            PullRequestBackend::Obs,
            &test_instance(),
            &mut queue,
            &test_config(),
            FOLLOW_UP_NOW,
            &live_run,
            &ruleset,
            &ActionBudget::for_tests(),
            None,
            &http,
        );
        assert_eq!(report.awaiting_approval, 1);
        assert_eq!(report.planned, 0);
        assert_eq!(report.followed_up, 0);
        queue.save(&live_run).unwrap();
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn follow_up_write_obs_refuses_an_escaping_file_name() {
        // A diff file name with a separator would write outside
        // the checkout: refused before any client or config is
        // touched.
        let http = FakeHttpClient::new();
        let binding = ReviewBinding {
            source_repository: "home:alice/foo".to_string(),
            source_commit: Some("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string()),
            target_repository: "devel:foo/foo".to_string(),
            target_commit: Some("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".to_string()),
        };
        let err = follow_up_write_obs(
            &http,
            &test_instance(),
            &binding,
            &["../evil.changes".to_string()],
            "Apply the approved trivial fix",
            &geectl::obs::DryRun::new(false),
        )
        .unwrap_err();
        // A validation failure, not a commit failure: it must
        // never burn the action budget.
        assert!(
            matches!(err, FollowUpWriteError::Validation(ref reason) if reason.contains("escapes the checkout")),
            "{err:?}"
        );
    }

    #[test]
    fn follow_up_write_obs_refuses_an_unparsable_revision() {
        // A binding revision that is no revision specifier
        // (the test fixtures' short `srcmd5`) fails closed
        // before any checkout is attempted.
        let http = FakeHttpClient::new();
        let binding = ReviewBinding {
            source_repository: "home:alice/foo".to_string(),
            source_commit: Some("srcmd5".to_string()),
            target_repository: "devel:foo/foo".to_string(),
            target_commit: Some("targetmd5".to_string()),
        };
        let err = follow_up_write_obs(
            &http,
            &test_instance(),
            &binding,
            &["foo.changes".to_string()],
            "Apply the approved trivial fix",
            &geectl::obs::DryRun::new(false),
        )
        .unwrap_err();
        assert!(
            matches!(err, FollowUpWriteError::Validation(ref reason) if reason.contains("cannot parse the source revision")),
            "{err:?}"
        );
    }

    #[test]
    fn approval_freshness_window_binds_the_approval_to_the_grace() {
        // The approval must postdate the grace seed (minus the
        // skew margin for a forge clock ahead of the host clock)
        // and must not lie in the future past the margin (a forge
        // clock behind the host clock). A missing timestamp or a
        // missing seed binds nothing.
        let seed = FOLLOW_UP_GRACE_STARTED;
        let now = FOLLOW_UP_NOW;
        assert!(approval_fresh(Some(seed as i64 - 120), Some(seed), now));
        assert!(approval_fresh(Some(seed as i64), Some(seed), now));
        assert!(approval_fresh(Some(now as i64 + 120), Some(seed), now));
        assert!(!approval_fresh(Some(seed as i64 - 600), Some(seed), now));
        assert!(!approval_fresh(Some(now as i64 + 600), Some(seed), now));
        assert!(!approval_fresh(None, Some(seed), now));
        assert!(!approval_fresh(Some(now as i64), None, now));
    }

    #[test]
    fn select_fresh_approval_skips_a_stale_first_approval() {
        // Several reviewers approved: the first predates the
        // running grace, but a later one from another reviewer is
        // fresh — the selection binds on the fresh one.
        let pr = obs_pr_with_reviews(vec![
            review_opinion_at("user alice", OpinionState::Approved, FOLLOW_UP_STALE_AT),
            review_opinion_at("user bob", OpinionState::Approved, FOLLOW_UP_APPROVED_AT),
        ]);
        let review = review_state(&pr);
        let fresh = select_fresh_approval(
            &review,
            "user freshcrab",
            Some(FOLLOW_UP_GRACE_STARTED),
            FOLLOW_UP_NOW,
        );
        assert_eq!(fresh.map(|r| r.reviewer.as_str()), Some("user bob"));
        // No fresh approval at all: nothing qualifies, even
        // though an approval exists.
        let pr = obs_pr_with_reviews(vec![review_opinion_at(
            "user alice",
            OpinionState::Approved,
            FOLLOW_UP_STALE_AT,
        )]);
        let review = review_state(&pr);
        assert!(select_fresh_approval(
            &review,
            "user freshcrab",
            Some(FOLLOW_UP_GRACE_STARTED),
            FOLLOW_UP_NOW,
        )
        .is_none());
    }

    #[test]
    fn resolve_write_revision_uses_the_recorded_revision() {
        // A recorded revision is used as-is: no server read.
        let http = FakeHttpClient::new();
        let client = ObsClient::with_base_and_credentials(
            &http,
            "https://api.opensuse.org",
            Credentials::Basic {
                username: "freshcrab".to_string(),
                password: "test".to_string(),
            },
        )
        .unwrap();
        let rev = resolve_write_revision(
            &client,
            "devel:foo",
            "foo",
            Some(RevisionSpec::parse("0123456789abcdef0123456789abcdef").unwrap()),
            "target",
        )
        .unwrap();
        assert_eq!(
            rev,
            RevisionSpec::Md5("0123456789abcdef0123456789abcdef".to_string())
        );
        assert!(http.gets().is_empty());
    }

    #[test]
    fn resolve_write_revision_reads_the_live_srcmd5() {
        // No recorded revision: the package's current listing
        // carries the srcmd5 the write pins.
        let http = FakeHttpClient::new().with(
            "https://api.opensuse.org/public/source/devel:foo/foo",
            "<directory srcmd5=\"0123456789abcdef0123456789abcdef\"/>",
        );
        let client = ObsClient::with_base_and_credentials(
            &http,
            "https://api.opensuse.org",
            Credentials::Basic {
                username: "freshcrab".to_string(),
                password: "test".to_string(),
            },
        )
        .unwrap();
        let rev = resolve_write_revision(&client, "devel:foo", "foo", None, "target").unwrap();
        assert_eq!(
            rev,
            RevisionSpec::Md5("0123456789abcdef0123456789abcdef".to_string())
        );
        assert_eq!(
            http.gets(),
            vec!["https://api.opensuse.org/public/source/devel:foo/foo".to_string()]
        );
    }

    #[test]
    fn resolve_write_revision_fails_closed_without_a_srcmd5() {
        // A listing that carries no srcmd5 cannot pin the write:
        // a server-shape failure, never a validation failure.
        let http = FakeHttpClient::new().with(
            "https://api.opensuse.org/public/source/devel:foo/foo",
            "<directory/>",
        );
        let client = ObsClient::with_base_and_credentials(
            &http,
            "https://api.opensuse.org",
            Credentials::Basic {
                username: "freshcrab".to_string(),
                password: "test".to_string(),
            },
        )
        .unwrap();
        let err = resolve_write_revision(&client, "devel:foo", "foo", None, "target").unwrap_err();
        assert!(
            matches!(err, FollowUpWriteError::Commit(ref reason) if reason.contains("carries no srcmd5")),
            "{err:?}"
        );
    }

    #[test]
    fn resolve_write_revision_fails_closed_when_the_listing_read_fails() {
        // A listing read that fails is a server failure: the
        // write must not proceed unpinned.
        let http = FakeHttpClient::new().with_status(
            "https://api.opensuse.org/public/source/devel:foo/foo",
            404,
            "not found",
        );
        let client = ObsClient::with_base_and_credentials(
            &http,
            "https://api.opensuse.org",
            Credentials::Basic {
                username: "freshcrab".to_string(),
                password: "test".to_string(),
            },
        )
        .unwrap();
        let err = resolve_write_revision(&client, "devel:foo", "foo", None, "target").unwrap_err();
        assert!(
            matches!(err, FollowUpWriteError::Commit(ref reason) if reason.contains("cannot list")),
            "{err:?}"
        );
    }

    #[test]
    fn check_follow_up_file_sizes_refuses_an_oversized_listing_entry() {
        // The listing at the resolved revision already shows the
        // file over the cap: refused before any byte is read.
        let http = FakeHttpClient::new().with(
            "https://api.opensuse.org/public/source/home:alice/foo?rev=0123456789abcdef0123456789abcdef",
            "<directory srcmd5=\"0123456789abcdef0123456789abcdef\"><entry name=\"foo.changes\" size=\"1048577\"/></directory>",
        );
        let client = ObsClient::with_base_and_credentials(
            &http,
            "https://api.opensuse.org",
            Credentials::Basic {
                username: "freshcrab".to_string(),
                password: "test".to_string(),
            },
        )
        .unwrap();
        let rev = RevisionSpec::parse("0123456789abcdef0123456789abcdef").unwrap();
        let err = check_follow_up_file_sizes(
            &client,
            "home:alice",
            "foo",
            &rev,
            &["foo.changes".to_string()],
        )
        .unwrap_err();
        assert!(
            matches!(err, FollowUpWriteError::Validation(ref reason) if reason.contains("over the 1 MiB follow-up cap")),
            "{err:?}"
        );
    }

    #[test]
    fn check_follow_up_file_sizes_passes_a_small_listing_entry() {
        // A small file, a file the listing omits, and a file
        // whose size the listing does not carry all pass: the
        // bounded read stays the enforcement for those.
        let http = FakeHttpClient::new().with(
            "https://api.opensuse.org/public/source/home:alice/foo?rev=0123456789abcdef0123456789abcdef",
            "<directory srcmd5=\"0123456789abcdef0123456789abcdef\"><entry name=\"foo.changes\" size=\"100\"/><entry name=\"bar.changes\"/></directory>",
        );
        let client = ObsClient::with_base_and_credentials(
            &http,
            "https://api.opensuse.org",
            Credentials::Basic {
                username: "freshcrab".to_string(),
                password: "test".to_string(),
            },
        )
        .unwrap();
        let rev = RevisionSpec::parse("0123456789abcdef0123456789abcdef").unwrap();
        assert!(check_follow_up_file_sizes(
            &client,
            "home:alice",
            "foo",
            &rev,
            &[
                "foo.changes".to_string(),
                "bar.changes".to_string(),
                "missing.changes".to_string(),
            ],
        )
        .is_ok());
    }

    #[test]
    fn check_follow_up_file_size_refuses_over_the_cap() {
        assert!(
            check_follow_up_file_size("foo.changes", &vec![b'x'; MAX_FOLLOW_UP_FILE_BYTES]).is_ok()
        );
        let err =
            check_follow_up_file_size("foo.changes", &vec![b'x'; MAX_FOLLOW_UP_FILE_BYTES + 1])
                .unwrap_err();
        assert!(
            matches!(err, FollowUpWriteError::Validation(ref reason) if reason.contains("over the 1 MiB follow-up cap")),
            "{err:?}"
        );
    }

    #[test]
    fn read_follow_up_file_is_bounded_by_the_range() {
        // The read carries `Range: bytes=0-<cap>`, so a hostile
        // file of cap + 100 bytes comes back as cap + 1 — the
        // fake truncates to the range, modelling the server's
        // 206 — and a small file comes back whole. The URL the
        // helper builds is the one the fake has canned: a wrong
        // encoding fails the lookup, not the assertion.
        let big = "x".repeat(MAX_FOLLOW_UP_FILE_BYTES + 100);
        let http = FakeHttpClient::new()
            .with(
                "https://api.opensuse.org/public/source/home:alice/foo/foo.changes?rev=0123456789abcdef0123456789abcdef",
                &big,
            )
            .with(
                "https://api.opensuse.org/public/source/home:alice/foo/small.changes?rev=0123456789abcdef0123456789abcdef",
                "small",
            );
        let client = ObsClient::with_base_and_credentials(
            &http,
            "https://api.opensuse.org",
            Credentials::Basic {
                username: "freshcrab".to_string(),
                password: "test".to_string(),
            },
        )
        .unwrap();
        let rev = RevisionSpec::parse("0123456789abcdef0123456789abcdef").unwrap();
        let bytes = read_follow_up_file(
            &http,
            &client,
            "https://api.opensuse.org",
            "home:alice",
            "foo",
            "foo.changes",
            &rev,
        )
        .unwrap();
        assert_eq!(bytes.len(), MAX_FOLLOW_UP_FILE_BYTES + 1);
        // The bound is the read; the post-read check is still the
        // authority, so the capped body is refused before any write.
        assert!(check_follow_up_file_size("foo.changes", &bytes).is_err());
        let small = read_follow_up_file(
            &http,
            &client,
            "https://api.opensuse.org",
            "home:alice",
            "foo",
            "small.changes",
            &rev,
        )
        .unwrap();
        assert_eq!(small, b"small");
    }

    #[test]
    fn read_follow_up_file_falls_back_to_bytes_for_legacy_encoding() {
        // A non-UTF-8 body fails the header read, so the read
        // falls back to the byte path — but only when the listing
        // at the pinned revision proves the file fits the cap.
        // The fake cannot hold non-UTF-8 bytes, so the file URL
        // is marked invalid-UTF-8 (the header read fails) while
        // the byte path still serves the canned body.
        let http = FakeHttpClient::new()
            .with(
                "https://api.opensuse.org/public/source/home:alice/foo/foo.changes?rev=0123456789abcdef0123456789abcdef",
                "legacy body",
            )
            .with_invalid_utf8(
                "https://api.opensuse.org/public/source/home:alice/foo/foo.changes?rev=0123456789abcdef0123456789abcdef",
            )
            .with(
                "https://api.opensuse.org/public/source/home:alice/foo?rev=0123456789abcdef0123456789abcdef",
                "<directory srcmd5=\"0123456789abcdef0123456789abcdef\"><entry name=\"foo.changes\" size=\"100\"/></directory>",
            );
        let client = ObsClient::with_base_and_credentials(
            &http,
            "https://api.opensuse.org",
            Credentials::Basic {
                username: "freshcrab".to_string(),
                password: "test".to_string(),
            },
        )
        .unwrap();
        let rev = RevisionSpec::parse("0123456789abcdef0123456789abcdef").unwrap();
        let bytes = read_follow_up_file(
            &http,
            &client,
            "https://api.opensuse.org",
            "home:alice",
            "foo",
            "foo.changes",
            &rev,
        )
        .unwrap();
        assert_eq!(bytes, b"legacy body");
    }

    #[test]
    fn read_follow_up_file_refuses_an_unlisted_legacy_file() {
        // A non-UTF-8 file the listing omits cannot be proven to
        // fit the cap, so the bounded read refuses it instead of
        // reading it whole.
        let http = FakeHttpClient::new()
            .with(
                "https://api.opensuse.org/public/source/home:alice/foo/foo.changes?rev=0123456789abcdef0123456789abcdef",
                "legacy body",
            )
            .with_invalid_utf8(
                "https://api.opensuse.org/public/source/home:alice/foo/foo.changes?rev=0123456789abcdef0123456789abcdef",
            )
            .with(
                "https://api.opensuse.org/public/source/home:alice/foo?rev=0123456789abcdef0123456789abcdef",
                "<directory srcmd5=\"0123456789abcdef0123456789abcdef\"><entry name=\"bar.changes\" size=\"100\"/></directory>",
            );
        let client = ObsClient::with_base_and_credentials(
            &http,
            "https://api.opensuse.org",
            Credentials::Basic {
                username: "freshcrab".to_string(),
                password: "test".to_string(),
            },
        )
        .unwrap();
        let rev = RevisionSpec::parse("0123456789abcdef0123456789abcdef").unwrap();
        let err = read_follow_up_file(
            &http,
            &client,
            "https://api.opensuse.org",
            "home:alice",
            "foo",
            "foo.changes",
            &rev,
        )
        .unwrap_err();
        assert!(
            matches!(err, FollowUpWriteError::Validation(ref reason) if reason.contains("carries no size")),
            "{err:?}"
        );
    }

    #[test]
    fn read_legacy_follow_up_file_refuses_an_oversized_listing_entry() {
        // The listing already shows the file over the cap: the
        // legacy fallback refuses without reading any byte.
        let http = FakeHttpClient::new().with(
            "https://api.opensuse.org/public/source/home:alice/foo?rev=0123456789abcdef0123456789abcdef",
            "<directory srcmd5=\"0123456789abcdef0123456789abcdef\"><entry name=\"foo.changes\" size=\"1048577\"/></directory>",
        );
        let client = ObsClient::with_base_and_credentials(
            &http,
            "https://api.opensuse.org",
            Credentials::Basic {
                username: "freshcrab".to_string(),
                password: "test".to_string(),
            },
        )
        .unwrap();
        let rev = RevisionSpec::parse("0123456789abcdef0123456789abcdef").unwrap();
        let err = read_legacy_follow_up_file(&client, "home:alice", "foo", "foo.changes", &rev)
            .unwrap_err();
        assert!(
            matches!(err, FollowUpWriteError::Validation(ref reason) if reason.contains("over the 1 MiB follow-up cap")),
            "{err:?}"
        );
    }

    #[test]
    fn is_utf8_error_pins_the_transports_refusal() {
        // The detection matches geectl's strict-UTF-8 refusal
        // (ServerError carrying "not valid UTF-8") and nothing
        // else: another kind, or a ServerError with another
        // message, never takes the legacy fallback.
        assert!(is_utf8_error(&GeectlError::new(
            ErrorKind::ServerError,
            "response body is not valid UTF-8: invalid utf-8 sequence of 1 bytes from index 0"
        )));
        assert!(!is_utf8_error(&GeectlError::new(
            ErrorKind::NetworkError,
            "response body is not valid UTF-8: invalid utf-8 sequence of 1 bytes from index 0"
        )));
        assert!(!is_utf8_error(&GeectlError::new(
            ErrorKind::ServerError,
            "response status: 500"
        )));
    }

    #[test]
    fn encode_obs_path_segment_matches_geectl() {
        // The bounded read builds the same public source URL
        // `cat_bytes` builds: `:` passes through, `+` is
        // encoded, `~` passes through, `/` is encoded.
        assert_eq!(encode_obs_path_segment("home:alice"), "home:alice");
        assert_eq!(encode_obs_path_segment("foo.changes"), "foo.changes");
        assert_eq!(encode_obs_path_segment("a+b"), "a%2Bb");
        assert_eq!(encode_obs_path_segment("a~b"), "a~b");
        assert_eq!(encode_obs_path_segment("a/b"), "a%2Fb");
        assert_eq!(encode_obs_path_segment("é.changes"), "%C3%A9.changes");
    }

    #[test]
    fn validate_follow_up_inputs_pins_the_deterministic_checks() {
        // A bad repository split, an unparsable recorded
        // revision, and an escaping file name are all Validation;
        // a clean binding parses through.
        let bad_repo = ReviewBinding {
            source_repository: "nocolon".to_string(),
            source_commit: None,
            target_repository: "devel:foo/foo".to_string(),
            target_commit: None,
        };
        let err = validate_follow_up_inputs(&bad_repo, &["foo.changes".to_string()]).unwrap_err();
        assert!(
            matches!(err, FollowUpWriteError::Validation(ref reason) if reason.contains("does not split into project/package")),
            "{err:?}"
        );
        let bad_rev = ReviewBinding {
            source_repository: "home:alice/foo".to_string(),
            source_commit: Some("srcmd5".to_string()),
            target_repository: "devel:foo/foo".to_string(),
            target_commit: None,
        };
        let err = validate_follow_up_inputs(&bad_rev, &["foo.changes".to_string()]).unwrap_err();
        assert!(
            matches!(err, FollowUpWriteError::Validation(ref reason) if reason.contains("cannot parse the source revision")),
            "{err:?}"
        );
        let good = ReviewBinding {
            source_repository: "home:alice/foo".to_string(),
            source_commit: Some("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string()),
            target_repository: "devel:foo/foo".to_string(),
            target_commit: Some("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".to_string()),
        };
        let err = validate_follow_up_inputs(&good, &["../evil.changes".to_string()]).unwrap_err();
        assert!(
            matches!(err, FollowUpWriteError::Validation(ref reason) if reason.contains("escapes the checkout")),
            "{err:?}"
        );
        let inputs = validate_follow_up_inputs(&good, &["foo.changes".to_string()]).unwrap();
        assert_eq!(inputs.source, ("home:alice".to_string(), "foo".to_string()));
        assert_eq!(inputs.target, ("devel:foo".to_string(), "foo".to_string()));
        assert_eq!(
            inputs.source_rev,
            Some(RevisionSpec::Md5(
                "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string()
            ))
        );
        assert_eq!(
            inputs.target_rev,
            Some(RevisionSpec::Md5(
                "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".to_string()
            ))
        );
    }

    #[test]
    fn accept_trivial_on_escalates_gitea() {
        let path = tmp_path("accept-gitea");
        let live_run = live();
        let reference = PullRequestRef::Gitea {
            owner: "someone".to_string(),
            repo: "foo".to_string(),
            number: 7,
        };
        {
            let mut store = Queue::open(&path).unwrap();
            let mut queue = ReviewQueue::new(&mut store);
            queue.upsert(ReviewRecord::new(
                &reference.to_string(),
                "default",
                "gitea",
                "bump foo",
                "someone",
                Some(fake_pr_binding()),
            ));
            queue.set_signal_snapshot(
                "default",
                &reference.to_string(),
                serde_json::to_value(trivial_snapshot()).unwrap(),
            );
            assert!(queue.set_classification(
                "default",
                &reference.to_string(),
                "auto",
                "accept-trivial",
                Some("trivial-changelog-only"),
                "2"
            ));
            queue.save(&live_run).unwrap();
        }
        let ruleset = shipped_ruleset();
        let pr = fake_pr(
            reference.clone(),
            PullRequestStatus::Open,
            "devel:foo/foo",
            None,
        );
        let source = FakeSource::new(vec![]).with_show(&reference.to_string(), Ok(pr));
        let mut store = Queue::open(&path).unwrap();
        let mut queue = ReviewQueue::new(&mut store);
        let report = accept_trivial_on(
            &source,
            PullRequestBackend::Gitea,
            &test_instance(),
            &mut queue,
            &test_config(),
            1000,
            &live_run,
            &ruleset,
            &ActionBudget::for_tests(),
            None,
        );
        assert_eq!(report.posted, 0);
        assert_eq!(report.graces_started, 0);
        assert_eq!(report.escalated, 1);
        assert!(source.posted().is_empty());
        let record = queue.find("default", &reference.to_string()).unwrap();
        assert_eq!(record.status, "escalated");
        assert!(record
            .escalation_reason
            .as_deref()
            .unwrap()
            .contains("Gitea"));
        assert!(record.grace_until.is_none());
        queue.save(&live_run).unwrap();
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn accept_trivial_on_skips_when_maintainer_read_fails() {
        let path = tmp_path("accept-maint-fail");
        let live_run = live();
        accept_queue(&path);
        let ruleset = shipped_ruleset();
        let source = FakeSource::new(vec![])
            .with_show("obs:123", Ok(obs_pr_with_reviews(vec![])))
            .with_maintainers(
                "devel:foo",
                "foo",
                Err(GeectlError::new(
                    geectl::error::ErrorKind::NotFound,
                    "no such package",
                )),
            );
        let mut store = Queue::open(&path).unwrap();
        let mut queue = ReviewQueue::new(&mut store);
        let report = accept_trivial_on(
            &source,
            PullRequestBackend::Obs,
            &test_instance(),
            &mut queue,
            &test_config(),
            1000,
            &live_run,
            &ruleset,
            &ActionBudget::for_tests(),
            None,
        );
        assert_eq!(report.posted, 0);
        assert_eq!(report.graces_started, 0);
        assert_eq!(report.skipped_other, 1);
        assert!(source.posted().is_empty());
        let record = queue.find("default", "obs:123").unwrap();
        assert_eq!(record.status, "triaged");
        assert!(record.grace_until.is_none());
        queue.save(&live_run).unwrap();
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn accept_trivial_on_dry_run_plans_only() {
        let path = tmp_path("accept-dry");
        accept_queue(&path);
        let ruleset = shipped_ruleset();
        let source = FakeSource::new(vec![])
            .with_show("obs:123", Ok(obs_pr_with_reviews(vec![])))
            .with_maintainers("devel:foo", "foo", Ok(vec![named_role("alice")]));
        let mut store = Queue::open(&path).unwrap();
        let mut queue = ReviewQueue::new(&mut store);
        let report = accept_trivial_on(
            &source,
            PullRequestBackend::Obs,
            &test_instance(),
            &mut queue,
            &test_config(),
            1000,
            &dry(),
            &ruleset,
            &ActionBudget::for_tests(),
            None,
        );
        assert_eq!(report.posted, 0);
        assert_eq!(report.graces_started, 0);
        assert_eq!(report.planned, 1);
        assert!(source.posted().is_empty());
        let record = queue.find("default", "obs:123").unwrap();
        assert!(record.grace_until.is_none());
        queue.save(&live()).unwrap();
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn accept_trivial_on_adopts_server_comment() {
        let path = tmp_path("accept-adopt");
        let live_run = live();
        accept_queue(&path);
        let ruleset = shipped_ruleset();
        let snapshot = trivial_snapshot();
        let verdict = classify(&ruleset, &snapshot);
        let body = format!(
            "{}\ngrace: the owner has 7 days (package maintainer) to fix the trivial finding.",
            triage_comment_body(&snapshot, &verdict)
        );
        let server_comment = ReviewComment {
            id: 99,
            author: "freshcrab".to_string(),
            created: "0".to_string(),
            body,
            parent_id: None,
            diff_target: None,
            diff_file: None,
            diff_line: None,
        };
        let source = FakeSource::new(vec![])
            .with_show("obs:123", Ok(obs_pr_with_reviews(vec![])))
            .with_comments("obs:123", vec![server_comment])
            .with_maintainers("devel:foo", "foo", Ok(vec![named_role("alice")]));
        let mut store = Queue::open(&path).unwrap();
        let mut queue = ReviewQueue::new(&mut store);
        let report = accept_trivial_on(
            &source,
            PullRequestBackend::Obs,
            &test_instance(),
            &mut queue,
            &test_config(),
            1000,
            &live_run,
            &ruleset,
            &ActionBudget::for_tests(),
            None,
        );
        assert_eq!(report.posted, 0);
        assert_eq!(report.skipped_adopted, 1);
        assert_eq!(report.graces_started, 1);
        assert!(source.posted().is_empty());
        let record = queue.find("default", "obs:123").unwrap();
        assert_eq!(record.action_history.len(), 1);
        assert_eq!(record.action_history[0].id, "99");
        assert_eq!(record.grace_tier.as_deref(), Some("package"));
        queue.save(&live_run).unwrap();
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn accept_trivial_on_restarts_grace_when_fingerprint_moves() {
        let path = tmp_path("accept-fingerprint-move");
        let live_run = live();
        accept_queue(&path);
        let ruleset = shipped_ruleset();
        let source = FakeSource::new(vec![])
            .with_show("obs:123", Ok(obs_pr_with_reviews(vec![])))
            .with_maintainers("devel:foo", "foo", Ok(vec![named_role("alice")]));
        let mut store = Queue::open(&path).unwrap();
        let mut queue = ReviewQueue::new(&mut store);
        let first = accept_trivial_on(
            &source,
            PullRequestBackend::Obs,
            &test_instance(),
            &mut queue,
            &test_config(),
            1000,
            &live_run,
            &ruleset,
            &ActionBudget::for_tests(),
            None,
        );
        assert_eq!(first.graces_started, 1);
        let first_fingerprint = queue
            .find("default", "obs:123")
            .unwrap()
            .grace_fingerprint
            .clone();
        // The submission changes (a version appears in the
        // snapshot): the verdict is still accept-trivial, but the
        // fingerprint moves, so the comment posts again and the
        // grace restarts instead of being skipped as unchanged.
        let mut moved = trivial_snapshot();
        moved.diff.new_version = Some("1.0".to_string());
        queue.set_signal_snapshot("default", "obs:123", serde_json::to_value(moved).unwrap());
        let second = accept_trivial_on(
            &source,
            PullRequestBackend::Obs,
            &test_instance(),
            &mut queue,
            &test_config(),
            2000,
            &live_run,
            &ruleset,
            &ActionBudget::for_tests(),
            None,
        );
        assert_eq!(second.posted, 1);
        assert_eq!(second.skipped_unchanged, 0);
        assert_eq!(second.graces_started, 1);
        assert_eq!(source.posted().len(), 2);
        let record = queue.find("default", "obs:123").unwrap();
        assert_eq!(record.grace_until.as_deref(), Some("606800"));
        assert_ne!(record.grace_fingerprint, first_fingerprint);
        queue.save(&live_run).unwrap();
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn accept_trivial_on_keeps_grace_seed_when_approval_arrives() {
        // An approval arrival moves the full fingerprint (the
        // comment body names the review state), so the comment
        // reposts — but the grace must keep its seed. Re-seeding
        // would move the seed past the approval, and the
        // follow-up gate (approval must postdate the seed) would
        // fail forever: the record would wait for a fresh approval
        // nothing prompts.
        let path = tmp_path("accept-approval-keeps-seed");
        let live_run = live();
        accept_queue(&path);
        let ruleset = shipped_ruleset();
        let source = FakeSource::new(vec![])
            .with_show("obs:123", Ok(obs_pr_with_reviews(vec![])))
            .with_maintainers("devel:foo", "foo", Ok(vec![named_role("alice")]));
        let mut store = Queue::open(&path).unwrap();
        let mut queue = ReviewQueue::new(&mut store);
        let first = accept_trivial_on(
            &source,
            PullRequestBackend::Obs,
            &test_instance(),
            &mut queue,
            &test_config(),
            1000,
            &live_run,
            &ruleset,
            &ActionBudget::for_tests(),
            None,
        );
        assert_eq!(first.graces_started, 1);
        assert_eq!(first.posted, 1);
        assert_eq!(
            queue
                .find("default", "obs:123")
                .unwrap()
                .grace_started
                .as_deref(),
            Some("1000")
        );
        let mut approved = trivial_snapshot();
        approved.review.state = "approved".to_string();
        approved.review.reviews = vec![ReviewEntry {
            reviewer: "alice".to_string(),
            state: "approved".to_string(),
            when: Some("2025-12-25T00:58:20Z".to_string()),
            event_id: None,
        }];
        queue.set_signal_snapshot(
            "default",
            "obs:123",
            serde_json::to_value(approved).unwrap(),
        );
        let second = accept_trivial_on(
            &source,
            PullRequestBackend::Obs,
            &test_instance(),
            &mut queue,
            &test_config(),
            2000,
            &live_run,
            &ruleset,
            &ActionBudget::for_tests(),
            None,
        );
        assert_eq!(second.posted, 1);
        assert_eq!(second.skipped_unchanged, 0);
        assert_eq!(second.graces_started, 0);
        assert_eq!(source.posted().len(), 2);
        let record = queue.find("default", "obs:123").unwrap();
        assert_eq!(record.grace_started.as_deref(), Some("1000"));
        assert_eq!(record.grace_until.as_deref(), Some("605800"));
        queue.save(&live_run).unwrap();
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn accept_trivial_on_skips_an_already_followed_up_record() {
        // The follow-up landed: the write is in the history and
        // the grace is cleared. A later Accept run must not seed
        // a fresh grace for the same content — that would re-arm
        // a record the follow-up stage has finished with.
        let path = tmp_path("accept-already-followed-up");
        let live_run = live();
        accept_queue(&path);
        let ruleset = shipped_ruleset();
        let source = FakeSource::new(vec![])
            .with_show("obs:123", Ok(obs_pr_with_reviews(vec![])))
            .with_maintainers("devel:foo", "foo", Ok(vec![named_role("alice")]));
        let mut store = Queue::open(&path).unwrap();
        let mut queue = ReviewQueue::new(&mut store);
        let first = accept_trivial_on(
            &source,
            PullRequestBackend::Obs,
            &test_instance(),
            &mut queue,
            &test_config(),
            1000,
            &live_run,
            &ruleset,
            &ActionBudget::for_tests(),
            None,
        );
        assert_eq!(first.graces_started, 1);
        assert!(queue.record_action(
            "default",
            "obs:123",
            "follow-up",
            "1",
            &follow_up_fingerprint()
        ));
        queue.clear_grace("default", "obs:123");
        let second = accept_trivial_on(
            &source,
            PullRequestBackend::Obs,
            &test_instance(),
            &mut queue,
            &test_config(),
            2000,
            &live_run,
            &ruleset,
            &ActionBudget::for_tests(),
            None,
        );
        assert_eq!(second.skipped_unchanged, 1);
        assert_eq!(second.graces_started, 0);
        assert_eq!(second.posted, 0);
        assert_eq!(source.posted().len(), 1);
        queue.save(&live_run).unwrap();
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn accept_trivial_on_reseeds_a_grace_with_an_unparsable_deadline() {
        // The stored deadline is corrupt (hand-edited): the grace
        // fingerprint still matches, but a deadline that does not
        // parse is not a running grace — the Accept stage re-seeds
        // a valid one instead of warning forever.
        let path = tmp_path("accept-corrupt-deadline");
        let live_run = live();
        accept_queue(&path);
        let ruleset = shipped_ruleset();
        let source = FakeSource::new(vec![])
            .with_show("obs:123", Ok(obs_pr_with_reviews(vec![])))
            .with_maintainers("devel:foo", "foo", Ok(vec![named_role("alice")]));
        let mut store = Queue::open(&path).unwrap();
        let mut queue = ReviewQueue::new(&mut store);
        let first = accept_trivial_on(
            &source,
            PullRequestBackend::Obs,
            &test_instance(),
            &mut queue,
            &test_config(),
            1000,
            &live_run,
            &ruleset,
            &ActionBudget::for_tests(),
            None,
        );
        assert_eq!(first.graces_started, 1);
        queue.record_mut("default", "obs:123").unwrap().grace_until =
            Some("not-a-number".to_string());
        let second = accept_trivial_on(
            &source,
            PullRequestBackend::Obs,
            &test_instance(),
            &mut queue,
            &test_config(),
            2000,
            &live_run,
            &ruleset,
            &ActionBudget::for_tests(),
            None,
        );
        assert_eq!(second.posted, 0);
        assert_eq!(second.skipped_unchanged, 0);
        assert_eq!(second.graces_started, 1);
        assert_eq!(source.posted().len(), 1);
        let record = queue.find("default", "obs:123").unwrap();
        assert_eq!(record.grace_started.as_deref(), Some("2000"));
        assert_eq!(record.grace_until.as_deref(), Some("606800"));
        queue.save(&live_run).unwrap();
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn accept_trivial_on_failed_post_starts_no_grace() {
        let path = tmp_path("accept-post-fail");
        let live_run = live();
        accept_queue(&path);
        let ruleset = shipped_ruleset();
        let source = FakeSource::new(vec![])
            .with_show("obs:123", Ok(obs_pr_with_reviews(vec![])))
            .with_maintainers("devel:foo", "foo", Ok(vec![named_role("alice")]))
            .with_fail_comment();
        let mut store = Queue::open(&path).unwrap();
        let mut queue = ReviewQueue::new(&mut store);
        let report = accept_trivial_on(
            &source,
            PullRequestBackend::Obs,
            &test_instance(),
            &mut queue,
            &test_config(),
            1000,
            &live_run,
            &ruleset,
            &ActionBudget::for_tests(),
            None,
        );
        assert_eq!(report.posted, 0);
        assert_eq!(report.graces_started, 0);
        assert_eq!(report.failed, 1);
        assert!(source.posted().is_empty());
        let record = queue.find("default", "obs:123").unwrap();
        assert_eq!(record.status, "triaged");
        assert!(record.grace_until.is_none());
        queue.save(&live_run).unwrap();
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn accept_trivial_on_skips_stale_verdict() {
        let path = tmp_path("accept-stale");
        let live_run = live();
        accept_queue(&path);
        let ruleset = shipped_ruleset();
        let source = FakeSource::new(vec![])
            .with_show("obs:123", Ok(obs_pr_with_reviews(vec![])))
            .with_maintainers("devel:foo", "foo", Ok(vec![named_role("alice")]));
        let mut store = Queue::open(&path).unwrap();
        let mut queue = ReviewQueue::new(&mut store);
        // The stored verdict no longer matches the ruleset (the
        // rule was renamed since classification): the stage
        // skips, never acts on a stale verdict.
        assert!(queue.set_classification(
            "default",
            "obs:123",
            "auto",
            "accept-trivial",
            Some("clean-bump"),
            "2"
        ));
        let report = accept_trivial_on(
            &source,
            PullRequestBackend::Obs,
            &test_instance(),
            &mut queue,
            &test_config(),
            1000,
            &live_run,
            &ruleset,
            &ActionBudget::for_tests(),
            None,
        );
        assert_eq!(report.posted, 0);
        assert_eq!(report.graces_started, 0);
        assert_eq!(report.skipped_other, 1);
        assert!(source.posted().is_empty());
        queue.save(&live_run).unwrap();
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn accept_trivial_on_skips_closed_request() {
        let path = tmp_path("accept-closed");
        let live_run = live();
        accept_queue(&path);
        let ruleset = shipped_ruleset();
        let pr = fake_pr(
            PullRequestRef::Obs(123),
            PullRequestStatus::Merged,
            "devel:foo/foo",
            None,
        );
        let source = FakeSource::new(vec![])
            .with_show("obs:123", Ok(pr))
            .with_maintainers("devel:foo", "foo", Ok(vec![named_role("alice")]));
        let mut store = Queue::open(&path).unwrap();
        let mut queue = ReviewQueue::new(&mut store);
        let report = accept_trivial_on(
            &source,
            PullRequestBackend::Obs,
            &test_instance(),
            &mut queue,
            &test_config(),
            1000,
            &live_run,
            &ruleset,
            &ActionBudget::for_tests(),
            None,
        );
        assert_eq!(report.posted, 0);
        assert_eq!(report.graces_started, 0);
        assert_eq!(report.skipped_other, 1);
        assert!(source.posted().is_empty());
        queue.save(&live_run).unwrap();
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn accept_trivial_on_skips_not_refreshed() {
        let path = tmp_path("accept-not-refreshed");
        let live_run = live();
        accept_queue(&path);
        let ruleset = shipped_ruleset();
        let source = FakeSource::new(vec![])
            .with_show("obs:123", Ok(obs_pr_with_reviews(vec![])))
            .with_maintainers("devel:foo", "foo", Ok(vec![named_role("alice")]));
        let mut store = Queue::open(&path).unwrap();
        let mut queue = ReviewQueue::new(&mut store);
        let report = accept_trivial_on(
            &source,
            PullRequestBackend::Obs,
            &test_instance(),
            &mut queue,
            &test_config(),
            1000,
            &live_run,
            &ruleset,
            &ActionBudget::for_tests(),
            Some("run-token"),
        );
        assert_eq!(report.posted, 0);
        assert_eq!(report.graces_started, 0);
        assert_eq!(report.skipped_not_refreshed, 1);
        assert!(source.posted().is_empty());
        queue.save(&live_run).unwrap();
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn request_changes_on_posts_once_then_skips() {
        let path = tmp_path("request-once");
        let live_run = live();
        request_queue(&path);
        let ruleset = test_reject_ruleset();
        // The review is asked of freshcrab, so freshcrab has the
        // authority to request changes.
        let source = FakeSource::new(vec![]).with_show(
            "obs:123",
            Ok(obs_pr_with_reviews(vec![review_opinion(
                "user freshcrab",
                OpinionState::Asked,
            )])),
        );
        let mut store = Queue::open(&path).unwrap();
        let mut queue = ReviewQueue::new(&mut store);
        let report = request_changes_on(
            &source,
            PullRequestBackend::Obs,
            &test_instance(),
            &mut queue,
            &test_config(),
            1000,
            &live_run,
            &ruleset,
            &ActionBudget::for_tests(),
            None,
        );
        assert_eq!(report.requested, 1);
        let snapshot = base_snapshot();
        let body = triage_comment_body(&snapshot, &classify(&ruleset, &snapshot));
        assert_eq!(
            source.requested(),
            vec![("obs:123".to_string(), Some(body), None)]
        );
        let record = queue.find("default", "obs:123").unwrap();
        assert_eq!(record.status, "actioned");
        assert_eq!(record.action_history.len(), 1);
        assert_eq!(record.action_history[0].action, "request-changes");
        // The durable checkpoint is the reviewer at the pinned
        // head, so a lost local record is recovered by identity.
        assert_eq!(record.action_history[0].id, "user freshcrab@srcmd5");
        // A re-run over the unchanged snapshot requests nothing.
        let report = request_changes_on(
            &source,
            PullRequestBackend::Obs,
            &test_instance(),
            &mut queue,
            &test_config(),
            1000,
            &live_run,
            &ruleset,
            &ActionBudget::for_tests(),
            None,
        );
        assert_eq!(report.requested, 0);
        assert_eq!(report.skipped_unchanged, 1);
        assert_eq!(source.requested().len(), 1);
        queue.save(&live_run).unwrap();
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn request_changes_on_uses_config_priority_overrides() {
        // The acting stage dispatches from actionable_prioritized
        // with the run's real config, not the default-config
        // actionable(): demoting the hotfix to routine flips the
        // requesting order.
        use crate::config::{Priority, PriorityOverride};
        let path = tmp_path("request-order-override");
        let live_run = live();
        {
            let mut store = Queue::open(&path).unwrap();
            let mut queue = ReviewQueue::new(&mut store);
            queue.upsert(ReviewRecord::new(
                "obs:123",
                "default",
                "obs",
                "bump foo",
                "someone",
                Some(fake_pr_binding()),
            ));
            let mut hotfix = ReviewRecord::new(
                "obs:124",
                "default",
                "obs",
                "fix typo",
                "someone",
                Some(fake_pr_binding()),
            );
            hotfix.hotfix = true;
            queue.upsert(hotfix);
            for reference in ["obs:123", "obs:124"] {
                queue.set_signal_snapshot(
                    "default",
                    reference,
                    serde_json::to_value(base_snapshot()).unwrap(),
                );
                assert!(queue.set_classification(
                    "default",
                    reference,
                    "auto",
                    "request-changes",
                    Some("test-reject"),
                    "9"
                ));
            }
            queue.save(&live_run).unwrap();
        }
        let ruleset = test_reject_ruleset();
        // The review is asked of freshcrab, so freshcrab has the
        // authority to request changes on both.
        let source = FakeSource::new(vec![])
            .with_show(
                "obs:123",
                Ok(obs_pr_with_reviews(vec![review_opinion(
                    "user freshcrab",
                    OpinionState::Asked,
                )])),
            )
            .with_show(
                "obs:124",
                Ok(obs_pr_with_reviews(vec![review_opinion(
                    "user freshcrab",
                    OpinionState::Asked,
                )])),
            );
        let mut config = test_config();
        config.priority_overrides = vec![PriorityOverride {
            handle: "obs:124".to_string(),
            priority: Priority::Routine,
        }];
        let mut store = Queue::open(&path).unwrap();
        let mut queue = ReviewQueue::new(&mut store);
        let report = request_changes_on(
            &source,
            PullRequestBackend::Obs,
            &test_instance(),
            &mut queue,
            &config,
            1000,
            &live_run,
            &ruleset,
            &ActionBudget::for_tests(),
            None,
        );
        assert_eq!(report.requested, 2);
        let requested = source.requested();
        assert_eq!(requested.len(), 2);
        assert_eq!(requested[0].0, "obs:123");
        assert_eq!(requested[1].0, "obs:124");
        queue.save(&live_run).unwrap();
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn request_changes_on_skips_record_locked_by_another_executor() {
        let path = tmp_path("request-locked-other");
        let live_run = live();
        request_queue(&path);
        let ruleset = test_reject_ruleset();
        // The review is asked of freshcrab, so freshcrab has the
        // authority to request changes.
        let source = FakeSource::new(vec![]).with_show(
            "obs:123",
            Ok(obs_pr_with_reviews(vec![review_opinion(
                "user freshcrab",
                OpinionState::Asked,
            )])),
        );
        let mut store = Queue::open(&path).unwrap();
        let mut queue = ReviewQueue::new(&mut store);
        // Another executor holds the record: the stage skips it,
        // never steals the lock, and requests nothing.
        assert!(queue
            .lock_record("default", "obs:123", "other", 1000, &live_run)
            .unwrap());
        let report = request_changes_on(
            &source,
            PullRequestBackend::Obs,
            &test_instance(),
            &mut queue,
            &test_config(),
            1000,
            &live_run,
            &ruleset,
            &ActionBudget::for_tests(),
            None,
        );
        assert_eq!(report.requested, 0);
        assert_eq!(report.skipped_other, 1);
        assert!(source.requested().is_empty());
        let record = queue.find("default", "obs:123").unwrap();
        assert_eq!(record.lock.as_ref().unwrap().locked_by, "other");
        queue.save(&live_run).unwrap();
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn request_changes_on_skips_record_in_cooldown_then_requests_after() {
        let path = tmp_path("request-cooldown");
        let live_run = live();
        request_queue(&path);
        let ruleset = test_reject_ruleset();
        // The review is asked of freshcrab, so freshcrab has the
        // authority to request changes.
        let source = FakeSource::new(vec![]).with_show(
            "obs:123",
            Ok(obs_pr_with_reviews(vec![review_opinion(
                "user freshcrab",
                OpinionState::Asked,
            )])),
        );
        let mut store = Queue::open(&path).unwrap();
        let mut queue = ReviewQueue::new(&mut store);
        // Mark the record self-filed at epoch 1000: the reviewer
        // must not act until 87400 (24 hours).
        assert!(queue.record_self_filed("default", "obs:123", 1000, &live_run));
        queue.save(&live_run).unwrap();
        // During the cooldown the stage requests nothing and counts
        // the skip; the record stays open with its action decided.
        let report = request_changes_on(
            &source,
            PullRequestBackend::Obs,
            &test_instance(),
            &mut queue,
            &test_config(),
            1000,
            &live_run,
            &ruleset,
            &ActionBudget::for_tests(),
            None,
        );
        assert_eq!(report.requested, 0);
        assert_eq!(report.skipped_other, 1);
        assert!(source.requested().is_empty());
        assert_eq!(queue.find("default", "obs:123").unwrap().status, "triaged");
        // After the cooldown the same stage requests changes.
        let report = request_changes_on(
            &source,
            PullRequestBackend::Obs,
            &test_instance(),
            &mut queue,
            &test_config(),
            1000 + 86_400,
            &live_run,
            &ruleset,
            &ActionBudget::for_tests(),
            None,
        );
        assert_eq!(report.requested, 1);
        assert_eq!(source.requested().len(), 1);
        queue.save(&live_run).unwrap();
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn request_changes_on_skips_on_binding_mismatch() {
        let path = tmp_path("request-binding");
        let live_run = live();
        request_queue(&path);
        let ruleset = test_reject_ruleset();
        let mut changed = obs_pr_with_reviews(vec![]);
        changed.source.commit = Some("other-rev".to_string());
        let source = FakeSource::new(vec![]).with_show("obs:123", Ok(changed));
        let mut store = Queue::open(&path).unwrap();
        let mut queue = ReviewQueue::new(&mut store);
        let report = request_changes_on(
            &source,
            PullRequestBackend::Obs,
            &test_instance(),
            &mut queue,
            &test_config(),
            1000,
            &live_run,
            &ruleset,
            &ActionBudget::for_tests(),
            None,
        );
        assert_eq!(report.requested, 0);
        assert_eq!(report.skipped_other, 1);
        assert!(source.requested().is_empty());
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn request_changes_on_skips_when_already_requested() {
        let path = tmp_path("request-already");
        let live_run = live();
        request_queue(&path);
        let ruleset = test_reject_ruleset();
        let pr = obs_pr_with_reviews(vec![review_opinion(
            "alice",
            OpinionState::ChangesRequested,
        )]);
        let source = FakeSource::new(vec![]).with_show("obs:123", Ok(pr));
        let mut store = Queue::open(&path).unwrap();
        let mut queue = ReviewQueue::new(&mut store);
        let report = request_changes_on(
            &source,
            PullRequestBackend::Obs,
            &test_instance(),
            &mut queue,
            &test_config(),
            1000,
            &live_run,
            &ruleset,
            &ActionBudget::for_tests(),
            None,
        );
        assert_eq!(report.requested, 0);
        assert_eq!(report.skipped_already_requested, 1);
        assert!(source.requested().is_empty());
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn request_changes_on_skips_without_binding() {
        let path = tmp_path("request-nobinding");
        let live_run = live();
        // A record with no binding recorded: the re-check has
        // nothing to compare against, so the run fails closed
        // without even reading the server.
        {
            let mut store = Queue::open(&path).unwrap();
            let mut queue = ReviewQueue::new(&mut store);
            queue.upsert(ReviewRecord::new(
                "obs:123", "default", "obs", "bump foo", "someone", None,
            ));
            queue.set_signal_snapshot(
                "default",
                "obs:123",
                serde_json::to_value(base_snapshot()).unwrap(),
            );
            assert!(queue.set_classification(
                "default",
                "obs:123",
                "auto",
                "request-changes",
                Some("test-reject"),
                "9"
            ));
            queue.save(&live_run).unwrap();
        }
        let ruleset = test_reject_ruleset();
        let source = FakeSource::new(vec![]);
        let mut store = Queue::open(&path).unwrap();
        let mut queue = ReviewQueue::new(&mut store);
        let report = request_changes_on(
            &source,
            PullRequestBackend::Obs,
            &test_instance(),
            &mut queue,
            &test_config(),
            1000,
            &live_run,
            &ruleset,
            &ActionBudget::for_tests(),
            None,
        );
        assert_eq!(report.requested, 0);
        assert_eq!(report.skipped_other, 1);
        assert!(source.requested().is_empty());
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn request_changes_on_skips_when_show_fails() {
        let path = tmp_path("request-showfail");
        let live_run = live();
        request_queue(&path);
        let ruleset = test_reject_ruleset();
        let source =
            FakeSource::new(vec![]).with_show("obs:123", Err(err(ErrorKind::NotFound, "gone")));
        let mut store = Queue::open(&path).unwrap();
        let mut queue = ReviewQueue::new(&mut store);
        let report = request_changes_on(
            &source,
            PullRequestBackend::Obs,
            &test_instance(),
            &mut queue,
            &test_config(),
            1000,
            &live_run,
            &ruleset,
            &ActionBudget::for_tests(),
            None,
        );
        assert_eq!(report.requested, 0);
        assert_eq!(report.skipped_other, 1);
        assert!(source.requested().is_empty());
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn request_changes_on_skips_when_reviews_read_fails() {
        let path = tmp_path("request-reviewsfail");
        let live_run = live();
        request_queue(&path);
        let ruleset = test_reject_ruleset();
        // The re-read fails: its reviews sub-read failed, and
        // geectl fails the read instead of returning a
        // pull request without reviews. Fail closed instead of
        // acting without knowing whether changes were already
        // requested.
        let source = FakeSource::new(vec![]).with_show(
            "obs:123",
            Err(err(ErrorKind::ServerError, "reviews unavailable")),
        );
        let mut store = Queue::open(&path).unwrap();
        let mut queue = ReviewQueue::new(&mut store);
        let report = request_changes_on(
            &source,
            PullRequestBackend::Obs,
            &test_instance(),
            &mut queue,
            &test_config(),
            1000,
            &live_run,
            &ruleset,
            &ActionBudget::for_tests(),
            None,
        );
        assert_eq!(report.requested, 0);
        assert_eq!(report.skipped_other, 1);
        assert!(source.requested().is_empty());
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn request_changes_on_dry_run_plans_only() {
        let path = tmp_path("request-dry");
        request_queue(&path);
        let ruleset = test_reject_ruleset();
        let source = FakeSource::new(vec![]).with_show(
            "obs:123",
            Ok(obs_pr_with_reviews(vec![review_opinion(
                "user freshcrab",
                OpinionState::Asked,
            )])),
        );
        let mut store = Queue::open(&path).unwrap();
        let mut queue = ReviewQueue::new(&mut store);
        let report = request_changes_on(
            &source,
            PullRequestBackend::Obs,
            &test_instance(),
            &mut queue,
            &test_config(),
            1000,
            &dry(),
            &ruleset,
            &ActionBudget::for_tests(),
            None,
        );
        assert_eq!(report.requested, 0);
        assert_eq!(report.planned, 1);
        assert!(source.requested().is_empty());
        let record = queue.find("default", "obs:123").unwrap();
        assert!(record.action_history.is_empty());
        assert_eq!(record.status, "triaged");
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn request_changes_on_dry_run_spends_budget() {
        // A dry-run plan spends a budget slot, so the plan is
        // accurate: with the budget pre-spent to 24, one plan
        // exhausts it and the next plan is skipped.
        let path = tmp_path("request-dry-budget");
        request_queue(&path);
        let ruleset = test_reject_ruleset();
        let source = FakeSource::new(vec![]).with_show(
            "obs:123",
            Ok(obs_pr_with_reviews(vec![review_opinion(
                "user freshcrab",
                OpinionState::Asked,
            )])),
        );
        let mut store = Queue::open(&path).unwrap();
        let mut queue = ReviewQueue::new(&mut store);
        let budget = ActionBudget::for_tests();
        for _ in 0..24 {
            budget.spend();
        }
        let report = request_changes_on(
            &source,
            PullRequestBackend::Obs,
            &test_instance(),
            &mut queue,
            &test_config(),
            1000,
            &dry(),
            &ruleset,
            &budget,
            None,
        );
        assert_eq!(report.planned, 1);
        assert!(source.requested().is_empty());
        let report = request_changes_on(
            &source,
            PullRequestBackend::Obs,
            &test_instance(),
            &mut queue,
            &test_config(),
            1000,
            &dry(),
            &ruleset,
            &budget,
            None,
        );
        assert_eq!(report.planned, 0);
        assert_eq!(report.skipped_other, 1);
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn request_changes_on_skips_stale_verdict() {
        let path = tmp_path("request-stale");
        let live_run = live();
        request_queue(&path);
        // The shipped ruleset re-derives a `comment` verdict for
        // the clean bump, so the stored `request-changes` verdict
        // is stale and skipped.
        let ruleset = shipped_ruleset();
        let source = FakeSource::new(vec![]).with_show("obs:123", Ok(obs_pr_with_reviews(vec![])));
        let mut store = Queue::open(&path).unwrap();
        let mut queue = ReviewQueue::new(&mut store);
        let report = request_changes_on(
            &source,
            PullRequestBackend::Obs,
            &test_instance(),
            &mut queue,
            &test_config(),
            1000,
            &live_run,
            &ruleset,
            &ActionBudget::for_tests(),
            None,
        );
        assert_eq!(report.requested, 0);
        assert_eq!(report.skipped_other, 1);
        assert!(source.requested().is_empty());
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn request_changes_on_pins_gitea_head() {
        let path = tmp_path("request-gitea");
        let live_run = live();
        let reference = PullRequestRef::Gitea {
            owner: "someone".to_string(),
            repo: "foo".to_string(),
            number: 7,
        };
        // A real Gitea head is a 40-hex SHA, and geectl refuses
        // anything else as a pin: use one here so the test would
        // fail if production passed a garbage pin. The stored
        // binding carries the same head, or the binding
        // re-check would skip the record.
        let head = "a".repeat(40);
        let mut binding = fake_pr_binding();
        binding.source_commit = Some(head.clone());
        {
            let mut store = Queue::open(&path).unwrap();
            let mut queue = ReviewQueue::new(&mut store);
            queue.upsert(ReviewRecord::new(
                &reference.to_string(),
                "default",
                "gitea",
                "bump foo",
                "someone",
                Some(binding),
            ));
            queue.set_signal_snapshot(
                "default",
                &reference.to_string(),
                serde_json::to_value(base_snapshot()).unwrap(),
            );
            assert!(queue.set_classification(
                "default",
                &reference.to_string(),
                "auto",
                "request-changes",
                Some("test-reject"),
                "9"
            ));
            queue.save(&live_run).unwrap();
        }
        let ruleset = test_reject_ruleset();
        let mut pr = fake_pr(
            reference.clone(),
            PullRequestStatus::Open,
            "devel:foo/foo",
            None,
        );
        // The review is asked of freshcrab (the Gitea token
        // owner), so freshcrab has the authority to request
        // changes.
        pr.reviews = vec![review_opinion("freshcrab", OpinionState::Asked)];
        pr.source.commit = Some(head.clone());
        let source = FakeSource::new(vec![]).with_show(&reference.to_string(), Ok(pr));
        let mut store = Queue::open(&path).unwrap();
        let mut queue = ReviewQueue::new(&mut store);
        let report = request_changes_on(
            &source,
            PullRequestBackend::Gitea,
            &test_instance(),
            &mut queue,
            &test_config(),
            1000,
            &live_run,
            &ruleset,
            &ActionBudget::for_tests(),
            None,
        );
        assert_eq!(report.requested, 1);
        // The review is pinned to the fresh head commit.
        assert_eq!(source.requested().len(), 1);
        assert_eq!(source.requested()[0].2, Some(head));
        queue.save(&live_run).unwrap();
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn request_changes_on_gitea_skips_when_whoami_differs() {
        // On Gitea the acting identity is the token owner: when
        // `whoami` returns a login the review was not asked of,
        // the ask does not authorize.
        let path = tmp_path("request-gitea-whoami");
        let live_run = live();
        let reference = PullRequestRef::Gitea {
            owner: "someone".to_string(),
            repo: "foo".to_string(),
            number: 7,
        };
        {
            let mut store = Queue::open(&path).unwrap();
            let mut queue = ReviewQueue::new(&mut store);
            queue.upsert(ReviewRecord::new(
                &reference.to_string(),
                "default",
                "gitea",
                "bump foo",
                "someone",
                Some(fake_pr_binding()),
            ));
            queue.set_signal_snapshot(
                "default",
                &reference.to_string(),
                serde_json::to_value(base_snapshot()).unwrap(),
            );
            assert!(queue.set_classification(
                "default",
                &reference.to_string(),
                "auto",
                "request-changes",
                Some("test-reject"),
                "9"
            ));
            queue.save(&live_run).unwrap();
        }
        let ruleset = test_reject_ruleset();
        let mut pr = fake_pr(
            reference.clone(),
            PullRequestStatus::Open,
            "devel:foo/foo",
            None,
        );
        pr.reviews = vec![review_opinion("freshcrab", OpinionState::Asked)];
        let source = FakeSource::new(vec![])
            .with_show(&reference.to_string(), Ok(pr))
            .with_whoami("other");
        let mut store = Queue::open(&path).unwrap();
        let mut queue = ReviewQueue::new(&mut store);
        let report = request_changes_on(
            &source,
            PullRequestBackend::Gitea,
            &test_instance(),
            &mut queue,
            &test_config(),
            1000,
            &live_run,
            &ruleset,
            &ActionBudget::for_tests(),
            None,
        );
        assert_eq!(report.requested, 0);
        assert_eq!(report.skipped_other, 1);
        assert!(source.requested().is_empty());
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn request_changes_on_skips_not_refreshed() {
        // A snapshot this run did not refresh is never acted
        // on, even when the verdict, binding, and authority are
        // current.
        let path = tmp_path("request-stale-snapshot");
        let live_run = live();
        request_queue(&path);
        let ruleset = test_reject_ruleset();
        let source = FakeSource::new(vec![]).with_show(
            "obs:123",
            Ok(obs_pr_with_reviews(vec![review_opinion(
                "user freshcrab",
                OpinionState::Asked,
            )])),
        );
        let mut store = Queue::open(&path).unwrap();
        let mut queue = ReviewQueue::new(&mut store);
        let report = request_changes_on(
            &source,
            PullRequestBackend::Obs,
            &test_instance(),
            &mut queue,
            &test_config(),
            1000,
            &live_run,
            &ruleset,
            &ActionBudget::for_tests(),
            Some("run-token"),
        );
        assert_eq!(report.requested, 0);
        assert_eq!(report.skipped_not_refreshed, 1);
        assert!(source.requested().is_empty());
        // After the refresh stamps the token, the same run
        // requests.
        {
            let mut snapshot = base_snapshot();
            snapshot.freshness = "run-token".to_string();
            queue.set_signal_snapshot(
                "default",
                "obs:123",
                serde_json::to_value(snapshot).unwrap(),
            );
            queue.save(&live_run).unwrap();
        }
        let report = request_changes_on(
            &source,
            PullRequestBackend::Obs,
            &test_instance(),
            &mut queue,
            &test_config(),
            1000,
            &live_run,
            &ruleset,
            &ActionBudget::for_tests(),
            Some("run-token"),
        );
        assert_eq!(report.requested, 1);
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn request_changes_on_post_read_error_records_nothing() {
        // The post lands, but the post-read fails: the action
        // is not recorded (the next run recovers it through
        // adoption), the record is not escalated, and the run
        // counts the failure.
        let path = tmp_path("request-postread-error");
        let live_run = live();
        request_queue(&path);
        let ruleset = test_reject_ruleset();
        let source = FakeSource::new(vec![])
            .with_show(
                "obs:123",
                Ok(obs_pr_with_reviews(vec![review_opinion(
                    "user freshcrab",
                    OpinionState::Asked,
                )])),
            )
            .with_fail_show_on_call(2);
        let mut store = Queue::open(&path).unwrap();
        let mut queue = ReviewQueue::new(&mut store);
        let report = request_changes_on(
            &source,
            PullRequestBackend::Obs,
            &test_instance(),
            &mut queue,
            &test_config(),
            1000,
            &live_run,
            &ruleset,
            &ActionBudget::for_tests(),
            None,
        );
        assert_eq!(report.requested, 0);
        assert_eq!(report.failed, 1);
        assert_eq!(source.requested().len(), 1);
        let record = queue.find("default", "obs:123").unwrap();
        assert!(record.action_history.is_empty());
        assert_eq!(record.status, "triaged");
        assert_eq!(record.escalation_reason, None);
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn request_changes_on_gitea_skips_team_ask_without_membership() {
        // A review asked of a team does not authorize when the
        // membership read says freshcrab is not a member.
        let path = tmp_path("request-gitea-team");
        let live_run = live();
        let reference = PullRequestRef::Gitea {
            owner: "someone".to_string(),
            repo: "foo".to_string(),
            number: 7,
        };
        {
            let mut store = Queue::open(&path).unwrap();
            let mut queue = ReviewQueue::new(&mut store);
            queue.upsert(ReviewRecord::new(
                &reference.to_string(),
                "default",
                "gitea",
                "bump foo",
                "someone",
                Some(fake_pr_binding()),
            ));
            queue.set_signal_snapshot(
                "default",
                &reference.to_string(),
                serde_json::to_value(base_snapshot()).unwrap(),
            );
            assert!(queue.set_classification(
                "default",
                &reference.to_string(),
                "auto",
                "request-changes",
                Some("test-reject"),
                "9"
            ));
            queue.save(&live_run).unwrap();
        }
        let ruleset = test_reject_ruleset();
        let mut pr = fake_pr(
            reference.clone(),
            PullRequestStatus::Open,
            "devel:foo/foo",
            None,
        );
        let mut team_ask = review_opinion("@reviewers", OpinionState::Asked);
        team_ask.team_id = Some(3);
        pr.reviews = vec![team_ask];
        let source = FakeSource::new(vec![])
            .with_show(&reference.to_string(), Ok(pr))
            .with_team_member(3, "freshcrab", Ok(false));
        let mut store = Queue::open(&path).unwrap();
        let mut queue = ReviewQueue::new(&mut store);
        let report = request_changes_on(
            &source,
            PullRequestBackend::Gitea,
            &test_instance(),
            &mut queue,
            &test_config(),
            1000,
            &live_run,
            &ruleset,
            &ActionBudget::for_tests(),
            None,
        );
        assert_eq!(report.requested, 0);
        assert_eq!(report.skipped_other, 1);
        assert!(source.requested().is_empty());
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn request_changes_on_gitea_team_member_proves_ask() {
        // A review asked of a team authorizes when the
        // membership read proves freshcrab holds the ask.
        let path = tmp_path("request-gitea-team-member");
        let live_run = live();
        let reference = PullRequestRef::Gitea {
            owner: "someone".to_string(),
            repo: "foo".to_string(),
            number: 7,
        };
        let head = "a".repeat(40);
        let mut binding = fake_pr_binding();
        binding.source_commit = Some(head.clone());
        {
            let mut store = Queue::open(&path).unwrap();
            let mut queue = ReviewQueue::new(&mut store);
            queue.upsert(ReviewRecord::new(
                &reference.to_string(),
                "default",
                "gitea",
                "bump foo",
                "someone",
                Some(binding),
            ));
            queue.set_signal_snapshot(
                "default",
                &reference.to_string(),
                serde_json::to_value(base_snapshot()).unwrap(),
            );
            assert!(queue.set_classification(
                "default",
                &reference.to_string(),
                "auto",
                "request-changes",
                Some("test-reject"),
                "9"
            ));
            queue.save(&live_run).unwrap();
        }
        let ruleset = test_reject_ruleset();
        let mut pr = fake_pr(
            reference.clone(),
            PullRequestStatus::Open,
            "devel:foo/foo",
            None,
        );
        let mut team_ask = review_opinion("@reviewers", OpinionState::Asked);
        team_ask.team_id = Some(3);
        pr.reviews = vec![team_ask];
        pr.source.commit = Some(head.clone());
        let source = FakeSource::new(vec![])
            .with_show(&reference.to_string(), Ok(pr))
            .with_team_member(3, "freshcrab", Ok(true));
        let mut store = Queue::open(&path).unwrap();
        let mut queue = ReviewQueue::new(&mut store);
        let report = request_changes_on(
            &source,
            PullRequestBackend::Gitea,
            &test_instance(),
            &mut queue,
            &test_config(),
            1000,
            &live_run,
            &ruleset,
            &ActionBudget::for_tests(),
            None,
        );
        assert_eq!(report.requested, 1);
        assert_eq!(source.requested().len(), 1);
        assert_eq!(source.requested()[0].2, Some(head));
        queue.save(&live_run).unwrap();
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn request_changes_on_gitea_skips_team_ask_when_membership_read_fails() {
        // A failed membership read fails closed: the team ask
        // does not authorize and the record is skipped.
        let path = tmp_path("request-gitea-team-read-fail");
        let live_run = live();
        let reference = PullRequestRef::Gitea {
            owner: "someone".to_string(),
            repo: "foo".to_string(),
            number: 7,
        };
        {
            let mut store = Queue::open(&path).unwrap();
            let mut queue = ReviewQueue::new(&mut store);
            queue.upsert(ReviewRecord::new(
                &reference.to_string(),
                "default",
                "gitea",
                "bump foo",
                "someone",
                Some(fake_pr_binding()),
            ));
            queue.set_signal_snapshot(
                "default",
                &reference.to_string(),
                serde_json::to_value(base_snapshot()).unwrap(),
            );
            assert!(queue.set_classification(
                "default",
                &reference.to_string(),
                "auto",
                "request-changes",
                Some("test-reject"),
                "9"
            ));
            queue.save(&live_run).unwrap();
        }
        let ruleset = test_reject_ruleset();
        let mut pr = fake_pr(
            reference.clone(),
            PullRequestStatus::Open,
            "devel:foo/foo",
            None,
        );
        let mut team_ask = review_opinion("@reviewers", OpinionState::Asked);
        team_ask.team_id = Some(3);
        pr.reviews = vec![team_ask];
        let source = FakeSource::new(vec![])
            .with_show(&reference.to_string(), Ok(pr))
            .with_team_member(
                3,
                "freshcrab",
                Err(err(ErrorKind::ServerError, "team read failed")),
            );
        let mut store = Queue::open(&path).unwrap();
        let mut queue = ReviewQueue::new(&mut store);
        let report = request_changes_on(
            &source,
            PullRequestBackend::Gitea,
            &test_instance(),
            &mut queue,
            &test_config(),
            1000,
            &live_run,
            &ruleset,
            &ActionBudget::for_tests(),
            None,
        );
        assert_eq!(report.requested, 0);
        assert_eq!(report.skipped_other, 1);
        assert!(source.requested().is_empty());
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn request_changes_on_adopts_our_review_without_pinned_head() {
        // An OBS binding with no pinned rev adopts our review
        // with the bare reviewer id (no `@commit`): the head
        // check is vacuous when there is no pin.
        let path = tmp_path("request-adopt-nopin");
        let live_run = live();
        let mut binding = fake_pr_binding();
        binding.source_commit = None;
        {
            let mut store = Queue::open(&path).unwrap();
            let mut queue = ReviewQueue::new(&mut store);
            queue.upsert(ReviewRecord::new(
                "obs:123",
                "default",
                "obs",
                "bump foo",
                "someone",
                Some(binding),
            ));
            queue.set_signal_snapshot(
                "default",
                "obs:123",
                serde_json::to_value(base_snapshot()).unwrap(),
            );
            assert!(queue.set_classification(
                "default",
                "obs:123",
                "auto",
                "request-changes",
                Some("test-reject"),
                "9"
            ));
            queue.save(&live_run).unwrap();
        }
        let ruleset = test_reject_ruleset();
        let snapshot = base_snapshot();
        let body = triage_comment_body(&snapshot, &classify(&ruleset, &snapshot));
        let mut pr = obs_pr_with_reviews(vec![ReviewOpinion {
            reviewer: "user freshcrab".to_string(),
            team_id: None,
            group: None,
            event_id: None,
            state: OpinionState::ChangesRequested,
            comment: body,
            when: None,
        }]);
        pr.source.commit = None;
        let source = FakeSource::new(vec![]).with_show("obs:123", Ok(pr));
        let mut store = Queue::open(&path).unwrap();
        let mut queue = ReviewQueue::new(&mut store);
        let report = request_changes_on(
            &source,
            PullRequestBackend::Obs,
            &test_instance(),
            &mut queue,
            &test_config(),
            1000,
            &live_run,
            &ruleset,
            &ActionBudget::for_tests(),
            None,
        );
        assert_eq!(report.requested, 0);
        assert_eq!(report.skipped_already_requested, 1);
        assert!(source.requested().is_empty());
        let record = queue.find("default", "obs:123").unwrap();
        assert_eq!(record.action_history.len(), 1);
        assert_eq!(record.action_history[0].action, "request-changes");
        assert_eq!(record.action_history[0].id, "user freshcrab");
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn request_changes_on_skips_without_asked_review() {
        // No review is asked of freshcrab: the token owner
        // must not act without an outstanding request.
        let path = tmp_path("request-noauth");
        let live_run = live();
        request_queue(&path);
        let ruleset = test_reject_ruleset();
        let pr = obs_pr_with_reviews(vec![review_opinion("alice", OpinionState::Approved)]);
        let source = FakeSource::new(vec![]).with_show("obs:123", Ok(pr));
        let mut store = Queue::open(&path).unwrap();
        let mut queue = ReviewQueue::new(&mut store);
        let report = request_changes_on(
            &source,
            PullRequestBackend::Obs,
            &test_instance(),
            &mut queue,
            &test_config(),
            1000,
            &live_run,
            &ruleset,
            &ActionBudget::for_tests(),
            None,
        );
        assert_eq!(report.requested, 0);
        assert_eq!(report.skipped_other, 1);
        assert!(source.requested().is_empty());
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn request_changes_on_multi_target_ask_authorizes() {
        // A review asked of freshcrab as one target among several
        // authorizes: the reviewer string is `ReviewTarget::describe`,
        // whose parts are joined with ", ". The post-read models the
        // server: the declined element re-reads with its full
        // describe() string, so the verification must match per part
        // too, or the post escalates.
        let path = tmp_path("request-multi-target");
        let live_run = live();
        request_queue(&path);
        let ruleset = test_reject_ruleset();
        let pr = obs_pr_with_reviews(vec![review_opinion(
            "user freshcrab, group foo",
            OpinionState::Asked,
        )]);
        let source = FakeSource::new(vec![]).with_show("obs:123", Ok(pr));
        let mut store = Queue::open(&path).unwrap();
        let mut queue = ReviewQueue::new(&mut store);
        let report = request_changes_on(
            &source,
            PullRequestBackend::Obs,
            &test_instance(),
            &mut queue,
            &test_config(),
            1000,
            &live_run,
            &ruleset,
            &ActionBudget::for_tests(),
            None,
        );
        assert_eq!(report.requested, 1);
        assert_eq!(source.requested().len(), 1);
        let record = queue.find("default", "obs:123").unwrap();
        assert_eq!(record.status, "actioned");
        queue.save(&live_run).unwrap();
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn request_changes_on_multi_target_ask_without_login_skips() {
        // A multi-target ask naming a longer login that merely
        // contains the acting login does not authorize: parts match
        // exactly, never by substring.
        let path = tmp_path("request-multi-target-none");
        let live_run = live();
        request_queue(&path);
        let ruleset = test_reject_ruleset();
        let pr = obs_pr_with_reviews(vec![review_opinion(
            "user alice, user freshcrab2",
            OpinionState::Asked,
        )]);
        let source = FakeSource::new(vec![]).with_show("obs:123", Ok(pr));
        let mut store = Queue::open(&path).unwrap();
        let mut queue = ReviewQueue::new(&mut store);
        let report = request_changes_on(
            &source,
            PullRequestBackend::Obs,
            &test_instance(),
            &mut queue,
            &test_config(),
            1000,
            &live_run,
            &ruleset,
            &ActionBudget::for_tests(),
            None,
        );
        assert_eq!(report.requested, 0);
        assert_eq!(report.skipped_other, 1);
        assert!(source.requested().is_empty());
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn request_changes_on_adopts_multi_target_declined_review() {
        // A declined review asked of freshcrab as one target among
        // several is adopted as ours: the server re-reads the
        // element with its full describe() string, so adoption must
        // match per part too.
        let path = tmp_path("request-multi-target-adopt");
        let live_run = live();
        request_queue(&path);
        let ruleset = test_reject_ruleset();
        let snapshot = base_snapshot();
        let body = triage_comment_body(&snapshot, &classify(&ruleset, &snapshot));
        let mut declined =
            review_opinion("user freshcrab, group foo", OpinionState::ChangesRequested);
        declined.comment = body;
        let pr = obs_pr_with_reviews(vec![declined]);
        let source = FakeSource::new(vec![]).with_show("obs:123", Ok(pr));
        let mut store = Queue::open(&path).unwrap();
        let mut queue = ReviewQueue::new(&mut store);
        let report = request_changes_on(
            &source,
            PullRequestBackend::Obs,
            &test_instance(),
            &mut queue,
            &test_config(),
            1000,
            &live_run,
            &ruleset,
            &ActionBudget::for_tests(),
            None,
        );
        assert_eq!(report.requested, 0);
        assert_eq!(report.skipped_already_requested, 1);
        assert!(source.requested().is_empty());
        let record = queue.find("default", "obs:123").unwrap();
        assert_eq!(record.action_history.len(), 1);
        assert_eq!(record.action_history[0].action, "request-changes");
        assert_eq!(record.action_history[0].id, "user freshcrab@srcmd5");
        queue.save(&live_run).unwrap();
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn request_changes_on_skips_group_ask_without_membership() {
        // A review asked of a group does not authorize when the
        // membership read says freshcrab is not a member.
        let path = tmp_path("request-group");
        let live_run = live();
        request_queue(&path);
        let ruleset = test_reject_ruleset();
        let mut group_ask = review_opinion("group reviewers", OpinionState::Asked);
        group_ask.group = Some("reviewers".to_string());
        let pr = obs_pr_with_reviews(vec![group_ask]);
        let source = FakeSource::new(vec![])
            .with_show("obs:123", Ok(pr))
            .with_group_members("reviewers", Ok(vec!["alice".to_string()]));
        let mut store = Queue::open(&path).unwrap();
        let mut queue = ReviewQueue::new(&mut store);
        let report = request_changes_on(
            &source,
            PullRequestBackend::Obs,
            &test_instance(),
            &mut queue,
            &test_config(),
            1000,
            &live_run,
            &ruleset,
            &ActionBudget::for_tests(),
            None,
        );
        assert_eq!(report.requested, 0);
        assert_eq!(report.skipped_other, 1);
        assert!(source.requested().is_empty());
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn request_changes_on_group_member_proves_ask() {
        // A review asked of a group authorizes when the
        // membership read lists freshcrab as a member.
        let path = tmp_path("request-group-member");
        let live_run = live();
        request_queue(&path);
        let ruleset = test_reject_ruleset();
        let mut group_ask = review_opinion("group reviewers", OpinionState::Asked);
        group_ask.group = Some("reviewers".to_string());
        let pr = obs_pr_with_reviews(vec![group_ask]);
        let source = FakeSource::new(vec![])
            .with_show("obs:123", Ok(pr))
            .with_group_members(
                "reviewers",
                Ok(vec!["alice".to_string(), "freshcrab".to_string()]),
            );
        let mut store = Queue::open(&path).unwrap();
        let mut queue = ReviewQueue::new(&mut store);
        let report = request_changes_on(
            &source,
            PullRequestBackend::Obs,
            &test_instance(),
            &mut queue,
            &test_config(),
            1000,
            &live_run,
            &ruleset,
            &ActionBudget::for_tests(),
            None,
        );
        assert_eq!(report.requested, 1);
        assert_eq!(source.requested().len(), 1);
        let record = queue.find("default", "obs:123").unwrap();
        assert_eq!(record.status, "actioned");
        queue.save(&live_run).unwrap();
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn request_changes_on_skips_group_ask_when_membership_read_fails() {
        // A failed membership read fails closed: the group ask
        // does not authorize and the record is skipped.
        let path = tmp_path("request-group-read-fail");
        let live_run = live();
        request_queue(&path);
        let ruleset = test_reject_ruleset();
        let mut group_ask = review_opinion("group reviewers", OpinionState::Asked);
        group_ask.group = Some("reviewers".to_string());
        let pr = obs_pr_with_reviews(vec![group_ask]);
        let source = FakeSource::new(vec![])
            .with_show("obs:123", Ok(pr))
            .with_group_members(
                "reviewers",
                Err(err(ErrorKind::ServerError, "group read failed")),
            );
        let mut store = Queue::open(&path).unwrap();
        let mut queue = ReviewQueue::new(&mut store);
        let report = request_changes_on(
            &source,
            PullRequestBackend::Obs,
            &test_instance(),
            &mut queue,
            &test_config(),
            1000,
            &live_run,
            &ruleset,
            &ActionBudget::for_tests(),
            None,
        );
        assert_eq!(report.requested, 0);
        assert_eq!(report.skipped_other, 1);
        assert!(source.requested().is_empty());
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn request_changes_on_adopts_our_review() {
        // The server already shows our changes-requested review
        // (a post whose local record was lost): it is adopted
        // into the action history, not re-requested.
        let path = tmp_path("request-adopt");
        let live_run = live();
        request_queue(&path);
        let ruleset = test_reject_ruleset();
        let snapshot = base_snapshot();
        let body = triage_comment_body(&snapshot, &classify(&ruleset, &snapshot));
        let pr = obs_pr_with_reviews(vec![ReviewOpinion {
            reviewer: "user freshcrab".to_string(),
            team_id: None,
            group: None,
            event_id: None,
            state: OpinionState::ChangesRequested,
            comment: body,
            when: None,
        }]);
        let source = FakeSource::new(vec![]).with_show("obs:123", Ok(pr));
        let mut store = Queue::open(&path).unwrap();
        let mut queue = ReviewQueue::new(&mut store);
        let report = request_changes_on(
            &source,
            PullRequestBackend::Obs,
            &test_instance(),
            &mut queue,
            &test_config(),
            1000,
            &live_run,
            &ruleset,
            &ActionBudget::for_tests(),
            None,
        );
        assert_eq!(report.requested, 0);
        assert_eq!(report.skipped_already_requested, 1);
        assert!(source.requested().is_empty());
        let record = queue.find("default", "obs:123").unwrap();
        assert_eq!(record.action_history.len(), 1);
        assert_eq!(record.action_history[0].action, "request-changes");
        assert_eq!(record.action_history[0].id, "user freshcrab@srcmd5");
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn request_changes_on_post_read_mismatch_escalates() {
        // The post lands, but the post-read does not show the
        // review on the pinned head: the action is not recorded
        // and the record escalates for a human.
        let path = tmp_path("request-mismatch");
        let live_run = live();
        request_queue(&path);
        let ruleset = test_reject_ruleset();
        let source = FakeSource::new(vec![])
            .with_show(
                "obs:123",
                Ok(obs_pr_with_reviews(vec![review_opinion(
                    "user freshcrab",
                    OpinionState::Asked,
                )])),
            )
            .with_suppressed_posted_reviews();
        let mut store = Queue::open(&path).unwrap();
        let mut queue = ReviewQueue::new(&mut store);
        let report = request_changes_on(
            &source,
            PullRequestBackend::Obs,
            &test_instance(),
            &mut queue,
            &test_config(),
            1000,
            &live_run,
            &ruleset,
            &ActionBudget::for_tests(),
            None,
        );
        assert_eq!(report.requested, 0);
        assert_eq!(report.failed, 1);
        assert_eq!(source.requested().len(), 1);
        let record = queue.find("default", "obs:123").unwrap();
        assert!(record.action_history.is_empty());
        assert_eq!(record.status, "escalated");
        assert!(record
            .escalation_reason
            .as_deref()
            .unwrap()
            .contains("post-read"));
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn action_budget_per_day_cap_counts_today_only() {
        // The per-day cap counts this UTC day's actions from
        // the queue's history: 100 spent today blocks the next
        // one, 99 leaves room, and yesterday's actions do not
        // count.
        let path = tmp_path("budget-day");
        let live_run = live();
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let day_start = now - (now % 86_400);
        let mut record =
            ReviewRecord::new("obs:123", "default", "obs", "bump foo", "someone", None);
        for i in 0..99 {
            record.action_history.push(ReviewAction {
                action: "comment".to_string(),
                id: i.to_string(),
                at: now.to_string(),
                fingerprint: format!("fp{i}"),
            });
        }
        record.action_history.push(ReviewAction {
            action: "comment".to_string(),
            id: "old".to_string(),
            at: (day_start - 1).to_string(),
            fingerprint: "fp-old".to_string(),
        });
        let mut store = Queue::open(&path).unwrap();
        let mut queue = ReviewQueue::new(&mut store);
        queue.upsert(record);
        queue.save(&live_run).unwrap();
        let budget = ActionBudget::for_tests();
        assert!(budget.can_spend(&queue));
        // One more today reaches the cap.
        queue.record_action("default", "obs:123", "comment", "100", "fp100");
        assert!(!budget.can_spend(&queue));
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn action_budget_counts_unparsable_timestamps_as_today() {
        // An action whose timestamp cannot be parsed counts
        // toward today's cap: the cap fails closed, like the
        // retention rule keeps unparsable `updated_at`.
        let path = tmp_path("budget-unparsable");
        let live_run = live();
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let mut record =
            ReviewRecord::new("obs:123", "default", "obs", "bump foo", "someone", None);
        for i in 0..99 {
            record.action_history.push(ReviewAction {
                action: "comment".to_string(),
                id: i.to_string(),
                at: now.to_string(),
                fingerprint: format!("fp{i}"),
            });
        }
        record.action_history.push(ReviewAction {
            action: "comment".to_string(),
            id: "bad".to_string(),
            at: "not-a-timestamp".to_string(),
            fingerprint: "fp-bad".to_string(),
        });
        let mut store = Queue::open(&path).unwrap();
        let mut queue = ReviewQueue::new(&mut store);
        queue.upsert(record);
        queue.save(&live_run).unwrap();
        let budget = ActionBudget::for_tests();
        assert!(!budget.can_spend(&queue));
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn action_budget_caps_run_failures_and_body_size() {
        // The per-run cap binds after 25 spends.
        let budget = ActionBudget::for_tests();
        let path = tmp_path("budget");
        let mut store = Queue::open(&path).unwrap();
        let queue = ReviewQueue::new(&mut store);
        for _ in 0..25 {
            assert!(budget.can_spend(&queue));
            budget.spend();
        }
        assert!(!budget.can_spend(&queue));
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
        // Three consecutive failures stop the arm; a spend
        // resets the streak.
        let budget = ActionBudget::for_tests();
        assert!(!budget.note_failed());
        assert!(!budget.note_failed());
        assert!(budget.note_failed());
        budget.spend();
        assert!(!budget.note_failed());
        // A body past the cap is refused.
        assert!(check_body_size(&"x".repeat(8_000)).is_ok());
        assert!(check_body_size(&"x".repeat(8_001)).is_err());
    }

    fn review_record(reference: &str) -> ReviewRecord {
        ReviewRecord::new(reference, "default", "obs", "bump foo", "someone", None)
    }

    #[test]
    fn cooldown_blocks_then_expires() {
        let path = tmp_path("cooldown");
        let mut store = Queue::open(&path).unwrap();
        let mut q = ReviewQueue::new(&mut store);
        q.upsert(review_record("obs:123"));
        assert!(q.record_self_filed("default", "obs:123", 1000, &live()));
        let record = q.find("default", "obs:123").unwrap();
        assert!(record.self_filed);
        assert_eq!(record.cooldown_until.as_deref(), Some("87400"));
        assert!(ReviewQueue::cooldown_active(record, 1000));
        assert!(ReviewQueue::cooldown_active(record, 1000 + 86_399));
        assert!(!ReviewQueue::cooldown_active(record, 1000 + 86_400));
        assert!(!q.cooldown_expired("default", "obs:123", 1000 + 86_399));
        assert!(q.cooldown_expired("default", "obs:123", 1000 + 86_400));
        // A re-call restarts the cooldown from the new call: the
        // old expiry no longer ends it.
        assert!(q.record_self_filed("default", "obs:123", 2000, &live()));
        let record = q.find("default", "obs:123").unwrap();
        assert_eq!(record.cooldown_until.as_deref(), Some("88400"));
        assert!(ReviewQueue::cooldown_active(record, 1000 + 86_400));
        assert!(!ReviewQueue::cooldown_active(record, 2000 + 86_400));
        assert!(!q.record_self_filed("default", "obs:999", 1000, &live()));
        assert!(!q.cooldown_expired("default", "obs:999", 1000 + 86_400));
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn detection_keeps_the_forward_verdict_filed_path_clears_it() {
        // Detection only observes the filing: the cooldown starts
        // but a DUE verdict stays, so the stranded-forward signal
        // survives the cooldown. The filed path spends the verdict.
        let path = tmp_path("self-filed-detection-keeps-verdict");
        let mut store = Queue::open(&path).unwrap();
        let mut q = ReviewQueue::new(&mut store);
        let mut record = review_record("obs:123");
        record.forward_verdict = Some("DUE".to_string());
        record.forward_decided_at = Some("2026-12-07T00:00:00Z".to_string());
        q.upsert(record);
        assert!(q.record_self_filed_detected("default", "obs:123", 1000, &live()));
        let record = q.find("default", "obs:123").unwrap();
        assert!(record.self_filed);
        assert_eq!(record.cooldown_until.as_deref(), Some("87400"));
        assert_eq!(record.forward_verdict.as_deref(), Some("DUE"));
        assert!(record.forward_decided_at.is_some());
        // The filed path clears the verdict it spends.
        assert!(q.record_self_filed("default", "obs:123", 2000, &live()));
        let record = q.find("default", "obs:123").unwrap();
        assert_eq!(record.forward_verdict, None);
        assert_eq!(record.forward_decided_at, None);
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn hotfix_bypasses_cooldown() {
        let path = tmp_path("hotfix-cooldown");
        let mut store = Queue::open(&path).unwrap();
        let mut q = ReviewQueue::new(&mut store);
        let mut record = review_record("obs:123");
        record.hotfix = true;
        q.upsert(record);
        q.record_self_filed("default", "obs:123", 1000, &live());
        let record = q.find("default", "obs:123").unwrap();
        // The cooldown is recorded, but never active for a hotfix.
        assert_eq!(record.cooldown_until.as_deref(), Some("87400"));
        assert!(!ReviewQueue::cooldown_active(record, 1000));
        assert!(!q.cooldown_expired("default", "obs:123", 1000 + 86_400));
        assert_eq!(q.actionable(1000).len(), 1);
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn cooldown_deadline_passed_ignores_hotfix_only_when_asked() {
        // The one predicate, with the hotfix question as a
        // parameter: a hotfix record past its deadline counts as
        // passed for the leave-hotfix sites (which already guard
        // on the flag) and never counts for the active/expired
        // readers. An unreadable cooldown time counts as not
        // passed either way.
        let mut record = review_record("obs:123");
        record.self_filed = true;
        record.cooldown_until = Some("87400".to_string());
        record.hotfix = true;
        assert!(ReviewQueue::cooldown_deadline_passed(
            &record,
            1000 + 86_400,
            false
        ));
        assert!(!ReviewQueue::cooldown_deadline_passed(
            &record,
            1000 + 86_400,
            true
        ));
        assert!(!ReviewQueue::cooldown_deadline_passed(&record, 1000, false));
        record.cooldown_until = Some("not-a-time".to_string());
        assert!(!ReviewQueue::cooldown_deadline_passed(
            &record,
            1000 + 86_400,
            false
        ));
        assert!(!ReviewQueue::cooldown_deadline_passed(
            &record,
            1000 + 86_400,
            true
        ));
        record.hotfix = false;
        record.cooldown_until = Some("87400".to_string());
        assert!(ReviewQueue::cooldown_deadline_passed(
            &record,
            1000 + 86_400,
            true
        ));
        assert!(!ReviewQueue::cooldown_deadline_passed(&record, 1000, true));
    }

    #[test]
    fn hotfix_sighting_sticks_across_later_sightings() {
        // A hotfix sighting sticks: once an item is a hotfix,
        // later sightings with the same binding that do not say
        // so never un-hotfix it, so the bypass holds as long as
        // the item stays a hotfix.
        let path = tmp_path("hotfix-sticks");
        let mut store = Queue::open(&path).unwrap();
        let mut q = ReviewQueue::new(&mut store);
        let mut record = review_record("obs:123");
        record.hotfix = true;
        q.upsert(record);
        q.record_self_filed("default", "obs:123", 1000, &live());
        // Re-discovery sights the same ref without the hotfix
        // flag: the record stays a hotfix.
        let mut fresh = review_record("obs:123");
        fresh.hotfix = false;
        q.upsert(fresh);
        let record = q.find("default", "obs:123").unwrap();
        assert!(record.hotfix);
        assert!(!ReviewQueue::cooldown_active(record, 1000));
        assert!(!ReviewQueue::cooldown_active(record, 1000 + 86_400));
        assert_eq!(q.actionable(1000).len(), 1);
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn actionable_orders_hotfix_first_and_skips_cooldown() {
        let path = tmp_path("actionable");
        let mut store = Queue::open(&path).unwrap();
        let mut q = ReviewQueue::new(&mut store);
        q.upsert(review_record("obs:1"));
        let mut hotfix = review_record("obs:2");
        hotfix.hotfix = true;
        q.upsert(hotfix);
        q.upsert(review_record("obs:3"));
        q.record_self_filed("default", "obs:3", 1000, &live());
        let order: Vec<&str> = q
            .actionable(1000)
            .iter()
            .map(|r| r.reference.as_str())
            .collect();
        assert_eq!(order, vec!["obs:2", "obs:1"]);
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn actionable_orders_attempted_first_within_rank() {
        let path = tmp_path("actionable-attempted");
        let mut store = Queue::open(&path).unwrap();
        let mut q = ReviewQueue::new(&mut store);
        q.upsert(review_record("obs:1"));
        q.upsert(review_record("obs:2"));
        q.lock_record("default", "obs:2", "worker-1", 1000, &live())
            .unwrap();
        q.unlock_record("default", "obs:2", &live());
        let mut hotfix = review_record("obs:3");
        hotfix.hotfix = true;
        q.upsert(hotfix);
        let mut hotfix_attempted = review_record("obs:4");
        hotfix_attempted.hotfix = true;
        q.upsert(hotfix_attempted);
        q.lock_record("default", "obs:4", "worker-1", 1000, &live())
            .unwrap();
        q.unlock_record("default", "obs:4", &live());
        let order: Vec<&str> = q
            .actionable(1000)
            .iter()
            .map(|r| r.reference.as_str())
            .collect();
        assert_eq!(order, vec!["obs:4", "obs:3", "obs:2", "obs:1"]);
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn actionable_prioritized_applies_review_ref_overrides() {
        use crate::config::load_config_text;

        // A review-ref override moves the record: a routine
        // record promoted to security outranks a hotfix, and a
        // hotfix demoted to routine falls behind a promoted
        // routine record. With no overrides the order is the
        // plain hotfix-first order.
        let path = tmp_path("actionable-prioritized");
        let mut store = Queue::open(&path).unwrap();
        let mut q = ReviewQueue::new(&mut store);
        q.upsert(review_record("obs:1"));
        let mut hotfix = review_record("obs:2");
        hotfix.hotfix = true;
        q.upsert(hotfix);
        q.upsert(review_record("obs:3"));
        let plain: Vec<&str> = q
            .actionable(1000)
            .iter()
            .map(|r| r.reference.as_str())
            .collect();
        assert_eq!(plain, vec!["obs:2", "obs:1", "obs:3"]);
        let promoted = load_config_text("priority_overrides:\n  - obs:3:security\n").unwrap();
        let order: Vec<&str> = q
            .actionable_prioritized(&promoted, 1000)
            .iter()
            .map(|r| r.reference.as_str())
            .collect();
        assert_eq!(order, vec!["obs:3", "obs:2", "obs:1"]);
        let demoted =
            load_config_text("priority_overrides:\n  - obs:2:routine\n  - obs:3:security\n")
                .unwrap();
        let order: Vec<&str> = q
            .actionable_prioritized(&demoted, 1000)
            .iter()
            .map(|r| r.reference.as_str())
            .collect();
        assert_eq!(order, vec!["obs:3", "obs:1", "obs:2"]);
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn upsert_terminal_clears_lock_and_reopen_starts_unlocked() {
        let path = tmp_path("upsert-terminal-lock");
        let mut store = Queue::open(&path).unwrap();
        let mut q = ReviewQueue::new(&mut store);
        q.upsert(review_record("obs:123"));
        q.lock_record("default", "obs:123", "worker-1", 1000, &live())
            .unwrap();
        assert!(q.set_grace("default", "obs:123", 606800, "package", "fp1", 2000));
        // Discovery reports the ref gone: the record goes terminal
        // and the dead worker's lock goes with it.
        let mut gone = review_record("obs:123");
        gone.status = "terminal".to_string();
        q.upsert(gone);
        let record = q.find("default", "obs:123").unwrap();
        assert_eq!(record.status, "terminal");
        assert!(record.lock.is_none());
        assert!(record.grace_until.is_none());
        assert!(record.grace_tier.is_none());
        assert!(record.grace_fingerprint.is_none());
        assert!(record.grace_started.is_none());
        // The ref is open again: it re-opens without the old lock.
        q.upsert(review_record("obs:123"));
        let record = q.find("default", "obs:123").unwrap();
        assert_eq!(record.status, "open");
        assert!(record.lock.is_none());
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn upsert_binding_change_drops_lock() {
        let path = tmp_path("upsert-binding-lock");
        let mut store = Queue::open(&path).unwrap();
        let mut q = ReviewQueue::new(&mut store);
        let mut record = ReviewRecord::new(
            "obs:123",
            "default",
            "obs",
            "bump foo",
            "someone",
            Some(fake_pr_binding()),
        );
        q.upsert(record.clone());
        q.lock_record("default", "obs:123", "worker-1", 1000, &live())
            .unwrap();
        q.record_action_intent("default", "obs:123", "comment on obs:123", &live());
        let mut moved = fake_pr_binding();
        moved.source_commit = Some("other-rev".to_string());
        record.binding = Some(moved);
        q.upsert(record);
        let record = q.find("default", "obs:123").unwrap();
        assert!(record.lock.is_none());
        // The attempt was earned on the old content: the new
        // binding starts un-attempted.
        assert_eq!(record.attempts, 0);
        assert!(record
            .audit_log
            .iter()
            .any(|l| l.contains("binding changed; lock dropped")));
        // The intent belonged to the old binding's write: it goes
        // with the lock, so it never escalates a follow-up on the
        // new binding.
        assert!(record.pending_action_intent.is_none());
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn record_action_releases_lock() {
        let path = tmp_path("record-action-lock");
        let mut store = Queue::open(&path).unwrap();
        let mut q = ReviewQueue::new(&mut store);
        q.upsert(review_record("obs:123"));
        q.lock_record("default", "obs:123", "worker-1", 1000, &live())
            .unwrap();
        q.record_action_intent("default", "obs:123", "comment on obs:123", &live());
        assert!(q.record_action("default", "obs:123", "comment", "42", "fp"));
        let record = q.find("default", "obs:123").unwrap();
        assert_eq!(record.status, "actioned");
        assert!(record.lock.is_none());
        // A later reclaim never parks the actioned record.
        let report = q.reclaim_stale_records(1000 + 3600, &live());
        assert_eq!(report.parked, 0);
        assert_eq!(q.find("default", "obs:123").unwrap().status, "actioned");
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn action_intent_survives_unlock() {
        // The intent is the durable guard against re-committing a
        // possibly-landed write: unlocking (or a crash that leaves
        // the lock behind) must never lose it. Only a reconciled
        // action or an escalation clears it.
        let path = tmp_path("intent-survives-unlock");
        let mut store = Queue::open(&path).unwrap();
        let mut q = ReviewQueue::new(&mut store);
        q.upsert(review_record("obs:123"));
        q.lock_record("default", "obs:123", "worker-1", 1000, &live())
            .unwrap();
        assert!(q.record_action_intent(
            "default",
            "obs:123",
            "follow-up write on obs:123",
            &live()
        ));
        assert!(q.unlock_record("default", "obs:123", &live()));
        assert_eq!(
            q.action_intent("default", "obs:123").as_deref(),
            Some("follow-up write on obs:123")
        );
        // A reconciled action clears it.
        assert!(q.record_action("default", "obs:123", "follow-up", "1", "fp"));
        assert_eq!(q.action_intent("default", "obs:123"), None);
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn lock_record_refuses_terminal() {
        let path = tmp_path("lock-terminal");
        let mut store = Queue::open(&path).unwrap();
        let mut q = ReviewQueue::new(&mut store);
        q.upsert(review_record("obs:123"));
        assert!(q.mark_terminal("default", "obs:123"));
        assert!(q
            .lock_record("default", "obs:123", "worker-1", 1000, &live())
            .is_err());
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn upsert_binding_change_past_deadline_consumes_marker() {
        // A binding change drops the verdict and clears the
        // hotfix flag: leaving hotfix membership past the
        // deadline consumes the expiry marker without
        // notifying, like the normal verdict exit.
        let path = tmp_path("upsert-binding-consumes");
        let mut store = Queue::open(&path).unwrap();
        let (notifier, client) = test_notifier();
        store.set_notifier(notifier);
        let mut q = ReviewQueue::new(&mut store);
        let mut record = ReviewRecord::new(
            "obs:123",
            "default",
            "obs",
            "bump foo",
            "someone",
            Some(fake_pr_binding()),
        );
        q.upsert(record.clone());
        q.record_self_filed("default", "obs:123", 1000, &live());
        let key = &"a".repeat(64);
        assert!(q
            .record_verdict("default", "obs:123", "contributor", "FIXABLE", "ocr", key)
            .unwrap());
        assert!(q.find("default", "obs:123").unwrap().hotfix);
        // The sweep takes the store, so save the view first.
        q.save(&live()).unwrap();
        drop(q);
        assert_eq!(notify_hotfix_arrivals(&mut store, &live()).unwrap(), 1);
        assert_eq!(client.posted().len(), 2);
        let mut q = ReviewQueue::new(&mut store);
        let mut moved = fake_pr_binding();
        moved.source_commit = Some("other-rev".to_string());
        record.binding = Some(moved);
        q.upsert(record);
        let record = q.find("default", "obs:123").unwrap();
        assert!(!record.hotfix);
        assert!(record.verdict.is_none());
        assert!(record.cooldown_expired_notified);
        assert_eq!(record.status, "open");
        q.notifier().flush(&live());
        assert_eq!(client.posted().len(), 2);
        assert!(!q.notify_cooldown_expired_for("default", "obs:123", 2_000_000_000));
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn upsert_rebind_hotfix_past_deadline_consumes_marker() {
        // An alias rebind drops the record and inserts a fresh
        // one: when the dropped record was hotfix past its
        // deadline, the fresh record carries the marker as
        // consumed — the period was never waited out, so the
        // next sweep must not emit for it.
        let path = tmp_path("upsert-rebind-consumes");
        let mut store = Queue::open(&path).unwrap();
        let (notifier, client) = test_notifier();
        store.set_notifier(notifier);
        let mut q = ReviewQueue::new(&mut store);
        let mut record = review_record("obs:123");
        record.instance_url = "https://api.opensuse.org".to_string();
        q.upsert(record);
        q.record_self_filed("default", "obs:123", 1000, &live());
        let key = &"a".repeat(64);
        assert!(q
            .record_verdict("default", "obs:123", "contributor", "FIXABLE", "ocr", key)
            .unwrap());
        assert!(q.find("default", "obs:123").unwrap().hotfix);
        // The sweep takes the store, so save the view first.
        q.save(&live()).unwrap();
        drop(q);
        assert_eq!(notify_hotfix_arrivals(&mut store, &live()).unwrap(), 1);
        assert_eq!(client.posted().len(), 2);
        let mut q = ReviewQueue::new(&mut store);
        let mut rebound = review_record("obs:123");
        rebound.instance_url = "https://gitea.opensuse.org".to_string();
        assert!(q.upsert(rebound));
        let record = q.find("default", "obs:123").unwrap();
        assert!(!record.hotfix);
        assert!(record.self_filed);
        assert_eq!(record.cooldown_until.as_deref(), Some("87400"));
        assert!(record.cooldown_expired_notified);
        q.notifier().flush(&live());
        assert_eq!(client.posted().len(), 2);
        assert!(!q.notify_cooldown_expired_for("default", "obs:123", 2_000_000_000));
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn upsert_reopen_terminal_hotfix_clears_membership() {
        // A terminal record's FIXABLE verdict sets the hotfix
        // flag but never notifies. When the ref is open again
        // the record reopens without the membership, so the
        // next FIXABLE verdict is a new arrival and notifies.
        let path = tmp_path("upsert-reopen-hotfix");
        let mut store = Queue::open(&path).unwrap();
        let (notifier, client) = test_notifier();
        store.set_notifier(notifier);
        let mut q = ReviewQueue::new(&mut store);
        q.upsert(review_record("obs:123"));
        assert!(q.mark_terminal("default", "obs:123"));
        let key = &"a".repeat(64);
        assert!(q
            .record_verdict("default", "obs:123", "contributor", "FIXABLE", "ocr", key)
            .unwrap());
        assert!(q.find("default", "obs:123").unwrap().hotfix);
        q.notifier().flush(&live());
        assert!(client.posted().is_empty());
        // The ref is open again: the record reopens without
        // the hotfix membership.
        q.upsert(review_record("obs:123"));
        let record = q.find("default", "obs:123").unwrap();
        assert_eq!(record.status, "open");
        assert!(!record.hotfix);
        assert!(q
            .record_verdict("default", "obs:123", "contributor", "FIXABLE", "ocr", key)
            .unwrap());
        // The sweep takes the store, so save the view first.
        q.save(&live()).unwrap();
        drop(q);
        assert_eq!(notify_hotfix_arrivals(&mut store, &live()).unwrap(), 1);
        assert_eq!(client.posted().len(), 2);
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn upsert_reopen_terminal_hotfix_past_deadline_consumes_marker() {
        // A terminal hotfix record past its cooldown deadline
        // that reopens consumes the expiry marker without
        // notifying, like the other hotfix exits: the period
        // was never waited out, so the sweep must not emit
        // for it later.
        let path = tmp_path("upsert-reopen-hotfix-consumes");
        let mut store = Queue::open(&path).unwrap();
        let (notifier, client) = test_notifier();
        store.set_notifier(notifier);
        let mut q = ReviewQueue::new(&mut store);
        q.upsert(review_record("obs:123"));
        q.record_self_filed("default", "obs:123", 1000, &live());
        assert!(q.mark_terminal("default", "obs:123"));
        let key = &"a".repeat(64);
        assert!(q
            .record_verdict("default", "obs:123", "contributor", "FIXABLE", "ocr", key)
            .unwrap());
        assert!(q.find("default", "obs:123").unwrap().hotfix);
        q.notifier().flush(&live());
        assert!(client.posted().is_empty());
        // The ref is open again: the record reopens without
        // the hotfix membership, and the marker is consumed.
        // Pin the marker unset before the reopen: the consume
        // below only proves consumption if it starts false.
        assert!(
            !q.find("default", "obs:123")
                .unwrap()
                .cooldown_expired_notified
        );
        q.upsert(review_record("obs:123"));
        let record = q.find("default", "obs:123").unwrap();
        assert_eq!(record.status, "open");
        assert!(!record.hotfix);
        assert!(record.cooldown_expired_notified);
        // The consumed marker stays consumed: the sweep never
        // emits for this period.
        q.notifier().flush(&live());
        assert!(client.posted().is_empty());
        assert!(!q.notify_cooldown_expired_for("default", "obs:123", 2_000_000_000));
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn upsert_reopen_terminal_hotfix_verdict_while_open_past_deadline_consumes_marker() {
        // A FIXABLE verdict recorded while the record was open
        // (arrival recorded) and the record went terminal
        // afterwards: when the ref reappears past the cooldown
        // deadline, the reopen still consumes the expiry marker
        // without notifying, like the other hotfix exits — the
        // period was never waited out.
        let path = tmp_path("upsert-reopen-hotfix-open-consumes");
        let mut store = Queue::open(&path).unwrap();
        let (notifier, _client) = test_notifier();
        store.set_notifier(notifier);
        let mut q = ReviewQueue::new(&mut store);
        q.upsert(review_record("obs:123"));
        q.record_self_filed("default", "obs:123", 1000, &live());
        let key = &"a".repeat(64);
        assert!(q
            .record_verdict("default", "obs:123", "contributor", "FIXABLE", "ocr", key)
            .unwrap());
        let record = q.find("default", "obs:123").unwrap();
        assert!(record.hotfix);
        // The arrival is recorded while the record is open.
        assert_eq!(record.hotfix_arrivals, 1);
        assert!(!record.hotfix_arrival_notified);
        assert!(q.mark_terminal("default", "obs:123"));
        // Pin the marker unset before the reopen: the consume
        // below only proves consumption if it starts false.
        assert!(
            !q.find("default", "obs:123")
                .unwrap()
                .cooldown_expired_notified
        );
        // The ref is open again past the deadline: the record
        // reopens without the hotfix membership, and the marker
        // is consumed.
        q.upsert(review_record("obs:123"));
        let record = q.find("default", "obs:123").unwrap();
        assert_eq!(record.status, "open");
        assert!(!record.hotfix);
        assert!(record.cooldown_expired_notified);
        // The consumed marker stays consumed: the sweep never
        // emits for this period.
        assert!(!q.notify_cooldown_expired_for("default", "obs:123", 2_000_000_000));
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn upsert_rebind_carries_cooldown() {
        let path = tmp_path("upsert-rebind-cooldown");
        let mut store = Queue::open(&path).unwrap();
        let (notifier, _client) = test_notifier();
        let mut q = ReviewQueue::with_notifier(&mut store, notifier);
        let mut record = review_record("obs:123");
        record.instance_url = "https://api.opensuse.org".to_string();
        q.upsert(record);
        q.record_self_filed("default", "obs:123", 1000, &live());
        // The expiry was already notified for this period: the
        // marker must carry across the rebind with the cooldown,
        // or the next sweep would emit a duplicate.
        assert!(q.notify_cooldown_expired_for("default", "obs:123", 1000 + 86_400));
        // A human decision is on the record too: the rebind drops
        // it with the record — only the cooldown (and its notified
        // marker) carries across.
        q.record_human_decision("default", "obs:123", "approved")
            .unwrap();
        // The alias now points at another instance: the record is
        // reset, but the self-filed cooldown carries across.
        let mut rebound = review_record("obs:123");
        rebound.instance_url = "https://gitea.opensuse.org".to_string();
        assert!(q.upsert(rebound));
        let record = q.find("default", "obs:123").unwrap();
        assert!(record.self_filed);
        assert_eq!(record.cooldown_until.as_deref(), Some("87400"));
        assert!(record.cooldown_expired_notified);
        assert!(ReviewQueue::cooldown_active(record, 1000));
        assert!(record
            .audit_log
            .iter()
            .any(|l| l.contains("cooldown carried across the rebind")));
        assert!(record.human_decision.is_none());
        assert_eq!(record.status, "open");
        // The carried marker still suppresses a re-emit for the
        // same period.
        assert!(!q.notify_cooldown_expired_for("default", "obs:123", 1000 + 90_000));
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn legacy_review_record_loads_with_new_defaults() {
        // A store file written before locks, attempts, self-filed
        // state, cooldowns, hotfix, and the cooldown-expiry marker
        // existed loads with the defaults.
        let path = tmp_path("legacy-review-record");
        let mut store = Queue::open(&path).unwrap();
        let mut q = ReviewQueue::new(&mut store);
        let mut record = review_record("obs:123");
        record.hotfix = true;
        record.cooldown_expired_notified = true;
        q.upsert(record);
        q.lock_record("default", "obs:123", "worker-1", 1000, &live())
            .unwrap();
        q.record_self_filed("default", "obs:123", 1000, &live());
        q.save(&live()).unwrap();
        drop(q);
        drop(store);
        let text = fs::read_to_string(&path).unwrap();
        let mut value: serde_json::Value = serde_json::from_str(&text).unwrap();
        let stored = value["reviews"][0].as_object_mut().unwrap();
        stored.remove("lock");
        stored.remove("attempts");
        stored.remove("self_filed");
        stored.remove("cooldown_until");
        stored.remove("cooldown_expired_notified");
        stored.remove("hotfix");
        stored.remove("hotfix_arrivals");
        stored.remove("hotfix_arrival_notified");
        fs::write(&path, serde_json::to_string_pretty(&value).unwrap()).unwrap();
        let mut store = Queue::open(&path).unwrap();
        let q = ReviewQueue::new(&mut store);
        let record = q.find("default", "obs:123").unwrap();
        assert!(record.lock.is_none());
        assert_eq!(record.attempts, 0);
        assert!(!record.self_filed);
        assert!(record.cooldown_until.is_none());
        assert!(!record.cooldown_expired_notified);
        assert!(!record.hotfix);
        assert_eq!(record.hotfix_arrivals, 0);
        assert!(!record.hotfix_arrival_notified);
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn reclaim_park_survives_classify() {
        // A record reclaimed with an action intent stays parked
        // on the next classify run over the unchanged snapshot:
        // the park carries the fingerprint of the stored snapshot
        // and stored ruleset version, so classify sees it as
        // unchanged. (With an empty fingerprint it would re-open
        // and the unreconciled action could be attempted again.)
        let path = tmp_path("reclaim-park-classify");
        let live_run = live();
        let mut store = Queue::open(&path).unwrap();
        {
            let mut q = ReviewQueue::new(&mut store);
            q.upsert(review_record("obs:123"));
            q.set_signal_snapshot(
                "default",
                "obs:123",
                serde_json::to_value(base_snapshot()).unwrap(),
            );
            q.save(&live_run).unwrap();
        }
        let report = classify_records("review_ruleset.json", &mut store, &live_run, None).unwrap();
        assert_eq!(report.classified, 1);
        {
            let mut q = ReviewQueue::new(&mut store);
            assert_eq!(
                q.find("default", "obs:123")
                    .unwrap()
                    .ruleset_version
                    .as_deref(),
                Some("2")
            );
            q.lock_record("default", "obs:123", "worker-1", 1000, &live_run)
                .unwrap();
            q.record_action_intent("default", "obs:123", "file SR 1 for obs:123", &live_run);
            let report = q.reclaim_stale_records(1000 + 3600, &live_run);
            assert_eq!(report.parked, 1);
            assert_eq!(q.find("default", "obs:123").unwrap().status, "escalated");
            q.save(&live_run).unwrap();
        }
        let report = classify_records("review_ruleset.json", &mut store, &live_run, None).unwrap();
        assert_eq!(report.skipped_escalated, 1);
        assert_eq!(report.classified, 0);
        let q = ReviewQueue::new(&mut store);
        assert_eq!(q.find("default", "obs:123").unwrap().status, "escalated");
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn reclaim_park_of_never_classified_record_reopens_once() {
        // A record parked by reclaim before it was ever classified
        // carries no stored ruleset version, so its park fingerprint
        // cannot match the loaded ruleset: the next classify run
        // re-opens it. Once classified, a second park carries the
        // real fingerprint and survives classify — it re-opens once.
        let path = tmp_path("reclaim-park-unclassified");
        let live_run = live();
        let mut store = Queue::open(&path).unwrap();
        {
            let mut q = ReviewQueue::new(&mut store);
            q.upsert(review_record("obs:123"));
            q.set_signal_snapshot(
                "default",
                "obs:123",
                serde_json::to_value(base_snapshot()).unwrap(),
            );
            q.lock_record("default", "obs:123", "worker-1", 1000, &live_run)
                .unwrap();
            q.record_action_intent("default", "obs:123", "file SR 1 for obs:123", &live_run);
            let report = q.reclaim_stale_records(1000 + 3600, &live_run);
            assert_eq!(report.parked, 1);
            assert_eq!(q.find("default", "obs:123").unwrap().status, "escalated");
            q.save(&live_run).unwrap();
        }
        // Never classified: the park cannot prove itself, so the
        // record re-opens and classifies.
        let report = classify_records("review_ruleset.json", &mut store, &live_run, None).unwrap();
        assert_eq!(report.skipped_escalated, 0);
        assert_eq!(report.classified, 1);
        {
            let mut q = ReviewQueue::new(&mut store);
            assert_eq!(
                q.find("default", "obs:123")
                    .unwrap()
                    .ruleset_version
                    .as_deref(),
                Some("2")
            );
            // Park it again, now classified: the park carries the
            // real fingerprint and survives the next classify.
            q.lock_record("default", "obs:123", "worker-1", 1000, &live_run)
                .unwrap();
            q.record_action_intent("default", "obs:123", "file SR 1 for obs:123", &live_run);
            let report = q.reclaim_stale_records(1000 + 3600, &live_run);
            assert_eq!(report.parked, 1);
            q.save(&live_run).unwrap();
        }
        let report = classify_records("review_ruleset.json", &mut store, &live_run, None).unwrap();
        assert_eq!(report.skipped_escalated, 1);
        assert_eq!(report.classified, 0);
        let q = ReviewQueue::new(&mut store);
        assert_eq!(q.find("default", "obs:123").unwrap().status, "escalated");
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn review_lock_reclaim_and_cooldown_do_nothing_in_dry_run() {
        let path = tmp_path("review-dry-run");
        let mut store = Queue::open(&path).unwrap();
        let mut q = ReviewQueue::new(&mut store);
        q.upsert(review_record("obs:123"));
        q.upsert(review_record("obs:124"));
        q.lock_record("default", "obs:123", "worker-1", 1000, &live())
            .unwrap();
        q.record_action_intent("default", "obs:123", "file SR 1 for obs:123", &live());
        let dry_run = dry();
        assert!(!q
            .lock_record("default", "obs:124", "worker-2", 1000, &dry_run)
            .unwrap());
        assert!(!q.heartbeat_record("default", "obs:123", 2000, &dry_run));
        assert!(!q.unlock_record("default", "obs:123", &dry_run));
        assert!(!q.record_action_intent("default", "obs:123", "comment", &dry_run));
        assert!(!q.record_self_filed("default", "obs:124", 1000, &dry_run));
        let report = q.reclaim_stale_records(1000 + 3600, &dry_run);
        assert_eq!(
            report,
            ReclaimReport {
                requeued: 0,
                parked: 0
            }
        );
        // Nothing moved: the locked record keeps its lock and
        // intent, the other record keeps no lock and no cooldown.
        let record = q.find("default", "obs:123").unwrap();
        assert!(record.lock.is_some());
        assert_eq!(
            record.pending_action_intent.as_deref(),
            Some("file SR 1 for obs:123")
        );
        assert!(q.find("default", "obs:124").unwrap().lock.is_none());
        assert!(!q.find("default", "obs:124").unwrap().self_filed);
        assert!(!dry_run.plan().is_empty());
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn upsert_preserves_cooldown_hotfix_and_lock() {
        let path = tmp_path("upsert-preserve");
        let mut store = Queue::open(&path).unwrap();
        let mut q = ReviewQueue::new(&mut store);
        q.upsert(review_record("obs:123"));
        q.record_self_filed("default", "obs:123", 1000, &live());
        q.lock_record("default", "obs:123", "worker-1", 1000, &live())
            .unwrap();
        // Re-discovery refreshes the title in place; the cooldown,
        // the hotfix flag, and the lock survive the refresh.
        let mut fresh = review_record("obs:123");
        fresh.title = "bump foo to 2.0".to_string();
        fresh.hotfix = true;
        q.upsert(fresh);
        let record = q.find("default", "obs:123").unwrap();
        assert_eq!(record.title, "bump foo to 2.0");
        assert!(record.self_filed);
        assert_eq!(record.cooldown_until.as_deref(), Some("87400"));
        assert!(record.hotfix);
        assert!(record.lock.is_some());
        assert_eq!(record.attempts, 1);
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn record_lock_conflict_and_relock() {
        let path = tmp_path("record-lock");
        let mut store = Queue::open(&path).unwrap();
        let mut q = ReviewQueue::new(&mut store);
        q.upsert(review_record("obs:123"));
        assert!(q
            .lock_record("default", "obs:123", "worker-1", 1000, &live())
            .unwrap());
        assert!(q
            .lock_record("default", "obs:123", "worker-2", 1001, &live())
            .is_err());
        assert!(q
            .lock_record("default", "obs:123", "worker-1", 2000, &live())
            .unwrap());
        assert_eq!(q.find("default", "obs:123").unwrap().attempts, 1);
        assert!(q.heartbeat_record("default", "obs:123", 2500, &live()));
        assert!(q.unlock_record("default", "obs:123", &live()));
        assert!(!q.heartbeat_record("default", "obs:123", 2600, &live()));
        assert!(!q.record_action_intent("default", "obs:123", "comment", &live()));
        assert!(!q
            .lock_record("default", "obs:999", "worker-1", 1000, &live())
            .unwrap());
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn record_reclaim_parks_with_intent_and_requeues_without() {
        let path = tmp_path("record-reclaim");
        let mut store = Queue::open(&path).unwrap();
        let mut q = ReviewQueue::new(&mut store);
        q.upsert(review_record("obs:1"));
        q.upsert(review_record("obs:2"));
        q.lock_record("default", "obs:1", "worker-1", 1000, &live())
            .unwrap();
        q.record_action_intent("default", "obs:1", "request changes on obs:1", &live());
        q.lock_record("default", "obs:2", "worker-2", 1000, &live())
            .unwrap();
        let report = q.reclaim_stale_records(1000 + 3600, &live());
        assert_eq!(
            report,
            ReclaimReport {
                requeued: 1,
                parked: 1
            }
        );
        let parked = q.find("default", "obs:1").unwrap();
        assert_eq!(parked.status, "escalated");
        assert!(parked
            .escalation_reason
            .as_ref()
            .unwrap()
            .contains("request changes on obs:1"));
        assert!(parked.lock.is_none());
        let requeued = q.find("default", "obs:2").unwrap();
        assert_eq!(requeued.status, "open");
        assert!(requeued.lock.is_none());
        assert_eq!(requeued.attempts, 1);
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }
}
