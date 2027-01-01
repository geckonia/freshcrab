use super::*;

/// Grace periods for the trivial-fix tiers:
/// package maintainer 7 days, project maintainer 3 days, factory
/// maintainer 1 day. Carried on the record so the state names the
/// values the ruleset enforces; this module does not enforce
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
#[derive(Debug, Clone, Eq, Default, Serialize, Deserialize)]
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

impl ReviewBinding {
    /// Fill a missing target pin from the other binding: a missing
    /// pin is a read gap (an OBS search summary carries none, a
    /// show read carries the target's current revision), not a
    /// change — so when the repositories and the source commit
    /// match, the merged binding carries whichever side knows the
    /// pin. When the endpoints or the source commit differ, or
    /// both sides know different pins, nothing carries across: a
    /// different endpoint or a moved head is a different request,
    /// and a moved pin fails the exact comparison below. The
    /// upsert and the pre-act checks merge the pins before
    /// comparing, so a summary upsert never erases a known pin
    /// and a pin learned from a show read does not reset the
    /// classification or skip the act.
    pub(crate) fn fill_missing_pin(&self, other: &Self) -> Self {
        if self.target_commit.is_none()
            && self.source_repository == other.source_repository
            && self.source_commit == other.source_commit
            && self.target_repository == other.target_repository
        {
            let mut filled = self.clone();
            filled.target_commit = other.target_commit.clone();
            filled
        } else {
            self.clone()
        }
    }

    /// Compare two bindings after merging missing pins both
    /// ways: the same missing-pin merge the upsert applies,
    /// for the pre-act checks — a record discovered from a
    /// search summary carries no target pin, so a show read
    /// that learned the pin must match the record instead of
    /// skipping every act on it. A pin that moved (both sides
    /// know different pins), a moved source commit, or
    /// different endpoints still fail: only a missing pin is
    /// filled, never a known one overwritten.
    pub(crate) fn matches_after_pin_merge(&self, other: &Self) -> bool {
        self.fill_missing_pin(other) == other.fill_missing_pin(self)
    }
}

impl PartialEq for ReviewBinding {
    /// Binding identity is the request, not the read — and the
    /// comparison is exact: the source and target repositories
    /// and both commits are identity, with no wildcard for a
    /// missing pin. A Gitea base SHA that moved is a different
    /// request, so a verdict graded against the old base must not
    /// survive onto the new one. A missing pin is a read gap, not
    /// a change — an OBS search summary carries none and a show
    /// read carries the target's current revision — and it is
    /// handled explicitly where the bindings meet (the upsert and
    /// the pre-act checks merge the pins before this
    /// comparison), never by the comparison itself.
    fn eq(&self, other: &Self) -> bool {
        self.source_repository == other.source_repository
            && self.source_commit == other.source_commit
            && self.target_repository == other.target_repository
            && self.target_commit == other.target_commit
    }
}

/// One recorded action on a review item (a posted comment or a
/// review-state change), with the server-side id it produced, so a
/// re-run never double-posts. Empty until a stage acts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReviewAction {
    pub action: String,
    pub id: String,
    /// When the action was recorded (epoch seconds, like `updated_at`).
    pub at: String,
    /// The fingerprint of the snapshot (and ruleset version) the
    /// action was raised on: a re-run posts again only
    /// when the fingerprint changed. Empty for actions recorded
    /// before fingerprints existed.
    #[serde(default)]
    pub fingerprint: String,
}

/// The review-record statuses (see the design's Queue state).
pub const REVIEW_STATUSES: &[&str] = &["open", "triaged", "actioned", "escalated", "terminal"];

/// The human decisions recordable on a review item (human handoff):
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
/// or nit. The grade is the criterion: a
/// FIXABLE verdict without a grade is not a graded finding, so
/// the producer refuses it.
pub const VERDICT_GRADES: &[&str] = &["low", "nit"];

/// One graded finding behind a FIXABLE verdict: the grade the
/// independent OCR or review gave, the exclusions it was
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

/// One act prepared for a human under `trust.review:
/// audit`: the exact body the autonomous arm would have
/// posted, the evidence it judged on, and the binding it
/// was prepared against. Nothing reaches the forge until
/// a human approves this exact revision; the next stage
/// run then revalidates head, binding, authority, and
/// fingerprint through the same arm before executing.
/// `kind` is `comment`, `request-changes`,
/// `accept-trivial` (the grace comment), `follow-up`
/// (the commit message), or `escalation` (a recommendation
/// with no executable transport: accept, decline, and
/// merge stay human-only through the decision flow).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PreparedReviewAction {
    pub kind: String,
    /// The exact prepared body; empty for an escalation
    /// recommendation, whose text is the escalation reason.
    #[serde(default)]
    pub body: String,
    /// The snapshot fingerprint the act was prepared on.
    #[serde(default)]
    pub fingerprint: String,
    /// Opaque per-preparation revision, minted like the
    /// escalation revision: approval, edit, and dismiss
    /// bind to it, so a stale page refuses.
    pub revision: String,
    /// `pending` (awaiting the human) or `approved`
    /// (clicked; the next stage run executes).
    #[serde(default)]
    pub state: String,
    /// Audit evidence lines: rule, signals, OCR state,
    /// binding/head, authority, caps and budget. Never
    /// submission text or embargoed detail.
    #[serde(default)]
    pub evidence: Vec<String>,
    #[serde(default)]
    pub created_at: String,
    /// The grace tier and length an approved
    /// `accept-trivial` seeds at execution time.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grace_tier: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grace_days: Option<u64>,
    /// True when a human edited the prepared body.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub edited: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approved_at: Option<String>,
    /// The named human approver whose approval authorized
    /// preparing this act (the follow-up commit message
    /// names them): execution revalidates that the same
    /// approver still authorizes, so a preparation naming
    /// approver A never executes on approver B's authority.
    /// `None` for acts no approver authorized.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approver: Option<String>,
}

impl PreparedReviewAction {
    pub fn is_approved(&self) -> bool {
        self.state == "approved"
    }

    pub fn is_executable(&self) -> bool {
        self.kind != "escalation"
    }
}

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
    /// The credential reference naming the source that supplied
    /// the credentials for this record: "<forge>:<instance>:<source>"
    /// (the environment variable name, never the value). Empty for
    /// records written before the field existed, or when the source
    /// cannot be determined; the next re-check re-fills it (see
    /// `upsert`).
    #[serde(default)]
    pub credential_ref: String,
    /// `obs` or `gitea` (the backend the handle came from).
    #[serde(default)]
    pub backend: String,
    #[serde(default)]
    pub title: String,
    #[serde(default)]
    pub author: String,
    /// `open` | `triaged` | `actioned` | `escalated` | `terminal`.
    pub status: String,
    /// The Bugzilla status of this bug (`UNCONFIRMED`,
    /// `CONFIRMED`, `IN_PROGRESS`, `REOPENED`, …) when the record
    /// is a bugwarden bug; empty for non-bug records and for
    /// records written before the field existed. Set at ingest
    /// from the polled status and refreshed on re-poll; it rides
    /// beside the queue `status`, which stays the queue
    /// vocabulary (`open` | `triaged` | `actioned` | `escalated` |
    /// `terminal`).
    #[serde(default)]
    pub bugzilla_status: String,
    /// The target the poll named at ingest (`project/package`
    /// on OBS, `owner/repo` on Gitea/GitHub, the project path
    /// on GitLab, `product/component` on Bugzilla, the
    /// project key on Jira, the project name on Redmine),
    /// retained so scope can judge a record with no binding
    /// or snapshot yet — tracker records never gain either,
    /// and their references name no target (Jira's key names
    /// its project, the others name only an id). Empty for
    /// records written before the field existed; the next
    /// ingest re-fills it, and an empty incoming target never
    /// clobbers a known one (see `upsert`).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub ingest_target: String,
    /// The head commit SHA of the pull or merge request, when
    /// the poll carries it (GitHub list `head.sha`, GitLab list
    /// `sha`); empty when the poll carries none and for records
    /// written before the field existed. It is the binding the
    /// GitHub/GitLab act surface re-proves before writing.
    /// Set at ingest from the polled head and refreshed on
    /// re-poll; it rides beside the queue `status` like the
    /// Bugzilla status. A head move does not reset the
    /// classification: the review state is read at the same poll,
    /// so the two never disagree by more than one cycle; a state
    /// read at an older head reads `stale` once the head moves
    /// past it (see `refresh_polled_review_state`), and the
    /// follow-up stage re-checks the approval live before
    /// writing.
    #[serde(default)]
    pub head: String,
    /// The collapsed review state of the pull request:
    /// `approved` | `changes_requested` | `asked_pending` |
    /// `none` | `stale`; empty when the reviews were not read.
    /// `stale` means verdicts exist but none for the current
    /// head — the approval (or other verdict) belongs to an
    /// older head. Set at ingest and refreshed on re-poll
    /// alongside `reviews`; a first ingest with no read and an
    /// outstanding ask reads `asked_pending` instead (see
    /// `apply_listing_asks_on_first_ingest`).
    #[serde(default)]
    pub review_state: String,
    /// One entry per reviewer holding a submitted verdict, latest
    /// verdict each, in first-seen order; empty when the reviews
    /// were not read or no reviewer holds a verdict. Set at
    /// ingest and refreshed on re-poll alongside `review_state`:
    /// a read that happened replaces the list wholesale, even
    /// with an empty one — a dismissed verdict must not linger.
    #[serde(default)]
    pub reviews: Vec<ReviewEntry>,
    /// The head SHA the `review_state` was read at — the pull-list
    /// SHA the poll captured, not an atomic snapshot: the head may
    /// move between the list and the review read; empty when the
    /// reviews were never read at a known head (or the record was
    /// written before the field existed). The upsert marks the
    /// state `stale` when this SHA differs from a re-polled head
    /// and the refresh failed — the stored verdicts belong to the
    /// old head, not the current one — and the same when this SHA
    /// is empty, since a state with no SHA cannot be attributed
    /// to any head.
    #[serde(default)]
    pub review_sha: String,
    /// The reviewers the listing still asks for a review from
    /// (GitHub `requested_reviewers`), at the latest poll; empty
    /// for non-GitHub records and when nobody is asked. The
    /// refresh reads them off the incoming record: a failed or
    /// skipped review read still carries the listing's asks, and
    /// an outstanding ask dominates a stored approval on the same
    /// head (see `refresh_polled_review_state`).
    #[serde(default)]
    pub asked_reviewers: Vec<String>,
    /// The teams the listing still asks for a review from (GitHub
    /// `requested_teams`), at the latest poll; same rule as
    /// `asked_reviewers`.
    #[serde(default)]
    pub asked_teams: Vec<String>,
    /// The logins assigned to the item, at the latest poll or
    /// detail read; empty when nobody is assigned or the forge
    /// does not carry assignees. The shared authority check
    /// reads these beside the review asks.
    #[serde(default)]
    pub assignees: Vec<String>,
    /// Whether the submission is a draft, when the forge said
    /// so; `None` is unread, never a guessed false.
    #[serde(default)]
    pub draft: Option<bool>,
    /// Whether the submission merges cleanly, when the forge
    /// said so; `None` is unread/computing, never mergeable.
    #[serde(default)]
    pub mergeable: Option<bool>,
    /// The collapsed check state of the pull request: `failed` |
    /// `pending` | `success` | `none` | `stale`; empty when the
    /// check runs were not read. `stale` means the runs were read
    /// at an older head. Set at ingest and refreshed on re-poll
    /// alongside `checks`.
    #[serde(default)]
    pub check_state: String,
    /// One entry per (check name, app), latest run each, in
    /// first-seen order; empty when the check runs were not read
    /// or no check ran. Set at ingest and refreshed on re-poll
    /// alongside `check_state`: a read that happened replaces
    /// the list wholesale, even with an empty one — a cleared
    /// check must not linger.
    #[serde(default)]
    pub checks: Vec<CheckEntry>,
    /// The head SHA the `check_state` was read at — the pull-list
    /// SHA the poll captured, not an atomic snapshot; empty when
    /// the check runs were never read at a known head (or the
    /// record was written before the field existed). Same
    /// staleness rule as `review_sha`.
    #[serde(default)]
    pub check_sha: String,
    /// The triage tier: empty means unclassified (signals and classification set it);
    /// `auto` | `mid` | `human` once classified.
    #[serde(default)]
    pub tier: String,
    /// The signal snapshot. None until signals are read.
    #[serde(default)]
    pub signal_snapshot: Option<serde_json::Value>,
    /// The ruleset version that produced the tier. None
    /// until a ruleset exists.
    #[serde(default)]
    pub ruleset_version: Option<String>,
    /// The rule that classified this record. None until
    /// a rule matches; a record that matched no rule (human tier
    /// by fail-closed default) carries None.
    #[serde(default)]
    pub matched_rule: Option<String>,
    /// The action the ruleset decided for this record:
    /// `comment` | `request-changes` | `escalate-human` | `hold` |
    /// `accept-trivial`. None until classified. This is the decided
    /// next action, not a posted one — posted actions live in
    /// `action_history` (the action stages).
    #[serde(default)]
    pub action: Option<String>,
    /// Why this record was escalated to a human, if it was.
    /// Persisted on the record, like the update queue's
    /// `escalation_reason`, so triage never depends on a captured
    /// run log. Records without an escalation carry None.
    #[serde(default)]
    pub escalation_reason: Option<String>,
    /// When the record was escalated (epoch seconds, like
    /// `updated_at`). None when never escalated.
    #[serde(default)]
    pub escalated_at: Option<String>,
    /// The exact question for the human (human handoff), from the
    /// matching rule. None when never escalated, or when the rule
    /// carries no question.
    #[serde(default)]
    pub escalation_question: Option<String>,
    /// The fingerprint of the snapshot (and ruleset version) the
    /// escalation was raised on (human handoff). Classification skips an
    /// escalated record while this still matches the current
    /// snapshot, and re-opens it when the snapshot changes.
    /// Learning the target pin does not re-open it: the match
    /// forgives a pin learned since the escalation (see
    /// `classification_fingerprint_matches`).
    #[serde(default)]
    pub escalation_fingerprint: Option<String>,
    /// Opaque per-question revision for interactive review,
    /// minted fresh by `escalate` and cleared with the
    /// escalation: a random token, never derived from the
    /// reason, question or fingerprint, so serving it cannot
    /// confirm guesses about withheld content. A
    /// re-escalation mints a new one, which is what makes a
    /// stale submission refuse. None on records escalated
    /// before the field existed — those expose no decision
    /// actions until re-escalated.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub escalation_revision: Option<String>,
    /// The human decision on this item, if a human acted:
    /// `approved` | `declined` | `dismissed` (dismissed as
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
    /// The stamp key the fix work was last routed for: set by
    /// `route_hotfix_fix_work` when it enqueues the Hotfix entry,
    /// so a record whose fix work already ran is not routed
    /// again for the same reviewed content. A re-grade under a
    /// new stamp key differs from the marker and routes again;
    /// a stamp-key move drops the verdict, so nothing routes.
    #[serde(default)]
    pub fix_work_routed_key: Option<String>,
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
    /// The forward verdict decided for this record's package:
    /// the `ForwardVerdict` spelling (`DUE`,
    /// `HOLD`, `FOREIGN-DECLINED`, ...). None until the submitter
    /// wiring evaluates it. The verdict is submitter input, not
    /// an act: a DUE here files nothing by itself — the submitter
    /// queue files on it, and only with the filing proof (see
    /// `forward::evaluate_forward`).
    #[serde(default)]
    pub forward_verdict: Option<String>,
    /// Factory destination on this review's instance, absent on legacy verdicts.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub forward_factory_package: Option<String>,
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
    /// The validator rule refusing this record's forward, and how
    /// many cycles in a row it has refused it — the
    /// forward arm's half of the `PendingFiling` streak. Both
    /// default to no streak; `record_self_filed` clears them (a
    /// filed forward ends the streak).
    #[serde(default)]
    pub validator_refusal_rule: Option<String>,
    #[serde(default)]
    pub validator_refusal_count: u32,
    /// The audit trail for state resets on this record (a binding
    /// change resetting the classification, an alias rebind
    /// dropping the record): `"<epoch>: <what happened>"` entries,
    /// newest last. Empty for records that never reset.
    #[serde(default)]
    pub audit_log: Vec<String>,
    /// The grace periods for the trivial-fix tiers. Carried on
    /// the record; enforced by the accept stage.
    #[serde(default)]
    pub grace_periods: GracePeriods,
    /// When the record was last checked against the server (epoch
    /// seconds, like `updated_at`). Empty when never checked.
    /// Ingest bumps this on every sighting: it is the
    /// ingest-seen stamp, never a rotation key.
    #[serde(default)]
    pub last_checked: String,
    /// The direct detail-refresh rotation stamp (epoch seconds,
    /// like `updated_at`; empty when the detail was never
    /// refreshed). Only `refresh_direct_signals` writes it, on
    /// every detail attempt it spends budget on, monotonically
    /// across attempts — ingest upserts never bump or clear it,
    /// so the refresh rotation survives the daemon cycle's
    /// ingest-before-refresh order. Records written before the
    /// field existed load empty and rotate first.
    #[serde(default)]
    pub last_detail_refresh: String,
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
    /// The filed submit-request id for a self-filed forward
    /// The durable cap record beside `self_filed` — a
    /// forward has no queue entry to mark, so the filed id and
    /// filed-at time live on the record itself instead of only in
    /// the bounded decision ledger. None when the record was never
    /// self-filed, or when the filing was only detected on the
    /// server (a detection knows no filed id).
    #[serde(default)]
    pub self_filed_id: Option<String>,
    /// The filed-at time (epoch seconds, like `updated_at`) for
    /// `self_filed_id`: the day the forward counts toward the
    /// daily SR cap. None alongside `self_filed_id`.
    #[serde(default)]
    pub self_filed_at: Option<String>,
    /// True when this record's forward was held in a testing run
    /// The work is real, the filing is not filed. The hold
    /// is sticky — a testing-held forward stays held when the
    /// daemon later runs live, until a human approves the exact
    /// forward (see `testing_review_approved`) or the forward is
    /// filed (see `record_self_filed`). A server detection never
    /// clears it: the verdict was not spent, only observed.
    #[serde(default)]
    pub testing_held: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub testing_factory_package: Option<String>,
    // A failed testing lookup requires an exact review, even after graduation.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub(crate) testing_mapping_hold: bool,
    /// True when a testing run escalated this record's forward for
    /// a missing forward fingerprint: the hold could not be
    /// recorded, so the refusal is the durable mark — a later live
    /// run withholds the forward instead of filing it unreviewed.
    /// The mark is sticky until a human decides: graduation
    /// releases it (see `forward_released_by_graduation`), a
    /// fingerprint arriving later lets the real hold land and
    /// supersedes it (see `record_testing_held`), and filing
    /// clears it (see `record_self_filed`).
    #[serde(default)]
    pub testing_hold_refused: bool,
    /// The recorded testing-review decision for a held forward: a
    /// human decision answering the `testing-review` fingerprint
    /// for the forward (see `testing_review_fingerprint`). None
    /// until a human decides; kept after filing as the audit
    /// trail of what released the hold.
    #[serde(default)]
    pub testing_review_decision: Option<HandoffDecision>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub(crate) testing_refusals_by_destination: BTreeMap<String, HandoffDecision>,
    /// Whether the cooldown-expiry notification has been sent
    /// for the current cooldown period. The expiry is a
    /// persistent state, not a transition, so the marker is
    /// what makes the notification fire once (see
    /// `notify_cooldown_expired_for`); a new cooldown period
    /// re-arms it (see `record_self_filed`).
    #[serde(default)]
    pub cooldown_expired_notified: bool,
    /// Whether a cooldown-expiry notification is outstanding:
    /// recorded but not confirmed delivered. The marker moves
    /// from here to `cooldown_expired_notified` only when a
    /// flush confirms delivery (see
    /// `promote_delivered_notifications`): a failed send
    /// leaves it here, so the next sweep re-sends it instead
    /// of suppressing the retry.
    #[serde(default)]
    pub cooldown_expired_pending: bool,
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
    /// honouring the old one. Learning the target pin is not a
    /// move: a grace seeded before the pin was learned keeps its
    /// deadline (see `content_fingerprint_matches`).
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
    /// The content fingerprints every grace period on this record
    /// was started for, in seed order: the structured proof a
    /// grace was seeded, read by the Accept canary (see
    /// `verify_canary_action`). The live grace carries only the
    /// running fingerprint — a re-seed overwrites it and the
    /// lifecycle end clears it — but a seed stays here, so a
    /// superseded accept still verifies. A fingerprint is
    /// recorded once: a re-seed of the same content adds no
    /// duplicate. Empty for records written before the field
    /// existed; the load backfill restores those seeds from the
    /// audit trail (see `repair_review_records`). Capped at
    /// `MAX_GRACE_SEEDS` recent seeds (see
    /// `retain_recent_grace_seeds`). Never cleared by `clear_grace`
    /// or by a binding
    /// change: the seeds are the durable proof, like the audit
    /// trail — only an alias rebind resets the record.
    #[serde(default)]
    pub grace_seeds: Vec<String>,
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
    /// The outstanding hotfix-arrival notification: the
    /// fingerprint of the arrival the notifier recorded but
    /// has not confirmed delivered. The marker moves from
    /// here to `hotfix_arrival_notified` only when a flush
    /// confirms delivery (see `promote_delivered_notifications`).
    /// The fingerprint is stored, not re-derived: the
    /// record's `updated_at` can move after the notify, and
    /// rebuilding the event from the current record would
    /// name a different occurrence. None when nothing is
    /// outstanding; omitted from the serialized store while
    /// none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hotfix_arrival_pending: Option<String>,
    /// The act prepared for a human under audit trust, if
    /// any. A binding change clears it with the
    /// classification; a human decision clears it with the
    /// record.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prepared_action: Option<PreparedReviewAction>,
    /// `kind:fingerprint` markers of prepared actions a
    /// human dismissed: the same act on the same snapshot
    /// is not prepared again. A changed fingerprint may
    /// prepare anew.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub prepared_dismissed: Vec<String>,
    #[serde(default)]
    pub action_history: Vec<ReviewAction>,
    pub created_at: String,
    pub updated_at: String,
}

/// The credential reference for one ingest:
/// "<forge>:<instance>:<source>", naming the variable that
/// supplied the credentials, never the value. For OBS and
/// Gitea the source comes from geectl's resolved-credential
/// descriptor (`ResolvedCredential`, from the same resolution
/// that produced the credential): the username variable for
/// the forms that carry one (OBS Signature and Basic), else
/// the source variable (a token form). Scope selection and
/// form precedence are geectl's alone — Signature, then
/// Bearer, then Basic, a password beside an SSH key refused —
/// so no precedence rule is mirrored here. No descriptor
/// (nothing resolved, or resolution refused) names nothing:
/// never a guess. GitHub/GitLab name their per-host token
/// variable through `is_set`, as before.
/// One credential reference: `"<forge>:<instance>:<source>"`, the
/// environment variable name that supplied the credentials, never
/// the value. The builder and the parser are one codec: the format
/// is `forge` before the first `:` and `source` after the last `:`,
/// so a `:` inside the instance (a geectl alias) parses back to the
/// same three parts instead of shifting the source.
/// `validate_forges` rejects `:` in `forges:` instance labels, so a
/// colon-bearing instance reaches a record only through a geectl
/// alias today; the codec does not depend on that.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CredentialRef {
    pub forge: String,
    pub instance: String,
    pub source: String,
}

impl CredentialRef {
    /// Format the three parts into a reference.
    pub fn format(forge: &str, instance: &str, source: &str) -> String {
        format!("{forge}:{instance}:{source}")
    }

    /// Parse a reference into its three parts. A malformed or empty
    /// reference, or an empty forge, instance, or source, names
    /// nothing.
    pub fn parse(text: &str) -> Option<Self> {
        let (forge, rest) = text.split_once(':')?;
        let (instance, source) = rest.rsplit_once(':')?;
        if forge.is_empty() || instance.is_empty() || source.is_empty() {
            return None;
        }
        Some(CredentialRef {
            forge: forge.to_string(),
            instance: instance.to_string(),
            source: source.to_string(),
        })
    }
}

/// The source variable a descriptor names in a credential
/// reference: the username variable when the winning form
/// carries one, else the source variable itself.
pub(crate) fn descriptor_source(descriptor: &ResolvedCredential) -> &str {
    descriptor.username_var().unwrap_or(descriptor.source_var())
}

pub fn credential_ref_for(
    forge: &str,
    instance: &str,
    descriptor: Option<&ResolvedCredential>,
    is_set: &dyn Fn(&str) -> bool,
) -> String {
    let source = match forge {
        "obs" | "gitea" => descriptor.map(|d| descriptor_source(d).to_string()),
        "github" => Some(forge_token_source(
            crate::sources::github::TOKEN_ENV,
            crate::sources::github::DEFAULT_HOST,
            instance,
            is_set,
        )),
        "gitlab" => Some(forge_token_source(
            crate::sources::gitlab::TOKEN_ENV,
            crate::sources::gitlab::DEFAULT_HOST,
            instance,
            is_set,
        )),
        _ => None,
    };
    match source {
        Some(source) if !source.is_empty() => CredentialRef::format(forge, instance, &source),
        _ => String::new(),
    }
}

/// The environment-variable name that supplied the GitHub/GitLab
/// token for one host: the plain variable on the default host, the
/// host-suffixed variable otherwise — the same variable the daemon
/// reads the host's token from, so the reference names the source
/// that supplied the credentials, never the value. Empty when no
/// variable supplied them: the plain variable never serves a second
/// host, so a set plain variable names no source for one.
pub(crate) fn forge_token_source(
    plain_var: &str,
    default_host: &str,
    instance: &str,
    is_set: &dyn Fn(&str) -> bool,
) -> String {
    let var = crate::sources::token_var_for_host(plain_var, default_host, instance);
    if is_set(&var) {
        return var;
    }
    String::new()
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
            credential_ref: String::new(),
            backend: backend.to_string(),
            title: title.to_string(),
            author: author.to_string(),
            status: "open".to_string(),
            bugzilla_status: String::new(),
            ingest_target: String::new(),
            head: String::new(),
            review_state: String::new(),
            reviews: Vec::new(),
            review_sha: String::new(),
            asked_reviewers: Vec::new(),
            asked_teams: Vec::new(),
            assignees: Vec::new(),
            draft: None,
            mergeable: None,
            check_state: String::new(),
            checks: Vec::new(),
            check_sha: String::new(),
            tier: String::new(),
            signal_snapshot: None,
            ruleset_version: None,
            matched_rule: None,
            action: None,
            escalation_reason: None,
            escalated_at: None,
            escalation_question: None,
            escalation_fingerprint: None,
            escalation_revision: None,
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
            fix_work_routed_key: None,
            pending_grade: None,
            hold: false,
            forward_verdict: None,
            forward_factory_package: None,
            forward_decided_at: None,
            submitter_retry_after: None,
            validator_refusal_rule: None,
            validator_refusal_count: 0,
            audit_log: Vec::new(),
            grace_periods: GracePeriods::default(),
            last_checked: now.clone(),
            last_detail_refresh: String::new(),
            lock: None,
            pending_action_intent: None,
            attempts: 0,
            self_filed: false,
            cooldown_until: None,
            self_filed_id: None,
            self_filed_at: None,
            testing_held: false,
            testing_factory_package: None,
            testing_mapping_hold: false,
            testing_hold_refused: false,
            testing_review_decision: None,
            testing_refusals_by_destination: BTreeMap::new(),
            cooldown_expired_notified: false,
            cooldown_expired_pending: false,
            grace_until: None,
            grace_tier: None,
            grace_fingerprint: None,
            grace_started: None,
            grace_seeds: Vec::new(),
            hotfix: false,
            hotfix_arrivals: 0,
            hotfix_arrival_notified: false,
            hotfix_arrival_pending: None,
            prepared_action: None,
            prepared_dismissed: Vec::new(),
            action_history: Vec::new(),
            created_at: now.clone(),
            updated_at: now,
        }
    }

    /// Reconcile the listing's asks into a record whose review
    /// state was never read: a first ingest — or a rebind reset,
    /// which stores the incoming record fresh under a new key —
    /// with an outstanding ask reads `asked_pending`, the same
    /// reconciliation the refresh applies when no fresh verdict
    /// was read (see `refresh_polled_review_state`). A read that
    /// happened already accounts for the asks in its collapsed
    /// state, so only a missing state is reconciled here. A
    /// missing state with no asks stays missing: it is
    /// incomplete evidence, not a verdict of `none` — nothing
    /// may record a definite state for a review nobody read.
    pub(crate) fn apply_listing_asks_on_first_ingest(&mut self) {
        if self.review_state.is_empty()
            && (!self.asked_reviewers.is_empty() || !self.asked_teams.is_empty())
        {
            self.review_state = "asked_pending".to_string();
        }
    }

    /// Drop the recorded verdict, stamp, pending grade and hold:
    /// graded for
    /// content the head/binding no longer names, they must never gate
    /// an act on new content.
    pub(crate) fn clear_verdict_on_head_move(&mut self) {
        self.verdict = None;
        self.verdict_role = String::new();
        self.verdict_grader = String::new();
        self.stamp_key = None;
        self.pending_grade = None;
        self.hold = false;
    }

    /// Refresh head, review and check state from a re-polled record:
    /// head moves whenever carried, each state only when its read
    /// happened, carrying its SHA. Incoming asks are authoritative
    /// and reconcile independently: an outstanding ask dominates a
    /// stored approval or stale verdict, only a current-head changes
    /// request dominates an ask, and a withdrawn ask marks
    /// `asked_pending` stale. A verdict read at an older or unknown
    /// head reads `stale` once a known head moves past it; a missing
    /// incoming head proves no move. Entries stay with their SHAs.
    /// Review/check lists move out of `incoming`, leaving them empty.
    pub(crate) fn refresh_polled_review_state(&mut self, incoming: &mut ReviewRecord) {
        if !incoming.head.is_empty() {
            // A known head moving past the graded content drops
            // the verdict even when the binding is carried
            // unchanged: the stamp binds the old head, never
            // the new one. Learning a first head clears
            // nothing — the gate revalidates the binding then.
            if !self.head.is_empty() && self.head != incoming.head {
                self.clear_verdict_on_head_move();
            }
            self.head = incoming.head.clone();
        }
        // Assignees/draft/mergeable ride with the poll when it
        // read them: a known incoming value replaces the stored
        // one, an unread one (empty/None) never clobbers it.
        if !incoming.assignees.is_empty() {
            self.assignees = incoming.assignees.clone();
        }
        if incoming.draft.is_some() {
            self.draft = incoming.draft;
        }
        if incoming.mergeable.is_some() {
            self.mergeable = incoming.mergeable;
        }
        // The asks ride with the head: the incoming listing's asks
        // are the current ones, so a re-poll replaces them
        // wholesale — a cleared ask never lingers.
        self.asked_reviewers = incoming.asked_reviewers.clone();
        self.asked_teams = incoming.asked_teams.clone();
        if !incoming.review_state.is_empty() {
            self.review_state = incoming.review_state.clone();
            self.reviews = std::mem::take(&mut incoming.reviews);
            self.review_sha = if incoming.review_sha.is_empty() {
                incoming.head.clone()
            } else {
                incoming.review_sha.clone()
            };
        } else {
            // No fresh review read: the stored verdict is
            // last-known, but the incoming asks are authoritative
            // listing state — reconcile them independently of
            // verdict freshness and head knowledge. An outstanding
            // ask dominates a stored approval, absence, or stale
            // verdict, including after a withdraw-then-re-request
            // on the same SHA and when the incoming head is
            // unknown; a verdict read at an older head does not
            // dominate an ask either, because the ask is on the
            // current head. Only a changes request for the
            // current head still dominates an ask (see
            // `collapse_reviews`). A withdrawn ask marks a stored
            // `asked_pending` stale: the request no longer exists,
            // but the current verdict is unknown. Otherwise a
            // verdict read at a head the poll has moved past reads
            // `stale` — it belongs to the old head, not the
            // current one. The entries stay: they carry their
            // reviewed SHAs, so the stale verdict is visible, not
            // silently dropped.
            let asks = !incoming.asked_reviewers.is_empty() || !incoming.asked_teams.is_empty();
            let current_verdict = !incoming.head.is_empty() && self.review_sha == incoming.head;
            if asks && !(self.review_state == "changes_requested" && current_verdict) {
                self.review_state = "asked_pending".to_string();
            } else if (!asks && self.review_state == "asked_pending")
                || (!incoming.head.is_empty()
                    && !self.review_state.is_empty()
                    && self.review_sha != incoming.head)
            {
                // Either the ask that produced the stored
                // `asked_pending` is withdrawn, or the stored
                // verdict belongs to a head the poll has moved
                // past: in both cases the current state is
                // unknown, so it reads `stale`.
                self.review_state = "stale".to_string();
            }
        }
        if !incoming.check_state.is_empty() {
            self.check_state = incoming.check_state.clone();
            self.checks = std::mem::take(&mut incoming.checks);
            self.check_sha = if incoming.check_sha.is_empty() {
                incoming.head.clone()
            } else {
                incoming.check_sha.clone()
            };
        } else if !self.check_state.is_empty()
            && self.check_state != "stale"
            && !incoming.head.is_empty()
            && self.check_sha != incoming.head
        {
            self.check_state = "stale".to_string();
        }
    }

    /// The record's location in human-readable form: `<instance>
    /// <reference>` (`default obs:42`). The instance is part of
    /// the record key, so the reference alone does not identify
    /// the record; every human-facing rendering of a record uses
    /// this form. The `::`-separated baseline key is a different
    /// format for machine matching, not this one.
    pub fn location(&self) -> String {
        format!("{} {}", self.instance, self.reference)
    }

    /// Whether this record is the (`instance`, `reference`) record
    /// The instance is part of the record key — the same
    /// ref on two instances is two records — so both parts must
    /// match. The one (instance, reference) match: the store's
    /// `find_review`/`find_review_mut` both read it through here,
    /// so the key is spelled once instead of once per caller.
    pub fn matches_review(&self, instance: &str, reference: &str) -> bool {
        self.matches_review_identity(instance, &identity_reference(reference))
    }

    /// `matches_review` against a reference identity the
    /// caller folded once (`identity_reference(reference)`),
    /// so a scan over records never re-folds the invariant
    /// reference per record.
    pub fn matches_review_identity(&self, instance: &str, identity: &str) -> bool {
        self.instance == instance && identity_reference(&self.reference) == identity
    }

    pub(crate) fn fix_origin(&self, package: &str) -> Option<String> {
        let binding = self.binding.as_ref()?;
        let key = self.stamp_key.as_deref().filter(|key| !key.is_empty())?;
        if binding.target_repository.is_empty()
            || self.reference.is_empty()
            || self.instance.is_empty()
        {
            return None;
        }
        Some(stamp_key(
            "fix-work",
            serde_json::json!({
                "instance": self.instance, "url": self.instance_url, "backend": self.backend,
                "reference": self.reference, "binding": binding, "package": package, "stamp": key,
            }),
        ))
    }

    pub(crate) fn routed_fix_target(&self, entry: &QueueEntry) -> Option<&str> {
        let origin = entry.fix_work_origin.as_ref()?;
        if self.fix_origin(&entry.package)? != *origin {
            return None;
        }
        self.routed_grade_target(&entry.package)
    }

    pub(crate) fn routed_grade_target(&self, package: &str) -> Option<&str> {
        if !self.hotfix
            || self.status == "terminal"
            || self.verdict.as_deref() != Some("FIXABLE")
            || self.fix_work_routed_key != self.stamp_key
            // A backend stamp validation never accepts defers
            // before the snapshot decode, not after it.
            || !matches!(self.backend.as_str(), "gitea" | "github" | "gitlab" | "obs")
        {
            return None;
        }
        // Decode the stored snapshot once: the stamp
        // re-validation and the package/target reads below
        // share the borrowed snapshot instead of each cloning
        // and deserializing the full stored value.
        let snapshot: SignalSnapshot =
            serde_json::from_value(self.signal_snapshot.clone()?).ok()?;
        if !stamp_key_revalidates(self, Some(&snapshot)) {
            return None;
        }
        let target = &self.binding.as_ref()?.target_repository;
        (snapshot.package.package == package
            && (snapshot.target_repository.is_empty() || snapshot.target_repository == *target))
            .then_some(target.as_str())
    }

    /// The forward fingerprint for this record: the
    /// classification fingerprint of the signal snapshot the
    /// forward decision reads (ruleset version + snapshot +
    /// binding). Empty when the record carries no snapshot or it
    /// does not parse — an empty fingerprint binds nothing, so
    /// no decision can answer it. The single computation of the
    /// forward fingerprint: the submitter's candidate builder and
    /// the hold/release paths all read it through here. It doubles
    /// as the escalation fingerprint: the snapshot the escalation
    /// was raised on.
    pub fn forward_fingerprint(&self) -> String {
        self.forward_fingerprint_for(&self.binding)
    }

    /// The forward fingerprint over `binding`: the single
    /// computation behind `forward_fingerprint`, so the
    /// testing-review match can also read the fingerprint from
    /// before the target pin was learned (see
    /// `testing_review_fingerprint_matches`).
    pub(crate) fn forward_fingerprint_for(&self, binding: &Option<ReviewBinding>) -> String {
        match &self.signal_snapshot {
            Some(stored) => match serde_json::from_value::<SignalSnapshot>(stored.clone()) {
                Ok(snapshot) => classification_fingerprint(
                    self.ruleset_version.as_deref().unwrap_or(""),
                    &snapshot,
                    binding,
                ),
                Err(_) => String::new(),
            },
            None => String::new(),
        }
    }

    /// True when this record carries a forward fingerprint: the
    /// parsed snapshot holds one. The hold and refusal guards and
    /// the decision fingerprint gate all read it, so what counts
    /// as a fingerprint changes once.
    pub fn has_forward_fingerprint(&self) -> bool {
        !self.forward_fingerprint().is_empty()
    }

    /// Factory work identity. Older holds only recorded the devel name.
    pub fn forward_package(&self) -> Option<&str> {
        if self.testing_mapping_hold && !self.testing_held && !self.testing_hold_refused {
            return None;
        }
        let binding = self.binding.as_ref()?;
        let package =
            package_of_target(forge_of_backend(&self.backend), &binding.target_repository);
        if package.is_empty() {
            None
        } else {
            Some(self.testing_factory_package.as_deref().unwrap_or(package))
        }
    }

    /// Whether this record's forward is withheld from filing
    /// pending human review: held for testing review,
    /// or refused a hold for a missing fingerprint. The one
    /// withheld-forward definition: the submitter's live-run
    /// skip and the held-forwards listing both read it, so a new
    /// withheld reason lands in one place instead of one
    /// spelling per reader.
    pub fn forward_withheld(&self) -> bool {
        self.testing_held || self.testing_hold_refused || self.testing_mapping_hold
    }

    /// The fingerprint a testing-review decision must carry to
    /// answer this record's withheld forward: the `testing-review`
    /// step with the
    /// forward fingerprint. None when the record's forward is not
    /// withheld or carries no forward fingerprint — there is
    /// nothing to review. A refusal-only record answers once a
    /// fingerprint arrives; without one it still answers
    /// nothing. A terminal record answers nothing either: it
    /// retains its hold while stored and across a reopening,
    /// but the submitter files no terminal
    /// forward, so no decision may approve one into a
    /// next-cycle filing promise. A decision recorded while
    /// live stays recorded and answers again if the record
    /// reopens. Mirrors `QueueEntry::testing_review_fingerprint`:
    /// the same step, the same shape, the forward fingerprint
    /// in place of the tree.
    pub fn testing_review_fingerprint(&self) -> Option<String> {
        if self.status == "terminal"
            || !self.forward_withheld()
            || (self.testing_mapping_hold && self.forward_package().is_none())
        {
            return None;
        }
        // Parse the snapshot once: `has_forward_fingerprint` is
        // `!forward_fingerprint().is_empty()`, so gating on the
        // fetched value is the same check without a second parse.
        let fingerprint = self.forward_fingerprint();
        if fingerprint.is_empty() {
            return None;
        }
        Some(self.testing_forward_key(&fingerprint))
    }

    pub(crate) fn testing_forward_key(&self, classification: &str) -> String {
        // Classification binds the devel source, but not its Factory destination.
        let key = serde_json::json!([
            classification,
            self.instance,
            self.reference,
            "openSUSE:Factory",
            self.forward_package()
        ]);
        HandoffRecord::fingerprint_for(TESTING_REVIEW_STEP, &key.to_string())
    }

    /// True when `fingerprint` is a testing-review fingerprint for
    /// this forward: the current one, or the one from before the
    /// target pin was learned. The pin is a read gap, not a
    /// change: a decision recorded before the pin was learned
    /// still answers the forward. A moved pin still voids it
    /// when the decision was recorded with a pin; when the
    /// decision was recorded without one, the upsert reset is
    /// the guard — a move drops the recorded decision itself
    /// (see `classification_fingerprint_matches`). Dropping the
    /// snapshot alone would not guard it: the refresh
    /// re-supplies the snapshot, and the pin-less twin then
    /// equals the recorded fingerprint. A changed snapshot or a
    /// new ruleset version still void it — the pin-less twin
    /// differs from the current fingerprint only by the pin.
    pub(crate) fn testing_review_fingerprint_matches(&self, fingerprint: &str) -> bool {
        let Some(current) = self.testing_review_fingerprint() else {
            return false;
        };
        if current == fingerprint {
            return true;
        }
        let blanked = self.testing_forward_key(
            &self.forward_fingerprint_for(&binding_without_target_pin(&self.binding)),
        );
        blanked == fingerprint
    }

    /// Whether an instance selector names this record: an
    /// omitted selector names any instance, the explicit empty
    /// selector names the default instance (queue entries spell
    /// it empty, review records spell it `default` — the
    /// literal `default` selector names it too), and any
    /// other named selector must match exactly. The one normalization
    /// at the review boundary, so the recorder, the API and the
    /// CLI cannot disagree on what a selector selects.
    pub fn matches_instance_selector(&self, selector: Option<&str>) -> bool {
        selector.is_none_or(|selector| {
            self.instance
                == if selector.is_empty() {
                    "default"
                } else {
                    selector
                }
        })
    }

    /// True when this forward answers a handoff decision for
    /// (package, fingerprint): the forward's package and its
    /// testing-review fingerprint both match. The one answering
    /// rule: the handoff-decision recorder and the decide arm
    /// both read it, so what a decision answers changes once. A
    /// decision recorded before the target pin was learned still
    /// answers the forward (see
    /// `testing_review_fingerprint_matches`).
    pub fn answers_forward_decision(&self, package: &str, fingerprint: &str) -> bool {
        self.forward_package().is_some_and(|p| p == package)
            && self.testing_review_fingerprint_matches(fingerprint)
    }

    /// Whether the record carries an approved testing review for
    /// its withheld forward: a recorded decision whose value folds to
    /// `approve` (case-insensitive, like
    /// `QueueEntry::testing_review_approved`) and whose fingerprint
    /// is the testing-review fingerprint for the forward. Mirrors
    /// `QueueEntry::testing_review_approved` — the single
    /// definition of the approval rule for a held forward. A
    /// changed record drops the recorded decision, so an approval
    /// for the old forward never releases the new one: the human
    /// must decide again, against the fingerprint the listing
    /// shows. Learning the target pin is not a change: an
    /// approval recorded before the pin was learned still
    /// releases the forward.
    pub fn testing_review_approved(&self) -> bool {
        let Some(decision) = self.testing_review_decision.as_ref() else {
            return false;
        };
        if !decision.decision.eq_ignore_ascii_case("approve") {
            return false;
        }
        self.testing_review_fingerprint_matches(&decision.fingerprint)
    }

    /// Whether the record carries an explicit refusal of its withheld
    /// forward: a recorded decision whose value is not `approve`
    /// and whose fingerprint is the testing-review fingerprint for
    /// the forward. The mirror of `testing_review_approved` — a
    /// human NO on the current forward holds it even for a
    /// graduated package (the graduation exemption releases only
    /// unreviewed forwards, never a declined one). Any non-approve
    /// value counts: feedback text is a refusal of this forward,
    /// not an approval deferred. Like an approval, a refusal
    /// recorded before the target pin was learned still holds
    /// the forward.
    pub fn testing_review_declined(&self) -> bool {
        // Like the approval, a refusal is inert while the
        // record is terminal (see `testing_review_fingerprint`):
        // the legacy fingerprint path below bypasses that gate,
        // so the terminal check lives here too. The recorded
        // decision itself is kept and answers again on reopen.
        if self.status == "terminal" {
            return false;
        }
        let Some(decision) = self.testing_review_decision.as_ref() else {
            return false;
        };
        if decision.decision.eq_ignore_ascii_case("approve") {
            return false;
        }
        self.testing_review_fingerprint_matches(&decision.fingerprint)
            || self.legacy_forward_declined()
    }

    pub(crate) fn has_saved_refusal(&self, destination: &str) -> bool {
        self.testing_refusals_by_destination
            .contains_key(destination)
    }

    pub(crate) fn bind_testing_destination(&mut self, destination: &str) -> bool {
        if self.testing_factory_package.as_deref() == Some(destination)
            && self.forward_package() == Some(destination)
        {
            return false;
        }
        // A mapping hold hides the package from decisions, not its previous binding.
        let previous = self
            .testing_factory_package
            .as_deref()
            .or_else(|| self.forward_package());
        if previous != Some(destination) && !self.legacy_forward_declined() {
            let previous = previous.map(str::to_owned);
            // Refusals survive round trips; approvals never follow a remap.
            let refusal = self
                .testing_review_decision
                .take()
                .filter(|d| !d.decision.eq_ignore_ascii_case("approve"));
            if let (Some(decision), Some(previous)) = (refusal, previous) {
                self.testing_refusals_by_destination
                    .insert(previous, decision);
            }
            self.testing_review_decision = self.testing_refusals_by_destination.remove(destination);
            // Filing another destination released its hold, not this refusal.
            if self.testing_review_decision.is_some() {
                self.testing_held = true;
            }
        }
        self.testing_factory_package = Some(destination.to_owned());
        if self.testing_mapping_hold {
            self.testing_held = true;
        }
        true
    }

    // A pre-destination refusal vetoes graduation, but cannot authorize a filing.
    pub(crate) fn legacy_forward_declined(&self) -> bool {
        let Some(decision) = &self.testing_review_decision else {
            return false;
        };
        if !self.forward_withheld() || decision.decision.eq_ignore_ascii_case("approve") {
            return false;
        }
        let matches = |binding| {
            let classification = self.forward_fingerprint_for(binding);
            !classification.is_empty()
                && decision.fingerprint
                    == HandoffRecord::fingerprint_for(TESTING_REVIEW_STEP, &classification)
        };
        matches(&self.binding) || matches(&binding_without_target_pin(&self.binding))
    }

    /// The cooldown expiry timestamp, when this record has one:
    /// only a self-filed, non-hotfix record has a cooldown to
    /// expire, and an unreadable cooldown time is no expiry.
    /// `cooldown_expired` and the activity stats both read it, so
    /// the gate lives once.
    pub fn cooldown_expiry_ts(&self) -> Option<u64> {
        if !self.self_filed || self.hotfix {
            return None;
        }
        self.cooldown_until
            .as_ref()
            .and_then(|until| until.parse::<u64>().ok())
    }

    /// True when this record's cooldown has run out: it was
    /// self-filed, a cooldown was recorded, and `now` is at or past
    /// it. This is the state the cooldown-expired notification
    /// event and the dashboard row read. A hotfix record never
    /// counts as expired (its cooldown never held it back), and a
    /// record that was never self-filed has no cooldown to expire.
    /// An unreadable cooldown time counts as not expired.
    pub fn cooldown_expired(&self, now: u64) -> bool {
        self.cooldown_expiry_ts().is_some_and(|t| now >= t)
    }

    /// True when the record parks for a human: escalated, or
    /// inconclusive (reconciliation could not determine whether
    /// a mutating act landed). One predicate for status, the
    /// dashboard needs-human view, and the decision form, so a
    /// parked record can never be invisible on one surface.
    /// Inconclusive records are never auto-retried; visibility
    /// here changes no act behaviour.
    pub fn needs_manual_handling(&self) -> bool {
        matches!(self.status.as_str(), "escalated" | "inconclusive")
    }

    /// Why the record needs a human, for the queue row ask:
    /// the escalation question or reason when recorded, else
    /// the manual-handling state itself.
    pub fn manual_handling_reason(&self) -> Option<String> {
        if !self.needs_manual_handling() {
            return None;
        }
        Some(
            self.escalation_question
                .clone()
                .or_else(|| self.escalation_reason.clone())
                .unwrap_or_else(|| {
                    if self.status == "inconclusive" {
                        "inconclusive: reconciliation could not determine whether a mutating act landed; manual handling required".to_string()
                    } else {
                        "escalated for manual handling".to_string()
                    }
                }),
        )
    }
}

/// The canonical JSON for a stamp key: sorted keys, compact
/// separators — the skill's `digest()` (`json.dumps(sort_keys=True,
/// separators=(",", ":"))` in `incoming-review.sh`). `serde_json`
/// without the `preserve_order` feature stores objects in a
/// `BTreeMap`, so `to_string` emits sorted keys; the unit test
/// pins that (keys inserted out of order still serialize sorted).
pub(crate) fn canonical_json(value: &serde_json::Value) -> String {
    serde_json::to_string(value).unwrap_or_default()
}

/// One action of an OBS request, as the stamp key covers it
/// (`incoming-review.sh` `derive_obs`): the action type, the
/// source and target attributes (sorted by key in the JSON), and
/// the options as `[tag, text]` pairs in document order.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObsStampAction {
    pub action_type: String,
    pub source: BTreeMap<String, String>,
    pub target: BTreeMap<String, String>,
    pub options: Vec<(String, String)>,
}

/// The OBS stamp-key inputs one refresh holds (see
/// `SignalSnapshot::stamp_inputs`): the request id and creator,
/// the actions, and the source and target file maps at the
/// refresh's reads — exactly the inputs `obs_stamp_key` covers,
/// so the fix-work router can re-derive the key from them and
/// compare it with the recorded one. Held only when every input
/// is exact: a listing that is a link carries the unexpanded
/// files, not the expanded ones the key covers, and a file
/// without an md5 has no key input at all — both hold nothing,
/// never a stand-in.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObsStampInputs {
    /// The request id, as the key covers it.
    #[serde(default)]
    pub id: String,
    /// The request creator, as the key covers it.
    #[serde(default)]
    pub creator: String,
    /// The request's actions, as the key covers them.
    #[serde(default)]
    pub actions: Vec<ObsStampAction>,
    /// The source listing's srcmd5 at the action's rev.
    #[serde(default)]
    pub source_srcmd5: String,
    /// The source listing's files (name to md5).
    #[serde(default)]
    pub source_files: BTreeMap<String, String>,
    /// Whether the target package exists.
    #[serde(default)]
    pub target_exists: bool,
    /// The target listing's files (name to md5); empty when the
    /// target does not exist.
    #[serde(default)]
    pub target_files: BTreeMap<String, String>,
}

/// One forge stamp key: sha256 over the canonical JSON of the
/// payload, hex-encoded. The payload construction differs per
/// forge (mirroring `incoming-review.sh` `derive_obs` /
/// `derive_gitea`); the kind tag and the hash-and-hex step are
/// one. The key must stay byte-identical to the skill's vectors
/// (see `stamp_keys_match_skill_vectors`).
pub(crate) fn stamp_key(kind: &str, payload: serde_json::Value) -> String {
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
/// from geectl: `SshObsClient::list_files` carries the file md5s and,
/// since geectl 0.3.5, the listing's srcmd5, so a refresh can hold
/// the inputs (see `ObsStampInputs`) and the router can re-derive
/// the key from them. The listing is unexpanded, while the key
/// covers the expanded files: a link source or target holds no
/// inputs, and the caller supplies the inputs it already holds
/// where the daemon holds none.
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

/// One stamp-key action for a geectl request action, as
/// `incoming-review.sh` `derive_obs` covers it: the action type,
/// the source and target attributes, and the options as `[tag,
/// text]` pairs. `None` when the action cannot be covered exactly
/// — a non-submit action, or more than one option: the options
/// keep their document order in the key, and the struct carries
/// no order, so a single option converts exactly and several do
/// not. The acceptinfo is not an option (it is a child of the
/// action, and the key's payload carries no acceptinfo), so it is
/// dropped, not converted. A `None` here holds no inputs and the
/// router defers, never a faked re-derivation.
pub(crate) fn obs_stamp_action(action: &RequestAction) -> Option<ObsStampAction> {
    let RequestAction::Submit {
        source_project,
        source_package,
        source_rev,
        target_project,
        target_package,
        sourceupdate,
        updatelink,
        makeoriginolder,
        ..
    } = action
    else {
        return None;
    };
    let mut options: Vec<(String, String)> = Vec::new();
    if let Some(sourceupdate) = sourceupdate {
        options.push((
            "sourceupdate".to_string(),
            sourceupdate.as_str().to_string(),
        ));
    }
    if *updatelink {
        // The server writes `true`; the struct carries the bool,
        // not the spelling — a request spelled `1` mismatches and
        // defers, never routes on a guessed text.
        options.push(("updatelink".to_string(), "true".to_string()));
    }
    if *makeoriginolder {
        options.push(("makeoriginolder".to_string(), "true".to_string()));
    }
    // One option converts exactly: its order is vacuous. Several
    // would need the server's document order, which the struct
    // does not carry — decline them rather than guess it.
    if options.len() > 1 {
        return None;
    }
    let mut source = BTreeMap::new();
    source.insert("project".to_string(), source_project.clone());
    source.insert("package".to_string(), source_package.clone());
    if let Some(rev) = source_rev {
        source.insert("rev".to_string(), rev.clone());
    }
    let mut target = BTreeMap::new();
    if let Some(project) = target_project {
        target.insert("project".to_string(), project.clone());
    }
    if let Some(package) = target_package {
        target.insert("package".to_string(), package.clone());
    }
    Some(ObsStampAction {
        action_type: action.type_name().to_string(),
        source,
        target,
        options,
    })
}

/// The file map of one listing, or `None` when the listing
/// cannot serve as a key input: a file without an md5 has no key
/// input, so the whole listing is unheld rather than mapped with
/// a stand-in.
pub(crate) fn listing_file_map(listing: &DirectoryListing) -> Option<BTreeMap<String, String>> {
    let mut files = BTreeMap::new();
    for entry in &listing.entries {
        let Some(md5) = &entry.md5 else {
            return None;
        };
        files.insert(entry.name.clone(), md5.clone());
    }
    Some(files)
}

/// Whether an OBS directory listing is a link or a broken one:
/// the one broken-link rule `capture_obs_stamp_inputs` reads for
/// the source and the target alike. A listing with a `<linkinfo>`
/// is a link; one with a `link_error` is broken even when the
/// `<linkinfo>` names no target (`<linkinfo error="..."/>`
/// without a project parses to `linkinfo: None`) — its files are
/// the link's own, not the expanded tree the key covers.
pub(crate) fn listing_link_broken(listing: &DirectoryListing) -> bool {
    listing.link_present || listing.linkinfo.is_some() || listing.link_error.is_some()
}

/// Whether an OBS directory listing is a link package: the
/// `<linkinfo>` names the link target, a `link_error` marks a
/// link whose expansion failed, and a `_link` entry is the link
/// file itself. The delta srcmd5 of such a listing is stable
/// while the expanded tree moves, so the srcmd5 comparison
/// cannot prove the side unchanged — the freshness guard
/// re-runs the validator for a linked side instead of passing
/// on the srcmd5 alone.
pub(crate) fn listing_is_link(listing: &DirectoryListing) -> bool {
    listing.link_present
        || listing.linkinfo.is_some()
        || listing.link_error.is_some()
        || listing.entries.iter().any(|entry| entry.name == "_link")
}

/// A request that is not a single submit action: no
/// endpoints to read, so the validator run fails closed to
/// unknown. Shared with `read_validator_signal`, which repeats
/// the same check defensively for its own inputs.
pub(crate) const NO_SINGLE_SUBMIT: &str = "validator: request carries no single submit action";
/// A single submit action that names no target project.
pub(crate) const NO_TARGET_PROJECT: &str = "validator: submit action names no target project";

/// The endpoints of a single-submit OBS request: the source
/// (project, package, rev) and the target (project, package).
/// The target package defaults to the source package, as the
/// skill does. `Err` names why there are no endpoints — a
/// request that is not a single submit action, or one that
/// names no target project — so the `read_signals` fallback
/// reports the actual cause instead of a guess. One derivation
/// for the single listing read `read_signals` makes per
/// refresh, so the stamp capture and the validator run grade
/// the same listings.
/// One submit action's endpoints: source project, source
/// package, source rev, target project, target package.
pub(crate) type SubmitEndpoints = (String, String, Option<String>, String, String);

pub(crate) fn obs_submit_endpoints(request: &Request) -> Result<SubmitEndpoints, &'static str> {
    let [action] = request.actions.as_slice() else {
        return Err(NO_SINGLE_SUBMIT);
    };
    obs_action_endpoints(action)
}

/// One submit action's endpoints: source project/package/rev
/// and target project/package (the target package defaults
/// to the source package). A non-submit action or a submit
/// naming no target project is an error, never a guessed
/// endpoint.
pub(crate) fn obs_action_endpoints(
    action: &RequestAction,
) -> Result<SubmitEndpoints, &'static str> {
    let RequestAction::Submit {
        source_project,
        source_package,
        source_rev,
        target_project,
        target_package,
        ..
    } = action
    else {
        return Err(NO_SINGLE_SUBMIT);
    };
    let Some(target_project) = target_project.clone() else {
        return Err(NO_TARGET_PROJECT);
    };
    let target_package = target_package
        .clone()
        .unwrap_or_else(|| source_package.clone());
    Ok((
        source_project.clone(),
        source_package.clone(),
        source_rev.clone(),
        target_project,
        target_package,
    ))
}

/// The per-action diff bindings of a multi-action OBS
/// request, validated against the raw request: one diff per
/// action in server order, every action a submit carrying a
/// rendered diff whose endpoints name that action's source
/// and target. Anything else is an error naming the gap —
/// a multi-action request whose diffs cannot bind every
/// action escalates whole, never acts on the first action.
/// Also returns the CVE ids the diffs' issues name.
pub(crate) fn action_diff_bindings(
    request: &Request,
    diffs: &[PullRequestActionDiff],
) -> Result<(Vec<ActionDiffBinding>, Vec<String>), String> {
    if diffs.len() != request.actions.len() {
        return Err(format!(
            "per-action diffs carry {} entr(ies) for {} action(s)",
            diffs.len(),
            request.actions.len()
        ));
    }
    let bindings = bindings_from_diffs(diffs)?;
    let mut cve_ids: Vec<String> = Vec::new();
    for (action, (binding, entry)) in request.actions.iter().zip(bindings.iter().zip(diffs)) {
        let (source_project, source_package, _, target_project, target_package) =
            obs_action_endpoints(action).map_err(|reason| reason.to_string())?;
        if binding.source_repository != format!("{source_project}/{source_package}")
            || binding.target_repository != format!("{target_project}/{target_package}")
        {
            return Err(format!(
                "per-action diff {} names {} -> {}, beside an action on {source_project}/{source_package} -> {target_project}/{target_package}",
                entry.index, binding.source_repository, binding.target_repository
            ));
        }
        if let Some(diff) = &entry.diff {
            for issue in &diff.issues {
                for id in cve_ids_in(&format!("{} {}", issue.name, issue.label)) {
                    if !cve_ids.contains(&id) {
                        cve_ids.push(id);
                    }
                }
            }
        }
    }
    Ok((bindings, cve_ids))
}

/// The bindings a per-action diff read carries, without the
/// raw-request cross-check: the pre-act re-read compares
/// these against the snapshot's bindings.
pub(crate) fn bindings_from_diffs(
    diffs: &[PullRequestActionDiff],
) -> Result<Vec<ActionDiffBinding>, String> {
    let mut bindings = Vec::with_capacity(diffs.len());
    for (position, entry) in diffs.iter().enumerate() {
        if entry.index != position || entry.kind != "submit" {
            return Err(format!(
                "per-action diff at position {position} is action {} ({})",
                entry.index, entry.kind
            ));
        }
        let Some(diff) = &entry.diff else {
            return Err(format!(
                "action {position} carries no per-action diff; a multi-action request without a diff for every action escalates whole"
            ));
        };
        let Some(new) = &diff.new else {
            return Err(format!("action {position} diff names no source endpoint"));
        };
        if new.srcmd5.is_empty() {
            return Err(format!("action {position} diff source carries no srcmd5"));
        }
        let (target_repository, target_srcmd5) = match &diff.old {
            Some(old) => {
                if old.srcmd5.is_empty() {
                    return Err(format!("action {position} diff target carries no srcmd5"));
                }
                (
                    format!("{}/{}", old.project, old.package),
                    Some(old.srcmd5.clone()),
                )
            }
            // A brand-new target package renders no old side:
            // the binding names the action's target with no
            // revision to pin.
            None => (entry.target.repository.clone(), None),
        };
        if target_repository.is_empty() {
            return Err(format!("action {position} diff names no target endpoint"));
        }
        bindings.push(ActionDiffBinding {
            source_repository: format!("{}/{}", new.project, new.package),
            source_srcmd5: Some(new.srcmd5.clone()),
            target_repository,
            target_srcmd5,
        });
    }
    Ok(bindings)
}

/// The worst-of aggregate of per-action build signals: a
/// failed action fails the request, an unread action reads
/// unknown, a building action holds it building; only every
/// action green reads green. Cells and reasons concatenate.
pub(crate) fn aggregate_build_signals(signals: Vec<BuildSignal>) -> BuildSignal {
    fn rank(status: &str) -> u8 {
        match status {
            "any_failed" => 3,
            "unknown" => 2,
            "building" => 1,
            _ => 0,
        }
    }
    let worst = |statuses: &[String]| {
        statuses
            .iter()
            .max_by_key(|status| rank(status))
            .cloned()
            .unwrap_or_else(|| "unknown".to_string())
    };
    let status = worst(
        &signals
            .iter()
            .map(|signal| signal.status.clone())
            .collect::<Vec<_>>(),
    );
    let target_status = worst(
        &signals
            .iter()
            .map(|signal| signal.target_status.clone())
            .collect::<Vec<_>>(),
    );
    let join = |reasons: Vec<&Option<String>>| {
        let named: Vec<&str> = reasons.iter().filter_map(|r| r.as_deref()).collect();
        if named.is_empty() {
            None
        } else {
            Some(named.join("; "))
        }
    };
    BuildSignal {
        status,
        cells: signals.iter().flat_map(|s| s.cells.clone()).collect(),
        target_status,
        target_reason: join(signals.iter().map(|s| &s.target_reason).collect()),
        reason: join(signals.iter().map(|s| &s.reason).collect()),
    }
}

/// The worst-of aggregate of per-action validator signals:
/// errors dominate unknown, unknown dominates warnings, and
/// only every action clean reads clean. Findings, rules and
/// skipped concatenate (rules deduplicated); the single
/// source/target stamps do not aggregate, so they read
/// `None` — the accept freshness guard then refuses a
/// multi-action accept for a human, as it must.
pub(crate) fn aggregate_validator_signals(signals: Vec<ValidatorSignal>) -> ValidatorSignal {
    fn rank(status: &str) -> u8 {
        match status {
            "errors" => 3,
            "unknown" => 2,
            "warnings" => 1,
            _ => 0,
        }
    }
    let status = signals
        .iter()
        .map(|signal| signal.status.clone())
        .max_by_key(|status| rank(status))
        .unwrap_or_else(|| "unknown".to_string());
    let mut rules: Vec<String> = Vec::new();
    for signal in &signals {
        for rule in &signal.rules {
            if !rules.contains(rule) {
                rules.push(rule.clone());
            }
        }
    }
    let reasons: Vec<&str> = signals
        .iter()
        .filter_map(|signal| signal.reason.as_deref())
        .collect();
    ValidatorSignal {
        status,
        rules,
        findings: signals
            .iter()
            .flat_map(|signal| signal.findings.clone())
            .collect(),
        skipped: signals
            .iter()
            .flat_map(|signal| signal.skipped.clone())
            .collect(),
        reason: if reasons.is_empty() {
            None
        } else {
            Some(reasons.join("; "))
        },
        source_srcmd5: None,
        target_srcmd5: None,
    }
}

/// The OBS stamp-key inputs the current forge state holds for
/// `request`, or `None` when they cannot be held exactly (see
/// `ObsStampInputs`): a request that is not a single submit, a
/// target the action does not name, a listing read that fails, a
/// source listing without a srcmd5 or with no files, a file
/// without an md5, or a source or target that is a link or whose
/// link expansion failed (`link_error: Some`) — the
/// listing `list_files` returns is unexpanded, and the key covers
/// the expanded files, so a link's inputs are not held. A missing
/// target is the one expected absence: the target does not exist
/// yet, so the inputs hold `target_exists` false with no target
/// files. Anything else holds nothing: the router defers the
/// record rather than routing on a re-derivation from stand-in
/// inputs. The listings are read once by the caller
/// (`read_signals`) and passed down, so the capture and the
/// validator run grade the same listings.
pub(crate) fn capture_obs_stamp_inputs(
    source_listing: &Result<DirectoryListing, GeectlError>,
    target_listing: &Result<DirectoryListing, GeectlError>,
    request: &Request,
) -> Option<ObsStampInputs> {
    let [action] = request.actions.as_slice() else {
        return None;
    };
    let stamp_action = obs_stamp_action(action)?;
    let RequestAction::Submit { .. } = action else {
        return None;
    };
    let source_listing = source_listing.as_ref().ok()?;
    // A link whose expansion failed is still a link: geectl's own
    // filing path reads `link_error: Some` as broken even when the
    // `<linkinfo>` names no target (`<linkinfo error="..."/>`
    // without a project parses to `linkinfo: None`), so a broken
    // link defers on the error too — its files are the link's own,
    // not the expanded tree the key covers.
    if listing_link_broken(source_listing) {
        return None;
    }
    let source_srcmd5 = source_listing.srcmd5.clone()?;
    let source_files = listing_file_map(source_listing)?;
    if source_files.is_empty() {
        return None;
    }
    let (target_exists, target_files) = match target_listing.as_ref() {
        Ok(listing) => {
            // Same broken-link rule as the source above: a
            // `link_error` with no target is still a broken
            // link, so the target defers too.
            if listing_link_broken(listing) {
                return None;
            }
            (true, listing_file_map(listing)?)
        }
        Err(e) if e.kind() == ErrorKind::NotFound => (false, BTreeMap::new()),
        Err(_) => return None,
    };
    Some(ObsStampInputs {
        id: request.id.to_string(),
        creator: request.creator.clone(),
        actions: vec![stamp_action],
        source_srcmd5,
        source_files,
        target_exists,
        target_files,
    })
}

/// Whether any of the named files is a `.spec` file, by the
/// shared case-insensitive predicate ([`is_spec_file`]) —
/// the same test geectl's `EffectivePackage::has_spec`
/// applies. The registry run skips a spec-less source side
/// downstream on this test; a spec-less target side is still
/// read — its `.changes` contents feed the diff validators.
/// The registry reads a name's content exactly when
/// [`is_text_file`] holds; every other file is present by
/// name only.
pub(crate) fn names_have_spec<'a>(mut names: impl Iterator<Item = &'a str>) -> bool {
    names.any(is_spec_file)
}

/// The expansion level that provides `name` at `md5`: the
/// first level, outermost first, carrying the file with that
/// md5. The merge picks each file's md5 from one of its levels
/// — its own files or the target's — so the provider always
/// exists; a missing one is an internal inconsistency, never a
/// silent fallback to another level's bytes (a different md5 is
/// different content). The match requires `Some` equality on
/// both sides: a level holding the name without an md5 never
/// provides it, and an entry without an md5 has no provider —
/// unknown identity never matches by name alone.
pub(crate) fn expansion_provider<'a>(
    expanded: &'a ExpandedLink,
    name: &str,
    md5: Option<&str>,
) -> Option<(&'a str, &'a str, Option<String>)> {
    let wanted = md5?;
    expanded.levels.iter().find_map(|level| {
        let level_md5 = level.files.get(name)?.as_deref()?;
        if level_md5 == wanted {
            Some((
                level.project.as_str(),
                level.package.as_str(),
                level.rev.as_ref().map(|rev| rev.to_string()),
            ))
        } else {
            None
        }
    })
}

/// The largest `.spec`/`.changes` file the validator reads:
/// the same 1 MiB bound the follow-up path enforces on the
/// same file types (`MAX_FOLLOW_UP_FILE_BYTES`) — a
/// submitter-controlled file is never materialized whole past
/// this size. The bound is the capped read itself
/// (`source_file_capped` through geectl's `cat_capped`): a
/// file over the cap refuses with `ContentTooLarge` before
/// its whole text is read, and the refusal fails closed to
/// unknown like the follow-up enforcement. The cap bounds
/// the encoded bytes read; a `.changes` file transcoded from
/// a legacy encoding can decode past it, and the total-bytes
/// budget below counts the decoded text actually held.
pub(crate) const MAX_VALIDATOR_FILE_BYTES: usize = 1_048_576;

/// The total bytes of `.spec`/`.changes` content the validator
/// reads for one submission, across both sides: the per-file
/// 1 MiB cap bounds one read and the 10k file-count cap bounds
/// the reads on one side, but neither bounds the bytes — 10k
/// 1 MiB files per side is ~10 GiB per refresh cycle. Sixteen
/// full-size files is orders of magnitude above any legitimate
/// submission (a package reads a handful of spec and changes
/// files, tens of KiB each), while capping the per-refresh
/// allocation at 16 MiB. The budget counts the decoded text
/// actually read, cumulatively across both sides: the read
/// that pushes the total over the budget is refused after it
/// is read, so the overrun stays bounded by one capped file
/// and every further read stops. Over the budget the run
/// fails closed to unknown, like the per-file cap.
pub(crate) const MAX_VALIDATOR_CONTENT_BYTES: u64 = 16 * 1_048_576;

/// The signed-payload budget for one submission: a detached
/// signature's payload (the source tarball) rides the source
/// view so signature verification judges the signed bytes
/// instead of reporting them skipped. Payloads are tarball-
/// sized, so they carry their own retained budget — the
/// 100 MiB bound geectl's remote validator views apply —
/// beside the 16 MiB text budget, never inside it: a payload
/// past the budget fails closed to unknown, exactly as an
/// unjudged signature must.
pub(crate) const MAX_SIGNED_PAYLOAD_BYTES: u64 = 100 * 1_048_576;

/// One `.spec`/`.changes` file's content, read at `rev`
/// through the capped read (`MAX_VALIDATOR_FILE_BYTES`): a
/// file over the cap refuses with `ContentTooLarge`, mapped
/// to the validator-cap refusal. The decoded text counts
/// against the shared total-bytes budget
/// (`MAX_VALIDATOR_CONTENT_BYTES`); the read that pushes the
/// total over the budget is refused and stops every further
/// read. A failed read is a fetch failure. Every refusal
/// records a `read_errors` entry and the unknown reason;
/// `Err` is that reason.
pub(crate) fn read_validator_content(
    source: &dyn PullRequestSource,
    project: &str,
    package: &str,
    file: &str,
    rev: Option<&str>,
    content_bytes: &mut u64,
    read_errors: &mut Vec<String>,
) -> Result<String, String> {
    match source.source_file_capped(project, package, file, rev, MAX_VALIDATOR_FILE_BYTES) {
        Ok(text) => {
            *content_bytes = content_bytes.saturating_add(text.len() as u64);
            if *content_bytes > MAX_VALIDATOR_CONTENT_BYTES {
                let reason = format!(
                    "validator: refusing {file:?}: the validator content reads for this submission exceed the {MAX_VALIDATOR_CONTENT_BYTES}-byte total budget"
                );
                read_errors.push(reason.clone());
                return Err(reason);
            }
            Ok(text)
        }
        Err(e) if e.kind() == ErrorKind::ContentTooLarge => {
            let reason = format!("validator: refusing {file:?} over the 1 MiB validator cap: {e}");
            read_errors.push(reason.clone());
            Err(reason)
        }
        Err(e) => {
            crate::error::note_geectl_auth_rejection(&e);
            read_errors.push(format!("validator: source file {file}: {e}"));
            Err(format!("validator: source file read failed: {e}"))
        }
    }
}

/// Read one byte file's raw bytes into the validator view
/// under a per-file cap and a total budget: byte-judged
/// files under the same 1 MiB cap and shared 16 MiB budget
/// as the text reads, signed payloads under the 100 MiB
/// payload budget (`MAX_SIGNED_PAYLOAD_BYTES`). An oversized
/// file or a budget overrun fails closed to unknown, never
/// a view whose byte rules skip silently beside a clean
/// signal.
#[allow(clippy::too_many_arguments)]
pub(crate) fn read_validator_byte_file(
    source: &dyn PullRequestSource,
    project: &str,
    package: &str,
    file: &str,
    rev: Option<&str>,
    cap: usize,
    budget_bytes: &mut u64,
    budget_limit: u64,
    read_errors: &mut Vec<String>,
) -> Result<Vec<u8>, String> {
    match source.source_file_bytes_capped(project, package, file, rev, cap) {
        Ok(bytes) => {
            *budget_bytes = budget_bytes.saturating_add(bytes.len() as u64);
            if *budget_bytes > budget_limit {
                let reason = format!(
                    "validator: refusing {file:?}: the validator byte reads for this submission exceed the {budget_limit}-byte total budget"
                );
                read_errors.push(reason.clone());
                return Err(reason);
            }
            Ok(bytes)
        }
        Err(e) if e.kind() == ErrorKind::ContentTooLarge => {
            let reason = if cap == MAX_VALIDATOR_FILE_BYTES {
                format!("validator: refusing {file:?} over the 1 MiB validator cap: {e}")
            } else {
                format!("validator: refusing {file:?} over the {cap}-byte signed-payload cap: {e}")
            };
            read_errors.push(reason.clone());
            Err(reason)
        }
        Err(e) => {
            crate::error::note_geectl_auth_rejection(&e);
            read_errors.push(format!("validator: source file bytes {file}: {e}"));
            Err(format!("validator: source file bytes read failed: {e}"))
        }
    }
}

/// Pre-count the `.spec`/`.changes` files one side names
/// against the file-count cap (`MAX_DIFF_FILES`, the bound
/// the diff path enforces): the count bounds the reads on
/// this side, and counting before any read means an over-cap
/// side is refused without reading a single file. The bytes
/// those reads materialize are bounded separately by the
/// total-bytes budget shared across both sides
/// (`MAX_VALIDATOR_CONTENT_BYTES`): each read is capped
/// at 1 MiB, but the count alone would still allow ~10 GiB
/// per refresh. Over the cap the run fails closed to
/// unknown, like an oversized file.
pub(crate) fn check_validator_content_count(
    count: usize,
    side: &str,
    read_errors: &mut Vec<String>,
) -> Result<(), String> {
    if count > MAX_DIFF_FILES {
        let reason = format!(
            "validator: refusing {side}: the effective package names more than {MAX_DIFF_FILES} files to read ({count} named)"
        );
        read_errors.push(reason.clone());
        return Err(reason);
    }
    Ok(())
}

/// Whether one listing entry's content is read into the
/// validator view: every spec/changes file, plus the source
/// side's `_service` definition, whose modes the
/// source-policy judge reads, and `baselibs.conf` for its
/// references — matched by plain name, so a generated
/// `_service:<service>:baselibs.conf` copy is read beside
/// the plain copy and the duplicate-plain-name judge
/// compares both copies' bytes. The target side's
/// `_service` and `baselibs.conf` feed no rule and are not
/// read.
/// The plain name a listing entry carries in the validator
/// view: service-generated output under its plain name
/// (`_service:obs_scm:foo.tar.gz` is `foo.tar.gz`), a plain
/// entry under its own. Every payload derivation, membership
/// test, and view name goes through here, so a signature and
/// the payload it signs pair up whichever side of the pair
/// is generated; the raw entry name is retained only for
/// the pinned read that fetches the bytes.
pub(crate) fn plain_name(name: &str) -> &str {
    crate::validate::generated_plain_name(name).unwrap_or(name)
}

pub(crate) fn validator_content_name(side: &str, name: &str) -> bool {
    let plain = plain_name(name);
    is_text_file(plain) || (side == "source" && (name == "_service" || plain == "baselibs.conf"))
}

/// Whether one entry's raw bytes ride the validator view:
/// the source side's byte-judged files and signed payloads
/// (signature verification judges the signed bytes), and
/// the target side's keyrings (the signing delta guard
/// compares keyring material; the target feeds no byte
/// rule itself).
pub(crate) fn byte_read_wanted(
    side: &str,
    name: &str,
    payloads: &std::collections::HashSet<String>,
) -> bool {
    // Membership is by plain name on both sides of the
    // test: `payloads` derives from plain names, so a
    // generated payload (or a payload a generated signature
    // signs) is wanted exactly as its plain namesake is.
    let plain = plain_name(name);
    if side == "source" {
        crate::worker::byte_judged_name(plain) || payloads.contains(plain)
    } else {
        crate::validate::has_suffix_ignore_case(plain, ".keyring")
    }
}

/// Whether an entry is a signed payload riding the view for
/// verification rather than a byte-judged file in its own
/// right: payloads read under the payload budget, byte-
/// judged files under the validator cap.
pub(crate) fn is_signed_payload(name: &str, payloads: &std::collections::HashSet<String>) -> bool {
    // The same plain name `byte_read_wanted` selected by, so
    // a generated payload rides the payload budget it was
    // selected for, never the validator cap.
    let plain = plain_name(name);
    payloads.contains(plain) && !crate::worker::byte_judged_name(plain)
}

/// One side's effective read: the validator view, whose
/// file and byte names are plain (generated output under
/// its plain name, duplicates kept as separate entries so
/// the validator still counts two keyrings), beside the
/// raw listing files the source-policy judge reads —
/// generated entries under their raw names, so stray or
/// undefined generated output stays visible to it. Reads
/// fetch by raw name at the pinned revision; only the
/// view's names normalize.
pub(crate) struct EffectiveRead {
    pub(crate) view: EffectivePackage,
    pub(crate) raw_files: Vec<(String, String)>,
}

pub(crate) fn effective_read(
    raw_files: Vec<(String, String)>,
    byte_files: Vec<(String, Vec<u8>)>,
) -> EffectiveRead {
    // The `_service` definition rides as bytes beside the
    // byte files, from the text the read already pinned:
    // the stale-changes validator reads the defined
    // services from them (a `product_converter` service
    // skips the rule). Only the plain `_service` entry is
    // the definition; generated output under that plain
    // name is not. The target side's unread `_service`
    // stands empty in its view; no rule judges the base
    // side's defined services.
    let mut byte_files = byte_files;
    if !byte_files.iter().any(|(name, _bytes)| name == "_service")
        && let Some((_name, text)) = raw_files.iter().find(|(name, _text)| name == "_service")
    {
        byte_files.push(("_service".to_string(), text.clone().into_bytes()));
    }
    let view = EffectivePackage::new(
        raw_files
            .iter()
            .map(|(name, text)| (plain_name(name).to_string(), text.clone()))
            .collect(),
    )
    .with_file_bytes(
        byte_files
            .into_iter()
            .map(|(name, bytes)| (plain_name(&name).to_string(), bytes)),
    );
    EffectiveRead { view, raw_files }
}

/// The effective package of one side of a submission: the
/// listing's files resolved — expanded through the link when
/// the listing carries one — with `.spec`/`.changes` contents
/// (and the source side's `_service`) read at the revision
/// the listing pins. Every other file is
/// present by name only with empty content, which is all the
/// file-reference checks need; a source tarball is read only
/// as a signed payload, so signature verification judges the
/// signed bytes instead of reporting them skipped. `.spec`/`.changes` contents are read through
/// the 1 MiB-capped read; an oversized file or a side naming
/// more than `MAX_DIFF_FILES` content files fails closed to
/// unknown — the count is checked before any read on the
/// side. A spec-less source side naming no `_service` or
/// generated files returns the names with empty contents
/// before the count check instead: the registry run is
/// skipped downstream on `has_spec` and the policy judge has
/// no service rules to judge, so its contents would only be
/// read to be thrown away. The target side is
/// never skipped this way — its `.changes` contents feed the
/// diff validators even when it carries no `.spec` file. The
/// validator content reads for one submission share a 16 MiB
/// total budget across both sides, counted on the text
/// actually read, and signed payloads share the separate
/// 100 MiB payload budget; over either budget the run fails
/// closed to unknown. Byte-judged copies under one plain name with
/// differing bytes carry no bytes into the view, so the
/// byte rule skips and reads unknown. A rev-less
/// expansion level fails closed too:
/// its files are never read at latest. `Err` is the unknown reason:
/// a broken link or an unresolvable expansion records the
/// reason and no read error; a failed read records both.
#[allow(clippy::too_many_arguments)]
pub(crate) fn read_effective_package(
    source: &dyn PullRequestSource,
    project: &str,
    package: &str,
    listing: &DirectoryListing,
    pin: Option<&str>,
    side: &str,
    read_errors: &mut Vec<String>,
    content_bytes: &mut u64,
    payload_bytes: &mut u64,
) -> Result<EffectiveRead, String> {
    if crate::error::auth_rejection_noted() {
        let reason = format!("validator: {}", crate::error::auth_guard_error());
        read_errors.push(reason.clone());
        return Err(reason);
    }
    if let Some(error) = &listing.link_error {
        return Err(format!("validator: link expansion failed: {error}"));
    }
    let linked = listing_is_link(listing);
    let mut files: Vec<(String, String)> = Vec::new();
    // Source-side byte-judged files and signed payloads ride
    // the view as raw bytes for `ByteContentValidator`
    // verification; the target side's keyrings ride it for
    // the signing delta guard.
    let mut byte_files: Vec<(String, Vec<u8>)> = Vec::new();
    if linked {
        let expanded = match source.expand_link(project, package, pin) {
            Ok(expanded) => expanded,
            Err(e) if e.kind() == ErrorKind::NotFound => {
                return Err(format!(
                    "validator: link of {project}/{package} does not resolve: {e}"
                ));
            }
            Err(e) => {
                crate::error::note_geectl_auth_rejection(&e);
                read_errors.push(format!("validator: link expansion: {e}"));
                return Err(format!("validator: link expansion failed: {e}"));
            }
        };
        // A spec-less source side has no registry run
        // downstream, but its service rules still judge: a
        // side naming `_service` or generated files falls
        // through to the content reads so the policy judge
        // sees them. With neither, return the expanded names
        // with empty contents before the count check. The
        // target side is never skipped this way: its
        // `.changes` contents feed the diff validators even
        // when it carries no `.spec` file.
        if side == "source"
            && !names_have_spec(expanded.files.iter().map(|entry| entry.name.as_str()))
            && !expanded.files.iter().any(|entry| {
                entry.name == "_service"
                    || entry.name.starts_with("_service:")
                    || crate::worker::byte_judged_name(plain_name(&entry.name))
            })
        {
            return Ok(effective_read(
                expanded
                    .files
                    .iter()
                    .map(|entry| (entry.name.clone(), String::new()))
                    .collect(),
                Vec::new(),
            ));
        }
        // The signed payloads among the expanded names,
        // derived by the validator itself so the payload read
        // is the payload verification judges.
        let payloads = if side == "source" {
            opensuse_source_validator::validators::signed_payload_names(
                expanded.files.iter().map(|entry| plain_name(&entry.name)),
            )
        } else {
            std::collections::HashSet::new()
        };
        // Pre-count the content files the expansion names:
        // an over-cap side is refused before any of its files
        // is read.
        check_validator_content_count(
            expanded
                .files
                .iter()
                .filter(|entry| {
                    validator_content_name(side, &entry.name)
                        || byte_read_wanted(side, &entry.name, &payloads)
                })
                .count(),
            side,
            read_errors,
        )?;
        for entry in &expanded.files {
            let text = if validator_content_name(side, &entry.name) {
                let Some((level_project, level_package, level_rev)) =
                    expansion_provider(&expanded, &entry.name, entry.md5.as_deref())
                else {
                    read_errors.push(format!(
                        "validator: no expansion level provides {}",
                        entry.name
                    ));
                    return Err(format!(
                        "validator: no expansion level provides {}",
                        entry.name
                    ));
                };
                // A level without a revision pins nothing:
                // reading at latest would grade a tree newer
                // than the expansion attests, so the run fails
                // closed instead.
                let Some(level_rev) = level_rev else {
                    let reason = format!(
                        "validator: expansion level for {} carries no revision; refusing to read latest",
                        entry.name
                    );
                    read_errors.push(reason.clone());
                    return Err(reason);
                };
                read_validator_content(
                    source,
                    level_project,
                    level_package,
                    &entry.name,
                    Some(&level_rev),
                    content_bytes,
                    read_errors,
                )?
            } else {
                String::new()
            };
            if byte_read_wanted(side, &entry.name, &payloads) {
                let Some((level_project, level_package, level_rev)) =
                    expansion_provider(&expanded, &entry.name, entry.md5.as_deref())
                else {
                    read_errors.push(format!(
                        "validator: no expansion level provides {}",
                        entry.name
                    ));
                    return Err(format!(
                        "validator: no expansion level provides {}",
                        entry.name
                    ));
                };
                let Some(level_rev) = level_rev else {
                    let reason = format!(
                        "validator: expansion level for {} carries no revision; refusing to read latest",
                        entry.name
                    );
                    read_errors.push(reason.clone());
                    return Err(reason);
                };
                let (cap, budget, limit) = if is_signed_payload(&entry.name, &payloads) {
                    (
                        MAX_SIGNED_PAYLOAD_BYTES as usize,
                        &mut *payload_bytes,
                        MAX_SIGNED_PAYLOAD_BYTES,
                    )
                } else {
                    (
                        MAX_VALIDATOR_FILE_BYTES,
                        &mut *content_bytes,
                        MAX_VALIDATOR_CONTENT_BYTES,
                    )
                };
                let bytes = read_validator_byte_file(
                    source,
                    level_project,
                    level_package,
                    &entry.name,
                    Some(&level_rev),
                    cap,
                    budget,
                    limit,
                    read_errors,
                )?;
                byte_files.push((entry.name.clone(), bytes));
            }
            files.push((entry.name.clone(), text));
        }
    } else {
        // A spec-less source side has no registry run
        // downstream, but its service rules still judge: a
        // side naming `_service` or generated files falls
        // through to the content reads so the policy judge
        // sees them. With neither, return the names with
        // empty contents before the count check.
        if side == "source"
            && !names_have_spec(listing.entries.iter().map(|entry| entry.name.as_str()))
            && !listing.entries.iter().any(|entry| {
                entry.name == "_service"
                    || entry.name.starts_with("_service:")
                    || crate::worker::byte_judged_name(plain_name(&entry.name))
            })
        {
            return Ok(effective_read(
                listing
                    .entries
                    .iter()
                    .map(|entry| (entry.name.clone(), String::new()))
                    .collect(),
                Vec::new(),
            ));
        }
        let payloads = if side == "source" {
            opensuse_source_validator::validators::signed_payload_names(
                listing.entries.iter().map(|entry| plain_name(&entry.name)),
            )
        } else {
            std::collections::HashSet::new()
        };
        // Pre-count the content files the listing names:
        // an over-cap side is refused before any of its files
        // is read.
        check_validator_content_count(
            listing
                .entries
                .iter()
                .filter(|entry| {
                    validator_content_name(side, &entry.name)
                        || byte_read_wanted(side, &entry.name, &payloads)
                })
                .count(),
            side,
            read_errors,
        )?;
        for entry in &listing.entries {
            let text = if validator_content_name(side, &entry.name) {
                read_validator_content(
                    source,
                    project,
                    package,
                    &entry.name,
                    pin,
                    content_bytes,
                    read_errors,
                )?
            } else {
                String::new()
            };
            if byte_read_wanted(side, &entry.name, &payloads) {
                let (cap, budget, limit) = if is_signed_payload(&entry.name, &payloads) {
                    (
                        MAX_SIGNED_PAYLOAD_BYTES as usize,
                        &mut *payload_bytes,
                        MAX_SIGNED_PAYLOAD_BYTES,
                    )
                } else {
                    (
                        MAX_VALIDATOR_FILE_BYTES,
                        &mut *content_bytes,
                        MAX_VALIDATOR_CONTENT_BYTES,
                    )
                };
                let bytes = read_validator_byte_file(
                    source,
                    project,
                    package,
                    &entry.name,
                    pin,
                    cap,
                    budget,
                    limit,
                    read_errors,
                )?;
                byte_files.push((entry.name.clone(), bytes));
            }
            files.push((entry.name.clone(), text));
        }
    }
    // The `_service` and `baselibs.conf` text already read
    // rides as bytes for the registry rules that judge
    // them (rust-service, baselibs): without bytes those
    // rules report skipped, and a skip the grading reads
    // unknown must name a real unread file, not a read one
    // whose bytes never reached the view. Every copy rides
    // under its raw name; differing duplicate copies drop
    // below, so no copy's references are claimed while
    // which copy is effective is unjudged.
    if side == "source" {
        for (name, text) in &files {
            if name == "_service" || plain_name(name) == "baselibs.conf" {
                byte_files.push((name.clone(), text.clone().into_bytes()));
            }
        }
    }
    // Duplicate byte-judged copies under one plain name
    // collapse to one effective file: differing copies
    // carry no bytes into the view, so the byte rule
    // reports skipped and the grading reads unknown,
    // never clean over two distinct entry names each
    // judging valid alone. Identical copies keep their
    // bytes and judge once per entry name.
    drop_differing_duplicate_byte_files(&mut byte_files);
    Ok(effective_read(files, byte_files))
}

/// Remove every byte-judged copy whose plain name carries
/// differing bytes across its copies (plain beside
/// generated, or two generated copies): which copy is
/// effective is ambiguous, so none is evidence. The view
/// still names every entry, so the byte validator
/// reports each one skipped.
pub(crate) fn drop_differing_duplicate_byte_files(byte_files: &mut Vec<(String, Vec<u8>)>) {
    let plain = |name: &str| plain_name(name).to_string();
    let mut groups: std::collections::BTreeMap<String, Vec<usize>> =
        std::collections::BTreeMap::new();
    for (index, (name, _bytes)) in byte_files.iter().enumerate() {
        groups.entry(plain(name)).or_default().push(index);
    }
    let differing: std::collections::BTreeSet<String> = groups
        .into_iter()
        .filter(|(_plain, copies)| {
            copies.len() > 1
                && copies
                    .iter()
                    .any(|copy| byte_files[*copy].1 != byte_files[copies[0]].1)
        })
        .map(|(plain, _copies)| plain)
        .collect();
    if !differing.is_empty() {
        byte_files.retain(|(name, _bytes)| !differing.contains(&plain(name)));
    }
}

/// The panic payload as text, when the payload carries one:
/// a panic payload is a `String` or a `&str` by convention, and
/// anything else has no message to keep.
pub(crate) fn panic_payload_message(payload: &Box<dyn std::any::Any + Send>) -> String {
    if let Some(message) = payload.downcast_ref::<&str>() {
        (*message).to_string()
    } else if let Some(message) = payload.downcast_ref::<String>() {
        message.clone()
    } else {
        "unknown panic".to_string()
    }
}

/// Whether a registry version-downgrade error message
/// names exactly an authorized spec and EVR pair:
/// the suppression matches the whole message the
/// registry writes for that spec, so an unrelated
/// sibling's error — another spec, or the same spec at
/// another EVR pair — is preserved.
pub(crate) fn registry_downgrade_error_authorized(
    message: &str,
    authorized_specs: &[crate::downgrade_policy::DowngradeSpec],
) -> bool {
    // Both spellings of a zero epoch match, as in the
    // filing waiver matcher: the authorized pair carries
    // the validator's spelling, and a finding rendering
    // the other spelling of the same pair is still its
    // own.
    let variants = |evr: &str| {
        if evr.contains(':') {
            vec![evr.to_string()]
        } else {
            vec![evr.to_string(), format!("0:{evr}")]
        }
    };
    authorized_specs.iter().any(|spec| {
        variants(&spec.filed_evr).iter().any(|filed| {
            variants(&spec.target_evr).iter().any(|target| {
                message
                    == format!(
                        "{}: filed EVR {filed} is older than {target} in the target — a downgrade",
                        spec.file
                    )
            })
        })
    })
}

/// The source-policy judge under the same unwind guard as
/// the registry and downgrade checks: a parser panic over
/// the submitted files is contained to this review and
/// reads unknown with the panic named, never a daemon
/// crash. Both policy evaluations (the spec-less branch
/// and the one beside the registry) run through here.
pub(crate) fn guarded_source_policy(
    target_package: Option<&str>,
    names: &std::collections::BTreeSet<String>,
    contents: &std::collections::BTreeMap<String, String>,
) -> Result<crate::source_policy::SourcePolicyVerdict, String> {
    crate::source_policy::judge_source_policy_guarded(
        target_package,
        crate::source_policy::ListingKind::Obs,
        names,
        contents,
    )
    .map_err(|message| format!("validator: source-policy run panicked: {message}"))
}

/// Whether a registry skip line names a rule the run could
/// not judge, as the daemon leg reads it: a patches-applied,
/// spec-shape, byte-content, stale-changes, baselibs,
/// forbidden-%files, rust-service, or name-target skip is
/// unknown on both paths, never clean beside the rules
/// that did run. Other recorded skips (an authorized
/// downgrade, a first submission) are decisions, not
/// unjudged evidence.
pub(crate) fn unjudged_validator_skip(skip: &str) -> bool {
    [
        "patches-applied",
        "spec-shape",
        "byte-content",
        "stale-changes",
        "baselibs",
        "forbidden-files-paths",
        "rust-service",
        "name-target",
    ]
    .iter()
    .any(|rule| skip.contains(rule))
}

/// One view's signing state for the delta guard: plain
/// names, with keyring bytes from the view's byte files. A
/// keyring whose bytes the view does not carry (dropped
/// differing duplicates) leaves the identity comparison
/// unknown, never assumed unchanged.
pub(crate) fn signing_state_of(view: &EffectivePackage) -> SigningState {
    let names = view.names();
    // Index plain -> view name once: a scan from the start
    // per distinct keyring is quadratic over a listing with
    // many keyrings. Duplicate plain names keep the first
    // entry; differing duplicate byte copies were dropped
    // before the view was built, so the indexed copy's
    // bytes are the identical copies' bytes or no bytes.
    let mut by_plain: std::collections::HashMap<&str, &str> =
        std::collections::HashMap::with_capacity(names.len());
    for name in &names {
        by_plain.entry(plain_name(name)).or_insert(name);
    }
    SigningState::from_names(names.iter().map(|name| plain_name(name)), |plain| {
        by_plain
            .get(plain)
            .and_then(|name| view.file_bytes(name))
            .map(<[u8]>::to_vec)
    })
}

/// Record a signing delta's unjudged comparisons in the
/// signal's skipped lines, beside the policy skips: an
/// error verdict dominates the status, and
/// `from_findings_and_unknowns` keeps unknowns only in the
/// reason of a non-error verdict, so without this mirror a
/// proven refusal would silently drop the unjudged signing
/// evidence beside it. Shared by the spec-less and spec
/// paths so neither loses it.
pub(crate) fn record_signing_unknowns(
    skipped: &mut Vec<String>,
    signing_delta: &crate::signing_delta::SigningDelta,
) {
    skipped.extend(
        signing_delta
            .unknowns
            .iter()
            .map(|unknown| format!("skipped: signing-delta: {unknown}")),
    );
}

/// The validator signal for a single-submit OBS request: the
/// registry run over the submission's file sets, read from OBS
/// at the reviewed rev (source) and current rev (target). The
/// fetch fails closed: a fetch failure or a panicking run is
/// `unknown` with a named reason (and a `read_errors` entry,
/// so the failed-read rule escalates the record); a missing
/// source package or an unresolvable link is `unknown` with a
/// reason and no read error — a fact about the submission, not
/// a failed read. A missing target is a first submission: the
/// run proceeds with base `None` and the skipped rules
/// recorded. The run never trusts a worker attestation: the
/// file sets come from OBS, not from any completion claim.
/// An unknown outcome keeps the stamps already read — the
/// source stamp once its listing was read, the target stamp
/// once its listing was read — as provenance. The listings are
/// read once by the caller (`read_signals`) and passed down,
/// so the run grades the same listings the stamp capture held.
/// A side whose pin is missing — no srcmd5 and, for the
/// source, no source rev — fails closed to unknown instead of
/// reading at latest. The validator content reads for this
/// submission share one 16 MiB total budget across both
/// sides, counted on the text actually read.
pub(crate) fn read_validator_signal(
    source: &dyn PullRequestSource,
    request: &Request,
    source_listing: &Result<DirectoryListing, GeectlError>,
    target_listing: &Result<DirectoryListing, GeectlError>,
    downgrade_overrides: &[DowngradeOverride],
    read_errors: &mut Vec<String>,
) -> ValidatorSignal {
    let [action] = request.actions.as_slice() else {
        return ValidatorSignal::unknown(Some(NO_SINGLE_SUBMIT.to_string()));
    };
    let RequestAction::Submit {
        source_project,
        source_package,
        source_rev,
        target_project,
        target_package,
        ..
    } = action
    else {
        return ValidatorSignal::unknown(Some(NO_SINGLE_SUBMIT.to_string()));
    };
    let Some(target_project) = target_project else {
        return ValidatorSignal::unknown(Some(NO_TARGET_PROJECT.to_string()));
    };
    // A target without a package takes the source package, as
    // the skill does: the target defaults to the source package.
    let target_package = target_package.as_deref().unwrap_or(source_package.as_str());
    let source_listing = match source_listing {
        Ok(listing) => listing,
        Err(e) if e.kind() == ErrorKind::NotFound => {
            return ValidatorSignal::unknown(Some(format!(
                "validator: source package {source_project}/{source_package} not found"
            )));
        }
        Err(e) => {
            read_errors.push(format!("validator: source listing: {e}"));
            return ValidatorSignal::unknown(Some(format!(
                "validator: source listing read failed: {e}"
            )));
        }
    };
    let source_srcmd5 = source_listing.srcmd5.clone();
    // Downloads pin to the listing's srcmd5 — the expanded
    // revision the entries belong to — so a content read sees
    // exactly the files listed, never a newer revision that
    // landed between the listing and the download. A listing
    // without one falls back to the request's source rev; with
    // neither, there is no pin at all, and the run fails closed
    // to unknown instead of grading latest.
    let Some(source_pin) = source_srcmd5.as_deref().or(source_rev.as_deref()) else {
        return ValidatorSignal::unknown_with_stamps(
            Some(
                "validator: source listing carries no srcmd5 and the submit action names no source rev; refusing to read at latest"
                    .to_string(),
            ),
            source_srcmd5.clone(),
            None,
        );
    };
    // The validator content bytes read for this submission,
    // shared across the source and target effective packages:
    // the total-bytes budget bounds the per-refresh allocation
    // across both sides, where the per-side file-count cap
    // bounds only the reads.
    let mut validator_content_bytes = 0u64;
    let mut validator_payload_bytes = 0u64;
    let EffectiveRead {
        view: source_view,
        raw_files: source_raw_files,
    } = match read_effective_package(
        source,
        source_project,
        source_package,
        source_listing,
        Some(source_pin),
        "source",
        read_errors,
        &mut validator_content_bytes,
        &mut validator_payload_bytes,
    ) {
        Ok(view) => view,
        Err(reason) => {
            return ValidatorSignal::unknown_with_stamps(Some(reason), source_srcmd5.clone(), None);
        }
    };
    if !source_view.has_spec() {
        // The registry run skips a spec-less package, and the
        // skip is recorded so a clean pass never hides a check
        // that never ran. The source policy still judges: a
        // kiwi/Dockerfile/mkosi submission with a server-side
        // service mode or a stray generated file is a finding,
        // never clean-with-skip.
        let policy = match guarded_source_policy(
            Some(target_package),
            &source_raw_files
                .iter()
                .map(|(name, _)| name.clone())
                .collect(),
            &source_raw_files
                .iter()
                .cloned()
                .collect::<std::collections::BTreeMap<_, _>>(),
        ) {
            Ok(policy) => policy,
            Err(reason) => {
                read_errors.push(reason.clone());
                return ValidatorSignal::unknown_with_stamps(Some(reason), source_srcmd5, None);
            }
        };
        // Byte rules judge spec-less too, as in the daemon
        // leg: an empty patch/zip/signature in a spec-less
        // submission is a finding, never clean-with-skip.
        // The view carries the byte files read above; a
        // failed byte read already returned unknown.
        // The baselibs and name-target registry rules judge
        // spec-less too: a baselibs.conf reference beside no
        // spec is unjudged (no built set), never clean, and
        // a generated stem spec the view names plain judges
        // its Name against the target. The name-target rule
        // is silent over a truly spec-less view.
        let ctx = ValidationCtx {
            target_package: Some(target_package),
            ..ValidationCtx::default()
        };
        let byte_run = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let remainder: [&dyn SourceValidator; 3] = [
                &ByteContentValidator,
                &BaselibsValidator,
                &NameTargetValidator,
            ];
            (
                remainder
                    .iter()
                    .flat_map(|validator| validator.validate(&source_view, None, ctx))
                    .collect::<Vec<_>>(),
                remainder
                    .iter()
                    .flat_map(|validator| validator.skipped(&source_view, None, ctx))
                    .collect::<Vec<_>>(),
            )
        }));
        let (byte_findings, byte_skipped) = match byte_run {
            Ok(pair) => pair,
            Err(payload) => {
                let reason = format!(
                    "validator: byte-content run panicked: {}",
                    panic_payload_message(&payload)
                );
                read_errors.push(reason.clone());
                return ValidatorSignal::unknown_with_stamps(Some(reason), source_srcmd5, None);
            }
        };
        let mut findings: Vec<ValidatorFinding> = policy
            .findings
            .iter()
            .map(|finding| ValidatorFinding {
                rule: finding.rule.to_string(),
                severity: "error".to_string(),
                message: finding.message.clone(),
            })
            .chain(policy.warnings.iter().map(|finding| ValidatorFinding {
                rule: finding.rule.to_string(),
                severity: "warning".to_string(),
                message: finding.message.clone(),
            }))
            .collect();
        findings.extend(byte_findings.into_iter().map(|finding| ValidatorFinding {
            rule: finding.rule.to_string(),
            severity: finding.severity.as_str().to_string(),
            message: finding.message,
        }));
        // The signing delta guard beside the byte rules: a
        // dropped keyring/signature refuses even spec-less.
        // The target side is not read on this path, so the
        // previous state is its listing names alone — dropped
        // signing is proven by names, keyring identity reads
        // unknown below rather than assumed unchanged. A
        // linked target's plain listing names `_link` plus
        // local overrides only and the expanded tree's signing
        // names are absent from it, so a linked or
        // link-broken target is unread, as the spec path's
        // expanded target read proves its state. A missing
        // target is a first submission (proven-empty); an
        // unreadable one is no comparison.
        let previous_signing = match target_listing {
            Ok(listing) if listing_is_link(listing) => None,
            Ok(listing) => Some(SigningState::from_names(
                listing.entries.iter().map(|entry| {
                    crate::validate::generated_plain_name(&entry.name)
                        .unwrap_or(entry.name.as_str())
                }),
                |_| None,
            )),
            Err(e) if e.kind() == ErrorKind::NotFound => Some(SigningState::empty()),
            Err(_) => None,
        };
        let signing_delta = judge_signing_delta(
            previous_signing.as_ref(),
            Some(&signing_state_of(&source_view)),
        );
        findings.extend(
            signing_delta
                .findings
                .iter()
                .map(|(rule, message)| ValidatorFinding {
                    rule: rule.to_string(),
                    severity: "error".to_string(),
                    message: message.clone(),
                }),
        );
        let mut skipped = vec![format!(
            "skipped: source-vs-base validators: no .spec file in {source_project}/{source_package}"
        )];
        skipped.extend(
            policy
                .unknowns
                .iter()
                .map(|unknown| format!("skipped: source-policy: {unknown}")),
        );
        skipped.extend(byte_skipped);
        record_signing_unknowns(&mut skipped, &signing_delta);
        let mut unknowns = policy.unknowns.clone();
        unknowns.extend(signing_delta.unknowns.iter().cloned());
        unknowns.extend(
            skipped
                .iter()
                .filter(|skip| unjudged_validator_skip(skip))
                .cloned(),
        );
        // A policy rule the evidence cannot judge is
        // unknown, never clean-with-skip: the recorded skip
        // lines name it, and the status preserves it unless
        // a definite policy error already refuses.
        return ValidatorSignal::from_findings_and_unknowns(
            findings,
            skipped,
            &unknowns,
            source_srcmd5,
            None,
        );
    }
    let target_listing = match target_listing {
        Ok(listing) => Some(listing),
        Err(e) if e.kind() == ErrorKind::NotFound => None,
        Err(e) => {
            read_errors.push(format!("validator: target listing: {e}"));
            return ValidatorSignal::unknown_with_stamps(
                Some(format!("validator: target listing read failed: {e}")),
                source_srcmd5.clone(),
                None,
            );
        }
    };
    let (target_view, target_srcmd5) = match target_listing {
        Some(listing) => {
            let srcmd5 = listing.srcmd5.clone();
            // The target reads at the listing's srcmd5 — the
            // revision the entries belong to. A listing without
            // one pins nothing, so the run fails closed to
            // unknown instead of grading latest.
            let Some(pin) = srcmd5.as_deref() else {
                return ValidatorSignal::unknown_with_stamps(
                    Some(
                        "validator: target listing carries no srcmd5; refusing to read at latest"
                            .to_string(),
                    ),
                    source_srcmd5.clone(),
                    srcmd5,
                );
            };
            match read_effective_package(
                source,
                target_project,
                target_package,
                listing,
                Some(pin),
                "target",
                read_errors,
                &mut validator_content_bytes,
                &mut validator_payload_bytes,
            ) {
                Ok(read) => (Some(read.view), srcmd5),
                Err(reason) => {
                    return ValidatorSignal::unknown_with_stamps(
                        Some(reason),
                        source_srcmd5.clone(),
                        srcmd5,
                    );
                }
            }
        }
        None => (None, None),
    };
    let registry = ValidatorRegistry::new();
    let ctx = ValidationCtx {
        target_kind: Some(target_kind_for(target_project)),
        target_package: Some(target_package),
        downloader: None,
        committed: None,
        ..ValidationCtx::default()
    };
    // Validators are pure over small inputs, but a panic must
    // not kill the daemon run: signal-read failures are per-record
    // and the run continues. The registry's version-downgrade
    // validator judges the full EVR on every target kind, so
    // its downgrade and unjudgeable error findings are the
    // downgrade leg here — the grading fails closed for a
    // human, never clean over an EVR nobody judged. The
    // consumer policy over the same judgement applies the
    // recorded intentional-downgrade decisions in the same
    // guarded run.
    let run = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let mut findings = registry.run(&source_view, target_view.as_ref(), ctx);
        let mut skipped: Vec<String> = registry.skipped(&source_view, target_view.as_ref(), ctx);
        // The `_service` bytes ride the view for the
        // stale-changes validator's defined-service read
        // and the registry rust-service rule over the same
        // bytes: both are adopted in review grading, and
        // a rust skip reads unknown beside the findings.
        let downgrade = judge_downgrade(
            source_view.files(),
            target_view.as_ref().map(|view| view.files()),
            Some(target_package),
            Some(target_project),
            downgrade_overrides,
        );
        // A downgrade the operator authorized by recorded
        // override is a recorded skip naming the decision,
        // never an error and never silent: the registry's own
        // downgrade error for that exact spec and EVR pair is
        // dropped with it, since the recorded decision covers
        // the downgrade and keeping the error would refuse
        // what the operator decided. An unrelated sibling's
        // error is preserved.
        for allowed in &downgrade.allowed {
            skipped.push(format!("skipped: version-downgrade: {allowed}"));
        }
        findings.retain(|finding| {
            !(finding.rule == "version-downgrade"
                && finding.severity == geectl::validators::Severity::Error
                && registry_downgrade_error_authorized(
                    &finding.message,
                    &downgrade.authorized_specs,
                ))
        });
        // An unauthorized downgrade surfaces with the
        // recorded-override hint the registry's bare refusal lacks:
        // its registry error is replaced by the policy
        // rendering of the same downgrade, never counted
        // twice. The registry's unjudgeable comparisons stay
        // as its own error findings beside it.
        findings.retain(|finding| {
            !(finding.rule == "version-downgrade"
                && finding.severity == geectl::validators::Severity::Error
                && registry_downgrade_error_authorized(
                    &finding.message,
                    &downgrade.unauthorized_specs,
                ))
        });
        for message in downgrade.downgrades {
            findings.push(geectl::validators::Finding::error(
                "version-downgrade",
                message,
            ));
        }
        // A comparison that never ran against a present
        // target (a spec-less or disjoint side) is unjudged,
        // never clean over the registry's recorded skip: it
        // surfaces as the same error finding an unjudgeable
        // comparison does. No target at all is the recorded
        // first-submission skip and stays a skip.
        if target_view.is_some()
            && let Some(skipped) = &downgrade.skipped
        {
            findings.push(geectl::validators::Finding::error(
                "version-downgrade",
                skipped.clone(),
            ));
        }
        (findings, skipped)
    }));
    let (mut findings, skipped) = match run {
        Ok(pair) => pair,
        Err(payload) => {
            let reason = format!(
                "validator: registry run panicked: {}",
                panic_payload_message(&payload)
            );
            read_errors.push(reason.clone());
            return ValidatorSignal::unknown_with_stamps(
                Some(reason),
                source_srcmd5.clone(),
                target_srcmd5.clone(),
            );
        }
    };
    // The source-policy judge beside the registry: the
    // validator's `_service` mode/stray judgement folded in,
    // over the raw listing files (the validator view
    // names generated output plain, which would hide the
    // generated entries from the stray rule; the registry arm
    // therefore runs with no service policy and records its
    // skip, the policy judge being the arm that judged the
    // raw listing). The registry's
    // byte-content rules judge the source view's byte files
    // read above; a byte read that failed already returned
    // unknown, and a byte-content skip (corrupt zip,
    // unclassified armor) folds into the unknowns below,
    // so no clean signal rides unjudged byte rules.
    // Its findings are
    // errors; a rule the view cannot judge is unknown with
    // the reason recorded, never clean-with-skip and never a
    // silent pass. The URL enforce comparison stays
    // the registry's recorded no-downloader skip here: review
    // grading fetches nothing, and the gate and filing legs
    // judge the download.
    let policy = match guarded_source_policy(
        Some(target_package),
        &source_raw_files
            .iter()
            .map(|(name, _)| name.clone())
            .collect(),
        &source_raw_files
            .iter()
            .cloned()
            .collect::<std::collections::BTreeMap<_, _>>(),
    ) {
        Ok(policy) => policy,
        Err(reason) => {
            read_errors.push(reason.clone());
            return ValidatorSignal::unknown_with_stamps(
                Some(reason),
                source_srcmd5.clone(),
                target_srcmd5.clone(),
            );
        }
    };
    // A duplicate plain name with differing copies is
    // unjudged: remainder findings claimed from one copy
    // (the rust rule scans every copy) wait beside the
    // duplicate unknown instead of proving an error.
    if policy
        .unknowns
        .iter()
        .any(|unknown| unknown.contains("duplicate entries carry the plain name"))
    {
        findings.retain(|finding| {
            !matches!(
                finding.rule,
                "name-target-mismatch"
                    | "files-forbidden-path"
                    | "rust-cargo-vendor-update"
                    | "rust-service-missing"
                    | "rust-service-unparsable"
                    | "baselibs-stale-package"
                    | "stale-changes-file"
            )
        });
    }
    let mut skipped = skipped;
    skipped.extend(
        policy
            .unknowns
            .iter()
            .map(|reason| format!("skipped: source-policy: {reason}")),
    );
    // The status derivation is the partition — errors dominate
    // warnings, warnings dominate clean — performed by
    // `from_findings_and_unknowns`, which additionally
    // preserves a policy unknown over clean/warnings while a
    // definite error still dominates; the findings stay in
    // registry order for the `rules` list, so no separate
    // partition call reorders them. The policy findings
    // follow the registry's.
    // Unjudged-rule skips are unknowns on the spec path
    // too, as in the daemon leg and the spec-less branch:
    // a macro patch number, an unjudgeable spec shape, or
    // a corrupt/duplicate zip is unjudged, never
    // clean/warnings.
    // The signing delta guard beside the registry: dropped
    // keyring/signature or changed keyring material against
    // the target refuses for human analysis — verification
    // of the source alone passes a dropped keyring
    // vacuously. No target view is a first submission:
    // signing added against the proven-empty previous state
    // is accepted, judged by verification itself.
    let previous_signing = target_view
        .as_ref()
        .map(signing_state_of)
        .unwrap_or_else(SigningState::empty);
    let signing_delta = judge_signing_delta(
        Some(&previous_signing),
        Some(&signing_state_of(&source_view)),
    );
    findings.extend(
        signing_delta
            .findings
            .iter()
            .map(|(rule, message)| geectl::validators::Finding::error(rule, message.clone())),
    );
    record_signing_unknowns(&mut skipped, &signing_delta);
    let mut policy_unknowns = policy.unknowns.clone();
    policy_unknowns.extend(signing_delta.unknowns.iter().cloned());
    policy_unknowns.extend(
        skipped
            .iter()
            .filter(|skip| unjudged_validator_skip(skip))
            .cloned(),
    );
    ValidatorSignal::from_findings_and_unknowns(
        findings
            .into_iter()
            .map(|finding| ValidatorFinding {
                rule: finding.rule.to_string(),
                severity: finding.severity.as_str().to_string(),
                message: finding.message,
            })
            .chain(policy.findings.into_iter().map(|finding| ValidatorFinding {
                rule: finding.rule.to_string(),
                severity: "error".to_string(),
                message: finding.message,
            }))
            .chain(policy.warnings.into_iter().map(|finding| ValidatorFinding {
                rule: finding.rule.to_string(),
                severity: "warning".to_string(),
                message: finding.message,
            }))
            .collect(),
        skipped,
        &policy_unknowns,
        source_srcmd5,
        target_srcmd5,
    )
}
