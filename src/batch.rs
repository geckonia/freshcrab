//! Batched (coordinated-release) updates: the grouping pass, the
//! batch record, and the batch operation shapes (see
//! `docs/batched-updates.md`).
//!
//! A set of pending entries becomes a batch only when every hard
//! signal holds: routine kind, Factory target, one devel project,
//! one factory-to-upstream version pair, and at least the
//! configured minimum size. Member entries stay in the queue and
//! carry the batch id; the batch record carries the
//! operation-level state. Grouping is reversible until dispatch:
//! `Queue::regroup_batches` re-runs the pass each cycle, so a
//! member that leaves eligibility leaves the batch and a batch
//! below the minimum dissolves back to solo entries. A devel
//! lookup that fails is unknown, never known-none: an unknown
//! member keeps its standing batch whole (see
//! [`DevelResolution`]), so a flaky OBS read cannot dissolve a
//! coordinated release into solo dispatch.

use crate::queue::{HandoffRecord, ItemLock, PendingFiling, QueueEntry, SpawnRecord, UpdateKind};
use crate::target::Target;
use crate::worker::OcrVerdict;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};

/// The minimum batch size a coordinated release is expected to
/// configure (`batch_min_size`) and the config default: below
/// it, solo submissions are cheaper than batch machinery and a
/// shared version pair is not yet evidence. 0 disables grouping;
/// a lab proving the route lowers the minimum in its own
/// config.
pub const RECOMMENDED_MIN_SIZE: u32 = 8;

/// One batched coordinated release: the operation-level record
/// beside the member entries. Members are package names; each
/// member's from-to versions are read from its entry, never
/// duplicated here. The fields mirroring entry state (lock,
/// attempts, intent, pending filing, SR id, handoff, spawn,
/// verdict) are the batch's own for the duration: the batch is
/// assigned, retried and filed as one item, and member locks and
/// attempts do not move while batched.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BatchRecord {
    /// Deterministic id from the release key plus a hash of the
    /// sorted member set: re-grouping the same set re-derives the
    /// same batch, a changed set is a different batch.
    pub id: String,
    /// The devel project the one submission targets.
    pub devel_project: String,
    /// The factory version every member moves from.
    pub factory_version: String,
    /// The upstream version every member moves to.
    pub upstream_version: String,
    /// The distribution the batch is for. Factory only: a Leap
    /// maintenance incident has no devel project and no SR, so
    /// Leap entries never batch.
    #[serde(default)]
    pub target: Target,
    /// The member package names, sorted.
    pub members: Vec<String>,
    /// An upstream release identity (name or date) corroborating
    /// the release key, when a collector supplies one. Grouping
    /// never depends on it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub release_identity: Option<String>,
    /// `pending` until dispatch takes the batch; the entry
    /// status spellings (`in_progress`, `done`, `blocked`,
    /// `escalated`) apply to the batch as one item.
    pub status: String,
    /// The batch assignment lock. Member locks stay empty while
    /// batched.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lock: Option<ItemLock>,
    /// How many times the batch was assigned. Member attempts do
    /// not move while batched.
    #[serde(default)]
    pub attempts: u32,
    /// The mutating action recorded before the filing POST: the
    /// batch files once, so one possibly-landed write to guard.
    /// Members carry no intent while batched.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action_intent: Option<String>,
    /// The one pending filing: every member's branch package as
    /// a source package against the shared devel project.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending_filing: Option<PendingFiling>,
    /// The filed SR id, mirrored onto every member when the
    /// submission lands, so the daily-cap counter deduplicates
    /// it to one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sr_id: Option<String>,
    /// When the SR was filed (epoch seconds, like the entry's).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub filed_at: Option<String>,
    /// The branch subproject holding the whole batch, resolved
    /// once and stored so collect re-resolves to the same
    /// subproject.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub branch_project: Option<String>,
    /// The handoff record a stopped batch run left, naming the
    /// blocking member and step.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub handoff: Option<HandoffRecord>,
    /// The live-executor spawn record for the batch run.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub spawn_record: Option<SpawnRecord>,
    /// The one OCR verdict over the combined diff, bound to
    /// `batch_stamp`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ocr_verdict: Option<OcrVerdict>,
    /// The batch stamp: a hash of the member gate stamps the
    /// verdict judged. A tree move in any member clears it with
    /// the verdict.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub batch_stamp: Option<String>,
    /// Proven member filings accumulated while the batch drives:
    /// one per member whose own gate stamp and verdict proved
    /// its tree. The batch pending filing is built from these
    /// when every member is proven (or a human approved filing
    /// the proven subset); members carry no pending filing of
    /// their own while batched.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub member_filings: Vec<BatchMemberFiling>,
    /// Per-package outcome list of the latest batch run: which
    /// members are proven, which failed, and at what step.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub member_outcomes: Vec<BatchMemberOutcome>,
    /// Testing-mode hold mark for the batch filing, like the
    /// entry mark: a batch recorded in a testing run stays held
    /// for human review even when the daemon later runs live.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub testing: bool,
    /// Why the batch escalated to a human, naming the release,
    /// the member count and the blocking member. None while the
    /// batch drives or waits.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub escalation_reason: Option<String>,
    /// The member blocking the batch, when one member is the
    /// reason it holds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blocking_member: Option<String>,
    /// A human approved filing the proven subset while a member
    /// blocks (the partial-filing decide action). Never set
    /// automatically.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub partial_approved: bool,
    /// The last human batch decision (`hold`, `retry`,
    /// `file-partial`, `approve-testing`) and who recorded it:
    /// partial filing and testing approval are human decide
    /// actions, never automatic.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decision: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decided_by: Option<String>,
    /// The batch stamp a human approved in testing mode: the
    /// approval binds exactly that stamp, so any member tree
    /// move re-holds the batch for review.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub testing_approved_stamp: Option<String>,
    pub created_at: String,
    pub updated_at: String,
}

impl BatchRecord {
    /// The release key as one line for logs and escalations:
    /// devel project and the version move.
    pub fn release_key(&self) -> String {
        format!(
            "{} {} -> {}",
            self.devel_project, self.factory_version, self.upstream_version
        )
    }

    /// Whether grouping may still dissolve or re-form this
    /// batch: pending and unlocked. A dispatched batch is
    /// operation state, never regrouped under its run.
    pub fn regroupable(&self) -> bool {
        self.status == "pending"
            && self.lock.is_none()
            && self.pending_filing.is_none()
            && self.member_filings.is_empty()
            && self.escalation_reason.is_none()
    }

    /// Whether `package` already proved its tree in this batch.
    pub fn member_proven(&self, package: &str) -> bool {
        self.member_filings.iter().any(|f| f.package == package)
    }

    /// The escalation line for this batch: release key, member
    /// count, and the blocking member where there is one, so
    /// triage never has to reconstruct the set.
    pub fn escalation_line(&self, cause: &str, blocking: Option<&str>) -> String {
        match blocking {
            Some(member) => format!(
                "batch {} ({} members) blocked by {member}: {cause}",
                self.release_key(),
                self.members.len()
            ),
            None => format!(
                "batch {} ({} members): {cause}",
                self.release_key(),
                self.members.len()
            ),
        }
    }
}

/// One proven member's filing parts, held on the batch until
/// the one batch filing is built from every member's parts.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BatchMemberFiling {
    /// The member package (the queue entry name).
    pub package: String,
    /// The member's own filing: its branch package as the one
    /// source package, its gate-stamp tree and checked pin.
    pub filing: PendingFiling,
}

/// One member's outcome in a batch run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BatchMemberOutcome {
    pub package: String,
    /// `proven`, `started`, `failed`, `blocked` or `pending`.
    pub state: String,
    /// The step the member reached or failed at.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub step: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub detail: String,
}

/// The batch stamp: a hash of the member gate-stamp trees, in
/// member order. The combined OCR verdict binds to it; a tree
/// move in any member changes it, so the verdict and the batch
/// filing built on it no longer prove the batch.
pub fn batch_stamp(member_trees: &[(String, String)]) -> String {
    let mut sorted: Vec<&(String, String)> = member_trees.iter().collect();
    sorted.sort();
    let mut hasher = Sha256::new();
    for (package, tree) in sorted {
        hasher.update(package.as_bytes());
        hasher.update([0]);
        hasher.update(tree.as_bytes());
        hasher.update([0]);
    }
    let digest = hasher.finalize();
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

/// The release segment of the batch branch subproject
/// (`home:<login>:branches:<segment>`): the sanitised release
/// key, capped like the per-submission segment. The devel
/// project tail names the release (`KDE:Gear` -> `gear`), so
/// the segment reads as the release, not the project path.
pub fn release_segment(devel_project: &str, upstream_version: &str) -> String {
    let raw = format!("{devel_project}-{upstream_version}").to_lowercase();
    let mut segment: String = raw
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-' | '+') {
                c
            } else {
                '-'
            }
        })
        .collect();
    segment = segment
        .trim_matches(['-', '.', '_', '+'])
        .chars()
        .take(64)
        .collect();
    segment = segment.trim_end_matches(['-', '.', '_', '+']).to_string();
    if segment.is_empty() {
        segment = "release".to_string();
    }
    segment
}

/// The one SR description every batch action carries: the
/// coordinated release headline plus the filed members and
/// their version move, bounded to the request text caps (a
/// headline under 160 chars, list lines under 100, under 1000
/// in all): a large release lists as many members as fit and
/// counts the rest, never overflowing into a refused filing.
pub fn batch_description(batch: &BatchRecord, filed: &[String]) -> String {
    let mut headline = format!(
        "Coordinated release: {} {} -> {} ({} packages)",
        batch.devel_project,
        batch.factory_version,
        batch.upstream_version,
        filed.len()
    );
    if headline.chars().count() > 160 {
        headline = format!(
            "Coordinated release update {} -> {} ({} packages)",
            batch.factory_version,
            batch.upstream_version,
            filed.len()
        );
    }
    let mut description = headline;
    let mut listed = 0usize;
    for member in filed {
        let mut line = format!(
            "- {member} {} -> {}",
            batch.factory_version, batch.upstream_version
        );
        if line.chars().count() > 100 {
            line = format!("- {member}");
        }
        if line.chars().count() > 100 {
            continue;
        }
        // Reserve room for a possible "+N more" line.
        if description.chars().count() + 1 + line.chars().count() > 960 {
            break;
        }
        description.push('\n');
        description.push_str(&line);
        listed += 1;
    }
    if listed < filed.len() {
        description.push_str(&format!("\n- +{} more packages", filed.len() - listed));
    }
    description
}

/// Classify one member failure for the batch failure rules:
/// an OCR-review stop is scoped to the named member, an
/// LLM-kind handoff (the backend stopped mid-item) is
/// transient and retries, and everything else — a human
/// handoff, a deterministic check, an unknown escalation —
/// is deterministic and goes through the split/hold decision.
/// Unknown shapes fail closed as deterministic: they hold or
/// split on proven dependency evidence, never retry forever.
pub fn classify_failure(
    handoff: Option<&crate::queue::HandoffRecord>,
    reason: &str,
) -> BatchFailureClass {
    if handoff.is_some_and(|h| h.step == "ocr-review")
        || reason.contains("OCR NO-GO")
        || reason.contains("OCR verdict")
    {
        return BatchFailureClass::OcrNoGo;
    }
    if handoff.is_some_and(|h| h.kind == crate::queue::HandoffKind::Llm) {
        return BatchFailureClass::Transient;
    }
    BatchFailureClass::Deterministic
}

/// Members in dependency order — libraries before their
/// consumers — from the build-dependency graph (`deps` maps a
/// member to the members it build-requires). Members in a
/// dependency cycle keep sorted order after the acyclic prefix:
/// a coordinated release with a build cycle still drives, in a
/// deterministic order, instead of refusing.
pub fn dependency_order(
    members: &[String],
    deps: &BTreeMap<String, BTreeSet<String>>,
) -> Vec<String> {
    let member_set: BTreeSet<&str> = members.iter().map(String::as_str).collect();
    let mut remaining: BTreeSet<String> = members.iter().cloned().collect();
    let mut ordered: Vec<String> = Vec::new();
    loop {
        let ready: Vec<String> = remaining
            .iter()
            .filter(|member| {
                deps.get(*member).is_none_or(|requires| {
                    requires.iter().all(|dep| {
                        !member_set.contains(dep.as_str())
                            || dep == *member
                            || ordered.contains(dep)
                    })
                })
            })
            .cloned()
            .collect();
        if ready.is_empty() {
            break;
        }
        for member in ready {
            remaining.remove(&member);
            ordered.push(member);
        }
    }
    ordered.extend(remaining);
    ordered
}

/// The members that build-require `blocking`, from the same
/// graph `dependency_order` reads.
pub fn dependents_of(blocking: &str, deps: &BTreeMap<String, BTreeSet<String>>) -> Vec<String> {
    deps.iter()
        .filter(|(member, requires)| member.as_str() != blocking && requires.contains(blocking))
        .map(|(member, _)| member.clone())
        .collect()
}

/// Why a batch member stopped, by the handling it gets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BatchFailureClass {
    /// Infrastructure, network or an LLM-kind handoff: the
    /// batch retries as one item, proven members keeping their
    /// stamps.
    Transient,
    /// The member itself is broken: safe split when nothing
    /// depends on it, else hold-all escalation.
    Deterministic,
    /// The OCR verdict refused: the fix round re-runs only the
    /// named members.
    OcrNoGo,
}

/// What a deterministically broken member does to the batch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SplitDecision {
    /// No member depends on the broken one: it leaves the batch
    /// and the rest file together.
    SafeSplit,
    /// Members depend on it (named): hold-all, human decides.
    HoldAll { dependents: Vec<String> },
    /// The dependency graph could not be read: hold-all, never
    /// split on an unproven graph.
    HoldAllUnknown,
}

pub fn split_decision(
    blocking: &str,
    deps: Option<&BTreeMap<String, BTreeSet<String>>>,
) -> SplitDecision {
    match deps {
        None => SplitDecision::HoldAllUnknown,
        Some(deps) => {
            let dependents = dependents_of(blocking, deps);
            if dependents.is_empty() {
                SplitDecision::SafeSplit
            } else {
                SplitDecision::HoldAll { dependents }
            }
        }
    }
}

/// The batch context one member plan carries: the release it
/// belongs to, the shared branch subproject, and every member
/// in dependency order. The brief renderers splice the batch
/// section from this, so a spawned member run is told it is
/// one member of a coordinated release, never a solo update.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BatchPlanContext {
    pub batch_id: String,
    pub release_key: String,
    pub branch_project: String,
    pub factory_version: String,
    pub upstream_version: String,
    /// Every member, in dependency order.
    pub members: Vec<String>,
}

impl BatchPlanContext {
    pub fn from_batch(batch: &BatchRecord, branch_project: &str, ordered: &[String]) -> Self {
        BatchPlanContext {
            batch_id: batch.id.clone(),
            release_key: batch.release_key(),
            branch_project: branch_project.to_string(),
            factory_version: batch.factory_version.clone(),
            upstream_version: batch.upstream_version.clone(),
            members: ordered.to_vec(),
        }
    }

    /// The brief section for the member run of `current`.
    pub fn brief_section(&self, current: &str) -> String {
        let mut out = format!(
            "## Batched coordinated release\n\n             This package is one member of a coordinated release: {} ({} members)              updating together in the shared branch subproject `{}`.              Sibling members in that subproject are the release itself and are              meant to build against each other; any other package there is              foreign \u{2014} escalate instead of sharing. The conditioned rpmcrab              stanza and the repositories are ensured once for the subproject:              verify they are present, do not re-add what a sibling member              already ensured. Only this member ({current}) is yours in this              run; do not edit, branch or commit a sibling. The batch files as              one submission once every member is proven \u{2014} never file this              member alone.\n\nMembers in dependency order:\n",
            self.release_key,
            self.members.len(),
            self.branch_project
        );
        for member in &self.members {
            let mark = if member == current { " (this run)" } else { "" };
            out.push_str(&format!(
                "- {member} {} -> {}{mark}\n",
                self.factory_version, self.upstream_version
            ));
        }
        out.push_str(
            "\nPer-package checklist for this member: branch into the shared              subproject, bump, clean, build against the subproject's updated              siblings, validate.\n",
        );
        out
    }
}

/// The batch brief section for one member run: the coordinated
/// release it belongs to, every member with its version move in
/// dependency order, and the shared-subproject rules. The
/// member's own solo brief still governs its steps.
pub fn batch_brief_section(
    batch: &BatchRecord,
    branch_project: &str,
    ordered_members: &[String],
    current: &str,
) -> String {
    let mut out = format!(
        "## Batched coordinated release\n\n         This package is one member of a coordinated release: {} ({} members)          updating together in the shared branch subproject `{branch_project}`.          Sibling members in that subproject are the release itself and are          meant to build against each other; any other package there is          foreign — escalate instead of sharing. The conditioned rpmcrab          stanza and the repositories are ensured once for the subproject:          verify they are present, do not re-add what a sibling member          already ensured. Only this member ({current}) is yours in this          run; do not edit, branch or commit a sibling. The batch files as          one submission once every member is proven — never file this          member alone.\n\nMembers in dependency order:\n",
        batch.release_key(),
        batch.members.len()
    );
    for member in ordered_members {
        let mark = if member == current { " (this run)" } else { "" };
        out.push_str(&format!(
            "- {member} {} -> {}{mark}\n",
            batch.factory_version, batch.upstream_version
        ));
    }
    out.push_str(
        "\nPer-package checklist for this member: branch into the shared          subproject, bump, clean, build against the subproject's updated          siblings, validate.\n",
    );
    out
}

/// What one regroup pass did, for the cycle log and the save
/// decision: batches formed and dissolved by id, total members
/// held, and whether anything in the store moved.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct BatchRegroupReport {
    pub formed: usize,
    pub dissolved: usize,
    /// Standing batches kept whole because a member's devel
    /// resolution is unknown this cycle.
    pub frozen: usize,
    pub members: usize,
    pub changed: bool,
}

/// One entry's devel-project resolution at grouping time, as a
/// tri-state: the project, a proven absence, or unknown (the
/// lookup failed, or credentials may not be presented). Unknown
/// is never conflated with known-none: a new entry with an
/// unknown resolution simply does not group, but a standing
/// member with one freezes its batch — the batch neither
/// shrinks nor dissolves and no member is released to solo
/// dispatch on a read that did not answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DevelResolution {
    Resolved(String),
    KnownNone,
    Unknown,
}

impl DevelResolution {
    /// Unknown, including a resolved-but-empty project name: a
    /// malformed answer is no answer, never a known absence.
    pub fn is_unknown(&self) -> bool {
        match self {
            DevelResolution::Unknown => true,
            DevelResolution::Resolved(project) => project.is_empty(),
            DevelResolution::KnownNone => false,
        }
    }
}

/// Whether an entry may join a batch: pending, routine, Factory,
/// unlocked, not escalated, no open SR, no testing hold, and no
/// solo work already in flight (spawn, dispatch intent, action
/// intent, pending filing, handoff, wait, cancellation). The
/// member identity is the package name, so an instance-stamped
/// entry stays out. Security and hotfix entries never batch:
/// their urgency and per-package claims stay solo.
pub(crate) fn eligible(entry: &QueueEntry) -> bool {
    eligible_inner(entry, false)
}

pub(crate) fn eligible_inner(entry: &QueueEntry, ignore_batch: bool) -> bool {
    entry.status == "pending"
        && entry.kind == UpdateKind::Routine
        && entry.target == Target::Factory
        && entry.instance.is_empty()
        && (ignore_batch || entry.batch_id.is_none())
        && entry.lock.is_none()
        && entry.escalation_reason.is_none()
        && entry.sr_id.is_none()
        && entry.pending_filing.is_none()
        && entry.action_intent.is_none()
        && entry.dispatch_intent.is_none()
        && entry.dispatch_orphans.is_empty()
        && entry.spawn_record.is_none()
        && entry.handoff.is_none()
        && entry.cancellation.is_none()
        && entry.wait.is_none()
        && !(entry.testing && !entry.testing_graduated)
        && entry.fix_work_origin.is_none()
        && !entry.factory_version.is_empty()
        && !entry.upstream_version.is_empty()
        && entry.factory_version != entry.upstream_version
}

/// The packages worth a devel-project read this cycle: eligible
/// entries whose version pair already reaches the minimum.
/// Grouping splits by devel project afterwards, so a pair that
/// cannot reach the minimum never spends an OBS read, and a
/// pair that splits below the minimum forms no batch.
pub(crate) fn candidate_packages(entries: &[QueueEntry], min_size: usize) -> BTreeSet<String> {
    let mut pairs: BTreeMap<(&str, &str), Vec<&str>> = BTreeMap::new();
    // A standing member counts toward its pair: regroup clears
    // regroupable batch ids before grouping, so the prefilter
    // must see the set as regroup will.
    for entry in entries.iter().filter(|e| eligible_inner(e, true)) {
        pairs
            .entry((&entry.factory_version, &entry.upstream_version))
            .or_default()
            .push(&entry.package);
    }
    pairs
        .into_values()
        .filter(|packages| packages.len() >= min_size)
        .flatten()
        .map(str::to_string)
        .collect()
}

/// The deterministic batch id for a release key and member set.
fn batch_id(
    devel_project: &str,
    factory_version: &str,
    upstream_version: &str,
    members: &[String],
) -> String {
    let mut hasher = Sha256::new();
    for part in [devel_project, factory_version, upstream_version] {
        hasher.update(part.as_bytes());
        hasher.update([0]);
    }
    for member in members {
        hasher.update(member.as_bytes());
        hasher.update([0]);
    }
    let digest = hasher.finalize();
    let hex: String = digest.iter().take(8).map(|b| format!("{b:02x}")).collect();
    format!("batch-{hex}")
}

/// Group eligible entries into batches: same devel project
/// (resolved by `devel_of`; a known-none or unknown entry does
/// not group — new grouping proceeds only for fully-resolved
/// sets), same factory-to-upstream version pair, at least
/// `min_size` members. The result is sorted by release key and
/// each member list is sorted, so the same pending set always
/// groups the same way. A `min_size` below 2 groups nothing: a
/// batch of one is a solo submission.
pub fn group_batches(
    entries: &[QueueEntry],
    min_size: usize,
    devel_of: impl Fn(&QueueEntry) -> DevelResolution,
    now: &str,
) -> Vec<BatchRecord> {
    if min_size < 2 {
        return Vec::new();
    }
    let mut groups: BTreeMap<(String, String, String), BTreeSet<String>> = BTreeMap::new();
    for entry in entries.iter().filter(|e| eligible(e)) {
        let DevelResolution::Resolved(devel_project) = devel_of(entry) else {
            continue;
        };
        if devel_project.is_empty() {
            continue;
        }
        groups
            .entry((
                devel_project,
                entry.factory_version.clone(),
                entry.upstream_version.clone(),
            ))
            .or_default()
            .insert(entry.package.clone());
    }
    groups
        .into_iter()
        .filter(|(_, members)| members.len() >= min_size)
        .map(
            |((devel_project, factory_version, upstream_version), members)| {
                let members: Vec<String> = members.into_iter().collect();
                BatchRecord {
                    id: batch_id(
                        &devel_project,
                        &factory_version,
                        &upstream_version,
                        &members,
                    ),
                    devel_project,
                    factory_version,
                    upstream_version,
                    target: Target::Factory,
                    members,
                    release_identity: None,
                    status: "pending".to_string(),
                    lock: None,
                    attempts: 0,
                    action_intent: None,
                    pending_filing: None,
                    sr_id: None,
                    filed_at: None,
                    branch_project: None,
                    handoff: None,
                    spawn_record: None,
                    ocr_verdict: None,
                    batch_stamp: None,
                    member_filings: Vec::new(),
                    member_outcomes: Vec::new(),
                    testing: false,
                    escalation_reason: None,
                    blocking_member: None,
                    partial_approved: false,
                    decision: None,
                    decided_by: None,
                    testing_approved_stamp: None,
                    created_at: now.to_string(),
                    updated_at: now.to_string(),
                }
            },
        )
        .collect()
}

/// Repair batch records against the entries on load (and after
/// a disk merge): the entry stamps are authoritative for
/// membership. A stamp naming no record is cleared, so a corrupt
/// or hand-edited store cannot hold entries from dispatch
/// forever; a record's member list is rebuilt from the stamps,
/// so a member the record names but no entry stamps drops; a
/// record left with no stamped member, a duplicate id, or an
/// impossible release key (empty id, devel project or version,
/// a version pair that does not move, a non-Factory target, an
/// unknown status) drops whole and its stamps clear with it.
pub(crate) fn repair_batches(
    entries: &mut [QueueEntry],
    batches: Vec<BatchRecord>,
) -> Vec<BatchRecord> {
    let mut kept: Vec<BatchRecord> = Vec::new();
    for batch in batches {
        let plausible = !batch.id.is_empty()
            && !batch.devel_project.is_empty()
            && !batch.factory_version.is_empty()
            && !batch.upstream_version.is_empty()
            && batch.factory_version != batch.upstream_version
            && batch.target == Target::Factory
            && matches!(
                batch.status.as_str(),
                "pending" | "in_progress" | "done" | "blocked" | "escalated"
            );
        if plausible && !kept.iter().any(|b: &BatchRecord| b.id == batch.id) {
            kept.push(batch);
        }
    }
    for entry in entries.iter_mut() {
        if entry
            .batch_id
            .as_deref()
            .is_some_and(|id| !kept.iter().any(|b| b.id == id))
        {
            entry.batch_id = None;
        }
    }
    for batch in &mut kept {
        let mut members: Vec<String> = entries
            .iter()
            .filter(|e| e.batch_id.as_deref() == Some(batch.id.as_str()))
            .map(|e| e.package.clone())
            .collect();
        members.sort();
        members.dedup();
        batch.members = members;
    }
    for batch in &mut kept {
        batch
            .member_filings
            .retain(|f| batch.members.contains(&f.package));
        batch
            .member_outcomes
            .retain(|o| batch.members.contains(&o.package));
    }
    kept.retain(|batch| !batch.members.is_empty());
    kept
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::queue::{DedupChecks, Queue, QueueEntry, UpdateKind};
    use crate::target::Target;

    fn entry(package: &str, factory: &str, upstream: &str) -> QueueEntry {
        QueueEntry::new(
            package,
            factory,
            upstream,
            "repology",
            &Target::Factory,
            UpdateKind::Routine,
        )
    }

    fn entries(n: usize) -> Vec<QueueEntry> {
        (0..n)
            .map(|i| entry(&format!("pkg{i}"), "24.08", "24.12"))
            .collect()
    }

    #[test]
    fn groups_same_devel_and_version_pair_at_minimum() {
        let batches = group_batches(
            &entries(8),
            8,
            |_| DevelResolution::Resolved("KDE:Gear".into()),
            "100",
        );
        assert_eq!(batches.len(), 1);
        assert_eq!(batches[0].members.len(), 8);
        assert_eq!(batches[0].devel_project, "KDE:Gear");
        assert_eq!(batches[0].status, "pending");
    }

    #[test]
    fn below_minimum_forms_no_batch() {
        assert!(
            group_batches(
                &entries(7),
                8,
                |_| DevelResolution::Resolved("KDE:Gear".into()),
                "100"
            )
            .is_empty()
        );
    }

    #[test]
    fn split_devel_projects_group_separately() {
        let batches = group_batches(
            &entries(8),
            4,
            |e| {
                DevelResolution::Resolved(if e.package.as_str() < "pkg4" {
                    "KDE:Gear".into()
                } else {
                    "KDE:Frameworks".into()
                })
            },
            "100",
        );
        assert_eq!(batches.len(), 2);
    }

    #[test]
    fn security_and_escalated_and_locked_never_batch() {
        let mut set = entries(9);
        set[0].kind = UpdateKind::Security;
        set[1].escalation_reason = Some("stuck".into());
        set[2].lock = Some(crate::queue::ItemLock::new("w", 1));
        set[3].sr_id = Some("123".into());
        set[4].testing = true;
        // A graduated member is not testing-held: it batches.
        set[8].testing = true;
        set[8].testing_graduated = true;
        let batches = group_batches(
            &set,
            3,
            |_| DevelResolution::Resolved("KDE:Gear".into()),
            "100",
        );
        assert_eq!(batches.len(), 1);
        assert_eq!(batches[0].members, vec!["pkg5", "pkg6", "pkg7", "pkg8"]);
    }

    #[test]
    fn known_none_and_unknown_devel_stay_solo() {
        let batches = group_batches(
            &entries(8),
            4,
            |e| {
                if e.package.as_str() < "pkg4" {
                    DevelResolution::Resolved("KDE:Gear".into())
                } else if e.package.as_str() < "pkg6" {
                    DevelResolution::KnownNone
                } else {
                    DevelResolution::Unknown
                }
            },
            "100",
        );
        assert_eq!(batches.len(), 1);
        assert_eq!(batches[0].members.len(), 4);
    }

    #[test]
    fn batch_id_is_deterministic_and_member_sensitive() {
        let a = group_batches(
            &entries(8),
            8,
            |_| DevelResolution::Resolved("KDE:Gear".into()),
            "100",
        );
        let b = group_batches(
            &entries(8),
            8,
            |_| DevelResolution::Resolved("KDE:Gear".into()),
            "200",
        );
        assert_eq!(a[0].id, b[0].id);
        let c = group_batches(
            &entries(9),
            8,
            |_| DevelResolution::Resolved("KDE:Gear".into()),
            "100",
        );
        assert_ne!(a[0].id, c[0].id);
    }

    #[test]
    fn candidate_packages_prefilter_by_version_pair() {
        let mut set = entries(8);
        set.push(entry("solo", "1.0", "2.0"));
        let candidates = candidate_packages(&set, 8);
        assert_eq!(candidates.len(), 8);
        assert!(!candidates.contains("solo"));
    }

    fn tmp_queue() -> (Queue, crate::test_support::TestTempDir) {
        let dir = crate::test_support::test_tempdir().unwrap();
        let path = dir.path().join("queue.json");
        (Queue::open(path.to_str().unwrap()).unwrap(), dir)
    }

    #[test]
    fn regroup_marks_members_and_skips_solo_dispatch() {
        let (mut queue, dir) = tmp_queue();
        for e in entries(8) {
            queue
                .add(e, DedupChecks::none(), &crate::dry_run::DryRun::new(false))
                .unwrap();
        }
        let report = queue.regroup_batches(8, &crate::dry_run::DryRun::new(false), |_| {
            DevelResolution::Resolved("KDE:Gear".into())
        });
        assert_eq!(report.formed, 1);
        assert_eq!(report.members, 8);
        assert!(report.changed);
        assert!(queue.entries().iter().all(|e| e.batch_id.is_some()));
        assert!(
            queue
                .pending_prioritized(&crate::config::Config::default(), u64::MAX)
                .is_empty()
        );
        // Re-grouping the same set is a no-op: same id, no change.
        let id = queue.batches()[0].id.clone();
        let report = queue.regroup_batches(8, &crate::dry_run::DryRun::new(false), |_| {
            DevelResolution::Resolved("KDE:Gear".into())
        });
        assert!(!report.changed);
        assert_eq!(queue.batches()[0].id, id);
        // Dissolve below the minimum: members return to solo dispatch.
        let report = queue.regroup_batches(9, &crate::dry_run::DryRun::new(false), |_| {
            DevelResolution::Resolved("KDE:Gear".into())
        });
        assert_eq!(report.dissolved, 1);
        assert!(queue.batches().is_empty());
        assert!(queue.entries().iter().all(|e| e.batch_id.is_none()));
        assert_eq!(
            queue
                .pending_prioritized(&crate::config::Config::default(), u64::MAX)
                .len(),
            8
        );
        drop(queue);
        drop(dir);
    }

    #[test]
    fn regroup_drops_ineligible_member_and_keeps_rest() {
        let (mut queue, dir) = tmp_queue();
        for e in entries(9) {
            queue
                .add(e, DedupChecks::none(), &crate::dry_run::DryRun::new(false))
                .unwrap();
        }
        queue.regroup_batches(8, &crate::dry_run::DryRun::new(false), |_| {
            DevelResolution::Resolved("KDE:Gear".into())
        });
        assert_eq!(queue.batches()[0].members.len(), 9);
        // One member escalates: it leaves, the rest stay batched
        // under a new id (the member set changed).
        let old_id = queue.batches()[0].id.clone();
        queue
            .escalate_for("pkg0", "", "broken", &crate::dry_run::DryRun::new(false))
            .unwrap();
        let report = queue.regroup_batches(8, &crate::dry_run::DryRun::new(false), |_| {
            DevelResolution::Resolved("KDE:Gear".into())
        });
        assert_eq!(report.members, 8);
        assert_ne!(queue.batches()[0].id, old_id);
        assert!(
            queue
                .entries()
                .iter()
                .find(|e| e.package == "pkg0")
                .unwrap()
                .batch_id
                .is_none()
        );
        drop(queue);
        drop(dir);
    }

    #[test]
    fn regroup_prunes_refreshed_member_from_dispatched_batch() {
        let (mut queue, dir) = tmp_queue();
        for e in entries(8) {
            queue
                .add(e, DedupChecks::none(), &crate::dry_run::DryRun::new(false))
                .unwrap();
        }
        queue.regroup_batches(8, &crate::dry_run::DryRun::new(false), |_| {
            DevelResolution::Resolved("KDE:Gear".into())
        });
        queue.save(&crate::dry_run::DryRun::new(false)).unwrap();
        let path = dir.path().join("queue.json");
        drop(queue);
        // Lock the batch in the store: dispatched, not regroupable.
        let text = std::fs::read_to_string(&path).unwrap();
        let mut value: serde_json::Value = serde_json::from_str(&text).unwrap();
        value["batches"][0]["status"] = "in_progress".into();
        value["batches"][0]["lock"] = serde_json::json!({
            "locked_by": "batch-worker",
            "locked_at": "100",
            "last_progress_at": "100",
        });
        std::fs::write(&path, serde_json::to_string_pretty(&value).unwrap()).unwrap();
        let mut queue = Queue::open(path.to_str().unwrap()).unwrap();
        // One member escalates, then refreshes to a newer
        // upstream version: it leaves the batch and returns to
        // solo dispatch, the dispatched batch keeps the rest.
        queue
            .escalate_for("pkg0", "", "broken", &crate::dry_run::DryRun::new(false))
            .unwrap();
        assert!(
            queue
                .add(
                    entry("pkg0", "24.12", "25.04"),
                    DedupChecks::none(),
                    &crate::dry_run::DryRun::new(false),
                )
                .unwrap()
                .is_some()
        );
        let report = queue.regroup_batches(8, &crate::dry_run::DryRun::new(false), |_| {
            DevelResolution::Resolved("KDE:Gear".into())
        });
        assert!(report.changed);
        assert_eq!(queue.batches().len(), 1);
        assert_eq!(queue.batches()[0].members.len(), 7);
        assert!(!queue.batches()[0].members.iter().any(|m| m == "pkg0"));
        let pending = queue.pending_prioritized(&crate::config::Config::default(), u64::MAX);
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].package, "pkg0");
        drop(queue);
        drop(dir);
    }

    #[test]
    fn batches_survive_save_and_load() {
        let (mut queue, dir) = tmp_queue();
        for e in entries(8) {
            queue
                .add(e, DedupChecks::none(), &crate::dry_run::DryRun::new(false))
                .unwrap();
        }
        queue.regroup_batches(8, &crate::dry_run::DryRun::new(false), |_| {
            DevelResolution::Resolved("KDE:Gear".into())
        });
        queue.save(&crate::dry_run::DryRun::new(false)).unwrap();
        let path = dir.path().join("queue.json");
        drop(queue);
        let queue = Queue::open(path.to_str().unwrap()).unwrap();
        assert_eq!(queue.batches().len(), 1);
        assert_eq!(queue.batches()[0].members.len(), 8);
        assert!(queue.entries().iter().all(|e| e.batch_id.is_some()));
        drop(queue);
        drop(dir);
    }

    fn queued(n: usize) -> (Queue, crate::test_support::TestTempDir) {
        let (mut queue, dir) = tmp_queue();
        for e in entries(n) {
            queue
                .add(e, DedupChecks::none(), &crate::dry_run::DryRun::new(false))
                .unwrap();
        }
        (queue, dir)
    }

    #[test]
    fn regroup_unknown_devel_keeps_standing_batch() {
        let (mut queue, dir) = queued(8);
        queue.regroup_batches(8, &crate::dry_run::DryRun::new(false), |_| {
            DevelResolution::Resolved("KDE:Gear".into())
        });
        let id = queue.batches()[0].id.clone();
        // One member's devel lookup fails (unknown, not known-none):
        // the standing batch must not dissolve or shrink, and no
        // member becomes solo-dispatchable this cycle.
        let report = queue.regroup_batches(8, &crate::dry_run::DryRun::new(false), |e| {
            if e.package == "pkg0" {
                DevelResolution::Unknown
            } else {
                DevelResolution::Resolved("KDE:Gear".into())
            }
        });
        assert_eq!(report.dissolved, 0);
        assert_eq!(report.frozen, 1);
        assert!(!report.changed);
        assert_eq!(queue.batches().len(), 1);
        assert_eq!(queue.batches()[0].id, id);
        assert_eq!(queue.batches()[0].members.len(), 8);
        assert!(
            queue
                .pending_prioritized(&crate::config::Config::default(), u64::MAX)
                .is_empty()
        );
        drop(queue);
        drop(dir);
    }

    #[test]
    fn regroup_auth_rejection_skips_mutation() {
        let (mut queue, dir) = queued(8);
        queue.regroup_batches(8, &crate::dry_run::DryRun::new(false), |_| {
            DevelResolution::Resolved("KDE:Gear".into())
        });
        let id = queue.batches()[0].id.clone();
        crate::error::note_auth_rejection("probe".into());
        // Even a regroup that would dissolve (minimum raised) is
        // skipped whole while an auth rejection stands.
        let report = queue.regroup_batches(9, &crate::dry_run::DryRun::new(false), |_| {
            DevelResolution::Resolved("KDE:Gear".into())
        });
        let _ = crate::error::take_auth_rejection();
        assert!(!report.changed);
        assert_eq!(queue.batches().len(), 1);
        assert_eq!(queue.batches()[0].id, id);
        assert!(queue.entries().iter().all(|e| e.batch_id.is_some()));
        drop(queue);
        drop(dir);
    }

    #[test]
    fn dangling_batch_id_is_repaired_on_load() {
        let (mut queue, dir) = queued(8);
        queue.save(&crate::dry_run::DryRun::new(false)).unwrap();
        let path = dir.path().join("queue.json");
        drop(queue);
        // Stamp every entry with a batch id naming no record, as a
        // corrupt or hand-edited store could: load must clear the
        // stamps instead of holding the entries forever.
        let text = std::fs::read_to_string(&path).unwrap();
        let mut value: serde_json::Value = serde_json::from_str(&text).unwrap();
        for entry in value["entries"].as_array_mut().unwrap() {
            entry["batch_id"] = "batch-ghost".into();
        }
        std::fs::write(&path, serde_json::to_string_pretty(&value).unwrap()).unwrap();
        let queue = Queue::open(path.to_str().unwrap()).unwrap();
        assert!(queue.batches().is_empty());
        assert!(queue.entries().iter().all(|e| e.batch_id.is_none()));
        assert_eq!(
            queue
                .pending_prioritized(&crate::config::Config::default(), u64::MAX)
                .len(),
            8
        );
        drop(queue);
        drop(dir);
    }

    #[test]
    fn regroup_unknown_member_of_large_batch_releases_nobody() {
        let (mut queue, dir) = queued(100);
        queue.regroup_batches(8, &crate::dry_run::DryRun::new(false), |_| {
            DevelResolution::Resolved("KDE:Gear".into())
        });
        let id = queue.batches()[0].id.clone();
        // One failed read in a hundred: the other 99 must not
        // re-form under a new id and the failed member must not
        // become solo-dispatchable ahead of the release.
        let report = queue.regroup_batches(8, &crate::dry_run::DryRun::new(false), |e| {
            if e.package == "pkg0" {
                DevelResolution::Unknown
            } else {
                DevelResolution::Resolved("KDE:Gear".into())
            }
        });
        assert_eq!(report.frozen, 1);
        assert!(!report.changed);
        assert_eq!(queue.batches()[0].id, id);
        assert_eq!(queue.batches()[0].members.len(), 100);
        assert!(
            queue
                .pending_prioritized(&crate::config::Config::default(), u64::MAX)
                .is_empty()
        );
        drop(queue);
        drop(dir);
    }

    #[test]
    fn regroup_known_departure_prunes_but_unknown_keeps_rest_held() {
        let (mut queue, dir) = queued(8);
        queue.regroup_batches(8, &crate::dry_run::DryRun::new(false), |_| {
            DevelResolution::Resolved("KDE:Gear".into())
        });
        // pkg0 escalates (a known departure) while pkg1's lookup
        // fails: pkg0 leaves, the remaining seven stay held even
        // though they are now below the minimum.
        queue
            .escalate_for("pkg0", "", "broken", &crate::dry_run::DryRun::new(false))
            .unwrap();
        let report = queue.regroup_batches(8, &crate::dry_run::DryRun::new(false), |e| {
            if e.package == "pkg1" {
                DevelResolution::Unknown
            } else {
                DevelResolution::Resolved("KDE:Gear".into())
            }
        });
        assert_eq!(report.frozen, 1);
        assert_eq!(queue.batches().len(), 1);
        assert_eq!(queue.batches()[0].members.len(), 7);
        assert!(
            queue
                .pending_prioritized(&crate::config::Config::default(), u64::MAX)
                .is_empty()
        );
        // The departed member's stamp clears with its
        // membership: the load repair rebuilds membership
        // from stamps, so a kept stamp would add pkg0 back
        // on reload.
        let departed = queue
            .entries()
            .iter()
            .find(|e| e.package == "pkg0")
            .unwrap();
        assert!(departed.batch_id.is_none());
        queue.save(&crate::dry_run::DryRun::new(false)).unwrap();
        let path = dir.path().join("queue.json");
        drop(queue);
        let queue = Queue::open(path.to_str().unwrap()).unwrap();
        assert_eq!(queue.batches().len(), 1);
        assert_eq!(queue.batches()[0].members.len(), 7);
        assert!(!queue.batches()[0].members.iter().any(|m| m == "pkg0"));
        drop(queue);
        drop(dir);
    }

    #[test]
    fn regroup_known_none_member_leaves_and_rest_reforms() {
        let (mut queue, dir) = queued(9);
        queue.regroup_batches(8, &crate::dry_run::DryRun::new(false), |_| {
            DevelResolution::Resolved("KDE:Gear".into())
        });
        // A proven absence is not unknown: that member leaves to
        // solo dispatch and the rest re-form without it.
        let report = queue.regroup_batches(8, &crate::dry_run::DryRun::new(false), |e| {
            if e.package == "pkg0" {
                DevelResolution::KnownNone
            } else {
                DevelResolution::Resolved("KDE:Gear".into())
            }
        });
        assert_eq!(report.frozen, 0);
        assert_eq!(queue.batches()[0].members.len(), 8);
        let pending = queue.pending_prioritized(&crate::config::Config::default(), u64::MAX);
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].package, "pkg0");
        drop(queue);
        drop(dir);
    }

    #[test]
    fn regroup_auth_noted_during_resolution_aborts_without_mutation() {
        let (mut queue, dir) = queued(8);
        // The first lookup is rejected and notes the auth failure;
        // the regroup must not mutate or form anything this cycle.
        let report = queue.regroup_batches(8, &crate::dry_run::DryRun::new(false), |_| {
            crate::error::note_auth_rejection("probe".into());
            DevelResolution::Unknown
        });
        let _ = crate::error::take_auth_rejection();
        assert!(!report.changed);
        assert!(queue.batches().is_empty());
        assert!(queue.entries().iter().all(|e| e.batch_id.is_none()));
        drop(queue);
        drop(dir);
    }

    #[test]
    fn regroup_resolves_each_package_once() {
        let (mut queue, dir) = queued(8);
        let calls = std::cell::Cell::new(0usize);
        queue.regroup_batches(8, &crate::dry_run::DryRun::new(false), |_| {
            calls.set(calls.get() + 1);
            DevelResolution::Resolved("KDE:Gear".into())
        });
        assert_eq!(calls.get(), 8);
        drop(queue);
        drop(dir);
    }

    #[test]
    fn inconsistent_batch_records_are_repaired_on_load() {
        let (mut queue, dir) = queued(8);
        queue.regroup_batches(8, &crate::dry_run::DryRun::new(false), |_| {
            DevelResolution::Resolved("KDE:Gear".into())
        });
        queue.save(&crate::dry_run::DryRun::new(false)).unwrap();
        let path = dir.path().join("queue.json");
        drop(queue);
        let text = std::fs::read_to_string(&path).unwrap();
        let mut value: serde_json::Value = serde_json::from_str(&text).unwrap();
        // A duplicate record, a ghost member no entry stamps, and
        // an impossible record naming a stamped entry.
        let duplicate = value["batches"][0].clone();
        value["batches"][0]["members"]
            .as_array_mut()
            .unwrap()
            .push("ghost".into());
        value["batches"].as_array_mut().unwrap().push(duplicate);
        let mut impossible = value["batches"][0].clone();
        impossible["id"] = "batch-impossible".into();
        impossible["devel_project"] = "".into();
        value["batches"].as_array_mut().unwrap().push(impossible);
        value["entries"][0]["batch_id"] = "batch-impossible".into();
        std::fs::write(&path, serde_json::to_string_pretty(&value).unwrap()).unwrap();
        let queue = Queue::open(path.to_str().unwrap()).unwrap();
        assert_eq!(queue.batches().len(), 1);
        assert_eq!(queue.batches()[0].members.len(), 7);
        assert!(!queue.batches()[0].members.iter().any(|m| m == "ghost"));
        let pending = queue.pending_prioritized(&crate::config::Config::default(), u64::MAX);
        assert_eq!(pending.len(), 1);
        drop(queue);
        drop(dir);
    }

    #[test]
    fn regroup_below_minimum_batch_freezes_on_unknown_joiner() {
        let (mut queue, dir) = queued(8);
        queue.regroup_batches(8, &crate::dry_run::DryRun::new(false), |_| {
            DevelResolution::Resolved("KDE:Gear".into())
        });
        // One member departs (seven held, below the minimum) and
        // a same-pair candidate's lookup fails: the seven stay
        // held instead of dissolving on the unanswered lookup.
        queue
            .escalate_for("pkg0", "", "broken", &crate::dry_run::DryRun::new(false))
            .unwrap();
        queue
            .add(
                entry("pkg8", "24.08", "24.12"),
                DedupChecks::none(),
                &crate::dry_run::DryRun::new(false),
            )
            .unwrap();
        let report = queue.regroup_batches(8, &crate::dry_run::DryRun::new(false), |e| {
            if e.package == "pkg8" {
                DevelResolution::Unknown
            } else {
                DevelResolution::Resolved("KDE:Gear".into())
            }
        });
        assert_eq!(report.frozen, 1);
        assert_eq!(report.dissolved, 0);
        assert_eq!(queue.batches()[0].members.len(), 7);
        // Only the never-held candidate is solo-dispatchable.
        let pending = queue.pending_prioritized(&crate::config::Config::default(), u64::MAX);
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].package, "pkg8");
        drop(queue);
        drop(dir);
    }

    #[test]
    fn disk_merge_adopts_batch_record_with_its_stamps() {
        let (mut queue, dir) = queued(8);
        queue.save(&crate::dry_run::DryRun::new(false)).unwrap();
        let path = dir.path().join("queue.json");
        // A lock-bypassing writer stamps the entries and writes
        // the batch record while this queue holds neither.
        let text = std::fs::read_to_string(&path).unwrap();
        let mut value: serde_json::Value = serde_json::from_str(&text).unwrap();
        for entry in value["entries"].as_array_mut().unwrap() {
            entry["batch_id"] = "batch-disk".into();
        }
        value["batches"] = serde_json::json!([{
            "id": "batch-disk",
            "devel_project": "KDE:Gear",
            "factory_version": "24.08",
            "upstream_version": "24.12",
            "members": ["pkg0", "pkg1", "pkg2", "pkg3", "pkg4", "pkg5", "pkg6", "pkg7"],
            "status": "pending",
            "created_at": "100",
            "updated_at": "100",
        }]);
        std::fs::write(&path, serde_json::to_string_pretty(&value).unwrap()).unwrap();
        queue.merge_disk_changes().unwrap();
        assert_eq!(queue.batches().len(), 1);
        assert_eq!(queue.batches()[0].members.len(), 8);
        assert!(
            queue
                .pending_prioritized(&crate::config::Config::default(), u64::MAX)
                .is_empty()
        );
        drop(queue);
        drop(dir);
    }

    #[test]
    fn release_segment_matches_design_example_and_caps() {
        assert_eq!(release_segment("KDE:Gear", "24.12"), "kde-gear-24.12");
        assert_eq!(
            release_segment("devel:languages:python", "3.13"),
            "devel-languages-python-3.13"
        );
        let long = release_segment(&"a".repeat(80), "1.0");
        assert!(long.len() <= 64, "{long}");
        assert!(!long.ends_with(['-', '.', '_', '+']), "{long}");
    }

    #[test]
    fn batch_stamp_binds_every_member_tree() {
        let a = vec![
            ("pkg-a".to_string(), "tree-a".to_string()),
            ("pkg-b".to_string(), "tree-b".to_string()),
        ];
        let mut reordered = a.clone();
        reordered.reverse();
        assert_eq!(batch_stamp(&a), batch_stamp(&reordered));
        let mut moved = a.clone();
        moved[1].1 = "tree-b2".to_string();
        assert_ne!(batch_stamp(&a), batch_stamp(&moved));
        assert_ne!(batch_stamp(&a), batch_stamp(&a[..1]));
    }

    #[test]
    fn dependency_order_and_split_decision() {
        let members = vec!["app".to_string(), "lib".to_string(), "tool".to_string()];
        let mut deps: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        deps.insert("app".to_string(), ["lib".to_string()].into_iter().collect());
        deps.insert("lib".to_string(), BTreeSet::new());
        deps.insert("tool".to_string(), BTreeSet::new());
        assert_eq!(
            dependency_order(&members, &deps),
            vec!["lib", "tool", "app"]
        );
        // lib has a dependent: hold all, naming it.
        assert_eq!(
            split_decision("lib", Some(&deps)),
            SplitDecision::HoldAll {
                dependents: vec!["app".to_string()]
            }
        );
        // tool has none: safe split.
        assert_eq!(
            split_decision("tool", Some(&deps)),
            SplitDecision::SafeSplit
        );
        // Unread graph: never split.
        assert_eq!(split_decision("tool", None), SplitDecision::HoldAllUnknown);
        // A cycle still orders deterministically.
        let mut cyclic = deps.clone();
        cyclic.insert("lib".to_string(), ["app".to_string()].into_iter().collect());
        assert_eq!(dependency_order(&members, &cyclic).len(), 3);
    }

    #[test]
    fn escalation_line_names_release_count_and_blocker() {
        let batches = group_batches(
            &entries(3),
            2,
            |_| DevelResolution::Resolved("KDE:Gear".into()),
            "100",
        );
        assert_eq!(batches.len(), 1);
        let line = batches[0].escalation_line("build failed", Some("pkg1"));
        assert!(line.contains("KDE:Gear 24.08 -> 24.12"), "{line}");
        assert!(line.contains("3 members"), "{line}");
        assert!(line.contains("blocked by pkg1"), "{line}");
        let section = BatchPlanContext::from_batch(
            &batches[0],
            "home:alice:branches:kde-gear-24.12",
            &batches[0].members,
        )
        .brief_section("pkg0");
        assert!(section.contains("shared branch subproject"), "{section}");
        assert!(section.contains("never file this"), "{section}");
        assert!(
            section.contains("pkg0 24.08 -> 24.12 (this run)"),
            "{section}"
        );
    }
}
