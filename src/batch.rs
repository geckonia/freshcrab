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
/// a lab config may lower the minimum explicitly.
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
    /// How many batch failures routed (the retry budget
    /// count): lock takes, member spawns, budget holds and
    /// submitter locks never bump it. Member attempts do not
    /// move while batched.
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
    /// When the batch escalated, beside `escalation_reason`:
    /// the activity surface counts batch escalations in range
    /// by it, like entry and review-record escalations. Queue
    /// files without the field load with `None`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub escalated_at: Option<String>,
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
    /// The batch stamp a human waived the GO-with-nits
    /// findings on (the `waive-nits` decide action): binds
    /// exactly that stamp, like the testing approval, so any
    /// member tree move re-holds the batch for the fix loop
    /// or a fresh waiver.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nits_waived_stamp: Option<String>,
    /// Members whose scaled observer estimate already
    /// committed: the scaled reservation commits once per
    /// member across every dispatch cycle, never once per
    /// cycle per remaining member.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub budget_charged: Vec<String>,
    /// Every branch/source package name this batch is known
    /// to have branched into the shared subproject: member
    /// Factory names, renamed devel branch names and proven
    /// source packages. Retained when a member splits out,
    /// lands, or has its proof cleared, so subproject
    /// occupancy at filing (and at branch resolution) reads
    /// that residue — flavors included, by `name:` prefix —
    /// as the batch's own, never foreign. Only a name never
    /// recorded here is foreign.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub branch_residue: Vec<String>,
    /// How many human decisions this batch has recorded: the
    /// disk-merge adoption key. A repeat decision by the
    /// same decider (retry after a re-escalation) carries
    /// the same `decision`/`decided_by` pair, so the pair
    /// alone cannot tell a fresh CLI write from the standing
    /// state; the sequence can.
    #[serde(default)]
    pub decision_seq: u64,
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

    /// Record branch/source package names as this batch's
    /// own residue in the shared subproject (see
    /// `branch_residue`): deduplicated, first-seen order.
    pub fn note_branch_residue<'a>(&mut self, names: impl IntoIterator<Item = &'a str>) {
        for name in names {
            if !name.is_empty() && !self.branch_residue.iter().any(|n| n == name) {
                self.branch_residue.push(name.to_string());
            }
        }
    }

    /// Every package name subproject occupancy reads as this
    /// batch's own: current members, retained residue
    /// (split-out, landed and proof-cleared members, renamed
    /// devel branch names), proven member source packages
    /// and the standing filing's sources. A flavor of any of
    /// these (`name:flavor`) is the same package.
    pub fn known_branch_packages(&self) -> Vec<String> {
        let mut known: Vec<String> = Vec::new();
        let mut push = |name: &str| {
            if !name.is_empty() && !known.iter().any(|n| n == name) {
                known.push(name.to_string());
            }
        };
        for member in &self.members {
            push(member);
        }
        for name in &self.branch_residue {
            push(name);
        }
        for filing in &self.member_filings {
            for source in &filing.filing.source_packages {
                push(source);
            }
        }
        if let Some(filing) = &self.pending_filing {
            for source in &filing.source_packages {
                push(source);
            }
        }
        known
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

/// The escalation cause for a batch held whole when the
/// automatic retry may not run: either the attempt budget
/// is spent, or `trust.unknown` holds the retry for a
/// human with attempts remaining. The one distinction
/// every hold site names — a message promising attempts
/// remaining past the budget misstates what a human
/// retry can still do.
pub fn batch_hold_cause(
    reason: &str,
    attempts: u32,
    handoff_max_respawns: u32,
    trust_unknown_label: &str,
) -> String {
    if attempts <= handoff_max_respawns {
        format!(
            "{reason}; trust.unknown is {trust_unknown_label} so the automatic retry is held for a human with attempts remaining (decide: hold, retry, or file-partial)"
        )
    } else {
        format!(
            "{reason}; the batch attempt budget is spent (decide: hold, retry, or file-partial)"
        )
    }
}

/// Classify one member failure for the batch failure rules,
/// by the outcome kind and the failure reason/step — never by
/// the handoff kind alone: the worker attaches an LLM-kind
/// handoff to deterministic failures too, so kind alone would
/// retry a broken member until the budget spent and never
/// reach the split/hold decision. An OCR-review stop is
/// scoped to the named member; an already-landed skip is
/// landed, not a failure; a stuck backend stop and
/// transport-shaped reasons are transient; everything else —
/// a human handoff, a deterministic check, an unknown
/// escalation — is deterministic and goes through the
/// split/hold decision. Unknown shapes fail closed as
/// deterministic: they hold or split on proven dependency
/// evidence, never retry forever.
pub fn classify_failure(
    handoff: Option<&crate::queue::HandoffRecord>,
    reason: &str,
    stuck: bool,
) -> BatchFailureClass {
    if handoff.is_some_and(|h| h.step == "ocr-review")
        || reason.contains("OCR NO-GO")
        || reason.contains("OCR verdict")
    {
        return BatchFailureClass::OcrNoGo;
    }
    if reason.starts_with("devel already has")
        || reason.starts_with("open submit request already targets")
    {
        return BatchFailureClass::AlreadyLanded;
    }
    // Token-bounded markers: a marker substring inside
    // another word (a package name, a version number) is not
    // transport evidence. Status codes count only beside an
    // HTTP/status word, never as a bare number.
    let tokens: Vec<String> = reason
        .to_lowercase()
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|token| !token.is_empty())
        .map(str::to_string)
        .collect();
    let has_token = |marker: &str| tokens.iter().any(|token| token == marker);
    let has_phrase = |first: &str, second: &str| {
        tokens
            .windows(2)
            .any(|pair| pair[0] == first && pair[1] == second)
    };
    let status_code = tokens.windows(2).any(|pair| {
        matches!(pair[0].as_str(), "http" | "status" | "error" | "code")
            && matches!(pair[1].as_str(), "429" | "502" | "503")
    });
    let transient_reason = has_token("network")
        || has_token("transport")
        || has_token("timeout")
        || has_token("temporarily")
        || has_phrase("timed", "out")
        || has_phrase("connection", "refused")
        || has_phrase("connection", "reset")
        || has_phrase("connection", "closed")
        || has_phrase("backend", "stopped")
        || has_phrase("spawn", "failed")
        || status_code;
    if transient_reason
        || (stuck && handoff.is_some_and(|h| h.kind == crate::queue::HandoffKind::Llm))
    {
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
    /// Infrastructure, network or a stuck backend stop: the
    /// batch retries as one item, proven members keeping their
    /// stamps.
    Transient,
    /// The member itself is broken: safe split when nothing
    /// depends on it, else hold-all escalation.
    Deterministic,
    /// The OCR verdict refused: the fix round re-runs only the
    /// named members.
    OcrNoGo,
    /// The member update already landed (devel already has
    /// the version, or an open SR targets it): the member
    /// leaves the batch done, the rest file together — never
    /// a split-escalation.
    AlreadyLanded,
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
    members: &[String],
    deps: Option<&BTreeMap<String, BTreeSet<String>>>,
) -> SplitDecision {
    match deps {
        // A graph that does not name every member is
        // incomplete evidence (an absent, arch-excluded or
        // renamed member reads as no dependent): hold all,
        // never split on it.
        Some(deps) if members.iter().all(|m| deps.contains_key(m)) => {
            let dependents = dependents_of(blocking, deps);
            if dependents.is_empty() {
                SplitDecision::SafeSplit
            } else {
                SplitDecision::HoldAll { dependents }
            }
        }
        _ => SplitDecision::HoldAllUnknown,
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
    /// The batch handoff a stopped run left, carried into
    /// the member brief on retry so the re-drive sees why
    /// the batch stopped.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub handoff: Option<HandoffRecord>,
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
            handoff: batch.handoff.clone(),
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
        if let Some(handoff) = &self.handoff {
            out.push_str(&format!(
                "\nRetry context: the previous batch run stopped at step {}: {}\n",
                handoff.step, handoff.unknown
            ));
            if !handoff.evidence.is_empty() {
                out.push_str(&format!("Evidence: {}\n", handoff.evidence));
            }
        }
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
    /// The devel project; the devel package name is not
    /// carried (a standing batch resolving from its own
    /// record, whose residue already names its branch
    /// packages).
    Resolved(String),
    /// The devel project and the devel package name: the
    /// branch package a member run creates, which differs
    /// from the Factory name for a renamed member. Grouping
    /// records it in the batch residue so occupancy knows
    /// the renamed branch package even while that member
    /// blocks unproven.
    ResolvedNamed {
        project: String,
        package: String,
    },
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
            DevelResolution::ResolvedNamed { project, .. } => project.is_empty(),
            DevelResolution::KnownNone => false,
        }
    }

    /// The resolved devel project, when there is one.
    pub fn project(&self) -> Option<&str> {
        match self {
            DevelResolution::Resolved(project) => Some(project),
            DevelResolution::ResolvedNamed { project, .. } => Some(project),
            DevelResolution::KnownNone | DevelResolution::Unknown => None,
        }
    }

    /// The resolved devel package (branch package) name,
    /// when the resolution carried it.
    pub fn package(&self) -> Option<&str> {
        match self {
            DevelResolution::ResolvedNamed { package, .. } => Some(package),
            _ => None,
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
        && !entry.embargoed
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
/// Packages with an embargoed entry: held whole, every
/// target. A batched Factory routine entry for the same
/// package could carry the embargoed fix to a public
/// surface, so it never groups or dispatches in a batch.
pub(crate) fn embargoed_packages(entries: &[QueueEntry]) -> BTreeSet<&str> {
    entries
        .iter()
        .filter(|e| e.embargoed)
        .map(|e| e.package.as_str())
        .collect()
}

pub(crate) fn candidate_packages(
    entries: &[QueueEntry],
    min_size: usize,
    config_embargoed: &BTreeSet<&str>,
) -> BTreeSet<String> {
    // Entry-held and config-marked packages alike never
    // group: the marking holds before any held entry lands.
    let mut embargoed = embargoed_packages(entries);
    embargoed.extend(config_embargoed.iter().copied());
    let mut pairs: BTreeMap<(&str, &str), Vec<&str>> = BTreeMap::new();
    // A standing member counts toward its pair: regroup clears
    // regroupable batch ids before grouping, so the prefilter
    // must see the set as regroup will.
    for entry in entries
        .iter()
        .filter(|e| eligible_inner(e, true) && !embargoed.contains(e.package.as_str()))
    {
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
    config_embargoed: &BTreeSet<&str>,
    devel_of: impl Fn(&QueueEntry) -> DevelResolution,
    now: &str,
) -> Vec<BatchRecord> {
    if min_size < 2 {
        return Vec::new();
    }
    // Members per release key, with each member's devel
    // (branch) package name where the resolution carried
    // it: the residue seed occupancy reads at filing.
    let mut embargoed = embargoed_packages(entries);
    embargoed.extend(config_embargoed.iter().copied());
    let mut groups: BTreeMap<(String, String, String), BTreeMap<String, Option<String>>> =
        BTreeMap::new();
    for entry in entries
        .iter()
        .filter(|e| eligible(e) && !embargoed.contains(e.package.as_str()))
    {
        let resolution = devel_of(entry);
        let Some(devel_project) = resolution.project() else {
            continue;
        };
        if devel_project.is_empty() {
            continue;
        }
        groups
            .entry((
                devel_project.to_string(),
                entry.factory_version.clone(),
                entry.upstream_version.clone(),
            ))
            .or_default()
            .insert(
                entry.package.clone(),
                resolution.package().map(str::to_string),
            );
    }
    groups
        .into_iter()
        .filter(|(_, members)| members.len() >= min_size)
        .map(
            |((devel_project, factory_version, upstream_version), named_members)| {
                let members: Vec<String> = named_members.keys().cloned().collect();
                let mut branch_residue: Vec<String> = Vec::new();
                for (member, devel_package) in &named_members {
                    for name in std::iter::once(member).chain(devel_package.iter()) {
                        if !branch_residue.contains(name) {
                            branch_residue.push(name.clone());
                        }
                    }
                }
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
                    escalated_at: None,
                    blocking_member: None,
                    partial_approved: false,
                    decision: None,
                    decided_by: None,
                    testing_approved_stamp: None,
                    nits_waived_stamp: None,
                    budget_charged: Vec::new(),
                    branch_residue,
                    decision_seq: 0,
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
        // Residue first: a member or filing the repair prunes
        // (its stamp departed, a split the record had not
        // caught up with) may already stand branched in the
        // shared subproject under its Factory or devel name;
        // occupancy must keep reading it as the batch's own.
        let mut residue: Vec<String> = batch.members.clone();
        for filing in &batch.member_filings {
            residue.push(filing.package.clone());
            residue.extend(filing.filing.source_packages.iter().cloned());
        }
        if let Some(filing) = &batch.pending_filing {
            residue.extend(filing.source_packages.iter().cloned());
        }
        batch.note_branch_residue(residue.iter().map(String::as_str));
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
            &BTreeSet::new(),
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
                &BTreeSet::new(),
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
            &BTreeSet::new(),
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
            &BTreeSet::new(),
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
            &BTreeSet::new(),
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
            &BTreeSet::new(),
            |_| DevelResolution::Resolved("KDE:Gear".into()),
            "100",
        );
        let b = group_batches(
            &entries(8),
            8,
            &BTreeSet::new(),
            |_| DevelResolution::Resolved("KDE:Gear".into()),
            "200",
        );
        assert_eq!(a[0].id, b[0].id);
        let c = group_batches(
            &entries(9),
            8,
            &BTreeSet::new(),
            |_| DevelResolution::Resolved("KDE:Gear".into()),
            "100",
        );
        assert_ne!(a[0].id, c[0].id);
    }

    #[test]
    fn candidate_packages_prefilter_by_version_pair() {
        let mut set = entries(8);
        set.push(entry("solo", "1.0", "2.0"));
        let candidates = candidate_packages(&set, 8, &BTreeSet::new());
        assert_eq!(candidates.len(), 8);
        assert!(!candidates.contains("solo"));
    }

    #[test]
    fn embargoed_sibling_package_never_groups() {
        let mut set = entries(8);
        // An embargoed entry for pkg0 holds the package whole:
        // its Factory routine sibling must not group, or a
        // batched bump could carry the embargoed fix public.
        set.push(entry("pkg0", "24.08", "24.12").with_embargoed(true));
        let batches = group_batches(
            &set,
            2,
            &BTreeSet::new(),
            |_| DevelResolution::Resolved("KDE:Gear".into()),
            "100",
        );
        assert_eq!(batches.len(), 1);
        assert_eq!(batches[0].members.len(), 7);
        assert!(!batches[0].members.iter().any(|m| m == "pkg0"));
        assert!(!candidate_packages(&set, 2, &BTreeSet::new()).contains("pkg0"));
        // Config marking alone, no held entry landed: the
        // sibling never groups either.
        let plain = entries(8);
        let marked: BTreeSet<&str> = ["pkg0"].into_iter().collect();
        let batches = group_batches(
            &plain,
            2,
            &marked,
            |_| DevelResolution::Resolved("KDE:Gear".into()),
            "100",
        );
        assert_eq!(batches[0].members.len(), 7);
        assert!(!batches[0].members.iter().any(|m| m == "pkg0"));
        assert!(!candidate_packages(&plain, 2, &marked).contains("pkg0"));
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
        let report = queue.regroup_batches(
            8,
            &crate::dry_run::DryRun::new(false),
            &BTreeSet::new(),
            |_| DevelResolution::Resolved("KDE:Gear".into()),
        );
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
        let report = queue.regroup_batches(
            8,
            &crate::dry_run::DryRun::new(false),
            &BTreeSet::new(),
            |_| DevelResolution::Resolved("KDE:Gear".into()),
        );
        assert!(!report.changed);
        assert_eq!(queue.batches()[0].id, id);
        // Dissolve below the minimum: members return to solo dispatch.
        let report = queue.regroup_batches(
            9,
            &crate::dry_run::DryRun::new(false),
            &BTreeSet::new(),
            |_| DevelResolution::Resolved("KDE:Gear".into()),
        );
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
        queue.regroup_batches(
            8,
            &crate::dry_run::DryRun::new(false),
            &BTreeSet::new(),
            |_| DevelResolution::Resolved("KDE:Gear".into()),
        );
        assert_eq!(queue.batches()[0].members.len(), 9);
        // One member escalates: it leaves, the rest stay batched
        // under a new id (the member set changed).
        let old_id = queue.batches()[0].id.clone();
        queue
            .escalate_for("pkg0", "", "broken", &crate::dry_run::DryRun::new(false))
            .unwrap();
        let report = queue.regroup_batches(
            8,
            &crate::dry_run::DryRun::new(false),
            &BTreeSet::new(),
            |_| DevelResolution::Resolved("KDE:Gear".into()),
        );
        assert_eq!(report.members, 8);
        assert_ne!(queue.batches()[0].id, old_id);
        // The departed member's name carries into the
        // re-formed batch's residue: it may stand branched
        // in the shared subproject, and occupancy must not
        // read it foreign at filing.
        assert!(
            queue.batches()[0]
                .known_branch_packages()
                .iter()
                .any(|name| name == "pkg0"),
            "{:?}",
            queue.batches()[0].branch_residue
        );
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
        queue.regroup_batches(
            8,
            &crate::dry_run::DryRun::new(false),
            &BTreeSet::new(),
            |_| DevelResolution::Resolved("KDE:Gear".into()),
        );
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
        let report = queue.regroup_batches(
            8,
            &crate::dry_run::DryRun::new(false),
            &BTreeSet::new(),
            |_| DevelResolution::Resolved("KDE:Gear".into()),
        );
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
        queue.regroup_batches(
            8,
            &crate::dry_run::DryRun::new(false),
            &BTreeSet::new(),
            |_| DevelResolution::Resolved("KDE:Gear".into()),
        );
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
        queue.regroup_batches(
            8,
            &crate::dry_run::DryRun::new(false),
            &BTreeSet::new(),
            |_| DevelResolution::Resolved("KDE:Gear".into()),
        );
        let id = queue.batches()[0].id.clone();
        // One member's devel lookup fails (unknown, not known-none):
        // the standing batch must not dissolve or shrink, and no
        // member becomes solo-dispatchable this cycle.
        let report = queue.regroup_batches(
            8,
            &crate::dry_run::DryRun::new(false),
            &BTreeSet::new(),
            |e| {
                if e.package == "pkg0" {
                    DevelResolution::Unknown
                } else {
                    DevelResolution::Resolved("KDE:Gear".into())
                }
            },
        );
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
        queue.regroup_batches(
            8,
            &crate::dry_run::DryRun::new(false),
            &BTreeSet::new(),
            |_| DevelResolution::Resolved("KDE:Gear".into()),
        );
        let id = queue.batches()[0].id.clone();
        crate::error::note_auth_rejection("probe".into());
        // Even a regroup that would dissolve (minimum raised) is
        // skipped whole while an auth rejection stands.
        let report = queue.regroup_batches(
            9,
            &crate::dry_run::DryRun::new(false),
            &BTreeSet::new(),
            |_| DevelResolution::Resolved("KDE:Gear".into()),
        );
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
        queue.regroup_batches(
            8,
            &crate::dry_run::DryRun::new(false),
            &BTreeSet::new(),
            |_| DevelResolution::Resolved("KDE:Gear".into()),
        );
        let id = queue.batches()[0].id.clone();
        // One failed read in a hundred: the other 99 must not
        // re-form under a new id and the failed member must not
        // become solo-dispatchable ahead of the release.
        let report = queue.regroup_batches(
            8,
            &crate::dry_run::DryRun::new(false),
            &BTreeSet::new(),
            |e| {
                if e.package == "pkg0" {
                    DevelResolution::Unknown
                } else {
                    DevelResolution::Resolved("KDE:Gear".into())
                }
            },
        );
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
        queue.regroup_batches(
            8,
            &crate::dry_run::DryRun::new(false),
            &BTreeSet::new(),
            |_| DevelResolution::Resolved("KDE:Gear".into()),
        );
        // pkg0 escalates (a known departure) while pkg1's lookup
        // fails: pkg0 leaves, the remaining seven stay held even
        // though they are now below the minimum.
        queue
            .escalate_for("pkg0", "", "broken", &crate::dry_run::DryRun::new(false))
            .unwrap();
        let report = queue.regroup_batches(
            8,
            &crate::dry_run::DryRun::new(false),
            &BTreeSet::new(),
            |e| {
                if e.package == "pkg1" {
                    DevelResolution::Unknown
                } else {
                    DevelResolution::Resolved("KDE:Gear".into())
                }
            },
        );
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
        queue.regroup_batches(
            8,
            &crate::dry_run::DryRun::new(false),
            &BTreeSet::new(),
            |_| DevelResolution::Resolved("KDE:Gear".into()),
        );
        // A proven absence is not unknown: that member leaves to
        // solo dispatch and the rest re-form without it.
        let report = queue.regroup_batches(
            8,
            &crate::dry_run::DryRun::new(false),
            &BTreeSet::new(),
            |e| {
                if e.package == "pkg0" {
                    DevelResolution::KnownNone
                } else {
                    DevelResolution::Resolved("KDE:Gear".into())
                }
            },
        );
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
        let report = queue.regroup_batches(
            8,
            &crate::dry_run::DryRun::new(false),
            &BTreeSet::new(),
            |_| {
                crate::error::note_auth_rejection("probe".into());
                DevelResolution::Unknown
            },
        );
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
        queue.regroup_batches(
            8,
            &crate::dry_run::DryRun::new(false),
            &BTreeSet::new(),
            |_| {
                calls.set(calls.get() + 1);
                DevelResolution::Resolved("KDE:Gear".into())
            },
        );
        assert_eq!(calls.get(), 8);
        drop(queue);
        drop(dir);
    }

    #[test]
    fn inconsistent_batch_records_are_repaired_on_load() {
        let (mut queue, dir) = queued(8);
        queue.regroup_batches(
            8,
            &crate::dry_run::DryRun::new(false),
            &BTreeSet::new(),
            |_| DevelResolution::Resolved("KDE:Gear".into()),
        );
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
        queue.regroup_batches(
            8,
            &crate::dry_run::DryRun::new(false),
            &BTreeSet::new(),
            |_| DevelResolution::Resolved("KDE:Gear".into()),
        );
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
        let report = queue.regroup_batches(
            8,
            &crate::dry_run::DryRun::new(false),
            &BTreeSet::new(),
            |e| {
                if e.package == "pkg8" {
                    DevelResolution::Unknown
                } else {
                    DevelResolution::Resolved("KDE:Gear".into())
                }
            },
        );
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
            split_decision("lib", &members, Some(&deps)),
            SplitDecision::HoldAll {
                dependents: vec!["app".to_string()]
            }
        );
        // tool has none: safe split.
        assert_eq!(
            split_decision("tool", &members, Some(&deps)),
            SplitDecision::SafeSplit
        );
        // Unread graph: never split.
        assert_eq!(
            split_decision("tool", &members, None),
            SplitDecision::HoldAllUnknown
        );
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
            &BTreeSet::new(),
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

    fn live() -> crate::dry_run::DryRun {
        crate::dry_run::DryRun::new(false)
    }

    fn member_tree(package: &str) -> String {
        use sha2::{Digest, Sha256};
        let mut hasher = Sha256::new();
        hasher.update(package.as_bytes());
        hasher
            .finalize()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect()
    }

    fn member_filing(package: &str) -> crate::queue::PendingFiling {
        crate::queue::PendingFiling {
            kind: "submit".to_string(),
            source_project: "home:alice:branches:kde-gear-24.12".to_string(),
            source_packages: vec![package.to_string()],
            target_project: "KDE:Gear".to_string(),
            target_releaseproject: None,
            description: format!("Update {package} to 24.12"),
            changes_entry: format!("- Update to 24.12 ({package})"),
            cves: Vec::new(),
            tree: member_tree(package),
            identity: crate::queue::StampIdentity::obs(package, &"a".repeat(32)),
            gitea_owner: None,
            gitea_repo: None,
            gitea_head: None,
            gitea_base: None,
            gitea_title: None,
            retry_after: None,
            validator_refusal_rule: None,
            validator_refusal_count: 0,
        }
    }

    /// A queue holding one 3-member batch, every member
    /// proven (gate stamp + clean GO + member filing on the
    /// batch), branch project set.
    fn proven_batch_queue() -> (Queue, crate::test_support::TestTempDir, String) {
        let (mut queue, dir) = tmp_queue();
        for mut e in entries(3) {
            e.gate_stamp = Some(crate::queue::GateStamp {
                tree: member_tree(&e.package),
                files: [("x.spec".to_string(), "b".repeat(32))].into(),
                identity: crate::queue::StampIdentity::obs(&e.package, &"a".repeat(32)),
                review: None,
                build: None,
                rpms: None,
                provenance: Default::default(),
                checks: Vec::new(),
                recorded_at: "100".to_string(),
            });
            queue.add(e, DedupChecks::none(), &live()).unwrap();
        }
        queue.regroup_batches(3, &live(), &BTreeSet::new(), |_| {
            DevelResolution::Resolved("KDE:Gear".into())
        });
        let batch_id = queue.batches()[0].id.clone();
        queue.set_batch_branch_project(&batch_id, "home:alice:branches:kde-gear-24.12", &live());
        for member in ["pkg0", "pkg1", "pkg2"] {
            let tree = member_tree(member);
            queue
                .record_ocr_verdict(
                    member,
                    "",
                    crate::worker::OcrVerdict::go(
                        tree.clone(),
                        "grader".to_string(),
                        None,
                        "100".to_string(),
                    )
                    .unwrap(),
                    &tree,
                    &live(),
                )
                .unwrap();
            queue
                .record_batch_member_filing(&batch_id, member, member_filing(member), &live())
                .unwrap();
        }
        (queue, dir, batch_id)
    }

    #[test]
    fn batch_lock_never_bumps_attempts() {
        let (mut queue, _dir, batch_id) = proven_batch_queue();
        queue
            .lock_batch(&batch_id, "dispatcher", 1000, &live())
            .unwrap();
        // Lock takes are not failures: attempts count routed
        // failures only, so member-spawn cycles, budget holds
        // and submitter locks cannot burn the retry budget.
        assert_eq!(queue.batch(&batch_id).unwrap().attempts, 0);
        assert!(
            queue
                .entries()
                .iter()
                .all(|e| e.attempts == 0 && e.lock.is_none())
        );
        // A foreign lock refuses; the same owner heartbeats.
        assert!(queue.lock_batch(&batch_id, "other", 1001, &live()).is_err());
        queue
            .lock_batch(&batch_id, "dispatcher", 1002, &live())
            .unwrap();
        assert_eq!(queue.batch(&batch_id).unwrap().attempts, 0);
        queue.unlock_batch(&batch_id, &live());
        // A fresh take after unlock still does not bump; a
        // routed failure does, once.
        queue
            .lock_batch(&batch_id, "submitter", 1003, &live())
            .unwrap();
        queue.unlock_batch(&batch_id, &live());
        assert_eq!(queue.batch(&batch_id).unwrap().attempts, 0);
        assert_eq!(queue.record_batch_failure(&batch_id, &live()), 1);
        assert_eq!(queue.batch(&batch_id).unwrap().attempts, 1);
        assert_eq!(queue.batch(&batch_id).unwrap().status, "pending");
    }

    #[test]
    fn batch_filing_builds_stamp_verdict_and_mirrors_sr() {
        let (mut queue, _dir, batch_id) = proven_batch_queue();
        let filed = queue
            .record_batch_pending_filing(&batch_id, false, &live())
            .unwrap();
        assert_eq!(filed, vec!["pkg0", "pkg1", "pkg2"]);
        let batch = queue.batch(&batch_id).unwrap().clone();
        let filing = batch.pending_filing.clone().unwrap();
        assert_eq!(filing.source_packages, vec!["pkg0", "pkg1", "pkg2"]);
        assert_eq!(filing.identity.source_revs.len(), 3);
        assert_eq!(batch.batch_stamp.as_deref(), Some(filing.tree.as_str()));
        let verdict = batch.ocr_verdict.clone().unwrap();
        assert_eq!(verdict.tree(), filing.tree);
        assert!(verdict.findings().is_empty());
        assert!(filing.description.contains("Coordinated release"));
        // Members carry no pending filing of their own.
        assert!(queue.entries().iter().all(|e| e.pending_filing.is_none()));
        // One cap slot for the batch.
        assert!(queue.reserve_sr_slot_batch(Some(1), &batch_id));
        assert!(!queue.reserve_sr_slot_batch(Some(1), "batch-other"));
        queue.release_sr_slot_batch(&batch_id);
        // Filing mirrors the SR id and one filed_at everywhere.
        queue
            .mark_batch_filed(&batch_id, "4242", "", &live())
            .unwrap();
        let batch = queue.batch(&batch_id).unwrap();
        assert_eq!(batch.sr_id.as_deref(), Some("4242"));
        assert_eq!(batch.status, "done");
        let filed_at = batch.filed_at.clone().unwrap();
        for entry in queue.entries() {
            assert_eq!(entry.sr_id.as_deref(), Some("4242"));
            assert_eq!(entry.filed_at.as_deref(), Some(filed_at.as_str()));
            assert_eq!(entry.status, "done");
        }
        // The shared SR spends one cap slot, not three.
        assert!(queue.no_sr_slot_left(Some(1)));
        assert!(!queue.no_sr_slot_left(Some(2)));
    }

    #[test]
    fn member_tree_move_invalidates_batch_filing() {
        let (mut queue, _dir, batch_id) = proven_batch_queue();
        queue
            .record_batch_pending_filing(&batch_id, false, &live())
            .unwrap();
        let mut moved = member_filing("pkg1");
        moved.tree = member_tree("pkg1-moved");
        queue
            .record_batch_member_filing(&batch_id, "pkg1", moved, &live())
            .unwrap();
        let batch = queue.batch(&batch_id).unwrap();
        assert!(batch.pending_filing.is_none());
        assert!(batch.batch_stamp.is_none());
        assert!(batch.ocr_verdict.is_none());
    }

    #[test]
    fn split_and_dissolve_return_members_to_solo() {
        let (mut queue, _dir, batch_id) = proven_batch_queue();
        assert!(!queue.split_batch_member(&batch_id, "pkg2", &live()));
        assert_eq!(queue.batch(&batch_id).unwrap().members.len(), 2);
        let split = queue
            .entries()
            .iter()
            .find(|e| e.package == "pkg2")
            .unwrap();
        assert!(split.batch_id.is_none());
        // Below two the batch dissolves; the last member is solo.
        assert!(queue.split_batch_member(&batch_id, "pkg1", &live()));
        assert!(queue.batches().is_empty());
        assert!(queue.entries().iter().all(|e| e.batch_id.is_none()));
    }

    #[test]
    fn batch_decide_hold_retry_partial_and_testing_approval() {
        let (mut queue, _dir, batch_id) = proven_batch_queue();
        // approve-testing needs a standing batch stamp.
        assert!(
            queue
                .record_batch_decision(&batch_id, "approve-testing", "tom", &live())
                .is_err()
        );
        queue
            .record_batch_pending_filing(&batch_id, true, &live())
            .unwrap();
        queue
            .record_batch_decision(&batch_id, "approve-testing", "tom", &live())
            .unwrap();
        let batch = queue.batch(&batch_id).unwrap();
        assert_eq!(
            batch.testing_approved_stamp.as_deref(),
            batch.batch_stamp.as_deref()
        );
        // Escalate, then file-partial with every member proven.
        queue.escalate_batch(&batch_id, "blocked", Some("pkg0"), None, &live());
        assert!(
            queue
                .batch(&batch_id)
                .unwrap()
                .escalation_reason
                .as_deref()
                .unwrap()
                .contains("3 members")
        );
        queue
            .record_batch_decision(&batch_id, "hold", "tom", &live())
            .unwrap();
        assert_eq!(queue.batch(&batch_id).unwrap().status, "escalated");
        queue
            .record_batch_decision(&batch_id, "file-partial", "tom", &live())
            .unwrap();
        let batch = queue.batch(&batch_id).unwrap();
        assert!(batch.partial_approved);
        assert_eq!(batch.status, "pending");
        // Unknown decisions refuse.
        assert!(
            queue
                .record_batch_decision(&batch_id, "whatever", "tom", &live())
                .is_err()
        );
    }

    #[test]
    fn batch_stamp_is_order_insensitive_and_tree_sensitive() {
        let a = batch_stamp(&[("pkg0".into(), "t0".into()), ("pkg1".into(), "t1".into())]);
        let b = batch_stamp(&[("pkg1".into(), "t1".into()), ("pkg0".into(), "t0".into())]);
        assert_eq!(a, b);
        let c = batch_stamp(&[
            ("pkg0".into(), "t0".into()),
            ("pkg1".into(), "t1-moved".into()),
        ]);
        assert_ne!(a, c);
    }

    #[test]
    fn split_decision_holds_all_with_dependents_or_unknown_graph() {
        let members = vec!["pkg0".to_string(), "pkg1".to_string(), "pkg2".to_string()];
        let mut deps: std::collections::BTreeMap<String, std::collections::BTreeSet<String>> =
            std::collections::BTreeMap::new();
        deps.insert("pkg0".into(), Default::default());
        deps.insert("pkg1".into(), ["pkg0".to_string()].into());
        deps.insert("pkg2".into(), Default::default());
        assert_eq!(
            split_decision("pkg0", &members, Some(&deps)),
            SplitDecision::HoldAll {
                dependents: vec!["pkg1".to_string()]
            }
        );
        assert_eq!(
            split_decision("pkg1", &members, Some(&deps)),
            SplitDecision::SafeSplit
        );
        assert_eq!(
            split_decision("pkg0", &members, None),
            SplitDecision::HoldAllUnknown
        );
        // An incomplete graph (a member absent) never splits.
        let mut incomplete = deps.clone();
        incomplete.remove("pkg2");
        assert_eq!(
            split_decision("pkg1", &members, Some(&incomplete)),
            SplitDecision::HoldAllUnknown
        );
    }

    #[test]
    fn classify_failure_by_kind_and_reason_not_handoff_kind() {
        // The worker attaches LLM handoffs to deterministic
        // failures: kind alone must not read transient.
        let entry = entry("pkg0", "24.08", "24.12");
        let llm = HandoffRecord::from_entry(
            &entry,
            crate::queue::HandoffKind::Llm,
            "plan",
            Vec::new(),
            "build failed: spec error",
            "",
            None,
        );
        assert_eq!(
            classify_failure(Some(&llm), "build failed: spec error", false),
            BatchFailureClass::Deterministic
        );
        // A stuck backend stop is transient; transport too.
        assert_eq!(
            classify_failure(Some(&llm), "backend stopped mid-item", true),
            BatchFailureClass::Transient
        );
        assert_eq!(
            classify_failure(None, "network transport error", false),
            BatchFailureClass::Transient
        );
        // Already-landed skips are landed, not failures.
        assert_eq!(
            classify_failure(None, "devel already has 24.12", false),
            BatchFailureClass::AlreadyLanded
        );
        assert_eq!(
            classify_failure(None, "open submit request already targets it", false),
            BatchFailureClass::AlreadyLanded
        );
    }

    #[test]
    fn classify_failure_transient_markers_are_token_bounded() {
        // Marker substrings inside other words or version
        // numbers are not transport evidence.
        for reason in [
            "networkmanager build failed: spec error",
            "version 502.1 does not parse",
            "connectionpool test failed",
            "the timeouts table is wrong",
        ] {
            assert_eq!(
                classify_failure(None, reason, false),
                BatchFailureClass::Deterministic,
                "{reason}"
            );
        }
        for reason in [
            "connection refused by the forge",
            "request timed out",
            "HTTP 503 from the forge",
            "spawn failed: no container runtime",
        ] {
            assert_eq!(
                classify_failure(None, reason, false),
                BatchFailureClass::Transient,
                "{reason}"
            );
        }
    }

    #[test]
    fn go_with_nits_member_records_filing_and_waives_by_stamp() {
        let (mut queue, _dir, batch_id) = proven_batch_queue();
        // Re-prove pkg1 with a GO-with-nits verdict.
        let tree = member_tree("pkg1");
        queue
            .record_ocr_verdict(
                "pkg1",
                "",
                crate::worker::OcrVerdict::go_with_nits(
                    tree.clone(),
                    "grader".to_string(),
                    None,
                    "100".to_string(),
                    vec![crate::worker::OcrFinding {
                        file: "pkg1.spec".to_string(),
                        line: 3,
                        evidence: "nit".to_string(),
                        grade: crate::worker::OcrGrade::Nit,
                    }],
                )
                .unwrap(),
                &tree,
                &live(),
            )
            .unwrap();
        // The filing records (no error loop, no lock standing)
        // carrying the nits in the combined verdict.
        let filed = queue
            .record_batch_pending_filing(&batch_id, false, &live())
            .unwrap();
        assert_eq!(filed.len(), 3);
        let batch = queue.batch(&batch_id).unwrap();
        assert!(batch.lock.is_none());
        assert_eq!(batch.ocr_verdict.as_ref().unwrap().findings().len(), 1);
        // Waive-nits needs the escalated hold; then binds the stamp.
        assert!(
            queue
                .record_batch_decision(&batch_id, "waive-nits", "tom", &live())
                .is_err()
        );
        queue.escalate_batch(&batch_id, "nits hold", Some("pkg1"), None, &live());
        queue
            .record_batch_decision(&batch_id, "waive-nits", "tom", &live())
            .unwrap();
        let batch = queue.batch(&batch_id).unwrap();
        assert_eq!(batch.status, "pending");
        assert_eq!(
            batch.nits_waived_stamp.as_deref(),
            batch.batch_stamp.as_deref()
        );
        // Retry instead is the fix round: only the nits
        // member's proof clears.
        queue.escalate_batch(&batch_id, "nits hold", Some("pkg1"), None, &live());
        queue
            .record_batch_decision(&batch_id, "retry", "tom", &live())
            .unwrap();
        let batch = queue.batch(&batch_id).unwrap();
        assert!(!batch.member_proven("pkg1"));
        assert!(batch.member_proven("pkg0"));
        assert!(batch.pending_filing.is_none());
        assert!(
            batch.nits_waived_stamp.is_none(),
            "the fix round clears the waiver with the proof"
        );
        assert_eq!(batch.attempts, 0, "human retry resets the budget");
    }

    #[test]
    fn member_testing_stamp_holds_batch_and_partial_filing_releases_unfiled() {
        let (mut queue, _dir, batch_id) = proven_batch_queue();
        // pkg2 blocks; pkg0/pkg1 proven subset, pkg0 proven in
        // testing. Drop pkg2's proof and approve partial.
        queue.clear_batch_member_proof(&batch_id, "pkg2", &live());
        queue.mark_testing_for("pkg0", "", &live()).unwrap();
        queue.escalate_batch(&batch_id, "blocked", Some("pkg2"), None, &live());
        queue
            .record_batch_decision(&batch_id, "file-partial", "tom", &live())
            .unwrap();
        let filed = queue
            .record_batch_pending_filing(&batch_id, false, &live())
            .unwrap();
        assert_eq!(filed, vec!["pkg0", "pkg1"]);
        assert!(
            queue.batch(&batch_id).unwrap().testing,
            "a testing-stamped member holds the batch live-flip or not"
        );
        queue
            .mark_batch_filed(&batch_id, "4242", "", &live())
            .unwrap();
        let batch = queue.batch(&batch_id).unwrap();
        assert_eq!(batch.members, vec!["pkg0", "pkg1"]);
        let unfiled = queue.find("pkg2").unwrap();
        assert!(unfiled.batch_id.is_none(), "unfiled member released");
        assert_eq!(unfiled.status, "escalated");
        assert!(
            unfiled
                .escalation_reason
                .as_deref()
                .unwrap()
                .contains("solo handling")
        );
    }

    #[test]
    fn stale_submitter_batch_lock_reclaims_with_intent_standing() {
        let (mut queue, _dir, batch_id) = proven_batch_queue();
        queue
            .record_batch_pending_filing(&batch_id, false, &live())
            .unwrap();
        queue.set_batch_action_intent(&batch_id, "file batch", &live());
        queue
            .lock_batch(&batch_id, "submitter", 1000, &live())
            .unwrap();
        assert_eq!(queue.batch(&batch_id).unwrap().status, "in_progress");
        // Fresh lock: no reclaim. Stale (reclaimable): drops,
        // filing and intent stand for exact reconciliation.
        assert!(!queue.reclaim_stale_batch_lock(&batch_id, 1001, &live()));
        let later = 1000 + 7200;
        assert!(queue.reclaim_stale_batch_lock(&batch_id, later, &live()));
        let batch = queue.batch(&batch_id).unwrap();
        assert_eq!(batch.status, "pending");
        assert!(batch.lock.is_none());
        assert!(batch.pending_filing.is_some());
        assert!(batch.action_intent.is_some());
    }

    #[test]
    fn disk_merge_adopts_cli_batch_decision() {
        let (mut queue, dir, batch_id) = proven_batch_queue();
        queue.escalate_batch(&batch_id, "blocked", Some("pkg0"), None, &live());
        queue.save(&live()).unwrap();
        let path = dir.path().join("queue.json");
        // A CLI writer records file-partial on disk while the
        // daemon holds the escalated copy in memory.
        let text = std::fs::read_to_string(&path).unwrap();
        let mut value: serde_json::Value = serde_json::from_str(&text).unwrap();
        value["batches"][0]["decision"] = "file-partial".into();
        value["batches"][0]["decided_by"] = "tom".into();
        value["batches"][0]["partial_approved"] = true.into();
        value["batches"][0]["status"] = "pending".into();
        value["batches"][0]["escalation_reason"] = serde_json::Value::Null;
        value["batches"][0]["blocking_member"] = serde_json::Value::Null;
        std::fs::write(&path, serde_json::to_string_pretty(&value).unwrap()).unwrap();
        queue.merge_disk_changes().unwrap();
        let batch = queue.batch(&batch_id).unwrap();
        assert_eq!(batch.decision.as_deref(), Some("file-partial"));
        assert!(batch.partial_approved);
        assert_eq!(batch.status, "pending");
        assert!(batch.escalation_reason.is_none());
        // And the daemon save does not overwrite it back.
        queue.save(&live()).unwrap();
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(text.contains("file-partial"), "{text}");
    }

    #[test]
    fn batch_brief_carries_handoff_retry_context() {
        let (mut queue, _dir, batch_id) = proven_batch_queue();
        let entry = entry("pkg0", "24.08", "24.12");
        let handoff = HandoffRecord::from_entry(
            &entry,
            crate::queue::HandoffKind::Llm,
            "build",
            Vec::new(),
            "sibling library not yet built",
            "evidence-pointer",
            None,
        );
        queue.set_batch_handoff(&batch_id, Some(handoff), &live());
        let batch = queue.batch(&batch_id).unwrap().clone();
        let context = BatchPlanContext::from_batch(&batch, "home:alice:branches:x", &batch.members);
        let brief = context.brief_section("pkg0");
        assert!(brief.contains("Retry context"), "{brief}");
        assert!(brief.contains("sibling library not yet built"), "{brief}");
    }

    #[test]
    fn grouping_records_renamed_devel_branch_names_in_residue() {
        let batches = group_batches(
            &entries(3),
            3,
            &BTreeSet::new(),
            |e| {
                if e.package == "pkg1" {
                    DevelResolution::ResolvedNamed {
                        project: "KDE:Gear".into(),
                        package: "pkg1-devel".into(),
                    }
                } else {
                    DevelResolution::ResolvedNamed {
                        project: "KDE:Gear".into(),
                        package: e.package.clone(),
                    }
                }
            },
            "100",
        );
        assert_eq!(batches.len(), 1);
        let known = batches[0].known_branch_packages();
        for name in ["pkg0", "pkg1", "pkg1-devel", "pkg2"] {
            assert!(
                known.iter().any(|known| known == name),
                "{name} in {known:?}"
            );
        }
    }

    #[test]
    fn split_and_proof_clear_retain_branch_residue() {
        let (mut queue, _dir, batch_id) = proven_batch_queue();
        // pkg2 proves under its renamed devel branch name.
        let mut renamed = member_filing("pkg2");
        renamed.source_packages = vec!["pkg2-devel".to_string()];
        queue
            .record_batch_member_filing(&batch_id, "pkg2", renamed, &live())
            .unwrap();
        // Split out: members and filings drop it, the residue
        // keeps both names for occupancy.
        assert!(!queue.split_batch_member(&batch_id, "pkg2", &live()));
        let batch = queue.batch(&batch_id).unwrap();
        assert!(!batch.members.iter().any(|member| member == "pkg2"));
        let known = batch.known_branch_packages();
        for name in ["pkg2", "pkg2-devel"] {
            assert!(
                known.iter().any(|known| known == name),
                "{name} in {known:?}"
            );
        }
        // Proof clear likewise, and it clears a standing
        // partial approval with the subset it approved.
        let (mut queue, _dir, batch_id) = proven_batch_queue();
        queue.escalate_batch(&batch_id, "blocked", Some("pkg2"), None, &live());
        queue
            .record_batch_decision(&batch_id, "file-partial", "tom", &live())
            .unwrap();
        assert!(queue.batch(&batch_id).unwrap().partial_approved);
        queue.clear_batch_member_proof(&batch_id, "pkg1", &live());
        let batch = queue.batch(&batch_id).unwrap();
        assert!(
            !batch.partial_approved,
            "the approved subset no longer stands"
        );
        assert!(
            batch
                .known_branch_packages()
                .iter()
                .any(|name| name == "pkg1"),
            "cleared member stays known residue"
        );
    }

    #[test]
    fn retry_and_hold_supersede_partial_approval() {
        let (mut queue, _dir, batch_id) = proven_batch_queue();
        queue.clear_batch_member_proof(&batch_id, "pkg2", &live());
        queue.escalate_batch(&batch_id, "blocked", Some("pkg2"), None, &live());
        queue
            .record_batch_decision(&batch_id, "file-partial", "tom", &live())
            .unwrap();
        assert!(queue.batch(&batch_id).unwrap().partial_approved);
        // The subset filing re-escalates (nits, a refusal);
        // the human retry is the fix round re-driving the
        // whole batch, never the early partial filing past
        // the cleared member.
        queue.escalate_batch(&batch_id, "nits hold", Some("pkg1"), None, &live());
        queue
            .record_batch_decision(&batch_id, "retry", "tom", &live())
            .unwrap();
        let batch = queue.batch(&batch_id).unwrap();
        assert!(!batch.partial_approved, "retry clears the partial approval");
        assert_eq!(batch.status, "pending");
        // Hold likewise: a held release keeps no standing
        // partial approval for a later waive/testing decide
        // to file past.
        queue.escalate_batch(&batch_id, "blocked", Some("pkg2"), None, &live());
        queue
            .record_batch_decision(&batch_id, "file-partial", "tom", &live())
            .unwrap();
        queue.escalate_batch(&batch_id, "blocked again", Some("pkg2"), None, &live());
        queue
            .record_batch_decision(&batch_id, "hold", "tom", &live())
            .unwrap();
        let batch = queue.batch(&batch_id).unwrap();
        assert!(!batch.partial_approved, "hold clears the partial approval");
        assert_eq!(batch.status, "escalated");
    }

    /// Record one batch decision the way the CLI does: a
    /// coordinated disk action beside the daemon's in-memory
    /// queue, landing on disk for the daemon save merge.
    fn cli_batch_decide(path: &str, batch_id: &str, decision: &str) {
        let batch_id = batch_id.to_string();
        let decision = decision.to_string();
        crate::queue::coordinated_disk_action(
            path,
            &live(),
            crate::notify::Notifier::disabled(),
            |store| {
                store
                    .record_batch_decision(&batch_id, &decision, "tom", &live())
                    .map(|()| ((), true))
            },
        )
        .unwrap();
    }

    #[test]
    fn disk_merge_adopts_cli_nits_retry_proof_clear_and_repeat_retry() {
        let (mut queue, dir, batch_id) = proven_batch_queue();
        // pkg1 proves GO-with-nits; the batch filing stands
        // escalated on the nits hold.
        let tree = member_tree("pkg1");
        queue
            .record_ocr_verdict(
                "pkg1",
                "",
                crate::worker::OcrVerdict::go_with_nits(
                    tree.clone(),
                    "grader".to_string(),
                    None,
                    "100".to_string(),
                    vec![crate::worker::OcrFinding {
                        file: "pkg1.spec".to_string(),
                        line: 3,
                        evidence: "nit".to_string(),
                        grade: crate::worker::OcrGrade::Nit,
                    }],
                )
                .unwrap(),
                &tree,
                &live(),
            )
            .unwrap();
        queue
            .record_batch_pending_filing(&batch_id, false, &live())
            .unwrap();
        queue.escalate_batch(&batch_id, "nits hold", Some("pkg1"), None, &live());
        queue.save(&live()).unwrap();
        let path = dir.path().join("queue.json");
        let path = path.to_str().unwrap();
        // CLI retry (fix round) clears pkg1's proof on disk;
        // the daemon merge adopts the full effect, not only
        // the decision fields, or the submitter re-escalates
        // on the stale proof.
        cli_batch_decide(path, &batch_id, "retry");
        queue.merge_disk_changes().unwrap();
        let batch = queue.batch(&batch_id).unwrap();
        assert_eq!(batch.decision.as_deref(), Some("retry"));
        assert_eq!(batch.decision_seq, 1);
        assert_eq!(batch.status, "pending");
        assert!(!batch.member_proven("pkg1"), "proof clear adopted");
        assert!(batch.member_proven("pkg0"), "sibling proof stands");
        assert!(batch.pending_filing.is_none(), "filing clear adopted");
        assert!(batch.batch_stamp.is_none(), "stamp clear adopted");
        assert!(batch.ocr_verdict.is_none(), "verdict clear adopted");
        let pkg1 = queue.find("pkg1").unwrap();
        assert!(pkg1.gate_stamp.is_none(), "entry stamp clear adopted");
        assert!(pkg1.ocr_verdict.is_none(), "entry verdict clear adopted");
        // The daemon save after adopting refreshes the
        // snapshot the next merge judges against.
        queue.save(&live()).unwrap();
        // The batch re-escalates with attempts spent; the
        // same decider retries again. Same decision/decider
        // pair: only the sequence tells the merge this is a
        // fresh write.
        queue.record_batch_failure(&batch_id, &live());
        queue.record_batch_failure(&batch_id, &live());
        queue.escalate_batch(&batch_id, "blocked again", Some("pkg1"), None, &live());
        queue.save(&live()).unwrap();
        cli_batch_decide(path, &batch_id, "retry");
        queue.merge_disk_changes().unwrap();
        let batch = queue.batch(&batch_id).unwrap();
        assert_eq!(batch.decision_seq, 2, "repeat retry adopted");
        assert_eq!(batch.status, "pending");
        assert_eq!(batch.attempts, 0, "repeat retry resets the budget");
        assert!(batch.escalation_reason.is_none());
    }

    #[test]
    fn disk_merge_adopts_repeat_waive_nits_and_approve_testing() {
        // Repeat waive-nits by the same decider.
        let (mut queue, dir, batch_id) = proven_batch_queue();
        let tree = member_tree("pkg1");
        queue
            .record_ocr_verdict(
                "pkg1",
                "",
                crate::worker::OcrVerdict::go_with_nits(
                    tree.clone(),
                    "grader".to_string(),
                    None,
                    "100".to_string(),
                    vec![crate::worker::OcrFinding {
                        file: "pkg1.spec".to_string(),
                        line: 3,
                        evidence: "nit".to_string(),
                        grade: crate::worker::OcrGrade::Nit,
                    }],
                )
                .unwrap(),
                &tree,
                &live(),
            )
            .unwrap();
        queue
            .record_batch_pending_filing(&batch_id, false, &live())
            .unwrap();
        queue.escalate_batch(&batch_id, "nits hold", Some("pkg1"), None, &live());
        queue.save(&live()).unwrap();
        let path = dir.path().join("queue.json");
        let path = path.to_str().unwrap();
        cli_batch_decide(path, &batch_id, "waive-nits");
        queue.merge_disk_changes().unwrap();
        let batch = queue.batch(&batch_id).unwrap();
        assert_eq!(batch.status, "pending");
        assert_eq!(
            batch.nits_waived_stamp.as_deref(),
            batch.batch_stamp.as_deref()
        );
        queue.save(&live()).unwrap();
        queue.escalate_batch(&batch_id, "nits hold again", Some("pkg1"), None, &live());
        queue.save(&live()).unwrap();
        cli_batch_decide(path, &batch_id, "waive-nits");
        queue.merge_disk_changes().unwrap();
        let batch = queue.batch(&batch_id).unwrap();
        assert_eq!(batch.decision_seq, 2, "repeat waive adopted");
        assert_eq!(batch.status, "pending");
        assert!(batch.escalation_reason.is_none());
        drop(queue);
        drop(dir);
        // Repeat approve-testing by the same decider, after
        // the approval cleared with a rebuilt filing.
        let (mut queue, dir, batch_id) = proven_batch_queue();
        queue
            .record_batch_pending_filing(&batch_id, true, &live())
            .unwrap();
        queue.save(&live()).unwrap();
        let path = dir.path().join("queue.json");
        let path = path.to_str().unwrap();
        cli_batch_decide(path, &batch_id, "approve-testing");
        queue.merge_disk_changes().unwrap();
        let stamp = queue.batch(&batch_id).unwrap().batch_stamp.clone();
        assert_eq!(
            queue.batch(&batch_id).unwrap().testing_approved_stamp,
            stamp
        );
        queue.save(&live()).unwrap();
        queue.clear_batch_pending_filing(&batch_id, &live());
        queue
            .record_batch_pending_filing(&batch_id, true, &live())
            .unwrap();
        assert!(
            queue
                .batch(&batch_id)
                .unwrap()
                .testing_approved_stamp
                .is_none()
        );
        queue.save(&live()).unwrap();
        cli_batch_decide(path, &batch_id, "approve-testing");
        queue.merge_disk_changes().unwrap();
        let batch = queue.batch(&batch_id).unwrap();
        assert_eq!(batch.decision_seq, 2, "repeat approve-testing adopted");
        assert_eq!(batch.testing_approved_stamp, stamp);
    }

    #[test]
    fn disk_merge_keeps_memory_proof_clear_beside_cli_decision() {
        // Proven batch saved; the daemon then clears pkg1's
        // proof in memory (a NO-GO scoped to pkg1) while a CLI
        // approve-testing lands on disk against the pre-clear
        // stamp. The disk filing for pkg1 is unchanged since
        // the snapshot, so the merge must keep it cleared —
        // re-adding it resurrects a proof whose entry stamp
        // and verdict are gone, the batch filing cannot
        // rebuild, and no decide action recovers it (retry
        // only clears nits proofs).
        let (mut queue, dir, batch_id) = proven_batch_queue();
        queue
            .record_batch_pending_filing(&batch_id, true, &live())
            .unwrap();
        queue.save(&live()).unwrap();
        let path = dir.path().join("queue.json");
        let path = path.to_str().unwrap();
        queue.clear_batch_member_proof(&batch_id, "pkg1", &live());
        cli_batch_decide(path, &batch_id, "approve-testing");
        queue.merge_disk_changes().unwrap();
        let batch = queue.batch(&batch_id).unwrap().clone();
        assert_eq!(batch.decision.as_deref(), Some("approve-testing"));
        assert!(!batch.member_proven("pkg1"), "memory proof clear stands");
        assert!(batch.member_proven("pkg0"), "sibling proof stands");
        assert!(batch.member_proven("pkg2"), "sibling proof stands");
        assert!(batch.pending_filing.is_none(), "filing clear stands");
        assert!(batch.batch_stamp.is_none(), "stamp clear stands");
        assert!(batch.ocr_verdict.is_none(), "verdict clear stands");
        assert!(
            queue.batch_filing_members(&batch).is_none(),
            "not fully proven and no partial approval: pkg1 re-runs"
        );
        // Decide recovery: escalate and file the proven
        // subset; the rebuilt filing excludes pkg1.
        queue.escalate_batch(&batch_id, "blocked", Some("pkg1"), None, &live());
        queue
            .record_batch_decision(&batch_id, "file-partial", "tom", &live())
            .unwrap();
        let filed = queue
            .record_batch_pending_filing(&batch_id, true, &live())
            .unwrap();
        assert_eq!(filed, vec!["pkg0".to_string(), "pkg2".to_string()]);
        let batch = queue.batch(&batch_id).unwrap();
        assert_eq!(
            batch.pending_filing.as_ref().unwrap().source_packages,
            vec!["pkg0".to_string(), "pkg2".to_string()]
        );
    }

    #[test]
    fn disk_merge_keeps_memory_split_beside_cli_decision() {
        // Sibling shape of the proof-clear resurrection: the
        // daemon splits pkg2 out in memory while a CLI
        // approve-testing lands on disk. The unchanged disk
        // member list and filing must not resurrect pkg2; its
        // name stands in the residue memory recorded.
        let (mut queue, dir, batch_id) = proven_batch_queue();
        queue
            .record_batch_pending_filing(&batch_id, true, &live())
            .unwrap();
        queue.save(&live()).unwrap();
        let path = dir.path().join("queue.json");
        let path = path.to_str().unwrap();
        assert!(!queue.split_batch_member(&batch_id, "pkg2", &live()));
        cli_batch_decide(path, &batch_id, "approve-testing");
        queue.merge_disk_changes().unwrap();
        let batch = queue.batch(&batch_id).unwrap();
        assert_eq!(batch.members, vec!["pkg0".to_string(), "pkg1".to_string()]);
        assert!(!batch.member_proven("pkg2"), "split member stays out");
        assert!(batch.member_proven("pkg0") && batch.member_proven("pkg1"));
        assert!(
            batch.branch_residue.iter().any(|name| name == "pkg2"),
            "split member stays known residue: {:?}",
            batch.branch_residue
        );
        assert!(batch.pending_filing.is_none(), "filing clear stands");
    }

    #[test]
    fn disk_merge_adopts_disk_added_and_disk_changed_member_filings() {
        // Disk-added: pkg2's proof stands cleared in the
        // snapshot; a coordinated disk writer re-records it
        // beside a retry decision, and the merge adopts it.
        let (mut queue, dir, batch_id) = proven_batch_queue();
        queue.clear_batch_member_proof(&batch_id, "pkg2", &live());
        queue.escalate_batch(&batch_id, "blocked", Some("pkg2"), None, &live());
        queue.save(&live()).unwrap();
        let path = dir.path().join("queue.json");
        let path = path.to_str().unwrap();
        {
            let batch_id = batch_id.clone();
            crate::queue::coordinated_disk_action(
                path,
                &live(),
                crate::notify::Notifier::disabled(),
                |store| {
                    store.record_batch_member_filing(
                        &batch_id,
                        "pkg2",
                        member_filing("pkg2"),
                        &live(),
                    )?;
                    store
                        .record_batch_decision(&batch_id, "retry", "tom", &live())
                        .map(|()| ((), true))
                },
            )
            .unwrap();
        }
        queue.merge_disk_changes().unwrap();
        let batch = queue.batch(&batch_id).unwrap();
        assert!(batch.member_proven("pkg2"), "disk-added filing adopts");
        assert_eq!(batch.status, "pending");
        drop(queue);
        drop(dir);

        // Disk-changed: pkg1's filing moves to a new tree on
        // disk beside a retry decision; the moved filing and
        // its pending-filing/stamp clears adopt over the
        // unchanged memory copies.
        let (mut queue, dir, batch_id) = proven_batch_queue();
        queue
            .record_batch_pending_filing(&batch_id, false, &live())
            .unwrap();
        queue.save(&live()).unwrap();
        let path = dir.path().join("queue.json");
        let path = path.to_str().unwrap();
        {
            let batch_id = batch_id.clone();
            crate::queue::coordinated_disk_action(
                path,
                &live(),
                crate::notify::Notifier::disabled(),
                |store| {
                    let mut moved = member_filing("pkg1");
                    moved.tree = member_tree("pkg1-moved");
                    store.record_batch_member_filing(&batch_id, "pkg1", moved, &live())?;
                    store.escalate_batch(&batch_id, "blocked", Some("pkg1"), None, &live());
                    store
                        .record_batch_decision(&batch_id, "retry", "tom", &live())
                        .map(|()| ((), true))
                },
            )
            .unwrap();
        }
        queue.merge_disk_changes().unwrap();
        let batch = queue.batch(&batch_id).unwrap();
        let pkg1 = batch
            .member_filings
            .iter()
            .find(|filing| filing.package == "pkg1")
            .expect("pkg1 filing stands");
        assert_eq!(
            pkg1.filing.tree,
            member_tree("pkg1-moved"),
            "disk change adopts"
        );
        assert!(batch.pending_filing.is_none(), "filing clear adopts");
        assert!(batch.batch_stamp.is_none(), "stamp clear adopts");
    }

    #[test]
    fn batch_description_stays_inside_validator_bounds() {
        let batches = group_batches(
            &entries(40),
            2,
            &BTreeSet::new(),
            |_| DevelResolution::Resolved("KDE:Gear".into()),
            "100",
        );
        let description = batch_description(&batches[0], &batches[0].members);
        assert!(description.chars().count() <= 1000, "{description}");
        for line in description.lines() {
            if line.starts_with("- ") {
                assert!(line.chars().count() <= 100, "{line}");
            }
        }
        assert!(description.lines().next().unwrap().chars().count() <= 160);
    }

    #[test]
    fn batch_hold_cause_names_spent_budget_past_the_cap() {
        // Attempts remaining: the trust hold is named. Past
        // the cap the message must not promise attempts
        // remaining.
        let held = batch_hold_cause("member failed", 1, 1, "human");
        assert!(held.contains("trust.unknown is human"), "{held}");
        assert!(held.contains("attempts remaining"), "{held}");
        let spent = batch_hold_cause("member failed", 2, 1, "human");
        assert!(spent.contains("attempt budget is spent"), "{spent}");
        assert!(!spent.contains("attempts remaining"), "{spent}");
    }
}
