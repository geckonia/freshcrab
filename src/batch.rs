//! Batched (coordinated-release) updates: the grouping pass and
//! the batch record (see `docs/batched-updates.md`).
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
/// configure (`batch_min_size`): below it, solo submissions are
/// cheaper than batch machinery and a shared version pair is not
/// yet evidence. The config default is 0 (grouping disabled)
/// until batch dispatch lands; a lab proving the route lowers
/// the minimum in its own config.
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
        self.status == "pending" && self.lock.is_none()
    }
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
}
