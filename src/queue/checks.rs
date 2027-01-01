use super::{GuardedSave, Queue, QueueError};
use crate::{config::Config, dry_run::DryRun, target::Target};
use serde::{Deserialize, Serialize};

pub(crate) const LIMIT: usize = 32;
const COOLDOWN: u64 = 300;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Check {
    pub id: u64,
    #[serde(default)]
    pub instance: String,
    pub package: String,
    pub requested_at: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub completed_at: Option<u64>,
    pub outcome: Outcome,
}

impl Check {
    fn cooling_down(&self, now: u64) -> bool {
        let start = self.requested_at.max(self.completed_at.unwrap_or_default());
        now.saturating_sub(start) < COOLDOWN
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Outcome {
    Pending,
    Current,
    InFlight,
    Queued,
    OutsideScope,
    InstanceChanged,
    Deferred,
    Overridden,
    AuthRejected,
    Failed,
    ScopeFailed,
    Filed,
    Escalated,
}

impl Outcome {
    pub fn label(self) -> &'static str {
        match self {
            Self::Pending => "Pending · waiting for the planner",
            Self::Current => "No update · no newer confirmed version",
            Self::InFlight => "Already in flight",
            Self::Queued => "Queued · normal planner gates apply",
            Self::OutsideScope => "Blocked · outside the current Factory scope",
            Self::InstanceChanged => "Blocked · the default OBS instance changed",
            Self::Deferred => "Deferred · devel version, submission or queue gate",
            Self::Overridden => "Deferred · package override (see daemon log)",
            Self::AuthRejected => "Failed · OBS authentication rejected",
            Self::Failed => "Failed · package or upstream check unavailable",
            Self::ScopeFailed => "Failed · could not verify Factory scope",
            Self::Filed => "Deferred · inspect the previous filing before retrying",
            Self::Escalated => "Escalated · previous submission declined",
        }
    }
}

pub(crate) fn supported(config: &Config) -> bool {
    config.targets == [Target::Factory]
}

pub(crate) fn instance_key(base: &str) -> Option<String> {
    let base = geectl::obs::ObsClient::normalize_base(base).ok()?;
    let (scheme, address) = base.split_once("://")?;
    Some(format!("obs/{scheme}/{address}"))
}

pub(crate) fn current_instance() -> Option<String> {
    let (base, _) = crate::review_queue::effective_obs_url_and_instances().ok()?;
    instance_key(&base)
}

pub(crate) fn valid(package: &str) -> bool {
    package.len() <= 255 && geectl::obs_name::valid_obs_name(package)
}

/// The first expendable check at the cap: completed and past
/// its cooldown, oldest first. Pending and cooling-down
/// checks are never pruned, at admission or at merge.
fn prunable_index(checks: &[Check], now: u64) -> Option<usize> {
    checks
        .iter()
        .position(|c| c.outcome != Outcome::Pending && !c.cooling_down(now))
}

/// Prune expendable checks until the list honours the cap;
/// true when anything went. The merge runs this after
/// adopting a writer's new check beside a pruned check the
/// daemon moved in memory. With nothing expendable (every
/// check pending or cooling down) the list stays past the
/// cap until a later merge or admission after cooldown:
/// pruning a cooling check would break Limited semantics.
pub(crate) fn prune_to_cap(checks: &mut Vec<Check>, now: u64) -> bool {
    let mut pruned = false;
    while checks.len() > LIMIT {
        let Some(index) = prunable_index(checks, now) else {
            break;
        };
        checks.remove(index);
        pruned = true;
    }
    pruned
}

pub(crate) enum Admission {
    Queued(u64),
    Pending(u64),
    Limited(Option<u64>),
    Changed,
}

impl Queue {
    /// Adopt the disk check list whole: the merge oracle
    /// advances with it, or a check adopted here and pruned
    /// before the next save resurrects at the merge (absent
    /// from the oracle, it reads as a writer addition) and
    /// evicts a different expendable check at the cap.
    fn adopt_disk_checks(&mut self, checks: Vec<Check>) {
        self.loaded_update_checks = checks.clone();
        self.update_checks = checks;
    }

    pub(crate) fn request_check(
        &mut self,
        instance: &str,
        package: String,
        now: u64,
        dry_run: &DryRun,
    ) -> Result<Admission, QueueError> {
        // The caller's gate, not a temporary one: the guarded
        // save records its queue-write plan entry on this
        // gate, and a namespace mismatch refuses before
        // admission instead of queueing on the other fork.
        if !self.namespace_matches(dry_run) {
            return Err(QueueError(format!(
                "refusing manual update check for {package}: dry-run mode does not match the {} store namespace; restart to change mode",
                if self.is_shadow() { "shadow" } else { "live" }
            )));
        }
        // Stage on a fresh copy: a failed CAS must leave even the daemon's dirty state intact.
        let mut disk = Self::open_read(self.path())?;
        let checks = &mut disk.update_checks;
        if let Some(last) = checks
            .iter()
            .rev()
            .find(|c| c.instance == instance && c.package == package)
        {
            if last.outcome == Outcome::Pending {
                let id = last.id;
                // Refresh the caller's copy from disk like the
                // queued arm: the snapshot overlay diffs before
                // against after, and a pending check another
                // writer queued must read back during the cycle.
                self.adopt_disk_checks(disk.update_checks);
                return Ok(Admission::Pending(id));
            }
            if last.cooling_down(now) {
                let id = last.id;
                self.adopt_disk_checks(disk.update_checks);
                return Ok(Admission::Limited(Some(id)));
            }
        }
        // Max, not last: a store whose checks are not id-sorted
        // (hand edit, older writer) must not reissue a live id —
        // the merge and the snapshot overlay key checks by id.
        let id = checks
            .iter()
            .map(|c| c.id)
            .max()
            .map_or(1, |id| id.saturating_add(1));
        if checks.len() >= LIMIT {
            let Some(index) = prunable_index(checks, now) else {
                return Ok(Admission::Limited(None));
            };
            checks.remove(index);
        }
        checks.push(Check {
            id,
            instance: instance.to_owned(),
            package,
            requested_at: now,
            completed_at: None,
            outcome: Outcome::Pending,
        });
        match disk.save_if_unmodified(dry_run)? {
            GuardedSave::Changed => Ok(Admission::Changed),
            GuardedSave::Written => {
                self.adopt_disk_checks(disk.update_checks);
                Ok(Admission::Queued(id))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const INSTANCE: &str = "obs/https/api.opensuse.org";

    #[test]
    fn request_check_queues_into_shadow_and_leaves_live_untouched() {
        let dir = crate::test_support::test_tempdir().unwrap();
        let live_path = dir.path().join("queue.json");
        let live = live_path.to_str().unwrap();
        let dry = DryRun::new(true);
        let mut queue = Queue::open_for_mode(live, &dry).unwrap();
        assert!(queue.is_shadow());
        assert!(matches!(
            queue
                .request_check(INSTANCE, "foo".into(), 10, &dry)
                .unwrap(),
            Admission::Queued(_)
        ));
        assert!(!live_path.exists(), "live store must not be created");
        // The caller's gate carries the shadow write in its plan.
        assert!(
            dry.plan().iter().any(
                |line| line.contains("would (shadow): write queue state file")
                    && line.contains("queue.json.dry-run")
            ),
            "plan was: {:?}",
            dry.plan()
        );
        // A mismatched gate refuses before admission, both ways.
        assert!(
            queue
                .request_check(INSTANCE, "bar".into(), 11, &DryRun::new(false))
                .is_err()
        );
        let mut live_queue = Queue::open(live).unwrap();
        assert!(
            live_queue
                .request_check(INSTANCE, "bar".into(), 11, &dry)
                .is_err()
        );
        drop(live_queue);
        assert!(
            !live_path.exists(),
            "mismatch must not create the live store"
        );
        let shadow = Queue::open_read(&format!("{live}.dry-run")).unwrap();
        assert_eq!(shadow.update_checks.len(), 1);
        assert_eq!(shadow.update_checks[0].outcome, Outcome::Pending);
    }

    #[test]
    fn second_dry_writer_fails_without_clobbering_shadow_preview() {
        let dir = crate::test_support::test_tempdir().unwrap();
        let live_path = dir.path().join("queue.json");
        let live = live_path.to_str().unwrap();
        let dry = DryRun::new(true);
        let mut daemon = Queue::open_for_mode(live, &dry).unwrap();
        daemon
            .request_check(INSTANCE, "foo".into(), 10, &dry)
            .unwrap();
        let shadow_path = format!("{live}.dry-run");
        let before = std::fs::read_to_string(&shadow_path).unwrap();
        assert!(before.contains("foo"));
        let second = Queue::open_for_mode(live, &dry);
        assert!(second.is_err(), "second dry writer must fail on the lock");
        assert_eq!(
            std::fs::read_to_string(&shadow_path).unwrap(),
            before,
            "failed second writer must not reseed the daemon preview"
        );
        assert!(!live_path.exists());
    }

    #[test]
    fn live_path_ending_in_shadow_suffix_is_refused() {
        let dir = crate::test_support::test_tempdir().unwrap();
        let path = dir.path().join("queue.json.dry-run");
        let path = path.to_str().unwrap();
        for dry in [DryRun::new(true), DryRun::new(false)] {
            let err = match Queue::open_for_mode(path, &dry) {
                Ok(_) => panic!("suffix path must be refused"),
                Err(e) => e,
            };
            assert!(err.to_string().contains(".dry-run"), "{err}");
            assert!(Queue::open_read_for_mode(path, &dry).is_err());
        }
    }

    #[test]
    fn shadow_seed_carries_comparisons_sidecars() {
        let dir = crate::test_support::test_tempdir().unwrap();
        let live_path = dir.path().join("queue.json");
        let live = live_path.to_str().unwrap();
        std::fs::write(&live_path, "{\"entries\":[],\"reviews\":[]}").unwrap();
        std::fs::write(format!("{live}.comparisons"), "live-comparisons").unwrap();
        std::fs::write(format!("{live}.comparisons.pending"), "live-pending").unwrap();
        let dry = DryRun::new(true);
        let queue = Queue::open_for_mode(live, &dry).unwrap();
        assert!(queue.is_shadow());
        assert_eq!(
            std::fs::read_to_string(format!("{live}.dry-run.comparisons")).unwrap(),
            "live-comparisons"
        );
        assert_eq!(
            std::fs::read_to_string(format!("{live}.dry-run.comparisons.pending")).unwrap(),
            "live-pending"
        );
        drop(queue);
        // Seed-if-missing keeps an existing shadow sidecar.
        std::fs::write(format!("{live}.dry-run.comparisons"), "preview").unwrap();
        let _read = Queue::open_read_for_mode(live, &dry).unwrap();
        assert_eq!(
            std::fs::read_to_string(format!("{live}.dry-run.comparisons")).unwrap(),
            "preview"
        );
        assert_eq!(
            std::fs::read_to_string(format!("{live}.comparisons")).unwrap(),
            "live-comparisons",
            "live sidecar untouched"
        );
    }

    #[test]
    fn update_check_merge_cannot_lose_or_resurrect_a_request() {
        let dir = crate::test_support::test_tempdir().unwrap();
        let path = dir.path().join("queue.json");
        let path = path.to_str().unwrap();
        std::fs::write(path, "[]").unwrap();
        let live = DryRun::new(false);
        let mut daemon = Queue::open(path).unwrap();
        let mut writer = Queue::open_read(path).unwrap();
        assert!(matches!(
            writer
                .request_check(INSTANCE, "foo".into(), 10, &live)
                .unwrap(),
            Admission::Queued(1)
        ));
        assert!(daemon.merge_disk_changes().unwrap());
        let mut stale = Queue::open_read(path).unwrap();
        assert!(matches!(
            writer
                .request_check(INSTANCE, "bar".into(), 20, &live)
                .unwrap(),
            Admission::Queued(2)
        ));
        daemon
            .save_checks_at(&live, &[(1, Outcome::Current)], 20)
            .unwrap();
        assert_eq!(
            stale.save_if_unmodified(&live).unwrap(),
            GuardedSave::Changed
        );
        assert!(stale.merge_disk_changes().unwrap());
        assert_eq!(stale.update_checks[0].outcome, Outcome::Current);
        assert_eq!(stale.update_checks[1].outcome, Outcome::Pending);
        assert!(matches!(
            stale
                .request_check(INSTANCE, "foo".into(), 30, &live)
                .unwrap(),
            Admission::Limited(Some(1))
        ));
        assert!(matches!(
            stale
                .request_check(INSTANCE, "foo".into(), 320, &live)
                .unwrap(),
            Admission::Queued(3)
        ));
        daemon
            .save_checks_at(&live, &[(1, Outcome::Failed)], 330)
            .unwrap();
        assert_eq!(daemon.update_checks[0].outcome, Outcome::Current);
        assert_eq!(daemon.update_checks[0].completed_at, Some(20));
        assert_eq!(daemon.update_checks[2].outcome, Outcome::Pending);
    }

    #[test]
    fn update_check_pruned_on_disk_is_not_resurrected_by_daemon_merge() {
        let dir = crate::test_support::test_tempdir().unwrap();
        let path = dir.path().join("queue.json");
        let path = path.to_str().unwrap();
        let live = DryRun::new(false);
        let mut daemon = Queue::open(path).unwrap();
        for id in 1..=32u64 {
            daemon.update_checks.push(Check {
                id,
                instance: INSTANCE.to_owned(),
                package: format!("pkg{id}"),
                requested_at: 10,
                completed_at: Some(20),
                outcome: Outcome::Current,
            });
        }
        daemon.save(&live).unwrap();
        // A coordinated writer at the cap prunes the oldest
        // completed check to admit a new request.
        let mut writer = Queue::open_read(path).unwrap();
        assert!(matches!(
            writer
                .request_check(INSTANCE, "newpkg".into(), 1_000, &live)
                .unwrap(),
            Admission::Queued(33)
        ));
        assert_eq!(Queue::open_read(path).unwrap().update_checks.len(), 32);
        // The daemon merge must adopt the prune, not resurrect
        // the pruned check past the cap on its next save.
        daemon.save(&live).unwrap();
        let ids: Vec<u64> = daemon.update_checks.iter().map(|c| c.id).collect();
        assert_eq!(ids.len(), 32, "{ids:?}");
        assert!(!ids.contains(&1), "{ids:?}");
        assert!(ids.contains(&33), "{ids:?}");
        let disk_ids: Vec<u64> = Queue::open_read(path)
            .unwrap()
            .update_checks
            .iter()
            .map(|c| c.id)
            .collect();
        assert_eq!(disk_ids, ids);
    }

    #[test]
    fn adopted_disk_check_pruned_before_save_stays_pruned() {
        // The daemon adopts a writer's check through the
        // pending arm; the adoption advances the merge oracle,
        // so pruning that check before the next save is a
        // removal the merge honours instead of resurrecting
        // the check and evicting another at the cap.
        let dir = crate::test_support::test_tempdir().unwrap();
        let path = dir.path().join("queue.json");
        let path = path.to_str().unwrap();
        let live = DryRun::new(false);
        let mut daemon = Queue::open(path).unwrap();
        for id in 1..=32u64 {
            daemon.update_checks.push(Check {
                id,
                instance: INSTANCE.to_owned(),
                package: format!("pkg{id}"),
                requested_at: 10,
                completed_at: Some(20),
                outcome: Outcome::Current,
            });
        }
        daemon.save(&live).unwrap();
        let mut writer = Queue::open_read(path).unwrap();
        assert!(matches!(
            writer
                .request_check(INSTANCE, "newpkg".into(), 1_000, &live)
                .unwrap(),
            Admission::Queued(33)
        ));
        // Pending arm: the daemon adopts the disk list whole.
        assert!(matches!(
            daemon
                .request_check(INSTANCE, "newpkg".into(), 1_001, &live)
                .unwrap(),
            Admission::Pending(33)
        ));
        daemon.update_checks.retain(|check| check.id != 33);
        daemon.save(&live).unwrap();
        let ids: Vec<u64> = daemon.update_checks.iter().map(|c| c.id).collect();
        assert!(!ids.contains(&33), "adopted check resurrected: {ids:?}");
        assert_eq!(ids.len(), 31, "{ids:?}");
    }

    #[test]
    fn update_check_merge_honours_cap_when_daemon_moved_pruned_check() {
        // The writer prunes the oldest completed check at the
        // cap; the daemon completed that same check in memory
        // since its load. The merge must still honour the cap:
        // the fresh completion and the writer's new check both
        // survive, the next-oldest expendable check goes.
        let dir = crate::test_support::test_tempdir().unwrap();
        let path = dir.path().join("queue.json");
        let path = path.to_str().unwrap();
        let live = DryRun::new(false);
        let mut daemon = Queue::open(path).unwrap();
        for id in 1..=32u64 {
            daemon.update_checks.push(Check {
                id,
                instance: INSTANCE.to_owned(),
                package: format!("pkg{id}"),
                requested_at: 10,
                completed_at: Some(20),
                outcome: Outcome::Current,
            });
        }
        daemon.save(&live).unwrap();
        let mut writer = Queue::open_read(path).unwrap();
        assert!(matches!(
            writer
                .request_check(INSTANCE, "newpkg".into(), 1_000, &live)
                .unwrap(),
            Admission::Queued(33)
        ));
        // The daemon moves the pruned check in memory: a fresh
        // completion, still cooling down at merge time.
        let moved = daemon
            .update_checks
            .iter_mut()
            .find(|check| check.id == 1)
            .unwrap();
        moved.outcome = Outcome::Failed;
        moved.completed_at = Some(crate::queue::now_unix());
        daemon.save(&live).unwrap();
        let ids: Vec<u64> = daemon.update_checks.iter().map(|c| c.id).collect();
        assert_eq!(ids.len(), 32, "{ids:?}");
        assert!(ids.contains(&1), "{ids:?}");
        assert!(ids.contains(&33), "{ids:?}");
        assert!(!ids.contains(&2), "{ids:?}");
    }

    #[test]
    fn update_check_id_is_max_plus_one_not_last_plus_one() {
        let dir = crate::test_support::test_tempdir().unwrap();
        let path = dir.path().join("queue.json");
        let path = path.to_str().unwrap();
        let live = DryRun::new(false);
        let mut daemon = Queue::open(path).unwrap();
        for id in [5u64, 2] {
            daemon.update_checks.push(Check {
                id,
                instance: INSTANCE.to_owned(),
                package: format!("pkg{id}"),
                requested_at: 10,
                completed_at: Some(20),
                outcome: Outcome::Current,
            });
        }
        daemon.save(&live).unwrap();
        let mut writer = Queue::open_read(path).unwrap();
        assert!(matches!(
            writer
                .request_check(INSTANCE, "newpkg".into(), 1_000, &live)
                .unwrap(),
            Admission::Queued(6)
        ));
    }

    #[test]
    fn update_check_racing_daemon_save_preserves_both_writes() {
        let dir = crate::test_support::test_tempdir().unwrap();
        let path = dir.path().join("queue.json");
        let path = path.to_str().unwrap();
        let mut daemon = Queue::open(path).unwrap();
        let live = DryRun::new(false);
        daemon
            .request_check(INSTANCE, "foo".into(), 1, &live)
            .unwrap();
        let start = std::sync::Barrier::new(2);
        let (saved, admitted) = std::thread::scope(|scope| {
            let writer = scope.spawn(|| {
                let mut writer = Queue::open_read(path).unwrap();
                start.wait();
                // The gate is not Sync (its plan is a RefCell):
                // the racing writer carries its own live gate,
                // like the API attempt that owns one per request.
                writer.request_check(INSTANCE, "bar".into(), 2, &DryRun::new(false))
            });
            start.wait();
            let saved = daemon.save_checks(&live, &[(1, Outcome::Current)]);
            (saved, writer.join().unwrap())
        });
        // Either writer can time out on the guard under load. Retry only after both finish.
        assert!(saved.is_ok() || matches!(admitted, Ok(Admission::Queued(2))));
        if saved.is_err() {
            assert_eq!(daemon.update_checks[0].outcome, Outcome::Pending);
            daemon.save_checks(&live, &[(1, Outcome::Current)]).unwrap();
        }
        if !matches!(admitted, Ok(Admission::Queued(2))) {
            assert_eq!(Queue::open_read(path).unwrap().update_checks.len(), 1);
            assert!(matches!(
                daemon
                    .request_check(INSTANCE, "bar".into(), 2, &live)
                    .unwrap(),
                Admission::Queued(2)
            ));
        }
        daemon.save(&DryRun::new(false)).unwrap();
        let disk = Queue::open_read(path).unwrap();
        assert_eq!(disk.update_checks.len(), 2);
        assert_eq!(disk.update_checks[0].outcome, Outcome::Current);
        assert_eq!(disk.update_checks[1].outcome, Outcome::Pending);
    }

    #[test]
    fn update_check_legacy_result_and_clock_rollback_use_request_time() {
        let mut check: Check = serde_json::from_str(
            r#"{"id":1,"package":"foo","requested_at":500,"outcome":"current"}"#,
        )
        .unwrap();
        assert_eq!(check.completed_at, None);
        for completion in [None, Some(100)] {
            check.completed_at = completion;
            assert!(check.cooling_down(799));
            assert!(!check.cooling_down(800));
        }
    }

    #[test]
    fn update_check_delayed_completion_limits_retries_after_restart() {
        let dir = crate::test_support::test_tempdir().unwrap();
        let path = dir.path().join("queue.json");
        let path = path.to_str().unwrap();
        let mut q = Queue::open(path).unwrap();
        q.request_check(INSTANCE, "foo".into(), 1, &DryRun::new(false))
            .unwrap();
        drop(q);
        let mut q = Queue::open(path).unwrap();
        q.save_checks_at(&DryRun::new(false), &[(1, Outcome::Current)], 500)
            .unwrap();
        drop(q);
        let mut q = Queue::open(path).unwrap();
        assert_eq!(q.update_checks[0].completed_at, Some(500));
        assert_eq!(q.update_checks[0].requested_at, 1);
        assert!(matches!(
            q.request_check(INSTANCE, "foo".into(), 799, &DryRun::new(false))
                .unwrap(),
            Admission::Limited(Some(1))
        ));
        assert!(matches!(
            q.request_check(INSTANCE, "foo".into(), 800, &DryRun::new(false))
                .unwrap(),
            Admission::Queued(2)
        ));
    }

    #[test]
    fn update_check_capacity_keeps_pending_and_recent_results() {
        let dir = crate::test_support::test_tempdir().unwrap();
        let path = dir.path().join("queue.json");
        let path = path.to_str().unwrap();
        let mut q = Queue::open(path).unwrap();
        for i in 0..LIMIT {
            q.request_check(INSTANCE, format!("pkg{i}"), 1, &DryRun::new(false))
                .unwrap();
        }
        assert!(matches!(
            q.request_check(INSTANCE, "new".into(), 500, &DryRun::new(false))
                .unwrap(),
            Admission::Limited(None)
        ));
        q.save_checks_at(&DryRun::new(false), &[(2, Outcome::Current)], 500)
            .unwrap();
        drop(q);
        let mut q = Queue::open(path).unwrap();
        assert!(matches!(
            q.request_check(INSTANCE, "new".into(), 799, &DryRun::new(false))
                .unwrap(),
            Admission::Limited(None)
        ));
        assert!(matches!(
            q.request_check(INSTANCE, "new".into(), 800, &DryRun::new(false))
                .unwrap(),
            Admission::Queued(33)
        ));
        assert_eq!(q.update_checks.len(), LIMIT);
        assert_eq!(q.update_checks[0].id, 1);
    }

    #[test]
    fn outcome_labels_are_exact() {
        // The operator-facing verdict text per outcome: every
        // arm pinned whole, so a relabelled outcome cannot
        // silently read as a different verdict.
        for (outcome, label) in [
            (Outcome::Pending, "Pending \u{b7} waiting for the planner"),
            (
                Outcome::Current,
                "No update \u{b7} no newer confirmed version",
            ),
            (Outcome::InFlight, "Already in flight"),
            (Outcome::Queued, "Queued \u{b7} normal planner gates apply"),
            (
                Outcome::OutsideScope,
                "Blocked \u{b7} outside the current Factory scope",
            ),
            (
                Outcome::InstanceChanged,
                "Blocked \u{b7} the default OBS instance changed",
            ),
            (
                Outcome::Deferred,
                "Deferred \u{b7} devel version, submission or queue gate",
            ),
            (
                Outcome::Overridden,
                "Deferred \u{b7} package override (see daemon log)",
            ),
            (
                Outcome::AuthRejected,
                "Failed \u{b7} OBS authentication rejected",
            ),
            (
                Outcome::Failed,
                "Failed \u{b7} package or upstream check unavailable",
            ),
            (
                Outcome::ScopeFailed,
                "Failed \u{b7} could not verify Factory scope",
            ),
            (
                Outcome::Filed,
                "Deferred \u{b7} inspect the previous filing before retrying",
            ),
            (
                Outcome::Escalated,
                "Escalated \u{b7} previous submission declined",
            ),
        ] {
            assert_eq!(outcome.label(), label, "{outcome:?}");
        }
    }

    #[test]
    fn supported_is_factory_only() {
        // Manual checks exist only on a Factory-only config:
        // Leap, mixed and empty target lists are unsupported.
        let config = |targets: Vec<Target>| Config {
            targets,
            ..Config::default()
        };
        assert!(supported(&config(vec![Target::Factory])));
        assert!(!supported(&config(Vec::new())));
        assert!(!supported(&config(vec![Target::Leap {
            version: "16.0".to_string(),
        }])));
        assert!(!supported(&config(vec![
            Target::Factory,
            Target::Leap {
                version: "16.0".to_string(),
            },
        ])));
        assert!(!supported(&config(vec![
            Target::Leap {
                version: "16.0".to_string(),
            },
            Target::Factory,
        ])));
    }

    #[test]
    fn instance_key_normalizes_the_base_and_rejects_non_bases() {
        assert_eq!(
            instance_key("https://api.opensuse.org").as_deref(),
            Some(INSTANCE)
        );
        // Trailing slash and scheme case normalize to the same key.
        assert_eq!(
            instance_key("HTTPS://api.opensuse.org/").as_deref(),
            Some(INSTANCE)
        );
        // The address keys the instance, port included.
        assert_eq!(
            instance_key("https://obs.example.test:4443").as_deref(),
            Some("obs/https/obs.example.test:4443")
        );
        for base in [
            "",
            "api.opensuse.org",
            "ftp://api.opensuse.org",
            "http://api.opensuse.org",
            "https://",
        ] {
            assert_eq!(instance_key(base), None, "{base:?}");
        }
    }

    #[test]
    fn current_instance_keys_the_effective_obs_url() {
        // The effective URL comes from the geectl config/env
        // surface, so pin it in a child with a hermetic home
        // and an explicit GEECTL_OBS_URL.
        if std::env::var_os("FRESHCRAB_CHECKS_CURRENT_INSTANCE_CHILD").is_some() {
            assert_eq!(
                current_instance().as_deref(),
                Some("obs/https/obs.example.test")
            );
            return;
        }
        let dir = crate::test_support::test_tempdir().unwrap();
        crate::test_support::run_child_test_with_env(
            "queue::checks::tests::current_instance_keys_the_effective_obs_url",
            &[
                (
                    "FRESHCRAB_CHECKS_CURRENT_INSTANCE_CHILD",
                    std::path::Path::new("1"),
                ),
                ("HOME", dir.path()),
                ("XDG_CONFIG_HOME", dir.path()),
                (
                    "GEECTL_OBS_URL",
                    std::path::Path::new("https://obs.example.test/"),
                ),
            ],
        );
    }

    #[test]
    fn valid_package_name_bounds_and_shape() {
        assert!(valid("foo"));
        assert!(valid("libstdc++6"));
        // The 255 bound is inclusive; one past it refuses even
        // an otherwise well-shaped name.
        assert!(valid(&"a".repeat(255)));
        assert!(!valid(&"a".repeat(256)));
        // A short name with an invalid shape refuses too: both
        // legs must hold.
        assert!(!valid(""));
        assert!(!valid("foo bar"));
        assert!(!valid("foo/bar"));
        assert!(!valid(".."));
    }
}
