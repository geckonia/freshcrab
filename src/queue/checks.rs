use super::{GuardedSave, Queue, QueueError};
use crate::{config::Config, dry_run::DryRun, target::Target};
use serde::{Deserialize, Serialize};

const LIMIT: usize = 32;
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

pub(crate) enum Admission {
    Queued(u64),
    Pending(u64),
    Limited(Option<u64>),
    Changed,
}

impl Queue {
    pub(crate) fn request_check(
        &mut self,
        instance: &str,
        package: String,
        now: u64,
    ) -> Result<Admission, QueueError> {
        // Stage on a fresh copy: a failed CAS must leave even the daemon's dirty state intact.
        let mut disk = Self::open_read(self.path())?;
        let checks = &mut disk.update_checks;
        if let Some(last) = checks
            .iter()
            .rev()
            .find(|c| c.instance == instance && c.package == package)
        {
            if last.outcome == Outcome::Pending {
                return Ok(Admission::Pending(last.id));
            }
            if last.cooling_down(now) {
                return Ok(Admission::Limited(Some(last.id)));
            }
        }
        let id = checks.last().map_or(1, |c| c.id.saturating_add(1));
        if checks.len() >= LIMIT {
            let Some(index) = checks
                .iter()
                .position(|c| c.outcome != Outcome::Pending && !c.cooling_down(now))
            else {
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
        match disk.save_if_unmodified(&DryRun::new(false))? {
            GuardedSave::Changed => Ok(Admission::Changed),
            GuardedSave::Written => {
                self.update_checks = disk.update_checks;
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
    fn update_check_merge_cannot_lose_or_resurrect_a_request() {
        let dir = crate::test_support::test_tempdir().unwrap();
        let path = dir.path().join("queue.json");
        let path = path.to_str().unwrap();
        std::fs::write(path, "[]").unwrap();
        let live = DryRun::new(false);
        let mut daemon = Queue::open(path).unwrap();
        let mut writer = Queue::open_read(path).unwrap();
        assert!(matches!(
            writer.request_check(INSTANCE, "foo".into(), 10).unwrap(),
            Admission::Queued(1)
        ));
        assert!(daemon.merge_disk_changes().unwrap());
        let mut stale = Queue::open_read(path).unwrap();
        assert!(matches!(
            writer.request_check(INSTANCE, "bar".into(), 20).unwrap(),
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
            stale.request_check(INSTANCE, "foo".into(), 30).unwrap(),
            Admission::Limited(Some(1))
        ));
        assert!(matches!(
            stale.request_check(INSTANCE, "foo".into(), 320).unwrap(),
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
    fn update_check_racing_daemon_save_preserves_both_writes() {
        let dir = crate::test_support::test_tempdir().unwrap();
        let path = dir.path().join("queue.json");
        let path = path.to_str().unwrap();
        let mut daemon = Queue::open(path).unwrap();
        daemon.request_check(INSTANCE, "foo".into(), 1).unwrap();
        let start = std::sync::Barrier::new(2);
        let live = DryRun::new(false);
        let (saved, admitted) = std::thread::scope(|scope| {
            let writer = scope.spawn(|| {
                let mut writer = Queue::open_read(path).unwrap();
                start.wait();
                writer.request_check(INSTANCE, "bar".into(), 2)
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
                daemon.request_check(INSTANCE, "bar".into(), 2).unwrap(),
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
        q.request_check(INSTANCE, "foo".into(), 1).unwrap();
        drop(q);
        let mut q = Queue::open(path).unwrap();
        q.save_checks_at(&DryRun::new(false), &[(1, Outcome::Current)], 500)
            .unwrap();
        drop(q);
        let mut q = Queue::open(path).unwrap();
        assert_eq!(q.update_checks[0].completed_at, Some(500));
        assert_eq!(q.update_checks[0].requested_at, 1);
        assert!(matches!(
            q.request_check(INSTANCE, "foo".into(), 799).unwrap(),
            Admission::Limited(Some(1))
        ));
        assert!(matches!(
            q.request_check(INSTANCE, "foo".into(), 800).unwrap(),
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
            q.request_check(INSTANCE, format!("pkg{i}"), 1).unwrap();
        }
        assert!(matches!(
            q.request_check(INSTANCE, "new".into(), 500).unwrap(),
            Admission::Limited(None)
        ));
        q.save_checks_at(&DryRun::new(false), &[(2, Outcome::Current)], 500)
            .unwrap();
        drop(q);
        let mut q = Queue::open(path).unwrap();
        assert!(matches!(
            q.request_check(INSTANCE, "new".into(), 799).unwrap(),
            Admission::Limited(None)
        ));
        assert!(matches!(
            q.request_check(INSTANCE, "new".into(), 800).unwrap(),
            Admission::Queued(33)
        ));
        assert_eq!(q.update_checks.len(), LIMIT);
        assert_eq!(q.update_checks[0].id, 1);
    }
}
