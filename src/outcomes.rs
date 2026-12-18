//! Historical cohorts live in the same atomic write as the queue transition.
use crate::obs_gateway::ObsGateway;
use crate::queue::{LegacyAssignment, Queue, QueueEntry, SpawnRecord, day_start, now_unix};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use geectl::obs::RequestState;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

fn server_id(url: &str) -> Option<String> {
    let url = url::Url::parse(url.trim()).ok()?;
    if !matches!(url.scheme(), "http" | "https")
        || !url.has_host()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return None;
    }
    let endpoint = url.as_str().trim_end_matches('/');
    Some(URL_SAFE_NO_PAD.encode(Sha256::digest(endpoint.as_bytes())))
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Run {
    Pending,
    Ready,
    Failed,
    Cancelled,
    #[default]
    #[serde(other)]
    Unknown,
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Filing {
    Open,
    Accepted,
    Declined,
    Superseded,
    Revoked,
    #[default]
    #[serde(other)]
    Unknown,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub(crate) struct Outcome<T> {
    pub instance: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server: Option<String>,
    pub package: String,
    pub id: String,
    pub at: u64,
    #[serde(default)]
    pub state: T,
}

#[derive(Clone, Debug, Default, Deserialize, PartialEq, Serialize)]
#[serde(default)]
pub(crate) struct Outcomes {
    pub coverage_start: Option<u64>,
    pub runs: Vec<Outcome<Run>>,
    // The forge is part of the namespace: only OBS creates direct devel SRs.
    pub obs_submits: Vec<Outcome<Filing>>,
    pub unknown_start_days: std::collections::BTreeSet<u64>,
    cursor: usize,
}

impl Outcomes {
    pub fn normalize_loaded(&mut self) {
        // Snapshots can be published before the first poll, or without one in dry runs.
        for row in &mut self.obs_submits {
            if !row
                .server
                .as_ref()
                .is_some_and(|id| matches!(URL_SAFE_NO_PAD.decode_slice(id, &mut [0; 32]), Ok(32)))
            {
                row.server = None;
                if row.state == Filing::Open {
                    row.state = Filing::Unknown;
                }
            }
        }
        // A read-only snapshot must agree with the next guarded merge.
        fn duplicates<T>(rows: &[Outcome<T>]) -> bool {
            let mut seen = std::collections::HashSet::with_capacity(rows.len());
            rows.iter()
                .any(|r| !seen.insert((&r.instance, &r.id, &r.server)))
        }
        if duplicates(&self.runs) || duplicates(&self.obs_submits) {
            let stored = std::mem::take(self);
            self.merge_disk(&stored);
            self.cursor = stored.cursor;
        }
    }

    pub fn merge_disk(&mut self, disk: &Self) -> bool {
        // A guarded CLI write may have finished a run while the daemon was
        // polling. Keep the durable terminal evidence and the daemon's cursor.
        fn merge<T: Copy + PartialEq>(
            rows: &mut Vec<Outcome<T>>,
            disk: &[Outcome<T>],
            adopt: impl Fn(T, T) -> bool,
        ) -> bool {
            let key = |r: &Outcome<T>| (r.instance.clone(), r.id.clone(), r.server.clone());
            let mut index: std::collections::HashMap<_, _> = rows
                .iter()
                .enumerate()
                .map(|(i, r)| (key(r), (i, false)))
                .collect();
            let mut changed = false;
            for r in disk {
                let (i, seen) = index.entry(key(r)).or_insert_with(|| {
                    rows.push(r.clone());
                    changed = true;
                    (rows.len() - 1, true)
                });
                let local = &mut rows[*i];
                if local.package != r.package {
                    continue;
                }
                // The first persisted start wins, even when a later row finishes it.
                if !*seen {
                    changed |= local.at != r.at;
                    local.at = r.at;
                    *seen = true;
                }
                if local.state != r.state && adopt(local.state, r.state) {
                    local.state = r.state;
                    changed = true;
                }
            }
            changed
        }
        let before = self.coverage_start;
        self.coverage_start = before.into_iter().chain(disk.coverage_start).min();
        let mut changed = before != self.coverage_start;
        for &day in &disk.unknown_start_days {
            changed |= self.unknown_start_days.insert(day);
        }
        changed |= merge(&mut self.runs, &disk.runs, |local, stored| {
            !matches!(stored, Run::Pending | Run::Unknown)
                || (local == Run::Pending && stored == Run::Unknown)
        });
        changed |= merge(&mut self.obs_submits, &disk.obs_submits, |_, s| {
            !matches!(s, Filing::Open | Filing::Unknown)
        });
        changed
    }

    pub fn resume_adopted_claim(
        &mut self,
        entry: &QueueEntry,
        provisional: Option<&str>,
        disk: &Self,
    ) {
        let Some(id) = entry.lock.as_ref().and_then(|l| l.external_run.as_deref()) else {
            return;
        };
        if entry.status != "in_progress" {
            return;
        }
        let owns = |r: &Outcome<Run>| {
            r.instance == entry.instance && r.package == entry.package && r.id == id
        };
        if disk
            .runs
            .iter()
            .rev()
            .any(|r| owns(r) && r.state == Run::Pending)
            && let Some(row) = self.runs.iter_mut().rev().find(|r| owns(r))
        {
            // A saved reset leaves Unknown. Only an unsaved reclaim can undo cancellation.
            if row.state == Run::Unknown || (row.state == Run::Cancelled && provisional == Some(id))
            {
                row.state = Run::Pending;
            }
        }
    }

    pub(crate) fn generated_id(&self, prefix: &str, instance: &str, at: u64) -> String {
        let mut serial = self.runs.len();
        loop {
            let id = format!("{prefix}:{at}:{serial}");
            if !self
                .runs
                .iter()
                .any(|r| r.instance == instance && r.id == id)
            {
                return id;
            }
            serial += 1;
        }
    }

    pub fn finish_claim(&mut self, entry: &QueueEntry, state: Run) {
        let Some(lock) = &entry.lock else {
            return;
        };
        if let Some(id) = lock.external_run.as_deref() {
            if let Some(row) = self.runs.iter_mut().rev().find(|r| {
                r.instance == entry.instance
                    && r.id == id
                    && r.package == entry.package
                    && matches!(r.state, Run::Pending | Run::Unknown)
            }) {
                row.state = state;
            }
        } else if let Some(run) = &lock.unnamed_run
            && entry.spawn_record.is_none()
        {
            self.record_run(&entry.package, &entry.instance, &run.id, run.at, state);
        } else if !lock.tracks_external_run && entry.spawn_record.is_none() {
            let now = now_unix();
            match Queue::legacy_assignment(entry, lock, now) {
                Some(LegacyAssignment::Named {
                    id,
                    started: Some(at),
                }) => {
                    self.record_run(&entry.package, &entry.instance, id, at, state);
                }
                _ => {
                    // The lock dates the gap in evidence, not the run.
                    let at = lock.locked_at.parse().unwrap_or(now);
                    if at >= Self::oldest_start(now) {
                        self.unknown_start_days.insert(day_start(at));
                    }
                }
            }
        }
    }

    pub fn run(&mut self, package: &str, instance: &str, spawn: &SpawnRecord, state: Run) {
        let Ok(at) = spawn.started_at.parse() else {
            return;
        };
        self.record_run(package, instance, &spawn.run_id, at, state);
    }

    pub fn record_run(&mut self, package: &str, instance: &str, id: &str, at: u64, state: Run) {
        if id.trim().is_empty() {
            return;
        }
        if let Some(row) = self
            .runs
            .iter_mut()
            .rev()
            .find(|r| r.instance == instance && r.id == id)
        {
            if row.package == package && matches!(row.state, Run::Pending | Run::Unknown) {
                row.state = state;
            }
            return;
        }
        self.runs.push(Outcome {
            server: None,
            package: package.into(),
            instance: instance.into(),
            id: id.into(),
            at,
            state,
        });
    }

    pub fn submitted(&mut self, package: &str, instance: &str, id: &str, at: u64, url: &str) {
        let server = server_id(url);
        if id.parse::<u64>().is_err()
            || self
                .obs_submits
                .iter()
                .any(|r| r.instance == instance && r.id == id && r.server == server)
        {
            return;
        }
        self.obs_submits.push(Outcome {
            package: package.into(),
            instance: instance.into(),
            id: id.into(),
            at,
            state: if server.is_some() {
                Filing::Open
            } else {
                Filing::Unknown
            },
            server,
        });
    }

    pub fn oldest_start(now: u64) -> u64 {
        day_start(now).saturating_sub(crate::review_queue::TERMINAL_RETENTION_DAYS * 86_400)
    }

    pub fn retain(&mut self, now: u64) {
        let oldest = Self::oldest_start(now);
        self.coverage_start = Some(self.coverage_start.unwrap_or(now).max(oldest));
        self.runs.retain(|r| r.at >= oldest);
        self.obs_submits.retain(|r| r.at >= oldest);
        self.unknown_start_days.retain(|day| *day >= oldest);
    }

    pub fn reconcile(&mut self, gateway: &dyn ObsGateway, now: u64) -> bool {
        self.retain(now);
        let start = self.cursor;
        let mut changed = false;
        let mut budget = 16;
        for _ in 0..self.obs_submits.len() {
            if crate::error::auth_rejection_noted() {
                break;
            }
            let i = self.cursor % self.obs_submits.len();
            self.cursor = (i + 1) % self.obs_submits.len();
            let row = &mut self.obs_submits[i];
            if !matches!(row.state, Filing::Open | Filing::Unknown) {
                continue;
            }
            // An alias can be reassigned. Never infer a legacy filing's server.
            let Some(expected) = &row.server else {
                changed |= row.state != Filing::Unknown;
                row.state = Filing::Unknown;
                continue;
            };
            let request = gateway
                .resolve_instance(&row.instance)
                .ok()
                .and_then(|target| {
                    if server_id(&target.url).as_ref() != Some(expected) {
                        return None;
                    }
                    gateway
                        .for_instance(&row.instance)
                        .ok()?
                        .show_request(&row.id)
                        .ok()
                });
            if crate::error::auth_rejection_noted() {
                self.cursor = i;
                break;
            }
            let state = match request {
                Some(req) if req.id.to_string() == row.id => match req.state.name {
                    RequestState::Accepted => Filing::Accepted,
                    RequestState::Declined => Filing::Declined,
                    RequestState::Superseded => Filing::Superseded,
                    RequestState::Revoked => Filing::Revoked,
                    state if matches!(state.as_str(), "new" | "review") => Filing::Open,
                    _ => Filing::Unknown,
                },
                _ => Filing::Unknown,
            };
            changed |= state != row.state;
            row.state = state;
            budget -= 1;
            if budget == 0 {
                break;
            }
        }
        changed || self.cursor != start
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::FakeObsGateway;

    #[test]
    fn clock_rollback_preserves_evidence_and_pruning_bounds_coverage() {
        let mut history = Outcomes {
            coverage_start: Some(1),
            ..Default::default()
        };
        let now = 200 * 86400;
        history.record_run("foo", "", "a", now + 1, Run::Failed);
        history.submitted("foo", "", "7", now + 1, "https://obs.example.org");
        history.retain(now);
        assert_eq!(history.runs.len(), 1);
        assert_eq!(history.obs_submits.len(), 1);
        assert_eq!(history.coverage_start, Some(Outcomes::oldest_start(now)));
    }

    #[test]
    fn duplicate_disk_history_uses_original_day_and_terminal_evidence() {
        let mut disk = Outcomes::default();
        disk.record_run("foo", "", "r", 1, Run::Pending);
        disk.submitted("foo", "", "7", 1, "https://a.example.org");
        let mut local = disk.clone();
        local.runs[0].at = 86401;
        local.obs_submits[0].at = 86401;
        disk.runs.push(disk.runs[0].clone());
        disk.obs_submits.push(disk.obs_submits[0].clone());
        disk.runs[1].state = Run::Failed;
        disk.obs_submits[1].state = Filing::Accepted;
        for mut history in [Outcomes::default(), local] {
            assert!(history.merge_disk(&disk));
            assert_eq!(history.runs.len(), 1);
            assert_eq!(history.obs_submits.len(), 1);
            assert_eq!(
                (history.runs[0].at, history.runs[0].state),
                (1, Run::Failed)
            );
            assert_eq!(
                (history.obs_submits[0].at, history.obs_submits[0].state),
                (1, Filing::Accepted)
            );
            assert!(!history.merge_disk(&disk));
        }
    }

    #[test]
    fn endpoint_identity_canonicalizes_only_equivalent_origins_and_paths() {
        let api = server_id("https://obs.example.org/API");
        assert!(api.is_some());
        assert_eq!(api, server_id("HTTPS://Obs.Example.org:443/API/"));
        assert_eq!(api, server_id("https://obs.example.org/API//"));
        assert_eq!(
            server_id("https://obs.example.org"),
            server_id("https://obs.example.org///")
        );
        assert_ne!(
            server_id("https://obs.example.org/a//b"),
            server_id("https://obs.example.org/a/b")
        );
        assert_eq!(
            server_id("http://OBS.example.org:80"),
            server_id("http://obs.example.org/")
        );
        for other in [
            "http://obs.example.org/API",
            "https://obs.example.org/api",
            "https://obs.example.org:8443/API",
            "https://other.example.org/API",
        ] {
            assert_ne!(api, server_id(other));
        }
        assert_eq!(server_id("not an endpoint"), None);
    }

    #[test]
    fn run_identity_is_instance_and_id_even_across_packages() {
        let mut history = Outcomes::default();
        history.record_run("foo", "a", "1", 10, Run::Pending);
        history.record_run("bar", "a", "1", 11, Run::Failed);
        history.record_run("bar", "b", "1", 12, Run::Ready);
        assert_eq!(history.runs.len(), 2);
        assert_eq!(history.runs[0].package, "foo");
        assert_eq!(history.runs[0].state, Run::Pending);
        assert_eq!(history.runs[1].instance, "b");
    }

    #[test]
    fn disk_evidence_belongs_to_the_package_that_started_the_run_or_filing() {
        let url = "https://a.example.org/obs";
        let mut history = Outcomes::default();
        history.record_run("foo", "a", "1", 10, Run::Pending);
        history.submitted("foo", "a", "7", 10, url);
        let mut disk = Outcomes::default();
        disk.record_run("bar", "a", "1", 11, Run::Failed);
        disk.submitted("bar", "a", "7", 11, url);
        disk.obs_submits[0].state = Filing::Accepted;
        assert!(!history.merge_disk(&disk));
        assert_eq!(history.runs.len(), 1);
        assert_eq!(history.runs[0].state, Run::Pending);
        assert_eq!(history.obs_submits.len(), 1);
        assert_eq!(history.obs_submits[0].state, Filing::Open);

        disk.runs[0].package = "foo".into();
        disk.obs_submits[0].package = "foo".into();
        assert!(history.merge_disk(&disk));
        assert_eq!(history.runs[0].state, Run::Failed);
        assert_eq!(history.obs_submits[0].state, Filing::Accepted);
    }

    #[test]
    fn same_alias_and_request_number_on_two_servers_survive_merge_and_replay() {
        let mut history = Outcomes::default();
        let a = "https://a.example.org/obs";
        let b = "https://b.example.org/obs";
        history.submitted("foo", "default", "7", 100, a);
        history.submitted("foo", "default", "7", 101, b);
        history.submitted("foo", "default", "7", 102, &format!("{a}/"));
        assert_eq!(history.obs_submits.len(), 2);
        let mut disk = Outcomes::default();
        disk.submitted("foo", "default", "7", 101, b);
        disk.obs_submits[0].state = Filing::Declined;
        history.merge_disk(&disk);
        let json = serde_json::to_string(&history).unwrap();
        assert!(!json.contains("example.org"));
        let mut restored: Outcomes = serde_json::from_str(&json).unwrap();
        let mut gateway = FakeObsGateway::new();
        gateway.obs_url = b.into();
        gateway.show_request = Ok(request("accepted"));
        restored.reconcile(&gateway, 110);
        assert_eq!(restored.obs_submits[0].state, Filing::Unknown);
        assert_eq!(restored.obs_submits[1].state, Filing::Declined);
        gateway.obs_url = a.into();
        restored.reconcile(&gateway, 111);
        assert_eq!(restored.obs_submits[0].state, Filing::Accepted);
        assert_eq!(restored.obs_submits[0].at, 100);
        assert_eq!(restored.obs_submits[1].state, Filing::Declined);
    }

    #[test]
    fn legacy_filings_never_borrow_the_current_server_identity() {
        let mut history: Outcomes = serde_json::from_str(
            r#"{
            "runs": [], "cursor": 0, "obs_submits": [
                {"instance":"default","package":"foo","id":"7","at":100,"state":"open"},
                {"instance":"default","package":"foo","id":"8","at":101,"state":"declined"}
            ]}"#,
        )
        .unwrap();
        let mut gateway = FakeObsGateway::new();
        gateway.show_request = Ok(request("accepted"));
        history.reconcile(&gateway, 110);
        assert_eq!(history.obs_submits[0].state, Filing::Unknown);
        assert_eq!(history.obs_submits[1].state, Filing::Declined);
        history.submitted("foo", "default", "7", 111, &gateway.obs_url);
        history.reconcile(&gateway, 112);
        assert_eq!(history.obs_submits[0].state, Filing::Unknown);
        assert_eq!(history.obs_submits[2].state, Filing::Accepted);
    }

    fn request(state: &str) -> geectl::obs::Request {
        geectl::obs::parse_request(&format!(
            r#"<request id="7" creator="alice">
              <action type="submit"><source project="home:alice" package="foo"/>
                <target project="devel:tools" package="foo"/></action>
              <state name="{state}" who="bob" when="2026-01-01T00:00:00"/>
              <description>Update foo</description></request>"#
        ))
        .unwrap()
    }

    #[test]
    fn polling_keeps_instance_and_original_utc_day_across_replay() {
        let mut history = Outcomes::default();
        let midnight = 20_000 * 86_400;
        let mut gateway = FakeObsGateway::new();
        for state in ["accepted", "declined", "new", "superseded", "revoked"] {
            let mut view = FakeObsGateway::new();
            view.show_request = Ok(request(state));
            gateway.by_instance.insert(state.into(), view);
            history.submitted("foo", state, "7", midnight - 1, &gateway.obs_url);
            history.submitted("foo", state, "7", midnight, &gateway.obs_url);
        }
        history.submitted("foo", "missing", "7", midnight - 1, &gateway.obs_url);
        history.submitted("foo", "accepted", "8", midnight - 1, &gateway.obs_url);
        assert!(history.reconcile(&gateway, midnight));
        assert!(!history.reconcile(&gateway, midnight + 1));
        assert!(history.obs_submits.iter().all(|r| r.at == midnight - 1));
        assert_eq!(
            history
                .obs_submits
                .iter()
                .map(|r| r.state)
                .collect::<Vec<_>>(),
            [
                Filing::Accepted,
                Filing::Declined,
                Filing::Open,
                Filing::Superseded,
                Filing::Revoked,
                Filing::Unknown,
                Filing::Unknown
            ]
        );
        history.retain(midnight + 90 * 86_400);
        assert!(history.obs_submits.is_empty());
    }
}
