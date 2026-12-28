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
pub enum Run {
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
pub enum Filing {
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
pub struct Outcome<T> {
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
pub struct Outcomes {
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
            let mut changed = false;
            // Fold duplicates already in memory first, the way
            // `normalize_loaded` folds a loaded history: the
            // first row for an identity keeps its package and
            // start, a same-package duplicate contributes its
            // state, and a foreign-package duplicate is no
            // evidence for the identity at all.
            let mut folded: Vec<Outcome<T>> = Vec::with_capacity(rows.len());
            let mut index: std::collections::HashMap<_, (usize, Option<bool>)> =
                std::collections::HashMap::new();
            for r in rows.drain(..) {
                match index.get(&key(&r)) {
                    Some(&(i, _)) => {
                        changed = true;
                        let local = &mut folded[i];
                        if local.package == r.package
                            && local.state != r.state
                            && adopt(local.state, r.state)
                        {
                            local.state = r.state;
                        }
                    }
                    None => {
                        index.insert(key(&r), (folded.len(), None));
                        folded.push(r);
                    }
                }
            }
            *rows = folded;
            for r in disk {
                // `seen` is `None` until a disk row for the
                // identity arrives, `Some(true)` once the
                // owning package's row has taken the start,
                // and `Some(false)` when the first disk row
                // names another package: that row owns the
                // persisted identity, so later duplicates
                // under the local package contribute nothing,
                // matching a normalized snapshot of the disk
                // history.
                let (i, seen) = index.entry(key(r)).or_insert_with(|| {
                    rows.push(r.clone());
                    changed = true;
                    (rows.len() - 1, Some(true))
                });
                if *seen == Some(false) {
                    continue;
                }
                let local = &mut rows[*i];
                if local.package != r.package {
                    if seen.is_none() {
                        *seen = Some(false);
                    }
                    continue;
                }
                // The first persisted start wins, even when a later row finishes it.
                if seen.is_none() {
                    changed |= local.at != r.at;
                    local.at = r.at;
                    *seen = Some(true);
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
    use crate::queue::{ItemLock, QueueEvent, UnnamedRun, UpdateKind};
    use crate::target::Target;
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
    fn duplicate_merge_first_owner_wins_and_local_duplicates_fold() {
        // The first persisted row for an identity owns it: a
        // later duplicate under the local package contributes
        // neither its start nor its state when the first disk
        // row names another package, matching what a
        // normalized snapshot of the same disk history merges.
        let mut local = Outcomes {
            runs: vec![run_row("inst", "foo", "r", 50, Run::Pending)],
            ..Default::default()
        };
        let disk = Outcomes {
            runs: vec![
                run_row("inst", "bar", "r", 100, Run::Failed),
                run_row("inst", "foo", "r", 200, Run::Ready),
            ],
            ..Default::default()
        };
        assert!(!local.merge_disk(&disk));
        assert_eq!(local.runs.len(), 1);
        assert_eq!((local.runs[0].at, local.runs[0].state), (50, Run::Pending));

        // Duplicates already in memory fold the same way:
        // the first row keeps its package and start, a
        // same-package duplicate contributes its state, and a
        // foreign-package duplicate contributes nothing.
        let mut local = Outcomes {
            runs: vec![
                run_row("inst", "foo", "r", 100, Run::Pending),
                run_row("inst", "foo", "r", 200, Run::Failed),
                run_row("inst", "bar", "r", 300, Run::Ready),
            ],
            obs_submits: vec![
                filing_row("inst", "foo", "7", 100, None, Filing::Open),
                filing_row("inst", "bar", "7", 200, None, Filing::Accepted),
            ],
            ..Default::default()
        };
        assert!(local.merge_disk(&Outcomes::default()));
        assert_eq!(local.runs.len(), 1);
        assert_eq!((local.runs[0].at, local.runs[0].state), (100, Run::Failed));
        assert_eq!(local.obs_submits.len(), 1);
        assert_eq!(
            (local.obs_submits[0].at, local.obs_submits[0].state),
            (100, Filing::Open)
        );
        assert!(!local.merge_disk(&Outcomes::default()));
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

    fn run_row(instance: &str, package: &str, id: &str, at: u64, state: Run) -> Outcome<Run> {
        Outcome {
            instance: instance.into(),
            server: None,
            package: package.into(),
            id: id.into(),
            at,
            state,
        }
    }

    fn filing_row(
        instance: &str,
        package: &str,
        id: &str,
        at: u64,
        server: Option<String>,
        state: Filing,
    ) -> Outcome<Filing> {
        Outcome {
            instance: instance.into(),
            server,
            package: package.into(),
            id: id.into(),
            at,
            state,
        }
    }

    fn claim_entry() -> QueueEntry {
        let mut entry = QueueEntry::new(
            "foo",
            "1",
            "2",
            "test",
            &Target::Factory,
            UpdateKind::Routine,
        );
        entry.instance = "inst".into();
        entry.status = "in_progress".into();
        entry
    }

    fn external_entry() -> QueueEntry {
        let mut entry = claim_entry();
        let mut lock = ItemLock::new("worker", 1_000);
        lock.external_run = Some("run1".into());
        entry.lock = Some(lock);
        entry
    }

    fn spawn_at(run_id: &str, started_at: &str) -> SpawnRecord {
        let mut spawn = SpawnRecord::new(run_id, "cid", "cname", "/work");
        spawn.started_at = started_at.into();
        spawn
    }

    #[test]
    fn server_id_rejects_each_bad_component_alone() {
        assert!(server_id("https://obs.example.org").is_some());
        assert_eq!(
            server_id("  https://obs.example.org  "),
            server_id("https://obs.example.org")
        );
        for bad in [
            "ftp://obs.example.org",
            "https://user@obs.example.org",
            "https://:pass@obs.example.org",
            "https://obs.example.org/?x=1",
            "https://obs.example.org/path?x=1",
            "https://obs.example.org/#frag",
            "https://obs.example.org/path#frag",
        ] {
            assert_eq!(server_id(bad), None, "{bad}");
        }
    }

    #[test]
    fn normalize_loaded_clears_invalid_server_and_only_open_state() {
        let valid = server_id("https://obs.example.org").unwrap();
        let too_long = URL_SAFE_NO_PAD.encode([0u8; 33]);
        let mut history = Outcomes {
            obs_submits: vec![
                filing_row("inst", "foo", "1", 100, Some(valid.clone()), Filing::Open),
                filing_row("inst", "foo", "2", 100, Some("abc".into()), Filing::Open),
                filing_row(
                    "inst",
                    "foo",
                    "3",
                    100,
                    Some("abc".into()),
                    Filing::Accepted,
                ),
                filing_row(
                    "inst",
                    "foo",
                    "4",
                    100,
                    Some(String::new()),
                    Filing::Declined,
                ),
                filing_row("inst", "foo", "5", 100, Some(too_long), Filing::Open),
                filing_row("inst", "foo", "6", 100, None, Filing::Open),
                filing_row("inst", "foo", "7", 100, None, Filing::Accepted),
            ],
            ..Default::default()
        };
        history.normalize_loaded();
        let got: Vec<_> = history
            .obs_submits
            .iter()
            .map(|r| (r.server.clone(), r.state))
            .collect();
        assert_eq!(
            got,
            [
                (Some(valid), Filing::Open),
                (None, Filing::Unknown),
                (None, Filing::Accepted),
                (None, Filing::Declined),
                (None, Filing::Unknown),
                (None, Filing::Unknown),
                (None, Filing::Accepted),
            ]
        );
    }

    #[test]
    fn normalize_loaded_merges_duplicates_on_either_side_only() {
        // Duplicate runs only.
        let mut history = Outcomes {
            cursor: 3,
            ..Default::default()
        };
        history.runs = vec![
            run_row("inst", "foo", "r", 100, Run::Pending),
            run_row("inst", "foo", "r", 200, Run::Failed),
        ];
        history.obs_submits = vec![filing_row("inst", "foo", "7", 100, None, Filing::Accepted)];
        history.normalize_loaded();
        assert_eq!(history.runs.len(), 1);
        assert_eq!(
            (history.runs[0].at, history.runs[0].state),
            (100, Run::Failed)
        );
        assert_eq!(history.obs_submits.len(), 1);
        assert_eq!(history.cursor, 3);

        // Duplicate filings only.
        let valid = server_id("https://obs.example.org").unwrap();
        let mut history = Outcomes {
            runs: vec![run_row("inst", "foo", "r", 100, Run::Pending)],
            obs_submits: vec![
                filing_row("inst", "foo", "7", 100, Some(valid.clone()), Filing::Open),
                filing_row("inst", "foo", "7", 200, Some(valid), Filing::Accepted),
            ],
            ..Default::default()
        };
        history.normalize_loaded();
        assert_eq!(history.runs.len(), 1);
        assert_eq!(history.obs_submits.len(), 1);
        assert_eq!(
            (history.obs_submits[0].at, history.obs_submits[0].state),
            (100, Filing::Accepted)
        );

        // No duplicates: byte-for-byte the same history.
        let mut history = Outcomes {
            coverage_start: Some(50),
            cursor: 2,
            ..Default::default()
        };
        history.runs = vec![
            run_row("inst", "foo", "a", 100, Run::Pending),
            run_row("inst", "foo", "b", 100, Run::Pending),
            run_row("other", "foo", "a", 100, Run::Pending),
        ];
        history.unknown_start_days.insert(86_400);
        let before = history.clone();
        history.normalize_loaded();
        assert_eq!(history, before);

        // A duplicate key under another package keeps the first row only.
        let mut history = Outcomes {
            runs: vec![
                run_row("inst", "foo", "r", 100, Run::Pending),
                run_row("inst", "bar", "r", 200, Run::Failed),
            ],
            ..Default::default()
        };
        history.normalize_loaded();
        assert_eq!(history.runs.len(), 1);
        assert_eq!(history.runs[0].package, "foo");
        assert_eq!(
            (history.runs[0].at, history.runs[0].state),
            (100, Run::Pending)
        );

        // Clearing an invalid server can create the duplicate that merges.
        let mut history = Outcomes {
            obs_submits: vec![
                filing_row("inst", "foo", "7", 100, Some("abc".into()), Filing::Open),
                filing_row("inst", "foo", "7", 200, None, Filing::Unknown),
            ],
            ..Default::default()
        };
        history.normalize_loaded();
        assert_eq!(history.obs_submits.len(), 1);
        assert_eq!(
            (history.obs_submits[0].at, history.obs_submits[0].state),
            (100, Filing::Unknown)
        );
    }

    #[test]
    fn merge_disk_changed_flag_accumulates_every_source() {
        // Unknown days: a new day after an already-known day, and two new days.
        let mut local = Outcomes::default();
        local.unknown_start_days.insert(10);
        let mut disk = Outcomes::default();
        disk.unknown_start_days.extend([10, 20]);
        assert!(local.merge_disk(&disk));
        assert_eq!(local.unknown_start_days.len(), 2);

        let mut local = Outcomes::default();
        let mut disk = Outcomes::default();
        disk.unknown_start_days.extend([10, 20]);
        assert!(local.merge_disk(&disk));

        // A new run alone, and a new run on top of a new unknown day.
        let mut disk = Outcomes {
            runs: vec![run_row("inst", "foo", "r", 100, Run::Pending)],
            ..Default::default()
        };
        assert!(Outcomes::default().merge_disk(&disk));
        disk.unknown_start_days.insert(10);
        assert!(Outcomes::default().merge_disk(&disk));

        // A new filing alone, and on top of a new unknown day.
        let mut disk = Outcomes {
            obs_submits: vec![filing_row("inst", "foo", "7", 100, None, Filing::Open)],
            ..Default::default()
        };
        assert!(Outcomes::default().merge_disk(&disk));
        disk.unknown_start_days.insert(10);
        assert!(Outcomes::default().merge_disk(&disk));

        // Inside the row merge: an added row, then an existing row whose
        // start is unchanged, still reports the change.
        let mut local = Outcomes {
            runs: vec![run_row("inst", "foo", "y", 100, Run::Pending)],
            ..Default::default()
        };
        let disk = Outcomes {
            runs: vec![
                run_row("inst", "foo", "x", 100, Run::Pending),
                run_row("inst", "foo", "y", 100, Run::Pending),
            ],
            ..Default::default()
        };
        assert!(local.merge_disk(&disk));
        assert_eq!(local.runs.len(), 2);

        // Added row, then an existing row whose start moves.
        let mut local = Outcomes {
            runs: vec![run_row("inst", "foo", "y", 100, Run::Pending)],
            ..Default::default()
        };
        let disk = Outcomes {
            runs: vec![
                run_row("inst", "foo", "x", 100, Run::Pending),
                run_row("inst", "foo", "y", 101, Run::Pending),
            ],
            ..Default::default()
        };
        assert!(local.merge_disk(&disk));
        assert_eq!(local.runs[0].at, 101);

        // Only the start moves.
        let mut local = Outcomes {
            runs: vec![run_row("inst", "foo", "y", 100, Run::Pending)],
            ..Default::default()
        };
        let disk = Outcomes {
            runs: vec![run_row("inst", "foo", "y", 101, Run::Pending)],
            ..Default::default()
        };
        assert!(local.merge_disk(&disk));
        assert_eq!(local.runs[0].at, 101);
        assert!(!local.merge_disk(&disk));

        // Coverage takes the earliest known start and reports only a move.
        let mut local = Outcomes {
            coverage_start: Some(500),
            ..Default::default()
        };
        let disk = Outcomes {
            coverage_start: Some(900),
            ..Default::default()
        };
        assert!(!local.merge_disk(&disk));
        assert_eq!(local.coverage_start, Some(500));
        let disk = Outcomes {
            coverage_start: Some(100),
            ..Default::default()
        };
        assert!(local.merge_disk(&disk));
        assert_eq!(local.coverage_start, Some(100));
        let mut local = Outcomes::default();
        assert!(local.merge_disk(&disk));
        assert_eq!(local.coverage_start, Some(100));
        assert!(!Outcomes::default().merge_disk(&Outcomes::default()));
    }

    #[test]
    fn merge_disk_adopt_rules_for_runs_and_filings() {
        for (local_state, stored, expected) in [
            (Run::Pending, Run::Unknown, Run::Unknown),
            (Run::Failed, Run::Unknown, Run::Failed),
            (Run::Unknown, Run::Pending, Run::Unknown),
            (Run::Failed, Run::Pending, Run::Failed),
            (Run::Pending, Run::Failed, Run::Failed),
            (Run::Unknown, Run::Cancelled, Run::Cancelled),
            (Run::Ready, Run::Failed, Run::Failed),
            (Run::Cancelled, Run::Ready, Run::Ready),
            (Run::Pending, Run::Pending, Run::Pending),
        ] {
            let mut local = Outcomes {
                runs: vec![run_row("inst", "foo", "r", 100, local_state)],
                ..Default::default()
            };
            let disk = Outcomes {
                runs: vec![run_row("inst", "foo", "r", 100, stored)],
                ..Default::default()
            };
            assert_eq!(
                local.merge_disk(&disk),
                expected != local_state,
                "{local_state:?} + {stored:?}"
            );
            assert_eq!(
                local.runs[0].state, expected,
                "{local_state:?} + {stored:?}"
            );
        }
        for (local_state, stored, expected) in [
            (Filing::Open, Filing::Unknown, Filing::Open),
            (Filing::Unknown, Filing::Open, Filing::Unknown),
            (Filing::Accepted, Filing::Open, Filing::Accepted),
            (Filing::Open, Filing::Accepted, Filing::Accepted),
            (Filing::Unknown, Filing::Declined, Filing::Declined),
            (Filing::Accepted, Filing::Declined, Filing::Declined),
        ] {
            let mut local = Outcomes {
                obs_submits: vec![filing_row("inst", "foo", "7", 100, None, local_state)],
                ..Default::default()
            };
            let disk = Outcomes {
                obs_submits: vec![filing_row("inst", "foo", "7", 100, None, stored)],
                ..Default::default()
            };
            assert_eq!(
                local.merge_disk(&disk),
                expected != local_state,
                "{local_state:?} + {stored:?}"
            );
            assert_eq!(local.obs_submits[0].state, expected);
        }
    }

    #[test]
    fn resume_adopted_claim_state_and_provisional_rules() {
        for (state, provisional, expected) in [
            (Run::Unknown, None, Run::Pending),
            (Run::Unknown, Some("other"), Run::Pending),
            (Run::Cancelled, Some("run1"), Run::Pending),
            (Run::Cancelled, None, Run::Cancelled),
            (Run::Cancelled, Some("other"), Run::Cancelled),
            (Run::Failed, Some("run1"), Run::Failed),
            (Run::Ready, Some("run1"), Run::Ready),
            (Run::Pending, None, Run::Pending),
        ] {
            let entry = external_entry();
            let mut local = Outcomes {
                runs: vec![run_row("inst", "foo", "run1", 100, state)],
                ..Default::default()
            };
            let disk = Outcomes {
                runs: vec![run_row("inst", "foo", "run1", 100, Run::Pending)],
                ..Default::default()
            };
            local.resume_adopted_claim(&entry, provisional, &disk);
            assert_eq!(local.runs[0].state, expected, "{state:?} {provisional:?}");
        }
    }

    #[test]
    fn resume_adopted_claim_requires_exact_ownership_and_pending_disk() {
        let entry = external_entry();
        let exact_disk = || Outcomes {
            runs: vec![run_row("inst", "foo", "run1", 100, Run::Pending)],
            ..Default::default()
        };
        // Each ownership field differing on the disk row blocks the resume.
        for disk_row in [
            run_row("other", "foo", "run1", 100, Run::Pending),
            run_row("inst", "bar", "run1", 100, Run::Pending),
            run_row("inst", "foo", "run2", 100, Run::Pending),
        ] {
            let mut local = Outcomes {
                runs: vec![run_row("inst", "foo", "run1", 100, Run::Unknown)],
                ..Default::default()
            };
            let disk = Outcomes {
                runs: vec![disk_row],
                ..Default::default()
            };
            local.resume_adopted_claim(&entry, None, &disk);
            assert_eq!(local.runs[0].state, Run::Unknown);
        }
        // Each ownership field differing on the local row blocks it too.
        for local_row in [
            run_row("other", "foo", "run1", 100, Run::Unknown),
            run_row("inst", "bar", "run1", 100, Run::Unknown),
            run_row("inst", "foo", "run2", 100, Run::Unknown),
        ] {
            let mut local = Outcomes {
                runs: vec![local_row],
                ..Default::default()
            };
            local.resume_adopted_claim(&entry, None, &exact_disk());
            assert_eq!(local.runs[0].state, Run::Unknown);
        }
        // The disk row must be Pending, and must exist.
        for disk_state in [Run::Failed, Run::Unknown, Run::Cancelled, Run::Ready] {
            let mut local = Outcomes {
                runs: vec![run_row("inst", "foo", "run1", 100, Run::Unknown)],
                ..Default::default()
            };
            let disk = Outcomes {
                runs: vec![run_row("inst", "foo", "run1", 100, disk_state)],
                ..Default::default()
            };
            local.resume_adopted_claim(&entry, None, &disk);
            assert_eq!(local.runs[0].state, Run::Unknown, "{disk_state:?}");
        }
        let mut local = Outcomes {
            runs: vec![run_row("inst", "foo", "run1", 100, Run::Unknown)],
            ..Default::default()
        };
        local.resume_adopted_claim(&entry, None, &Outcomes::default());
        assert_eq!(local.runs[0].state, Run::Unknown);

        // Only an in-progress entry with an external run resumes.
        for status in ["pending", "done", "cancelled"] {
            let mut entry = external_entry();
            entry.status = status.into();
            let mut local = Outcomes {
                runs: vec![run_row("inst", "foo", "run1", 100, Run::Unknown)],
                ..Default::default()
            };
            local.resume_adopted_claim(&entry, None, &exact_disk());
            assert_eq!(local.runs[0].state, Run::Unknown, "{status}");
        }
        for lock in [None, Some(ItemLock::new("worker", 1_000))] {
            let mut entry = claim_entry();
            entry.lock = lock;
            let mut local = Outcomes {
                runs: vec![run_row("inst", "foo", "run1", 100, Run::Unknown)],
                ..Default::default()
            };
            local.resume_adopted_claim(&entry, None, &exact_disk());
            assert_eq!(local.runs[0].state, Run::Unknown);
        }

        // Only the newest local row is considered.
        let mut local = Outcomes {
            runs: vec![
                run_row("inst", "foo", "run1", 100, Run::Unknown),
                run_row("inst", "foo", "run1", 101, Run::Cancelled),
            ],
            ..Default::default()
        };
        local.resume_adopted_claim(&entry, None, &exact_disk());
        assert_eq!(local.runs[0].state, Run::Unknown);
        assert_eq!(local.runs[1].state, Run::Cancelled);
        let mut local = Outcomes {
            runs: vec![
                run_row("inst", "foo", "run1", 100, Run::Cancelled),
                run_row("inst", "foo", "run1", 101, Run::Unknown),
            ],
            ..Default::default()
        };
        local.resume_adopted_claim(&entry, None, &exact_disk());
        assert_eq!(local.runs[0].state, Run::Cancelled);
        assert_eq!(local.runs[1].state, Run::Pending);
    }

    #[test]
    fn generated_id_exact_and_collision_skips() {
        let empty = Outcomes::default();
        assert_eq!(empty.generated_id("ext", "inst", 100), "ext:100:0");
        assert_eq!(empty.generated_id("unnamed", "inst", 7), "unnamed:7:0");

        let history = Outcomes {
            runs: vec![
                run_row("inst", "foo", "a", 1, Run::Pending),
                run_row("inst", "foo", "b", 1, Run::Pending),
            ],
            ..Default::default()
        };
        assert_eq!(history.generated_id("ext", "inst", 100), "ext:100:2");

        // Collisions at the starting serial and every serial below it:
        // the next free serial above wins.
        let history = Outcomes {
            runs: (1..=5)
                .rev()
                .map(|serial| run_row("inst", "foo", &format!("ext:100:{serial}"), 1, Run::Pending))
                .collect(),
            ..Default::default()
        };
        assert_eq!(history.generated_id("ext", "inst", 100), "ext:100:6");

        // The same id under another instance is not a collision here,
        // and is one there.
        let history = Outcomes {
            runs: vec![run_row("other", "foo", "ext:100:1", 1, Run::Pending)],
            ..Default::default()
        };
        assert_eq!(history.generated_id("ext", "inst", 100), "ext:100:1");
        assert_eq!(history.generated_id("ext", "other", 100), "ext:100:2");

        // A different id under the same instance is not a collision.
        let history = Outcomes {
            runs: vec![run_row("inst", "foo", "something-else", 1, Run::Pending)],
            ..Default::default()
        };
        assert_eq!(history.generated_id("ext", "inst", 100), "ext:100:1");
    }

    #[test]
    fn finish_claim_external_exact_match_only() {
        let entry = external_entry();
        for (row, finish, expected) in [
            (
                run_row("inst", "foo", "run1", 100, Run::Pending),
                Run::Failed,
                Run::Failed,
            ),
            (
                run_row("inst", "foo", "run1", 100, Run::Unknown),
                Run::Ready,
                Run::Ready,
            ),
            (
                run_row("other", "foo", "run1", 100, Run::Pending),
                Run::Failed,
                Run::Pending,
            ),
            (
                run_row("inst", "foo", "run2", 100, Run::Pending),
                Run::Failed,
                Run::Pending,
            ),
            (
                run_row("inst", "bar", "run1", 100, Run::Pending),
                Run::Failed,
                Run::Pending,
            ),
            (
                run_row("inst", "foo", "run1", 100, Run::Failed),
                Run::Ready,
                Run::Failed,
            ),
            (
                run_row("inst", "foo", "run1", 100, Run::Cancelled),
                Run::Ready,
                Run::Cancelled,
            ),
        ] {
            let mut history = Outcomes {
                runs: vec![row],
                ..Default::default()
            };
            history.finish_claim(&entry, finish);
            assert_eq!(history.runs.len(), 1);
            assert_eq!(history.runs[0].state, expected);
            assert!(history.unknown_start_days.is_empty());
        }

        // The newest matching unfinished row finishes, skipping a terminal one.
        let mut history = Outcomes {
            runs: vec![
                run_row("inst", "foo", "run1", 100, Run::Pending),
                run_row("inst", "foo", "run1", 101, Run::Failed),
            ],
            ..Default::default()
        };
        history.finish_claim(&entry, Run::Ready);
        assert_eq!(history.runs[0].state, Run::Ready);
        assert_eq!(history.runs[1].state, Run::Failed);

        // No lock, and an external run with no row, record nothing.
        let mut history = Outcomes::default();
        history.finish_claim(&claim_entry(), Run::Failed);
        history.finish_claim(&entry, Run::Failed);
        assert!(history.runs.is_empty());
        assert!(history.unknown_start_days.is_empty());
    }

    #[test]
    fn finish_claim_unnamed_and_precedence() {
        let mut entry = claim_entry();
        let mut lock = ItemLock::new("worker", 1_000);
        lock.unnamed_run = Some(UnnamedRun {
            id: "u1".into(),
            at: 500,
        });
        entry.lock = Some(lock);
        let mut history = Outcomes::default();
        history.finish_claim(&entry, Run::Failed);
        assert_eq!(history.runs.len(), 1);
        assert_eq!(history.runs[0].package, "foo");
        assert_eq!(history.runs[0].instance, "inst");
        assert_eq!(history.runs[0].id, "u1");
        assert_eq!(
            (history.runs[0].at, history.runs[0].state),
            (500, Run::Failed)
        );

        // A spawn record suppresses the unnamed branch entirely.
        entry.spawn_record = Some(spawn_at("spawn1", "600"));
        let mut history = Outcomes::default();
        history.finish_claim(&entry, Run::Failed);
        assert!(history.runs.is_empty());
        assert!(history.unknown_start_days.is_empty());

        // An external run wins over an unnamed one on the same lock.
        let mut entry = external_entry();
        entry.lock.as_mut().unwrap().unnamed_run = Some(UnnamedRun {
            id: "u1".into(),
            at: 500,
        });
        let mut history = Outcomes {
            runs: vec![run_row("inst", "foo", "run1", 100, Run::Pending)],
            ..Default::default()
        };
        history.finish_claim(&entry, Run::Ready);
        assert_eq!(history.runs.len(), 1);
        assert_eq!(history.runs[0].state, Run::Ready);
    }

    fn legacy_entry(at: u64, next: Option<&str>) -> QueueEntry {
        let mut entry = claim_entry();
        entry.lock = Some(ItemLock::new("worker", at));
        entry.events = vec![QueueEvent {
            time: at.to_string(),
            package: "foo".into(),
            instance: "inst".into(),
            from: "queued".into(),
            to: "in_progress".into(),
            event: "claimed".into(),
            agent: "worker".into(),
            blocker: None,
            ask: None,
            options: Vec::new(),
            next: next.map(str::to_string),
        }];
        entry
    }

    #[test]
    fn finish_claim_legacy_named_records_run() {
        let at = now_unix() - 3_600;
        let entry = legacy_entry(at, Some("legacy-run"));
        let mut history = Outcomes::default();
        history.finish_claim(&entry, Run::Failed);
        assert_eq!(history.runs.len(), 1);
        assert_eq!(history.runs[0].id, "legacy-run");
        assert_eq!(
            (history.runs[0].at, history.runs[0].state),
            (at, Run::Failed)
        );
        assert!(history.unknown_start_days.is_empty());

        // A named claim older than retention records neither row nor day.
        let old = now_unix() - 200 * 86_400;
        let entry = legacy_entry(old, Some("legacy-run"));
        let mut history = Outcomes::default();
        history.finish_claim(&entry, Run::Failed);
        assert!(history.runs.is_empty());
        assert!(history.unknown_start_days.is_empty());
    }

    #[test]
    fn finish_claim_unknown_day_boundaries_and_gates() {
        let now = now_unix();
        let at = now - 3_600;
        // No journal evidence: the lock day is the unknown-start day.
        let mut entry = claim_entry();
        entry.lock = Some(ItemLock::new("worker", at));
        let mut history = Outcomes::default();
        history.finish_claim(&entry, Run::Failed);
        assert!(history.runs.is_empty());
        assert_eq!(
            history.unknown_start_days,
            [day_start(at)].into_iter().collect()
        );

        // An unnamed legacy claim lands in the same unknown-day bucket.
        let entry = legacy_entry(at, None);
        let mut history = Outcomes::default();
        history.finish_claim(&entry, Run::Failed);
        assert!(history.runs.is_empty());
        assert_eq!(
            history.unknown_start_days,
            [day_start(at)].into_iter().collect()
        );

        // Tracking an external run, or holding a spawn, closes the branch.
        let mut entry = claim_entry();
        let mut lock = ItemLock::new("worker", at);
        lock.tracks_external_run = true;
        entry.lock = Some(lock);
        let mut history = Outcomes::default();
        history.finish_claim(&entry, Run::Failed);
        assert!(history.runs.is_empty());
        assert!(history.unknown_start_days.is_empty());

        let mut entry = claim_entry();
        entry.lock = Some(ItemLock::new("worker", at));
        entry.spawn_record = Some(spawn_at("spawn1", &at.to_string()));
        let mut history = Outcomes::default();
        history.finish_claim(&entry, Run::Failed);
        assert!(history.runs.is_empty());
        assert!(history.unknown_start_days.is_empty());

        // The retention boundary itself counts; one second before does not.
        let oldest = Outcomes::oldest_start(now);
        let mut entry = claim_entry();
        entry.lock = Some(ItemLock::new("worker", oldest));
        let mut history = Outcomes::default();
        history.finish_claim(&entry, Run::Failed);
        if Outcomes::oldest_start(now_unix()) == oldest {
            assert_eq!(history.unknown_start_days, [oldest].into_iter().collect());
        }
        let mut entry = claim_entry();
        entry.lock = Some(ItemLock::new("worker", oldest - 1));
        let mut history = Outcomes::default();
        history.finish_claim(&entry, Run::Failed);
        assert!(history.unknown_start_days.is_empty());

        // An unparsable lock time dates the gap to today.
        let mut entry = claim_entry();
        let mut lock = ItemLock::new("worker", at);
        lock.locked_at = "junk".into();
        entry.lock = Some(lock);
        let before = day_start(now_unix());
        let mut history = Outcomes::default();
        history.finish_claim(&entry, Run::Failed);
        let after = day_start(now_unix());
        assert_eq!(history.unknown_start_days.len(), 1);
        assert!(
            history.unknown_start_days.contains(&before)
                || history.unknown_start_days.contains(&after)
        );
    }

    #[test]
    fn run_parses_spawn_start() {
        let mut history = Outcomes::default();
        history.run("foo", "inst", &spawn_at("r1", "12345"), Run::Failed);
        assert_eq!(history.runs.len(), 1);
        assert_eq!(history.runs[0].id, "r1");
        assert_eq!(
            (history.runs[0].at, history.runs[0].state),
            (12_345, Run::Failed)
        );

        for bad in ["junk", "", "-1", "1.5", " 123"] {
            let mut history = Outcomes::default();
            history.run("foo", "inst", &spawn_at("r1", bad), Run::Failed);
            assert!(history.runs.is_empty(), "{bad:?}");
        }

        // A later spawn record finishes the pending row, keeping its start.
        let mut history = Outcomes::default();
        history.record_run("foo", "inst", "r1", 12_345, Run::Pending);
        history.run("foo", "inst", &spawn_at("r1", "99999"), Run::Ready);
        assert_eq!(history.runs.len(), 1);
        assert_eq!(history.runs[0].at, 12_345);
        assert_eq!(history.runs[0].state, Run::Ready);
    }

    #[test]
    fn oldest_start_and_retain_boundaries() {
        let now = 200 * 86_400;
        assert_eq!(Outcomes::oldest_start(now), 110 * 86_400);
        assert_eq!(Outcomes::oldest_start(now + 12_345), 110 * 86_400);
        assert_eq!(Outcomes::oldest_start(91 * 86_400), 86_400);
        assert_eq!(Outcomes::oldest_start(90 * 86_400), 0);
        assert_eq!(Outcomes::oldest_start(89 * 86_400), 0);
        assert_eq!(Outcomes::oldest_start(0), 0);

        let oldest = 110 * 86_400;
        let mut history = Outcomes {
            runs: [oldest - 1, oldest, oldest + 1]
                .into_iter()
                .enumerate()
                .map(|(i, at)| run_row("inst", "foo", &format!("r{i}"), at, Run::Failed))
                .collect(),
            ..Default::default()
        };
        history.obs_submits = [oldest - 1, oldest, oldest + 1]
            .into_iter()
            .enumerate()
            .map(|(i, at)| filing_row("inst", "foo", &i.to_string(), at, None, Filing::Accepted))
            .collect();
        history.unknown_start_days = [oldest - 86_400, oldest, oldest + 86_400]
            .into_iter()
            .collect();
        history.retain(now);
        assert_eq!(
            history.runs.iter().map(|r| r.at).collect::<Vec<_>>(),
            [oldest, oldest + 1]
        );
        assert_eq!(
            history.obs_submits.iter().map(|r| r.at).collect::<Vec<_>>(),
            [oldest, oldest + 1]
        );
        assert_eq!(
            history.unknown_start_days,
            [oldest, oldest + 86_400].into_iter().collect()
        );

        for (coverage, expected) in [
            (None, now),
            (Some(1), oldest),
            (Some(now - 10), now - 10),
            (Some(now + 10), now + 10),
        ] {
            let mut history = Outcomes {
                coverage_start: coverage,
                ..Default::default()
            };
            history.retain(now);
            assert_eq!(history.coverage_start, Some(expected), "{coverage:?}");
        }
    }

    #[test]
    fn reconcile_budget_cursor_and_changed_flag() {
        let midnight = 20_000 * 86_400;
        let mut gateway = FakeObsGateway::new();
        gateway.show_request = Ok(request("accepted"));
        let url = gateway.obs_url.clone();

        // Sixteen gateway polls per pass; the rest wait for the next pass.
        let mut history = Outcomes::default();
        for id in 1..=20 {
            history.submitted("foo", "default", &id.to_string(), midnight - 1, &url);
        }
        assert!(history.reconcile(&gateway, midnight));
        assert_eq!(
            history
                .obs_submits
                .iter()
                .filter(|r| r.state == Filing::Open)
                .count(),
            4
        );
        assert_eq!(history.cursor, 16);
        assert!(history.reconcile(&gateway, midnight + 1));
        assert_eq!(
            history
                .obs_submits
                .iter()
                .filter(|r| r.state == Filing::Open)
                .count(),
            0
        );
        assert_eq!(history.obs_submits[6].state, Filing::Accepted);

        // Exactly one past the budget stays open, cursor on it.
        let mut history = Outcomes::default();
        for id in 1..=17 {
            history.submitted("foo", "default", &id.to_string(), midnight - 1, &url);
        }
        assert!(history.reconcile(&gateway, midnight));
        assert_eq!(history.obs_submits[16].state, Filing::Open);
        assert_eq!(history.cursor, 16);

        // Terminal rows are skipped without spending the budget.
        let mut history = Outcomes::default();
        for id in 1..=20 {
            history.submitted("foo", "default", &id.to_string(), midnight - 1, &url);
        }
        for row in &mut history.obs_submits[..4] {
            row.state = Filing::Accepted;
        }
        assert!(history.reconcile(&gateway, midnight));
        assert_eq!(
            history
                .obs_submits
                .iter()
                .filter(|r| r.state == Filing::Open)
                .count(),
            0
        );
        assert_eq!(history.cursor, 0);

        // A pass that changes nothing and wraps the cursor reports false.
        let mut gateway = FakeObsGateway::new();
        gateway.show_request = Ok(request("new"));
        let mut history = Outcomes::default();
        history.submitted("foo", "default", "7", midnight - 1, &url);
        assert!(!history.reconcile(&gateway, midnight));
        assert_eq!(history.obs_submits[0].state, Filing::Open);
        assert_eq!(history.cursor, 0);
        history.obs_submits[0].state = Filing::Accepted;
        assert!(!history.reconcile(&gateway, midnight));
        assert_eq!(history.cursor, 0);

        // Nothing to poll: no change, cursor untouched.
        let mut history = Outcomes {
            cursor: 5,
            ..Default::default()
        };
        assert!(!history.reconcile(&gateway, midnight));
        assert_eq!(history.cursor, 5);
    }

    #[test]
    fn reconcile_serverless_rows_and_state_guard() {
        let midnight = 20_000 * 86_400;
        let gateway = FakeObsGateway::new();

        // One serverless open row: the change alone reports true even
        // though the cursor wraps back to its start.
        let mut history = Outcomes {
            obs_submits: vec![filing_row(
                "inst",
                "foo",
                "7",
                midnight - 1,
                None,
                Filing::Open,
            )],
            ..Default::default()
        };
        assert!(history.reconcile(&gateway, midnight));
        assert_eq!(history.obs_submits[0].state, Filing::Unknown);
        assert_eq!(history.cursor, 0);

        // Two such rows still report true.
        let mut history = Outcomes {
            obs_submits: vec![
                filing_row("inst", "foo", "7", midnight - 1, None, Filing::Open),
                filing_row("inst", "foo", "8", midnight - 1, None, Filing::Open),
            ],
            ..Default::default()
        };
        assert!(history.reconcile(&gateway, midnight));
        assert!(
            history
                .obs_submits
                .iter()
                .all(|r| r.state == Filing::Unknown)
        );
        assert_eq!(history.cursor, 0);

        // Already unknown and serverless: nothing changes.
        let mut history = Outcomes {
            obs_submits: vec![filing_row(
                "inst",
                "foo",
                "7",
                midnight - 1,
                None,
                Filing::Unknown,
            )],
            ..Default::default()
        };
        assert!(!history.reconcile(&gateway, midnight));
        assert_eq!(history.cursor, 0);

        // Review is still open; a deleted request is unknown, not open.
        for (state, expected) in [
            ("review", Filing::Open),
            ("new", Filing::Open),
            ("deleted", Filing::Unknown),
        ] {
            let mut gateway = FakeObsGateway::new();
            gateway.show_request = Ok(request(state));
            let url = gateway.obs_url.clone();
            let mut history = Outcomes::default();
            history.submitted("foo", "default", "7", midnight - 1, &url);
            history.reconcile(&gateway, midnight);
            assert_eq!(history.obs_submits[0].state, expected, "{state}");
        }
    }

    #[test]
    fn reconcile_cursor_wraps_from_a_preset_position() {
        let midnight = 20_000 * 86_400;
        let gateway = FakeObsGateway::new();
        let mut history = Outcomes {
            cursor: 5,
            ..Default::default()
        };
        history.obs_submits = (7..=9)
            .map(|id| {
                filing_row(
                    "inst",
                    "foo",
                    &id.to_string(),
                    midnight - 1,
                    None,
                    Filing::Open,
                )
            })
            .collect();
        assert!(history.reconcile(&gateway, midnight));
        assert!(
            history
                .obs_submits
                .iter()
                .all(|r| r.state == Filing::Unknown)
        );
        assert_eq!(history.cursor, 2);

        // Terminal rows only: the cursor still advances past the preset
        // position and wraps, which alone reports a change.
        let mut history = Outcomes {
            cursor: 5,
            ..Default::default()
        };
        history.obs_submits = (7..=9)
            .map(|id| {
                filing_row(
                    "inst",
                    "foo",
                    &id.to_string(),
                    midnight - 1,
                    None,
                    Filing::Accepted,
                )
            })
            .collect();
        assert!(history.reconcile(&gateway, midnight));
        assert_eq!(history.cursor, 2);
    }
}
