//! The dispatcher: pick queued updates and drive them through the
//! worker, respecting the concurrency limit, the daily SR cap, and the
//! security-first ordering.
//!
//! The dispatcher runs after the watcher has populated the queue. It:
//!
//! 1. takes the pending entries in queue order — security (CVE-driven)
//!    entries first, then routine version bumps
//!    (`Queue::pending()`; see `docs/leap-and-cve.md`),
//! 2. takes at most `concurrency` entries per run (the per-run batch;
//!    the batch is processed sequentially, and the limit bounds how
//!    much one run does),
//! 3. stops when the daily SR cap is reached (SRs filed today, counted
//!    from queue entries carrying a filed `sr_id` with today's
//!    `updated_at`; dry-run filings do not exist, so dry-run never
//!    consumes the cap),
//! 4. locks each entry for the run, hands it to the
//!    [`Worker`](crate::worker::Worker), which re-checks the
//!    deduplication rules and drives the update, and releases the lock
//!    once the outcome is recorded, and
//! 5. applies the outcome to the queue status (`done` when the SR was
//!    filed or the update was already handled, `escalated` when a human
//!    must look, unchanged when the run was a dry-run plan) and saves
//!    the queue.
//!
//! The dispatcher itself files nothing: the SR filing happens inside
//! the worker, gated by the dry-run guard. In dry-run the dispatcher
//! logs the would-do plan for each entry and changes no queue state.
//!
//! Crash recovery: entries stranded in `in_progress` (`Queue::pending`
//! only matches `pending`) are reset to `pending` at the start of every
//! run, and locks a crashed run left behind are reclaimed
//! (`Queue::reclaim_stale`: no intent requeues, an unreconciled action
//! intent parks the entry for manual handling). The dispatcher takes the
//! assignment lock on each entry before the worker runs
//! (`Queue::lock_entry`, executor `dispatcher`) and releases it once the
//! outcome is recorded; the status still stays `pending` while the worker
//! runs, so a crash leaves the entry pending with a stale lock for the
//! next run's reclaim, and the worker's dedup re-check (open SR, Factory)
//! is the backstop against filing twice. For maintenance entries there is
//! no worker-side re-check: a duplicate is found at filing time and
//! escalates with the blocking id for human triage (the dedup identity
//! carries no fix/CVE identity). A filed SR
//! is saved to the queue file immediately after `mark_filed`, not only
//! at the end of the batch, so a crash cannot lose the filed id.
//!
//! TOCTOU: the dedup re-check and the filing POST are two separate OBS
//! calls — OBS has no conditional create — so a submit request filed by
//! someone else between the re-check and the POST can still produce a
//! duplicate. The re-check is a best-effort dedup, not a guarantee.
//!
//! Ordering is strict security-first with no aging: under a sustained
//! security backlog, routine entries can starve (security fixes always
//! win).
//!
//! The daily SR cap counts SRs filed in the local queue file only.
//! Filings made from another host (or by hand) fall outside the cap —
//! the cap is a local guard.

use crate::config::Config;
use crate::dry_run::DryRun;
use crate::queue::{now_unix, Queue, QueueError};
use crate::worker::{Worker, WorkerOutcome};
use serde::Serialize;

/// One entry's outcome in a dispatch run, for the report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DispatchEntryOutcome {
    pub package: String,
    /// `filed`, `planned`, `skipped`, or `escalated`.
    pub outcome: String,
    /// Why (for skipped/escalated), or the SR id (for filed).
    pub reason: String,
    /// The OBS request id, when an SR was filed.
    pub sr_id: Option<String>,
}

/// The report for one dispatch run. Serialized as JSON to stdout by the
/// CLI, so `freshcrab | jq` stays machine-readable.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DispatchReport {
    /// Entries handed to the worker.
    pub dispatched: usize,
    /// Entries whose request was filed (submit request or
    /// maintenance incident).
    pub filed: usize,
    /// Entries planned in dry-run (nothing filed, nothing changed).
    pub planned: usize,
    /// Entries skipped (already handled: devel already new, open SR).
    pub skipped: usize,
    /// Entries escalated to a human.
    pub escalated: usize,
    /// Daily SR cap remaining after this run.
    pub cap_remaining: u32,
    pub outcomes: Vec<DispatchEntryOutcome>,
}

/// The executor id the dispatcher locks entries under: the
/// assignment lock names the executor holding the item.
const DISPATCHER_EXECUTOR: &str = "dispatcher";

/// The dispatcher. Holds the worker (which drives OBS through the gateway),
/// the config (concurrency, daily SR cap), and the dry-run mode.
pub struct Dispatcher<'a> {
    worker: &'a Worker<'a>,
    config: &'a Config,
    dry_run: &'a DryRun,
}

impl<'a> Dispatcher<'a> {
    pub fn new(worker: &'a Worker<'a>, config: &'a Config, dry_run: &'a DryRun) -> Self {
        Dispatcher {
            worker,
            config,
            dry_run,
        }
    }

    /// Dispatch the pending queue entries. Returns the report. Each run
    /// starts by resetting entries stranded in `in_progress` by a
    /// crashed earlier run (crash recovery), and every status change is
    /// propagated as an error — a failed `set_status`, `mark_filed`, or
    /// `escalate` fails the run loudly instead of recording a false
    /// success. A filed SR is saved to the queue file immediately
    /// (`mark_filed` + `save` per filing), and the queue is saved again
    /// at the end (through the dry-run guard, so a dry-run changes
    /// nothing on disk). A failed save is an error: after a live filing
    /// the filed SR id lives only in the queue file, so losing it would
    /// leave the entry pending — the next run would file again (the
    /// Factory open-SR dedup re-check is the backstop, and a
    /// maintenance duplicate escalates with the blocking id at filing
    /// time, but a silent success here would hide the loss). An OBS
    /// auth rejection
    /// (401/403) also fails
    /// the run loudly: the batch stops at once and the error propagates
    /// instead of a report, so bad or rotated credentials yield one
    /// loud signal rather than one escalation per package.
    pub fn dispatch(&self, queue: &mut Queue) -> Result<DispatchReport, QueueError> {
        // Crash recovery (see the module docs): entries stranded in
        // `in_progress` by a crashed earlier run go back to `pending`
        // before the batch is taken, so this run retries them.
        let recovered = queue.reset_stale_in_progress(self.dry_run)?;
        if recovered > 0 && self.dry_run.live() {
            eprintln!("recovered {recovered} stranded in_progress queue entries");
        }
        // Lock recovery, same crash story one level down: locks a
        // crashed run left behind are reclaimed (requeued, or parked
        // when they carry an unreconciled action intent) before the
        // batch is taken. The daemon's run start does the same
        // reclaim; doing it here too keeps the one-shot path from
        // tripping over a stale lock a crashed daemon left behind.
        let now = now_unix();
        let reclaimed = queue.reclaim_stale(now, self.dry_run)?;
        if self.dry_run.live() && (reclaimed.requeued > 0 || reclaimed.parked > 0) {
            eprintln!(
                "reclaimed {} stale locks ({} requeued, {} parked with unreconciled intent)",
                reclaimed.requeued + reclaimed.parked,
                reclaimed.requeued,
                reclaimed.parked
            );
        }
        // Dispatch order comes from Queue::pending_prioritized():
        // security first, then hotfixes, then routine, with the
        // config's priority overrides applied. Clone the batch up
        // front: pending_prioritized() borrows the queue, and the
        // outcomes below mutate it.
        let batch: Vec<_> = queue
            .pending_prioritized(self.config)
            .into_iter()
            .take(self.config.concurrency as usize)
            .cloned()
            .collect();
        let filed_today = queue.srs_filed_today() as u32;
        let mut remaining_cap = self.config.daily_sr_cap.saturating_sub(filed_today);
        let mut report = DispatchReport {
            dispatched: 0,
            filed: 0,
            planned: 0,
            skipped: 0,
            escalated: 0,
            cap_remaining: remaining_cap,
            outcomes: Vec::new(),
        };
        for entry in &batch {
            if remaining_cap == 0 {
                // Cap reached: stop, do not process further entries.
                // (The entry stays pending for the next run.) No outcome
                // is recorded for an entry that was never attempted.
                self.dry_run.note(&format!(
                    "daily SR cap reached ({} filed today); stopping dispatch",
                    filed_today
                ));
                break;
            }
            // Take the assignment lock before the worker runs: the
            // daemon assigns the item to one executor, and the lock
            // is the assignment marker while the worker runs (the
            // status stays `pending`, so a crash leaves the entry
            // pending with a stale lock for the next reclaim). A
            // lock held by another executor means a concurrent run
            // owns the item — skip it, do not steal it. The lock
            // timestamp is read fresh per entry, not from the
            // batch-start clock above: a batch-start timestamp makes
            // a late lock look older than it is, so a slow batch's
            // late locks go stale (30 minutes without progress) and
            // reclaimable (1 hour) early by up to the batch duration.
            if let Err(e) = queue.lock_entry(
                &entry.package,
                DISPATCHER_EXECUTOR,
                now_unix(),
                self.dry_run,
            ) {
                report.skipped += 1;
                report.outcomes.push(DispatchEntryOutcome {
                    package: entry.package.clone(),
                    outcome: "skipped".to_string(),
                    reason: e.to_string(),
                    sr_id: None,
                });
                continue;
            }
            report.dispatched += 1;
            // No pre-mark: the entry stays `pending` while the worker
            // runs (see the module docs — a crash mid-run leaves it
            // pending, so the next run retries it).
            match self.worker.run(entry) {
                WorkerOutcome::Skipped { reason } => {
                    // Already handled (devel already new, or an open SR
                    // targets it): nothing to file, mark done. The cap
                    // is not consumed — no SR was filed.
                    queue.set_status(&entry.package, "done", self.dry_run)?;
                    report.skipped += 1;
                    report.outcomes.push(DispatchEntryOutcome {
                        package: entry.package.clone(),
                        outcome: "skipped".to_string(),
                        reason,
                        sr_id: None,
                    });
                }
                WorkerOutcome::NoDevelProject => {
                    queue.escalate(
                        &entry.package,
                        "no devel project for this package",
                        self.dry_run,
                    )?;
                    report.escalated += 1;
                    report.outcomes.push(DispatchEntryOutcome {
                        package: entry.package.clone(),
                        outcome: "escalated".to_string(),
                        reason: "no devel project for this package".to_string(),
                        sr_id: None,
                    });
                }
                WorkerOutcome::NotMaintained { reason } => {
                    queue.escalate(&entry.package, &reason, self.dry_run)?;
                    report.escalated += 1;
                    report.outcomes.push(DispatchEntryOutcome {
                        package: entry.package.clone(),
                        outcome: "escalated".to_string(),
                        reason,
                        sr_id: None,
                    });
                }
                WorkerOutcome::Planned { .. } => {
                    // Dry-run: the plan (and the SR payload, when
                    // built) was logged; the entry stays pending — a
                    // dry-run changes no queue state.
                    report.planned += 1;
                    report.outcomes.push(DispatchEntryOutcome {
                        package: entry.package.clone(),
                        outcome: "planned".to_string(),
                        reason: "dry-run: plan logged, nothing filed".to_string(),
                        sr_id: None,
                    });
                }
                WorkerOutcome::Escalated { reason } => {
                    queue.escalate(&entry.package, &reason, self.dry_run)?;
                    report.escalated += 1;
                    report.outcomes.push(DispatchEntryOutcome {
                        package: entry.package.clone(),
                        outcome: "escalated".to_string(),
                        reason,
                        sr_id: None,
                    });
                }
                WorkerOutcome::AuthRejected { reason } => {
                    // Auth rejection is a run-level failure (bad or
                    // rotated OBS credentials), not a per-package
                    // problem: stop the batch and fail the run loudly
                    // instead of escalating package by package. The
                    // entry stays pending — the next run retries it
                    // once the credentials are fixed. The queue skips a second save here:
                    // filings already made are safe
                    // (each was saved immediately, `mark_filed` + `save`
                    // per filing), but this entry's still-pending state
                    // and any earlier in-memory mutations (escalations,
                    // skips, the stale-reset) are unsaved — all are
                    // re-derived on the next run, so nothing is lost.
                    // Release the lock before failing loudly: the
                    // entry stays pending for the next run, unowned.
                    queue.unlock_entry(&entry.package, self.dry_run)?;
                    // The batch stops here with the queue unsaved:
                    // drop the notifications recorded so far, so
                    // the next stage's flush cannot send them for
                    // state that never landed — then flush the
                    // retries: they report state that already
                    // landed, and the dispatcher is the last stage,
                    // so no later flush exists to send them. The
                    // flush sends retries-only: the recorded events
                    // were just discarded.
                    queue.notifier().discard_pending();
                    queue.notifier().flush(self.dry_run);
                    return Err(QueueError(format!(
                        "OBS authentication rejected ({reason}); stopping dispatch — check OSC_USERNAME/OSC_PASSWORD"
                    )));
                }
                WorkerOutcome::Filed { sr_id, plan } => {
                    // Record the filed request on the entry (status
                    // done) and consume one cap. The save is
                    // immediate, not only at the end of the batch: a
                    // crash after the POST must not lose the filed id.
                    queue.mark_filed(&entry.package, &sr_id, self.dry_run)?;
                    if let Err(e) = queue.save(self.dry_run) {
                        // The save failed: drop the notifications
                        // recorded so far, so the next stage's
                        // flush cannot send them for state that
                        // never landed (the pending set is shared
                        // across views of the store) — then flush
                        // the retries: they report state that
                        // already landed, and the dispatcher is
                        // the last stage, so no later flush exists
                        // to send them. The flush sends
                        // retries-only: the recorded events were
                        // just discarded.
                        queue.notifier().discard_pending();
                        queue.notifier().flush(self.dry_run);
                        return Err(e);
                    }
                    // The save succeeded: send the notifications
                    // recorded so far (a failed save means nothing
                    // was sent, so no notification goes out for
                    // state that did not land).
                    queue.notifier().flush(self.dry_run);
                    remaining_cap = remaining_cap.saturating_sub(1);
                    report.filed += 1;
                    let reason = if plan.target.is_leap() {
                        format!("maintenance incident {sr_id} filed")
                    } else {
                        format!("submit request {sr_id} filed")
                    };
                    report.outcomes.push(DispatchEntryOutcome {
                        package: entry.package.clone(),
                        outcome: "filed".to_string(),
                        reason,
                        sr_id: Some(sr_id),
                    });
                }
            }
            // Release the lock once the outcome is recorded: the
            // lock is the assignment marker while the worker runs,
            // not a status — a recorded outcome needs no lock.
            queue.unlock_entry(&entry.package, self.dry_run)?;
        }
        report.cap_remaining = remaining_cap;
        // Save the queue (a no-op in dry-run); a failed save is an
        // error (see the doc comment above).
        if let Err(e) = queue.save(self.dry_run) {
            // The save failed: drop the notifications the run
            // recorded, so the next stage's flush cannot send
            // them for state that never landed (see the flush
            // above: the pending set is shared across views of
            // the store) — then flush the retries: they report
            // state that already landed, and the dispatcher is
            // the last stage, so no later flush exists to send
            // them. The flush sends retries-only: the recorded
            // events were just discarded.
            queue.notifier().discard_pending();
            queue.notifier().flush(self.dry_run);
            return Err(e);
        }
        // The save succeeded: send the notifications the run
        // recorded (see the flush above: a failed save means
        // nothing was sent).
        queue.notifier().flush(self.dry_run);
        Ok(report)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dry_run::DryRun;
    use crate::http::{HttpClient, HttpError};
    use crate::notify::{Notifier, NotifyEvent};
    use crate::obs_gateway::FakeObsGateway;
    use crate::queue::{DedupChecks, QueueEntry, UpdateKind};
    use crate::target::Target;
    use crate::worker::{DryRunExecutor, Execution, UpdateExecutor, UpdatePlan};
    use geectl::error::{ErrorKind, GeectlError};
    use geectl::obs::MaintainedInstance;
    use std::env;
    use std::fs;
    use std::sync::{Arc, Mutex};
    use std::time::{SystemTime, UNIX_EPOCH};

    fn tmp_path() -> String {
        use std::sync::atomic::{AtomicU64, Ordering};
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let n = COUNTER.fetch_add(1, Ordering::SeqCst);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        format!(
            "{}/freshcrab-test-dispatch-{}-{n}-{nanos}.json",
            env::temp_dir().display(),
            std::process::id()
        )
    }

    fn entry(package: &str, kind: UpdateKind) -> QueueEntry {
        QueueEntry::new(package, "1.9", "2.0", "repology", &Target::Factory, kind)
    }

    /// A canned gateway for Factory packages: a devel project, a
    /// devel version, and an open-SR answer. The fake is
    /// package-agnostic, so one gateway serves every package in a
    /// test.
    fn gateway_for(_package: &str, devel_version: &str, open_sr: bool) -> FakeObsGateway {
        let mut gateway = FakeObsGateway::new();
        gateway.devel_project = Ok(Some((
            "devel:languages:python".to_string(),
            "foo".to_string(),
        )));
        gateway.devel_version = Ok(Some(devel_version.to_string()));
        gateway.has_open_sr = Ok(open_sr);
        gateway
    }

    /// A canned gateway for a Leap `foo`: the maintained-instances
    /// listing for 15.6 (plus the 15.5 instance the listing carries).
    fn gateway_for_leap_foo() -> FakeObsGateway {
        let mut gateway = FakeObsGateway::new();
        gateway.maintained_instances = Ok(vec![
            MaintainedInstance {
                source_project: "openSUSE:Leap:15.6:Update".to_string(),
                source_package: "foo".to_string(),
                devel_project: Some("devel:languages:python".to_string()),
                devel_package: Some("foo".to_string()),
                target_project: "home:scarabeus_iv:branches:OBS_Maintained:foo".to_string(),
                target_package: "foo.openSUSE_Leap_15.6_Update".to_string(),
            },
            MaintainedInstance {
                source_project: "openSUSE:Leap:15.5:Update".to_string(),
                source_package: "foo".to_string(),
                devel_project: None,
                devel_package: None,
                target_project: "home:scarabeus_iv:branches:OBS_Maintained:foo".to_string(),
                target_package: "foo.openSUSE_Leap_15.5_Update".to_string(),
            },
        ]);
        gateway
    }

    /// An executor that reports the update as completed (for live-mode
    /// filing tests with a fake HTTP POST).
    struct CompletedExecutor;
    impl UpdateExecutor for CompletedExecutor {
        fn execute(&self, _plan: &UpdatePlan, _dry_run: &DryRun) -> Result<Execution, String> {
            Ok(Execution::Completed)
        }
    }

    fn config(concurrency: u32, daily_sr_cap: u32) -> Config {
        Config {
            concurrency,
            daily_sr_cap,
            ..Config::default()
        }
    }

    /// An [`HttpClient`] that fails the first `n` `post_json`
    /// calls, then succeeds: a transient webhook outage, for the
    /// abort-path retry tests. Mirrors the flaky client in the
    /// notify tests; the dispatcher cannot see that one.
    struct FlakyHttpClient {
        failures_left: Mutex<usize>,
        posted: Mutex<Vec<(String, String)>>,
    }

    impl FlakyHttpClient {
        fn new(failures: usize) -> Self {
            FlakyHttpClient {
                failures_left: Mutex::new(failures),
                posted: Mutex::new(Vec::new()),
            }
        }

        fn posted(&self) -> Vec<(String, String)> {
            self.posted.lock().unwrap().clone()
        }
    }

    impl HttpClient for FlakyHttpClient {
        fn get(&self, _url: &str) -> Result<String, HttpError> {
            Err(HttpError::Other("flaky get".to_string()))
        }

        fn post(
            &self,
            url: &str,
            body: &str,
            _auth: Option<(&str, &str)>,
        ) -> Result<String, HttpError> {
            self.posted
                .lock()
                .unwrap()
                .push((url.to_string(), body.to_string()));
            Ok(String::new())
        }

        fn post_json(&self, url: &str, body: &str) -> Result<String, HttpError> {
            let mut left = self.failures_left.lock().unwrap();
            if *left > 0 {
                *left -= 1;
                return Err(HttpError::Other("flaky post_json".to_string()));
            }
            drop(left);
            self.post(url, body, None)
        }
    }

    /// Attach a webhook sink whose first two sends fail, then seed
    /// a retry: one event notified and flushed while the webhook
    /// is down (both channel sends fail, so the event is queued
    /// for retry), plus a second event recorded since that must
    /// not survive an abort. Returns the client so the test can
    /// assert on what the abort-path flush sent.
    fn seed_retry(queue: &mut Queue) -> Arc<FlakyHttpClient> {
        let client = Arc::new(FlakyHttpClient::new(2));
        queue.set_notifier(Notifier::with_urls(
            Some("https://discord.example/hook".to_string()),
            Some("https://slack.example/hook".to_string()),
            client.clone(),
        ));
        let live = DryRun::new(false);
        // The seed event reports already-landed state (an earlier
        // save succeeded and only the send failed): the abort must
        // still send it.
        queue.notifier().notify(&NotifyEvent::blocked_package(
            &entry("seed-pkg", UpdateKind::Routine),
            "seed reason",
        ));
        queue.notifier().flush(&live);
        assert!(client.posted().is_empty());
        // Recorded since: the abort discards this one, so it must
        // never post.
        queue.notifier().notify(&NotifyEvent::blocked_package(
            &entry("other-pkg", UpdateKind::Routine),
            "other reason",
        ));
        client
    }

    #[test]
    fn dispatch_dry_run_plans_and_changes_nothing() {
        let path = tmp_path();
        let mut queue = Queue::open(&path).unwrap();
        let dry = DryRun::new(true);
        queue
            .add(
                entry("foo", UpdateKind::Routine),
                DedupChecks::none(),
                &DryRun::new(false),
            )
            .unwrap();
        queue.save(&DryRun::new(false)).unwrap();
        drop(queue);

        let mut queue = Queue::open(&path).unwrap();
        let gateway = gateway_for("foo", "1.9", false);
        let executor = DryRunExecutor;
        let worker = Worker::new(&gateway, &executor, None, "home:scarabeus_iv", &dry);
        let cfg = config(4, 20);
        let dispatcher = Dispatcher::new(&worker, &cfg, &dry);
        let report = dispatcher.dispatch(&mut queue).unwrap();
        assert_eq!(report.dispatched, 1);
        assert_eq!(report.planned, 1);
        assert_eq!(report.filed, 0);
        assert_eq!(report.skipped, 0);
        assert_eq!(report.escalated, 0);
        // Dry-run changed no queue state: the entry is still pending.
        assert_eq!(queue.find("foo").unwrap().status, "pending");
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn dispatch_security_first() {
        let path = tmp_path();
        let mut queue = Queue::open(&path).unwrap();
        let live = DryRun::new(false);
        // Routine first, security second — the dispatcher must still
        // take the security entry first (Queue::pending orders it).
        queue
            .add(
                entry("routine-pkg", UpdateKind::Routine),
                DedupChecks::none(),
                &live,
            )
            .unwrap();
        let sec =
            entry("sec-pkg", UpdateKind::Security).with_cves(vec!["CVE-2026-12345".to_string()]);
        queue.add(sec, DedupChecks::none(), &live).unwrap();
        queue.save(&live).unwrap();
        drop(queue);

        let mut queue = Queue::open(&path).unwrap();
        let dry = DryRun::new(true);
        let gateway = gateway_for("routine-pkg", "1.9", false);
        let executor = DryRunExecutor;
        let worker = Worker::new(&gateway, &executor, None, "home:scarabeus_iv", &dry);
        let cfg = config(4, 20);
        let dispatcher = Dispatcher::new(&worker, &cfg, &dry);
        let report = dispatcher.dispatch(&mut queue).unwrap();
        assert_eq!(report.dispatched, 2);
        assert_eq!(report.planned, 2);
        // Security first.
        assert_eq!(report.outcomes[0].package, "sec-pkg");
        assert_eq!(report.outcomes[1].package, "routine-pkg");
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn dispatch_respects_concurrency() {
        let path = tmp_path();
        let mut queue = Queue::open(&path).unwrap();
        let live = DryRun::new(false);
        for pkg in ["a", "b", "c"] {
            queue
                .add(entry(pkg, UpdateKind::Routine), DedupChecks::none(), &live)
                .unwrap();
        }
        queue.save(&live).unwrap();
        drop(queue);

        let mut queue = Queue::open(&path).unwrap();
        let dry = DryRun::new(true);
        let gateway = gateway_for("a", "1.9", false);
        let executor = DryRunExecutor;
        let worker = Worker::new(&gateway, &executor, None, "home:scarabeus_iv", &dry);
        let cfg = config(2, 20);
        let dispatcher = Dispatcher::new(&worker, &cfg, &dry);
        let report = dispatcher.dispatch(&mut queue).unwrap();
        // Concurrency 2: only two of the three entries dispatched.
        assert_eq!(report.dispatched, 2);
        assert_eq!(report.planned, 2);
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn dispatch_live_files_and_consumes_cap() {
        let path = tmp_path();
        let mut queue = Queue::open(&path).unwrap();
        let live = DryRun::new(false);
        queue
            .add(
                entry("foo", UpdateKind::Routine),
                DedupChecks::none(),
                &live,
            )
            .unwrap();
        queue
            .add(
                entry("bar", UpdateKind::Routine),
                DedupChecks::none(),
                &live,
            )
            .unwrap();
        queue.save(&live).unwrap();
        drop(queue);

        let mut queue = Queue::open(&path).unwrap();
        let mut gateway = gateway_for("foo", "1.9", false);
        gateway.file_submit = Ok(Some(("1400001".to_string(), Vec::new())));
        let executor = CompletedExecutor;
        let worker = Worker::new(&gateway, &executor, None, "home:scarabeus_iv", &live);
        // Daily cap 1: only the first entry files; the second is skipped
        // with the cap reason.
        let cfg = config(4, 1);
        let dispatcher = Dispatcher::new(&worker, &cfg, &live);
        let report = dispatcher.dispatch(&mut queue).unwrap();
        assert_eq!(report.filed, 1);
        // The cap-exhausted entry was never attempted, so it has no
        // outcome and is not counted as skipped.
        assert_eq!(report.skipped, 0);
        assert_eq!(report.outcomes.len(), 1);
        assert_eq!(report.cap_remaining, 0);
        assert_eq!(report.outcomes[0].outcome, "filed");
        assert_eq!(report.outcomes[0].sr_id.as_deref(), Some("1400001"));
        // The filed entry is done with the SR id recorded; the capped
        // one is still pending.
        assert_eq!(queue.find("foo").unwrap().status, "done");
        assert_eq!(queue.find("foo").unwrap().sr_id.as_deref(), Some("1400001"));
        assert_eq!(queue.find("bar").unwrap().status, "pending");
        // The cap counts the SR filed today.
        assert_eq!(queue.srs_filed_today(), 1);
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn dispatch_skips_when_devel_already_new() {
        let path = tmp_path();
        let mut queue = Queue::open(&path).unwrap();
        let live = DryRun::new(false);
        queue
            .add(
                entry("foo", UpdateKind::Routine),
                DedupChecks::none(),
                &live,
            )
            .unwrap();
        queue.save(&live).unwrap();
        drop(queue);

        let mut queue = Queue::open(&path).unwrap();
        // Devel already at 2.0: the worker skips, the dispatcher marks
        // the entry done, and the cap is not consumed.
        let gateway = gateway_for("foo", "2.0", false);
        let executor = DryRunExecutor;
        let worker = Worker::new(&gateway, &executor, None, "home:scarabeus_iv", &live);
        let cfg = config(4, 20);
        let dispatcher = Dispatcher::new(&worker, &cfg, &live);
        let report = dispatcher.dispatch(&mut queue).unwrap();
        assert_eq!(report.skipped, 1);
        assert_eq!(report.filed, 0);
        assert_eq!(report.cap_remaining, 20);
        assert_eq!(queue.find("foo").unwrap().status, "done");
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn dispatch_fails_loudly_on_auth_rejection() {
        let path = tmp_path();
        let mut queue = Queue::open(&path).unwrap();
        let live = DryRun::new(false);
        queue
            .add(
                entry("foo", UpdateKind::Routine),
                DedupChecks::none(),
                &live,
            )
            .unwrap();
        queue
            .add(
                entry("bar", UpdateKind::Routine),
                DedupChecks::none(),
                &live,
            )
            .unwrap();
        queue.save(&live).unwrap();
        drop(queue);

        let mut queue = Queue::open(&path).unwrap();
        // The open-SR check rejects the credentials for foo (rotated
        // credentials): the run fails loudly instead of escalating foo
        // and moving on to bar. Both entries stay pending for the next
        // run.
        let mut gateway = gateway_for("foo", "1.9", false);
        gateway.has_open_sr = Err(GeectlError::new(ErrorKind::AuthFailed, "unauthorized"));
        let executor = DryRunExecutor;
        let worker = Worker::new(&gateway, &executor, None, "home:scarabeus_iv", &live);
        let cfg = config(4, 20);
        let dispatcher = Dispatcher::new(&worker, &cfg, &live);
        let err = dispatcher.dispatch(&mut queue).unwrap_err();
        assert!(format!("{err}").contains("authentication rejected"));
        // bar was never reached: the batch stopped at foo — the
        // open-SR check ran only for foo, never for bar — so both
        // entries are still pending.
        assert_eq!(gateway.has_open_sr_calls(), vec!["foo".to_string()]);
        assert_eq!(queue.find("foo").unwrap().status, "pending");
        assert_eq!(queue.find("bar").unwrap().status, "pending");
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn dispatch_auth_rejection_flushes_landed_retries() {
        // The dispatcher is the last stage: an auth rejection
        // aborts the run, so a retry from an earlier transient
        // webhook failure would die here if the abort dropped
        // it — the abort flushes retries-only after discarding
        // the recorded events.
        let path = tmp_path();
        let mut queue = Queue::open(&path).unwrap();
        let live = DryRun::new(false);
        queue
            .add(
                entry("foo", UpdateKind::Routine),
                DedupChecks::none(),
                &live,
            )
            .unwrap();
        queue
            .add(
                entry("bar", UpdateKind::Routine),
                DedupChecks::none(),
                &live,
            )
            .unwrap();
        queue.save(&live).unwrap();
        let client = seed_retry(&mut queue);
        let mut gateway = gateway_for("foo", "1.9", false);
        gateway.has_open_sr = Err(GeectlError::new(ErrorKind::AuthFailed, "unauthorized"));
        let executor = DryRunExecutor;
        let worker = Worker::new(&gateway, &executor, None, "home:scarabeus_iv", &live);
        let cfg = config(4, 20);
        let dispatcher = Dispatcher::new(&worker, &cfg, &live);
        let err = dispatcher.dispatch(&mut queue).unwrap_err();
        assert!(format!("{err}").contains("authentication rejected"));
        // The retry fired on the abort path; the recorded event
        // did not.
        let posted = client.posted();
        assert_eq!(posted.len(), 2);
        assert!(posted.iter().all(|(_, body)| body.contains("seed-pkg")));
        assert!(posted.iter().all(|(_, body)| !body.contains("other-pkg")));
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn dispatch_filed_save_failure_flushes_landed_retries() {
        // The filing succeeds but the immediate save fails: the
        // abort drops the recorded events, then flushes the
        // retries — the state they report already landed.
        let path = tmp_path();
        let mut queue = Queue::open(&path).unwrap();
        let live = DryRun::new(false);
        queue
            .add(
                entry("foo", UpdateKind::Routine),
                DedupChecks::none(),
                &live,
            )
            .unwrap();
        let client = seed_retry(&mut queue);
        // The save fails: the queue path becomes a directory
        // after opening (see `failed_save_cleans_up_its_tmp`).
        fs::create_dir(&path).unwrap();
        let mut gateway = gateway_for("foo", "1.9", false);
        gateway.file_submit = Ok(Some(("1400001".to_string(), Vec::new())));
        let executor = CompletedExecutor;
        let worker = Worker::new(&gateway, &executor, None, "home:scarabeus_iv", &live);
        let cfg = config(4, 20);
        let dispatcher = Dispatcher::new(&worker, &cfg, &live);
        let _err = dispatcher.dispatch(&mut queue).unwrap_err();
        // The retry fired on the abort path; the recorded event
        // did not.
        let posted = client.posted();
        assert_eq!(posted.len(), 2);
        assert!(posted.iter().all(|(_, body)| body.contains("seed-pkg")));
        assert!(posted.iter().all(|(_, body)| !body.contains("other-pkg")));
        drop(queue);
        let _ = fs::remove_dir(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn dispatch_final_save_failure_flushes_landed_retries() {
        // The batch escalates (no devel project) and records the
        // escalation, then the final save fails: the abort drops
        // the recorded escalation but still flushes the retry.
        let path = tmp_path();
        let mut queue = Queue::open(&path).unwrap();
        let live = DryRun::new(false);
        queue
            .add(
                entry("foo", UpdateKind::Routine),
                DedupChecks::none(),
                &live,
            )
            .unwrap();
        let client = seed_retry(&mut queue);
        fs::create_dir(&path).unwrap();
        let mut gateway = gateway_for("foo", "1.9", false);
        gateway.devel_project = Ok(None);
        let executor = DryRunExecutor;
        let worker = Worker::new(&gateway, &executor, None, "home:scarabeus_iv", &live);
        let cfg = config(4, 20);
        let dispatcher = Dispatcher::new(&worker, &cfg, &live);
        let _err = dispatcher.dispatch(&mut queue).unwrap_err();
        // The retry fired on the abort path; the escalation
        // recorded during this run did not (its save failed).
        let posted = client.posted();
        assert_eq!(posted.len(), 2);
        assert!(posted.iter().all(|(_, body)| body.contains("seed-pkg")));
        assert!(posted
            .iter()
            .all(|(_, body)| !body.contains("foo escalated")));
        drop(queue);
        let _ = fs::remove_dir(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn dispatch_recovers_stale_in_progress_entries() {
        let path = tmp_path();
        let mut queue = Queue::open(&path).unwrap();
        let live = DryRun::new(false);
        queue
            .add(
                entry("foo", UpdateKind::Routine),
                DedupChecks::none(),
                &live,
            )
            .unwrap();
        // Simulate a crash mid-dispatch: the entry was marked
        // in_progress and the run never saved its outcome.
        queue.set_status("foo", "in_progress", &live).unwrap();
        queue.save(&live).unwrap();
        drop(queue);

        let mut queue = Queue::open(&path).unwrap();
        let mut gateway = gateway_for("foo", "1.9", false);
        gateway.file_submit = Ok(Some(("1400001".to_string(), Vec::new())));
        let executor = CompletedExecutor;
        let worker = Worker::new(&gateway, &executor, None, "home:scarabeus_iv", &live);
        let cfg = config(4, 20);
        let dispatcher = Dispatcher::new(&worker, &cfg, &live);
        let report = dispatcher.dispatch(&mut queue).unwrap();
        // The stranded entry was reset to pending, dispatched, and
        // filed — not lost.
        assert_eq!(report.dispatched, 1);
        assert_eq!(report.filed, 1);
        assert_eq!(queue.find("foo").unwrap().status, "done");
        assert_eq!(queue.find("foo").unwrap().sr_id.as_deref(), Some("1400001"));
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn dispatch_locks_entry_for_assignment_and_releases_it() {
        let path = tmp_path();
        let mut queue = Queue::open(&path).unwrap();
        let live = DryRun::new(false);
        queue
            .add(
                entry("foo", UpdateKind::Routine),
                DedupChecks::none(),
                &live,
            )
            .unwrap();
        queue.save(&live).unwrap();
        drop(queue);

        let mut queue = Queue::open(&path).unwrap();
        let mut gateway = gateway_for("foo", "1.9", false);
        gateway.file_submit = Ok(Some(("1400001".to_string(), Vec::new())));
        let executor = CompletedExecutor;
        let worker = Worker::new(&gateway, &executor, None, "home:scarabeus_iv", &live);
        let cfg = config(4, 20);
        let dispatcher = Dispatcher::new(&worker, &cfg, &live);
        let report = dispatcher.dispatch(&mut queue).unwrap();
        assert_eq!(report.filed, 1);
        // The assignment lock is released once the outcome is
        // recorded: the filed entry carries no lock, and the
        // assignment bumped the attempt count once.
        let found = queue.find("foo").unwrap();
        assert_eq!(found.status, "done");
        assert!(found.lock.is_none());
        assert_eq!(found.attempts, 1);
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn dispatch_dry_run_plans_the_lock_and_takes_none() {
        let path = tmp_path();
        let mut queue = Queue::open(&path).unwrap();
        let live = DryRun::new(false);
        queue
            .add(
                entry("foo", UpdateKind::Routine),
                DedupChecks::none(),
                &live,
            )
            .unwrap();
        queue.save(&live).unwrap();
        drop(queue);

        let mut queue = Queue::open(&path).unwrap();
        let dry = DryRun::new(true);
        let gateway = gateway_for("foo", "1.9", false);
        let executor = DryRunExecutor;
        let worker = Worker::new(&gateway, &executor, None, "home:scarabeus_iv", &dry);
        let cfg = config(4, 20);
        let dispatcher = Dispatcher::new(&worker, &cfg, &dry);
        let report = dispatcher.dispatch(&mut queue).unwrap();
        assert_eq!(report.planned, 1);
        // Dry-run plans the lock and takes none: no lock, no
        // attempt bump.
        let found = queue.find("foo").unwrap();
        assert!(found.lock.is_none());
        assert_eq!(found.attempts, 0);
        assert!(dry
            .plan()
            .iter()
            .any(|l| l.contains("lock foo for dispatcher")));
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn dispatch_skips_entry_locked_by_another_executor() {
        let path = tmp_path();
        let mut queue = Queue::open(&path).unwrap();
        let live = DryRun::new(false);
        queue
            .add(
                entry("foo", UpdateKind::Routine),
                DedupChecks::none(),
                &live,
            )
            .unwrap();
        queue
            .add(
                entry("bar", UpdateKind::Routine),
                DedupChecks::none(),
                &live,
            )
            .unwrap();
        // A concurrent run owns foo: its lock is fresh, so the
        // reclaim at dispatch start leaves it alone.
        queue
            .lock_entry("foo", "other-daemon", now_unix(), &live)
            .unwrap();
        queue.save(&live).unwrap();
        drop(queue);

        let mut queue = Queue::open(&path).unwrap();
        let mut gateway = gateway_for("bar", "1.9", false);
        gateway.file_submit = Ok(Some(("1400001".to_string(), Vec::new())));
        let executor = CompletedExecutor;
        let worker = Worker::new(&gateway, &executor, None, "home:scarabeus_iv", &live);
        let cfg = config(4, 20);
        let dispatcher = Dispatcher::new(&worker, &cfg, &live);
        let report = dispatcher.dispatch(&mut queue).unwrap();
        // foo is skipped, not stolen; bar files.
        assert_eq!(report.dispatched, 1);
        assert_eq!(report.skipped, 1);
        assert_eq!(report.filed, 1);
        assert_eq!(report.outcomes[0].package, "foo");
        assert_eq!(report.outcomes[0].outcome, "skipped");
        assert!(report.outcomes[0]
            .reason
            .contains("already locked by other-daemon"));
        assert_eq!(queue.find("foo").unwrap().status, "pending");
        assert!(queue.find("foo").unwrap().lock.is_some());
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn dispatch_reclaims_stale_lock_at_start() {
        let path = tmp_path();
        let mut queue = Queue::open(&path).unwrap();
        let live = DryRun::new(false);
        queue
            .add(
                entry("foo", UpdateKind::Routine),
                DedupChecks::none(),
                &live,
            )
            .unwrap();
        // A crashed run left foo locked two hours ago with no
        // progress: the dispatch reclaims the lock, requeues the
        // entry, and files it — the crashed attempt stays counted,
        // so the re-dispatch bumps attempts to 2.
        let crashed_at = now_unix().saturating_sub(7200);
        queue
            .lock_entry("foo", "crashed-daemon", crashed_at, &live)
            .unwrap();
        queue.save(&live).unwrap();
        drop(queue);

        let mut queue = Queue::open(&path).unwrap();
        let mut gateway = gateway_for("foo", "1.9", false);
        gateway.file_submit = Ok(Some(("1400001".to_string(), Vec::new())));
        let executor = CompletedExecutor;
        let worker = Worker::new(&gateway, &executor, None, "home:scarabeus_iv", &live);
        let cfg = config(4, 20);
        let dispatcher = Dispatcher::new(&worker, &cfg, &live);
        let report = dispatcher.dispatch(&mut queue).unwrap();
        assert_eq!(report.filed, 1);
        let found = queue.find("foo").unwrap();
        assert_eq!(found.status, "done");
        assert!(found.lock.is_none());
        assert_eq!(found.attempts, 2);
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn dispatch_parks_stale_lock_with_unreconciled_intent() {
        let path = tmp_path();
        let mut queue = Queue::open(&path).unwrap();
        let live = DryRun::new(false);
        queue
            .add(
                entry("foo", UpdateKind::Routine),
                DedupChecks::none(),
                &live,
            )
            .unwrap();
        // A crashed run left foo locked two hours ago with a
        // recorded action intent: the dispatch parks it for manual
        // handling instead of auto-retrying.
        let crashed_at = now_unix().saturating_sub(7200);
        queue
            .lock_entry("foo", "crashed-daemon", crashed_at, &live)
            .unwrap();
        queue
            .record_action_intent("foo", "file SR 1400001 for foo", &live)
            .unwrap();
        queue.save(&live).unwrap();
        drop(queue);

        let mut queue = Queue::open(&path).unwrap();
        let gateway = gateway_for("foo", "1.9", false);
        let executor = CompletedExecutor;
        let worker = Worker::new(&gateway, &executor, None, "home:scarabeus_iv", &live);
        let cfg = config(4, 20);
        let dispatcher = Dispatcher::new(&worker, &cfg, &live);
        let report = dispatcher.dispatch(&mut queue).unwrap();
        // The park happens in the reclaim before the batch is
        // taken, so it is not a batch outcome: the report counts
        // nothing, while the entry itself is escalated.
        assert_eq!(report.dispatched, 0);
        assert_eq!(report.escalated, 0);
        let found = queue.find("foo").unwrap();
        assert_eq!(found.status, "escalated");
        assert!(found
            .escalation_reason
            .as_deref()
            .unwrap_or("")
            .contains("unreconciled action intent"));
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn dispatch_dry_run_does_not_recover_stale_in_progress() {
        let path = tmp_path();
        let mut queue = Queue::open(&path).unwrap();
        let live = DryRun::new(false);
        queue
            .add(
                entry("foo", UpdateKind::Routine),
                DedupChecks::none(),
                &live,
            )
            .unwrap();
        queue.set_status("foo", "in_progress", &live).unwrap();
        queue.save(&live).unwrap();
        drop(queue);

        // Dry-run: the reset is a would-do only — the entry stays
        // in_progress in the file and is not dispatched.
        let mut queue = Queue::open(&path).unwrap();
        let dry = DryRun::new(true);
        let gateway = gateway_for("foo", "1.9", false);
        let executor = DryRunExecutor;
        let worker = Worker::new(&gateway, &executor, None, "home:scarabeus_iv", &dry);
        let cfg = config(4, 20);
        let dispatcher = Dispatcher::new(&worker, &cfg, &dry);
        let report = dispatcher.dispatch(&mut queue).unwrap();
        assert_eq!(report.dispatched, 0);
        assert_eq!(queue.find("foo").unwrap().status, "in_progress");
        assert!(dry
            .plan()
            .iter()
            .any(|l| l.contains("set foo status to pending")));
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn dispatch_dedup_recheck_error_escalates_with_persisted_reason() {
        let path = tmp_path();
        let mut queue = Queue::open(&path).unwrap();
        let live = DryRun::new(false);
        queue
            .add(
                entry("foo", UpdateKind::Routine),
                DedupChecks::none(),
                &live,
            )
            .unwrap();
        queue.save(&live).unwrap();
        drop(queue);

        // Dispatch-time dedup re-check fails: the devel project
        // resolves, but the devel-version check fails, so the worker
        // escalates fail-closed — and the dispatcher persists the
        // reason on the entry instead of only printing it.
        let mut queue = Queue::open(&path).unwrap();
        let mut gateway = gateway_for("foo", "1.9", false);
        gateway.devel_version = Err(GeectlError::new(ErrorKind::NetworkError, "transport error"));
        let executor = DryRunExecutor;
        let worker = Worker::new(&gateway, &executor, None, "home:scarabeus_iv", &live);
        let cfg = config(4, 20);
        let dispatcher = Dispatcher::new(&worker, &cfg, &live);
        let report = dispatcher.dispatch(&mut queue).unwrap();
        assert_eq!(report.dispatched, 1);
        assert_eq!(report.escalated, 1);
        let found = queue.find("foo").unwrap();
        assert_eq!(found.status, "escalated");
        assert!(found
            .escalation_reason
            .as_deref()
            .unwrap_or_default()
            .contains("devel version check failed"));
        assert!(found.escalated_at.is_some());
        // The reason survives a save + reload.
        queue.save(&live).unwrap();
        drop(queue);
        let queue = Queue::open(&path).unwrap();
        let found = queue.find("foo").unwrap();
        assert_eq!(found.status, "escalated");
        assert!(found
            .escalation_reason
            .as_deref()
            .unwrap_or_default()
            .contains("devel version check failed"));
        drop(queue);
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn dispatch_open_sr_recheck_error_escalates() {
        let path = tmp_path();
        let mut queue = Queue::open(&path).unwrap();
        let live = DryRun::new(false);
        queue
            .add(
                entry("foo", UpdateKind::Routine),
                DedupChecks::none(),
                &live,
            )
            .unwrap();
        queue.save(&live).unwrap();
        drop(queue);

        // The devel version check passes, but the open-SR check fails
        // — escalate fail-closed.
        let mut queue = Queue::open(&path).unwrap();
        let mut gateway = gateway_for("foo", "1.9", false);
        gateway.has_open_sr = Err(GeectlError::new(ErrorKind::NetworkError, "transport error"));
        let executor = DryRunExecutor;
        let worker = Worker::new(&gateway, &executor, None, "home:scarabeus_iv", &live);
        let cfg = config(4, 20);
        let dispatcher = Dispatcher::new(&worker, &cfg, &live);
        let report = dispatcher.dispatch(&mut queue).unwrap();
        assert_eq!(report.dispatched, 1);
        assert_eq!(report.escalated, 1);
        let found = queue.find("foo").unwrap();
        assert_eq!(found.status, "escalated");
        assert!(found
            .escalation_reason
            .as_deref()
            .unwrap_or_default()
            .contains("open-SR check failed"));
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn dispatch_cap_zero_dispatches_nothing() {
        let path = tmp_path();
        let mut queue = Queue::open(&path).unwrap();
        let live = DryRun::new(false);
        queue
            .add(
                entry("foo", UpdateKind::Routine),
                DedupChecks::none(),
                &live,
            )
            .unwrap();
        queue.save(&live).unwrap();
        drop(queue);

        let mut queue = Queue::open(&path).unwrap();
        let dry = DryRun::new(true);
        let gateway = gateway_for("foo", "1.9", false);
        let executor = DryRunExecutor;
        let worker = Worker::new(&gateway, &executor, None, "home:scarabeus_iv", &dry);
        let cfg = config(4, 0);
        let dispatcher = Dispatcher::new(&worker, &cfg, &dry);
        let report = dispatcher.dispatch(&mut queue).unwrap();
        assert_eq!(report.dispatched, 0);
        assert_eq!(report.filed, 0);
        assert_eq!(report.outcomes.len(), 0);
        assert_eq!(report.cap_remaining, 0);
        assert_eq!(queue.find("foo").unwrap().status, "pending");
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn dispatch_cap_already_reached_dispatches_nothing() {
        let path = tmp_path();
        let mut queue = Queue::open(&path).unwrap();
        let live = DryRun::new(false);
        queue
            .add(
                entry("foo", UpdateKind::Routine),
                DedupChecks::none(),
                &live,
            )
            .unwrap();
        queue
            .add(
                entry("bar", UpdateKind::Routine),
                DedupChecks::none(),
                &live,
            )
            .unwrap();
        // One SR already filed today: the cap (1) is exhausted before
        // this run starts.
        queue.mark_filed("foo", "1400001", &live).unwrap();
        queue.save(&live).unwrap();
        drop(queue);

        let mut queue = Queue::open(&path).unwrap();
        let dry = DryRun::new(true);
        let gateway = gateway_for("bar", "1.9", false);
        let executor = DryRunExecutor;
        let worker = Worker::new(&gateway, &executor, None, "home:scarabeus_iv", &dry);
        let cfg = config(4, 1);
        let dispatcher = Dispatcher::new(&worker, &cfg, &dry);
        let report = dispatcher.dispatch(&mut queue).unwrap();
        assert_eq!(report.dispatched, 0);
        assert_eq!(report.outcomes.len(), 0);
        assert_eq!(report.cap_remaining, 0);
        assert_eq!(queue.find("bar").unwrap().status, "pending");
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn dispatch_live_filing_failure_escalates() {
        let path = tmp_path();
        let mut queue = Queue::open(&path).unwrap();
        let live = DryRun::new(false);
        queue
            .add(
                entry("foo", UpdateKind::Routine),
                DedupChecks::none(),
                &live,
            )
            .unwrap();
        queue.save(&live).unwrap();
        drop(queue);

        // Live mode, executor completes, but the filing fails: the
        // worker escalates, and the dispatcher persists the reason —
        // the entry is not marked done and carries no SR id.
        let mut queue = Queue::open(&path).unwrap();
        let mut gateway = gateway_for("foo", "1.9", false);
        gateway.file_submit = Err(GeectlError::new(ErrorKind::NetworkError, "transport error"));
        let executor = CompletedExecutor;
        let worker = Worker::new(&gateway, &executor, None, "home:scarabeus_iv", &live);
        let cfg = config(4, 20);
        let dispatcher = Dispatcher::new(&worker, &cfg, &live);
        let report = dispatcher.dispatch(&mut queue).unwrap();
        assert_eq!(report.dispatched, 1);
        assert_eq!(report.escalated, 1);
        assert_eq!(report.filed, 0);
        let found = queue.find("foo").unwrap();
        assert_eq!(found.status, "escalated");
        assert_eq!(found.sr_id, None);
        assert!(found
            .escalation_reason
            .as_deref()
            .unwrap_or_default()
            .contains("SR filing failed"));
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn dispatch_devel_lookup_error_escalates() {
        let path = tmp_path();
        let mut queue = Queue::open(&path).unwrap();
        let live = DryRun::new(false);
        queue
            .add(
                entry("föö", UpdateKind::Routine),
                DedupChecks::none(),
                &live,
            )
            .unwrap();
        queue.save(&live).unwrap();
        drop(queue);

        // The devel lookup fails (the entry keeps its non-ASCII name,
        // so the unicode path through the queue is exercised too):
        // the entry escalates fail-closed before anything is filed.
        let mut queue = Queue::open(&path).unwrap();
        let mut gateway = FakeObsGateway::new();
        gateway.devel_project = Err(GeectlError::new(ErrorKind::NetworkError, "transport error"));
        let executor = DryRunExecutor;
        let worker = Worker::new(&gateway, &executor, None, "home:scarabeus_iv", &live);
        let cfg = config(4, 20);
        let dispatcher = Dispatcher::new(&worker, &cfg, &live);
        let report = dispatcher.dispatch(&mut queue).unwrap();
        assert_eq!(report.dispatched, 1);
        assert_eq!(report.escalated, 1);
        assert_eq!(queue.find("föö").unwrap().status, "escalated");
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn dispatch_maintenance_not_maintained_escalates() {
        let path = tmp_path();
        let mut queue = Queue::open(&path).unwrap();
        let live = DryRun::new(false);
        let leap = QueueEntry::new(
            "foo",
            "1.9",
            "2.0",
            "repology",
            &Target::Leap {
                version: "15.6".to_string(),
            },
            UpdateKind::Security,
        )
        .with_cves(vec!["CVE-2026-12345".to_string()]);
        queue.add(leap, DedupChecks::none(), &live).unwrap();
        queue.save(&live).unwrap();
        drop(queue);

        // The package is maintained nowhere: the worker reports
        // NotMaintained and the dispatcher escalates the entry.
        let mut queue = Queue::open(&path).unwrap();
        let dry = DryRun::new(true);
        let gateway = FakeObsGateway::new();
        let executor = DryRunExecutor;
        let worker = Worker::new(&gateway, &executor, None, "home:scarabeus_iv", &dry);
        let cfg = config(4, 20);
        let dispatcher = Dispatcher::new(&worker, &cfg, &dry);
        let report = dispatcher.dispatch(&mut queue).unwrap();
        assert_eq!(report.dispatched, 1);
        assert_eq!(report.escalated, 1);
        assert_eq!(report.outcomes[0].outcome, "escalated");
        assert!(report.outcomes[0]
            .reason
            .contains("no maintained instance for foo on leap-15.6"));
        // Dry-run changed no queue state: the entry is still pending.
        assert_eq!(queue.find("foo").unwrap().status, "pending");
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    /// A Leap 15.6 security entry for `foo` (CVE-driven, as the Leap
    /// watcher will produce; see docs/leap-and-cve.md).
    fn leap_entry(package: &str) -> QueueEntry {
        let mut e = QueueEntry::new(
            package,
            "1.9",
            "2.0",
            "repology",
            &Target::Leap {
                version: "15.6".to_string(),
            },
            UpdateKind::Security,
        );
        e.cves = vec!["CVE-2026-12345".to_string()];
        e
    }

    #[test]
    fn dispatch_live_maintenance_files_incident_and_names_it() {
        let path = tmp_path();
        let mut queue = Queue::open(&path).unwrap();
        let live = DryRun::new(false);
        queue
            .add(leap_entry("foo"), DedupChecks::none(), &live)
            .unwrap();
        queue.save(&live).unwrap();
        drop(queue);

        let mut queue = Queue::open(&path).unwrap();
        let mut gateway = gateway_for_leap_foo();
        gateway.file_maintenance_incident = Ok(Some("1400002".to_string()));
        let executor = CompletedExecutor;
        let worker = Worker::new(&gateway, &executor, None, "home:scarabeus_iv", &live);
        let cfg = config(4, 20);
        let dispatcher = Dispatcher::new(&worker, &cfg, &live);
        let report = dispatcher.dispatch(&mut queue).unwrap();
        assert_eq!(report.dispatched, 1);
        assert_eq!(report.filed, 1);
        assert_eq!(report.outcomes.len(), 1);
        assert_eq!(report.outcomes[0].outcome, "filed");
        assert_eq!(
            report.outcomes[0].reason,
            "maintenance incident 1400002 filed"
        );
        assert_eq!(report.outcomes[0].sr_id.as_deref(), Some("1400002"));
        // The filed entry is done with the incident id recorded.
        assert_eq!(queue.find("foo").unwrap().status, "done");
        assert_eq!(queue.find("foo").unwrap().sr_id.as_deref(), Some("1400002"));
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn dispatch_live_maintenance_not_maintained_persists_escalation() {
        // Live mode, no maintained instance for the target: the
        // worker reports NotMaintained and the dispatcher persists
        // the escalation — the entry is not marked done and carries
        // no incident id.
        let path = tmp_path();
        let mut queue = Queue::open(&path).unwrap();
        let live = DryRun::new(false);
        queue
            .add(leap_entry("foo"), DedupChecks::none(), &live)
            .unwrap();
        queue.save(&live).unwrap();
        drop(queue);

        let mut queue = Queue::open(&path).unwrap();
        let gateway = FakeObsGateway::new();
        let executor = DryRunExecutor;
        let worker = Worker::new(&gateway, &executor, None, "home:scarabeus_iv", &live);
        let cfg = config(4, 20);
        let dispatcher = Dispatcher::new(&worker, &cfg, &live);
        let report = dispatcher.dispatch(&mut queue).unwrap();
        assert_eq!(report.dispatched, 1);
        assert_eq!(report.escalated, 1);
        assert_eq!(report.filed, 0);
        let found = queue.find("foo").unwrap();
        assert_eq!(found.status, "escalated");
        assert_eq!(found.sr_id, None);
        assert!(found
            .escalation_reason
            .as_deref()
            .unwrap_or_default()
            .contains("no maintained instance for foo on leap-15.6"));
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    /// An executor that takes one second for `slow-a` and panics for
    /// `slow-b`: the panic strands `slow-b`'s lock mid-batch, like a
    /// crash, so the test can read the timestamp the lock carries.
    struct SlowThenCrashExecutor;
    impl UpdateExecutor for SlowThenCrashExecutor {
        fn execute(&self, plan: &UpdatePlan, _dry_run: &DryRun) -> Result<Execution, String> {
            if plan.package == "slow-a" {
                std::thread::sleep(std::time::Duration::from_secs(1));
                Ok(Execution::Completed)
            } else {
                panic!("simulated crash mid-batch for {}", plan.package);
            }
        }
    }

    #[test]
    fn dispatch_late_lock_carries_a_fresh_timestamp() {
        let path = tmp_path();
        let mut queue = Queue::open(&path).unwrap();
        let live = DryRun::new(false);
        queue
            .add(
                entry("slow-a", UpdateKind::Routine),
                DedupChecks::none(),
                &live,
            )
            .unwrap();
        queue
            .add(
                entry("slow-b", UpdateKind::Routine),
                DedupChecks::none(),
                &live,
            )
            .unwrap();
        queue.save(&live).unwrap();
        drop(queue);

        let mut queue = Queue::open(&path).unwrap();
        let mut gateway = gateway_for("slow-a", "1.9", false);
        gateway.file_submit = Ok(Some(("1400001".to_string(), Vec::new())));
        let executor = SlowThenCrashExecutor;
        let worker = Worker::new(&gateway, &executor, None, "home:scarabeus_iv", &live);
        let cfg = config(4, 20);
        let dispatcher = Dispatcher::new(&worker, &cfg, &live);
        // The batch takes a second before slow-b locks: slow-a's
        // worker run sleeps, then slow-b's worker panics, stranding
        // slow-b's lock like a crash mid-batch. The panic is caught
        // here (the test's point is the crash, not the unwind), so
        // the test keeps the queue and can read the stranded lock.
        let start = now_unix();
        let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            dispatcher.dispatch(&mut queue, None)
        }))
        .is_err();
        assert!(panicked, "slow-b's worker did not panic");
        // slow-b locked after slow-a's one-second worker run: the lock
        // timestamp is fresh, not the batch-start clock — a batch-start
        // timestamp would read `start` (the lock was taken a second
        // after the batch started).
        let lock = queue.find("slow-b").unwrap().lock.clone().unwrap();
        let locked_at: u64 = lock.locked_at.parse().unwrap();
        assert!(
            locked_at > start,
            "late lock carries batch-start timestamp: locked_at={locked_at} start={start}"
        );
        // slow-a filed before the crash; slow-b is still pending with
        // its stranded lock for the next run's reclaim.
        assert_eq!(queue.find("slow-a").unwrap().status, "done");
        assert_eq!(queue.find("slow-b").unwrap().status, "pending");
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }
}
