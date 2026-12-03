//! One full pipeline pass: watcher, queue, review queue, dispatcher.
//!
//! The one-shot CLI runs this once; the daemon loop (`crate::daemon`)
//! runs it once per poll cycle with the reloaded config. The pipeline
//! owns no long-lived state: the clients are built by the caller and
//! passed in, the queue is opened by the caller and passed in, and
//! the config is the caller's (reloaded) one — so a cycle that
//! reloads the config picks up new forges, priority overrides, and
//! the kill switch without a restart (the kill switch itself is
//! checked by the caller before the pipeline runs, never inside it).
//!
//! The return is the outcome, not an exit code: `Ok` carries the
//! dispatch counts (for the daemon's per-cycle log line) and the
//! stdout JSON the one-shot path prints (the dispatch report, or
//! the watcher entries in report-only mode). `Err` is a fatal
//! failure — an OBS auth rejection, a Factory list failure, a
//! queue save or serialization failure — with the same message the
//! one-shot path used to print before exiting 1; the daemon logs
//! it and retries on the next cycle, the one-shot prints it and
//! exits 1. The pipeline's own progress logging stays on stderr
//! in both paths, so stdout stays machine-readable JSON.

use crate::config::Config;
use crate::dispatcher::Dispatcher;
use crate::dry_run::DryRun;
use crate::factory::FactoryClient;
use crate::http::map_obs_credentials_error;
use crate::observer::Observer;
use crate::queue::{now_unix, DedupChecks, Queue, QueueEntry};
use crate::review_queue::{
    classify_records, discover, effective_obs_url, freshness_token, human_handoff_report,
    notify_expired_cooldowns, notify_hotfix_arrivals, own_sr_ids, post_comments, refresh_signals,
    request_changes, review_stage_ready, ActionBudget, ReviewStage,
};
use crate::watcher::Watcher;
use crate::worker::{DryRunExecutor, Worker};
use geectl::auth::Credentials;
use geectl::error::{ErrorKind, GeectlError};

/// The outcome of one pipeline pass: the dispatch counts and the
/// stdout JSON for the one-shot path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PipelineReport {
    /// Entries handed to the worker.
    pub dispatched: usize,
    /// Entries whose request was filed.
    pub filed: usize,
    /// Entries planned in dry-run.
    pub planned: usize,
    /// Entries skipped (already handled).
    pub skipped: usize,
    /// Entries escalated to a human.
    pub escalated: usize,
    /// The stdout JSON: the dispatch report, or the watcher
    /// entries in report-only mode.
    pub stdout_json: String,
}

/// Run one full pipeline pass over `queue` with `config`.
///
/// The clients (`geectl_http`, `obs`, `factory`, `watcher`) are
/// built once by the caller and shared across passes; `packages`
/// scopes the watcher (`None` means the config's packages, or the
/// broad Factory default). `observer` is the daemon's budget
/// observer (`Some`) or `None` on the one-shot path: with one, each
/// dispatched action unit reserves budget before the worker runs and
/// commits its estimated spend after the outcome (see
/// `crate::dispatcher`). The review stages run before the
/// `report_only` return, like the one-shot path: the stage flags
/// gate the queue's actions, `dry_run` gates whether they write,
/// and `report_only` suppresses the acting stages (no comments
/// posted, no changes requested) as well as the dispatcher (no
/// submit requests filed).
#[allow(clippy::too_many_arguments)]
pub fn run_pipeline_once(
    geectl_http: &geectl::http::UreqClient,
    credentials: &Option<Credentials>,
    obs: &geectl::obs::ObsClient,
    factory: &FactoryClient,
    watcher: &Watcher,
    config: &Config,
    queue: &mut Queue,
    packages: Option<&[String]>,
    review_ruleset_path: &str,
    dry_run: &DryRun,
    observer: Option<&mut Observer>,
) -> Result<PipelineReport, String> {
    let entries = match packages {
        Some(list) => {
            let in_scope: Vec<&str> = list
                .iter()
                .map(|s| s.as_str())
                .filter(|p| config.watched(p))
                .collect();
            watcher.check_packages(&in_scope)
        }
        None => {
            if !config.packages.is_empty() {
                let in_scope: Vec<&str> = config
                    .packages
                    .iter()
                    .map(|s| s.as_str())
                    .filter(|p| config.watched(p))
                    .collect();
                watcher.check_packages(&in_scope)
            } else {
                // Broad default: all of Factory except the exclusions.
                let all = match factory.list_packages() {
                    Ok(all) => all,
                    Err(e) => return Err(format!("cannot list Factory packages: {e}")),
                };
                let in_scope: Vec<&str> = all
                    .iter()
                    .map(|s| s.as_str())
                    .filter(|p| config.watched(p))
                    .collect();
                watcher.check_packages(&in_scope)
            }
        }
    };

    // The exclusions apply even to the full-Factory list.
    let entries: Vec<_> = entries
        .into_iter()
        .filter(|e| config.watched(&e.package))
        .collect();

    // Feed the watcher entries into the queue. In dry-run the queue
    // evaluates the dedup rules and prints the decision for each candidate
    // (would-enqueue / would-skip + reason) and persists nothing; in live
    // mode it enqueues and the state file is written (via the dry-run
    // guard in `Queue::save`) — unless the loop below fails loudly on
    // an auth rejection, which returns before `save`; the next run
    // re-derives the entries that were dropped.
    for entry in &entries {
        let package = entry.package.as_str();
        // The devel-version check is a public-API read: on error, log
        // loudly and skip that check (fail-open for this check only —
        // a transient hiccup must not drop the package).
        let devel_version = |pkg: &str| match obs.devel_version(pkg) {
            Ok(version) => version,
            Err(e) => {
                eprintln!("warning: devel version check failed for {pkg}: {e}");
                None
            }
        };
        // The open-SR check is fail-closed for a non-auth failure:
        // `Queue::add` skips the package instead of queueing it on an
        // unchecked dedup. Without OBS credentials geectl refuses the
        // check before any request (a ConfigError, mapped at the seam
        // below to name the `OSC_*` variables freshcrab users set),
        // so without them an error here is the normal no-credentials
        // case, and skipping is the safe answer until credentials are
        // provided. An auth failure (rotated or expired credentials)
        // is different: it would strike every candidate, so
        // `Queue::add` returns it as an error and the run fails
        // loudly below instead of exiting 0 with an empty batch.
        // Map geectl's no-credentials ConfigError at the seam: geectl
        // names its own `GEECTL_OBS_*` variables, but freshcrab users
        // set `OSC_*`. Auth failures and every other error pass
        // through untouched.
        let has_open_sr = |pkg: &str| -> Result<bool, GeectlError> {
            obs.has_open_sr(pkg).map_err(|e| {
                if e.kind() == ErrorKind::ConfigError {
                    map_obs_credentials_error(&e)
                } else {
                    e
                }
            })
        };
        if let Err(e) = queue.add(
            QueueEntry::new(
                package,
                &entry.factory_version,
                &entry.upstream_version,
                &entry.source,
                &entry.target,
                entry.kind,
            ),
            DedupChecks {
                devel_version: Some(&devel_version),
                has_open_sr: Some(&has_open_sr),
            },
            dry_run,
        ) {
            // `Queue::add` only propagates auth rejections (every other
            // check failure is a fail-closed skip inside `add`).
            return Err(format!(
                "OBS authentication rejected ({e}); stopping — check OSC_USERNAME/OSC_PASSWORD"
            ));
        }
    }
    if let Err(e) = queue.save(dry_run) {
        return Err(e.to_string());
    }

    // The review queue discovers submissions across all configured
    // instances on every run (report-only: it reads and records,
    // posts nothing). It runs after the update queue is saved, so
    // the sr_ids it matches freshcrab's own filings against are
    // current. Own filings are keyed by the filing instance (the
    // effective OBS URL the pipeline files to) plus the SR id, so
    // the same number on another OBS instance is never treated as
    // freshcrab's own. The review queue reads through geectl's
    // pull-request surface with geectl's own credentials
    // (GEECTL_*), not the update pipeline's OSC_* pair. A
    // discovery failure is logged loudly and the run continues:
    // the review records live in the same store as the update
    // queue, so a corrupt store fails the run at open, but a
    // discovery failure or a malformed geectl config must not
    // break the update pipeline or its stdout JSON.
    let filing_url = effective_obs_url().unwrap_or_else(|e| {
        eprintln!(
            "review queue: cannot read the effective OBS URL ({e}); own filings will not match"
        );
        String::new()
    });
    let sr_ids = own_sr_ids(queue.entries(), &filing_url);
    // One freshness token for this run, shared by the signal
    // refresh and the classification: only snapshots this run
    // refreshed are classified, so a failed refresh never hands
    // an old clean snapshot to the ruleset.
    let freshness = freshness_token();
    // One clock reading for the acting stages: the daemon core
    // dispatches from `actionable_prioritized(config, now)`, so
    // both stages share the same `now`.
    let now = now_unix();
    // One action budget for this run, shared by the comment and
    // request-changes stages: the per-run and per-day caps bound
    // both stages together, with pacing between posts.
    let action_budget = ActionBudget::new();
    match discover(config, &sr_ids, geectl_http, &mut *queue, dry_run) {
        Ok(report) => {
            let scanned = report.instances.iter().filter(|i| !i.skipped).count();
            eprintln!(
                "review queue: {scanned} instance arm(s) scanned, {} discovered, {} new, {} updated, {} terminal, {} unresolved",
                report.discovered,
                report.new_records,
                report.updated_records,
                report.terminal_marked,
                report.unresolved
            );
            for (alias, reason) in &report.unscannable {
                eprintln!("review queue: instance {alias} unscannable: {reason}");
            }
            for instance in &report.instances {
                if let Some(error) = &instance.error {
                    if instance.skipped {
                        eprintln!(
                            "review queue: {} {} skipped: {error}",
                            instance.alias, instance.backend
                        );
                    } else {
                        eprintln!(
                            "review queue: {} {} search failed: {error}",
                            instance.alias, instance.backend
                        );
                    }
                }
            }
        }
        Err(e) => {
            eprintln!("review queue discovery failed: {e}");
        }
    }

    // The review queue reads the signal snapshot for every
    // non-terminal record on every run (step 2, report-only: it
    // reads and records, posts nothing). It runs after discovery,
    // so the records it refreshes are current. A refresh failure
    // is logged loudly and the run continues, like discovery: the
    // review records share the update queue's store and must not
    // break the update pipeline or its stdout JSON.
    match refresh_signals(
        config,
        &sr_ids,
        geectl_http,
        &mut *queue,
        dry_run,
        &freshness,
        now,
    ) {
        Ok(report) => {
            eprintln!(
                "review queue: signals refreshed for {} records, {} with failed reads, {} skipped (out of scope)",
                report.refreshed, report.failed, report.skipped_out_of_scope
            );
            for instance in &report.instances {
                if let Some(error) = &instance.error {
                    if instance.skipped {
                        eprintln!(
                            "review queue: {} {} skipped: {error}",
                            instance.alias, instance.backend
                        );
                    } else {
                        eprintln!(
                            "review queue: {} {} refresh failed: {error}",
                            instance.alias, instance.backend
                        );
                    }
                }
            }
        }
        Err(e) => {
            eprintln!("review queue signal refresh failed: {e}");
        }
    }

    // The review queue classifies every snapshot against the
    // ruleset (step 3, report-only: it records the tier and the
    // decided action; it posts nothing). It runs after the signal
    // refresh, so the snapshots it classifies are current. A
    // ruleset that fails to load refuses the run: the failure is
    // logged loudly and the run classifies nothing (the
    // classification is skipped, not defaulted). Like discovery
    // and refresh, a classification failure must not break the
    // update pipeline or its stdout JSON.
    match classify_records(review_ruleset_path, &mut *queue, dry_run, Some(&freshness)) {
        Ok(report) => {
            eprintln!(
                "review queue: classified {} records ({} auto, {} mid, {} human; {} skipped: {} terminal, {} escalated, {} without snapshot, {} no longer open, {} not refreshed this run)",
                report.classified,
                report.auto,
                report.mid,
                report.human,
                report.skipped_terminal
                    + report.skipped_escalated
                    + report.skipped_no_snapshot
                    + report.skipped_not_open
                    + report.skipped_not_refreshed,
                report.skipped_terminal,
                report.skipped_escalated,
                report.skipped_no_snapshot,
                report.skipped_not_open,
                report.skipped_not_refreshed
            );
        }
        Err(e) => {
            eprintln!("review queue classification failed: {e}");
        }
    }

    // The cooldown-expired notifications (issue #38): once per
    // run, after classification, notify for every self-owned
    // submission whose 24-hour cooldown has expired and that
    // has not been notified for this cooldown period yet. A
    // failure is logged loudly and the run continues, like the
    // other review stages.
    match notify_expired_cooldowns(&mut *queue, dry_run, now) {
        Ok(notified) => {
            if notified > 0 {
                if dry_run.enabled() {
                    eprintln!(
                        "review queue: would record {notified} expired cooldown notification(s) (dry run)"
                    );
                } else {
                    eprintln!("review queue: recorded {notified} expired cooldown notification(s)");
                }
            }
        }
        Err(e) => {
            eprintln!("review queue cooldown notification failed: {e}");
        }
    }

    // The hotfix-arrival notifications (issue #38): once per
    // run, after classification, notify for every hotfix
    // arrival not yet notified. A failure is logged loudly and
    // the run continues, like the other review stages.
    match notify_hotfix_arrivals(&mut *queue, dry_run) {
        Ok(notified) => {
            if notified > 0 {
                if dry_run.enabled() {
                    eprintln!("review queue: would record {notified} hotfix arrival notification(s) (dry run)");
                } else {
                    eprintln!("review queue: recorded {notified} hotfix arrival notification(s)");
                }
            }
        }
        Err(e) => {
            eprintln!("review queue hotfix notification failed: {e}");
        }
    }

    // The human handoff (step 4): each run lists the human-tier
    // items with ref, tier, signal snapshot, ruleset version, and
    // the exact question for the human. The report is the handoff;
    // the human acts through the geectl `pull-request` CLI or the
    // web UI. A failure to read the handoff is logged loudly and
    // the run continues.
    match human_handoff_report(queue) {
        Ok(items) => {
            for item in &items {
                let snapshot = item.signal_snapshot.as_ref().map_or_else(
                    || "no snapshot".to_string(),
                    |snapshot| snapshot.to_string(),
                );
                eprintln!(
                    "review queue: human tier: {} {} tier={} ruleset={} question: {} snapshot: {}",
                    item.instance,
                    item.reference,
                    item.tier,
                    item.ruleset_version.as_deref().unwrap_or("none"),
                    item.question,
                    snapshot
                );
            }
        }
        Err(e) => {
            eprintln!("review queue handoff report failed: {e}");
        }
    }

    // The review queue posts triage comments (step 5,
    // comment-only stage): records whose decided action is
    // `comment`, through geectl's pull-request comment call. The
    // stage is off by default and runs only on its explicit
    // go-ahead (`review_comment_stage`); the driver refuses a
    // misordered stage. Like discovery, refresh, and classify,
    // this runs before the `report_only` return below — but
    // `report_only` suppresses it: the stage flags gate whether
    // it acts, `dry_run` gates whether it writes, and
    // `report_only` stops it from posting at all. A failure is
    // logged loudly and the run continues.
    if config.report_only && config.review_comment_stage {
        eprintln!("review queue: comment stage skipped: report_only suppresses reviewer writes");
    }
    match post_comments(
        config,
        &sr_ids,
        geectl_http,
        &mut *queue,
        review_ruleset_path,
        dry_run,
        &action_budget,
        Some(&freshness),
        now,
    ) {
        Ok(report) => {
            eprintln!(
                "review queue: comments posted for {} records, {} already posted, {} adopted from the server, {} planned (dry-run), {} skipped, {} not refreshed, {} failed",
                report.posted,
                report.skipped_unchanged,
                report.skipped_adopted,
                report.planned,
                report.skipped,
                report.skipped_not_refreshed,
                report.failed
            );
            for instance in &report.instances {
                if let Some(error) = &instance.error {
                    if instance.skipped {
                        eprintln!(
                            "review queue: {} {} skipped: {error}",
                            instance.alias, instance.backend
                        );
                    } else {
                        eprintln!(
                            "review queue: {} {} comment failed: {error}",
                            instance.alias, instance.backend
                        );
                    }
                }
            }
        }
        Err(e) => {
            eprintln!("review queue comment stage failed: {e}");
        }
    }

    // The review queue requests changes (step 6, reject stage):
    // records whose decided action is `request-changes`, through
    // geectl's pull-request request-changes call. The stage is off
    // by default and runs only on its explicit go-ahead
    // (`review_request_changes_stage`, which needs the comment
    // stage on); the driver refuses a misordered stage. Like the
    // comment stage, this runs before the `report_only` return
    // below — but `report_only` suppresses it: the stage flags
    // gate whether it acts, `dry_run` gates whether it writes,
    // and `report_only` stops it from requesting changes at all.
    // A failure is logged loudly and the run continues.
    // The skip log fires only when the stage is otherwise ready:
    // the ordering check runs before the `report_only` check, so
    // a misordered stage (request-changes on, comment off) errors
    // in `request_changes` below instead of logging a skip it
    // never took. The comment stage needs no such gate: its
    // readiness can never Err (`earlier_on` is hardcoded true).
    if config.report_only
        && config.review_request_changes_stage
        && review_stage_ready(config, ReviewStage::RequestChanges).is_ok()
    {
        eprintln!(
            "review queue: request-changes stage skipped: report_only suppresses reviewer writes"
        );
    }
    match request_changes(
        config,
        &sr_ids,
        geectl_http,
        &mut *queue,
        review_ruleset_path,
        dry_run,
        &action_budget,
        Some(&freshness),
        now,
    ) {
        Ok(report) => {
            eprintln!(
                "review queue: changes requested for {} records, {} already requested, {} already changes-requested on the server, {} planned (dry-run), {} skipped, {} not refreshed, {} failed",
                report.requested,
                report.skipped_unchanged,
                report.skipped_already_requested,
                report.planned,
                report.skipped,
                report.skipped_not_refreshed,
                report.failed
            );
            for instance in &report.instances {
                if let Some(error) = &instance.error {
                    if instance.skipped {
                        eprintln!(
                            "review queue: {} {} skipped: {error}",
                            instance.alias, instance.backend
                        );
                    } else {
                        eprintln!(
                            "review queue: {} {} request-changes failed: {error}",
                            instance.alias, instance.backend
                        );
                    }
                }
            }
        }
        Err(e) => {
            eprintln!("review queue request-changes stage failed: {e}");
        }
    }

    // Report-only gates the dispatcher and the acting review
    // stages: the watcher above has already enqueued, and in live
    // mode the queue state file was already written (the queue is
    // the watcher's staging state, not a filing). `dry_run` is the
    // flag that prevents all writes.
    if config.report_only {
        let json = serde_json::to_string_pretty(&entries)
            .map_err(|e| format!("cannot serialize queue: {e}"))?;
        return Ok(PipelineReport {
            dispatched: 0,
            filed: 0,
            planned: 0,
            skipped: 0,
            escalated: 0,
            stdout_json: json,
        });
    }

    // The dispatcher drives the queued entries through the worker and
    // files submit requests to the devel projects. Dry-run (default
    // true) still applies: the worker logs the plan and the exact SR
    // payload and files nothing. The live executor is the agent/CI
    // step and is the remaining work, so in live mode the DryRunExecutor
    // refuses and the entries escalate instead of filing.
    let executor = DryRunExecutor;
    // The worker drives OBS through the gateway (geectl behind it);
    // the Factory collector keeps the raw ObsClient (its public
    // reads are geectl calls, not freshcrab OBS logic).
    let gateway = crate::obs_gateway::GeectlObsGateway::new(obs);
    let worker = Worker::new(
        &gateway,
        &executor,
        credentials.as_ref(),
        &config.home_project,
        dry_run,
    );
    let dispatcher = Dispatcher::new(&worker, config, dry_run);
    let report = dispatcher
        .dispatch(&mut *queue, observer)
        .map_err(|e| format!("error: dispatch failed: {e}"))?;
    eprintln!(
        "dispatched {} package(s), filed {} SR(s), {} planned, {} skipped, {} escalated",
        report.dispatched, report.filed, report.planned, report.skipped, report.escalated
    );
    let json = serde_json::to_string_pretty(&report)
        .map_err(|e| format!("cannot serialize dispatch report: {e}"))?;
    Ok(PipelineReport {
        dispatched: report.dispatched,
        filed: report.filed,
        planned: report.planned,
        skipped: report.skipped,
        escalated: report.escalated,
        stdout_json: json,
    })
}
