//! Command-line entry point for the freshcrab watcher and dispatcher.
//!
//! Report-only by default: prints the queue (packages behind on Factory)
//! and files nothing. The config file controls the package set, the
//! exclusions, and the kill switch.
//!
//! When `report_only` is false, the dispatcher runs after the watcher:
//! it picks pending queue entries (security first, within the
//! concurrency limit and the daily SR cap), drives each through the
//! worker, and prints the dispatch report as JSON. Dry-run mode
//! (default true) is global: the watcher polls the collectors and
//! prints what it WOULD queue, the queue evaluates the dedup rules and
//! prints the decision for each candidate, and the dispatcher logs the
//! would-do plan and the exact SR payload and files nothing. The
//! effective mode is resolved as CLI flag (`--dry-run` / `--live`) >
//! env var (`FRESHCRAB_DRY_RUN`) > config (`dry_run`) and is logged
//! loudly at startup. All plan output goes to stderr, so stdout stays
//! machine-readable JSON.

use clap::Parser;
use freshcrab::cli::Cli;
use freshcrab::config::load_config;
use freshcrab::dispatcher::Dispatcher;
use freshcrab::dry_run::resolve as resolve_dry_run;
use freshcrab::factory::FactoryClient;
use freshcrab::http::{map_obs_credentials_error, UreqClient};
use freshcrab::queue::{DedupChecks, Queue, QueueEntry};
use freshcrab::review_queue::{
    classify_records, discover, effective_obs_url, freshness_token, human_handoff_report,
    own_sr_ids, post_comments, refresh_signals, request_changes, ActionBudget, ReviewQueue,
};
use freshcrab::watcher::Watcher;
use freshcrab::worker::{DryRunExecutor, Worker};
use geectl::auth::Credentials;
use geectl::error::{ErrorKind, GeectlError};
use std::process::ExitCode;

fn main() -> ExitCode {
    // The hygiene subcommand predates the clap CLI: intercept it before
    // parsing so the hygiene subcommand keeps its hand-rolled parsing.
    // `hygiene` is the first positional argument: a preceding
    // `--config` (either form) is forwarded to it.
    let argv: Vec<String> = std::env::args().skip(1).collect();
    if let Some((config, rest)) = split_hygiene_args(&argv) {
        let mut args = rest.to_vec();
        if let Some(config) = config {
            args.insert(0, "--config".to_string());
            args.insert(1, config);
        }
        return run_hygiene_cli(&args);
    }
    let cli = Cli::parse();
    let config_path = cli.config;
    let packages = cli.packages;
    let queue_path = cli.queue;
    let review_ruleset_path = cli.review_ruleset;
    let cli_dry_run = if cli.dry_run {
        Some(true)
    } else if cli.live {
        Some(false)
    } else {
        None
    };

    let config = match load_config(&config_path) {
        Ok(config) => config,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(1);
        }
    };

    // Targets: only Factory is implemented. A Leap target in the config
    // fails fast here rather than being silently skipped (see
    // docs/leap-and-cve.md). Leap per-target processing is the remaining work.
    for target in &config.targets {
        if !target.is_implemented() {
            eprintln!("target {target} is not yet implemented (see docs/leap-and-cve.md)");
            return ExitCode::from(1);
        }
    }

    // Resolve the effective dry-run mode and log it loudly.
    let env_dry_run = std::env::var("FRESHCRAB_DRY_RUN").ok();
    let dry_run = match resolve_dry_run(cli_dry_run, env_dry_run, config.dry_run) {
        Ok(dry_run) => dry_run,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(1);
        }
    };
    dry_run.log_mode();

    // A human decision on a review item (--review-decide): record
    // it on the queue record and exit. This is an operator action
    // on local state, not a pipeline stage, so it runs before the
    // kill switch: a paused pipeline must not block recording what
    // a human decided.
    if let Some(values) = &cli.review_decide {
        // A repeated flag keeps only the last triple (the clap
        // action is Set, so an earlier triple is replaced, never
        // accumulated); any other count is a loud error, never a
        // silent fall-through to the full pipeline run.
        let [instance, reference, decision] = values.as_slice() else {
            eprintln!(
                "--review-decide takes exactly three values (INSTANCE REF DECISION); got {}",
                values.len()
            );
            return ExitCode::from(2);
        };
        match Queue::open(&queue_path) {
            Ok(mut store) => {
                let mut queue = ReviewQueue::new(&mut store);
                match queue.record_human_decision(instance, reference, decision) {
                    Ok(true) => {
                        if let Err(e) = queue.save(&dry_run) {
                            eprintln!("{e}");
                            return ExitCode::from(1);
                        }
                        if dry_run.enabled() {
                            eprintln!(
                            "would record human decision {decision} on {reference} ({instance})"
                        );
                        } else {
                            eprintln!(
                                "recorded human decision {decision} on {reference} ({instance})"
                            );
                        }
                        return ExitCode::from(0);
                    }
                    Ok(false) => {
                        eprintln!("no review record for {reference} on {instance}");
                        return ExitCode::from(1);
                    }
                    Err(e) => {
                        eprintln!("{e}");
                        return ExitCode::from(2);
                    }
                }
            }
            Err(e) => {
                eprintln!("{e}");
                return ExitCode::from(1);
            }
        }
    }

    if config.kill_switch {
        // The human message goes to stderr; stdout stays valid JSON
        // (an empty report) so `freshcrab | jq` keeps working when the
        // pipeline is paused.
        eprintln!("kill switch is on: pipeline paused, nothing queued.");
        println!("[]");
        return ExitCode::from(0);
    }

    // The OBS client carries the credentials for the authenticated
    // endpoints (the open-SR search the dedup checks use, and filing a
    // submit request). Credentials come from the environment only;
    // without them those calls fail closed. The OBS client
    // is geectl's, on its own HTTP client: the freshcrab client keeps
    // the freshcrab User-Agent the collectors need, and the OBS client
    // gets geectl's bounded timeouts. It is built before the watcher:
    // the Factory reads (spec, package list) are geectl public reads
    // through this same client, so they inherit the same transport:
    // bounded timeouts with retries, and a 10 MiB body cap (far above
    // any spec or listing).
    let geectl_http = match geectl::http::UreqClient::new(geectl::http::Timeout::default()) {
        Ok(client) => client,
        Err(e) => {
            eprintln!("cannot build the OBS HTTP client: {e}");
            return ExitCode::from(1);
        }
    };
    let credentials = match obs_credentials_from_env() {
        Ok(credentials) => credentials,
        Err(e) => {
            eprintln!("invalid OBS credentials (OSC_USERNAME/OSC_PASSWORD): {e}");
            return ExitCode::from(1);
        }
    };
    let obs = match obs_client(&geectl_http, &credentials) {
        Ok(obs) => obs,
        Err(e) => {
            eprintln!("cannot build the OBS client: {e}");
            return ExitCode::from(1);
        }
    };
    let http = UreqClient::new();
    let factory = FactoryClient::new(&obs);
    let watcher = Watcher::new(&http, factory, None, &dry_run);

    let entries = match &packages {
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
                    Err(e) => {
                        eprintln!("cannot list Factory packages: {e}");
                        return ExitCode::from(1);
                    }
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
    let mut queue = match Queue::open(&queue_path) {
        Ok(queue) => queue,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(1);
        }
    };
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
            &dry_run,
        ) {
            // `Queue::add` only propagates auth rejections (every other
            // check failure is a fail-closed skip inside `add`).
            eprintln!(
                "OBS authentication rejected ({e}); stopping — check OSC_USERNAME/OSC_PASSWORD"
            );
            return ExitCode::from(1);
        }
    }
    if let Err(e) = queue.save(&dry_run) {
        eprintln!("{e}");
        return ExitCode::from(1);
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
    // One action budget for this run, shared by the comment and
    // request-changes stages: the per-run and per-day caps bound
    // both stages together, with pacing between posts.
    let action_budget = ActionBudget::new();
    match discover(&config, &sr_ids, &geectl_http, &mut queue, &dry_run) {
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
        &config,
        &sr_ids,
        &geectl_http,
        &mut queue,
        &dry_run,
        &freshness,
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
    match classify_records(&review_ruleset_path, &mut queue, &dry_run, Some(&freshness)) {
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

    // The human handoff (step 4): each run lists the human-tier
    // items with ref, tier, signal snapshot, ruleset version, and
    // the exact question for the human. The report is the handoff;
    // the human acts through the geectl `pull-request` CLI or the
    // web UI. A failure to read the handoff is logged loudly and
    // the run continues.
    match human_handoff_report(&queue) {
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
    // this runs before the `report_only` return below: the stage
    // flags gate the queue's actions, while `report_only` gates
    // filing (the queue files nothing). A failure is logged
    // loudly and the run continues.
    match post_comments(
        &config,
        &sr_ids,
        &geectl_http,
        &mut queue,
        &review_ruleset_path,
        &dry_run,
        &action_budget,
        Some(&freshness),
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
    // below: the stage flags gate the queue's actions, while
    // `report_only` gates filing (the queue files nothing). A
    // failure is logged loudly and the run continues.
    match request_changes(
        &config,
        &sr_ids,
        &geectl_http,
        &mut queue,
        &review_ruleset_path,
        &dry_run,
        &action_budget,
        Some(&freshness),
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

    // Report-only gates the dispatcher only: the watcher above has
    // already enqueued, and in live mode the queue state file was
    // already written (the queue is the watcher's staging state, not a
    // filing). `dry_run` is the flag that prevents all writes.
    if config.report_only {
        match serde_json::to_string_pretty(&entries) {
            Ok(json) => println!("{json}"),
            Err(e) => {
                eprintln!("cannot serialize queue: {e}");
                return ExitCode::from(1);
            }
        }
        return ExitCode::from(0);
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
    let gateway = freshcrab::obs_gateway::GeectlObsGateway::new(&obs);
    let worker = Worker::new(
        &gateway,
        &executor,
        credentials.as_ref(),
        &config.home_project,
        &dry_run,
    );
    let dispatcher = Dispatcher::new(&worker, &config, &dry_run);
    let report = match dispatcher.dispatch(&mut queue) {
        Ok(report) => report,
        Err(e) => {
            eprintln!("error: dispatch failed: {e}");
            return ExitCode::from(1);
        }
    };
    eprintln!(
        "dispatched {} package(s), filed {} SR(s), {} planned, {} skipped, {} escalated",
        report.dispatched, report.filed, report.planned, report.skipped, report.escalated
    );
    match serde_json::to_string_pretty(&report) {
        Ok(json) => println!("{json}"),
        Err(e) => {
            eprintln!("cannot serialize dispatch report: {e}");
            return ExitCode::from(1);
        }
    }
    ExitCode::from(0)
}

/// Build the OBS client on the given HTTP client: authenticated
/// when credentials are present, anonymous otherwise. One
/// construction path for the pipeline and the hygiene subcommand.
fn obs_client<'a>(
    http: &'a geectl::http::UreqClient,
    credentials: &Option<Credentials>,
) -> Result<geectl::obs::ObsClient<'a>, GeectlError> {
    match credentials {
        Some(creds) => geectl::obs::ObsClient::with_credentials(http, creds.clone()),
        None => Ok(geectl::obs::ObsClient::new(http)),
    }
}

/// Split the CLI arguments into a hygiene invocation or not. Returns
/// `(config, rest)` when the first positional argument is `hygiene`:
/// `config` is a `--config` value given before `hygiene` (the
/// `--config <path>` or `--config=<path>` form, last one wins), and
/// `rest` is the arguments after `hygiene`. Any other argument before
/// `hygiene` means this is not a hygiene invocation.
fn split_hygiene_args(argv: &[String]) -> Option<(Option<String>, &[String])> {
    let mut i = 0;
    let mut config: Option<String> = None;
    while i < argv.len() {
        let arg = &argv[i];
        if arg == "hygiene" {
            return Some((config, &argv[i + 1..]));
        }
        if arg == "--config" {
            i += 1;
            config = Some(argv.get(i)?.clone());
        } else {
            let path = arg.strip_prefix("--config=")?;
            config = Some(path.to_string());
        }
        i += 1;
    }
    None
}

/// Print the hygiene usage. The `--help` success path prints to
/// stdout; error paths print to stderr.
fn print_hygiene_usage(to_stdout: bool) {
    let lines = [
        "Usage: freshcrab hygiene [--config <path>] [--project <project>...]",
        "  --config <path>      path to config.yaml (default: config.yaml)",
        "  --project <project>  sweep this OBS project (repeatable; overrides",
        "                       hygiene_projects in the config)",
        "Runs both project-hygiene sweeps (issue #22) report-only over",
        "the projects and prints the findings as JSON. Report-only is",
        "inherent: the sweeps read only and take no --live flag.",
    ];
    for line in lines {
        if to_stdout {
            println!("{line}");
        } else {
            eprintln!("{line}");
        }
    }
}

/// Resolve the projects a hygiene run sweeps: the `--project` flags
/// first, then `hygiene_projects` from the config, then the home
/// project (`home_project` from the config, else `home:{OSC_USERNAME}`).
fn resolve_hygiene_projects(
    config: &freshcrab::config::Config,
    cli_projects: &[String],
) -> Result<Vec<String>, String> {
    if !cli_projects.is_empty() {
        return Ok(cli_projects.to_vec());
    }
    if !config.hygiene_projects.is_empty() {
        return Ok(config.hygiene_projects.clone());
    }
    if !config.home_project.is_empty() {
        return Ok(vec![config.home_project.clone()]);
    }
    match std::env::var("OSC_USERNAME")
        .ok()
        .filter(|v| !v.trim().is_empty())
    {
        Some(username) => Ok(vec![format!("home:{}", username.trim())]),
        None => Err(
            "no projects to sweep: pass --project, set hygiene_projects in the config, or set OSC_USERNAME"
                .to_string(),
        ),
    }
}

/// The `freshcrab hygiene` subcommand: run both project-hygiene
/// sweeps (issue #22) report-only over the resolved projects and
/// print the findings as JSON on stdout. The kill switch pauses the
/// run before anything is resolved or read, like the pipeline, and
/// still prints an empty report so callers always get JSON.
fn run_hygiene_cli(args: &[String]) -> ExitCode {
    let mut config_path = "config.yaml".to_string();
    let mut projects: Vec<String> = Vec::new();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--config" => {
                i += 1;
                match args.get(i) {
                    Some(path) => config_path = path.clone(),
                    None => {
                        eprintln!("--config needs a path");
                        print_hygiene_usage(false);
                        return ExitCode::from(2);
                    }
                }
            }
            "--project" => {
                i += 1;
                match args.get(i) {
                    Some(project) => projects.push(project.clone()),
                    None => {
                        eprintln!("--project needs a project name");
                        print_hygiene_usage(false);
                        return ExitCode::from(2);
                    }
                }
            }
            arg if arg.starts_with("--config=") => {
                config_path = arg["--config=".len()..].to_string();
            }
            arg if arg.starts_with("--project=") => {
                projects.push(arg["--project=".len()..].to_string());
            }
            "--help" | "-h" => {
                print_hygiene_usage(true);
                return ExitCode::from(0);
            }
            other => {
                eprintln!("unknown argument: {other}");
                print_hygiene_usage(false);
                return ExitCode::from(2);
            }
        }
        i += 1;
    }

    let config = match load_config(&config_path) {
        Ok(config) => config,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(1);
        }
    };
    // The clock is read once, for both the kill-switch report and
    // the run: a clock that cannot be read fails loudly here instead
    // of stamping a report with 0.
    let now_unix = match freshcrab::hygiene::now_unix() {
        Ok(now_unix) => now_unix,
        Err(e) => {
            eprintln!("cannot read the system clock: {e}");
            return ExitCode::from(1);
        }
    };
    // The kill switch runs first: before project resolution and
    // before any OBS read, so a paused run needs no projects and no
    // credentials. It still prints an empty report on stdout, so
    // callers always get JSON.
    if config.kill_switch {
        eprintln!("kill switch is on: hygiene run paused, nothing swept.");
        let report = freshcrab::hygiene::HygieneReport {
            generated_unix: now_unix,
            projects: Vec::new(),
        };
        match serde_json::to_string_pretty(&report) {
            Ok(json) => println!("{json}"),
            Err(e) => {
                eprintln!("cannot serialize hygiene report: {e}");
                return ExitCode::from(1);
            }
        }
        return ExitCode::from(0);
    }
    let projects = match resolve_hygiene_projects(&config, &projects) {
        Ok(projects) => projects,
        Err(e) => {
            // The error can name the username (an invalid
            // OSC_USERNAME is named for diagnosability), so it is
            // never printed raw: print a static message per case
            // instead, so no username reaches the log.
            if e.starts_with("invalid OSC_USERNAME") {
                eprintln!("invalid OSC_USERNAME: expected a valid OBS username");
            } else {
                eprintln!("no projects to sweep: pass --project, set hygiene_projects in the config, or set OSC_USERNAME");
            }
            return ExitCode::from(1);
        }
    };


    // The OBS client carries the credentials the sweeps need (the
    // build results and the request search are authenticated reads);
    // without them the sweeps fail closed. Built the same way as the
    // pipeline's client.
    let geectl_http = match geectl::http::UreqClient::new(geectl::http::Timeout::default()) {
        Ok(client) => client,
        Err(e) => {
            eprintln!("cannot build the OBS HTTP client: {e}");
            return ExitCode::from(1);
        }
    };
    let credentials = match obs_credentials_from_env() {
        Ok(credentials) => credentials,
        Err(e) => {
            eprintln!("invalid OBS credentials (OSC_USERNAME/OSC_PASSWORD): {e}");
            return ExitCode::from(1);
        }
    };
    let obs = match obs_client(&geectl_http, &credentials) {
        Ok(obs) => obs,
        Err(e) => {
            eprintln!("cannot build the OBS client: {e}");
            return ExitCode::from(1);
        }
    };

    eprintln!(
        "hygiene (report-only): sweeping {} project(s): {}",
        projects.len(),
        projects.join(", ")
    );
    let report = match freshcrab::hygiene::run_hygiene(&obs, &projects, now_unix) {
        Ok(report) => report,
        Err(e) => {
            eprintln!("hygiene run failed: {e}");
            return ExitCode::from(1);
        }
    };
    match serde_json::to_string_pretty(&report) {
        Ok(json) => println!("{json}"),
        Err(e) => {
            eprintln!("cannot serialize hygiene report: {e}");
            return ExitCode::from(1);
        }
    }
    ExitCode::from(0)
}

/// Read OBS credentials from the environment (`OSC_USERNAME` /
/// `OSC_PASSWORD`), as geectl Basic credentials. None when either
/// variable is unset or empty. The pair is validated with geectl's
/// `validate_basic` (no `:` in the username, non-empty password), so
/// a malformed pair fails fast here instead of 401ing at the first
/// request. geectl's own resolver reads the `GEECTL_OBS_*` variables,
/// which are the wrong names for freshcrab users, so freshcrab resolves
/// credentials itself.
fn obs_credentials_from_env() -> Result<Option<Credentials>, GeectlError> {
    let username = std::env::var("OSC_USERNAME")
        .ok()
        .filter(|v| !v.trim().is_empty());
    let password = std::env::var("OSC_PASSWORD")
        .ok()
        .filter(|v| !v.trim().is_empty());
    match (username, password) {
        (Some(username), Some(password)) => {
            let (username, password) = geectl::auth::validate_basic(&username, &password)?;
            Ok(Some(Credentials::Basic { username, password }))
        }
        _ => Ok(None),
    }
}

#[cfg(test)]
mod tests {
    use super::split_hygiene_args;

    fn args(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn split_hygiene_args_finds_hygiene_first() {
        let argv = args(&["hygiene", "--project", "p"]);
        let (config, rest) = split_hygiene_args(&argv).unwrap();
        assert_eq!(config, None);
        assert_eq!(rest, &args(&["--project", "p"])[..]);
    }

    #[test]
    fn split_hygiene_args_forwards_a_preceding_config() {
        let argv = args(&["--config", "c.yaml", "hygiene"]);
        let (config, rest) = split_hygiene_args(&argv).unwrap();
        assert_eq!(config, Some("c.yaml".to_string()));
        assert!(rest.is_empty());
        let argv = args(&["--config=c.yaml", "hygiene", "--project", "p"]);
        let (config, rest) = split_hygiene_args(&argv).unwrap();
        assert_eq!(config, Some("c.yaml".to_string()));
        assert_eq!(rest, &args(&["--project", "p"])[..]);
    }

    #[test]
    fn split_hygiene_args_last_config_wins() {
        let argv = args(&["--config", "a.yaml", "--config=b.yaml", "hygiene"]);
        let (config, rest) = split_hygiene_args(&argv).unwrap();
        assert_eq!(config, Some("b.yaml".to_string()));
        assert!(rest.is_empty());
    }

    #[test]
    fn split_hygiene_args_rejects_other_first_positionals() {
        assert!(split_hygiene_args(&args(&["--dry-run", "hygiene"])).is_none());
        assert!(split_hygiene_args(&args(&["--config"])).is_none());
        assert!(split_hygiene_args(&args(&[])).is_none());
    }
}
