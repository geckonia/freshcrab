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

use clap::parser::ValueSource;
use clap::{CommandFactory, FromArgMatches};
use freshcrab::cli::Cli;
use freshcrab::collectors::valid_obs_name;
use freshcrab::config::load_config;
use freshcrab::dry_run::{parse_env_bool, resolve as resolve_dry_run};
use freshcrab::factory::FactoryClient;
use freshcrab::http::UreqClient;
use freshcrab::notify::Notifier;
use freshcrab::queue::{now_unix, HandoffDecision, HandoffProgress, Queue};
use freshcrab::review_queue::{PendingGrade, ReviewQueue, VerdictFinding};
use freshcrab::sources::registry::DownSet;
use freshcrab::testing::resolve as resolve_testing;
use freshcrab::watcher::Watcher;
use geectl::auth::Credentials;
use geectl::error::GeectlError;
use std::process::ExitCode;

/// The `decide` subcommand's args (package, fingerprint, decision,
/// decider, review-event id, snapshot hash), carried from detection
/// — before the hygiene branch moves `cli.command` — to the decide
/// arm below, after the config load and dry-run resolve.
type DecideArgs = (
    String,
    String,
    String,
    String,
    Option<String>,
    Option<String>,
);

/// The `heartbeat` subcommand's args (target, step, branch project,
/// gate-stamp tree key, pending filing, instance), carried from
/// detection — before the hygiene branch moves `cli.command` — to
/// the heartbeat arm below, after the config load and dry-run
/// resolve.
type HeartbeatArgs = (
    String,
    Option<String>,
    Option<String>,
    Option<String>,
    bool,
    Option<String>,
);
/// The `record-verdict` subcommand's args (instance, reference,
/// role, verdict, grader, grade, touches-secrets, touches-auth,
/// touches-secrecy, borderline, stamp key), carried from detection
/// — before the hygiene branch moves `cli.command` — to the
/// record-verdict arm below, after the config load and dry-run
/// resolve.
type RecordVerdictArgs = (
    String,
    String,
    String,
    String,
    String,
    Option<String>,
    bool,
    bool,
    bool,
    bool,
    String,
);

fn main() -> ExitCode {
    // The prioritize subcommand predates the clap CLI: intercept it
    // before parsing so it keeps its hand-rolled parsing. It is the
    // first positional argument: a preceding --config (either form)
    // is forwarded to it.
    // `args_os`, never `args`: `args()` panics on a non-UTF8
    // argument before clap ever sees it, so a single stray byte in
    // argv would crash the process instead of erroring cleanly.
    // The prioritize intercept and clap both take the raw
    // `OsString` arguments; a non-UTF8 value falls through to
    // clap, which refuses it with a usage error.
    let argv: Vec<std::ffi::OsString> = std::env::args_os().skip(1).collect();
    if let Some((config, rest)) = split_prioritize_args(&argv) {
        let mut args = rest.to_vec();
        if let Some(config) = config {
            args.insert(0, std::ffi::OsString::from("--config"));
            args.insert(1, config);
        }
        return run_prioritize_cli(&args);
    }
    // Parse once through the `Command` definition so both the typed
    // `Cli` and the raw matches are available: the hygiene branch
    // refuses top-level flags by presence (`value_source`), not by
    // value, so an explicitly-passed flag is refused even when its
    // value equals the default.
    let mut cmd = Cli::command();
    let matches = match cmd.try_get_matches_from_mut(std::env::args_os()) {
        Ok(matches) => matches,
        Err(err) => err.exit(),
    };
    let cli = match Cli::from_arg_matches(&matches) {
        Ok(cli) => cli,
        Err(err) => err.exit(),
    };
    // The daemon subcommand is detected before the hygiene branch
    // (which moves `cli.command`): the daemon shares the one-shot
    // setup below (config load, dry-run resolve, clients), so only
    // its --config is kept here. `--packages` scopes the one-shot
    // watcher only — the daemon polls the broad default from the
    // config — and `--review-decide` records a decision with the
    // one-shot path, never inside the loop; both are refused, like
    // hygiene's unused flags. `--queue` and `--review-ruleset` are
    // consumed (the queue store and the pipeline's ruleset), and
    // `--live` / `--dry-run` set the mode like the one-shot path.
    let mut daemon_config: Option<Option<String>> = None;
    if let Some(freshcrab::cli::Commands::Daemon { config }) = &cli.command {
        if matches.value_source("packages") == Some(ValueSource::CommandLine) {
            eprintln!("--packages has no effect on daemon: the daemon polls the broad default from the config");
            return ExitCode::from(2);
        }
        if matches.value_source("review_decide") == Some(ValueSource::CommandLine) {
            eprintln!(
                "--review-decide has no effect on daemon: record decisions with the one-shot path"
            );
            return ExitCode::from(2);
        }
        daemon_config = Some(config.clone());
    }
    // The decide subcommand is detected before the hygiene branch
    // (which moves `cli.command`): it records a human decision on
    // an escalated update-queue item, like `--review-decide`
    // records one on a review item. `--packages` and
    // `--review-ruleset` do not apply to it; `--queue` names the
    // store the decision lands in, and `--live` / `--dry-run` set
    // the mode like the one-shot path. `--testing` / `--no-testing`
    // do not apply either: the decision files nothing. The args are
    // carried to the decide arm below (after the config load and
    // dry-run resolve).
    let mut decide_args: Option<DecideArgs> = None;
    if let Some(freshcrab::cli::Commands::Decide {
        package,
        fingerprint,
        decision,
        decided_by,
        review_event_id,
        snapshot_hash,
    }) = &cli.command
    {
        if matches.value_source("packages") == Some(ValueSource::CommandLine) {
            eprintln!("--packages has no effect on decide: the decision answers one package");
            return ExitCode::from(2);
        }
        if matches.value_source("review_ruleset") == Some(ValueSource::CommandLine) {
            eprintln!(
                "--review-ruleset has no effect on decide: the decision lands in the queue store"
            );
            return ExitCode::from(2);
        }
        if matches.value_source("testing") == Some(ValueSource::CommandLine) {
            eprintln!("--testing has no effect on decide: the decision files nothing");
            return ExitCode::from(2);
        }
        if matches.value_source("no_testing") == Some(ValueSource::CommandLine) {
            eprintln!("--no-testing has no effect on decide: the decision files nothing");
            return ExitCode::from(2);
        }
        decide_args = Some((
            package.clone(),
            fingerprint.clone(),
            decision.clone(),
            decided_by.clone(),
            review_event_id.clone(),
            snapshot_hash.clone(),
        ));
    }
    // The status subcommand is detected before the hygiene branch
    // (which moves `cli.command`): status is live and read-only, so
    // `--live` changes nothing and the ruleset is never read — the
    // live view searches the forges, never the store. The queue
    // store is read, but only for the store-read sections (the
    // top-level `--queue` names it): those sections are labelled
    // store-read, beside the live view.
    // `--testing` / `--no-testing` change nothing either: the view
    // files nothing. `--packages` scopes the view to those packages.
    // The status --config wins over the top-level one, like
    // hygiene and daemon: the caps section reads the named
    // config, so a custom deployment sees its own caps instead
    // of the defaults.
    let mut status_config: Option<(usize, String)> = None;
    if let Some(freshcrab::cli::Commands::Status { limit, config }) = &cli.command {
        if cli.live {
            eprintln!("--live has no effect on status: the view is read-only");
            return ExitCode::from(2);
        }
        if matches.value_source("dry_run") == Some(ValueSource::CommandLine) {
            eprintln!("--dry-run has no effect on status: the view is read-only");
            return ExitCode::from(2);
        }
        if matches.value_source("review_ruleset") == Some(ValueSource::CommandLine) {
            eprintln!("--review-ruleset has no effect on status: the view takes no review ruleset");
            return ExitCode::from(2);
        }
        if matches.value_source("review_decide") == Some(ValueSource::CommandLine) {
            eprintln!(
                "--review-decide has no effect on status: record decisions with the one-shot path"
            );
            return ExitCode::from(2);
        }
        if matches.value_source("testing") == Some(ValueSource::CommandLine) {
            eprintln!("--testing has no effect on status: the view is read-only");
            return ExitCode::from(2);
        }
        if matches.value_source("no_testing") == Some(ValueSource::CommandLine) {
            eprintln!("--no-testing has no effect on status: the view is read-only");
            return ExitCode::from(2);
        }
        status_config = Some((*limit, config.clone().unwrap_or_else(|| cli.config.clone())));
    }
    // The clear-backoff subcommand is detected before the hygiene
    // branch (which moves `cli.command`): it is an operator action
    // on the queue store, like --review-decide below, so only its
    // --package is kept here and the run happens after the dry-run
    // mode resolves.
    let mut clear_backoff_package: Option<String> = None;
    if let Some(freshcrab::cli::Commands::ClearBackoff { package }) = &cli.command {
        if matches.value_source("packages") == Some(ValueSource::CommandLine) {
            eprintln!("--packages has no effect on clear-backoff: name the package with --package");
            return ExitCode::from(2);
        }
        if matches.value_source("review_ruleset") == Some(ValueSource::CommandLine) {
            eprintln!(
                "--review-ruleset has no effect on clear-backoff: the command reads no ruleset"
            );
            return ExitCode::from(2);
        }
        if matches.value_source("review_decide") == Some(ValueSource::CommandLine) {
            eprintln!(
                "--review-decide has no effect on clear-backoff: the command records no decision"
            );
            return ExitCode::from(2);
        }
        if matches.value_source("testing") == Some(ValueSource::CommandLine) {
            eprintln!("--testing has no effect on clear-backoff: the command files nothing");
            return ExitCode::from(2);
        }
        if matches.value_source("no_testing") == Some(ValueSource::CommandLine) {
            eprintln!("--no-testing has no effect on clear-backoff: the command files nothing");
            return ExitCode::from(2);
        }
        clear_backoff_package = Some(package.clone());
    }
    // The record-verdict subcommand is detected before the hygiene
    // branch (which moves `cli.command`): it stages a verdict grade
    // on a review record, like --review-decide records a decision,
    // so only its args are kept here and the run happens after the
    // dry-run mode resolves.
    let mut record_verdict_args: Option<RecordVerdictArgs> = None;
    if let Some(freshcrab::cli::Commands::RecordVerdict {
        instance,
        reference,
        role,
        verdict,
        grader,
        grade,
        touches_secrets,
        touches_auth,
        touches_secrecy,
        borderline,
        stamp_key,
    }) = &cli.command
    {
        if matches.value_source("packages") == Some(ValueSource::CommandLine) {
            eprintln!("--packages has no effect on record-verdict: the grade answers one record");
            return ExitCode::from(2);
        }
        if matches.value_source("review_ruleset") == Some(ValueSource::CommandLine) {
            eprintln!(
                "--review-ruleset has no effect on record-verdict: the grade stages on the queue store"
            );
            return ExitCode::from(2);
        }
        if matches.value_source("review_decide") == Some(ValueSource::CommandLine) {
            eprintln!(
                "--review-decide has no effect on record-verdict: record one verdict per run"
            );
            return ExitCode::from(2);
        }
        if matches.value_source("testing") == Some(ValueSource::CommandLine) {
            eprintln!("--testing has no effect on record-verdict: the grade files nothing");
            return ExitCode::from(2);
        }
        if matches.value_source("no_testing") == Some(ValueSource::CommandLine) {
            eprintln!("--no-testing has no effect on record-verdict: the grade files nothing");
            return ExitCode::from(2);
        }
        record_verdict_args = Some((
            instance.clone(),
            reference.clone(),
            role.clone(),
            verdict.clone(),
            grader.clone(),
            grade.clone(),
            *touches_secrets,
            *touches_auth,
            *touches_secrecy,
            *borderline,
            stamp_key.clone(),
        ));
    }
    // The heartbeat subcommand is detected before the hygiene
    // branch (which moves `cli.command`): it reports progress on
    // a locked queue item, like --review-decide records a decision,
    // so only its args are kept here and the run happens after the
    // dry-run mode resolves.
    let mut heartbeat_args: Option<HeartbeatArgs> = None;
    if let Some(freshcrab::cli::Commands::Heartbeat {
        target,
        step,
        branch_project,
        gate_stamp_tree,
        pending_filing,
        instance,
    }) = &cli.command
    {
        if matches.value_source("packages") == Some(ValueSource::CommandLine) {
            eprintln!("--packages has no effect on heartbeat: the report answers one target");
            return ExitCode::from(2);
        }
        if matches.value_source("review_ruleset") == Some(ValueSource::CommandLine) {
            eprintln!(
                "--review-ruleset has no effect on heartbeat: the report lands in the queue store"
            );
            return ExitCode::from(2);
        }
        if matches.value_source("review_decide") == Some(ValueSource::CommandLine) {
            eprintln!("--review-decide has no effect on heartbeat: record one report per run");
            return ExitCode::from(2);
        }
        if matches.value_source("testing") == Some(ValueSource::CommandLine) {
            eprintln!("--testing has no effect on heartbeat: the report files nothing");
            return ExitCode::from(2);
        }
        if matches.value_source("no_testing") == Some(ValueSource::CommandLine) {
            eprintln!("--no-testing has no effect on heartbeat: the report files nothing");
            return ExitCode::from(2);
        }
        match step {
            Some(step) if !freshcrab::cli::HEARTBEAT_STEPS.contains(&step.as_str()) => {
                eprintln!(
                    "--step {step:?} is not a known heartbeat step ({}); the step names are fixed",
                    freshcrab::cli::HEARTBEAT_STEPS.join(", ")
                );
                return ExitCode::from(2);
            }
            _ => {}
        }
        heartbeat_args = Some((
            target.clone(),
            step.clone(),
            branch_project.clone(),
            gate_stamp_tree.clone(),
            *pending_filing,
            instance.clone(),
        ));
    }
    if let Some(freshcrab::cli::Commands::Hygiene {
        config,
        project,
        enforce,
    }) = cli.command
    {
        // A `--config` before `hygiene` is the top-level one: it
        // reaches the subcommand when the subcommand has none of its
        // own. Without `--enforce` the sweeps are report-only by
        // nature, so the top-level dry-run flag parses before the
        // subcommand and is ignored, and `--live` is refused. With
        // `--enforce` the run is the daemon's enforcement body on
        // demand: `--live` selects live enforcement (dry-run is the
        // default), and `--queue` names the queue store the run
        // reads and writes (first-seen records, last-run time).
        // Every other top-level flag hygiene does not consume is
        // refused: silently dropping one would mislead — a
        // `--review-decide` the user thought was recorded, or a
        // `--queue` pointing at state the report-only sweeps never
        // read. The check is presence-based, so a default change
        // cannot drift it.
        if cli.live && !enforce {
            eprintln!(
                "--live has no effect on hygiene: the sweeps are report-only without --enforce"
            );
            return ExitCode::from(2);
        }
        if matches.value_source("packages") == Some(ValueSource::CommandLine) {
            eprintln!("--packages has no effect on hygiene: the sweeps read their projects from the config");
            return ExitCode::from(2);
        }
        if matches.value_source("queue") == Some(ValueSource::CommandLine) && !enforce {
            eprintln!(
                "--queue has no effect on hygiene: the report-only sweeps keep no queue state"
            );
            return ExitCode::from(2);
        }
        if matches.value_source("review_ruleset") == Some(ValueSource::CommandLine) {
            eprintln!(
                "--review-ruleset has no effect on hygiene: the sweeps take no review ruleset"
            );
            return ExitCode::from(2);
        }
        if matches.value_source("review_decide") == Some(ValueSource::CommandLine) {
            eprintln!(
                "--review-decide has no effect on hygiene: the sweeps record no human decision"
            );
            return ExitCode::from(2);
        }
        if matches.value_source("testing") == Some(ValueSource::CommandLine) {
            eprintln!("--testing has no effect on hygiene: the sweeps file nothing");
            return ExitCode::from(2);
        }
        if matches.value_source("no_testing") == Some(ValueSource::CommandLine) {
            eprintln!("--no-testing has no effect on hygiene: the sweeps file nothing");
            return ExitCode::from(2);
        }
        let config_path = config.unwrap_or(cli.config);
        if enforce {
            // The dry-run mode resolves like the one-shot path:
            // CLI flag > env var > config.
            let cli_dry_run = if cli.dry_run {
                Some(true)
            } else if cli.live {
                Some(false)
            } else {
                None
            };
            return run_hygiene_enforce_cli(config_path, project, cli.queue, cli_dry_run);
        }
        return run_hygiene_cli(config_path, project);
    }
    // The daemon's --config wins over the top-level one: the
    // effective path is resolved before the config is loaded, so
    // the startup gates (observer budget, poll interval) read the
    // file the daemon actually runs from — and a missing daemon
    // config fails fast here instead of being silently tolerated
    // by the per-cycle reload.
    let config_path = daemon_config
        .as_ref()
        .and_then(|c| c.clone())
        .unwrap_or(cli.config);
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

    if let Some((limit, status_config_path)) = status_config {
        // The status view is live and read-only: it searches the
        // forges and prints the view, touching no state — so it runs
        // here, before the config load and the rest of the pipeline
        // setup. The store-read sections read the queue store,
        // but read-only and lock-free, so they change nothing either.
        // A broken config, an unimplemented target, a
        // missing credential, or the kill switch must not block a
        // read-only view: the switch pauses queueing and filing,
        // and status does neither. The kill-switch check below is
        // never reached for status (this return runs first); its
        // `status_config` clause is belt-and-braces. The caps
        // section reads the config best-effort for the same
        // reason: a broken config falls back to the default caps
        // with a warning, never an error.
        if let Err(e) = check_packages(&packages) {
            eprintln!("{e}");
            return ExitCode::from(1);
        }
        let geectl_http = match build_geectl_http() {
            Ok(client) => client,
            Err(e) => {
                eprintln!("cannot build the OBS HTTP client: {e}");
                return ExitCode::from(1);
            }
        };
        return match freshcrab::status::run_status(
            std::sync::Arc::new(geectl_http),
            packages.as_deref(),
            limit,
            &queue_path,
            &status_config_path,
        ) {
            Ok(view) => {
                print!("{view}");
                ExitCode::from(0)
            }
            Err(e) => {
                eprintln!("{e}");
                ExitCode::from(1)
            }
        };
    }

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

    // Resolve the effective dry-run mode and log it loudly. The
    // daemon re-resolves the config-sourced value every cycle, so
    // the CLI/env override is kept alongside the resolved mode:
    // Some(v) when the CLI or env fixed the mode at startup, None
    // when the config decides it (and may flip it per cycle).
    let env_dry_run = std::env::var("FRESHCRAB_DRY_RUN").ok();
    let dry_run_override = cli_dry_run.or_else(|| env_dry_run.as_deref().and_then(parse_env_bool));
    let dry_run = match resolve_dry_run(cli_dry_run, env_dry_run, config.dry_run) {
        Ok(dry_run) => dry_run,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(1);
        }
    };
    dry_run.log_mode();

    // Resolve the effective testing mode the same way: CLI flag >
    // env var > config. The daemon re-resolves the config-sourced
    // value every cycle, so the override is kept alongside the
    // resolved mode: Some(v) when the CLI or env fixed the mode at
    // startup, None when the config decides it (and may flip it per
    // cycle). --no-testing forces the override off, mirroring --live
    // for dry-run.
    let cli_testing = if cli.testing {
        Some(true)
    } else if cli.no_testing {
        Some(false)
    } else {
        None
    };
    let env_testing = std::env::var("FRESHCRAB_TESTING").ok();
    let testing_override = cli_testing.or_else(|| env_testing.as_deref().and_then(parse_env_bool));
    let testing = match resolve_testing(cli_testing, env_testing, config.testing) {
        Ok(testing) => testing,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(1);
        }
    };
    testing.log_mode();
    testing.warn_if_dry_run(&dry_run);

    // Clear the unreadable waits for one package (clear-backoff):
    // an operator action on local state, not a pipeline stage, so
    // it runs before the kill switch like --review-decide: a paused
    // pipeline must not block healing a stuck entry. Only unreadable
    // waits are cleared — a live wait is never shortened. Dry-run
    // by default: pass --live before clear-backoff to write.
    if let Some(package) = &clear_backoff_package {
        match Queue::open(&queue_path) {
            Ok(mut store) => {
                let outcome = store.clear_unreadable_waits(package, &dry_run);
                if !outcome.known {
                    eprintln!("no queue entry or review record for {package}");
                    return ExitCode::from(1);
                }
                if !outcome.cleared.is_empty() {
                    if let Err(e) = store.save(&dry_run) {
                        eprintln!("{e}");
                        return ExitCode::from(1);
                    }
                }
                println!(
                    "{}",
                    serde_json::json!({
                        "package": package,
                        "dry_run": dry_run.enabled(),
                        "cleared": outcome
                            .cleared
                            .iter()
                            .map(|w| serde_json::json!({
                                "location": w.location,
                                "field": w.field,
                            }))
                            .collect::<Vec<_>>(),
                    })
                );
                return ExitCode::from(0);
            }
            Err(e) => {
                eprintln!("{e}");
                return ExitCode::from(1);
            }
        }
    }

    // Stage a verdict grade on a review record (record-verdict):
    // an operator action on local state, not a pipeline stage, so
    // it runs before the kill switch like --review-decide: a paused
    // pipeline must not block staging what a reviewer graded. The
    // grade records on the next daemon cycle. `--review-decide`
    // with `record-verdict` is refused: the two paths record
    // different things on the same record.
    if let Some((
        instance,
        reference,
        role,
        verdict,
        grader,
        grade,
        touches_secrets,
        touches_auth,
        touches_secrecy,
        borderline,
        stamp_key,
    )) = &record_verdict_args
    {
        if matches.value_source("review_decide") == Some(ValueSource::CommandLine) {
            eprintln!(
                "--review-decide has no effect on record-verdict: record one verdict per run"
            );
            return ExitCode::from(2);
        }
        match Queue::open(&queue_path) {
            Ok(mut store) => {
                let mut queue = ReviewQueue::new(&mut store);
                let grade = PendingGrade {
                    role: role.clone(),
                    verdict: verdict.clone(),
                    grader: grader.clone(),
                    finding: VerdictFinding {
                        grade: grade.clone().unwrap_or_default(),
                        touches_secrets: *touches_secrets,
                        touches_auth: *touches_auth,
                        touches_secrecy: *touches_secrecy,
                        borderline: *borderline,
                    },
                    stamp_key: stamp_key.clone(),
                };
                match queue.stage_pending_grade(instance, reference, grade) {
                    Ok(true) => {
                        if let Err(e) = queue.save(&dry_run) {
                            eprintln!("{e}");
                            return ExitCode::from(1);
                        }
                        if dry_run.enabled() {
                            eprintln!("would stage {verdict} verdict for {reference} ({instance})");
                        } else {
                            eprintln!("staged {verdict} verdict for {reference} ({instance})");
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

    // A human decision on a review item (--review-decide): record
    // it on the queue record and exit. This is an operator action
    // on local state, not a pipeline stage, so it runs before the
    // kill switch: a paused pipeline must not block recording what
    // a human decided.
    if let Some(values) = &cli.review_decide {
        // `record-verdict` with `--review-decide` is refused in the
        // record-verdict arm; this is the symmetric refusal, so the
        // two paths stay one-verdict-per-run if the arms reorder.
        if record_verdict_args.is_some() {
            eprintln!(
                "record-verdict has no effect with --review-decide: record one verdict per run"
            );
            return ExitCode::from(2);
        }
        if matches.value_source("testing") == Some(ValueSource::CommandLine) {
            eprintln!("--testing has no effect on --review-decide: the decision files nothing");
            return ExitCode::from(2);
        }
        if matches.value_source("no_testing") == Some(ValueSource::CommandLine) {
            eprintln!("--no-testing has no effect on --review-decide: the decision files nothing");
            return ExitCode::from(2);
        }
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

    // A human decision on an escalated update-queue item (`decide`):
    // record it on the queue entry and unpark it, then exit. This is
    // an operator action on local state, not a pipeline stage, so it
    // runs before the kill switch: a paused pipeline must not block
    // recording what a human decided. The review-evidence pair
    // (--review-event-id with --snapshot-hash) travels together:
    // one without the other is a loud error, never a half-recorded
    // triple. `--review-decide` with `decide` is refused: the two
    // decision paths record on different queues.
    if let Some((package, fingerprint, decision, decided_by, review_event_id, snapshot_hash)) =
        decide_args
    {
        if matches.value_source("review_decide") == Some(ValueSource::CommandLine) {
            eprintln!("--review-decide has no effect on decide: record one decision per run");
            return ExitCode::from(2);
        }
        if review_event_id.is_some() != snapshot_hash.is_some() {
            eprintln!("--review-event-id and --snapshot-hash travel together (the approval-evidence triple)");
            return ExitCode::from(2);
        }
        match Queue::open(&queue_path) {
            Ok(mut queue) => {
                let record = HandoffDecision::new(
                    &fingerprint,
                    &decision,
                    &decided_by,
                    review_event_id,
                    snapshot_hash,
                );
                match queue.record_handoff_decision(&package, record, &dry_run) {
                    Ok(()) => {
                        if let Err(e) = queue.save(&dry_run) {
                            eprintln!("{e}");
                            return ExitCode::from(1);
                        }
                        if dry_run.enabled() {
                            eprintln!(
                                "would record handoff decision for {package} (fingerprint {fingerprint})"
                            );
                        } else {
                            eprintln!(
                                "recorded handoff decision for {package}; entry unparked to pending"
                            );
                        }
                        return ExitCode::from(0);
                    }
                    Err(e) => {
                        eprintln!("{e}");
                        return ExitCode::from(1);
                    }
                }
            }
            Err(e) => {
                eprintln!("{e}");
                return ExitCode::from(1);
            }
        }
    }

    // Report progress on a locked queue item (`heartbeat`): an
    // operator action on local state, not a pipeline stage, so it
    // runs before the kill switch like --review-decide: a paused
    // pipeline must not block a worker reporting progress — the
    // worker holds the lock and the report is what keeps it alive.
    // The target resolves as an updater entry by package first,
    // then as a review record by reference; `--instance` pins the
    // lookup to one instance, and an ambiguous target without one
    // is refused, never guessed. Dry-run by default: pass --live
    // before heartbeat to write.
    if let Some((target, step, branch_project, gate_stamp_tree, pending_filing, instance)) =
        heartbeat_args
    {
        let progress = HandoffProgress {
            branch_project,
            gate_stamp_tree,
            pending_filing,
        };
        let now = now_unix();
        match Queue::open(&queue_path) {
            Ok(mut store) => {
                // An updater entry by package first: the live
                // executor reports the update it is running. The
                // entry identity is (package, instance), so a
                // package on several instances needs `--instance`
                // to pin one — an ambiguous package without one is
                // refused, never guessed, like the review-record
                // path below.
                let updater_instances: Vec<&str> = store
                    .entries()
                    .iter()
                    .filter(|e| e.package == target)
                    .map(|e| e.instance.as_str())
                    .collect();
                let updater_instance: Option<String> = match updater_instances.as_slice() {
                    [] => None,
                    [one] => match &instance {
                        // The sole entry does not make the pin
                        // optional: an explicit --instance naming
                        // no entry is refused, like the
                        // multi-match arm, never silently reported
                        // against the one entry that exists.
                        Some(pinned) if pinned.as_str() == *one => Some((*one).to_string()),
                        Some(pinned) => {
                            eprintln!("no queue entry for {target} on {pinned}");
                            return ExitCode::from(1);
                        }
                        None => Some((*one).to_string()),
                    },
                    several => match &instance {
                        Some(pinned) if several.contains(&pinned.as_str()) => Some(pinned.clone()),
                        Some(pinned) => {
                            eprintln!("no queue entry for {target} on {pinned}");
                            return ExitCode::from(1);
                        }
                        None => {
                            eprintln!(
                                "cannot heartbeat {target}: the package exists on several instances ({}); name the instance",
                                several.join(", ")
                            );
                            return ExitCode::from(1);
                        }
                    },
                };
                if let Some(updater_instance) = updater_instance {
                    // The store call logs the would-do and returns Ok
                    // in dry-run without checking the lock, so the
                    // arm checks it first: a dry-run report on an
                    // unlocked entry errors, like the review-record
                    // path, instead of exiting 0.
                    if store
                        .entries()
                        .iter()
                        .find(|e| e.matches_identity(&target, &updater_instance))
                        .is_some_and(|e| e.lock.is_none())
                    {
                        eprintln!("cannot heartbeat {target}: entry is not locked");
                        return ExitCode::from(1);
                    }
                    if let Err(e) = store.heartbeat_entry_for(
                        &target,
                        &updater_instance,
                        step.clone(),
                        progress,
                        now,
                        &dry_run,
                    ) {
                        eprintln!("{e}");
                        return ExitCode::from(1);
                    }
                    if let Err(e) = store.save(&dry_run) {
                        eprintln!("{e}");
                        return ExitCode::from(1);
                    }
                    print_heartbeat_report(
                        &target,
                        "queue",
                        &step,
                        &dry_run,
                        Some(&updater_instance),
                    );
                    return ExitCode::from(0);
                }
                // Otherwise a review record by reference. With
                // `--instance` the lookup is (instance, reference)
                // and the lock is checked before reporting, so a
                // missing record and an unlocked one report
                // differently; without it `heartbeat_by_reference`
                // refuses an ambiguous reference, never guesses.
                let mut queue = ReviewQueue::new(&mut store);
                let reported = match &instance {
                    Some(instance) => match queue.record(instance, &target) {
                        None => {
                            eprintln!("no review record for {target} on {instance}");
                            return ExitCode::from(1);
                        }
                        Some(record) if record.lock.is_none() => {
                            eprintln!(
                                "cannot heartbeat {target} on {instance}: record is not locked"
                            );
                            return ExitCode::from(1);
                        }
                        Some(_) => {
                            queue.heartbeat_record(
                                instance,
                                &target,
                                step.clone(),
                                progress,
                                now,
                                &dry_run,
                            );
                            true
                        }
                    },
                    None => match queue.heartbeat_by_reference(
                        &target,
                        step.clone(),
                        progress,
                        now,
                        &dry_run,
                    ) {
                        Ok(reported) => reported,
                        Err(e) => {
                            eprintln!("{e}");
                            return ExitCode::from(1);
                        }
                    },
                };
                if !reported {
                    eprintln!("no queue entry or review record for {target}");
                    return ExitCode::from(1);
                }
                if let Err(e) = queue.save(&dry_run) {
                    eprintln!("{e}");
                    return ExitCode::from(1);
                }
                print_heartbeat_report(&target, "review", &step, &dry_run, None);
                return ExitCode::from(0);
            }
            Err(e) => {
                eprintln!("{e}");
                return ExitCode::from(1);
            }
        }
    }

    // Status never reaches this check: it returns above, before
    // the config load. The `status_config` clause below is
    // belt-and-braces for that exemption, not a live branch.
    if config.kill_switch && daemon_config.is_none() && status_config.is_none() {
        // The human message goes to stderr; stdout stays valid JSON
        // (an empty report) so `freshcrab | jq` keeps working when the
        // pipeline is paused. The daemon does not exit here: its
        // cycle checks the kill switch each round and runs paused
        // (logging, sleeping, re-checking) until it is lifted.
        eprintln!("kill switch is on: pipeline paused, nothing queued.");
        println!("[]");
        return ExitCode::from(0);
    }

    // `--packages` is validated here, not at startup: it scopes
    // only the watcher run below, so an invalid entry must not
    // block the paths that return before this point — a human
    // decision (`--review-decide`) or a paused pipeline (the kill
    // switch above). Status validates its own copy before its
    // return, above.
    if let Err(e) = check_packages(&packages) {
        eprintln!("{e}");
        return ExitCode::from(1);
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
    // any spec or listing). The HTTP client is built here, after the
    // kill-switch check above: a construction failure must not break
    // the paused pipeline's empty report, or the human-decision
    // return above it.
    let credentials = match obs_credentials_from_env() {
        Ok(credentials) => credentials,
        Err(e) => {
            eprintln!("invalid OBS credentials (OSC_USERNAME/OSC_PASSWORD): {e}");
            return ExitCode::from(1);
        }
    };
    let geectl_http = match build_geectl_http() {
        Ok(client) => client,
        Err(e) => {
            eprintln!("cannot build the OBS HTTP client: {e}");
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

    if let Some(_daemon_config) = daemon_config {
        // The config path was resolved above (the subcommand
        // --config wins); the daemon owns the config from here
        // (the loop reloads it each cycle from this path).
        return freshcrab::daemon::run_daemon(
            &geectl_http,
            &http,
            &credentials,
            &obs,
            &factory,
            &watcher,
            config,
            &config_path,
            &queue_path,
            &review_ruleset_path,
            &dry_run,
            dry_run_override,
            &testing,
            testing_override,
        );
    }
    let mut queue = match Queue::open(&queue_path) {
        Ok(queue) => queue,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(1);
        }
    };
    // The notification sink for this run: the review queue and the
    // dispatcher notify it when an item needs human attention. The
    // webhooks come from the environment; without them the sink is a
    // no-op and the run behaves exactly as before.
    queue.set_notifier(Notifier::from_env());
    match freshcrab::pipeline::run_pipeline_once(
        &geectl_http,
        &http,
        &credentials,
        &obs,
        &factory,
        &watcher,
        &config,
        &mut queue,
        packages.as_deref(),
        &review_ruleset_path,
        &dry_run,
        &testing,
        None,
        DownSet::default(),
    ) {
        Ok(report) => {
            println!("{}", report.stdout_json);
            // The last-cycle dispatch record is what the status
            // view shows: record it for a full one-shot pass too,
            // so the view never reads the cycle before. A scoped
            // pass (--packages) does not overwrite it — its counts
            // cover only the scoped packages, and the view would
            // read a partial pass as the last cycle. The save
            // persists the record; in dry-run the save is a no-op,
            // so nothing is recorded.
            // The final save persists the queue, including the
            // mutations the mid-run discovery/delta saves failed
            // to persist: a successful save clears the save_failed
            // diagnostic, so the run succeeds instead of failing
            // on a stale exit. A scoped pass takes no final save,
            // so its failure still fails the run.
            let final_save_succeeded = if packages.is_none() {
                queue.record_last_cycle_dispatch(now_unix().to_string(), report.dispatch_by_forge);
                match queue.save(&dry_run) {
                    Ok(()) => true,
                    Err(e) => {
                        eprintln!("pipeline: cannot save the last-cycle dispatch record: {e}");
                        return ExitCode::from(1);
                    }
                }
            } else {
                false
            };
            if save_failure_fails_run(final_save_succeeded, report.save_failed) {
                eprintln!(
                    "pipeline: a reviewer-discovery or delta-watch save failed; the in-memory queue holds a mutation the file lacks"
                );
                return ExitCode::from(1);
            }
            ExitCode::from(0)
        }
        Err(e) => {
            eprintln!("{e}");
            ExitCode::from(1)
        }
    }
}

/// Build the geectl HTTP client for the OBS reads. Built lazily
/// at the two use sites (the status view, the pipeline) instead of
/// at startup: a construction failure must not break the paths that
/// return before any OBS read — a human decision (`--review-decide`)
/// or a paused pipeline (the kill switch prints an empty report).
/// Status needs only this client; the pipeline builds it after the
/// kill-switch check.
/// Print the heartbeat report line: the target, which store
/// the report landed in, the step, and the dry-run mode. The
/// instance is the entry the report landed on; the review path
/// carries none, so the field is omitted there.
/// Whether a mid-run save failure still fails a one-shot run:
/// the final save persisted the queue, including the mutation
/// the file lacked, so the diagnostic is stale and the run
/// succeeds. A scoped pass (`--packages`) takes no final save,
/// so its failure still fails the run.
fn save_failure_fails_run(final_save_succeeded: bool, save_failed: bool) -> bool {
    save_failed && !final_save_succeeded
}

fn print_heartbeat_report(
    target: &str,
    store: &str,
    step: &Option<String>,
    dry_run: &freshcrab::dry_run::DryRun,
    instance: Option<&str>,
) {
    let report = match instance {
        Some(instance) => serde_json::json!({
            "target": target,
            "store": store,
            "step": step,
            "instance": instance,
            "dry_run": dry_run.enabled(),
        }),
        None => serde_json::json!({
            "target": target,
            "store": store,
            "step": step,
            "dry_run": dry_run.enabled(),
        }),
    };
    println!("{report}");
}

fn build_geectl_http() -> Result<geectl::http::UreqClient, geectl::error::GeectlError> {
    geectl::http::UreqClient::new(geectl::http::Timeout::default())
}

/// Validate `--packages` entries: each must be a bare OBS
/// package name — a qualified `project/package` belongs in config
/// `packages`, not `--packages`. Returns the message to print on
/// the first invalid entry.
fn check_packages(packages: &Option<Vec<String>>) -> Result<(), String> {
    let Some(list) = packages else {
        return Ok(());
    };
    for package in list {
        if !valid_obs_name(package) {
            return Err(format!(
                "invalid --packages entry {package:?}: expected a valid OBS package name (a qualified project/package belongs in config `packages`, not `--packages`)"
            ));
        }
    }
    Ok(())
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

/// Split the CLI arguments into a prioritize invocation or not.
/// Returns `(config, rest)` when the first positional argument is
/// `prioritize`: `config` is a `--config` value given before
/// `prioritize` (the `--config <path>` or `--config=<path>` form,
/// last one wins), and `rest` is the arguments after `prioritize`.
/// Any other argument before `prioritize` means this is not a
/// prioritize invocation. Arguments are `OsString`: a non-UTF8
/// argument is never a prioritize invocation — it falls through to
/// clap, which refuses it with a usage error instead of panicking.
/// The `--config=<value>` form, matched on raw bytes: a non-UTF8
/// value still resolves to the config path instead of falling
/// through to clap/positional handling when `to_str()` returns
/// None. The byte view exists only on unix; elsewhere the same
/// match runs on the UTF-8 form, so a non-UTF8 value falls
/// through to clap there instead of failing the build.
fn config_equals_value(arg: &std::ffi::OsStr) -> Option<std::ffi::OsString> {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::{OsStrExt, OsStringExt};
        arg.as_bytes()
            .strip_prefix(b"--config=")
            .map(|value| std::ffi::OsString::from_vec(value.to_vec()))
    }
    #[cfg(not(unix))]
    {
        arg.to_str()
            .and_then(|arg| arg.strip_prefix("--config="))
            .map(std::ffi::OsString::from)
    }
}

fn split_prioritize_args(
    argv: &[std::ffi::OsString],
) -> Option<(Option<std::ffi::OsString>, &[std::ffi::OsString])> {
    let mut i = 0;
    let mut config: Option<std::ffi::OsString> = None;
    while i < argv.len() {
        let arg = &argv[i];
        if arg == std::ffi::OsStr::new("prioritize") {
            return Some((config, &argv[i + 1..]));
        }
        if arg == std::ffi::OsStr::new("--config") {
            i += 1;
            config = Some(argv.get(i)?.clone());
        } else {
            config = Some(config_equals_value(arg)?);
        }
        i += 1;
    }
    None
}

/// Print the prioritize usage. The `--help` success path prints to
/// stdout; error paths print to stderr.
fn print_prioritize_usage(to_stdout: bool) {
    let lines = [
        "Usage: freshcrab prioritize [--config <path>] <handle> <priority>",
        "  --config <path>      path to config.yaml (default: config.yaml)",
        "  <handle>             package name or review ref (obs:<id> or",
        "                       gitea:<owner>/<repo>#<number>)",
        "  <priority>           security | hotfix | routine",
        "Stores a priority override in the config file: the item",
        "dispatches as <priority> instead of its kind's class, from",
        "the next dispatch, with no restart. Priority is scheduling",
        "only — it never changes authorization, accept, or",
        "direct-commit rules.",
    ];
    for line in lines {
        if to_stdout {
            println!("{line}");
        } else {
            eprintln!("{line}");
        }
    }
}

/// Write `text` to `path` atomically: a unique tmp file in the same
/// directory (pid + nanoseconds, created with O_EXCL), fsync, rename
/// over the target, fsync the parent directory — the same shape as
/// the queue and budget saves. A plain write can leave the daemon's
/// per-cycle reload reading half a config, or lose a concurrent
/// prioritize update; the rename makes the replacement one atomic
/// step. Any failure removes the tmp file instead of leaving an
/// orphan behind.
fn write_file_atomic(path: &std::path::Path, text: &str) -> Result<(), String> {
    use std::fs::OpenOptions;
    use std::io::Write;
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let pid = std::process::id();
    // The tmp path is built from the target as a PathBuf, never
    // through `display()`: a non-UTF8 target keeps its exact bytes
    // in the tmp name instead of a lossy replacement. The base is
    // cloned per attempt — pushing onto one buffer would grow the
    // suffix on every retry.
    let mut tmp = std::path::PathBuf::new();
    let mut file = None;
    for attempt in 0..10 {
        tmp = path.to_path_buf();
        tmp.as_mut_os_string()
            .push(format!(".{pid}.{nanos}.{attempt}.tmp"));
        match OpenOptions::new().write(true).create_new(true).open(&tmp) {
            Ok(f) => {
                file = Some(f);
                break;
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(format!("cannot write config file {tmp:?}: {e}")),
        }
    }
    let mut file = match file {
        Some(f) => f,
        None => {
            return Err(format!(
                "cannot allocate a unique tmp config file for {path:?}"
            ));
        }
    };
    if let Err(e) = file.write_all(text.as_bytes()) {
        let _ = std::fs::remove_file(&tmp);
        return Err(format!("cannot write config file {tmp:?}: {e}"));
    }
    if let Err(e) = file.sync_all() {
        let _ = std::fs::remove_file(&tmp);
        return Err(format!("cannot fsync config file {tmp:?}: {e}"));
    }
    drop(file);
    if let Err(e) = std::fs::rename(&tmp, path) {
        let _ = std::fs::remove_file(&tmp);
        return Err(format!("cannot replace config file {path:?}: {e}"));
    }
    // The rename already landed: a directory-fsync failure leaves
    // the config written but the rename's durability unconfirmed.
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(std::path::Path::new("."));
    std::fs::File::open(parent)
        .and_then(|dir| dir.sync_all())
        .map_err(|e| {
            format!(
                "cannot fsync config directory {parent:?} after replacing {path:?}: {e} (config written, durability of the rename not confirmed)"
            )
        })?;
    Ok(())
}

/// The `freshcrab prioritize` subcommand: store a priority override
/// in the config file (see `upsert_priority_override`) and validate
/// the result, so a malformed edit fails here instead of at the
/// next run. Prints the stored override. Writes only the config
/// file; the queue is untouched.
fn run_prioritize_cli(args: &[std::ffi::OsString]) -> ExitCode {
    let mut config_path = std::path::PathBuf::from("config.yaml");
    let mut positional: Vec<std::ffi::OsString> = Vec::new();
    let mut i = 0;
    while i < args.len() {
        let arg = &args[i];
        if arg == std::ffi::OsStr::new("--config") {
            i += 1;
            match args.get(i) {
                Some(path) => config_path = std::path::PathBuf::from(path),
                None => {
                    eprintln!("--config needs a path");
                    print_prioritize_usage(false);
                    return ExitCode::from(2);
                }
            }
        } else if let Some(value) = config_equals_value(arg) {
            config_path = std::path::PathBuf::from(value);
        } else if arg == std::ffi::OsStr::new("--help") || arg == std::ffi::OsStr::new("-h") {
            print_prioritize_usage(true);
            return ExitCode::from(0);
        } else {
            positional.push(arg.clone());
        }
        i += 1;
    }
    if positional.len() != 2 {
        eprintln!("prioritize needs exactly a handle and a priority");
        print_prioritize_usage(false);
        return ExitCode::from(2);
    }
    // The handle and the priority word are matched as text: a
    // non-UTF8 value is invalid, never silently lossy — the usage
    // error names the value instead of guessing at it.
    let Some(handle) = positional[0].to_str() else {
        eprintln!(
            "invalid handle {:?}: must be UTF-8 with no whitespace",
            positional[0]
        );
        print_prioritize_usage(false);
        return ExitCode::from(2);
    };
    let handle = handle.to_string();
    let priority = match positional[1]
        .to_str()
        .and_then(freshcrab::config::Priority::parse)
    {
        Some(priority) => priority,
        None => {
            eprintln!(
                "invalid priority {:?} (expected security, hotfix, or routine)",
                positional[1]
            );
            print_prioritize_usage(false);
            return ExitCode::from(2);
        }
    };
    if handle.is_empty() || handle.contains(char::is_whitespace) {
        eprintln!("invalid handle {handle:?}: must be non-empty with no whitespace");
        print_prioritize_usage(false);
        return ExitCode::from(2);
    }
    let text = match std::fs::read_to_string(&config_path) {
        Ok(text) => text,
        Err(e) => {
            eprintln!("cannot read config file {config_path:?}: {e}");
            return ExitCode::from(1);
        }
    };
    let updated = freshcrab::config::upsert_priority_override(&text, &handle, priority);
    match freshcrab::config::load_config_text(&updated) {
        Ok(config) => {
            if config.priority_override(&handle) != Some(priority) {
                eprintln!("prioritize would leave {handle} at another priority: refusing to write");
                return ExitCode::from(1);
            }
        }
        Err(e) => {
            eprintln!("prioritize would leave the config invalid: {e}");
            return ExitCode::from(1);
        }
    }
    if let Err(e) = write_file_atomic(&config_path, &updated) {
        eprintln!("cannot write config file {config_path:?}: {e}");
        return ExitCode::from(1);
    }
    println!("{handle}: {}", priority.as_str());
    ExitCode::from(0)
}
/// Print an enforcement report as JSON on stdout. A
/// serialization failure is loud, never a silent empty report.
fn print_enforcement_report(report: &freshcrab::daemon::EnforcementReport) -> ExitCode {
    match serde_json::to_string_pretty(report) {
        Ok(json) => {
            println!("{json}");
            ExitCode::from(0)
        }
        Err(e) => {
            eprintln!("cannot serialize enforcement report: {e}");
            ExitCode::from(1)
        }
    }
}

/// Report a swept-projects resolution failure without printing the
/// error raw: the error can name user input (an invalid --project
/// carries the value), so a static message is printed per case
/// instead, and no username or project value reaches the log.
fn report_resolution_error(e: &str) {
    if e.starts_with("invalid OSC_USERNAME") {
        eprintln!("invalid OSC_USERNAME: expected a valid OBS username");
    } else if e.starts_with("invalid --project") {
        eprintln!("invalid --project: expected a valid OBS project name");
    } else if e == "missing OBS credentials" {
        eprintln!("project hygiene needs OBS credentials (OSC_USERNAME + OSC_PASSWORD)");
    } else if e == freshcrab::hygiene::MAINTAINED_PROJECTS_LOOKUP_FAILED {
        eprintln!(
            "cannot list maintained projects: the OBS membership lookup failed; nothing was swept"
        );
    } else {
        eprintln!("cannot resolve the swept projects");
    }
}

/// The `freshcrab hygiene --enforce` starter: run the daemon's
/// cleanup body on demand over the resolved projects — sweep, plan,
/// partition by grace, notify the newly qualified entries, and
/// enforce the due entries — and print what it did as JSON on
/// stdout. The guards are the daemon path's own: the open-requests
/// guard (deletes never force), the 7-day grace, and
/// delivery-gated notifications. Dry-run is the default: the run
/// sweeps, plans, and lists what it would delete, and executes
/// nothing. `--live` runs it live. The kill switch pauses the run
/// before anything is resolved or read, like the pipeline, and
/// still prints a report (with `ran: false`) so callers always get
/// JSON. Exit code 1 when the sweep or the queue save fails, or
/// when any entry failed to enforce; 0 otherwise.
fn run_hygiene_enforce_cli(
    config_path: String,
    projects: Vec<String>,
    queue_path: String,
    cli_dry_run: Option<bool>,
) -> ExitCode {
    let config = match load_config(&config_path) {
        Ok(config) => config,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(1);
        }
    };
    // The mode resolves like the one-shot path (CLI flag > env
    // var > config) and is logged loudly; `live` adds the daemon's
    // own gate — `report_only` keeps even an explicit `--live`
    // dry, the same way it keeps the daemon dry.
    let env_dry_run = std::env::var("FRESHCRAB_DRY_RUN").ok();
    let dry_run = match resolve_dry_run(cli_dry_run, env_dry_run, config.dry_run) {
        Ok(dry_run) => dry_run,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(1);
        }
    };
    dry_run.log_mode();
    let live = dry_run.live() && !config.report_only;
    if dry_run.live() && config.report_only {
        eprintln!("report_only is on: enforcement stays dry despite --live");
    }
    // The clock is read once, for both the kill-switch report and
    // the run. One clock helper for the whole daemon
    // (`queue::now_unix`): an unreadable clock reports 0, like in
    // the dispatcher and worker paths — the fail-loudly read here
    // was a second decision of the same question, and a pre-epoch
    // clock never happens in practice.
    let now_unix = freshcrab::queue::now_unix();
    if config.kill_switch {
        eprintln!("kill switch is on: hygiene enforcement paused, nothing swept.");
        return print_enforcement_report(&freshcrab::daemon::EnforcementReport::paused(!live));
    }
    // The OBS client carries the credentials the sweeps need (the
    // build results and the request search are authenticated reads);
    // without them the sweeps fail closed. Built the same way as
    // the pipeline's client.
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

    // The resolution lists the authenticated user's maintained
    // projects through the client above, so the client is built
    // before it.
    let projects =
        match freshcrab::hygiene::resolve_hygiene_projects_for_obs(&config, &projects, &obs) {
            Ok(projects) => projects,
            Err(e) => {
                report_resolution_error(&e);
                return ExitCode::from(1);
            }
        };
    eprintln!(
        "hygiene enforcement ({}): sweeping {} project(s): {}",
        if live { "live" } else { "dry run" },
        projects.len(),
        projects.join(", ")
    );
    // The queue store holds the enforcement state: first-seen
    // records and the last-run time. The notifier comes from the
    // environment, like the one-shot path: without a channel the
    // run notifies nothing, records no first-seen, and enforces
    // nothing — the daemon path's fail-closed shape.
    let mut queue = match Queue::open(&queue_path) {
        Ok(queue) => queue,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(1);
        }
    };
    queue.set_notifier(Notifier::from_env());
    let run = freshcrab::daemon::run_cleanup_manual(
        &obs, &mut queue, now_unix, &dry_run, live, &projects,
    );
    let report = freshcrab::daemon::EnforcementReport::from_run(&run, !live);
    if !run.swept {
        // The sweep never ran (OBS outage, auth failure): the
        // report says ran false, and the exit is 1 — a failed
        // sweep must not read as a successful empty run. Nothing
        // was recorded, so there is no save to attempt.
        eprintln!("hygiene sweep failed: no enforcement ran");
        if print_enforcement_report(&report) != ExitCode::from(0) {
            return ExitCode::from(1);
        }
        return ExitCode::from(1);
    }
    // The save persists the first-seen records and the last-run
    // time; on a failed save the records roll back and the timer
    // stays due (see `save_after_cleanup`). The report prints
    // either way: a run that happened but did not persist still
    // belongs in the operator's JSON.
    if !freshcrab::daemon::save_after_cleanup(
        &mut queue,
        &dry_run,
        &run.newly_recorded,
        run.prev_last_run,
    ) {
        eprintln!("cannot save the queue: enforcement state not persisted");
        if print_enforcement_report(&report) != ExitCode::from(0) {
            return ExitCode::from(1);
        }
        return ExitCode::from(1);
    }
    if print_enforcement_report(&report) != ExitCode::from(0) {
        return ExitCode::from(1);
    }
    if report.failures.is_empty() {
        ExitCode::from(0)
    } else {
        ExitCode::from(1)
    }
}

/// The `freshcrab hygiene` subcommand: run both project-hygiene
/// sweeps (issue #22) report-only over the resolved projects and
/// print the findings as JSON on stdout. The kill switch pauses the
/// run before anything is resolved or read, like the pipeline, and
/// still prints an empty report so callers always get JSON.
fn run_hygiene_cli(config_path: String, projects: Vec<String>) -> ExitCode {
    let config = match load_config(&config_path) {
        Ok(config) => config,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(1);
        }
    };
    // The clock is read once, for both the kill-switch report and
    // the run. One clock helper for the whole daemon
    // (`queue::now_unix`): an unreadable clock reports 0, like in
    // the dispatcher and worker paths — the fail-loudly read here
    // was a second decision of the same question, and a pre-epoch
    // clock never happens in practice.
    let now_unix = freshcrab::queue::now_unix();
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

    // The resolution lists the authenticated user's maintained
    // projects through the client above, so the client is built
    // before it.
    let projects =
        match freshcrab::hygiene::resolve_hygiene_projects_for_obs(&config, &projects, &obs) {
            Ok(projects) => projects,
            Err(e) => {
                report_resolution_error(&e);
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
    use super::*;

    fn tmp_files(dir: &std::path::Path) -> Vec<std::path::PathBuf> {
        std::fs::read_dir(dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.path())
            .filter(|p| p.extension().is_some_and(|ext| ext == "tmp"))
            .collect()
    }

    #[test]
    fn write_file_atomic_roundtrip_and_replace() {
        let dir = tempfile::TempDir::new().unwrap();
        let path = dir.path().join("config.yaml");
        let path = path.to_str().unwrap();
        write_file_atomic(std::path::Path::new(path), "kill_switch: true\n").unwrap();
        assert_eq!(
            std::fs::read_to_string(path).unwrap(),
            "kill_switch: true\n"
        );
        write_file_atomic(std::path::Path::new(path), "kill_switch: false\n").unwrap();
        assert_eq!(
            std::fs::read_to_string(path).unwrap(),
            "kill_switch: false\n"
        );
        // No orphan tmp files left behind.
        assert!(tmp_files(dir.path()).is_empty());
    }

    // Non-UTF8 filenames cannot exist on macOS: APFS rejects
    // them with EILSEQ, so the roundtrip only runs where such
    // names exist (Linux CI).
    #[test]
    #[cfg(target_os = "linux")]
    fn write_file_atomic_roundtrip_with_non_utf8_path() {
        use std::os::unix::ffi::OsStrExt;
        let dir = tempfile::TempDir::new().unwrap();
        let path = dir
            .path()
            .join(std::ffi::OsStr::from_bytes(b"config-\xff.yaml"));
        write_file_atomic(&path, "kill_switch: true\n").unwrap();
        assert_eq!(
            std::fs::read_to_string(&path).unwrap(),
            "kill_switch: true\n"
        );
        // No orphan tmp files left behind.
        assert!(tmp_files(dir.path()).is_empty());
    }

    #[test]
    #[cfg(unix)]
    fn write_file_atomic_error_names_non_utf8_path_exactly() {
        // The tmp path is built from the target's exact bytes, so a
        // failure names the path exactly (debug-escaped), never a
        // lossy replacement-character rendering of it.
        use std::os::unix::ffi::OsStrExt;
        let dir = tempfile::TempDir::new().unwrap();
        let path = dir
            .path()
            .join("nope")
            .join(std::ffi::OsStr::from_bytes(b"config-\xff.yaml"));
        let err = write_file_atomic(&path, "kill_switch: true\n").unwrap_err();
        assert!(err.contains(r#"config-\xFF.yaml"#), "error was: {err}");
    }

    #[test]
    #[cfg(unix)]
    fn split_prioritize_args_keeps_non_utf8_config_value() {
        use std::os::unix::ffi::{OsStrExt, OsStringExt};
        let argv = [
            std::ffi::OsStr::from_bytes(b"--config=/tmp/\xff.yaml").to_os_string(),
            std::ffi::OsString::from("prioritize"),
            std::ffi::OsString::from("foo"),
            std::ffi::OsString::from("security"),
        ];
        let (config, rest) = split_prioritize_args(&argv).expect("prioritize found");
        assert_eq!(
            config,
            Some(std::ffi::OsString::from_vec(b"/tmp/\xff.yaml".to_vec()))
        );
        assert_eq!(rest.len(), 2);
        assert_eq!(rest[0].to_str(), Some("foo"));
        assert_eq!(rest[1].to_str(), Some("security"));
    }

    #[test]
    fn write_file_atomic_failure_leaves_no_tmp() {
        let dir = tempfile::TempDir::new().unwrap();
        // The target is a directory: the rename fails, and the tmp
        // file is removed instead of orphaned.
        let subdir = dir.path().join("subdir");
        std::fs::create_dir(&subdir).unwrap();
        let path = subdir.to_str().unwrap();
        assert!(write_file_atomic(std::path::Path::new(path), "kill_switch: true\n").is_err());
        assert!(tmp_files(dir.path()).is_empty());
    }

    #[test]
    fn save_failure_fails_run_only_without_a_successful_final_save() {
        // A successful final save persisted the queue, so the
        // mid-run diagnostic is stale and the run succeeds.
        assert!(!save_failure_fails_run(true, true));
        assert!(!save_failure_fails_run(true, false));
        assert!(!save_failure_fails_run(false, false));
        // A scoped pass takes no final save: the failure stands.
        assert!(save_failure_fails_run(false, true));
    }
}
