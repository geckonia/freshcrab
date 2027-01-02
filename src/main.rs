//! Command-line entry point for the freshcrab watcher and dispatcher.
//!
//! Report-only by default: prints the versioned feed envelope (candidates plus coverage)
//! and files nothing. The config file controls the package set, the
//! exclusions, and the kill switch.
//!
//! When `report_only` is false, the dispatcher runs after the watcher:
//! it picks pending queue entries (security first, within the
//! concurrency limit and the daily SR cap), drives each through the
//! worker, and prints the dispatch report as JSON. Dry-run mode
//! (default true) is global: the watcher polls the collectors and
//! records what it WOULD queue in the shadow preview, the queue
//! evaluates the dedup rules against the preview, and the
//! dispatcher logs the would-do plan and the exact SR payload and
//! files nothing. The
//! effective mode is resolved as CLI flag (`--dry-run` / `--live`) >
//! env var (`FRESHCRAB_DRY_RUN`) > config (`dry_run`) and is logged
//! loudly at startup. All plan output goes to stderr, so stdout stays
//! machine-readable JSON.

use clap::parser::ValueSource;
use clap::{CommandFactory, FromArgMatches};
use freshcrab::cli::Cli;
use freshcrab::config::load_config;
use freshcrab::dry_run::{parse_env_bool, resolve as resolve_dry_run};
use freshcrab::factory::FactoryClient;
use freshcrab::http::UreqClient;
use freshcrab::metrics::Metrics;
use freshcrab::notify::Notifier;
use freshcrab::obs_gateway::{
    GeectlObsGateway, OBS_CREDENTIAL_SOURCES, with_devel_gitea_credentials,
};
use freshcrab::observer::{Observer, TokenSplit};
use freshcrab::queue::{
    CoordinatedError, ExternalEvent, GuardedSave, HEARTBEAT_SAVE_ATTEMPTS,
    HEARTBEAT_SAVE_RETRY_DELAY, HandoffDecision, HandoffProgress, Queue, coordinated_disk_action,
    now_unix, testing_graduation_fingerprint_for,
};
use freshcrab::review_queue::{
    Instance, InstanceScan, PendingGrade, ReviewQueue, VerdictFinding, enumerate_instances,
};
use freshcrab::sources::registry::DownSet;
use freshcrab::testing::resolve as resolve_testing;
use freshcrab::watcher::Watcher;
use geectl::auth::Credentials;
use geectl::error::{ErrorKind, GeectlError};
use geectl::obs_name::valid_obs_name;
use std::process::ExitCode;

/// The `decide` subcommand's args (package, fingerprint, decision,
/// decider, instance, review-event id, snapshot hash), carried
/// from detection — before the hygiene branch moves `cli.command`
/// — to the decide arm below, after the config load and dry-run
/// resolve. The instance keeps omitted distinct from the explicit
/// empty string (the default instance).
/// The `releaser` subcommand's args (config, instance,
/// decision kind, request, reason, superseded-by, project,
/// package, repository, arch, workflow project, staging),
/// carried from detection to the releaser arm after the
/// config load and dry-run resolve.
type ReleaserArgs = (
    Option<String>,
    Option<String>,
    String,
    Option<String>,
    Option<String>,
    Option<String>,
    Option<String>,
    Option<String>,
    Option<String>,
    Option<String>,
    Option<String>,
    Option<String>,
);

type DecideArgs = (
    String,
    String,
    String,
    String,
    Option<String>,
    Option<String>,
    Option<String>,
);

/// The `heartbeat` subcommand's args (target, step, branch
/// project, gate-stamp tree key, gate-stamp source revs,
/// gate-stamp Gitea head, pending filing, instance, watcher
/// backend), carried from detection — before the hygiene
/// branch moves `cli.command` — to the heartbeat arm below,
/// after the config load and dry-run resolve.
type HeartbeatArgs = (
    Option<String>,
    Option<String>,
    Option<String>,
    Option<String>,
    Vec<String>,
    Option<String>,
    bool,
    Option<String>,
    Option<String>,
);

/// The `event` subcommand's args (package, phase, agent, event
/// name, blocker, ask, options, instance, factory version,
/// upstream version), carried from detection — before the hygiene
/// branch moves `cli.command` — to the event arm below, after
/// the config load and dry-run resolve.
type EventArgs = (
    String,
    String,
    String,
    String,
    Option<String>,
    Option<String>,
    Vec<String>,
    Option<String>,
    Option<String>,
    Option<String>,
);

/// The `claim` subcommand's args (package, worker, run,
/// instance), carried the same way.
type ClaimArgs = (String, String, Option<String>, Option<String>);

/// The `record-tokens` subcommand's args (package, step,
/// model, backend, input, output, cache read, cache write),
/// carried the same way. No instance: the ledger attribution is
/// keyed on (package, step, model, backend), so the flag would
/// name nothing.
type RecordTokensArgs = (String, String, String, String, u64, u64, u64, u64);

/// The `forward-check` subcommand's args (package, instance,
/// json), carried from detection — before the hygiene branch
/// moves `cli.command` — to the forward-check arm below, after
/// the config path resolves.
type ForwardCheckArgs = (String, Option<String>, bool, String, bool);

/// The `gate-stamp-identity` subcommand args (project, package,
/// tree, gitea owner, gitea repo, gitea branch, instance),
/// carried the same way: exactly one arm is complete, enforced
/// by the clap groups.
type GateStampIdentityArgs = (
    Option<String>,
    Option<String>,
    Option<String>,
    Option<String>,
    Option<String>,
    Option<String>,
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

/// Refuse a top-level flag that has no effect on this command: print
/// the refusal and return exit code 2 when the flag was passed.
fn refuse_unused(present: bool, flag: &str, command: &str, reason: &str) -> Option<ExitCode> {
    if present {
        eprintln!("--{flag} has no effect on {command}: {reason}");
        return Some(ExitCode::from(2));
    }
    None
}

/// Refuse a top-level flag passed on the command line, by clap
/// `value_source`: the flag name is the clap id (`review_decide`),
/// the message spells it hyphenated (`--review-decide`).
fn refuse_unused_flag(
    matches: &clap::ArgMatches,
    flag: &str,
    command: &str,
    reason: &str,
) -> Option<ExitCode> {
    refuse_unused(
        matches.value_source(flag) == Some(ValueSource::CommandLine),
        &flag.replace('_', "-"),
        command,
        reason,
    )
}

/// Refuse every listed top-level flag that was passed on the command
/// line, in order: the first refused flag wins, like the hand-written
/// blocks this replaces.
fn refuse_unused_flags(
    matches: &clap::ArgMatches,
    command: &str,
    flags: &[(&str, &str)],
) -> Option<ExitCode> {
    for (flag, reason) in flags {
        if let Some(code) = refuse_unused_flag(matches, flag, command, reason) {
            return Some(code);
        }
    }
    None
}

/// The scope flags: they scope the one-shot watcher (and the
/// status view's `--packages`) only. Every other command
/// refuses all three together, through `refuse_scope_flags` —
/// a hand-written list naming only `--packages` silently
/// ignores `--packages-file` / `--maintainer`, which is how
/// the event/claim/record-tokens holes opened.
const SCOPE_FLAGS: &[&str] = &["packages", "packages_file", "maintainer"];

/// Refuse every scope flag passed on the command line, in
/// `SCOPE_FLAGS` order, with one reason for the command.
fn refuse_scope_flags(matches: &clap::ArgMatches, command: &str, reason: &str) -> Option<ExitCode> {
    for flag in SCOPE_FLAGS {
        if let Some(code) = refuse_unused_flag(matches, flag, command, reason) {
            return Some(code);
        }
    }
    None
}

/// The shared unused-flag row for the operator commands
/// (`decide`, `clear-backoff`, `record-verdict`, `heartbeat`,
/// `event`, `claim`, `record-tokens`): each acts on one named
/// item in the queue store (or the budget ledger), files
/// nothing, and records no review decision, so the scope
/// flags, the review ruleset, `--review-decide`, and the
/// testing pair are all refused, in that order. One row shape
/// for every operator command, so a new command cannot forget
/// a flag the others refuse; only the reasons are per-command.
/// `--config`, `--queue`, and `--live` / `--dry-run` are the
/// consumed flags. Commands with a different used set
/// (`daemon`, `status`, `forward-check`, `hygiene`, the bare
/// `--review-decide`) compose their own row from the same
/// helpers.
fn refuse_operator_unused(
    matches: &clap::ArgMatches,
    command: &str,
    scope_reason: &str,
    ruleset_reason: &str,
    review_decide_reason: &str,
    testing_reason: &str,
) -> Option<ExitCode> {
    refuse_scope_flags(matches, command, scope_reason).or_else(|| {
        refuse_unused_flags(
            matches,
            command,
            &[
                ("review_ruleset", ruleset_reason),
                ("review_decide", review_decide_reason),
                ("testing", testing_reason),
                ("no_testing", testing_reason),
            ],
        )
    })
}

/// The unused-flag row for the in-worker live-only commands
/// (`worker-obs`, `worker-egress-proxy`): the daemon broker
/// executes live against the assignment stamped at spawn and
/// the egress forwarder carries live worker traffic, so there
/// is no would-do preview an explicit dry-run selection could
/// select. `--dry-run` is refused, and so is a
/// `FRESHCRAB_DRY_RUN` that selects dry-run (an invalid value
/// fails closed, like the mode resolve); `--live` is the one
/// consumed mode flag: it states the live-only contract and
/// outranks the env var, like the flag > env precedence
/// everywhere else. A bare invocation proceeds: the broker
/// token is the authorization, and the daemon only serves the
/// broker and the egress proxy on the live executor path, so
/// the global dry-run default has nothing to preview here.
/// Every other top-level flag is refused too: the commands
/// read no config, queue store, or ruleset, record no
/// decision, and take no scope or testing mode.
fn refuse_worker_live_unused(
    matches: &clap::ArgMatches,
    cli: &Cli,
    env_dry_run: Option<String>,
    command: &str,
    live_reason: &str,
    config_reason: &str,
    scope_reason: &str,
) -> Option<ExitCode> {
    if let Some(code) = refuse_unused(cli.dry_run, "dry-run", command, live_reason) {
        return Some(code);
    }
    if !cli.live
        && let Some(value) = env_dry_run.filter(|v| !v.trim().is_empty())
    {
        match parse_env_bool(&value) {
            Some(true) => {
                eprintln!(
                    "FRESHCRAB_DRY_RUN selects dry-run, but {live_reason}; pass --live to override the env var"
                );
                return Some(ExitCode::from(2));
            }
            Some(false) => {}
            None => {
                eprintln!(
                    "invalid FRESHCRAB_DRY_RUN value: {value:?} (expected true/false/1/0/yes/no)"
                );
                return Some(ExitCode::from(2));
            }
        }
    }
    let queue_reason = format!("{command} reads no queue store");
    let ruleset_reason = format!("{command} reads no ruleset");
    let review_reason = format!("{command} records no human decision");
    let testing_reason = format!("{command} files nothing itself");
    refuse_unused_flag(matches, "config", command, config_reason)
        .or_else(|| refuse_scope_flags(matches, command, scope_reason))
        .or_else(|| {
            refuse_unused_flags(
                matches,
                command,
                &[
                    ("queue", &queue_reason),
                    ("review_ruleset", &ruleset_reason),
                    ("review_decide", &review_reason),
                    ("testing", &testing_reason),
                    ("no_testing", &testing_reason),
                ],
            )
        })
}

/// Validate one `event` / `claim` / `record-tokens` text field
/// against the board's rules (no control characters, at most
/// `EVENT_TEXT_CAP` characters): a bad field is a usage error
/// (exit 2, like the board). The backend re-validates (it is not
/// CLI-only); this is the exit-code mapping.
fn check_event_text(text: &str, field: &str) -> Result<(), ExitCode> {
    if text.chars().any(|c| c.is_control())
        || text.chars().count() > freshcrab::queue::EVENT_TEXT_CAP
    {
        eprintln!(
            "invalid {field}: over {} characters or control characters",
            freshcrab::queue::EVENT_TEXT_CAP
        );
        return Err(ExitCode::from(2));
    }
    Ok(())
}

/// Validate one `event` / `claim` text field that must carry a
/// value: blank (empty or whitespace-only) is a usage
/// error (exit 2), like a control character or an over-long
/// field. The backend re-validates (it is not CLI-only); this is
/// the exit-code mapping.
fn check_event_text_nonblank(text: &str, field: &str) -> Result<(), ExitCode> {
    if text.trim().is_empty() {
        eprintln!("invalid {field}: must not be blank");
        return Err(ExitCode::from(2));
    }
    check_event_text(text, field)
}

/// Run a review-queue operator action through the coordinated write
/// path: load the queue without the exclusive lock, run the act on
/// the review view, and save only when the file has not moved under
/// the load — reloading and re-applying the act when it has. The
/// daemon holds the exclusive queue lock across cycles, so an
/// exclusive open here would fail while the daemon runs; the
/// coordinated save is the write path these actions share with
/// the heartbeat (see `guarded_save_retry`), with the same
/// attempt bound and backoff. The act runs once per
/// attempt, so it must be re-runnable: a grade value is cloned per
/// attempt, never moved in. The view borrows the store, so it lives
/// only inside one attempt: a Changed save drops it with its
/// unlanded mutation and the next attempt rebuilds it over a
/// freshly reloaded store. The view's notifier is the store's, so
/// a successful save flushes what the act recorded and a refused
/// save discards the pending notifications — the same rule
/// `save_and_flush` applies. The act returns its value and whether
/// it changed the store, so a read-only act never writes. Any store
/// failure (open, act, save) exits 1 — the operator-action
/// contract: exit 2 is reserved for usage errors, so a store
/// error never exits 2.
fn run_review_queue_action<F, T>(
    queue_path: &str,
    dry_run: &freshcrab::dry_run::DryRun,
    mut act: F,
) -> Result<T, ExitCode>
where
    F: FnMut(&mut ReviewQueue) -> Result<(T, bool), freshcrab::review_queue::ReviewQueueError>,
{
    // The view borrows the store, so it lives only inside one
    // attempt: a Changed save drops it with its unlanded mutation
    // and the next attempt rebuilds it over a freshly reloaded
    // store. The store carries no notifier on this path, as before.
    match coordinated_disk_action(queue_path, dry_run, Notifier::disabled(), |store| {
        let mut queue = ReviewQueue::new(store);
        let result = act(&mut queue)?;
        queue.write_back();
        Ok::<(T, bool), freshcrab::review_queue::ReviewQueueError>(result)
    }) {
        Ok((value, _, _)) => Ok(value),
        Err(CoordinatedError::Act(e)) => {
            eprintln!("{e}");
            Err(ExitCode::from(1))
        }
        Err(CoordinatedError::Store(e)) => {
            eprintln!("{e}");
            Err(ExitCode::from(1))
        }
        Err(CoordinatedError::ChangedExhausted) => {
            eprintln!("queue {queue_path}: changed concurrently, retries exhausted");
            Err(ExitCode::from(1))
        }
    }
}

/// Run a review-record operator action: act on the review queue
/// through the coordinated write path, save, and report. The act
/// returns true when it matched a record, false for no record. Any
/// store failure (open, act, save) exits 1 — the operator-action
/// contract: exit 2 is reserved for usage errors, so a store
/// error never exits 2.
fn run_review_record_action<F>(
    queue_path: &str,
    dry_run: &freshcrab::dry_run::DryRun,
    instance: &str,
    reference: &str,
    would_message: &str,
    did_message: &str,
    mut act: F,
) -> ExitCode
where
    F: FnMut(&mut ReviewQueue) -> Result<bool, freshcrab::review_queue::ReviewQueueError>,
{
    match run_review_queue_action(queue_path, dry_run, |queue| {
        act(queue).map(|matched| (matched, matched))
    }) {
        Ok(true) => {
            if dry_run.enabled() {
                eprintln!("{would_message}");
            } else {
                eprintln!("{did_message}");
            }
            ExitCode::from(0)
        }
        Ok(false) => {
            eprintln!("no review record for {reference} on {instance}");
            ExitCode::from(1)
        }
        Err(code) => code,
    }
}

/// Run an update-queue operator action through the coordinated write
/// path: load the queue without the exclusive lock, run the act, and
/// save only when the file has not moved under the load — reloading
/// and re-applying the act when it has. The daemon holds the
/// exclusive queue lock across cycles, so an exclusive open
/// here would fail while the daemon runs; the coordinated
/// save is the write path these actions share with the heartbeat
/// (see `guarded_save_retry`), with the same attempt bound and
/// backoff. The act runs once per attempt, so it must be re-runnable:
/// a decision value is cloned per attempt, never moved in. The
/// notifier is attached before the act runs, so an escalation records
/// its notification; a successful save flushes what the act recorded,
/// and a refused save discards the pending notifications, so a retry
/// never re-records state that never landed — the same rule
/// `save_and_flush` applies. The act returns its value and whether
/// it changed the store, so a read-only act never writes. Any store
/// failure (open, act, save) exits 1 — the operator-action
/// contract: exit 2 is reserved for usage errors, so a store
/// error never exits 2.
fn run_queue_action<F, T>(
    queue_path: &str,
    dry_run: &freshcrab::dry_run::DryRun,
    notifier: Notifier,
    act: F,
) -> Result<T, ExitCode>
where
    F: FnMut(&mut Queue) -> Result<(T, bool), freshcrab::queue::QueueError>,
{
    match coordinated_disk_action(queue_path, dry_run, notifier, act) {
        Ok((value, _, _)) => Ok(value),
        Err(CoordinatedError::Act(e) | CoordinatedError::Store(e)) => {
            eprintln!("{e}");
            Err(ExitCode::from(1))
        }
        Err(CoordinatedError::ChangedExhausted) => {
            eprintln!("queue {queue_path}: changed concurrently, retries exhausted");
            Err(ExitCode::from(1))
        }
    }
}

/// Run one `worker-obs` operation through the daemon broker
/// and print the result as JSON. A refusal or a missing broker
/// exits non-zero with the reason on stderr.
fn run_worker_obs(op: &freshcrab::cli::WorkerObsOp) -> ExitCode {
    use freshcrab::cli::WorkerObsOp;
    use freshcrab::worker_broker::{BrokerOp, ScopeProject};
    let project = |role: &str| match role {
        "devel" => ScopeProject::Devel,
        "release" => ScopeProject::Release,
        _ => ScopeProject::Branch,
    };
    let broker_op = match op {
        WorkerObsOp::Branch => BrokerOp::Branch,
        WorkerObsOp::MaintenanceBranch => BrokerOp::MaintenanceBranch,
        WorkerObsOp::PrjconfShow => BrokerOp::PrjconfShow,
        WorkerObsOp::PrjconfSet { from_file } => match std::fs::read_to_string(from_file) {
            Ok(config) => BrokerOp::PrjconfSet { config },
            Err(e) => {
                eprintln!("worker-obs prjconf-set: cannot read {from_file}: {e}");
                return ExitCode::from(1);
            }
        },
        WorkerObsOp::Checkout => BrokerOp::Checkout,
        WorkerObsOp::Commit { message } => BrokerOp::Commit {
            message: message.clone(),
        },
        WorkerObsOp::BuildDisplay { revision } => BrokerOp::BuildDisplay {
            revision: revision.clone(),
        },
        WorkerObsOp::BuildLog {
            repository,
            arch,
            flavor,
        } => BrokerOp::BuildLog {
            repository: repository.clone(),
            arch: arch.clone(),
            flavor: flavor.clone(),
        },
        WorkerObsOp::Rebuild { repository, arch } => BrokerOp::Rebuild {
            repository: repository.clone(),
            arch: arch.clone(),
        },
        WorkerObsOp::DownloadRpms { repository, arch } => BrokerOp::DownloadRpms {
            repository: repository.clone(),
            arch: arch.clone(),
        },
        WorkerObsOp::ListRepositories { project: role } => BrokerOp::ListRepositories {
            project: project(role),
        },
        WorkerObsOp::EnsureSpecifiedRepository => BrokerOp::EnsureSpecifiedRepository,
        WorkerObsOp::SourceFiles { project: role } => BrokerOp::SourceFiles {
            project: project(role),
        },
        WorkerObsOp::GateStampIdentity { tree } => {
            BrokerOp::GateStampIdentity { tree: tree.clone() }
        }
    };
    match freshcrab::worker_broker::call(&broker_op) {
        Ok(result) => {
            println!(
                "{}",
                serde_json::to_string_pretty(&result).unwrap_or_else(|_| "null".to_string())
            );
            // The stamp identity capture mirrors the leaf:
            // the document prints either way, and an unproven
            // identity (a non-null reason) exits 3 so the
            // worker escalates instead of carrying it.
            if matches!(op, WorkerObsOp::GateStampIdentity { .. })
                && result.get("reason").is_some_and(|reason| !reason.is_null())
            {
                return ExitCode::from(3);
            }
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("worker-obs {}: {error}", broker_op.name());
            ExitCode::from(1)
        }
    }
}

/// Run the in-container egress forwarder and its child
/// command, returning the child's exit code. The broker token
/// comes from the environment the spawner materialized; a
/// missing token or a malformed listen address fails closed
/// before the child starts, never as an unauthenticated or
/// unproxied run.
fn run_worker_egress_proxy(socket: &str, listen: &str, command: &[String]) -> ExitCode {
    let listen: std::net::SocketAddr = match listen.parse() {
        Ok(listen) => listen,
        Err(e) => {
            eprintln!("worker-egress-proxy: invalid --listen {listen:?}: {e}");
            return ExitCode::from(2);
        }
    };
    let token = match std::env::var(freshcrab::worker_broker::BROKER_TOKEN_ENV) {
        Ok(token) if !token.trim().is_empty() => token,
        _ => {
            eprintln!(
                "worker-egress-proxy: {} is not set: the scoped broker credential is missing",
                freshcrab::worker_broker::BROKER_TOKEN_ENV
            );
            return ExitCode::from(1);
        }
    };
    match freshcrab::worker_egress::run_forwarder(
        std::path::Path::new(socket),
        listen,
        &token,
        command,
    ) {
        Ok(code) => ExitCode::from(u8::try_from(code).unwrap_or(1)),
        Err(error) => {
            eprintln!("worker-egress-proxy: {error}");
            ExitCode::from(1)
        }
    }
}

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
    // The worker-obs subcommand runs inside the worker
    // container: it needs no config or queue — the daemon
    // broker token in the environment authorizes the one
    // operation against the stamped assignment. It is
    // live-only, so the unused-flag row refuses an explicit
    // dry-run selection (flag or env) and every other
    // top-level flag it does not consume, before the broker
    // is contacted; `--live` is consumed.
    if let Some(freshcrab::cli::Commands::WorkerObs { op }) = &cli.command {
        if let Some(code) = refuse_worker_live_unused(
            &matches,
            &cli,
            std::env::var("FRESHCRAB_DRY_RUN").ok(),
            "worker-obs",
            "worker-obs is live-only: the daemon broker executes the operation live against the stamped assignment, with no would-do preview",
            "worker-obs reads no freshcrab config; the broker token authorizes the operation",
            "the operation is scoped by the stamped assignment",
        ) {
            return code;
        }
        return run_worker_obs(op);
    }
    // The worker-egress-proxy subcommand runs inside the
    // worker container as the agent command's wrapper: it
    // needs no config or queue — the broker token in the
    // environment authorizes egress through the daemon proxy.
    // Live-only like worker-obs, with the same unused-flag
    // row; `--live` is consumed.
    if let Some(freshcrab::cli::Commands::WorkerEgressProxy {
        socket,
        listen,
        command,
    }) = &cli.command
    {
        if let Some(code) = refuse_worker_live_unused(
            &matches,
            &cli,
            std::env::var("FRESHCRAB_DRY_RUN").ok(),
            "worker-egress-proxy",
            "worker-egress-proxy is live-only: the forwarder carries live worker egress to the daemon proxy, with no would-do preview",
            "worker-egress-proxy reads no freshcrab config; the broker token authorizes egress",
            "egress is scoped by the stamped allowlist",
        ) {
            return code;
        }
        return run_worker_egress_proxy(socket, listen, command);
    }
    // The daemon subcommand is detected before the hygiene branch
    // (which moves `cli.command`): the daemon shares the one-shot
    // setup below (config load, dry-run resolve, clients), so only
    // its --config is kept here. The scope flags (`--packages`,
    // `--packages-file`, `--maintainer`) scope the one-shot
    // watcher only — the daemon polls the broad default from the
    // config — and `--review-decide` records a decision with the
    // one-shot path, never inside the loop; all are refused, like
    // hygiene's unused flags. `--queue` and `--review-ruleset` are
    // consumed (the queue store and the pipeline's ruleset), and
    // `--live` / `--dry-run` set the mode like the one-shot path.
    let mut daemon_config: Option<Option<String>> = None;
    if let Some(freshcrab::cli::Commands::Daemon { config }) = &cli.command {
        if let Some(code) = refuse_scope_flags(
            &matches,
            "daemon",
            "the daemon polls the broad default from the config",
        )
        .or_else(|| {
            refuse_unused_flag(
                &matches,
                "review_decide",
                "daemon",
                "record decisions with the one-shot path",
            )
        }) {
            return code;
        }
        daemon_config = Some(config.clone());
    }
    // The decide subcommand is detected before the hygiene branch
    // (which moves `cli.command`): it records a human decision on
    // an escalated update-queue item, like `--review-decide`
    // records one on a review item. The scope flags and
    // `--review-ruleset` do not apply to it, and
    // `--review-decide` with it is refused (the two decision
    // paths record on different queues; running only the
    // review decision would silently drop the `decide`);
    // `--queue` names the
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
        instance,
        review_event_id,
        snapshot_hash,
    }) = &cli.command
    {
        if let Some(code) = refuse_operator_unused(
            &matches,
            "decide",
            "the decision answers one package",
            "the decision lands in the queue store",
            "record one decision per run",
            "the decision files nothing",
        ) {
            return code;
        }
        decide_args = Some((
            package.clone(),
            fingerprint.clone(),
            decision.clone(),
            decided_by.clone(),
            instance.clone(),
            review_event_id.clone(),
            snapshot_hash.clone(),
        ));
    }
    // The status subcommand is detected before the hygiene branch
    // (which moves `cli.command`): status is live and read-only, so
    // `--live` changes nothing. The ruleset is loaded for the
    // verdict only (an unloadable ruleset degrades it: review
    // classification is dead), never classified against. The queue
    // store is read, but only for the store-read sections (the
    // top-level `--queue` names it): those sections are labelled
    // store-read, beside the live view.
    // `--testing` / `--no-testing` change nothing either: the view
    // files nothing. `--packages` scopes the view to those packages.
    // The status --config wins over the top-level one, like
    // hygiene and daemon: the caps section reads the named
    // config, so a custom deployment sees its own caps instead
    // of the defaults.
    let mut status_config: Option<(usize, String, bool, bool)> = None;
    if let Some(freshcrab::cli::Commands::Status {
        limit,
        config,
        json,
        in_flight,
    }) = &cli.command
    {
        if let Some(code) = refuse_unused(cli.live, "live", "status", "the view is read-only") {
            return code;
        }
        if let Some(code) = refuse_unused_flags(
            &matches,
            "status",
            &[
                (
                    "dry_run",
                    "status reads the shadow when FRESHCRAB_DRY_RUN or config dry_run selects it; the flag does not select a namespace",
                ),
                ("review_decide", "record decisions with the one-shot path"),
                ("testing", "the view is read-only"),
                ("no_testing", "the view is read-only"),
                ("packages_file", "the view scopes with --packages"),
                ("maintainer", "the view scopes with --packages"),
            ],
        ) {
            return code;
        }
        // --limit caps the live view only: it is refused with
        // --json / --in-flight, which render the store-read doc.
        if (*json || *in_flight)
            && matches
                .subcommand_matches("status")
                .is_some_and(|m| m.value_source("limit") == Some(ValueSource::CommandLine))
        {
            eprintln!(
                "--limit has no effect on status --json / --in-flight: the live view is not rendered"
            );
            return ExitCode::from(2);
        }
        // --packages scopes the --json view only: the --in-flight
        // answer is global, so a --packages filter would be
        // silently ignored — refuse it instead of answering globally.
        if *in_flight && matches.value_source("packages") == Some(ValueSource::CommandLine) {
            eprintln!(
                "--packages has no effect on status --in-flight: the answer is global, not per-package"
            );
            return ExitCode::from(2);
        }
        status_config = Some((
            *limit,
            config.clone().unwrap_or_else(|| cli.config.clone()),
            *json,
            *in_flight,
        ));
    }
    // The forward-check subcommand is detected before the
    // hygiene branch (which moves `cli.command`): it is live and
    // read-only, like status, so `--live` changes nothing and it
    // reads no freshcrab config, no queue store, and no ruleset —
    // the instance comes from geectl's enumeration and the
    // credentials from the environment. The args are carried to
    // the forward-check arm below (before the config load).
    let mut forward_check_args: Option<ForwardCheckArgs> = None;
    if let Some(freshcrab::cli::Commands::ForwardCheck {
        package,
        instance,
        json,
    }) = &cli.command
    {
        if let Some(code) =
            refuse_unused(cli.live, "live", "forward-check", "the check is read-only")
        {
            return code;
        }
        if let Some(code) =
            refuse_scope_flags(&matches, "forward-check", "the check answers one package").or_else(
                || {
                    refuse_unused_flags(
                        &matches,
                        "forward-check",
                        &[
                            ("queue", "the check reads no queue store"),
                            ("review_ruleset", "the check reads no ruleset"),
                            ("review_decide", "the check records no human decision"),
                            ("dry_run", "the check is read-only"),
                            ("testing", "the check files nothing"),
                            ("no_testing", "the check files nothing"),
                        ],
                    )
                },
            )
        {
            return code;
        }
        forward_check_args = Some((
            package.clone(),
            instance.clone(),
            *json,
            cli.config.clone(),
            matches.value_source("config") == Some(clap::parser::ValueSource::CommandLine),
        ));
    }
    // The gate-stamp-identity leaf is detected the same way: live
    // and read-only, it reads no freshcrab config, no queue
    // store, and no ruleset — the worker runs it at stamp time
    // and at the freeze to capture the checked identity typed,
    // instead of bracket-reading listings by hand.
    let mut gate_stamp_identity_args: Option<GateStampIdentityArgs> = None;
    if let Some(freshcrab::cli::Commands::GateStampIdentity {
        project,
        package,
        tree,
        gitea_owner,
        gitea_repo,
        gitea_branch,
        instance,
    }) = &cli.command
    {
        if let Some(code) = refuse_unused(
            cli.live,
            "live",
            "gate-stamp-identity",
            "the capture is read-only",
        ) {
            return code;
        }
        if let Some(code) = refuse_unused_flag(
            &matches,
            "config",
            "gate-stamp-identity",
            "gate-stamp-identity reads no freshcrab config",
        )
        .or_else(|| {
            refuse_scope_flags(
                &matches,
                "gate-stamp-identity",
                "the capture answers one package",
            )
        })
        .or_else(|| {
            refuse_unused_flags(
                &matches,
                "gate-stamp-identity",
                &[
                    ("queue", "the capture reads no queue store"),
                    ("review_ruleset", "the capture reads no ruleset"),
                    ("review_decide", "the capture records no human decision"),
                    ("dry_run", "the capture is read-only"),
                    ("testing", "the capture files nothing"),
                    ("no_testing", "the capture files nothing"),
                ],
            )
        }) {
            return code;
        }
        gate_stamp_identity_args = Some((
            project.clone(),
            package.clone(),
            tree.clone(),
            gitea_owner.clone(),
            gitea_repo.clone(),
            gitea_branch.clone(),
            instance.clone(),
        ));
    }
    // The clear-backoff subcommand is detected before the hygiene
    // branch (which moves `cli.command`): it is an operator action
    // on the queue store, like --review-decide below, so only its
    // --package is kept here and the run happens after the dry-run
    // mode resolves.
    let mut clear_backoff_package: Option<String> = None;
    if let Some(freshcrab::cli::Commands::ClearBackoff { package }) = &cli.command {
        if let Some(code) = refuse_operator_unused(
            &matches,
            "clear-backoff",
            "name the package with --package",
            "the command reads no ruleset",
            "the command records no decision",
            "the command files nothing",
        ) {
            return code;
        }
        clear_backoff_package = Some(package.clone());
    }
    // The releaser subcommand is detected before the hygiene
    // branch (which moves `cli.command`): it runs one typed
    // release decision through its gates and records the
    // outcome in the audit trail beside the queue store.
    // `--queue` names that store and `--live` / `--dry-run`
    // set the global boundary like the one-shot path; scope,
    // ruleset, review-decide, and testing flags do not apply.
    let mut releaser_args: Option<ReleaserArgs> = None;
    if let Some(freshcrab::cli::Commands::Releaser {
        config,
        instance,
        decision,
        request,
        reason,
        superseded_by,
        project,
        package,
        repository,
        arch,
        workflow_project,
        staging,
    }) = &cli.command
    {
        if let Some(code) = refuse_operator_unused(
            &matches,
            "releaser",
            "the decision answers one request or package",
            "the decision reads no ruleset",
            "the decision records in the releaser audit trail",
            "the decision files nothing",
        ) {
            return code;
        }
        releaser_args = Some((
            config.clone(),
            instance.clone(),
            decision.clone(),
            request.clone(),
            reason.clone(),
            superseded_by.clone(),
            project.clone(),
            package.clone(),
            repository.clone(),
            arch.clone(),
            workflow_project.clone(),
            staging.clone(),
        ));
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
        if let Some(code) = refuse_operator_unused(
            &matches,
            "record-verdict",
            "the grade answers one record",
            "the grade stages on the queue store",
            "record one verdict per run",
            "the grade files nothing",
        ) {
            return code;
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
        gate_stamp_source_revs,
        gate_stamp_gitea_head_sha,
        pending_filing,
        instance,
        watcher,
    }) = &cli.command
    {
        if let Some(code) = refuse_operator_unused(
            &matches,
            "heartbeat",
            "the report answers one target",
            "the report lands in the queue store",
            "record one report per run",
            "the report files nothing",
        ) {
            return code;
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
        // A watcher liveness report names a backend, never a
        // queue item — Clap enforces the contract (the allowed
        // values, either a target or --watcher, no per-item
        // flag with --watcher), so nothing is re-checked here.
        heartbeat_args = Some((
            target.clone(),
            step.clone(),
            branch_project.clone(),
            gate_stamp_tree.clone(),
            gate_stamp_source_revs.clone(),
            gate_stamp_gitea_head_sha.clone(),
            *pending_filing,
            instance.clone(),
            watcher.clone(),
        ));
    }
    // The event subcommand is detected before the hygiene branch
    // (which moves `cli.command`): it records a board event on a
    // queue entry, like heartbeat reports progress, so only its
    // args are kept here and the run happens after the dry-run
    // mode resolves. Input validation runs here: a bad event is a
    // usage error (exit 2, like the board), not a store error —
    // the backend re-validates (it is not CLI-only).
    let mut event_args: Option<EventArgs> = None;
    if let Some(freshcrab::cli::Commands::Event {
        package,
        to,
        agent,
        event,
        blocker,
        ask,
        options,
        instance,
        factory_version,
        upstream_version,
    }) = &cli.command
    {
        if let Some(code) = refuse_operator_unused(
            &matches,
            "event",
            "the event names one package",
            "the event lands in the queue store",
            "record one event per run",
            "the event files nothing",
        ) {
            return code;
        }
        if !freshcrab::queue::BOARD_PHASES.contains(&to.as_str()) {
            eprintln!(
                "--to {to:?} is not a known board phase; the writable phases are {}",
                freshcrab::queue::BOARD_WRITABLE_PHASES.join(", ")
            );
            return ExitCode::from(2);
        }
        if !freshcrab::queue::BOARD_WRITABLE_PHASES.contains(&to.as_str()) {
            eprintln!(
                "--to {to:?} is not writable by an event: the {to} phase is recorded by the submitter / forward path, not by an external event"
            );
            return ExitCode::from(2);
        }
        if !valid_obs_name(package) {
            eprintln!("invalid package name: {package:?}");
            return ExitCode::from(2);
        }
        if let Err(code) = check_event_text_nonblank(agent, "agent") {
            return code;
        }
        if let Err(code) = check_event_text(event, "event") {
            return code;
        }
        if let Some(blocker) = blocker
            && let Err(code) = check_event_text(blocker, "blocker")
        {
            return code;
        }
        if let Some(ask) = ask
            && let Err(code) = check_event_text_nonblank(ask, "ask")
        {
            return code;
        }
        if options.len() > freshcrab::queue::EVENT_OPTIONS_CAP {
            eprintln!(
                "--options takes at most {} options",
                freshcrab::queue::EVENT_OPTIONS_CAP
            );
            return ExitCode::from(2);
        }
        for option in options {
            if let Err(code) = check_event_text_nonblank(option, "option") {
                return code;
            }
        }
        if let Some(version) = factory_version
            && let Err(code) = check_event_text(version, "factory-version")
        {
            return code;
        }
        if let Some(version) = upstream_version
            && let Err(code) = check_event_text(version, "upstream-version")
        {
            return code;
        }
        if ask.is_some() && to != "waiting-user" {
            eprintln!("--ask is only valid with --to waiting-user");
            return ExitCode::from(2);
        }
        if !options.is_empty() && ask.is_none() {
            eprintln!("--options needs --ask");
            return ExitCode::from(2);
        }
        if (factory_version.is_some() || upstream_version.is_some()) && to != "queued" {
            eprintln!("--factory-version / --upstream-version are only valid with --to queued");
            return ExitCode::from(2);
        }
        event_args = Some((
            package.clone(),
            to.clone(),
            agent.clone(),
            event.clone(),
            blocker.clone(),
            ask.clone(),
            options.clone(),
            instance.clone(),
            factory_version.clone(),
            upstream_version.clone(),
        ));
    }
    // The claim subcommand is detected the same way: it takes
    // the assignment lock for an external worker, so only its
    // args are kept here and the run happens after the dry-run
    // mode resolves.
    let mut claim_args: Option<ClaimArgs> = None;
    if let Some(freshcrab::cli::Commands::Claim {
        package,
        worker,
        run,
        instance,
    }) = &cli.command
    {
        if let Some(code) = refuse_operator_unused(
            &matches,
            "claim",
            "the claim names one package",
            "the claim lands in the queue store",
            "record one claim per run",
            "the claim files nothing",
        ) {
            return code;
        }
        if !valid_obs_name(package) {
            eprintln!("invalid package name: {package:?}");
            return ExitCode::from(2);
        }
        if let Err(code) = check_event_text_nonblank(worker, "worker") {
            return code;
        }
        if let Some(run) = run
            && let Err(code) = check_event_text(run, "run")
        {
            return code;
        }
        claim_args = Some((
            package.clone(),
            worker.clone(),
            run.clone(),
            instance.clone(),
        ));
    }
    // The record-tokens subcommand is detected the same way: it
    // records metered tokens from an external watcher, so only
    // its args are kept here and the run happens after the
    // dry-run mode resolves.
    let mut record_tokens_args: Option<RecordTokensArgs> = None;
    if let Some(freshcrab::cli::Commands::RecordTokens {
        package,
        step,
        model,
        backend,
        input,
        output,
        cache_read,
        cache_write,
    }) = &cli.command
    {
        if let Some(code) = refuse_operator_unused(
            &matches,
            "record-tokens",
            "the record names one package",
            "the record lands in the budget ledger",
            "record one report per run",
            "the record files nothing",
        ) {
            return code;
        }
        if !valid_obs_name(package) {
            eprintln!("invalid package name: {package:?}");
            return ExitCode::from(2);
        }
        if let Err(code) = check_event_text(step, "step") {
            return code;
        }
        if let Err(code) = check_event_text(model, "model") {
            return code;
        }
        if let Err(code) = check_event_text(backend, "backend") {
            return code;
        }
        record_tokens_args = Some((
            package.clone(),
            step.clone(),
            model.clone(),
            backend.clone(),
            *input,
            *output,
            *cache_read,
            *cache_write,
        ));
    }
    // A bare `--review-decide` (no subcommand) records one
    // decision on one record: the scope flags, the review
    // ruleset, and the testing pair have no effect on it and
    // are refused here, before the config load, like every
    // subcommand's row. With a subcommand, that subcommand's
    // row refuses `--review-decide` itself, so this row is
    // only the bare path's.
    if cli.command.is_none()
        && cli.review_decide.is_some()
        && let Some(code) = refuse_scope_flags(
            &matches,
            "--review-decide",
            "the decision answers one record",
        )
        .or_else(|| {
            refuse_unused_flags(
                &matches,
                "--review-decide",
                &[
                    ("review_ruleset", "the decision lands in the queue store"),
                    ("testing", "the decision files nothing"),
                    ("no_testing", "the decision files nothing"),
                ],
            )
        })
    {
        return code;
    }
    if let Some(freshcrab::cli::Commands::Hygiene {
        config,
        project,
        rebuild_plan,
        rebuild_trigger,
        rebuild_state,
        enforce,
    }) = cli.command
    {
        // A `--config` before `hygiene` is the top-level one: it
        // reaches the subcommand when the subcommand has none of its
        // own. Without `--enforce` or `--rebuild-trigger` the
        // sweeps are report-only by nature, so the top-level
        // `--dry-run` and `--live` flags parse before the
        // subcommand and are refused. With `--enforce` the run is
        // the daemon's enforcement body on demand: `--live`
        // selects live enforcement (dry-run is the default), and
        // `--queue` names the queue store the run reads and writes
        // (first-seen records, last-run time). With
        // `--rebuild-trigger`, `--live` selects live triggering
        // (dry-run is the default) and `--rebuild-state` names
        // the observation store.
        // Every other top-level flag hygiene does not consume is
        // refused: silently dropping one would mislead — a
        // `--review-decide` the user thought was recorded, or a
        // `--queue` pointing at state the report-only sweeps never
        // read. The check is presence-based, so a default change
        // cannot drift it.
        // The refusal order is pinned, and the first refused
        // flag wins: the checks run from one
        // ordered list, not three statements that can drift
        // apart.
        let refusals: [(&str, &str, bool); 10] = [
            (
                "live",
                "the sweeps are report-only without --enforce or --rebuild-trigger",
                cli.live && !enforce && !rebuild_trigger,
            ),
            (
                "dry-run",
                "the sweeps are report-only without --enforce or --rebuild-trigger",
                cli.dry_run && !enforce && !rebuild_trigger,
            ),
            (
                "packages",
                "the sweeps read their projects from the config",
                matches.value_source("packages") == Some(ValueSource::CommandLine),
            ),
            (
                "packages-file",
                "the sweeps read their projects from the config",
                matches.value_source("packages_file") == Some(ValueSource::CommandLine),
            ),
            (
                "maintainer",
                "the sweeps read their projects from the config",
                matches.value_source("maintainer") == Some(ValueSource::CommandLine),
            ),
            (
                "queue",
                "the report-only sweeps keep no queue state",
                matches.value_source("queue") == Some(ValueSource::CommandLine) && !enforce,
            ),
            (
                "review-ruleset",
                "the sweeps take no review ruleset",
                matches.value_source("review_ruleset") == Some(ValueSource::CommandLine),
            ),
            (
                "review-decide",
                "the sweeps record no human decision",
                matches.value_source("review_decide") == Some(ValueSource::CommandLine),
            ),
            (
                "testing",
                "the sweeps file nothing",
                matches.value_source("testing") == Some(ValueSource::CommandLine),
            ),
            (
                "no-testing",
                "the sweeps file nothing",
                matches.value_source("no_testing") == Some(ValueSource::CommandLine),
            ),
        ];
        for (flag, reason, present) in refusals {
            if let Some(code) = refuse_unused(present, flag, "hygiene", reason) {
                return code;
            }
        }
        let config_path = config.unwrap_or(cli.config);
        if rebuild_plan && enforce {
            eprintln!(
                "hygiene --rebuild-plan is a dry-run planner and cannot combine with --enforce"
            );
            return ExitCode::from(1);
        }
        if rebuild_trigger && enforce {
            eprintln!("hygiene --rebuild-trigger cannot combine with --enforce");
            return ExitCode::from(1);
        }
        if rebuild_trigger && rebuild_plan {
            eprintln!(
                "hygiene --rebuild-trigger already plans; it cannot combine with --rebuild-plan"
            );
            return ExitCode::from(1);
        }
        if rebuild_trigger && rebuild_state.is_none() {
            eprintln!(
                "hygiene --rebuild-trigger requires --rebuild-state <path> to record stale-leaf sightings"
            );
            return ExitCode::from(1);
        }
        if !rebuild_trigger && rebuild_state.is_some() {
            eprintln!("hygiene --rebuild-state is only used with --rebuild-trigger");
            return ExitCode::from(1);
        }
        if rebuild_plan {
            return run_hygiene_rebuild_plan_cli(config_path, project);
        }
        if rebuild_trigger {
            // The dry-run mode resolves like the one-shot path:
            // CLI flag > env var > config, dry-run by default.
            let cli_dry_run = if cli.dry_run {
                Some(true)
            } else if cli.live {
                Some(false)
            } else {
                None
            };
            return run_hygiene_rebuild_trigger_cli(
                config_path,
                project,
                rebuild_state.expect("checked above"),
                cli_dry_run,
            );
        }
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
        .or_else(|| releaser_args.as_ref().and_then(|args| args.0.clone()))
        .unwrap_or(cli.config);
    let mut packages = cli.packages;
    let packages_file = cli.packages_file;
    let maintainer = cli.maintainer;
    let queue_path = cli.queue;
    let review_ruleset_explicit =
        matches.value_source("review_ruleset") == Some(ValueSource::CommandLine);
    let cli_review_ruleset = cli.review_ruleset.clone();
    let review_ruleset_path = freshcrab::review_queue::resolve_review_ruleset_path(
        &cli.review_ruleset,
        review_ruleset_explicit,
        &config_path,
    );
    let cli_dry_run = if cli.dry_run {
        Some(true)
    } else if cli.live {
        Some(false)
    } else {
        None
    };

    if let Some((limit, status_config_path, json, in_flight)) = status_config {
        let status_ruleset_path = freshcrab::review_queue::resolve_review_ruleset_path(
            &cli.review_ruleset,
            review_ruleset_explicit,
            &status_config_path,
        );
        // The store-read answers (--json, --in-flight) run before
        // the live view: they read the store, the config, and the
        // ledger once, with no forge scan — and --in-flight exits
        // 1 while work is live, so a restart timer waits.
        if in_flight {
            return match freshcrab::status::run_status_in_flight(
                &queue_path,
                &status_config_path,
                &status_ruleset_path,
                json,
            ) {
                Ok((text, busy)) => {
                    print!("{text}");
                    ExitCode::from(u8::from(busy))
                }
                Err(e) => {
                    eprintln!("{e}");
                    ExitCode::from(1)
                }
            };
        }
        if json {
            if let Err(e) = check_packages(&packages) {
                eprintln!("{e}");
                return ExitCode::from(1);
            }
            return match freshcrab::status::run_status_json(
                packages.as_deref(),
                &queue_path,
                &status_config_path,
                &status_ruleset_path,
            ) {
                Ok((text, verdict)) => {
                    println!("{text}");
                    // A degraded document still prints in full,
                    // but exits 1: a script must not read a
                    // missing store or a defaults fallback as a
                    // clean, idle system.
                    ExitCode::from(u8::from(verdict.degraded()))
                }
                Err(e) => {
                    eprintln!("{e}");
                    ExitCode::from(1)
                }
            };
        }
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
        let stdout = std::io::stdout();
        let mut writer = std::io::BufWriter::new(stdout.lock());
        return match freshcrab::status::run_status_to(
            std::sync::Arc::new(geectl_http),
            packages.as_deref(),
            limit,
            &queue_path,
            &status_config_path,
            &status_ruleset_path,
            &mut writer,
        ) {
            // Degraded legs or stores exit 1 with the full view
            // printed; only a verdict of ok exits 0.
            Ok(verdict) => ExitCode::from(u8::from(verdict.degraded())),
            Err(e) => {
                eprintln!("{e}");
                ExitCode::from(1)
            }
        };
    }

    if let Some((package, instance, json, config_path, config_explicit)) = forward_check_args {
        // The forward check is live and read-only: it reads the
        // forges and prints the verdicts, touching no state — so it
        // runs here, before the daemon config load. It reads the
        // config only for the recorded downgrade overrides, so
        // the diagnostic agrees with the daemon's forward
        // evaluation; no queue store, no ruleset. The kill
        // switch never blocks it: the switch pauses queueing
        // and filing, and the check does neither.
        return run_forward_check_cli(package, instance, json, &config_path, config_explicit);
    }

    if let Some(args) = gate_stamp_identity_args {
        // Live and read-only like forward-check: it captures the
        // stamp identity from forge reads and prints it, touching
        // no state, so it runs before the config load. The kill
        // switch never blocks it: it neither queues nor files.
        return run_gate_stamp_identity_cli(args);
    }

    let config = match load_config(&config_path) {
        Ok(config) => config,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(1);
        }
    };

    // Resolve the effective dry-run mode and log it loudly. The
    // daemon re-resolves the config-sourced value every cycle, so
    // the CLI/env override is kept alongside the resolved mode:
    // Some(v) when the CLI or env fixed the mode at startup, None
    // when the config decides it (a reload may move the gate
    // only toward safe; leaving dry-run takes a restart, and
    // the state namespace opened here never switches).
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
    // startup, None when the config decides it (a reload may move
    // it only toward safe; ending testing takes a restart).
    // --no-testing forces the override off, mirroring --live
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

    // The target gate, after the testing mode resolves:
    // several targets may run together, and any Leap target
    // runs in testing mode only, with listed CVEs and a
    // proven Leap scope bound (see
    // `Config::validate_targets`). A reload cannot
    // switch targets or end testing (the mode boundary), so
    // the startup verdict holds for the daemon's lifetime.
    if let Err(e) = config.validate_targets(testing.enabled()) {
        eprintln!("{e}");
        return ExitCode::from(1);
    }

    // One releaser decision (`releaser`): an operator action,
    // not a pipeline stage, so it runs before the kill switch
    // like --review-decide. The config mode governs, capped by
    // the global dry-run boundary; the audit trail sits beside
    // the queue store, in the shadow fork under a global dry
    // run. A refused decision exits 1 with the refusal
    // recorded; a usage error records nothing and exits 2.
    if let Some(args) = &releaser_args {
        let gate = freshcrab::live_gate::LiveGate::resolve(&config, &dry_run, testing.enabled());
        return run_releaser_cli(
            args,
            &config,
            &queue_path,
            dry_run.enabled(),
            gate,
            cli_dry_run == Some(false),
        );
    }

    // Clear the unreadable waits for one package (clear-backoff):
    // an operator action on local state, not a pipeline stage, so
    // it runs before the kill switch like --review-decide: a paused
    // pipeline must not block healing a stuck entry. Only unreadable
    // waits are cleared — a live wait is never shortened.
    // Dry-run by default writes the shadow preview; pass
    // --live before clear-backoff to write live.
    if let Some(package) = &clear_backoff_package {
        let outcome = match run_queue_action(
            &queue_path,
            &dry_run,
            Notifier::from_env_with_config(&config),
            |store| {
                let outcome = store.clear_unreadable_waits(package, &dry_run);
                let changed = !outcome.cleared.is_empty();
                Ok((outcome, changed))
            },
        ) {
            Ok(outcome) => outcome,
            Err(code) => return code,
        };
        if !outcome.known {
            eprintln!("no queue entry or review record for {package}");
            return ExitCode::from(1);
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

    // Stage a verdict grade on a review record (record-verdict):
    // an operator action on local state, not a pipeline stage, so
    // it runs before the kill switch like --review-decide: a paused
    // pipeline must not block staging what a reviewer graded. The
    // grade records on the next daemon cycle. `--review-decide`
    // with `record-verdict` is refused at detection: the two
    // paths record different things on the same record.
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
        let would_message = format!(
            "recorded in dry-run shadow: staged {verdict} verdict for {reference} ({instance})"
        );
        let did_message = format!("staged {verdict} verdict for {reference} ({instance})");
        return run_review_record_action(
            &queue_path,
            &dry_run,
            instance,
            reference,
            &would_message,
            &did_message,
            |queue| queue.stage_pending_grade(instance, reference, grade.clone()),
        );
    }

    // A human decision on a review item (--review-decide): record
    // it on the queue record and exit. This is an operator action
    // on local state, not a pipeline stage, so it runs before the
    // kill switch: a paused pipeline must not block recording what
    // a human decided.
    if let Some(values) = &cli.review_decide {
        // The unused flags (scope, ruleset, testing) are refused
        // at detection; a subcommand beside `--review-decide`
        // refuses it in that subcommand's row, so this arm is
        // only the bare path.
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
        let would_message = format!(
            "recorded in dry-run shadow: human decision {decision} on {reference} ({instance})"
        );
        let did_message = format!("recorded human decision {decision} on {reference} ({instance})");
        return run_review_record_action(
            &queue_path,
            &dry_run,
            instance,
            reference,
            &would_message,
            &did_message,
            |queue| queue.record_human_decision(instance, reference, decision),
        );
    }

    // A human decision on an escalated update-queue item (`decide`):
    // record it on the queue entry and unpark it, then exit. This is
    // an operator action on local state, not a pipeline stage, so it
    // runs before the kill switch: a paused pipeline must not block
    // recording what a human decided. The review-evidence pair
    // (--review-event-id with --snapshot-hash) travels together:
    // one without the other is a loud error, never a half-recorded
    // triple. `--review-decide` with `decide` is refused at
    // detection: the two decision paths record on different
    // queues.
    if let Some((
        package,
        fingerprint,
        decision,
        decided_by,
        instance,
        review_event_id,
        snapshot_hash,
    )) = decide_args
    {
        if review_event_id.is_some() != snapshot_hash.is_some() {
            eprintln!(
                "--review-event-id and --snapshot-hash travel together (the approval-evidence triple)"
            );
            return ExitCode::from(2);
        }
        let record = HandoffDecision::new(
            &fingerprint,
            &decision,
            &decided_by,
            review_event_id,
            snapshot_hash,
        );
        // A batch decision answers a batched coordinated
        // release (package = the batch id, fingerprint
        // `batch:<batch-id>`): hold, retry, file-partial or
        // approve-testing or waive-nits on the batch record.
        if fingerprint == format!("batch:{package}") {
            match run_queue_action(
                &queue_path,
                &dry_run,
                Notifier::from_env_with_config(&config),
                |queue| {
                    queue
                        .record_batch_decision(&package, &decision, &decided_by, &dry_run)
                        .map(|()| ((), true))
                },
            ) {
                Ok(value) => value,
                Err(code) => return code,
            }
            if dry_run.enabled() {
                eprintln!("recorded in dry-run shadow: batch decision {decision} for {package}");
            } else {
                eprintln!("recorded batch decision {decision} for {package}");
            }
            return ExitCode::from(0);
        }
        // A graduation decision answers the graduation
        // question for the package (fingerprint
        // `testing-graduation:<package>`): it graduates an
        // eligible package, never an unreviewed filing.
        if fingerprint == testing_graduation_fingerprint_for(&package) {
            let graduated = match run_queue_action(
                &queue_path,
                &dry_run,
                Notifier::from_env_with_config(&config),
                |queue| {
                    queue
                        .record_graduation_decision_for(
                            &package,
                            instance.as_deref(),
                            record.clone(),
                            config.testing_graduate_after,
                            &dry_run,
                        )
                        .map(|graduated| (graduated, true))
                },
            ) {
                Ok(graduated) => graduated,
                Err(code) => return code,
            };
            if dry_run.enabled() {
                eprintln!(
                    "recorded in dry-run shadow: graduation decision for {package} (fingerprint {fingerprint})"
                );
            } else if graduated {
                eprintln!("recorded graduation for {package}; it files live in testing runs");
            } else {
                eprintln!(
                    "recorded graduation decision for {package}; the package stays in testing"
                );
            }
            return ExitCode::from(0);
        }
        // The message reports the target the recorder chose,
        // never a post-state re-read an earlier recorded
        // decision may also satisfy.
        let outcome = match run_queue_action(
            &queue_path,
            &dry_run,
            Notifier::from_env_with_config(&config),
            |queue| {
                let outcome = queue.record_handoff_decision_outcome_for(
                    &package,
                    instance.as_deref(),
                    record.clone(),
                    &dry_run,
                )?;
                Ok((outcome, true))
            },
        ) {
            Ok(value) => value,
            Err(code) => return code,
        };
        if dry_run.enabled() {
            eprintln!(
                "recorded in dry-run shadow: handoff decision for {package} (fingerprint {fingerprint})"
            );
        } else {
            match outcome {
                freshcrab::queue::HandoffDecisionOutcome::Unparked => {
                    eprintln!("recorded handoff decision for {package}; entry unparked to pending");
                }
                freshcrab::queue::HandoffDecisionOutcome::TestingReviewApproved => {
                    eprintln!(
                        "recorded testing-review approval for {package}; the submitter files the held filing next cycle"
                    );
                }
                freshcrab::queue::HandoffDecisionOutcome::ForwardApproved => {
                    eprintln!(
                        "recorded testing-review approval for {package}; the submitter files the held forward next cycle"
                    );
                }
                freshcrab::queue::HandoffDecisionOutcome::Recorded => {
                    eprintln!(
                        "recorded testing-review decision for {package}; the worker resumes from the feedback next dispatch"
                    );
                }
            }
        }
        return ExitCode::from(0);
    }

    // Record one board event (`event`): an operator action on
    // the queue store, like decide — it runs after the dry-run
    // mode resolves. Dry-run by default writes the shadow
    // preview; pass --live before event to write live. The
    // backend prints the board's line; a store error exits 1,
    // the input errors were refused at detection (exit 2). A
    // dry run prints the shadow-recorded form of the line, so
    // its output never reads as a live transition.
    if let Some((
        package,
        to,
        agent,
        event_name,
        blocker,
        ask,
        options,
        instance,
        factory_version,
        upstream_version,
    )) = event_args
    {
        let event = ExternalEvent {
            to,
            agent,
            event: event_name,
            blocker,
            ask,
            options,
            factory_version,
            upstream_version,
        };
        let instance = instance.unwrap_or_default();
        match run_queue_action(
            &queue_path,
            &dry_run,
            Notifier::from_env_with_config(&config),
            |queue| {
                let line = queue.record_external_event(&package, &instance, &event, &dry_run)?;
                Ok((line, true))
            },
        ) {
            Ok(line) => {
                if dry_run.enabled() {
                    println!("recorded in dry-run shadow: event: {line}");
                } else {
                    println!("{line}");
                }
                return ExitCode::from(0);
            }
            Err(code) => return code,
        }
    }

    // Take the assignment lock for an external worker (`claim`):
    // an operator action on the queue store, like event. After
    // it, `heartbeat` works for the worker, so lock progress feeds
    // stale reclaim and content-silence escalation.
    if let Some((package, worker, run, instance)) = claim_args {
        // A claim takes new work: under the kill switch or
        // report-only a live claim refuses, like dispatch.
        // The dry-run shadow claim stands (preview), and
        // heartbeat below stays open — it reports progress
        // on work already held, the completion path.
        let gate = claim_gate(&config, &dry_run, &testing);
        if dry_run.live() && !gate.may_dispatch() {
            eprintln!(
                "cannot claim {package}: {} mode takes no new work",
                gate.as_str()
            );
            return ExitCode::from(1);
        }
        let instance = instance.unwrap_or_default();
        match run_queue_action(
            &queue_path,
            &dry_run,
            Notifier::from_env_with_config(&config),
            |queue| {
                queue.claim_entry_for(&package, &instance, &worker, run.as_deref(), &dry_run)?;
                Ok(((), true))
            },
        ) {
            Ok(()) => {
                if dry_run.enabled() {
                    eprintln!("recorded in dry-run shadow: claimed {package} for {worker}");
                } else {
                    eprintln!("claimed {package} for {worker}");
                }
                return ExitCode::from(0);
            }
            Err(code) => return code,
        }
    }

    // Record metered tokens from an external watcher
    // (`record-tokens`): an operator action on the budget ledger,
    // like event on the queue store. The observer initializes
    // with the config's budget settings — the daemon's bootstrap,
    // so a missing ledger is created in the selected namespace
    // instead of failing the first record; dry-run records in
    // the shadow ledger. An unpriced model errors
    // (exit 1): the watcher must use a priced model.
    if let Some((package, step, model, backend, input, output, cache_read, cache_write)) =
        record_tokens_args
    {
        let split = TokenSplit {
            input,
            output,
            cache_read,
            cache_write,
        };
        let mut observer = match Observer::initialize(&config.observer, &queue_path, &dry_run) {
            Ok(observer) => observer,
            Err(e) => {
                eprintln!("{e}");
                return ExitCode::from(1);
            }
        };
        match observer.record_external_metered(&package, &step, &backend, &model, split, &dry_run) {
            Ok(cost) => {
                if dry_run.enabled() {
                    eprintln!(
                        "recorded in dry-run shadow: {input} input + {output} output + {cache_read} cache-read + {cache_write} cache-write tokens for {package} ({step})"
                    );
                } else {
                    eprintln!(
                        "recorded {input} input + {output} output + {cache_read} cache-read + {cache_write} cache-write tokens for {package} ({step}); {cost} micro-dollars"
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

    // Report progress on a locked queue item (`heartbeat`): an
    // operator action on local state, not a pipeline stage, so it
    // runs before the kill switch like --review-decide: a paused
    // pipeline must not block a worker reporting progress — the
    // worker holds the lock and the report is what keeps it alive.
    // The target resolves as an updater entry by package first,
    // then as a review record by reference; `--instance` pins the
    // lookup to one instance, and an ambiguous target without one
    // is refused, never guessed. Dry-run by default writes the
    // shadow preview; pass --live before heartbeat to write
    // live.
    if let Some((
        target,
        step,
        branch_project,
        gate_stamp_tree,
        gate_stamp_source_revs,
        gate_stamp_gitea_head_sha,
        pending_filing,
        instance,
        watcher,
    )) = heartbeat_args
    {
        // A watcher liveness report names no queue item: it
        // touches the backend's liveness file under the queue's
        // handover dir, so the backend-down check reads the
        // watcher, not the age of unclaimed handovers. Dry-run
        // touches the shadow handover directory, like every
        // other heartbeat write lands in the shadow preview;
        // `--live` before heartbeat writes live.
        if let Some(watcher) = watcher {
            let backend = match watcher.as_str() {
                "muse" => freshcrab::config::AgentBackend::Muse,
                "external" => freshcrab::config::AgentBackend::External,
                _ => unreachable!("--watcher values are validated by Clap"),
            };
            let handover_dir = match Queue::open_read_for_mode(&queue_path, &dry_run) {
                Ok(store) => match store.handover_dir() {
                    Ok(dir) => dir,
                    Err(e) => {
                        eprintln!("cannot resolve queue data dir for watcher liveness: {e}");
                        return ExitCode::from(1);
                    }
                },
                Err(e) => {
                    eprintln!("{e}");
                    return ExitCode::from(1);
                }
            };
            return match freshcrab::handover::touch_watcher_liveness(&handover_dir, backend) {
                Ok(()) => {
                    eprintln!(
                        "recorded watcher liveness{} for {} in {}",
                        if dry_run.enabled() {
                            " in dry-run shadow"
                        } else {
                            ""
                        },
                        watcher,
                        handover_dir.display()
                    );
                    ExitCode::from(0)
                }
                Err(e) => {
                    eprintln!("{e}");
                    ExitCode::from(1)
                }
            };
        }
        let target = target.expect("heartbeat target validated at detection");
        if dry_run.live() {
            freshcrab::worker_log::report(step.as_deref());
        }
        // The stamp identity refs parse into the progress map
        // here: the CLI already judged each ref's shape, and a
        // duplicated source package is contradictory evidence,
        // refused as a usage error instead of stored.
        let mut gate_stamp_source_rev_map = std::collections::BTreeMap::new();
        for rev in &gate_stamp_source_revs {
            let (package, srcmd5) = rev
                .split_once('=')
                .expect("CLI parser judged the gate stamp source rev shape");
            if gate_stamp_source_rev_map
                .insert(package.to_string(), srcmd5.to_string())
                .is_some()
            {
                eprintln!("--gate-stamp-source-rev names source package {package} twice");
                return ExitCode::from(2);
            }
        }
        let progress = HandoffProgress {
            branch_project,
            gate_stamp_tree,
            identity: freshcrab::queue::StampIdentity {
                source_revs: gate_stamp_source_rev_map,
                gitea_head_sha: gate_stamp_gitea_head_sha,
            }
            .into(),
            pending_filing,
        };
        match Queue::open_read_for_mode(&queue_path, &dry_run) {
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
                let updater_instance: Option<String> = match &instance {
                    // An explicit --instance pins the lookup: it
                    // names one entry, or the lookup is refused —
                    // it never silently reports against another
                    // entry. A pin naming no updater entry falls
                    // through to the review-record path below,
                    // like no updater entry at all.
                    Some(pinned) => match updater_instances.as_slice() {
                        [] => None,
                        [one] => {
                            // The sole entry does not make the pin
                            // optional: an explicit --instance naming
                            // no entry is refused, like the
                            // multi-match arm, never silently reported
                            // against the one entry that exists.
                            if pinned.as_str() == *one {
                                Some((*one).to_string())
                            } else {
                                eprintln!("no queue entry for {target} on {pinned}");
                                return ExitCode::from(1);
                            }
                        }
                        several => {
                            if several.contains(&pinned.as_str()) {
                                Some(pinned.clone())
                            } else {
                                eprintln!("no queue entry for {target} on {pinned}");
                                return ExitCode::from(1);
                            }
                        }
                    },
                    // No pin: the shared omitted-instance rule —
                    // the sole entry pins it, several refuse as
                    // ambiguous, none falls through to the
                    // review-record path below.
                    None => match store.resolve_instance(&target, "", "heartbeat") {
                        Ok(resolved) => resolved,
                        Err(e) => {
                            eprintln!("{e}");
                            return ExitCode::from(1);
                        }
                    },
                };
                if let Some(updater_instance) = updater_instance {
                    // The arm checks the lock first, so a report
                    // on an unlocked entry errors with this
                    // message, like the review-record path,
                    // instead of entering the guarded-save retry.
                    // Dry-run reports land in the shadow preview.
                    if store
                        .entries()
                        .iter()
                        .find(|e| e.matches_identity(&target, &updater_instance))
                        .is_some_and(|e| e.lock.is_none())
                    {
                        eprintln!("cannot heartbeat {target}: entry is not locked");
                        return ExitCode::from(1);
                    }
                    // The guarded save with reload-and-retry: the file can
                    // move under this load (the daemon saves at cycle end),
                    // so a refused save reloads and re-applies the report
                    // instead of writing over the daemon's mutations.
                    // Bounded: an exhausted retry errors for this report,
                    // and the agent re-heartbeats on its next report.
                    if let Err(code) = guarded_save_retry(&target, &mut store, |store, now| {
                        if let Err(e) = store.heartbeat_entry_for(
                            &target,
                            &updater_instance,
                            step.clone(),
                            progress.clone(),
                            now,
                            &dry_run,
                        ) {
                            eprintln!("{e}");
                            return Err(ExitCode::from(1));
                        }
                        store.save_if_unmodified(&dry_run).map_err(|e| {
                            eprintln!("{e}");
                            ExitCode::from(1)
                        })
                    }) {
                        return code;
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
                // The guarded save with reload-and-retry, as above: the
                // view is rebuilt from the store on every attempt, so a
                // refused save reloads the store and re-applies the
                // report instead of writing over the daemon's mutations.
                if let Err(code) = guarded_save_retry(&target, &mut store, |store, now| {
                    let mut queue = ReviewQueue::new(store);
                    let reported = match &instance {
                        Some(instance) => match queue.record(instance, &target) {
                            None => {
                                eprintln!("no review record for {target} on {instance}");
                                return Err(ExitCode::from(1));
                            }
                            Some(record) if record.lock.is_none() => {
                                eprintln!(
                                    "cannot heartbeat {target} on {instance}: record is not locked"
                                );
                                return Err(ExitCode::from(1));
                            }
                            Some(_) => {
                                queue.heartbeat_record(
                                    instance,
                                    &target,
                                    step.clone(),
                                    progress.clone(),
                                    now,
                                    &dry_run,
                                );
                                true
                            }
                        },
                        None => match queue.heartbeat_by_reference(
                            &target,
                            step.clone(),
                            progress.clone(),
                            now,
                            &dry_run,
                        ) {
                            Ok(reported) => reported,
                            Err(e) => {
                                eprintln!("{e}");
                                return Err(ExitCode::from(1));
                            }
                        },
                    };
                    if !reported {
                        eprintln!("no queue entry or review record for {target}");
                        return Err(ExitCode::from(1));
                    }
                    queue.save_if_unmodified(&dry_run).map_err(|e| {
                        eprintln!("{e}");
                        ExitCode::from(1)
                    })
                }) {
                    return code;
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
        // (the paused envelope) so `freshcrab | jq` keeps working when
        // the pipeline is paused. The daemon does not exit here: its
        // cycle checks the kill switch each round and runs paused
        // (logging, sleeping, re-checking) until a restart
        // lifts it: a reload may engage the kill switch,
        // never lift it. The brake drains recorded/in-flight
        // work into the hold even on the one-shot surface, so
        // a restart lifting it cannot file them unreviewed.
        let mut drain_failed = false;
        if dry_run.live() {
            match Queue::open_for_mode(&queue_path, &dry_run) {
                Ok(mut queue) => {
                    let filing_alias = freshcrab::pipeline::filing_alias();
                    let (direct, forwards) =
                        queue.drain_hold_pending(&dry_run, filing_alias.as_deref());
                    if direct + forwards > 0
                        && let Err(e) = queue.save(&dry_run)
                    {
                        eprintln!("kill switch drain hold save failed: {e}");
                        drain_failed = true;
                    }
                }
                Err(e) => {
                    eprintln!("kill switch drain hold failed: {e}");
                    drain_failed = true;
                }
            }
        }
        eprintln!("kill switch is on: pipeline paused, nothing queued.");
        // The paused feed: the envelope with `paused` true, so the
        // paused run never reads as a checked-empty feed (see
        // `freshcrab::feed::FeedReport::paused`).
        match serde_json::to_string_pretty(&freshcrab::feed::FeedReport::paused()) {
            Ok(json) => println!("{json}"),
            Err(e) => {
                eprintln!("cannot serialize paused feed: {e}");
                return ExitCode::from(1);
            }
        }
        // A drain hold that could not be persisted is a failed
        // pause, not a successful one: automation must be able
        // to tell them apart.
        return ExitCode::from(u8::from(drain_failed));
    }

    if config.report_only && dry_run.live() && daemon_config.is_none() {
        match Queue::open_for_mode(&queue_path, &dry_run) {
            Ok(mut queue) => {
                let filing_alias = freshcrab::pipeline::filing_alias();
                let (direct, forwards) =
                    queue.drain_hold_pending(&dry_run, filing_alias.as_deref());
                if direct + forwards > 0
                    && let Err(e) = queue.save(&dry_run)
                {
                    eprintln!("report-only drain hold save failed: {e}");
                }
            }
            Err(e) => eprintln!("report-only drain hold failed: {e}"),
        }
    }

    // `--packages` is validated here, not at startup: it scopes
    // only the watcher run below, so an invalid entry must not
    // block the paths that return before this point — a human
    // decision (`--review-decide`) or a paused pipeline (the kill
    // switch above). Status validates its own copy before its
    // return, above.
    // `--packages-file` is read here, with `--packages`: both
    // scope only the watcher run below, so an unreadable file or
    // an invalid entry must not block the paths that return before
    // this point. Status validates its own copy before its
    // return, above; the file is refused on status, so it is
    // never read for the view.
    if let Some(path) = &packages_file {
        match freshcrab::feed::read_packages_file(path) {
            Ok(list) => {
                let mut merged = packages.unwrap_or_default();
                for package in list {
                    if !merged.contains(&package) {
                        merged.push(package);
                    }
                }
                packages = Some(merged);
            }
            Err(e) => {
                eprintln!("{e}");
                return ExitCode::from(1);
            }
        }
    }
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
    // the Factory reads (spec, package list) are geectl
    // authenticated reads through this same client, so they
    // inherit the same transport:
    // bounded timeouts with retries, and a 10 MiB body cap (far above
    // any spec or listing). The HTTP client is built here, after the
    // kill-switch check above: a construction failure must not break
    // the paused pipeline's empty report, or the human-decision
    // return above it.
    let (obs_url, credentials) = match obs_credentials_for_default() {
        Ok(credentials) => credentials,
        Err(e) => {
            eprintln!("invalid OBS credentials ({OBS_CREDENTIAL_SOURCES}): {e}");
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
    let obs = match obs_client(&geectl_http, &obs_url, &credentials) {
        Ok(obs) => obs,
        Err(e) => {
            eprintln!("cannot build the OBS client: {e}");
            return ExitCode::from(1);
        }
    };
    let http = UreqClient::new();
    let factory = FactoryClient::new(&obs);
    // `--maintainer` resolves here, after the OBS and Factory
    // clients exist and before the watcher is built: the scope is
    // the login's maintained packages, intersected with Factory,
    // so the sweep checks only what it can check (see
    // `freshcrab::feed::resolve_maintainer_scope`). A failed
    // resolution fails the run loudly — never an empty or broad
    // scope by accident. Like `--packages` and `--packages-file`,
    // the scope takes no final save and records no last-cycle dispatch.
    // The git leg reads through the same named Gitea instance
    // the poll uses (see `freshcrab::pipeline::
    // maintenance_gitea_client`): the pool host from
    // `maintenance_gitea_host`, else the one buildable instance.
    // No bearer token, no client — and the leg records its
    // leg-level failure instead of failing the run. The failures
    // ride into the run so the coverage degrades with them (see
    // `run_pipeline_once`).
    let mut scope_git_failures: Vec<freshcrab::hygiene::GitScopeFailure> = Vec::new();
    if let Some(login) = &maintainer {
        // A misconfigured Gitea setup degrades the git leg
        // instead of failing the run: no client is built and
        // the scope resolves with the leg-level failure (see
        // `resolve_maintainer_scope` with `gitea: None`).
        // The selection error rides with the selection: when the
        // build fails, the durable leg-level failure names the
        // build error instead of reading as a missing token.
        // The selection already logs the reason loudly; a
        // missing token keeps the no-token wording.
        let pool_host = (!config.maintenance_gitea_host.is_empty())
            .then_some(config.maintenance_gitea_host.as_str());
        let selection = freshcrab::pipeline::maintenance_gitea_client(&geectl_http, pool_host);
        let gitea_error = selection.error;
        let gitea = selection.client.map(|(_, client)| client);
        // The git leg reads the devel-packages index: present
        // the filing instance's credentials, like discovery,
        // not the raw default client's.
        let filing_client = freshcrab::pipeline::filing_obs_client(&geectl_http);
        match freshcrab::feed::resolve_maintainer_scope(
            &factory,
            filing_client.as_ref().unwrap_or(&obs),
            gitea.as_ref(),
            gitea_error.as_deref(),
            login,
        ) {
            Ok((scope, _)) => {
                scope_git_failures = scope.git_failures;
                packages = Some(scope.packages);
            }
            Err(e) => {
                eprintln!("{e}");
                return ExitCode::from(1);
            }
        }
    }
    // The maintained Leap set reads through the maintenance
    // Gitea instance, selected only when a git-maintained
    // Leap target runs (see the daemon wiring); no client
    // leaves the set unavailable and the Leap scope fails
    // closed on it.
    let leap_gitea = if config.targets.iter().any(|t| t.is_git_maintained()) {
        let pool_host = (!config.maintenance_gitea_host.is_empty())
            .then_some(config.maintenance_gitea_host.as_str());
        freshcrab::pipeline::maintenance_gitea_client(&geectl_http, pool_host)
            .client
            .map(|(_, client)| client)
    } else {
        None
    };
    let watcher = Watcher::new(&http, factory, None, &dry_run)
        .with_targets(config.targets.clone())
        .with_leap_cves(config.leap_cves.clone())
        .with_testing_mode(testing.enabled())
        .with_git_snapshot_min_age_days(config.git_snapshot_min_age_days)
        .with_leap_scope_bound(freshcrab::watcher::leap_scope_bound(
            &config.packages,
            &config.exclusions,
        ))
        .with_leap_gitea_client(leap_gitea)
        .with_csaf_discovery_state(
            freshcrab::watcher::csaf_discovery_state_path(&queue_path, dry_run.enabled()),
            dry_run.enabled(),
        );
    // This watcher serves the operator-invoked one-shot
    // check (the daemon builds its own per cycle and never
    // opts in): see `with_one_shot_repology`.
    let mut watcher = with_one_shot_repology(watcher, &queue_path, &dry_run);
    // Upstream confirmation presents the configured forge
    // tokens: unauthenticated GitHub reads cap at 60/hour and
    // cannot confirm a sweep.
    watcher = watcher.with_forge_tokens_from_env();

    if let Some(_daemon_config) = daemon_config {
        // The config path was resolved above (the subcommand
        // --config wins); the daemon owns the config from here
        // (the loop reloads it each cycle from this path).
        return freshcrab::daemon::run_daemon(
            &geectl_http,
            &http,
            config,
            &config_path,
            &queue_path,
            &cli_review_ruleset,
            review_ruleset_explicit,
            &dry_run,
            dry_run_override,
            &testing,
            testing_override,
        );
    }
    let mut queue = match Queue::open_for_mode(&queue_path, &dry_run) {
        Ok(queue) => queue,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(1);
        }
    };
    // The one-shot path carries the same budget observer as the
    // daemon: initialize it and refuse a live unlimited budget
    // before the pipeline acts, so a one-shot live run cannot
    // bypass the token budget the daemon enforces.
    let mut observer = match one_shot_observer(&config, &queue_path, &dry_run, testing.enabled()) {
        Ok(observer) => observer,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(1);
        }
    };
    // The notification sink for this run: the review queue and the
    // dispatcher notify it when an item needs human attention. The
    // webhooks come from the environment; without them the sink is a
    // no-op and the run behaves exactly as before.
    let notifier = Notifier::from_env_with_config(&config);
    queue.set_notifier(notifier);
    let metrics = Metrics::new();
    match freshcrab::pipeline::run_pipeline_once(
        &geectl_http,
        &http,
        &obs,
        &factory,
        &watcher,
        &config,
        &mut queue,
        packages.as_deref(),
        &review_ruleset_path,
        &dry_run,
        &testing,
        Some(&mut observer),
        freshcrab::pipeline::Sweep::OneShot,
        DownSet::default(),
        &metrics,
        &scope_git_failures,
    ) {
        Ok(report) => {
            println!("{}", report.stdout_json);
            // The last-cycle dispatch record is what the status
            // view shows: record it for a full one-shot pass too,
            // so the view never reads the cycle before. A scoped
            // pass (--packages, --packages-file, --maintainer) does not overwrite it — its counts
            // cover only the scoped packages, and the view would
            // read a partial pass as the last cycle. The save
            // persists the record; in dry-run it persists in the
            // shadow preview.
            // The final save persists the queue, including the
            // mutations the mid-run discovery/delta saves failed
            // to persist: a successful save clears the save_failed
            // diagnostic, so the run succeeds instead of failing
            // on a stale exit. A scoped pass takes no final save,
            // so its failure still fails the run.
            let final_save_succeeded = if packages.is_none() {
                queue.record_last_cycle_dispatch(now_unix(), report.dispatch_by_forge, &dry_run);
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

/// Whether a mid-run save failure still fails a one-shot run:
/// the final save persisted the queue, including the mutation
/// the file lacked, so the diagnostic is stale and the run
/// succeeds. A scoped pass (`--packages`, `--packages-file`,
/// `--maintainer`) takes no final save, so its failure still fails the run.
fn save_failure_fails_run(final_save_succeeded: bool, save_failed: bool) -> bool {
    save_failed && !final_save_succeeded
}

/// Wire the one-shot watcher's Repology state: the limiter
/// counts per UTC day and the dump cache live beside the
/// queue file, so they survive restarts; the watcher owns
/// the one limiter every Repology request goes through. A
/// bare queue file name (`queue.json`) has parent `""`, so
/// the state dir is the working directory — beside the
/// queue file. Only a path with no parent at all keeps the
/// in-memory limiter and a disabled dump fallback. Gate and
/// namespace match by construction here (the queue opens
/// for this same mode, and the daemon builds its own
/// watcher per cycle with the store namespace), and the
/// operator-invoked check opts in to downloading the dump
/// inline — the operator's explicit cost, named in the
/// log. A daemon poll cycle defers to its background
/// prefetch instead.
fn with_one_shot_repology<'a>(
    mut watcher: Watcher<'a>,
    queue_path: &str,
    dry_run: &freshcrab::dry_run::DryRun,
) -> Watcher<'a> {
    if let Some(dir) = freshcrab::watcher::repology_state_dir(queue_path) {
        watcher = watcher.with_repology_state_dir(dir, dry_run.enabled());
    }
    watcher.allow_inline_repology_download()
}

/// The gate a live `claim` judges by: the resolved testing
/// mode (CLI/env override over the config file), never the
/// raw config value — with `testing: true` and `--no-testing`
/// the run is Live, and the claim gate must say so.
fn claim_gate(
    config: &freshcrab::config::Config,
    dry_run: &freshcrab::dry_run::DryRun,
    testing: &freshcrab::testing::Testing,
) -> freshcrab::live_gate::LiveGate {
    freshcrab::live_gate::LiveGate::resolve(config, dry_run, testing.enabled())
}

/// The one-shot budget observer, initialized like the daemon's:
/// the ledger beside the queue file, a live run (kill switch
/// off, not dry-run, not report-only) refused on an unlimited
/// budget before the pipeline acts (the pipeline ensures the
/// live ledger, like the daemon cycle). The kill switch,
/// dry-run and report-only keep unlimited valid, like the
/// daemon gate.
fn one_shot_observer(
    config: &freshcrab::config::Config,
    queue_path: &str,
    dry_run: &freshcrab::dry_run::DryRun,
    testing: bool,
) -> Result<Observer, String> {
    let observer = Observer::initialize(&config.observer, queue_path, dry_run)
        .map_err(|e| format!("cannot initialize the budget observer ({e})"))?;
    let live = freshcrab::live_gate::MayAct::resolve(config, dry_run, testing).live_run();
    observer
        .require_finite_for_live(live)
        .map_err(|e| e.to_string())?;
    Ok(observer)
}

/// The guarded heartbeat save: one attempt applies the report
/// and saves guarded; a refused save reloads and retries, bounded
/// by `HEARTBEAT_SAVE_ATTEMPTS`, with a fresh clock per attempt.
/// The one retry rule the updater and review-record heartbeat legs
/// both read — a change to the bound or the backoff lands once.
/// The attempt closure maps act/save errors to `Err(ExitCode)`
/// after printing them; the helper owns the loop, the reload, the
/// backoff, and the exhausted error.
fn guarded_save_retry(
    target: &str,
    store: &mut Queue,
    attempt: impl FnMut(&mut Queue, u64) -> Result<GuardedSave, ExitCode>,
) -> Result<(), ExitCode> {
    guarded_save_retry_with_sleeper(target, store, attempt, &mut std::thread::sleep)
}

/// The guarded heartbeat save with an injected sleeper: production
/// callers pass the real sleeper through `guarded_save_retry`; tests
/// inject a no-wait sleeper so exhausting the retries does not sleep
/// through the backoff in real time.
fn guarded_save_retry_with_sleeper(
    target: &str,
    store: &mut Queue,
    mut attempt: impl FnMut(&mut Queue, u64) -> Result<GuardedSave, ExitCode>,
    sleep: &mut dyn FnMut(std::time::Duration),
) -> Result<(), ExitCode> {
    for _ in 0..HEARTBEAT_SAVE_ATTEMPTS {
        // Fresh clock per attempt: a refused save reloads and
        // re-applies the report, and the re-applied report must
        // carry the retry time, not the first attempt's second.
        let now = now_unix();
        match attempt(store, now)? {
            GuardedSave::Written => return Ok(()),
            GuardedSave::Changed => {
                if let Err(e) = store.load() {
                    eprintln!("{e}");
                    return Err(ExitCode::from(1));
                }
                // Back off before retrying: the daemon save that
                // moved the file is still in flight, and a tight
                // spin burns the attempts before it lands.
                sleep(HEARTBEAT_SAVE_RETRY_DELAY);
            }
        }
    }
    eprintln!("heartbeat {target}: queue changed concurrently, retries exhausted");
    Err(ExitCode::from(1))
}

/// Print the heartbeat report line: the target, which store
/// the report landed in, the step, and the dry-run mode. The
/// instance is the entry the report landed on; the review path
/// carries none, so the field is omitted there.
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

/// Build the geectl HTTP client for the OBS reads. Built lazily
/// at the two use sites (the status view, the pipeline) instead of
/// at startup: a construction failure must not break the paths that
/// return before any OBS read — a human decision (`--review-decide`)
/// or a paused pipeline (the kill switch prints the paused envelope).
/// Status needs only this client; the pipeline builds it after the
/// kill-switch check.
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
        if !freshcrab::config::valid_bare_package_name(package) {
            return Err(format!(
                "invalid --packages entry {package:?}: expected a valid OBS package name (a qualified project/package belongs in config `packages`, not `--packages`)"
            ));
        }
    }
    Ok(())
}

/// The default instance's OBS credentials, resolved the way the
/// review queue resolves them: geectl's per-URL resolver over the
/// config file's `[instances]` table and the environment, so the
/// alias variables and `_FILE` variants work here exactly as they
/// do on the queue side. When the geectl resolver finds nothing,
/// there are no credentials: no other source is consulted — the
/// legacy OSC pair is gone, and nothing configured anywhere reads
/// as no credentials. OBS authentication is SSH-only: only a
/// username + SSH key (Signature) credential is accepted; a
/// password pair, an API key, a bare SSH key, or a blank username
/// is refused here and never presented.
fn obs_credentials_for_default() -> Result<(String, Option<Credentials>), GeectlError> {
    let file_config = geectl::config::load_config()?;
    let effective = geectl::config::effective_config(&file_config)?;
    let obs_default = effective
        .config
        .obs_url
        .as_deref()
        .unwrap_or(geectl::obs::OBS_API_BASE);
    match geectl::auth::EnvObsAuth::credentials_for_url(
        obs_default,
        obs_default,
        &file_config.instances,
    )? {
        Credentials::None => Ok((obs_default.to_string(), None)),
        creds => match freshcrab::credential_policy::obs_credential_refusal(&creds) {
            Some(refusal) => Err(GeectlError::new(ErrorKind::InvalidInput, refusal)),
            None => Ok((obs_default.to_string(), Some(creds))),
        },
    }
}

/// Build the OBS client on the given HTTP client, for the given
/// API URL: authenticated when credentials are present, and failing
/// closed without them — geectl 0.4.0 builds no anonymous client.
/// The client and the credentials resolve for the same URL:
/// `with_credentials` would pin the client to the production API
/// while the credentials came from a custom default, pairing one
/// instance's credentials with production. One construction path
/// for the pipeline and the hygiene subcommand.
fn obs_client<'a>(
    http: &'a dyn geectl::http::HttpClient,
    url: &str,
    credentials: &Option<Credentials>,
) -> Result<freshcrab::credential_policy::SshObsClient<'a>, GeectlError> {
    match credentials {
        Some(creds) => freshcrab::credential_policy::SshObsClient::with_base_and_credentials(
            http,
            url,
            creds.clone(),
        ),
        None => freshcrab::credential_policy::SshObsClient::with_base_and_credentials(
            http,
            url,
            Credentials::None,
        ),
    }
}

/// The `freshcrab forward-check` subcommand: print the
/// autoforward gate verdict and the forward verdict for one
/// package, from live OBS reads, and exit with the gate verdict's
/// code. Read-only: it builds one OBS client, checks the package
/// through it, and prints — it files nothing and writes nothing.
/// An invalid package name or an unknown instance is a usage
/// error (exit 2); a client or enumeration failure is exit 1; a
/// failed OBS read is not an error here — it reads UNREADABLE
/// with exit 5 (see `freshcrab::forward_check`).
/// Build the forward-check gateway for one OBS client: the
/// daemon-selected maintenance Gitea client attaches when the
/// scan yields one, so scmsync maintainership reads work on the
/// CLI path; without one the gateway stays OBS-only and the
/// Gitea arm fails closed (a scmsync package then reads
/// UNREADABLE, never a guess). The attachment alone serves
/// nothing: a read goes out only when the scmsync URL's
/// endpoint matches the attached client (see
/// `scmsync_endpoint` and `bind_scmsync_endpoint`), so a package
/// syncing from another server still reads UNREADABLE.
fn forward_check_gateway<'a>(
    obs: &'a freshcrab::credential_policy::SshObsClient<'a>,
    gitea: Option<&'a geectl::gitea::GiteaClient<'a>>,
) -> GeectlObsGateway<'a> {
    let mut gateway = GeectlObsGateway::new(obs);
    if let Some(gitea) = gitea {
        gateway = gateway.with_gitea(gitea);
    }
    gateway
}

/// The OBS client for a named forward-check instance: the
/// instance's OBS credentials on its own URL, plus the
/// devel-packages credentials enumeration recorded for it —
/// the same injection the daemon poll and the review-queue
/// arms apply, so the index read presents the recorded token
/// on every instance-built client. Without a recorded token
/// the client stays uninjected and the index read resolves
/// strictly at consult time in geectl.
fn forward_check_obs_client<'a>(
    http: &'a dyn geectl::http::HttpClient,
    instance: &Instance,
    credentials: &Credentials,
) -> Result<freshcrab::credential_policy::SshObsClient<'a>, GeectlError> {
    obs_client(http, &instance.url, &Some(credentials.clone())).and_then(|obs| {
        with_devel_gitea_credentials(obs, instance.devel_gitea_credentials.as_ref())
    })
}

/// The maintenance Gitea client for the forward-check gateway:
/// the daemon's scan-wide selection over the enumerated
/// instances, with no pool host named. Exactly one buildable
/// Gitea instance selects it; zero or ambiguous stays OBS-only
/// and the Gitea arm fails closed. Each read still binds to
/// the scmsync URL's server at read time.
fn maintenance_client_for_scan<'a>(
    scan: &InstanceScan,
    http: &'a dyn geectl::http::HttpClient,
) -> Option<geectl::gitea::GiteaClient<'a>> {
    freshcrab::pipeline::select_maintenance_gitea_client(scan, http, None)
        .client
        .map(|(_alias, client)| client)
}

/// Resolve an instance alias (or the default instance) to its
/// OBS client, with the label reports name it by: no flag means
/// the default instance, like the one-shot path; a named alias
/// must be a scannable instance from geectl enumeration, so a
/// read never goes through another instance's credentials. The
/// error carries the exit code and message the caller prints:
/// an unknown alias is usage (2), every other failure is 1.
/// Shared by the read-only leaves (forward-check and
/// gate-stamp-identity), which resolve credentials the same
/// way the daemon does.
fn resolve_instance_obs_client<'a>(
    http: &'a dyn geectl::http::HttpClient,
    scan: &InstanceScan,
    instance: &Option<String>,
) -> Result<(String, freshcrab::credential_policy::SshObsClient<'a>), (u8, String)> {
    match instance {
        None => match obs_credentials_for_default() {
            // The default reads through the filing client when
            // one enumerates, like a named instance: the raw
            // default client lacks the enumerated devel-packages
            // token an alias-only setup records.
            Ok((url, credentials)) => {
                match freshcrab::pipeline::filing_obs_client_from_scan(http, scan, &url)
                    .map(Ok)
                    .unwrap_or_else(|| obs_client(http, &url, &credentials))
                {
                    Ok(obs) => Ok(("default".to_string(), obs)),
                    Err(e) => Err((1, format!("cannot build the OBS client: {e}"))),
                }
            }
            Err(e) => Err((
                1,
                format!("invalid OBS credentials ({OBS_CREDENTIAL_SOURCES}): {e}"),
            )),
        },
        Some(alias) => {
            if let Some(found) = scan.instances.iter().find(|found| found.alias == *alias) {
                match &found.obs_credentials {
                    Some(credentials) => match forward_check_obs_client(http, found, credentials) {
                        Ok(obs) => Ok((found.alias.clone(), obs)),
                        Err(e) => Err((1, format!("cannot build the OBS client for {alias}: {e}"))),
                    },
                    None => Err((
                        1,
                        format!("instance {alias} has no OBS credentials configured"),
                    )),
                }
            } else if let Some(entry) = scan.unscannable.iter().find(|entry| entry.alias == *alias)
            {
                let reason = &entry.reason;
                Err((1, format!("instance {alias} is unscannable ({reason})")))
            } else {
                Err((
                    2,
                    format!("unknown instance {alias:?}: no such geectl instance"),
                ))
            }
        }
    }
}

/// Whether a config stands at `config_path`, from its
/// `symlink_metadata` result: only a `NotFound` on the
/// optional default path reads absent (no overrides); an
/// explicitly named config that does not exist fails, and
/// every other metadata error — permission, a path through
/// a non-directory — surfaces with the path and cause
/// instead of reading as absence and silently judging
/// without the decisions the config may carry.
fn forward_check_config_present(
    config_path: &str,
    config_explicit: bool,
    metadata: std::io::Result<std::fs::Metadata>,
) -> Result<bool, String> {
    match metadata {
        Ok(_) => Ok(true),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            if config_explicit {
                Err(format!("config {config_path} does not exist"))
            } else {
                Ok(false)
            }
        }
        Err(e) => Err(format!("cannot stat config {config_path}: {e}")),
    }
}

/// The recorded intentional-downgrade decisions for
/// `forward-check`, when a config stands at the named path:
/// the check judges the same forward the daemon would. No
/// config at the default path means no override; an
/// explicitly named config that does not exist, a config
/// path that cannot be stat'ed, or a config that fails to
/// load, fails the check instead of silently judging
/// without its decisions. `symlink_metadata`, not
/// `exists()`: a dangling symlink at the config path is a
/// broken config the daemon would fail to load, not an
/// absent one to judge without.
fn forward_check_downgrade_overrides(
    config_path: &str,
    config_explicit: bool,
) -> Result<Vec<freshcrab::config::DowngradeOverride>, String> {
    let config_present = forward_check_config_present(
        config_path,
        config_explicit,
        std::fs::symlink_metadata(config_path),
    )?;
    if config_present {
        load_config(config_path)
            .map(|config| config.downgrade_overrides)
            .map_err(|e| e.to_string())
    } else {
        Ok(Vec::new())
    }
}

/// Run one releaser decision: build the typed decision
/// (usage errors exit 2, recording nothing), resolve the
/// effective mode, judge and act through the OBS forge
/// unless disabled, and print the audit record as JSON.
/// Executed and would-do exit 0; a recorded refusal and
/// every error exit 1.
fn run_releaser_cli(
    args: &ReleaserArgs,
    config: &freshcrab::config::Config,
    queue_path: &str,
    global_dry_run: bool,
    gate: freshcrab::live_gate::LiveGate,
    explicit_live: bool,
) -> ExitCode {
    let (
        _config,
        instance,
        kind,
        request,
        reason,
        superseded_by,
        project,
        package,
        repository,
        arch,
        workflow_project,
        staging,
    ) = args;
    let decision = match freshcrab::releaser::operator_decision(
        kind,
        request.as_deref(),
        reason.as_deref(),
        superseded_by.as_deref(),
        project.as_deref(),
        package.as_deref(),
        repository.as_deref(),
        arch.as_deref(),
        workflow_project.as_deref(),
        staging.as_deref(),
    ) {
        Ok(decision) => decision,
        Err(message) => {
            eprintln!("{message}");
            return ExitCode::from(2);
        }
    };
    // Live execution takes every boundary open: the global
    // live gate (kill switch, report-only, testing, dry-run)
    // and an explicit --live flag; config or env alone never
    // lifts a forge write. The kill switch refuses outright.
    let (mode, mode_cap) = match gate {
        freshcrab::live_gate::LiveGate::KillSwitch => (
            freshcrab::releaser::ReleaserMode::Disabled,
            Some(freshcrab::releaser::ModeCap::KillSwitch),
        ),
        freshcrab::live_gate::LiveGate::Live if explicit_live => {
            (config.releaser_mode.effective(global_dry_run), None)
        }
        freshcrab::live_gate::LiveGate::Live => (
            config.releaser_mode.effective(true),
            Some(freshcrab::releaser::ModeCap::MissingLiveFlag),
        ),
        freshcrab::live_gate::LiveGate::DryRun => (
            config.releaser_mode.effective(true),
            Some(freshcrab::releaser::ModeCap::GlobalDryRun),
        ),
        freshcrab::live_gate::LiveGate::ReportOnly => (
            config.releaser_mode.effective(true),
            Some(freshcrab::releaser::ModeCap::ReportOnly),
        ),
        freshcrab::live_gate::LiveGate::Testing => (
            config.releaser_mode.effective(true),
            Some(freshcrab::releaser::ModeCap::Testing),
        ),
    };
    let audit_path = freshcrab::releaser::audit_path_for_mode(queue_path, global_dry_run);
    let recorded_at = now_unix();
    let record = if mode == freshcrab::releaser::ReleaserMode::Disabled {
        freshcrab::releaser::run_decision(&audit_path, recorded_at, mode, mode_cap, decision, None)
    } else {
        let geectl_http = match build_geectl_http() {
            Ok(client) => client,
            Err(e) => {
                eprintln!("cannot build the OBS HTTP client: {e}");
                return ExitCode::from(1);
            }
        };
        let scan = match enumerate_instances() {
            Ok(scan) => scan,
            Err(e) => {
                eprintln!("cannot enumerate geectl instances: {e}");
                return ExitCode::from(1);
            }
        };
        let (_label, obs) =
            match resolve_instance_obs_client(&geectl_http, &scan, instance).map(|(label, obs)| {
                (
                    label,
                    obs.with_releaser_policy(
                        config.build_cycle_allowlist.clone(),
                        config.downgrade_overrides.clone(),
                    ),
                )
            }) {
                Ok(resolved) => resolved,
                Err((code, message)) => {
                    eprintln!("{message}");
                    return ExitCode::from(code);
                }
            };
        freshcrab::releaser::run_decision(
            &audit_path,
            recorded_at,
            mode,
            mode_cap,
            decision,
            Some(&obs),
        )
    };
    match record {
        Ok(record) => {
            println!(
                "{}",
                serde_json::to_string(&record).unwrap_or_else(|_| "{}".to_string())
            );
            match record.outcome {
                freshcrab::releaser::DecisionOutcome::Refused { .. } => ExitCode::from(1),
                _ => ExitCode::from(0),
            }
        }
        Err(message) => {
            eprintln!("{message}");
            ExitCode::from(1)
        }
    }
}

fn run_forward_check_cli(
    package: String,
    instance: Option<String>,
    json: bool,
    config_path: &str,
    config_explicit: bool,
) -> ExitCode {
    if !valid_obs_name(&package) {
        eprintln!("invalid package {package:?}: expected a valid OBS package name");
        return ExitCode::from(2);
    }
    let geectl_http = match build_geectl_http() {
        Ok(client) => client,
        Err(e) => {
            eprintln!("cannot build the OBS HTTP client: {e}");
            return ExitCode::from(1);
        }
    };
    // Enumerate once: the alias lookup and the maintenance
    // selection share the scan.
    let scan = match enumerate_instances() {
        Ok(scan) => scan,
        Err(e) => {
            eprintln!("cannot enumerate geectl instances: {e}");
            return ExitCode::from(1);
        }
    };
    let (label, obs) = match resolve_instance_obs_client(&geectl_http, &scan, &instance) {
        Ok(resolved) => resolved,
        Err((code, message)) => {
            eprintln!("{message}");
            return ExitCode::from(code);
        }
    };
    // The maintenance client: the daemon's scan-wide selection,
    // so the plain-credentials setup wires the arm the same way
    // the daemon does. Without one the gateway stays OBS-only and
    // the Gitea arm fails closed.
    let gitea = maintenance_client_for_scan(&scan, &geectl_http);
    let gateway = forward_check_gateway(&obs, gitea.as_ref());
    let downgrade_overrides = match forward_check_downgrade_overrides(config_path, config_explicit)
    {
        Ok(overrides) => overrides,
        Err(message) => {
            eprintln!("{message}");
            return ExitCode::from(1);
        }
    };
    let report = freshcrab::forward_check::check_forward_with_overrides(
        &gateway,
        &package,
        &label,
        &downgrade_overrides,
    );
    if json {
        println!("{}", report.to_json());
    } else {
        print!("{}", report.to_text());
    }
    ExitCode::from(report.exit_code())
}

/// The `gate-stamp-identity` leaf outcome: a capture document
/// (proven or `{}` plus the reason) or a usage refusal. The
/// exit code follows the outcome: 0 proven, 3 unproven, 2
/// usage.
enum GateStampIdentityOutcome {
    Capture(freshcrab::gate_identity::StampIdentityCapture),
    Usage(String),
}

impl GateStampIdentityOutcome {
    fn exit_code(&self) -> u8 {
        match self {
            GateStampIdentityOutcome::Capture(capture) if capture.proven() => 0,
            GateStampIdentityOutcome::Capture(_) => 3,
            GateStampIdentityOutcome::Usage(_) => 2,
        }
    }
}

/// The leaf's capture over one instance scan: each arm
/// resolves only its own client. The OBS arm reads through
/// the `--instance` OBS client (the default instance without
/// one); the maintenance-gitea arm never resolves OBS
/// credentials — `--instance` names the Gitea instance to
/// read the fork head through, the pool-host selection the
/// daemon resolves from `maintenance_gitea_host`, so a setup
/// with two buildable Gitea instances (or no OBS credentials
/// at all) captures through the named one instead of
/// escalating. Without `--instance` the one buildable Gitea
/// instance selects; zero or ambiguous proves nothing with
/// the selection's reason. An unknown `--instance` is usage
/// on either arm.
fn gate_stamp_identity_outcome(
    args: GateStampIdentityArgs,
    http: &dyn geectl::http::HttpClient,
    scan: &InstanceScan,
) -> GateStampIdentityOutcome {
    use freshcrab::gate_identity::{
        StampIdentityCapture, capture_gitea_stamp_identity, capture_obs_stamp_identity,
    };
    let (project, package, tree, gitea_owner, gitea_repo, gitea_branch, instance) = args;
    if let Some(package) = &package
        && !valid_obs_name(package)
    {
        return GateStampIdentityOutcome::Usage(format!(
            "invalid package {package:?}: expected a valid OBS package name"
        ));
    }
    let capture = match (
        project,
        package,
        tree,
        gitea_owner,
        gitea_repo,
        gitea_branch,
    ) {
        (Some(project), Some(package), Some(tree), None, None, None) => {
            let (_label, obs) = match resolve_instance_obs_client(http, scan, &instance) {
                Ok(resolved) => resolved,
                Err((2, message)) => return GateStampIdentityOutcome::Usage(message),
                Err((_code, message)) => {
                    return GateStampIdentityOutcome::Capture(StampIdentityCapture::unproven(
                        message,
                    ));
                }
            };
            capture_obs_stamp_identity(&project, &package, &tree, &mut |expand| {
                if expand {
                    obs.list_files_expanded(&project, &package, None)
                } else {
                    obs.list_files(&project, &package, None, false)
                }
            })
        }
        (None, None, None, Some(owner), Some(repo), Some(branch)) => {
            if let Some(alias) = &instance
                && !scan
                    .instances
                    .iter()
                    .any(|found| found.alias.eq_ignore_ascii_case(alias))
                && !scan
                    .unscannable
                    .iter()
                    .any(|entry| entry.alias.eq_ignore_ascii_case(alias))
            {
                return GateStampIdentityOutcome::Usage(format!(
                    "unknown instance {alias:?}: no such geectl instance"
                ));
            }
            let selection = freshcrab::pipeline::select_maintenance_gitea_client(
                scan,
                http,
                instance.as_deref(),
            );
            match selection.client {
                Some((_alias, gitea)) => {
                    capture_gitea_stamp_identity(&owner, &repo, &branch, &mut || {
                        gitea.branch_head(&owner, &repo, &branch)
                    })
                }
                None => StampIdentityCapture::unproven(selection.error.unwrap_or_else(|| {
                    "no maintenance Gitea instance enumerates to read the fork head through"
                        .to_string()
                })),
            }
        }
        // The clap groups enforce exactly one complete arm.
        _ => {
            return GateStampIdentityOutcome::Usage(
                "gate-stamp-identity needs one complete arm: --project/--package/--tree or --gitea-owner/--gitea-repo/--gitea-branch"
                    .to_string(),
            );
        }
    };
    GateStampIdentityOutcome::Capture(capture)
}

/// The `gate-stamp-identity` leaf: capture the expanded identity
/// a stamped gate tree judged and print it as one JSON document
/// (`source_revs` / `gitea_head_sha` / `reason`). Read-only: it
/// builds the arm's one client, bracket-reads the branch
/// package or reads the fork head, and prints — it files
/// nothing and writes nothing. Exit 0 when an identity is
/// proven, 3 when none could be (the document carries `{}`
/// plus the reason, never a guessed identity), 2 usage. The
/// first failed read stops the capture; nothing is retried.
fn run_gate_stamp_identity_cli(args: GateStampIdentityArgs) -> ExitCode {
    use freshcrab::gate_identity::StampIdentityCapture;
    let print_capture = |capture: StampIdentityCapture| {
        println!("{}", capture.to_json());
        if capture.proven() {
            ExitCode::from(0)
        } else {
            ExitCode::from(3)
        }
    };
    let geectl_http = match build_geectl_http() {
        Ok(client) => client,
        Err(e) => {
            return print_capture(StampIdentityCapture::unproven(format!(
                "cannot build the HTTP client: {e}"
            )));
        }
    };
    let scan = match enumerate_instances() {
        Ok(scan) => scan,
        Err(e) => {
            return print_capture(StampIdentityCapture::unproven(format!(
                "cannot enumerate geectl instances: {e}"
            )));
        }
    };
    let outcome = gate_stamp_identity_outcome(args, &geectl_http, &scan);
    let code = outcome.exit_code();
    match outcome {
        GateStampIdentityOutcome::Capture(capture) => println!("{}", capture.to_json()),
        GateStampIdentityOutcome::Usage(message) => eprintln!("{message}"),
    }
    ExitCode::from(code)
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
                    eprintln!("error: --config needs a path");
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
        eprintln!("error: prioritize needs exactly a handle and a priority");
        print_prioritize_usage(false);
        return ExitCode::from(2);
    }
    // The handle and the priority word are matched as text: a
    // non-UTF8 value is invalid, never silently lossy — the usage
    // error names the value instead of guessing at it.
    let Some(handle) = positional[0].to_str() else {
        eprintln!(
            "error: invalid handle {:?}: must be UTF-8 with no whitespace",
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
                "error: invalid priority {:?} (expected security, hotfix, or routine)",
                positional[1]
            );
            print_prioritize_usage(false);
            return ExitCode::from(2);
        }
    };
    if !freshcrab::config::valid_override_handle(&handle) {
        eprintln!("error: invalid handle {handle:?}: must be non-empty with no whitespace");
        print_prioritize_usage(false);
        return ExitCode::from(2);
    }
    // The mutation is the shared library seam
    // (`config::set_priority_override`): read, upsert, validate,
    // read back, atomic write — the web handler calls the same
    // function, so the CLI cannot drift from it.
    match freshcrab::config::set_priority_override(&config_path, &handle, priority) {
        Ok(stored) => {
            println!("{handle}: {}", stored.as_str());
            ExitCode::from(0)
        }
        Err(e) => {
            eprintln!("{e}");
            ExitCode::from(1)
        }
    }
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
fn resolution_error_message(e: &str) -> String {
    if e.starts_with("invalid GEECTL_OBS_USERNAME") {
        "invalid GEECTL_OBS_USERNAME: expected a valid OBS username".to_string()
    } else if e.starts_with("invalid --project") {
        "invalid --project: expected a valid OBS project name".to_string()
    } else if e == freshcrab::hygiene::MISSING_LOGIN_FOR_MAINTAINED_PROJECT_DISCOVERY {
        // The CLI adds the explicit --project alternative the
        // daemon path cannot offer.
        format!("{e}, or pass explicit --project")
    } else if e.starts_with("project hygiene needs OBS credentials") {
        // The SSH-only policy refusal: static form text naming
        // no login or secret, safe to print as given.
        e.to_string()
    } else if e.starts_with(freshcrab::hygiene::MAINTAINED_PROJECTS_LOOKUP_FAILED) {
        "cannot list maintained projects: the OBS membership lookup failed; nothing was swept"
            .to_string()
    } else {
        "cannot resolve the swept projects".to_string()
    }
}

fn report_resolution_error(e: &str) {
    eprintln!("{}", resolution_error_message(e));
}

/// The `freshcrab hygiene --enforce` starter: run the daemon's
/// cleanup body on demand over the resolved projects — sweep, plan,
/// partition by grace, notify the newly qualified entries, and
/// enforce the due entries — and print what it did as JSON on
/// stdout. The guards are the daemon path's own: the open-requests
/// guard (deletes never force), the 7-day grace, and
/// delivery-gated notifications. Dry-run is the default: the
/// run sweeps, plans, and lists what it would delete, records
/// first-seen and last-run state in the shadow preview, and
/// deletes nothing. `--live` runs it live. The kill switch
/// pauses the run before anything is resolved or read, like
/// the pipeline, and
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
    // Testing resolves the same way (env var > config; the
    // --testing/--no-testing flags are refused for hygiene):
    // FRESHCRAB_TESTING=true suppresses manual enforcement
    // exactly like it suppresses the daemon's, and an invalid
    // value fails before anything is swept.
    let env_testing = std::env::var("FRESHCRAB_TESTING").ok();
    let testing = match resolve_testing(None, env_testing, config.testing) {
        Ok(testing) => testing,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(1);
        }
    };
    let testing = testing.enabled();
    // The token is the enforcement authority: report-only and
    // testing both keep enforcement dry despite `--live`.
    let may_act = freshcrab::live_gate::MayAct::resolve(&config, &dry_run, testing);
    let live = may_act.may_enforce_cleanup();
    if dry_run.live() && config.report_only {
        eprintln!("report_only is on: enforcement stays dry despite --live");
    }
    if dry_run.live() && !config.report_only && testing {
        eprintln!("testing is on: enforcement stays dry despite --live");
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
    // Explicit --project values are CLI input: validate them
    // before the queue opens, so an input error exits without
    // arming the cleanup failure backoff the automatic
    // timer/threshold triggers (which never read this argument)
    // would otherwise wait out. Discovery failures below still
    // back off.
    if let Err(e) = freshcrab::hygiene::validate_explicit_hygiene_projects(&projects) {
        report_resolution_error(&e);
        return ExitCode::from(1);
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
    let (obs_url, credentials) = match obs_credentials_for_default() {
        Ok(credentials) => credentials,
        Err(e) => {
            eprintln!("invalid OBS credentials ({OBS_CREDENTIAL_SOURCES}): {e}");
            return ExitCode::from(1);
        }
    };
    let obs = match obs_client(&geectl_http, &obs_url, &credentials) {
        Ok(obs) => obs,
        Err(e) => {
            eprintln!("cannot build the OBS client: {e}");
            return ExitCode::from(1);
        }
    };

    // The resolution lists the authenticated user's maintained
    // projects through the client above, so the client is built
    // before it. The queue opens before resolution: a failed
    // resolution records the failure backoff on it, and the
    // save below persists that backoff for the automatic
    // triggers, exactly like a failed sweep.
    let mut queue = match Queue::open_for_mode(&queue_path, &dry_run) {
        Ok(queue) => queue,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(1);
        }
    };
    let projects =
        match freshcrab::hygiene::resolve_hygiene_projects_for_obs(&config, &projects, &obs) {
            Ok(projects) => projects,
            Err(e) => {
                let run = freshcrab::daemon::record_cleanup_failure(
                    &mut queue,
                    now_unix,
                    freshcrab::cleanup::CleanupTrigger::Manual,
                    &dry_run,
                );
                if !freshcrab::daemon::save_after_cleanup(&mut queue, &dry_run, &run) {
                    eprintln!("cannot save the queue: cleanup failure backoff not persisted");
                }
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
    let notifier = Notifier::from_env_with_config(&config);
    queue.set_notifier(notifier);
    let run = freshcrab::daemon::run_cleanup_manual(
        &obs, &mut queue, now_unix, may_act, &dry_run, &projects,
    );
    let report = freshcrab::daemon::EnforcementReport::from_run(&run, !live);
    // The save runs whether or not the sweep did: a failed
    // sweep recorded the failure backoff on the queue, and
    // returning before the save would drop it, leaving the
    // automatic triggers to re-run the failing sweep every
    // cycle. On a failed save the first-seen records roll
    // back, the timer stays due and the backoff restores
    // (see `save_after_cleanup`). The report prints either
    // way: a run that happened but did not persist still
    // belongs in the operator's JSON.
    let saved = freshcrab::daemon::save_after_cleanup(&mut queue, &dry_run, &run);
    if !saved {
        eprintln!("cannot save the queue: enforcement state not persisted");
    }
    if !run.swept {
        // The sweep never ran (OBS outage, auth failure): the
        // report says ran false, and the exit is 1 — a failed
        // sweep must not read as a successful empty run.
        eprintln!("hygiene sweep failed: no enforcement ran");
        if print_enforcement_report(&report) != ExitCode::from(0) {
            return ExitCode::from(1);
        }
        return ExitCode::from(1);
    }
    if !saved {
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

/// The `hygiene --rebuild-plan` surface: the dry-run leaf
/// rebuild plan per resolved project as JSON. Read-only: the
/// planner reads the results matrix and dependent evidence
/// and triggers nothing. The kill switch pauses it like the
/// sweeps, printing an empty plan list so callers always get
/// JSON.
fn run_hygiene_rebuild_plan_cli(config_path: String, projects: Vec<String>) -> ExitCode {
    let config = match load_config(&config_path) {
        Ok(config) => config,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(1);
        }
    };
    if config.kill_switch {
        eprintln!("kill switch is on: hygiene rebuild plan paused, nothing planned.");
        println!("[]");
        return ExitCode::from(0);
    }
    let geectl_http = match geectl::http::UreqClient::new(geectl::http::Timeout::default()) {
        Ok(client) => client,
        Err(e) => {
            eprintln!("cannot build the OBS HTTP client: {e}");
            return ExitCode::from(1);
        }
    };
    let (obs_url, credentials) = match obs_credentials_for_default() {
        Ok(credentials) => credentials,
        Err(e) => {
            eprintln!("invalid OBS credentials ({OBS_CREDENTIAL_SOURCES}): {e}");
            return ExitCode::from(1);
        }
    };
    let obs = match obs_client(&geectl_http, &obs_url, &credentials) {
        Ok(obs) => obs,
        Err(e) => {
            eprintln!("cannot build the OBS client: {e}");
            return ExitCode::from(1);
        }
    };
    let projects =
        match freshcrab::hygiene::resolve_hygiene_projects_for_obs(&config, &projects, &obs) {
            Ok(projects) => projects,
            Err(e) => {
                report_resolution_error(&e);
                return ExitCode::from(1);
            }
        };
    eprintln!(
        "hygiene --rebuild-plan (dry-run, triggers nothing): planning {} project(s): {}",
        projects.len(),
        projects.join(", ")
    );
    let mut plans = Vec::new();
    for project in &projects {
        match freshcrab::rebuild_plan::sweep_leaf_rebuild_plan(&obs, project) {
            Ok(plan) => plans.push(plan),
            Err(e) => {
                eprintln!("hygiene rebuild plan failed for {project}: {e}");
                return ExitCode::from(1);
            }
        }
    }
    match serde_json::to_string_pretty(&plans) {
        Ok(json) => println!("{json}"),
        Err(e) => {
            eprintln!("cannot serialize hygiene rebuild plan: {e}");
            return ExitCode::from(1);
        }
    }
    ExitCode::from(0)
}

/// The `hygiene --rebuild-trigger` surface: record stale-leaf
/// observations in the state file and trigger rebuilds only
/// for leaves proven persistent (observed stale at least
/// seven days apart and still stale), capped per project,
/// as JSON. Dry-run by default: would-trigger only and the
/// state lands in the shadow fork. Live triggering needs
/// the daemon's own gate, like `--enforce`: `report_only`
/// and testing keep triggering dry despite `--live`, while
/// sightings still record in the resolved namespace. The
/// kill switch pauses it like the sweeps, printing an empty
/// report list and recording nothing. There is no time
/// override: the run reads the real clock, so eligibility
/// cannot be faked by an operator flag. Exit code 1 when
/// the run refuses, a trigger fails, or triggered leaves
/// could not be forgotten on disk (the report still prints,
/// with `persist_error`).
fn run_hygiene_rebuild_trigger_cli(
    config_path: String,
    projects: Vec<String>,
    state_path: String,
    cli_dry_run: Option<bool>,
) -> ExitCode {
    let config = match load_config(&config_path) {
        Ok(config) => config,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(1);
        }
    };
    // The mode resolves like the enforcement starter (CLI
    // flag > env var > config) and is logged loudly; `live`
    // adds the daemon's own gate — `report_only` and testing
    // keep triggering dry despite an explicit `--live`, the
    // same way they keep enforcement dry.
    let env_dry_run = std::env::var("FRESHCRAB_DRY_RUN").ok();
    let dry_run = match resolve_dry_run(cli_dry_run, env_dry_run, config.dry_run) {
        Ok(dry_run) => dry_run,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(1);
        }
    };
    dry_run.log_mode();
    let env_testing = std::env::var("FRESHCRAB_TESTING").ok();
    let testing = match resolve_testing(None, env_testing, config.testing) {
        Ok(testing) => testing,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(1);
        }
    };
    let testing = testing.enabled();
    // The token is the triggering authority: report-only and
    // testing both keep triggering dry despite `--live`.
    let may_act = freshcrab::live_gate::MayAct::resolve(&config, &dry_run, testing);
    let live = may_act.may_trigger_rebuilds();
    if dry_run.live() && config.report_only {
        eprintln!("report_only is on: rebuild triggering stays dry despite --live");
    }
    if dry_run.live() && !config.report_only && testing {
        eprintln!("testing is on: rebuild triggering stays dry despite --live");
    }
    if config.kill_switch {
        eprintln!(
            "kill switch is on: hygiene rebuild trigger paused, nothing recorded or triggered."
        );
        println!("[]");
        return ExitCode::from(0);
    }
    let geectl_http = match geectl::http::UreqClient::new(geectl::http::Timeout::default()) {
        Ok(client) => client,
        Err(e) => {
            eprintln!("cannot build the OBS HTTP client: {e}");
            return ExitCode::from(1);
        }
    };
    let (obs_url, credentials) = match obs_credentials_for_default() {
        Ok(credentials) => credentials,
        Err(e) => {
            eprintln!("invalid OBS credentials ({OBS_CREDENTIAL_SOURCES}): {e}");
            return ExitCode::from(1);
        }
    };
    let obs = match obs_client(&geectl_http, &obs_url, &credentials) {
        Ok(obs) => obs,
        Err(e) => {
            eprintln!("cannot build the OBS client: {e}");
            return ExitCode::from(1);
        }
    };
    let projects =
        match freshcrab::hygiene::resolve_hygiene_projects_for_obs(&config, &projects, &obs) {
            Ok(projects) => projects,
            Err(e) => {
                report_resolution_error(&e);
                return ExitCode::from(1);
            }
        };
    eprintln!(
        "hygiene --rebuild-trigger ({}): {} project(s): {}; state {state_path}",
        if live {
            "live"
        } else {
            "dry-run, triggers nothing"
        },
        projects.len(),
        projects.join(", ")
    );
    let reports = match freshcrab::rebuild_plan::trigger_persistent_rebuilds(
        &obs,
        &projects,
        std::path::Path::new(&state_path),
        &dry_run,
        may_act,
    ) {
        Ok(reports) => reports,
        Err(e) => {
            eprintln!("hygiene rebuild trigger failed: {e}");
            return ExitCode::from(1);
        }
    };
    // A persist failure still prints the report below: what
    // fired is in the JSON, and the error is loud on stderr
    // so the operator repairs the store before a later live
    // run can re-trigger those leaves.
    for report in &reports {
        if let Some(persist_error) = &report.persist_error {
            eprintln!("hygiene rebuild trigger: {persist_error}");
        }
    }
    let failed = reports
        .iter()
        .any(|report| report.failed.is_some() || report.persist_error.is_some());
    match serde_json::to_string_pretty(&reports) {
        Ok(json) => println!("{json}"),
        Err(e) => {
            eprintln!("cannot serialize hygiene rebuild trigger report: {e}");
            return ExitCode::from(1);
        }
    }
    if failed {
        ExitCode::from(1)
    } else {
        ExitCode::from(0)
    }
}

/// The `freshcrab hygiene` subcommand: run both project-hygiene
/// sweeps report-only over the resolved projects and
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
        let report = freshcrab::hygiene::HygieneReport::new(now_unix, Vec::new());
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
    let (obs_url, credentials) = match obs_credentials_for_default() {
        Ok(credentials) => credentials,
        Err(e) => {
            eprintln!("invalid OBS credentials ({OBS_CREDENTIAL_SOURCES}): {e}");
            return ExitCode::from(1);
        }
    };
    let obs = match obs_client(&geectl_http, &obs_url, &credentials) {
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

// The bin tests build against the library test doubles, so
// they need test-support (enabled in the workspace by the
// self dev-dependency; packaged runs pass --features
// test-support, as packaging strips that dev-dependency).
#[cfg(all(test, feature = "test-support"))]
mod tests {
    use super::*;
    use freshcrab::review_queue::Instance;

    #[test]
    fn one_shot_watcher_opts_in_to_inline_repology_download() {
        // The operator-invoked one-shot check is the only
        // inline shape: its watcher downloads the Repology
        // dump inside a lookup, with state beside the queue
        // file (shadow-seeded in dry-run). Daemon cycles
        // build their own deferred watcher per cycle.
        use freshcrab::collectors::repology_dump::DumpDownloadPolicy;
        let dir = freshcrab::test_support::test_tempdir().unwrap();
        let queue_path = dir.path().join("queue.json");
        let http: &'static freshcrab::http::FakeHttpClient =
            Box::leak(Box::new(freshcrab::http::FakeHttpClient::new()));
        let obs: &'static _ = Box::leak(Box::new(freshcrab::test_support::test_obs_client(http)));
        let dry_run: &'static freshcrab::dry_run::DryRun =
            Box::leak(Box::new(freshcrab::dry_run::DryRun::new(true)));
        let watcher = Watcher::new(http, FactoryClient::new(obs), None, dry_run);
        assert_eq!(
            watcher.repology_download_policy(),
            DumpDownloadPolicy::Deferred
        );
        let watcher = with_one_shot_repology(watcher, queue_path.to_str().unwrap(), dry_run);
        assert_eq!(
            watcher.repology_download_policy(),
            DumpDownloadPolicy::Inline
        );
        assert!(
            dir.path().join("repology.dry-run").is_dir(),
            "dry one-shot seeds the shadow Repology state"
        );
    }

    #[test]
    fn claim_gate_uses_the_resolved_testing_mode() {
        // `testing: true` in the config with `--no-testing`
        // resolves Live; the claim gate must agree with the
        // run instead of computing Testing from the config.
        let config = freshcrab::config::Config {
            testing: true,
            report_only: false,
            ..freshcrab::config::Config::default()
        };
        let live = freshcrab::dry_run::DryRun::new(false);
        assert_eq!(
            claim_gate(&config, &live, &freshcrab::testing::Testing::new(false)),
            freshcrab::live_gate::LiveGate::Live
        );
        // And a resolved testing run over a live config is
        // Testing, not Live.
        let config = freshcrab::config::Config {
            testing: false,
            report_only: false,
            ..freshcrab::config::Config::default()
        };
        assert_eq!(
            claim_gate(&config, &live, &freshcrab::testing::Testing::new(true)),
            freshcrab::live_gate::LiveGate::Testing
        );
    }

    #[test]
    fn forward_check_config_absent_default_and_explicit() {
        let dir = freshcrab::test_support::test_tempdir().unwrap();
        let absent = dir.path().join("absent.yaml");
        let absent = absent.to_str().unwrap();
        assert!(
            forward_check_downgrade_overrides(absent, false)
                .unwrap()
                .is_empty()
        );
        assert!(forward_check_downgrade_overrides(absent, true).is_err());
        // A present valid config carries its decisions; a
        // present invalid one fails.
        let valid = dir.path().join("valid.yaml");
        std::fs::write(
            &valid,
            "downgrade_overrides:\n  - foo@openSUSE:Factory 1.0-0 over 2.0-0 by tom -- bad release\n",
        )
        .unwrap();
        let overrides = forward_check_downgrade_overrides(valid.to_str().unwrap(), false).unwrap();
        assert_eq!(overrides.len(), 1);
        assert_eq!(overrides[0].package, "foo");
        let invalid = dir.path().join("invalid.yaml");
        std::fs::write(&invalid, "downgrade_overrides: null\n").unwrap();
        assert!(forward_check_downgrade_overrides(invalid.to_str().unwrap(), false).is_err());
    }

    #[test]
    fn forward_check_config_metadata_errors_surface() {
        // Only NotFound on the optional default path reads
        // absent. A permission or other metadata error
        // surfaces with path and cause on either path, and
        // an explicit NotFound still fails.
        let not_found = || {
            Err(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                "no such file",
            ))
        };
        assert_eq!(
            forward_check_config_present("config.yaml", false, not_found()),
            Ok(false)
        );
        assert!(forward_check_config_present("config.yaml", true, not_found()).is_err());
        for explicit in [false, true] {
            let denied = Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "permission denied",
            ));
            let err = forward_check_config_present("config.yaml", explicit, denied)
                .expect_err("permission error surfaces");
            assert!(err.contains("config.yaml"), "err: {err}");
            assert!(err.contains("permission denied"), "err: {err}");
        }
        // Through the real filesystem: a config path under a
        // regular file cannot be stat'ed and must not read
        // as the absent default.
        let dir = freshcrab::test_support::test_tempdir().unwrap();
        let file = dir.path().join("not-a-dir");
        std::fs::write(&file, "x").unwrap();
        let under_file = file.join("config.yaml");
        let err = forward_check_downgrade_overrides(under_file.to_str().unwrap(), false)
            .expect_err("stat error surfaces");
        assert!(err.contains("cannot stat config"), "err: {err}");
    }

    #[test]
    #[cfg(unix)]
    fn forward_check_config_dangling_symlink_fails_load() {
        // A dangling symlink is a broken config, not an
        // absent one: the check fails instead of judging
        // without the decisions it was meant to carry.
        let dir = freshcrab::test_support::test_tempdir().unwrap();
        let link = dir.path().join("config.yaml");
        std::os::unix::fs::symlink(dir.path().join("gone.yaml"), &link).unwrap();
        assert!(forward_check_downgrade_overrides(link.to_str().unwrap(), false).is_err());
        assert!(forward_check_downgrade_overrides(link.to_str().unwrap(), true).is_err());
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
    fn check_packages_refuses_project_shaped_and_punctuation_only_entries() {
        for entry in ["devel:foo", "---", "...", "devel:foo/foo"] {
            let packages = Some(vec![entry.to_string()]);
            assert!(check_packages(&packages).is_err(), "{entry}");
        }
        let packages = Some(vec!["foo".to_string(), "gcc-c++".to_string()]);
        assert!(check_packages(&packages).is_ok());
    }

    #[test]
    fn resolution_error_keeps_cli_project_hint() {
        let message = resolution_error_message(
            freshcrab::hygiene::MISSING_LOGIN_FOR_MAINTAINED_PROJECT_DISCOVERY,
        );
        assert!(
            message.ends_with(", or pass explicit --project"),
            "{message}"
        );
        assert!(message.contains("SSH-only"), "{message}");
    }

    #[test]
    fn obs_client_binds_credentials_to_the_configured_url() {
        let http = freshcrab::http::FakeHttpClient::new().with(
            "https://api.suse.example/source/openSUSE:Factory/foo/foo.spec",
            "suse spec",
        );
        let creds = Some(geectl::auth::Credentials::Signature {
            username: "suse-user".to_string(),
            key: geectl::auth::SignatureKey::File("id_ed25519".into()),
        });
        let obs = obs_client(&http, "https://api.suse.example", &creds).expect("client builds");
        // The read reaches the custom base, not production: the
        // FakeHttp only cans the custom URL, so a client pinned to
        // the production API would fail it.
        assert_eq!(
            obs.cat("openSUSE:Factory", "foo", "foo.spec", None)
                .expect("read succeeds"),
            "suse spec"
        );
        assert!(
            http.authed_gets()
                .iter()
                .any(|i| i == "https://api.suse.example/source/openSUSE:Factory/foo/foo.spec"),
            "expected the credentialed read on the custom base, got {:?}",
            http.authed_gets()
        );
    }

    #[test]
    fn guarded_save_retry_retries_a_changed_save_and_exhausts() {
        // The one retry rule: a save that keeps reporting Changed
        // is attempted exactly HEARTBEAT_SAVE_ATTEMPTS times and
        // then errors; a save that lands on the second attempt
        // succeeds after two attempts. Both heartbeat legs read
        // this, so a change to the bound lands once. The sleeper is
        // a no-op: the attempts are real (the closure really reports
        // Changed each time), only the 50 ms backoffs are skipped, so
        // the test pins the exact attempt count without waiting
        // through the 10 x 50 ms budget in real time.
        use std::cell::Cell;
        let path = freshcrab::test_support::tmp_path("guarded");
        let mut queue = freshcrab::queue::Queue::open(&path).unwrap();
        // The file must exist for the Changed reload to succeed.
        queue.save(&freshcrab::dry_run::DryRun::new(false)).unwrap();
        let attempts = Cell::new(0u32);
        let result = guarded_save_retry_with_sleeper(
            "foo",
            &mut queue,
            |_, _| {
                attempts.set(attempts.get() + 1);
                Ok(GuardedSave::Changed)
            },
            &mut |_| {},
        );
        assert!(result.is_err());
        assert_eq!(attempts.get(), HEARTBEAT_SAVE_ATTEMPTS);
        let attempts = Cell::new(0u32);
        let result = guarded_save_retry_with_sleeper(
            "foo",
            &mut queue,
            |_, _| {
                attempts.set(attempts.get() + 1);
                if attempts.get() < 2 {
                    Ok(GuardedSave::Changed)
                } else {
                    Ok(GuardedSave::Written)
                }
            },
            &mut |_| {},
        );
        assert!(result.is_ok());
        assert_eq!(attempts.get(), 2);
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn one_shot_observer_refuses_live_unlimited_budget() {
        // The one-shot path enforces the daemon's budget gate: a
        // live run with both caps unlimited refuses before acting;
        // dry-run and report-only keep unlimited valid; a finite
        // cap runs live.
        let dir = freshcrab::test_support::test_tempdir().unwrap();
        let queue_path = dir.path().join("queue.json");
        let queue_path = queue_path.to_str().unwrap();
        let live = freshcrab::dry_run::DryRun::new(false);
        let dry = freshcrab::dry_run::DryRun::new(true);
        let unlimited = freshcrab::config::Config {
            report_only: false,
            ..freshcrab::config::Config::default()
        };
        assert!(unlimited.observer.token_cap.is_none());
        assert!(unlimited.observer.money_cap_micros.is_none());
        let err = one_shot_observer(&unlimited, queue_path, &live, false).unwrap_err();
        assert!(err.contains("unlimited"), "{err}");
        assert!(one_shot_observer(&unlimited, queue_path, &dry, false).is_ok());
        // A killed run is exempt even with live dry-run
        // settings: the token records the kill switch, so an
        // unlimited observer does not refuse startup.
        let killed = freshcrab::config::Config {
            kill_switch: true,
            report_only: false,
            ..freshcrab::config::Config::default()
        };
        assert!(one_shot_observer(&killed, queue_path, &live, false).is_ok());
        let report_only = freshcrab::config::Config {
            report_only: true,
            ..freshcrab::config::Config::default()
        };
        assert!(one_shot_observer(&report_only, queue_path, &live, false).is_ok());
        let mut finite = freshcrab::config::Config {
            report_only: false,
            ..freshcrab::config::Config::default()
        };
        finite.observer.token_cap = Some(1_000_000);
        assert!(one_shot_observer(&finite, queue_path, &live, false).is_ok());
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

    #[test]
    fn run_queue_action_succeeds_with_the_queue_held_open() {
        // The daemon holds the exclusive queue lock across cycles;
        // an operator action must still land through the coordinated
        // write path — the event and the claim both run while the
        // lock is held, and both land.
        let path = freshcrab::test_support::tmp_path("run-queue-action-held");
        let dry = freshcrab::dry_run::DryRun::new(false);
        let queued = ExternalEvent {
            to: "queued".to_string(),
            agent: "worker-1".to_string(),
            event: "transition".to_string(),
            blocker: None,
            ask: None,
            options: Vec::new(),
            factory_version: Some("1".to_string()),
            upstream_version: Some("2".to_string()),
        };
        run_queue_action(&path, &dry, Notifier::disabled(), |queue| {
            let line = queue.record_external_event("foo", "", &queued, &dry)?;
            Ok((line, true))
        })
        .unwrap();
        // Hold the queue open, like the daemon holding it across
        // cycles: the flock is held for the whole scope.
        let held = Queue::open(&path).unwrap();
        let line = run_queue_action(&path, &dry, Notifier::disabled(), |queue| {
            let line = queue.record_external_event(
                "foo",
                "",
                &ExternalEvent {
                    to: "updating".to_string(),
                    agent: "worker-1".to_string(),
                    event: "transition".to_string(),
                    blocker: None,
                    ask: None,
                    options: Vec::new(),
                    factory_version: None,
                    upstream_version: None,
                },
                &dry,
            )?;
            Ok((line, true))
        })
        .unwrap();
        assert_eq!(line, "foo queued→updating: transition");
        run_queue_action(&path, &dry, Notifier::disabled(), |queue| {
            queue.claim_entry_for("foo", "", "worker-1", None, &dry)?;
            Ok(((), true))
        })
        .unwrap();
        drop(held);
        let reloaded = Queue::open_read(&path).unwrap();
        let entry = reloaded.find("foo").unwrap();
        assert_eq!(entry.status, "in_progress");
        assert_eq!(entry.lock.as_ref().unwrap().locked_by, "worker-1");
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn run_queue_action_survives_a_daemon_save_after_the_cli_action() {
        // The held-open test only proved the CLI action lands
        // while the daemon holds the queue — it never saved the
        // daemon copy afterwards. A daemon save that merges only
        // heartbeat fields into its older snapshot and then replaces
        // the file erases the CLI's entry, lock and journal. The
        // daemon save after the CLI action must keep both changes.
        let path = freshcrab::test_support::tmp_path("run-queue-action-daemon-save");
        let dry = freshcrab::dry_run::DryRun::new(false);
        let queued = ExternalEvent {
            to: "queued".to_string(),
            agent: "worker-1".to_string(),
            event: "transition".to_string(),
            blocker: None,
            ask: None,
            options: Vec::new(),
            factory_version: Some("1".to_string()),
            upstream_version: Some("2".to_string()),
        };
        run_queue_action(&path, &dry, Notifier::disabled(), |queue| {
            let line = queue.record_external_event("foo", "", &queued, &dry)?;
            Ok((line, true))
        })
        .unwrap();
        // Hold the queue open, like the daemon holding it across
        // cycles: the flock is held for the whole scope.
        let mut held = Queue::open(&path).unwrap();
        run_queue_action(&path, &dry, Notifier::disabled(), |queue| {
            let line = queue.record_external_event(
                "foo",
                "",
                &ExternalEvent {
                    to: "updating".to_string(),
                    agent: "worker-1".to_string(),
                    event: "transition".to_string(),
                    blocker: None,
                    ask: None,
                    options: Vec::new(),
                    factory_version: None,
                    upstream_version: None,
                },
                &dry,
            )?;
            Ok((line, true))
        })
        .unwrap();
        run_queue_action(&path, &dry, Notifier::disabled(), |queue| {
            queue.claim_entry_for("foo", "", "worker-1", None, &dry)?;
            Ok(((), true))
        })
        .unwrap();
        // The daemon's own change is a queue-level field the CLI
        // never touches; its save must keep that and adopt the
        // CLI's entry, lock and journal.
        held.set_cleanup_last_run(Some(12345), &dry);
        held.save(&dry).unwrap();
        drop(held);
        let reloaded = Queue::open_read(&path).unwrap();
        assert_eq!(reloaded.cleanup_last_run(), Some(12345));
        let entry = reloaded.find("foo").unwrap();
        assert_eq!(entry.status, "in_progress");
        assert_eq!(entry.lock.as_ref().unwrap().locked_by, "worker-1");
        assert!(entry.events.iter().any(|e| e.to == "updating"));
        assert!(entry.events.iter().any(|e| e.event == "claimed"));
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(format!("{path}.lock"));
    }

    fn leaf_instance(alias: &str, url: &str, obs: bool, gitea: bool) -> Instance {
        Instance {
            alias: alias.to_string(),
            alias_configured: true,
            url: url.to_string(),
            // SSH Signature: the only OBS credential form the
            // SSH-only policy presents.
            obs_credentials: obs.then(|| Credentials::Signature {
                username: "alice".to_string(),
                key: geectl::auth::SignatureKey::File("id_ed25519".into()),
            }),
            gitea_credentials: gitea.then(|| Credentials::Bearer {
                token: "dummy".into(),
            }),
            obs_descriptor: None,
            gitea_descriptor: None,
            obs_error: None,
            devel_gitea_credentials: None,
            gitea_error: None,
        }
    }

    fn leaf_gitea_args(instance: Option<&str>) -> GateStampIdentityArgs {
        (
            None,
            None,
            None,
            Some("alice".to_string()),
            Some("foo".to_string()),
            Some("fix".to_string()),
            instance.map(str::to_string),
        )
    }

    #[test]
    fn gate_stamp_identity_gitea_arm_resolves_no_obs_client() {
        // No OBS credentials anywhere: the fork head still
        // captures through the one buildable Gitea instance,
        // exit 0, the head in the JSON document.
        let head = "0123456789abcdef0123456789abcdef01234567";
        let http = freshcrab::http::FakeHttpClient::new().with(
            "https://src.example/api/v1/repos/alice/foo/branches/fix",
            &format!(r#"{{"name": "fix", "commit": {{"id": "{head}"}}, "protected": false}}"#),
        );
        let scan = InstanceScan {
            instances: vec![leaf_instance("pool", "https://src.example", false, true)],
            unscannable: Vec::new(),
        };
        let outcome = gate_stamp_identity_outcome(leaf_gitea_args(None), &http, &scan);
        assert_eq!(outcome.exit_code(), 0);
        match outcome {
            GateStampIdentityOutcome::Capture(capture) => {
                assert_eq!(capture.identity.gitea_head_sha.as_deref(), Some(head));
                assert!(capture.identity.source_revs.is_empty());
                assert_eq!(capture.reason, None);
                assert!(capture.to_json().contains(head));
            }
            GateStampIdentityOutcome::Usage(message) => panic!("usage: {message}"),
        }
    }

    #[test]
    fn gate_stamp_identity_gitea_instance_names_the_pool_host() {
        // Two buildable Gitea instances: unnamed refuses with
        // the selection reason (exit 3, never a guess), and
        // `--instance` selects the named one — the pool-host
        // selection the daemon resolves from config. An
        // unknown name is usage (exit 2).
        let head = "0123456789abcdef0123456789abcdef01234567";
        let http = freshcrab::http::FakeHttpClient::new().with(
            "https://other.example/api/v1/repos/alice/foo/branches/fix",
            &format!(r#"{{"name": "fix", "commit": {{"id": "{head}"}}, "protected": false}}"#),
        );
        let scan = InstanceScan {
            instances: vec![
                leaf_instance("pool", "https://src.example", false, true),
                leaf_instance("other", "https://other.example", false, true),
            ],
            unscannable: Vec::new(),
        };
        let outcome = gate_stamp_identity_outcome(leaf_gitea_args(None), &http, &scan);
        assert_eq!(outcome.exit_code(), 3);
        match outcome {
            GateStampIdentityOutcome::Capture(capture) => {
                assert!(!capture.proven());
                assert!(
                    capture
                        .reason
                        .as_deref()
                        .is_some_and(|reason| reason.contains("maintenance_gitea_host")),
                    "{:?}",
                    capture.reason
                );
            }
            GateStampIdentityOutcome::Usage(message) => panic!("usage: {message}"),
        }
        let outcome = gate_stamp_identity_outcome(leaf_gitea_args(Some("other")), &http, &scan);
        assert_eq!(outcome.exit_code(), 0);
        match outcome {
            GateStampIdentityOutcome::Capture(capture) => {
                assert_eq!(capture.identity.gitea_head_sha.as_deref(), Some(head));
            }
            GateStampIdentityOutcome::Usage(message) => panic!("usage: {message}"),
        }
        let outcome = gate_stamp_identity_outcome(leaf_gitea_args(Some("nope")), &http, &scan);
        assert_eq!(outcome.exit_code(), 2);
        match outcome {
            GateStampIdentityOutcome::Usage(message) => {
                assert!(message.contains("unknown instance"), "{message}");
            }
            GateStampIdentityOutcome::Capture(capture) => {
                panic!("capture: {:?}", capture.reason)
            }
        }
    }

    #[test]
    fn gate_stamp_identity_obs_arm_brackets_through_the_named_instance() {
        // The OBS arm reads plain, expanded, plain, expanded
        // through the named instance's client and proves the
        // expanded identity for the stamped tree, exit 0.
        let plain = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let body = format!(
            "<directory name=\"foo\" rev=\"5\" vrev=\"1\" srcmd5=\"{plain}\"><entry name=\"foo.spec\" md5=\"cccccccccccccccccccccccccccccccc\" size=\"100\" mtime=\"1700000000\"/><entry name=\"foo.changes\" md5=\"dddddddddddddddddddddddddddddddd\" size=\"100\" mtime=\"1700000000\"/></directory>"
        );
        let http = freshcrab::http::FakeHttpClient::new()
            .with("https://api.opensuse.org/source/home:alice/foo", &body)
            .with(
                "https://api.opensuse.org/source/home:alice/foo?expand=1",
                &body,
            );
        let scan = InstanceScan {
            instances: vec![leaf_instance(
                "staging",
                "https://api.opensuse.org",
                true,
                false,
            )],
            unscannable: Vec::new(),
        };
        let tree = freshcrab::queue::QueueEntry::gate_tree_key(
            &[
                (
                    "foo.spec".to_string(),
                    "cccccccccccccccccccccccccccccccc".to_string(),
                ),
                (
                    "foo.changes".to_string(),
                    "dddddddddddddddddddddddddddddddd".to_string(),
                ),
            ]
            .into_iter()
            .collect(),
        );
        let outcome = gate_stamp_identity_outcome(
            (
                Some("home:alice".to_string()),
                Some("foo".to_string()),
                Some(tree),
                None,
                None,
                None,
                Some("staging".to_string()),
            ),
            &http,
            &scan,
        );
        assert_eq!(outcome.exit_code(), 0);
        match outcome {
            GateStampIdentityOutcome::Capture(capture) => {
                assert_eq!(
                    capture.identity.source_revs.get("foo").map(String::as_str),
                    Some(plain)
                );
                assert_eq!(capture.identity.gitea_head_sha, None);
            }
            GateStampIdentityOutcome::Usage(message) => panic!("usage: {message}"),
        }
    }

    #[test]
    fn gate_stamp_identity_arms_do_not_gate_each_other() {
        // One scan, a Gitea-only instance: the OBS arm naming
        // it proves nothing (no OBS credentials, exit 3) while
        // the Gitea arm captures — and an invalid package or
        // an incomplete arm is usage (exit 2) before any read.
        let head = "0123456789abcdef0123456789abcdef01234567";
        let http = freshcrab::http::FakeHttpClient::new().with(
            "https://src.example/api/v1/repos/alice/foo/branches/fix",
            &format!(r#"{{"name": "fix", "commit": {{"id": "{head}"}}, "protected": false}}"#),
        );
        let scan = InstanceScan {
            instances: vec![leaf_instance("pool", "https://src.example", false, true)],
            unscannable: Vec::new(),
        };
        let outcome = gate_stamp_identity_outcome(
            (
                Some("home:alice".to_string()),
                Some("foo".to_string()),
                Some("0".repeat(64)),
                None,
                None,
                None,
                Some("pool".to_string()),
            ),
            &http,
            &scan,
        );
        assert_eq!(outcome.exit_code(), 3);
        match outcome {
            GateStampIdentityOutcome::Capture(capture) => {
                assert!(
                    capture
                        .reason
                        .as_deref()
                        .is_some_and(|reason| reason.contains("no OBS credentials")),
                    "{:?}",
                    capture.reason
                );
            }
            GateStampIdentityOutcome::Usage(message) => panic!("usage: {message}"),
        }
        assert_eq!(
            gate_stamp_identity_outcome(leaf_gitea_args(Some("pool")), &http, &scan).exit_code(),
            0
        );
        for args in [
            (
                Some("home:alice".to_string()),
                Some("bad/name".to_string()),
                Some("0".repeat(64)),
                None,
                None,
                None,
                None,
            ),
            (None, None, None, None, None, None, None),
            (
                Some("home:alice".to_string()),
                None,
                None,
                None,
                None,
                None,
                None,
            ),
        ] {
            assert_eq!(
                gate_stamp_identity_outcome(args, &http, &scan).exit_code(),
                2
            );
        }
    }

    #[test]
    fn forward_check_maintenance_client_selects_the_scan_wide_gitea_instance() {
        use freshcrab::obs_gateway::ObsGateway;

        // The plain-credentials scan shape: the OBS default
        // carries only OBS credentials, the Gitea default only
        // Gitea credentials — the shape geectl enumeration
        // yields when no [instances] aliases exist. A
        // per-instance lookup would ask the OBS entry for its
        // own Gitea client and come back empty; the scan-wide
        // selection finds the Gitea instance.
        let http = build_geectl_http().expect("the HTTP client builds");
        let scan = InstanceScan {
            instances: vec![
                Instance {
                    alias: "default".to_string(),
                    alias_configured: false,
                    url: "https://api.opensuse.org".to_string(),
                    obs_credentials: Some(Credentials::Signature {
                        username: "alice".to_string(),
                        key: geectl::auth::SignatureKey::File("id_ed25519".into()),
                    }),
                    gitea_credentials: None,
                    obs_descriptor: None,
                    gitea_descriptor: None,
                    obs_error: None,
                    devel_gitea_credentials: None,
                    gitea_error: None,
                },
                Instance {
                    alias: "default".to_string(),
                    alias_configured: false,
                    url: "http://127.0.0.1:9".to_string(),
                    obs_credentials: None,
                    gitea_credentials: Some(Credentials::Bearer {
                        token: "token".into(),
                    }),
                    obs_descriptor: None,
                    gitea_descriptor: None,
                    obs_error: None,
                    devel_gitea_credentials: None,
                    gitea_error: None,
                },
            ],
            unscannable: Vec::new(),
        };
        let obs = obs_client(
            &http,
            "https://api.opensuse.org",
            &Some(Credentials::Signature {
                username: "alice".to_string(),
                key: geectl::auth::SignatureKey::File("id_ed25519".into()),
            }),
        )
        .expect("the OBS client builds");
        let gitea = maintenance_client_for_scan(&scan, &http);
        assert!(
            gitea.is_some(),
            "the scan-wide selection finds the Gitea instance"
        );
        let gateway = forward_check_gateway(&obs, gitea.as_ref());
        let err = gateway
            .maintainership("owner", "repo")
            .expect_err("an unreachable Gitea server errors");
        assert!(
            !err.to_string().contains("no Gitea client configured"),
            "the arm is wired: the read fails on the network, not on a missing arm: {err}"
        );
    }

    #[test]
    fn forward_check_named_instance_client_injects_the_devel_credentials() {
        // The named-instance arm builds its OBS client through
        // forward_check_obs_client: the devel-packages
        // credentials enumeration recorded for the instance are
        // injected, so the index read resolves against the
        // canned index with no ambient credential — the same
        // injection the daemon poll and review-queue arms
        // apply. The canned index serves only the recorded
        // token: with no recorded devel credentials the raw
        // Gitea token stays uninjected and the read fails.
        let http = freshcrab::http::FakeHttpClient::new().with_bearer(
            "https://src.opensuse.org/api/v1/repos/openSUSE/Factory/raw/pkgs/_meta/devel_packages",
            "alias-token",
            "foo devel:bar\n",
        );
        let credentials = Credentials::Signature {
            username: "alice".to_string(),
            key: geectl::auth::SignatureKey::File("id_ed25519".into()),
        };
        let instance = Instance {
            alias: "dual".to_string(),
            alias_configured: true,
            url: "https://api.opensuse.org".to_string(),
            obs_credentials: Some(credentials.clone()),
            gitea_credentials: Some(Credentials::Bearer {
                token: "alias-token".into(),
            }),
            obs_descriptor: None,
            gitea_descriptor: None,
            obs_error: None,
            devel_gitea_credentials: Some(Credentials::Bearer {
                token: "alias-token".into(),
            }),
            gitea_error: None,
        };
        let obs = forward_check_obs_client(&http, &instance, &credentials)
            .expect("the OBS client builds");
        assert_eq!(
            obs.devel_packages_lookup("foo").unwrap(),
            Some(("devel:bar".to_string(), "foo".to_string()))
        );
        let unrecorded = Instance {
            devel_gitea_credentials: None,
            ..instance
        };
        let obs = forward_check_obs_client(&http, &unrecorded, &credentials)
            .expect("the OBS client builds");
        assert!(obs.devel_packages_lookup("foo").is_err());
    }

    #[test]
    fn forward_check_maintenance_client_is_none_without_a_gitea_instance() {
        use freshcrab::obs_gateway::ObsGateway;

        let http = build_geectl_http().expect("the HTTP client builds");
        let scan = InstanceScan {
            instances: vec![Instance {
                alias: "default".to_string(),
                alias_configured: false,
                url: "https://api.opensuse.org".to_string(),
                obs_credentials: Some(Credentials::Signature {
                    username: "alice".to_string(),
                    key: geectl::auth::SignatureKey::File("id_ed25519".into()),
                }),
                gitea_credentials: None,
                obs_descriptor: None,
                gitea_descriptor: None,
                obs_error: None,
                devel_gitea_credentials: None,
                gitea_error: None,
            }],
            unscannable: Vec::new(),
        };
        let obs = obs_client(
            &http,
            "https://api.opensuse.org",
            &Some(Credentials::Signature {
                username: "alice".to_string(),
                key: geectl::auth::SignatureKey::File("id_ed25519".into()),
            }),
        )
        .expect("the OBS client builds");
        let gitea = maintenance_client_for_scan(&scan, &http);
        assert!(gitea.is_none(), "no Gitea instance, no client");
        let gateway = forward_check_gateway(&obs, gitea.as_ref());
        let err = gateway
            .maintainership("owner", "repo")
            .expect_err("no arm errors");
        assert!(
            err.to_string().contains("no Gitea client configured"),
            "without a Gitea instance the arm stays missing: {err}"
        );
    }

    #[test]
    fn forward_check_maintenance_client_refuses_two_buildable_gitea_instances() {
        // Two buildable Gitea instances with no pool host named:
        // picking the first would silently file to whichever
        // sorts first — refuse rather than guess, exactly as the
        // daemon does.
        let http = build_geectl_http().expect("the HTTP client builds");
        let scan = InstanceScan {
            instances: vec![
                Instance {
                    alias: "default".to_string(),
                    alias_configured: false,
                    url: "http://127.0.0.1:9".to_string(),
                    obs_credentials: None,
                    gitea_credentials: Some(Credentials::Bearer {
                        token: "token".into(),
                    }),
                    obs_descriptor: None,
                    gitea_descriptor: None,
                    obs_error: None,
                    devel_gitea_credentials: None,
                    gitea_error: None,
                },
                Instance {
                    alias: "other".to_string(),
                    alias_configured: true,
                    url: "http://127.0.0.1:8".to_string(),
                    obs_credentials: None,
                    gitea_credentials: Some(Credentials::Bearer {
                        token: "token".into(),
                    }),
                    obs_descriptor: None,
                    gitea_descriptor: None,
                    obs_error: None,
                    devel_gitea_credentials: None,
                    gitea_error: None,
                },
            ],
            unscannable: Vec::new(),
        };
        assert!(
            maintenance_client_for_scan(&scan, &http).is_none(),
            "ambiguous Gitea instances refuse to select"
        );
    }
}
