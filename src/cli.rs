//! Command-line interface definition for freshcrab.
//!
//! The single source of truth for the flags: the binary parses them
//! here, and the man-page / shell-completion generator drives the
//! same definition (see `cli_command`), so the two can never drift.

use clap::{ArgGroup, CommandFactory, Parser};

/// Automatic updater and validator for openSUSE Tumbleweed/Factory.
#[derive(Debug, Parser)]
#[command(
    name = "freshcrab",
    version,
    args_override_self = true,
    about = "Automatic updater and validator for openSUSE Tumbleweed/Factory",
    long_about = "Report-only by default: prints the versioned feed envelope (candidates plus coverage) \
        and files nothing. Dry-run mode (default true) is global: the watcher polls the \
        collectors and prints what it WOULD queue, the queue evaluates the dedup rules \
        and prints the decision for each candidate, and the dispatcher logs the would-do \
        plan and the exact SR payload and files nothing. All plan output goes to stderr, \
        so stdout stays machine-readable JSON. Report-only mode gates \
        only the dispatcher: the watcher still runs and produces its \
        entries; in live mode it enqueues and the queue state file is \
        still written."
)]
pub struct Cli {
    /// path to config.yaml
    #[arg(long, value_name = "path", default_value = "config.yaml")]
    pub config: String,

    /// check only these packages (overrides the config list). Repeatable; each use takes one package.
    /// Global: available after a subcommand too (`status --packages foo`).
    #[arg(long, value_name = "pkg", action = clap::ArgAction::Append, global = true)]
    pub packages: Option<Vec<String>>,

    /// check only the packages listed in the file (one per line, `#` comments, blank lines skipped).
    /// Combines with --packages; conflicts with --maintainer.
    /// Global: available after a subcommand too.
    #[arg(
        long,
        value_name = "path",
        global = true,
        conflicts_with = "maintainer"
    )]
    pub packages_file: Option<String>,

    /// check only the packages LOGIN maintains on OBS (membership search, role maintainer).
    /// Conflicts with --packages and --packages-file.
    /// Global: available after a subcommand too.
    #[arg(long, value_name = "login", global = true, conflicts_with_all = ["packages", "packages_file"])]
    pub maintainer: Option<String>,

    /// path to the queue state file
    #[arg(long, value_name = "path", default_value = "queue.json")]
    pub queue: String,

    /// path to the review ruleset file
    #[arg(long, value_name = "path", default_value = "review_ruleset.json")]
    pub review_ruleset: String,

    /// record a human decision (approved | declined | dismissed) on a review item and exit
    #[arg(
        long,
        value_names = ["INSTANCE", "REF", "DECISION"],
        num_args = 3,
        action = clap::ArgAction::Set
    )]
    pub review_decide: Option<Vec<String>>,

    /// force dry-run mode (default)
    #[arg(long, conflicts_with = "live")]
    pub dry_run: bool,

    /// force live mode (writes the queue; overrides config and env)
    #[arg(long, conflicts_with = "dry_run")]
    pub live: bool,

    /// testing mode: do the real work and file nothing (the submitter
    /// holds every filing for human review); overrides config and env
    #[arg(long, conflicts_with = "no_testing")]
    pub testing: bool,

    /// force live filing mode (overrides config and env; cancels --testing)
    #[arg(long, conflicts_with = "testing")]
    pub no_testing: bool,

    #[command(subcommand)]
    pub command: Option<Commands>,
}

/// The known `heartbeat --step` names, in pipeline order: the
/// updater steps (branch, bump, build, validate, file — see
/// `worker/brief.md`, "The step names are fixed") then the review
/// stage names (see `ReviewStage::name`). The Muse live-executor
/// handover step leads them: the executor reports it when the item
/// is handed to the Muse backend, carrying the branch project —
/// without a known step the report is heartbeat-only and the refs
/// never land. Anything else is refused before the
/// report runs.
pub const HEARTBEAT_STEPS: &[&str] = &[
    "handover",
    "branch",
    "spawn", // opencode live-executor spawn step
    "bump",
    "build",
    "validate",
    "file",
    "comment",
    "request-changes",
    "accept",
    "follow-up",
];

/// Subcommands.
#[derive(Debug, clap::Subcommand)]
pub enum Commands {
    /// run both project-hygiene sweeps over the resolved projects and print the findings as JSON; report-only unless --enforce
    // Repeated here even though the root setting propagates to
    // subcommands: a repeated hygiene --config must stay last-wins
    // if the root ever drops it.
    #[command(args_override_self = true)]
    Hygiene {
        /// path to config.yaml (default: config.yaml, or the top-level --config when given before hygiene)
        #[arg(long, value_name = "path")]
        config: Option<String>,

        /// sweep this OBS project (repeatable; overrides the auto-populated project list)
        #[arg(long, value_name = "project")]
        project: Vec<String>,

        /// run the enforcement sweep instead of the report-only sweeps: delete/remove due entries after grace, with the same guards as the daemon path (open-requests guard, grace, delivery-gated notifications). Dry-run by default; pass --live before hygiene for live enforcement (--live is a top-level flag, not a hygiene flag).
        #[arg(long)]
        enforce: bool,
    },

    /// run the daemon loop: poll the forges, ingest submissions as review records, and run the pipeline on the planner schedule, until the monthly budget is spent
    // Repeated here even though the root setting propagates to
    // subcommands: a repeated daemon --config must stay last-wins
    // if the root ever drops it.
    #[command(args_override_self = true)]
    Daemon {
        /// path to config.yaml (default: config.yaml, or the top-level --config when given before daemon)
        #[arg(long, value_name = "path")]
        config: Option<String>,
    },

    /// print the live unified status view: open OBS submit requests and Gitea pull requests across all configured instances, declines first, with STALE checks on the OBS rows, plus the store-read sections from the queue store (held filings, escalated entries, in-progress locks with their step and refs, parked records with their reconciliation state, review action caps)
    // Repeated here even though the root setting propagates to
    // subcommands: a repeated status --limit must stay last-wins
    // if the root ever drops it.
    #[command(args_override_self = true)]
    Status {
        /// path to config.yaml (default: config.yaml, or the top-level --config when given before status)
        #[arg(long, value_name = "path")]
        config: Option<String>,

        /// rows shown per instance (default 40; 0 = uncapped). Declines take at most half the rows so open rows always get a share; when open rows are short, the leftover slots backfill from declines. The cut is announced.
        #[arg(long, value_name = "n", default_value_t = 40)]
        limit: usize,

        /// print the store-read JSON document instead of the live view: open items in the board's open shape, counts, the budget with its attribution breakdown, and the in-flight answer; no live forge scan
        #[arg(long)]
        json: bool,

        /// answer only whether work is in flight, for a restart gate: exit 0 when idle, 1 while work is live; store-read only, so the answer survives a container restart
        #[arg(long)]
        in_flight: bool,
    },

    /// clear the unreadable waits for one package — the retry backoff, cooldown and submitter retry the daemon waits out — and exit; dry-run by default; pass --live before clear-backoff to write (--live is a top-level flag, not a clear-backoff flag)
    #[command(args_override_self = true)]
    ClearBackoff {
        /// the package whose unreadable waits to clear
        #[arg(long, value_name = "pkg")]
        package: String,
    },

    /// record a human decision on an escalated update-queue item and unpark it: the entry returns to pending with the decision attached, and the next dispatch resumes from the unknown step
    Decide {
        /// the package whose escalated entry the decision answers
        #[arg(value_name = "package")]
        package: String,

        /// the fingerprint of the unknown the decision answers (step + question, as recorded on the entry) — a testing review is `testing-review:<tree>`, a graduation decision is `testing-graduation:<package>`
        #[arg(long, value_name = "fingerprint")]
        fingerprint: String,

        /// the decision itself: a value where the answer is one (approve / decline / a value), free text where it is not
        #[arg(long, value_name = "decision")]
        decision: String,

        /// who decided
        #[arg(long, value_name = "who")]
        decided_by: String,

        /// the server-side review-event id (review items: part of the approval-evidence triple with --snapshot-hash)
        #[arg(long, value_name = "id")]
        review_event_id: Option<String>,

        /// the snapshot hash of the exact reviewed revision (review items: part of the approval-evidence triple with --review-event-id)
        #[arg(long, value_name = "hash")]
        snapshot_hash: Option<String>,
    },

    /// stage a verdict grade for a review record: the daemon
    /// reviewer stage records it on the next cycle; dry-run by
    /// default, pass --live before record-verdict to write
    /// (--live is a top-level flag, not a record-verdict flag)
    RecordVerdict {
        /// the instance the record belongs to
        #[arg(value_name = "instance")]
        instance: String,

        /// the reference the verdict grades
        #[arg(value_name = "ref")]
        reference: String,

        /// the role the verdict grades
        #[arg(value_name = "role")]
        role: String,

        /// the verdict: PASS | FIXABLE | BLOCK
        #[arg(value_name = "verdict")]
        verdict: String,

        /// who graded it
        #[arg(value_name = "grader")]
        grader: String,

        /// the grade of the finding the verdict grades: low | nit
        /// (FIXABLE only)
        #[arg(long, value_name = "grade")]
        grade: Option<String>,

        /// the finding touches secrets (FIXABLE only)
        #[arg(long)]
        touches_secrets: bool,

        /// the finding touches authentication (FIXABLE only)
        #[arg(long)]
        touches_auth: bool,

        /// the finding touches secrecy (FIXABLE only)
        #[arg(long)]
        touches_secrecy: bool,

        /// the grade is borderline: escalate to a human for the
        /// grade instead of recording (FIXABLE only)
        #[arg(long)]
        borderline: bool,

        /// the stamp key derived from fresh forge reads
        /// contemporaneous with the grade
        #[arg(long, value_name = "key")]
        stamp_key: String,
    },

    /// report progress on a locked queue item: the live executor calls this per step (and at least every 10 minutes inside a long step); dry-run by default, pass --live before heartbeat to write (--live is a top-level flag, not a heartbeat flag). With --watcher, report watcher liveness instead: touch the backend's liveness file, no queue item involved
    #[command(group(ArgGroup::new("heartbeat_subject").args(["target", "watcher"]).required(true)))]
    Heartbeat {
        /// the package (updater entry) or reference (review record) whose lock reports progress
        #[arg(value_name = "target")]
        target: Option<String>,

        /// the handover backend whose watcher reports liveness (`muse` or `external`): touches `<handover-dir>/<backend>.alive` instead of reporting on a queue item — no target, no step, no refs
        #[arg(long, value_name = "backend", value_parser = ["muse", "external"])]
        watcher: Option<String>,

        /// the pipeline step reached: branch, bump, build, validate, file for updater entries; comment, request-changes, accept, follow-up for review records
        #[arg(long, value_name = "step", conflicts_with = "watcher")]
        step: Option<String>,

        /// the branch project the worker resolved
        #[arg(long, value_name = "project", conflicts_with = "watcher")]
        branch_project: Option<String>,

        /// the gate-stamp tree key for the tree under work
        #[arg(long, value_name = "tree", conflicts_with = "watcher")]
        gate_stamp_tree: Option<String>,

        /// a filing is pending for this item
        #[arg(long, conflicts_with = "watcher")]
        pending_filing: bool,

        /// the instance the item lives on: the reference carries no host and the entry identity is (package, instance), so the same ref or package on two instances is two items — without this, an ambiguous target is refused
        #[arg(long, value_name = "instance", conflicts_with = "watcher")]
        instance: Option<String>,
    },

    /// record one board event for a queue entry, from an external orchestrator: the phase transition lands in the per-entry event journal; dry-run by default, pass --live before event to write (--live is a top-level flag, not an event flag). A queued event for an unknown item creates the entry (needs --factory-version and --upstream-version); --ask opens a decision (waiting-user only) and the notification carries the ask and its options; resolution goes through decide, not --resolve
    Event {
        /// the package whose entry the event records
        #[arg(value_name = "package")]
        package: String,

        /// the board phase the item moves to: queued, updating, gating, reviewing, fixing, ready-to-file, blocked, waiting-user
        #[arg(long, value_name = "phase")]
        to: String,

        /// the worker recording the event (default "external")
        #[arg(long, value_name = "id", default_value = "external")]
        agent: String,

        /// the event name printed in the board's line (default "transition")
        #[arg(long, value_name = "name", default_value = "transition")]
        event: String,

        /// the blocker the event reports, if any
        #[arg(long, value_name = "text")]
        blocker: Option<String>,

        /// the question the human answers (waiting-user only): opens a decision
        #[arg(long, value_name = "text")]
        ask: Option<String>,

        /// the decision options, comma-separated (needs --ask)
        #[arg(long, value_name = "a,b,c", value_delimiter = ',')]
        options: Vec<String>,

        /// the instance the item lives on (the entry identity is (package, instance))
        #[arg(long, value_name = "instance")]
        instance: Option<String>,

        /// the Factory version, for a queued event creating the entry
        #[arg(long, value_name = "version")]
        factory_version: Option<String>,

        /// the upstream version, for a queued event creating the entry
        #[arg(long, value_name = "version")]
        upstream_version: Option<String>,
    },

    /// take the assignment lock on a queue entry for an external worker, so heartbeat, stale reclaim, and content-silence escalation work for it; dry-run by default, pass --live before claim to write (--live is a top-level flag, not a claim flag)
    Claim {
        /// the package whose entry to claim
        #[arg(value_name = "package")]
        package: String,

        /// the worker taking the lock
        #[arg(long, value_name = "id")]
        worker: String,

        /// the run the claim belongs to, recorded in the journal
        #[arg(long, value_name = "id")]
        run: Option<String>,

        /// the instance the item lives on (the entry identity is (package, instance))
        #[arg(long, value_name = "instance")]
        instance: Option<String>,
    },

    /// print the autoforward gate verdict and the forward verdict for one package, from live OBS reads, and exit with the gate verdict's code (0 ELIGIBLE, 3 BLOCKED, 4 NOT_YOURS, 5 UNREADABLE, 6 WRONG-DEVEL, 2 usage); read-only, it files nothing and writes nothing
    ForwardCheck {
        /// the package to check
        #[arg(value_name = "package")]
        package: String,

        /// the OBS instance to check on (default: the default instance)
        #[arg(long, value_name = "instance")]
        instance: Option<String>,

        /// print the verdicts as JSON instead of text
        #[arg(long)]
        json: bool,
    },

    /// record metered tokens for one package and step, from an external watcher: the full split lands in the ledger and the attribution rows; dry-run by default, pass --live before record-tokens to write (--live is a top-level flag, not a record-tokens flag)
    RecordTokens {
        /// the package the tokens belong to
        #[arg(long, value_name = "pkg")]
        package: String,

        /// the step or phase the tokens were spent in
        #[arg(long, value_name = "step")]
        step: String,

        /// the model that spent the tokens (must be priced in the config)
        #[arg(long, value_name = "model")]
        model: String,

        /// the backend that spent the tokens (opencode | muse)
        #[arg(long, value_name = "backend", value_parser = ["opencode", "muse"])]
        backend: String,

        /// uncached input tokens
        #[arg(long, value_name = "n")]
        input: u64,

        /// output tokens
        #[arg(long, value_name = "n")]
        output: u64,

        /// input tokens served from cache
        #[arg(long, value_name = "n", default_value_t = 0)]
        cache_read: u64,

        /// input tokens written to cache
        #[arg(long, value_name = "n", default_value_t = 0)]
        cache_write: u64,
    },
}

/// The `freshcrab-ui` command line: defined here, beside the
/// daemon CLI, so the man/completion generator covers both
/// shipped binaries from the one definition site and the UI
/// binary parses exactly what the assets document.
#[derive(Debug, Parser)]
#[command(
    name = "freshcrab-ui",
    version,
    about = "Web dashboard for the freshcrab daemon, served from its JSON API"
)]
pub struct UiArgs {
    /// Daemon API base URL (http://host:port).
    #[arg(long, default_value = "http://127.0.0.1:8081")]
    pub daemon_url: String,
    /// Bind address for the dashboard (IP literal).
    #[arg(long, default_value = "127.0.0.1")]
    pub bind: String,
    /// Port for the dashboard.
    #[arg(long, default_value_t = 8080)]
    pub port: u16,
}

/// The `freshcrab-ui` clap command, for the asset generator.
pub fn ui_cli_command() -> clap::Command {
    UiArgs::command()
}

/// The shared clap `Command` definition, for the generator.
pub fn cli_command() -> clap::Command {
    Cli::command()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults() {
        let cli = Cli::try_parse_from(["freshcrab"]).unwrap();
        assert_eq!(cli.config, "config.yaml");
        assert_eq!(cli.packages, None);
        assert_eq!(cli.packages_file, None);
        assert_eq!(cli.maintainer, None);
        assert_eq!(cli.queue, "queue.json");
        assert_eq!(cli.review_ruleset, "review_ruleset.json");
        assert_eq!(cli.review_decide, None);
        assert!(!cli.dry_run);
        assert!(!cli.live);
        assert!(!cli.testing);
        assert!(!cli.no_testing);
    }

    #[test]
    fn each_flag_parsed() {
        let cli = Cli::try_parse_from([
            "freshcrab",
            "--config",
            "mine.yaml",
            "--packages",
            "foo",
            "--packages",
            "bar",
            "--queue",
            "q.json",
            "--review-ruleset",
            "rules.json",
            "--live",
        ])
        .unwrap();
        assert_eq!(cli.config, "mine.yaml");
        assert_eq!(
            cli.packages,
            Some(vec!["foo".to_string(), "bar".to_string()])
        );
        assert_eq!(cli.queue, "q.json");
        assert_eq!(cli.review_ruleset, "rules.json");
        assert!(cli.live);
        assert!(!cli.dry_run);
    }

    #[test]
    fn forward_check_full_flags_parsed() {
        let cli = Cli::try_parse_from([
            "freshcrab",
            "forward-check",
            "foo",
            "--instance",
            "staging",
            "--json",
        ])
        .unwrap();
        match cli.command {
            Some(Commands::ForwardCheck {
                package,
                instance,
                json,
            }) => {
                assert_eq!(package, "foo");
                assert_eq!(instance.as_deref(), Some("staging"));
                assert!(json);
            }
            other => panic!("unexpected command: {other:?}"),
        }
    }

    #[test]
    fn forward_check_defaults_to_the_default_instance_and_text() {
        let cli = Cli::try_parse_from(["freshcrab", "forward-check", "foo"]).unwrap();
        match cli.command {
            Some(Commands::ForwardCheck {
                package,
                instance,
                json,
            }) => {
                assert_eq!(package, "foo");
                assert_eq!(instance, None);
                assert!(!json);
            }
            other => panic!("unexpected command: {other:?}"),
        }
    }

    #[test]
    fn forward_check_requires_a_package() {
        let err = Cli::try_parse_from(["freshcrab", "forward-check"]).unwrap_err();
        assert_eq!(err.kind(), clap::error::ErrorKind::MissingRequiredArgument);
    }

    #[test]
    fn forward_check_rejects_an_unknown_flag() {
        let err = Cli::try_parse_from(["freshcrab", "forward-check", "foo", "--live"]).unwrap_err();
        assert_eq!(err.kind(), clap::error::ErrorKind::UnknownArgument);
    }

    #[test]
    fn heartbeat_full_flags_parsed() {
        let cli = Cli::try_parse_from([
            "freshcrab",
            "heartbeat",
            "foo",
            "--step",
            "build",
            "--branch-project",
            "home:alice:branches:foo",
            "--gate-stamp-tree",
            "abc123",
            "--pending-filing",
            "--instance",
            "default",
        ])
        .unwrap();
        match cli.command {
            Some(Commands::Heartbeat {
                target,
                step,
                branch_project,
                gate_stamp_tree,
                pending_filing,
                instance,
                watcher,
            }) => {
                assert_eq!(target.as_deref(), Some("foo"));
                assert_eq!(watcher, None);
                assert_eq!(step.as_deref(), Some("build"));
                assert_eq!(branch_project.as_deref(), Some("home:alice:branches:foo"));
                assert_eq!(gate_stamp_tree.as_deref(), Some("abc123"));
                assert!(pending_filing);
                assert_eq!(instance.as_deref(), Some("default"));
            }
            _ => panic!("expected the heartbeat subcommand"),
        }
    }

    #[test]
    fn heartbeat_steps_are_the_exact_known_set() {
        // Exact set, in pipeline order: a renamed, added or
        // dropped name breaks this test instead of silently
        // passing validation. The head is the Muse live-executor
        // handover step; the tail stays the review stage names
        // (see `ReviewStage::name`).
        assert_eq!(
            HEARTBEAT_STEPS,
            &[
                "handover",
                "branch",
                "spawn",
                "bump",
                "build",
                "validate",
                "file",
                "comment",
                "request-changes",
                "accept",
                "follow-up",
            ]
        );
    }

    #[test]
    fn heartbeat_bare_target_parsed() {
        // A bare heartbeat is a keep-alive: no step, no refs, just
        // the progress timestamp.
        let cli = Cli::try_parse_from(["freshcrab", "heartbeat", "foo"]).unwrap();
        match cli.command {
            Some(Commands::Heartbeat {
                target,
                step,
                branch_project,
                gate_stamp_tree,
                pending_filing,
                instance,
                watcher,
            }) => {
                assert_eq!(target.as_deref(), Some("foo"));
                assert_eq!(watcher, None);
                assert_eq!(step, None);
                assert_eq!(branch_project, None);
                assert_eq!(gate_stamp_tree, None);
                assert!(!pending_filing);
                assert_eq!(instance, None);
            }
            _ => panic!("expected the heartbeat subcommand"),
        }
    }

    #[test]
    fn heartbeat_watcher_flag_parsed() {
        // A watcher liveness report names a backend, never a
        // queue item: no target, no step, no refs.
        let cli = Cli::try_parse_from(["freshcrab", "heartbeat", "--watcher", "external"]).unwrap();
        match cli.command {
            Some(Commands::Heartbeat {
                target,
                step,
                branch_project,
                gate_stamp_tree,
                pending_filing,
                instance,
                watcher,
            }) => {
                assert_eq!(target, None);
                assert_eq!(step, None);
                assert_eq!(branch_project, None);
                assert_eq!(gate_stamp_tree, None);
                assert!(!pending_filing);
                assert_eq!(instance, None);
                assert_eq!(watcher.as_deref(), Some("external"));
            }
            _ => panic!("expected the heartbeat subcommand"),
        }
    }

    #[test]
    fn heartbeat_watcher_muse_parsed() {
        // The other watcher form: the Muse backend.
        let cli = Cli::try_parse_from(["freshcrab", "heartbeat", "--watcher", "muse"]).unwrap();
        match cli.command {
            Some(Commands::Heartbeat {
                target, watcher, ..
            }) => {
                assert_eq!(target, None);
                assert_eq!(watcher.as_deref(), Some("muse"));
            }
            _ => panic!("expected the heartbeat subcommand"),
        }
    }

    #[test]
    fn heartbeat_watcher_unknown_backend_rejected() {
        // Clap knows the allowed values, so an unknown backend
        // is a parse error, not a runtime refusal.
        assert!(Cli::try_parse_from(["freshcrab", "heartbeat", "--watcher", "bogus"]).is_err());
    }

    #[test]
    fn heartbeat_watcher_with_target_rejected() {
        // A liveness report names a backend, never a queue item.
        assert!(
            Cli::try_parse_from(["freshcrab", "heartbeat", "foo", "--watcher", "muse"]).is_err()
        );
    }

    #[test]
    fn heartbeat_watcher_with_per_item_flags_rejected() {
        // Every per-item flag conflicts with --watcher: the
        // report names a watcher, not a queue item.
        for extra in [
            vec!["--step", "build"],
            vec!["--branch-project", "home:alice:branches:foo"],
            vec!["--gate-stamp-tree", "abc123"],
            vec!["--pending-filing"],
            vec!["--instance", "default"],
        ] {
            let mut args = vec!["freshcrab", "heartbeat", "--watcher", "muse"];
            args.extend(extra.iter().copied());
            assert!(
                Cli::try_parse_from(args).is_err(),
                "--watcher with {:?} must be rejected",
                extra
            );
        }
    }

    #[test]
    fn heartbeat_without_target_or_watcher_rejected() {
        // A heartbeat is either a progress report (a target)
        // or a liveness report (--watcher): neither is a
        // parse error.
        assert!(Cli::try_parse_from(["freshcrab", "heartbeat"]).is_err());
    }

    #[test]
    fn dry_run_flag_parsed() {
        let cli = Cli::try_parse_from(["freshcrab", "--dry-run"]).unwrap();
        assert!(cli.dry_run);
        assert!(!cli.live);
    }

    #[test]
    fn testing_flag_parsed() {
        let cli = Cli::try_parse_from(["freshcrab", "--testing"]).unwrap();
        assert!(cli.testing);
        assert!(!cli.dry_run);
        assert!(!cli.live);
    }

    #[test]
    fn no_testing_flag_parsed() {
        let cli = Cli::try_parse_from(["freshcrab", "--no-testing"]).unwrap();
        assert!(cli.no_testing);
        assert!(!cli.testing);
    }

    #[test]
    fn testing_and_no_testing_conflict() {
        let err = Cli::try_parse_from(["freshcrab", "--testing", "--no-testing"]).unwrap_err();
        assert_eq!(err.kind(), clap::error::ErrorKind::ArgumentConflict);
    }

    #[test]
    fn dry_run_and_live_conflict() {
        let err = Cli::try_parse_from(["freshcrab", "--dry-run", "--live"]).unwrap_err();
        assert_eq!(err.kind(), clap::error::ErrorKind::ArgumentConflict);
    }

    #[test]
    fn unknown_argument_rejected() {
        let err = Cli::try_parse_from(["freshcrab", "--nope"]).unwrap_err();
        assert_eq!(err.kind(), clap::error::ErrorKind::UnknownArgument);
    }

    #[test]
    fn config_without_a_value_rejected() {
        let err = Cli::try_parse_from(["freshcrab", "--config"]).unwrap_err();
        assert_eq!(err.kind(), clap::error::ErrorKind::InvalidValue, "{err}");
    }

    #[test]
    fn repeated_config_last_wins() {
        let cli = Cli::try_parse_from([
            "freshcrab",
            "--config",
            "first.yaml",
            "--config",
            "second.yaml",
        ])
        .unwrap();
        assert_eq!(cli.config, "second.yaml");
    }

    #[test]
    fn hygiene_repeated_config_last_wins() {
        // `args_override_self` on the root propagates to subcommands,
        // so a repeated hygiene --config is last-wins like the
        // top-level one — never a duplicate error.
        let cli = Cli::try_parse_from([
            "freshcrab",
            "hygiene",
            "--config",
            "first.yaml",
            "--config",
            "second.yaml",
        ])
        .unwrap();
        match cli.command {
            Some(Commands::Hygiene { config, .. }) => {
                assert_eq!(config.as_deref(), Some("second.yaml"));
            }
            _ => panic!("expected the hygiene subcommand"),
        }
    }

    #[test]
    fn packages_after_status_subcommand() {
        // `--packages` is global: `status --packages foo` parses
        // like the top-level form.
        let cli = Cli::try_parse_from(["freshcrab", "status", "--packages", "foo"]).unwrap();
        assert_eq!(cli.packages, Some(vec!["foo".to_string()]));
        assert!(matches!(cli.command, Some(Commands::Status { .. })));
    }

    #[test]
    fn packages_space_form_does_not_swallow_the_subcommand() {
        // `--packages` takes one value per use, so the `hygiene`
        // after it parses as the subcommand: main's refusal fires
        // instead of the pipeline running with a phantom package.
        let cli = Cli::try_parse_from(["freshcrab", "--packages", "foo", "hygiene"]).unwrap();
        assert_eq!(cli.packages, Some(vec!["foo".to_string()]));
        assert!(matches!(cli.command, Some(Commands::Hygiene { .. })));
    }

    #[test]
    fn packages_multi_value_in_one_occurrence_is_an_error() {
        let err = Cli::try_parse_from(["freshcrab", "--packages", "foo", "bar"]).unwrap_err();
        assert_eq!(
            err.kind(),
            clap::error::ErrorKind::InvalidSubcommand,
            "{err}"
        );
    }

    #[test]
    fn repeated_queue_last_wins() {
        let cli =
            Cli::try_parse_from(["freshcrab", "--queue", "a.json", "--queue", "b.json"]).unwrap();
        assert_eq!(cli.queue, "b.json");
    }

    #[test]
    fn repeated_dry_run_idempotent() {
        let cli = Cli::try_parse_from(["freshcrab", "--dry-run", "--dry-run"]).unwrap();
        assert!(cli.dry_run);
    }

    #[test]
    fn repeated_live_idempotent() {
        let cli = Cli::try_parse_from(["freshcrab", "--live", "--live"]).unwrap();
        assert!(cli.live);
    }

    #[test]
    fn repeated_packages_accumulates() {
        let cli = Cli::try_parse_from(["freshcrab", "--packages", "a", "--packages", "b"]).unwrap();
        assert_eq!(cli.packages, Some(vec!["a".to_string(), "b".to_string()]));
    }

    #[test]
    fn packages_file_parsed() {
        let cli = Cli::try_parse_from(["freshcrab", "--packages-file", "pkgs.txt"]).unwrap();
        assert_eq!(cli.packages_file, Some("pkgs.txt".to_string()));
        assert_eq!(cli.maintainer, None);
    }

    #[test]
    fn maintainer_parsed() {
        let cli = Cli::try_parse_from(["freshcrab", "--maintainer", "alice"]).unwrap();
        assert_eq!(cli.maintainer, Some("alice".to_string()));
        assert_eq!(cli.packages, None);
        assert_eq!(cli.packages_file, None);
    }

    #[test]
    fn maintainer_conflicts_with_packages() {
        let err = Cli::try_parse_from(["freshcrab", "--maintainer", "alice", "--packages", "foo"])
            .unwrap_err();
        assert_eq!(
            err.kind(),
            clap::error::ErrorKind::ArgumentConflict,
            "{err}"
        );
    }

    #[test]
    fn packages_conflicts_with_maintainer() {
        let err = Cli::try_parse_from(["freshcrab", "--packages", "foo", "--maintainer", "alice"])
            .unwrap_err();
        assert_eq!(
            err.kind(),
            clap::error::ErrorKind::ArgumentConflict,
            "{err}"
        );
    }

    #[test]
    fn maintainer_conflicts_with_packages_file() {
        let err = Cli::try_parse_from([
            "freshcrab",
            "--maintainer",
            "alice",
            "--packages-file",
            "pkgs.txt",
        ])
        .unwrap_err();
        assert_eq!(
            err.kind(),
            clap::error::ErrorKind::ArgumentConflict,
            "{err}"
        );
    }

    #[test]
    fn review_decide_happy_path() {
        let cli = Cli::try_parse_from([
            "freshcrab",
            "--review-decide",
            "default",
            "obs:123",
            "approved",
        ])
        .unwrap();
        assert_eq!(
            cli.review_decide,
            Some(vec![
                "default".to_string(),
                "obs:123".to_string(),
                "approved".to_string()
            ])
        );
    }

    #[test]
    fn review_decide_repeated_keeps_last_triple() {
        let cli = Cli::try_parse_from([
            "freshcrab",
            "--review-decide",
            "default",
            "obs:123",
            "approved",
            "--review-decide",
            "other",
            "obs:124",
            "declined",
        ])
        .unwrap();
        assert_eq!(
            cli.review_decide,
            Some(vec![
                "other".to_string(),
                "obs:124".to_string(),
                "declined".to_string()
            ])
        );
    }

    #[test]
    fn review_decide_wrong_arity_is_an_error() {
        let err = Cli::try_parse_from(["freshcrab", "--review-decide", "default", "obs:123"])
            .unwrap_err();
        assert_eq!(
            err.kind(),
            clap::error::ErrorKind::WrongNumberOfValues,
            "{err}"
        );
    }

    #[test]
    fn help_flag_is_a_display_help_error() {
        let err = Cli::try_parse_from(["freshcrab", "--help"]).unwrap_err();
        assert_eq!(err.kind(), clap::error::ErrorKind::DisplayHelp);
        assert!(err.to_string().contains("freshcrab"));
    }

    #[test]
    fn version_flag_is_a_display_version_error() {
        for flag in ["--version", "-V"] {
            let err = Cli::try_parse_from(["freshcrab", flag]).unwrap_err();
            assert_eq!(err.kind(), clap::error::ErrorKind::DisplayVersion, "{flag}");
            assert!(err.to_string().contains(env!("CARGO_PKG_VERSION")));
        }
    }

    #[test]
    fn bare_packages_is_an_error() {
        let err = Cli::try_parse_from(["freshcrab", "--packages"]).unwrap_err();
        assert_eq!(err.kind(), clap::error::ErrorKind::InvalidValue, "{err}");
    }

    #[test]
    fn hyphen_leading_package_value_is_not_a_value() {
        let err = Cli::try_parse_from(["freshcrab", "--packages", "--foo"]).unwrap_err();
        assert_eq!(err.kind(), clap::error::ErrorKind::UnknownArgument, "{err}");
    }

    #[test]
    fn unicode_package_value_is_kept_verbatim() {
        let cli = Cli::try_parse_from(["freshcrab", "--packages", "páčkage-ü"]).unwrap();
        assert_eq!(cli.packages, Some(vec!["páčkage-ü".to_string()]));
    }

    #[test]
    fn empty_package_value_is_kept_verbatim() {
        let cli = Cli::try_parse_from(["freshcrab", "--packages", ""]).unwrap();
        assert_eq!(cli.packages, Some(vec!["".to_string()]));
    }

    #[test]
    fn help_lists_the_hygiene_subcommand() {
        let help = Cli::command().render_long_help().to_string();
        assert!(help.contains("hygiene"), "{help}");
    }

    #[test]
    fn help_lists_the_status_subcommand() {
        let help = Cli::command().render_long_help().to_string();
        assert!(help.contains("status"), "{help}");
    }

    #[test]
    fn help_lists_the_clear_backoff_subcommand() {
        let help = Cli::command().render_long_help().to_string();
        assert!(help.contains("clear-backoff"), "{help}");
    }

    #[test]
    fn clear_backoff_help_says_live_goes_before_the_subcommand() {
        let err = Cli::try_parse_from(["freshcrab", "clear-backoff", "--help"]).unwrap_err();
        assert_eq!(err.kind(), clap::error::ErrorKind::DisplayHelp);
        let help = err.to_string();
        // --live is a top-level flag: the help must say where it
        // goes, or `clear-backoff --live` is clap-rejected.
        assert!(help.contains("before clear-backoff"));
    }

    #[test]
    fn clear_backoff_subcommand_args_parse() {
        let cli = Cli::try_parse_from(["freshcrab", "clear-backoff", "--package", "foo"]).unwrap();
        match cli.command {
            Some(Commands::ClearBackoff { package }) => {
                assert_eq!(package, "foo");
            }
            _ => panic!("expected the clear-backoff subcommand"),
        }
    }

    #[test]
    fn clear_backoff_repeated_package_last_wins() {
        // `args_override_self` on ClearBackoff, like Status: a
        // repeated --package is last-wins, never a duplicate error.
        let cli = Cli::try_parse_from([
            "freshcrab",
            "clear-backoff",
            "--package",
            "foo",
            "--package",
            "bar",
        ])
        .unwrap();
        match cli.command {
            Some(Commands::ClearBackoff { package }) => {
                assert_eq!(package, "bar");
            }
            _ => panic!("expected the clear-backoff subcommand"),
        }
    }

    #[test]
    fn help_lists_the_decide_subcommand() {
        let help = Cli::command().render_long_help().to_string();
        assert!(help.contains("decide"), "{help}");
    }

    #[test]
    fn decide_subcommand_args_parse() {
        let cli = Cli::try_parse_from([
            "freshcrab",
            "decide",
            "foo",
            "--fingerprint",
            "build:why?",
            "--decision",
            "mechanical: retry",
            "--decided-by",
            "tom",
        ])
        .unwrap();
        match cli.command {
            Some(Commands::Decide {
                package,
                fingerprint,
                decision,
                decided_by,
                review_event_id,
                snapshot_hash,
            }) => {
                assert_eq!(package, "foo");
                assert_eq!(fingerprint, "build:why?");
                assert_eq!(decision, "mechanical: retry");
                assert_eq!(decided_by, "tom");
                assert_eq!(review_event_id, None);
                assert_eq!(snapshot_hash, None);
            }
            _ => panic!("expected the decide subcommand"),
        }
    }

    #[test]
    fn decide_subcommand_requires_fingerprint_decision_and_decider() {
        // Each of the three is required: a decision without its
        // unknown, its answer, or its decider records nothing.
        assert!(Cli::try_parse_from(["freshcrab", "decide", "foo"]).is_err());
        assert!(
            Cli::try_parse_from(["freshcrab", "decide", "foo", "--fingerprint", "build:why?"])
                .is_err()
        );
        assert!(
            Cli::try_parse_from([
                "freshcrab",
                "decide",
                "foo",
                "--fingerprint",
                "build:why?",
                "--decision",
                "go"
            ])
            .is_err()
        );
    }

    #[test]
    fn status_config_parses() {
        // Status takes a --config of its own, like Hygiene and
        // Daemon: the caps section reads the named config.
        let cli = Cli::try_parse_from(["freshcrab", "status", "--config", "c.yaml"]).unwrap();
        match cli.command {
            Some(Commands::Status { limit, config, .. }) => {
                assert_eq!(limit, 40);
                assert_eq!(config.as_deref(), Some("c.yaml"));
            }
            _ => panic!("expected the status subcommand"),
        }
    }

    #[test]
    fn status_repeated_config_last_wins() {
        // `args_override_self` on Status, like Hygiene and Daemon:
        // a repeated --config is last-wins, never a duplicate error.
        let cli = Cli::try_parse_from([
            "freshcrab",
            "status",
            "--config",
            "a.yaml",
            "--config",
            "b.yaml",
        ])
        .unwrap();
        match cli.command {
            Some(Commands::Status { limit, config, .. }) => {
                assert_eq!(limit, 40);
                assert_eq!(config.as_deref(), Some("b.yaml"));
            }
            _ => panic!("expected the status subcommand"),
        }
    }

    #[test]
    fn status_subcommand_args_parse() {
        let cli = Cli::try_parse_from(["freshcrab", "status", "--limit", "5"]).unwrap();
        match cli.command {
            Some(Commands::Status { limit, config, .. }) => {
                assert_eq!(limit, 5);
                assert_eq!(config, None);
            }
            _ => panic!("expected the status subcommand"),
        }
    }

    #[test]
    fn status_repeated_limit_last_wins() {
        // `args_override_self` on Status, like Hygiene and Daemon:
        // a repeated --limit is last-wins, never a duplicate error.
        let cli =
            Cli::try_parse_from(["freshcrab", "status", "--limit", "5", "--limit", "20"]).unwrap();
        match cli.command {
            Some(Commands::Status { limit, config, .. }) => {
                assert_eq!(limit, 20);
                assert_eq!(config, None);
            }
            _ => panic!("expected the status subcommand"),
        }
    }

    #[test]
    fn status_help_is_a_display_help_error() {
        let err = Cli::try_parse_from(["freshcrab", "status", "--help"]).unwrap_err();
        assert_eq!(err.kind(), clap::error::ErrorKind::DisplayHelp);
        assert!(err.to_string().contains("status"));
    }

    #[test]
    fn dry_run_before_hygiene_parses() {
        let cli = Cli::try_parse_from(["freshcrab", "--dry-run", "hygiene"]).unwrap();
        assert!(cli.dry_run);
        assert!(!cli.live);
        match cli.command {
            Some(Commands::Hygiene {
                config,
                project,
                enforce,
            }) => {
                assert_eq!(config, None);
                assert!(project.is_empty());
                assert!(!enforce);
            }
            _ => panic!("expected the hygiene subcommand"),
        }
    }

    #[test]
    fn hygiene_enforce_parses() {
        let cli = Cli::try_parse_from(["freshcrab", "hygiene", "--enforce"]).unwrap();
        match cli.command {
            Some(Commands::Hygiene {
                config,
                project,
                enforce,
            }) => {
                assert_eq!(config, None);
                assert!(project.is_empty());
                assert!(enforce);
            }
            _ => panic!("expected the hygiene subcommand"),
        }
    }

    #[test]
    fn hygiene_enforce_with_live_parses() {
        let cli = Cli::try_parse_from(["freshcrab", "--live", "hygiene", "--enforce"]).unwrap();
        assert!(cli.live);
        assert!(!cli.dry_run);
        match cli.command {
            Some(Commands::Hygiene { enforce, .. }) => {
                assert!(enforce);
            }
            _ => panic!("expected the hygiene subcommand"),
        }
    }

    #[test]
    fn hygiene_enforce_repeated_idempotent() {
        let cli = Cli::try_parse_from(["freshcrab", "hygiene", "--enforce", "--enforce"]).unwrap();
        match cli.command {
            Some(Commands::Hygiene { enforce, .. }) => {
                assert!(enforce);
            }
            _ => panic!("expected the hygiene subcommand"),
        }
    }

    #[test]
    fn hygiene_enforce_help_lists_the_flag() {
        let err = Cli::try_parse_from(["freshcrab", "hygiene", "--help"]).unwrap_err();
        assert_eq!(err.kind(), clap::error::ErrorKind::DisplayHelp);
        let help = err.to_string();
        assert!(help.contains("--enforce"));
        // --live is a top-level flag: the help must say where it
        // goes, or `hygiene --enforce --live` is clap-rejected.
        assert!(help.contains("before hygiene"));
    }

    #[test]
    fn hygiene_subcommand_args_parse() {
        let cli = Cli::try_parse_from([
            "freshcrab",
            "hygiene",
            "--config",
            "c.yaml",
            "--project",
            "a",
            "--project",
            "b",
        ])
        .unwrap();
        match cli.command {
            Some(Commands::Hygiene {
                config,
                project,
                enforce,
            }) => {
                assert_eq!(config.as_deref(), Some("c.yaml"));
                assert_eq!(project, ["a", "b"]);
                assert!(!enforce);
            }
            _ => panic!("expected the hygiene subcommand"),
        }
    }

    #[test]
    fn top_level_config_before_hygiene_parses() {
        let cli = Cli::try_parse_from(["freshcrab", "--config", "c.yaml", "hygiene"]).unwrap();
        assert_eq!(cli.config, "c.yaml");
        assert!(matches!(cli.command, Some(Commands::Hygiene { .. })));
    }

    #[test]
    fn hygiene_help_is_a_display_help_error() {
        let err = Cli::try_parse_from(["freshcrab", "hygiene", "--help"]).unwrap_err();
        assert_eq!(err.kind(), clap::error::ErrorKind::DisplayHelp);
        assert!(err.to_string().contains("hygiene"));
    }

    #[test]
    fn daemon_repeated_config_last_wins() {
        // `args_override_self` on the root propagates to subcommands,
        // so a repeated daemon --config is last-wins like the
        // top-level one — never a duplicate error.
        let cli = Cli::try_parse_from([
            "freshcrab",
            "daemon",
            "--config",
            "first.yaml",
            "--config",
            "second.yaml",
        ])
        .unwrap();
        match cli.command {
            Some(Commands::Daemon { config }) => {
                assert_eq!(config.as_deref(), Some("second.yaml"));
            }
            _ => panic!("expected the daemon subcommand"),
        }
    }

    #[test]
    fn daemon_subcommand_args_parse() {
        let cli = Cli::try_parse_from(["freshcrab", "daemon", "--config", "c.yaml"]).unwrap();
        match cli.command {
            Some(Commands::Daemon { config }) => {
                assert_eq!(config.as_deref(), Some("c.yaml"));
            }
            _ => panic!("expected the daemon subcommand"),
        }
    }

    #[test]
    fn top_level_config_before_daemon_parses() {
        let cli = Cli::try_parse_from(["freshcrab", "--config", "c.yaml", "daemon"]).unwrap();
        assert_eq!(cli.config, "c.yaml");
        assert!(matches!(cli.command, Some(Commands::Daemon { .. })));
    }

    #[test]
    fn daemon_help_is_a_display_help_error() {
        let err = Cli::try_parse_from(["freshcrab", "daemon", "--help"]).unwrap_err();
        assert_eq!(err.kind(), clap::error::ErrorKind::DisplayHelp);
        assert!(err.to_string().contains("daemon"));
    }

    /// Read a deployment file from the repo (quadlet unit, Containerfile).
    fn deployment_file(name: &str) -> String {
        std::fs::read_to_string(format!(
            "{}/contrib/quadlet/{name}",
            env!("CARGO_MANIFEST_DIR")
        ))
        .unwrap()
    }

    #[test]
    fn quadlet_unit_exec_is_a_valid_daemon_invocation() {
        // The deployed daemon is the image ENTRYPOINT composed with
        // the unit Exec: podman runs ENTRYPOINT + Exec, so Exec holds
        // args only. A binary name in Exec would compose to
        // (freshcrab, freshcrab, daemon, ...) and clap would exit 2,
        // so the test composes the two exactly like podman does.
        let containerfile = deployment_file("Containerfile");
        let entrypoint = containerfile
            .lines()
            .find_map(|line| line.strip_prefix("ENTRYPOINT "))
            .expect("Containerfile has no ENTRYPOINT");
        let argv0 = entrypoint
            .trim()
            .trim_start_matches('[')
            .trim_end_matches(']')
            .trim()
            .trim_matches('"');
        assert!(
            argv0.ends_with("freshcrab"),
            "Containerfile ENTRYPOINT is not the freshcrab binary: {entrypoint}"
        );
        let unit = deployment_file("freshcrab.container");
        let exec = unit
            .lines()
            .find_map(|line| line.strip_prefix("Exec="))
            .expect("quadlet unit has no Exec line");
        // Args-only: the first token is an argument, not the binary.
        assert_ne!(
            exec.split_whitespace().next(),
            Some("freshcrab"),
            "quadlet Exec must be args-only (ENTRYPOINT supplies argv[0]): {exec}"
        );
        let mut argv: Vec<&str> = vec![argv0];
        argv.extend(exec.split_whitespace());
        let cli = Cli::try_parse_from(argv).unwrap();
        // The queue store is named explicitly, inside the state
        // volume: the relative default would land wherever the
        // image WORKDIR happens to be, which the read-only unit
        // does not guarantee writable. The review ruleset rides
        // the read-only config volume beside config.yaml.
        assert_eq!(cli.queue, "/var/lib/freshcrab/queue.json");
        assert_eq!(cli.review_ruleset, "/etc/freshcrab/review_ruleset.json");
        match cli.command {
            Some(Commands::Daemon { config }) => {
                assert_eq!(config.as_deref(), Some("/etc/freshcrab/config.yaml"));
            }
            _ => panic!("quadlet Exec is not a daemon invocation: {exec}"),
        }
        // The image CMD is the same invocation, so running the
        // image without the unit names the same state paths.
        let cmd = containerfile
            .lines()
            .find_map(|line| line.strip_prefix("CMD "))
            .expect("Containerfile has no CMD");
        let cmd_args: Vec<&str> = cmd
            .trim()
            .trim_start_matches('[')
            .trim_end_matches(']')
            .split(',')
            .map(|arg| arg.trim().trim_matches('"'))
            .collect();
        assert_eq!(
            cmd_args,
            exec.split_whitespace().collect::<Vec<_>>(),
            "Containerfile CMD and quadlet Exec name different daemon invocations"
        );
    }

    #[test]
    fn quadlet_unit_wires_daemon_secrets_and_state_volume() {
        // Every fixed credential name the daemon reads is wired
        // as a podman secret targeting that environment name.
        // The names the unit cannot list (the OBS API key, the
        // per-alias, per-host and provider names) are added by
        // drop-in; the README documents it, and the test pins
        // that documentation.
        let unit = deployment_file("freshcrab.container");
        let mut secrets: Vec<(&str, &str)> = Vec::new();
        for line in unit.lines() {
            let Some(spec) = line.strip_prefix("Secret=") else {
                continue;
            };
            let mut parts = spec.split(',');
            let name = parts.next().unwrap_or("");
            let target = parts
                .find_map(|part| part.strip_prefix("target="))
                .unwrap_or_else(|| panic!("quadlet Secret has no target: {line}"));
            assert!(
                spec.contains(",type=env,"),
                "quadlet Secret is not an environment secret: {line}"
            );
            secrets.push((name, target));
        }
        let expected: &[(&str, &str)] = &[
            ("freshcrab-geectl-obs-username", "GEECTL_OBS_USERNAME"),
            ("freshcrab-geectl-obs-password", "GEECTL_OBS_PASSWORD"),
            ("freshcrab-gitea-token", "GEECTL_GITEA_TOKEN"),
            ("freshcrab-bugzilla-api-key", "BUGZILLA_API_KEY"),
            ("freshcrab-redmine-api-key", "REDMINE_API_KEY"),
            ("freshcrab-github-token", "GITHUB_TOKEN"),
            ("freshcrab-gitlab-token", "GITLAB_TOKEN"),
            ("freshcrab-jira-user", "JIRA_USER"),
            ("freshcrab-jira-token", "JIRA_TOKEN"),
            (
                "freshcrab-discord-webhook-url",
                "FRESHCRAB_DISCORD_WEBHOOK_URL",
            ),
            ("freshcrab-slack-webhook-url", "FRESHCRAB_SLACK_WEBHOOK_URL"),
        ];
        assert_eq!(secrets, expected, "quadlet secret wiring drifted");

        // The queue path's directory is a writable volume mount
        // and the ruleset's directory is the read-only config
        // mount, so the Exec paths and the volumes cannot drift
        // apart.
        let volumes: Vec<(&str, bool)> = unit
            .lines()
            .filter_map(|line| line.strip_prefix("Volume="))
            .map(|volume| {
                let mut parts = volume.split(':');
                let _source = parts.next().unwrap_or("");
                let dest = parts.next().unwrap_or("");
                let read_only = parts.any(|opt| opt.split(',').any(|o| o == "ro"));
                (dest, read_only)
            })
            .collect();
        assert!(
            volumes.contains(&("/var/lib/freshcrab", false)),
            "state volume is not mounted writable at the queue directory: {volumes:?}"
        );
        assert!(
            volumes.contains(&("/etc/freshcrab", true)),
            "config volume is not mounted read-only at the config directory: {volumes:?}"
        );

        // The README provisions every wired secret and documents
        // the drop-in for the names the unit cannot list: the
        // OBS API key alternative, per-alias and per-host tokens,
        // and the provider key.
        let readme = deployment_file("README.md");
        for (name, target) in expected {
            assert!(
                readme.contains(name),
                "quadlet README does not provision secret {name}"
            );
            assert!(
                readme.contains(target),
                "quadlet README does not name credential {target}"
            );
        }
        for needle in [
            "freshcrab.container.d",
            "GEECTL_OBS_APIKEY",
            "GEECTL_OBS_USERNAME_<ALIAS>",
            "GEECTL_GITEA_TOKEN_<ALIAS>",
            "GITHUB_TOKEN_<HOST>",
            "GITLAB_TOKEN_<HOST>",
            "<PROVIDER>_API_KEY",
            "/var/lib/freshcrab/queue.json",
            "review_ruleset.json",
        ] {
            assert!(
                readme.contains(needle),
                "quadlet README does not document {needle}"
            );
        }
    }

    #[test]
    fn quadlet_ui_unit_is_secretless_and_points_at_the_daemon_api() {
        // The dashboard unit is the secret boundary of the split:
        // same image, its own entrypoint, and no Secret= or
        // Volume= lines at all — forge credentials and state stay
        // in the daemon unit. Its Exec names the daemon API the
        // daemon unit serves on loopback.
        let unit = deployment_file("freshcrab-ui.container");
        for line in unit.lines() {
            assert!(
                !line.starts_with("Secret=") && !line.starts_with("Volume="),
                "freshcrab-ui unit must hold no secrets or volumes: {line}"
            );
        }
        assert!(
            unit.contains("Entrypoint=/usr/local/bin/freshcrab-ui"),
            "freshcrab-ui unit entrypoint missing"
        );
        let exec = unit
            .lines()
            .find_map(|line| line.strip_prefix("Exec="))
            .expect("freshcrab-ui unit has no Exec line");
        assert!(
            exec.contains("--daemon-url http://127.0.0.1:8081"),
            "freshcrab-ui Exec does not name the daemon API: {exec}"
        );
        assert!(
            exec.contains("--port 8080"),
            "freshcrab-ui Exec does not name the dashboard port: {exec}"
        );
        let containerfile = deployment_file("Containerfile");
        assert!(
            containerfile.contains("/usr/local/bin/freshcrab-ui"),
            "Containerfile does not ship freshcrab-ui"
        );
    }

    #[test]
    fn containerfile_workdir_is_a_writable_state_mount() {
        // The unit runs ReadOnly and names the queue store and
        // review ruleset absolutely; the state beside the queue
        // file and any relative-path default land in the image
        // WORKDIR: it must be a path the unit mounts writable, or
        // every state write fails with EROFS.
        let containerfile = deployment_file("Containerfile");
        // The runtime stage is the last WORKDIR in the file (the
        // build stage has its own).
        let workdir = containerfile
            .lines()
            .filter_map(|line| line.strip_prefix("WORKDIR "))
            .next_back()
            .expect("Containerfile runtime stage has no WORKDIR")
            .trim();
        let unit = deployment_file("freshcrab.container");
        let writable = unit
            .lines()
            .filter_map(|line| line.strip_prefix("Volume="))
            .any(|volume| {
                let mut parts = volume.split(':');
                let dest = parts.nth(1).unwrap_or("");
                let opts: Vec<&str> = parts.collect();
                dest == workdir && !opts.iter().any(|opt| opt.split(',').any(|o| o == "ro"))
            });
        assert!(
            writable,
            "Containerfile WORKDIR {workdir} is not mounted writable by the quadlet unit"
        );
    }

    #[test]
    fn containerfile_ships_no_system_ca_store() {
        // TLS roots come from the Cargo tree (ureq rustls +
        // webpki-roots), never the system store: a ca-certificates
        // layer is dead weight and a CVE surface, so the
        // Containerfile must not install it.
        let containerfile = deployment_file("Containerfile");
        assert!(
            !containerfile.contains("ca-certificates"),
            "Containerfile installs ca-certificates, but TLS uses the bundled webpki-roots"
        );
    }

    #[test]
    fn record_verdict_parsed() {
        let key = "a".repeat(64);
        let cli = Cli::try_parse_from([
            "freshcrab",
            "record-verdict",
            "default",
            "obs:42",
            "contributor",
            "FIXABLE",
            "ocr",
            "--grade",
            "low",
            "--stamp-key",
            key.as_str(),
        ])
        .unwrap();
        match cli.command {
            Some(Commands::RecordVerdict {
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
            }) => {
                assert_eq!(instance, "default");
                assert_eq!(reference, "obs:42");
                assert_eq!(role, "contributor");
                assert_eq!(verdict, "FIXABLE");
                assert_eq!(grader, "ocr");
                assert_eq!(grade.as_deref(), Some("low"));
                assert!(!touches_secrets);
                assert!(!touches_auth);
                assert!(!touches_secrecy);
                assert!(!borderline);
                assert_eq!(stamp_key, key);
            }
            _ => panic!("expected the record-verdict subcommand"),
        }
    }

    #[test]
    fn record_verdict_flags_parsed() {
        let key = "a".repeat(64);
        let cli = Cli::try_parse_from([
            "freshcrab",
            "record-verdict",
            "default",
            "obs:42",
            "contributor",
            "FIXABLE",
            "ocr",
            "--grade",
            "nit",
            "--touches-secrets",
            "--touches-auth",
            "--touches-secrecy",
            "--borderline",
            "--stamp-key",
            key.as_str(),
        ])
        .unwrap();
        match cli.command {
            Some(Commands::RecordVerdict {
                touches_secrets,
                touches_auth,
                touches_secrecy,
                borderline,
                ..
            }) => {
                assert!(touches_secrets);
                assert!(touches_auth);
                assert!(touches_secrecy);
                assert!(borderline);
            }
            _ => panic!("expected the record-verdict subcommand"),
        }
    }

    #[test]
    fn record_verdict_without_stamp_key_rejected() {
        let err = Cli::try_parse_from([
            "freshcrab",
            "record-verdict",
            "default",
            "obs:42",
            "contributor",
            "FIXABLE",
            "ocr",
            "--grade",
            "low",
        ])
        .unwrap_err();
        assert_eq!(err.kind(), clap::error::ErrorKind::MissingRequiredArgument);
    }

    #[test]
    fn record_verdict_missing_positional_rejected() {
        let key = "a".repeat(64);
        let err = Cli::try_parse_from([
            "freshcrab",
            "record-verdict",
            "default",
            "obs:42",
            "contributor",
            "FIXABLE",
            "--grade",
            "low",
            "--stamp-key",
            key.as_str(),
        ])
        .unwrap_err();
        assert_eq!(err.kind(), clap::error::ErrorKind::MissingRequiredArgument);
    }

    #[test]
    fn status_json_and_in_flight_flags_parsed() {
        let cli = Cli::try_parse_from(["freshcrab", "status", "--json"]).unwrap();
        match cli.command {
            Some(Commands::Status {
                json, in_flight, ..
            }) => {
                assert!(json);
                assert!(!in_flight);
            }
            _ => panic!("expected the status subcommand"),
        }
        let cli = Cli::try_parse_from(["freshcrab", "status", "--in-flight", "--json"]).unwrap();
        match cli.command {
            Some(Commands::Status {
                json, in_flight, ..
            }) => {
                assert!(json);
                assert!(in_flight);
            }
            _ => panic!("expected the status subcommand"),
        }
    }

    #[test]
    fn event_full_flags_parsed() {
        let cli = Cli::try_parse_from([
            "freshcrab",
            "event",
            "foo",
            "--to",
            "waiting-user",
            "--agent",
            "worker-1",
            "--event",
            "ask",
            "--blocker",
            "no devel project",
            "--ask",
            "which unblock path?",
            "--options",
            "drop it,ship it",
            "--instance",
            "default",
        ])
        .unwrap();
        match cli.command {
            Some(Commands::Event {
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
            }) => {
                assert_eq!(package, "foo");
                assert_eq!(to, "waiting-user");
                assert_eq!(agent, "worker-1");
                assert_eq!(event, "ask");
                assert_eq!(blocker.as_deref(), Some("no devel project"));
                assert_eq!(ask.as_deref(), Some("which unblock path?"));
                assert_eq!(options, vec!["drop it".to_string(), "ship it".to_string()]);
                assert_eq!(instance.as_deref(), Some("default"));
                assert!(factory_version.is_none());
                assert!(upstream_version.is_none());
            }
            _ => panic!("expected the event subcommand"),
        }
    }

    #[test]
    fn event_defaults_parsed() {
        let cli = Cli::try_parse_from(["freshcrab", "event", "foo", "--to", "updating"]).unwrap();
        match cli.command {
            Some(Commands::Event { agent, event, .. }) => {
                assert_eq!(agent, "external");
                assert_eq!(event, "transition");
            }
            _ => panic!("expected the event subcommand"),
        }
    }

    #[test]
    fn event_missing_to_rejected() {
        let err = Cli::try_parse_from(["freshcrab", "event", "foo"]).unwrap_err();
        assert_eq!(err.kind(), clap::error::ErrorKind::MissingRequiredArgument);
    }

    #[test]
    fn claim_flags_parsed() {
        let cli = Cli::try_parse_from([
            "freshcrab",
            "claim",
            "foo",
            "--worker",
            "worker-1",
            "--run",
            "run-9",
        ])
        .unwrap();
        match cli.command {
            Some(Commands::Claim {
                package,
                worker,
                run,
                instance,
            }) => {
                assert_eq!(package, "foo");
                assert_eq!(worker, "worker-1");
                assert_eq!(run.as_deref(), Some("run-9"));
                assert!(instance.is_none());
            }
            _ => panic!("expected the claim subcommand"),
        }
    }

    #[test]
    fn record_tokens_flags_parsed() {
        let cli = Cli::try_parse_from([
            "freshcrab",
            "record-tokens",
            "--package",
            "foo",
            "--step",
            "build",
            "--model",
            "test-model",
            "--backend",
            "opencode",
            "--input",
            "100",
            "--output",
            "50",
            "--cache-read",
            "20",
            "--cache-write",
            "5",
        ])
        .unwrap();
        match cli.command {
            Some(Commands::RecordTokens {
                package,
                step,
                model,
                backend,
                input,
                output,
                cache_read,
                cache_write,
            }) => {
                assert_eq!(package, "foo");
                assert_eq!(step, "build");
                assert_eq!(model, "test-model");
                assert_eq!(backend, "opencode");
                assert_eq!(input, 100);
                assert_eq!(output, 50);
                assert_eq!(cache_read, 20);
                assert_eq!(cache_write, 5);
            }
            _ => panic!("expected the record-tokens subcommand"),
        }
    }

    #[test]
    fn record_tokens_rejects_an_unknown_backend() {
        // The backend is a closed vocabulary (opencode | muse):
        // a mistyped backend must fail parsing (exit 2), never
        // land as a bogus key in the attribution rows.
        assert!(
            Cli::try_parse_from([
                "freshcrab",
                "record-tokens",
                "--package",
                "foo",
                "--step",
                "build",
                "--model",
                "test-model",
                "--backend",
                "opencod",
                "--input",
                "100",
                "--output",
                "50",
            ])
            .is_err()
        );
    }
}
