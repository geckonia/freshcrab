//! Command-line interface definition for freshcrab.
//!
//! The single source of truth for the flags: the binary parses them
//! here, and the man-page / shell-completion generator drives the
//! same definition (see `cli_command`), so the two can never drift.

use clap::{CommandFactory, Parser};

/// Automatic updater and validator for openSUSE Tumbleweed/Factory.
#[derive(Debug, Parser)]
#[command(
    name = "freshcrab",
    version,
    args_override_self = true,
    about = "Automatic updater and validator for openSUSE Tumbleweed/Factory",
    long_about = "Report-only by default: prints the queue (packages behind on Factory) \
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
    #[arg(long, value_name = "pkg", action = clap::ArgAction::Append)]
    pub packages: Option<Vec<String>>,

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

    #[command(subcommand)]
    pub command: Option<Commands>,
}

/// Subcommands.
#[derive(Debug, clap::Subcommand)]
pub enum Commands {
    /// run both project-hygiene sweeps report-only over the resolved projects and print the findings as JSON
    // Repeated here even though the root setting propagates to
    // subcommands: a repeated hygiene --config must stay last-wins
    // if the root ever drops it.
    #[command(args_override_self = true)]
    Hygiene {
        /// path to config.yaml (default: config.yaml, or the top-level --config when given before hygiene)
        #[arg(long, value_name = "path")]
        config: Option<String>,

        /// sweep this OBS project (repeatable; overrides hygiene_projects in the config)
        #[arg(long, value_name = "project")]
        project: Vec<String>,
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
        assert_eq!(cli.queue, "queue.json");
        assert_eq!(cli.review_ruleset, "review_ruleset.json");
        assert_eq!(cli.review_decide, None);
        assert!(!cli.dry_run);
        assert!(!cli.live);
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
    fn dry_run_flag_parsed() {
        let cli = Cli::try_parse_from(["freshcrab", "--dry-run"]).unwrap();
        assert!(cli.dry_run);
        assert!(!cli.live);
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
    fn dry_run_before_hygiene_parses() {
        let cli = Cli::try_parse_from(["freshcrab", "--dry-run", "hygiene"]).unwrap();
        assert!(cli.dry_run);
        assert!(!cli.live);
        match cli.command {
            Some(Commands::Hygiene { config, project }) => {
                assert_eq!(config, None);
                assert!(project.is_empty());
            }
            _ => panic!("expected the hygiene subcommand"),
        }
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
            Some(Commands::Hygiene { config, project }) => {
                assert_eq!(config.as_deref(), Some("c.yaml"));
                assert_eq!(project, ["a", "b"]);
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
}
