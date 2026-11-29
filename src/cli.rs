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

    /// check only these packages (overrides the config list). Repeated use accumulates.
    #[arg(long, value_name = "pkg", num_args = 1..)]
    pub packages: Option<Vec<String>>,

    /// path to the queue state file
    #[arg(long, value_name = "path", default_value = "queue.json")]
    pub queue: String,

    /// path to the review queue state file
    #[arg(long, value_name = "path", default_value = "review_queue.json")]
    pub review_queue: String,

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
        assert_eq!(cli.review_queue, "review_queue.json");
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
            "bar",
            "--queue",
            "q.json",
            "--review-queue",
            "r.json",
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
        assert_eq!(cli.review_queue, "r.json");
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
}
