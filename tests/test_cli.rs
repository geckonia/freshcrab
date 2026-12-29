//! CLI stream/exit contracts, run against the real binary: `--help` and
//! `--version` print to stdout and exit 0; a parse error prints to
//! stderr and exits 2 with nothing on stdout. Clap handles all three
//! during parsing, before any config is read, so the tests need no
//! fixtures.

// Uses the test doubles: packaging strips the path-only self
// dev-dependency that enables test-support in the workspace,
// so packaged runs need cargo test --features test-support.
#![cfg(feature = "test-support")]

use std::process::{Command, Stdio};

/// The empty home the spawned binary sees: one directory per test
/// process, created on first use. It is left behind empty: the test
/// process has no teardown hook, and the directory never holds
/// anything (the child only reads config from it).
fn empty_home() -> &'static std::path::Path {
    static HOME: std::sync::OnceLock<std::path::PathBuf> = std::sync::OnceLock::new();
    HOME.get_or_init(|| {
        freshcrab::test_support::test_tmp_fixture_dir("freshcrab-test-cli-home").unwrap()
    })
}

fn freshcrab() -> Command {
    // Hermetic spawn: the child inherits no environment and sees a
    // deliberately empty HOME, so it can never read the machine's
    // real geectl config file or credentials. Without this, the
    // status tests run the live view against whatever instances
    // the machine configures and search those forges over the
    // network. HOME must be set, not merely cleared: geectl errors
    // when neither HOME nor XDG_CONFIG_HOME locates a config
    // directory, so an unset HOME fails the view instead of
    // rendering "no scannable instances".
    let home = empty_home();
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_freshcrab"));
    cmd.env_clear();
    cmd.env("HOME", home);
    cmd.env("XDG_CONFIG_HOME", home.join(".config"));
    cmd
}

#[test]
fn help_goes_to_stdout_and_exits_zero() {
    let out = freshcrab()
        .arg("--help")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .unwrap();
    assert!(out.status.success());
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert!(stdout.contains("freshcrab"));
    assert!(out.stderr.is_empty());
}

#[test]
fn version_goes_to_stdout_and_exits_zero() {
    let out = freshcrab()
        .arg("--version")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .unwrap();
    assert!(out.status.success());
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert!(stdout.contains(env!("CARGO_PKG_VERSION")));
    assert!(out.stderr.is_empty());
}

#[test]
fn bare_packages_fails_on_stderr_with_exit_two_and_empty_stdout() {
    let out = freshcrab()
        .arg("--packages")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(out.stdout.is_empty());
    assert!(!out.stderr.is_empty());
}
#[test]
fn packages_dot_segment_refused_with_exit_one() {
    // `--packages .` is refused at use, before the collectors run:
    // a dot segment would request Repology `/project/.`.
    let config_path = freshcrab::test_support::test_tmp_root().join(format!(
        "freshcrab-test-cli-packages-{}.yaml",
        std::process::id()
    ));
    std::fs::write(&config_path, "").unwrap();
    let out = freshcrab()
        .args(["--config", config_path.to_str().unwrap(), "--packages", "."])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .unwrap();
    let _ = std::fs::remove_file(&config_path);
    assert_eq!(out.status.code(), Some(1));
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert!(
        stderr.contains("invalid --packages entry"),
        "stderr was: {stderr}"
    );
}

#[test]
fn hygiene_config_equals_form_reaches_usage() {
    // The `=` form is parsed by clap: `--help` prints the usage
    // to stdout and exits 0 without reading any config or OBS.
    let out = freshcrab()
        .args(["hygiene", "--config=missing.yaml", "--help"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .unwrap();
    assert!(out.status.success());
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert!(stdout.contains("Usage: freshcrab hygiene"));
    assert!(out.stderr.is_empty());
}

#[test]
fn hygiene_config_before_subcommand_reaches_usage() {
    // A `--config` before `hygiene` is the top-level one: `--help`
    // still prints the usage to stdout and exits 0.
    let out = freshcrab()
        .args(["--config=missing.yaml", "hygiene", "--help"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .unwrap();
    assert!(out.status.success());
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert!(stdout.contains("Usage: freshcrab hygiene"));
    assert!(out.stderr.is_empty());
}

#[test]
fn hygiene_unknown_argument_usage_goes_to_stderr() {
    // An unknown argument prints clap's error and usage to stderr
    // (not stdout) and exits 2 without reading any config or OBS.
    let out = freshcrab()
        .args(["hygiene", "--bogus"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(out.stdout.is_empty());
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert!(stderr.contains("unexpected argument '--bogus'"), "{stderr}");
    assert!(stderr.contains("Usage: freshcrab hygiene"));
}

#[test]
fn hygiene_project_equals_form_reaches_usage() {
    // The `--project=` form is parsed by clap: `--help` prints
    // the usage to stdout and exits 0.
    let out = freshcrab()
        .args(["hygiene", "--project=devel:languages:python", "--help"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .unwrap();
    assert!(out.status.success());
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert!(stdout.contains("Usage: freshcrab hygiene"));
    assert!(out.stderr.is_empty());
}

#[test]
fn hygiene_enforce_help_lists_the_flag() {
    // `--enforce` is a hygiene flag: `--help` lists it, and the
    // help prints to stdout and exits 0 without reading any config
    // or OBS.
    let out = freshcrab()
        .args(["hygiene", "--enforce", "--help"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .unwrap();
    assert!(out.status.success());
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert!(stdout.contains("--enforce"), "{stdout}");
    assert!(out.stderr.is_empty());
}

#[test]
fn hygiene_acting_starters_refuse_home_lab_without_testing() {
    // The hygiene branch returns before the main target gate,
    // so the acting starters judge the home-lab bound
    // themselves: a lab config with testing off refuses
    // before any OBS client or credential read, exactly as
    // the daemon path refuses it. Both acting surfaces
    // (--enforce, --rebuild-trigger) carry the refusal.
    let config_path = freshcrab::test_support::test_tmp_root().join(format!(
        "freshcrab-test-cli-hygiene-lab-{}.yaml",
        std::process::id()
    ));
    std::fs::write(
        &config_path,
        "home_project: home:alice\nfactory_project: home:alice:batch-proof-factory\npackages:\n  - proof-a\nforges:\n  - obs\n",
    )
    .unwrap();
    let config = config_path.to_str().unwrap();
    for args in [
        vec!["hygiene", "--config", config, "--enforce"],
        vec![
            "hygiene",
            "--config",
            config,
            "--rebuild-trigger",
            "--rebuild-state",
            "rebuild-state.json",
        ],
    ] {
        let out = freshcrab()
            .args(&args)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(1), "{args:?}");
        let stderr = String::from_utf8(out.stderr).unwrap();
        assert!(
            stderr.contains("the home lab runs in testing mode only"),
            "{args:?} stderr was: {stderr}"
        );
    }
    let _ = std::fs::remove_file(&config_path);
}

#[test]
fn hygiene_live_without_enforce_exits_two() {
    // `--live` is refused without `--enforce`: the sweeps are
    // report-only then, so live enforcement is not on the table.
    // The flag goes before the subcommand (it is top-level, so
    // after `hygiene` clap rejects it as unexpected). The refusal
    // happens before any config load, so the test needs no fixtures.
    let out = freshcrab()
        .args(["--live", "hygiene"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(out.stdout.is_empty());
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert!(
        stderr.contains("report-only without --enforce"),
        "stderr was: {stderr}"
    );
}

#[test]
fn hygiene_dry_run_without_enforce_exits_two() {
    // `--dry-run` is refused without `--enforce`, like `--live`:
    // the sweeps are report-only then, so the flag selects
    // nothing and must not be silently ignored. The refusal
    // happens before any config load, so the test needs no
    // fixtures.
    let out = freshcrab()
        .args(["--dry-run", "hygiene"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(out.stdout.is_empty());
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert!(
        stderr.contains("--dry-run has no effect on hygiene"),
        "stderr was: {stderr}"
    );
    assert!(
        stderr.contains("report-only without --enforce"),
        "stderr was: {stderr}"
    );
}

#[test]
fn help_lists_the_hygiene_subcommand() {
    // `freshcrab --help` lists hygiene: the subcommand is visible
    // without knowing it exists first.
    let out = freshcrab()
        .arg("--help")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .unwrap();
    assert!(out.status.success());
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert!(stdout.contains("hygiene"), "{stdout}");
    assert!(out.stderr.is_empty());
}

#[test]
fn dry_run_before_hygiene_reaches_usage() {
    // A global flag before `hygiene` parses: `--help` prints the
    // usage to stdout and exits 0.
    let out = freshcrab()
        .args(["--dry-run", "hygiene", "--help"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .unwrap();
    assert!(out.status.success());
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert!(stdout.contains("Usage: freshcrab hygiene"), "{stdout}");
    assert!(out.stderr.is_empty());
}

#[test]
fn live_before_hygiene_is_rejected() {
    // `--live` before `hygiene` is refused: the sweeps are
    // report-only and take no --live flag, so a live run must not
    // silently proceed. No config is read.
    let out = freshcrab()
        .args(["--live", "hygiene"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(out.stdout.is_empty());
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert!(
        stderr.contains("--live has no effect on hygiene"),
        "{stderr}"
    );
}

#[test]
fn testing_before_hygiene_is_rejected() {
    // `--testing` before `hygiene` is refused: the sweeps file
    // nothing, so testing mode changes nothing. No config is read.
    let out = freshcrab()
        .args(["--testing", "hygiene"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(out.stdout.is_empty());
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert!(
        stderr.contains("--testing has no effect on hygiene"),
        "{stderr}"
    );
}

#[test]
fn no_testing_before_hygiene_is_rejected() {
    // `--no-testing` is refused the same way: the sweeps take no
    // testing mode at all, so neither direction may pass silently.
    let out = freshcrab()
        .args(["--no-testing", "hygiene"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(out.stdout.is_empty());
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert!(
        stderr.contains("--no-testing has no effect on hygiene"),
        "{stderr}"
    );
}

#[test]
fn queue_before_hygiene_is_rejected() {
    // `--queue` before `hygiene` is refused like `--live`: hygiene
    // keeps no queue state, so a queue path must not silently drop.
    let out = freshcrab()
        .args(["--queue", "somewhere-else.json", "hygiene"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(out.stdout.is_empty());
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert!(
        stderr.contains("--queue has no effect on hygiene"),
        "{stderr}"
    );
}

#[test]
fn review_ruleset_before_hygiene_is_rejected() {
    // `--review-ruleset` before `hygiene` is refused like `--live`:
    // hygiene takes no review ruleset.
    let out = freshcrab()
        .args(["--review-ruleset", "somewhere-else.json", "hygiene"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(out.stdout.is_empty());
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert!(
        stderr.contains("--review-ruleset has no effect on hygiene"),
        "{stderr}"
    );
}

#[test]
fn review_decide_before_hygiene_is_rejected() {
    // `--review-decide` before `hygiene` is refused like `--live`:
    // silently dropping it would lose a human decision the user
    // thought was recorded.
    let out = freshcrab()
        .args(["--review-decide", "instance", "ref", "approved", "hygiene"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(out.stdout.is_empty());
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert!(
        stderr.contains("--review-decide has no effect on hygiene"),
        "{stderr}"
    );
}

#[test]
fn packages_before_hygiene_is_rejected() {
    // `--packages` before `hygiene` is refused like `--live`: the
    // sweeps read their projects from the config. `--packages` takes
    // one value per use, so `hygiene` parses as the subcommand and
    // the refusal fires.
    let out = freshcrab()
        .args(["--packages", "foo", "hygiene"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(out.stdout.is_empty());
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert!(
        stderr.contains("--packages has no effect on hygiene"),
        "{stderr}"
    );
}

#[test]
fn hygiene_live_before_packages_wins() {
    // The refusal order is structural: --live is refused before
    // --packages, so passing both reports live, never packages.
    let out = freshcrab()
        .args(["--live", "--packages", "foo", "hygiene"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(out.stdout.is_empty());
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert!(
        stderr.contains("--live has no effect on hygiene"),
        "{stderr}"
    );
    assert!(
        !stderr.contains("--packages has no effect on hygiene"),
        "{stderr}"
    );
}

#[test]
fn hygiene_packages_before_queue_wins() {
    // --packages is refused before --queue, so passing both
    // reports packages, never queue.
    let out = freshcrab()
        .args(["--packages", "foo", "--queue", "queue.json", "hygiene"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(out.stdout.is_empty());
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert!(
        stderr.contains("--packages has no effect on hygiene"),
        "{stderr}"
    );
    assert!(
        !stderr.contains("--queue has no effect on hygiene"),
        "{stderr}"
    );
}

#[test]
fn queue_explicit_default_before_hygiene_is_rejected() {
    // An explicitly-passed `--queue` is refused even when its value
    // equals the default: the check is presence-based, so the flag
    // cannot silently drop.
    let out = freshcrab()
        .args(["--queue", "queue.json", "hygiene"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(out.stdout.is_empty());
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert!(
        stderr.contains("--queue has no effect on hygiene"),
        "{stderr}"
    );
}

#[test]
fn review_ruleset_explicit_default_before_hygiene_is_rejected() {
    // Same presence rule as `--queue`: the default value does not
    // excuse an explicitly-passed flag.
    let out = freshcrab()
        .args(["--review-ruleset", "review_ruleset.json", "hygiene"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(out.stdout.is_empty());
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert!(
        stderr.contains("--review-ruleset has no effect on hygiene"),
        "{stderr}"
    );
}

#[test]
fn hygiene_config_missing_value_is_an_error() {
    // A `--config` with no value is a clap error: exit 2, nothing
    // on stdout, and no config is read.
    let out = freshcrab()
        .args(["hygiene", "--config"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(out.stdout.is_empty());
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert!(
        stderr.contains("a value is required for '--config <path>' but none was supplied"),
        "{stderr}"
    );
}

#[test]
fn prioritize_missing_config_is_refused_and_creates_nothing() {
    // `prioritize` requires an existing config.yaml: a missing
    // file is an error, never an auto-created one.
    let config_path = freshcrab::test_support::test_tmp_root().join(format!(
        "freshcrab-test-cli-prioritize-missing-{}.yaml",
        std::process::id()
    ));
    let _ = std::fs::remove_file(&config_path);
    let out = freshcrab()
        .args([
            "--config",
            config_path.to_str().unwrap(),
            "prioritize",
            "foo",
            "security",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert!(
        stderr.contains("cannot read config file"),
        "stderr was: {stderr}"
    );
    assert!(!config_path.exists(), "prioritize created the config file");
}

#[test]
fn prioritize_existing_config_stores_the_override() {
    // Positive control for the missing-config refusal: with an
    // existing config, the override is stored and printed.
    let config_path = freshcrab::test_support::test_tmp_root().join(format!(
        "freshcrab-test-cli-prioritize-present-{}.yaml",
        std::process::id()
    ));
    std::fs::write(&config_path, "").unwrap();
    let out = freshcrab()
        .args([
            "--config",
            config_path.to_str().unwrap(),
            "prioritize",
            "foo",
            "security",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .unwrap();
    let stdout = String::from_utf8(out.stdout).unwrap();
    let text = std::fs::read_to_string(&config_path).unwrap();
    let _ = std::fs::remove_file(&config_path);
    assert!(out.status.success(), "stdout was: {stdout}");
    assert_eq!(stdout.trim(), "foo: security");
    assert!(text.contains("priority_overrides:"), "config was: {text}");
    assert!(text.contains("foo:security"), "config was: {text}");
}

#[test]
fn prioritize_usage_errors_carry_the_error_prefix() {
    // The hand-rolled prioritize parser predates the clap CLI:
    // its usage errors print with the same `error: ` prefix clap
    // puts on argument errors, so the error line reads as an
    // error instead of running into the usage block bare.
    let out = freshcrab()
        .args(["prioritize"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(out.stdout.is_empty());
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert!(
        stderr.contains("error: prioritize needs exactly a handle and a priority"),
        "stderr was: {stderr}"
    );
    let out = freshcrab()
        .args(["prioritize", "foo", "bogus"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert!(
        stderr.contains("error: invalid priority \"bogus\""),
        "stderr was: {stderr}"
    );
    // `--config` with no path: the missing value is a usage error,
    // not a config read.
    let out = freshcrab()
        .args(["prioritize", "--config"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(out.stdout.is_empty());
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert!(
        stderr.contains("error: --config needs a path"),
        "stderr was: {stderr}"
    );
    // A non-UTF8 handle is invalid, never silently lossy.
    use std::os::unix::ffi::OsStrExt;
    let out = freshcrab()
        .arg("prioritize")
        .arg(std::ffi::OsStr::from_bytes(b"\xff"))
        .arg("security")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(out.stdout.is_empty());
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert!(
        stderr.contains("error: invalid handle")
            && stderr.contains("\"\\xFF\"")
            && stderr.contains("must be UTF-8 with no whitespace"),
        "stderr was: {stderr}"
    );
    // A handle with whitespace is invalid: the override line
    // format cannot hold it.
    let out = freshcrab()
        .args(["prioritize", "foo bar", "security"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(out.stdout.is_empty());
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert!(
        stderr.contains("error: invalid handle \"foo bar\"")
            && stderr.contains("must be non-empty with no whitespace"),
        "stderr was: {stderr}"
    );
}

#[test]
fn status_ignores_missing_config() {
    // Status is live and read-only: it runs before the config
    // load, so a missing config file must not block the view.
    // (Before the move, the load failed first with exit 1.)
    // The run is cwd-based: no --config is passed, so the
    // missing file is the default config.yaml in an empty
    // directory.
    let dir =
        freshcrab::test_support::test_tmp_fixture_dir("freshcrab-test-cli-status-missing").unwrap();
    assert!(!dir.join("config.yaml").exists());
    let out = freshcrab()
        .arg("status")
        .current_dir(&dir)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .unwrap();
    let _ = std::fs::remove_dir_all(&dir);
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        out.status.code() == Some(1), /* degraded verdict: hermetic run has no store/ledger/instances, view still renders */
        "stdout was: {stdout}\nstderr was: {stderr}"
    );
    assert!(
        !stderr.contains("cannot read config file"),
        "stderr was: {stderr}"
    );
    // Either header form: "N row(s)" untruncated, "N of M shown"
    // at the row cap — or the explicit empty-view line: the spawn
    // is hermetic, so no instance is ever scannable here.
    assert!(
        stdout.contains("row(s)")
            || stdout.contains("shown")
            || stdout.contains("no scannable instances"),
        "stdout was: {stdout}"
    );
}

/// Caps that differ from the defaults (100/60/40/20) in every
/// slot, so the caps line proves which config the view read.
const STATUS_CAPS_CONFIG: &str = "max_review_actions_per_day: 11\nmax_comment_actions_per_day: 7\nmax_request_changes_actions_per_day: 5\nmax_follow_up_actions_per_day: 3\nmax_accept_actions_per_day: 2\n";
const STATUS_CAPS_LINE: &str =
    "comment 0/7, request-changes 0/5, follow-up 0/3, accept 0/2, total 0/11";

/// A status run pointed at a config and a missing queue store: the
/// store reads as empty, so the caps line shows 0 usage against
/// the config's caps. The tag keeps the temp names unique across
/// the caps tests, which run in parallel in one process.
fn status_with_config(
    tag: &str,
    args: &[&str],
    config_path: &std::path::Path,
) -> std::process::Output {
    let queue_path = freshcrab::test_support::test_tmp_root().join(format!(
        "freshcrab-test-cli-status-caps-queue-{tag}-{}.json",
        std::process::id()
    ));
    assert!(!queue_path.exists());
    let mut cmd_args: Vec<&str> = vec!["--queue", queue_path.to_str().unwrap()];
    cmd_args.extend_from_slice(args);
    let out = freshcrab()
        .args(&cmd_args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .unwrap();
    let _ = std::fs::remove_file(&queue_path);
    let _ = std::fs::remove_file(config_path);
    out
}

fn status_caps_config(tag: &str) -> std::path::PathBuf {
    let config_path = freshcrab::test_support::test_tmp_root().join(format!(
        "freshcrab-test-cli-status-caps-{tag}-{}.yaml",
        std::process::id()
    ));
    std::fs::write(&config_path, STATUS_CAPS_CONFIG).unwrap();
    config_path
}

#[test]
fn status_own_config_renders_its_caps() {
    // Status takes a --config of its own: the caps section reads
    // the named config, so a custom deployment sees its own caps
    // instead of the defaults.
    let config_path = status_caps_config("own");
    let out = status_with_config(
        "own",
        &["status", "--config", config_path.to_str().unwrap()],
        &config_path,
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        out.status.code() == Some(1), /* degraded verdict: hermetic run has no store/ledger/instances, view still renders */
        "stdout was: {stdout}\nstderr was: {stderr}"
    );
    assert!(stdout.contains(STATUS_CAPS_LINE), "stdout was: {stdout}");
}

#[test]
fn status_top_level_config_renders_its_caps() {
    // A top-level --config before status names the config the
    // caps section reads, like every other subcommand.
    let config_path = status_caps_config("top");
    let out = status_with_config(
        "top",
        &["--config", config_path.to_str().unwrap(), "status"],
        &config_path,
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        out.status.code() == Some(1), /* degraded verdict: hermetic run has no store/ledger/instances, view still renders */
        "stdout was: {stdout}\nstderr was: {stderr}"
    );
    assert!(stdout.contains(STATUS_CAPS_LINE), "stdout was: {stdout}");
}

#[test]
fn status_own_config_wins_over_top_level() {
    // The status --config wins over the top-level one, like
    // hygiene and daemon: the caps shown are the subcommand
    // config's, not the top-level config's.
    let config_path = status_caps_config("wins");
    let top_path = freshcrab::test_support::test_tmp_root().join(format!(
        "freshcrab-test-cli-status-caps-top-wins-{}.yaml",
        std::process::id()
    ));
    std::fs::write(&top_path, "").unwrap();
    let out = status_with_config(
        "wins",
        &[
            "--config",
            top_path.to_str().unwrap(),
            "status",
            "--config",
            config_path.to_str().unwrap(),
        ],
        &config_path,
    );
    let _ = std::fs::remove_file(&top_path);
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        out.status.code() == Some(1), /* degraded verdict: hermetic run has no store/ledger/instances, view still renders */
        "stdout was: {stdout}\nstderr was: {stderr}"
    );
    assert!(stdout.contains(STATUS_CAPS_LINE), "stdout was: {stdout}");
}

#[test]
fn testing_before_status_is_rejected() {
    // `--testing` before `status` is refused: the view is
    // read-only, so testing mode changes nothing. No config is read.
    let out = freshcrab()
        .args(["--testing", "status"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(out.stdout.is_empty());
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert!(
        stderr.contains("--testing has no effect on status"),
        "{stderr}"
    );
}

#[test]
fn packages_before_status_in_flight_is_rejected() {
    // `--packages` with `status --in-flight` is refused: the
    // answer is global, so the filter would be silently ignored.
    // No config is read.
    let out = freshcrab()
        .args(["--packages", "foo", "status", "--in-flight"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(out.stdout.is_empty());
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert!(
        stderr.contains("--packages has no effect on status --in-flight"),
        "{stderr}"
    );
}

#[test]
fn no_testing_before_status_is_rejected() {
    // `--no-testing` is refused the same way: the view takes no
    // testing mode at all, so neither direction may pass silently.
    let out = freshcrab()
        .args(["--no-testing", "status"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(out.stdout.is_empty());
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert!(
        stderr.contains("--no-testing has no effect on status"),
        "{stderr}"
    );
}

#[test]
fn dry_run_before_worker_obs_is_rejected() {
    // `worker-obs` is live-only: the daemon broker executes the
    // operation live against the stamped assignment, so an
    // explicit `--dry-run` must be refused, never silently
    // ignored while the live OBS mutation runs. The refusal
    // fires before the broker is contacted (no broker exists in
    // this hermetic run, so reaching it would exit 1 instead).
    for op in ["branch", "prjconf-show"] {
        let out = freshcrab()
            .args(["--dry-run", "worker-obs", op])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(2), "op {op}");
        assert!(out.stdout.is_empty(), "op {op}");
        let stderr = String::from_utf8(out.stderr).unwrap();
        assert!(
            stderr.contains("--dry-run has no effect on worker-obs"),
            "op {op}: {stderr}"
        );
        assert!(stderr.contains("live-only"), "op {op}: {stderr}");
    }
}

#[test]
fn env_dry_run_before_worker_obs_is_rejected() {
    // `FRESHCRAB_DRY_RUN=true` selects dry-run the same way the
    // flag does, so it is refused the same way; an invalid value
    // fails closed instead of being ignored. `--live` outranks
    // the env var (flag > env), so it proceeds to the broker —
    // which does not exist here, exiting 1, not the refusal 2.
    for (env, needle) in [
        ("true", "FRESHCRAB_DRY_RUN"),
        ("not-a-bool", "invalid FRESHCRAB_DRY_RUN"),
    ] {
        let out = freshcrab()
            .env("FRESHCRAB_DRY_RUN", env)
            .args(["worker-obs", "branch"])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(2), "env {env}");
        assert!(out.stdout.is_empty(), "env {env}");
        let stderr = String::from_utf8(out.stderr).unwrap();
        assert!(stderr.contains(needle), "env {env}: {stderr}");
    }
    let out = freshcrab()
        .env("FRESHCRAB_DRY_RUN", "true")
        .args(["--live", "worker-obs", "branch"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert!(!stderr.contains("has no effect"), "{stderr}");
}

#[test]
fn unused_top_level_flags_before_worker_obs_are_rejected() {
    // Every top-level flag `worker-obs` does not consume is
    // refused, like every other subcommand's row: it reads no
    // config, queue store, or ruleset, records no decision, and
    // takes no scope or testing mode — the broker token
    // authorizes the one operation. `--live` is the one consumed
    // mode flag (it states the live-only contract and outranks
    // `FRESHCRAB_DRY_RUN`); a bare invocation proceeds as before.
    let cases: &[(&[&str], &str)] = &[
        (&["--config", "x.yaml"], "--config"),
        (&["--queue", "q.json"], "--queue"),
        (&["--review-ruleset", "r.json"], "--review-ruleset"),
        (
            &["--review-decide", "inst", "ref", "approved"],
            "--review-decide",
        ),
        (&["--testing"], "--testing"),
        (&["--no-testing"], "--no-testing"),
        (&["--packages", "foo"], "--packages"),
        (&["--packages-file", "pkgs.txt"], "--packages-file"),
        (&["--maintainer", "login"], "--maintainer"),
    ];
    for (flags, name) in cases {
        let mut args: Vec<&str> = flags.to_vec();
        args.extend(["worker-obs", "branch"]);
        let out = freshcrab()
            .args(&args)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(2), "{name}");
        assert!(out.stdout.is_empty(), "{name}");
        let stderr = String::from_utf8(out.stderr).unwrap();
        assert!(
            stderr.contains(&format!("{name} has no effect on worker-obs")),
            "{name}: {stderr}"
        );
    }
    // The scope flags are global, so one after the subcommand is
    // refused too, not silently dropped.
    let out = freshcrab()
        .args(["worker-obs", "--packages", "foo", "branch"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert!(
        stderr.contains("--packages has no effect on worker-obs"),
        "{stderr}"
    );
    // Bare and `--live` invocations are not refused: they reach
    // the broker (absent here) and exit 1.
    for args in [
        vec!["worker-obs", "branch"],
        vec!["--live", "worker-obs", "branch"],
    ] {
        let out = freshcrab()
            .args(&args)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(1), "{args:?}");
        let stderr = String::from_utf8(out.stderr).unwrap();
        assert!(!stderr.contains("has no effect"), "{args:?}: {stderr}");
    }
}

#[test]
fn status_ignores_kill_switch() {
    // Status runs before the kill switch: a paused pipeline must
    // not block the read-only view. The run is cwd-based: no
    // --config is passed, so the paused config is the default
    // config.yaml in the run directory.
    let dir =
        freshcrab::test_support::test_tmp_fixture_dir("freshcrab-test-cli-status-kill-switch")
            .unwrap();
    std::fs::write(dir.join("config.yaml"), "kill_switch: true\n").unwrap();
    let out = freshcrab()
        .arg("status")
        .current_dir(&dir)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .unwrap();
    let _ = std::fs::remove_dir_all(&dir);
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        out.status.code() == Some(1), /* degraded verdict: hermetic run has no store/ledger/instances, view still renders */
        "stdout was: {stdout}\nstderr was: {stderr}"
    );
    assert!(
        stdout.contains("row(s)")
            || stdout.contains("shown")
            || stdout.contains("no scannable instances"),
        "stdout was: {stdout}"
    );
}

#[test]
fn prioritize_non_utf8_config_equals_form_reads_the_config() {
    // A non-UTF8 `--config=` value still resolves to the config
    // path: the run fails reading that (missing) file with exit 1
    // instead of falling through to the usage error (exit 2).
    use std::os::unix::ffi::OsStrExt;
    let out = freshcrab()
        .arg("prioritize")
        .arg(std::ffi::OsStr::from_bytes(b"--config=/tmp/\xff.yaml"))
        .arg("foo")
        .arg("security")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("cannot read config file"),
        "stderr was: {stderr}"
    );
}

#[test]
fn status_ignores_unimplemented_leap_target() {
    // Status runs before the Leap gate too: a config naming a
    // Leap target (which the pipeline refuses) still renders the
    // read-only view. (Before the move, the gate failed first
    // with exit 1.) The run is cwd-based: no --config is passed,
    // so the Leap config is the default config.yaml in the run
    // directory.
    let dir =
        freshcrab::test_support::test_tmp_fixture_dir("freshcrab-test-cli-status-leap").unwrap();
    std::fs::write(dir.join("config.yaml"), "targets:\n  - leap-16.0\n").unwrap();
    let out = freshcrab()
        .arg("status")
        .current_dir(&dir)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .unwrap();
    let _ = std::fs::remove_dir_all(&dir);
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        out.status.code() == Some(1), /* degraded verdict: hermetic run has no store/ledger/instances, view still renders */
        "stdout was: {stdout}\nstderr was: {stderr}"
    );
    assert!(
        !stderr.contains("not yet implemented"),
        "stderr was: {stderr}"
    );
    // Either header form: "N row(s)" untruncated, "N of M shown"
    // at the row cap — or the explicit empty-view line: the spawn
    // is hermetic, so no instance is ever scannable here.
    assert!(
        stdout.contains("row(s)")
            || stdout.contains("shown")
            || stdout.contains("no scannable instances"),
        "stdout was: {stdout}"
    );
}

#[test]
fn status_validates_packages_before_the_view() {
    // Status scopes its rows to --packages, so an invalid entry
    // is refused before any forge is searched.
    let out = freshcrab()
        .args(["--packages", "bad/name", "status"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert!(
        stderr.contains("invalid --packages entry \"bad/name\""),
        "stderr was: {stderr}"
    );
}

#[test]
fn status_queue_flag_reads_held_filings() {
    // `--queue` names the store the held-filings section reads: a
    // canned store with one GREEN held filing renders its row in
    // the spawned binary's view. The run is cwd-based and hermetic,
    // so the live view has no scannable instances.
    let (dir, path, tree) = held_foo_store("status-held", |_, _, _| {});
    let out = freshcrab()
        .args(["--queue", &path, "status"])
        .current_dir(&dir)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .unwrap();
    let _ = std::fs::remove_dir_all(&dir);
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        out.status.code() == Some(1), /* degraded verdict: hermetic run has no store/ledger/instances, view still renders */
        "stdout was: {stdout}\nstderr was: {stderr}"
    );
    assert!(
        stdout.contains(&format!("== held filings (store-read from {path}): 1 held")),
        "stdout was: {stdout}"
    );
    // No config in the cwd: status reads the live store, never
    // the shadow preview, and seeds nothing.
    assert!(
        !stdout.contains("dry-run shadow preview"),
        "stdout was: {stdout}"
    );
    assert!(!std::path::Path::new(&format!("{path}.dry-run")).exists());
    assert!(
        stdout.contains(&format!(
            "foo submit devel:languages:python tree {} gate GREEN/attested branch home:alice:branches:devel:languages:python fingerprint testing-review:{} — Update foo to 2.0",
            &tree[..12], tree.as_str()
        )),
        "stdout was: {stdout}"
    );
}

#[test]
fn review_decide_refuses_packages() {
    // --review-decide records a human decision on one record:
    // --packages has no effect on it and is refused as an
    // unused scope flag, before the entry is ever validated —
    // the refusal is the unused-flag message, never the
    // --packages validation.
    let dir =
        freshcrab::test_support::test_tmp_fixture_dir("freshcrab-test-cli-review-decide-packages")
            .unwrap();
    std::fs::write(dir.join("config.yaml"), "").unwrap();
    let out = freshcrab()
        .args([
            "--packages",
            "bad/name",
            "--review-decide",
            "api",
            "obs:42",
            "approve",
        ])
        .current_dir(&dir)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .unwrap();
    let _ = std::fs::remove_dir_all(&dir);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(2));
    assert!(
        stderr.contains("--packages has no effect on --review-decide"),
        "stderr was: {stderr}"
    );
    assert!(
        !stderr.contains("invalid --packages entry"),
        "stderr was: {stderr}"
    );
}

#[test]
fn paused_pipeline_ignores_invalid_packages() {
    // The kill switch pauses the pipeline before --packages is
    // ever read: an invalid entry must not block the paused
    // envelope exit.
    let dir = freshcrab::test_support::test_tmp_fixture_dir("freshcrab-test-cli-paused-packages")
        .unwrap();
    std::fs::write(dir.join("config.yaml"), "kill_switch: true\n").unwrap();
    let out = freshcrab()
        .args(["--packages", "bad/name"])
        .current_dir(&dir)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .unwrap();
    let _ = std::fs::remove_dir_all(&dir);
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        out.status.success(),
        "stdout was: {stdout}\nstderr was: {stderr}"
    );
    // The paused run prints the feed envelope with `paused`
    // true and empty entries — never a checked-empty feed (see
    // `docs/report-only-feed.md`).
    let feed: serde_json::Value = serde_json::from_str(stdout.trim()).unwrap();
    assert_eq!(feed["schema_version"], 1);
    assert_eq!(feed["paused"], true);
    assert_eq!(feed["entries"], serde_json::json!([]));
    assert_eq!(feed["coverage"]["verdict"], "partial");
    assert_eq!(feed["coverage"]["checked"], 0);
    assert!(
        !stderr.contains("invalid --packages entry"),
        "stderr was: {stderr}"
    );
}

#[test]
fn kill_switch_drain_open_failure_exits_one() {
    // The one-shot kill drain cannot open the queue: the hold
    // was not persisted, so the paused envelope still prints but
    // the exit is a failure automation can distinguish.
    let dir = freshcrab::test_support::test_tmp_fixture_dir("freshcrab-test-cli-kill-drain-open")
        .unwrap();
    std::fs::write(dir.join("config.yaml"), "kill_switch: true\n").unwrap();
    std::fs::create_dir(dir.join("queue.json")).unwrap();
    let out = freshcrab()
        .arg("--live")
        .current_dir(&dir)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .unwrap();
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(out.status.code(), Some(1));
    let feed: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stdout).trim()).unwrap();
    assert_eq!(feed["paused"], true);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("drain hold"), "stderr was: {stderr}");
}

#[test]
fn kill_switch_drain_save_failure_exits_one() {
    // The drain hold applies in memory but its save fails (the
    // store directory is read-only): exit 1, paused envelope on
    // stdout.
    use std::os::unix::fs::PermissionsExt as _;
    let dir = freshcrab::test_support::test_tmp_fixture_dir("freshcrab-test-cli-kill-drain-save")
        .unwrap();
    std::fs::write(dir.join("config.yaml"), "kill_switch: true\n").unwrap();
    std::fs::write(
        dir.join("queue.json"),
        r#"{"entries": [{"package": "foo", "factory_version": "1.9", "upstream_version": "2.0", "status": "in_progress", "created_at": "1000", "updated_at": "1000", "spawn_record": {"run_id": "run-1", "started_at": "1000", "workdir": "/tmp/run-1"}}], "reviews": []}"#,
    )
    .unwrap();
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o555)).unwrap();
    let out = freshcrab()
        .arg("--live")
        .current_dir(&dir)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .unwrap();
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(out.status.code(), Some(1));
    let feed: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stdout).trim()).unwrap();
    assert_eq!(feed["paused"], true);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("drain hold"), "stderr was: {stderr}");
}

#[test]
fn non_utf8_argument_is_a_usage_error_not_a_panic() {
    // `std::env::args()` panics on a non-UTF8 argument before clap
    // ever sees it; `args_os()` falls through to clap, which
    // refuses it with a usage error (exit 2).
    use std::os::unix::ffi::OsStrExt;
    let out = freshcrab()
        .arg(std::ffi::OsStr::from_bytes(b"\xff"))
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(out.stdout.is_empty());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!stderr.contains("panicked"), "stderr was: {stderr}");
}

fn heartbeat_fixture(name: &str, entries: &str, reviews: &str) -> std::path::PathBuf {
    // One directory per test: the tests run in parallel in one
    // process, so a shared directory would race on the same
    // queue.json and its lock file.
    let dir = freshcrab::test_support::test_tmp_fixture_dir(&format!(
        "freshcrab-test-cli-heartbeat-{name}"
    ))
    .unwrap();
    write_heartbeat_fixture(&dir, entries, reviews);
    dir
}

fn write_heartbeat_fixture(dir: &std::path::Path, entries: &str, reviews: &str) {
    std::fs::write(
        dir.join("queue.json"),
        format!("{{\"entries\": {entries}, \"reviews\": {reviews}}}"),
    )
    .unwrap();
    std::fs::write(dir.join("config.yaml"), "").unwrap();
}

const LOCKED_ENTRY: &str = r#"{"package": "foo", "factory_version": "1.9", "upstream_version": "2.0", "status": "pending", "created_at": "1000", "updated_at": "1000", "lock": {"locked_by": "worker-1", "locked_at": "1000", "last_progress_at": "1000"}}"#;

const UNLOCKED_ENTRY: &str = r#"{"package": "foo", "factory_version": "1.9", "upstream_version": "2.0", "status": "pending", "created_at": "1000", "updated_at": "1000"}"#;

const LOCKED_RECORD: &str = r#"{"reference": "obs:123", "instance": "default", "status": "open", "created_at": "1000", "updated_at": "1000", "lock": {"locked_by": "worker-1", "locked_at": "1000", "last_progress_at": "1000"}}"#;

const LOCKED_ENTRY_OTHER: &str = r#"{"package": "foo", "instance": "other", "factory_version": "1.9", "upstream_version": "2.0", "status": "pending", "created_at": "1000", "updated_at": "1000", "lock": {"locked_by": "worker-2", "locked_at": "1000", "last_progress_at": "1000"}}"#;

const LOCKED_ENTRY_DEFAULT: &str = r#"{"package": "foo", "instance": "default", "factory_version": "1.9", "upstream_version": "2.0", "status": "pending", "created_at": "1000", "updated_at": "1000", "lock": {"locked_by": "worker-1", "locked_at": "1000", "last_progress_at": "1000"}}"#;

#[test]
fn heartbeat_help_lists_the_flags() {
    let out = freshcrab().args(["heartbeat", "--help"]).output().unwrap();
    assert!(out.status.success());
    let stdout = String::from_utf8(out.stdout).unwrap();
    for flag in [
        "--step",
        "--branch-project",
        "--gate-stamp-tree",
        "--pending-filing",
        "--instance",
        "--watcher",
    ] {
        assert!(stdout.contains(flag), "help missing {flag}:\n{stdout}");
    }
    assert!(
        stdout.contains("[possible values: muse, external]"),
        "help must advertise the allowed watcher values:\n{stdout}"
    );
}

#[test]
fn heartbeat_unknown_target_exits_one() {
    let dir = heartbeat_fixture("unknown", "[]", "[]");
    let out = freshcrab()
        .current_dir(&dir)
        .args(["heartbeat", "nope"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert!(
        stderr.contains("no queue entry or review record for nope"),
        "{stderr}"
    );
}

#[test]
fn heartbeat_dry_run_on_locked_entry_records_into_shadow_only() {
    let dir = heartbeat_fixture("dry-run", &format!("[{LOCKED_ENTRY}]"), "[]");
    let queue = dir.join("queue.json");
    let before = std::fs::read(&queue).unwrap();
    let out = freshcrab()
        .current_dir(&dir)
        .args(["heartbeat", "foo", "--step", "build"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert!(stdout.contains("\"store\":\"queue\""), "{stdout}");
    assert!(stdout.contains("\"step\":\"build\""), "{stdout}");
    assert!(stdout.contains("\"dry_run\":true"), "{stdout}");
    assert_eq!(
        std::fs::read(&queue).unwrap(),
        before,
        "live queue untouched"
    );
    let shadow = dir.join("queue.json.dry-run");
    assert!(shadow.exists(), "dry heartbeat records into the shadow");
    assert!(
        std::fs::read_to_string(&shadow).unwrap().contains("build"),
        "shadow carries the step progress"
    );
}

#[test]
fn heartbeat_dry_run_on_unlocked_entry_exits_one() {
    // The lock check runs before the dry-run short-circuit: a
    // dry-run report on an unlocked entry errors, like the
    // review-record path, instead of exiting 0.
    let dir = heartbeat_fixture("dry-unlocked", &format!("[{UNLOCKED_ENTRY}]"), "[]");
    let out = freshcrab()
        .current_dir(&dir)
        .args(["heartbeat", "foo"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert!(stderr.contains("not locked"), "{stderr}");
}

#[test]
fn heartbeat_dry_run_on_unlocked_entry_with_instance_exits_one() {
    // The lock check and the instance binding compose: a dry-run
    // report on an unlocked entry carrying a non-empty instance
    // errors, like the uninstanced case, instead of exiting 0.
    let entry = UNLOCKED_ENTRY.replace(
        r#""package": "foo""#,
        r#""package": "foo", "instance": "other""#,
    );
    let dir = heartbeat_fixture("dry-unlocked-instance", &format!("[{entry}]"), "[]");
    let out = freshcrab()
        .current_dir(&dir)
        .args(["heartbeat", "foo"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert!(stderr.contains("not locked"), "{stderr}");
}

#[test]
fn heartbeat_live_on_unlocked_entry_exits_one() {
    let dir = heartbeat_fixture("unlocked", &format!("[{UNLOCKED_ENTRY}]"), "[]");
    let out = freshcrab()
        .current_dir(&dir)
        .args(["--live", "heartbeat", "foo"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert!(stderr.contains("not locked"), "{stderr}");
}

/// Bind the `.steps` listener for the heartbeat fixture: through
/// `/proc/self/fd` on Linux (long workdirs still fit `sockaddr_un`),
/// directly in the directory elsewhere — macOS has no procfs, and
/// the fixture directory is short by construction, so the file
/// lands at the same `dir/.steps` the worker sends to either way.
fn bind_steps_socket(dir: &std::path::Path) -> std::os::unix::net::UnixDatagram {
    #[cfg(target_os = "linux")]
    {
        use std::os::fd::AsRawFd;
        let mount = std::fs::File::open(dir).unwrap();
        std::os::unix::net::UnixDatagram::bind(format!(
            "/proc/self/fd/{}/.steps",
            mount.as_raw_fd()
        ))
        .unwrap()
    }
    #[cfg(not(target_os = "linux"))]
    {
        std::os::unix::net::UnixDatagram::bind(dir.join(".steps")).unwrap()
    }
}

#[test]
fn live_heartbeat_reports_steps_on_the_worker_mount() {
    // The listener binds in this directory, and the worktree
    // fixture path is already over the macOS sockaddr_un limit —
    // build the fixture in a short workdir so the listener can
    // bind there.
    let workdir_root = freshcrab::test_support::ShortWorkdir::new("hb-step");
    let dir = workdir_root.path();
    write_heartbeat_fixture(dir, &format!("[{LOCKED_ENTRY}]"), "[]");
    let socket = bind_steps_socket(dir);
    socket
        .set_read_timeout(Some(std::time::Duration::from_secs(2)))
        .unwrap();
    let report = |step: &str| {
        let out = freshcrab()
            .current_dir(dir)
            .env("HOME", ".")
            .env("FRESHCRAB_STEP_REPORTS", "1")
            .args([
                "--live",
                "heartbeat",
                "foo",
                "--step",
                step,
                "--branch-project",
                "private-project",
            ])
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
    };
    let read = || {
        let mut buf = [0; 128];
        let n = socket.recv(&mut buf).unwrap();
        buf[..n].to_vec()
    };
    // Watcher liveness is backend-wide, never an item heartbeat.
    for backend in ["external", "muse"] {
        let out = freshcrab()
            .current_dir(dir)
            .env("HOME", ".")
            .env("FRESHCRAB_STEP_REPORTS", "1")
            .args(["--live", "heartbeat", "--watcher", backend])
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            dir.join("handover")
                .join(format!("{backend}.alive"))
                .exists()
        );
    }
    for step in ["branch", "bump", "build"] {
        report(step);
        assert_eq!(read(), step.as_bytes());
    }
    // Leave the receiver unread through a burst, including a full kernel queue.
    for _ in 0..32 {
        report("build");
    }
    socket.set_nonblocking(true).unwrap();
    let mut buf = [0; 128];
    let mut count = 0;
    while let Ok(n) = socket.recv(&mut buf) {
        assert_eq!(&buf[..n], b"build");
        count += 1;
    }
    assert!(count > 0);
    socket.set_nonblocking(false).unwrap();
    report("validate");
    assert_eq!(read(), b"validate");
}

#[test]
fn heartbeat_live_on_locked_entry_writes_the_report() {
    let dir = heartbeat_fixture("live-entry", &format!("[{LOCKED_ENTRY}]"), "[]");
    let queue = dir.join("queue.json");
    let out = freshcrab()
        .current_dir(&dir)
        .args([
            "--live",
            "heartbeat",
            "foo",
            "--step",
            "build",
            "--branch-project",
            "home:x",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert!(stdout.contains("\"store\":\"queue\""), "{stdout}");
    assert!(stdout.contains("\"dry_run\":false"), "{stdout}");
    let saved = std::fs::read_to_string(&queue).unwrap();
    assert!(saved.contains("\"step\": \"build\""), "{saved}");
    assert!(saved.contains("\"branch_project\": \"home:x\""), "{saved}");
}

#[test]
fn heartbeat_watcher_dry_run_records_into_shadow_only() {
    // A watcher liveness report in dry-run records into the
    // shadow handover dir; the live liveness file never appears.
    let dir = heartbeat_fixture("watcher-dry-run", "[]", "[]");
    let out = freshcrab()
        .current_dir(&dir)
        .args(["heartbeat", "--watcher", "muse"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert!(
        stderr.contains("recorded watcher liveness in dry-run shadow for muse"),
        "{stderr}"
    );
    assert!(dir.join("handover.dry-run").join("muse.alive").exists());
    assert!(!dir.join("handover").join("muse.alive").exists());
}

#[test]
fn heartbeat_watcher_live_touches_the_liveness_file() {
    // Live: the backend's liveness file lands under the
    // queue's handover dir, empty — its mtime is the signal.
    let dir = heartbeat_fixture("watcher-live", "[]", "[]");
    let out = freshcrab()
        .current_dir(&dir)
        .args(["--live", "heartbeat", "--watcher", "external"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert!(
        stderr.contains("recorded watcher liveness for external"),
        "{stderr}"
    );
    let liveness = dir.join("handover").join("external.alive");
    assert!(liveness.exists());
    assert_eq!(std::fs::read(&liveness).unwrap().len(), 0);
}

#[test]
fn heartbeat_watcher_unknown_backend_exits_two() {
    let dir = heartbeat_fixture("watcher-bad-backend", "[]", "[]");
    let out = freshcrab()
        .current_dir(&dir)
        .args(["heartbeat", "--watcher", "bogus"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert!(
        stderr.contains("invalid value 'bogus' for '--watcher <backend>'"),
        "{stderr}"
    );
    assert!(
        stderr.contains("[possible values: muse, external]"),
        "{stderr}"
    );
}

#[test]
fn heartbeat_watcher_with_target_exits_two() {
    // A liveness report names a backend, never a queue item.
    let dir = heartbeat_fixture("watcher-target", "[]", "[]");
    let out = freshcrab()
        .current_dir(&dir)
        .args(["heartbeat", "foo", "--watcher", "muse"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert!(stderr.contains("cannot be used with"), "{stderr}");
}

#[test]
fn heartbeat_without_target_or_watcher_exits_two() {
    let dir = heartbeat_fixture("watcher-no-target", "[]", "[]");
    let out = freshcrab()
        .current_dir(&dir)
        .args(["heartbeat"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert!(
        stderr.contains("required arguments were not provided"),
        "{stderr}"
    );
    assert!(stderr.contains("<target|--watcher <backend>>"), "{stderr}");
}

#[test]
fn heartbeat_watcher_with_per_item_flag_exits_two() {
    // A liveness report names a watcher, never a queue item:
    // each per-item flag is refused with --watcher.
    for extra in [
        vec!["--step", "build"],
        vec!["--branch-project", "home:alice:branches:foo"],
        vec![
            "--gate-stamp-tree",
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        ],
        vec!["--pending-filing"],
        vec!["--instance", "default"],
    ] {
        let dir = heartbeat_fixture("watcher-per-item-flag", "[]", "[]");
        let mut args = vec!["heartbeat", "--watcher", "muse"];
        args.extend(extra.iter().copied());
        let out = freshcrab().current_dir(&dir).args(&args).output().unwrap();
        assert_eq!(out.status.code(), Some(2), "args: {args:?}");
        let stderr = String::from_utf8(out.stderr).unwrap();
        assert!(
            stderr.contains("cannot be used with"),
            "args: {args:?} stderr: {stderr}"
        );
    }
}

#[test]
fn heartbeat_updater_json_output_records_the_instance() {
    // The updater report records the instance of
    // the entry it landed on, so a caller can tell which of two
    // same-package entries on different instances was reported.
    let entry = LOCKED_ENTRY.replace(
        "\"package\": \"foo\"",
        "\"package\": \"foo\", \"instance\": \"other\"",
    );
    let dir = heartbeat_fixture("instance-json", &format!("[{entry}]"), "[]");
    let out = freshcrab()
        .current_dir(&dir)
        .args(["heartbeat", "foo", "--step", "build"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert!(stdout.contains("\"store\":\"queue\""), "{stdout}");
    assert!(stdout.contains("\"instance\":\"other\""), "{stdout}");
}

#[test]
fn heartbeat_updater_json_output_records_an_empty_instance() {
    // An entry no router stamped carries "": the report records
    // the empty instance rather than omitting the field, so the
    // field is always present on the updater report.
    let dir = heartbeat_fixture("empty-instance-json", &format!("[{LOCKED_ENTRY}]"), "[]");
    let out = freshcrab()
        .current_dir(&dir)
        .args(["heartbeat", "foo", "--step", "build"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert!(stdout.contains("\"store\":\"queue\""), "{stdout}");
    assert!(stdout.contains("\"instance\":\"\""), "{stdout}");
}

#[test]
fn heartbeat_live_on_locked_record_writes_the_report() {
    let dir = heartbeat_fixture("record", "[]", &format!("[{LOCKED_RECORD}]"));
    let queue = dir.join("queue.json");
    let out = freshcrab()
        .current_dir(&dir)
        .args(["--live", "heartbeat", "obs:123", "--step", "validate"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert!(stdout.contains("\"store\":\"review\""), "{stdout}");
    let saved = std::fs::read_to_string(&queue).unwrap();
    assert!(saved.contains("\"step\": \"validate\""), "{saved}");
}

#[test]
fn heartbeat_ambiguous_package_needs_an_instance() {
    // The entry identity is (target, package, instance): the same package
    // on two instances is two items, so the report refuses instead
    // of guessing the first match.
    let dir = heartbeat_fixture(
        "ambiguous-package",
        &format!("[{LOCKED_ENTRY_DEFAULT}, {LOCKED_ENTRY_OTHER}]"),
        "[]",
    );
    let out = freshcrab()
        .current_dir(&dir)
        .args(["--live", "heartbeat", "foo"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert!(stderr.contains("several targets/instances"), "{stderr}");
    assert!(stderr.contains("other"), "{stderr}");
}

#[test]
fn heartbeat_instance_pins_the_ambiguous_package() {
    let dir = heartbeat_fixture(
        "pinned-package",
        &format!("[{LOCKED_ENTRY_DEFAULT}, {LOCKED_ENTRY_OTHER}]"),
        "[]",
    );
    let queue = dir.join("queue.json");
    let out = freshcrab()
        .current_dir(&dir)
        .args([
            "--live",
            "heartbeat",
            "foo",
            "--instance",
            "other",
            "--step",
            "build",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let saved = std::fs::read_to_string(&queue).unwrap();
    assert_eq!(saved.matches("\"step\": \"build\"").count(), 1, "{saved}");
    // The step landed on the "other" entry, not the first match.
    let instance_pos = saved.find("\"instance\": \"other\"").expect("other entry");
    let step_pos = saved.find("\"step\": \"build\"").expect("reported step");
    assert!(step_pos > instance_pos, "{saved}");
}

#[test]
fn heartbeat_instance_pin_to_missing_instance_on_single_entry_is_refused() {
    // A sole entry does not make the pin optional: an explicit
    // --instance naming no entry is refused, never silently
    // reported against the one entry that exists.
    let dir = heartbeat_fixture(
        "pinned-missing-single",
        &format!("[{LOCKED_ENTRY_DEFAULT}]"),
        "[]",
    );
    let queue = dir.join("queue.json");
    let before = std::fs::read(&queue).unwrap();
    let out = freshcrab()
        .current_dir(&dir)
        .args([
            "--live",
            "heartbeat",
            "foo",
            "--instance",
            "wrong",
            "--step",
            "build",
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert!(
        stderr.contains("no queue entry for foo on wrong"),
        "{stderr}"
    );
    assert_eq!(std::fs::read(&queue).unwrap(), before);
}

#[test]
fn heartbeat_instance_pin_to_the_single_entry_reports() {
    let dir = heartbeat_fixture("pinned-single", &format!("[{LOCKED_ENTRY_DEFAULT}]"), "[]");
    let queue = dir.join("queue.json");
    let out = freshcrab()
        .current_dir(&dir)
        .args([
            "--live",
            "heartbeat",
            "foo",
            "--instance",
            "default",
            "--step",
            "build",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let saved = std::fs::read_to_string(&queue).unwrap();
    assert!(saved.contains("\"step\": \"build\""), "{saved}");
}

#[test]
fn heartbeat_ambiguous_reference_needs_an_instance() {
    let other = LOCKED_RECORD.replace("\"default\"", "\"other\"");
    let dir = heartbeat_fixture("ambiguous", "[]", &format!("[{LOCKED_RECORD}, {other}]"));
    let out = freshcrab()
        .current_dir(&dir)
        .args(["--live", "heartbeat", "obs:123"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert!(stderr.contains("several instances"), "{stderr}");
}

#[test]
fn heartbeat_instance_pins_the_ambiguous_reference() {
    let other = LOCKED_RECORD.replace("\"default\"", "\"other\"");
    let dir = heartbeat_fixture("pinned", "[]", &format!("[{LOCKED_RECORD}, {other}]"));
    let out = freshcrab()
        .current_dir(&dir)
        .args([
            "--live",
            "heartbeat",
            "obs:123",
            "--instance",
            "other",
            "--step",
            "validate",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert!(stdout.contains("\"store\":\"review\""), "{stdout}");
}

#[test]
fn heartbeat_unknown_step_is_refused() {
    let dir = heartbeat_fixture("bad-step", &format!("[{LOCKED_ENTRY}]"), "[]");
    let out = freshcrab()
        .current_dir(&dir)
        .args(["heartbeat", "foo", "--step", "frobnicate"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert!(stderr.contains("not a known heartbeat step"), "{stderr}");
    assert!(stderr.contains("frobnicate"), "{stderr}");
}

#[test]
fn heartbeat_known_review_stage_step_is_accepted() {
    // A review stage name is a known step: the report runs.
    let dir = heartbeat_fixture("stage-step", "[]", &format!("[{LOCKED_RECORD}]"));
    let out = freshcrab()
        .current_dir(&dir)
        .args(["heartbeat", "obs:123", "--step", "comment"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert!(stdout.contains("\"store\":\"review\""), "{stdout}");
}

#[test]
fn heartbeat_packages_flag_is_refused() {
    let dir = heartbeat_fixture("packages", "[]", "[]");
    let out = freshcrab()
        .current_dir(&dir)
        .args(["--packages", "foo", "heartbeat", "foo"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert!(
        stderr.contains("--packages has no effect on heartbeat"),
        "{stderr}"
    );
}

#[test]
fn heartbeat_review_decide_flag_is_refused() {
    let dir = heartbeat_fixture("decide", "[]", "[]");
    let out = freshcrab()
        .current_dir(&dir)
        .args([
            "--review-decide",
            "default",
            "obs:123",
            "approved",
            "heartbeat",
            "obs:123",
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert!(
        stderr.contains("--review-decide has no effect on heartbeat"),
        "{stderr}"
    );
}

#[test]
fn testing_before_clear_backoff_is_rejected() {
    // `--testing` before `clear-backoff` is refused: clearing a
    // wait files nothing, so testing mode changes nothing. The
    // refusal happens before any config load, so no fixtures.
    let out = freshcrab()
        .args(["--testing", "clear-backoff", "--package", "foo"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(out.stdout.is_empty());
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert!(
        stderr.contains("--testing has no effect on clear-backoff"),
        "{stderr}"
    );
}

#[test]
fn no_testing_before_clear_backoff_is_rejected() {
    // `--no-testing` is refused the same way: clearing a wait
    // takes no testing mode at all, so neither direction may pass
    // silently. No fixtures: the refusal precedes the config load.
    let out = freshcrab()
        .args(["--no-testing", "clear-backoff", "--package", "foo"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(out.stdout.is_empty());
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert!(
        stderr.contains("--no-testing has no effect on clear-backoff"),
        "{stderr}"
    );
}

#[test]
fn clear_backoff_clears_a_corrupt_wait_through_the_cli() {
    // The clear-backoff execution through the real CLI: a corrupt
    // retry backoff is cleared and reported as JSON, and the store
    // no longer carries it. The shared run_queue_action skeleton
    // opens, acts, and saves, so this pins the wiring end to end.
    use freshcrab::dry_run::DryRun;
    use freshcrab::queue::{DedupChecks, PendingFiling, Queue, QueueEntry, UpdateKind};
    use freshcrab::target::Target;
    let dir =
        freshcrab::test_support::test_tmp_fixture_dir("freshcrab-test-cli-clear-backoff").unwrap();
    std::fs::write(dir.join("config.yaml"), "").unwrap();
    let queue_path = dir.join("queue.json");
    let path = queue_path.to_str().unwrap().to_string();
    let dry = DryRun::new(false);
    let mut queue = Queue::open(&path).unwrap();
    let entry = QueueEntry::new(
        "foo",
        "1.9",
        "2.0",
        "repology",
        &Target::Factory,
        UpdateKind::Routine,
    );
    queue.add(entry, DedupChecks::none(), &dry).unwrap();
    let filing = PendingFiling {
        kind: "submit".to_string(),
        source_project: "home:alice:branches:devel:languages:python".to_string(),
        source_packages: vec!["foo".to_string()],
        target_project: "devel:languages:python".to_string(),
        target_releaseproject: None,
        description: "Update foo to 2.0".to_string(),
        changes_entry: String::new(),
        cves: Vec::new(),
        tree: "a".repeat(64),
        identity: Default::default(),
        gitea_owner: None,
        gitea_repo: None,
        gitea_head: None,
        gitea_base: None,
        gitea_title: None,
        retry_after: Some("not-a-timestamp".to_string()),
        validator_refusal_rule: None,
        validator_refusal_count: 0,
    };
    queue.record_pending_filing("foo", filing, &dry).unwrap();
    queue.save(&dry).unwrap();
    drop(queue);
    let out = freshcrab()
        .args([
            "--queue",
            &path,
            "--live",
            "clear-backoff",
            "--package",
            "foo",
        ])
        .current_dir(&dir)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(
        out.status.code(),
        Some(0),
        "stdout was: {stdout}\nstderr was: {stderr}"
    );
    assert!(
        stdout.contains("\"package\":\"foo\""),
        "stdout was: {stdout}"
    );
    assert!(
        stdout.contains("\"field\":\"retry_after\""),
        "stdout was: {stdout}"
    );
    let queue = Queue::open(&path).unwrap();
    assert!(
        queue
            .find("foo")
            .unwrap()
            .pending_filing
            .as_ref()
            .unwrap()
            .retry_after
            .is_none()
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn testing_before_decide_is_rejected() {
    // `--testing` before `decide` is refused: the decision files
    // nothing, so testing mode changes nothing. The refusal happens
    // before any config load, so no fixtures.
    let out = freshcrab()
        .args([
            "--testing",
            "decide",
            "foo",
            "--fingerprint",
            "f",
            "--decision",
            "approve",
            "--decided-by",
            "alice",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(out.stdout.is_empty());
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert!(
        stderr.contains("--testing has no effect on decide"),
        "{stderr}"
    );
}

#[test]
fn no_testing_before_decide_is_rejected() {
    // `--no-testing` is refused the same way: the decision takes
    // no testing mode at all, so neither direction may pass
    // silently. No fixtures: the refusal precedes the config load.
    let out = freshcrab()
        .args([
            "--no-testing",
            "decide",
            "foo",
            "--fingerprint",
            "f",
            "--decision",
            "approve",
            "--decided-by",
            "alice",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(out.stdout.is_empty());
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert!(
        stderr.contains("--no-testing has no effect on decide"),
        "{stderr}"
    );
}

#[test]
fn testing_before_record_verdict_is_rejected() {
    // `--testing` before `record-verdict` is refused: the grade
    // files nothing, so testing mode changes nothing. The refusal
    // happens before any config load, so no fixtures.
    let out = freshcrab()
        .args([
            "--testing",
            "record-verdict",
            "default",
            "obs:1",
            "own-change",
            "PASS",
            "alice",
            "--stamp-key",
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(out.stdout.is_empty());
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert!(
        stderr.contains("--testing has no effect on record-verdict"),
        "{stderr}"
    );
}

#[test]
fn no_testing_before_record_verdict_is_rejected() {
    // `--no-testing` is refused the same way: the grade takes no
    // testing mode at all, so neither direction may pass silently.
    // No fixtures: the refusal precedes the config load.
    let out = freshcrab()
        .args([
            "--no-testing",
            "record-verdict",
            "default",
            "obs:1",
            "own-change",
            "PASS",
            "alice",
            "--stamp-key",
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(out.stdout.is_empty());
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert!(
        stderr.contains("--no-testing has no effect on record-verdict"),
        "{stderr}"
    );
}

#[test]
fn testing_before_heartbeat_is_rejected() {
    // `--testing` before `heartbeat` is refused: the report files
    // nothing, so testing mode changes nothing. The refusal happens
    // before any config load, so no fixtures.
    let out = freshcrab()
        .args(["--testing", "heartbeat", "foo"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(out.stdout.is_empty());
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert!(
        stderr.contains("--testing has no effect on heartbeat"),
        "{stderr}"
    );
}

#[test]
fn no_testing_before_heartbeat_is_rejected() {
    // `--no-testing` is refused the same way: the report takes no
    // testing mode at all, so neither direction may pass silently.
    let out = freshcrab()
        .args(["--no-testing", "heartbeat", "foo"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(out.stdout.is_empty());
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert!(
        stderr.contains("--no-testing has no effect on heartbeat"),
        "{stderr}"
    );
}

#[test]
fn testing_with_review_decide_is_rejected() {
    // `--testing` with `--review-decide` is refused: the decision
    // files nothing, so testing mode changes nothing. The run is
    // cwd-based (a minimal config, no queue file): the refusal
    // happens in the review-decide arm, before the queue opens.
    let dir =
        freshcrab::test_support::test_tmp_fixture_dir("freshcrab-test-cli-review-decide-testing")
            .unwrap();
    std::fs::write(dir.join("config.yaml"), "").unwrap();
    let out = freshcrab()
        .args(["--testing", "--review-decide", "api", "obs:42", "approve"])
        .current_dir(&dir)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .unwrap();
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(out.status.code(), Some(2));
    assert!(out.stdout.is_empty());
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert!(
        stderr.contains("--testing has no effect on --review-decide"),
        "{stderr}"
    );
}

#[test]
fn no_testing_with_review_decide_is_rejected() {
    // `--no-testing` is refused the same way: the decision takes
    // no testing mode at all, so neither direction may pass silently.
    let dir = freshcrab::test_support::test_tmp_fixture_dir(
        "freshcrab-test-cli-review-decide-no-testing",
    )
    .unwrap();
    std::fs::write(dir.join("config.yaml"), "").unwrap();
    let out = freshcrab()
        .args([
            "--no-testing",
            "--review-decide",
            "api",
            "obs:42",
            "approve",
        ])
        .current_dir(&dir)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .unwrap();
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(out.status.code(), Some(2));
    assert!(out.stdout.is_empty());
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert!(
        stderr.contains("--no-testing has no effect on --review-decide"),
        "{stderr}"
    );
}

#[test]
fn testing_under_dry_run_warns() {
    // `--testing` under dry-run (the default) warns: dry-run plans
    // every filing and holds nothing, so the testing hold never
    // engages. The run is cwd-based (a paused config): the warning
    // prints at startup, before the kill-switch exit.
    let dir = freshcrab::test_support::test_tmp_fixture_dir("freshcrab-test-cli-testing-dry-run")
        .unwrap();
    std::fs::write(dir.join("config.yaml"), "kill_switch: true\n").unwrap();
    let out = freshcrab()
        .arg("--testing")
        .current_dir(&dir)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .unwrap();
    let _ = std::fs::remove_dir_all(&dir);
    assert!(out.status.success());
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert!(
        stderr.contains("warning: testing mode has no effect under dry-run"),
        "{stderr}"
    );
}

#[test]
fn testing_under_live_does_not_warn() {
    // `--live --testing` is a real testing run: the hold engages,
    // so no warning. Same paused config as the dry-run case.
    let dir =
        freshcrab::test_support::test_tmp_fixture_dir("freshcrab-test-cli-testing-live").unwrap();
    std::fs::write(dir.join("config.yaml"), "kill_switch: true\n").unwrap();
    let out = freshcrab()
        .args(["--live", "--testing"])
        .current_dir(&dir)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .unwrap();
    let _ = std::fs::remove_dir_all(&dir);
    assert!(out.status.success());
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert!(
        !stderr.contains("warning: testing mode has no effect under dry-run"),
        "{stderr}"
    );
}

#[test]
fn review_decide_invalid_decision_exits_one() {
    // A store error in an operator action exits 1: the
    // operator-action contract reserves exit 2 for usage errors,
    // so an invalid decision string is a store failure, not a
    // usage error. The decision is validated before the record
    // lookup, so an empty store is enough to reach the act.
    let dir = heartbeat_fixture("review-decide-invalid", "[]", "[]");
    let out = freshcrab()
        .current_dir(&dir)
        .args(["--review-decide", "api", "obs:42", "bogus"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .unwrap();
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(out.status.code(), Some(1));
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert!(
        stderr.contains("invalid human decision"),
        "stderr was: {stderr}"
    );
}

#[test]
fn record_verdict_invalid_role_exits_one() {
    // Same contract as --review-decide: the role is validated
    // before the record lookup, so an empty store reaches the act.
    let dir = heartbeat_fixture("record-verdict-invalid", "[]", "[]");
    let out = freshcrab()
        .current_dir(&dir)
        .args([
            "record-verdict",
            "api",
            "obs:42",
            "bogus",
            "PASS",
            "grader",
            "--stamp-key",
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .unwrap();
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(out.status.code(), Some(1));
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert!(
        stderr.contains("invalid verdict role"),
        "stderr was: {stderr}"
    );
}

#[test]
fn hygiene_refuses_packages_before_queue() {
    // The refusal order is pinned: with both
    // --packages and --queue passed to report-only hygiene,
    // --packages is refused first.
    let out = freshcrab()
        .args(["--packages", "foo", "--queue", "q.json", "hygiene"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert!(
        stderr.contains("--packages has no effect on hygiene"),
        "stderr was: {stderr}"
    );
}

/// Build a store with one testing-held `foo` filing and a clean GO
/// verdict: the one held-`foo` builder the CLI tests share. `tag`
/// names the temp dir; `finish` runs the caller's trailing steps
/// on the open queue (before save) — the graduation approve, or
/// nothing for the status view. Returns the temp dir, the queue
/// path, and the gate tree the assertions name.
fn held_foo_store(
    tag: &str,
    finish: impl FnOnce(&mut freshcrab::queue::Queue, &freshcrab::dry_run::DryRun, &str),
) -> (std::path::PathBuf, String, String) {
    use freshcrab::dry_run::DryRun;
    use freshcrab::queue::{DedupChecks, PendingFiling, Queue, QueueEntry, UpdateKind};
    use freshcrab::target::Target;
    use std::collections::BTreeMap;
    let dir =
        freshcrab::test_support::test_tmp_fixture_dir(&format!("freshcrab-test-cli-held-{tag}"))
            .unwrap();
    let queue_path = dir.join("queue.json");
    let path = queue_path.to_str().unwrap().to_string();
    let dry = DryRun::new(false);
    let mut queue = Queue::open(&path).unwrap();
    let mut entry = QueueEntry::new(
        "foo",
        "1.9",
        "2.0",
        "repology",
        &Target::Factory,
        UpdateKind::Routine,
    );
    let files = BTreeMap::from([
        (
            "foo.spec".to_string(),
            "d41d8cd98f00b204e9800998ecf8427e".to_string(),
        ),
        (
            "foo.changes".to_string(),
            "d41d8cd98f00b204e9800998ecf8427e".to_string(),
        ),
    ]);
    assert!(entry.record_gate_green_stamped(
        files,
        freshcrab::provenance::EvidenceProvenance::Attested,
        freshcrab::test_support::attested_gate_checks()
    ));
    assert!(
        entry.record_gate_identity(&freshcrab::queue::StampIdentity::obs(
            "foo",
            freshcrab::test_support::TEST_SOURCE_SRCMD5,
        ))
    );
    let tree = entry.gate_stamp.as_ref().unwrap().tree.clone();
    assert!(
        entry.record_gate_build_stamped("obs", freshcrab::provenance::EvidenceProvenance::Attested)
    );
    assert!(entry.record_gate_review_stamped(
        &tree[..12],
        freshcrab::test_support::TEST_GRADER_EVIDENCE_DIGEST,
        freshcrab::provenance::EvidenceProvenance::Proven
    ));
    queue.add(entry, DedupChecks::none(), &dry).unwrap();
    queue
        .record_pending_filing(
            "foo",
            PendingFiling {
                kind: "submit".to_string(),
                source_project: "home:alice:branches:devel:languages:python".to_string(),
                source_packages: vec!["foo".to_string()],
                target_project: "devel:languages:python".to_string(),
                target_releaseproject: None,
                description: "Update foo to 2.0".to_string(),
                changes_entry: "- Update to 2.0".to_string(),
                cves: Vec::new(),
                tree: tree.clone(),
                identity: freshcrab::queue::StampIdentity {
                    source_revs: [(
                        "foo".to_string(),
                        freshcrab::test_support::TEST_SOURCE_SRCMD5.to_string(),
                    )]
                    .into_iter()
                    .collect(),
                    gitea_head_sha: None,
                },
                gitea_owner: None,
                gitea_repo: None,
                gitea_head: None,
                gitea_base: None,
                gitea_title: None,
                retry_after: None,
                validator_refusal_rule: None,
                validator_refusal_count: 0,
            },
            &dry,
        )
        .unwrap();
    queue.mark_testing_for("foo", "", &dry).unwrap();
    let entry = queue.find("foo").unwrap().clone();
    queue
        .record_daemon_ocr_verdict(
            "foo",
            "",
            freshcrab::test_support::daemon_go_verdict(&entry),
            &tree,
            &dry,
        )
        .unwrap();
    finish(&mut queue, &dry, &tree);
    queue.save(&dry).unwrap();
    drop(queue);
    (dir, path, tree)
}

/// Build a store with one testing-held `foo` filing and a clean GO
/// verdict; approve the held filing when asked (which builds the
/// graduation streak to 1). Returns the temp dir and the queue path.
fn graduation_store(approve: bool, tag: &str) -> (std::path::PathBuf, String) {
    use freshcrab::queue::HandoffDecision;
    let (dir, path, _) = held_foo_store(&format!("decide-graduation-{tag}"), |queue, dry, _| {
        if approve {
            let fingerprint = queue
                .find("foo")
                .unwrap()
                .testing_review_fingerprint()
                .expect("filing present");
            queue
                .record_handoff_decision(
                    "foo",
                    HandoffDecision::new(&fingerprint, "approve", "tom", None, None),
                    dry,
                )
                .unwrap();
            assert_eq!(queue.find("foo").unwrap().testing_graduation_streak, 1);
        }
    });
    std::fs::write(dir.join("config.yaml"), "").unwrap();
    (dir, path)
}

#[test]
fn decide_graduation_approves_eligible_package() {
    // The graduation decision through the real CLI: an eligible
    // package (one clean-GO approve) graduates on `approve`, and
    // the graduation survives a reload.
    use freshcrab::queue::Queue;
    let (dir, path) = graduation_store(true, "approves");
    let out = freshcrab()
        .args([
            "--queue",
            &path,
            "--live",
            "decide",
            "foo",
            "--fingerprint",
            "testing-graduation:foo",
            "--decision",
            "approve",
            "--decided-by",
            "tom",
        ])
        .current_dir(&dir)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(
        out.status.code(),
        Some(0),
        "stdout was: {stdout}\nstderr was: {stderr}"
    );
    assert!(
        stderr.contains("recorded graduation for foo"),
        "stderr was: {stderr}"
    );
    let queue = Queue::open(&path).unwrap();
    assert!(queue.find("foo").unwrap().testing_graduated);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn decide_graduation_refuses_ineligible_package() {
    // No approve, no streak: the graduation decision errors and
    // nothing is recorded.
    use freshcrab::queue::Queue;
    let (dir, path) = graduation_store(false, "refuses");
    let out = freshcrab()
        .args([
            "--queue",
            &path,
            "--live",
            "decide",
            "foo",
            "--fingerprint",
            "testing-graduation:foo",
            "--decision",
            "approve",
            "--decided-by",
            "tom",
        ])
        .current_dir(&dir)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(
        out.status.code(),
        Some(1),
        "stdout was: {stdout}\nstderr was: {stderr}"
    );
    assert!(stderr.contains("not eligible"), "stderr was: {stderr}");
    let queue = Queue::open(&path).unwrap();
    assert!(!queue.find("foo").unwrap().testing_graduated);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn decide_held_forward_empty_and_omitted_instance_selectors() {
    // Held forward on the default review record, with queue
    // entries for the package on two instances: the explicit
    // empty selector selects the default record, and the
    // omitted selector records by fingerprint instead of the
    // entry-side ambiguity error.
    use freshcrab::dry_run::DryRun;
    use freshcrab::queue::{DedupChecks, Queue, QueueEntry, UpdateKind};
    use freshcrab::review_queue::{ReviewBinding, ReviewRecord, SignalSnapshot};
    use freshcrab::target::Target;
    for (tag, selector) in [("empty", Some("")), ("omitted", None)] {
        let dir = freshcrab::test_support::test_tmp_fixture_dir(&format!(
            "freshcrab-test-cli-held-forward-{tag}"
        ))
        .unwrap();
        std::fs::write(dir.join("config.yaml"), "").unwrap();
        let queue_path = dir.join("queue.json");
        let path = queue_path.to_str().unwrap().to_string();
        let dry = DryRun::new(false);
        let fingerprint = {
            let mut queue = Queue::open(&path).unwrap();
            for instance in ["", "other"] {
                let mut entry = QueueEntry::new(
                    "foo",
                    "1.9",
                    "2.0",
                    "repology",
                    &Target::Factory,
                    UpdateKind::Routine,
                );
                entry.instance = instance.to_string();
                queue.add(entry, DedupChecks::none(), &dry).unwrap();
            }
            let mut record = ReviewRecord::new(
                "obs:123",
                "default",
                "obs",
                "bump foo",
                "someone",
                Some(ReviewBinding {
                    source_repository: "home:alice:branches:devel:foo/foo".to_string(),
                    source_commit: Some("abc".to_string()),
                    target_repository: "devel:foo/foo".to_string(),
                    target_commit: Some("def".to_string()),
                }),
            );
            record.signal_snapshot =
                Some(serde_json::to_value(SignalSnapshot::unknown(vec![])).unwrap());
            record.ruleset_version = Some("1".to_string());
            record.testing_held = true;
            let fingerprint = record
                .testing_review_fingerprint()
                .expect("held with a snapshot");
            queue.reviews_mut_for_test().push(record);
            queue.save(&dry).unwrap();
            fingerprint
        };
        let mut args = vec![
            "--queue",
            &path,
            "--live",
            "decide",
            "foo",
            "--fingerprint",
            &fingerprint,
            "--decision",
            "approve",
            "--decided-by",
            "tom",
        ];
        if let Some(instance) = selector {
            args.push("--instance");
            args.push(instance);
        }
        let out = freshcrab()
            .args(&args)
            .current_dir(&dir)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(0), "{tag} stderr was: {stderr}");
        assert!(
            stderr.contains("recorded testing-review approval for foo; the submitter files the held forward next cycle"),
            "{tag} stderr was: {stderr}"
        );
        let queue = Queue::open(&path).unwrap();
        assert!(queue.reviews()[0].testing_review_approved(), "{tag}");
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[test]
fn record_verdict_succeeds_while_the_daemon_holds_the_queue() {
    // The daemon holds Queue::open for its whole run, so an
    // exclusive lock on the record-verdict path would always
    // fail while the daemon runs. The test holds the lock
    // exactly the way the daemon does and spawns the real
    // binary: the grade must land.
    let dir = freshcrab::test_support::test_tmp_root().join(format!(
        "freshcrab-test-cli-record-verdict-locked-{}.d",
        std::process::id()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("config.yaml"), "").unwrap();
    let queue_path = dir.join("queue.json");
    let mut store = freshcrab::queue::Queue::open(queue_path.to_str().unwrap()).unwrap();
    {
        let mut queue = freshcrab::review_queue::ReviewQueue::new(&mut store);
        queue.upsert(freshcrab::review_queue::ReviewRecord::new(
            "obs:42", "default", "obs", "bump foo", "someone", None,
        ));
        queue.save(&freshcrab::dry_run::DryRun::new(false)).unwrap();
    }
    // Hold the queue open, like the daemon holding it across
    // cycles: the flock is held for the whole scope.
    let key = "a".repeat(64);
    let out = freshcrab()
        .current_dir(&dir)
        .args([
            "--live",
            "record-verdict",
            "default",
            "obs:42",
            "contributor",
            "PASS",
            "ocr",
            "--stamp-key",
            key.as_str(),
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let saved = std::fs::read_to_string(&queue_path).unwrap();
    assert!(saved.contains("\"pending_grade\""), "{saved}");
    assert!(saved.contains("\"verdict\": \"PASS\""), "{saved}");
    drop(store);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn review_decide_succeeds_while_the_daemon_holds_the_queue() {
    // The sibling of the record-verdict lock fix: --review-decide
    // shared the exclusive open, so it failed the same way while
    // the daemon held the queue.
    let dir = freshcrab::test_support::test_tmp_root().join(format!(
        "freshcrab-test-cli-review-decide-locked-{}.d",
        std::process::id()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("config.yaml"), "").unwrap();
    let queue_path = dir.join("queue.json");
    let mut store = freshcrab::queue::Queue::open(queue_path.to_str().unwrap()).unwrap();
    {
        let mut queue = freshcrab::review_queue::ReviewQueue::new(&mut store);
        queue.upsert(freshcrab::review_queue::ReviewRecord::new(
            "obs:42", "default", "obs", "bump foo", "someone", None,
        ));
        queue.save(&freshcrab::dry_run::DryRun::new(false)).unwrap();
    }
    let out = freshcrab()
        .current_dir(&dir)
        .args(["--live", "--review-decide", "default", "obs:42", "approved"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let saved = std::fs::read_to_string(&queue_path).unwrap();
    assert!(
        saved.contains("\"human_decision\": \"approved\""),
        "{saved}"
    );
    assert!(saved.contains("\"status\": \"terminal\""), "{saved}");
    drop(store);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn review_decide_with_decide_is_rejected() {
    // `--review-decide` with `decide`: the two decision paths
    // record on different queues, so the combination is refused
    // at detection. Silently running only the review decision
    // would drop the `decide` the operator asked for. The
    // refusal precedes the config load, so no fixtures.
    let out = freshcrab()
        .args([
            "--review-decide",
            "api",
            "obs:42",
            "approve",
            "decide",
            "foo",
            "--fingerprint",
            "f",
            "--decision",
            "approve",
            "--decided-by",
            "alice",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(out.stdout.is_empty());
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert!(
        stderr.contains("--review-decide has no effect on decide"),
        "{stderr}"
    );
}

#[test]
fn scope_flags_with_operator_commands_are_rejected() {
    // The scope flags (`--packages`, `--packages-file`,
    // `--maintainer`) scope the one-shot watcher only. Every
    // operator command naming one item refuses all three, not
    // just `--packages`: a silently ignored scope flag would
    // act on the named item while the operator believed the
    // run was scoped. Refusals precede the config load.
    let commands: &[(&str, &[&str])] = &[
        ("event", &["event", "foo", "--to", "queued"]),
        ("claim", &["claim", "foo", "--worker", "w1"]),
        (
            "record-tokens",
            &[
                "record-tokens",
                "--package",
                "foo",
                "--step",
                "build",
                "--model",
                "m",
                "--backend",
                "muse",
                "--input",
                "1",
                "--output",
                "1",
            ],
        ),
    ];
    for (command, args) in commands {
        for (flag, value) in [
            ("--packages", "foo"),
            ("--packages-file", "pkgs.txt"),
            ("--maintainer", "alice"),
        ] {
            let out = freshcrab()
                .arg(flag)
                .arg(value)
                .args(*args)
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .output()
                .unwrap();
            assert_eq!(out.status.code(), Some(2), "{flag} with {command}");
            assert!(out.stdout.is_empty(), "{flag} with {command}");
            let stderr = String::from_utf8(out.stderr).unwrap();
            assert!(
                stderr.contains(&format!("{flag} has no effect on {command}")),
                "{flag} with {command}: {stderr}"
            );
        }
    }
}

#[test]
fn scope_flags_with_bare_review_decide_are_rejected() {
    // A bare `--review-decide` (no subcommand) records one
    // decision: the scope flags and the review ruleset have no
    // effect on it and are refused, like `--testing` already
    // was. The refusal precedes the config load, so no
    // fixtures.
    for (flag, value) in [
        ("--packages", "foo"),
        ("--packages-file", "pkgs.txt"),
        ("--maintainer", "alice"),
        ("--review-ruleset", "rules.json"),
    ] {
        let out = freshcrab()
            .arg(flag)
            .arg(value)
            .args(["--review-decide", "api", "obs:42", "approve"])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(2), "{flag}");
        assert!(out.stdout.is_empty(), "{flag}");
        let stderr = String::from_utf8(out.stderr).unwrap();
        assert!(
            stderr.contains(&format!("{flag} has no effect on --review-decide")),
            "{flag}: {stderr}"
        );
    }
}

#[test]
fn gate_stamp_identity_gitea_arm_needs_no_obs_credentials() {
    // The maintenance-gitea arm resolves only its own client:
    // with no credentials at all it proves nothing for a Gitea
    // reason, never an OBS-credentials one — the fork head read
    // is not gated on OBS.
    let out = freshcrab()
        .args([
            "gate-stamp-identity",
            "--gitea-owner",
            "alice",
            "--gitea-repo",
            "foo",
            "--gitea-branch",
            "fix",
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(3));
    let stdout = String::from_utf8(out.stdout).unwrap();
    let doc: serde_json::Value = serde_json::from_str(stdout.trim()).unwrap();
    assert_eq!(doc["source_revs"], serde_json::json!({}));
    assert_eq!(doc["gitea_head_sha"], serde_json::Value::Null);
    let reason = doc["reason"].as_str().expect("a reason");
    assert!(reason.contains("Gitea"), "{reason}");
    assert!(!reason.contains("invalid OBS credentials"), "{reason}");
}

#[test]
fn gate_stamp_identity_obs_arm_without_credentials_exits_three() {
    let out = freshcrab()
        .args([
            "gate-stamp-identity",
            "--project",
            "home:alice:branches:foo",
            "--package",
            "foo",
            "--tree",
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(3));
    let stdout = String::from_utf8(out.stdout).unwrap();
    let doc: serde_json::Value = serde_json::from_str(stdout.trim()).unwrap();
    assert_eq!(doc["source_revs"], serde_json::json!({}));
    assert!(doc["reason"].as_str().is_some_and(|r| !r.is_empty()));
}

#[test]
fn gate_stamp_identity_unknown_instance_exits_two_on_both_arms() {
    for args in [
        vec![
            "gate-stamp-identity",
            "--project",
            "home:alice:branches:foo",
            "--package",
            "foo",
            "--tree",
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            "--instance",
            "nope",
        ],
        vec![
            "gate-stamp-identity",
            "--gitea-owner",
            "alice",
            "--gitea-repo",
            "foo",
            "--gitea-branch",
            "fix",
            "--instance",
            "nope",
        ],
    ] {
        let out = freshcrab().args(&args).output().unwrap();
        assert_eq!(out.status.code(), Some(2), "args: {args:?}");
        assert!(out.stdout.is_empty(), "args: {args:?}");
        let stderr = String::from_utf8(out.stderr).unwrap();
        assert!(stderr.contains("unknown instance"), "{stderr}");
    }
}

#[test]
fn gate_stamp_identity_refuses_unused_flags_and_bad_package() {
    // Read-only leaf: --live/--config/scope flags are usage
    // errors, an invalid package is usage, and clap enforces
    // exactly one complete arm.
    for args in [
        vec![
            "--live",
            "gate-stamp-identity",
            "--gitea-owner",
            "alice",
            "--gitea-repo",
            "foo",
            "--gitea-branch",
            "fix",
        ],
        vec![
            "--config",
            "x.yaml",
            "gate-stamp-identity",
            "--gitea-owner",
            "alice",
            "--gitea-repo",
            "foo",
            "--gitea-branch",
            "fix",
        ],
        vec![
            "--packages",
            "foo",
            "gate-stamp-identity",
            "--gitea-owner",
            "alice",
            "--gitea-repo",
            "foo",
            "--gitea-branch",
            "fix",
        ],
        vec![
            "gate-stamp-identity",
            "--project",
            "home:alice:branches:foo",
            "--package",
            "bad/name",
            "--tree",
            "abc",
        ],
        vec!["gate-stamp-identity"],
        vec!["gate-stamp-identity", "--gitea-owner", "alice"],
    ] {
        let out = freshcrab().args(&args).output().unwrap();
        assert_eq!(out.status.code(), Some(2), "args: {args:?}");
    }
}

#[test]
fn hygiene_enforce_testing_env_suppresses_live() {
    // FRESHCRAB_TESTING=true with testing off in config and
    // --live: manual enforcement resolves the effective testing
    // mode like the daemon, so the kill-switch paused report
    // reads dry and the diagnostic names testing.
    let dir =
        freshcrab::test_support::test_tmp_fixture_dir("freshcrab-test-cli-hygiene-testing-env")
            .unwrap();
    std::fs::write(
        dir.join("config.yaml"),
        "kill_switch: true\nreport_only: false\n",
    )
    .unwrap();
    let out = freshcrab()
        .args(["--live", "hygiene", "--enforce"])
        .env("FRESHCRAB_TESTING", "true")
        .current_dir(&dir)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .unwrap();
    let _ = std::fs::remove_dir_all(&dir);
    assert!(out.status.success());
    let stdout = String::from_utf8(out.stdout).unwrap();
    let report: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(report["dry_run"], serde_json::json!(true), "{stdout}");
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert!(
        stderr.contains("testing is on: enforcement stays dry despite --live"),
        "{stderr}"
    );
}

#[test]
fn hygiene_enforce_invalid_testing_env_is_rejected() {
    // An invalid FRESHCRAB_TESTING value fails the manual run
    // before anything is swept, like the daemon startup.
    let dir =
        freshcrab::test_support::test_tmp_fixture_dir("freshcrab-test-cli-hygiene-testing-bad")
            .unwrap();
    std::fs::write(dir.join("config.yaml"), "kill_switch: true\n").unwrap();
    let out = freshcrab()
        .args(["--live", "hygiene", "--enforce"])
        .env("FRESHCRAB_TESTING", "banana")
        .current_dir(&dir)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .unwrap();
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(out.status.code(), Some(1));
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert!(stderr.contains("invalid FRESHCRAB_TESTING"), "{stderr}");
}

#[test]
fn hygiene_enforce_invalid_project_arms_no_backoff() {
    // An invalid explicit --project is a CLI input error: it
    // fails before the queue opens, so no cleanup failure
    // backoff is recorded for the automatic triggers.
    let dir =
        freshcrab::test_support::test_tmp_fixture_dir("freshcrab-test-cli-hygiene-bad-project")
            .unwrap();
    std::fs::write(dir.join("config.yaml"), "").unwrap();
    let queue = dir.join("queue.json");
    let out = freshcrab()
        .args(["--queue"])
        .arg(&queue)
        .args(["hygiene", "--enforce", "--project", ".."])
        .current_dir(&dir)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .unwrap();
    let queue_exists = queue.exists();
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(out.status.code(), Some(1));
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert!(stderr.contains("invalid --project"), "{stderr}");
    assert!(!queue_exists, "queue opened for an input error");
}
