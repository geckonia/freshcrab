//! CLI stream/exit contracts, run against the real binary: `--help` and
//! `--version` print to stdout and exit 0; a parse error prints to
//! stderr and exits 2 with nothing on stdout. Clap handles all three
//! during parsing, before any config is read, so the tests need no
//! fixtures.

use std::process::{Command, Stdio};

fn freshcrab() -> Command {
    Command::new(env!("CARGO_BIN_EXE_freshcrab"))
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
    let config_path = std::env::temp_dir().join(format!(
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
    let config_path = std::env::temp_dir().join(format!(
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
    let config_path = std::env::temp_dir().join(format!(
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
