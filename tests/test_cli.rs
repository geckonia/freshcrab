//! CLI stream/exit contracts, run against the real binary: `--help` and
//! `--version` print to stdout and exit 0; a parse error prints to
//! stderr and exits 2 with nothing on stdout. Clap handles all three
//! during parsing, before any config is read, so the tests need no
//! fixtures.

use std::process::{Command, Stdio};

/// The empty home the spawned binary sees: one directory per test
/// process, created on first use. It is left behind empty: the test
/// process has no teardown hook, and the directory never holds
/// anything (the child only reads config from it).
fn empty_home() -> &'static std::path::Path {
    static HOME: std::sync::OnceLock<std::path::PathBuf> = std::sync::OnceLock::new();
    HOME.get_or_init(|| {
        let dir =
            std::env::temp_dir().join(format!("freshcrab-test-cli-home-{}.d", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        dir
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

#[test]
fn status_ignores_missing_config() {
    // Status is live and read-only: it runs before the config
    // load, so a missing config file must not block the view.
    // (Before the move, the load failed first with exit 1.)
    // The run is cwd-based: a top-level --config before status is
    // refused, so the missing file is the default config.yaml in
    // an empty directory.
    let dir = std::env::temp_dir().join(format!(
        "freshcrab-test-cli-status-missing-{}.d",
        std::process::id()
    ));
    std::fs::create_dir_all(&dir).unwrap();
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
        out.status.success(),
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

#[test]
fn status_own_config_is_refused() {
    // Status takes no --config of its own: the view reads no
    // config file, so the flag is unknown to the subcommand
    // (a clap usage error, exit 2).
    let out = freshcrab()
        .args(["status", "--config", "c.yaml"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert!(
        stderr.contains("unexpected argument '--config'"),
        "stderr was: {stderr}"
    );
}

#[test]
fn status_top_level_config_is_refused() {
    // The top-level --config is refused the same way: status
    // reads no config file, so silently accepting the flag
    // would mislead — the file the user named is never read.
    let config_path = std::env::temp_dir().join(format!(
        "freshcrab-test-cli-status-top-config-{}.yaml",
        std::process::id()
    ));
    std::fs::write(&config_path, "").unwrap();
    let out = freshcrab()
        .args(["--config", config_path.to_str().unwrap(), "status"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .unwrap();
    let _ = std::fs::remove_file(&config_path);
    assert_eq!(out.status.code(), Some(2));
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert!(
        stderr.contains("--config has no effect on status"),
        "stderr was: {stderr}"
    );
}

#[test]
fn status_ignores_kill_switch() {
    // Status runs before the kill switch: a paused pipeline must
    // not block the read-only view. The run is cwd-based: a
    // top-level --config before status is refused, so the paused
    // config is the default config.yaml in the run directory.
    let dir = std::env::temp_dir().join(format!(
        "freshcrab-test-cli-status-kill-switch-{}.d",
        std::process::id()
    ));
    std::fs::create_dir_all(&dir).unwrap();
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
        out.status.success(),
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
    // with exit 1.) The run is cwd-based: a top-level --config
    // before status is refused, so the Leap config is the default
    // config.yaml in the run directory.
    let dir = std::env::temp_dir().join(format!(
        "freshcrab-test-cli-status-leap-{}.d",
        std::process::id()
    ));
    std::fs::create_dir_all(&dir).unwrap();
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
        out.status.success(),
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
fn review_decide_ignores_invalid_packages() {
    // --review-decide records a human decision on local state:
    // it never reads --packages, so an invalid entry must not
    // block it. The run is cwd-based (a minimal config, no queue
    // file), so the decision itself fails opening the queue —
    // what matters is that the failure is the queue open, never
    // the --packages validation.
    let dir = std::env::temp_dir().join(format!(
        "freshcrab-test-cli-review-decide-packages-{}.d",
        std::process::id()
    ));
    std::fs::create_dir_all(&dir).unwrap();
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
    assert!(
        !stderr.contains("invalid --packages entry"),
        "stderr was: {stderr}"
    );
}

#[test]
fn paused_pipeline_ignores_invalid_packages() {
    // The kill switch pauses the pipeline before --packages is
    // ever read: an invalid entry must not block the paused
    // empty-report exit.
    let dir = std::env::temp_dir().join(format!(
        "freshcrab-test-cli-paused-packages-{}.d",
        std::process::id()
    ));
    std::fs::create_dir_all(&dir).unwrap();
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
    assert_eq!(stdout.trim(), "[]");
    assert!(
        !stderr.contains("invalid --packages entry"),
        "stderr was: {stderr}"
    );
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
