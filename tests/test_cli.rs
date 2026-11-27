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
fn hygiene_config_equals_form_reaches_usage() {
    // The `=` form is parsed by the hygiene subcommand, not clap:
    // `--help` prints the usage to stdout and exits 0 without
    // reading any config or OBS.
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
    // A `--config` before `hygiene` is forwarded to the subcommand:
    // `--help` still prints the usage to stdout and exits 0.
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
    // An unknown argument prints the usage to stderr (not stdout)
    // and exits 2 without reading any config or OBS.
    let out = freshcrab()
        .args(["hygiene", "--bogus"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(out.stdout.is_empty());
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert!(stderr.contains("unknown argument: --bogus"));
    assert!(stderr.contains("Usage: freshcrab hygiene"));
}

#[test]
fn hygiene_project_equals_form_reaches_usage() {
    // The `--project=` form is parsed by the hygiene subcommand,
    // not clap: `--help` prints the usage to stdout and exits 0.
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
