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
