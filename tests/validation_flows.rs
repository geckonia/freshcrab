//! Validation-flow harness: one whole-path CLI test per flow in
//! `docs/validation.md`, against fake fixtures only. Each test
//! drives the real binary through the flow's operator surface and
//! asserts the durable evidence the description names: the queue
//! entry and its recorded decision (updater), the escalate-only
//! trust refusal (maintainer/incoming), the audit record
//! (releaser), the loud credential failure (hygiene), and the
//! config-load refusals (trust/audit). Forge-backed legs run
//! against a local instance in the lab, never in this suite.

// Uses the test doubles: packaging strips the path-only self
// dev-dependency that enables test-support in the workspace,
// so packaged runs need cargo test --features test-support.
#![cfg(feature = "test-support")]

use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

/// One hermetic fixture root per test: an empty HOME (so the
/// binary can never read the machine's real geectl config or
/// credentials), a config file, and a state directory.
struct Fixture {
    root: PathBuf,
    config: PathBuf,
    queue: PathBuf,
}

fn fixture(name: &str, config: &str) -> Fixture {
    let root = freshcrab::test_support::test_tmp_root().join(format!(
        "freshcrab-validation-{name}-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(root.join("home/.config")).unwrap();
    std::fs::create_dir_all(root.join("state")).unwrap();
    let config_path = root.join("config.yaml");
    std::fs::write(&config_path, config).unwrap();
    Fixture {
        queue: root.join("state/queue.json"),
        config: config_path,
        root,
    }
}

impl Fixture {
    fn run(&self, args: &[&str]) -> Output {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_freshcrab"));
        cmd.env_clear();
        cmd.env("HOME", self.root.join("home"));
        cmd.env("XDG_CONFIG_HOME", self.root.join("home/.config"));
        if let Some(path) = std::env::var_os("PATH") {
            cmd.env("PATH", path);
        }
        cmd.args([
            "--config",
            self.config.to_str().unwrap(),
            "--queue",
            self.queue.to_str().unwrap(),
        ]);
        cmd.args(args);
        cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
        cmd.output().unwrap()
    }

    /// Hygiene keeps no queue state and refuses `--queue` as
    /// usage; its whole path runs with the config alone.
    fn run_no_queue(&self, args: &[&str]) -> Output {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_freshcrab"));
        cmd.env_clear();
        cmd.env("HOME", self.root.join("home"));
        cmd.env("XDG_CONFIG_HOME", self.root.join("home/.config"));
        if let Some(path) = std::env::var_os("PATH") {
            cmd.env("PATH", path);
        }
        cmd.args(["--config", self.config.to_str().unwrap()]);
        cmd.args(args);
        cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
        cmd.output().unwrap()
    }

    fn queue_json(&self) -> serde_json::Value {
        let text = std::fs::read_to_string(&self.queue).unwrap();
        serde_json::from_str(&text).unwrap()
    }
}

fn stdout(out: &Output) -> String {
    String::from_utf8(out.stdout.clone()).unwrap()
}

fn stderr(out: &Output) -> String {
    String::from_utf8(out.stderr.clone()).unwrap()
}

const BASE_CONFIG: &str = "targets:\n  - factory\npackages:\n  - foo\n";

/// Updater: an entry queues, a testing-held filing records the
/// human approval for its exact tree, and a fingerprint for
/// another tree approves nothing.
#[test]
fn updater_testing_hold_decide_binds_the_exact_tree() {
    let fx = fixture("updater", BASE_CONFIG);
    let out = fx.run(&[
        "--live",
        "event",
        "foo",
        "--to",
        "queued",
        "--factory-version",
        "1.0",
        "--upstream-version",
        "1.1",
    ]);
    assert!(out.status.success(), "event: {}", stderr(&out));
    assert!(stdout(&out).contains("foo new→queued"), "{}", stdout(&out));

    // Seed the held filing collect would have recorded: the
    // pending filing pinned to its gate-stamp tree, in testing.
    let tree = "a".repeat(64);
    let mut queue = fx.queue_json();
    let entry = &mut queue["entries"][0];
    entry["testing"] = serde_json::json!(true);
    entry["pending_filing"] = serde_json::json!({
        "kind": "submit",
        "source_project": "home:Admin:branches:foo-1.1",
        "source_packages": ["foo"],
        "target_project": "devel:foo",
        "description": "Update foo to 1.1",
        "changes_entry": "- Update to version 1.1.\n",
        "cves": [],
        "tree": tree,
        "source_revs": {"foo": "b".repeat(32)},
        "gitea_head_sha": null,
    });
    std::fs::write(&fx.queue, serde_json::to_string(&queue).unwrap()).unwrap();

    // A fingerprint for another tree approves nothing.
    let wrong = format!("testing-review:{}", "b".repeat(64));
    let out = fx.run(&[
        "--live",
        "decide",
        "foo",
        "--fingerprint",
        &wrong,
        "--decision",
        "approve",
        "--decided-by",
        "tester",
    ]);
    assert_eq!(out.status.code(), Some(1), "wrong tree: {}", stderr(&out));
    assert!(
        stderr(&out).contains("does not match the testing review"),
        "{}",
        stderr(&out)
    );
    assert!(fx.queue_json()["entries"][0]["handoff_decision"].is_null());

    // The exact tree's fingerprint records the approval; the
    // submitter files the held filing on the next cycle.
    let fingerprint = format!("testing-review:{tree}");
    let out = fx.run(&[
        "--live",
        "decide",
        "foo",
        "--fingerprint",
        &fingerprint,
        "--decision",
        "approve",
        "--decided-by",
        "tester",
    ]);
    assert!(out.status.success(), "decide: {}", stderr(&out));
    assert!(
        stderr(&out).contains("recorded testing-review approval for foo"),
        "{}",
        stderr(&out)
    );
    let entry = &fx.queue_json()["entries"][0];
    assert_eq!(entry["status"], "pending");
    assert_eq!(entry["handoff_decision"]["fingerprint"], fingerprint);
    assert_eq!(entry["handoff_decision"]["decision"], "approve");
    assert_eq!(entry["handoff_decision"]["decided_by"], "tester");
    assert_eq!(entry["pending_filing"]["tree"], tree);
}

/// Maintainer/incoming: the incoming surface is escalate-only;
/// `agent` trust for it refuses at config load instead of acting.
#[test]
fn incoming_agent_trust_refuses_at_load() {
    let fx = fixture("incoming", "trust:\n  incoming: agent\n");
    let out = fx.run(&["status"]);
    let text = format!("{}{}", stdout(&out), stderr(&out));
    assert!(
        text.contains("trust incoming: agent is not available"),
        "{text}"
    );
    assert!(text.contains("escalate-only"), "{text}");
}

/// Releaser: a disabled role refuses with no forge contact and
/// records the refusal in the audit trail; invalid decision data
/// is a usage error and records nothing.
#[test]
fn releaser_disabled_refuses_and_audits() {
    let fx = fixture(
        "releaser",
        "targets:\n  - factory\npackages:\n  - foo\nreleaser_mode: disabled\n",
    );
    let out = fx.run(&[
        "releaser",
        "decline",
        "--request",
        "1",
        "--reason",
        "does not build",
    ]);
    assert_eq!(out.status.code(), Some(1), "{}", stderr(&out));
    let record: serde_json::Value = serde_json::from_str(&stdout(&out)).unwrap();
    assert_eq!(record["mode"], "disabled");
    assert_eq!(record["outcome"]["kind"], "refused");
    assert_eq!(record["gates"][0]["gate"], "request-state");
    assert_eq!(record["gates"][0]["verdict"], "unjudged");
    // Dry-run records in the shadow audit trail beside the queue.
    let audit = fx.root.join("state/releaser-audit.jsonl.dry-run");
    let audit_text = std::fs::read_to_string(&audit).unwrap();
    assert!(audit_text.contains("\"kind\":\"refused\""), "{audit_text}");
    assert!(!fx.root.join("state/releaser-audit.jsonl").exists());

    // A decline without a reason is usage (exit 2), records nothing.
    let out = fx.run(&["releaser", "decline", "--request", "1"]);
    assert_eq!(out.status.code(), Some(2), "{}", stderr(&out));
    assert!(
        stderr(&out).contains("requires --reason"),
        "{}",
        stderr(&out)
    );
    assert_eq!(std::fs::read_to_string(&audit).unwrap(), audit_text);
}

/// Hygiene: the report-only sweep without OBS credentials fails
/// loudly naming the credential gap; it never reports a partial
/// list as a clean sweep.
#[test]
fn hygiene_without_credentials_fails_loudly() {
    let fx = fixture("hygiene", BASE_CONFIG);
    let out = fx.run_no_queue(&["hygiene", "--project", "home:Admin"]);
    assert_eq!(out.status.code(), Some(1), "{}", stderr(&out));
    assert!(
        stderr(&out).contains("no OBS credentials configured"),
        "{}",
        stderr(&out)
    );
    assert!(stdout(&out).is_empty(), "{}", stdout(&out));
}

/// Trust/audit: an unknown trust surface fails config load, and a
/// valid audit/human configuration loads with the surfaces named.
#[test]
fn trust_unknown_surface_fails_load() {
    let fx = fixture("trust-bogus", "trust:\n  bogus: agent\n");
    let out = fx.run(&["status"]);
    let text = format!("{}{}", stdout(&out), stderr(&out));
    assert!(text.contains("unknown trust keys"), "{text}");

    let fx = fixture(
        "trust-valid",
        "trust:\n  updater: audit\n  review: human\n  incoming: audit\n  decide: audit\n",
    );
    let out = fx.run(&["status"]);
    let text = format!("{}{}", stdout(&out), stderr(&out));
    assert!(!text.contains("config unreadable"), "{text}");
    assert!(!text.contains("unknown trust keys"), "{text}");
}

/// The description itself: every flow the harness exercises is
/// described in docs/validation.md under its own heading.
#[test]
fn validation_doc_describes_every_flow() {
    let doc = Path::new(env!("CARGO_MANIFEST_DIR")).join("docs/validation.md");
    let text = std::fs::read_to_string(&doc).unwrap();
    for heading in [
        "## Updater",
        "## Maintainer and incoming queue",
        "## Releaser",
        "## Hygiene",
        "## Trust and audit",
    ] {
        assert!(text.contains(heading), "missing {heading}");
    }
}
