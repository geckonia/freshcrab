use super::*;
use crate::config::AgentBackend;
use crate::obs_gateway::ResolvedInstance;
use crate::queue::UpdateKind;
use crate::target::Target;
use crate::test_support::FakeObsGateway;
use std::cell::{Cell, RefCell};
use std::rc::Rc;

/// A live executor isolated from the operator environment:
/// no variables. Every live-executor test constructs
/// through here (or [`test_executor_with_env`]), so an
/// operator's provider key or `.env` file can neither fail
/// nor silently shape a test spawn.
fn test_executor(agent: Option<AgentSettings>, spawner: Box<dyn ContainerSpawner>) -> LiveExecutor {
    test_executor_with_env(agent, spawner, &[])
}

fn test_executor_with_env(
    agent: Option<AgentSettings>,
    spawner: Box<dyn ContainerSpawner>,
    vars: &[(&str, &str)],
) -> LiveExecutor {
    LiveExecutor::with_env(
        agent,
        spawner,
        WorkerEnv {
            vars: vars
                .iter()
                .map(|(name, value)| (name.to_string(), std::ffi::OsString::from(value)))
                .collect(),
            dotenv_names: Vec::new(),
        },
    )
}

fn opencode_agent(workdir_root: &Path) -> AgentSettings {
    AgentSettings {
        command: "opencode".to_string(),
        model: "anthropic/claude-opus-4-1".to_string(),
        container_image: "localhost/freshcrab-worker:latest".to_string(),
        workdir_root: workdir_root.to_string_lossy().into_owned(),
        max_run_secs: 6 * 60 * 60,
        backend: AgentBackend::Opencode,
        agent: None,
        grader_prefix: None,
        muse_claim_window_secs: crate::config::DEFAULT_CLAIM_WINDOW_SECS,
        external_claim_window_secs: crate::config::DEFAULT_CLAIM_WINDOW_SECS,
        egress_allowlist: crate::worker_egress::parse_allowlist(&["api.anthropic.com".to_string()])
            .unwrap(),
    }
}

use crate::test_support::factory_plan;

/// A fake spawner: records the spec and returns a canned id;
/// records killed container ids too, so a test can pin the
/// stop path without podman.
struct FakeSpawner {
    spawned: Rc<RefCell<Vec<ContainerSpec>>>,
    killed: Rc<RefCell<Vec<String>>>,
    id: String,
}

impl FakeSpawner {
    fn new(id: &str) -> (Self, Rc<RefCell<Vec<ContainerSpec>>>) {
        let spawned = Rc::new(RefCell::new(Vec::new()));
        (
            Self {
                spawned: spawned.clone(),
                killed: Rc::new(RefCell::new(Vec::new())),
                id: id.to_string(),
            },
            spawned,
        )
    }

    /// The killed container ids, for a test pinning the stop
    /// path: read the handle before the spawner moves into
    /// the executor.
    fn killed(&self) -> Rc<RefCell<Vec<String>>> {
        self.killed.clone()
    }
}

impl ContainerSpawner for FakeSpawner {
    fn spawn_detached(&self, spec: &ContainerSpec) -> Result<String, SpawnError> {
        self.spawned.borrow_mut().push(spec.clone());
        Ok(self.id.clone())
    }

    fn remove_container(&self, _container_id: &str) -> Result<(), String> {
        Ok(())
    }

    fn kill_container(&self, container_id: &str) -> Result<(), String> {
        self.killed.borrow_mut().push(container_id.to_string());
        Ok(())
    }

    fn kill_container_force(&self, container_id: &str) -> Result<(), String> {
        self.killed
            .borrow_mut()
            .push(format!("force:{container_id}"));
        Ok(())
    }
}

struct FailingSpawner;

impl ContainerSpawner for FailingSpawner {
    fn spawn_detached(&self, _spec: &ContainerSpec) -> Result<String, SpawnError> {
        // A nonzero `podman run` is uncertain until the
        // reconcile: no container stands under the name,
        // so this failure reads not-launched.
        Err(SpawnError::Uncertain(
            "podman run failed (exit status: 125): no such image".to_string(),
        ))
    }

    fn inspect_container(&self, _container_id: &str) -> Result<ContainerState, String> {
        Ok(ContainerState::Gone)
    }

    fn inspect_container_identity(
        &self,
        _container_id: &str,
    ) -> Result<Option<ContainerIdentity>, String> {
        Ok(None)
    }

    fn remove_container(&self, _container_id: &str) -> Result<(), String> {
        Ok(())
    }

    fn kill_container(&self, _container_id: &str) -> Result<(), String> {
        Err("podman kill failed (exit status: 125): no such container".to_string())
    }
}

/// A spawner whose kill fails with a canned error, recording
/// the attempted kill - so a test can pin the stop path's
/// silence vs log branches without podman.
struct KillFailingSpawner {
    killed: Rc<RefCell<Vec<String>>>,
    error: String,
}

impl KillFailingSpawner {
    fn new(error: &str) -> (Self, Rc<RefCell<Vec<String>>>) {
        let killed = Rc::new(RefCell::new(Vec::new()));
        (
            Self {
                killed: killed.clone(),
                error: error.to_string(),
            },
            killed,
        )
    }
}

impl ContainerSpawner for KillFailingSpawner {
    fn spawn_detached(&self, _spec: &ContainerSpec) -> Result<String, SpawnError> {
        Ok("fake-id".to_string())
    }

    fn kill_container(&self, container_id: &str) -> Result<(), String> {
        self.killed.borrow_mut().push(container_id.to_string());
        Err(self.error.clone())
    }

    fn remove_container(&self, _container_id: &str) -> Result<(), String> {
        Ok(())
    }
}

fn assert_uuid_shape(id: &str) {
    let parts: Vec<&str> = id.split('-').collect();
    assert_eq!(
        parts.iter().map(|p| p.len()).collect::<Vec<_>>(),
        vec![8, 4, 4, 4, 12]
    );
    assert!(
        parts
            .iter()
            .all(|p| p.chars().all(|c| c.is_ascii_hexdigit()))
    );
    assert_eq!(&parts[2][..1], "4");
}

#[test]
fn kill_refusal_beside_successful_remove_is_cleaned() {
    // Real podman refuses to kill a non-running container
    // (exit 125) while `rm --force` succeeds: that is
    // cleaned up, on the reconcile path and the grader
    // await timeout/inspect-error paths alike. A failed
    // remove beside the kill refusal still names both.
    struct KillRefusingInspector {
        remove_fails: bool,
    }
    impl ContainerInspector for KillRefusingInspector {
        fn inspect(&self, _id: &str) -> Result<ContainerState, String> {
            Ok(ContainerState::Exited { exit_code: 0 })
        }
        fn kill(&self, _id: &str) -> Result<(), String> {
            Err("podman kill failed: can only kill running containers".to_string())
        }
        fn remove(&self, _id: &str) -> Result<(), String> {
            if self.remove_fails {
                Err("podman rm failed".to_string())
            } else {
                Ok(())
            }
        }
    }
    assert_eq!(
        kill_and_remove_container(
            &KillRefusingInspector {
                remove_fails: false
            },
            "freshcrab-grader-x",
            "container-id",
            true,
        ),
        None,
        "remove success is the stopped confirmation"
    );
    let note = kill_and_remove_container(
        &KillRefusingInspector { remove_fails: true },
        "freshcrab-grader-x",
        "container-id",
        true,
    )
    .expect("failed remove names the container");
    assert!(note.contains("kill failed"), "{note}");
    assert!(note.contains("remove failed"), "{note}");
    assert!(note.contains("podman rm --force container-id"), "{note}");
}

#[test]
fn provider_key_derivation() {
    assert_eq!(
        provider_api_key_env("anthropic/claude-opus-4-1"),
        Some("ANTHROPIC_API_KEY".to_string())
    );
    assert_eq!(
        provider_api_key_env("openai/gpt-5"),
        Some("OPENAI_API_KEY".to_string())
    );
    assert_eq!(
        provider_api_key_env("deepseek-ai/deepseek-chat"),
        Some("DEEPSEEK_AI_API_KEY".to_string())
    );
    assert_eq!(provider_api_key_env(""), None);
    // A slash-less model names no provider:
    // `split('/').next()` is never `None`.
    assert_eq!(provider_api_key_env("gpt-4"), None);
    assert_eq!(provider_api_key_env("anthropic"), None);
    assert_eq!(provider_api_key_env("/model"), None);
    assert_eq!(provider_api_key_env("!!!/model"), None);
    // Daemon-only `*_API_KEY` names are reserved: a model
    // prefix colliding with one names no provider key, so
    // the daemon's Bugzilla/Redmine credential never passes
    // to a worker as its provider key.
    assert_eq!(provider_api_key_env("bugzilla/model"), None);
    assert_eq!(provider_api_key_env("redmine/model"), None);
    assert_eq!(provider_api_key_env("Bugzilla/model"), None);
}

/// A canned snapshot: the given variables only.
fn canned_env(pairs: &[(&str, &str)]) -> WorkerEnv {
    WorkerEnv {
        vars: pairs
            .iter()
            .map(|(name, value)| (name.to_string(), std::ffi::OsString::from(value)))
            .collect(),
        dotenv_names: Vec::new(),
    }
}

#[test]
fn provider_env_selection_rejects_daemon_only_provider_keys() {
    // The derived provider key is the one passthrough name
    // the model string controls: a `bugzilla/…` or
    // `redmine/…` model must not select the daemon's
    // Bugzilla/Redmine API key for the worker. A valid
    // provider still passes its own key.
    for model in ["bugzilla/model", "redmine/model"] {
        let (names, _) = provider_env_selection(model, &canned_env(&[])).unwrap();
        assert!(names.is_empty(), "{model}: {names:?}");
    }
    assert_eq!(
        provider_env_selection("anthropic/claude-opus-4-1", &canned_env(&[]))
            .unwrap()
            .0,
        vec!["ANTHROPIC_API_KEY".to_string()]
    );
}

#[test]
fn provider_env_selection_materializes_dotenv_values() {
    // A `.env`-supplied provider key is not in the process
    // environment: it materializes by value into the
    // podman child's environment, never passes by name,
    // and never enters the argv. OBS credential variables
    // in the snapshot select nothing: the broker is the
    // worker's only OBS path.
    let mut env = canned_env(&[
        ("GEECTL_OBS_USERNAME", "alice"),
        ("GEECTL_OBS_PASSWORD", "secret"),
        ("ANTHROPIC_API_KEY", "provider-key"),
    ]);
    env.dotenv_names = vec!["ANTHROPIC_API_KEY".to_string()];
    let (passthrough, materialized) =
        provider_env_selection("anthropic/claude-opus-4-1", &env).unwrap();
    assert!(passthrough.is_empty(), "{passthrough:?}");
    assert_eq!(
        materialized,
        vec![("ANTHROPIC_API_KEY".to_string(), "provider-key".to_string())]
    );
    // A blank `.env` provider key does not materialize as
    // `NAME=''`: the same blank in the process environment
    // is filtered from the passthrough, and materializing
    // it would shadow the image value.
    let mut env = canned_env(&[("ANTHROPIC_API_KEY", "  ")]);
    env.dotenv_names = vec!["ANTHROPIC_API_KEY".to_string()];
    let (passthrough, materialized) =
        provider_env_selection("anthropic/claude-opus-4-1", &env).unwrap();
    assert!(passthrough.is_empty(), "{passthrough:?}");
    assert!(materialized.is_empty(), "{materialized:?}");
    // A non-UTF-8 `.env` provider key refuses without
    // naming the credential variable: the error reaches
    // logs and gate-stamp details.
    use std::os::unix::ffi::OsStringExt;
    let env = WorkerEnv {
        vars: vec![(
            "ANTHROPIC_API_KEY".to_string(),
            std::ffi::OsString::from_vec(vec![0xff]),
        )],
        dotenv_names: vec!["ANTHROPIC_API_KEY".to_string()],
    };
    let err = provider_env_selection("anthropic/claude-opus-4-1", &env).unwrap_err();
    assert!(err.contains("not valid UTF-8"), "refusal names the cause");
    assert!(
        !err.contains("ANTHROPIC_API_KEY"),
        "refusal never names the credential variable"
    );
}

#[test]
fn podman_argv_and_debug_never_carry_materialized_secrets() {
    // A materialized `.env` secret reaches the worker
    // through the podman child's environment: the argv
    // carries `-e NAME` only, and `Debug` prints the name
    // without the value, so neither a process listing nor
    // a log/assert failure can leak it.
    let spec = ContainerSpec {
        image: "localhost/freshcrab-worker:latest".to_string(),
        container_name: "freshcrab-worker-run-1".to_string(),
        workdir_host: PathBuf::from("/srv/freshcrab/runs/run-1"),
        run_as: "1001:1001".to_string(),
        env_passthrough: Vec::new(),
        env_values: Vec::new(),
        env_materialized: vec![(
            "ANTHROPIC_API_KEY".to_string(),
            "materialized-secret".to_string(),
        )],
        command: vec!["opencode".to_string(), "run".to_string()],
        remove_on_exit: true,
    };
    let argv = podman_run_argv(&spec);
    assert!(
        argv.windows(2)
            .any(|pair| pair == ["-e", "ANTHROPIC_API_KEY"]),
        "{argv:?}"
    );
    assert!(
        !argv.iter().any(|arg| arg.contains("materialized-secret")),
        "{argv:?}"
    );
    let debug = format!("{spec:?}");
    assert!(debug.contains("ANTHROPIC_API_KEY"), "{debug}");
    assert!(!debug.contains("materialized-secret"), "{debug}");
}

// Non-UTF8 filenames cannot exist on macOS: APFS rejects
// them with EILSEQ, so the canonical-target case only runs
// where such names exist (Linux CI).

#[test]
fn agent_command_passes_configured_agent() {
    let mut agent = opencode_agent(std::path::Path::new("/tmp"));
    agent.agent = Some("build".to_string());
    let command = LiveExecutor::agent_command(&agent, "run-1");
    assert_eq!(
        command,
        vec![
            "freshcrab",
            "worker-egress-proxy",
            "--socket",
            "/work/.egress-proxy",
            "--listen",
            "127.0.0.1:18080",
            "--",
            "opencode",
            "run",
            "--model",
            "anthropic/claude-opus-4-1",
            "--agent",
            "build",
            "--format",
            "json",
            "--archived",
            "--title",
            "run-1",
            "--file",
            "/work/brief.md",
            "Execute the update described in the attached brief, then write the completion file as specified.",
            "--auto",
        ]
        .into_iter()
        .map(|s| s.to_string())
        .collect::<Vec<_>>()
    );
    // Absent agent: the flag is omitted and the default agent runs.
    let plain = opencode_agent(std::path::Path::new("/tmp"));
    assert!(
        !LiveExecutor::agent_command(&plain, "run-1")
            .iter()
            .any(|i| i == "--agent")
    );
}

#[test]
fn empty_valued_env_names_are_not_passed_through() {
    // An empty (or blank) value is filtered: passing the
    // name would set it empty in the container. The values
    // are pinned directly, never through the process
    // environment (see `env_value_present_and_nonblank`).
    let value = |v: &str| env_value_present_and_nonblank(Some(std::ffi::OsStr::new(v)));
    assert!(!value(""));
    assert!(!value("   "));
    assert!(value("present"));
    assert!(!env_value_present_and_nonblank(None));
}

#[test]
fn podman_argv_shape() {
    let spec = ContainerSpec {
        image: "localhost/freshcrab-worker:latest".to_string(),
        container_name: "freshcrab-worker-run-1".to_string(),
        workdir_host: PathBuf::from("/srv/freshcrab/runs/run-1"),
        run_as: "1001:1001".to_string(),
        env_passthrough: vec!["ANTHROPIC_API_KEY".to_string()],
        env_values: Vec::new(),
        env_materialized: Vec::new(),
        command: vec![
            "opencode".to_string(),
            "run".to_string(),
            "--model".to_string(),
            "anthropic/claude-opus-4-1".to_string(),
        ],
        remove_on_exit: true,
    };
    assert_eq!(
        podman_run_argv(&spec),
        vec![
            "run",
            "-d",
            "--rm",
            "--name",
            "freshcrab-worker-run-1",
            "--user",
            "1001:1001",
            "--userns=keep-id",
            "--network=none",
            "--http-proxy=false",
            "--cap-drop=ALL",
            "--security-opt=no-new-privileges",
            "--security-opt=label=disable",
            "--pids-limit=1024",
            "--memory=8g",
            "--read-only",
            "--tmpfs=/tmp:rw,nosuid,nodev,size=2g",
            "--tmpfs=/var/tmp:rw,nosuid,nodev,size=512m",
            "-v",
            "/srv/freshcrab/runs/run-1:/work:rw,Z",
            "-e",
            "HOME=/work",
            "-e",
            "ANTHROPIC_API_KEY",
            "--entrypoint",
            "opencode",
            "localhost/freshcrab-worker:latest",
            "run",
            "--model",
            "anthropic/claude-opus-4-1",
        ]
        .into_iter()
        .map(|s| s.to_string())
        .collect::<Vec<_>>()
    );
    // The grader spec persists past exit: no `--rm`, so
    // the exit code stays readable until the daemon
    // removes the container.
    let mut grader = spec.clone();
    grader.remove_on_exit = false;
    assert!(!podman_run_argv(&grader).iter().any(|arg| arg == "--rm"));
}

#[test]
fn podman_argv_carries_explicit_env_values() {
    // Explicit assignments ride `-e NAME=VALUE`, after the
    // name-only passthrough and before the image: the
    // broker socket path must reach the container as a
    // value, never as a name to look up in the daemon's
    // environment.
    let spec = ContainerSpec {
        image: "localhost/freshcrab-worker:latest".to_string(),
        container_name: "freshcrab-worker-run-1".to_string(),
        workdir_host: PathBuf::from("/srv/freshcrab/runs/run-1"),
        run_as: "1001:1001".to_string(),
        env_passthrough: Vec::new(),
        env_values: vec![(
            "FRESHCRAB_OBS_BROKER".to_string(),
            "/work/.obs-broker".to_string(),
        )],
        env_materialized: Vec::new(),
        command: vec!["opencode".to_string(), "run".to_string()],
        remove_on_exit: true,
    };
    assert_eq!(
        podman_run_argv(&spec),
        vec![
            "run",
            "-d",
            "--rm",
            "--name",
            "freshcrab-worker-run-1",
            "--user",
            "1001:1001",
            "--userns=keep-id",
            "--network=none",
            "--http-proxy=false",
            "--cap-drop=ALL",
            "--security-opt=no-new-privileges",
            "--security-opt=label=disable",
            "--pids-limit=1024",
            "--memory=8g",
            "--read-only",
            "--tmpfs=/tmp:rw,nosuid,nodev,size=2g",
            "--tmpfs=/var/tmp:rw,nosuid,nodev,size=512m",
            "-v",
            "/srv/freshcrab/runs/run-1:/work:rw,Z",
            "-e",
            "HOME=/work",
            "-e",
            "FRESHCRAB_OBS_BROKER=/work/.obs-broker",
            "--entrypoint",
            "opencode",
            "localhost/freshcrab-worker:latest",
            "run",
        ]
        .into_iter()
        .map(|s| s.to_string())
        .collect::<Vec<_>>()
    );
}

/// A scripted inspector for the workdir watchdog: each
/// inspect pops the next scripted state (the last one
/// repeats), and force-kills are recorded, failing the
/// first `kill_failures` times.
struct WatchdogInspector {
    states: RefCell<std::collections::VecDeque<Result<ContainerState, String>>>,
    scans: RefCell<std::collections::VecDeque<Result<String, String>>>,
    scan_calls: Cell<usize>,
    kills: RefCell<Vec<String>>,
    kill_failures: Cell<usize>,
}

impl WatchdogInspector {
    fn new(states: Vec<Result<ContainerState, String>>) -> Self {
        Self {
            states: RefCell::new(states.into()),
            scans: RefCell::new(vec![Ok("END\n".to_string())].into()),
            scan_calls: Cell::new(0),
            kills: RefCell::new(Vec::new()),
            kill_failures: Cell::new(0),
        }
    }

    fn with_scans(
        states: Vec<Result<ContainerState, String>>,
        scans: Vec<Result<String, String>>,
    ) -> Self {
        let inspector = Self::new(states);
        *inspector.scans.borrow_mut() = scans.into();
        inspector
    }
}

impl ContainerInspector for WatchdogInspector {
    fn inspect(&self, _container_id: &str) -> Result<ContainerState, String> {
        let mut states = self.states.borrow_mut();
        if states.len() > 1 {
            states.pop_front().expect("scripted state")
        } else {
            states.front().expect("scripted state").clone()
        }
    }
    fn kill(&self, container_id: &str) -> Result<(), String> {
        self.kills.borrow_mut().push(container_id.to_string());
        Ok(())
    }
    fn kill_force(&self, container_id: &str) -> Result<(), String> {
        self.kills
            .borrow_mut()
            .push(format!("force:{container_id}"));
        if self.kill_failures.get() > 0 {
            self.kill_failures.set(self.kill_failures.get() - 1);
            return Err("podman kill failed (exit status: 125): cannot kill".to_string());
        }
        Ok(())
    }
    fn remove(&self, _container_id: &str) -> Result<(), String> {
        Ok(())
    }
    fn deleted_workdir_scan(&self, _container_id: &str, _max_lines: u64) -> Result<String, String> {
        self.scan_calls.set(self.scan_calls.get() + 1);
        let mut scans = self.scans.borrow_mut();
        if scans.len() > 1 {
            scans.pop_front().expect("scripted scan")
        } else {
            scans.front().expect("scripted scan").clone()
        }
    }
}

fn run_watchdog(dir: &Path, ceiling: u64, inspector: &WatchdogInspector) {
    run_watchdog_unprovable(dir, ceiling, inspector, std::time::Duration::from_secs(60));
}

fn run_watchdog_unprovable(
    dir: &Path,
    ceiling: u64,
    inspector: &WatchdogInspector,
    max_unprovable: std::time::Duration,
) {
    run_workdir_watchdog(
        dir,
        ceiling,
        WORKDIR_MAX_ENTRIES,
        std::time::Duration::ZERO,
        max_unprovable,
        inspector,
        "container-1",
        "freshcrab-worker-run-1",
    );
}

#[test]
fn workdir_usage_within_ceiling_is_no_breach() {
    let dir = crate::test_support::test_tempdir().unwrap();
    std::fs::write(dir.path().join("brief.md"), b"brief").unwrap();
    std::fs::create_dir(dir.path().join("checkout")).unwrap();
    std::fs::write(dir.path().join("checkout/spec"), vec![0u8; 4096]).unwrap();
    let usage = measure_workdir(dir.path(), 1 << 20, WORKDIR_MAX_ENTRIES).unwrap();
    assert!(usage.entries >= 3, "{usage:?}");
    assert!(usage.bytes > 0 && usage.bytes <= 1 << 20, "{usage:?}");
    // A workdir already removed (collect cleanup raced the
    // watchdog) measures zero: nothing stands to fill.
    assert_eq!(
        measure_workdir(&dir.path().join("gone"), 1 << 20, WORKDIR_MAX_ENTRIES),
        Ok(WorkdirUsage::default())
    );
}

#[test]
fn workdir_usage_over_ceiling_breaches() {
    let dir = crate::test_support::test_tempdir().unwrap();
    std::fs::write(dir.path().join("big"), vec![7u8; 64 * 1024]).unwrap();
    let reason = measure_workdir(dir.path(), 4096, WORKDIR_MAX_ENTRIES)
        .expect_err("over the ceiling breaches");
    assert!(reason.contains("ceiling"), "{reason}");
}

#[test]
fn workdir_usage_counts_allocated_blocks_not_sparse_length() {
    // A sparse file allocates nothing until written: the
    // host fill the ceiling bounds is allocation, so a
    // huge sparse length alone is no breach.
    let dir = crate::test_support::test_tempdir().unwrap();
    let file = std::fs::File::create(dir.path().join("sparse")).unwrap();
    file.set_len(1 << 30).unwrap();
    drop(file);
    assert!(measure_workdir(dir.path(), 1 << 20, WORKDIR_MAX_ENTRIES).is_ok());
}

#[test]
fn workdir_usage_never_follows_symlinks_out() {
    // A symlink out of the workdir must not charge the
    // target's bytes (or walk the host) against the run.
    let dir = crate::test_support::test_tempdir().unwrap();
    let outside = crate::test_support::test_tempdir().unwrap();
    std::fs::write(outside.path().join("big"), vec![7u8; 64 * 1024]).unwrap();
    std::os::unix::fs::symlink(outside.path(), dir.path().join("link")).unwrap();
    assert!(measure_workdir(dir.path(), 4096, WORKDIR_MAX_ENTRIES).is_ok());
}

#[test]
fn workdir_usage_entry_flood_breaches() {
    let dir = crate::test_support::test_tempdir().unwrap();
    for n in 0..8 {
        std::fs::write(dir.path().join(format!("f{n}")), b"").unwrap();
    }
    let reason = measure_workdir(dir.path(), 1 << 20, 4).expect_err("an entry flood breaches");
    assert!(reason.contains("entries"), "{reason}");
}

#[test]
fn workdir_usage_unreadable_subdir_breaches() {
    // A subtree the daemon cannot read cannot prove itself
    // under the ceiling: fail closed, never assume small.
    use std::os::unix::fs::PermissionsExt;
    let dir = crate::test_support::test_tempdir().unwrap();
    let sub = dir.path().join("sealed");
    std::fs::create_dir(&sub).unwrap();
    std::fs::write(sub.join("big"), vec![7u8; 64 * 1024]).unwrap();
    std::fs::set_permissions(&sub, std::fs::Permissions::from_mode(0o000)).unwrap();
    let reason = measure_workdir(dir.path(), 1 << 20, WORKDIR_MAX_ENTRIES);
    std::fs::set_permissions(&sub, std::fs::Permissions::from_mode(0o700)).unwrap();
    let reason = reason.expect_err("an unreadable subtree breaches");
    assert!(reason.contains("cannot prove"), "{reason}");
}

#[test]
fn workdir_usage_breadth_holds_only_ancestor_fds() {
    // The walk must not open a directory fd per discovered
    // child: a wide tree under a low fd limit measures
    // fine when only ancestor fds stand. The limit is set
    // in a child process so the suite's own fd table is
    // never squeezed.
    if std::env::var_os("FRESHCRAB_FD_BREADTH_CHILD").is_some() {
        let dir = crate::test_support::test_tempdir().unwrap();
        for n in 0..200 {
            let sub = dir.path().join(format!("d{n}"));
            std::fs::create_dir(&sub).unwrap();
            std::fs::write(sub.join("f"), b"x").unwrap();
        }
        let limit = rustix::process::getrlimit(rustix::process::Resource::Nofile);
        rustix::process::setrlimit(
            rustix::process::Resource::Nofile,
            rustix::process::Rlimit {
                current: Some(64),
                maximum: limit.maximum,
            },
        )
        .unwrap();
        // Ceiling well past per-entry allocated blocks
        // (400 entries charge over 1 MiB on 4 KiB-block
        // filesystems): this test judges fd breadth, not
        // the disk ceiling.
        let usage = measure_workdir(dir.path(), 1 << 26, WORKDIR_MAX_ENTRIES)
            .expect("wide tree measures under a low fd limit");
        // 200 dirs + 200 files, plus the tempdir markers.
        assert!(usage.entries >= 400, "{usage:?}");
        return;
    }
    crate::test_support::run_child_test_with_env(
        "live_executor::tests::workdir_usage_breadth_holds_only_ancestor_fds",
        &[("FRESHCRAB_FD_BREADTH_CHILD", std::path::Path::new("1"))],
    );
}

#[test]
fn workdir_usage_depth_is_bounded() {
    // Ancestor fds track depth: an agent-nested tree
    // thousands deep would fill the fd table on descent.
    // Past the depth bound the walk breaches instead.
    let dir = crate::test_support::test_tempdir().unwrap();
    let mut deep = dir.path().to_path_buf();
    for _ in 0..200 {
        deep.push("d");
    }
    std::fs::create_dir_all(&deep).unwrap();
    // Ceiling past per-directory allocated blocks so
    // the depth bound, not the disk ceiling, breaches.
    let reason = measure_workdir(dir.path(), 1 << 26, WORKDIR_MAX_ENTRIES)
        .expect_err("a tree past the depth bound breaches");
    assert!(reason.contains("deep"), "{reason}");
}

#[test]
fn workdir_usage_refuses_a_symlinked_root() {
    // The root swapped for a symlink must not walk the
    // target tree as the workdir.
    let dir = crate::test_support::test_tempdir().unwrap();
    let outside = crate::test_support::test_tempdir().unwrap();
    std::fs::write(outside.path().join("big"), vec![7u8; 64 * 1024]).unwrap();
    let link = dir.path().join("workdir");
    std::os::unix::fs::symlink(outside.path(), &link).unwrap();
    assert!(
        measure_workdir(&link, 1 << 20, WORKDIR_MAX_ENTRIES).is_err(),
        "symlinked workdir root measured through the link"
    );
}

#[test]
fn stop_orphan_container_reinspects_after_kill_and_removes_exited() {
    struct Fake {
        states: std::cell::RefCell<Vec<Result<ContainerState, String>>>,
        removed: std::cell::RefCell<Vec<String>>,
    }
    impl ContainerInspector for Fake {
        fn inspect(&self, _id: &str) -> Result<ContainerState, String> {
            let mut states = self.states.borrow_mut();
            if states.len() > 1 {
                states.remove(0)
            } else {
                states[0].clone()
            }
        }
        fn kill(&self, _id: &str) -> Result<(), String> {
            Ok(())
        }
        fn remove(&self, id: &str) -> Result<(), String> {
            self.removed.borrow_mut().push(id.to_string());
            Ok(())
        }
    }
    // Kill reports success but the container still runs:
    // unconfirmed, never cleared on the kill alone.
    let fake = Fake {
        states: std::cell::RefCell::new(vec![Ok(ContainerState::Running)]),
        removed: std::cell::RefCell::new(Vec::new()),
    };
    assert!(!stop_orphan_container(&fake, "run-a", None, None, &[]));
    // Exited orphan is removed, then confirmed.
    let fake = Fake {
        states: std::cell::RefCell::new(vec![Ok(ContainerState::Exited { exit_code: 0 })]),
        removed: std::cell::RefCell::new(Vec::new()),
    };
    assert!(stop_orphan_container(&fake, "run-a", None, None, &[]));
    assert_eq!(fake.removed.borrow().as_slice(), ["freshcrab-worker-run-a"]);
    // Still running on the first post-kill re-inspect,
    // exited on the retry: the in-call retry confirms in
    // the same stop instead of keeping the record a cycle.
    let fake = Fake {
        states: std::cell::RefCell::new(vec![
            Ok(ContainerState::Running),
            Ok(ContainerState::Running),
            Ok(ContainerState::Exited { exit_code: 137 }),
        ]),
        removed: std::cell::RefCell::new(Vec::new()),
    };
    assert!(stop_orphan_container(&fake, "run-a", None, None, &[]));
    assert_eq!(fake.removed.borrow().as_slice(), ["freshcrab-worker-run-a"]);
}

#[test]
fn confirm_orphan_stopped_retry_is_bounded_by_total_budget() {
    struct SlowErr {
        calls: std::cell::RefCell<usize>,
    }
    impl ContainerInspector for SlowErr {
        fn inspect(&self, _id: &str) -> Result<ContainerState, String> {
            let mut calls = self.calls.borrow_mut();
            *calls += 1;
            if *calls == 1 {
                // A timeout-class inspect: slow, then errors.
                std::thread::sleep(std::time::Duration::from_millis(120));
                Err("podman inspect timed out".to_string())
            } else {
                Ok(ContainerState::Gone)
            }
        }
        fn kill(&self, _id: &str) -> Result<(), String> {
            Ok(())
        }
        fn remove(&self, _id: &str) -> Result<(), String> {
            Ok(())
        }
    }
    let fake = SlowErr {
        calls: std::cell::RefCell::new(0),
    };
    assert!(
        !confirm_orphan_stopped_within(
            &fake,
            "freshcrab-worker-run-a",
            "run-a",
            std::time::Duration::from_millis(50),
        ),
        "slow inspect retried past the total budget"
    );
    assert_eq!(*fake.calls.borrow(), 1, "retry started after budget spent");
}

#[test]
fn confirm_orphan_stopped_preserves_the_last_inspect_error() {
    // An inspect error just before the deadline, with the
    // retry sleep crossing it, is an unconfirmed stop —
    // the log line must not claim the container is still
    // running when the last observation was an error.
    struct ErrThenGone {
        calls: std::cell::RefCell<usize>,
    }
    impl ContainerInspector for ErrThenGone {
        fn inspect(&self, _id: &str) -> Result<ContainerState, String> {
            let mut calls = self.calls.borrow_mut();
            *calls += 1;
            if *calls == 1 {
                std::thread::sleep(std::time::Duration::from_millis(120));
                Err("podman inspect exploded".to_string())
            } else {
                Ok(ContainerState::Gone)
            }
        }
        fn kill(&self, _id: &str) -> Result<(), String> {
            Ok(())
        }
        fn remove(&self, _id: &str) -> Result<(), String> {
            Ok(())
        }
    }
    let fake = ErrThenGone {
        calls: std::cell::RefCell::new(0),
    };
    let (stopped, message) = confirm_orphan_stopped_outcome(
        &fake,
        "freshcrab-worker-run-a",
        "run-a",
        std::time::Duration::from_millis(150),
    );
    assert!(!stopped);
    let message = message.unwrap_or_default();
    assert!(
        message.contains("cannot confirm") && message.contains("podman inspect exploded"),
        "last inspect error lost: {message}"
    );
    assert!(
        !message.contains("still running"),
        "error reported as running: {message}"
    );
}

#[test]
fn watchdog_kills_a_container_over_the_ceiling() {
    let dir = crate::test_support::test_tempdir().unwrap();
    std::fs::write(dir.path().join("big"), vec![7u8; 64 * 1024]).unwrap();
    let inspector = WatchdogInspector::new(vec![Ok(ContainerState::Running)]);
    run_watchdog(dir.path(), 4096, &inspector);
    assert_eq!(inspector.kills.borrow().as_slice(), ["force:container-1"]);
}

#[test]
fn watchdog_leaves_a_container_within_the_ceiling() {
    let dir = crate::test_support::test_tempdir().unwrap();
    std::fs::write(dir.path().join("brief.md"), b"brief").unwrap();
    let inspector = WatchdogInspector::new(vec![
        Ok(ContainerState::Running),
        Ok(ContainerState::Exited { exit_code: 0 }),
    ]);
    run_watchdog(dir.path(), 1 << 20, &inspector);
    assert!(inspector.kills.borrow().is_empty());
}

#[test]
fn watchdog_retries_a_failed_kill() {
    let dir = crate::test_support::test_tempdir().unwrap();
    std::fs::write(dir.path().join("big"), vec![7u8; 64 * 1024]).unwrap();
    let inspector = WatchdogInspector::new(vec![Ok(ContainerState::Running)]);
    inspector.kill_failures.set(1);
    run_watchdog(dir.path(), 4096, &inspector);
    assert_eq!(
        inspector.kills.borrow().as_slice(),
        ["force:container-1", "force:container-1"]
    );
}

#[test]
fn watchdog_kills_past_an_inspect_error() {
    // Podman cannot answer the state, but the workdir is
    // provably over the ceiling: fail closed and kill,
    // never wait for inspect to recover beside a fill.
    let dir = crate::test_support::test_tempdir().unwrap();
    std::fs::write(dir.path().join("big"), vec![7u8; 64 * 1024]).unwrap();
    let inspector = WatchdogInspector::new(vec![Err(
        "podman inspect failed (exit status: 125): storage error".to_string(),
    )]);
    run_watchdog(dir.path(), 4096, &inspector);
    assert_eq!(inspector.kills.borrow().as_slice(), ["force:container-1"]);
}

#[test]
fn deleted_scan_parse_dedupes_and_charges_held_inodes() {
    // One deleted inode under three fds and a mapping
    // charges its blocks once; a still-linked file named
    // `x (deleted)` (nlink standing) under an fd and a
    // mapping is the tree walk's, not the scan's, and
    // the fd line proves the mapping; inodes on other
    // devices stand under their own bounds.
    let scan = parse_deleted_workdir_scan(
        "F 66306 100 16384 0\n\
         F 66306 100 16384 0\n\
         F 66306 100 16384 0\n\
         M 103 02 100\n\
         F 66306 200 8192 1\n\
         M 103 02 200\n\
         F 999 600 999999 0\n\
         M 00 40 700\n\
         END\n",
        Some(66306),
    )
    .unwrap();
    assert_eq!(
        scan,
        DeletedWorkdirScan::Usage(WorkdirUsage {
            bytes: 16384 * 512,
            entries: 1,
        })
    );
    assert_eq!(
        parse_deleted_workdir_scan("OVER\nEND\n", Some(66306)).unwrap(),
        DeletedWorkdirScan::OverEntries
    );
}

#[test]
fn deleted_scan_parse_unprovable_is_never_zero() {
    // A defeated scanner (no END), a hiding process
    // (UNPROVABLE), and malformed output all read
    // unprovable, never as zero deleted bytes.
    for output in [
        "F 66306 100 16384 0\n",
        "UNPROVABLE\nEND\n",
        // A mapping-only deleted inode: the mapped
        // extent bounds nothing (a tiny window on a
        // huge allocated file), so accounting that
        // cannot stat the inode is unprovable, never
        // charged by extent.
        "M 103 02 400\nEND\n",
        // The scanner emits no D/W lines (a deleted
        // directory stands empty); either kind is
        // malformed output, unprovable.
        "D 66306 500 2048 1\nEND\n",
        "W 66306 300 4096 1\nEND\n",
        "F 66306 100 lots 0\nEND\n",
        "surprise\nEND\n",
        "END\nF 66306 100 16384 0\n",
        "",
    ] {
        assert!(
            parse_deleted_workdir_scan(output, Some(66306)).is_err(),
            "{output:?} must read unprovable"
        );
    }
}

/// The device a test workdir stands on, in the scan's
/// `stat %d` spelling and the maps major:minor spelling.
fn workdir_dev_spellings(dir: &Path) -> (u64, String, String) {
    use std::os::unix::fs::MetadataExt;
    let dev = std::fs::metadata(dir).unwrap().dev();
    let major = ((dev >> 8) & 0xfff) | ((dev >> 32) & !0xfff);
    let minor = (dev & 0xff) | ((dev >> 12) & !0xff);
    (dev, format!("{major:x}"), format!("{minor:02x}"))
}

#[test]
fn watchdog_kills_deleted_open_over_the_ceiling() {
    // The tree is empty — the fill stands unlinked under
    // an open fd, invisible to the walk. The scan
    // charges it and the watchdog kills.
    let dir = crate::test_support::test_tempdir().unwrap();
    let (dev, _, _) = workdir_dev_spellings(dir.path());
    let inspector = WatchdogInspector::with_scans(
        vec![Ok(ContainerState::Running)],
        vec![Ok(format!("F {dev} 100 16384 0\nEND\n"))],
    );
    run_watchdog(dir.path(), 4096, &inspector);
    assert_eq!(inspector.kills.borrow().as_slice(), ["force:container-1"]);
}

#[test]
fn watchdog_kills_mmap_deleted_over_the_ceiling() {
    // Mmap-then-close: no fd stands to stat the inode,
    // and the mapped extent bounds its allocation not
    // at all, so the scan is unprovable and the
    // watchdog kills on the unprovable streak, never
    // charges the extent as the inode's usage.
    let dir = crate::test_support::test_tempdir().unwrap();
    let (_, major, minor) = workdir_dev_spellings(dir.path());
    let inspector = WatchdogInspector::with_scans(
        vec![Ok(ContainerState::Running)],
        vec![Ok(format!("M {major} {minor} 100\nEND\n"))],
    );
    run_watchdog(dir.path(), 4096, &inspector);
    assert_eq!(inspector.kills.borrow().as_slice(), ["force:container-1"]);
    assert_eq!(
        inspector.scan_calls.get(),
        WORKDIR_WATCHDOG_MAX_UNPROVABLE_SCANS
    );
}

#[test]
fn watchdog_unprovable_scan_streak_kills() {
    // A running container whose deleted-open accounting
    // cannot prove itself — scanner defeated, image
    // without one — is killed after the grace streak,
    // never run unbounded beside an invisible fill.
    let dir = crate::test_support::test_tempdir().unwrap();
    let inspector = WatchdogInspector::with_scans(
        vec![Ok(ContainerState::Running)],
        vec![Err("podman exec scan failed".to_string())],
    );
    run_watchdog(dir.path(), 1 << 20, &inspector);
    assert_eq!(inspector.kills.borrow().as_slice(), ["force:container-1"]);
    assert_eq!(
        inspector.scan_calls.get(),
        WORKDIR_WATCHDOG_MAX_UNPROVABLE_SCANS
    );
}

#[test]
fn watchdog_scan_recovery_before_the_streak_leaves_the_container() {
    // Transient scan failures inside the grace streak
    // recover: the container is left to exit on its own.
    let dir = crate::test_support::test_tempdir().unwrap();
    let inspector = WatchdogInspector::with_scans(
        vec![
            Ok(ContainerState::Running),
            Ok(ContainerState::Running),
            Ok(ContainerState::Running),
            Ok(ContainerState::Exited { exit_code: 0 }),
        ],
        vec![
            Err("exec raced the exit".to_string()),
            Err("exec raced the exit".to_string()),
            Ok("END\n".to_string()),
        ],
    );
    run_watchdog(dir.path(), 1 << 20, &inspector);
    assert!(inspector.kills.borrow().is_empty());
}

#[test]
fn watchdog_running_past_the_unprovable_bound_still_kills() {
    // The thread bound is on unprovability, not on the
    // run: a provably running container (a max_run_secs
    // over a day) keeps its watchdog, and a breach on a
    // later poll still kills even with the unprovable
    // bound already spent.
    let dir = crate::test_support::test_tempdir().unwrap();
    let (dev, _, _) = workdir_dev_spellings(dir.path());
    let inspector = WatchdogInspector::with_scans(
        vec![Ok(ContainerState::Running)],
        vec![
            Ok("END\n".to_string()),
            Ok(format!("F {dev} 100 16384 0\nEND\n")),
        ],
    );
    run_watchdog_unprovable(dir.path(), 4096, &inspector, std::time::Duration::ZERO);
    assert_eq!(inspector.kills.borrow().as_slice(), ["force:container-1"]);
    assert_eq!(inspector.scan_calls.get(), 2);
}

#[test]
fn watchdog_inspect_error_past_the_unprovable_bound_gives_up() {
    // Podman answering nothing continuously bounds the
    // thread itself: it gives up unkilled (collect
    // re-arms it) instead of leaking per spawn.
    let dir = crate::test_support::test_tempdir().unwrap();
    let inspector = WatchdogInspector::new(vec![Err(
        "podman inspect failed (exit status: 125): storage error".to_string(),
    )]);
    run_watchdog_unprovable(dir.path(), 1 << 20, &inspector, std::time::Duration::ZERO);
    assert!(inspector.kills.borrow().is_empty());
}

#[test]
fn watchdog_arm_dedupes_and_rearms_after_exit() {
    // Collect re-arms every cycle: beside a standing
    // watchdog the arm is a no-op, and once the thread
    // ends (the container exited) the registry clears
    // so a later arm — the daemon-restart shape, where
    // the registry starts empty — arms fresh.
    struct ArmInspector(std::sync::Arc<std::sync::atomic::AtomicBool>);
    impl ContainerInspector for ArmInspector {
        fn inspect(&self, _container_id: &str) -> Result<ContainerState, String> {
            Ok(if self.0.load(std::sync::atomic::Ordering::SeqCst) {
                ContainerState::Exited { exit_code: 0 }
            } else {
                ContainerState::Running
            })
        }
        fn kill(&self, _container_id: &str) -> Result<(), String> {
            Ok(())
        }
        fn deleted_workdir_scan(
            &self,
            _container_id: &str,
            _max_lines: u64,
        ) -> Result<String, String> {
            Ok("END\n".to_string())
        }
    }
    let dir = crate::test_support::test_tempdir().unwrap();
    let exited = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let arm = |exited: &std::sync::Arc<std::sync::atomic::AtomicBool>| {
        arm_workdir_watchdog_with(
            dir.path(),
            "container-arm-test",
            "freshcrab-worker-arm-test",
            ArmInspector(exited.clone()),
            std::time::Duration::from_millis(5),
            std::time::Duration::from_secs(60),
            1 << 20,
            WORKDIR_MAX_ENTRIES,
        )
    };
    assert!(arm(&exited).unwrap(), "first arm stands the watchdog up");
    assert!(
        !arm(&exited).unwrap(),
        "re-arm beside a standing watchdog is a no-op"
    );
    exited.store(true, std::sync::atomic::Ordering::SeqCst);
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    while workdir_watchdog_armed("container-arm-test") {
        assert!(
            std::time::Instant::now() < deadline,
            "watchdog registry never cleared after exit"
        );
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
    assert!(
        arm(&exited).unwrap(),
        "arm after exit stands a fresh watchdog up"
    );
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    while workdir_watchdog_armed("container-arm-test") {
        assert!(
            std::time::Instant::now() < deadline,
            "re-armed watchdog never cleared after exit"
        );
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
}

#[test]
fn deleted_scan_argv_is_the_fixed_scanner() {
    let argv = podman_deleted_scan_argv("container-1", 1_000_000);
    assert_eq!(argv[0], "exec");
    assert_eq!(argv[1], "container-1");
    assert_eq!(argv[2], "/bin/sh");
    assert_eq!(argv[3], "-c");
    assert!(argv[4].contains("/proc/[0-9]*"), "{}", argv[4]);
    // Scanner snapshot: the fail-closed guards the parse
    // side relies on stand in the fixed script — a
    // standing-but-unreadable fd/maps is UNPROVABLE, the
    // line cap emits OVER, and END marks a complete scan.
    for guard in [
        "[ -L \"$fd\" ] && unprovable",
        "exec 3<\"$proc/maps\"",
        "echo OVER",
        "echo UNPROVABLE",
        "echo END",
    ] {
        assert!(argv[4].contains(guard), "scanner guard {guard:?} missing");
    }
    assert_eq!(argv[5], "freshcrab-workdir-scan");
    assert_eq!(argv[6], "1000000");
    assert_eq!(argv.len(), 7);
}

#[test]
fn render_keeps_the_brief_verbatim() {
    let brief = render_opencode_brief(WORKER_BRIEF_MD, &factory_plan(), "run-1", "default");
    assert!(brief.contains("## Assignment"));
    assert!(brief.contains("- Package: foo (instance default)"));
    assert!(brief.contains("- Run id: run-1"));
    // The container tools section survives: the opencode
    // worker runs the brief as written.
    assert!(brief.contains("## Tools in the container"));
    assert!(!brief.contains("## Tools via SSH"));
    assert!(!brief.contains("## Muse variant"));
    assert!(brief.contains("1. **Branch from the devel project.**"));
    assert!(brief.contains("7. **Grade the final diff and hand the filing over"));
}

#[test]
fn render_uses_the_resolved_instance_alias() {
    // The brief names the resolved alias, never the raw entry
    // label: an unlabeled entry files through the filing alias,
    // and the worker must see that alias in its assignment,
    // the same alias `context.json` carries.
    let mut plan = factory_plan();
    plan.instance = String::new();
    let brief = render_opencode_brief(WORKER_BRIEF_MD, &plan, "run-1", "suse");
    assert!(brief.contains("- Package: foo (instance suse)"));
}

#[test]
fn execute_dry_run_plans_and_writes_nothing() {
    let dir = crate::test_support::test_tempdir().unwrap();
    let agent = opencode_agent(dir.path());
    let (spawner, spawned) = FakeSpawner::new("fake-id");
    let executor = test_executor(Some(agent), Box::new(spawner));
    let plan = factory_plan();
    let gateway = FakeObsGateway::new();
    let dry = DryRun::new(true);
    let execution = executor
        .execute(&plan, &gateway, &dry, &mut |_, _| Ok(()), None, None)
        .unwrap();
    assert_eq!(execution, Execution::Planned);
    assert!(spawned.borrow().is_empty());
    assert!(
        crate::test_support::test_tempdir_unowned_entry_names(dir.path())
            .unwrap()
            .is_empty()
    );
}

#[test]
fn execute_live_without_agent_refuses() {
    let dir = crate::test_support::test_tempdir().unwrap();
    let (spawner, spawned) = FakeSpawner::new("fake-id");
    let executor = test_executor(None, Box::new(spawner));
    let plan = factory_plan();
    let gateway = FakeObsGateway::new();
    let dry = DryRun::new(false);
    let err = executor
        .execute(&plan, &gateway, &dry, &mut |_, _| Ok(()), None, None)
        .unwrap_err();
    assert!(err.contains("not configured"));
    assert!(spawned.borrow().is_empty());
    assert!(
        crate::test_support::test_tempdir_unowned_entry_names(dir.path())
            .unwrap()
            .is_empty()
    );
}

#[test]
fn execute_live_refuses_a_non_opencode_backend() {
    // A non-opencode backend handed to the opencode
    // spawner fails fast instead of proceeding
    // to report plus mkdir and failing obscurely.
    for backend in [
        AgentBackend::Muse,
        AgentBackend::External,
        AgentBackend::Auto,
    ] {
        let dir = crate::test_support::test_tempdir().unwrap();
        let mut agent = opencode_agent(dir.path());
        agent.backend = backend;
        let (spawner, spawned) = FakeSpawner::new("fake-id");
        let executor = test_executor(Some(agent), Box::new(spawner));
        let plan = factory_plan();
        let gateway = FakeObsGateway::new();
        let dry = DryRun::new(false);
        let err = executor
            .execute(&plan, &gateway, &dry, &mut |_, _| Ok(()), None, None)
            .unwrap_err();
        assert!(err.contains("backend opencode"));
        assert!(spawned.borrow().is_empty());
        assert!(
            crate::test_support::test_tempdir_unowned_entry_names(dir.path())
                .unwrap()
                .is_empty()
        );
    }
}

#[test]
fn execute_live_refuses_blank_required_fields() {
    // A blank command, model, image, or workdir fails fast.
    // Each case mutates one field of an
    // otherwise valid agent.
    for field in ["command", "model", "container_image", "workdir_root"] {
        let dir = crate::test_support::test_tempdir().unwrap();
        let mut agent = opencode_agent(dir.path());
        match field {
            "command" => agent.command = "   ".to_string(),
            "model" => agent.model = "   ".to_string(),
            "container_image" => agent.container_image = "   ".to_string(),
            _ => agent.workdir_root = "   ".to_string(),
        }
        let (spawner, spawned) = FakeSpawner::new("fake-id");
        let executor = test_executor(Some(agent), Box::new(spawner));
        let plan = factory_plan();
        let gateway = FakeObsGateway::new();
        let dry = DryRun::new(false);
        let err = executor
            .execute(&plan, &gateway, &dry, &mut |_, _| Ok(()), None, None)
            .unwrap_err();
        assert!(err.contains(&format!("non-blank agent {field}")), "{field}");
        assert!(spawned.borrow().is_empty());
        assert!(
            crate::test_support::test_tempdir_unowned_entry_names(dir.path())
                .unwrap()
                .is_empty()
        );
    }
}

#[test]
fn execute_live_refuses_a_relative_workdir_root() {
    // A relative root becomes a named volume in the -v spec:
    // refuse before anything is written.
    let dir = crate::test_support::test_tempdir().unwrap();
    let mut agent = opencode_agent(dir.path());
    agent.workdir_root = "relative/runs".to_string();
    let (spawner, spawned) = FakeSpawner::new("fake-id");
    let executor = test_executor(Some(agent), Box::new(spawner));
    let plan = factory_plan();
    let gateway = FakeObsGateway::new();
    let dry = DryRun::new(false);
    let err = executor
        .execute(&plan, &gateway, &dry, &mut |_, _| Ok(()), None, None)
        .unwrap_err();
    assert!(err.contains("must be absolute"));
    assert!(spawned.borrow().is_empty());
    assert!(
        crate::test_support::test_tempdir_unowned_entry_names(dir.path())
            .unwrap()
            .is_empty()
    );
}

#[test]
fn execute_live_refuses_a_workdir_root_with_a_colon() {
    // A `:` splits the -v spec: refuse before anything is
    // written.
    let dir = crate::test_support::test_tempdir().unwrap();
    let mut agent = opencode_agent(dir.path());
    agent.workdir_root = "/srv/runs:extra".to_string();
    let (spawner, spawned) = FakeSpawner::new("fake-id");
    let executor = test_executor(Some(agent), Box::new(spawner));
    let plan = factory_plan();
    let gateway = FakeObsGateway::new();
    let dry = DryRun::new(false);
    let err = executor
        .execute(&plan, &gateway, &dry, &mut |_, _| Ok(()), None, None)
        .unwrap_err();
    assert!(err.contains("must not contain ':'"));
    assert!(spawned.borrow().is_empty());
    assert!(
        crate::test_support::test_tempdir_unowned_entry_names(dir.path())
            .unwrap()
            .is_empty()
    );
}

#[test]
fn probe_workdir_sockets_accepts_local_and_refuses_unhostable() {
    let dir = crate::test_support::ShortWorkdir::new("probe");
    probe_workdir_sockets(dir.path()).unwrap();
    assert!(
        std::fs::read_dir(dir.path()).unwrap().next().is_none(),
        "probe leaves no socket files behind"
    );
    // A root under a regular file can host nothing: the
    // refusal names the workdir, with no shared-fs remedy
    // for an unconfirmed cause.
    let file = dir.path().join("plain");
    std::fs::write(&file, b"x").unwrap();
    let err = probe_workdir_sockets(&file.join("runs")).unwrap_err();
    assert!(err.contains("workdir"), "{err}");
    assert!(!err.contains("VM"), "{err}");
}

#[test]
fn probe_workdir_sockets_local_bind_failure_reports_probe_without_shared_remedy() {
    use std::os::unix::fs::PermissionsExt;
    // A local read-only root fails bind with EACCES: the
    // refusal reports the failed probe, not a shared-fs remedy.
    let dir = crate::test_support::ShortWorkdir::new("probe-ro");
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o500)).unwrap();
    let err = probe_workdir_sockets(dir.path()).unwrap_err();
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    assert!(err.contains("stream probe at"), "{err}");
    assert!(err.contains(&dir.path().display().to_string()), "{err}");
    assert!(err.contains("os error 13"), "{err}");
    assert!(!err.contains("VM"), "{err}");
    assert!(!err.contains("local filesystem"), "{err}");
    assert!(!err.contains("shared"), "{err}");
}

#[test]
fn socket_probe_errors_name_type_without_shared_remedy_and_shared_keeps_it() {
    // EACCES/ENOSPC-style bind failures on a local root:
    // probe type, path and OS error, no shared-fs remedy.
    for (kind, suffix, errno) in [("stream", "s", 13), ("datagram", "d", 28)] {
        let path = format!("/srv/runs/.sp1-2-{suffix}");
        let err = socket_probe_error(
            Path::new("/srv/runs"),
            kind,
            Path::new(&path),
            &std::io::Error::from_raw_os_error(errno),
        );
        assert!(err.contains(&format!("{kind} probe at {path}")), "{err}");
        assert!(err.contains(&format!("os error {errno}")), "{err}");
        assert!(!err.contains("VM"), "{err}");
        assert!(!err.contains("local filesystem"), "{err}");
        assert!(!err.contains("shared"), "{err}");
    }
    // Only the confirmed shared-filesystem branch keeps it.
    let err = shared_filesystem_error(Path::new("/srv/runs"), "NFS");
    assert!(err.contains("NFS filesystem"), "{err}");
    assert!(err.contains("local filesystem"), "{err}");
    assert!(err.contains("VM"), "{err}");
}

#[test]
fn execute_live_refuses_an_empty_egress_allowlist() {
    // A hand-built settings value bypasses the config-load
    // requirement: the spawner refuses too, before anything
    // is written, instead of spawning a worker with no
    // network path.
    let dir = crate::test_support::test_tempdir().unwrap();
    let mut agent = opencode_agent(dir.path());
    agent.egress_allowlist = Vec::new();
    let (spawner, spawned) = FakeSpawner::new("fake-id");
    let executor = test_executor(Some(agent), Box::new(spawner));
    let plan = factory_plan();
    let gateway = FakeObsGateway::new();
    let dry = DryRun::new(false);
    let err = executor
        .execute(&plan, &gateway, &dry, &mut |_, _| Ok(()), None, None)
        .unwrap_err();
    assert!(err.contains("egress_allowlist"));
    assert!(spawned.borrow().is_empty());
}

fn take_started(execution: Execution) -> SpawnRecord {
    let Execution::Started { spawn } = execution else {
        panic!("expected Started, got {execution:?}");
    };
    assert!(
        crate::worker_log::samples()
            .iter()
            .any(|(id, _)| id == &spawn.run_id)
    );
    // Fake workers never reach collection to release the process-wide receiver.
    crate::worker_log::abandon(&spawn.run_id);
    spawn
}

#[test]
fn execute_live_uses_the_dispatch_intent_run_id() {
    // The spawn carries the dispatcher's pre-assigned run
    // id, so the durable intent names this container.
    let workdir_root = crate::test_support::ShortWorkdir::new("exec-intent");
    let agent = opencode_agent(workdir_root.path());
    let (spawner, _spawned) = FakeSpawner::new("deadbeef-container-id");
    let executor = test_executor(Some(agent), Box::new(spawner));
    let mut plan = factory_plan();
    plan.dispatch_run_id = Some("intent-run".to_string());
    let gateway = FakeObsGateway::new();
    let dry = DryRun::new(false);
    let execution = executor
        .execute(&plan, &gateway, &dry, &mut |_, _| Ok(()), None, None)
        .unwrap();
    let spawn = take_started(execution);
    assert_eq!(spawn.run_id, "intent-run");
    assert_eq!(
        spawn.container_name.as_deref(),
        Some("freshcrab-worker-intent-run")
    );
}

#[test]
fn execute_live_spawns_and_parks() {
    let workdir_root = crate::test_support::ShortWorkdir::new("exec");
    let agent = opencode_agent(workdir_root.path());
    let (spawner, spawned) = FakeSpawner::new("deadbeef-container-id");
    let executor = test_executor(Some(agent), Box::new(spawner));
    let plan = factory_plan();
    let gateway = FakeObsGateway::new();
    let dry = DryRun::new(false);
    let execution = executor
        .execute(&plan, &gateway, &dry, &mut |_, _| Ok(()), None, None)
        .unwrap();
    let spawn = take_started(execution);
    assert_uuid_shape(&spawn.run_id);
    assert!(
        !crate::worker_log::samples()
            .iter()
            .any(|(id, _)| id == &spawn.run_id)
    );
    assert_eq!(spawn.backend, AgentBackend::Opencode);
    assert_eq!(
        spawn.container_id,
        Some("deadbeef-container-id".to_string())
    );
    assert_eq!(
        spawn.container_name,
        Some(format!("freshcrab-worker-{}", spawn.run_id))
    );
    assert_eq!(spawn.handover_path, None);
    // The workdir exists with the brief and the context.
    let workdir = Path::new(&spawn.workdir);
    assert!(workdir.is_dir());
    let brief = std::fs::read_to_string(workdir.join(BRIEF_FILE)).unwrap();
    assert!(brief.contains("- Package: foo (instance default)"));
    assert!(brief.contains("## Tools in the container"));
    let context_text = std::fs::read_to_string(workdir.join(CONTEXT_FILE)).unwrap();
    let context: WorkerContext = serde_json::from_str(&context_text).unwrap();
    assert_eq!(context.run_id, spawn.run_id);
    assert_eq!(context.package, "foo");
    assert_eq!(context.plan.package, "foo");
    assert_eq!(context.handoff, None);
    assert_eq!(context.handoff_decision, None);
    assert_eq!(context.max_run_secs, 21600);
    // In-container paths: the agent reads this
    // file inside the container, where the workdir is mounted
    // at /work.
    assert_eq!(context.workdir, "/work");
    assert_eq!(context.completion_path, "/work/completion.json");
    assert_eq!(context.verdict_path, "/work/verdict.json");
    assert_eq!(context.log_path, "/work/agent-log.txt");
    // The spawner saw exactly one spec, with the image, the
    // mount, and the agent command.
    let specs = spawned.borrow();
    assert_eq!(specs.len(), 1);
    let spec = &specs[0];
    assert_eq!(spec.image, "localhost/freshcrab-worker:latest");
    assert_eq!(spec.container_name, spawn.container_name.unwrap());
    assert_eq!(spec.workdir_host, workdir);
    assert!(
        spec.env_values
            .contains(&("FRESHCRAB_STEP_REPORTS".into(), "1".into()))
    );
    // The egress proxy socket is served in the workdir
    // before the spawn and named only as the forwarder's
    // `--socket` argument below: with --network=none it is
    // the worker's only network path, and no redundant
    // environment entry names it a second time.
    assert!(
        workdir
            .join(crate::worker_egress::EGRESS_SOCKET_FILE)
            .exists()
    );
    assert!(
        !spec
            .env_values
            .iter()
            .any(|(name, _)| name == "FRESHCRAB_EGRESS_PROXY"),
        "{:?}",
        spec.env_values
    );
    crate::worker_egress::abandon(&spawn.run_id);
    crate::worker_broker::abandon(&spawn.run_id);
    // The container runs as the workdir owner.
    {
        use std::os::unix::fs::MetadataExt;
        let meta = std::fs::metadata(workdir).unwrap();
        assert_eq!(spec.run_as, format!("{}:{}", meta.uid(), meta.gid()));
    }
    assert_eq!(
        spec.command,
        vec![
            "freshcrab",
            "worker-egress-proxy",
            "--socket",
            "/work/.egress-proxy",
            "--listen",
            "127.0.0.1:18080",
            "--",
            "opencode",
            "run",
            "--model",
            "anthropic/claude-opus-4-1",
            "--format",
            "json",
            "--archived",
            "--title",
            &spawn.run_id,
            "--file",
            "/work/brief.md",
            "Execute the update described in the attached brief, then write the completion file as specified.",
            "--auto",
        ]
        .into_iter()
        .map(|s| s.to_string())
        .collect::<Vec<_>>()
    );
    // Isolated from the operator environment: the canned
    // snapshot is empty, so no provider passthrough name is
    // selected. The broker token passes by name exactly
    // once, as a materialized secret in the podman child's
    // environment, never as an argv assignment and never
    // duplicated in the passthrough list; the socket path
    // assignment is the worker's only OBS path.
    assert_eq!(spec.env_passthrough, Vec::<String>::new());
    assert!(
        spec.env_materialized.iter().any(|(name, value)| name
            == crate::worker_broker::BROKER_TOKEN_ENV
            && value.len() == 64),
        "{:?}",
        spec.env_materialized
            .iter()
            .map(|(name, _)| name)
            .collect::<Vec<_>>()
    );
    assert!(
        spec.env_values
            .iter()
            .all(|(name, _)| name != crate::worker_broker::BROKER_TOKEN_ENV),
        "{:?}",
        spec.env_values
    );
}

#[test]
fn execute_live_resolves_the_worker_instance_from_the_gateway() {
    // An unlabeled entry on a named filing alias spawns with
    // the filing alias in the worker context and stamped
    // into the broker scope, so the broker executes against
    // the same instance the daemon's gateway view uses —
    // never the literal `default`.
    let workdir_root = crate::test_support::ShortWorkdir::new("exec");
    let agent = opencode_agent(workdir_root.path());
    let (spawner, spawned) = FakeSpawner::new("deadbeef-container-id");
    let executor = test_executor(Some(agent), Box::new(spawner));
    let mut plan = factory_plan();
    plan.instance = String::new();
    let mut gateway = FakeObsGateway::new();
    gateway
        .by_instance
        .insert("suse".to_string(), FakeObsGateway::new());
    gateway
        .by_instance
        .insert("default".to_string(), FakeObsGateway::new());
    gateway.default_alias = Some("suse".to_string());
    let dry = DryRun::new(false);
    let execution = executor
        .execute(&plan, &gateway, &dry, &mut |_, _| Ok(()), None, None)
        .unwrap();
    let spawn = take_started(execution);
    let workdir = Path::new(&spawn.workdir);
    let context_text = std::fs::read_to_string(workdir.join(CONTEXT_FILE)).unwrap();
    let context: WorkerContext = serde_json::from_str(&context_text).unwrap();
    assert_eq!(context.instance, "suse");
    assert_eq!(spawned.borrow().len(), 1);
}

#[test]
fn execute_live_resolves_through_a_gateway_view() {
    // The worker passes the entry's resolved view: the view
    // answers with the instance it was resolved for, so the
    // worker context carries that alias. The view's resolution
    // is stamped the way `from_instance_clients` stamps real
    // views.
    let workdir_root = crate::test_support::ShortWorkdir::new("exec");
    let agent = opencode_agent(workdir_root.path());
    let (spawner, spawned) = FakeSpawner::new("deadbeef-container-id");
    let executor = test_executor(Some(agent), Box::new(spawner));
    let mut plan = factory_plan();
    plan.instance = "suse".to_string();
    let mut gateway = FakeObsGateway::new();
    let mut suse = FakeObsGateway::new();
    suse.resolved = Some(ResolvedInstance {
        alias: "suse".to_string(),
        alias_configured: true,
        is_default: true,
        url: String::new(),
    });
    gateway.by_instance.insert("suse".to_string(), suse);
    gateway.default_alias = Some("suse".to_string());
    let view = gateway.for_instance("suse").unwrap();
    let dry = DryRun::new(false);
    let execution = executor
        .execute(&plan, view, &dry, &mut |_, _| Ok(()), None, None)
        .unwrap();
    let spawn = take_started(execution);
    let workdir = Path::new(&spawn.workdir);
    let context_text = std::fs::read_to_string(workdir.join(CONTEXT_FILE)).unwrap();
    let context: WorkerContext = serde_json::from_str(&context_text).unwrap();
    assert_eq!(context.instance, "suse");
    assert!(spawn.build_target.is_none());
    assert_eq!(spawned.borrow().len(), 1);
}

#[test]
fn execute_live_refuses_when_the_environment_snapshot_fails() {
    // A `.env` load error fails the spawn before anything
    // spawns: no container, no partial environment.
    let workdir_root = crate::test_support::ShortWorkdir::new("exec");
    let agent = opencode_agent(workdir_root.path());
    let (spawner, spawned) = FakeSpawner::new("deadbeef-container-id");
    let executor = LiveExecutor::with_env_error(Some(agent), Box::new(spawner));
    let plan = factory_plan();
    let err = executor
        .execute(
            &plan,
            &FakeObsGateway::new(),
            &DryRun::new(false),
            &mut |_, _| Ok(()),
            None,
            None,
        )
        .unwrap_err();
    assert!(err.contains(".env"));
    assert_eq!(spawned.borrow().len(), 0);
}

#[test]
fn leap_spawn_pins_candidate_package() {
    let dir = crate::test_support::ShortWorkdir::new("exec");
    let (spawner, _) = FakeSpawner::new("deadbeef-container-id");
    let executor = test_executor(Some(opencode_agent(dir.path())), Box::new(spawner));
    let mut plan = factory_plan();
    plan.target = Target::Leap {
        version: "16.0".into(),
    };
    plan.devel_project = None;
    plan.devel_package = None;
    // The spawn stamps the candidate branch package for
    // the Gitea arm, like collect resolves it.
    let gateway = crate::test_support::gateway_for_leap_16_foo();
    let execution = executor
        .execute(
            &plan,
            &gateway,
            &DryRun::new(false),
            &mut |_, _| Ok(()),
            None,
            None,
        )
        .unwrap();
    let target = serde_json::to_value(take_started(execution).build_target).unwrap();
    assert_eq!(target["package"], "foo");
    assert_eq!(target["project"], "home:scarabeus_iv");
}

#[test]
fn sle_spawn_pins_maintained_package() {
    // An SLE incident plan stamps the SLE OBS arm: the
    // branch package is the maintained instance's target
    // package, like collect resolves it.
    let dir = crate::test_support::ShortWorkdir::new("exec");
    let (spawner, _) = FakeSpawner::new("deadbeef-container-id");
    let executor = test_executor(Some(opencode_agent(dir.path())), Box::new(spawner));
    let mut plan = factory_plan();
    plan.target = Target::Leap {
        version: "16.0".into(),
    };
    plan.devel_project = None;
    plan.devel_package = None;
    plan.branch_project = Some("home:scarabeus_iv:branches:OBS_Maintained:foo".to_string());
    plan.sle_incident = Some(crate::worker::SleIncidentPlan {
        sle_project: "SUSE:SLE-15-SP6:GA".to_string(),
        update_project: "SUSE:SLE-15-SP6:Update".to_string(),
        source_project: "SUSE:SLE-15-SP6:Update".to_string(),
        source_package: "foo".to_string(),
        target_project: "home:scarabeus_iv:branches:OBS_Maintained:foo".to_string(),
        target_package: "foo.SUSE_SLE-15-SP6_Update".to_string(),
        proven_maintenance_target: "fixture:Maintenance".to_string(),
    });
    let gateway = FakeObsGateway::new();
    let execution = executor
        .execute(
            &plan,
            &gateway,
            &DryRun::new(false),
            &mut |_, _| Ok(()),
            None,
            None,
        )
        .unwrap();
    let target = serde_json::to_value(take_started(execution).build_target).unwrap();
    assert_eq!(target["package"], "foo.SUSE_SLE-15-SP6_Update");
    assert_eq!(
        target["project"],
        "home:scarabeus_iv:branches:OBS_Maintained:foo"
    );
    // No Gitea pool resolution is spent on the SLE arm.
    assert!(gateway.maintenance_pool_calls().is_empty());
}

#[test]
fn sle_spawn_beside_eol_target_refuses() {
    // An sle_incident plan beside a Leap 15.6 target never
    // stamps the SLE arm: the spawn refuses before any
    // container starts.
    let dir = crate::test_support::ShortWorkdir::new("exec");
    let (spawner, spawned) = FakeSpawner::new("deadbeef-container-id");
    let executor = test_executor(Some(opencode_agent(dir.path())), Box::new(spawner));
    let mut plan = factory_plan();
    plan.target = Target::Leap {
        version: "15.6".into(),
    };
    plan.devel_project = None;
    plan.devel_package = None;
    plan.branch_project = Some("home:scarabeus_iv:branches:OBS_Maintained:foo".to_string());
    plan.sle_incident = Some(crate::worker::SleIncidentPlan {
        sle_project: "SUSE:SLE-15-SP6:GA".to_string(),
        update_project: "SUSE:SLE-15-SP6:Update".to_string(),
        source_project: "SUSE:SLE-15-SP6:Update".to_string(),
        source_package: "foo".to_string(),
        target_project: "home:scarabeus_iv:branches:OBS_Maintained:foo".to_string(),
        target_package: "foo.SUSE_SLE-15-SP6_Update".to_string(),
        proven_maintenance_target: "fixture:Maintenance".to_string(),
    });
    let gateway = FakeObsGateway::new();
    let err = executor
        .execute(
            &plan,
            &gateway,
            &DryRun::new(false),
            &mut |_, _| Ok(()),
            None,
            None,
        )
        .unwrap_err();
    assert!(err.contains("leap-15.6"), "{err}");
    assert_eq!(spawned.borrow().len(), 0);
    // Dry-run refuses the same plan instead of planning
    // the spawn the live stamp would refuse.
    let err = executor
        .execute(
            &plan,
            &gateway,
            &DryRun::new(true),
            &mut |_, _| Ok(()),
            None,
            None,
        )
        .unwrap_err();
    assert!(err.contains("leap-15.6"), "{err}");
    assert_eq!(spawned.borrow().len(), 0);
}

#[test]
fn execute_live_carries_the_handoff_into_the_context() {
    // A re-spawned run carries the parked handoff record
    // (and the decision answering it) into the context file
    // the agent reads — the record was parked on the entry
    // by the crash path or a Stuck stop, and the next spawn
    // delivers it instead of writing nulls.
    let workdir_root = crate::test_support::ShortWorkdir::new("exec");
    let agent = opencode_agent(workdir_root.path());
    let (spawner, spawned) = FakeSpawner::new("deadbeef-container-id");
    let executor = test_executor(Some(agent), Box::new(spawner));
    let plan = factory_plan();
    let gateway = FakeObsGateway::new();
    let dry = DryRun::new(false);
    let record = HandoffRecord::new(
        crate::queue::HandoffKind::Llm,
        "build",
        HandoffProgress::default(),
        vec!["ran the OBS build".to_string()],
        "is this build failure mechanical?",
        "build log line 42",
        1,
        "dispatcher",
        Some(3000),
    );
    let decision =
        HandoffDecision::new(&record.fingerprint, "retry the build", "human", None, None);
    let execution = executor
        .execute(
            &plan,
            &gateway,
            &dry,
            &mut |_, _| Ok(()),
            Some(&record),
            Some(&decision),
        )
        .unwrap();
    let spawn = take_started(execution);
    let workdir = Path::new(&spawn.workdir);
    let context_text = std::fs::read_to_string(workdir.join(CONTEXT_FILE)).unwrap();
    let context: WorkerContext = serde_json::from_str(&context_text).unwrap();
    assert_eq!(context.handoff, Some(record));
    assert_eq!(context.handoff_decision, Some(decision));
    assert_eq!(spawned.borrow().len(), 1);
}

#[test]
fn execute_live_reports_a_failed_heartbeat() {
    // A report failure fails the execution before any file
    // is written or any container spawned: no brief, no
    // context, no work for an entry the daemon no longer
    // believes is held.
    let dir = crate::test_support::test_tempdir().unwrap();
    let agent = opencode_agent(dir.path());
    let (spawner, spawned) = FakeSpawner::new("fake-id");
    let executor = test_executor(Some(agent), Box::new(spawner));
    let plan = factory_plan();
    let gateway = FakeObsGateway::new();
    let dry = DryRun::new(false);
    let err = executor
        .execute(
            &plan,
            &gateway,
            &dry,
            &mut |_, _| Err("lock gone".to_string()),
            None,
            None,
        )
        .unwrap_err();
    assert!(err.contains("lock gone"));
    assert!(spawned.borrow().is_empty());
    assert!(
        crate::test_support::test_tempdir_unowned_entry_names(dir.path())
            .unwrap()
            .is_empty()
    );
}

#[test]
fn write_run_files_removes_a_created_workdir_on_failure() {
    // A brief write that fails (the name is taken by a
    // directory) removes the workdir this spawn created,
    // and never a pre-existing one.
    let dir = crate::test_support::test_tempdir().unwrap();
    let workdir = dir.path().join("run-1");
    std::fs::create_dir_all(workdir.join(BRIEF_FILE)).unwrap();
    let err = write_run_files(&workdir, "brief", "context", true).unwrap_err();
    assert!(!err.is_empty());
    assert!(!workdir.exists(), "created workdir must be removed");
    let workdir = dir.path().join("run-2");
    std::fs::create_dir_all(workdir.join(BRIEF_FILE)).unwrap();
    let _ = write_run_files(&workdir, "brief", "context", false).unwrap_err();
    assert!(workdir.exists(), "pre-existing workdir must stay");
}

#[test]
fn create_run_workdir_refuses_a_pre_existing_run_directory() {
    let dir = crate::test_support::test_tempdir().unwrap();
    let root = dir.path().join("runs");
    let workdir = root.join("run-1");
    create_run_workdir(&root, &workdir).unwrap();
    assert!(workdir.is_dir());
    // A second create at the same path fails and leaves
    // the directory in place; a planted symlink fails too.
    assert!(create_run_workdir(&root, &workdir).is_err());
    assert!(workdir.is_dir());
    let planted = root.join("run-2");
    std::os::unix::fs::symlink(dir.path(), &planted).unwrap();
    assert!(create_run_workdir(&root, &planted).is_err());
    assert!(planted.symlink_metadata().unwrap().file_type().is_symlink());
}

#[test]
fn execute_live_unmountable_mount_sources_fail_closed() {
    // The workdir `-v` source renders into the mount spec
    // as text: a mount-spec separator would mount
    // something other than the intended path, so the spawn
    // fails before anything is created or spawned. The
    // execute gate already refuses a relative or
    // colon-carrying workdir root; a comma reaches the
    // mount-source validation in `prepare_spec`.
    let agent = opencode_agent(Path::new("/srv/runs,evil"));
    let (spawner, spawned) = FakeSpawner::new("deadbeef-container-id");
    let executor = test_executor(Some(agent), Box::new(spawner));
    let plan = factory_plan();
    let gateway = FakeObsGateway::new();
    let dry = DryRun::new(false);
    let err = executor
        .execute(&plan, &gateway, &dry, &mut |_, _| Ok(()), None, None)
        .unwrap_err();
    assert!(err.contains("separator"));
    assert!(spawned.borrow().is_empty());
}

/// A spawner whose `podman run` fails uncertainly with
/// the container standing under its name at reconcile
/// time (absent at the baseline): the execute arm must
/// kill and remove it by name instead of leaving it
/// running unrecorded.
struct UncertainSpawner {
    name: Rc<RefCell<Option<String>>>,
    killed: Rc<RefCell<Vec<String>>>,
    removed: Rc<RefCell<Vec<String>>>,
    inspects: Rc<Cell<usize>>,
}

impl ContainerSpawner for UncertainSpawner {
    fn spawn_detached(&self, spec: &ContainerSpec) -> Result<String, SpawnError> {
        *self.name.borrow_mut() = Some(spec.container_name.clone());
        Err(SpawnError::LaunchedWithoutId(
            "podman run printed no container id".to_string(),
        ))
    }
    fn inspect_container(&self, _container_id: &str) -> Result<ContainerState, String> {
        let call = self.inspects.get();
        self.inspects.set(call + 1);
        // Baseline absent, reconcile present.
        Ok(if call == 0 {
            ContainerState::Gone
        } else {
            ContainerState::Running
        })
    }
    fn inspect_container_identity(
        &self,
        _container_id: &str,
    ) -> Result<Option<ContainerIdentity>, String> {
        let call = self.inspects.get();
        self.inspects.set(call + 1);
        // Baseline absent, reconcile present under a new id.
        Ok(if call == 0 {
            None
        } else {
            Some(ContainerIdentity {
                id: "uncertain-container-id".to_string(),
                state: ContainerState::Running,
            })
        })
    }
    fn kill_container(&self, container_id: &str) -> Result<(), String> {
        self.killed.borrow_mut().push(container_id.to_string());
        Ok(())
    }
    fn kill_container_force(&self, container_id: &str) -> Result<(), String> {
        self.killed
            .borrow_mut()
            .push(format!("force:{container_id}"));
        Ok(())
    }
    fn remove_container(&self, container_id: &str) -> Result<(), String> {
        self.removed.borrow_mut().push(container_id.to_string());
        Ok(())
    }
}

#[test]
fn execute_live_uncertain_spawn_reconciles_the_container() {
    let dir = crate::test_support::ShortWorkdir::new("exec");
    let agent = opencode_agent(dir.path());
    let name = Rc::new(RefCell::new(None));
    let killed = Rc::new(RefCell::new(Vec::new()));
    let removed = Rc::new(RefCell::new(Vec::new()));
    let executor = test_executor(
        Some(agent),
        Box::new(UncertainSpawner {
            name: name.clone(),
            killed: killed.clone(),
            removed: removed.clone(),
            inspects: Rc::new(Cell::new(0)),
        }),
    );
    let plan = factory_plan();
    let gateway = FakeObsGateway::new();
    let dry = DryRun::new(false);
    let err = executor
        .execute(&plan, &gateway, &dry, &mut |_, _| Ok(()), None, None)
        .unwrap_err();
    assert!(
        err.contains("cannot spawn worker container for run"),
        "{err}"
    );
    assert!(err.contains("no container id"), "{err}");
    let name = name.borrow().clone().expect("spawn attempted");
    assert!(name.starts_with("freshcrab-worker-"), "{name}");
    // Cleanup acts on the verified container id, not the
    // name a successor could have taken.
    assert_eq!(*killed.borrow(), ["force:uncertain-container-id"]);
    assert_eq!(*removed.borrow(), ["uncertain-container-id"]);
}

#[test]
fn execute_live_spawn_failure_errors() {
    // ShortWorkdir, like the other execute tests that
    // reach the broker bind: the broker socket binds
    // directly in the workdir off Linux, and a
    // test-tempdir path plus the run id exceeds
    // sockaddr_un there, failing the spawn before the
    // spawner runs.
    let dir = crate::test_support::ShortWorkdir::new("exec");
    let agent = opencode_agent(dir.path());
    let executor = test_executor(Some(agent), Box::new(FailingSpawner));
    let plan = factory_plan();
    let gateway = FakeObsGateway::new();
    let dry = DryRun::new(false);
    let err = executor
        .execute(&plan, &gateway, &dry, &mut |_, _| Ok(()), None, None)
        .unwrap_err();
    assert!(err.contains("no such image"));
    // The failure names the run and the workdir.
    assert!(err.contains("cannot spawn worker container for run"));
    assert!(err.contains(&dir.path().to_string_lossy().into_owned()));
    // The brief and context stay behind: inert files, the
    // dispatcher escalates the item and a later leaf
    // reclaims the workdir.
    let mut entries: Vec<String> = std::fs::read_dir(dir.path())
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    entries.sort();
    assert_eq!(entries.len(), 1);
    let workdir = dir.path().join(&entries[0]);
    assert!(!workdir.join(".steps").exists());
    assert!(!workdir.join(".steps-loss").exists());
    assert!(
        !crate::worker_log::samples()
            .iter()
            .any(|(id, _)| id == &entries[0])
    );
    assert!(workdir.join(BRIEF_FILE).is_file());
    assert!(workdir.join(CONTEXT_FILE).is_file());
}

#[test]
fn spawn_record_new_is_the_opencode_shape() {
    let spawn = SpawnRecord::new("run-1", "cid", "freshcrab-worker-run-1", "/srv/runs/run-1");
    assert_eq!(spawn.backend, AgentBackend::Opencode);
    assert_eq!(spawn.container_id, Some("cid".to_string()));
    assert_eq!(
        spawn.container_name,
        Some("freshcrab-worker-run-1".to_string())
    );
    assert_eq!(spawn.handover_path, None);
}

#[test]
fn podman_kill_force_argv_is_sigkill_by_id() {
    // The orphan stop's kill is SIGKILL, matching the
    // inspector authority: a TERM-ignoring container must
    // not confirm resolved on signal sent.
    assert_eq!(
        podman_kill_force_argv("cid-1"),
        vec![
            "kill".to_string(),
            "--signal".to_string(),
            "KILL".to_string(),
            "cid-1".to_string()
        ]
    );
}

#[test]
fn podman_kill_argv_is_kill_by_id() {
    assert_eq!(
        podman_kill_argv("cid-1"),
        vec!["kill".to_string(), "cid-1".to_string()]
    );
}

#[test]
fn completion_file_round_trips_valid() {
    let completion = CompletionFile {
        run_id: "run-1".to_string(),
        package: "foo".to_string(),
        steps: CompletedSteps::all(),
        gate_stamp_tree: "tree-abc".to_string(),
        identity: Default::default(),
        branch_project: "home:user:branches:foo".to_string(),
        pending_filing: Some(PendingFiling {
            kind: "submit".to_string(),
            source_project: "home:user:branches:foo".to_string(),
            source_packages: vec!["foo".to_string()],
            target_project: "devel:foo".to_string(),
            target_releaseproject: None,
            description: "update foo".to_string(),
            changes_entry: "- update to 2.0".to_string(),
            cves: vec![],
            tree: "tree-abc".to_string(),
            identity: Default::default(),
            gitea_owner: None,
            gitea_repo: None,
            gitea_head: None,
            gitea_base: None,
            gitea_title: None,
            retry_after: None,
            validator_refusal_rule: None,
            validator_refusal_count: 0,
        }),
        verdict: Some(
            OcrVerdict::go_with_nits(
                "tree-abc".to_string(),
                "ocr".to_string(),
                None,
                "2026-12-12T00:00:00Z".to_string(),
                vec![],
            )
            .unwrap(),
        ),
        tokens_input: Some(1000),
        tokens_cache_read: Some(500),
        tokens_cache_write: Some(100),
        tokens_out: Some(200),
        started_at: 1000,
        finished_at: 2000,
        model: Some("anthropic/claude-sonnet".to_string()),
        rpmcrab_metrics: None,
        rpmcrab_tool: None,
        log_tail: vec!["done".to_string()],
    };
    let text = serde_json::to_string(&completion).unwrap();
    let parsed: CompletionFile = serde_json::from_str(&text).unwrap();
    assert_eq!(parsed, completion);
}

#[test]
fn completion_file_rpmcrab_metrics_parse_strictly() {
    let mut value = serde_json::to_value(valid_completion()).unwrap();
    // Absent and null both read as not reported.
    value.as_object_mut().unwrap().remove("rpmcrab_metrics");
    let parsed: CompletionFile = serde_json::from_value(value.clone()).unwrap();
    assert_eq!(parsed.rpmcrab_metrics, None);
    value["rpmcrab_metrics"] = serde_json::Value::Null;
    let parsed: CompletionFile = serde_json::from_value(value.clone()).unwrap();
    assert_eq!(parsed.rpmcrab_metrics, None);

    let metrics = serde_json::json!({
        "checks_run": 10, "checks_skipped": 1, "packages_parsed": 2,
        "specfiles_parsed": 3, "parse_failures": 0, "findings_error": 4,
        "findings_warning": 5, "findings_info": 6, "findings_filtered": 7
    });
    value["rpmcrab_metrics"] = metrics.clone();
    let parsed: CompletionFile = serde_json::from_value(value.clone()).unwrap();
    assert_eq!(
        parsed.rpmcrab_metrics,
        Some(RpmcrabMetricsDto {
            checks_run: 10,
            checks_skipped: 1,
            packages_parsed: 2,
            specfiles_parsed: 3,
            parse_failures: 0,
            findings_error: 4,
            findings_warning: 5,
            findings_info: 6,
            findings_filtered: 7,
        })
    );

    // Unknown, missing, and mistyped counters fail the read,
    // like the other nested completion shapes.
    let mut unknown = metrics.clone();
    unknown["checks_ran"] = serde_json::json!(10);
    value["rpmcrab_metrics"] = unknown;
    assert!(serde_json::from_value::<CompletionFile>(value.clone()).is_err());
    let mut missing = metrics.clone();
    missing.as_object_mut().unwrap().remove("checks_run");
    value["rpmcrab_metrics"] = missing;
    assert!(serde_json::from_value::<CompletionFile>(value.clone()).is_err());
    let mut mistyped = metrics;
    mistyped["checks_run"] = serde_json::json!("10");
    value["rpmcrab_metrics"] = mistyped;
    assert!(serde_json::from_value::<CompletionFile>(value).is_err());
}

#[test]
fn completion_file_rejects_unknown_field() {
    let text = r#"{
        "run_id": "run-1", "package": "foo",
        "steps": {"branch": true, "bump": true, "obs_build": true, "rpmcrab": true, "adversarial_audit": true},
        "gate_stamp_tree": "tree-abc", "branch_project": "home:user:branches:foo",
        "pending_filing": null, "verdict": null,
        "tokens_input": null, "tokens_cache_read": null, "tokens_cache_write": null, "tokens_out": null,
        "started_at": 1000, "finished_at": 2000, "model": null,
        "log_tail": [], "surprise": true
    }"#;
    let parsed: Result<CompletionFile, _> = serde_json::from_str(text);
    assert!(
        parsed.is_err(),
        "unknown field must fail the read: {parsed:?}"
    );
}

#[test]
fn stop_spawn_kills_the_opencode_container() {
    // ShortWorkdir: the worker-log socket address must fit
    // sockaddr_un however long the checkout path is.
    let dir = crate::test_support::ShortWorkdir::new("exec");
    let agent = opencode_agent(dir.path());
    let (spawner, _spawned) = FakeSpawner::new("fake-id");
    let killed = spawner.killed();
    let executor = test_executor(Some(agent), Box::new(spawner));
    assert!(crate::worker_log::listen(dir.path(), "rejected-run"));
    assert!(executor.stop_spawn(&SpawnRecord::new(
        "rejected-run",
        "cid-1",
        "freshcrab-worker-run-1",
        "/srv/runs/run-1",
    )));
    assert_eq!(
        *killed.borrow(),
        vec![
            "force:freshcrab-worker-rejected-run".to_string(),
            "force:cid-1".to_string(),
            "force:freshcrab-worker-run-1".to_string()
        ],
        "derived container, recorded id, and recorded name all force-stop"
    );
    assert!(
        !crate::worker_log::samples()
            .iter()
            .any(|(id, _)| id == "rejected-run")
    );
}

#[test]
fn stop_spawn_kills_the_derived_container_for_a_muse_spawn() {
    let dir = crate::test_support::test_tempdir().unwrap();
    let agent = opencode_agent(dir.path());
    let (spawner, _spawned) = FakeSpawner::new("fake-id");
    let killed = spawner.killed();
    let executor = test_executor(Some(agent), Box::new(spawner));
    // Backend-agnostic: a muse-recorded run may still have
    // a container under the derived name (backend/config
    // changed across the crash), so the derived container
    // stops too.
    assert!(executor.stop_spawn(&SpawnRecord::new_muse(
        "run-1",
        "/srv/handover/run-1.json",
        "/srv/work/run-1",
    )));
    assert_eq!(
        *killed.borrow(),
        vec!["force:freshcrab-worker-run-1".to_string()]
    );
}

#[test]
fn stop_orphan_container_is_backend_agnostic_and_fail_closed() {
    struct FakeInspector {
        state:
            std::cell::RefCell<std::collections::HashMap<String, Result<ContainerState, String>>>,
        killed: std::cell::RefCell<Vec<String>>,
    }
    impl ContainerInspector for FakeInspector {
        fn inspect(&self, container_id: &str) -> Result<ContainerState, String> {
            self.state
                .borrow()
                .get(container_id)
                .cloned()
                .unwrap_or(Ok(ContainerState::Gone))
        }
        fn kill(&self, container_id: &str) -> Result<(), String> {
            self.killed.borrow_mut().push(container_id.to_string());
            self.state
                .borrow_mut()
                .insert(container_id.to_string(), Ok(ContainerState::Gone));
            Ok(())
        }
        fn remove(&self, _container_id: &str) -> Result<(), String> {
            Ok(())
        }
    }
    // Running derived + recorded id + recorded name: all killed.
    let inspector = FakeInspector {
        state: std::cell::RefCell::new(std::collections::HashMap::from([
            (
                "freshcrab-worker-run-a".to_string(),
                Ok(ContainerState::Running),
            ),
            ("cid-a".to_string(), Ok(ContainerState::Running)),
            ("renamed-a".to_string(), Ok(ContainerState::Running)),
            ("cid-extra".to_string(), Ok(ContainerState::Running)),
        ])),
        killed: std::cell::RefCell::new(Vec::new()),
    };
    assert!(stop_orphan_container(
        &inspector,
        "run-a",
        Some("cid-a"),
        Some("renamed-a"),
        &["cid-extra".to_string()]
    ));
    assert_eq!(
        inspector.killed.borrow().len(),
        4,
        "extra recorded target never killed"
    );
    // Name-only recorded container, derived gone: the
    // recorded name is inspected and killed, never
    // confirmed resolved on the derived name alone.
    let inspector = FakeInspector {
        state: std::cell::RefCell::new(std::collections::HashMap::from([(
            "renamed-a".to_string(),
            Ok(ContainerState::Running),
        )])),
        killed: std::cell::RefCell::new(Vec::new()),
    };
    assert!(stop_orphan_container(
        &inspector,
        "run-a",
        None,
        Some("renamed-a"),
        &[]
    ));
    assert_eq!(
        *inspector.killed.borrow(),
        vec!["renamed-a".to_string()],
        "name-only recorded container never killed"
    );
    // An inspect error on the recorded name is unconfirmed.
    let inspector = FakeInspector {
        state: std::cell::RefCell::new(std::collections::HashMap::from([(
            "renamed-a".to_string(),
            Err("podman down".to_string()),
        )])),
        killed: std::cell::RefCell::new(Vec::new()),
    };
    assert!(!stop_orphan_container(
        &inspector,
        "run-a",
        None,
        Some("renamed-a"),
        &[]
    ));
    // Inspect error: unconfirmed, never cleared.
    let inspector = FakeInspector {
        state: std::cell::RefCell::new(std::collections::HashMap::from([(
            "freshcrab-worker-run-a".to_string(),
            Err("podman down".to_string()),
        )])),
        killed: std::cell::RefCell::new(Vec::new()),
    };
    assert!(!stop_orphan_container(&inspector, "run-a", None, None, &[]));
    // Invalid run id derives no identity: unconfirmed, no calls.
    let inspector = FakeInspector {
        state: std::cell::RefCell::new(std::collections::HashMap::new()),
        killed: std::cell::RefCell::new(Vec::new()),
    };
    assert!(!stop_orphan_container(
        &inspector,
        "../escape",
        None,
        Some("renamed-a"),
        &[]
    ));
    assert!(inspector.killed.borrow().is_empty());
    // Gone/exited confirm without a kill.
    assert!(stop_orphan_container(&inspector, "run-a", None, None, &[]));
}

#[test]
fn completion_file_rejects_go_with_low() {
    let text = r#"{
        "run_id": "run-1", "package": "foo",
        "steps": {"branch": true, "bump": true, "obs_build": true, "rpmcrab": true, "adversarial_audit": true},
        "gate_stamp_tree": "tree-abc", "branch_project": "home:user:branches:foo",
        "pending_filing": null,
        "verdict": {"verdict": "Go", "findings": [{"file": "foo.spec", "line": 1, "evidence": "x", "grade": "Low"}], "tree": "tree-abc", "grader": "ocr", "model": null, "at": "2026-12-12T00:00:00Z"},
        "tokens_input": null, "tokens_cache_read": null, "tokens_cache_write": null, "tokens_out": null,
        "started_at": 1000, "finished_at": 2000, "model": null,
        "log_tail": []
    }"#;
    let parsed: Result<CompletionFile, _> = serde_json::from_str(text);
    assert!(
        parsed.is_err(),
        "GO with a low must fail the read: {parsed:?}"
    );
}

#[test]
fn completion_validate_for_rejects_wrong_run() {
    let completion = valid_completion();
    let spawn = SpawnRecord::new("run-other", "cid", "freshcrab-worker-run-1", "/tmp/run-1");
    let entry = test_entry("foo");
    let err = completion.validate_for(&spawn, &entry).unwrap_err();
    assert!(err.contains("run-other"), "unexpected error: {err}");
}

#[test]
fn completion_validate_for_rejects_tokens_without_model() {
    let mut completion = valid_completion();
    completion.tokens_input = Some(100);
    let spawn = SpawnRecord::new("run-1", "cid", "freshcrab-worker-run-1", "/tmp/run-1");
    let entry = test_entry("foo");
    let err = completion.validate_for(&spawn, &entry).unwrap_err();
    assert!(err.contains("without a model"), "unexpected error: {err}");
}

#[test]
fn completion_validate_for_rejects_rpmcrab_metrics_without_the_step() {
    // Counters from a validate run the completion does not
    // attest are contradictory: the daemon sums what a
    // completion reports, so an unattested report must fail
    // here instead of entering the retained sum. The same
    // counters with the step attested validate.
    let mut completion = valid_completion();
    completion.rpmcrab_metrics = Some(crate::api_dto::RpmcrabMetricsDto {
        checks_run: 10,
        ..Default::default()
    });
    let spawn = SpawnRecord::new("run-1", "cid", "freshcrab-worker-run-1", "/tmp/run-1");
    let entry = test_entry("foo");
    completion.validate_for(&spawn, &entry).unwrap();
    completion.steps.rpmcrab = false;
    let err = completion.validate_for(&spawn, &entry).unwrap_err();
    assert!(
        err.contains("without attesting the rpmcrab step"),
        "unexpected error: {err}"
    );
}

#[test]
fn completion_has_tokens_and_token_usage_agree() {
    // The one "carries metered tokens" rule: each token field
    // alone counts, none set counts as unmetered, and the usage
    // fold sums the input side (input + cache reads + cache
    // writes) at the input price. Validate and collect both
    // read this, so a fifth token kind lands here — and
    // validate rejects a cache-only completion without a model
    // exactly like an input-only one.
    let bare = valid_completion();
    assert!(!bare.has_tokens());
    assert_eq!(
        bare.to_token_usage(),
        TokenUsage {
            input: 0,
            output: 0
        }
    );
    let mut input = valid_completion();
    input.tokens_input = Some(100);
    assert!(input.has_tokens());
    let mut cache_read = valid_completion();
    cache_read.tokens_cache_read = Some(50);
    assert!(cache_read.has_tokens());
    let mut cache_write = valid_completion();
    cache_write.tokens_cache_write = Some(25);
    assert!(cache_write.has_tokens());
    let mut out = valid_completion();
    out.tokens_out = Some(10);
    assert!(out.has_tokens());
    let mut folded = valid_completion();
    folded.tokens_input = Some(100);
    folded.tokens_cache_read = Some(50);
    folded.tokens_cache_write = Some(25);
    folded.tokens_out = Some(10);
    assert_eq!(
        folded.to_token_usage(),
        TokenUsage {
            input: 175,
            output: 10
        }
    );
    let mut huge = valid_completion();
    huge.tokens_input = Some(u64::MAX);
    huge.tokens_cache_read = Some(1);
    assert_eq!(huge.to_token_usage().input, u64::MAX);
    let spawn = SpawnRecord::new("run-1", "cid", "freshcrab-worker-run-1", "/tmp/run-1");
    let entry = test_entry("foo");
    let err = cache_read.validate_for(&spawn, &entry).unwrap_err();
    assert!(err.contains("without a model"), "unexpected error: {err}");
}

#[test]
fn completion_validate_for_rejects_long_tail() {
    let mut completion = valid_completion();
    completion.log_tail = (0..101).map(|i| format!("line {i}")).collect();
    let spawn = SpawnRecord::new("run-1", "cid", "freshcrab-worker-run-1", "/tmp/run-1");
    let entry = test_entry("foo");
    let err = completion.validate_for(&spawn, &entry).unwrap_err();
    assert!(err.contains("101 lines"), "unexpected error: {err}");
}

#[test]
fn completion_validate_for_rejects_reversed_timestamps() {
    let mut completion = valid_completion();
    completion.finished_at = 999;
    let spawn = SpawnRecord::new("run-1", "cid", "freshcrab-worker-run-1", "/tmp/run-1");
    let entry = test_entry("foo");
    let err = completion.validate_for(&spawn, &entry).unwrap_err();
    assert!(err.contains("before started_at"), "unexpected error: {err}");
}

#[test]
fn completion_read_from_rejects_oversized_file() {
    // Medium 2: the completion file is agent-written, so the
    // read is bounded — a file over the cap fails instead of
    // loading.
    let dir = crate::test_support::test_tmp_fixture_dir("freshcrab-oversized").unwrap();
    let big = "x".repeat((MAX_COMPLETION_FILE_BYTES + 1) as usize);
    std::fs::write(dir.join("completion.json"), big).unwrap();
    let err = CompletionFile::read_from(&dir).unwrap_err();
    assert!(err.contains("over the"), "unexpected error: {err}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
#[cfg(unix)]
fn completion_file_rejects_fifo_without_blocking() {
    // LOW 3, the FIFO half: a FIFO reports length 0, so the
    // metadata pre-check passes it — but read_to_string would
    // block forever on it. The read refuses non-regular files
    // before opening, so this must fail promptly instead.
    let dir = crate::test_support::test_tmp_fixture_dir("freshcrab-fifo").unwrap();
    let status = std::process::Command::new("mkfifo")
        .arg(dir.join("completion.json"))
        .status()
        .unwrap();
    assert!(status.success(), "mkfifo failed: {status}");
    let err = CompletionFile::read_from(&dir).unwrap_err();
    assert!(
        err.contains("not a regular file"),
        "unexpected error: {err}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
#[cfg(unix)]
fn completion_file_refuses_symlink_out_of_workdir() {
    // Medium 2, the symlink half: metadata() follows
    // symlinks, so an agent-planted link to a file outside
    // the workdir would read out-of-workdir content. The
    // read refuses symlinks — symlink_metadata pre-check,
    // and O_NOFOLLOW on the open for a link swapped in after
    // the check — so this must fail instead. The target's
    // content is valid, so only the link itself refuses it.
    let dir = crate::test_support::test_tmp_fixture_dir("freshcrab-symlink-work").unwrap();
    let outside = crate::test_support::test_tmp_fixture_dir("freshcrab-symlink-outside").unwrap();
    std::fs::write(
        outside.join("completion.json"),
        r#"{"run_id": "run-1", "package": "foo", "steps": {"branch": true, "bump": true, "obs_build": true, "rpmcrab": true, "adversarial_audit": true}, "gate_stamp_tree": "tree-abc", "branch_project": "home:user:branches:foo", "started_at": 1000, "finished_at": 2000, "log_tail": []}"#,
    )
    .unwrap();
    std::os::unix::fs::symlink(outside.join("completion.json"), dir.join("completion.json"))
        .unwrap();
    let err = CompletionFile::read_from(&dir).unwrap_err();
    assert!(
        err.contains("not a regular file"),
        "unexpected error: {err}"
    );
    let _ = std::fs::remove_dir_all(&dir);
    let _ = std::fs::remove_dir_all(&outside);
}

#[test]
fn completion_validate_for_rejects_oversized_tail() {
    // Medium 2, the tail half: 100 lines fit the line cap,
    // but their bytes exceed the tail cap.
    let mut completion = valid_completion();
    completion.log_tail = (0..100).map(|_| "x".repeat(6000)).collect();
    let spawn = SpawnRecord::new("run-1", "cid", "freshcrab-worker-run-1", "/tmp/run-1");
    let entry = test_entry("foo");
    let err = completion.validate_for(&spawn, &entry).unwrap_err();
    assert!(err.contains("bytes, over the"), "unexpected error: {err}");
}

#[test]
fn completion_file_rejects_unknown_nested_fields() {
    // Low 2: deny_unknown_fields is top-level only unless the
    // nested structs carry it too — a typo in steps, the
    // filing, or the verdict must fail the read.
    let steps_typo = r#"{
        "run_id": "run-1", "package": "foo",
        "steps": {"branch": true, "bump": true, "obs_build": true, "rpmcrab": true, "adversarial_audit": true, "branchh": true},
        "gate_stamp_tree": "tree-abc", "branch_project": "home:user:branches:foo",
        "pending_filing": null, "verdict": null,
        "tokens_input": null, "tokens_cache_read": null, "tokens_cache_write": null, "tokens_out": null,
        "started_at": 1000, "finished_at": 2000, "model": null,
        "log_tail": []
    }"#;
    let parsed: Result<CompletionFile, _> = serde_json::from_str(steps_typo);
    assert!(
        parsed.is_err(),
        "typo in steps must fail the read: {parsed:?}"
    );
    let filing_typo = r#"{
        "run_id": "run-1", "package": "foo",
        "steps": {"branch": true, "bump": true, "obs_build": true, "rpmcrab": true, "adversarial_audit": true},
        "gate_stamp_tree": "tree-abc", "branch_project": "home:user:branches:foo",
        "pending_filing": {"kind": "submit", "source_project": "home:user:branches:foo", "source_packages": ["foo"], "target_project": "devel:foo", "description": "x", "tree": "tree-abc", "bogus": 1},
        "verdict": null,
        "tokens_input": null, "tokens_cache_read": null, "tokens_cache_write": null, "tokens_out": null,
        "started_at": 1000, "finished_at": 2000, "model": null,
        "log_tail": []
    }"#;
    let parsed: Result<CompletionFile, _> = serde_json::from_str(filing_typo);
    assert!(
        parsed.is_err(),
        "typo in pending_filing must fail the read: {parsed:?}"
    );
    // A NO-GO with one low is valid on its own, so the only
    // failure here is the unknown field in the finding.
    let verdict_typo = r#"{
        "run_id": "run-1", "package": "foo",
        "steps": {"branch": true, "bump": true, "obs_build": true, "rpmcrab": true, "adversarial_audit": true},
        "gate_stamp_tree": "tree-abc", "branch_project": "home:user:branches:foo",
        "pending_filing": null,
        "verdict": {"verdict": "NoGo", "findings": [{"file": "foo.spec", "line": 1, "evidence": "x", "grade": "Low", "fil": "typo"}], "tree": "tree-abc", "grader": "ocr", "model": null, "at": "2026-12-12T00:00:00Z"},
        "tokens_input": null, "tokens_cache_read": null, "tokens_cache_write": null, "tokens_out": null,
        "started_at": 1000, "finished_at": 2000, "model": null,
        "log_tail": []
    }"#;
    let parsed: Result<CompletionFile, _> = serde_json::from_str(verdict_typo);
    assert!(
        parsed.is_err(),
        "typo in verdict findings must fail the read: {parsed:?}"
    );
    // The verdict object itself: an unknown field directly on
    // it must fail the read too, or a future removal of
    // OcrVerdictShape's deny_unknown_fields goes unnoticed.
    let verdict_object_typo = r#"{
        "run_id": "run-1", "package": "foo",
        "steps": {"branch": true, "bump": true, "obs_build": true, "rpmcrab": true, "adversarial_audit": true},
        "gate_stamp_tree": "tree-abc", "branch_project": "home:user:branches:foo",
        "pending_filing": null,
        "verdict": {"verdict": "Go", "findings": [], "tree": "tree-abc", "grader": "ocr", "model": null, "at": "2026-12-12T00:00:00Z", "bogus": 1},
        "tokens_input": null, "tokens_cache_read": null, "tokens_cache_write": null, "tokens_out": null,
        "started_at": 1000, "finished_at": 2000, "model": null,
        "log_tail": []
    }"#;
    let parsed: Result<CompletionFile, _> = serde_json::from_str(verdict_object_typo);
    assert!(
        parsed.is_err(),
        "typo on the verdict object must fail the read: {parsed:?}"
    );
}

#[test]
fn parse_inspect_format_reads_states() {
    assert_eq!(
        parse_inspect_format("true 0").unwrap(),
        ContainerState::Running
    );
    assert_eq!(
        parse_inspect_format("false 1").unwrap(),
        ContainerState::Exited { exit_code: 1 }
    );
    assert_eq!(
        parse_inspect_format(
            "false 0
"
        )
        .unwrap(),
        ContainerState::Exited { exit_code: 0 }
    );
    assert!(parse_inspect_format("maybe 0").is_err());
    assert!(parse_inspect_format("true nope").is_err());
    assert!(parse_inspect_format("").is_err());
    // Trailing tokens fail the parse instead of being ignored.
    assert!(parse_inspect_format("true 0 extra").is_err());
    assert!(parse_inspect_format("false 1 trailing").is_err());
    // Trailing whitespace is not a token.
    assert_eq!(
        parse_inspect_format("true 0  ").unwrap(),
        ContainerState::Running
    );
    // Identity beside state: the id distinguishes a
    // pre-existing container from a same-named successor.
    assert_eq!(
        parse_inspect_identity_format("abc123 true 0").unwrap(),
        ContainerIdentity {
            id: "abc123".to_string(),
            state: ContainerState::Running,
        }
    );
    assert_eq!(
        parse_inspect_identity_format("abc123 false 3")
            .unwrap()
            .state,
        ContainerState::Exited { exit_code: 3 }
    );
    assert!(parse_inspect_identity_format("abc123").is_err());
    assert!(parse_inspect_identity_format("abc123 true").is_err());
    assert!(parse_inspect_identity_format("abc123 true 0 extra").is_err());
    assert!(parse_inspect_identity_format("").is_err());
}

#[test]
fn podman_inspector_missing_container_is_gone() {
    let inspector = PodmanInspector;
    match inspector.inspect("freshcrab-leaf7-no-such-container") {
        Ok(state) => assert_eq!(state, ContainerState::Gone),
        // No podman binary on this host (macOS CI runners): the
        // spawn itself fails, and the collector already treats
        // that as "leave parked" — never a wrong state.
        Err(e) => assert!(
            e.contains("failed to start"),
            "unexpected inspect error without podman: {e}"
        ),
    }
}

#[test]
fn scrub_child_env_clears_and_sets_only_the_explicit_vars() {
    // Runtime/config locations and proxy variables ride;
    // credentials and repository redirection do not.
    let daemon_env = |name: &str| match name {
        "PATH" => Some(std::ffi::OsString::from("/usr/bin")),
        "HOME"
        | "XDG_RUNTIME_DIR"
        | "XDG_CONFIG_HOME"
        | "XDG_DATA_HOME"
        | "HTTPS_PROXY"
        | "no_proxy"
        | "REGISTRY_AUTH_FILE"
        | "DOCKER_CONFIG"
        | "DBUS_SESSION_BUS_ADDRESS" => Some(std::ffi::OsString::from(format!("value-of-{name}"))),
        _ => None,
    };
    let mut command = std::process::Command::new("podman");
    command.env("OBS_PASSWORD", crate::test_support::fake_password());
    scrub_child_env_from(&mut command, &daemon_env);
    let envs: Vec<(String, Option<String>)> = command
        .get_envs()
        .map(|(name, value)| {
            (
                name.to_string_lossy().into_owned(),
                value.map(|v| v.to_string_lossy().into_owned()),
            )
        })
        .collect();
    assert!(
        envs.iter().all(|(name, _)| name != "OBS_PASSWORD"),
        "inherited/explicit secret scrubbed: {envs:?}"
    );
    assert!(
        envs.iter()
            .any(|(name, value)| name == "PATH" && value.is_some()),
        "PATH set explicitly: {envs:?}"
    );
    for kept in [
        "PATH",
        "HOME",
        "XDG_RUNTIME_DIR",
        "XDG_CONFIG_HOME",
        "XDG_DATA_HOME",
        "HTTPS_PROXY",
        "no_proxy",
        "REGISTRY_AUTH_FILE",
        "DOCKER_CONFIG",
        "DBUS_SESSION_BUS_ADDRESS",
    ] {
        assert!(
            envs.iter()
                .any(|(name, value)| name == kept && value.is_some()),
            "{kept} rides: {envs:?}"
        );
    }
    assert!(
        envs.iter()
            .all(|(name, _)| name == "PATH" || CHILD_ENV_KEEP.contains(&name.as_str())),
        "only the explicit vars ride: {envs:?}"
    );
}

#[test]
fn podman_command_keeps_config_selectors_git_scrub_drops() {
    // The podman configuration selectors ride into podman
    // commands (a custom storage root stays visible to
    // inspect/kill, a remote connection keeps its SSH
    // agent) and nowhere else: the generic child scrub
    // git uses drops them.
    let daemon_env = |name: &str| match name {
        "PATH" | "HOME" => Some(std::ffi::OsString::from(format!("value-of-{name}"))),
        "CONTAINERS_CONF"
        | "CONTAINERS_CONF_OVERRIDE"
        | "CONTAINERS_STORAGE_CONF"
        | "CONTAINERS_REGISTRIES_CONF"
        | "CONTAINERS_POLICY_JSON"
        | "PODMAN_CONNECTIONS_CONF"
        | "CONTAINER_CONNECTION"
        | "CONTAINER_HOST"
        | "CONTAINER_SSHKEY"
        | "SSH_AUTH_SOCK"
        | "STORAGE_DRIVER"
        | "STORAGE_OPTS"
        | "TMPDIR"
        | "SSL_CERT_FILE"
        | "SSL_CERT_DIR" => Some(std::ffi::OsString::from(format!("value-of-{name}"))),
        _ => None,
    };
    let env_names = |command: &std::process::Command| -> Vec<String> {
        command
            .get_envs()
            .filter(|(_, value)| value.is_some())
            .map(|(name, _)| name.to_string_lossy().into_owned())
            .collect()
    };
    let podman_env = env_names(&podman_command_from(&daemon_env));
    // The expected allowlist, spelled out: iterating
    // PODMAN_ENV_KEEP here would keep the test green when a
    // selector is dropped or renamed.
    for selector in [
        "CONTAINERS_CONF",
        "CONTAINERS_CONF_OVERRIDE",
        "CONTAINERS_STORAGE_CONF",
        "CONTAINERS_REGISTRIES_CONF",
        "CONTAINERS_POLICY_JSON",
        "PODMAN_CONNECTIONS_CONF",
        "CONTAINER_CONNECTION",
        "CONTAINER_HOST",
        "CONTAINER_SSHKEY",
        "SSH_AUTH_SOCK",
        "STORAGE_DRIVER",
        "STORAGE_OPTS",
        "TMPDIR",
        // Go's system cert pool honours these overrides: a
        // registry trusted only through a custom CA bundle
        // must keep working in the podman client.
        "SSL_CERT_FILE",
        "SSL_CERT_DIR",
    ] {
        assert!(
            podman_env.iter().any(|name| name == selector),
            "{selector} rides into podman: {podman_env:?}"
        );
    }
    let mut git = std::process::Command::new("git");
    scrub_child_env_from(&mut git, &daemon_env);
    let git_env = env_names(&git);
    for selector in [
        "CONTAINERS_CONF",
        "CONTAINERS_CONF_OVERRIDE",
        "CONTAINERS_STORAGE_CONF",
        "CONTAINERS_REGISTRIES_CONF",
        "CONTAINERS_POLICY_JSON",
        "PODMAN_CONNECTIONS_CONF",
        "CONTAINER_CONNECTION",
        "CONTAINER_HOST",
        "CONTAINER_SSHKEY",
        "SSH_AUTH_SOCK",
        "STORAGE_DRIVER",
        "STORAGE_OPTS",
        "TMPDIR",
        "SSL_CERT_FILE",
        "SSL_CERT_DIR",
    ] {
        assert!(
            git_env.iter().all(|name| name != selector),
            "{selector} stays out of git children: {git_env:?}"
        );
    }
}

#[test]
fn reports_missing_container_matches_podman_phrases_only() {
    assert!(reports_missing_container("Error: no such container"));
    assert!(reports_missing_container(
        "Error: no such object: \"freshcrab-nonexistent-xyz\""
    ));
    // A storage/config failure is not a missing container:
    // it must surface as an error so the caller defers.
    assert!(!reports_missing_container(
        "Error: no such file or directory: /run/containers/storage"
    ));
    assert!(!reports_missing_container(
        "Error: unable to connect to Podman socket"
    ));
    // The kill-error shape carries the phrase inside a
    // longer message: the kill sites read the same predicate.
    assert!(reports_missing_container(
        "podman kill failed (exit status: 125): no such container"
    ));
    assert!(!reports_missing_container(
        "podman kill failed (exit status: 125): no such file or directory"
    ));
}

fn valid_completion() -> CompletionFile {
    CompletionFile {
        run_id: "run-1".to_string(),
        package: "foo".to_string(),
        steps: CompletedSteps::all(),
        gate_stamp_tree: "tree-abc".to_string(),
        identity: Default::default(),
        branch_project: "home:user:branches:foo".to_string(),
        pending_filing: None,
        verdict: None,
        tokens_input: None,
        tokens_cache_read: None,
        tokens_cache_write: None,
        tokens_out: None,
        started_at: 1000,
        finished_at: 2000,
        model: None,
        rpmcrab_metrics: None,
        rpmcrab_tool: None,
        log_tail: vec![],
    }
}

fn test_entry(package: &str) -> QueueEntry {
    QueueEntry::new(
        package,
        "1.0",
        "2.0",
        "test",
        &Target::Factory,
        UpdateKind::Routine,
    )
}

#[test]
fn stop_spawn_missing_container_is_silent() {
    // A kill failure naming a missing container is already
    // gone, so stop_spawn logs nothing. The kill must still
    // be attempted: the companion test runs in a child
    // process and asserts its stderr carries no
    // stop-failure line.
    let dir = crate::test_support::test_tempdir().unwrap();
    let agent = opencode_agent(dir.path());
    let (spawner, killed) =
        KillFailingSpawner::new("podman kill failed (exit status: 125): no such container");
    let executor = test_executor(Some(agent), Box::new(spawner));
    assert!(
        executor.stop_spawn(&SpawnRecord::new(
            "run-1",
            "cid-1",
            "freshcrab-worker-run-1",
            "/srv/runs/run-1",
        )),
        "a missing container is confirmed gone"
    );
    assert_eq!(
        *killed.borrow(),
        vec!["freshcrab-worker-run-1".to_string(), "cid-1".to_string()]
    );
}

#[test]
fn stop_spawn_missing_container_logs_nothing() {
    // The visibility half, pinned on the bytes: there is no
    // in-process stderr capture in std, so run the silence test
    // above in a child process - the test binary itself - and
    // assert its stderr carries no stop-failure line. The child
    // runs exactly one test (--exact, qualified name) with
    // output uncaptured, so a log line would reach its stderr.
    // run_child_test asserts the child ran exactly one test,
    // so a filter miss cannot pass vacuously.
    let out = crate::test_support::run_child_test(
        "live_executor::tests::stop_spawn_missing_container_is_silent",
    );
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert!(
        !stderr.contains("failed to stop orphan worker container"),
        "stderr was: {stderr}"
    );
}

#[test]
fn stop_spawn_other_kill_failure_is_logged() {
    // A kill failure that does not name a missing container
    // is surfaced, not swallowed. The visibility half runs
    // this test in a child process and asserts its stderr
    // carries the stop-failure line.
    let dir = crate::test_support::test_tempdir().unwrap();
    let agent = opencode_agent(dir.path());
    let (spawner, killed) =
        KillFailingSpawner::new("podman kill failed (exit status: 125): permission denied");
    let executor = test_executor(Some(agent), Box::new(spawner));
    assert!(
        !executor.stop_spawn(&SpawnRecord::new(
            "run-1",
            "cid-1",
            "freshcrab-worker-run-1",
            "/srv/runs/run-1",
        )),
        "an unconfirmed kill must signal failure so callers keep the record"
    );
    assert_eq!(
        *killed.borrow(),
        vec!["freshcrab-worker-run-1".to_string(), "cid-1".to_string()]
    );
}

#[test]
fn stop_spawn_other_kill_failure_reaches_stderr() {
    // The visibility half, pinned on the bytes: there is no
    // in-process stderr capture in std, so run the log test
    // above in a child process - the test binary itself - and
    // assert its stderr carries the stop-failure line. The child
    // runs exactly one test (--exact, qualified name) with
    // output uncaptured, so the line reaches its stderr.
    let out = crate::test_support::run_child_test(
        "live_executor::tests::stop_spawn_other_kill_failure_is_logged",
    );
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert!(
        stderr.contains("failed to stop orphan worker container cid-1 for run run-1"),
        "stderr was: {stderr}"
    );
    assert!(stderr.contains("permission denied"), "stderr was: {stderr}");
}

#[test]
fn bounded_output_kills_a_wedged_child_and_detaches_a_held_pipe() {
    let mut command = std::process::Command::new("sleep");
    command.arg("30");
    let started = std::time::Instant::now();
    let err = run_bounded_output(
        &mut command,
        std::time::Duration::from_millis(200),
        "test op",
    )
    .unwrap_err();
    assert!(err.started);
    assert!(
        started.elapsed() < std::time::Duration::from_secs(5),
        "{:?}",
        started.elapsed()
    );
    // Child exits but a grandchild holds stdout: the reader
    // grace bounds the return instead of the pipe lifetime.
    let mut command = std::process::Command::new("python3");
    command.args([
        "-c",
        "import subprocess; subprocess.Popen(['sleep', '30']); print('done', flush=True)",
    ]);
    let started = std::time::Instant::now();
    let output =
        run_bounded_output(&mut command, std::time::Duration::from_secs(10), "test op").unwrap();
    assert!(output.status.success());
    assert!(
        started.elapsed() < std::time::Duration::from_secs(5),
        "{:?}",
        started.elapsed()
    );
    // A flooding child is capped, not buffered whole:
    // 3 MiB of stdout keeps the 1 MiB head and drains.
    let mut command = std::process::Command::new("head");
    command.args(["-c", "3145728", "/dev/zero"]);
    let output =
        run_bounded_output(&mut command, std::time::Duration::from_secs(10), "test op").unwrap();
    assert!(output.status.success());
    assert_eq!(output.stdout.len(), MAX_BOUNDED_OUTPUT_BYTES);
}

#[test]
fn bounded_output_capture_failure_is_an_error_not_empty_output() {
    // A grandchild that left the process group and holds
    // stdout past both reader graces: the capture is
    // incomplete, so the operation errors instead of
    // reporting success with empty bytes in place of the
    // partial capture.
    let mut command = std::process::Command::new("python3");
    command.args([
        "-c",
        "import subprocess; subprocess.Popen(['python3', '-c', 'import os,time; os.setsid(); time.sleep(3)']); print('done', flush=True)",
    ]);
    let err = run_bounded_output(&mut command, std::time::Duration::from_secs(10), "test op")
        .unwrap_err();
    assert!(err.started);
    assert!(
        err.message.contains("capture"),
        "unexpected error: {}",
        err.message
    );
}

#[test]
fn read_capped_propagates_read_errors_instead_of_partial_capture() {
    // A read failing after partial bytes — in the kept
    // head or in the drained tail — is an error, never a
    // successful partial capture.
    struct FailAfter {
        bytes: std::io::Cursor<Vec<u8>>,
        fail_at: u64,
        read: u64,
    }
    impl std::io::Read for FailAfter {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            if self.read >= self.fail_at {
                return Err(std::io::Error::other("pipe read exploded"));
            }
            let limit = ((self.fail_at - self.read) as usize).min(buf.len());
            let count = self.bytes.read(&mut buf[..limit])?;
            self.read += count as u64;
            Ok(count)
        }
    }
    let mut head_failure = FailAfter {
        bytes: std::io::Cursor::new(b"partial-container-id".to_vec()),
        fail_at: 7,
        read: 0,
    };
    assert!(read_capped(&mut head_failure, 1024).is_err());
    let mut drain_failure = FailAfter {
        bytes: std::io::Cursor::new(vec![b'x'; 4096]),
        fail_at: 2048,
        read: 0,
    };
    assert!(read_capped(&mut drain_failure, 1024).is_err());
    let mut whole = std::io::Cursor::new(vec![b'x'; 4096]);
    assert_eq!(read_capped(&mut whole, 1024).unwrap().len(), 1024);
}

#[test]
fn bounded_output_reclaims_reader_slot_from_a_pipe_holding_grandchild() {
    // A grandchild holding stdout past the reader grace
    // must not leak its reader slot for the pipe's whole
    // lifetime: repeated wedges would exhaust the global
    // reader budget and refuse every later operation.
    let baseline = PIPE_READER_THREADS.load(std::sync::atomic::Ordering::SeqCst);
    let mut command = std::process::Command::new("python3");
    command.args([
        "-c",
        "import subprocess; subprocess.Popen(['sleep', '10']); print('done', flush=True)",
    ]);
    let output =
        run_bounded_output(&mut command, std::time::Duration::from_secs(10), "test op").unwrap();
    assert!(output.status.success());
    assert_eq!(String::from_utf8_lossy(&output.stdout).trim(), "done");
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    while PIPE_READER_THREADS.load(std::sync::atomic::Ordering::SeqCst) > baseline
        && std::time::Instant::now() < deadline
    {
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    assert!(
        PIPE_READER_THREADS.load(std::sync::atomic::Ordering::SeqCst) <= baseline,
        "detached pipe reader slot never reclaimed"
    );
}
