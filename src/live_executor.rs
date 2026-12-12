//! The opencode live executor (live executor, leaf 5).
//!
//! The daemon-side half of the live executor: renders the brief +
//! context into the per-run workdir, spawns the detached worker
//! container, writes the spawn record (via the `Started`
//! return), and returns [`Execution::Started`]. Dry-run logs
//! `Planned`; live without agent config refuses, like
//! [`DryRunExecutor`] does today. The collect step (leaf 7)
//! finishes the parked entry; the dispatcher swap (leaf 10)
//! constructs this executor when agent config is present.
//!
//! The agent runs as `opencode run` inside the worker container,
//! reading the brief the spawner rendered. Secrets never land in
//! the image, the command line, or a file the agent reads: the
//! spawner passes credential env var *names* through (`podman
//! run -e NAME`), and podman reads the values from the daemon's
//! own environment at spawn time — a name absent from the daemon
//! env is skipped, never passed empty.

use crate::atomic::atomic_write;
use crate::config::AgentSettings;
use crate::dry_run::DryRun;
use crate::handover::new_run_id_with_prefix;
use crate::obs_gateway::ObsGateway;
use crate::queue::{HandoffDecision, HandoffProgress, HandoffRecord, SpawnRecord};
use crate::worker::{Execution, UpdateExecutor, UpdatePlan};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

/// The repo brief, baked in: the daemon needs no repo checkout at
/// runtime to hand an item over (same shape as the handover
/// file's brief).
const WORKER_BRIEF_MD: &str = include_str!("../worker/brief.md");

/// The mount point of the per-run workdir inside the worker
/// container: the brief, the context file, and the completion
/// file all live here, on both sides of the mount.
pub const WORK_MOUNT: &str = "/work";

/// The brief file name inside the per-run workdir.
pub const BRIEF_FILE: &str = "brief.md";
/// The context file name inside the per-run workdir.
pub const CONTEXT_FILE: &str = "context.json";
/// The completion file name inside the per-run workdir.
pub const COMPLETION_FILE: &str = "completion.json";
/// The verdict file name inside the per-run workdir.
pub const VERDICT_FILE: &str = "verdict.json";
/// The agent log file name inside the per-run workdir.
pub const LOG_FILE: &str = "agent-log.txt";

/// The context file the spawner writes beside the brief: the
/// plan the agent executes, the run's paths, and the backstop.
/// The handoff fields carry the re-spawn context when the item
/// is re-dispatched after a `Stuck` handoff; the executor's
/// `execute` receives no handoff, so it writes them null — the
/// re-spawn path (collect/re-dispatch) fills them, not the
/// spawn. Field names are the schema; a missing or mistyped
/// field fails the collect reader fail-closed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkerContext {
    pub run_id: String,
    pub package: String,
    pub instance: String,
    pub plan: UpdatePlan,
    #[serde(default)]
    pub handoff: Option<HandoffRecord>,
    #[serde(default)]
    pub handoff_decision: Option<HandoffDecision>,
    pub workdir: String,
    pub completion_path: String,
    pub verdict_path: String,
    pub log_path: String,
    pub max_run_secs: u64,
}

/// Render the opencode brief from the repo brief: the same steps,
/// verbatim — the container tools section already describes the
/// runtime the agent runs in — plus an assignment block naming
/// the concrete item, up front. No section is replaced (unlike
/// the Muse render): the opencode worker runs the brief as
/// written.
pub fn render_opencode_brief(brief_md: &str, plan: &UpdatePlan, run_id: &str) -> String {
    let assignment = format!(
        "## Assignment\n\n- Package: {} (instance {})\n- Factory version: {} -> upstream {}\n- Devel project: {}\n- Branch project: {}\n- Target: {}\n- Run id: {}\n\n",
        plan.package,
        plan.instance,
        plan.factory_version,
        plan.upstream_version,
        plan.devel_project.as_deref().unwrap_or("<unresolved>"),
        plan.branch_project.as_deref().unwrap_or("<unresolved>"),
        plan.target,
        run_id,
    );
    format!("{assignment}{brief_md}")
}

/// The credential env vars the spawner passes through to the
/// worker container, when present in the daemon's environment
/// (runbook "Credentials"): the OBS pair the daemon reads
/// (`OSC_*`) and the geectl pair the worker's geectl reads
/// (`GEECTL_OBS_*`), plus the forge tokens the worker's
/// collectors use. `_FILE` variants are host paths, meaningless
/// inside the container, so they are never passed.
const CREDENTIAL_ENV: &[&str] = &[
    "OSC_USERNAME",
    "OSC_PASSWORD",
    "GEECTL_OBS_USERNAME",
    "GEECTL_OBS_PASSWORD",
    "GITHUB_TOKEN",
    "GITLAB_TOKEN",
];

/// The provider credential's env name for a model, on opencode's
/// `<PROVIDER>_API_KEY` convention: the provider is the part
/// before the `/` in the `provider/model` form. `None` when the
/// model names no provider — the spawn then carries no provider
/// key and the agent fails loudly at its first LLM call, instead
/// of running on a guessed credential. A provider whose key name
/// breaks the convention carries the key under the derived name
/// in the deployment environment.
pub fn provider_api_key_env(model: &str) -> Option<String> {
    let provider = model.split('/').next()?;
    if provider.is_empty() {
        return None;
    }
    let upper: String = provider
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_uppercase()
            } else {
                '_'
            }
        })
        .collect();
    if upper.trim_matches('_').is_empty() {
        return None;
    }
    Some(format!("{upper}_API_KEY"))
}

/// Every credential env name the spawner passes through for a
/// model: the fixed list plus the provider key. Names, never
/// values — the spawner hands podman `-e NAME` and podman reads
/// the value from the daemon's environment at spawn time.
pub fn credential_env_names(model: &str) -> Vec<String> {
    let mut names: Vec<String> = CREDENTIAL_ENV.iter().map(|n| n.to_string()).collect();
    if let Some(provider_key) = provider_api_key_env(model) {
        if !names.contains(&provider_key) {
            names.push(provider_key);
        }
    }
    names
}

/// One detached worker container: everything the spawner needs
/// to build the `podman run` invocation. The command is the
/// agent invocation *inside* the container; the image, name,
/// mount, and env passthrough are the container's own shape.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContainerSpec {
    /// The worker container image (`agent.container_image`).
    pub image: String,
    /// The container name (`freshcrab-worker-<run_id>`).
    pub container_name: String,
    /// The per-run workdir on the host, mounted read-write at
    /// [`WORK_MOUNT`] inside the container.
    pub workdir_host: PathBuf,
    /// Credential env var names to pass through (`-e NAME`),
    /// never values.
    pub env_passthrough: Vec<String>,
    /// The agent command inside the container.
    pub command: Vec<String>,
}

/// The container spawn seam: the production spawner shells out
/// to podman; tests substitute a fake that records the spec and
/// returns a canned container id, so no unit test needs podman.
pub trait ContainerSpawner {
    /// Spawn the container detached and return its id. Err when
    /// the container cannot be started (with the reason) — the
    /// caller escalates the item, never the run.
    fn spawn_detached(&self, spec: &ContainerSpec) -> Result<String, String>;
}

/// The `podman run` argv for a spec, as a pure function so the
/// shape is pinned by a unit test: detached, removed on exit,
/// named, one read-write workdir mount, env passthrough by name
/// only, then the image and the agent command.
pub fn podman_run_argv(spec: &ContainerSpec) -> Vec<String> {
    let mut argv = vec![
        "run".to_string(),
        "-d".to_string(),
        "--rm".to_string(),
        "--name".to_string(),
        spec.container_name.clone(),
        "-v".to_string(),
        format!("{}:{WORK_MOUNT}:rw", spec.workdir_host.display()),
    ];
    for name in &spec.env_passthrough {
        argv.push("-e".to_string());
        argv.push(name.clone());
    }
    argv.push(spec.image.clone());
    argv.extend(spec.command.iter().cloned());
    argv
}

/// The production spawner: `podman run` from [`podman_run_argv`].
/// A detached run prints the container id on stdout; a failure
/// surfaces podman's stderr, never the env values (the argv
/// carries names only).
pub struct PodmanSpawner;

impl ContainerSpawner for PodmanSpawner {
    fn spawn_detached(&self, spec: &ContainerSpec) -> Result<String, String> {
        let output = std::process::Command::new("podman")
            .args(podman_run_argv(spec))
            .output()
            .map_err(|e| format!("cannot run podman (failed to start: {e})"))?;
        if !output.status.success() {
            return Err(format!(
                "podman run failed ({}): {}",
                output.status,
                String::from_utf8_lossy(&output.stderr).trim()
            ));
        }
        let id = String::from_utf8_lossy(&output.stdout).trim().to_string();
        if id.is_empty() {
            return Err("podman run printed no container id".to_string());
        }
        Ok(id)
    }
}

/// The opencode live executor (live executor, leaf 5): renders
/// the brief + context into the per-run workdir, spawns the
/// detached worker container, and returns `Started`; dry-run
/// logs `Planned`; live without agent config refuses.
pub struct LiveExecutor {
    /// The `agent:` section, when configured. `None` means the
    /// live executor is not configured and live mode refuses.
    agent: Option<AgentSettings>,
    /// The container spawn seam (podman in production, a fake in
    /// tests).
    spawner: Box<dyn ContainerSpawner>,
}

impl LiveExecutor {
    pub fn new(agent: Option<AgentSettings>, spawner: Box<dyn ContainerSpawner>) -> Self {
        Self { agent, spawner }
    }

    /// A production executor: the real podman spawner.
    pub fn with_podman(agent: Option<AgentSettings>) -> Self {
        Self::new(agent, Box::new(PodmanSpawner))
    }

    /// The agent invocation inside the worker container: the
    /// configured command (`opencode` by default),
    /// non-interactive, the brief mounted at [`WORK_MOUNT`], the
    /// run as the session, `--auto` (permission auto-approve —
    /// the container is already sandboxed by podman, no new
    /// privileges). No `--agent` flag: no `agent:` key names the
    /// opencode agent, so the default agent runs (design §3
    /// names one, but the config has no field for it).
    fn agent_command(agent: &AgentSettings, run_id: &str) -> Vec<String> {
        vec![
            agent.command.clone(),
            "run".to_string(),
            "--model".to_string(),
            agent.model.clone(),
            "--format".to_string(),
            "json".to_string(),
            "--archived".to_string(),
            "--session".to_string(),
            run_id.to_string(),
            "--file".to_string(),
            format!("{WORK_MOUNT}/{BRIEF_FILE}"),
            "Execute the update described in the attached brief, then write the completion file as specified.".to_string(),
            "--auto".to_string(),
        ]
    }

    /// The container spec for a run: the configured image, a
    /// `freshcrab-worker-<run_id>` name, the per-run workdir
    /// mounted read-write, the credential env names present in
    /// the daemon's environment, and the agent command.
    fn build_spec(&self, agent: &AgentSettings, run_id: &str, workdir: &Path) -> ContainerSpec {
        let env_passthrough: Vec<String> = credential_env_names(&agent.model)
            .into_iter()
            .filter(|name| std::env::var_os(name).is_some())
            .collect();
        ContainerSpec {
            image: agent.container_image.clone(),
            container_name: format!("freshcrab-worker-{run_id}"),
            workdir_host: workdir.to_path_buf(),
            env_passthrough,
            command: Self::agent_command(agent, run_id),
        }
    }
}

impl UpdateExecutor for LiveExecutor {
    fn execute(
        &self,
        plan: &UpdatePlan,
        gateway: &dyn ObsGateway,
        dry_run: &DryRun,
        report: &mut dyn FnMut(&str, HandoffProgress) -> Result<(), String>,
    ) -> Result<Execution, String> {
        // The opencode spawn needs no OBS reads: the plan already
        // carries the versions, the target, and the branch project.
        let _ = gateway;
        if !dry_run.live() {
            dry_run.note(&format!(
                "would spawn the worker container for {} {} -> {} (run workdir under {})",
                plan.package,
                plan.factory_version,
                plan.upstream_version,
                self.agent
                    .as_ref()
                    .map(|a| a.workdir_root.as_str())
                    .unwrap_or("<unconfigured>")
            ));
            report(
                "spawn",
                HandoffProgress {
                    branch_project: plan.branch_project.clone(),
                    ..HandoffProgress::default()
                },
            )?;
            return Ok(Execution::Planned);
        }
        let Some(agent) = &self.agent else {
            return Err(
                "live opencode executor is not configured yet (no agent: section); \
                 refusing to spawn a worker container for an unexecuted plan"
                    .to_string(),
            );
        };
        let run_id = new_run_id_with_prefix("opencode");
        // Report before writing: a failed report fails the
        // execution, and no brief, context, or container must
        // outlive an entry the daemon no longer believes is held
        // — files written first would sit with no entry behind
        // them and the container would work for nothing.
        report(
            "spawn",
            HandoffProgress {
                branch_project: plan.branch_project.clone(),
                ..HandoffProgress::default()
            },
        )?;
        let workdir = Path::new(&agent.workdir_root).join(&run_id);
        std::fs::create_dir_all(&workdir)
            .map_err(|e| format!("cannot create run workdir {}: {e}", workdir.display()))?;
        let brief_text = render_opencode_brief(WORKER_BRIEF_MD, plan, &run_id);
        atomic_write(&workdir.join(BRIEF_FILE), &brief_text)?;
        let context = WorkerContext {
            run_id: run_id.clone(),
            package: plan.package.clone(),
            instance: plan.instance.clone(),
            plan: plan.clone(),
            handoff: None,
            handoff_decision: None,
            workdir: workdir.to_string_lossy().into_owned(),
            completion_path: workdir.join(COMPLETION_FILE).to_string_lossy().into_owned(),
            verdict_path: workdir.join(VERDICT_FILE).to_string_lossy().into_owned(),
            log_path: workdir.join(LOG_FILE).to_string_lossy().into_owned(),
            max_run_secs: agent.max_run_secs,
        };
        let text = serde_json::to_string_pretty(&context)
            .map_err(|e| format!("cannot serialize worker context for {run_id}: {e}"))?;
        atomic_write(&workdir.join(CONTEXT_FILE), &text)?;
        let spec = self.build_spec(agent, &run_id, &workdir);
        let container_id = self.spawner.spawn_detached(&spec)?;
        Ok(Execution::Started {
            spawn: SpawnRecord::new(
                &run_id,
                &container_id,
                &spec.container_name,
                &workdir.to_string_lossy(),
            ),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::AgentBackend;
    use crate::queue::UpdateKind;
    use crate::target::Target;
    use crate::test_support::FakeObsGateway;
    use std::cell::RefCell;
    use std::rc::Rc;

    fn opencode_agent(workdir_root: &Path) -> AgentSettings {
        AgentSettings {
            command: "opencode".to_string(),
            model: "anthropic/claude-opus-4-1".to_string(),
            container_image: "localhost/freshcrab-worker:latest".to_string(),
            workdir_root: workdir_root.to_string_lossy().into_owned(),
            max_run_secs: 6 * 60 * 60,
            backend: AgentBackend::Opencode,
        }
    }

    fn factory_plan() -> UpdatePlan {
        UpdatePlan {
            package: "foo".to_string(),
            instance: "default".to_string(),
            factory_version: "1.9".to_string(),
            upstream_version: "2.0".to_string(),
            source: "repology".to_string(),
            devel_project: Some("devel:languages:python".to_string()),
            devel_package: Some("foo".to_string()),
            branch_project: Some("home:scarabeus_iv".to_string()),
            kind: UpdateKind::Routine,
            target: Target::Factory,
            changes_entry: "- Update to version 2.0.".to_string(),
            description: "Update foo to 2.0.".to_string(),
            cves: Vec::new(),
            cve_regression_test: None,
        }
    }

    /// A fake spawner: records the spec and returns a canned id.
    struct FakeSpawner {
        spawned: Rc<RefCell<Vec<ContainerSpec>>>,
        id: String,
    }

    impl FakeSpawner {
        fn new(id: &str) -> (Self, Rc<RefCell<Vec<ContainerSpec>>>) {
            let spawned = Rc::new(RefCell::new(Vec::new()));
            (
                Self {
                    spawned: spawned.clone(),
                    id: id.to_string(),
                },
                spawned,
            )
        }
    }

    impl ContainerSpawner for FakeSpawner {
        fn spawn_detached(&self, spec: &ContainerSpec) -> Result<String, String> {
            self.spawned.borrow_mut().push(spec.clone());
            Ok(self.id.clone())
        }
    }

    struct FailingSpawner;

    impl ContainerSpawner for FailingSpawner {
        fn spawn_detached(&self, _spec: &ContainerSpec) -> Result<String, String> {
            Err("podman run failed (exit status: 125): no such image".to_string())
        }
    }

    fn assert_uuid_shape(id: &str) {
        let parts: Vec<&str> = id.split('-').collect();
        assert_eq!(
            parts.iter().map(|p| p.len()).collect::<Vec<_>>(),
            vec![8, 4, 4, 4, 12]
        );
        assert!(parts
            .iter()
            .all(|p| p.chars().all(|c| c.is_ascii_hexdigit())));
        assert_eq!(&parts[2][..1], "4");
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
        assert_eq!(provider_api_key_env("/model"), None);
        assert_eq!(provider_api_key_env("!!!/model"), None);
    }

    #[test]
    fn credential_env_names_lists_fixed_plus_provider() {
        let names = credential_env_names("anthropic/claude-opus-4-1");
        assert_eq!(
            names,
            vec![
                "OSC_USERNAME",
                "OSC_PASSWORD",
                "GEECTL_OBS_USERNAME",
                "GEECTL_OBS_PASSWORD",
                "GITHUB_TOKEN",
                "GITLAB_TOKEN",
                "ANTHROPIC_API_KEY",
            ]
            .into_iter()
            .map(|n| n.to_string())
            .collect::<Vec<_>>()
        );
    }

    #[test]
    fn podman_argv_shape() {
        let spec = ContainerSpec {
            image: "localhost/freshcrab-worker:latest".to_string(),
            container_name: "freshcrab-worker-run-1".to_string(),
            workdir_host: PathBuf::from("/srv/freshcrab/runs/run-1"),
            env_passthrough: vec!["OSC_USERNAME".to_string(), "ANTHROPIC_API_KEY".to_string()],
            command: vec![
                "opencode".to_string(),
                "run".to_string(),
                "--model".to_string(),
                "anthropic/claude-opus-4-1".to_string(),
            ],
        };
        assert_eq!(
            podman_run_argv(&spec),
            vec![
                "run",
                "-d",
                "--rm",
                "--name",
                "freshcrab-worker-run-1",
                "-v",
                "/srv/freshcrab/runs/run-1:/work:rw",
                "-e",
                "OSC_USERNAME",
                "-e",
                "ANTHROPIC_API_KEY",
                "localhost/freshcrab-worker:latest",
                "opencode",
                "run",
                "--model",
                "anthropic/claude-opus-4-1",
            ]
            .into_iter()
            .map(|s| s.to_string())
            .collect::<Vec<_>>()
        );
    }

    #[test]
    fn render_keeps_the_brief_verbatim() {
        let brief = render_opencode_brief(WORKER_BRIEF_MD, &factory_plan(), "run-1");
        assert!(brief.contains("## Assignment"));
        assert!(brief.contains("- Package: foo (instance default)"));
        assert!(brief.contains("- Run id: run-1"));
        // The container tools section survives: the opencode
        // worker runs the brief as written.
        assert!(brief.contains("## Tools in the container"));
        assert!(!brief.contains("## Tools via SSH"));
        assert!(brief.contains("1. **Branch from the devel project.**"));
        assert!(brief.contains("7. **Grade the final diff and hand the filing over"));
    }

    #[test]
    fn execute_dry_run_plans_and_writes_nothing() {
        let dir = tempfile::TempDir::new().unwrap();
        let agent = opencode_agent(dir.path());
        let (spawner, spawned) = FakeSpawner::new("fake-id");
        let executor = LiveExecutor::new(Some(agent), Box::new(spawner));
        let plan = factory_plan();
        let gateway = FakeObsGateway::new();
        let dry = DryRun::new(true);
        let execution = executor
            .execute(&plan, &gateway, &dry, &mut |_, _| Ok(()))
            .unwrap();
        assert_eq!(execution, Execution::Planned);
        assert!(spawned.borrow().is_empty());
        assert!(dir.path().read_dir().unwrap().next().is_none());
    }

    #[test]
    fn execute_live_without_agent_refuses() {
        let dir = tempfile::TempDir::new().unwrap();
        let (spawner, spawned) = FakeSpawner::new("fake-id");
        let executor = LiveExecutor::new(None, Box::new(spawner));
        let plan = factory_plan();
        let gateway = FakeObsGateway::new();
        let dry = DryRun::new(false);
        let err = executor
            .execute(&plan, &gateway, &dry, &mut |_, _| Ok(()))
            .unwrap_err();
        assert!(err.contains("not configured"), "{err}");
        assert!(spawned.borrow().is_empty());
        assert!(dir.path().read_dir().unwrap().next().is_none());
    }

    #[test]
    fn execute_live_spawns_and_parks() {
        let dir = tempfile::TempDir::new().unwrap();
        let agent = opencode_agent(dir.path());
        let (spawner, spawned) = FakeSpawner::new("deadbeef-container-id");
        let executor = LiveExecutor::new(Some(agent), Box::new(spawner));
        let plan = factory_plan();
        let gateway = FakeObsGateway::new();
        let dry = DryRun::new(false);
        let execution = executor
            .execute(&plan, &gateway, &dry, &mut |_, _| Ok(()))
            .unwrap();
        let spawn = match execution {
            Execution::Started { spawn } => spawn,
            other => panic!("expected Started, got {other:?}"),
        };
        assert_uuid_shape(&spawn.run_id);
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
        assert_eq!(
            context.completion_path,
            format!("{}/completion.json", context.workdir)
        );
        assert_eq!(
            context.verdict_path,
            format!("{}/verdict.json", context.workdir)
        );
        // The spawner saw exactly one spec, with the image, the
        // mount, and the agent command.
        let specs = spawned.borrow();
        assert_eq!(specs.len(), 1);
        let spec = &specs[0];
        assert_eq!(spec.image, "localhost/freshcrab-worker:latest");
        assert_eq!(spec.container_name, spawn.container_name.unwrap());
        assert_eq!(spec.workdir_host, workdir);
        assert_eq!(
            spec.command,
            vec![
                "opencode",
                "run",
                "--model",
                "anthropic/claude-opus-4-1",
                "--format",
                "json",
                "--archived",
                "--session",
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
        // Env passthrough is a subset of the candidate names:
        // only names present in this process's environment.
        let candidates = credential_env_names("anthropic/claude-opus-4-1");
        assert!(spec.env_passthrough.iter().all(|n| candidates.contains(n)));
    }

    #[test]
    fn execute_live_reports_a_failed_heartbeat() {
        // A report failure fails the execution before any file
        // is written or any container spawned: no brief, no
        // context, no work for an entry the daemon no longer
        // believes is held.
        let dir = tempfile::TempDir::new().unwrap();
        let agent = opencode_agent(dir.path());
        let (spawner, spawned) = FakeSpawner::new("fake-id");
        let executor = LiveExecutor::new(Some(agent), Box::new(spawner));
        let plan = factory_plan();
        let gateway = FakeObsGateway::new();
        let dry = DryRun::new(false);
        let err = executor
            .execute(&plan, &gateway, &dry, &mut |_, _| {
                Err("lock gone".to_string())
            })
            .unwrap_err();
        assert!(err.contains("lock gone"), "{err}");
        assert!(spawned.borrow().is_empty());
        assert!(dir.path().read_dir().unwrap().next().is_none());
    }

    #[test]
    fn execute_live_spawn_failure_errors() {
        let dir = tempfile::TempDir::new().unwrap();
        let agent = opencode_agent(dir.path());
        let executor = LiveExecutor::new(Some(agent), Box::new(FailingSpawner));
        let plan = factory_plan();
        let gateway = FakeObsGateway::new();
        let dry = DryRun::new(false);
        let err = executor
            .execute(&plan, &gateway, &dry, &mut |_, _| Ok(()))
            .unwrap_err();
        assert!(err.contains("no such image"), "{err}");
        // The brief and context stay behind: inert files, the
        // dispatcher escalates the item and a later leaf
        // reclaims the workdir.
        let mut entries: Vec<_> = dir
            .path()
            .read_dir()
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        entries.sort();
        assert_eq!(entries.len(), 1);
        let workdir = dir.path().join(&entries[0]);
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
}
