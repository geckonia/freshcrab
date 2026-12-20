//! The opencode live executor.
//!
//! The daemon-side half of the live executor: renders the brief +
//! context into the per-run workdir, spawns the detached worker
//! container, writes the spawn record (via the `Started`
//! return), and returns [`Execution::Started`]. Dry-run logs
//! `Planned`; live without agent config refuses, like
//! [`DryRunExecutor`] does today. The collect step finishes
//! the parked entry; the dispatcher constructs this executor
//! when agent config is present.
//!
//! The agent runs as `opencode run` inside the worker container,
//! reading the brief the spawner rendered. Secrets never land in
//! the image, the command line, or a file the agent reads: the
//! spawner passes credential env var *names* through (`podman
//! run -e NAME`), and podman reads the values from the daemon's
//! own environment at spawn time — a name absent from the daemon
//! env is skipped, never passed empty.

use crate::api_dto::RpmcrabMetricsDto;
use crate::atomic::atomic_write_private;
use crate::config::{AgentBackend, AgentSettings};
use crate::dry_run::DryRun;
use crate::handover::{new_run_id_with_prefix, strip_handover_variant_appendices};
use crate::obs_gateway::{ObsGateway, ResolvedInstance};
use crate::observer::{TokenSplit, TokenUsage};
use crate::queue::{
    HandoffDecision, HandoffProgress, HandoffRecord, PendingFiling, QueueEntry, SpawnRecord,
};
use crate::worker::{CompletedSteps, Execution, OcrVerdict, UpdateExecutor, UpdatePlan};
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

/// The geectl config path inside the worker container: HOME is
/// [`WORK_MOUNT`] there, and the config file lives under it.
pub const GEECTL_CONFIG_MOUNT: &str = "/work/.config/geectl/config.toml";

/// The directory host-path OBS credential files mount under
/// inside the worker container, one file per variable, named by
/// the lowercased variable name: the SSH key file and the
/// `_FILE` secret files. Outside [`WORK_MOUNT`], so the agent's
/// writable home never holds the credential file.
pub const CREDENTIAL_FILE_MOUNT_DIR: &str = "/run/secrets/freshcrab";

/// The worker container's pids limit: generous for
/// an agent run — cargo-scale process trees stay well under it —
/// bounded against a fork bomb.
pub const CONTAINER_PIDS_LIMIT: u32 = 1024;
/// The worker container's memory limit: generous for
/// an agent run that never compiles a package in-container,
/// bounded against a runaway.
pub const CONTAINER_MEMORY: &str = "8g";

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

/// The largest completion file the daemon reads:
/// a completion is small JSON — a filing, a verdict, and
/// at most 100 log lines — so 1 MiB is generous headroom over a
/// real file and bounds what an agent-written file can make the
/// daemon allocate. A larger file fails the read instead of
/// loading (see `CompletionFile::read_from`).
pub const MAX_COMPLETION_FILE_BYTES: u64 = 1_048_576;
/// The largest log tail a completion may carry, in bytes across
/// all lines: 100 lines of long output still fit, and a single
/// giant line cannot smuggle megabytes past the file cap on its
/// own (see `CompletionFile::validate_for`).
pub const MAX_LOG_TAIL_BYTES: usize = 524_288;

/// The context file the spawner writes beside the brief: the
/// plan the agent executes, the run's paths, and the backstop.
/// The handoff fields carry the re-spawn context when the item
/// is re-dispatched after a `Stuck` handoff: `execute` receives
/// the entry's parked record (and the decision answering it, if
/// one was recorded) and writes them here, so the re-spawned
/// agent resumes from the unknown instead of starting cold.
/// Field names are the schema; a missing or mistyped
/// field fails the collect reader fail-closed. The paths are
/// in-container paths: the workdir is mounted at
/// `/work` inside the container, so the agent follows them
/// literally — host-absolute paths would point where the host
/// never looks. A host-side reader uses the spawn record's
/// workdir, never these fields.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkerContext {
    pub run_id: String,
    pub package: String,
    /// The RESOLVED instance alias: the alias the worker URL and
    /// credentials select by (see `ObsGateway::resolve_instance`),
    /// never the raw entry label — an unlabeled entry's worker
    /// reads the filing alias here, and a `default` alias on
    /// another URL reads `default` without the default's plain
    /// credentials. The alias alone never selects the server:
    /// two instances can share an alias on different URLs, so
    /// the container is pinned to the URL explicitly (see
    /// `obs_url`), and the alias and the URL come from the one
    /// resolution the daemon made.
    pub instance: String,
    /// The OBS API URL the worker's geectl talks to: the URL the
    /// daemon's gateway view resolved for this instance, pinned
    /// as `GEECTL_OBS_URL` in the container. Empty when the
    /// daemon resolved no URL; the container then falls back to
    /// the config file, as before. Old context files without
    /// this field still parse.
    #[serde(default)]
    pub obs_url: String,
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

/// The completion file the work agent writes into the per-run
/// workdir when step 7 finishes (worker/brief.md, "Completion
/// file"): the contract the collect step reads.
/// The one completion shape for both backends: the Muse
/// completion is the same struct (see the `MuseCompletion` alias
/// in `worker`), so the field names and the strictness live once
/// instead of once per backend. Every field is required unless
/// marked optional; the
/// field names are the contract — the daemon validates them, it
/// does not guess. Unknown fields fail the read: a file the
/// daemon cannot parse exactly is not a filing, it escalates.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CompletionFile {
    /// The run id from the context file (the same id as the brief
    /// and the container name).
    pub run_id: String,
    /// The package name.
    pub package: String,
    /// The six steps the agent attests it ran.
    pub steps: CompletedSteps,
    /// The tree key from step 7 (gate.sh `key()`).
    pub gate_stamp_tree: String,
    /// The branch project the package lives in.
    pub branch_project: String,
    /// The filing for the submitter agent run, or `null` when no
    /// filing is pending (the run escalated before step 7).
    #[serde(default)]
    pub pending_filing: Option<PendingFiling>,
    /// The grader's verdict on the exact final tree, or `null`
    /// when the agent never graded (the run escalated before
    /// grading). A completion carrying a verdict is validated
    /// through `OcrVerdict`'s constructors: a GO carries zero
    /// lows, a NO-GO at least one low — a contradictory verdict
    /// fails the read instead of failing later.
    #[serde(default)]
    pub verdict: Option<OcrVerdict>,
    /// Metered uncached input tokens, or `null` when the backend
    /// does not report them. Uncached means NOT including cached
    /// tokens — never fold cache reads or writes into this number.
    #[serde(default)]
    pub tokens_input: Option<u64>,
    /// Input tokens served from cache, or `null` when unreported.
    #[serde(default)]
    pub tokens_cache_read: Option<u64>,
    /// Input tokens written to cache, or `null` when unreported.
    #[serde(default)]
    pub tokens_cache_write: Option<u64>,
    /// Metered output tokens, or `null` when unreported.
    #[serde(default)]
    pub tokens_out: Option<u64>,
    /// When this run started and finished, as epoch seconds.
    pub started_at: u64,
    pub finished_at: u64,
    /// The agent's own model (not the grading model), or `null`
    /// when the backend does not report one (a Muse worker cannot
    /// meter its own Hatch usage; its completion carries null
    /// tokens and a null model, and the observer's estimate
    /// stands).
    #[serde(default)]
    pub model: Option<String>,
    /// The rpmcrab `summary.metrics` object from the validate
    /// run, verbatim, or `null` when rpmcrab reported none.
    #[serde(default)]
    pub rpmcrab_metrics: Option<RpmcrabMetricsDto>,
    /// The last 100 lines of the agent's log, as an array of
    /// strings. Longer tails violate the contract.
    pub log_tail: Vec<String>,
}

/// The failure of a bounded workdir read (live executor): the
/// kind crosses the read boundary as a variant, so a caller that
/// must tell absence from corruption matches structurally —
/// `NotFound` parks, `Other` crashes — instead of re-matching
/// the stringified io error, which breaks the moment the io
/// Display wording moves. Both variants carry the
/// full message, so `Display` — and the `String` conversion the
/// `?` sites read — keeps the text callers already assert on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WorkdirReadError {
    /// The file is absent.
    NotFound(String),
    /// Any other read failure, with the message.
    Other(String),
}

impl std::fmt::Display for WorkdirReadError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            WorkdirReadError::NotFound(message) | WorkdirReadError::Other(message) => {
                f.write_str(message)
            }
        }
    }
}

impl From<WorkdirReadError> for String {
    fn from(error: WorkdirReadError) -> String {
        error.to_string()
    }
}

/// Map an io error from a workdir read to the typed failure: the
/// kind is the variant, the message is the payload.
fn workdir_read_io_error(what: &str, path: &Path, e: std::io::Error) -> WorkdirReadError {
    let message = format!("cannot read {what} {}: {e}", path.display());
    if e.kind() == std::io::ErrorKind::NotFound {
        WorkdirReadError::NotFound(message)
    } else {
        WorkdirReadError::Other(message)
    }
}

/// Read one agent-written file from a per-run workdir, bounded
/// and symlink-safe: the read `CompletionFile::read_from` uses,
/// shared so the Muse completion and
/// verdict-sidecar readers do not re-derive it. A missing file,
/// a non-regular file, or a file over the cap fails here; the
/// caller parses the returned text. `what` names the file in
/// errors (`completion file`, `verdict file`).
pub(crate) fn read_workdir_file(
    workdir: &Path,
    filename: &str,
    what: &str,
) -> Result<String, WorkdirReadError> {
    let path = workdir.join(filename);
    // The file is agent-written: bound the read itself, not
    // just the checks around it. A metadata pre-check catches
    // the steady-state over-cap file, but the file can grow
    // between the check and the read — and a FIFO reports
    // length 0 yet blocks forever on read — so non-regular
    // files are refused before opening, and the read goes
    // through Read::take so the allocation itself is bounded
    // to the cap plus one byte (the extra byte proves the
    // over-cap case instead of truncating silently). The
    // pre-check uses symlink_metadata, not metadata: a
    // symlink to a file outside the workdir must be refused,
    // not followed. The open itself carries O_NOFOLLOW and
    // O_NONBLOCK, and the opened fd is re-validated with
    // fstat, so a path swapped between the check and the open
    // cannot hang the open or smuggle an out-of-workdir read
    // past the checks — the checks apply to the opened file,
    // not the path that named it.
    if let Ok(metadata) = std::fs::symlink_metadata(&path) {
        if metadata.len() > MAX_COMPLETION_FILE_BYTES {
            return Err(WorkdirReadError::Other(format!(
                "{what} {} is {} bytes, over the {MAX_COMPLETION_FILE_BYTES}-byte cap",
                path.display(),
                metadata.len()
            )));
        }
        if !metadata.is_file() {
            return Err(WorkdirReadError::Other(format!(
                "{what} {} is not a regular file",
                path.display()
            )));
        }
    }
    let file = {
        use std::os::unix::fs::OpenOptionsExt as _;
        std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(&path)
    }
    .map_err(|e| {
        if crate::atomic::is_symlink_loop(&e) {
            // A symlink loop is a non-regular file like the
            // pre-check refuses: the same file must not read
            // as transient here and permanent there.
            WorkdirReadError::Other(format!("{what} {} is not a regular file", path.display()))
        } else {
            workdir_read_io_error(what, &path, e)
        }
    })?;
    // Validate the opened fd, not the path: the fd is the
    // file the read sees, whatever the path names now.
    let opened = file
        .metadata()
        .map_err(|e| workdir_read_io_error(what, &path, e))?;
    if !opened.is_file() {
        return Err(WorkdirReadError::Other(format!(
            "{what} {} is not a regular file",
            path.display()
        )));
    }
    if opened.len() > MAX_COMPLETION_FILE_BYTES {
        return Err(WorkdirReadError::Other(format!(
            "{what} {} is {} bytes, over the {MAX_COMPLETION_FILE_BYTES}-byte cap",
            path.display(),
            opened.len()
        )));
    }
    let mut text = String::new();
    use std::io::Read as _;
    file.take(MAX_COMPLETION_FILE_BYTES + 1)
        .read_to_string(&mut text)
        .map_err(|e| workdir_read_io_error(what, &path, e))?;
    if text.len() as u64 > MAX_COMPLETION_FILE_BYTES {
        return Err(WorkdirReadError::Other(format!(
            "{what} {} is {} bytes, over the {MAX_COMPLETION_FILE_BYTES}-byte cap",
            path.display(),
            text.len()
        )));
    }
    Ok(text)
}

impl CompletionFile {
    /// Read and parse the completion file from the per-run
    /// workdir: a missing file, an unparsable file, or a file
    /// whose shape contradicts the contract fails here — the
    /// caller escalates the entry instead of filing on it.
    pub fn read_from(workdir: &Path) -> Result<Self, String> {
        let text = read_workdir_file(workdir, COMPLETION_FILE, "completion file")?;
        let path = workdir.join(COMPLETION_FILE);
        serde_json::from_str(&text)
            .map_err(|e| format!("cannot parse completion file {}: {e}", path.display()))
    }

    /// Read and parse the completion file, when present:
    /// a missing file is `Ok(None)`,
    /// not an error — the run has not finished yet, so collect
    /// parks it instead of escalating a run that is still
    /// working. A present but unparsable, over-cap, or
    /// non-regular file still fails: only the absent case maps
    /// back to park. The inner read's NotFound maps the same
    /// way, so a file vanishing between the probe and the read
    /// parks instead of erroring on the race.
    pub fn read_from_opt(workdir: &Path) -> Result<Option<Self>, String> {
        let path = workdir.join(COMPLETION_FILE);
        match std::fs::symlink_metadata(&path) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => {
                return Err(format!(
                    "cannot read completion file {}: {e}",
                    path.display()
                ));
            }
            Ok(metadata) if !metadata.is_file() => {
                return Err(format!(
                    "completion file {} is not a regular file",
                    path.display()
                ));
            }
            Ok(_) => {}
        }
        let text = match read_workdir_file(workdir, COMPLETION_FILE, "completion file") {
            Ok(text) => text,
            Err(WorkdirReadError::NotFound(_)) => return Ok(None),
            Err(e) => return Err(e.to_string()),
        };
        serde_json::from_str(&text)
            .map_err(|e| format!("cannot parse completion file {}: {e}", path.display()))
            .map(Some)
    }

    /// Convert a Muse completion into the filing shape:
    /// the verdict rides along, and the
    /// metered tokens and model are forced null — the Muse
    /// invariant. The wired path validates first, so a converted
    /// completion already carries nulls; the converter enforces
    /// it anyway, so a caller that skips validation still files
    /// nulls instead of the worker's fabricated metering. An
    /// opencode completion must never pass through here: its
    /// tokens and model are real, and forcing them null would
    /// drop the metered spend.
    pub fn to_completion_file(&self, verdict: OcrVerdict) -> CompletionFile {
        CompletionFile {
            verdict: Some(verdict),
            tokens_input: None,
            tokens_cache_read: None,
            tokens_cache_write: None,
            tokens_out: None,
            model: None,
            ..self.clone()
        }
    }

    /// Convert an external completion into the filing shape:
    /// the verdict rides along, and the metered tokens and
    /// model are kept — the external invariant, the mirror of
    /// the Muse one. An external watcher meters its own usage,
    /// so forcing them null would drop the metered spend the
    /// collect step commits (see `route_collected_outcome`).
    /// The wired path validates first (`validate_for` refuses
    /// tokens without a model), so a converted completion is
    /// always priceable.
    pub fn to_completion_file_metered(&self, verdict: OcrVerdict) -> CompletionFile {
        CompletionFile {
            verdict: Some(verdict),
            ..self.clone()
        }
    }

    /// Whether the completion carries any metered token count:
    /// the one "carries metered tokens" rule `validate_for` and
    /// the collect spend recording both read — a fifth token kind
    /// lands here, not once per reader.
    pub fn has_tokens(&self) -> bool {
        self.tokens_input.is_some()
            || self.tokens_cache_read.is_some()
            || self.tokens_cache_write.is_some()
            || self.tokens_out.is_some()
    }

    /// The metered spend as a `TokenUsage`: the input side folds
    /// cache reads and writes into the input count at the input
    /// price, the output side is the output count. The one fold
    /// the collect spend recording reads — the fold's field set
    /// and the predicate's field set are the same rule about
    /// which fields count as metered input.
    pub fn to_token_usage(&self) -> TokenUsage {
        TokenUsage {
            input: self
                .tokens_input
                .unwrap_or(0)
                .saturating_add(self.tokens_cache_read.unwrap_or(0))
                .saturating_add(self.tokens_cache_write.unwrap_or(0)),
            output: self.tokens_out.unwrap_or(0),
        }
    }

    /// The metered split, keeping cache reads and writes apart
    /// from uncached input (#632): the attribution view, where
    /// `to_token_usage` folds the cache into the input count.
    pub fn to_token_split(&self) -> TokenSplit {
        TokenSplit {
            input: self.tokens_input.unwrap_or(0),
            output: self.tokens_out.unwrap_or(0),
            cache_read: self.tokens_cache_read.unwrap_or(0),
            cache_write: self.tokens_cache_write.unwrap_or(0),
        }
    }

    /// Validate the structural invariants that need the spawn
    /// record and the queue entry: the completion belongs to
    /// this run and this package; the gate stamp tree and the
    /// branch project are non-empty; the token/model accounting
    /// is priceable (tokens without a model cannot be accounted,
    /// so the estimate could never be replaced); reported
    /// rpmcrab counters are attested (counters without the
    /// rpmcrab step are refused, so unattested counters never
    /// enter the retained sum); the timestamps are nonzero and
    /// ordered; the log tail is bounded. Semantic checks (the
    /// filing and verdict against the plan, the gate tree
    /// against the completion tree) belong to `Worker::collect`,
    /// not here.
    pub fn validate_for(&self, spawn: &SpawnRecord, entry: &QueueEntry) -> Result<(), String> {
        if self.run_id != spawn.run_id {
            return Err(format!(
                "completion run id {} does not match spawn run id {}",
                self.run_id, spawn.run_id
            ));
        }
        if self.package != entry.package {
            return Err(format!(
                "completion package {} does not match entry package {}",
                self.package, entry.package
            ));
        }
        if self.gate_stamp_tree.trim().is_empty() {
            return Err("completion carries an empty gate_stamp_tree".to_string());
        }
        if self.branch_project.trim().is_empty() {
            return Err("completion carries an empty branch_project".to_string());
        }
        if self.started_at == 0 || self.finished_at == 0 {
            return Err("completion carries a zero started_at or finished_at".to_string());
        }
        if self.finished_at < self.started_at {
            return Err(format!(
                "completion finished_at {} is before started_at {}",
                self.finished_at, self.started_at
            ));
        }
        if self.log_tail.len() > 100 {
            return Err(format!(
                "completion log_tail carries {} lines, over the 100-line contract",
                self.log_tail.len()
            ));
        }
        let tail_bytes: usize = self.log_tail.iter().map(String::len).sum();
        if tail_bytes > MAX_LOG_TAIL_BYTES {
            return Err(format!(
                "completion log_tail carries {tail_bytes} bytes, over the {MAX_LOG_TAIL_BYTES}-byte cap"
            ));
        }
        if self.has_tokens() && self.model.as_deref().is_none_or(|m| m.trim().is_empty()) {
            return Err(
                "completion reports metered tokens without a model: the spend cannot be priced"
                    .to_string(),
            );
        }
        if self.rpmcrab_metrics.is_some() && !self.steps.rpmcrab {
            return Err(
                "completion reports rpmcrab metrics without attesting the rpmcrab step".to_string(),
            );
        }
        Ok(())
    }
}

/// The state of a worker container, as `podman inspect` reports
/// it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ContainerState {
    /// The container is still running.
    Running,
    /// The container exited with this code. With `--rm` a
    /// finished container is removed at once, so this state is
    /// only seen in the window before removal.
    Exited { exit_code: i32 },
    /// No such container: it never existed, or `--rm` already
    /// removed it after exit. The completion file, not the
    /// container, says whether the run finished.
    Gone,
}

/// Parse the two-field `podman inspect --format` output:
/// `<running> <exit-code>` — `true 0`, `false 1`, exactly two
/// fields: trailing output fails the parse instead of being
/// silently ignored. A pure function so the shape is pinned by a
/// unit test.
pub fn parse_inspect_format(output: &str) -> Result<ContainerState, String> {
    let mut parts = output.split_whitespace();
    let running = parts
        .next()
        .ok_or_else(|| format!("podman inspect printed nothing to parse: {output:?}"))?;
    let code = parts
        .next()
        .ok_or_else(|| format!("podman inspect printed no exit code: {output:?}"))?;
    let exit_code: i32 = code
        .parse()
        .map_err(|_| format!("podman inspect printed an unparsable exit code: {output:?}"))?;
    if parts.next().is_some() {
        return Err(format!(
            "podman inspect printed trailing output after the exit code: {output:?}"
        ));
    }
    match running {
        "true" => Ok(ContainerState::Running),
        "false" => Ok(ContainerState::Exited { exit_code }),
        other => Err(format!(
            "podman inspect printed an unparsable running flag {other:?}: {output:?}"
        )),
    }
}

/// The container-inspection seam: podman
/// in production, a fake in tests.
pub trait ContainerInspector {
    /// Inspect the container: its state, or an error when podman
    /// itself cannot answer. A missing container reads `Gone`,
    /// never an error — the caller must not mistake a podman
    /// outage for a dead agent.
    fn inspect(&self, container_id: &str) -> Result<ContainerState, String>;
    /// Kill a still-running container (the stale/over-backstop
    /// path). An error leaves the entry parked: a container the
    /// daemon cannot kill must never be collected as dead.
    fn kill(&self, container_id: &str) -> Result<(), String>;
    /// Force-kill (SIGKILL) a container that ignored the stop
    /// signal, or whose lock is already stale. The default is
    /// the plain kill; the production inspector overrides it
    /// with `podman kill --signal KILL`.
    fn kill_force(&self, container_id: &str) -> Result<(), String> {
        self.kill(container_id)
    }
}

/// Whether a podman failure means the container is gone,
/// rather than podman itself failing. Podman reports a missing
/// container as `no such container` (`podman kill`) or `no such
/// object` (`podman inspect` on podman 6.x) — either phrase reads
/// gone, whichever command reported it. The one missing-container
/// classification: the inspect path, the kill-error sites, and
/// the orphan-stop path all read this predicate, so the phrases
/// live once instead of once per command. A bare `no such` would
/// also swallow a storage/config failure (`no such file ...`) on
/// a live container and reclaim it alive, so the match is the two
/// exact phrases only.
pub(crate) fn reports_missing_container(stderr: &str) -> bool {
    stderr.contains("no such container") || stderr.contains("no such object")
}

/// The production inspector: `podman inspect` / `podman kill`.
pub struct PodmanInspector;

impl ContainerInspector for PodmanInspector {
    fn inspect(&self, container_id: &str) -> Result<ContainerState, String> {
        let output = std::process::Command::new("podman")
            .args([
                "inspect",
                "--format",
                "{{.State.Running}} {{.State.ExitCode}}",
                container_id,
            ])
            .output()
            .map_err(|e| format!("cannot run podman inspect (failed to start: {e})"))?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            if reports_missing_container(&stderr) {
                return Ok(ContainerState::Gone);
            }
            return Err(format!(
                "podman inspect failed ({}): {}",
                output.status,
                stderr.trim()
            ));
        }
        parse_inspect_format(&String::from_utf8_lossy(&output.stdout))
    }

    fn kill(&self, container_id: &str) -> Result<(), String> {
        podman_kill(container_id, false)
    }

    fn kill_force(&self, container_id: &str) -> Result<(), String> {
        podman_kill(container_id, true)
    }
}

fn podman_kill(container_id: &str, force: bool) -> Result<(), String> {
    let mut args = vec!["kill"];
    if force {
        args.extend(["--signal", "KILL"]);
    }
    args.push(container_id);
    let output = std::process::Command::new("podman")
        .args(&args)
        .output()
        .map_err(|e| format!("cannot run podman kill (failed to start: {e})"))?;
    if !output.status.success() {
        return Err(format!(
            "podman kill failed ({}): {}",
            output.status,
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    Ok(())
}

/// A stub inspector for tests that reclaim without spawning: no
/// container exists, so every inspect reads `Gone` and kill is a
/// no-op success. The reclaim kill pass never fires through it —
/// reclaimable entries in those tests carry no spawn record.
#[cfg(test)]
pub(crate) struct StubInspector;

#[cfg(test)]
impl ContainerInspector for StubInspector {
    fn inspect(&self, _container_id: &str) -> Result<ContainerState, String> {
        Ok(ContainerState::Gone)
    }
    fn kill(&self, _container_id: &str) -> Result<(), String> {
        Ok(())
    }
}

/// Render the opencode brief from the repo brief: the same steps,
/// verbatim — the container tools section already describes the
/// runtime the agent runs in — plus an assignment block naming
/// the concrete item, up front. No section is replaced (unlike
/// the Muse render): the opencode worker runs the brief as
/// written. `resolved_alias` is the gateway resolution for the
/// entry (see `ObsGateway::resolve_instance`), never the raw
/// entry label: the brief and `context.json` name the same
/// instance.
pub fn render_opencode_brief(
    brief_md: &str,
    plan: &UpdatePlan,
    run_id: &str,
    resolved_alias: &str,
) -> String {
    let assignment = format!(
        "## Assignment\n\n- Package: {} (instance {})\n- Factory version: {} -> upstream {}\n- Devel project: {}\n- Branch project: {}\n- Target: {}\n- Run id: {}\n\n",
        plan.package,
        resolved_alias,
        plan.factory_version,
        plan.upstream_version,
        plan.devel_project.as_deref().unwrap_or("<unresolved>"),
        plan.branch_project.as_deref().unwrap_or("<unresolved>"),
        plan.target,
        run_id,
    );
    format!(
        "{assignment}{}",
        strip_handover_variant_appendices(brief_md)
    )
}

/// One credential scope's variables: the plain names, or the
/// alias names [`geectl::auth::obs_alias_vars`] derives. A scope
/// resolves wholesale in geectl: when any alias variable is set
/// the alias scope is the credential and the plain variables are
/// never consulted, and within a scope the precedence is the API
/// key, then a password source, then the SSH key — a set
/// higher-precedence credential short-circuits before the lower
/// ones validate. The mount selection and the env passthrough
/// both mirror both rules, so a shadowed scope's and a losing
/// form's credentials are neither mounted nor passed by name
/// into the worker, and a shadowed or losing file is not
/// validated at spawn either: exposing them would hand the
/// worker a credential its resolver never reads, and validating
/// them would fail the spawn for a file neither the daemon nor
/// the worker opens.
struct CredentialScope {
    username_var: String,
    password_var: String,
    password_file_var: String,
    apikey_var: String,
    apikey_file_var: String,
    ssh_key_var: String,
}

impl CredentialScope {
    fn plain() -> Self {
        CredentialScope {
            username_var: geectl::auth::OBS_USERNAME_VAR.to_string(),
            password_var: geectl::auth::OBS_PASSWORD_VAR.to_string(),
            password_file_var: geectl::auth::OBS_PASSWORD_FILE_VAR.to_string(),
            apikey_var: geectl::auth::OBS_APIKEY_VAR.to_string(),
            apikey_file_var: geectl::auth::OBS_APIKEY_FILE_VAR.to_string(),
            ssh_key_var: geectl::auth::OBS_SSH_KEY_VAR.to_string(),
        }
    }

    fn alias(alias: &str) -> Self {
        let (username, password, password_file, apikey, apikey_file, ssh_key) =
            geectl::auth::obs_alias_vars(alias);
        CredentialScope {
            username_var: username,
            password_var: password,
            password_file_var: password_file,
            apikey_var: apikey,
            apikey_file_var: apikey_file,
            ssh_key_var: ssh_key,
        }
    }

    fn all_vars(&self) -> [&str; 6] {
        [
            &self.username_var,
            &self.password_var,
            &self.password_file_var,
            &self.apikey_var,
            &self.apikey_file_var,
            &self.ssh_key_var,
        ]
    }
}

/// Daemon-only `*_API_KEY` env names: credentials the daemon
/// itself reads (Bugzilla and Redmine polling) that must never
/// pass to a worker. The derived provider key is the one
/// passthrough name the model string controls, so a model
/// prefix of `bugzilla` or `redmine` would otherwise select
/// the daemon's own key as the worker's provider key. Every
/// daemon credential spelled `*_API_KEY` belongs here; the
/// other daemon secrets (`*_TOKEN`, webhooks, the OBS
/// `GEECTL_OBS_APIKEY*` names) cannot collide with the
/// `<PROVIDER>_API_KEY` derivation.
const DAEMON_ONLY_API_KEY_ENV: &[&str] = &["BUGZILLA_API_KEY", "REDMINE_API_KEY"];

/// The provider credential's env name for a model, on opencode's
/// `<PROVIDER>_API_KEY` convention: the provider is the part
/// before the `/` in the `provider/model` form. `None` when the
/// model names no provider — a model without a `/` names none
/// (`split('/').next()` is never `None`, so the separator is
/// required here) — the spawn then carries no
/// provider key and the agent fails loudly at its first LLM call,
/// instead of running on a guessed credential. A provider whose
/// key name breaks the convention carries the key under the
/// derived name in the deployment environment. A derived name
/// colliding with a daemon-only credential
/// ([`DAEMON_ONLY_API_KEY_ENV`]) is rejected the same way:
/// `None`, no provider key passes, and the agent fails loudly
/// instead of running on the daemon's Bugzilla or Redmine key.
pub fn provider_api_key_env(model: &str) -> Option<String> {
    if !model.contains('/') {
        return None;
    }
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
    let name = format!("{upper}_API_KEY");
    if DAEMON_ONLY_API_KEY_ENV.contains(&name.as_str()) {
        return None;
    }
    Some(name)
}

/// Whether an env value is passed through to the worker
/// container: present with a non-blank value. An empty-valued
/// name must not be passed: `podman run -e NAME` with an empty
/// value sets it empty in the container, shadowing whatever
/// the image carries. A non-UTF-8 value is passed when
/// non-empty — podman reads the raw bytes, like before.
/// Mutating the process environment in tests is `unsafe` in
/// edition 2024 (this crate forbids `unsafe`) and races the
/// parallel test threads besides, so tests pin values through
/// a canned [`WorkerEnv`] instead.
fn env_value_present_and_nonblank(value: Option<&std::ffi::OsStr>) -> bool {
    match value {
        Some(v) => v
            .to_str()
            .map(|s| !s.trim().is_empty())
            .unwrap_or(!v.is_empty()),
        None => false,
    }
}

/// Whether the alias credential scope applies for a resolved
/// instance: only a real configured alias reads `<ALIAS>`
/// variables. The synthesized `default` for the effective URL
/// is not configured, so geectl reads no `..._DEFAULT`
/// variables for it and only the plain variables apply; a
/// blank alias names no instance either. Aliases are
/// case-insensitive for variable purposes, so `Default` is
/// `default` here. The same rule `review_queue` applies when
/// naming a credential source.
fn alias_scope_applies(resolved: &ResolvedInstance) -> bool {
    let alias = resolved.alias.trim();
    !alias.is_empty() && (resolved.alias_configured || !alias.eq_ignore_ascii_case("default"))
}

/// The credential scope that applies for one resolved
/// instance, as geectl resolves it: the alias scope when it
/// applies (see [`alias_scope_applies`]) and either any alias
/// variable is set or the instance is not the default (where
/// the plain scope never applies), else the plain scope for
/// the default instance. `None` when neither applies — a
/// synthesized alias on a non-default instance — so nothing
/// is selected rather than the plain default credential.
/// `is_set` is presence, whatever the value, as in geectl's
/// resolver: a blank variable still selects its scope. The
/// mount selection and the env passthrough share this rule,
/// so the two can never select different scopes.
fn effective_credential_scope(
    resolved: &ResolvedInstance,
    is_set: &dyn Fn(&str) -> bool,
) -> Option<CredentialScope> {
    if alias_scope_applies(resolved) {
        let alias_scope = CredentialScope::alias(&resolved.alias);
        if !resolved.is_default || alias_scope.all_vars().iter().any(|name| is_set(name)) {
            return Some(alias_scope);
        }
    }
    if resolved.is_default {
        Some(CredentialScope::plain())
    } else {
        None
    }
}

/// The env names to pass by name for the winning credential
/// form in one scope, in geectl's precedence: the API key,
/// then a password source, then the SSH key. Only the winning
/// form's value variable passes — a losing form's secret is
/// withheld even though the daemon environment carries it.
/// Host-path forms (a `_FILE` source, the SSH key) pass no
/// secret by name: their file mounts instead (see
/// `credential_file_mounts_in`), and only the username passes
/// beside them. An API key needs no username, so the username
/// is withheld beside it. An ambiguous pair (a value and its
/// file both set) or a half-configured form (a password
/// source or SSH key without a username, a username with no
/// source) passes nothing: the mount validation fails the
/// spawn for those, and the passthrough must not expose a
/// credential the worker's resolver never reads. `is_set` is
/// presence, whatever the value: a blank winning variable
/// still outranks the losing forms, so filtering the blank
/// value out at spawn cannot resurrect them in the worker.
fn winning_credential_env_names(
    scope: &CredentialScope,
    is_set: &dyn Fn(&str) -> bool,
) -> Vec<String> {
    let apikey_set = is_set(&scope.apikey_var);
    let apikey_file_set = is_set(&scope.apikey_file_var);
    if apikey_set || apikey_file_set {
        return if apikey_set && !apikey_file_set {
            vec![scope.apikey_var.clone()]
        } else {
            Vec::new()
        };
    }
    let password_set = is_set(&scope.password_var);
    let password_file_set = is_set(&scope.password_file_var);
    if password_set || password_file_set {
        if !is_set(&scope.username_var) || (password_set && password_file_set) {
            return Vec::new();
        }
        let mut names = vec![scope.username_var.clone()];
        if password_set {
            names.push(scope.password_var.clone());
        }
        return names;
    }
    if is_set(&scope.ssh_key_var) && is_set(&scope.username_var) {
        return vec![scope.username_var.clone()];
    }
    Vec::new()
}

/// Every credential env name the spawner passes through for a
/// model and one resolved OBS instance: the winning form's
/// names in the effective credential scope (see
/// [`effective_credential_scope`] and
/// [`winning_credential_env_names`]), plus the provider key
/// for the configured model (see [`provider_api_key_env`]).
/// A worker receives only the credential its resolver reads —
/// never a shadowed scope's variables, never a losing form's
/// secret, never another alias's variables, and no forge
/// token: the plan names no forge host to scope one to, and
/// no brief step reads a GitHub, GitLab, Gitea, Bugzilla,
/// Redmine, or Jira token or a notification webhook (forge
/// polling runs in the daemon). Deriving the alias names from
/// geectl keeps the spelling in one place: an alias named
/// `file` keeps its own variables instead of losing them to a
/// `_FILE` exclusion. `env_names` carries every name present
/// in the daemon environment, blank-valued ones included, so
/// scope and form selection read presence exactly as the
/// mount selection does; the caller filters blank values out
/// of the passthrough itself. `resolved` is the gateway
/// resolution for the entry (see
/// `ObsGateway::resolve_instance`), never the raw entry
/// label: the worker URL and its credentials select together
/// from it. Names, never values — the spawner hands podman
/// `-e NAME` and podman reads the value from the daemon's
/// environment at spawn time.
fn credential_env_names_in(
    model: &str,
    env_names: &[String],
    resolved: &ResolvedInstance,
) -> Vec<String> {
    let is_set = |name: &str| env_names.iter().any(|candidate| candidate == name);
    let mut names: Vec<String> = effective_credential_scope(resolved, &is_set)
        .map(|scope| winning_credential_env_names(&scope, &is_set))
        .unwrap_or_default();
    if let Some(provider_key) = provider_api_key_env(model)
        && !names.contains(&provider_key)
    {
        names.push(provider_key);
    }
    names
}

/// One host-path OBS credential file mounted into the worker:
/// the SSH key file (`GEECTL_OBS_SSH_KEY[_<ALIAS>]`) or a
/// `_FILE` secret file. The host path never reaches the
/// container; the variable is set to the mount path instead.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CredentialFileMount {
    /// The credential variable naming the file on the host.
    pub env_name: String,
    /// The host file to mount read-only.
    pub host_path: PathBuf,
}

impl CredentialFileMount {
    /// The file's path inside the worker container.
    pub fn container_path(&self) -> String {
        format!(
            "{CREDENTIAL_FILE_MOUNT_DIR}/{}",
            self.env_name.to_ascii_lowercase()
        )
    }
}

/// Whether `text` is an OpenSSH public key line
/// (`<type> <base64> [comment]`), the form geectl accepts for
/// the SSH-key variable when the private half lives in an agent
/// or beside the file. The type list and the base64 shape check
/// mirror geectl's validation; the key itself is not parsed.
fn is_openssh_public_key_line(text: &str) -> bool {
    let text = text.trim_start_matches('\u{feff}').trim();
    let mut fields = text.split_whitespace();
    let key_type = fields.next().unwrap_or("");
    let encoded = fields.next().unwrap_or("");
    matches!(
        key_type,
        "ssh-ed25519"
            | "ssh-rsa"
            | "ssh-dss"
            | "ecdsa-sha2-nistp256"
            | "ecdsa-sha2-nistp384"
            | "ecdsa-sha2-nistp521"
            | "sk-ssh-ed25519@openssh.com"
            | "sk-ecdsa-sha2-nistp256@openssh.com"
            | "ssh-ed25519-cert-v01@openssh.com"
            | "ssh-rsa-cert-v01@openssh.com"
            | "ecdsa-sha2-nistp256-cert-v01@openssh.com"
            | "ecdsa-sha2-nistp384-cert-v01@openssh.com"
            | "ecdsa-sha2-nistp521-cert-v01@openssh.com"
            | "sk-ssh-ed25519-cert-v01@openssh.com"
            | "sk-ecdsa-sha2-nistp256-cert-v01@openssh.com"
    ) && !encoded.is_empty()
        && encoded
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '/' | '='))
}

/// Validate one host path as a `-v` mount source. The source
/// renders into the mount spec as text, so it must be absolute
/// (a relative source is a named volume to podman), valid
/// UTF-8 (a lossy rendering names a different path), and free
/// of mount-spec separators. `what` names the path's owner in
/// the error, as a subject that takes "cannot be mounted".
fn validate_mount_source(what: &str, path: &Path) -> Result<(), String> {
    if !path.is_absolute() {
        return Err(format!(
            "{what} cannot be mounted into the worker: the path is not absolute"
        ));
    }
    let Some(text) = path.to_str() else {
        return Err(format!(
            "{what} cannot be mounted into the worker: the path is not valid UTF-8"
        ));
    };
    if text.contains([':', ',']) {
        return Err(format!(
            "{what} cannot be mounted into the worker: the path contains a mount-spec separator"
        ));
    }
    Ok(())
}

/// Validate and build one credential file mount: the host file
/// must exist and be a file, its canonical path must be a
/// valid mount source (see [`validate_mount_source`]), and the
/// variable name must derive a container path with no
/// separator either (the alias is not sanitized by geectl's
/// name derivation, so this is the check that keeps a
/// separator out of the mount spec's container side).
fn credential_file_mount(env_name: &str, host_value: &str) -> Result<CredentialFileMount, String> {
    if !env_name
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '_')
    {
        return Err(format!(
            "{env_name} cannot mount into the worker: the variable name contains a mount-spec separator"
        ));
    }
    // Geectl's secret-file opener refuses symlinks; mounting
    // the canonical target would bypass that guard and hand
    // the worker a file the daemon itself rejects.
    if std::fs::symlink_metadata(host_value)
        .map(|meta| meta.file_type().is_symlink())
        .unwrap_or(false)
    {
        return Err(format!(
            "{env_name} names a credential file that cannot be mounted into the worker: the path is a symlink"
        ));
    }
    // Canonicalizing resolves intermediate links too, so the
    // result can be non-UTF-8 even when the named path is not:
    // validate the canonical path that actually mounts.
    let host_path = std::fs::canonicalize(host_value).map_err(|e| {
        format!("{env_name} names a credential file that cannot be mounted into the worker: {e}")
    })?;
    validate_mount_source(
        &format!("{env_name} names a credential file that"),
        &host_path,
    )?;
    if !host_path.is_file() {
        return Err(format!(
            "{env_name} names a credential file that cannot be mounted into the worker: not a file"
        ));
    }
    Ok(CredentialFileMount {
        env_name: env_name.to_string(),
        host_path,
    })
}

/// The host-path OBS credential file to mount into the worker
/// for one resolved instance: the winning credential form's
/// file in the effective scope — the alias scope when it
/// applies (see [`alias_scope_applies`]) and any alias
/// variable is set, else the plain scope for the default
/// instance, mirroring geectl's scope selection — so a worker
/// never receives another instance's credential file, a
/// shadowed scope's file, or a losing form's file. A named file
/// that is missing or not a file fails the spawn instead of
/// silently dropping the credential. Two Signature forms
/// cannot mount and fail the spawn closed naming the variable
/// when Signature is the winning form: an agent fingerprint
/// (`SHA256:...`), and a public-key file (the private half
/// lives in an agent or beside it on the host; the worker has
/// neither). Beside a higher-precedence credential both are
/// skipped, matching the precedence the worker's geectl
/// applies. At most one file mounts: exactly the one the
/// worker's resolver reads.
/// Over an explicit variable lookup from the spawn's
/// [`WorkerEnv`] snapshot.
/// "Set" is presence, whatever the value, as in geectl's
/// resolver; a non-UTF-8 value is an error naming the variable,
/// never silently absent. The `_FILE` path is used untrimmed,
/// as geectl reads it; the SSH-key value is trimmed, as geectl
/// trims it.
fn credential_file_mounts_in(
    resolved: &ResolvedInstance,
    vars: &dyn Fn(&str) -> Result<Option<String>, String>,
) -> Result<Vec<CredentialFileMount>, String> {
    let alias_scope = CredentialScope::alias(&resolved.alias);
    let plain_scope = CredentialScope::plain();
    let alias_applies = alias_scope_applies(resolved);
    // Snapshot the scopes that can apply for this instance:
    // both for the default instance with a real alias scope
    // (geectl snapshots plain and alias together, so a
    // non-UTF-8 value in either is its ConfigError), only the
    // plain scope for a synthesized `default` (a stray
    // `_DEFAULT` variable is never read, so it can neither
    // displace the plain file nor fail the spawn), and only
    // the alias scope for a named instance, whose worker never
    // sees the plain variables.
    let mut snapshot: std::collections::HashMap<String, Option<String>> =
        std::collections::HashMap::new();
    let mut scopes: Vec<&CredentialScope> = Vec::new();
    if alias_applies {
        scopes.push(&alias_scope);
    }
    if resolved.is_default {
        scopes.push(&plain_scope);
    }
    for scope in scopes {
        for name in scope.all_vars() {
            if !snapshot.contains_key(name) {
                snapshot.insert(name.to_string(), vars(name)?);
            }
        }
    }
    let get = |name: &str| snapshot.get(name).cloned().flatten();
    // The effective scope, shared with the env passthrough:
    // neither scope applying — a synthesized alias on a
    // non-default instance — mounts nothing rather than the
    // plain default file.
    let Some(scope) = effective_credential_scope(resolved, &|name| get(name).is_some()) else {
        return Ok(Vec::new());
    };
    let scope = &scope;
    // Pair and exclusivity validation, as geectl resolves it:
    // a value and its file both set is ambiguous, a password
    // source or SSH key without a username is half-configured,
    // and a username with no credential source is the same.
    // Each fails the spawn naming the variable instead of
    // mounting a secret the worker's resolver never reads.
    // A set API key short-circuits the Basic and Signature
    // pair checks, and a set password source short-circuits
    // the Signature check, matching geectl's precedence.
    let username_set = get(&scope.username_var).is_some();
    if get(&scope.apikey_var).is_some() && get(&scope.apikey_file_var).is_some() {
        return Err(format!(
            "{} and {} are both set; set only one API key source for the worker",
            scope.apikey_var, scope.apikey_file_var
        ));
    }
    if get(&scope.apikey_var).is_none() && get(&scope.apikey_file_var).is_none() {
        if get(&scope.password_var).is_some() && get(&scope.password_file_var).is_some() {
            return Err(format!(
                "{} and {} are both set; set only one password source for the worker",
                scope.password_var, scope.password_file_var
            ));
        }
        let password_source = if get(&scope.password_file_var).is_some() {
            Some(&scope.password_file_var)
        } else if get(&scope.password_var).is_some() {
            Some(&scope.password_var)
        } else {
            None
        };
        if let Some(source) = password_source {
            if !username_set {
                return Err(format!(
                    "{source} is set without {}; set the username for the worker credential",
                    scope.username_var
                ));
            }
        } else if get(&scope.ssh_key_var).is_some() {
            if !username_set {
                return Err(format!(
                    "{} is set without {}; set the username for the worker credential",
                    scope.ssh_key_var, scope.username_var
                ));
            }
        } else if username_set {
            return Err(format!(
                "{} is set without a password source or {}; set a complete credential for the worker",
                scope.username_var, scope.ssh_key_var
            ));
        }
    }
    // Precedence within the scope, as geectl resolves it: the
    // API key, then a password source, then the SSH key.
    if get(&scope.apikey_var).is_some() || get(&scope.apikey_file_var).is_some() {
        return match get(&scope.apikey_file_var) {
            Some(path) => Ok(vec![credential_file_mount(&scope.apikey_file_var, &path)?]),
            None => Ok(Vec::new()),
        };
    }
    if get(&scope.password_var).is_some() || get(&scope.password_file_var).is_some() {
        return match get(&scope.password_file_var) {
            Some(path) => Ok(vec![credential_file_mount(
                &scope.password_file_var,
                &path,
            )?]),
            None => Ok(Vec::new()),
        };
    }
    let Some(ssh_key) = get(&scope.ssh_key_var) else {
        return Ok(Vec::new());
    };
    let name = &scope.ssh_key_var;
    let value = ssh_key.trim();
    if value.starts_with("SHA256:") {
        return Err(format!(
            "{name} names an SSH agent key by fingerprint, which the worker container cannot use; set {name} to a private key file path so it can mount read-only into the worker"
        ));
    }
    if value.is_empty() {
        return Err(format!(
            "{name} is empty; set it to a private key file path so it can mount read-only into the worker"
        ));
    }
    let mount = credential_file_mount(name, value)?;
    // Bounded read for the public-key shape check, mirroring
    // geectl's secret-file cap: an oversized file fails naming
    // the variable instead of loading whole into the daemon.
    let content = {
        use std::io::Read;
        let mut bytes = Vec::new();
        std::fs::File::open(&mount.host_path)
            .and_then(|file| file.take(64 * 1024 + 1).read_to_end(&mut bytes))
            .map_err(|e| {
                format!(
                    "{name} names a credential file that cannot be mounted into the worker: {e}"
                )
            })?;
        if bytes.len() > 64 * 1024 {
            return Err(format!(
                "{name} names a credential file that cannot be mounted into the worker: over the 64 KiB secret-file cap"
            ));
        }
        String::from_utf8_lossy(&bytes).into_owned()
    };
    if is_openssh_public_key_line(&content) {
        return Err(format!(
            "{name} names an OpenSSH public key file, whose private half the worker container cannot reach; set {name} to the private key file path so it can mount read-only into the worker"
        ));
    }
    Ok(vec![mount])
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
    /// The user the container runs as (`uid:gid`):
    /// the owner of the per-run workdir, so files the container
    /// writes stay readable by the daemon (the collect step reads
    /// them) instead of landing root-owned on the host.
    pub run_as: String,
    /// Credential env var names to pass through (`-e NAME`),
    /// never values.
    pub env_passthrough: Vec<String>,
    /// Explicit env assignments for the container (`-e NAME=VALUE`):
    /// values the daemon sets itself, never passthrough — the
    /// worker's OBS URL pin (`GEECTL_OBS_URL`), which must name
    /// the resolved URL exactly instead of arriving through the
    /// daemon's environment. Empty when nothing is pinned.
    pub env_values: Vec<(String, String)>,
    /// The host geectl config file, mounted read-only at the
    /// container's config path when present: the worker's geectl
    /// reads the same `[instances]` table the daemon scanned.
    /// None when the host carries no config file — the worker
    /// falls back to the defaults.
    pub geectl_config: Option<PathBuf>,
    /// Host-path OBS credential files mounted read-only under
    /// [`CREDENTIAL_FILE_MOUNT_DIR`], each variable set to its
    /// mount path (see `credential_file_mounts_in`).
    pub credential_files: Vec<CredentialFileMount>,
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
    /// Kill the container by id (the reclaim step kills the
    /// recorded container the same way before reclaiming). Err
    /// when podman cannot kill it — the caller treats a missing
    /// container as already gone and logs any other failure,
    /// never failing the run on it.
    fn kill_container(&self, container_id: &str) -> Result<(), String>;
}

/// The `podman run` argv for a spec, as a pure function so the
/// shape is pinned by a unit test: detached, removed on exit,
/// named, confined, one read-write workdir mount,
/// an optional read-only geectl config mount, read-only
/// credential file mounts with their variables set to the
/// mount paths, env passthrough
/// by name only plus the explicit env assignments, then the image
/// and the agent command.
pub fn podman_run_argv(spec: &ContainerSpec) -> Vec<String> {
    let mut argv = vec![
        "run".to_string(),
        "-d".to_string(),
        "--rm".to_string(),
        "--name".to_string(),
        spec.container_name.clone(),
        // Confined: the worker runs as the workdir
        // owner, with no capabilities, no new privileges, and
        // bounded pids and memory. The image carries no podman,
        // so the agent cannot run nested containers and needs
        // none of these. The image has no passwd entry for the
        // numeric user, so HOME would be unset — /work is the
        // writable mount, so it is the agent's home.
        "--user".to_string(),
        spec.run_as.clone(),
        "--cap-drop=ALL".to_string(),
        "--security-opt=no-new-privileges".to_string(),
        format!("--pids-limit={CONTAINER_PIDS_LIMIT}"),
        format!("--memory={CONTAINER_MEMORY}"),
        "-v".to_string(),
        format!("{}:{WORK_MOUNT}:rw", spec.workdir_host.display()),
        "-e".to_string(),
        format!("HOME={WORK_MOUNT}"),
    ];
    if let Some(config) = &spec.geectl_config {
        argv.push("-v".to_string());
        argv.push(format!("{}:{GEECTL_CONFIG_MOUNT}:ro", config.display()));
    }
    for mount in &spec.credential_files {
        argv.push("-v".to_string());
        argv.push(format!(
            "{}:{}:ro",
            mount.host_path.display(),
            mount.container_path()
        ));
        argv.push("-e".to_string());
        argv.push(format!("{}={}", mount.env_name, mount.container_path()));
    }
    for name in &spec.env_passthrough {
        argv.push("-e".to_string());
        argv.push(name.clone());
    }
    for (name, value) in &spec.env_values {
        argv.push("-e".to_string());
        argv.push(format!("{name}={value}"));
    }
    argv.push(spec.image.clone());
    argv.extend(spec.command.iter().cloned());
    argv
}

/// The `podman kill` argv for a container id, as a pure function
/// so the shape is pinned by a unit test: kill by id, the
/// reclaim verb. The container was started with `--rm`, so
/// killing it removes it once it exits.
pub fn podman_kill_argv(container_id: &str) -> Vec<String> {
    vec!["kill".to_string(), container_id.to_string()]
}

/// The production spawner: `podman run` from [`podman_run_argv`].
/// A detached run prints the container id on stdout; a failure
/// surfaces podman's stderr, never the credential values: the
/// argv carries credential names, the OBS URL, and host
/// credential file paths as mount sources with their mount-path
/// assignments — paths only, never a secret value, though
/// podman's stderr on failure may echo a host path.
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

    /// Kill the container by id: `podman kill` (the reclaim
    /// verb). The container was started with `--rm`, so killing
    /// it removes it once it exits. A missing container fails
    /// here with podman's "no such container" — the caller
    /// treats that as already gone.
    fn kill_container(&self, container_id: &str) -> Result<(), String> {
        let output = std::process::Command::new("podman")
            .args(podman_kill_argv(container_id))
            .output()
            .map_err(|e| format!("cannot run podman (failed to start: {e})"))?;
        if !output.status.success() {
            return Err(format!(
                "podman kill failed ({}): {}",
                output.status,
                String::from_utf8_lossy(&output.stderr).trim()
            ));
        }
        Ok(())
    }
}

/// One snapshot of the daemon environment the worker spec
/// selects from: the variable names and values, plus the host
/// geectl config file. Taken once per spawn so the passthrough
/// names, the credential-file winner, and the config mount all
/// select from the same environment — never from separate
/// reads that could disagree mid-spawn. Production snapshots
/// the process environment; tests pass a canned snapshot, so
/// no live-executor test depends on the operator's variables
/// or config file.
struct WorkerEnv {
    vars: Vec<(String, std::ffi::OsString)>,
    geectl_config: Option<PathBuf>,
}

impl WorkerEnv {
    fn from_process() -> Self {
        WorkerEnv {
            vars: std::env::vars_os()
                .filter_map(|(name, value)| name.into_string().ok().map(|name| (name, value)))
                .collect(),
            geectl_config: LiveExecutor::geectl_config_file(),
        }
    }

    fn get(&self, name: &str) -> Option<&std::ffi::OsStr> {
        self.vars
            .iter()
            .find(|(candidate, _)| candidate == name)
            .map(|(_, value)| value.as_os_str())
    }

    fn names(&self) -> Vec<String> {
        self.vars.iter().map(|(name, _)| name.clone()).collect()
    }

    /// The credential-file lookup over this snapshot: presence
    /// is set-ness, a non-UTF-8 value is an error naming the
    /// variable, never silently absent.
    fn credential_var(&self, name: &str) -> Result<Option<String>, String> {
        match self.get(name) {
            None => Ok(None),
            Some(value) => value
                .to_str()
                .map(|value| Some(value.to_string()))
                .ok_or_else(|| format!("{name} is not valid UTF-8")),
        }
    }
}

/// The opencode live executor: renders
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
    /// The environment snapshot seam: the process environment
    /// in production, a canned snapshot in tests.
    env: Box<dyn Fn() -> WorkerEnv>,
}

impl LiveExecutor {
    pub fn new(agent: Option<AgentSettings>, spawner: Box<dyn ContainerSpawner>) -> Self {
        Self {
            agent,
            spawner,
            env: Box::new(WorkerEnv::from_process),
        }
    }

    /// An executor over a canned environment snapshot: tests
    /// pin the variables and config file the spec selects from,
    /// isolated from the operator environment.
    #[cfg(test)]
    fn with_env(
        agent: Option<AgentSettings>,
        spawner: Box<dyn ContainerSpawner>,
        env: WorkerEnv,
    ) -> Self {
        Self {
            agent,
            spawner,
            env: Box::new(move || WorkerEnv {
                vars: env.vars.clone(),
                geectl_config: env.geectl_config.clone(),
            }),
        }
    }

    /// A production executor: the real podman spawner.
    pub fn with_podman(agent: Option<AgentSettings>) -> Self {
        Self::new(agent, Box::new(PodmanSpawner))
    }

    /// The agent invocation inside the worker container: the
    /// configured command (`opencode` by default),
    /// non-interactive, the brief mounted at [`WORK_MOUNT`], the
    /// run as the session, `--auto` (permission auto-approve —
    /// the container is confined by the `podman run` argv, see
    /// [`podman_run_argv`]). The `--agent` flag runs the
    /// configured opencode agent (`agent.agent`, design §3);
    /// absent, the flag is omitted and the default agent runs.
    fn agent_command(agent: &AgentSettings, run_id: &str) -> Vec<String> {
        let mut command = vec![
            agent.command.clone(),
            "run".to_string(),
            "--model".to_string(),
            agent.model.clone(),
        ];
        if let Some(name) = &agent.agent {
            command.push("--agent".to_string());
            command.push(name.clone());
        }
        command.extend([
            "--format".to_string(),
            "json".to_string(),
            "--archived".to_string(),
            "--session".to_string(),
            run_id.to_string(),
            "--file".to_string(),
            format!("{WORK_MOUNT}/{BRIEF_FILE}"),
            "Execute the update described in the attached brief, then write the completion file as specified.".to_string(),
            "--auto".to_string(),
        ]);
        command
    }

    /// The host geectl config file, when it exists: the worker
    /// container mounts it read-only so the worker's geectl reads
    /// the same `[instances]` table the daemon scanned. No file
    /// means no mount — the worker falls back to the defaults,
    /// exactly as a daemon with no config file does.
    fn geectl_config_file() -> Option<PathBuf> {
        geectl::config::config_path()
            .ok()
            .filter(|path| path.is_file())
    }

    /// The container spec for a run, prepared before the
    /// workdir exists: the configured image, a
    /// `freshcrab-worker-<run_id>` name, the credential env
    /// names and credential files selected from the
    /// environment snapshot, and the agent command. Preparing
    /// validates the selected credential file, so a missing or
    /// unmountable file fails before anything is reported or
    /// written; only the workdir owner (`run_as`) is read
    /// after creation, in [`PreparedSpec::into_spec`].
    fn prepare_spec(
        &self,
        agent: &AgentSettings,
        run_id: &str,
        resolved: &ResolvedInstance,
        env: &WorkerEnv,
    ) -> Result<PreparedSpec, String> {
        let env_passthrough: Vec<String> =
            credential_env_names_in(&agent.model, &env.names(), resolved)
                .into_iter()
                .filter(|name| env_value_present_and_nonblank(env.get(name)))
                .collect();
        // Pin the worker to the URL the daemon resolved: the
        // daemon's environment carries no `GEECTL_OBS_URL`
        // passthrough, so without this the in-container geectl
        // would resolve the alias from the config file alone —
        // and a daemon running on a custom URL would file to
        // that URL while its worker filed to production. The
        // alias still resolves from the mounted config file, so
        // the pin and the file agree; the pin covers the
        // default-resolution divergence. No URL resolved means
        // nothing to pin: an empty value would shadow the config
        // file's URL, so the pin is omitted instead.
        let env_values: Vec<(String, String)> = if resolved.url.is_empty() {
            Vec::new()
        } else {
            vec![(
                geectl::config::OBS_URL_VAR.to_string(),
                resolved.url.clone(),
            )]
        };
        // Every `-v` source in the argv must render as the
        // path it names: the workdir (from the configured
        // root) and the geectl config file validate here,
        // before anything is reported or created, like the
        // credential files below.
        validate_mount_source(
            "the run workdir",
            &Path::new(&agent.workdir_root).join(run_id),
        )?;
        if let Some(config) = &env.geectl_config {
            validate_mount_source("the geectl config file", config)?;
        }
        Ok(PreparedSpec {
            image: agent.container_image.clone(),
            container_name: format!("freshcrab-worker-{run_id}"),
            env_passthrough,
            env_values,
            geectl_config: env.geectl_config.clone(),
            credential_files: credential_file_mounts_in(resolved, &|name| {
                env.credential_var(name)
            })?,
            command: Self::agent_command(agent, run_id),
        })
    }
}

/// A container spec validated before the run workdir exists:
/// everything [`ContainerSpec`] carries except the workdir
/// itself and its owner, which only exist after creation.
struct PreparedSpec {
    image: String,
    container_name: String,
    env_passthrough: Vec<String>,
    env_values: Vec<(String, String)>,
    geectl_config: Option<PathBuf>,
    credential_files: Vec<CredentialFileMount>,
    command: Vec<String>,
}

impl PreparedSpec {
    /// Finish the spec against the created workdir: the
    /// container runs as the workdir owner, so files the
    /// container writes stay readable by the daemon.
    fn into_spec(self, workdir: &Path) -> Result<ContainerSpec, String> {
        use std::os::unix::fs::MetadataExt;
        let meta = std::fs::metadata(workdir)
            .map_err(|e| format!("cannot stat run workdir {}: {e}", workdir.display()))?;
        Ok(ContainerSpec {
            image: self.image,
            container_name: self.container_name,
            workdir_host: workdir.to_path_buf(),
            run_as: format!("{}:{}", meta.uid(), meta.gid()),
            env_passthrough: self.env_passthrough,
            env_values: self.env_values,
            geectl_config: self.geectl_config,
            credential_files: self.credential_files,
            command: self.command,
        })
    }
}

/// Create the per-run workdir: the root may need creating,
/// the run directory itself must not already exist — a
/// pre-existing directory (or a planted symlink) at the run
/// path fails the spawn instead of receiving the brief, and
/// cleanup after a failure only ever removes a directory
/// this spawn created.
fn create_run_workdir(root: &Path, workdir: &Path) -> Result<(), String> {
    std::fs::create_dir_all(root)
        .map_err(|e| format!("cannot create run workdir root {}: {e}", root.display()))?;
    std::fs::create_dir(workdir)
        .map_err(|e| format!("cannot create run workdir {}: {e}", workdir.display()))
}

/// Write the brief and context into the created workdir. A
/// failure removes the workdir when this spawn created it, so
/// no partial run directory outlives a spawn that never
/// started; a pre-existing directory is never removed.
fn write_run_files(
    workdir: &Path,
    brief_text: &str,
    context_text: &str,
    created: bool,
) -> Result<(), String> {
    let written = atomic_write_private(&workdir.join(BRIEF_FILE), brief_text)
        .and_then(|()| atomic_write_private(&workdir.join(CONTEXT_FILE), context_text));
    if written.is_err() && created {
        let _ = std::fs::remove_dir_all(workdir);
    }
    written
}

impl UpdateExecutor for LiveExecutor {
    fn execute(
        &self,
        plan: &UpdatePlan,
        gateway: &dyn ObsGateway,
        dry_run: &DryRun,
        report: &mut dyn FnMut(&str, HandoffProgress) -> Result<(), String>,
        handoff: Option<&HandoffRecord>,
        handoff_decision: Option<&HandoffDecision>,
    ) -> Result<Execution, String> {
        if !dry_run.live() {
            let handoff_note = handoff.map_or(String::new(), |h| {
                format!(" (re-spawn with handoff {})", h.fingerprint)
            });
            dry_run.note(&format!(
                "would spawn the worker container for {} {} -> {} (run workdir under {}){handoff_note}",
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
        // Gate the live path on the backend and the required
        // fields: a Muse (or auto) backend handed to
        // the opencode spawner, or a blank command/model/image/
        // workdir, must fail fast here with a clear error instead
        // of proceeding to report plus mkdir and failing
        // obscurely. Config load already rejects most of these;
        // the executor refuses them too, so a hand-built
        // `AgentSettings` cannot slip one past.
        if agent.backend != AgentBackend::Opencode {
            return Err(format!(
                "live opencode executor needs backend opencode, got {} — hand the {} backend to its own executor, never to the opencode spawner",
                agent.backend.as_str(),
                agent.backend.as_str()
            ));
        }
        for (name, value) in [
            ("command", &agent.command),
            ("model", &agent.model),
            ("container_image", &agent.container_image),
            ("workdir_root", &agent.workdir_root),
        ] {
            if value.trim().is_empty() {
                return Err(format!(
                    "live opencode executor needs a non-blank agent {name}"
                ));
            }
        }
        // The workdir root feeds the `podman run -v` spec verbatim:
        // a relative root becomes a named volume and a `:` splits
        // the spec, stranding the run silently — refuse both
        // before anything is written.
        if !Path::new(&agent.workdir_root).is_absolute() {
            return Err(format!(
                "agent workdir_root must be absolute, got {:?} — a relative root becomes a named volume in the -v spec",
                agent.workdir_root
            ));
        }
        if agent.workdir_root.contains(':') {
            return Err(format!(
                "agent workdir_root must not contain ':', got {:?} — ':' splits the -v spec",
                agent.workdir_root
            ));
        }
        // Resolve the entry's instance through the gateway before
        // reporting or writing anything: the worker URL and its
        // credentials select together from the resolved client,
        // never from the raw entry label. A label with no client
        // fails the spawn here, so the entry escalates instead of
        // running on another instance's credentials — and nothing
        // is written for a run that never spawns.
        let resolved = gateway.resolve_instance(&plan.instance).map_err(|e| {
            format!(
                "cannot resolve the worker instance for {}: {e}",
                plan.package
            )
        })?;
        let run_id = new_run_id_with_prefix("opencode");
        let workdir = Path::new(&agent.workdir_root).join(&run_id);
        // Validate everything that can fail on the selected
        // credential file, the brief, and the context before
        // reporting or creating anything: a missing or
        // unmountable credential file fails the spawn here,
        // with no workdir, brief, or context left behind and
        // no spawn reported for a run that never starts. The
        // environment snapshot is taken once, so passthrough
        // names and the credential-file winner select from the
        // same environment.
        let env = (self.env)();
        let prepared = self.prepare_spec(agent, &run_id, &resolved, &env)?;
        let brief_text = render_opencode_brief(WORKER_BRIEF_MD, plan, &run_id, &resolved.alias);
        let context = WorkerContext {
            run_id: run_id.clone(),
            package: plan.package.clone(),
            instance: resolved.alias.clone(),
            obs_url: resolved.url.clone(),
            plan: plan.clone(),
            handoff: handoff.cloned(),
            handoff_decision: handoff_decision.cloned(),
            // In-container paths: the agent reads
            // this file inside the container, where the workdir
            // is mounted at /work.
            workdir: WORK_MOUNT.to_string(),
            completion_path: format!("{WORK_MOUNT}/{COMPLETION_FILE}"),
            verdict_path: format!("{WORK_MOUNT}/{VERDICT_FILE}"),
            log_path: format!("{WORK_MOUNT}/{LOG_FILE}"),
            max_run_secs: agent.max_run_secs,
        };
        let context_text = serde_json::to_string_pretty(&context)
            .map_err(|e| format!("cannot serialize worker context for {run_id}: {e}"))?;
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
        create_run_workdir(Path::new(&agent.workdir_root), &workdir)?;
        // A write or stat failure before the spawn attempt
        // removes the workdir this spawn created: no partial
        // run directory outlives a spawn that never started. A
        // spawn failure itself keeps the brief and context —
        // inert files the dispatcher escalates on and a later
        // leaf reclaims.
        write_run_files(&workdir, &brief_text, &context_text, true)?;
        let mut spec = prepared.into_spec(&workdir).inspect_err(|_| {
            let _ = std::fs::remove_dir_all(&workdir);
        })?;
        // The socket buffers early reports; failed launches never consume a slot.
        let reports = crate::worker_log::bind(&workdir);
        if reports.is_some() {
            spec.env_values
                .push(("FRESHCRAB_STEP_REPORTS".into(), "1".into()));
        }
        // Name the run and the workdir in a spawn failure: the
        // bare podman error omits both, while the neighboring
        // wrappers name theirs.
        let container_id = self.spawner.spawn_detached(&spec).map_err(|e| {
            if reports.is_some() {
                crate::worker_log::unlink(&workdir);
            }
            format!(
                "cannot spawn worker container for run {run_id} (workdir {}): {e}",
                workdir.display()
            )
        })?;
        if let Some(socket) = reports {
            crate::worker_log::register(&run_id, socket);
        }
        Ok(Execution::Started {
            spawn: SpawnRecord::new(
                &run_id,
                &container_id,
                &spec.container_name,
                &workdir.to_string_lossy(),
            )
            .with_build_target(plan, &resolved),
        })
    }

    /// Stop the worker container for a spawn that never landed:
    /// with no parked entry tracking it, the detached container
    /// would run to completion uncollected.
    /// Best-effort — a missing container is already gone, any
    /// other failure is logged and never propagated: the caller
    /// is already on an error path. A Muse spawn carries no
    /// container id, so there is nothing to stop for it.
    fn stop_spawn(&self, spawn: &SpawnRecord) {
        crate::worker_log::abandon(&spawn.run_id);
        let Some(container_id) = &spawn.container_id else {
            return;
        };
        if let Err(e) = self.spawner.kill_container(container_id) {
            // A missing container is already gone (see the
            // kill_container doc): log only other failures.
            if !reports_missing_container(&e) {
                eprintln!(
                    "failed to stop orphan worker container {container_id} for run {}: {e}",
                    spawn.run_id
                );
            }
        }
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

    /// A live executor isolated from the operator environment:
    /// no variables, no geectl config file. Every live-executor
    /// test constructs through here (or
    /// [`test_executor_with_env`]), so an operator's
    /// `GEECTL_OBS_*_FILE`, provider key, or config file can
    /// neither fail nor silently shape a test spawn.
    fn test_executor(
        agent: Option<AgentSettings>,
        spawner: Box<dyn ContainerSpawner>,
    ) -> LiveExecutor {
        test_executor_with_env(agent, spawner, &[], None)
    }

    fn test_executor_with_env(
        agent: Option<AgentSettings>,
        spawner: Box<dyn ContainerSpawner>,
        vars: &[(&str, &str)],
        geectl_config: Option<PathBuf>,
    ) -> LiveExecutor {
        LiveExecutor::with_env(
            agent,
            spawner,
            WorkerEnv {
                vars: vars
                    .iter()
                    .map(|(name, value)| (name.to_string(), std::ffi::OsString::from(value)))
                    .collect(),
                geectl_config,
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
        fn spawn_detached(&self, spec: &ContainerSpec) -> Result<String, String> {
            self.spawned.borrow_mut().push(spec.clone());
            Ok(self.id.clone())
        }

        fn kill_container(&self, container_id: &str) -> Result<(), String> {
            self.killed.borrow_mut().push(container_id.to_string());
            Ok(())
        }
    }

    struct FailingSpawner;

    impl ContainerSpawner for FailingSpawner {
        fn spawn_detached(&self, _spec: &ContainerSpec) -> Result<String, String> {
            Err("podman run failed (exit status: 125): no such image".to_string())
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
        fn spawn_detached(&self, _spec: &ContainerSpec) -> Result<String, String> {
            Ok("fake-id".to_string())
        }

        fn kill_container(&self, container_id: &str) -> Result<(), String> {
            self.killed.borrow_mut().push(container_id.to_string());
            Err(self.error.clone())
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

    #[test]
    fn credential_env_names_rejects_daemon_only_provider_keys() {
        // The derived provider key is the one passthrough name
        // the model string controls: a `bugzilla/…` or
        // `redmine/…` model must not select the daemon's
        // Bugzilla/Redmine API key for the worker, for the
        // default instance or a named one. A valid provider
        // still passes its own key.
        let env = [
            "BUGZILLA_API_KEY".to_string(),
            "REDMINE_API_KEY".to_string(),
            "ANTHROPIC_API_KEY".to_string(),
        ];
        for resolved in [
            ResolvedInstance {
                alias: "default".to_string(),
                alias_configured: true,
                is_default: true,
                url: String::new(),
            },
            ResolvedInstance {
                alias: "suse".to_string(),
                alias_configured: true,
                is_default: false,
                url: String::new(),
            },
        ] {
            for model in ["bugzilla/model", "redmine/model"] {
                let names = credential_env_names_in(model, &env, &resolved);
                assert!(
                    !names
                        .iter()
                        .any(|name| name == "BUGZILLA_API_KEY" || name == "REDMINE_API_KEY"),
                    "{model} must not pass a daemon-only key: {names:?}"
                );
            }
            let names = credential_env_names_in("anthropic/claude-opus-4-1", &env, &resolved);
            assert!(
                names.iter().any(|name| name == "ANTHROPIC_API_KEY"),
                "valid provider key must pass: {names:?}"
            );
        }
    }

    #[test]
    fn credential_env_names_lists_fixed_plus_provider() {
        // A named instance receives only its own OBS vars: the
        // plain default pair and every other alias's vars stay
        // out; with no alias vars present, only the provider
        // key passes.
        let names = credential_env_names_in(
            "anthropic/claude-opus-4-1",
            &[],
            &ResolvedInstance {
                alias: "suse".to_string(),
                alias_configured: true,
                is_default: false,
                url: String::new(),
            },
        );
        assert_eq!(
            names,
            vec!["ANTHROPIC_API_KEY",]
                .into_iter()
                .map(|n| n.to_string())
                .collect::<Vec<_>>()
        );
    }

    #[test]
    fn credential_env_names_default_alias_scope_shadows_plain() {
        // A configured `default` alias with any alias variable
        // set selects the alias scope wholesale: the plain
        // scope's credentials and every other alias's stay out,
        // and within the alias scope the API key wins over the
        // username/password pair.
        let env = [
            "GEECTL_OBS_USERNAME".to_string(),
            "GEECTL_OBS_PASSWORD".to_string(),
            "GEECTL_OBS_APIKEY".to_string(),
            "GEECTL_OBS_USERNAME_DEFAULT".to_string(),
            "GEECTL_OBS_PASSWORD_DEFAULT".to_string(),
            "GEECTL_OBS_APIKEY_DEFAULT".to_string(),
            "GEECTL_OBS_USERNAME_SUSE".to_string(),
            "GEECTL_OBS_PASSWORD_SUSE".to_string(),
            "GEECTL_OBS_USERNAME_TW".to_string(),
        ];
        assert_eq!(
            credential_env_names_in(
                "anthropic/claude-opus-4-1",
                &env,
                &ResolvedInstance {
                    alias: "default".to_string(),
                    alias_configured: true,
                    is_default: true,
                    url: String::new(),
                },
            ),
            vec!["GEECTL_OBS_APIKEY_DEFAULT", "ANTHROPIC_API_KEY"]
                .into_iter()
                .map(|n| n.to_string())
                .collect::<Vec<_>>()
        );
    }

    #[test]
    fn credential_env_names_default_alias_on_another_url_gets_no_plain_pair() {
        // A view literally named `default` on another URL is not
        // the default instance: its worker receives the alias
        // scope's winning form only, never the plain variables
        // and never the losing alias pair.
        let env = [
            "GEECTL_OBS_USERNAME_DEFAULT".to_string(),
            "GEECTL_OBS_PASSWORD_DEFAULT".to_string(),
            "GEECTL_OBS_APIKEY_DEFAULT".to_string(),
            "GEECTL_OBS_USERNAME".to_string(),
            "GEECTL_OBS_PASSWORD".to_string(),
            "GEECTL_OBS_APIKEY".to_string(),
        ];
        assert_eq!(
            credential_env_names_in(
                "anthropic/claude-opus-4-1",
                &env,
                &ResolvedInstance {
                    alias: "default".to_string(),
                    alias_configured: true,
                    is_default: false,
                    url: String::new(),
                },
            ),
            vec!["GEECTL_OBS_APIKEY_DEFAULT", "ANTHROPIC_API_KEY"]
                .into_iter()
                .map(|n| n.to_string())
                .collect::<Vec<_>>()
        );
    }

    #[test]
    fn credential_env_names_unlabeled_entry_on_a_named_filing_alias() {
        // An unlabeled entry routed through a named filing alias
        // receives that alias scope's winning form only: the
        // alias scope shadows the plain variables even though
        // the filing URL is the default URL, and the `_DEFAULT`
        // set never passes.
        let env = [
            "GEECTL_OBS_USERNAME".to_string(),
            "GEECTL_OBS_PASSWORD".to_string(),
            "GEECTL_OBS_APIKEY".to_string(),
            "GEECTL_OBS_USERNAME_SUSE".to_string(),
            "GEECTL_OBS_PASSWORD_SUSE".to_string(),
            "GEECTL_OBS_APIKEY_SUSE".to_string(),
            "GEECTL_OBS_USERNAME_DEFAULT".to_string(),
            "GEECTL_OBS_PASSWORD_DEFAULT".to_string(),
        ];
        assert_eq!(
            credential_env_names_in(
                "anthropic/claude-opus-4-1",
                &env,
                &ResolvedInstance {
                    alias: "suse".to_string(),
                    alias_configured: true,
                    is_default: true,
                    url: String::new(),
                },
            ),
            vec!["GEECTL_OBS_APIKEY_SUSE", "ANTHROPIC_API_KEY"]
                .into_iter()
                .map(|n| n.to_string())
                .collect::<Vec<_>>()
        );
    }

    #[test]
    fn credential_env_names_keep_a_file_alias_own_vars() {
        // An alias named `file` keeps its own variables: the
        // names derive from geectl, so `GEECTL_OBS_USERNAME_FILE`
        // is the alias's username variable, not a file variant —
        // and that alias's `_FILE_FILE` host-path variants still
        // never pass by name (their files mount instead). Its
        // API key is the winning form here.
        let env = [
            "GEECTL_OBS_USERNAME_FILE".to_string(),
            "GEECTL_OBS_PASSWORD_FILE".to_string(),
            "GEECTL_OBS_APIKEY_FILE".to_string(),
            "GEECTL_OBS_PASSWORD_FILE_FILE".to_string(),
        ];
        assert_eq!(
            credential_env_names_in(
                "anthropic/claude-opus-4-1",
                &env,
                &ResolvedInstance {
                    alias: "file".to_string(),
                    alias_configured: true,
                    is_default: false,
                    url: String::new(),
                },
            ),
            vec!["GEECTL_OBS_APIKEY_FILE", "ANTHROPIC_API_KEY"]
                .into_iter()
                .map(|n| n.to_string())
                .collect::<Vec<_>>()
        );
        // Without an API key source the alias's own
        // username/password pair is the winning form and passes
        // under its `_FILE` spelling.
        let env = [
            "GEECTL_OBS_USERNAME_FILE".to_string(),
            "GEECTL_OBS_PASSWORD_FILE".to_string(),
        ];
        assert_eq!(
            credential_env_names_in(
                "anthropic/claude-opus-4-1",
                &env,
                &ResolvedInstance {
                    alias: "file".to_string(),
                    alias_configured: true,
                    is_default: false,
                    url: String::new(),
                },
            ),
            vec![
                "GEECTL_OBS_USERNAME_FILE",
                "GEECTL_OBS_PASSWORD_FILE",
                "ANTHROPIC_API_KEY",
            ]
            .into_iter()
            .map(|n| n.to_string())
            .collect::<Vec<_>>()
        );
        // The same holds for a `file_*` alias: its winning form
        // passes, its `_FILE` variants do not.
        let env = [
            "GEECTL_OBS_USERNAME_FILE_SUSE".to_string(),
            "GEECTL_OBS_PASSWORD_FILE_SUSE".to_string(),
            "GEECTL_OBS_APIKEY_FILE_SUSE".to_string(),
            "GEECTL_OBS_PASSWORD_FILE_FILE_SUSE".to_string(),
        ];
        assert_eq!(
            credential_env_names_in(
                "anthropic/claude-opus-4-1",
                &env,
                &ResolvedInstance {
                    alias: "file_suse".to_string(),
                    alias_configured: true,
                    is_default: false,
                    url: String::new(),
                },
            ),
            vec!["GEECTL_OBS_APIKEY_FILE_SUSE", "ANTHROPIC_API_KEY"]
                .into_iter()
                .map(|n| n.to_string())
                .collect::<Vec<_>>()
        );
    }

    #[test]
    fn credential_env_names_never_passes_unscoped_secrets() {
        // The worker task is an OBS package update: no brief step
        // reads a GitHub or GitLab token, forge polling runs in
        // the daemon, and the plan names no forge host a token
        // could be scoped to. Plain and per-host forge tokens
        // therefore never pass, for the default instance or a
        // named one — and neither does any other daemon secret:
        // the Gitea, Bugzilla, Redmine, and Jira tokens and the
        // notification webhooks and the API mutation token stay
        // in the daemon.
        let env = [
            "GITHUB_TOKEN".to_string(),
            "GITLAB_TOKEN".to_string(),
            "GITHUB_TOKEN_GHE_EXAMPLE_COM".to_string(),
            "GITLAB_TOKEN_GITLAB_EXAMPLE_ORG".to_string(),
            "GEECTL_GITEA_TOKEN".to_string(),
            "BUGZILLA_API_KEY".to_string(),
            "REDMINE_API_KEY".to_string(),
            "JIRA_TOKEN".to_string(),
            "GEECTL_OBS_SSH_KEY".to_string(),
            "GEECTL_OBS_SSH_KEY_SUSE".to_string(),
            "FRESHCRAB_DISCORD_WEBHOOK_URL".to_string(),
            "FRESHCRAB_SLACK_WEBHOOK_URL".to_string(),
            "FRESHCRAB_API_TOKEN".to_string(),
            "FRESHCRAB_API_TOKEN_FILE".to_string(),
        ];
        for resolved in [
            ResolvedInstance {
                alias: "default".to_string(),
                alias_configured: true,
                is_default: true,
                url: String::new(),
            },
            ResolvedInstance {
                alias: "suse".to_string(),
                alias_configured: true,
                is_default: false,
                url: String::new(),
            },
        ] {
            let names = credential_env_names_in("anthropic/claude-opus-4-1", &env, &resolved);
            assert!(
                names.iter().all(|name| !env.contains(name)),
                "unscoped secrets must not pass to the worker: {names:?}"
            );
        }
    }

    #[test]
    fn credential_env_names_per_instance_winning_form_only() {
        let env = [
            "GEECTL_OBS_USERNAME_SUSE".to_string(),
            "GEECTL_OBS_PASSWORD_SUSE".to_string(),
            "GEECTL_OBS_APIKEY_SUSE".to_string(),
            "GEECTL_OBS_PASSWORD_FILE".to_string(),
            "GEECTL_OBS_PASSWORD_FILE_SUSE".to_string(),
            "GEECTL_OBS_SSH_KEY".to_string(),
            "GEECTL_OBS_SSH_KEY_SUSE".to_string(),
            "GEECTL_OBS_USERNAME_".to_string(),
            "GEECTL_OBS_USERNAME_suse".to_string(),
        ];
        // Only the winning form passes: the alias API key
        // outranks the alias pair, the `_FILE` variants and the
        // SSH-key variables (plain and aliased) are host paths
        // and never pass by name (their files mount instead),
        // and neither does an empty or lowercase suffix. The
        // plain variables and the other aliases' vars stay out:
        // a suse worker gets only the credential it reads.
        assert_eq!(
            credential_env_names_in(
                "anthropic/claude-opus-4-1",
                &env,
                &ResolvedInstance {
                    alias: "suse".to_string(),
                    alias_configured: true,
                    is_default: false,
                    url: String::new(),
                },
            ),
            vec!["GEECTL_OBS_APIKEY_SUSE", "ANTHROPIC_API_KEY"]
                .into_iter()
                .map(|n| n.to_string())
                .collect::<Vec<_>>()
        );
    }

    #[test]
    fn credential_env_names_winning_form_only() {
        // Within the effective scope only the winning form's
        // names pass, mirroring the mount selection: the API
        // key outranks a password source, which outranks the
        // SSH key. Host-path forms pass no secret by name (the
        // file mounts; the username still passes beside a
        // password file or SSH key, never beside an API key,
        // which needs no username). An ambiguous pair or a
        // half-configured form passes no secret at all: the
        // mount validation fails the spawn for those, and the
        // passthrough must not expose a credential the worker's
        // resolver never reads.
        let cases: &[(&[&str], &[&str])] = &[
            (
                &[
                    "GEECTL_OBS_USERNAME",
                    "GEECTL_OBS_PASSWORD",
                    "GEECTL_OBS_PASSWORD_FILE",
                    "GEECTL_OBS_SSH_KEY",
                    "GEECTL_OBS_APIKEY",
                ],
                &["GEECTL_OBS_APIKEY", "ANTHROPIC_API_KEY"],
            ),
            (
                &[
                    "GEECTL_OBS_USERNAME",
                    "GEECTL_OBS_PASSWORD",
                    "GEECTL_OBS_APIKEY_FILE",
                ],
                &["ANTHROPIC_API_KEY"],
            ),
            (
                &[
                    "GEECTL_OBS_USERNAME",
                    "GEECTL_OBS_PASSWORD",
                    "GEECTL_OBS_SSH_KEY",
                ],
                &[
                    "GEECTL_OBS_USERNAME",
                    "GEECTL_OBS_PASSWORD",
                    "ANTHROPIC_API_KEY",
                ],
            ),
            (
                &[
                    "GEECTL_OBS_USERNAME",
                    "GEECTL_OBS_PASSWORD_FILE",
                    "GEECTL_OBS_SSH_KEY",
                ],
                &["GEECTL_OBS_USERNAME", "ANTHROPIC_API_KEY"],
            ),
            (
                &["GEECTL_OBS_USERNAME", "GEECTL_OBS_SSH_KEY"],
                &["GEECTL_OBS_USERNAME", "ANTHROPIC_API_KEY"],
            ),
            (&["GEECTL_OBS_USERNAME"], &["ANTHROPIC_API_KEY"]),
            (&["GEECTL_OBS_PASSWORD"], &["ANTHROPIC_API_KEY"]),
            (
                &["GEECTL_OBS_APIKEY", "GEECTL_OBS_APIKEY_FILE"],
                &["ANTHROPIC_API_KEY"],
            ),
            (
                &[
                    "GEECTL_OBS_USERNAME",
                    "GEECTL_OBS_PASSWORD",
                    "GEECTL_OBS_PASSWORD_FILE",
                ],
                &["ANTHROPIC_API_KEY"],
            ),
            (&[], &["ANTHROPIC_API_KEY"]),
        ];
        for (env, expected) in cases {
            let env: Vec<String> = env.iter().map(|n| n.to_string()).collect();
            assert_eq!(
                credential_env_names_in("anthropic/claude-opus-4-1", &env, &default_resolved(),),
                expected.iter().map(|n| n.to_string()).collect::<Vec<_>>(),
                "env {env:?}"
            );
        }
    }

    #[test]
    fn credential_env_names_presence_selects_scope_and_form() {
        // "Set" is presence, whatever the value, as in the
        // mount selection: a blank alias API key still selects
        // the alias scope over a real plain pair, and a blank
        // plain API key still outranks a real plain pair. The
        // names list carries the blank-valued variable, so it
        // is the winning name here; the spawn filters the blank
        // value itself out, and the losing forms stay withheld
        // instead of resurrecting in the worker.
        let env = [
            "GEECTL_OBS_USERNAME".to_string(),
            "GEECTL_OBS_PASSWORD".to_string(),
            "GEECTL_OBS_APIKEY_DEFAULT".to_string(),
        ];
        assert_eq!(
            credential_env_names_in(
                "anthropic/claude-opus-4-1",
                &env,
                &configured_default_resolved(),
            ),
            vec!["GEECTL_OBS_APIKEY_DEFAULT", "ANTHROPIC_API_KEY"]
                .into_iter()
                .map(|n| n.to_string())
                .collect::<Vec<_>>()
        );
        let env = [
            "GEECTL_OBS_USERNAME".to_string(),
            "GEECTL_OBS_PASSWORD".to_string(),
            "GEECTL_OBS_APIKEY".to_string(),
        ];
        assert_eq!(
            credential_env_names_in("anthropic/claude-opus-4-1", &env, &default_resolved()),
            vec!["GEECTL_OBS_APIKEY", "ANTHROPIC_API_KEY"]
                .into_iter()
                .map(|n| n.to_string())
                .collect::<Vec<_>>()
        );
    }

    fn credential_file_env(
        pairs: &[(&str, &str)],
    ) -> impl Fn(&str) -> Result<Option<String>, String> {
        let map: std::collections::HashMap<String, String> = pairs
            .iter()
            .map(|(name, value)| (name.to_string(), value.to_string()))
            .collect();
        move |name: &str| Ok(map.get(name).cloned())
    }

    fn default_resolved() -> ResolvedInstance {
        // The synthesized `default`: no `[instances]` entry, so
        // no `_DEFAULT` scope.
        ResolvedInstance {
            alias: "default".to_string(),
            alias_configured: false,
            is_default: true,
            url: String::new(),
        }
    }

    fn configured_default_resolved() -> ResolvedInstance {
        ResolvedInstance {
            alias_configured: true,
            ..default_resolved()
        }
    }

    #[test]
    fn credential_file_mounts_default_instance_signature_key() {
        let dir = crate::test_support::test_tempdir().unwrap();
        let key = dir.path().join("obs-key");
        std::fs::write(&key, "-----BEGIN OPENSSH PRIVATE KEY-----\nkey\n").unwrap();
        let pairs = [
            ("GEECTL_OBS_USERNAME", "alice"),
            ("GEECTL_OBS_SSH_KEY", key.to_str().unwrap()),
            // Another alias's key file never mounts for the
            // default instance.
            ("GEECTL_OBS_SSH_KEY_SUSE", "/nonexistent/suse-key"),
        ];
        let env = credential_file_env(&pairs);
        let mounts = credential_file_mounts_in(&default_resolved(), &env).unwrap();
        assert_eq!(mounts.len(), 1);
        assert_eq!(mounts[0].env_name, "GEECTL_OBS_SSH_KEY");
        assert_eq!(
            mounts[0].container_path(),
            "/run/secrets/freshcrab/geectl_obs_ssh_key"
        );
        assert_eq!(mounts[0].host_path, std::fs::canonicalize(&key).unwrap());
    }

    #[test]
    fn credential_file_mounts_winning_form_only() {
        // A password source outranks the SSH key and an API key
        // outranks both: only the winning form's file mounts,
        // and a losing form's missing file neither mounts nor
        // fails the spawn — geectl never reads it.
        let dir = crate::test_support::test_tempdir().unwrap();
        let password_file = dir.path().join("password");
        std::fs::write(&password_file, "secret").unwrap();
        let pairs = [
            ("GEECTL_OBS_USERNAME", "alice"),
            ("GEECTL_OBS_PASSWORD_FILE", password_file.to_str().unwrap()),
            ("GEECTL_OBS_SSH_KEY", "/nonexistent/obs-key"),
        ];
        let env = credential_file_env(&pairs);
        let mounts = credential_file_mounts_in(&default_resolved(), &env).unwrap();
        assert_eq!(
            mounts
                .iter()
                .map(|mount| mount.env_name.as_str())
                .collect::<Vec<_>>(),
            vec!["GEECTL_OBS_PASSWORD_FILE"]
        );
        let apikey_file = dir.path().join("apikey");
        std::fs::write(&apikey_file, "token").unwrap();
        let pairs = [
            ("GEECTL_OBS_APIKEY_FILE", apikey_file.to_str().unwrap()),
            ("GEECTL_OBS_PASSWORD_FILE", "/nonexistent/password"),
            ("GEECTL_OBS_SSH_KEY", "/nonexistent/obs-key"),
        ];
        let env = credential_file_env(&pairs);
        let mounts = credential_file_mounts_in(&default_resolved(), &env).unwrap();
        assert_eq!(
            mounts
                .iter()
                .map(|mount| mount.env_name.as_str())
                .collect::<Vec<_>>(),
            vec!["GEECTL_OBS_APIKEY_FILE"]
        );
    }

    #[test]
    fn credential_file_mounts_alias_scope_shadows_plain() {
        // A configured `default` alias: any alias variable set
        // selects the alias scope
        // wholesale, as geectl resolves it: the plain scope's
        // files are neither mounted nor validated, and a plain
        // higher-precedence credential does not outrank the
        // alias scope's fingerprint.
        let dir = crate::test_support::test_tempdir().unwrap();
        let key = dir.path().join("default-key");
        std::fs::write(&key, "-----BEGIN OPENSSH PRIVATE KEY-----\nkey\n").unwrap();
        let pairs = [
            ("GEECTL_OBS_USERNAME_DEFAULT", "alice"),
            ("GEECTL_OBS_SSH_KEY_DEFAULT", key.to_str().unwrap()),
            ("GEECTL_OBS_USERNAME", "alice"),
            ("GEECTL_OBS_PASSWORD_FILE", "/nonexistent/password"),
            ("GEECTL_OBS_SSH_KEY", "/nonexistent/plain-key"),
        ];
        let env = credential_file_env(&pairs);
        let mounts = credential_file_mounts_in(&configured_default_resolved(), &env).unwrap();
        assert_eq!(
            mounts
                .iter()
                .map(|mount| mount.env_name.as_str())
                .collect::<Vec<_>>(),
            vec!["GEECTL_OBS_SSH_KEY_DEFAULT"]
        );
        let pairs = [
            ("GEECTL_OBS_USERNAME_DEFAULT", "alice"),
            (
                "GEECTL_OBS_SSH_KEY_DEFAULT",
                "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            ),
            ("GEECTL_OBS_USERNAME", "alice"),
            ("GEECTL_OBS_PASSWORD", "secret"),
        ];
        let env = credential_file_env(&pairs);
        let err = credential_file_mounts_in(&configured_default_resolved(), &env).unwrap_err();
        assert!(err.contains("GEECTL_OBS_SSH_KEY_DEFAULT"), "{err}");
        assert!(err.contains("fingerprint"), "{err}");
    }

    #[test]
    fn credential_file_mounts_synthesized_default_ignores_stray_alias_vars() {
        // `default` synthesized for the effective URL is not a
        // configured alias: geectl reads no `_DEFAULT` variables
        // for it, so a stray alias variable must not displace
        // the plain scope's file, fail the spawn, or mount.
        let dir = crate::test_support::test_tempdir().unwrap();
        let password_file = dir.path().join("password");
        std::fs::write(&password_file, "secret").unwrap();
        let pairs = [
            ("GEECTL_OBS_USERNAME", "alice"),
            ("GEECTL_OBS_PASSWORD_FILE", password_file.to_str().unwrap()),
            ("GEECTL_OBS_USERNAME_DEFAULT", "mallory"),
            (
                "GEECTL_OBS_SSH_KEY_DEFAULT",
                "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            ),
            ("GEECTL_OBS_APIKEY_FILE_DEFAULT", "/nonexistent/apikey"),
        ];
        let env = credential_file_env(&pairs);
        let mounts = credential_file_mounts_in(&default_resolved(), &env).unwrap();
        assert_eq!(
            mounts
                .iter()
                .map(|mount| mount.env_name.as_str())
                .collect::<Vec<_>>(),
            vec!["GEECTL_OBS_PASSWORD_FILE"]
        );
        // A non-UTF-8 stray alias value is not read either.
        let env = |name: &str| -> Result<Option<String>, String> {
            match name {
                "GEECTL_OBS_USERNAME" => Ok(Some("alice".to_string())),
                "GEECTL_OBS_PASSWORD_FILE" => Ok(Some(password_file.to_str().unwrap().to_string())),
                name if name.ends_with("_DEFAULT") => Err(format!("{name} is not valid UTF-8")),
                _ => Ok(None),
            }
        };
        let mounts = credential_file_mounts_in(&default_resolved(), &env).unwrap();
        assert_eq!(mounts.len(), 1);
        assert_eq!(mounts[0].env_name, "GEECTL_OBS_PASSWORD_FILE");
    }

    #[test]
    fn credential_env_names_synthesized_default_excludes_stray_alias_vars() {
        // The passthrough half of the same rule: a synthesized
        // `default` passes the plain scope's winning form,
        // never `_DEFAULT` — a stray alias API key neither
        // passes nor shadows the plain pair.
        let env = [
            "GEECTL_OBS_USERNAME".to_string(),
            "GEECTL_OBS_PASSWORD".to_string(),
            "GEECTL_OBS_USERNAME_DEFAULT".to_string(),
            "GEECTL_OBS_PASSWORD_DEFAULT".to_string(),
            "GEECTL_OBS_APIKEY_DEFAULT".to_string(),
        ];
        assert_eq!(
            credential_env_names_in("anthropic/claude-opus-4-1", &env, &default_resolved()),
            vec![
                "GEECTL_OBS_USERNAME",
                "GEECTL_OBS_PASSWORD",
                "ANTHROPIC_API_KEY",
            ]
            .into_iter()
            .map(|n| n.to_string())
            .collect::<Vec<_>>()
        );
    }

    #[test]
    fn credential_file_mounts_synthesized_alias_off_default_mounts_nothing() {
        // A synthesized alias on a non-default instance has no
        // applicable scope: the plain default file must never
        // mount for it, and the stray alias file must not
        // either. Case does not resurrect the scope.
        for alias in ["default", "Default"] {
            let pairs = [
                ("GEECTL_OBS_USERNAME", "alice"),
                ("GEECTL_OBS_PASSWORD_FILE", "/nonexistent/password"),
                ("GEECTL_OBS_APIKEY_FILE_DEFAULT", "/nonexistent/apikey"),
            ];
            let env = credential_file_env(&pairs);
            let mounts = credential_file_mounts_in(
                &ResolvedInstance {
                    alias: alias.to_string(),
                    alias_configured: false,
                    is_default: false,
                    url: String::new(),
                },
                &env,
            )
            .unwrap();
            assert!(mounts.is_empty(), "{alias}: {mounts:?}");
        }
    }

    #[test]
    fn credential_file_mounts_public_key_file_fails_closed() {
        // A public-key file's private half lives in an agent or
        // beside it on the host; the worker has neither, so a
        // winning Signature public-key file fails the spawn
        // naming the variable, like the fingerprint form.
        // Beside a password it is skipped: Basic wins.
        let dir = crate::test_support::test_tempdir().unwrap();
        let public = dir.path().join("obs-key.pub");
        std::fs::write(
            &public,
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI alice@host\n",
        )
        .unwrap();
        let pairs = [
            ("GEECTL_OBS_USERNAME", "alice"),
            ("GEECTL_OBS_SSH_KEY", public.to_str().unwrap()),
        ];
        let env = credential_file_env(&pairs);
        let err = credential_file_mounts_in(&default_resolved(), &env).unwrap_err();
        assert!(err.contains("GEECTL_OBS_SSH_KEY"), "{err}");
        assert!(err.contains("public key"), "{err}");
        let pairs = [
            ("GEECTL_OBS_USERNAME", "alice"),
            ("GEECTL_OBS_PASSWORD", "secret"),
            ("GEECTL_OBS_SSH_KEY", public.to_str().unwrap()),
        ];
        let env = credential_file_env(&pairs);
        let mounts = credential_file_mounts_in(&default_resolved(), &env).unwrap();
        assert!(mounts.is_empty(), "{mounts:?}");
    }

    #[test]
    fn credential_file_mounts_non_utf8_and_untrimmed_file_path() {
        // A non-UTF-8 value is an error naming the variable,
        // never silently absent; a `_FILE` path is used
        // untrimmed, as geectl reads it, so a file whose name
        // carries surrounding spaces mounts by that name.
        let env = |name: &str| -> Result<Option<String>, String> {
            if name == "GEECTL_OBS_SSH_KEY" {
                Err(format!("{name} is not valid UTF-8"))
            } else {
                Ok(None)
            }
        };
        let err = credential_file_mounts_in(&default_resolved(), &env).unwrap_err();
        assert!(err.contains("GEECTL_OBS_SSH_KEY"), "{err}");
        let dir = crate::test_support::test_tempdir().unwrap();
        let spaced = dir.path().join(" password ");
        std::fs::write(&spaced, "secret").unwrap();
        let pairs = [
            ("GEECTL_OBS_USERNAME", "alice"),
            ("GEECTL_OBS_PASSWORD_FILE", spaced.to_str().unwrap()),
        ];
        let env = credential_file_env(&pairs);
        let mounts = credential_file_mounts_in(&default_resolved(), &env).unwrap();
        assert_eq!(mounts.len(), 1);
        assert_eq!(mounts[0].host_path, std::fs::canonicalize(&spaced).unwrap());
    }

    #[test]
    fn credential_file_mounts_named_instance_alias_only() {
        let dir = crate::test_support::test_tempdir().unwrap();
        let key = dir.path().join("suse-key");
        std::fs::write(&key, "key").unwrap();
        let pairs = [
            ("GEECTL_OBS_USERNAME_SUSE", "alice"),
            ("GEECTL_OBS_SSH_KEY_SUSE", key.to_str().unwrap()),
            // The plain default key never mounts for a named
            // instance.
            ("GEECTL_OBS_SSH_KEY", "/nonexistent/default-key"),
        ];
        let env = credential_file_env(&pairs);
        let mounts = credential_file_mounts_in(
            &ResolvedInstance {
                alias: "suse".to_string(),
                alias_configured: true,
                is_default: false,
                url: String::new(),
            },
            &env,
        )
        .unwrap();
        assert_eq!(mounts.len(), 1);
        assert_eq!(mounts[0].env_name, "GEECTL_OBS_SSH_KEY_SUSE");
        assert_eq!(
            mounts[0].container_path(),
            "/run/secrets/freshcrab/geectl_obs_ssh_key_suse"
        );
    }

    #[test]
    fn credential_file_mounts_fingerprint_winning_fails_closed() {
        // A Signature-only deployment naming an agent key by
        // fingerprint cannot mount it: the spawn fails naming
        // the variable instead of spawning a worker with no
        // usable credential.
        let pairs = [
            ("GEECTL_OBS_USERNAME", "alice"),
            (
                "GEECTL_OBS_SSH_KEY",
                "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            ),
        ];
        let env = credential_file_env(&pairs);
        let err = credential_file_mounts_in(
            &ResolvedInstance {
                alias: "default".to_string(),
                alias_configured: true,
                is_default: true,
                url: String::new(),
            },
            &env,
        )
        .unwrap_err();
        assert!(err.contains("GEECTL_OBS_SSH_KEY"), "{err}");
        assert!(err.contains("fingerprint"), "{err}");
    }

    #[test]
    fn credential_file_mounts_fingerprint_outranked_is_skipped() {
        // A password pair outranks the SSH key, so an agent
        // fingerprint beside it is skipped: the worker
        // authenticates with the password, as the daemon does.
        let pairs = [
            ("GEECTL_OBS_USERNAME", "alice"),
            ("GEECTL_OBS_PASSWORD", "secret"),
            (
                "GEECTL_OBS_SSH_KEY",
                "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            ),
        ];
        let env = credential_file_env(&pairs);
        let mounts = credential_file_mounts_in(
            &ResolvedInstance {
                alias: "default".to_string(),
                alias_configured: true,
                is_default: true,
                url: String::new(),
            },
            &env,
        )
        .unwrap();
        assert!(mounts.is_empty(), "{mounts:?}");
    }

    #[test]
    fn credential_file_mounts_missing_file_fails_closed() {
        let pairs = [
            ("GEECTL_OBS_USERNAME", "alice"),
            ("GEECTL_OBS_SSH_KEY", "/nonexistent/obs-key"),
        ];
        let env = credential_file_env(&pairs);
        let err = credential_file_mounts_in(
            &ResolvedInstance {
                alias: "default".to_string(),
                alias_configured: true,
                is_default: true,
                url: String::new(),
            },
            &env,
        )
        .unwrap_err();
        assert!(err.contains("GEECTL_OBS_SSH_KEY"), "{err}");
    }

    #[test]
    fn credential_file_mounts_symlinked_file_fails_closed() {
        // Geectl's secret-file opener refuses symlinks; mounting
        // the canonical target would bypass that guard and hand
        // the worker a file the daemon itself rejects.
        let dir = crate::test_support::test_tempdir().unwrap();
        let target = dir.path().join("password");
        std::fs::write(&target, "secret").unwrap();
        let link = dir.path().join("password-link");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        let pairs = [
            ("GEECTL_OBS_USERNAME", "alice"),
            ("GEECTL_OBS_PASSWORD_FILE", link.to_str().unwrap()),
        ];
        let env = credential_file_env(&pairs);
        let err = credential_file_mounts_in(&default_resolved(), &env).unwrap_err();
        assert!(err.contains("GEECTL_OBS_PASSWORD_FILE"), "{err}");
        assert!(err.contains("symlink"), "{err}");
    }

    // Non-UTF8 filenames cannot exist on macOS: APFS rejects
    // them with EILSEQ, so the canonical-target case only runs
    // where such names exist (Linux CI).
    #[test]
    #[cfg(target_os = "linux")]
    fn credential_file_mounts_non_utf8_canonical_target_fails_closed() {
        // The named path is UTF-8 and its final component is no
        // symlink, but an intermediate parent link canonicalizes
        // into a non-UTF-8 directory: rendering that canonical
        // path into the mount spec would change the source, so
        // the spawn fails naming the variable instead.
        use std::os::unix::ffi::OsStrExt;
        let dir = crate::test_support::test_tempdir().unwrap();
        let real = dir.path().join(std::ffi::OsStr::from_bytes(b"real-\xff"));
        std::fs::create_dir(&real).unwrap();
        std::fs::write(real.join("password"), "secret").unwrap();
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        let named = link.join("password");
        let pairs = [
            ("GEECTL_OBS_USERNAME", "alice"),
            ("GEECTL_OBS_PASSWORD_FILE", named.to_str().unwrap()),
        ];
        let env = credential_file_env(&pairs);
        let err = credential_file_mounts_in(&default_resolved(), &env).unwrap_err();
        assert!(err.contains("GEECTL_OBS_PASSWORD_FILE"), "{err}");
        assert!(err.contains("UTF-8"), "{err}");
    }

    #[test]
    fn credential_file_mounts_invalid_pairs_fail_closed() {
        // Configurations geectl rejects mount nothing: both-set
        // value+file, a password source or SSH key without a
        // username, and a username with no credential source.
        let dir = crate::test_support::test_tempdir().unwrap();
        let file = dir.path().join("secret");
        std::fs::write(&file, "secret").unwrap();
        let path = file.to_str().unwrap();
        for (pairs, needle) in [
            (
                vec![
                    ("GEECTL_OBS_APIKEY", "token"),
                    ("GEECTL_OBS_APIKEY_FILE", path),
                ],
                "GEECTL_OBS_APIKEY_FILE",
            ),
            (
                vec![
                    ("GEECTL_OBS_USERNAME", "alice"),
                    ("GEECTL_OBS_PASSWORD", "secret"),
                    ("GEECTL_OBS_PASSWORD_FILE", path),
                ],
                "GEECTL_OBS_PASSWORD_FILE",
            ),
            (
                vec![("GEECTL_OBS_PASSWORD_FILE", path)],
                "GEECTL_OBS_PASSWORD_FILE",
            ),
            (vec![("GEECTL_OBS_SSH_KEY", path)], "GEECTL_OBS_SSH_KEY"),
            (
                vec![("GEECTL_OBS_USERNAME", "alice")],
                "GEECTL_OBS_USERNAME",
            ),
        ] {
            let env = credential_file_env(&pairs);
            let err = credential_file_mounts_in(&default_resolved(), &env).unwrap_err();
            assert!(err.contains(needle), "{pairs:?}: {err}");
        }
    }

    #[test]
    fn credential_file_mounts_oversized_ssh_key_fails_closed() {
        // The public-key shape check reads bounded, mirroring
        // geectl's secret-file cap: an oversized key file fails
        // naming the variable instead of loading whole.
        let dir = crate::test_support::test_tempdir().unwrap();
        let key = dir.path().join("obs-key");
        std::fs::write(&key, "x".repeat(64 * 1024 + 1)).unwrap();
        let pairs = [
            ("GEECTL_OBS_USERNAME", "alice"),
            ("GEECTL_OBS_SSH_KEY", key.to_str().unwrap()),
        ];
        let env = credential_file_env(&pairs);
        let err = credential_file_mounts_in(&default_resolved(), &env).unwrap_err();
        assert!(err.contains("GEECTL_OBS_SSH_KEY"), "{err}");
    }

    #[test]
    fn podman_argv_mounts_credential_files_read_only() {
        let spec = ContainerSpec {
            image: "localhost/freshcrab-worker:latest".to_string(),
            container_name: "freshcrab-worker-run-1".to_string(),
            workdir_host: PathBuf::from("/srv/freshcrab/runs/run-1"),
            run_as: "1001:1001".to_string(),
            env_passthrough: vec!["GEECTL_OBS_USERNAME".to_string()],
            env_values: Vec::new(),
            geectl_config: None,
            credential_files: vec![CredentialFileMount {
                env_name: "GEECTL_OBS_SSH_KEY".to_string(),
                host_path: PathBuf::from("/srv/freshcrab/obs-key"),
            }],
            command: vec!["opencode".to_string(), "run".to_string()],
        };
        let argv = podman_run_argv(&spec);
        assert!(
            argv.windows(2).any(|pair| pair
                == [
                    "-v",
                    "/srv/freshcrab/obs-key:/run/secrets/freshcrab/geectl_obs_ssh_key:ro"
                ]),
            "{argv:?}"
        );
        assert!(
            argv.windows(2).any(|pair| pair
                == [
                    "-e",
                    "GEECTL_OBS_SSH_KEY=/run/secrets/freshcrab/geectl_obs_ssh_key"
                ]),
            "{argv:?}"
        );
        // The host path reaches podman only as the mount
        // source, never as the variable's value.
        assert!(
            !argv
                .iter()
                .any(|arg| arg == "GEECTL_OBS_SSH_KEY=/srv/freshcrab/obs-key"),
            "{argv:?}"
        );
    }

    #[test]
    fn agent_command_passes_configured_agent() {
        let mut agent = opencode_agent(std::path::Path::new("/tmp"));
        agent.agent = Some("build".to_string());
        let command = LiveExecutor::agent_command(&agent, "run-1");
        assert_eq!(
            command,
            vec![
                "opencode",
                "run",
                "--model",
                "anthropic/claude-opus-4-1",
                "--agent",
                "build",
                "--format",
                "json",
                "--archived",
                "--session",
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
        assert!(!LiveExecutor::agent_command(&plain, "run-1").contains(&"--agent".to_string()));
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
            env_passthrough: vec![
                "GEECTL_OBS_USERNAME".to_string(),
                "ANTHROPIC_API_KEY".to_string(),
            ],
            env_values: Vec::new(),
            geectl_config: None,
            credential_files: Vec::new(),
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
                "--user",
                "1001:1001",
                "--cap-drop=ALL",
                "--security-opt=no-new-privileges",
                "--pids-limit=1024",
                "--memory=8g",
                "-v",
                "/srv/freshcrab/runs/run-1:/work:rw",
                "-e",
                "HOME=/work",
                "-e",
                "GEECTL_OBS_USERNAME",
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
    fn podman_argv_carries_explicit_env_values() {
        // Explicit assignments ride `-e NAME=VALUE`, after the
        // name-only passthrough and before the image: the OBS URL
        // pin must reach the container as a value, never as a
        // name to look up in the daemon's environment.
        let spec = ContainerSpec {
            image: "localhost/freshcrab-worker:latest".to_string(),
            container_name: "freshcrab-worker-run-1".to_string(),
            workdir_host: PathBuf::from("/srv/freshcrab/runs/run-1"),
            run_as: "1001:1001".to_string(),
            env_passthrough: vec!["GEECTL_OBS_USERNAME".to_string()],
            env_values: vec![(
                "GEECTL_OBS_URL".to_string(),
                "https://api.suse.example".to_string(),
            )],
            geectl_config: None,
            credential_files: Vec::new(),
            command: vec!["opencode".to_string(), "run".to_string()],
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
                "--cap-drop=ALL",
                "--security-opt=no-new-privileges",
                "--pids-limit=1024",
                "--memory=8g",
                "-v",
                "/srv/freshcrab/runs/run-1:/work:rw",
                "-e",
                "HOME=/work",
                "-e",
                "GEECTL_OBS_USERNAME",
                "-e",
                "GEECTL_OBS_URL=https://api.suse.example",
                "localhost/freshcrab-worker:latest",
                "opencode",
                "run",
            ]
            .into_iter()
            .map(|s| s.to_string())
            .collect::<Vec<_>>()
        );
    }

    #[test]
    fn podman_argv_mounts_the_geectl_config_read_only() {
        let spec = ContainerSpec {
            image: "localhost/freshcrab-worker:latest".to_string(),
            container_name: "freshcrab-worker-run-1".to_string(),
            workdir_host: PathBuf::from("/srv/freshcrab/runs/run-1"),
            run_as: "1001:1001".to_string(),
            env_passthrough: vec!["GEECTL_OBS_USERNAME".to_string()],
            env_values: Vec::new(),
            geectl_config: Some(PathBuf::from("/srv/freshcrab/geectl/config.toml")),
            credential_files: Vec::new(),
            command: vec!["opencode".to_string(), "run".to_string()],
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
                "--cap-drop=ALL",
                "--security-opt=no-new-privileges",
                "--pids-limit=1024",
                "--memory=8g",
                "-v",
                "/srv/freshcrab/runs/run-1:/work:rw",
                "-e",
                "HOME=/work",
                "-v",
                "/srv/freshcrab/geectl/config.toml:/work/.config/geectl/config.toml:ro",
                "-e",
                "GEECTL_OBS_USERNAME",
                "localhost/freshcrab-worker:latest",
                "opencode",
                "run",
            ]
            .into_iter()
            .map(|s| s.to_string())
            .collect::<Vec<_>>()
        );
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
        assert!(err.contains("not configured"), "{err}");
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
            assert!(err.contains("backend opencode"), "{err}");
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
            assert!(
                err.contains(&format!("non-blank agent {field}")),
                "{field}: {err}"
            );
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
        assert!(err.contains("must be absolute"), "{err}");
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
        assert!(err.contains("must not contain ':'"), "{err}");
        assert!(spawned.borrow().is_empty());
        assert!(
            crate::test_support::test_tempdir_unowned_entry_names(dir.path())
                .unwrap()
                .is_empty()
        );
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
        // The container runs as the workdir owner.
        {
            use std::os::unix::fs::MetadataExt;
            let meta = std::fs::metadata(workdir).unwrap();
            assert_eq!(spec.run_as, format!("{}:{}", meta.uid(), meta.gid()));
        }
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
        // Isolated from the operator environment: the canned
        // snapshot is empty, so no passthrough name, credential
        // file, or config mount is selected — whatever the
        // operator's variables or config file carry.
        assert!(
            spec.env_passthrough.is_empty(),
            "{:?}",
            spec.env_passthrough
        );
        assert!(
            spec.credential_files.is_empty(),
            "{:?}",
            spec.credential_files
        );
        assert_eq!(spec.geectl_config, None);
    }

    #[test]
    fn execute_live_resolves_the_worker_instance_from_the_gateway() {
        // An unlabeled entry on a named filing alias spawns with
        // the filing alias in the worker context, so the
        // in-container geectl resolves the same instance the
        // daemon's gateway view uses — never the literal
        // `default`.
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
    fn leap_spawn_pins_maintained_package() {
        let dir = crate::test_support::ShortWorkdir::new("exec");
        let (spawner, _) = FakeSpawner::new("deadbeef-container-id");
        let executor = test_executor(Some(opencode_agent(dir.path())), Box::new(spawner));
        let mut plan = factory_plan();
        plan.target = Target::Leap {
            version: "15.6".into(),
        };
        plan.devel_project = None;
        plan.devel_package = None;
        let execution = executor
            .execute(
                &plan,
                &FakeObsGateway::new(),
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
    fn execute_live_pins_the_worker_to_the_resolved_obs_url() {
        // The worker container is pinned to the URL the daemon
        // resolved — the alias alone cannot select the server,
        // because two instances can share an alias on different
        // URLs. The pin rides `GEECTL_OBS_URL` in the spec, and
        // the context carries the same URL. A context file from
        // before the pin still parses, with an empty URL.
        let workdir_root = crate::test_support::ShortWorkdir::new("exec");
        let agent = opencode_agent(workdir_root.path());
        let (spawner, spawned) = FakeSpawner::new("deadbeef-container-id");
        let executor = test_executor(Some(agent), Box::new(spawner));
        let mut plan = factory_plan();
        plan.instance = "suse".to_string();
        plan.devel_package = Some("renamed".into());
        let mut gateway = FakeObsGateway::new();
        let mut suse = FakeObsGateway::new();
        suse.resolved = Some(ResolvedInstance {
            alias: "suse".to_string(),
            alias_configured: true,
            is_default: false,
            url: "https://api.suse.example".to_string(),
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
        assert_eq!(context.obs_url, "https://api.suse.example");
        let target = serde_json::to_value(&spawn.build_target).unwrap();
        assert_eq!(target["instance"], "suse");
        assert_eq!(target["project"], "home:scarabeus_iv");
        assert_eq!(target["package"], "renamed");
        let specs = spawned.borrow();
        assert_eq!(specs.len(), 1);
        assert!(
            specs[0].env_values.contains(&(
                "GEECTL_OBS_URL".to_string(),
                "https://api.suse.example".to_string()
            )),
            "the worker is pinned to the resolved URL: {:?}",
            specs[0].env_values
        );
        // An old context file without the URL still parses.
        let mut value: serde_json::Value = serde_json::from_str(&context_text).unwrap();
        value.as_object_mut().unwrap().remove("obs_url");
        let old: WorkerContext = serde_json::from_value(value).unwrap();
        assert_eq!(old.obs_url, "");
    }

    #[test]
    fn execute_live_keeps_a_default_alias_on_another_url_out_of_the_default_credentials() {
        // An entry tagged `default` whose `default` view lives on
        // another URL spawns with instance `default` — and the
        // spec's env passthrough carries no plain OBS variables:
        // the resolved instance is not the default instance.
        let workdir_root = crate::test_support::ShortWorkdir::new("exec");
        let agent = opencode_agent(workdir_root.path());
        let (spawner, spawned) = FakeSpawner::new("deadbeef-container-id");
        let executor = test_executor(Some(agent), Box::new(spawner));
        let plan = factory_plan();
        assert_eq!(plan.instance, "default");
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
        assert_eq!(context.instance, "default");
        let specs = spawned.borrow();
        assert_eq!(specs.len(), 1);
        assert!(
            !specs[0].env_passthrough.iter().any(|name| {
                matches!(
                    name.as_str(),
                    "GEECTL_OBS_USERNAME"
                        | "GEECTL_OBS_PASSWORD"
                        | "GEECTL_OBS_APIKEY"
                        | "OSC_USERNAME"
                        | "OSC_PASSWORD"
                )
            }),
            "a default alias on another URL must not receive the plain pair: {:?}",
            specs[0].env_passthrough
        );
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
        assert!(err.contains("lock gone"), "{err}");
        assert!(spawned.borrow().is_empty());
        assert!(
            crate::test_support::test_tempdir_unowned_entry_names(dir.path())
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn execute_live_missing_credential_file_writes_nothing() {
        // The selected credential file is validated before the
        // workdir, brief, and context are created and before
        // the spawn is reported: a missing file fails the spawn
        // with nothing written and nothing reported.
        let dir = crate::test_support::test_tempdir().unwrap();
        let agent = opencode_agent(dir.path());
        let (spawner, spawned) = FakeSpawner::new("fake-id");
        let executor = test_executor_with_env(
            Some(agent),
            Box::new(spawner),
            &[
                ("GEECTL_OBS_USERNAME", "alice"),
                ("GEECTL_OBS_PASSWORD_FILE", "/nonexistent/password"),
            ],
            None,
        );
        let plan = factory_plan();
        let gateway = FakeObsGateway::new();
        let dry = DryRun::new(false);
        let reports = std::cell::RefCell::new(0usize);
        let err = executor
            .execute(
                &plan,
                &gateway,
                &dry,
                &mut |_, _| {
                    *reports.borrow_mut() += 1;
                    Ok(())
                },
                None,
                None,
            )
            .unwrap_err();
        assert!(err.contains("GEECTL_OBS_PASSWORD_FILE"), "{err}");
        assert!(spawned.borrow().is_empty());
        assert_eq!(*reports.borrow(), 0, "validation precedes the report");
        assert!(
            crate::test_support::test_tempdir_unowned_entry_names(dir.path())
                .unwrap()
                .is_empty(),
            "no workdir, brief, or context may be left behind"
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
    fn execute_live_selects_credentials_from_the_canned_env() {
        // The canned snapshot drives the whole selection: the
        // username passes by name, the password file mounts,
        // its variable does not pass by name, and the canned
        // geectl config mounts — none of it from the operator
        // environment.
        let dir = crate::test_support::test_tempdir().unwrap();
        let password_file = dir.path().join("password");
        std::fs::write(&password_file, "secret").unwrap();
        let config = dir.path().join("config.toml");
        std::fs::write(&config, "[instances]\n").unwrap();
        let workdir_root = crate::test_support::ShortWorkdir::new("exec");
        let agent = opencode_agent(workdir_root.path());
        let (spawner, spawned) = FakeSpawner::new("deadbeef-container-id");
        let executor = test_executor_with_env(
            Some(agent),
            Box::new(spawner),
            &[
                ("GEECTL_OBS_USERNAME", "alice"),
                ("GEECTL_OBS_PASSWORD_FILE", password_file.to_str().unwrap()),
                ("ANTHROPIC_API_KEY", "provider-key"),
            ],
            Some(config.clone()),
        );
        let plan = factory_plan();
        let gateway = FakeObsGateway::new();
        let dry = DryRun::new(false);
        let execution = executor
            .execute(&plan, &gateway, &dry, &mut |_, _| Ok(()), None, None)
            .unwrap();
        let _spawn = take_started(execution);
        let specs = spawned.borrow();
        assert_eq!(specs.len(), 1);
        let spec = &specs[0];
        assert_eq!(
            spec.env_passthrough,
            vec![
                "GEECTL_OBS_USERNAME".to_string(),
                "ANTHROPIC_API_KEY".to_string()
            ]
        );
        assert_eq!(spec.credential_files.len(), 1);
        assert_eq!(
            spec.credential_files[0].env_name,
            "GEECTL_OBS_PASSWORD_FILE"
        );
        assert_eq!(
            spec.credential_files[0].host_path,
            std::fs::canonicalize(&password_file).unwrap()
        );
        assert_eq!(spec.geectl_config, Some(config));
    }

    #[test]
    fn execute_live_blank_winning_credential_shadows_losing_forms() {
        // A blank API key is set, as the mount selection reads
        // it: it outranks the real username/password pair, so
        // the pair must not pass to the worker even though the
        // blank value itself is filtered from the passthrough.
        // Passing the pair would hand the worker a credential
        // the daemon's resolver never reads.
        let workdir_root = crate::test_support::ShortWorkdir::new("exec");
        let agent = opencode_agent(workdir_root.path());
        let (spawner, spawned) = FakeSpawner::new("deadbeef-container-id");
        let executor = test_executor_with_env(
            Some(agent),
            Box::new(spawner),
            &[
                ("GEECTL_OBS_USERNAME", "alice"),
                ("GEECTL_OBS_PASSWORD", "secret"),
                ("GEECTL_OBS_APIKEY", "  "),
                ("ANTHROPIC_API_KEY", "provider-key"),
            ],
            None,
        );
        let plan = factory_plan();
        let gateway = FakeObsGateway::new();
        let dry = DryRun::new(false);
        let execution = executor
            .execute(&plan, &gateway, &dry, &mut |_, _| Ok(()), None, None)
            .unwrap();
        let _spawn = take_started(execution);
        let specs = spawned.borrow();
        assert_eq!(specs.len(), 1);
        assert_eq!(
            specs[0].env_passthrough,
            vec!["ANTHROPIC_API_KEY".to_string()]
        );
        assert!(specs[0].credential_files.is_empty());
    }

    #[test]
    fn execute_live_unmountable_mount_sources_fail_closed() {
        // Every `-v` source renders into the mount spec as text:
        // a source that is not valid UTF-8 or carries a
        // mount-spec separator would mount something other than
        // the intended path, so the spawn fails before anything
        // is created or spawned — for the config mount and the
        // workdir mount alike, not only credential files.
        use std::os::unix::ffi::OsStrExt;
        let dir = crate::test_support::test_tempdir().unwrap();
        let cases: Vec<(PathBuf, Option<PathBuf>, &str)> = vec![
            (
                dir.path().to_path_buf(),
                Some(PathBuf::from(std::ffi::OsStr::from_bytes(
                    b"/srv/geectl-\xff/config.toml",
                ))),
                "UTF-8",
            ),
            (
                dir.path().to_path_buf(),
                Some(PathBuf::from("/srv/geectl:evil/config.toml")),
                "separator",
            ),
            // The execute gate already refuses a relative or
            // colon-carrying workdir root; a comma reaches the
            // mount-source validation in `prepare_spec`.
            (PathBuf::from("/srv/runs,evil"), None, "separator"),
        ];
        for (workdir_root, config, needle) in cases {
            let agent = opencode_agent(&workdir_root);
            let (spawner, spawned) = FakeSpawner::new("deadbeef-container-id");
            let executor = test_executor_with_env(Some(agent), Box::new(spawner), &[], config);
            let plan = factory_plan();
            let gateway = FakeObsGateway::new();
            let dry = DryRun::new(false);
            let err = executor
                .execute(&plan, &gateway, &dry, &mut |_, _| Ok(()), None, None)
                .unwrap_err();
            assert!(err.contains(needle), "{workdir_root:?}: {err}");
            assert!(spawned.borrow().is_empty(), "{workdir_root:?}");
        }
    }

    #[test]
    fn execute_live_spawn_failure_errors() {
        let dir = crate::test_support::test_tempdir().unwrap();
        let agent = opencode_agent(dir.path());
        let executor = test_executor(Some(agent), Box::new(FailingSpawner));
        let plan = factory_plan();
        let gateway = FakeObsGateway::new();
        let dry = DryRun::new(false);
        let err = executor
            .execute(&plan, &gateway, &dry, &mut |_, _| Ok(()), None, None)
            .unwrap_err();
        assert!(err.contains("no such image"), "{err}");
        // The failure names the run and the workdir.
        assert!(
            err.contains("cannot spawn worker container for run"),
            "{err}"
        );
        assert!(
            err.contains(&dir.path().to_string_lossy().into_owned()),
            "{err}"
        );
        // The brief and context stay behind: inert files, the
        // dispatcher escalates the item and a later leaf
        // reclaims the workdir.
        let mut entries =
            crate::test_support::test_tempdir_unowned_entry_names(dir.path()).unwrap();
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
            "steps": {"branch": true, "bump": true, "spec_cleaner": true, "obs_build": true, "rpmcrab": true, "adversarial_audit": true},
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
        let dir = crate::test_support::test_tempdir().unwrap();
        let agent = opencode_agent(dir.path());
        let (spawner, _spawned) = FakeSpawner::new("fake-id");
        let killed = spawner.killed();
        let executor = test_executor(Some(agent), Box::new(spawner));
        assert!(crate::worker_log::listen(dir.path(), "rejected-run"));
        executor.stop_spawn(&SpawnRecord::new(
            "rejected-run",
            "cid-1",
            "freshcrab-worker-run-1",
            "/srv/runs/run-1",
        ));
        assert_eq!(*killed.borrow(), vec!["cid-1".to_string()]);
        assert!(
            !crate::worker_log::samples()
                .iter()
                .any(|(id, _)| id == "rejected-run")
        );
    }

    #[test]
    fn stop_spawn_is_a_noop_for_a_muse_spawn() {
        let dir = crate::test_support::test_tempdir().unwrap();
        let agent = opencode_agent(dir.path());
        let (spawner, _spawned) = FakeSpawner::new("fake-id");
        let killed = spawner.killed();
        let executor = test_executor(Some(agent), Box::new(spawner));
        executor.stop_spawn(&SpawnRecord::new_muse(
            "run-1",
            "/srv/handover/run-1.json",
            "/srv/work/run-1",
        ));
        assert!(killed.borrow().is_empty());
    }

    #[test]
    fn completion_file_rejects_go_with_low() {
        let text = r#"{
            "run_id": "run-1", "package": "foo",
            "steps": {"branch": true, "bump": true, "spec_cleaner": true, "obs_build": true, "rpmcrab": true, "adversarial_audit": true},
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
        let outside =
            crate::test_support::test_tmp_fixture_dir("freshcrab-symlink-outside").unwrap();
        std::fs::write(
            outside.join("completion.json"),
            r#"{"run_id": "run-1", "package": "foo", "steps": {"branch": true, "bump": true, "spec_cleaner": true, "obs_build": true, "rpmcrab": true, "adversarial_audit": true}, "gate_stamp_tree": "tree-abc", "branch_project": "home:user:branches:foo", "started_at": 1000, "finished_at": 2000, "log_tail": []}"#,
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
            "steps": {"branch": true, "bump": true, "spec_cleaner": true, "obs_build": true, "rpmcrab": true, "adversarial_audit": true, "branchh": true},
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
            "steps": {"branch": true, "bump": true, "spec_cleaner": true, "obs_build": true, "rpmcrab": true, "adversarial_audit": true},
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
            "steps": {"branch": true, "bump": true, "spec_cleaner": true, "obs_build": true, "rpmcrab": true, "adversarial_audit": true},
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
            "steps": {"branch": true, "bump": true, "spec_cleaner": true, "obs_build": true, "rpmcrab": true, "adversarial_audit": true},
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
        executor.stop_spawn(&SpawnRecord::new(
            "run-1",
            "cid-1",
            "freshcrab-worker-run-1",
            "/srv/runs/run-1",
        ));
        assert_eq!(*killed.borrow(), vec!["cid-1".to_string()]);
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
        executor.stop_spawn(&SpawnRecord::new(
            "run-1",
            "cid-1",
            "freshcrab-worker-run-1",
            "/srv/runs/run-1",
        ));
        assert_eq!(*killed.borrow(), vec!["cid-1".to_string()]);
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
}
