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
//! reading the brief the spawner rendered. The container holds
//! no OBS credential, no geectl config and no agent socket: OBS
//! operations go through the daemon broker (see
//! `worker_broker`), authorized by a per-run scoped token. The
//! secrets that pass are the model provider key and that
//! scoped broker token, both by name (`podman run -e NAME`);
//! podman reads the values from the daemon's own environment
//! at spawn time — a name absent from the daemon env is
//! skipped, never passed empty. The container runs with
//! `--network=none`: its only egress is the daemon egress
//! proxy (see `worker_egress`) over a Unix socket in the
//! workdir, judged against `agent.egress_allowlist`, reached
//! through the in-container `worker-egress-proxy` forwarder
//! the agent command is wrapped in.

use crate::api_dto::RpmcrabMetricsDto;
use crate::atomic::atomic_write_private;
use crate::config::{AgentBackend, AgentSettings};
use crate::dry_run::DryRun;
use crate::handover::{new_run_id_with_prefix, strip_handover_variant_appendices, valid_run_id};
use crate::obs_gateway::ObsGateway;
use crate::observer::TokenSplit;
#[cfg(test)]
use crate::observer::TokenUsage;
use crate::queue::{
    HandoffDecision, HandoffProgress, HandoffRecord, PendingFiling, PrefixedStampIdentity,
    QueueEntry, SpawnRecord,
};
use crate::worker::{
    CompletedSteps, Execution, OcrVerdict, UpdateExecutor, UpdatePlan, judged_sle_incident,
};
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

/// The worker container's pids limit: generous for
/// an agent run — cargo-scale process trees stay well under it —
/// bounded against a fork bomb.
pub const CONTAINER_PIDS_LIMIT: u32 = 1024;
/// The worker container's memory limit: generous for
/// an agent run that never compiles a package in-container,
/// bounded against a runaway.
pub const CONTAINER_MEMORY: &str = "8g";
/// The worker container's writable scratch mounts: the root
/// filesystem is read-only, so the only writable paths are
/// the per-run workdir ([`WORK_MOUNT`], also `HOME`, holding
/// the agent's cache and config) and these tmpfs mounts for
/// tool scratch space. Sized so a runaway scratch write
/// fails with ENOSPC inside the memory limit instead of
/// filling the host. No `noexec`: the workdir mount is
/// executable either way, so it would only break tools that
/// run scratch scripts. There is deliberately no CPU limit:
/// rootless podman without the `cpu` cgroup controller
/// delegated (only `memory` and `pids` by default) fails
/// the spawn outright on `--cpus`, `--cpu-shares` and
/// `--cpuset-cpus`, so an unconditional CPU bound would
/// break that deployment instead of confining the worker.
pub const CONTAINER_TMPFS: &[&str] = &[
    "/tmp:rw,nosuid,nodev,size=2g",
    "/var/tmp:rw,nosuid,nodev,size=512m",
];

/// The per-run workdir's disk ceiling, in allocated bytes:
/// the one writable path no container flag bounds. The
/// workdir is a host bind mount — the daemon binds the
/// broker/egress sockets in it before the spawn and reads
/// the completion/verdict file from it after — so a tmpfs
/// or size-limited volume at [`WORK_MOUNT`] would hide
/// those files from the daemon, and `--storage-opt size`
/// bounds only the (already read-only) root filesystem
/// where the host filesystem supports project quotas at
/// all. The bound is therefore the daemon watchdog (see
/// [`run_workdir_watchdog`]): past this ceiling it
/// force-kills the container, worker and grader alike.
/// Generous beside the memory/tmpfs bounds — a checkout,
/// upstream tarballs, downloaded RPMs and the agent cache
/// stay well under it — and small beside a host disk, so a
/// prompt-injected or runaway agent fills at most the
/// ceiling plus one poll interval of writes.
pub const WORKDIR_DISK_CEILING_BYTES: u64 = 16 * 1024 * 1024 * 1024;
/// The per-run workdir's entry ceiling: an inode flood of
/// empty files fills no bytes but exhausts the host
/// filesystem's inodes and the watchdog's own walk, so the
/// entry count breaches beside the byte ceiling.
pub const WORKDIR_MAX_ENTRIES: u64 = 1_000_000;
/// How often the workdir watchdog re-measures a running
/// container's workdir. Short beside the daemon cycle
/// (minutes): at host disk speed a cycle-length gap is no
/// bound at all, and the walk early-exits past the ceiling.
const WORKDIR_WATCHDOG_POLL: std::time::Duration = std::time::Duration::from_secs(5);
/// How long the watchdog thread tolerates a container it
/// cannot prove anything about — podman inspect answering
/// nothing, continuously — before giving the thread up
/// with a log line instead of leaking one thread per spawn
/// forever. The bound is on unprovability, never on the
/// run: a provably running container keeps its watchdog
/// past this (a `max_run_secs` over a day keeps the disk
/// bound for the whole run), and collect re-arms a fresh
/// watchdog on its next cycle after a give-up, so the
/// thread bound never drops the disk bound beside a live
/// container the daemon can still see.
const WORKDIR_WATCHDOG_MAX_UNPROVABLE: std::time::Duration =
    std::time::Duration::from_secs(24 * 60 * 60);
/// Consecutive deleted-open scans that may fail to prove
/// themselves beside a provably running container before
/// the watchdog kills it: the tree walk cannot see
/// unlinked-but-open blocks, so a scan the agent defeats
/// (killing or stopping the scanner, saturating the pids
/// limit so the exec cannot start, a non-dumpable process
/// hiding its fds) must fail closed, with a short grace
/// for a transient exec failure beside a container that
/// is exiting under the scan.
const WORKDIR_WATCHDOG_MAX_UNPROVABLE_SCANS: usize = 3;
/// The deleted-open scan's own wait bound: a scanner the
/// agent stopped must not wedge the watchdog thread past
/// a couple of poll intervals.
const WORKDIR_SCAN_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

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
    /// The RESOLVED instance alias (see
    /// `ObsGateway::resolve_instance`), never the raw entry
    /// label — an unlabeled entry's worker reads the filing
    /// alias here. The worker holds no credential and selects
    /// no server: the daemon stamped the alias and the URL
    /// (see `obs_url`) into the broker scope at spawn, and the
    /// broker executes against that instance. The alias alone
    /// never selects the server: two instances can share an
    /// alias on different URLs.
    pub instance: String,
    /// The OBS API URL the daemon's gateway view resolved for
    /// this instance, stamped into the broker scope. Empty
    /// when the daemon resolved no URL; the broker then reads
    /// the daemon's configured default. Old context files
    /// without this field still parse.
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
    /// The expanded identity the gate stamp judged: the
    /// `gate-stamp-identity` capture, read at gate time,
    /// never a freeze capture. Empty on a legacy completion
    /// recorded before stamp identity existed: unknown
    /// provenance, collect escalates instead of trusting the
    /// freeze pin alone.
    #[serde(default, flatten)]
    pub identity: PrefixedStampIdentity,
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
    /// Metrics only: the daemon re-runs rpmcrab itself over
    /// the built RPMs for the spec-notices gate leg.
    #[serde(default)]
    pub rpmcrab_metrics: Option<RpmcrabMetricsDto>,
    /// The rpmcrab tool identity from the validate run's JSON
    /// report (`rpmcrab <version>`, from its `program` and
    /// `version` fields), or `null` when unreported.
    #[serde(default)]
    pub rpmcrab_tool: Option<String>,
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
    #[cfg(test)]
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
    /// from uncached input: the attribution view, where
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
        if self.rpmcrab_tool.is_some() && !self.steps.rpmcrab {
            return Err(
                "completion reports an rpmcrab tool without attesting the rpmcrab step".to_string(),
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

/// One container's verified identity beside its state: the
/// id podman assigned, which distinguishes a pre-existing
/// container under a name from a same-named successor this
/// spawn created after the first was removed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContainerIdentity {
    pub id: String,
    pub state: ContainerState,
}

/// Parse the three-field `podman inspect --format` output:
/// `<id> <running> <exit-code>`, exactly three fields. A pure
/// function so the shape is pinned by a unit test.
pub fn parse_inspect_identity_format(output: &str) -> Result<ContainerIdentity, String> {
    let mut parts = output.split_whitespace();
    let id = parts
        .next()
        .ok_or_else(|| format!("podman inspect printed nothing to parse: {output:?}"))?;
    let rest: Vec<&str> = parts.collect();
    if rest.len() != 2 {
        return Err(format!(
            "podman inspect printed no state beside the id: {output:?}"
        ));
    }
    Ok(ContainerIdentity {
        id: id.to_string(),
        state: parse_inspect_format(&rest.join(" "))?,
    })
}

/// The container-inspection seam: podman
/// in production, a fake in tests.
pub trait ContainerInspector {
    /// Inspect a container's verified identity and state:
    /// `Ok(None)` is gone, an error is podman unable to
    /// answer. The default cannot answer, which reads as an
    /// unproven baseline and a fail-closed reconcile — never
    /// as a missing container.
    fn inspect_identity(&self, _container_id: &str) -> Result<Option<ContainerIdentity>, String> {
        Err("container identity inspection unavailable through this inspector".to_string())
    }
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
    /// Remove a container that persists past exit (the daemon
    /// grader's: no `--rm`, so its exit code stays readable
    /// until the daemon removes it). Never defaulted to a
    /// no-op success: cleanup must not report a container
    /// removed while it still stands, so an inspector that
    /// cannot remove fails closed like `inspect_identity`.
    fn remove(&self, container_id: &str) -> Result<(), String> {
        Err(format!(
            "container {container_id} removal unsupported by this inspector"
        ))
    }
    /// The container log tail, for naming why a container
    /// exited nonzero before it is removed. The default
    /// cannot read logs; the caller reports the exit code
    /// alone rather than guessing at the cause.
    #[allow(dead_code)]
    fn log_tail(&self, _container_id: &str) -> Result<String, String> {
        Err("container log tail unavailable through this inspector".to_string())
    }
    /// Scan the container's processes for deleted-but-held
    /// workdir inodes (see [`parse_deleted_workdir_scan`]):
    /// the raw scanner output, at most `max_lines` inode
    /// lines. The default cannot scan, which the watchdog
    /// reads as unprovable accounting and fails closed on
    /// — never as zero deleted bytes.
    fn deleted_workdir_scan(&self, _container_id: &str, _max_lines: u64) -> Result<String, String> {
        Err("deleted-workdir scan unavailable through this inspector".to_string())
    }
    /// Arm the workdir disk watchdog for a container this
    /// daemon did not just spawn — collect re-arming a
    /// worker that outlived a daemon restart, whose spawn
    /// watchdog died with the previous daemon. `Ok(true)`
    /// armed, `Ok(false)` already armed in this process.
    /// The default cannot arm, so a caller that must bound
    /// the container fails closed on it, like
    /// `inspect_identity`.
    fn arm_workdir_watchdog(
        &self,
        _workdir: &Path,
        _container_id: &str,
        _container_name: &str,
    ) -> Result<bool, String> {
        Err("workdir watchdog arming unavailable through this inspector".to_string())
    }
}

/// Variables a scrubbed child keeps from the daemon's
/// environment, when set: the runtime/config locations
/// podman and git resolve their own state through (XDG
/// dirs, registry auth, docker config, the session bus),
/// and the proxy variables their network reads need. Proxy
/// values can carry credentials; they ride only into the
/// podman/git binary itself — `podman_run_argv` sets
/// `--http-proxy=false`, so podman does not copy them into
/// the container, whose environment stays spec-controlled
/// (explicit `-e` only).
const CHILD_ENV_KEEP: &[&str] = &[
    "HOME",
    "XDG_RUNTIME_DIR",
    "XDG_CONFIG_HOME",
    "XDG_DATA_HOME",
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "NO_PROXY",
    "http_proxy",
    "https_proxy",
    "no_proxy",
    "REGISTRY_AUTH_FILE",
    "DOCKER_CONFIG",
    "DBUS_SESSION_BUS_ADDRESS",
    #[cfg(windows)]
    "SystemRoot",
    #[cfg(windows)]
    "windir",
    #[cfg(windows)]
    "TEMP",
    #[cfg(windows)]
    "TMP",
    #[cfg(windows)]
    "USERPROFILE",
    #[cfg(windows)]
    "APPDATA",
    #[cfg(windows)]
    "LOCALAPPDATA",
    #[cfg(windows)]
    "ProgramFiles",
    #[cfg(windows)]
    "ProgramData",
    #[cfg(windows)]
    "COMSPEC",
    #[cfg(windows)]
    "PATHEXT",
];

/// Scrub a daemon child's environment: `env_clear` plus
/// `PATH` (a fixed fallback when the daemon has none) and
/// the [`CHILD_ENV_KEEP`] variables when set. Daemon
/// credentials, provider keys and config variables never
/// ride into a child by inheritance; a caller that must
/// pass a value (the podman `-e NAME` passthrough) sets it
/// explicitly after scrubbing.
pub(crate) fn scrub_child_env(command: &mut std::process::Command) {
    scrub_child_env_from(command, &|name| std::env::var_os(name));
}

fn scrub_child_env_from(
    command: &mut std::process::Command,
    lookup: &dyn Fn(&str) -> Option<std::ffi::OsString>,
) {
    command.env_clear();
    command.env(
        "PATH",
        lookup("PATH").unwrap_or_else(|| std::ffi::OsString::from("/usr/local/bin:/usr/bin:/bin")),
    );
    for name in CHILD_ENV_KEEP {
        if let Some(value) = lookup(name) {
            command.env(name, value);
        }
    }
}

/// Podman configuration selectors kept for podman commands
/// only, when set: the documented config-file overrides
/// (`CONTAINERS_CONF` and friends), the storage
/// driver/options overrides, and `SSH_AUTH_SOCK` for a
/// remote connection (`CONTAINER_HOST`/`CONTAINER_CONNECTION`)
/// authenticating through the operator's SSH agent.
/// Without them a host with a custom storage root loses
/// sight of containers created before the scrub — inspect
/// and kill would read a different store than the one that
/// created them — and a remote connection relying on the
/// agent cannot authenticate for inspect, kill, or run.
/// The socket path rides only into the podman client
/// itself: the container environment stays spec-controlled
/// (explicit `-e` only), so agent access never enters the
/// worker container. `SSL_CERT_FILE`/`SSL_CERT_DIR` ride
/// the same way: Go's system cert pool honours them, so a
/// registry trusted only through a custom CA bundle keeps
/// working in the podman client, never in the worker.
/// Git children never see these: they select podman's own
/// configuration, nothing else's.
const PODMAN_ENV_KEEP: &[&str] = &[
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
];

/// A `podman` command with a scrubbed environment (see
/// [`scrub_child_env`]) plus the podman configuration
/// selectors ([`PODMAN_ENV_KEEP`]).
fn podman_command() -> std::process::Command {
    podman_command_from(&|name| std::env::var_os(name))
}

fn podman_command_from(
    lookup: &dyn Fn(&str) -> Option<std::ffi::OsString>,
) -> std::process::Command {
    let mut command = std::process::Command::new("podman");
    scrub_child_env_from(&mut command, lookup);
    for name in PODMAN_ENV_KEEP {
        if let Some(value) = lookup(name) {
            command.env(name, value);
        }
    }
    command
}

/// Whether a `podman` binary resolves on `PATH`: the spawn
/// prerequisite the daemon startup check reads, so a live
/// container-backend deployment without podman (the quadlet
/// image ships none and provides no runtime endpoint) refuses
/// at startup naming the prerequisite instead of failing
/// every dispatch at spawn time. A `PATH` lookup only — the
/// binary is never executed by the check, and a present
/// binary with a dead runtime endpoint still fails at spawn,
/// named there.
pub fn podman_binary_available() -> bool {
    podman_binary_available_from(std::env::var_os("PATH").as_deref())
}

fn podman_binary_available_from(path: Option<&std::ffi::OsStr>) -> bool {
    let Some(path) = path else {
        return false;
    };
    std::env::split_paths(path).any(|dir| {
        let candidate = dir.join("podman");
        std::fs::metadata(&candidate).is_ok_and(|meta| {
            meta.is_file() && {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    meta.permissions().mode() & 0o111 != 0
                }
                #[cfg(not(unix))]
                {
                    true
                }
            }
        })
    })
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
    fn inspect_identity(&self, container_id: &str) -> Result<Option<ContainerIdentity>, String> {
        let output = podman_command()
            .args([
                "inspect",
                "--format",
                "{{.Id}} {{.State.Running}} {{.State.ExitCode}}",
                container_id,
            ])
            .output()
            .map_err(|e| format!("cannot run podman inspect (failed to start: {e})"))?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            if reports_missing_container(&stderr) {
                return Ok(None);
            }
            return Err(format!(
                "podman inspect failed ({}): {}",
                output.status,
                stderr.trim()
            ));
        }
        parse_inspect_identity_format(&String::from_utf8_lossy(&output.stdout)).map(Some)
    }

    fn inspect(&self, container_id: &str) -> Result<ContainerState, String> {
        let output = podman_command()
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

    fn log_tail(&self, container_id: &str) -> Result<String, String> {
        let output = podman_command()
            .args(["logs", "--tail", "20", container_id])
            .output()
            .map_err(|e| format!("cannot run podman logs (failed to start: {e})"))?;
        if !output.status.success() {
            return Err(format!(
                "podman logs failed ({}): {}",
                output.status,
                String::from_utf8_lossy(&output.stderr).trim()
            ));
        }
        let mut text = String::from_utf8_lossy(&output.stdout).into_owned();
        text.push_str(&String::from_utf8_lossy(&output.stderr));
        Ok(text)
    }

    fn kill(&self, container_id: &str) -> Result<(), String> {
        podman_kill(container_id, false)
    }

    fn kill_force(&self, container_id: &str) -> Result<(), String> {
        podman_kill(container_id, true)
    }

    fn remove(&self, container_id: &str) -> Result<(), String> {
        let output = podman_command()
            .args(["rm", "--force", container_id])
            .output()
            .map_err(|e| format!("cannot run podman rm (failed to start: {e})"))?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            if reports_missing_container(&stderr) {
                return Ok(());
            }
            return Err(format!(
                "podman rm failed ({}): {}",
                output.status,
                stderr.trim()
            ));
        }
        Ok(())
    }

    fn deleted_workdir_scan(&self, container_id: &str, max_lines: u64) -> Result<String, String> {
        run_deleted_workdir_scan(container_id, max_lines)
    }

    fn arm_workdir_watchdog(
        &self,
        workdir: &Path,
        container_id: &str,
        container_name: &str,
    ) -> Result<bool, String> {
        arm_workdir_watchdog(workdir, container_id, container_name)
    }
}

fn podman_kill(container_id: &str, force: bool) -> Result<(), String> {
    let mut args = vec!["kill"];
    if force {
        args.extend(["--signal", "KILL"]);
    }
    args.push(container_id);
    let output = podman_command()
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

/// The one orphan-container stop authority, backend-agnostic:
/// kill every container identity the run may stand under —
/// the derived name plus the recorded container id and the
/// recorded container name (see
/// `queue::container_identity_targets`), so a name-only or
/// renamed recorded container is stopped beside the derived
/// name — through `inspector`, whatever backend is selected
/// now: a handover or dry-run executor selected after a
/// config change must not clear an opencode orphan it never
/// touched. Confirmed only when every target is gone, exited,
/// or killed; an inspect error (podman cannot answer) or a
/// failed kill is unconfirmed and the caller keeps the orphan
/// record. An invalid run id derives no identity and is
/// unconfirmed.
pub fn stop_orphan_container(
    inspector: &dyn ContainerInspector,
    run_id: &str,
    container_id: Option<&str>,
    container_name: Option<&str>,
    extra_container_targets: &[String],
) -> bool {
    let Some(mut targets) =
        crate::queue::container_identity_targets(run_id, container_id, container_name)
    else {
        eprintln!(
            "orphan stop: run id {run_id:?} is not a valid container component; keeping the record"
        );
        return false;
    };
    // The union extra set: differing recorded identities a
    // same-run record carried beside the id/name slots stop
    // here too, never beside a cleared record.
    for target in extra_container_targets {
        if !target.is_empty() && !targets.iter().any(|value| value == target) {
            targets.push(target.clone());
        }
    }
    let mut stopped = true;
    for target in &targets {
        let target_stopped = match inspector.inspect(target) {
            Ok(ContainerState::Gone | ContainerState::Exited { .. }) => true,
            Ok(ContainerState::Running) => match inspector.kill_force(target) {
                Ok(()) => true,
                Err(e) if reports_missing_container(&e) => true,
                Err(e) => {
                    eprintln!(
                        "failed to stop orphan worker container {target} for run {run_id}: {e}"
                    );
                    false
                }
            },
            Err(e) => {
                eprintln!(
                    "cannot confirm orphan worker container {target} for run {run_id} stopped: {e}"
                );
                false
            }
        };
        stopped &= target_stopped;
    }
    stopped
}

/// Stop a spawn's possible container through the production
/// inspector (see `stop_orphan_container`): the backend-agnostic
/// authority the production handover and dry-run executors call
/// explicitly from their required `UpdateExecutor::stop_spawn`
/// (the live executor stops through its spawner seam), so the
/// stop never depends on which backend happens to be selected
/// when the orphan is found.
pub fn stop_spawn_backend_agnostic(spawn: &SpawnRecord) -> bool {
    let stopped = stop_orphan_container(
        &PodmanInspector,
        &spawn.run_id,
        spawn.container_id.as_deref(),
        spawn.container_name.as_deref(),
        &spawn.extra_container_targets,
    );
    // Only a confirmed stop clears the run: an unconfirmed
    // kill keeps the broker and the log receiver beside the
    // record.
    stopped && confirm_stopped_run(&spawn.run_id)
}

/// Post-kill confirmation shared by both stop paths: cut
/// egress whether or not the broker quiesces (cutting the
/// worker's egress never waits on the broker), require
/// broker quiescence, and only then drop the log receiver
/// and confirm the stop. An unconfirmed quiesce keeps the
/// receiver and reports unconfirmed, so the caller keeps
/// the record for the retry instead of clearing beside a
/// mutation still landing.
fn confirm_stopped_run(run_id: &str) -> bool {
    let broker_quiesced = crate::worker_broker::abandon(run_id);
    crate::worker_egress::abandon(run_id);
    if !broker_quiesced {
        eprintln!(
            "orphan stop: broker operation for run {run_id} still in flight; keeping the record"
        );
        return false;
    }
    crate::worker_log::abandon(run_id);
    true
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

/// A [`ContainerInspector`] over a [`ContainerSpawner`]: the
/// live executor holds only the spawner seam, and the
/// baseline/reconcile helpers read the inspector seam, so the
/// worker spawn reconciles through the same code as the
/// daemon grader instead of a second copy.
pub(crate) struct SpawnerInspector<'a>(pub &'a dyn ContainerSpawner);

impl ContainerInspector for SpawnerInspector<'_> {
    fn inspect_identity(&self, container_id: &str) -> Result<Option<ContainerIdentity>, String> {
        self.0.inspect_container_identity(container_id)
    }
    fn inspect(&self, container_id: &str) -> Result<ContainerState, String> {
        self.0.inspect_container(container_id)
    }
    fn kill(&self, container_id: &str) -> Result<(), String> {
        self.0.kill_container(container_id)
    }
    fn kill_force(&self, container_id: &str) -> Result<(), String> {
        self.0.kill_container_force(container_id)
    }
    fn remove(&self, container_id: &str) -> Result<(), String> {
        self.0.remove_container(container_id)
    }
    fn arm_workdir_watchdog(
        &self,
        workdir: &Path,
        container_id: &str,
        container_name: &str,
    ) -> Result<bool, String> {
        self.0
            .arm_workdir_watchdog(workdir, container_id, container_name)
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
    let assignment = match &plan.batch {
        Some(batch) => format!("{assignment}{}\n", batch.brief_section(&plan.package)),
        None => assignment,
    };
    format!(
        "{assignment}{}",
        strip_handover_variant_appendices(brief_md)
    )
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

/// One detached worker container: everything the spawner needs
/// to build the `podman run` invocation. The command is the
/// agent invocation *inside* the container; the image, name,
/// mount, and env passthrough are the container's own shape.
/// `Debug` is manual: `env_materialized` carries `.env` secret
/// values, so it prints names only — a derived `Debug` would
/// print the values into any log or assertion failure.
#[derive(Clone, PartialEq, Eq)]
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
    /// Provider-key env var names to pass through (`-e NAME`),
    /// never values.
    pub env_passthrough: Vec<String>,
    /// Explicit env assignments for the container (`-e NAME=VALUE`):
    /// values the daemon sets itself, never passthrough — the
    /// broker socket path, which must name the in-container
    /// socket exactly. Empty when nothing is pinned.
    pub env_values: Vec<(String, String)>,
    /// Secret assignments materialized into the podman child's
    /// environment and passed by name (`-e NAME`): a `.env`
    /// provider key (not in the process environment, so `-e
    /// NAME` alone cannot forward it) and the per-run broker
    /// token. The values never enter the argv.
    pub env_materialized: Vec<(String, String)>,
    /// The agent command inside the container.
    pub command: Vec<String>,
    /// Remove the container on exit (`--rm`). Worker runs
    /// remove themselves; the daemon grader does not, so its
    /// exit code stays readable until the daemon removes it
    /// — a `--rm` grader that exits nonzero after writing a
    /// verdict would read Gone with the code lost.
    pub remove_on_exit: bool,
}

impl std::fmt::Debug for ContainerSpec {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ContainerSpec")
            .field("image", &self.image)
            .field("container_name", &self.container_name)
            .field("workdir_host", &self.workdir_host)
            .field("run_as", &self.run_as)
            .field("env_passthrough", &self.env_passthrough)
            .field("env_values", &self.env_values)
            .field(
                "env_materialized",
                &self
                    .env_materialized
                    .iter()
                    .map(|(name, _)| name.as_str())
                    .collect::<Vec<_>>(),
            )
            .field("command", &self.command)
            .field("remove_on_exit", &self.remove_on_exit)
            .finish()
    }
}

/// How a detached spawn failed, split by what the caller may
/// conclude about the container: a definite pre-launch failure
/// spends and leaks nothing, an uncertain startup must be
/// reconciled against the container name before any budget
/// reservation releases or any error claims nothing runs, and
/// a launch without an id is a confirmed spend whose container
/// the caller cleans up by its verified name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SpawnError {
    /// Podman never ran (the exec itself failed): no
    /// container was created.
    NotLaunched(String),
    /// `podman run` exited nonzero: the container may have
    /// been created, and may even have started, before the
    /// failure. Reconcile by name (see
    /// [`reconcile_spawn_error`]).
    Uncertain(String),
    /// `podman run` succeeded but printed no usable container
    /// id: the container launched, its id is simply unknown.
    /// Reconcile and clean up by name; the spend stands.
    LaunchedWithoutId(String),
}

impl SpawnError {
    /// The failure reason, for the caller's error text.
    pub fn message(&self) -> &str {
        match self {
            SpawnError::NotLaunched(message)
            | SpawnError::Uncertain(message)
            | SpawnError::LaunchedWithoutId(message) => message,
        }
    }

    /// Whether podman's own success confirms the launch, id
    /// or no id: such a spawn meters even when the container
    /// is already gone at reconcile time.
    pub fn launched_confirmed(&self) -> bool {
        matches!(self, SpawnError::LaunchedWithoutId(_))
    }
}

/// Whether the spawn's container name was taken before the
/// spawn attempt, and by which container: the baseline that
/// tells a container this spawn created (absent before, or a
/// different id after) from a pre-existing container the
/// spawn never owned (same id after — the name conflict
/// explains the failure, and the container is never removed)
/// and from an unanswerable baseline (present after may be
/// either, so it is left in place and named).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum SpawnBaseline {
    Absent,
    Present(String),
    Unknown,
}

/// Take the pre-spawn baseline for `container_name`, with
/// the standing container's id when one stands there. An
/// inspect error reads `Unknown`, never absent: the spawn
/// still proceeds (a returned id is verified identity on its
/// own), and only the uncertain-failure reconcile treats the
/// baseline as unproven.
pub(crate) fn spawn_baseline(
    inspector: &dyn ContainerInspector,
    container_name: &str,
) -> SpawnBaseline {
    match inspector.inspect_identity(container_name) {
        Ok(None) => SpawnBaseline::Absent,
        Ok(Some(identity)) => SpawnBaseline::Present(identity.id),
        Err(_) => SpawnBaseline::Unknown,
    }
}

/// One uncertain spawn reconciled against its container name:
/// whether a launch stands (the spend commits; a definite
/// no-launch releases), and the note naming the container's
/// disposition for the caller's error.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ReconciledSpawn {
    pub launched: bool,
    pub note: String,
    /// A container this spawn may own is still standing (or
    /// unprovable): its persisted identity record must stay
    /// for recovery instead of being cleared with the grade.
    pub container_left: bool,
}

/// Kill (when it may still run) and remove a container by id
/// or verified name. `None` is cleaned up — a successful
/// `podman rm --force` is the stopped confirmation, so a
/// kill refusal beside it (podman refuses to kill a
/// non-running container) is not a cleanup failure. `Some`
/// names the container and the manual removal, logged here
/// and carried in the caller's error: a failed removal must
/// never read as silent litter beside the record (spawn or
/// grader identity) that owns the container.
pub(crate) fn kill_and_remove_container(
    inspector: &dyn ContainerInspector,
    container_name: &str,
    container_id: &str,
    kill_first: bool,
) -> Option<String> {
    let kill_failure = if kill_first {
        inspector
            .kill_force(container_id)
            .err()
            .map(|e| format!("kill failed: {e}"))
    } else {
        None
    };
    match inspector.remove(container_id) {
        Ok(()) => None,
        Err(e) => {
            let mut failures: Vec<String> = kill_failure.into_iter().collect();
            failures.push(format!("remove failed: {e}"));
            let note = format!(
                "container {container_name} ({container_id}) cleanup failed ({}); remove it manually (podman rm --force {container_id})",
                failures.join("; ")
            );
            eprintln!("{note}");
            Some(note)
        }
    }
}

/// Reconcile an uncertain spawn failure against the container
/// name and its pre-spawn `baseline` (see [`SpawnBaseline`]):
/// a container absent before and present after, or present
/// under a different id than the baseline, is this spawn's —
/// killed, removed, and metered as launched; the same
/// pre-existing container is left untouched and the failure
/// reads not-launched (a launch podman itself confirmed
/// still meters, but removes nothing it did not create); an
/// unproven baseline or an inspect error leaves any possible
/// container in place, names it for manual removal, and
/// meters fail-closed rather than releasing a reservation
/// beside a container that may still run.
pub(crate) fn reconcile_spawn_error(
    inspector: &dyn ContainerInspector,
    container_name: &str,
    baseline: SpawnBaseline,
    error: &SpawnError,
) -> ReconciledSpawn {
    if matches!(error, SpawnError::NotLaunched(_)) {
        return ReconciledSpawn {
            launched: false,
            note: format!("no container {container_name} was launched"),
            container_left: false,
        };
    }
    match inspector.inspect_identity(container_name) {
        Ok(Some(identity)) => {
            let pre_existing = match &baseline {
                SpawnBaseline::Present(id) => *id == identity.id,
                SpawnBaseline::Absent => false,
                SpawnBaseline::Unknown => {
                    let note = format!(
                        "container {container_name} may be pre-existing or this spawn; left in place, verify and remove it manually (podman rm --force {container_name})"
                    );
                    eprintln!("{note}");
                    return ReconciledSpawn {
                        launched: true,
                        note,
                        container_left: true,
                    };
                }
            };
            if pre_existing {
                ReconciledSpawn {
                    launched: error.launched_confirmed(),
                    note: format!("pre-existing container {container_name} left untouched"),
                    container_left: false,
                }
            } else {
                // Kill/remove act on the verified id, never
                // the name: a same-named successor taking the
                // name between inspect and cleanup is not this
                // spawn's container to remove.
                let kill_first = identity.state == ContainerState::Running;
                let cleanup_failure =
                    kill_and_remove_container(inspector, container_name, &identity.id, kill_first);
                let container_left = cleanup_failure.is_some();
                let note = cleanup_failure.unwrap_or_else(|| {
                    if kill_first {
                        format!("container {container_name} killed and removed")
                    } else {
                        format!("container {container_name} removed")
                    }
                });
                ReconciledSpawn {
                    launched: true,
                    note,
                    container_left,
                }
            }
        }
        Ok(None) => ReconciledSpawn {
            launched: error.launched_confirmed(),
            container_left: false,
            note: if error.launched_confirmed() {
                format!("container {container_name} already gone")
            } else {
                format!("no container {container_name} was created")
            },
        },
        Err(e) => {
            let note = format!(
                "container {container_name} state unknown ({e}); it may still run and may be a pre-existing container this spawn did not create — verify before removing it manually (podman rm --force {container_name})"
            );
            eprintln!("{note}");
            ReconciledSpawn {
                launched: true,
                note,
                container_left: true,
            }
        }
    }
}

/// The container spawn seam: the production spawner shells out
/// to podman; tests substitute a fake that records the spec and
/// returns a canned container id, so no unit test needs podman.
pub trait ContainerSpawner {
    /// Spawn the container detached and return its id. Err
    /// classifies the failure (see [`SpawnError`]): the caller
    /// reconciles an uncertain startup by container name
    /// before escalating the item, never the run.
    fn spawn_detached(&self, spec: &ContainerSpec) -> Result<String, SpawnError>;
    /// Inspect a container by id or name through the spawner,
    /// for the pre-spawn baseline and the uncertain-spawn
    /// reconcile. The default cannot answer, which reads as
    /// an unproven baseline and a fail-closed reconcile —
    /// never as a missing container.
    fn inspect_container(&self, _container_id: &str) -> Result<ContainerState, String> {
        Err("container inspection unavailable through this spawner".to_string())
    }
    /// Inspect a container's verified identity through the
    /// spawner, for the baseline/reconcile identity compare.
    /// The default cannot answer (unproven baseline,
    /// fail-closed reconcile).
    fn inspect_container_identity(
        &self,
        _container_id: &str,
    ) -> Result<Option<ContainerIdentity>, String> {
        Err("container identity inspection unavailable through this spawner".to_string())
    }
    /// Remove a container by id or verified name (the
    /// uncertain-spawn reconcile). Required, never defaulted:
    /// a spawner that cannot remove must say so in its error,
    /// so no reconcile reports "killed and removed" over a
    /// container still standing.
    fn remove_container(&self, container_id: &str) -> Result<(), String>;
    /// Kill the container by id (the reclaim step kills the
    /// recorded container the same way before reclaiming). Err
    /// when podman cannot kill it — the caller treats a missing
    /// container as already gone and logs any other failure,
    /// never failing the run on it.
    fn kill_container(&self, container_id: &str) -> Result<(), String>;
    /// Force-kill (SIGKILL) the container by id: the orphan
    /// stop authority's kill, matching
    /// `ContainerInspector::kill_force` — a plain kill is
    /// SIGTERM, and a TERM-ignoring container would confirm
    /// resolved on signal sent while still running. The
    /// default is the plain kill; the production spawner
    /// overrides it with `podman kill --signal KILL`.
    fn kill_container_force(&self, container_id: &str) -> Result<(), String> {
        self.kill_container(container_id)
    }
    /// Arm the workdir disk watchdog for a launched
    /// container, through the spawner seam collect re-arms
    /// by. The default cannot arm: a caller bounding a
    /// live container fails closed on it, never runs the
    /// container unwatched.
    fn arm_workdir_watchdog(
        &self,
        _workdir: &Path,
        _container_id: &str,
        _container_name: &str,
    ) -> Result<bool, String> {
        Err("workdir watchdog arming unavailable through this spawner".to_string())
    }
}

/// The `podman run` argv for a spec, as a pure function so the
/// shape is pinned by a unit test: detached, removed on exit
/// when the spec asks (worker runs; the grader persists),
/// named, confined (read-only root filesystem, tmpfs scratch,
/// `--network=none` — no route out at all), one read-write
/// workdir mount (the broker and egress proxy sockets live in
/// it; its disk bound is the spawner's watchdog, not an argv
/// flag — see [`WORKDIR_DISK_CEILING_BYTES`]), env
/// passthrough by name only plus the explicit env
/// assignments, then the image and the agent command. No OBS
/// credential, geectl config, or agent socket mounts: the
/// broker is the worker's only OBS path and the daemon egress
/// proxy the only network path, for worker and grader alike.
pub fn podman_run_argv(spec: &ContainerSpec) -> Vec<String> {
    let mut argv = vec!["run".to_string(), "-d".to_string()];
    if spec.remove_on_exit {
        argv.push("--rm".to_string());
    }
    argv.extend([
        "--name".to_string(),
        spec.container_name.clone(),
        // Confined: the worker runs as the workdir
        // owner, with no capabilities, no new privileges,
        // bounded pids and memory, and a read-only root
        // filesystem whose only writable paths are the
        // workdir mount and the tmpfs scratch mounts. The
        // image carries no podman, so the agent cannot run
        // nested containers and needs none of these. The
        // image has no passwd entry for the numeric user, so
        // HOME would be unset — /work is the writable mount,
        // so it is the agent's home.
        "--user".to_string(),
        spec.run_as.clone(),
        // Rootless mapping: keep-id makes the container
        // uid the host workdir owner, so /work (HOME) is
        // writable; without it the numeric uid maps to a
        // subuid and the agent cannot create ~/.local.
        "--userns=keep-id".to_string(),
        // No network namespace route: loopback inside the
        // container plus the workdir sockets are the whole
        // path out, through the daemon egress proxy.
        "--network=none".to_string(),
        // Podman copies host proxy variables into the
        // container by default (`--http-proxy` defaults
        // true); host proxy values can carry credentials
        // and must never cross into the worker — its only
        // proxy is the loopback egress forwarder.
        "--http-proxy=false".to_string(),
        "--cap-drop=ALL".to_string(),
        "--security-opt=no-new-privileges".to_string(),
        // The daemon egress/broker sockets live in the
        // workdir mount: SELinux category separation denies
        // the container connecting to a socket the daemon
        // bound, so labelling is disabled for this confined
        // container (cap-drop, no-new-privileges, read-only
        // root and no network still hold).
        "--security-opt=label=disable".to_string(),
        format!("--pids-limit={CONTAINER_PIDS_LIMIT}"),
        format!("--memory={CONTAINER_MEMORY}"),
        "--read-only".to_string(),
    ]);
    for tmpfs in CONTAINER_TMPFS {
        argv.push(format!("--tmpfs={tmpfs}"));
    }
    argv.extend([
        "-v".to_string(),
        format!("{}:{WORK_MOUNT}:rw,Z", spec.workdir_host.display()),
        "-e".to_string(),
        format!("HOME={WORK_MOUNT}"),
    ]);
    for name in &spec.env_passthrough {
        argv.push("-e".to_string());
        argv.push(name.clone());
    }
    for (name, _) in &spec.env_materialized {
        argv.push("-e".to_string());
        argv.push(name.clone());
    }
    for (name, value) in &spec.env_values {
        argv.push("-e".to_string());
        argv.push(format!("{name}={value}"));
    }
    // The spec command is the whole argv: the image
    // entrypoint (the daemon binary) must not prefix it,
    // or the container runs the daemon binary against
    // the forwarder argv and exits on the unknown
    // subcommand. The first command token is the
    // entrypoint, the rest its arguments.
    if let Some((entrypoint, args)) = spec.command.split_first() {
        argv.push("--entrypoint".to_string());
        argv.push(entrypoint.clone());
        argv.push(spec.image.clone());
        argv.extend(args.iter().cloned());
    } else {
        argv.push(spec.image.clone());
    }
    argv
}

/// The `podman kill` argv for a container id, as a pure function
/// so the shape is pinned by a unit test: kill by id, the
/// reclaim verb. The container was started with `--rm`, so
/// killing it removes it once it exits.
pub fn podman_kill_argv(container_id: &str) -> Vec<String> {
    vec!["kill".to_string(), container_id.to_string()]
}

/// The `podman kill --signal KILL` argv for a container id,
/// as a pure function so the shape is pinned by a unit test:
/// the orphan stop's force kill, matching the inspector
/// authority's `kill_force`.
pub fn podman_kill_force_argv(container_id: &str) -> Vec<String> {
    vec![
        "kill".to_string(),
        "--signal".to_string(),
        "KILL".to_string(),
        container_id.to_string(),
    ]
}

/// The production spawner: `podman run` from [`podman_run_argv`].
/// A detached run prints the container id on stdout; a failure
/// surfaces podman's stderr. The argv carries the provider key
/// name and the broker socket/token assignments, never an OBS
/// credential value.
pub struct PodmanSpawner;

impl ContainerSpawner for PodmanSpawner {
    fn spawn_detached(&self, spec: &ContainerSpec) -> Result<String, SpawnError> {
        // Scrubbed child env: the `-e NAME` passthrough values
        // are re-added explicitly from the daemon environment
        // (podman reads them from its own env), beside the
        // materialized values. Nothing else is inherited.
        // The exec itself failing is the one definite
        // pre-launch failure: podman never ran, so no
        // container exists. A nonzero `podman run` may have
        // created (or started) the container first, and a
        // successful run with no usable id launched it: both
        // reconcile by name at the caller.
        // `spawn()` is the definite boundary: only its error
        // proves podman never ran. A wait/pipe error after a
        // successful spawn may sit beside a detached
        // container, so it reconciles as uncertain.
        let mut command = podman_command();
        command
            .args(podman_run_argv(spec))
            .envs(spec.env_materialized.iter().cloned())
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped());
        for name in &spec.env_passthrough {
            if let Some(value) = std::env::var_os(name) {
                command.env(name, value);
            }
        }
        let child = command.spawn().map_err(|e| {
            SpawnError::NotLaunched(format!("cannot run podman (failed to start: {e})"))
        })?;
        let output = child
            .wait_with_output()
            .map_err(|e| SpawnError::Uncertain(format!("cannot wait for podman run: {e}")))?;
        if !output.status.success() {
            return Err(SpawnError::Uncertain(format!(
                "podman run failed ({}): {}",
                output.status,
                String::from_utf8_lossy(&output.stderr).trim()
            )));
        }
        let id = String::from_utf8_lossy(&output.stdout).trim().to_string();
        if id.is_empty() || id.contains(char::is_whitespace) {
            return Err(SpawnError::LaunchedWithoutId(
                "podman run printed no container id".to_string(),
            ));
        }
        // Arm the workdir disk watchdog before the spawn
        // returns, for worker and grader alike — this spawner
        // is the one launch path both share. A watchdog that
        // cannot start leaves the bind mount unbounded, so
        // the launch fails closed: kill the container and let
        // the caller's reconcile remove and meter it, never
        // run it unwatched.
        if let Err(e) = arm_workdir_watchdog(&spec.workdir_host, &id, &spec.container_name) {
            let kill_note = match podman_kill_via_argv(podman_kill_force_argv(&id)) {
                Ok(()) => "container force-killed".to_string(),
                Err(kill_e) => format!("force-kill failed: {kill_e}"),
            };
            return Err(SpawnError::Uncertain(format!(
                "workdir disk watchdog cannot start ({e}); refusing to run {} unwatched, {kill_note}",
                spec.container_name
            )));
        }
        Ok(id)
    }

    fn inspect_container(&self, container_id: &str) -> Result<ContainerState, String> {
        PodmanInspector.inspect(container_id)
    }

    fn inspect_container_identity(
        &self,
        container_id: &str,
    ) -> Result<Option<ContainerIdentity>, String> {
        PodmanInspector.inspect_identity(container_id)
    }

    fn remove_container(&self, container_id: &str) -> Result<(), String> {
        PodmanInspector.remove(container_id)
    }

    /// Kill the container by id: `podman kill` (the reclaim
    /// verb). The container was started with `--rm`, so killing
    /// it removes it once it exits. A missing container fails
    /// here with podman's "no such container" — the caller
    /// treats that as already gone.
    fn kill_container(&self, container_id: &str) -> Result<(), String> {
        podman_kill_via_argv(podman_kill_argv(container_id))
    }

    /// Force-kill the container by id: `podman kill --signal
    /// KILL`, the orphan stop authority's kill (see
    /// `kill_container_force`).
    fn kill_container_force(&self, container_id: &str) -> Result<(), String> {
        podman_kill_via_argv(podman_kill_force_argv(container_id))
    }

    fn arm_workdir_watchdog(
        &self,
        workdir: &Path,
        container_id: &str,
        container_name: &str,
    ) -> Result<bool, String> {
        arm_workdir_watchdog(workdir, container_id, container_name)
    }
}

fn podman_kill_via_argv(argv: Vec<String>) -> Result<(), String> {
    let output = podman_command()
        .args(argv)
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

/// One workdir usage measurement: allocated bytes and
/// entry count, the two quantities the disk bound judges.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct WorkdirUsage {
    pub bytes: u64,
    pub entries: u64,
}

/// Measure the linked tree of the per-run `workdir`:
/// `Err(reason)` past `ceiling_bytes` allocated bytes or
/// `max_entries` entries, or when a subtree cannot be read
/// and so cannot prove itself under the ceiling (fail
/// closed — the agent runs as the workdir owner and could
/// seal a subtree it filled). A workdir already removed
/// under the watchdog (collect cleanup raced it; nothing
/// stands to fill) measures zero. Allocated blocks, not
/// apparent length: a sparse file fills no host disk until
/// written. Symlinks are never followed — a link out of
/// the workdir charges neither the target's bytes nor a
/// walk of the host — and entries vanishing mid-walk (the
/// agent deleting its own scratch) are skipped, not
/// breaches. The walk early-exits on the first breach, so
/// measuring a flooded workdir stays bounded by the
/// ceiling, never by the flood. Unlinked-but-open inodes
/// stand in no directory and this walk cannot see them:
/// the watchdog charges those beside the tree from the
/// deleted-open scan (see [`parse_deleted_workdir_scan`]).
pub(crate) fn measure_workdir(
    workdir: &Path,
    ceiling_bytes: u64,
    max_entries: u64,
) -> Result<WorkdirUsage, String> {
    use std::os::unix::fs::MetadataExt;
    let mut usage = WorkdirUsage::default();
    let mut stack: Vec<PathBuf> = vec![workdir.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let read = match std::fs::read_dir(&dir) {
            Ok(read) => read,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => {
                return Err(format!(
                    "workdir subtree {} cannot prove itself under the disk ceiling: {e}",
                    dir.display()
                ));
            }
        };
        for entry in read {
            let entry = match entry {
                Ok(entry) => entry,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                Err(e) => {
                    return Err(format!(
                        "workdir subtree {} cannot prove itself under the disk ceiling: {e}",
                        dir.display()
                    ));
                }
            };
            usage.entries += 1;
            if usage.entries > max_entries {
                return Err(format!(
                    "workdir holds over {max_entries} entries, past the entry ceiling"
                ));
            }
            let meta = match entry.metadata() {
                Ok(meta) => meta,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                Err(e) => {
                    return Err(format!(
                        "workdir entry {} cannot prove itself under the disk ceiling: {e}",
                        entry.path().display()
                    ));
                }
            };
            // `DirEntry::metadata` does not traverse symlinks:
            // a link counts its own blocks and is never
            // descended into.
            usage.bytes = usage
                .bytes
                .saturating_add(meta.blocks().saturating_mul(512));
            if usage.bytes > ceiling_bytes {
                return Err(format!(
                    "workdir holds over {ceiling_bytes} allocated bytes, past the disk ceiling"
                ));
            }
            if meta.is_dir() {
                stack.push(entry.path());
            }
        }
    }
    Ok(usage)
}

/// The deleted-open scanner, run inside the container by
/// `podman exec` (see [`run_deleted_workdir_scan`]): the
/// host cannot read the container processes' `/proc` fd
/// tables — rootless uid mapping puts them under a subuid
/// the daemon is not — so the accounting runs where the
/// fds are readable, as the container user, and prints
/// numbers only. `$1` is the line cap. One line per held
/// deleted inode, whatever path it was opened by — an
/// agent that bind-mounts the workdir elsewhere in its
/// own mount namespace opens deleted files under that
/// path, so the daemon charges by the workdir's device,
/// never by the path spelling: `F <dev> <ino> <blocks>
/// <nlink>` for an fd on a deleted path, and `M
/// <major-hex> <minor-hex> <ino>` for a deleted mapping
/// (the mmap-then-close shape, whose blocks no fd can
/// stat any more). No line names an entry under a
/// deleted directory: a nonempty directory cannot be
/// removed and nothing can be created under a deleted
/// directory fd, so a deleted directory stands empty
/// and every held deleted inode presents as one of the
/// two shapes above. `OVER` past the line cap,
/// `UNPROVABLE` when a process hides its fd table or
/// maps (a non-dumpable process: the accounting cannot
/// prove itself, so it says so instead of reporting
/// zero), and `END` only on a complete scan — a scanner
/// the agent kills or stops never prints it. The script
/// is fixed text with no agent input in it; the worker
/// image's `/bin/sh` and coreutils are the requirement,
/// and a scan that cannot run fails closed in the
/// watchdog, never open.
const DELETED_WORKDIR_SCAN_SCRIPT: &str = r#"
cap=$1
count=0
emit() {
  count=$((count + 1))
  if [ "$count" -gt "$cap" ]; then
    echo OVER
    echo END
    exit 0
  fi
  echo "$*"
}
unprovable() {
  echo UNPROVABLE
  echo END
  exit 0
}
for proc in /proc/[0-9]*; do
  [ -d "$proc" ] || continue
  if [ ! -r "$proc/fd" ] || [ ! -r "$proc/maps" ]; then
    [ -d "$proc" ] && unprovable
    continue
  fi
  for fd in "$proc"/fd/*; do
    [ -L "$fd" ] || continue
    target=$(readlink "$fd" 2>/dev/null) || continue
    case "$target" in
      *" (deleted)") ;;
      *) continue ;;
    esac
    set -- $(stat -L -c '%d %i %b %h' "$fd" 2>/dev/null)
    [ $# -eq 4 ] || continue
    emit F "$1" "$2" "$3" "$4"
  done
  while read -r addr perms offset dev ino path; do
    case "$path" in
      *" (deleted)") ;;
      *) continue ;;
    esac
    emit M "${dev%%:*}" "${dev##*:}" "$ino"
  done <"$proc/maps" 2>/dev/null
done
echo END
"#;

/// The `podman exec` argv for the deleted-open scan, as a
/// pure function so the shape is pinned by a unit test:
/// the fixed scanner script and the line cap — no
/// agent-controlled value rides in it.
pub(crate) fn podman_deleted_scan_argv(container_id: &str, max_lines: u64) -> Vec<String> {
    vec![
        "exec".to_string(),
        container_id.to_string(),
        "/bin/sh".to_string(),
        "-c".to_string(),
        DELETED_WORKDIR_SCAN_SCRIPT.to_string(),
        "freshcrab-workdir-scan".to_string(),
        max_lines.to_string(),
    ]
}

/// Run the deleted-open scan in the container and return
/// its raw output. Bounded both ways: the scanner caps
/// its own lines, the reader caps the bytes (draining
/// past the cap so a flooding scanner never blocks on a
/// full pipe), and the wait caps the time — a scanner the
/// agent stopped is killed at the bound and reads
/// unprovable, never a wedged watchdog.
fn run_deleted_workdir_scan(container_id: &str, max_lines: u64) -> Result<String, String> {
    use std::io::Read;
    let mut child = podman_command()
        .args(podman_deleted_scan_argv(container_id, max_lines))
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .spawn()
        .map_err(|e| format!("cannot run podman exec scan (failed to start: {e})"))?;
    let mut stdout = child
        .stdout
        .take()
        .ok_or_else(|| "podman exec scan stdout is not piped".to_string())?;
    // One scanner line is well under 64 bytes; the byte cap
    // is the line cap at that width, plus the markers.
    let byte_cap = max_lines.saturating_add(2).saturating_mul(64);
    let reader = std::thread::spawn(move || {
        let mut report = Vec::new();
        let read = stdout.by_ref().take(byte_cap + 1).read_to_end(&mut report);
        let read = match read {
            Ok(_) if report.len() as u64 > byte_cap => {
                std::io::copy(&mut stdout, &mut std::io::sink()).map(|_| report.len())
            }
            other => other,
        };
        (read, report)
    });
    let deadline = std::time::Instant::now() + WORKDIR_SCAN_TIMEOUT;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if std::time::Instant::now() < deadline => {
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            Ok(None) => {
                let _ = child.kill();
                let _ = child.wait();
                let _ = reader.join();
                return Err(format!(
                    "deleted-workdir scan did not finish within {WORKDIR_SCAN_TIMEOUT:?}"
                ));
            }
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                let _ = reader.join();
                return Err(format!("deleted-workdir scan wait failed: {e}"));
            }
        }
    };
    let (read, report) = reader
        .join()
        .map_err(|_| "deleted-workdir scan reader failed".to_string())?;
    read.map_err(|e| format!("cannot read deleted-workdir scan: {e}"))?;
    if report.len() as u64 > byte_cap {
        return Err(format!(
            "deleted-workdir scan exceeds the {byte_cap}-byte bound"
        ));
    }
    if !status.success() {
        return Err(format!("deleted-workdir scan failed ({status})"));
    }
    String::from_utf8(report)
        .map_err(|_| "deleted-workdir scan printed non-UTF-8 output".to_string())
}

/// A parsed deleted-open scan: the held inodes' usage, or
/// the scanner's own line-cap overflow (deleted entries
/// alone past the entry ceiling).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DeletedWorkdirScan {
    Usage(WorkdirUsage),
    OverEntries,
}

/// Parse the deleted-open scanner's output into the usage
/// the tree walk cannot see, charging only inodes on
/// `workdir_dev` — the workdir mount is the container's
/// only writable path on that device, whatever path
/// spelling the agent opened the inode by, while deleted
/// tmpfs or overlay inodes stand on other devices under
/// their own bounds. `None` (the workdir itself already
/// removed under the watchdog, its device unstatable)
/// charges every deleted inode, the fail-closed side.
/// `Err` is unprovable accounting — a missing `END` (the
/// scanner died or was stopped mid-scan), the scanner's
/// `UNPROVABLE` marker, any malformed line, or a deleted
/// mapping no fd stats — never zero usage. Inodes are
/// deduplicated by (device, inode): many fds or mappings
/// on one inode charge its blocks once. An `F` line with
/// links standing is a still-linked file whose name
/// merely ends in ` (deleted)`; the tree walk charges
/// it, so the scan does not. A mapping whose inode an
/// `F` line stats (deleted or still-linked) is proven
/// by that line; a mapping-only deleted inode is
/// unprovable, because the mapped extent bounds its
/// allocation not at all — a tiny window mapped on a
/// huge allocated file, closed and unlinked between
/// polls, would charge the window and hide the fill.
pub(crate) fn parse_deleted_workdir_scan(
    output: &str,
    workdir_dev: Option<u64>,
) -> Result<DeletedWorkdirScan, String> {
    use std::collections::{BTreeMap, BTreeSet};
    let mut charged: BTreeMap<(u64, u64), u64> = BTreeMap::new();
    let mut linked: BTreeSet<(u64, u64)> = BTreeSet::new();
    let mut mapped: BTreeSet<(u64, u64)> = BTreeSet::new();
    let mut ended = false;
    let mut over = false;
    for line in output.lines() {
        if ended {
            return Err(format!("deleted-workdir scan printed {line:?} after END"));
        }
        let fields: Vec<&str> = line.split_whitespace().collect();
        let parse_u64 = |field: Option<&&str>| -> Result<u64, String> {
            field
                .and_then(|value| value.parse::<u64>().ok())
                .ok_or_else(|| format!("deleted-workdir scan line {line:?} is malformed"))
        };
        let parse_hex = |field: Option<&&str>| -> Result<u64, String> {
            field
                .and_then(|value| u64::from_str_radix(value, 16).ok())
                .ok_or_else(|| format!("deleted-workdir scan line {line:?} is malformed"))
        };
        match fields.first().copied() {
            Some("END") if fields.len() == 1 => ended = true,
            Some("OVER") if fields.len() == 1 => over = true,
            Some("UNPROVABLE") if fields.len() == 1 => {
                return Err(
                    "a container process hides its fd table or maps; deleted-open accounting cannot prove itself"
                        .to_string(),
                );
            }
            Some("F") if fields.len() == 5 => {
                let dev = parse_u64(fields.get(1))?;
                let ino = parse_u64(fields.get(2))?;
                let blocks = parse_u64(fields.get(3))?;
                let nlink = parse_u64(fields.get(4))?;
                if workdir_dev.is_some_and(|workdev| dev != workdev) {
                    continue;
                }
                // A still-linked inode is a file whose name
                // merely ends in ` (deleted)`; the tree
                // walk charges it.
                if nlink > 0 {
                    linked.insert((dev, ino));
                    continue;
                }
                let bytes = blocks.saturating_mul(512);
                let slot = charged.entry((dev, ino)).or_insert(0);
                *slot = (*slot).max(bytes);
            }
            Some("M") if fields.len() == 4 => {
                let major = parse_hex(fields.get(1))?;
                let minor = parse_hex(fields.get(2))?;
                let ino = parse_u64(fields.get(3))?;
                // The maps device major:minor in the dev_t
                // encoding `stat %d` prints, so a mapping
                // keys beside the fd lines for its inode.
                let dev = ((major & 0xfff) << 8)
                    | (minor & 0xff)
                    | ((minor & !0xff) << 12)
                    | ((major & !0xfff) << 32);
                if workdir_dev.is_some_and(|workdev| dev != workdev) {
                    continue;
                }
                mapped.insert((dev, ino));
            }
            _ => {
                return Err(format!("deleted-workdir scan line {line:?} is malformed"));
            }
        }
    }
    if !ended {
        return Err("deleted-workdir scan printed no END; the scan did not complete".to_string());
    }
    if over {
        return Ok(DeletedWorkdirScan::OverEntries);
    }
    if mapped
        .iter()
        .any(|key| !charged.contains_key(key) && !linked.contains(key))
    {
        return Err(
            "a deleted mapping stands without an fd to stat its inode; deleted-open accounting cannot prove itself"
                .to_string(),
        );
    }
    let mut usage = WorkdirUsage::default();
    for bytes in charged.values() {
        usage.entries += 1;
        usage.bytes = usage.bytes.saturating_add(*bytes);
    }
    Ok(DeletedWorkdirScan::Usage(usage))
}

/// The workdir disk watchdog loop for one launched
/// container: re-measure the workdir every `poll` — the
/// linked tree plus the deleted-open inodes the scan
/// charges beside it — and force-kill the container on
/// the first breach, retrying a failed kill on the next
/// poll instead of giving up beside a fill. The first
/// measure runs before any sleep, so a workdir already
/// past the ceiling at spawn (staged evidence, a re-spawn
/// over a filled tree) kills at once. An inspect error
/// does not pause the bound: the usage check still runs
/// and a breach still kills, fail-closed — only a
/// provably exited/gone container ends the loop unkilled,
/// and `max_unprovable` bounds the thread itself when
/// podman answers nothing continuously; a provably
/// running container never reaches that bound, however
/// long its run. Deleted-open accounting that cannot
/// prove itself beside a running container (the scan
/// defeated or the image without a scanner) breaches
/// after [`WORKDIR_WATCHDOG_MAX_UNPROVABLE_SCANS`]
/// consecutive failures. The kill is the bound;
/// collecting the crash (worker) or the unavailable grade
/// (grader) stays with the existing collect/await paths,
/// which read the dead container exactly like a backstop
/// kill.
#[allow(clippy::too_many_arguments)]
pub(crate) fn run_workdir_watchdog(
    workdir: &Path,
    ceiling_bytes: u64,
    max_entries: u64,
    poll: std::time::Duration,
    max_unprovable: std::time::Duration,
    inspector: &dyn ContainerInspector,
    container_id: &str,
    container_name: &str,
) {
    // One log line per error streak, never one per poll: a
    // podman outage beside a long run would otherwise spam
    // the daemon log every few seconds.
    let mut inspect_error_logged = false;
    let mut scan_error_logged = false;
    let mut unprovable_since: Option<std::time::Instant> = None;
    let mut unprovable_scans: usize = 0;
    // The workdir's device, remembered across polls: if
    // collect cleanup removes the workdir under a standing
    // container, deleted inodes still charge by it.
    let mut workdir_dev: Option<u64> = None;
    loop {
        let running = match inspector.inspect(container_id) {
            Ok(ContainerState::Running) => {
                inspect_error_logged = false;
                unprovable_since = None;
                true
            }
            Ok(ContainerState::Exited { .. } | ContainerState::Gone) => return,
            Err(e) => {
                if !inspect_error_logged {
                    eprintln!(
                        "workdir watchdog: cannot inspect {container_name} ({container_id}): {e}; the disk bound still applies"
                    );
                    inspect_error_logged = true;
                }
                unprovable_since.get_or_insert_with(std::time::Instant::now);
                false
            }
        };
        let breach = match measure_workdir(workdir, ceiling_bytes, max_entries) {
            Err(reason) => Some(reason),
            Ok(tree) => {
                {
                    use std::os::unix::fs::MetadataExt;
                    if let Ok(meta) = std::fs::metadata(workdir) {
                        workdir_dev = Some(meta.dev());
                    }
                }
                let scan = inspector
                    .deleted_workdir_scan(container_id, max_entries)
                    .and_then(|output| parse_deleted_workdir_scan(&output, workdir_dev));
                match scan {
                    Ok(DeletedWorkdirScan::OverEntries) => Some(format!(
                        "workdir holds over {max_entries} deleted-but-held entries, past the entry ceiling"
                    )),
                    Ok(DeletedWorkdirScan::Usage(deleted)) => {
                        unprovable_scans = 0;
                        scan_error_logged = false;
                        if tree.bytes.saturating_add(deleted.bytes) > ceiling_bytes {
                            Some(format!(
                                "workdir holds over {ceiling_bytes} allocated bytes counting deleted-but-held inodes, past the disk ceiling"
                            ))
                        } else if tree.entries.saturating_add(deleted.entries) > max_entries {
                            Some(format!(
                                "workdir holds over {max_entries} entries counting deleted-but-held inodes, past the entry ceiling"
                            ))
                        } else {
                            None
                        }
                    }
                    Err(e) => {
                        // Unprovable beside a running container
                        // breaches after the grace streak; beside
                        // an inspect error the unprovable bound
                        // below owns the thread, and a tree
                        // breach still kills either way.
                        if running {
                            unprovable_scans += 1;
                            if !scan_error_logged {
                                eprintln!(
                                    "workdir watchdog: deleted-open accounting for {container_name} ({container_id}) cannot prove itself: {e}"
                                );
                                scan_error_logged = true;
                            }
                            (unprovable_scans >= WORKDIR_WATCHDOG_MAX_UNPROVABLE_SCANS)
                                .then(|| {
                                    format!(
                                        "deleted-open accounting cannot prove itself beside a running container ({e}); refusing to run it unbounded"
                                    )
                                })
                        } else {
                            None
                        }
                    }
                }
            }
        };
        if let Some(reason) = breach {
            eprintln!(
                "workdir watchdog: {container_name} ({container_id}) {reason}; force-killing the container"
            );
            match inspector.kill_force(container_id) {
                Ok(()) => return,
                Err(e) if reports_missing_container(&e) => return,
                Err(e) => {
                    eprintln!(
                        "workdir watchdog: force-kill of {container_name} ({container_id}) failed: {e}; retrying"
                    );
                }
            }
        }
        if let Some(since) = unprovable_since
            && since.elapsed() >= max_unprovable
        {
            eprintln!(
                "workdir watchdog: {container_name} ({container_id}) still unprovable after {max_unprovable:?}; giving the watchdog up (collect re-arms it)"
            );
            return;
        }
        std::thread::sleep(poll);
    }
}

/// Containers with a live workdir watchdog in this
/// process, by container id or name as armed: the spawn
/// arms once, collect re-arms every cycle, and the
/// registry is what makes the re-arm a no-op beside a
/// standing watchdog and a fresh arm after a daemon
/// restart (the registry dies with the old daemon,
/// exactly like the threads it tracked).
static WORKDIR_WATCHDOGS: std::sync::Mutex<std::collections::BTreeSet<String>> =
    std::sync::Mutex::new(std::collections::BTreeSet::new());

/// Removes a container from [`WORKDIR_WATCHDOGS`] when
/// its watchdog thread ends, however it ends.
struct WorkdirWatchdogGuard(String);

impl Drop for WorkdirWatchdogGuard {
    fn drop(&mut self) {
        let mut armed = WORKDIR_WATCHDOGS
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        armed.remove(&self.0);
    }
}

/// Arm the workdir disk watchdog thread for a launched
/// container (see [`run_workdir_watchdog`]): `Ok(true)`
/// armed now, `Ok(false)` already armed in this process.
/// Err when the thread cannot start or the registry is
/// poisoned: the caller fails closed rather than run the
/// container with an unbounded bind mount.
pub(crate) fn arm_workdir_watchdog(
    workdir: &Path,
    container_id: &str,
    container_name: &str,
) -> Result<bool, String> {
    arm_workdir_watchdog_with(
        workdir,
        container_id,
        container_name,
        PodmanInspector,
        WORKDIR_WATCHDOG_POLL,
        WORKDIR_WATCHDOG_MAX_UNPROVABLE,
        WORKDIR_DISK_CEILING_BYTES,
        WORKDIR_MAX_ENTRIES,
    )
}

#[allow(clippy::too_many_arguments)]
fn arm_workdir_watchdog_with<I: ContainerInspector + Send + 'static>(
    workdir: &Path,
    container_id: &str,
    container_name: &str,
    inspector: I,
    poll: std::time::Duration,
    max_unprovable: std::time::Duration,
    ceiling_bytes: u64,
    max_entries: u64,
) -> Result<bool, String> {
    {
        let mut armed = WORKDIR_WATCHDOGS
            .lock()
            .map_err(|_| "workdir watchdog registry is poisoned".to_string())?;
        if !armed.insert(container_id.to_string()) {
            return Ok(false);
        }
    }
    let guard = WorkdirWatchdogGuard(container_id.to_string());
    let workdir = workdir.to_path_buf();
    let container_id = container_id.to_string();
    let container_name = container_name.to_string();
    std::thread::Builder::new()
        .name("freshcrab-workdir-watchdog".to_string())
        .spawn(move || {
            let _guard = guard;
            run_workdir_watchdog(
                &workdir,
                ceiling_bytes,
                max_entries,
                poll,
                max_unprovable,
                &inspector,
                &container_id,
                &container_name,
            );
        })
        .map(|_| true)
        .map_err(|e| format!("cannot spawn the watchdog thread: {e}"))
}

/// Whether a workdir watchdog stands armed for the
/// container in this process (the registry read the arm
/// tests pin).
#[cfg(test)]
fn workdir_watchdog_armed(container_id: &str) -> bool {
    WORKDIR_WATCHDOGS
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .contains(container_id)
}

/// One snapshot of the daemon environment the worker spec
/// selects from: the variable names and values. Taken once
/// per spawn so the provider-key selection reads one
/// environment, never separate reads that could disagree
/// mid-spawn. Production snapshots the process environment
/// plus the opt-in `.env` file; tests pass a canned snapshot,
/// so no live-executor test depends on the operator's
/// variables.
struct WorkerEnv {
    vars: Vec<(String, std::ffi::OsString)>,
    /// Names whose snapshot value came from the opt-in `.env`
    /// file, not the process environment: podman cannot
    /// forward them by name (`-e NAME` reads the process
    /// environment), so the spawner materializes their values
    /// into the podman child's environment instead.
    dotenv_names: Vec<String>,
}

impl WorkerEnv {
    fn from_process() -> Result<Self, String> {
        let mut vars: Vec<(String, std::ffi::OsString)> = std::env::vars_os()
            .filter_map(|(name, value)| name.into_string().ok().map(|name| (name, value)))
            .collect();
        // The opt-in `.env` file fills names the process
        // environment leaves unset: a dotenv-supplied provider
        // key is the daemon's key, so the worker selection must
        // see it — with its origin, since it cannot pass
        // through by name. A `.env` load error fails the spawn:
        // silently ignoring it would strand the worker with a
        // missing provider key surfacing only as an agent LLM
        // failure.
        let mut dotenv_names = Vec::new();
        if let Some(dotenv) = geectl::auth::load_dotenv().map_err(|e| {
            format!("cannot load the opt-in .env file for the worker environment: {e}")
        })? {
            for (name, value) in dotenv {
                if !vars.iter().any(|(candidate, _)| candidate == &name) {
                    dotenv_names.push(name.clone());
                    vars.push((name, std::ffi::OsString::from(value)));
                }
            }
        }
        Ok(WorkerEnv { vars, dotenv_names })
    }

    fn get(&self, name: &str) -> Option<&std::ffi::OsStr> {
        self.vars
            .iter()
            .find(|(candidate, _)| candidate == name)
            .map(|(_, value)| value.as_os_str())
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
    env: Box<dyn Fn() -> Result<WorkerEnv, String>>,
    /// The daemon-shared broker gate/latch state every
    /// broker this executor serves judges by.
    broker_state: std::sync::Arc<crate::worker_broker::BrokerState>,
}

impl LiveExecutor {
    pub fn new(agent: Option<AgentSettings>, spawner: Box<dyn ContainerSpawner>) -> Self {
        Self {
            agent,
            spawner,
            env: Box::new(WorkerEnv::from_process),
            broker_state: std::sync::Arc::default(),
        }
    }

    /// Share the daemon's broker state: brokers served here
    /// refuse mutating operations after a safe flip and
    /// refuse presenting a credential the breaker rejected.
    pub fn with_broker_state(
        mut self,
        state: std::sync::Arc<crate::worker_broker::BrokerState>,
    ) -> Self {
        self.broker_state = state;
        self
    }

    /// An executor over a canned environment snapshot: tests
    /// pin the variables the spec selects from,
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
            env: Box::new(move || {
                Ok(WorkerEnv {
                    vars: env.vars.clone(),
                    dotenv_names: env.dotenv_names.clone(),
                })
            }),
            broker_state: std::sync::Arc::default(),
        }
    }

    /// An executor whose environment snapshot fails: the spawn
    /// must refuse with that error, never proceed on a partial
    /// environment.
    #[cfg(test)]
    fn with_env_error(agent: Option<AgentSettings>, spawner: Box<dyn ContainerSpawner>) -> Self {
        Self {
            agent,
            spawner,
            env: Box::new(|| Err("cannot load the opt-in .env file".to_string())),
            broker_state: std::sync::Arc::default(),
        }
    }

    /// A production executor: the real podman spawner.
    pub fn with_podman(agent: Option<AgentSettings>) -> Self {
        Self::new(agent, Box::new(PodmanSpawner))
    }

    /// The agent invocation inside the worker container: the
    /// egress forwarder (`freshcrab worker-egress-proxy`, the
    /// image carries freshcrab for `worker-obs`) wrapping the
    /// configured command (`opencode` by default),
    /// non-interactive, the brief mounted at [`WORK_MOUNT`], the
    /// run as the session, `--auto` (permission auto-approve —
    /// the container is confined by the `podman run` argv, see
    /// [`podman_run_argv`]). The forwarder listens on loopback,
    /// sets the child's proxy environment, and injects the
    /// broker token toward the daemon egress proxy socket. The
    /// `--agent` flag runs the configured opencode agent
    /// (`agent.agent`); absent, the flag is omitted
    /// and the default agent runs.
    fn agent_command(agent: &AgentSettings, run_id: &str) -> Vec<String> {
        let mut command = egress_forwarder_prefix();
        command.extend([
            agent.command.clone(),
            "run".to_string(),
            "--model".to_string(),
            agent.model.clone(),
        ]);
        if let Some(name) = &agent.agent {
            command.push("--agent".to_string());
            command.push(name.clone());
        }
        command.extend([
            "--format".to_string(),
            "json".to_string(),
            "--archived".to_string(),
            "--title".to_string(),
            run_id.to_string(),
            "--file".to_string(),
            format!("{WORK_MOUNT}/{BRIEF_FILE}"),
            "Execute the update described in the attached brief, then write the completion file as specified.".to_string(),
            "--auto".to_string(),
        ]);
        command
    }

    /// The container spec for a run, prepared before the
    /// workdir exists: the configured image, a
    /// `freshcrab-worker-<run_id>` name, the provider key name
    /// selected from the environment snapshot, the broker
    /// socket/token assignments, and the agent command. No OBS
    /// credential name, file, config, or agent socket is
    /// selected: the broker token is the worker's only
    /// OBS-adjacent credential. Only the workdir owner
    /// (`run_as`) is read after creation, in
    /// [`PreparedSpec::into_spec`].
    fn prepare_spec(
        &self,
        agent: &AgentSettings,
        run_id: &str,
        broker_token: &str,
        env: &WorkerEnv,
    ) -> Result<PreparedSpec, String> {
        let (env_passthrough, mut env_materialized) = provider_env_selection(&agent.model, env)?;
        let env_passthrough: Vec<String> = env_passthrough
            .into_iter()
            .filter(|name| env_value_present_and_nonblank(env.get(name)))
            .collect();
        // The broker token travels as a materialized secret
        // only: in the podman child's environment, passed by
        // name once, so the scoped credential never appears in
        // the podman argv and the argv carries no duplicate
        // `-e` for it.
        env_materialized.push((
            crate::worker_broker::BROKER_TOKEN_ENV.to_string(),
            broker_token.to_string(),
        ));
        // The broker socket travels by environment (the
        // in-container worker-obs reads it); the egress socket
        // travels only as the forwarder's `--socket` argument
        // in the agent command, its single source.
        let env_values = vec![(
            crate::worker_broker::BROKER_SOCKET_ENV.to_string(),
            format!("{WORK_MOUNT}/{}", crate::worker_broker::BROKER_SOCKET_FILE),
        )];
        validate_mount_source(
            "the run workdir",
            &Path::new(&agent.workdir_root).join(run_id),
        )?;
        Ok(PreparedSpec {
            image: agent.container_image.clone(),
            container_name: format!("freshcrab-worker-{run_id}"),
            env_passthrough,
            env_values,
            env_materialized,
            command: Self::agent_command(agent, run_id),
            remove_on_exit: true,
        })
    }
}

/// The in-container egress forwarder invocation prefix: the
/// one spelling worker and grader commands share, so neither
/// container command can drift from the socket/listen shape
/// the daemon proxy serves. The child command follows `--`.
fn egress_forwarder_prefix() -> Vec<String> {
    vec![
        "freshcrab".to_string(),
        "worker-egress-proxy".to_string(),
        "--socket".to_string(),
        format!("{WORK_MOUNT}/{}", crate::worker_egress::EGRESS_SOCKET_FILE),
        "--listen".to_string(),
        crate::worker_egress::EGRESS_LISTEN.to_string(),
        "--".to_string(),
    ]
}

/// The container spec for one daemon grader run (see
/// `crate::grader`): the same worker image, confinement and
/// provider-key selection as a worker run, in a separate
/// container over the daemon-staged evidence workdir — and
/// deliberately no broker credential or socket: the grader
/// grades staged evidence, it operates on nothing. Its only
/// network path is the daemon egress proxy over the staging
/// workdir socket, judged against `agent.egress_allowlist`
/// like a worker's, authorized by a per-grade token minted
/// for this grade alone: the token travels under the
/// forwarder's token env name, but no broker serves or
/// registers it, so it authorizes egress and nothing else.
/// The configured worker agent persona is not carried over:
/// the grader runs the default agent under its own brief, so
/// the identity that wrote the diff never grades it.
#[cfg(any(test, not(feature = "test-support")))]
pub(crate) fn prepare_grader_spec(
    agent: &AgentSettings,
    run_id: &str,
    workdir: &Path,
    egress_token: &str,
) -> Result<ContainerSpec, String> {
    let env = WorkerEnv::from_process()?;
    let (env_passthrough, mut env_materialized) = provider_env_selection(&agent.model, &env)?;
    let env_passthrough: Vec<String> = env_passthrough
        .into_iter()
        .filter(|name| env_value_present_and_nonblank(env.get(name)))
        .collect();
    // The per-grade egress token travels as a materialized
    // secret only, like the worker broker token: in the
    // podman child's environment, passed by name once.
    env_materialized.push((
        crate::worker_broker::BROKER_TOKEN_ENV.to_string(),
        egress_token.to_string(),
    ));
    validate_mount_source("the grader workdir", workdir)?;
    let mut command = egress_forwarder_prefix();
    command.extend([
        agent.command.clone(),
        "run".to_string(),
        "--model".to_string(),
        agent.model.clone(),
        "--format".to_string(),
        "json".to_string(),
        "--archived".to_string(),
        "--title".to_string(),
        run_id.to_string(),
        "--file".to_string(),
        format!("{WORK_MOUNT}/{BRIEF_FILE}"),
        "Grade the exact tree described in the attached brief, then write the verdict file as specified.".to_string(),
        "--auto".to_string(),
    ]);
    PreparedSpec {
        image: agent.container_image.clone(),
        container_name: format!("freshcrab-grader-{run_id}"),
        env_passthrough,
        env_values: Vec::new(),
        env_materialized,
        command,
        // The grader container persists past exit: the daemon
        // reads its exit code, then removes it. A `--rm`
        // grader exiting nonzero after writing a verdict
        // would read Gone with the code lost.
        remove_on_exit: false,
    }
    .into_spec(workdir)
}

/// The provider-key selection split by origin: passthrough
/// names and materialized name/value pairs.
type EnvSelection = (Vec<String>, Vec<(String, String)>);

/// The provider-key env selection for a model, split by
/// origin: a process-environment variable passes through by
/// name (`-e NAME`, podman reads the daemon's environment), a
/// `.env`-supplied variable materializes by value into the
/// podman child's environment. Beside the scoped broker
/// token this is the only secret the worker receives: OBS
/// operations go through the broker, and no forge, Gitea,
/// Bugzilla, Redmine, Jira, or webhook credential passes
/// either. A blank `.env` value does not
/// materialize: materializing `NAME=''` would shadow the
/// image value, where the same blank in the process
/// environment is filtered from the passthrough.
fn provider_env_selection(model: &str, env: &WorkerEnv) -> Result<EnvSelection, String> {
    let Some(name) = provider_api_key_env(model) else {
        return Ok((Vec::new(), Vec::new()));
    };
    if env.dotenv_names.contains(&name) {
        let value = env
            .get(&name)
            .and_then(|value| value.to_str())
            // The refusal never names the credential variable:
            // the error reaches logs and gate-stamp details, and
            // a credential name beside them is needless exposure
            // (the model prefix already tells the operator which
            // variable to fix).
            .ok_or_else(|| {
                "the provider credential value in the environment is not valid UTF-8".to_string()
            })?;
        if value.trim().is_empty() {
            return Ok((Vec::new(), Vec::new()));
        }
        return Ok((Vec::new(), vec![(name, value.to_string())]));
    }
    Ok((vec![name], Vec::new()))
}

/// A container spec validated before the run workdir exists:
/// everything [`ContainerSpec`] carries except the workdir
/// itself and its owner, which only exist after creation.
struct PreparedSpec {
    image: String,
    container_name: String,
    env_passthrough: Vec<String>,
    env_values: Vec<(String, String)>,
    env_materialized: Vec<(String, String)>,
    command: Vec<String>,
    remove_on_exit: bool,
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
            env_materialized: self.env_materialized,
            command: self.command,
            remove_on_exit: self.remove_on_exit,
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
        // A present but unjudged SLE incident plan fails
        // closed in dry-run too, like the handover and
        // dry-run executors: the preview never plans a spawn
        // the live arm stamp below would refuse.
        judged_sle_incident(plan)
            .map_err(|reason| format!("cannot spawn worker for {}: {reason}", plan.package))?;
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
        if agent.egress_allowlist.is_empty() {
            return Err(
                "live opencode executor needs a non-empty agent egress_allowlist: \
                 the worker container has no network, and the daemon egress proxy \
                 is its only path to the model provider and upstream hosts"
                    .to_string(),
            );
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
        // reporting or writing anything: the broker scope stamps
        // the resolved URL, never the raw entry label. A label
        // with no client fails the spawn here, so the entry
        // escalates instead of running against another instance
        // — and nothing is written for a run that never spawns.
        let resolved = gateway.resolve_instance(&plan.instance).map_err(|e| {
            format!(
                "cannot resolve the worker instance for {}: {e}",
                plan.package
            )
        })?;
        // The dispatch intent's pre-assigned run id when the
        // dispatcher recorded one: the durable intent must name
        // the container/workdir this spawn creates, or a crash
        // after the spawn orphans it unfindably.
        let run_id = plan
            .dispatch_run_id
            .clone()
            .unwrap_or_else(|| new_run_id_with_prefix("opencode"));
        if !valid_run_id(&run_id) {
            return Err(format!(
                "dispatch run id {run_id:?} is not a valid path/container component; refusing to spawn"
            ));
        }
        let workdir = Path::new(&agent.workdir_root).join(&run_id);
        // Stamp the broker scope before reporting or creating
        // anything: an unresolved branch project fails the
        // spawn here, with no workdir, brief, or context left
        // behind and no spawn reported for a run that never
        // starts. The worker receives no OBS credential to
        // resolve a branch project with, so the daemon stamps
        // the one the plan resolved.
        let Some(branch_project) = plan.branch_project.clone() else {
            return Err(format!(
                "cannot spawn worker for {}: no branch project resolved, so no broker scope can be stamped",
                plan.package
            ));
        };
        // Stamp the plan arm explicitly: authorization is
        // decided from the arm, never from which project fields
        // happen to be present. A git-maintained Leap plan
        // carries the release project only as its
        // specified-repository baseline and gains no OBS
        // maintenance branch from it; only an SLE incident plan
        // stamps the SLE OBS arm, with the proven SLE update
        // project as its baseline. A Leap release with no
        // maintenance route has no arm to stamp and refuses.
        // A present SLE incident plan stamps the SLE arm only
        // beside a Gitea-route Leap target naming a proven
        // SLE update shape; beside Factory or an end-of-life
        // Leap target it fails the spawn closed instead of
        // stamping the arm on the plan field alone.
        let sle_incident = judged_sle_incident(plan)
            .map_err(|reason| format!("cannot spawn worker for {}: {reason}", plan.package))?;
        let (arm, devel_project, devel_package, release_project) = if let Some(sle) = sle_incident {
            if branch_project != sle.target_project {
                return Err(format!(
                    "cannot spawn worker for {}: SLE incident branch project {} is not the maintained instance target {}",
                    plan.package, branch_project, sle.target_project
                ));
            }
            (
                crate::worker_broker::BrokerArm::SleObs,
                None,
                None,
                Some(sle.update_project.clone()),
            )
        } else {
            match plan.target.maintenance_route() {
                crate::target::MaintenanceRoute::Gitea => (
                    crate::worker_broker::BrokerArm::LeapGitea,
                    None,
                    None,
                    Some(plan.target.obs_project()),
                ),
                crate::target::MaintenanceRoute::NotMaintained
                    if plan.target == crate::target::Target::Factory =>
                {
                    (
                        crate::worker_broker::BrokerArm::Factory,
                        plan.devel_project.clone(),
                        plan.devel_package.clone(),
                        None,
                    )
                }
                crate::target::MaintenanceRoute::NotMaintained => {
                    return Err(format!(
                        "cannot spawn worker for {}: {} is not a maintained Leap release, so no broker arm can be stamped",
                        plan.package, plan.target
                    ));
                }
            }
        };
        // Stamp the gate stamp identity coordinates too: the
        // container worker captures the identity through the
        // broker, naming only the tree it stamped, so the
        // branch package (devel name on Factory, the maintained
        // instance's target package on the SLE arm, the entry
        // package on Leap) and the Gitea fork (pool repo + login + conventional
        // fix branch) resolve here, daemon-side, exactly as
        // the collect step resolves them. A resolution failure
        // fails the spawn closed instead of spawning a worker
        // whose stamp identity can only escalate.
        let (branch_package, gitea_fork) = match arm {
            crate::worker_broker::BrokerArm::Factory => (
                devel_package
                    .clone()
                    .unwrap_or_else(|| plan.package.clone()),
                None,
            ),
            crate::worker_broker::BrokerArm::SleObs => (
                plan.sle_incident
                    .as_ref()
                    .expect("SLE arm stamped only for an SLE incident plan")
                    .target_package
                    .clone(),
                None,
            ),
            crate::worker_broker::BrokerArm::LeapGitea => {
                let pool = gateway
                    .maintenance_pool(&plan.package, &plan.target.to_string())
                    .map_err(|e| {
                        format!(
                            "cannot spawn worker for {}: maintenance pool resolution failed: {e}",
                            plan.package
                        )
                    })?;
                let login = gateway.gitea_login().map_err(|e| {
                    format!(
                        "cannot spawn worker for {}: Gitea login resolution failed: {e}",
                        plan.package
                    )
                })?;
                (
                    plan.package.clone(),
                    Some(crate::worker_broker::GiteaForkScope {
                        owner: login,
                        repo: pool.repo,
                        branch: crate::worker::gitea_fix_branch_name(&plan.package, &plan.target),
                    }),
                )
            }
        };
        let scope = crate::worker_broker::BrokerScope {
            run_id: run_id.clone(),
            package: plan.package.clone(),
            arm,
            devel_project,
            devel_package,
            branch_project,
            branch_package,
            gitea_fork,
            release_project,
            instance_alias: resolved.alias.clone(),
            instance_alias_configured: resolved.alias_configured,
            instance_is_default: resolved.is_default,
            obs_url: resolved.url.clone(),
            mode: plan.mode,
        };
        scope.validate()?;
        let broker_token = crate::worker_broker::mint_token()?;
        let env = (self.env)()?;
        let prepared = self.prepare_spec(agent, &run_id, &broker_token, &env)?;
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
        // Serve the broker before spawning: a bind failure
        // fails the spawn closed instead of stranding a worker
        // with no OBS path. The broker thread lives for the
        // run deadline and stops on collect/abandon.
        let broker = crate::worker_broker::serve_with_state(
            &workdir,
            scope,
            broker_token.clone(),
            std::time::Duration::from_secs(agent.max_run_secs),
            Box::new(crate::worker_broker::GeectlBrokerOps::with_state(
                workdir.clone(),
                self.broker_state.clone(),
            )),
            self.broker_state.clone(),
        )
        .inspect_err(|_| {
            let _ = std::fs::remove_dir_all(&workdir);
        })?;
        // Serve the egress proxy before spawning, like the
        // broker: a bind failure fails the spawn closed instead
        // of stranding a worker with no network path at all.
        let egress = crate::worker_egress::serve(
            &workdir,
            &run_id,
            agent.egress_allowlist.clone(),
            broker_token,
            std::time::Duration::from_secs(agent.max_run_secs),
        )
        .inspect_err(|_| {
            broker.stop();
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
        // wrappers name theirs. An uncertain startup
        // reconciles by container name against the pre-spawn
        // baseline first: a container this spawn created is
        // killed and removed instead of running unrecorded
        // behind stopped broker/egress, and a pre-existing
        // container is never removed.
        let baseline = spawn_baseline(
            &SpawnerInspector(self.spawner.as_ref()),
            &spec.container_name,
        );
        let container_id = match self.spawner.spawn_detached(&spec) {
            Ok(container_id) => container_id,
            Err(e) => {
                let reconciled = reconcile_spawn_error(
                    &SpawnerInspector(self.spawner.as_ref()),
                    &spec.container_name,
                    baseline,
                    &e,
                );
                broker.stop();
                egress.stop();
                if reports.is_some() {
                    crate::worker_log::unlink(&workdir);
                }
                return Err(format!(
                    "cannot spawn worker container for run {run_id} (workdir {}): {}; {}",
                    workdir.display(),
                    e.message(),
                    reconciled.note
                ));
            }
        };
        crate::worker_broker::register(&run_id, &broker);
        crate::worker_egress::register(&run_id, &egress);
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

    fn spawn_backend(&self) -> Option<crate::config::AgentBackend> {
        // Only a configured opencode agent may spawn the
        // worker container; an unconfigured or
        // wrong-backend executor refuses before spawning,
        // so its intent names no container.
        match &self.agent {
            Some(agent) if agent.backend == crate::config::AgentBackend::Opencode => {
                Some(crate::config::AgentBackend::Opencode)
            }
            _ => None,
        }
    }

    /// Stop the worker container for a spawn that never landed:
    /// with no parked entry tracking it, the detached container
    /// would run to completion uncollected.
    /// Returns true only when every target (the derived
    /// container name, the recorded id, and the recorded
    /// name) is confirmed gone: killed or already missing.
    /// Any other kill failure is logged and returns false, so
    /// the caller keeps the record instead of clearing it
    /// over a possibly-live orphan.
    fn stop_spawn(&self, spawn: &SpawnRecord) -> bool {
        // The same identity set and the same force kill as
        // the backend-agnostic authority (derived name plus
        // recorded id and name, SIGKILL), through this
        // executor's spawner seam: a spawn recorded under
        // another backend still stops its derived container,
        // and a TERM-ignoring container never confirms
        // resolved on signal sent.
        let Some(targets) = spawn.container_targets() else {
            eprintln!(
                "orphan stop: run id {:?} is not a valid container component; keeping the record",
                spawn.run_id
            );
            return false;
        };
        let mut stopped = true;
        for target in &targets {
            let target_stopped = match self.spawner.kill_container_force(target) {
                Ok(()) => true,
                // A missing container is already gone (see the
                // kill_container_force doc): log only other
                // failures.
                Err(e) if reports_missing_container(&e) => true,
                Err(e) => {
                    eprintln!(
                        "failed to stop orphan worker container {target} for run {}: {e}",
                        spawn.run_id
                    );
                    false
                }
            };
            stopped &= target_stopped;
        }
        // Only a confirmed stop drops the broker and the log
        // receiver: a failed kill keeps the spawn for
        // collect/reclaim, which still reads its step reports,
        // and the possibly-live run keeps its authorization
        // until its record actually clears.
        stopped && confirm_stopped_run(&spawn.run_id)
    }
}

#[cfg(test)]
mod tests {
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
    fn test_executor(
        agent: Option<AgentSettings>,
        spawner: Box<dyn ContainerSpawner>,
    ) -> LiveExecutor {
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
            egress_allowlist: crate::worker_egress::parse_allowlist(&[
                "api.anthropic.com".to_string()
            ])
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
        fn deleted_workdir_scan(
            &self,
            _container_id: &str,
            _max_lines: u64,
        ) -> Result<String, String> {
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
            state: std::cell::RefCell<
                std::collections::HashMap<String, Result<ContainerState, String>>,
            >,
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
            | "DBUS_SESSION_BUS_ADDRESS" => {
                Some(std::ffi::OsString::from(format!("value-of-{name}")))
            }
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
}
