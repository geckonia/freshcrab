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
/// The deepest directory nesting the workdir walk
/// descends: ancestor fds stand open per level, so depth
/// is fd usage — a tree nested past this breaches instead
/// of filling the daemon's fd table on descent. Source
/// trees are far shallower; 128 levels is generous.
pub const WORKDIR_MAX_DEPTH: usize = 128;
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
/// The bound on one podman client operation (inspect, kill,
/// remove, logs, run): a wedged podman must not wedge the
/// daemon cycle or the watchdog thread behind it.
const PODMAN_OP_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);
/// Grace for pipe readers after the child exits or is killed:
/// a grandchild holding the pipe open must not extend the
/// operation past its bound.
const PIPE_READER_GRACE: std::time::Duration = std::time::Duration::from_secs(1);
/// The most a bounded podman operation's stdout/stderr
/// keeps: inspect/log/kill output is small, and a flooding
/// child drains past the cap instead of allocating without
/// bound in the reader thread.
const MAX_BOUNDED_OUTPUT_BYTES: usize = 1024 * 1024;
/// Live pipe-reader threads, bounded: a reader detached
/// past its grace (a grandchild holding the pipe) still
/// counts, so wedged pipes cannot accumulate threads
/// without bound — past the cap a new reader refuses and
/// the operation fails instead of spawning another. The
/// count is a backstop, never the reclaim path: bounded
/// children run in their own process group and a reader
/// past its grace kills that group, so the pipe closes,
/// the reader reaches EOF and its slot returns — a
/// surviving grandchild cannot leak a slot for the pipe's
/// lifetime and wedge every later operation at the cap.
/// A grandchild that leaves the group (setsid) and holds
/// the pipe still leaks its slot until it exits; the cap
/// then refuses new readers, failing closed.
const MAX_PIPE_READER_THREADS: usize = 32;
static PIPE_READER_THREADS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

struct PipeReaderGuard;

impl PipeReaderGuard {
    fn claim() -> Option<Self> {
        use std::sync::atomic::Ordering;
        let mut live = PIPE_READER_THREADS.load(Ordering::SeqCst);
        loop {
            if live >= MAX_PIPE_READER_THREADS {
                return None;
            }
            match PIPE_READER_THREADS.compare_exchange_weak(
                live,
                live + 1,
                Ordering::SeqCst,
                Ordering::SeqCst,
            ) {
                Ok(_) => return Some(Self),
                Err(current) => live = current,
            }
        }
    }
}

impl Drop for PipeReaderGuard {
    fn drop(&mut self) {
        PIPE_READER_THREADS.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
    }
}

/// Put a bounded child in its own process group, so the
/// whole tree it spawns can be terminated as one when it
/// wedges or a grandchild holds its pipes past the reader
/// grace. The group id is the child's pid.
fn own_process_group(command: &mut std::process::Command) {
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt as _;
        command.process_group(0);
    }
    #[cfg(not(unix))]
    {
        let _ = command;
    }
}

/// Kill a bounded child's whole process group: the child
/// and every grandchild still in its group, so pipes they
/// hold close and their readers reach EOF. Best effort —
/// a group already gone is the goal state. Only ever
/// signalled while the leader is unreaped (see
/// [`child_exited_unreaped`]): a reaped leader whose group
/// has emptied frees the numeric group id for reuse, and
/// a late signal could land on an unrelated group.
fn kill_process_group(pid: u32) {
    #[cfg(unix)]
    {
        if let Some(pid) = rustix::process::Pid::from_raw(pid as i32) {
            let _ = rustix::process::kill_process_group(pid, rustix::process::Signal::KILL);
        }
    }
    #[cfg(not(unix))]
    {
        let _ = pid;
    }
}

/// Whether `child` has exited, without reaping it: the
/// leader stays a zombie until the caller reaps it with
/// `wait` after reader cleanup, and a zombie still stands
/// in its process group, so the group id cannot be
/// recycled under a late [`kill_process_group`]. Off Unix
/// there is no process group to signal, so the ordinary
/// reaping check stands and `wait` returns its cached
/// status.
fn child_exited_unreaped(child: &mut std::process::Child) -> std::io::Result<bool> {
    #[cfg(unix)]
    {
        let Some(pid) = rustix::process::Pid::from_raw(child.id() as i32) else {
            return Ok(false);
        };
        rustix::process::waitid(
            rustix::process::WaitId::Pid(pid),
            rustix::process::WaitIdOptions::EXITED
                | rustix::process::WaitIdOptions::NOHANG
                | rustix::process::WaitIdOptions::NOWAIT,
        )
        .map(|status| status.is_some())
        .map_err(|e| std::io::Error::from_raw_os_error(e.raw_os_error()))
    }
    #[cfg(not(unix))]
    {
        child.try_wait().map(|status| status.is_some())
    }
}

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
    /// The five steps the agent attests it ran.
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
    /// A permanently unreadable file (over the cap, not a
    /// regular file): waiting never makes it readable.
    Permanent(String),
    /// Any other read failure, with the message.
    Other(String),
}

impl std::fmt::Display for WorkdirReadError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            WorkdirReadError::NotFound(message)
            | WorkdirReadError::Permanent(message)
            | WorkdirReadError::Other(message) => f.write_str(message),
        }
    }
}

impl std::error::Error for WorkdirReadError {}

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
            return Err(WorkdirReadError::Permanent(format!(
                "{what} {} is {} bytes, over the {MAX_COMPLETION_FILE_BYTES}-byte cap",
                path.display(),
                metadata.len()
            )));
        }
        if !metadata.is_file() {
            return Err(WorkdirReadError::Permanent(format!(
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
            WorkdirReadError::Permanent(format!("{what} {} is not a regular file", path.display()))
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
        return Err(WorkdirReadError::Permanent(format!(
            "{what} {} is not a regular file",
            path.display()
        )));
    }
    if opened.len() > MAX_COMPLETION_FILE_BYTES {
        return Err(WorkdirReadError::Permanent(format!(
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
        return Err(WorkdirReadError::Permanent(format!(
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

/// Scrub a podman client's environment: [`scrub_child_env`]
/// plus the podman configuration selectors
/// ([`PODMAN_ENV_KEEP`]) when set, so the client resolves
/// the same store, config, and remote connection the
/// operator configured. Every podman client the daemon
/// spawns goes through here — the worker/grader spawner via
/// [`podman_command`], and a client built around an injected
/// program (the daemon spec-cleaner step) directly — so no
/// podman invocation can silently read the default store
/// while its siblings read the configured one.
pub(crate) fn scrub_podman_env_from(
    command: &mut std::process::Command,
    lookup: &dyn Fn(&str) -> Option<std::ffi::OsString>,
) {
    scrub_child_env_from(command, lookup);
    for name in PODMAN_ENV_KEEP {
        if let Some(value) = lookup(name) {
            command.env(name, value);
        }
    }
}

/// A `podman` command with a scrubbed environment (see
/// [`scrub_podman_env_from`]).
fn podman_command() -> std::process::Command {
    podman_command_from(&|name| std::env::var_os(name))
}

fn podman_command_from(
    lookup: &dyn Fn(&str) -> Option<std::ffi::OsString>,
) -> std::process::Command {
    let mut command = std::process::Command::new("podman");
    scrub_podman_env_from(&mut command, lookup);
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

/// Run a command to completion under a time bound, capturing
/// stdout and stderr: on expiry the child is killed and the
/// pipe readers are given a short grace before being detached,
/// so a grandchild holding a pipe cannot extend the bound.
/// `what` names the operation in the timeout error.
#[derive(Debug)]
pub(crate) struct BoundedRunError {
    pub message: String,
    /// False only when the child never started.
    pub started: bool,
}

fn run_bounded_output(
    command: &mut std::process::Command,
    timeout: std::time::Duration,
    what: &str,
) -> Result<std::process::Output, BoundedRunError> {
    own_process_group(command);
    let mut child = command
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .map_err(|e| BoundedRunError {
            message: format!("cannot run {what} (failed to start: {e})"),
            started: false,
        })?;
    /// One pipe reader's delivery: the captured head, a
    /// refusal at the reader-thread cap, or the read
    /// failure that cut the capture short. A failed read
    /// is never a successful partial capture.
    enum ReaderOutcome {
        Captured(Vec<u8>),
        Refused,
        Failed(String),
    }
    fn spawn_reader(
        pipe: Option<impl std::io::Read + Send + 'static>,
    ) -> std::sync::mpsc::Receiver<ReaderOutcome> {
        let (tx, rx) = std::sync::mpsc::channel();
        match pipe {
            Some(mut pipe) => match PipeReaderGuard::claim() {
                Some(guard) => {
                    std::thread::spawn(move || {
                        let _guard = guard;
                        let outcome = match read_capped(&mut pipe, MAX_BOUNDED_OUTPUT_BYTES) {
                            Ok(buf) => ReaderOutcome::Captured(buf),
                            Err(e) => ReaderOutcome::Failed(e.to_string()),
                        };
                        let _ = tx.send(outcome);
                    });
                }
                None => {
                    // Reader-thread cap reached by detached
                    // readers: drop the pipe (the child sees
                    // EPIPE) and refuse, never spawn another.
                    drop(pipe);
                    let _ = tx.send(ReaderOutcome::Refused);
                }
            },
            None => {
                let _ = tx.send(ReaderOutcome::Captured(Vec::new()));
            }
        }
        rx
    }
    let pid = child.id();
    let readers = vec![
        spawn_reader(child.stdout.take()),
        spawn_reader(child.stderr.take()),
    ];
    let deadline = std::time::Instant::now() + timeout;
    // The leader is peeked, never reaped, until reader
    // cleanup completes below: a zombie leader pins its
    // process group id, so the reader-grace group kill
    // cannot land on a recycled group. Every signalling
    // path runs before the reap; nothing signals after it.
    loop {
        match child_exited_unreaped(&mut child) {
            Ok(true) => break,
            Ok(false) if std::time::Instant::now() < deadline => {
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            Ok(false) => {
                kill_process_group(pid);
                let _ = child.kill();
                let _ = child.wait();
                return Err(BoundedRunError {
                    message: format!("{what} did not finish within {timeout:?}"),
                    started: true,
                });
            }
            Err(e) => {
                kill_process_group(pid);
                let _ = child.kill();
                let _ = child.wait();
                return Err(BoundedRunError {
                    message: format!("{what} wait failed: {e}"),
                    started: true,
                });
            }
        }
    }
    let mut captured = Vec::new();
    let mut failure: Option<String> = None;
    for rx in readers {
        let outcome = match rx.recv_timeout(PIPE_READER_GRACE) {
            Ok(outcome) => outcome,
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                // The reader exited without sending: a reader
                // failure, not a pipe held past its grace.
                // Retrying the receive would only fail again
                // and misname the cause.
                ReaderOutcome::Failed("pipe reader exited without reporting".to_string())
            }
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                // Grace expired: a grandchild holds the pipe
                // past the child's exit. Kill the child's
                // process group so the pipe closes and the
                // reader reaches EOF and returns its slot,
                // instead of detaching it for the pipe's
                // lifetime; then give the reader one more
                // grace to deliver what it captured. A pipe
                // still held after that (a grandchild that
                // left the group) is an incomplete capture,
                // never empty bytes standing in for it.
                kill_process_group(pid);
                match rx.recv_timeout(PIPE_READER_GRACE) {
                    Ok(outcome) => outcome,
                    Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                        ReaderOutcome::Failed("pipe held past the reader grace".to_string())
                    }
                    Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                        ReaderOutcome::Failed("pipe reader exited without reporting".to_string())
                    }
                }
            }
        };
        match outcome {
            ReaderOutcome::Captured(buf) => captured.push(buf),
            ReaderOutcome::Refused => {
                kill_process_group(pid);
                captured.push(Vec::new());
                failure.get_or_insert_with(|| {
                    format!("{what} refused: too many detached pipe readers stand")
                });
            }
            ReaderOutcome::Failed(e) => {
                kill_process_group(pid);
                captured.push(Vec::new());
                failure.get_or_insert_with(|| format!("{what} capture failed: {e}"));
            }
        }
    }
    // Reader cleanup is done; only now reap the leader.
    let status = match child.wait() {
        Ok(status) => Some(status),
        Err(e) => {
            failure.get_or_insert_with(|| format!("{what} wait failed: {e}"));
            None
        }
    };
    if let Some(message) = failure {
        return Err(BoundedRunError {
            message,
            started: true,
        });
    }
    let mut captured = captured.into_iter();
    Ok(std::process::Output {
        status: status.expect("status stands when no failure was recorded"),
        stdout: captured.next().unwrap_or_default(),
        stderr: captured.next().unwrap_or_default(),
    })
}

/// Read a pipe keeping at most `cap` bytes, draining the
/// rest so a flooding child never blocks on a full pipe.
/// Either read failing is an error: the head alone is a
/// partial capture, not a result.
fn read_capped(pipe: &mut impl std::io::Read, cap: usize) -> std::io::Result<Vec<u8>> {
    use std::io::Read as _;
    let mut buf = Vec::new();
    pipe.by_ref().take(cap as u64).read_to_end(&mut buf)?;
    std::io::copy(pipe, &mut std::io::sink())?;
    Ok(buf)
}

/// One bounded podman client operation.
fn podman_output(args: &[&str], what: &str) -> Result<std::process::Output, String> {
    run_bounded_output(podman_command().args(args), PODMAN_OP_TIMEOUT, what).map_err(|e| e.message)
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
        let output = podman_output(
            &[
                "inspect",
                "--format",
                "{{.Id}} {{.State.Running}} {{.State.ExitCode}}",
                container_id,
            ],
            "podman inspect",
        )?;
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
        let output = podman_output(
            &[
                "inspect",
                "--format",
                "{{.State.Running}} {{.State.ExitCode}}",
                container_id,
            ],
            "podman inspect",
        )?;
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
        let output = podman_output(&["logs", "--tail", "20", container_id], "podman logs")?;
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
        let output = podman_output(&["rm", "--force", container_id], "podman rm")?;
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
    let output = podman_output(&args, "podman kill")?;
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
            Ok(ContainerState::Gone) => true,
            Ok(ContainerState::Exited { .. }) => remove_exited_orphan(inspector, target, run_id),
            Ok(ContainerState::Running) => match inspector.kill_force(target) {
                Ok(()) => confirm_orphan_stopped(inspector, target, run_id),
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

/// Confirm a killed orphan actually stopped: a kill that
/// reports success is not proof, so re-inspect — with a
/// short in-call retry, because the container commonly
/// reads still-running (or inspect transiently errors) for
/// a beat after SIGKILL lands, and returning unconfirmed
/// on that first read keeps the orphan record for a whole
/// extra cycle. Only a gone or exited (then removed)
/// container confirms; still-running or unanswerable
/// after the retry is unconfirmed, as before. The retry
/// carries a total budget: each production inspect is
/// itself bounded by `PODMAN_OP_TIMEOUT`, so retrying a
/// slow (timeout-class) inspect would multiply that bound
/// in-call; once the budget is spent no further inspect
/// starts and the stop stays unconfirmed for the next
/// cycle.
fn confirm_orphan_stopped(inspector: &dyn ContainerInspector, target: &str, run_id: &str) -> bool {
    const REINSPECT_BUDGET: std::time::Duration = std::time::Duration::from_secs(2);
    confirm_orphan_stopped_within(inspector, target, run_id, REINSPECT_BUDGET)
}

fn confirm_orphan_stopped_within(
    inspector: &dyn ContainerInspector,
    target: &str,
    run_id: &str,
    budget: std::time::Duration,
) -> bool {
    let (stopped, message) = confirm_orphan_stopped_outcome(inspector, target, run_id, budget);
    if let Some(message) = message {
        eprintln!("{message}");
    }
    stopped
}

/// The confirmation outcome and the log line it carries:
/// the last observation decides the line, so an inspect
/// error just before the deadline — with the next retry
/// sleep crossing it — reports that the stop could not be
/// confirmed, never that the container is still running.
fn confirm_orphan_stopped_outcome(
    inspector: &dyn ContainerInspector,
    target: &str,
    run_id: &str,
    budget: std::time::Duration,
) -> (bool, Option<String>) {
    const REINSPECT_ATTEMPTS: usize = 5;
    const REINSPECT_DELAY: std::time::Duration = std::time::Duration::from_millis(100);
    let deadline = std::time::Instant::now() + budget;
    let mut last_error: Option<String> = None;
    for attempt in 0..REINSPECT_ATTEMPTS {
        if attempt > 0 {
            std::thread::sleep(REINSPECT_DELAY);
            if std::time::Instant::now() >= deadline {
                break;
            }
        }
        match inspector.inspect(target) {
            Ok(ContainerState::Gone) => return (true, None),
            Ok(ContainerState::Exited { .. }) => {
                // The removal logs its own failure line.
                return (remove_exited_orphan(inspector, target, run_id), None);
            }
            Ok(ContainerState::Running) => last_error = None,
            Err(e) if reports_missing_container(&e) => return (true, None),
            Err(e) => {
                if attempt + 1 == REINSPECT_ATTEMPTS || std::time::Instant::now() >= deadline {
                    return (
                        false,
                        Some(format!(
                            "cannot confirm orphan worker container {target} for run {run_id} stopped: {e}"
                        )),
                    );
                }
                last_error = Some(e);
            }
        }
    }
    match last_error {
        Some(e) => (
            false,
            Some(format!(
                "cannot confirm orphan worker container {target} for run {run_id} stopped: {e}"
            )),
        ),
        None => (
            false,
            Some(format!(
                "orphan worker container {target} for run {run_id} still running after kill"
            )),
        ),
    }
}

/// Remove an exited orphan container so it does not stand
/// forever: confirmed only when the removal lands or the
/// container is already gone.
fn remove_exited_orphan(inspector: &dyn ContainerInspector, target: &str, run_id: &str) -> bool {
    match inspector.remove(target) {
        Ok(()) => true,
        Err(e) if reports_missing_container(&e) => true,
        Err(e) => {
            eprintln!(
                "cannot remove exited orphan worker container {target} for run {run_id}: {e}"
            );
            false
        }
    }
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
/// edition 2024 (`unsafe` is denied outside the macOS ACL
/// module) and races the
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
        let output =
            run_bounded_output(&mut command, PODMAN_OP_TIMEOUT, "podman run").map_err(|e| {
                if e.started {
                    SpawnError::Uncertain(e.message)
                } else {
                    SpawnError::NotLaunched(e.message)
                }
            })?;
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
    let argv: Vec<&str> = argv.iter().map(String::as_str).collect();
    let output = podman_output(&argv, "podman kill")?;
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
    #[cfg(unix)]
    {
        measure_workdir_unix(workdir, ceiling_bytes, max_entries)
    }
    #[cfg(not(unix))]
    {
        let _ = (workdir, ceiling_bytes, max_entries);
        Err("workdir measurement is unavailable on this platform".to_string())
    }
}

/// The fd-anchored walk: the root opens with `O_NOFOLLOW`
/// (a symlinked root refuses instead of walking its target)
/// and every subdirectory opens below its parent's held fd
/// the same way, so a directory swapped for a symlink after
/// its metadata check is never descended into — the swap
/// itself fails closed. Entries are stat'ed below the held
/// parent fd without following links. Only ancestor
/// directory fds stand open: a frame holds its directory's
/// not-yet-visited subdirectory names and each child opens
/// by name below its parent when popped, so fd usage tracks
/// tree depth, never breadth — a wide tree under the entry
/// ceiling cannot fill the process fd table and break
/// unrelated daemon work with EMFILE.
#[cfg(unix)]
fn measure_workdir_unix(
    workdir: &Path,
    ceiling_bytes: u64,
    max_entries: u64,
) -> Result<WorkdirUsage, String> {
    use rustix::fd::AsFd as _;
    use rustix::fs::{Mode, OFlags};
    use std::os::unix::ffi::OsStrExt as _;

    struct Frame {
        dir: rustix::fd::OwnedFd,
        path: std::path::PathBuf,
        pending: Vec<std::ffi::CString>,
    }

    // Count and charge one directory's entries below its
    // held fd; return its subdirectories by name for the
    // caller to descend into one at a time.
    fn scan_dir(
        dir: &rustix::fd::OwnedFd,
        dir_path: &Path,
        usage: &mut WorkdirUsage,
        ceiling_bytes: u64,
        max_entries: u64,
    ) -> Result<Vec<std::ffi::CString>, String> {
        use rustix::fd::AsFd as _;
        use rustix::fs::{AtFlags, FileType};
        use std::os::unix::ffi::OsStrExt as _;
        let mut subdirs = Vec::new();
        let mut entries = match rustix::fs::Dir::read_from(dir) {
            Ok(entries) => entries,
            Err(e) if e == rustix::io::Errno::NOENT => return Ok(subdirs),
            Err(e) => {
                return Err(format!(
                    "workdir subtree {} cannot prove itself under the disk ceiling: {e}",
                    dir_path.display()
                ));
            }
        };
        for entry in entries.by_ref() {
            let entry = match entry {
                Ok(entry) => entry,
                Err(e) if e == rustix::io::Errno::NOENT => continue,
                Err(e) => {
                    return Err(format!(
                        "workdir subtree {} cannot prove itself under the disk ceiling: {e}",
                        dir_path.display()
                    ));
                }
            };
            let name = entry.file_name();
            if name.to_bytes() == b"." || name.to_bytes() == b".." {
                continue;
            }
            usage.entries += 1;
            if usage.entries > max_entries {
                return Err(format!(
                    "workdir holds over {max_entries} entries, past the entry ceiling"
                ));
            }
            let entry_path = dir_path.join(std::ffi::OsStr::from_bytes(name.to_bytes()));
            let stat = match rustix::fs::statat(dir.as_fd(), name, AtFlags::SYMLINK_NOFOLLOW) {
                Ok(stat) => stat,
                Err(e) if e == rustix::io::Errno::NOENT => continue,
                Err(e) => {
                    return Err(format!(
                        "workdir entry {} cannot prove itself under the disk ceiling: {e}",
                        entry_path.display()
                    ));
                }
            };
            usage.bytes = usage
                .bytes
                .saturating_add((stat.st_blocks.max(0) as u64).saturating_mul(512));
            if usage.bytes > ceiling_bytes {
                return Err(format!(
                    "workdir holds over {ceiling_bytes} allocated bytes, past the disk ceiling"
                ));
            }
            if FileType::from_raw_mode(stat.st_mode).is_dir() {
                subdirs.push(name.to_owned());
            }
        }
        Ok(subdirs)
    }

    let root = match rustix::fs::open(
        workdir,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        Ok(root) => root,
        Err(e) if e == rustix::io::Errno::NOENT => return Ok(WorkdirUsage::default()),
        Err(e) => {
            return Err(format!(
                "workdir {} cannot prove itself under the disk ceiling: {e}",
                workdir.display()
            ));
        }
    };
    let mut usage = WorkdirUsage::default();
    let pending = scan_dir(&root, workdir, &mut usage, ceiling_bytes, max_entries)?;
    let mut stack = vec![Frame {
        dir: root,
        path: workdir.to_path_buf(),
        pending,
    }];
    while let Some(frame) = stack.last_mut() {
        let Some(name) = frame.pending.pop() else {
            stack.pop();
            continue;
        };
        let entry_path = frame
            .path
            .join(std::ffi::OsStr::from_bytes(name.to_bytes()));
        if stack.len() >= WORKDIR_MAX_DEPTH {
            return Err(format!(
                "workdir holds directories deeper than {WORKDIR_MAX_DEPTH} levels, past the depth bound"
            ));
        }
        // Open the child by name below the held parent fd
        // only now, one descent at a time: the frontier is
        // names, never open fds.
        let parent = &stack.last().expect("frame stands").dir;
        let child = rustix::fs::openat(
            parent.as_fd(),
            &name,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        );
        match child {
            Ok(child) => {
                let pending =
                    scan_dir(&child, &entry_path, &mut usage, ceiling_bytes, max_entries)?;
                stack.push(Frame {
                    dir: child,
                    path: entry_path,
                    pending,
                });
            }
            Err(e) if e == rustix::io::Errno::NOENT => continue,
            Err(e) => {
                return Err(format!(
                    "workdir subtree {} cannot prove itself under the disk ceiling: {e}",
                    entry_path.display()
                ));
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
    target=$(readlink "$fd" 2>/dev/null) || {
      # A vanished fd is a closed file; a standing fd the
      # scan cannot read is unprovable, never skipped.
      [ -L "$fd" ] && unprovable
      continue
    }
    case "$target" in
      *" (deleted)") ;;
      *) continue ;;
    esac
    set -- $(stat -L -c '%d %i %b %h' "$fd" 2>/dev/null)
    if [ $# -ne 4 ]; then
      [ -L "$fd" ] && unprovable
      continue
    fi
    emit F "$1" "$2" "$3" "$4"
  done
  if [ -d "$proc" ] && [ ! -r "$proc/fd" ]; then
    unprovable
  fi
  # Probe the maps open in a subshell first: a redirect
  # failure on the loop itself would silently scan nothing.
  if ! (exec 3<"$proc/maps") 2>/dev/null; then
    [ -d "$proc" ] && unprovable
    continue
  fi
  while read -r addr perms offset dev ino path; do
    case "$path" in
      *" (deleted)") ;;
      *) continue ;;
    esac
    emit M "${dev%%:*}" "${dev##*:}" "$ino"
  done <"$proc/maps" 2>/dev/null
  if [ -d "$proc" ] && [ ! -r "$proc/maps" ]; then
    unprovable
  fi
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
    let mut command = podman_command();
    own_process_group(&mut command);
    let mut child = command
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
    let pid = child.id();
    let Some(reader_guard) = PipeReaderGuard::claim() else {
        kill_process_group(pid);
        let _ = child.kill();
        let _ = child.wait();
        return Err(
            "deleted-workdir scan refused: too many detached pipe readers stand".to_string(),
        );
    };
    let (reader_tx, reader_rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _guard = reader_guard;
        let mut report = Vec::new();
        let read = stdout.by_ref().take(byte_cap + 1).read_to_end(&mut report);
        let read = match read {
            Ok(_) if report.len() as u64 > byte_cap => {
                std::io::copy(&mut stdout, &mut std::io::sink()).map(|_| report.len())
            }
            other => other,
        };
        let _ = reader_tx.send((read, report));
    });
    // The reader join is bounded like the wait: a grandchild
    // holding the pipe past the child's exit must not wedge
    // the watchdog. On expiry the child's process group is
    // killed so the pipe closes and the reader returns its
    // slot instead of detaching for the pipe's lifetime,
    // and the scan reads as a failure if it still has not
    // delivered after one more grace.
    let join_reader = |rx: &std::sync::mpsc::Receiver<(std::io::Result<usize>, Vec<u8>)>| match rx
        .recv_timeout(PIPE_READER_GRACE)
    {
        Ok(delivered) => Some(delivered),
        Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
            kill_process_group(pid);
            rx.recv_timeout(PIPE_READER_GRACE).ok()
        }
        // The reader exited without sending: no retry can
        // deliver, and the scan reads as a failure.
        Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
            kill_process_group(pid);
            None
        }
    };
    // The leader is peeked, never reaped, until the
    // reader join completes: the join's grace-expiry
    // group kill signals a group the zombie leader still
    // pins, never a recycled group id. The timeout paths
    // join before reaping for the same reason.
    let deadline = std::time::Instant::now() + WORKDIR_SCAN_TIMEOUT;
    loop {
        match child_exited_unreaped(&mut child) {
            Ok(true) => break,
            Ok(false) if std::time::Instant::now() < deadline => {
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            Ok(false) => {
                kill_process_group(pid);
                let _ = child.kill();
                let _ = join_reader(&reader_rx);
                let _ = child.wait();
                return Err(format!(
                    "deleted-workdir scan did not finish within {WORKDIR_SCAN_TIMEOUT:?}"
                ));
            }
            Err(e) => {
                kill_process_group(pid);
                let _ = child.kill();
                let _ = join_reader(&reader_rx);
                let _ = child.wait();
                return Err(format!("deleted-workdir scan wait failed: {e}"));
            }
        }
    }
    let joined = join_reader(&reader_rx);
    let status = child
        .wait()
        .map_err(|e| format!("deleted-workdir scan wait failed: {e}"))?;
    let (read, report) =
        joined.ok_or_else(|| "deleted-workdir scan reader did not finish".to_string())?;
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

/// Refuse a workdir root that cannot host the per-run Unix
/// sockets (broker, egress, step reports) before anything is
/// written or spawned. A shared filesystem (virtiofs/FUSE/NFS/
/// SMB) can accept the socket file yet break the container's
/// connect, stranding the worker silently; probe the
/// filesystem type and an actual stream+datagram bind in
/// the root. The shared-filesystem remedy is named only
/// when a shared filesystem is confirmed; a failed bind
/// probe reports the probe, path and OS error. This judges
/// the filesystem the daemon sees; a daemon on a host
/// sharing a local root into a container VM is not
/// detectable from here and remains unsupported.
pub(crate) fn probe_workdir_sockets(root: &Path) -> Result<(), String> {
    std::fs::create_dir_all(root)
        .map_err(|e| format!("cannot create run workdir root {}: {e}", root.display()))?;
    if let Some(kind) = shared_filesystem(root) {
        return Err(shared_filesystem_error(root, kind));
    }
    use std::os::unix::net::{UnixDatagram, UnixListener, UnixStream};
    static PROBE_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let seq = PROBE_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    // Bind the way the real sockets bind: through
    // /proc/self/fd on Linux (long roots work), directly
    // elsewhere — and where even the short probe name
    // exceeds sockaddr_un, the filesystem-type check above
    // is the probe; the real bind then fails closed with
    // its own named error instead of a false refusal here.
    #[cfg(target_os = "linux")]
    let directory = std::fs::File::open(root)
        .map_err(|e| format!("cannot open run workdir root {}: {e}", root.display()))?;
    for (suffix, kind, datagram) in [("s", "stream", false), ("d", "datagram", true)] {
        let name = format!(".sp{}-{seq}-{suffix}", std::process::id());
        let path = root.join(&name);
        #[cfg(target_os = "linux")]
        let bind_path = {
            use std::os::fd::AsRawFd;
            std::path::PathBuf::from(format!("/proc/self/fd/{}/{name}", directory.as_raw_fd()))
        };
        #[cfg(not(target_os = "linux"))]
        let bind_path = path.clone();
        if bind_path.as_os_str().len() >= 104 {
            continue;
        }
        let _ = std::fs::remove_file(&path);
        let result = if datagram {
            UnixDatagram::bind(&bind_path).map(|_| ())
        } else {
            UnixListener::bind(&bind_path).and_then(|listener| {
                listener.set_nonblocking(true)?;
                let _client = UnixStream::connect(&bind_path)?;
                let _ = listener.accept();
                Ok(())
            })
        };
        let _ = std::fs::remove_file(&path);
        result.map_err(|e| socket_probe_error(root, kind, &path, &e))?;
    }
    Ok(())
}

/// Confirmed shared filesystem: name the remedy.
fn shared_filesystem_error(root: &Path, kind: &str) -> String {
    format!(
        "agent workdir_root {} is on a {kind} filesystem, which cannot host the worker broker/egress/step Unix sockets the container connects to; point workdir_root at a local filesystem (run the daemon where the workdir is local, not shared into a VM)",
        root.display()
    )
}

/// Failed bind probe, cause unconfirmed: report the probe
/// type, path and OS error, with no shared-fs remedy.
fn socket_probe_error(root: &Path, kind: &str, path: &Path, e: &std::io::Error) -> String {
    format!(
        "agent workdir_root {} cannot host Unix sockets ({kind} probe at {}: {e})",
        root.display(),
        path.display()
    )
}

#[cfg(target_os = "linux")]
fn shared_filesystem(root: &Path) -> Option<&'static str> {
    let stat = rustix::fs::statfs(root).ok()?;
    // FUSE/virtiofs, NFS, SMB/CIFS superblock magics.
    match stat.f_type {
        0x6573_5546 => Some("virtiofs/FUSE"),
        0x6969 => Some("NFS"),
        0xff53_4d42 | 0xfe53_4d42 => Some("SMB"),
        _ => None,
    }
}

#[cfg(target_os = "macos")]
fn shared_filesystem(root: &Path) -> Option<&'static str> {
    let stat = rustix::fs::statfs(root).ok()?;
    let name: Vec<u8> = stat
        .f_fstypename
        .iter()
        .take_while(|&&c| c != 0)
        .map(|&c| c as u8)
        .collect();
    match String::from_utf8_lossy(&name).to_ascii_lowercase().as_str() {
        "virtiofs" => Some("virtiofs"),
        "fuse" | "osxfuse" | "macfuse" => Some("FUSE"),
        "nfs" => Some("NFS"),
        "smbfs" => Some("SMB"),
        _ => None,
    }
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn shared_filesystem(_root: &Path) -> Option<&'static str> {
    None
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
        probe_workdir_sockets(Path::new(&agent.workdir_root))?;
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
mod tests;
