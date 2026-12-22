//! Daemon-mediated OBS operations for the opencode worker.
//!
//! The worker container holds no OBS credential, no geectl config
//! and no agent socket. It holds a per-run broker token: a scoped
//! credential that authorizes only the typed operations below,
//! only for the assignment the daemon stamped at spawn (instance
//! URL, package, devel project, branch project), and only until
//! the run deadline. The daemon serves the operations over a Unix
//! socket in the per-run workdir and executes them with its own
//! credentials through geectl's typed library. A request carries
//! no project or package coordinates of its own: every operation
//! resolves its target from the stamped scope, so a compromised
//! or prompt-injected worker cannot name another project, file a
//! submit request, or read the daemon credential.

use serde::{Deserialize, Serialize};
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// The broker socket file name inside the per-run workdir. The
/// workdir mounts at `/work` in the container, so the worker
/// reaches the socket at `/work/.obs-broker`.
pub const BROKER_SOCKET_FILE: &str = ".obs-broker";
/// The environment variable naming the broker socket path inside
/// the worker container.
pub const BROKER_SOCKET_ENV: &str = "FRESHCRAB_OBS_BROKER";
/// The environment variable carrying the per-run broker token
/// inside the worker container.
pub const BROKER_TOKEN_ENV: &str = "FRESHCRAB_OBS_BROKER_TOKEN";
/// The checkout directory name inside the per-run workdir: the
/// broker checks the branch package out under it and commits
/// from it, so the worker edits plain files and never holds a
/// credential-bearing working-copy record of its own.
pub const CHECKOUT_DIR: &str = "checkout";
/// The download directory name inside the per-run workdir for
/// built RPMs the broker fetches for rpmcrab validation.
pub const RPMS_DIR: &str = "rpms";

/// The largest broker request the daemon reads. The largest
/// legitimate request carries a prjconf candidate; 1 MiB is
/// generous headroom and bounds what a worker can make the
/// daemon allocate.
const MAX_REQUEST_BYTES: u64 = 1_048_576;
/// The largest broker response the client reads. A build log
/// tail is capped at 4 MiB by geectl; 8 MiB covers its JSON
/// escaping.
const MAX_RESPONSE_BYTES: u64 = 8_388_608;

/// The assignment a broker token authorizes, stamped by the
/// daemon at spawn from the plan and the resolved instance.
/// Operations resolve every coordinate from this scope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BrokerScope {
    pub run_id: String,
    pub package: String,
    /// The devel project a Factory branch comes from. `None`
    /// for a Leap plan, whose branch is the maintenance branch.
    pub devel_project: Option<String>,
    /// The package name in the devel project (a rename can make
    /// it differ from `package`).
    pub devel_package: Option<String>,
    /// The per-submission branch project every write targets.
    pub branch_project: String,
    /// The release project a Leap candidate builds against, for
    /// the specified-repository operations. `None` for Factory.
    pub release_project: Option<String>,
    /// The resolved instance alias, for display only: the URL
    /// selects the server.
    pub instance_alias: String,
    /// The OBS API URL the daemon resolved for this run. Empty
    /// means the daemon's configured default URL.
    pub obs_url: String,
}

impl BrokerScope {
    /// Validate the scope before a token is minted: an
    /// incomplete scope fails the spawn closed instead of
    /// spawning a worker whose broker can only refuse.
    pub fn validate(&self) -> Result<(), String> {
        for (label, value) in [
            ("run id", self.run_id.as_str()),
            ("package", self.package.as_str()),
            ("branch project", self.branch_project.as_str()),
        ] {
            if value.trim().is_empty() {
                return Err(format!("worker broker scope has no {label}"));
            }
        }
        if self.devel_project.is_none() && self.release_project.is_none() {
            return Err(
                "worker broker scope names neither a devel project nor a release project"
                    .to_string(),
            );
        }
        Ok(())
    }
}

/// Which project a read operation targets, resolved from the
/// scope. The worker selects a role, never a project name.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ScopeProject {
    Branch,
    Devel,
    Release,
}

/// One typed OBS operation the worker may request. The set is
/// the brief's OBS surface and nothing else: no submit request,
/// no delete, no project or package creation outside the
/// stamped branch project, no credential read.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "kebab-case", deny_unknown_fields)]
pub enum BrokerOp {
    /// Branch the devel package into the branch project with
    /// the source repositories (Factory plans).
    Branch,
    /// Branch the package as a maintenance incident into the
    /// branch project (Leap OBS-arm plans).
    MaintenanceBranch,
    /// Read the branch project's prjconf.
    PrjconfShow,
    /// Set the branch project's prjconf to the candidate.
    /// Geectl validates the candidate and refuses a concurrent
    /// change; the broker adds no write path of its own.
    PrjconfSet { config: String },
    /// Check the branch package out under the workdir checkout
    /// directory.
    Checkout,
    /// Commit the checkout working copy to the branch project.
    /// The local service gate never runs daemon-side: it would
    /// execute worker-controlled scripts in the daemon. The
    /// worker runs the precommit gate in its container, where
    /// it needs no credential; server services still run.
    Commit { message: String },
    /// The revision-bound build display for the branch package.
    BuildDisplay { revision: String },
    /// The build log tail for one branch cell.
    BuildLog {
        repository: String,
        arch: String,
        #[serde(default)]
        flavor: Option<String>,
    },
    /// Rebuild one branch cell.
    Rebuild { repository: String, arch: String },
    /// Download the built RPMs of one succeeded branch cell
    /// into the workdir RPM directory.
    DownloadRpms { repository: String, arch: String },
    /// List the repositories of a scoped project.
    ListRepositories { project: ScopeProject },
    /// Add the specified repository (derived from the release
    /// project's `standard`) to the branch project when absent.
    /// The definition is derived daemon-side; the worker cannot
    /// name a repository, a path, or an architecture.
    EnsureSpecifiedRepository,
    /// List the source files of a scoped project package with
    /// their md5s.
    SourceFiles { project: ScopeProject },
}

impl BrokerOp {
    /// The operation name, for logs and refusals.
    pub fn name(&self) -> &'static str {
        match self {
            BrokerOp::Branch => "branch",
            BrokerOp::MaintenanceBranch => "maintenance-branch",
            BrokerOp::PrjconfShow => "prjconf-show",
            BrokerOp::PrjconfSet { .. } => "prjconf-set",
            BrokerOp::Checkout => "checkout",
            BrokerOp::Commit { .. } => "commit",
            BrokerOp::BuildDisplay { .. } => "build-display",
            BrokerOp::BuildLog { .. } => "build-log",
            BrokerOp::Rebuild { .. } => "rebuild",
            BrokerOp::DownloadRpms { .. } => "download-rpms",
            BrokerOp::ListRepositories { .. } => "list-repositories",
            BrokerOp::EnsureSpecifiedRepository => "ensure-specified-repository",
            BrokerOp::SourceFiles { .. } => "source-files",
        }
    }
}

/// A repository or architecture name from the worker: a plain
/// OBS name, never a path. Geectl validates again; this check
/// keeps a separator out of every daemon-side path the name
/// could reach.
fn valid_cell_name(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && !value.starts_with('.')
        && !value.contains("..")
        && value
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | '+'))
}

/// Authorize one operation against the stamped scope. Pure:
/// every refusal here happens before any credential is
/// resolved or any request is made.
pub fn authorize(scope: &BrokerScope, op: &BrokerOp) -> Result<(), String> {
    scope.validate()?;
    match op {
        BrokerOp::Branch => {
            if scope.devel_project.is_none() {
                return Err(
                    "branch is not authorized for this run: the plan has no devel project"
                        .to_string(),
                );
            }
        }
        BrokerOp::MaintenanceBranch => {
            if scope.release_project.is_none() {
                return Err(
                    "maintenance-branch is not authorized for this run: the plan is not a Leap maintenance plan"
                        .to_string(),
                );
            }
        }
        BrokerOp::PrjconfSet { config } => {
            if config.len() > 512 * 1024 {
                return Err("prjconf candidate exceeds the broker size bound".to_string());
            }
        }
        BrokerOp::Commit { message } => {
            if message.trim().is_empty() {
                return Err("commit needs a non-empty message".to_string());
            }
            if message.len() > 16 * 1024 {
                return Err("commit message exceeds the broker size bound".to_string());
            }
        }
        BrokerOp::BuildDisplay { revision } => {
            if revision.is_empty()
                || revision.len() > 128
                || !revision.chars().all(|c| c.is_ascii_alphanumeric())
            {
                return Err("build-display revision is not a plain revision token".to_string());
            }
        }
        BrokerOp::BuildLog {
            repository,
            arch,
            flavor,
        } => {
            if !valid_cell_name(repository) || !valid_cell_name(arch) {
                return Err("build-log cell names are not plain OBS names".to_string());
            }
            if let Some(flavor) = flavor
                && !valid_cell_name(flavor)
            {
                return Err("build-log flavor is not a plain OBS name".to_string());
            }
        }
        BrokerOp::Rebuild { repository, arch } | BrokerOp::DownloadRpms { repository, arch } => {
            if !valid_cell_name(repository) || !valid_cell_name(arch) {
                return Err(format!("{} cell names are not plain OBS names", op.name()));
            }
        }
        BrokerOp::ListRepositories { project } | BrokerOp::SourceFiles { project } => match project
        {
            ScopeProject::Branch => {}
            ScopeProject::Devel if scope.devel_project.is_some() => {}
            ScopeProject::Release if scope.release_project.is_some() => {}
            ScopeProject::Devel => {
                return Err(format!(
                    "{} of the devel project is not authorized for this run",
                    op.name()
                ));
            }
            ScopeProject::Release => {
                return Err(format!(
                    "{} of the release project is not authorized for this run",
                    op.name()
                ));
            }
        },
        BrokerOp::EnsureSpecifiedRepository => {
            if scope.release_project.is_none() {
                return Err(
                    "ensure-specified-repository is not authorized for this run: no release project"
                        .to_string(),
                );
            }
        }
        BrokerOp::PrjconfShow | BrokerOp::Checkout => {}
    }
    Ok(())
}

/// The operation executor seam: the production executor runs
/// geectl's typed library with the daemon credential; tests
/// substitute a fake that records operations.
pub trait BrokerOps: Send {
    fn execute(&mut self, scope: &BrokerScope, op: &BrokerOp) -> Result<serde_json::Value, String>;
}

/// One broker request on the wire.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct BrokerRequest {
    token: String,
    op: BrokerOp,
}

/// One broker response on the wire.
#[derive(Debug, Serialize, Deserialize)]
struct BrokerResponse {
    ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    result: Option<serde_json::Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    error: Option<String>,
}

/// Mint a per-run broker token: 32 random bytes, hex encoded.
/// The token is the worker's only OBS-adjacent credential and
/// authorizes nothing outside this run's broker.
pub fn mint_token() -> Result<String, String> {
    let mut bytes = [0u8; 32];
    let mut file = std::fs::File::open("/dev/urandom")
        .map_err(|e| format!("cannot open the randomness source for a broker token: {e}"))?;
    file.read_exact(&mut bytes)
        .map_err(|e| format!("cannot read randomness for a broker token: {e}"))?;
    Ok(bytes.iter().map(|b| format!("{b:02x}")).collect())
}

/// Compare two tokens without an early exit on the first
/// differing byte.
fn token_matches(expected: &str, presented: &str) -> bool {
    let (a, b) = (expected.as_bytes(), presented.as_bytes());
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b) {
        diff |= x ^ y;
    }
    diff == 0
}

/// A running broker: the stop flag and the socket path. The
/// serving thread exits at the run deadline, on `stop`, or
/// when the socket file is removed.
pub struct BrokerHandle {
    stop: Arc<AtomicBool>,
    socket_path: PathBuf,
}

impl BrokerHandle {
    /// Stop serving and remove the socket file. Idempotent.
    pub fn stop(&self) {
        self.stop.store(true, Ordering::SeqCst);
        let _ = std::fs::remove_file(&self.socket_path);
    }
}

/// Live brokers by run id, so collect and abandon paths can
/// stop a run's broker without holding the handle.
static BROKERS: Mutex<Vec<(String, Arc<AtomicBool>, PathBuf)>> = Mutex::new(Vec::new());

/// Register a broker under its run id.
pub fn register(run_id: &str, handle: &BrokerHandle) {
    if let Ok(mut brokers) = BROKERS.lock() {
        brokers.retain(|(id, _, _)| id != run_id);
        brokers.push((
            run_id.to_string(),
            Arc::clone(&handle.stop),
            handle.socket_path.clone(),
        ));
    }
}

/// Stop and forget one run's broker. Unknown runs are a no-op:
/// a daemon restart orphans the socket, and the worker then
/// fails closed at its next broker call.
pub fn abandon(run_id: &str) {
    if let Ok(mut brokers) = BROKERS.lock() {
        brokers.retain(|(id, stop, path)| {
            if id == run_id {
                stop.store(true, Ordering::SeqCst);
                let _ = std::fs::remove_file(path);
                false
            } else {
                true
            }
        });
    }
}

/// Bind and serve one run's broker in the workdir. Binding
/// fails the spawn closed: a worker without its broker has no
/// OBS path at all, and spawning it would only strand the run.
pub fn serve(
    workdir: &Path,
    scope: BrokerScope,
    token: String,
    deadline: Duration,
    mut ops: Box<dyn BrokerOps>,
) -> Result<BrokerHandle, String> {
    scope.validate()?;
    let socket_path = workdir.join(BROKER_SOCKET_FILE);
    let _ = std::fs::remove_file(&socket_path);
    // The host workdir can exceed sockaddr_un even though the
    // in-container /work path is short: Linux binds through
    // /proc/self/fd, other platforms bind directly and fail
    // closed when the address does not fit.
    #[cfg(target_os = "linux")]
    let directory = std::fs::File::open(workdir).map_err(|e| {
        format!(
            "cannot open the run workdir {} for the worker OBS broker: {e}",
            workdir.display()
        )
    })?;
    #[cfg(target_os = "linux")]
    let bind_path = {
        use std::os::fd::AsRawFd;
        PathBuf::from(format!(
            "/proc/self/fd/{}/{BROKER_SOCKET_FILE}",
            directory.as_raw_fd()
        ))
    };
    #[cfg(not(target_os = "linux"))]
    let bind_path = socket_path.clone();
    let listener = UnixListener::bind(&bind_path).map_err(|e| {
        format!(
            "cannot bind the worker OBS broker socket {}: {e}",
            socket_path.display()
        )
    })?;
    listener
        .set_nonblocking(true)
        .map_err(|e| format!("cannot set the worker OBS broker socket nonblocking: {e}"))?;
    let stop = Arc::new(AtomicBool::new(false));
    let thread_stop = Arc::clone(&stop);
    let thread_path = socket_path.clone();
    std::thread::Builder::new()
        .name(format!("worker-broker-{}", scope.run_id))
        .spawn(move || {
            #[cfg(target_os = "linux")]
            let _directory = directory;
            let started = Instant::now();
            while !thread_stop.load(Ordering::SeqCst) && started.elapsed() < deadline {
                match listener.accept() {
                    Ok((stream, _)) => {
                        handle_connection(stream, &scope, &token, ops.as_mut());
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(50));
                    }
                    Err(_) => break,
                }
            }
            let _ = std::fs::remove_file(&thread_path);
        })
        .map_err(|e| format!("cannot spawn the worker OBS broker thread: {e}"))?;
    Ok(BrokerHandle { stop, socket_path })
}

fn handle_connection(
    stream: UnixStream,
    scope: &BrokerScope,
    token: &str,
    ops: &mut dyn BrokerOps,
) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(30)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(30)));
    let response = match read_request(&stream) {
        Ok(request) => {
            if !token_matches(token, &request.token) {
                BrokerResponse {
                    ok: false,
                    result: None,
                    error: Some("broker token refused".to_string()),
                }
            } else if let Err(error) = authorize(scope, &request.op) {
                BrokerResponse {
                    ok: false,
                    result: None,
                    error: Some(error),
                }
            } else {
                match ops.execute(scope, &request.op) {
                    Ok(result) => BrokerResponse {
                        ok: true,
                        result: Some(result),
                        error: None,
                    },
                    Err(error) => BrokerResponse {
                        ok: false,
                        result: None,
                        error: Some(error),
                    },
                }
            }
        }
        Err(error) => BrokerResponse {
            ok: false,
            result: None,
            error: Some(error),
        },
    };
    if let Ok(text) = serde_json::to_string(&response) {
        let mut writer = &stream;
        let _ = writer.write_all(text.as_bytes());
        let _ = writer.write_all(b"\n");
    }
}

fn read_request(stream: &UnixStream) -> Result<BrokerRequest, String> {
    let mut reader = BufReader::new(stream.take(MAX_REQUEST_BYTES + 1));
    let mut line = String::new();
    let read = reader
        .read_line(&mut line)
        .map_err(|e| format!("cannot read the broker request: {e}"))?;
    if read == 0 {
        return Err("empty broker request".to_string());
    }
    if line.len() as u64 > MAX_REQUEST_BYTES {
        return Err("broker request exceeds the size bound".to_string());
    }
    serde_json::from_str(&line).map_err(|e| format!("broker request does not parse: {e}"))
}

/// Call the broker from the worker: one operation per
/// connection, the token from the environment. A missing
/// socket or token fails closed with the remediation, never a
/// fallback to a credential the worker does not hold.
pub fn call(op: &BrokerOp) -> Result<serde_json::Value, String> {
    let socket = std::env::var(BROKER_SOCKET_ENV).map_err(|_| {
        format!(
            "{BROKER_SOCKET_ENV} is not set: this process is not a brokered worker run, and no OBS credential is available to it"
        )
    })?;
    let token = std::env::var(BROKER_TOKEN_ENV).map_err(|_| {
        format!("{BROKER_TOKEN_ENV} is not set: the scoped broker credential is missing")
    })?;
    call_at(Path::new(&socket), &token, op)
}

/// Call the broker at an explicit socket with an explicit
/// token: the client seam tests drive.
pub fn call_at(socket: &Path, token: &str, op: &BrokerOp) -> Result<serde_json::Value, String> {
    let mut stream = UnixStream::connect(socket).map_err(|e| {
        format!(
            "cannot reach the worker OBS broker at {}: {e}; the daemon broker is gone (restart or run end), so OBS operations fail closed",
            socket.display()
        )
    })?;
    let request = BrokerRequest {
        token: token.to_string(),
        op: op.clone(),
    };
    let text = serde_json::to_string(&request)
        .map_err(|e| format!("cannot serialize the broker request: {e}"))?;
    stream
        .write_all(text.as_bytes())
        .and_then(|()| stream.write_all(b"\n"))
        .map_err(|e| format!("cannot send the broker request: {e}"))?;
    let mut reader = BufReader::new(stream.take(MAX_RESPONSE_BYTES + 1));
    let mut line = String::new();
    reader
        .read_line(&mut line)
        .map_err(|e| format!("cannot read the broker response: {e}"))?;
    if line.len() as u64 > MAX_RESPONSE_BYTES {
        return Err("broker response exceeds the size bound".to_string());
    }
    let response: BrokerResponse =
        serde_json::from_str(&line).map_err(|e| format!("broker response does not parse: {e}"))?;
    if response.ok {
        Ok(response.result.unwrap_or(serde_json::Value::Null))
    } else {
        Err(response
            .error
            .unwrap_or_else(|| "broker operation refused".to_string()))
    }
}

/// The production broker executor: geectl's typed library with
/// the daemon credential, resolved per operation for the
/// stamped instance URL so a rotated credential reaches a
/// long-running worker the same way it reaches the daemon
/// cycle. No operation resolves a credential for any other
/// URL, and none returns credential material to the worker.
pub struct GeectlBrokerOps {
    workdir_host: PathBuf,
    /// Latched on the first authentication failure: a broken
    /// daemon credential must not turn a looping worker into
    /// repeated authenticated requests against OBS. Later
    /// operations refuse locally, without touching the network.
    auth_failed: bool,
}

impl GeectlBrokerOps {
    pub fn new(workdir_host: PathBuf) -> Self {
        Self {
            workdir_host,
            auth_failed: false,
        }
    }

    fn checkout_root(&self) -> PathBuf {
        self.workdir_host.join(CHECKOUT_DIR)
    }

    fn checkout_path(&self, scope: &BrokerScope) -> PathBuf {
        self.checkout_root()
            .join(&scope.branch_project)
            .join(&scope.package)
    }
}

/// The daemon OBS client for one scoped operation, with the
/// HTTP client it borrows. The URL is the stamped one; an
/// empty stamp reads the configured default, exactly as the
/// daemon's own default client resolves it.
/// Record an authentication failure for the broker latch and
/// render the error for the worker.
fn note_auth(auth_failed: &std::cell::Cell<bool>, error: geectl::error::GeectlError) -> String {
    if matches!(
        error.kind(),
        geectl::error::ErrorKind::AuthFailed | geectl::error::ErrorKind::MissingCredentials
    ) {
        auth_failed.set(true);
    }
    error.to_string()
}

fn scoped_client<'a>(
    http: &'a geectl::http::UreqClient,
    scope: &BrokerScope,
    auth_failed: &std::cell::Cell<bool>,
) -> Result<geectl::obs::ObsClient<'a>, String> {
    let file_config = geectl::config::load_config().map_err(|e| note_auth(auth_failed, e))?;
    let effective =
        geectl::config::effective_config(&file_config).map_err(|e| note_auth(auth_failed, e))?;
    let default_url = effective
        .config
        .obs_url
        .as_deref()
        .unwrap_or(geectl::obs::OBS_API_BASE);
    let url = if scope.obs_url.is_empty() {
        default_url
    } else {
        scope.obs_url.as_str()
    };
    let credentials =
        geectl::auth::EnvObsAuth::credentials_for_url(url, default_url, &file_config.instances)
            .map_err(|e| note_auth(auth_failed, e))?;
    geectl::obs::ObsClient::with_base_and_credentials(http, url, credentials)
        .map_err(|e| e.to_string())
}

/// The daemon Gitea transport credential for a git-backed
/// checkout or commit, when one is configured. The token
/// stays daemon-side; git receives it through geectl's scoped
/// header environment, never through the worker.
struct GiteaTransport {
    token: Option<String>,
    url: String,
    ssh_key: Option<PathBuf>,
}

fn gitea_transport(auth_failed: &std::cell::Cell<bool>) -> Result<Option<GiteaTransport>, String> {
    let file_config = geectl::config::load_config().map_err(|e| note_auth(auth_failed, e))?;
    let effective =
        geectl::config::effective_config(&file_config).map_err(|e| note_auth(auth_failed, e))?;
    let url = effective
        .config
        .gitea_url
        .clone()
        .unwrap_or_else(|| geectl::config::DEFAULT_GITEA_URL.to_string());
    let token = match geectl::auth::EnvGiteaAuth::credentials_for_url_optional(
        &url,
        &url,
        &file_config.instances,
    )
    .map_err(|e| note_auth(auth_failed, e))?
    {
        Some(geectl::auth::Credentials::Bearer { token }) => Some(token),
        _ => None,
    };
    if token.is_none() {
        return Ok(None);
    }
    Ok(Some(GiteaTransport {
        token,
        url,
        ssh_key: None,
    }))
}

fn live() -> geectl::obs::DryRun {
    geectl::obs::DryRun::new(false)
}

fn scoped_project(scope: &BrokerScope, project: ScopeProject) -> Result<&str, String> {
    match project {
        ScopeProject::Branch => Ok(scope.branch_project.as_str()),
        ScopeProject::Devel => scope
            .devel_project
            .as_deref()
            .ok_or_else(|| "this run has no devel project".to_string()),
        ScopeProject::Release => scope
            .release_project
            .as_deref()
            .ok_or_else(|| "this run has no release project".to_string()),
    }
}

impl BrokerOps for GeectlBrokerOps {
    fn execute(&mut self, scope: &BrokerScope, op: &BrokerOp) -> Result<serde_json::Value, String> {
        if self.auth_failed {
            return Err(
                "broker authentication failed earlier in this run; refusing further OBS operations"
                    .to_string(),
            );
        }
        let auth_failed = std::cell::Cell::new(false);
        let result = self.execute_inner(scope, op, &auth_failed);
        if auth_failed.get() {
            self.auth_failed = true;
        }
        result
    }
}

impl GeectlBrokerOps {
    fn execute_inner(
        &mut self,
        scope: &BrokerScope,
        op: &BrokerOp,
        auth_failed: &std::cell::Cell<bool>,
    ) -> Result<serde_json::Value, String> {
        let http = geectl::http::UreqClient::new(geectl::http::Timeout::default())
            .map_err(|e| note_auth(auth_failed, e))?;
        let client = scoped_client(&http, scope, auth_failed)?;
        let branch = scope.branch_project.as_str();
        let package = scope.package.as_str();
        match op {
            BrokerOp::Branch => {
                let devel = scope
                    .devel_project
                    .as_deref()
                    .ok_or_else(|| "this run has no devel project".to_string())?;
                let devel_package = scope.devel_package.as_deref().unwrap_or(package);
                let options = geectl::obs::BranchOptions {
                    target_project: Some(branch.to_string()),
                    target_package: Some(package.to_string()),
                    add_repositories: true,
                    ..geectl::obs::BranchOptions::default()
                };
                let result = client
                    .branch_package(
                        devel,
                        devel_package,
                        &options,
                        &live(),
                        geectl::obs::DevelGuardBypass::Enforce,
                    )
                    .map_err(|e| note_auth(auth_failed, e))?
                    .ok_or_else(|| "branch returned no result in live mode".to_string())?;
                if result.target_project != branch || result.target_package != package {
                    return Err(format!(
                        "branch landed in {}/{} instead of the stamped {branch}/{package}",
                        result.target_project, result.target_package
                    ));
                }
                Ok(serde_json::json!({
                    "source_project": result.source_project,
                    "source_package": result.source_package,
                    "target_project": result.target_project,
                    "target_package": result.target_package,
                }))
            }
            BrokerOp::MaintenanceBranch => {
                let options = geectl::obs::MaintenanceBranchOptions::new()
                    .with_target_project(branch)
                    .map_err(|e| note_auth(auth_failed, e))?;
                let result = client
                    .maintenance_branch(package, &options, &live())
                    .map_err(|e| note_auth(auth_failed, e))?
                    .ok_or_else(|| {
                        "maintenance branch returned no result in live mode".to_string()
                    })?;
                if result.target_project != branch {
                    return Err(format!(
                        "maintenance branch landed in {} instead of the stamped {branch}",
                        result.target_project
                    ));
                }
                Ok(serde_json::json!({
                    "target_project": result.target_project,
                    "target_package": result.target_package,
                }))
            }
            BrokerOp::PrjconfShow => {
                let config = client
                    .project_config(branch)
                    .map_err(|e| note_auth(auth_failed, e))?;
                Ok(serde_json::json!({"project": branch, "config": config}))
            }
            BrokerOp::PrjconfSet { config } => {
                let result = client
                    .set_project_config(branch, config, &live())
                    .map_err(|e| note_auth(auth_failed, e))?;
                Ok(serde_json::json!({
                    "project": result.project,
                    "applied": result.applied,
                    "changed": result.changed,
                }))
            }
            BrokerOp::Checkout => {
                let transport = gitea_transport(auth_failed)?;
                let auth = transport.as_ref().map(|t| geectl::working_copy::GiteaAuth {
                    token: t.token.as_deref(),
                    url: t.url.as_str(),
                    ssh_key: t.ssh_key.as_deref(),
                });
                std::fs::create_dir_all(self.checkout_root())
                    .map_err(|e| format!("cannot create the checkout directory: {e}"))?;
                let wc = geectl::working_copy::checkout(
                    &client,
                    branch,
                    package,
                    None,
                    &self.checkout_root(),
                    auth.as_ref(),
                    &live(),
                )
                .map_err(|e| note_auth(auth_failed, e))?
                .ok_or_else(|| "checkout returned no working copy in live mode".to_string())?;
                if wc.project != branch || wc.package != package {
                    return Err(format!(
                        "checkout landed on {}/{} instead of the stamped {branch}/{package}",
                        wc.project, wc.package
                    ));
                }
                Ok(serde_json::json!({
                    "project": wc.project,
                    "package": wc.package,
                    "path": format!("/work/{CHECKOUT_DIR}/{branch}/{package}"),
                }))
            }
            BrokerOp::Commit { message } => {
                let path = self.checkout_path(scope);
                let mut wc = geectl::working_copy::open_for(&client, &path)
                    .map_err(|e| note_auth(auth_failed, e))?;
                if wc.project != branch || wc.package != package {
                    return Err(format!(
                        "checkout record names {}/{} instead of the stamped {branch}/{package}; refusing to commit",
                        wc.project, wc.package
                    ));
                }
                let transport = gitea_transport(auth_failed)?;
                let auth = transport.as_ref().map(|t| geectl::working_copy::GiteaAuth {
                    token: t.token.as_deref(),
                    url: t.url.as_str(),
                    ssh_key: t.ssh_key.as_deref(),
                });
                let file_config =
                    geectl::config::load_config().map_err(|e| note_auth(auth_failed, e))?;
                let effective = geectl::config::effective_config(&file_config)
                    .map_err(|e| note_auth(auth_failed, e))?;
                // The checkout record lives in the worker-writable
                // workdir: its API URL must still name the stamped
                // instance, and the stamped URL is what commit
                // receives, never the record's copy.
                if !scope.obs_url.is_empty()
                    && wc.apiurl.trim_end_matches('/') != scope.obs_url.trim_end_matches('/')
                {
                    return Err(format!(
                        "checkout record names instance {} instead of the stamped {}; refusing to commit",
                        wc.apiurl, scope.obs_url
                    ));
                }
                let apiurl = if scope.obs_url.is_empty() {
                    wc.apiurl.clone()
                } else {
                    scope.obs_url.clone()
                };
                let report = geectl::working_copy::commit(
                    &mut wc,
                    Some(&client),
                    &apiurl,
                    &effective.config,
                    message,
                    // The local gate executes worker-controlled
                    // scripts; it runs in the worker container,
                    // never in the daemon. Server services run.
                    geectl::working_copy::ServiceSkips {
                        local: true,
                        server: false,
                    },
                    true,
                    false,
                    auth.as_ref(),
                    &live(),
                    geectl::obs::DevelGuardBypass::Enforce,
                )
                .map_err(|e| note_auth(auth_failed, e))?
                .ok_or_else(|| "commit returned no report in live mode".to_string())?;
                Ok(serde_json::json!({
                    "files": report.files,
                    "unstaged": report.unstaged,
                    "open_requests": report.open_requests,
                }))
            }
            BrokerOp::BuildDisplay { revision } => {
                let display = client
                    .build_display(branch, package, revision)
                    .map_err(|e| note_auth(auth_failed, e))?;
                let rows: Vec<serde_json::Value> = display
                    .rows
                    .iter()
                    .map(|row| {
                        serde_json::json!({
                            "repository": row.repository,
                            "arch": row.arch,
                            "flavor": row.flavor,
                            "package": row.package,
                            "state": row.state,
                            "revision_bound": row.revision_bound,
                        })
                    })
                    .collect();
                Ok(serde_json::json!({
                    "project": display.project,
                    "package": display.package,
                    "revision": display.revision,
                    "expanded_srcmd5": display.expanded_srcmd5,
                    "incomplete": display.incomplete,
                    "rows": rows,
                }))
            }
            BrokerOp::BuildLog {
                repository,
                arch,
                flavor,
            } => {
                let log_package = match flavor {
                    Some(flavor) => format!("{package}:{flavor}"),
                    None => package.to_string(),
                };
                let query = geectl::obs::BuildLogQuery {
                    last: true,
                    ..geectl::obs::BuildLogQuery::default()
                };
                let log = client
                    .build_log(branch, &log_package, repository, arch, &query)
                    .map_err(|e| note_auth(auth_failed, e))?;
                match log {
                    Some(log) => Ok(serde_json::json!({
                        "text": log.text,
                        "truncated": log.truncated,
                    })),
                    None => Err(format!(
                        "no build log for {branch}/{log_package} {repository}/{arch}"
                    )),
                }
            }
            BrokerOp::Rebuild { repository, arch } => {
                client
                    .rebuild_package(branch, repository, arch, package, &live())
                    .map_err(|e| note_auth(auth_failed, e))?;
                Ok(serde_json::json!({
                    "project": branch,
                    "package": package,
                    "repository": repository,
                    "arch": arch,
                }))
            }
            BrokerOp::DownloadRpms { repository, arch } => {
                let binaries = client
                    .list_binaries(branch, Some(package), repository, arch)
                    .map_err(|e| note_auth(auth_failed, e))?;
                let dest_dir = self.workdir_host.join(RPMS_DIR);
                std::fs::create_dir_all(&dest_dir)
                    .map_err(|e| format!("cannot create the RPM download directory: {e}"))?;
                let mut downloaded = Vec::new();
                for binary in &binaries {
                    if !binary.name.ends_with(".rpm") {
                        continue;
                    }
                    if !geectl::download::is_safe_download_name(&binary.name) {
                        return Err(format!(
                            "binary name {:?} is not a safe download name; refusing",
                            binary.name
                        ));
                    }
                    let dest = dest_dir.join(&binary.name);
                    client
                        .download_binary_to_file(
                            branch,
                            package,
                            repository,
                            arch,
                            &binary.name,
                            &dest,
                        )
                        .map_err(|e| note_auth(auth_failed, e))?;
                    downloaded.push(binary.name.clone());
                }
                if downloaded.is_empty() {
                    return Err(format!(
                        "no RPMs to download for {branch}/{package} {repository}/{arch}"
                    ));
                }
                Ok(serde_json::json!({
                    "path": format!("/work/{RPMS_DIR}"),
                    "files": downloaded,
                }))
            }
            BrokerOp::ListRepositories { project } => {
                let project = scoped_project(scope, *project)?;
                let repositories = client
                    .list_repositories(project)
                    .map_err(|e| note_auth(auth_failed, e))?;
                let rows: Vec<serde_json::Value> = repositories
                    .iter()
                    .map(|repo| {
                        serde_json::json!({
                            "name": repo.name,
                            "arch": repo.arch,
                            "paths": repo.paths.iter().map(|(p, r)| {
                                serde_json::json!({"project": p, "repository": r})
                            }).collect::<Vec<_>>(),
                        })
                    })
                    .collect();
                Ok(serde_json::json!({"project": project, "repositories": rows}))
            }
            BrokerOp::EnsureSpecifiedRepository => {
                let release = scope
                    .release_project
                    .as_deref()
                    .ok_or_else(|| "this run has no release project".to_string())?;
                let name = release.replace(':', "_");
                let release_repositories = client
                    .list_repositories(release)
                    .map_err(|e| note_auth(auth_failed, e))?;
                let standard = release_repositories
                    .iter()
                    .find(|repo| repo.name == "standard")
                    .ok_or_else(|| {
                        format!("release project {release} carries no standard repository")
                    })?;
                if standard.arch.is_empty() {
                    return Err(format!(
                        "release project {release} standard repository carries no architectures"
                    ));
                }
                let expected = geectl::obs::Repository {
                    name: name.clone(),
                    arch: standard.arch.clone(),
                    paths: vec![(release.to_string(), "standard".to_string())],
                    rebuild: None,
                    block: None,
                    linkedbuild: None,
                    downloads: Vec::new(),
                    release_targets: Vec::new(),
                    hostsystem: Vec::new(),
                };
                let branch_repositories = client
                    .list_repositories(branch)
                    .map_err(|e| note_auth(auth_failed, e))?;
                if let Some(actual) = branch_repositories.iter().find(|r| r.name == name) {
                    let mut actual_arch = actual.arch.clone();
                    let mut expected_arch = expected.arch.clone();
                    actual_arch.sort();
                    expected_arch.sort();
                    if actual_arch == expected_arch
                        && actual.paths == expected.paths
                        && actual.rebuild.is_none()
                        && actual.block.is_none()
                        && actual.linkedbuild.is_none()
                        && actual.downloads.is_empty()
                        && actual.release_targets.is_empty()
                        && actual.hostsystem.is_empty()
                    {
                        return Ok(serde_json::json!({
                            "project": branch,
                            "repository": name,
                            "added": false,
                        }));
                    }
                    return Err(format!(
                        "branch project {branch} repository {name} does not carry the specified definition; refusing to overwrite it"
                    ));
                }
                client
                    .add_repository(branch, &expected, false, &live())
                    .map_err(|e| note_auth(auth_failed, e))?;
                Ok(serde_json::json!({
                    "project": branch,
                    "repository": name,
                    "added": true,
                }))
            }
            BrokerOp::SourceFiles { project } => {
                let project = scoped_project(scope, *project)?;
                let package = match project {
                    p if Some(p) == scope.devel_project.as_deref() => {
                        scope.devel_package.as_deref().unwrap_or(package)
                    }
                    _ => package,
                };
                let listing = client
                    .list_files(project, package, None, false)
                    .map_err(|e| note_auth(auth_failed, e))?;
                let files: Vec<serde_json::Value> = listing
                    .entries
                    .iter()
                    .map(|file| {
                        serde_json::json!({
                            "name": file.name,
                            "md5": file.md5.clone().unwrap_or_else(|| "-".to_string()),
                        })
                    })
                    .collect();
                Ok(serde_json::json!({
                    "project": project,
                    "package": package,
                    "files": files,
                }))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scope() -> BrokerScope {
        BrokerScope {
            run_id: "opencode-1".to_string(),
            package: "foo".to_string(),
            devel_project: Some("devel:languages:python".to_string()),
            devel_package: Some("foo".to_string()),
            branch_project: "home:me:branches:foo-2.0".to_string(),
            release_project: None,
            instance_alias: "default".to_string(),
            obs_url: "https://api.opensuse.org".to_string(),
        }
    }

    struct FakeOps {
        seen: Arc<Mutex<Vec<String>>>,
    }

    impl BrokerOps for FakeOps {
        fn execute(
            &mut self,
            _scope: &BrokerScope,
            op: &BrokerOp,
        ) -> Result<serde_json::Value, String> {
            self.seen.lock().unwrap().push(op.name().to_string());
            Ok(serde_json::json!({"op": op.name()}))
        }
    }

    #[test]
    fn authorize_refuses_out_of_scope_operations() {
        let scope = scope();
        assert!(authorize(&scope, &BrokerOp::Branch).is_ok());
        assert!(authorize(&scope, &BrokerOp::MaintenanceBranch).is_err());
        assert!(authorize(&scope, &BrokerOp::EnsureSpecifiedRepository).is_err());
        assert!(
            authorize(
                &scope,
                &BrokerOp::SourceFiles {
                    project: ScopeProject::Release
                }
            )
            .is_err()
        );
        assert!(
            authorize(
                &scope,
                &BrokerOp::BuildLog {
                    repository: "..".to_string(),
                    arch: "x86_64".to_string(),
                    flavor: None,
                }
            )
            .is_err()
        );
        assert!(
            authorize(
                &scope,
                &BrokerOp::Commit {
                    message: "  ".to_string()
                }
            )
            .is_err()
        );
    }

    #[test]
    fn auth_failure_latches_the_broker() {
        let cell = std::cell::Cell::new(false);
        let _ = note_auth(
            &cell,
            geectl::error::GeectlError::new(
                geectl::error::ErrorKind::AuthFailed,
                "401".to_string(),
            ),
        );
        assert!(cell.get());
        let cell = std::cell::Cell::new(false);
        let _ = note_auth(
            &cell,
            geectl::error::GeectlError::new(
                geectl::error::ErrorKind::NotFound,
                "missing".to_string(),
            ),
        );
        assert!(!cell.get());

        let mut ops = GeectlBrokerOps::new(PathBuf::from("/nonexistent"));
        ops.auth_failed = true;
        let err = ops
            .execute(&scope(), &BrokerOp::Branch)
            .expect_err("latched broker refuses locally");
        assert!(err.contains("refusing further OBS operations"), "{err}");
    }

    #[test]
    fn broker_serves_only_the_stamped_token() {
        let dir = crate::test_support::test_tempdir().unwrap();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let handle = serve(
            dir.path(),
            scope(),
            "token-1".to_string(),
            Duration::from_secs(30),
            Box::new(FakeOps {
                seen: Arc::clone(&seen),
            }),
        )
        .unwrap();
        let socket = dir.path().join(BROKER_SOCKET_FILE);
        let result = call_at(&socket, "token-1", &BrokerOp::Branch).unwrap();
        assert_eq!(result["op"], "branch");
        assert!(call_at(&socket, "token-2", &BrokerOp::Branch).is_err());
        assert!(
            call_at(&socket, "token-1", &BrokerOp::MaintenanceBranch).is_err(),
            "an out-of-scope operation refuses before the executor"
        );
        assert_eq!(seen.lock().unwrap().as_slice(), ["branch"]);
        handle.stop();
    }

    #[test]
    fn mint_token_is_64_hex_chars_and_unique() {
        let a = mint_token().unwrap();
        let b = mint_token().unwrap();
        assert_eq!(a.len(), 64);
        assert!(a.chars().all(|c| c.is_ascii_hexdigit()));
        assert_ne!(a, b);
    }
}
