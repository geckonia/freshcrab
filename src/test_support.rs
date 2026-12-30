//! Shared test support: the queue/store construction helpers and
//! the fake OBS gateway every suite builds by hand otherwise.
//! Gated behind `#[cfg(any(test, feature = "test-support"))]`
//! (like `FakeHttpClient`): unit tests see it directly, and
//! integration/UI tests enable the feature through
//! dev-dependencies, so no shipped binary carries it.

use crate::dry_run::DryRun;
use crate::forward::ReviewerRole;
use crate::obs_gateway::ObsGateway;
use crate::queue::Queue;
#[cfg(test)]
use crate::sources::HostTokens;
use fs2::FileExt;
use geectl::error::{ErrorKind, GeectlError};
use geectl::gitea::{GiteaMaintenanceBranchOptions, GiteaMaintenanceBranchResult, PoolResolution};
use geectl::maintainership::Maintainership;
use geectl::obs::{
    ChangeDevelPayload, DeletePayload, ExpandedLink, FiledRequest, MaintainedInstance,
    MaintenanceBranchOptions, MaintenanceBranchResult, Owner, Request, RequestSearch, RevisionSpec,
    SleMembershipKind, SrPayload,
};
use geectl::pull_request::{MaintenanceTarget, Submitted};
use std::collections::BTreeMap;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::discovery::{GroupMembershipCache, ProjectMetaRead};

/// The empty-config watch scope (nothing excluded): the
/// tracked-leg evidence for worker tests that construct a
/// `Worker` directly instead of through the pipeline, which
/// attaches the loaded config's scope.
pub fn broad_watch_scope() -> crate::config::PreparedWatchScope {
    crate::config::Config::default().prepare_scope(crate::sources::ForgeKind::Obs)
}
use crate::review_queue::PullRequestSource;
use geectl::gitea::GiteaUser;
use geectl::obs::{BuildResults, DirectoryListing, NamedRole};
use geectl::pull_request::{
    OpinionState, PullRequest, PullRequestActionDiff, PullRequestBackend, PullRequestRef,
    PullRequestSearch, PullRequestSummary, ReviewComment, ReviewOpinion,
};

/// The fake Basic password for test fixtures: read from
/// `FRESHCRAB_FAKE_PASSWORD` when set, so no fixture passes a
/// literal password to a credential sink; otherwise a value
/// derived from the process id. The fake HTTP layer ignores
/// the pair, so any value serves.
pub fn fake_password() -> String {
    std::env::var("FRESHCRAB_FAKE_PASSWORD")
        .unwrap_or_else(|_| format!("fake-{}", std::process::id()))
}

/// A live (non-dry) run for tests.
pub fn live() -> DryRun {
    DryRun::new(false)
}

/// A dry run for tests.
pub fn dry() -> DryRun {
    DryRun::new(true)
}

/// A leaked live run for tests whose subject borrows the
/// `DryRun` for `'static` (the watcher).
pub fn live_static() -> &'static DryRun {
    Box::leak(Box::new(DryRun::new(false)))
}

/// A leaked dry run, the `live_static` counterpart.
pub fn dry_static() -> &'static DryRun {
    Box::leak(Box::new(DryRun::new(true)))
}

/// The routine Factory update plan every suite stages:
/// `foo` 1.9 -> 2.0 from Repology, devel
/// `devel:languages:python`, branch `home:scarabeus_iv`.
/// `instance` is the one leg suites spell differently.
pub fn factory_plan_with_instance(instance: &str) -> crate::worker::UpdatePlan {
    crate::worker::UpdatePlan {
        package: "foo".to_string(),
        instance: instance.to_string(),
        factory_version: "1.9".to_string(),
        upstream_version: "2.0".to_string(),
        source: "repology".to_string(),
        devel_project: Some("devel:languages:python".to_string()),
        devel_package: Some("foo".to_string()),
        branch_project: Some("home:scarabeus_iv".to_string()),
        kind: crate::queue::UpdateKind::Routine,
        target: crate::target::Target::Factory,
        changes_entry: "- Update to version 2.0.".to_string(),
        description: "Update foo to 2.0.".to_string(),
        cves: Vec::new(),
        cve_regression_test: None,
        dispatch_run_id: None,
        mode: None,
        batch: None,
        sle_incident: None,
    }
}

/// `factory_plan_with_instance` on the `default` instance.
pub fn factory_plan() -> crate::worker::UpdatePlan {
    factory_plan_with_instance("default")
}

/// A GO OCR verdict binding `tree`, run `ocr-run-1`,
/// naming `model` as the grader model.
pub fn go_verdict_with_model(tree: &str, model: Option<&str>) -> crate::worker::OcrVerdict {
    crate::worker::OcrVerdict::go(
        tree.to_string(),
        "ocr-run-1".to_string(),
        model.map(str::to_string),
        "2026-12-09T17:30:00Z".to_string(),
    )
    .expect("grader names the OCR run")
}

/// A GO OCR verdict binding `tree`, run `ocr-run-1`.
pub fn go_verdict(tree: &str) -> crate::worker::OcrVerdict {
    go_verdict_with_model(tree, None)
}

/// A gate token naming `gate`, for tests: the production
/// mint is `MayAct::resolve` from config + dry-run +
/// testing and the gate's own mint is crate-only, so a
/// suite outside the crate that drives an acting entry
/// point (cleanup enforcement) names its gate here. Test
/// support only — no shipped binary carries it.
pub fn may_act(gate: crate::live_gate::LiveGate) -> crate::live_gate::MayAct {
    gate.may_act()
}

/// An executor wrapper for tests that drive a production
/// executor (dry-run, handover) through dispatch: execute
/// delegates unchanged, but the orphan-stop confirmation is
/// faked. The test spawns no container, so no orphan stands —
/// the production stop would shell the host's podman to learn
/// that, which fails closed on a host without podman (macOS
/// CI) and leaves host-dependent residue beside the entry
/// under test. Every dispatcher test wraps its production
/// executor this way, dry-run and pre-lock skip sites
/// included, so no site has to be classified by whether its
/// path can reach the orphan resolve. Production
/// confirmation stays fail-closed; only the test, which knows
/// nothing spawned, may confirm this way.
pub struct FakeConfirmerExecutor<E>(pub E);

impl<E: crate::worker::UpdateExecutor> crate::worker::UpdateExecutor for FakeConfirmerExecutor<E> {
    fn execute(
        &self,
        plan: &crate::worker::UpdatePlan,
        gateway: &dyn ObsGateway,
        dry_run: &DryRun,
        report: &mut dyn FnMut(&str, crate::queue::HandoffProgress) -> Result<(), String>,
        handoff: Option<&crate::queue::HandoffRecord>,
        handoff_decision: Option<&crate::queue::HandoffDecision>,
    ) -> Result<crate::worker::Execution, String> {
        self.0
            .execute(plan, gateway, dry_run, report, handoff, handoff_decision)
    }

    fn stop_spawn(&self, _spawn: &crate::queue::SpawnRecord) -> bool {
        true
    }

    fn spawn_backend(&self) -> Option<crate::config::AgentBackend> {
        // Forward the wrapped executor's backend: the
        // intent names what the production executor may
        // spawn under, exactly as unwrapped — only the
        // stop confirmation is faked.
        self.0.spawn_backend()
    }
}

/// Per-check provenance for a fixture gate stamp: the shape a
/// daemon-graded GREEN run stamps — adversarial-audit and
/// spec-notices proven with their evidence digests, every
/// other red-able check attested.
/// The digests are fixture values; tests that re-bind a verdict
/// to a stamp build their stamp through the worker gate or
/// name the same digest on both sides.
pub fn attested_gate_checks() -> Vec<crate::queue::GateCheckProvenance> {
    crate::queue::GateCheck::all()
        .into_iter()
        .filter(|check| check.is_red_able())
        .map(|check| {
            let (provenance, evidence_digest) = match check.name() {
                "adversarial-audit" => (
                    crate::provenance::EvidenceProvenance::Proven,
                    Some(TEST_GRADER_EVIDENCE_DIGEST.to_string()),
                ),
                "spec-notices" => (
                    crate::provenance::EvidenceProvenance::Proven,
                    Some("f".repeat(64)),
                ),
                _ => (crate::provenance::EvidenceProvenance::Attested, None),
            };
            crate::queue::GateCheckProvenance {
                check: check.name().to_string(),
                provenance,
                evidence_digest,
            }
        })
        .collect()
}

/// The evidence digest the clean test grader binds and the
/// fixture stamp's adversarial-audit check carries.
pub const TEST_GRADER_EVIDENCE_DIGEST: &str =
    "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee";

/// A credentialed OBS client over `http` for tests: geectl
/// builds no client without credentials, so suites build one
/// with a Signature credential here instead of a
/// credential-less client — the one form the
/// SSH-only policy accepts, so policy-judging gates (the
/// hygiene sweeps) accept the fixture too. The fake HTTP
/// layer matches on URL only and ignores the key, so the
/// values are arbitrary. The client also carries an injected Gitea Bearer token: geectl
/// reads the Factory devel-packages index as an authenticated
/// Gitea raw read and refuses `MissingCredentials` without one,
/// resolving the developer environment and config file at
/// consult time when nothing is injected — a test must never
/// read either, so the token is injected here, once, for every
/// suite.
pub fn test_obs_client(
    http: &dyn geectl::http::HttpClient,
) -> crate::credential_policy::SshObsClient<'_> {
    test_obs_client_as(http, "test")
}

/// The raw geectl client behind `test_obs_client_as`, for
/// integration tests that drive a geectl surface taking the
/// raw type (`SrFiling`): test-support only, never a
/// production presenting path.
pub fn test_raw_obs_client_as<'a>(
    http: &'a dyn geectl::http::HttpClient,
    username: &str,
) -> geectl::obs::ObsClient<'a> {
    geectl::obs::ObsClient::with_credentials(
        http,
        geectl::auth::Credentials::Signature {
            username: username.to_string(),
            key: geectl::auth::SignatureKey::File("id_ed25519".into()),
        },
    )
    .expect("test credentials are a Signature credential")
    .with_gitea_credentials(geectl::auth::Credentials::Bearer {
        token: "test".to_string().into(),
    })
    .expect("test Gitea credentials are a Bearer token")
}

/// A credentialed OBS client over `http` for tests, as
/// `username`: the same construction as `test_obs_client` for
/// the suites whose canned maintainership names the
/// authenticated user.
pub fn test_obs_client_as<'a>(
    http: &'a dyn geectl::http::HttpClient,
    username: &str,
) -> crate::credential_policy::SshObsClient<'a> {
    test_obs_client_with_base_as(http, geectl::obs::OBS_API_BASE, username)
}

/// A credentialed OBS client over `http` for a custom API base,
/// for tests: the same Signature credential as
/// `test_obs_client`, for the instances whose base is not the
/// default.
pub fn test_obs_client_with_base<'a>(
    http: &'a dyn geectl::http::HttpClient,
    base: &str,
) -> crate::credential_policy::SshObsClient<'a> {
    test_obs_client_with_base_as(http, base, "test")
}

fn test_obs_client_with_base_as<'a>(
    http: &'a dyn geectl::http::HttpClient,
    base: &str,
    username: &str,
) -> crate::credential_policy::SshObsClient<'a> {
    crate::credential_policy::SshObsClient::with_base_and_credentials(
        http,
        base,
        geectl::auth::Credentials::Signature {
            username: username.to_string(),
            key: geectl::auth::SignatureKey::File("id_ed25519".into()),
        },
    )
    .expect("test credentials are a Signature credential")
    .with_gitea_credentials(geectl::auth::Credentials::Bearer {
        token: "test".into(),
    })
    .expect("test Gitea credentials are a Bearer token")
}

/// The URL the credentialed `SshObsClient` requests for a package file:
/// `{base}/source/{project}/{package}/{file}` — the authenticated
/// route geectl 0.4.0 reads, never the `/public/` route the
/// credential-less client used; segments are encoded the way the
/// client's builder encodes them. Fixtures that feed an `SshObsClient`
/// build their URLs here, so the route lives in one place and a
/// route change is a single edit, not a fixture-by-fixture tail.
pub fn obs_file_url(base: &str, project: &str, package: &str, file: &str) -> String {
    format!(
        "{}/source/{}/{}/{}",
        base.trim_end_matches('/'),
        geectl::url::encode_path_segment(project),
        geectl::url::encode_path_segment(package),
        geectl::url::encode_path_segment(file),
    )
}

/// One host's token as a per-host map, for the single-host fixtures.
/// Unit tests only: the daemon ingest and registry fixtures use it.
#[cfg(test)]
pub(crate) fn token_map(host: &str, token: &str) -> HostTokens {
    HostTokens::from([(host.to_string(), Some(token.to_string()))])
}

/// Root dir for test artifacts: under the crate `target/` dir (or
/// `CARGO_TARGET_DIR` when cargo builds elsewhere), so test
/// queue/lock files live with the worktree (home, not /tmp) and die
/// when the worktree is removed. Names are unique per call site and
/// process: the shared path helpers embed the pid, a counter, the
/// clock, and the thread id, and the tempdir helper gets a fresh
/// random name from tempfile, so parallel test binaries sharing this
/// root cannot collide. The first use in a process sweeps the root
/// (`sweep_stale_test_tmp`): subdirs whose owner is proven gone are
/// removed — the ownership lock held for the run
/// (`TEST_TMP_OWNERSHIP_LOCK`) is acquirable and the age rules are
/// met — so one run's files do not pile up across runs. Only the
/// verified worktree root is swept — never the shared system-temp
/// fallback, and never a root with a symlinked component. The sweep
/// only ever removes a directory freshcrab itself marked
/// (see `TEST_TMP_OWNERSHIP_MARKER`), and never one whose
/// lock is still held, however old it is: a marked directory with no
/// lock file is never reaped either — the lock is created before the
/// marker is published, so a visible marker without a lock means a
/// creator that has not finished, or a planted entry. An unknown
/// entry — a legacy file, a foreign directory, a bare numeric
/// prefix — is left alone, however old it is. Falls back to the
/// shared system-temp dir when the target dir cannot hold new files,
/// and to the system temp dir itself when the shared dir cannot
/// either, so a read-only checkout still runs; panics when no
/// candidate can hold new files.
pub fn test_tmp_root() -> std::path::PathBuf {
    static ROOT: std::sync::OnceLock<std::path::PathBuf> = std::sync::OnceLock::new();
    ROOT.get_or_init(|| {
        let (root, trusted) = resolve_test_tmp_root();
        if trusted {
            sweep_stale_test_tmp(&root);
        }
        root
    })
    .clone()
}

/// Pick the test-temp root: the worktree target dir when it can hold
/// new files and is a real directory at every component, else the
/// shared system-temp fallback, else the system temp dir itself.
/// Each candidate is probed writable before it is used: a shared
/// fallback that exists but cannot hold new files falls through to
/// the system temp dir, and only when no candidate holds new files
/// does the resolver panic. The flag says whether the root is
/// trusted enough to sweep: only the verified worktree root is
/// swept, never the shared fallback — a shared, predictable
/// directory may hold entries that are not ours. Ancestors are
/// checked before anything is created: `create_dir_all` follows an
/// existing symlinked parent, so creating first and checking trust
/// after would already have made a directory inside the linked
/// tree. The writability probe (`dir_is_writable`) is what refuses
/// a pre-existing read-only dir — `create_dir_all` alone succeeds
/// for one — so a read-only checkout falls back instead of caching
/// a root nothing can be written under.
fn resolve_test_tmp_root() -> (std::path::PathBuf, bool) {
    resolve_test_tmp_root_for(&cargo_target_dir().join("test-tmp"))
}

/// The root selection with an explicit worktree root, so tests can
/// pin the trust and fallback rules without pointing
/// `CARGO_TARGET_DIR` at a fixture.
fn resolve_test_tmp_root_for(worktree: &Path) -> (std::path::PathBuf, bool) {
    if worktree_root_is_usable(worktree) {
        return (worktree.to_path_buf(), true);
    }
    let fallback = std::env::temp_dir().join("freshcrab-test-tmp");
    let base = test_tmp_fallback_base(&fallback);
    if dir_is_writable(&base) {
        return (base, false);
    }
    // The shared fallback exists but cannot hold new files: fall
    // through to the system temp dir itself instead of panicking —
    // only when that cannot hold new files either is there no root.
    let system_temp = std::env::temp_dir();
    if base != system_temp && dir_is_writable(&system_temp) {
        return (system_temp, false);
    }
    panic!(
        "test temp root cannot be created: neither {} nor {} nor {} holds new files",
        worktree.display(),
        fallback.display(),
        system_temp.display()
    );
}

/// Remove `path` when it is an empty directory this process just
/// created: a dir created through a symlinked ancestor lands in the
/// linked tree, so an untrusted one is removed instead of left
/// there. Only an empty dir is removed, so a raced creation by
/// another process loses nothing.
fn remove_stray_empty_dir(path: &Path) {
    if std::fs::read_dir(path)
        .map(|mut entries| entries.next().is_none())
        .unwrap_or(false)
    {
        let _ = std::fs::remove_dir(path);
    }
}

/// Whether the worktree root can be the trusted test-temp root:
/// it must be creatable through verified handles and writable, with
/// no symlinked component. Unix creates it through the anchored
/// walk (`create_verified_dir`), so an ancestor swapped to a link
/// between the check and the creation cannot redirect the creation;
/// other platforms keep the check-then-create order, with the
/// post-creation trust check failing closed.
fn worktree_root_is_usable(worktree: &Path) -> bool {
    #[cfg(unix)]
    {
        let Some(fd) = create_verified_dir(worktree) else {
            return false;
        };
        dir_is_writable_at(&fd) && is_trusted_test_tmp_root(worktree)
    }
    #[cfg(not(unix))]
    {
        let existed = worktree.exists();
        let usable = existing_ancestors_are_real_dirs(worktree)
            && dir_is_writable(worktree)
            && is_trusted_test_tmp_root(worktree);
        if !usable && !existed {
            // We created the dir but it is not trusted (an ancestor
            // was swapped to a link between the check and the
            // creation): remove the stray empty dir instead of
            // leaving it in the linked tree.
            remove_stray_empty_dir(worktree);
        }
        usable
    }
}

/// The shared system-temp fallback base: the fallback dir when its
/// ancestors are real directories, else the system temp dir itself.
/// The ancestor check gates creating the fallback dir, and the
/// created dir is re-verified afterwards: an ancestor swapped to a
/// link between the check and the creation would have made the dir
/// inside the linked tree, so an unverified fallback falls through
/// to the system temp dir instead of being used as the base.
fn test_tmp_fallback_base(fallback: &Path) -> std::path::PathBuf {
    let system_temp = std::env::temp_dir();
    if existing_ancestors_are_real_dirs(fallback) {
        let existed = fallback.exists();
        let _ = std::fs::create_dir_all(fallback);
        if is_trusted_test_tmp_root(fallback) {
            return fallback.to_path_buf();
        }
        if !existed {
            // We created the dir but it is not trusted (an ancestor
            // was swapped to a link between the check and the
            // creation): remove the stray empty dir instead of
            // leaving it in the linked tree.
            remove_stray_empty_dir(fallback);
        }
    }
    system_temp
}

/// Whether every component of `path` that already exists is a real
/// directory: a symlinked component anywhere on the path refuses the
/// path, while a component that does not exist yet is fine —
/// creating it makes a real directory. This only stops
/// `create_dir_all` from creating through a pre-existing link; the
/// caller still verifies the whole path after creation
/// (`is_trusted_test_tmp_root`), which gates use against a component
/// swapped in between the check and the creation.
fn existing_ancestors_are_real_dirs(path: &Path) -> bool {
    for ancestor in path.ancestors() {
        if ancestor.as_os_str().is_empty() {
            continue;
        }
        match std::fs::symlink_metadata(ancestor) {
            Ok(meta) => {
                if !meta.is_dir() {
                    return false;
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(_) => return false,
        }
    }
    true
}

/// Whether `path` is a trusted test-temp root: a real directory at
/// every component, not a symlink anywhere on the path. Checking
/// only the last component cannot see a symlinked parent: with
/// `target` pointing at a shared build directory, `test-tmp` is a
/// real directory under it, yet the sweep would list — and remove
/// from — another tree. A root with a symlinked component is never
/// swept and never used as a base.
fn is_trusted_test_tmp_root(path: &Path) -> bool {
    // symlink_metadata does not follow links, so is_dir() is true
    // only for a real directory — never for a symlink to one.
    // Every ancestor is checked, not just the path itself: the
    // empty ancestor terminating a relative path carries no
    // component and is skipped.
    for ancestor in path.ancestors() {
        if ancestor.as_os_str().is_empty() {
            continue;
        }
        if !std::fs::symlink_metadata(ancestor)
            .map(|meta| meta.is_dir())
            .unwrap_or(false)
        {
            return false;
        }
    }
    true
}

/// The marker file freshcrab writes inside every test-temp dir it
/// creates (`test_tempdir`): the sweep only ever removes a directory
/// carrying this marker, so a name or an age alone never qualifies a
/// directory for removal. The marker is a plain empty file, never a
/// symlink — a link wearing the name proves nothing. The marker is
/// published only after the ownership lock is taken (see
/// `mark_test_tmp_dir_owned_locked`): a visible marker without a
/// lock file means a creator that has not finished, and the sweep
/// never reaps such a directory.
const TEST_TMP_OWNERSHIP_MARKER: &str = ".freshcrab-owned";

/// The lock file freshcrab holds inside every test-temp dir it
/// creates: an exclusive flock held for the run, so the sweep can
/// prove the owner is gone before reaping. A pid probe cannot prove
/// that — a process sharing a checkout across PID namespaces sees
/// ESRCH for a live peer — and age must never override a live
/// owner, so the lock, not the pid, is the ownership boundary. The
/// lock file is created with `create_new`, like the marker: a
/// pre-existing file wearing the name fails creation and the dir is
/// dropped, never handed out.
const TEST_TMP_OWNERSHIP_LOCK: &str = ".freshcrab-lock";

/// Whether `name` is one of the ownership files (the marker or the
/// lock): tests that list a marked directory's contents exclude
/// these, since they are test-support artifacts, not files the code
/// under test wrote.
#[cfg(test)]
pub(crate) fn is_test_tmp_ownership_entry(name: &str) -> bool {
    name == TEST_TMP_OWNERSHIP_MARKER || name == TEST_TMP_OWNERSHIP_LOCK
}

/// A registered ownership lock: the `Arc` is the registration's
/// identity. Two registrations of the same path — a directory
/// removed and recreated, then marked again — hold different
/// `Arc`s, so a handle that marked the old directory can never be
/// confused with the registration of the new one: cleanup and
/// lock release are bound to the `Arc` the handle acquired, never
/// to whatever entry the path names now.
type HeldTestTmpLock = std::sync::Arc<std::fs::File>;

/// Locks held for this process's own test-temp dirs, with the dir
/// they belong to: the files stay open — and the locks held — while
/// the dir exists, so a sweep in another process can never acquire
/// one while this run lives. Entries whose dir is gone are pruned on
/// insert, so a test binary creating many temp dirs does not hold a
/// descriptor per dir until it exits.
static HELD_TEST_TMP_LOCKS: std::sync::Mutex<Vec<(std::path::PathBuf, HeldTestTmpLock)>> =
    std::sync::Mutex::new(Vec::new());

/// Mark `dir` as a freshcrab-owned test-temp dir, holding its
/// ownership lock for the run. The lock is taken BEFORE the marker
/// is published: a sweep seeing the marker can always open the lock
/// file, and a directory with a marker but no lock file is a creator
/// paused mid-creation — never reaped. Fails when the lock file
/// already exists, the lock cannot be taken, or the marker cannot
/// be created; the caller leaves the dir in place instead of
/// handing out one the sweep cannot prove dead — a later sweep
/// reaps it once its lock is acquirable and the age rules are met,
/// when its marker is a regular file.
fn mark_test_tmp_dir_owned_locked(dir: &Path) -> std::io::Result<HeldTestTmpLock> {
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .open(dir.join(TEST_TMP_OWNERSHIP_LOCK))?;
    file.try_lock_exclusive()?;
    let lock = hold_test_tmp_lock(dir, file)?;
    let outcome = match std::fs::File::create_new(dir.join(TEST_TMP_OWNERSHIP_MARKER)) {
        Ok(_) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            // The marker already exists: only a regular file proves
            // ownership — a symlink at the name must not be trusted.
            // The metadata error stays inside `outcome` (no `?`) so
            // the held lock is released below on every failure path.
            match std::fs::symlink_metadata(dir.join(TEST_TMP_OWNERSHIP_MARKER)) {
                Ok(meta) if meta.is_file() => Ok(()),
                Ok(_) => Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "test temp ownership marker is not a regular file",
                )),
                Err(e) => Err(e),
            }
        }
        Err(e) => Err(e),
    };
    if outcome.is_err() {
        release_test_tmp_lock(dir, &lock);
    }
    outcome.map(|()| lock)
}

/// Keep a flocked ownership lock for the process: the held lock is
/// the liveness proof the stale sweep trusts, and a directory whose
/// lock is held is never reaped while the owner runs. Entries whose
/// lock file is unlinked are pruned, so the set stays bounded by the
/// live dirs; an entry whose lock file still exists is never pruned
/// on path-existence alone — a directory renamed away and back is
/// still live.
/// Drop the held lock for `dir`, releasing its flock: used when
/// marking fails after the lock was taken, so a retry sees the real
/// failure instead of a directory owned by a live process. Only
/// this registration's entry is dropped: a directory removed and
/// recreated at the path is re-marked under a new identity, and
/// releasing by path would drop the new fixture's lock and let a
/// sweep reap it while its owner still runs.
fn release_test_tmp_lock(dir: &Path, lock: &HeldTestTmpLock) {
    if let Ok(mut held) = HELD_TEST_TMP_LOCKS.lock() {
        held.retain(|(path, held_lock)| path != dir || !std::sync::Arc::ptr_eq(held_lock, lock));
    }
}

/// Whether the lock file `file` names is still linked: a lock file
/// removed with its directory holds a flock on a dead inode, so its
/// registry entry is dead weight; a lock file that still exists
/// somewhere — its directory renamed away and back — still guards a
/// live directory, so its entry must stay. Unknown metadata fails
/// closed to linked: dropping an entry on an error would release a
/// flock that may still be live.
#[cfg(unix)]
fn held_lock_file_still_linked(file: &std::fs::File) -> bool {
    use std::os::unix::fs::MetadataExt;
    file.metadata().map(|m| m.nlink() > 0).unwrap_or(true)
}

/// Whether the lock file `file` names is still linked: no link count
/// to compare without Unix metadata, so only same-dir entries are
/// ever pruned.
#[cfg(not(unix))]
fn held_lock_file_still_linked(_file: &std::fs::File) -> bool {
    true
}

/// Register the flocked ownership lock for `dir` and return the
/// registration: the caller keeps the returned `Arc` as the
/// identity of this marking, so a later drop can tell it apart
/// from a re-marking of the same path.
fn hold_test_tmp_lock(dir: &Path, file: std::fs::File) -> std::io::Result<HeldTestTmpLock> {
    match HELD_TEST_TMP_LOCKS.lock() {
        Ok(mut held) => {
            // Prune only locks that can no longer guard anything:
            // an entry whose lock file is unlinked — its directory
            // was removed on drop, or its ownership files were
            // taken away — holds a flock on a dead inode, so
            // dropping it releases nothing a sweep could acquire.
            // An entry whose lock file is still linked stays, even
            // when its path does not exist right now: a directory
            // renamed away and back is still live, and dropping its
            // entry would release the live flock and let a sweep
            // reap it. Also drop any entry for this dir: a recreated
            // directory must not leave a stale lock beside the live
            // one, or the fast path could pick the stale identity
            // first.
            held.retain(|(path, held_file)| path != dir && held_lock_file_still_linked(held_file));
            let lock = std::sync::Arc::new(file);
            held.push((dir.to_path_buf(), std::sync::Arc::clone(&lock)));
            Ok(lock)
        }
        Err(_) => Err(std::io::Error::other(
            "test temp ownership lock registry is poisoned",
        )),
    }
}

/// Whether the lock file at `dir` is the one this process already
/// holds: the retained file descriptor and the path must name the
/// same inode, so a directory removed and recreated at the same path
/// — with a fresh marker and lock another creator made — is not
/// trusted on the strength of two regular filenames alone.
/// Non-Unix: no identity to compare, so the filename check stands.
fn retained_lock_is_current(dir: &Path, held: &std::fs::File) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let Ok(fd_meta) = held.metadata() else {
            return false;
        };
        let Ok(path_meta) = std::fs::symlink_metadata(dir.join(TEST_TMP_OWNERSHIP_LOCK)) else {
            return false;
        };
        fd_meta.dev() == path_meta.dev() && fd_meta.ino() == path_meta.ino()
    }
    #[cfg(not(unix))]
    {
        let _ = (dir, held);
        true
    }
}

/// Clone this process's held ownership-lock registration for
/// `dir`, if one is held: the clone shares identity with the
/// registered entry, so a handle can tell its own registration
/// apart from a re-marking of the same path. The teardown identity
/// check — a directory this process never locked has no teardown
/// to perform.
fn held_test_tmp_lock_file(dir: &Path) -> Option<HeldTestTmpLock> {
    match HELD_TEST_TMP_LOCKS.lock() {
        Ok(held) => held
            .iter()
            .find(|(path, _)| path == dir)
            .map(|(_, lock)| std::sync::Arc::clone(lock)),
        Err(_) => None,
    }
}

/// Whether the lock file reached through the verified directory
/// handle `dirfd` is the one `held` names: device and inode must
/// match, so a directory swapped in at the name — with another
/// fixture's marker and lock — fails the check instead of being
/// torn down. A symlink at the lock name fails too: NOFOLLOW stats
/// the link itself, whose inode is never the held file's.
#[cfg(unix)]
// The `as u64` cast in the comparison below is a no-op on Linux
// but required on macOS, where rustix st_dev is i32.
#[allow(clippy::unnecessary_cast)]
fn lock_file_at_matches_held(dirfd: &rustix::fd::OwnedFd, held: &std::fs::File) -> bool {
    use std::os::unix::fs::MetadataExt;
    let Ok(held_meta) = held.metadata() else {
        return false;
    };
    let Ok(name) = std::ffi::CString::new(TEST_TMP_OWNERSHIP_LOCK) else {
        return false;
    };
    let Ok(meta) = rustix::fs::statat(
        dirfd,
        name.as_c_str(),
        rustix::fs::AtFlags::SYMLINK_NOFOLLOW,
    ) else {
        return false;
    };
    // st_dev is the platform dev_t (i32 on macOS); std dev() is u64
    // on every platform, so compare as u64.
    meta.st_dev as u64 == held_meta.dev() && meta.st_ino == held_meta.ino()
}

/// Mark `dir` as a freshcrab-owned test temp dir, holding its
/// ownership lock for the process: the marker plus a flocked lock
/// is what lets the stale sweep reap the dir later. Fixture dirs
/// created with `create_dir_all` call this right after creation; a
/// leftover from a previous run — lock file present, marker
/// missing — is completed instead of recreated, and a leftover
/// whose lock is held by a live process fails closed, so a caller
/// never reuses a live directory.
pub fn test_tmp_mark_owned(dir: &Path) -> std::io::Result<()> {
    // The registry says this process holds the lock, but the
    // directory may have been removed and recreated since: only
    // trust the fast path when the marker and the lock file are
    // actually there and the lock file is the one this process
    // holds, and fall through to the marking below otherwise.
    let held_file = match HELD_TEST_TMP_LOCKS.lock() {
        Ok(held) => held
            .iter()
            .find(|(path, _)| path == dir)
            .map(|(_, lock)| std::sync::Arc::clone(lock)),
        Err(_) => {
            return Err(std::io::Error::other(
                "test temp ownership lock registry is poisoned",
            ));
        }
    };
    if let Some(held_file) = held_file {
        let marker_ok = std::fs::symlink_metadata(dir.join(TEST_TMP_OWNERSHIP_MARKER))
            .map(|m| m.is_file())
            .unwrap_or(false);
        let lock_ok = std::fs::symlink_metadata(dir.join(TEST_TMP_OWNERSHIP_LOCK))
            .map(|m| m.is_file())
            .unwrap_or(false)
            && retained_lock_is_current(dir, &held_file);
        if marker_ok && lock_ok {
            return Ok(());
        }
    }
    match mark_test_tmp_dir_owned_locked(dir) {
        Ok(_) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            complete_leftover_marking(dir).map(|_| ())
        }
        Err(e) => Err(e),
    }
}

/// Remove the ownership marker and lock file from `dir`: the
/// teardown counterpart to `test_tmp_mark_owned`, for tests that
/// remove a marked directory mid-test to simulate it being gone —
/// `remove_dir` refuses a directory that still holds the marker
/// and the lock. Best-effort: a missing file is not an error. The
/// held lock stays held for the process (the directory is being
/// removed anyway) and is pruned when the next directory is marked.
///
/// Teardown is tied to the held lock: only a directory this process
/// holds the ownership lock for is unmarked, and on Unix only
/// through a verified handle whose lock file is the one this process
/// holds. A failed verified open, or a lock that is not this
/// process's, leaves both files in place — fail closed — so a
/// directory swapped in at the name cannot lose another fixture's
/// ownership files.
pub fn test_tmp_unmark_owned(dir: &Path) {
    // No held lock for this dir, no teardown: the caller never owned
    // it, so its marker and lock are not ours to remove.
    let Some(held) = held_test_tmp_lock_file(dir) else {
        return;
    };
    #[cfg(unix)]
    {
        // Remove through an opened handle, not by path, and only
        // when the lock reached through the handle is the one this
        // process holds: a directory swapped in at the name between
        // the call and the removal must not lose its own marker and
        // lock.
        let Some(dirfd) = open_verified_dir(dir) else {
            return;
        };
        if !lock_file_at_matches_held(&dirfd, &held) {
            return;
        }
        let _ = rustix::fs::unlinkat(
            &dirfd,
            TEST_TMP_OWNERSHIP_MARKER,
            rustix::fs::AtFlags::empty(),
        );
        let _ = rustix::fs::unlinkat(
            &dirfd,
            TEST_TMP_OWNERSHIP_LOCK,
            rustix::fs::AtFlags::empty(),
        );
    }
    #[cfg(not(unix))]
    {
        let _ = &held;
        let _ = std::fs::remove_file(dir.join(TEST_TMP_OWNERSHIP_MARKER));
        let _ = std::fs::remove_file(dir.join(TEST_TMP_OWNERSHIP_LOCK));
    }
}

/// Complete the marking of a leftover directory whose lock file
/// already exists: take the lock (a held lock fails closed — the
/// owner lives), then ensure the marker. Unix opens the directory
/// without following a link and works through the handle, so a
/// swapped ancestor cannot redirect the lock or the marker.
#[cfg(unix)]
fn complete_leftover_marking(dir: &Path) -> std::io::Result<HeldTestTmpLock> {
    // Open through the verified walk, not a single NOFOLLOW open:
    // NOFOLLOW covers only the final component, so a swapped
    // intermediate ancestor would redirect the lock and the marker.
    let Some(dirfd) = open_verified_dir(dir) else {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "test temp directory is not a verified directory",
        ));
    };
    // Explicit cleanup of one directory: ride out a transient
    // fork-to-exec hold with the brief retry — failing the marking
    // outright on a hold that clears a moment later would fail
    // the caller's test-temp creation, unlike the sweep, which
    // simply skips a busy entry.
    let file = match acquire_test_tmp_ownership_lock_at_with_retry(&dirfd) {
        TestTmpLock::Acquired(file) => file,
        TestTmpLock::Absent => {
            // No lock file: create it through the handle and take
            // the flock — a raced symlink makes the create fail
            // and the marking fail closed.
            let fd = rustix::fs::openat(
                &dirfd,
                TEST_TMP_OWNERSHIP_LOCK,
                rustix::fs::OFlags::RDWR
                    | rustix::fs::OFlags::CREATE
                    | rustix::fs::OFlags::EXCL
                    | rustix::fs::OFlags::NOFOLLOW
                    | rustix::fs::OFlags::CLOEXEC,
                rustix::fs::Mode::from_bits_truncate(0o666),
            )?;
            let file = std::fs::File::from(fd);
            file.try_lock_exclusive()?;
            file
        }
        TestTmpLock::Held => {
            return Err(std::io::Error::new(
                std::io::ErrorKind::WouldBlock,
                "test temp directory is owned by a live process",
            ));
        }
    };
    let lock = hold_test_tmp_lock(dir, file)?;
    let outcome = match rustix::fs::openat(
        &dirfd,
        TEST_TMP_OWNERSHIP_MARKER,
        rustix::fs::OFlags::WRONLY
            | rustix::fs::OFlags::CREATE
            | rustix::fs::OFlags::EXCL
            | rustix::fs::OFlags::CLOEXEC,
        rustix::fs::Mode::from_bits_truncate(0o666),
    ) {
        Ok(_) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            if marker_is_regular_file_at(&dirfd) {
                Ok(())
            } else {
                Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "test temp ownership marker is not a regular file",
                ))
            }
        }
        Err(e) => Err(e.into()),
    };
    if outcome.is_err() {
        release_test_tmp_lock(dir, &lock);
    }
    outcome.map(|()| lock)
}

/// Complete the marking of a leftover directory whose lock file
/// already exists: take the lock (a held lock fails closed — the
/// owner lives), then ensure the marker. Directory handles are
/// unavailable here, so the lock and the marker are checked by
/// name; the lock is proven a regular file before opening.
#[cfg(not(unix))]
fn complete_leftover_marking(dir: &Path) -> std::io::Result<HeldTestTmpLock> {
    let file = match acquire_test_tmp_ownership_lock(dir) {
        TestTmpLock::Acquired(file) => file,
        TestTmpLock::Absent => {
            let lock_path = dir.join(TEST_TMP_OWNERSHIP_LOCK);
            let file = std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .create_new(true)
                .open(&lock_path)?;
            file.try_lock_exclusive()?;
            file
        }
        TestTmpLock::Held => {
            return Err(std::io::Error::new(
                std::io::ErrorKind::WouldBlock,
                "test temp directory is owned by a live process",
            ));
        }
    };
    let lock = hold_test_tmp_lock(dir, file)?;
    let outcome = match std::fs::File::create_new(dir.join(TEST_TMP_OWNERSHIP_MARKER)) {
        Ok(_) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            if dir_is_freshcrab_owned(dir) {
                Ok(())
            } else {
                Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "test temp ownership marker is not a regular file",
                ))
            }
        }
        Err(e) => Err(e),
    };
    if outcome.is_err() {
        release_test_tmp_lock(dir, &lock);
    }
    outcome.map(|()| lock)
}

/// Whether `dir` carries the ownership marker as a regular file:
/// a missing marker, or a symlink wearing the name, is not
/// ownership — the directory is left alone.
#[cfg(not(unix))]
fn dir_is_freshcrab_owned(dir: &Path) -> bool {
    std::fs::symlink_metadata(dir.join(TEST_TMP_OWNERSHIP_MARKER))
        .map(|meta| meta.is_file())
        .unwrap_or(false)
}

/// Outcome of trying to take the ownership lock on a swept dir.
enum TestTmpLock {
    /// Lock taken: the owner is gone. The file stays open until the
    /// caller drops it, covering the removal that follows.
    Acquired(std::fs::File),
    /// Lock held by a live owner, or unprovable: never reap.
    Held,
    /// No lock file: the directory predates locks, or its creator
    /// has not finished — the lock is created before the marker is
    /// published, so a marked directory without one is never
    /// reaped.
    Absent,
}

/// Try to take the ownership lock on `dir`: exclusive acquisition
/// proves the owner is gone, a held lock proves it lives. Anything
/// unprovable fails closed to `Held` — and a missing lock file
/// fails closed too: the lock is created before the marker is
/// published, so a marked directory without one is a creator that
/// has not finished, never a legacy dir.
#[cfg(not(unix))]
fn acquire_test_tmp_ownership_lock(dir: &Path) -> TestTmpLock {
    let lock_path = dir.join(TEST_TMP_OWNERSHIP_LOCK);
    // Without NOFOLLOW, a symlink at the name would redirect the
    // flock to an unrelated inode: refuse a non-regular lock file
    // before opening it, and fail closed to Held.
    match std::fs::symlink_metadata(&lock_path) {
        Ok(meta) if meta.is_file() => {}
        Ok(_) => return TestTmpLock::Held,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return TestTmpLock::Absent,
        Err(_) => return TestTmpLock::Held,
    }
    let file = match std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&lock_path)
    {
        Ok(file) => file,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return TestTmpLock::Absent,
        Err(_) => return TestTmpLock::Held,
    };
    match file.try_lock_exclusive() {
        Ok(()) => TestTmpLock::Acquired(file),
        Err(_) => TestTmpLock::Held,
    }
}

/// Try to take the ownership lock on the directory `dirfd` names,
/// through the handle: exclusive acquisition proves the owner is
/// gone, a held lock proves it lives. Anything unprovable fails
/// closed to `Held` — and a missing lock file fails closed too, for
/// the same reason as the path version. The lock file is opened
/// without following a link and proven a regular file: a symlink at
/// the name would redirect the flock to an unrelated inode, and
/// the acquired "ownership" would prove nothing about this
/// directory. A single nonblocking attempt: a held lock is reported
/// at once, never retried — the sweep calls this once per live
/// sibling, so a retry budget here would be paid once per live
/// directory before age is even checked. A hold that clears a
/// moment later (a forked child in its fork-to-exec window) is
/// simply skipped and left for a later sweep; explicit cleanup
/// that must not miss it uses
/// `acquire_test_tmp_ownership_lock_at_with_retry` instead.
#[cfg(unix)]
fn acquire_test_tmp_ownership_lock_at(dirfd: &rustix::fd::OwnedFd) -> TestTmpLock {
    // CLOEXEC: the acquired file is retained — held across the
    // removal, or stored in the registry by complete_leftover_marking
    // — so it must not leak into a child process, where it would
    // keep the flock alive past this process. CLOEXEC closes the
    // descriptor at exec, but a child forked by a parallel test
    // inherits it for the fork-to-exec window (measured ~1ms for
    // unshare, longer under load) and keeps the flock alive past
    // the owner's drop until it execs.
    let file = match rustix::fs::openat(
        dirfd,
        TEST_TMP_OWNERSHIP_LOCK,
        rustix::fs::OFlags::RDWR | rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::CLOEXEC,
        rustix::fs::Mode::empty(),
    ) {
        Ok(fd) => std::fs::File::from(fd),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return TestTmpLock::Absent,
        Err(_) => return TestTmpLock::Held,
    };
    match file.metadata() {
        Ok(meta) if meta.is_file() => {}
        _ => return TestTmpLock::Held,
    }
    // One attempt only: a held lock may be a transient fork-to-exec
    // hold rather than a live owner, but the callers decide whether
    // that matters — the sweep skips the entry and a later sweep
    // retries it, so no sleep is paid here.
    match file.try_lock_exclusive() {
        Ok(()) => TestTmpLock::Acquired(file),
        Err(_) => TestTmpLock::Held,
    }
}

/// Take the ownership lock as `acquire_test_tmp_ownership_lock_at`
/// does, but retry a failed attempt briefly: a forked child
/// inherits the lock file until it execs, so a try_lock that fails
/// may be a transient hold, not a live owner — retry briefly
/// (1s budget, 1ms apart — the measured fork-to-exec window is
/// ~1ms, but under load the holder may not be scheduled to exec
/// for far longer, and a 100ms budget sits inside one scheduling
/// pause on a slow runner) and only then report Held. For explicit
/// cleanup of one directory, where a transient hold must not fail
/// the operation outright; the best-effort sweep uses the single
/// attempt instead, so the budget is never paid per live sibling.
#[cfg(unix)]
fn acquire_test_tmp_ownership_lock_at_with_retry(dirfd: &rustix::fd::OwnedFd) -> TestTmpLock {
    for _ in 0..1000 {
        match acquire_test_tmp_ownership_lock_at(dirfd) {
            TestTmpLock::Acquired(file) => return TestTmpLock::Acquired(file),
            TestTmpLock::Held => std::thread::sleep(std::time::Duration::from_millis(1)),
            TestTmpLock::Absent => return TestTmpLock::Absent,
        }
    }
    acquire_test_tmp_ownership_lock_at(dirfd)
}

/// Split `path` into its base handle and its components: an
/// absolute path starts at `/`, a relative one at the current
/// directory. The root and `.` components carry no directory of
/// their own and are skipped; `..` is passed through as a name,
/// which is safe — it resolves against a verified parent, never
/// through a link.
#[cfg(unix)]
fn open_path_base_and_components(
    path: &Path,
) -> Option<(rustix::fd::OwnedFd, Vec<std::ffi::CString>)> {
    let mut components = Vec::new();
    let mut absolute = false;
    for component in path.components() {
        match component {
            std::path::Component::RootDir => absolute = true,
            std::path::Component::CurDir => {}
            std::path::Component::Normal(name) => {
                use std::os::unix::ffi::OsStrExt;
                components.push(std::ffi::CString::new(name.as_bytes()).ok()?);
            }
            std::path::Component::ParentDir => {
                components.push(std::ffi::CString::new("..").ok()?);
            }
            std::path::Component::Prefix(_) => return None,
        }
    }
    let base = if absolute {
        rustix::fs::open(
            "/",
            rustix::fs::OFlags::RDONLY
                | rustix::fs::OFlags::DIRECTORY
                | rustix::fs::OFlags::CLOEXEC,
            rustix::fs::Mode::empty(),
        )
        .ok()?
    } else {
        rustix::fs::open(
            ".",
            rustix::fs::OFlags::RDONLY
                | rustix::fs::OFlags::DIRECTORY
                | rustix::fs::OFlags::CLOEXEC,
            rustix::fs::Mode::empty(),
        )
        .ok()?
    };
    Some((base, components))
}

/// Open the components of a path one by one from `base`, never
/// following a link: each component is opened with NOFOLLOW and
/// must be a directory, so a symlinked component anywhere on the
/// path — not just the final one — refuses the open. When
/// `create_missing` is set, a missing component is created with
/// `mkdirat` under its verified parent and then opened; without
/// it, a missing component refuses the open. The returned handle
/// names exactly the directory the path names, so later steps work
/// through the handle and an ancestor replaced after the open
/// cannot redirect them.
#[cfg(unix)]
fn open_path_components(
    base: &rustix::fd::OwnedFd,
    components: &[std::ffi::CString],
    create_missing: bool,
) -> Option<rustix::fd::OwnedFd> {
    let mut dir = base.try_clone().ok()?;
    for component in components {
        let flags = rustix::fs::OFlags::RDONLY
            | rustix::fs::OFlags::DIRECTORY
            | rustix::fs::OFlags::NOFOLLOW
            | rustix::fs::OFlags::CLOEXEC;
        let next = match rustix::fs::openat(
            &dir,
            component.as_c_str(),
            flags,
            rustix::fs::Mode::empty(),
        ) {
            Ok(fd) => fd,
            Err(e) if create_missing && e.kind() == std::io::ErrorKind::NotFound => {
                // A peer may have created the component between our
                // open and our mkdir: that is a success, not a
                // failure — open the directory the peer made instead
                // of failing the walk and falling back.
                match rustix::fs::mkdirat(
                    &dir,
                    component.as_c_str(),
                    rustix::fs::Mode::from_bits_truncate(0o777),
                ) {
                    Ok(()) => {}
                    Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
                    Err(_) => return None,
                }
                rustix::fs::openat(&dir, component.as_c_str(), flags, rustix::fs::Mode::empty())
                    .ok()?
            }
            Err(_) => return None,
        };
        dir = next;
    }
    Some(dir)
}

/// Create `path` (and any missing parents) through verified
/// handles, then open it: every component is opened without
/// following a link and missing ones are created under their
/// verified parent, so `create_dir_all` can never create through a
/// symlinked ancestor swapped in between the check and the
/// creation. Returns the opened handle; the caller drops it — the
/// directory persists.
#[cfg(unix)]
fn create_verified_dir(path: &Path) -> Option<rustix::fd::OwnedFd> {
    let (base, components) = open_path_base_and_components(path)?;
    open_path_components(&base, &components, true)
}

/// Whether new files can be created under the directory `dirfd`
/// names: a probe file is created through the handle and removed
/// right after, so the probe cannot be redirected by a path swap.
#[cfg(unix)]
fn dir_is_writable_at(dirfd: &rustix::fd::OwnedFd) -> bool {
    let probe = format!(
        ".writability-probe-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    );
    let Ok(name) = std::ffi::CString::new(probe.as_str()) else {
        return false;
    };
    let Ok(file) = rustix::fs::openat(
        dirfd,
        name.as_c_str(),
        rustix::fs::OFlags::WRONLY
            | rustix::fs::OFlags::CREATE
            | rustix::fs::OFlags::EXCL
            | rustix::fs::OFlags::CLOEXEC,
        rustix::fs::Mode::from_bits_truncate(0o666),
    ) else {
        return false;
    };
    drop(file);
    rustix::fs::unlinkat(dirfd, name.as_c_str(), rustix::fs::AtFlags::empty()).is_ok()
}

/// Open `root` as a verified directory handle, walking every
/// component from a trusted descriptor: each ancestor is opened
/// without following a link, so a symlinked ancestor anywhere on
/// the path refuses the open — final-component-only NOFOLLOW
/// could not see one. The handle is proven to be the
/// directory the path names (device/inode re-stat) and the whole
/// path is re-checked for symlinked components, so a component
/// swapped in after the walk is seen, not swept.
#[cfg(unix)]
fn open_verified_dir(root: &Path) -> Option<rustix::fd::OwnedFd> {
    let (base, components) = open_path_base_and_components(root)?;
    let fd = open_path_components(&base, &components, false)?;
    if !dir_fd_matches_path(&fd, root) {
        return None;
    }
    if !is_trusted_test_tmp_root(root) {
        return None;
    }
    Some(fd)
}

/// Whether the open directory `fd` is the directory `path` names:
/// the device and inode must match, so a path swapped after the
/// open — the old directory renamed away, a new one created at the
/// same path — is seen, not swept.
#[cfg(unix)]
fn dir_fd_matches_path(fd: &rustix::fd::OwnedFd, path: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    let Ok(clone) = fd.try_clone() else {
        return false;
    };
    let Ok(fmeta) = std::fs::File::from(clone).metadata() else {
        return false;
    };
    let Ok(pmeta) = std::fs::metadata(path) else {
        return false;
    };
    fmeta.dev() == pmeta.dev() && fmeta.ino() == pmeta.ino()
}

/// How long a test temp subdir may sit untouched before the sweep
/// removes it once its owner is proven gone: no test process runs
/// this long, so an older mtime means the pid was recycled. The
/// lock proves the creator dead, so a live pid with the same number
/// is a different process. Untouched means no entry added or
/// removed under it — in-place rewrites of an existing file do not
/// refresh it — so the bound is a backstop against pid recycling,
/// not a liveness signal. Own subdirs are created fresh, so their
/// mtime starts at creation and the bound can only fire on a dir
/// older than its owner could live.
const TEST_TMP_PID_DIR_MAX_AGE: std::time::Duration =
    std::time::Duration::from_secs(7 * 24 * 60 * 60);

/// Grace period after a process's last write before its subdir is
/// reaped: a just-finished run waits one more sweep. The liveness
/// probe runs again immediately before removal, so a pid recycled in
/// between is seen, and the ownership lock is held across the
/// removal; the grace only bounds how stale a reaped dir must be, it
/// does not close the probe-then-remove instant.
const TEST_TMP_REAP_GRACE: std::time::Duration = std::time::Duration::from_secs(60);

/// Remove stale test-temp subdirs from the test temp root: only
/// directories freshcrab itself marked are ever removed,
/// and only once their owner is proven gone — the ownership lock is
/// acquirable — and the age bound is met. An aged directory whose
/// lock is still held stays: age never overrides a live owner. A
/// marked directory with no lock file stays: the lock is created
/// before the marker is published, so there is no legacy case to
/// fall back to. An unknown entry — a legacy file, a foreign
/// directory, a bare numeric prefix — is left alone, however old it
/// is. Only a trusted root is swept — a symlinked component anywhere
/// on the path would make `read_dir` list another tree, so an
/// unverified root is left alone — and the listing and the removal
/// go through a verified directory handle, never a re-resolved
/// path, so an ancestor replaced after the check cannot redirect
/// either. Best-effort: every failure is ignored, so a sweep can
/// never fail a test run.
fn sweep_stale_test_tmp(root: &Path) {
    sweep_stale_test_tmp_at(
        root,
        SystemTime::now(),
        TEST_TMP_REAP_GRACE,
        TEST_TMP_PID_DIR_MAX_AGE,
    );
}

/// The sweep with an explicit clock and thresholds, so tests can pin
/// the rules without waiting out the grace or aging entries.
#[cfg(unix)]
fn sweep_stale_test_tmp_at(
    root: &Path,
    now: SystemTime,
    reap_grace: std::time::Duration,
    pid_dir_max_age: std::time::Duration,
) {
    // The root itself is the ownership boundary: a symlinked
    // component anywhere on its path would make read_dir list
    // another tree, so refuse an unverified root outright.
    if !is_trusted_test_tmp_root(root) {
        return;
    }
    let Some(root_fd) = open_verified_dir(root) else {
        return;
    };
    let Ok(mut dir) = rustix::fs::Dir::read_from(&root_fd) else {
        return;
    };
    // Collect the names first: entries are removed as they are
    // processed, and removing during a directory read can skip
    // entries the cursor has not reached yet.
    let mut names: Vec<std::ffi::CString> = Vec::new();
    while let Some(entry) = dir.read() {
        let Ok(entry) = entry else {
            continue;
        };
        let name = entry.file_name();
        if name.to_bytes() == b"." || name.to_bytes() == b".." {
            continue;
        }
        names.push(name.to_owned());
    }
    drop(dir);
    let our_pid = std::process::id();
    for name in &names {
        // Only real directories are ever removed: a file, or a
        // symlink to a directory, is left alone — the sweep never
        // follows a link.
        let Ok(meta) = rustix::fs::statat(
            &root_fd,
            name.as_c_str(),
            rustix::fs::AtFlags::SYMLINK_NOFOLLOW,
        ) else {
            continue;
        };
        if !matches!(
            rustix::fs::FileType::from_raw_mode(meta.st_mode),
            rustix::fs::FileType::Directory
        ) {
            continue;
        }
        // Open the entry through the verified root handle: from
        // here on, nothing is re-resolved by path.
        let Ok(entry_fd) = open_child_dir_no_xdev(&root_fd, name.as_c_str()) else {
            continue;
        };
        // Positive ownership first: a name or an age alone never
        // qualifies a directory — only the marker freshcrab wrote
        // at creation proves it is ours. A numeric prefix, a legacy
        // name, a foreign dir: all left alone.
        if !marker_is_regular_file_at(&entry_fd) {
            continue;
        }
        // The ownership lock is the liveness proof, and exclusive
        // acquisition is required before reaping: a live owner holds
        // it for the run, so a held lock vetoes the reap whatever
        // the pid probe or the age says — a process sharing a
        // checkout across PID namespaces can see ESRCH for a live
        // peer after just 60s. A marked directory with no lock file
        // is not a legacy dir — the lock is created before the
        // marker is published — so it is left alone too. The
        // acquired lock stays open until after the removal below.
        // Single nonblocking attempt: a held lock is skipped at
        // once, never retried — paying the fork/exec budget here
        // would stall the sweep once per live sibling.
        let _lock = match acquire_test_tmp_ownership_lock_at(&entry_fd) {
            TestTmpLock::Acquired(file) => Some(file),
            TestTmpLock::Held | TestTmpLock::Absent => continue,
        };
        // A test temp dir is named by tempfile (`tmp` plus random
        // characters) and carries no pid, so the pid rules below
        // only fire for a dir whose name happens to start with a
        // pid: the pid is parsed from the name head, and a marked
        // dir whose name carries no pid has no owner to probe — the
        // grace bounds it instead, the lock already proving the
        // owner gone.
        let pid = name
            .to_str()
            .ok()
            .and_then(|n| n.split('-').next())
            .and_then(|head| head.parse::<u32>().ok());
        // Two evaluations: the first decides, the second —
        // immediately before removal — re-probes liveness and
        // re-stats the mtime, so a pid recycled, or a live owner
        // writing, in between is seen, not swept.
        let reapable = entry_is_reapable(&entry_fd, pid, our_pid, now, reap_grace, pid_dir_max_age)
            && entry_is_reapable(&entry_fd, pid, our_pid, now, reap_grace, pid_dir_max_age);
        if reapable {
            // Re-verify ownership immediately before removal, so a
            // marker swapped in between is seen, not swept; empty
            // the directory — the marker and the lock go last, so a
            // failed removal leaves them in place for a later sweep
            // to retry — and only unlink the entry itself when the
            // emptying succeeded and the entry is still the
            // directory just verified.
            // Verify the identity before emptying, as well as after:
            // a directory swapped in at the name between the
            // reapable check and the emptying must not have its
            // contents removed before the post-check sees it.
            if marker_is_regular_file_at(&entry_fd)
                && dir_fd_matches_name_at(&root_fd, name.as_c_str(), &entry_fd)
                && dir_fds_share_device(&root_fd, &entry_fd)
                && remove_tree_contents_at(&entry_fd)
                && dir_fd_matches_name_at(&root_fd, name.as_c_str(), &entry_fd)
            {
                let _ =
                    rustix::fs::unlinkat(&root_fd, name.as_c_str(), rustix::fs::AtFlags::REMOVEDIR);
            }
        }
    }
}

/// Whether the directory `dirfd` names carries the ownership marker
/// as a regular file, checked through the handle: a missing marker,
/// or a symlink wearing the name, is not ownership.
#[cfg(unix)]
fn marker_is_regular_file_at(dirfd: &rustix::fd::OwnedFd) -> bool {
    rustix::fs::statat(
        dirfd,
        TEST_TMP_OWNERSHIP_MARKER,
        rustix::fs::AtFlags::SYMLINK_NOFOLLOW,
    )
    .map(|meta| {
        matches!(
            rustix::fs::FileType::from_raw_mode(meta.st_mode),
            rustix::fs::FileType::RegularFile
        )
    })
    .unwrap_or(false)
}

/// Whether the directory `fd` names is still the entry `name`
/// under `parent_fd`: the device and inode of the name (read
/// without following a link) must match the handle, so a directory
/// swapped in at the same name between the check and the removal
/// is seen, not removed.
#[cfg(unix)]
// The `as u64` cast in the comparison below is a no-op on Linux
// but required on macOS, where rustix st_dev is i32.
#[allow(clippy::unnecessary_cast)]
fn dir_fd_matches_name_at(
    parent_fd: &rustix::fd::OwnedFd,
    name: &std::ffi::CStr,
    fd: &rustix::fd::OwnedFd,
) -> bool {
    use std::os::unix::fs::MetadataExt;
    let Ok(meta) = rustix::fs::statat(parent_fd, name, rustix::fs::AtFlags::SYMLINK_NOFOLLOW)
    else {
        return false;
    };
    let Ok(clone) = fd.try_clone() else {
        return false;
    };
    let Ok(fmeta) = std::fs::File::from(clone).metadata() else {
        return false;
    };
    // st_dev is the platform dev_t (i32 on macOS); std dev() is u64
    // on every platform, so compare as u64.
    meta.st_dev as u64 == fmeta.dev() && meta.st_ino == fmeta.ino()
}

/// Open a child directory of `dirfd` by name without crossing a
/// mount point: on Linux the open itself refuses a mount point —
/// including a same-filesystem bind mount, which shares the
/// parent's device and so passes the device check — so a mount
/// planted inside a fixture is never descended into. Where the
/// kernel does not offer the check (`openat2` returns `ENOSYS`),
/// the plain open stands, but the child is only kept when its
/// mount identity matches the parent's (see `fd_mount_id`): a
/// same-device bind mount is refused there, and a mount identity
/// that cannot be read refuses the descent too — the device check
/// alone cannot see either case.
#[cfg(unix)]
fn open_child_dir_no_xdev(
    dirfd: &rustix::fd::OwnedFd,
    name: &std::ffi::CStr,
) -> Result<rustix::fd::OwnedFd, rustix::io::Errno> {
    let flags = rustix::fs::OFlags::RDONLY
        | rustix::fs::OFlags::DIRECTORY
        | rustix::fs::OFlags::NOFOLLOW
        | rustix::fs::OFlags::CLOEXEC;
    #[cfg(target_os = "linux")]
    {
        open_child_dir_no_xdev_linux(dirfd, name, flags)
    }
    #[cfg(not(target_os = "linux"))]
    {
        rustix::fs::openat(dirfd, name, flags, rustix::fs::Mode::empty())
    }
}

/// The Linux half of `open_child_dir_no_xdev`: `openat2` with
/// `NO_XDEV` where the kernel offers it, the mount-aware fallback
/// (`open_child_dir_same_mount`) where it does not.
#[cfg(target_os = "linux")]
fn open_child_dir_no_xdev_linux(
    dirfd: &rustix::fd::OwnedFd,
    name: &std::ffi::CStr,
    flags: rustix::fs::OFlags,
) -> Result<rustix::fd::OwnedFd, rustix::io::Errno> {
    #[cfg(test)]
    let force_unavailable = FORCE_OPENAT2_UNAVAILABLE.load(std::sync::atomic::Ordering::SeqCst);
    #[cfg(not(test))]
    let force_unavailable = false;
    if !force_unavailable {
        match rustix::fs::openat2(
            dirfd,
            name,
            flags,
            rustix::fs::Mode::empty(),
            rustix::fs::ResolveFlags::NO_XDEV,
        ) {
            Ok(fd) => return Ok(fd),
            Err(e) if e == rustix::io::Errno::NOSYS => {
                // A kernel too old for openat2: fall through to
                // the mount-aware fallback below.
            }
            Err(e) => return Err(e),
        }
    }
    open_child_dir_same_mount(dirfd, name, flags)
}

/// Open a child directory on a kernel without `openat2` (or with
/// the syscall forced unavailable in a test): open plainly, then
/// prove the child is on the same mount as its parent — a bind
/// mount carries its own mount id, so the device check would pass
/// it. An unreadable mount id refuses the descent: without mount
/// identity there is no proof the child is not a mount.
#[cfg(target_os = "linux")]
fn open_child_dir_same_mount(
    dirfd: &rustix::fd::OwnedFd,
    name: &std::ffi::CStr,
    flags: rustix::fs::OFlags,
) -> Result<rustix::fd::OwnedFd, rustix::io::Errno> {
    let child = rustix::fs::openat(dirfd, name, flags, rustix::fs::Mode::empty())?;
    let same_mount = match (fd_mount_id(dirfd), fd_mount_id(&child)) {
        (Some(parent), Some(child)) => parent == child,
        _ => false,
    };
    if same_mount {
        Ok(child)
    } else {
        Err(rustix::io::Errno::XDEV)
    }
}

/// Forcing the `openat2`-unavailable path in a test: the flag makes
/// the next `open_child_dir_no_xdev` on Linux skip `openat2` and
/// take the mount-aware fallback, so the fallback is pinned without
/// an old kernel. The flag is process global, so only child-process
/// tests ever set it — a test in the suite process would retarget
/// every concurrent sweep in the same binary.
#[cfg(all(test, target_os = "linux"))]
static FORCE_OPENAT2_UNAVAILABLE: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

/// Force the `openat2`-unavailable path (see above). Test-only,
/// and only ever called in a child process.
#[cfg(all(test, target_os = "linux"))]
pub(crate) fn force_openat2_unavailable_for_tests() {
    FORCE_OPENAT2_UNAVAILABLE.store(true, std::sync::atomic::Ordering::SeqCst);
}

/// The mount id of the mount the open file `fd` sits on, read from
/// `/proc/self/fdinfo`: a bind mount carries its own id, so two
/// directories on the same mount compare equal and a bind-mounted
/// child does not. `None` when the id cannot be read — no procfs,
/// or an unreadable entry — so the caller refuses the descent
/// instead of trusting an unverified mount.
#[cfg(target_os = "linux")]
fn fd_mount_id(fd: &rustix::fd::OwnedFd) -> Option<u64> {
    use std::os::unix::io::AsRawFd;
    let fdinfo = std::fs::read_to_string(format!("/proc/self/fdinfo/{}", fd.as_raw_fd())).ok()?;
    fdinfo
        .lines()
        .find_map(|line| line.strip_prefix("mnt_id:")?.trim().parse::<u64>().ok())
}

/// Whether the two directory handles name directories on the same
/// device: the sweep must never descend across a mounted subtree —
/// a mount planted inside a fixture directory would make it delete
/// from another filesystem. Compared through the handles, never by
/// path, so a swap between the check and the descent cannot
/// redirect it. A same-filesystem bind mount shares the device and
/// passes this check, so the open-time mount-point refusal
/// (`open_child_dir_no_xdev`) — or its mount-id fallback where
/// `openat2` is unavailable — is the guard for those; this check
/// is the guard where neither is available.
#[cfg(unix)]
fn dir_fds_share_device(a: &rustix::fd::OwnedFd, b: &rustix::fd::OwnedFd) -> bool {
    use std::os::unix::fs::MetadataExt;
    let Some(a_dev) = a
        .try_clone()
        .ok()
        .map(std::fs::File::from)
        .and_then(|f| f.metadata().ok())
        .map(|m| m.dev())
    else {
        return false;
    };
    let Some(b_dev) = b
        .try_clone()
        .ok()
        .map(std::fs::File::from)
        .and_then(|f| f.metadata().ok())
        .map(|m| m.dev())
    else {
        return false;
    };
    a_dev == b_dev
}

/// Whether the directory `dirfd` names is reapable right now, once
/// the caller has taken its ownership lock: past the recycling
/// grace with a dead pid, past the grace with no pid to probe, or
/// older than any test process can live, pid or no pid. The lock
/// already proves the creator dead, so a live pid here is a
/// recycled one; the pid probe and the grace are the backstop,
/// re-evaluated immediately before removal. A directory whose name
/// carries no pid — every directory the helpers actually create,
/// a tempfile random name or a text prefix — has no owner to probe,
/// so the grace alone bounds it: the lock is the liveness proof
/// there, and waiting for the age backstop would leave a crashed
/// run's fixtures piling up for a week. The caller evaluates this
/// twice — once to decide, once immediately before removal — so a
/// pid recycled, or a live owner writing, between the two is seen,
/// not swept.
#[cfg(unix)]
fn entry_is_reapable(
    dirfd: &rustix::fd::OwnedFd,
    pid: Option<u32>,
    our_pid: u32,
    now: SystemTime,
    reap_grace: std::time::Duration,
    pid_dir_max_age: std::time::Duration,
) -> bool {
    // The caller holds the ownership lock, which proves the named
    // owner dead: a name-head pid matching this process is a
    // recycled pid (successive isolated CI runs share the pid and
    // the target dir), not a live owner — a live owner holds the
    // lock and never reaches this check. So a matching pid counts
    // as dead for the probe, and the grace still bounds the reap.
    let pid_dead = match pid {
        Some(p) if p == our_pid => true,
        Some(p) => !pid_is_alive(p),
        None => false,
    };
    let Ok(clone) = dirfd.try_clone() else {
        return false;
    };
    let Ok(modified) = std::fs::File::from(clone)
        .metadata()
        .and_then(|meta| meta.modified())
    else {
        return false;
    };
    let Ok(age) = now.duration_since(modified) else {
        return false;
    };
    match pid {
        Some(_) => (pid_dead && age > reap_grace) || age > pid_dir_max_age,
        None => age > reap_grace,
    }
}

/// Remove one entry inside the directory `dirfd` names, through
/// the handle, and report whether it is gone: a directory is
/// opened without following a link, emptied first, proven still
/// the entry just emptied, and only then unlinked; a non-directory
/// entry is re-statted by name and proven still the entry just
/// statted before it is unlinked — opening it to verify would
/// refuse symlinks, sockets, and unreadable files and leave the
/// directory unreapable. A failure anywhere leaves the entry in
/// place and reports false, so the caller keeps the marker and the
/// lock for a later sweep to retry.
#[cfg(unix)]
fn remove_tree_entry_at(dirfd: &rustix::fd::OwnedFd, name: &std::ffi::CString) -> bool {
    let Ok(meta) = rustix::fs::statat(
        dirfd,
        name.as_c_str(),
        rustix::fs::AtFlags::SYMLINK_NOFOLLOW,
    ) else {
        return false;
    };
    if matches!(
        rustix::fs::FileType::from_raw_mode(meta.st_mode),
        rustix::fs::FileType::Directory
    ) {
        let Ok(child) = open_child_dir_no_xdev(dirfd, name.as_c_str()) else {
            return false;
        };
        // Verify the identity before emptying, as well as after: a
        // directory swapped in at the name between the open and the
        // emptying must not have its contents removed before the
        // post-check sees it.
        if !dir_fd_matches_name_at(dirfd, name.as_c_str(), &child) {
            return false;
        }
        // Never descend across a mounted subtree: a mount planted
        // inside a fixture directory would make the sweep delete
        // from another filesystem. A child on another device is left
        // in place, so the caller keeps the marker and the lock for
        // a later sweep to retry.
        if !dir_fds_share_device(dirfd, &child) {
            return false;
        }
        // A marked child is a fixture directory in its own right,
        // not ordinary content: the name check above passes for a
        // directory swapped in at the name, so its lock must prove
        // its owner gone before its contents are touched. A lock
        // held by a live owner — including this process, which may
        // hold a nested fixture of its own — refuses the removal,
        // and a marked child with no lock file is never emptied
        // either. The acquired lock is held across the emptying, so
        // no creator can take it and mark the child live meanwhile.
        // An unmarked child is ordinary content of a directory
        // already proven dead or owned, so it needs no such proof.
        let _nested_lock = if marker_is_regular_file_at(&child) {
            match acquire_test_tmp_ownership_lock_at(&child) {
                TestTmpLock::Acquired(file) => Some(file),
                TestTmpLock::Held | TestTmpLock::Absent => return false,
            }
        } else {
            None
        };
        if !remove_tree_contents_at(&child) {
            return false;
        }
        if !dir_fd_matches_name_at(dirfd, name.as_c_str(), &child) {
            return false;
        }
        rustix::fs::unlinkat(dirfd, name.as_c_str(), rustix::fs::AtFlags::REMOVEDIR).is_ok()
    } else {
        // Verify the entry is still the one statted, immediately
        // before unlinking, by re-statting by name: a symlink, a
        // socket, a device, or a file whose permissions deny opening
        // cannot be opened to verify (NOFOLLOW fails ELOOP on a link,
        // ENXIO on a socket), so opening would refuse the removal and
        // leave the directory unreapable — and opening a FIFO for
        // reading would hang until a writer appears. The unlink only
        // ever removes the name, never follows it, so the re-stat is
        // the whole proof.
        let Ok(now) = rustix::fs::statat(
            dirfd,
            name.as_c_str(),
            rustix::fs::AtFlags::SYMLINK_NOFOLLOW,
        ) else {
            return false;
        };
        if now.st_dev != meta.st_dev || now.st_ino != meta.st_ino {
            return false;
        }
        rustix::fs::unlinkat(dirfd, name.as_c_str(), rustix::fs::AtFlags::empty()).is_ok()
    }
}

/// Remove every entry inside the directory `dirfd` names, through
/// the handle, and report whether the directory is now empty:
/// subdirectories are opened without following links and emptied
/// first, files and links are unlinked by name from their parent
/// handle, and every removal is identity-checked (see
/// `remove_tree_entry_at`). The caller only ever passes a real
/// directory it positively identified as ours, so this never
/// follows a link. The marker and the lock go last: a failed
/// removal must leave them in place, so a later sweep sees a
/// marked, locked directory and can retry instead of an unmarked
/// one it will never touch again.
#[cfg(unix)]
fn remove_tree_contents_at(dirfd: &rustix::fd::OwnedFd) -> bool {
    // Re-list before the marker and the lock go: an entry added
    // concurrently after a listing would otherwise leave a
    // non-empty directory whose marker and lock are already gone,
    // so the caller can never retry it. The loop re-lists until a
    // pass finds nothing but the marker and the lock; the ownership
    // model excludes a live writer, so the loop terminates, and the
    // pass cap fails closed if it ever does not.
    for _ in 0..16 {
        let Ok(mut dir) = rustix::fs::Dir::read_from(dirfd) else {
            return false;
        };
        // Collect the names first: entries are removed as they are
        // processed, and removing during a directory read can skip
        // entries the cursor has not reached yet.
        let mut names: Vec<std::ffi::CString> = Vec::new();
        while let Some(entry) = dir.read() {
            let Ok(entry) = entry else {
                continue;
            };
            let name = entry.file_name();
            if name.to_bytes() == b"." || name.to_bytes() == b".." {
                continue;
            }
            names.push(name.to_owned());
        }
        drop(dir);
        let mut deferred = Vec::new();
        let mut found = false;
        for name in &names {
            if name.to_bytes() == TEST_TMP_OWNERSHIP_MARKER.as_bytes()
                || name.to_bytes() == TEST_TMP_OWNERSHIP_LOCK.as_bytes()
            {
                deferred.push(name);
                continue;
            }
            found = true;
            if !remove_tree_entry_at(dirfd, name) {
                return false;
            }
        }
        if !found {
            // A fresh listing proved nothing but the marker and the
            // lock remain, so removing them cannot strand a
            // non-empty directory.
            for name in deferred {
                if !remove_tree_entry_at(dirfd, name) {
                    return false;
                }
            }
            return true;
        }
    }
    false
}

/// The sweep with an explicit clock and thresholds, so tests can pin
/// the rules without waiting out the grace or aging entries.
/// Non-Unix: directory handles are unavailable, so the listing and
/// the removal would re-resolve paths — an ancestor replaced
/// mid-sweep could redirect either. Destructive cleanup is skipped
/// where confinement is unavailable: stale directories are left
/// for the operator or a Unix run to reap.
#[cfg(not(unix))]
fn sweep_stale_test_tmp_at(
    _root: &Path,
    _now: SystemTime,
    _reap_grace: std::time::Duration,
    _pid_dir_max_age: std::time::Duration,
) {
}

/// Whether a pid names a live process. Unix only: the existence
/// probe (`kill(pid, 0)` via rustix), where "no such process" is
/// dead and anything else — including "no permission" — is alive.
/// On any unexpected error, assume alive: the sweep then only
/// reaps a subdir by pid when the pid is gone. The 7-day age rule
/// can still reap one whose pid answers (a recycled pid).
#[cfg(all(unix, feature = "test-support"))]
fn pid_is_alive(pid: u32) -> bool {
    let Ok(pid) = i32::try_from(pid) else {
        return true;
    };
    let Some(pid) = rustix::process::Pid::from_raw(pid) else {
        return true;
    };
    // `std` maps ESRCH to `Uncategorized`, not `NotFound`, so compare
    // the raw errno: "no such process" is dead, anything else is alive.
    match rustix::process::test_kill_process(pid) {
        Ok(()) => true,
        Err(e) => std::io::Error::from(e).raw_os_error() != Some(libc::ESRCH),
    }
}

/// Without test-support (a packaged unit-test build, where the
/// path-only self dev-dependency was stripped) rustix/process
/// is unavailable: assume alive, so the sweep never reaps a
/// pid directory on a probe it could not run. The age rule
/// still reaps.
#[cfg(all(unix, not(feature = "test-support")))]
fn pid_is_alive(_pid: u32) -> bool {
    true
}

/// The cargo target dir for this checkout: `CARGO_TARGET_DIR` when
/// cargo builds elsewhere, else `target/` under the crate root. A
/// relative value is resolved against the crate root. The value is
/// returned as given — never canonicalized — so a symlinked
/// component survives to trust validation: `resolve_test_tmp_root`
/// refuses a symlinked root and falls back instead of sweeping
/// another tree. Canonicalizing here once erased the link and let
/// the sweep list a shared build directory.
fn cargo_target_dir() -> std::path::PathBuf {
    cargo_target_dir_from(std::env::var_os("CARGO_TARGET_DIR"))
}

fn cargo_target_dir_from(value: Option<std::ffi::OsString>) -> std::path::PathBuf {
    let manifest = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    match value.filter(|v| !v.is_empty()) {
        Some(v) => {
            let path = std::path::PathBuf::from(v);
            if path.is_absolute() {
                path
            } else {
                manifest.join(path)
            }
        }
        None => manifest.join("target"),
    }
}

/// Whether new files can be created under `dir`: creating the dir
/// is not the test — `create_dir_all` succeeds for a directory
/// that already exists even when nothing new can be created in it
/// (a pre-existing read-only dir) — so probe with a fresh file,
/// removed right after, before trusting the dir. Permission-dependent
/// tests reuse this probe to tell a real denial from root ignoring the bits.
pub(crate) fn dir_is_writable(dir: &Path) -> bool {
    if std::fs::create_dir_all(dir).is_err() {
        return false;
    }
    let probe = dir.join(format!(
        ".writability-probe-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    ));
    match std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&probe)
    {
        Ok(file) => {
            drop(file);
            let _ = std::fs::remove_file(&probe);
            true
        }
        Err(_) => false,
    }
}

/// Whether `path` can be opened for reading: a probe, not a
/// permission-bit read — root ignores the bits, so a chmod 0000
/// file can still open. Permission-dependent tests reuse this
/// probe to tell a real denial from root ignoring the bits.
#[cfg(test)]
pub(crate) fn file_is_readable(path: &Path) -> bool {
    std::fs::File::open(path).is_ok()
}

/// Run one test in a child process (the test binary itself) and
/// return its output: the child runs exactly one test (`--exact`,
/// qualified name) with output uncaptured, so a log line reaches
/// its stderr. The run-count assertion guards against a vacuous
/// run — a filter matching nothing still exits 0, so a
/// stderr-absence assertion would pass without ever running the
/// test.
#[cfg(test)]
pub(crate) fn run_child_test(test: &str) -> std::process::Output {
    run_child_test_with_env(test, &[])
}

/// Run one test in a child process (the test binary itself) with the
/// given environment variables set in the child, and return its
/// output: the child must run exactly one test, so a filter matching
/// nothing fails instead of passing vacuously. A child that needs
/// its own working directory sets it itself — the parent's
/// working directory is never changed.
#[cfg(test)]
pub(crate) fn run_child_test_with_env(
    test: &str,
    envs: &[(&str, &std::path::Path)],
) -> std::process::Output {
    let exe = std::env::current_exe().expect("test binary path");
    let mut cmd = std::process::Command::new(exe);
    cmd.arg("--exact").arg(test).arg("--nocapture");
    for (key, value) in envs {
        cmd.env(key, value);
    }
    let out = cmd
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .output()
        .expect("spawn test subprocess");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        out.status.success(),
        "child test {test} failed\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
    assert!(
        stdout.contains("1 passed"),
        "child ran no test ({test})\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
    out
}

/// A self-cleaning temp dir for tests, rooted at `test_tmp_root()`:
/// the `tempfile::TempDir` family defaults to the system temp dir, so
/// tests use this instead of `TempDir::new()` / `tempfile::tempdir()`.
/// The dir is removed on drop; anything surviving a kill lives under
/// target/test-tmp with the worktree, in the killed process's dir,
/// until the next run's sweep reaps it. The dir is marked at creation
/// and its ownership lock is held for the run — lock first, then
/// marker — so the sweep can prove a surviving dir's owner is gone
/// before reaping it.
///
/// The drop removes only the directory this process marked: a
/// directory swapped in at the path keeps its contents instead of
/// being deleted wholesale by a path-based remove. The handle keeps
/// the lock registration it acquired at creation, so a directory
/// removed and recreated at the path, then marked again, is a
/// different registration and survives the old handle's drop.
#[derive(Debug)]
pub struct TestTempDir {
    inner: Option<tempfile::TempDir>,
    /// The ownership-lock registration this handle acquired at
    /// creation: cleanup and lock release are bound to this
    /// identity, not to whatever entry the path names now.
    lock: HeldTestTmpLock,
}

impl TestTempDir {
    /// The directory's path.
    pub fn path(&self) -> &Path {
        self.inner
            .as_ref()
            .expect("test temp dir used after its drop")
            .path()
    }
}

impl AsRef<Path> for TestTempDir {
    fn as_ref(&self) -> &Path {
        self.path()
    }
}

impl Drop for TestTempDir {
    fn drop(&mut self) {
        let Some(inner) = self.inner.take() else {
            return;
        };
        let path = inner.path().to_path_buf();
        if !test_tmp_dir_still_owned(&path, &self.lock) {
            // Not ours anymore — swapped away, or never marked:
            // leave whatever is at the path in place. Release
            // this registration all the same: the lock file may
            // still be linked, so the registry would otherwise
            // hold this handle's descriptor and flock for the
            // process lifetime. The release is bound to this
            // registration's Arc, so a re-marked replacement's
            // lock survives it.
            release_test_tmp_lock(&path, &self.lock);
            std::mem::forget(inner);
            return;
        }
        match remove_test_tempdir(&path, &self.lock) {
            Some(true) => {
                // Removed through the verified handle; the held
                // lock is released now that the directory is gone.
                // Forget the handle instead of dropping it: the
                // `TempDir` is disarmed, but dropping it would still
                // be a path-based removal — a directory recreated at
                // the path since the verified unlink would be
                // deleted. Only the verified removal owns deletion.
                release_test_tmp_lock(&path, &self.lock);
                std::mem::forget(inner);
            }
            Some(false) => {
                // Refused — identity, lock, or device check failed
                // after the first check: leave the directory for a
                // later sweep instead of removing by path. Release
                // this registration's lock all the same: the
                // directory is orphaned once its handle is gone,
                // and holding the registration forever would leak
                // one descriptor per refused tempdir. The release
                // is bound to this registration's Arc, so a
                // replacement's lock survives it.
                release_test_tmp_lock(&path, &self.lock);
                std::mem::forget(inner);
            }
            None => {
                // Handle-anchored removal is unavailable (the
                // shared fallback root, or a platform without
                // handles): the identity check above proved this
                // was our directory at check time only, and a
                // path-based removal could delete a directory
                // swapped in since. Leave the directory in place
                // instead — the sweep never sweeps the fallback
                // root, so the operator removes it. Release this
                // registration's lock all the same: the directory
                // is orphaned once its handle is gone, and holding
                // the registration forever would leak one
                // descriptor per tempdir where cleanup is disabled
                // — on non-Unix every drop takes this arm.
                release_test_tmp_lock(&path, &self.lock);
                std::mem::forget(inner);
            }
        }
    }
}

/// Whether the directory at `path` is still the one this handle
/// marked: the registry entry for the path must be this same
/// registration — a directory removed and recreated at the path is
/// re-marked under a new identity, and the old handle must not
/// trust the new entry — the lock file at the path must be a
/// regular file, and it must be the held lock's file. A directory
/// swapped in at the name carries another fixture's lock and fails
/// the check. Non-Unix: no inode to compare, so the registration
/// identity is the whole proof, as elsewhere.
fn test_tmp_dir_still_owned(path: &Path, lock: &HeldTestTmpLock) -> bool {
    let Some(held) = held_test_tmp_lock_file(path) else {
        return false;
    };
    if !std::sync::Arc::ptr_eq(&held, lock) {
        return false;
    }
    let lock_is_file = std::fs::symlink_metadata(path.join(TEST_TMP_OWNERSHIP_LOCK))
        .map(|m| m.is_file())
        .unwrap_or(false);
    lock_is_file && retained_lock_is_current(path, lock)
}

/// Remove the test temp dir at `path` through the verified root
/// handle, and report whether it is gone: the entry is opened
/// without following a link, proven through the opened handle to
/// be the directory the registration `lock` holds the ownership
/// lock for, emptied through that same handle, proven still that
/// directory afterwards, and only then unlinked — never descending
/// across a mount. A directory swapped in at the name after the
/// drop's ownership check carries another fixture's lock and fails
/// the handle check, so its contents are never touched: the
/// name-versus-handle check alone cannot see the swap, because
/// both then refer to the replacement. Returns `None` where
/// handle-anchored removal is unavailable (a platform without
/// handles, or the shared fallback root, which is never verified):
/// the caller leaves the directory in place. Returns `Some(false)`
/// when the removal was refused — including when the registry
/// entry for the path is no longer this registration: the caller
/// must not fall back to a path-based removal then.
#[cfg(unix)]
fn remove_test_tempdir(path: &Path, lock: &HeldTestTmpLock) -> Option<bool> {
    use std::os::unix::ffi::OsStrExt;
    let root = test_tmp_root();
    if path.parent() != Some(root.as_path()) {
        return None;
    }
    let name = path.file_name()?;
    let Ok(name) = std::ffi::CString::new(name.as_bytes()) else {
        return None;
    };
    // The registry entry for the path must still be this same
    // registration: another thread re-marking the path between the
    // drop's ownership check and this removal must not let the old
    // handle empty the new fixture.
    let Some(held) = held_test_tmp_lock_file(path) else {
        return Some(false);
    };
    if !std::sync::Arc::ptr_eq(&held, lock) {
        return Some(false);
    }
    let rootfd = open_verified_dir(&root)?;
    let Ok(child) = open_child_dir_no_xdev(&rootfd, name.as_c_str()) else {
        return Some(false);
    };
    // Prove the opened directory is ours, through the handle —
    // never by path: the marker and the lock reached through the
    // handle must be the ones this process holds, and the handle
    // must still be the entry at the name.
    if !dir_fd_matches_name_at(&rootfd, name.as_c_str(), &child)
        || !marker_is_regular_file_at(&child)
        || !lock_file_at_matches_held(&child, lock)
        || !dir_fds_share_device(&rootfd, &child)
    {
        return Some(false);
    }
    if !remove_tree_contents_at(&child) {
        return Some(false);
    }
    // Re-prove it after the emptying, through the same handle: a
    // swap during the emptying must not let the unlink take a
    // directory that is no longer ours. Identity only here — the
    // lock file is gone by now, removed with the rest of the
    // contents, so there is no lock left to match; the lock check
    // before the emptying is the ownership proof, and this check
    // gates only the unlink.
    if !dir_fd_matches_name_at(&rootfd, name.as_c_str(), &child) {
        return Some(false);
    }
    Some(rustix::fs::unlinkat(&rootfd, name.as_c_str(), rustix::fs::AtFlags::REMOVEDIR).is_ok())
}

/// Remove the test temp dir at `path`: handle-anchored removal is
/// unavailable without directory handles, so the caller leaves the
/// directory in place.
#[cfg(not(unix))]
fn remove_test_tempdir(_path: &Path, _lock: &HeldTestTmpLock) -> Option<bool> {
    None
}

pub fn test_tempdir() -> std::io::Result<TestTempDir> {
    let mut dir = tempfile::TempDir::new_in(test_tmp_root())?;
    // Disarm the `TempDir` before marking: on a marking failure the
    // handle is dropped while still armed, and its `Drop` removes
    // the directory by path — a directory swapped in for a live
    // fixture would be deleted wholesale. With cleanup disabled,
    // dropping the handle removes nothing, and only the verified
    // removal in `TestTempDir::drop` ever deletes the directory.
    dir.disable_cleanup(true);
    let lock = mark_test_tmp_dir_owned_locked(dir.path())?;
    Ok(TestTempDir {
        inner: Some(dir),
        lock,
    })
}

/// Create a fresh, exclusively-created fixture directory under the
/// test-temp root and mark it owned: the name is unique per call and
/// the creation is exclusive (`create_dir`, not `create_dir_all`), so
/// a leftover from a previous run can never be adopted and marked
/// for recursive deletion. A failed marking leaves the fresh dir in
/// place — removing it by path could strip a live fixture swapped
/// in at the name — so a half-marked dir is never handed out, and
/// a later sweep reaps it once its lock is acquirable and the age
/// rules are met, when its marker is a regular file.
pub fn test_tmp_fixture_dir(prefix: &str) -> std::io::Result<std::path::PathBuf> {
    static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    for _ in 0..100 {
        let n = COUNTER.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = test_tmp_root().join(format!("{prefix}-{}-{n}-{nanos}", std::process::id()));
        match std::fs::create_dir(&dir) {
            Ok(()) => match test_tmp_mark_owned(&dir) {
                Ok(()) => return Ok(dir),
                // Do not remove anything by path on a marking
                // failure: the directory may have been swapped
                // for a live fixture between the create and the
                // mark, and removing the marker, the lock or the
                // directory by path would strip that fixture's
                // ownership files out from under its owner.
                // Leave the directory alone — a later sweep reaps
                // it once its lock is acquirable and the age rules
                // are met, when its marker is a regular file, and
                // a live fixture's held lock vetoes the reap.
                Err(e) => return Err(e),
            },
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }
    Err(std::io::Error::new(
        std::io::ErrorKind::AlreadyExists,
        "could not create a fresh test fixture directory",
    ))
}

/// Names of the entries in a test temp dir besides the harness-owned
/// marker and lock files: what the operation under test left behind.
/// Tests asserting an operation wrote nothing use this instead of
/// listing the dir raw — every `test_tempdir()` carries the marker
/// and the lock, so a bare listing is never empty.
#[cfg(test)]
pub(crate) fn test_tempdir_unowned_entry_names(dir: &Path) -> std::io::Result<Vec<String>> {
    let mut names = Vec::new();
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        let name = entry.file_name().to_string_lossy().into_owned();
        if name != TEST_TMP_OWNERSHIP_MARKER && name != TEST_TMP_OWNERSHIP_LOCK {
            names.push(name);
        }
    }
    Ok(names)
}

/// A workdir whose socket address fits `sockaddr_un` on macOS
/// (104 bytes including the NUL), removed on drop: directly under
/// `/tmp` with a short unique name. The worktree `test-tmp` root
/// plus the usual fixture name already exceeds the limit there,
/// so a worker-log listener in it can never bind. Only for tests
/// that bind a listener.
pub struct ShortWorkdir {
    path: std::path::PathBuf,
}

impl ShortWorkdir {
    pub fn new(tag: &str) -> Self {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let n = COUNTER.fetch_add(1, Ordering::SeqCst);
        let path =
            std::path::Path::new("/tmp").join(format!("fc-{tag}-{}-{n}", std::process::id()));
        // A stale directory from a dead run with a reused pid still
        // holds its socket file, and binding over it fails — clear
        // it first; a live run never shares this pid.
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).unwrap();
        Self { path }
    }

    pub fn path(&self) -> &std::path::Path {
        &self.path
    }
}

impl Drop for ShortWorkdir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

/// A queue store in `dir`, for tests.
pub fn tmp_queue(dir: &Path) -> Queue {
    let path = dir.join("queue.json");
    Queue::open(path.to_str().unwrap()).unwrap()
}

/// A unique temp path for one store file, for tests: the process id,
/// the thread id, and a counter keep parallel tests apart.
pub fn tmp_path(suffix: &str) -> String {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let n = COUNTER.fetch_add(1, Ordering::SeqCst);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    format!(
        "{}/freshcrab-test-review-{}-{:?}-{}-{n}-{nanos}.json",
        test_tmp_root().display(),
        std::process::id(),
        std::thread::current().id(),
        suffix
    )
}

/// One recorded `resolve_changelog_target_server` call:
/// (own, package, devel).
pub type ChangelogTargetCall = (String, String, Option<(String, String)>);

/// Canned build dependency graphs by (project, repository,
/// arch, package) for the fake gateway.
pub type BuildDependenciesByKey = BTreeMap<
    (String, String, String, Option<String>),
    Result<Vec<geectl::obs::PackageDeps>, GeectlError>,
>;

/// The `rdeps` gate call key: (target projects, submitted,
/// dropped names).
pub type RdepsCall = (Vec<String>, String, Vec<Vec<String>>);

/// Canned `rdeps` gate outcomes by call key.
pub type RdepsByKey = BTreeMap<RdepsCall, Result<crate::gates::CheckOutcome, GeectlError>>;

/// The expanded srcmd5 the fake gateway reports by default:
/// the checked revision test filings pin.
pub const TEST_SOURCE_SRCMD5: &str = "0123456789abcdef0123456789abcdef";
/// The head commit the fake gateway reports by default.
pub const TEST_GITEA_HEAD_SHA: &str = "0123456789abcdef0123456789abcdef01234567";

/// One recorded `candidate_binaries` call: (project, package,
/// context, specified repository).
pub type CandidateBinariesCall = (
    String,
    String,
    crate::scope::ValidationContext,
    Option<String>,
);

/// A fake gateway for tests: canned results per operation, returned
/// on every call. The filed-submit result carries the request id and
/// the superseded ids (`FiledRequest` is not `Clone`, so the fake
/// stores the parts and builds it fresh per call). Tests set the
/// fields they need; unset operations return the empty default
/// (no devel project, no devel version, no open SR, no maintained
/// instances, nothing filed).
/// Canned binary ABI surfaces by (project, package,
/// repository): the credited repository is part of the
/// evidence identity, so a test pins each repository's
/// surface separately.
pub type BinaryAbiByKey =
    BTreeMap<(String, String, String), Result<Option<Vec<crate::gates::BinaryAbi>>, GeectlError>>;

/// Canned exported-symbol surfaces by (project, package,
/// repository) for the abi-symbols warning leg, keyed like
/// [`BinaryAbiByKey`].
pub type BinarySymbolsByKey =
    BTreeMap<(String, String, String), Result<crate::abi_symbols::SymbolSurface, GeectlError>>;

/// One recorded `binary_symbols` call: (project, package,
/// repository, (arch, filename) binaries named).
pub type BinarySymbolsCall = (String, String, String, Vec<(String, String)>);

pub struct FakeObsGateway {
    pub devel_project: Result<Option<(String, String)>, GeectlError>,
    /// Devel project by Factory package, checked before
    /// `devel_project`: tests that need the devel name to follow
    /// the queried package pin it here instead of the single
    /// canned answer.
    pub devel_project_by_key: BTreeMap<String, (String, String)>,
    pub devel_project_calls: std::cell::RefCell<Vec<String>>,
    /// Staged `devel_project` answers, consumed in call order
    /// before the canned answer: a test that needs the mapping to
    /// change mid-check stages the pre-change answers first and
    /// the changed mapping last.
    pub devel_project_staged:
        std::cell::RefCell<std::collections::VecDeque<Option<(String, String)>>>,
    /// Build-results matrices by (project, package) for the
    /// pre-filing parity leg. Default: one green Factory cell
    /// for every pair, so an unpinned devel filing passes
    /// parity (NoAnswer never files), while an unpinned
    /// maintenance filing still defers undetermined: the
    /// default cell is no specified-repository evidence, and
    /// maintenance never files without the 1:1 evidence. A
    /// test that needs a regression, parity, NoAnswer or
    /// undetermined leg pins the candidate and baseline
    /// matrices here.
    pub build_results_by_key:
        BTreeMap<(String, String), Result<geectl::obs::BuildResults, GeectlError>>,
    /// (project, package) pairs `build_results` was called
    /// for, in call order.
    pub build_results_calls: std::cell::RefCell<Vec<(String, String)>>,
    /// Canned build dependency graphs by (project, repository,
    /// arch, package) for the build-cycle gate leg. Default: a
    /// one-package acyclic table for a whole-graph read, and
    /// the named package with no dependencies for a candidate
    /// read, so an unpinned filing passes the leg; a test that
    /// judges a cycle or an unread graph pins both reads here.
    pub build_dependencies_by_key: BuildDependenciesByKey,
    /// Canned `rdeps` gate outcomes by (target projects,
    /// submitted, per-project dropped names). Default: Pass, so an
    /// unpinned filing passes the leg; a test that judges a
    /// dropped name with dependents, an unread cell or an
    /// auth rejection pins the answer here.
    pub rdeps_by_key: RdepsByKey,
    /// (target projects, submitted, per-project dropped
    /// names) triples
    /// `dropped_name_rdeps` was called with, in call order
    /// (test pin: no dropped name, no query).
    pub rdeps_calls: std::cell::RefCell<Vec<RdepsCall>>,
    /// Binary ABI surfaces by (project, package, repository)
    /// for the soname-abi gate leg. Default: one binary
    /// carrying no sonames per requested arch (x86_64 when
    /// the read names no arches, the previous side), so an
    /// unpinned filing passes the leg on whatever arches
    /// its credited repositories settled; a test judging a
    /// soname break — or absent/unread evidence — pins the
    /// candidate and previous surfaces here, and a pinned
    /// surface always wins over the default.
    pub binary_abi_by_key: BinaryAbiByKey,
    /// (project, package, repository) triples `binary_abi`
    /// was called for, in call order: pins which repositories
    /// and previous projects the leg actually read.
    pub binary_abi_calls: std::cell::RefCell<Vec<(String, String, String)>>,
    /// The arch restriction of each `binary_abi` call, in
    /// call order: `Some` settled cells on the candidate
    /// side, `None` every repository arch on the previous
    /// side.
    pub binary_abi_arch_calls: std::cell::RefCell<Vec<Option<Vec<String>>>>,
    /// Exported-symbol surfaces by (project, package,
    /// repository) for the abi-symbols warning leg.
    /// Default: derived from the binaries the read names —
    /// one empty symbol set per canonical judged soname —
    /// so an unpinned filing passes the leg (both sides
    /// retain the same empty sets) and only a test judging
    /// a symbol removal or unjudgeable evidence pins the
    /// candidate and previous surfaces here.
    pub binary_symbols_by_key: BinarySymbolsByKey,
    /// `binary_symbols` calls in call order, with the
    /// binaries each named: pins that downloads happen only
    /// for retained sonames on common arches, deduped.
    pub binary_symbols_calls: std::cell::RefCell<Vec<BinarySymbolsCall>>,
    /// The canned candidate-binaries answer for the
    /// duplicated-binaries leg. Default: one complete binary;
    /// a test that judges a duplicate or an incomplete set pins
    /// both fields.
    pub candidate_binaries: Result<crate::duplicated_binaries::CandidateBinaries, GeectlError>,
    /// The canned candidate-RPMs answer for the daemon
    /// rpmcrab leg. `None` (default) stages one complete
    /// binary+source pair under the call's dest dir, so an
    /// unpinned filing passes the leg beside the clean
    /// rpmcrab double; a test judging an incomplete set or
    /// a failed download pins `Some(..)` here.
    pub candidate_rpms: Option<Result<crate::gates::CandidateRpms, GeectlError>>,
    /// (project, package, context, specified repository)
    /// tuples `candidate_rpms` was called with, in call
    /// order.
    pub candidate_rpms_calls: std::cell::RefCell<Vec<CandidateBinariesCall>>,
    /// The canned published-binary rows, returned for every
    /// searched name. Default: no rows and completeness
    /// unproven (`false`), so the leg reads Unknown by
    /// default and a green gate in a test is always an
    /// explicit complete fixture (`complete_gate_listings`
    /// or a pinned `true`).
    pub published_binary_rows:
        Result<(Vec<crate::duplicated_binaries::PublishedBinaryRow>, bool), GeectlError>,
    /// (project, repository, binary) triples
    /// `published_binary_sources` was called with, in call
    /// order.
    pub published_binary_calls: std::cell::RefCell<Vec<(String, String, String)>>,
    /// (project, package, context, specified repository) tuples
    /// `candidate_binaries` was called with, in call order.
    pub candidate_binaries_calls: std::cell::RefCell<Vec<CandidateBinariesCall>>,
    /// Pinned merged-repo installcheck snapshot. `None`
    /// (default) reads as no judged cell, so the
    /// installcheck leg reads Unknown until a test
    /// explicitly opts into the clean judged cell
    /// (`merged_repo_clean_default` via
    /// `complete_gate_listings`) or pins `Some(..)` here.
    pub merged_repo_cells: Option<Result<Vec<crate::installcheck::RepoCell>, GeectlError>>,
    /// Opt-in clean merged-repo cells for an unpinned
    /// `merged_repo_cells`: one clean judged cell per
    /// requested mapping, carrying the queried package
    /// as candidate over its previous target binary, in
    /// the mapping's candidate repository/arch landing
    /// in its target project/repository. Default false;
    /// set only through `complete_gate_listings`.
    pub merged_repo_clean_default: bool,
    /// The canned candidate-only cells, when pinned. Unpinned,
    /// the candidate read derives from the merged answer with
    /// the target stripped, like the production leaf.
    pub candidate_repo_cells: Option<Result<Vec<crate::installcheck::RepoCell>, GeectlError>>,
    pub candidate_repo_cells_calls: std::cell::Cell<usize>,
    pub merged_repo_cells_calls: std::cell::Cell<usize>,
    /// The mappings each `candidate_repo_cells` call was
    /// asked for, in call order.
    pub candidate_repo_cells_mappings:
        std::cell::RefCell<Vec<Vec<crate::installcheck::RepoCellMapping>>>,
    /// The mappings each `merged_repo_cells` call was
    /// asked for, in call order.
    pub merged_repo_cells_mappings:
        std::cell::RefCell<Vec<Vec<crate::installcheck::RepoCellMapping>>>,
    /// Repositories by project for `list_repositories` /
    /// `add_repository`: the maintenance candidate-repository
    /// route reads and mutates this map, so a test pins the
    /// release project's `standard` and the candidate's
    /// specified repository here. Default: no repositories
    /// anywhere — a candidate with none fails the route's
    /// verification closed, like production.
    pub repositories_by_project:
        std::cell::RefCell<BTreeMap<String, Result<Vec<geectl::obs::Repository>, GeectlError>>>,
    /// (project, repository) pairs `add_repository` was called
    /// with, in call order.
    pub add_repository_calls: std::cell::RefCell<Vec<(String, geectl::obs::Repository)>>,
    pub devel_version: Result<Option<String>, GeectlError>,
    /// The canned resolve_changelog_target_server answer: the
    /// server-side changelog target, or the canned error. The
    /// default is Ok(None) - no resolvable target - so a test
    /// that needs a target pins it here.
    pub resolve_changelog_target_server: Result<Option<(String, String)>, GeectlError>,
    /// (own, package, devel) triples resolve_changelog_target_server
    /// was called with, in call order (test pin: the worker must
    /// resolve the target through the gateway with the plan's
    /// step-1 pair, never re-read it or pass the plan target).
    pub resolve_changelog_target_server_calls: std::cell::RefCell<Vec<ChangelogTargetCall>>,
    pub has_open_sr: Result<bool, GeectlError>,
    /// The canned branch_subproject_packages answer: the packages
    /// the candidate subproject holds, or None when it does not
    /// exist. Default Ok(None) — a fresh subproject — so tests
    /// that never touch the collision path resolve the plain name.
    pub branch_subproject_packages: Result<Option<Vec<String>>, GeectlError>,
    /// Packages by candidate subproject, checked before the canned
    /// answer: tests that need distinct answers for the plain name
    /// and its fallback pin them here instead of the single canned
    /// value. A project missing from the map falls through to the
    /// canned answer.
    pub branch_subproject_packages_by_key: BTreeMap<String, Option<Vec<String>>>,
    pub owners: Result<Vec<Owner>, GeectlError>,
    pub group_members: Result<Vec<String>, GeectlError>,
    /// How many times `group_members` was read (lookup-count
    /// pins: a proven-missing group is queried once).
    pub group_members_calls: std::cell::Cell<usize>,
    /// How many times `person` was read (the acting login
    /// needs no read).
    pub person_calls: std::cell::Cell<usize>,
    /// Person reads by login for the ownership leg; a login
    /// missing from the map reads `NotFound`, like a person who
    /// does not exist.
    pub persons: BTreeMap<String, Result<geectl::obs::Person, GeectlError>>,
    pub reviewer_role: Result<ReviewerRole, GeectlError>,
    pub package_scmsync: Result<Option<String>, GeectlError>,
    pub maintainership: Result<Maintainership, GeectlError>,
    pub workflow_reviewers: Result<Vec<String>, GeectlError>,
    pub show_request: Result<Request, GeectlError>,
    /// Requests by id, checked before the canned `show_request`
    /// answer: tests that need distinct requests per id (an exact
    /// open SR next to a foreign one) pin them here instead of
    /// the single canned value. An id missing from the map falls
    /// through to the canned answer.
    pub show_request_by_id: BTreeMap<String, Result<Request, GeectlError>>,
    pub open_requests_for_package: Result<Vec<String>, GeectlError>,
    /// (project, package) pairs `open_requests_for_package` was
    /// called for, in call order.
    pub open_requests_calls: std::cell::RefCell<Vec<(String, String)>>,
    pub search_requests: Result<Vec<Request>, GeectlError>,
    pub factory_packages_for_devel: Result<Vec<String>, GeectlError>,
    pub factory_packages_for_devel_calls: std::cell::Cell<usize>,
    /// Whether a canned declined revision still carries the
    /// current tree. Defaults to carrying: a test that does not
    /// set it reads the decline as unfixed, like production
    /// before the carries check existed.
    pub source_revision_carries_current: Result<bool, GeectlError>,
    /// (project, package, revision) triples
    /// `source_revision_carries_current` was called for, in call
    /// order (test pin: the adoption carries read names the
    /// filing source and the request's pinned revision).
    pub source_revision_carries_calls: std::cell::RefCell<Vec<(String, String, Option<String>)>>,
    /// The canned package log, newest first. Defaults to empty:
    /// a test that does not set it reads no first revision.
    pub package_log: Result<Vec<geectl::obs::HistoryEntry>, GeectlError>,
    /// (project, package) pairs `package_log` was called for, in
    /// call order (test pin: the first-revision read must query
    /// the devel package's log, never Factory's — a package
    /// Factory does not hold has no Factory history to read).
    pub package_log_calls: std::cell::RefCell<Vec<(String, String)>>,
    pub source_file: Result<String, GeectlError>,
    /// The revision each `source_file` read pinned, in call order.
    pub source_file_revs: std::cell::RefCell<Vec<Option<String>>>,
    /// Leading transient failures to inject on `source_file`
    /// reads: each read consumes one and fails with a transient
    /// error before the canned answer, so a test can pin an
    /// inline retry around a flaky read.
    pub source_file_failures: std::cell::RefCell<usize>,
    /// File contents by (project, package, file), checked before
    /// `source_file`: tests that need distinct branch vs target
    /// content pin it here instead of the single canned file.
    pub source_file_by_key: BTreeMap<(String, String, String), String>,
    /// Raw byte contents by (project, package, file) for the
    /// byte-judged evidence read; absent reads the text
    /// canned answer's bytes.
    pub source_file_bytes_by_key: BTreeMap<(String, String, String), Vec<u8>>,
    /// The cap each `source_file_bytes` read was given, in
    /// call order.
    pub source_file_bytes_caps: std::cell::RefCell<Vec<usize>>,
    pub gitea_blob_caps: std::cell::RefCell<Vec<usize>>,
    /// Raw blob bytes by (owner, repo, sha) for the Gitea
    /// byte-judged evidence read.
    pub gitea_blob_bytes_by_key: BTreeMap<(String, String, String), Vec<u8>>,
    /// Blob errors by (owner, repo, sha), checked before
    /// `gitea_blob_bytes_by_key`: tests that need a blob
    /// read to fail with a named kind (an auth rejection
    /// beside an ordinary failure) pin the error here; an
    /// absent blob already reads NotFound.
    pub gitea_blob_err_by_key: BTreeMap<(String, String, String), GeectlError>,
    /// File errors by (project, package, file), checked before
    /// `source_file_by_key`: tests that need one side's read to
    /// fail (a target read erroring beside a readable branch)
    /// pin the error here.
    pub source_file_err_by_key: BTreeMap<(String, String, String), GeectlError>,
    pub display_listings: BTreeMap<(String, String), geectl::obs::DirectoryListing>,
    pub public_files: BTreeMap<String, Vec<u8>>,
    pub display_calls: std::cell::Cell<usize>,
    pub gitea_branch_files: Result<BTreeMap<String, String>, GeectlError>,
    /// Tree listings by (owner, repo, branch), checked before
    /// `gitea_branch_files`: tests that need the pool base
    /// listing to differ from the fix branch listing pin the
    /// base here instead of the single canned listing.
    pub gitea_branch_files_by_key: BTreeMap<(String, String, String), BTreeMap<String, String>>,
    pub gitea_file: Result<String, GeectlError>,
    /// File contents by (owner, repo, branch, path), checked before
    /// `gitea_file`: tests that need distinct spec vs changes
    /// content pin it here instead of the single canned file.
    pub gitea_file_by_key: BTreeMap<(String, String, String, String), String>,
    pub source_files: Result<BTreeMap<String, String>, GeectlError>,
    /// Tree listings by (project, package), checked before
    /// `source_files`: tests that need the listing to depend on
    /// the package pin it here instead of the single canned listing.
    pub source_files_by_key: BTreeMap<(String, String), BTreeMap<String, String>>,
    /// Listing errors by (project, package), checked before
    /// `source_files_by_key`: tests that need one package absent
    /// (a gone devel package) while another is present pin the
    /// NotFound here instead of failing every listing.
    pub source_files_err_by_key: BTreeMap<(String, String), GeectlError>,
    /// Listing answers `source_files` pops in call order
    /// before the canned listing: `Some(err)` fails that
    /// read, `None` falls through. Tests that need a read
    /// to fail only on a later re-read of one filing (the
    /// stamp check, then the post-parity pin bracket) pin
    /// the sequence here.
    pub source_files_err_sequence:
        std::cell::RefCell<std::collections::VecDeque<Option<GeectlError>>>,
    /// Tree listings by (project, package, revision), checked
    /// before `source_files`: tests that need the listing at the
    /// reviewed revision to differ from the current one pin it
    /// here instead of the single canned listing.
    pub source_files_by_rev: BTreeMap<(String, String, String), BTreeMap<String, String>>,
    /// The expanded srcmd5 `source_tree` reports: the checked
    /// revision a filing pins. Tests that need the source moved
    /// past the pin set a different value (or `None` for a
    /// listing that carries no srcmd5).
    pub source_srcmd5: Option<String>,
    /// Srcmd5 answers `source_tree` pops in call order before
    /// falling back to `source_srcmd5`: tests that need the
    /// source to move between two reads of one filing (the
    /// stamp check and the post-parity pin bracket) pin the
    /// sequence here.
    pub source_srcmd5_sequence: std::cell::RefCell<std::collections::VecDeque<Option<String>>>,
    /// The expanded srcmd5 `source_tree_at_rev` reports per
    /// (project, package, rev); absent keys fall back to
    /// `source_srcmd5`.
    pub source_srcmd5_by_rev: BTreeMap<(String, String, String), Option<String>>,
    /// Whether `source_tree` / `source_tree_at_rev` report a
    /// linked or serviced package whose expansion floats.
    pub source_expansion_floats: bool,
    /// The expansion-floats answer `source_tree_at_rev`
    /// reports per (project, package, rev); absent keys fall
    /// back to `source_expansion_floats`. Tests that need
    /// only one of the current/pinned listings to float (a
    /// linkinfo/serviceinfo-only listing carries no `_link`
    /// or `_service` entry, so the plain files can still
    /// agree) pin the pinned leg here.
    pub source_expansion_floats_by_rev: BTreeMap<(String, String, String), bool>,
    /// The expanded listing `source_tree` reports, by
    /// (project, package): `Some` entries model a
    /// binding-validated expanded read with a proven pin,
    /// so the fake reports them only beside a proven
    /// `source_srcmd5` and `source_expansion_floats`, like
    /// production. Absent keys and `None` model an
    /// unproven expansion.
    pub source_expanded_files_by_key: BTreeMap<(String, String), Option<BTreeMap<String, String>>>,
    /// The expanded listing `source_tree_at_rev` reports
    /// per (project, package, rev); absent keys fall back
    /// to `source_expanded_files_by_key`.
    pub source_expanded_files_by_rev:
        BTreeMap<(String, String, String), Option<BTreeMap<String, String>>>,
    /// The head commit `gitea_branch_tree` reports.
    pub gitea_head_sha: String,
    /// Payloads `file_submit` was called with, in call order.
    pub file_submit_payloads: std::cell::RefCell<Vec<SrPayload>>,
    pub maintained_instances: Result<Vec<MaintainedInstance>, GeectlError>,
    pub source_files_at_rev_err_by_key: BTreeMap<(String, String, String), GeectlError>,
    pub file_submit: Result<Option<(String, Vec<String>)>, GeectlError>,
    /// The validator refusal rule a canned `file_submit` error
    /// carries, if any: the fake has no validator report, so a
    /// test that needs a refusal streak pins the rule here.
    pub file_submit_refusal_rule: Option<String>,
    /// A canned filing-error outcome for `file_submit`
    /// (filed-unwaived, filed-foreign with an unwaived
    /// reason, ambiguous unwaived): when set, it answers
    /// instead of the canned result, so submitter tests can
    /// drive the waiver post-check outcomes the plain
    /// error shape cannot carry.
    pub file_submit_filing_error: Option<crate::obs_gateway::FilingError>,
    /// Hook run at POST time inside `file_submit`: tests pin
    /// pre-POST state through it (e.g. that the filing intent is
    /// already durable on disk when the POST runs).
    pub file_submit_hook: std::cell::RefCell<Option<std::rc::Rc<dyn Fn()>>>,
    /// Hook run inside `source_files`: tests pin mid-loop
    /// state through it (e.g. a mode flip landing while the
    /// first filing's tree is re-read).
    pub source_files_hook: std::cell::RefCell<Option<std::rc::Rc<dyn Fn()>>>,
    /// Hook run inside `factory_packages_for_devel`: tests pin
    /// mid-mapping state through it (e.g. a mode flip landing
    /// while a forward destination is being resolved).
    pub factory_packages_hook: std::cell::RefCell<Option<std::rc::Rc<dyn Fn()>>>,
    /// The canned `file_forward` answer, separate from
    /// `file_submit`: forwards file through `file_forward`
    /// only, so a test that cans only `file_submit` proves the
    /// routing instead of passing on the wrong entry point.
    pub file_forward: Result<Option<(String, Vec<String>)>, GeectlError>,
    /// The validator refusal rule a canned `file_forward` error
    /// carries, if any — see `file_submit_refusal_rule`.
    pub file_forward_refusal_rule: Option<String>,
    /// A canned filing-error outcome for `file_forward` —
    /// see `file_submit_filing_error`.
    pub file_forward_filing_error: Option<crate::obs_gateway::FilingError>,
    /// Hook run at POST time inside `file_forward`: tests pin
    /// mid-loop state through it (e.g. a mode flip landing
    /// between two forward candidates).
    pub file_forward_hook: std::cell::RefCell<Option<std::rc::Rc<dyn Fn()>>>,
    /// Payloads `file_forward` was called with, in call order:
    /// the end-to-end forward tests assert the submitted source
    /// and target off these instead of the canned filed id.
    pub file_forward_payloads: std::cell::RefCell<Vec<SrPayload>>,
    /// The canned `file_create_request` answer (the batched
    /// coordinated release's one multi-action submission).
    pub file_create_request: Result<Option<(String, Vec<String>)>, GeectlError>,
    /// The validator refusal rule a canned
    /// `file_create_request` error carries, if any.
    pub file_create_request_refusal_rule: Option<String>,
    /// Payloads `file_create_request` was called with, in
    /// call order: the batch tests assert every action off
    /// these instead of the canned filed id.
    pub file_create_request_payloads: std::cell::RefCell<Vec<geectl::obs::CreateRequestPayload>>,
    pub file_maintenance_update: Result<Option<Submitted>, GeectlError>,
    pub maintenance_pool: Result<PoolResolution, GeectlError>,
    pub gitea_login: Result<String, GeectlError>,
    pub maintenance_branch: Result<Option<MaintenanceBranchResult>, GeectlError>,
    pub maintenance_branch_gitea: Result<Option<GiteaMaintenanceBranchResult>, GeectlError>,
    pub file_change_devel: Result<Option<String>, GeectlError>,
    pub file_delete_request: Result<Option<String>, GeectlError>,
    /// The canned SLE/SLFO membership verdict. Default:
    /// `NotSle`, so an unpinned filing takes the community
    /// route it took before the guard; a test that judges the
    /// SLE/SLFO routing pins the verdict (or the read failure)
    /// here.
    pub sle_membership: Result<SleMembershipKind, GeectlError>,
    /// (target project, package) pairs `sle_membership_kind`
    /// was called with, in call order (test pin: the guard
    /// consults the entry target, before any listing lookup).
    pub sle_membership_calls: std::cell::RefCell<Vec<(String, String)>>,
    /// The canned server-recorded `OBS:UpdateProject` answer.
    /// Default: `Ok(None)` — no recorded update project, the
    /// live SLE GA shape — so an unpinned SLE refusal names no
    /// guessed incident target; a test that judges the proof
    /// pins the recorded value (or the read failure) here.
    pub project_update_project: Result<Option<String>, GeectlError>,
    /// Projects `project_update_project` was called for, in
    /// call order (test pin: the proof read runs only for an
    /// SLE-base routing with a derived sibling).
    pub project_update_project_calls: std::cell::RefCell<Vec<String>>,
    /// The canned strict Factory devel-project membership
    /// verdict. Default: `true`, so a no-recorded-devel
    /// forward takes the route it took before the strict
    /// guard; a test that judges the guard pins `false` (or
    /// the read failure) here.
    pub factory_devel_membership: Result<bool, GeectlError>,
    /// Projects `factory_devel_membership_allows` was called
    /// for, in call order.
    pub factory_devel_membership_calls: std::cell::RefCell<Vec<String>>,
    /// Packages `maintained_instances` was called for, in call
    /// order (test pin: the SLE proof chain lists instances only
    /// after the recorded update-project proof, and a Leap target
    /// never spends the listing).
    pub maintained_instances_calls: std::cell::RefCell<Vec<String>>,
    /// Packages `maintenance_branch` was called for, in call
    /// order (test pin: the executor's SLE branch step must
    /// request the branch for the plan's package).
    pub maintenance_branch_calls: std::cell::RefCell<Vec<String>>,
    /// (package, release) pairs `maintenance_branch_gitea` was called
    /// for, in call order (test pin: the executor Gitea branch step
    /// must request the branch for the plan package on the plan release — a
    /// wrong-codestream bug must fail the test).
    pub maintenance_branch_gitea_calls: std::cell::RefCell<Vec<(String, String, Option<String>)>>,
    /// (package, release) pairs `maintenance_pool` was called for, in
    /// call order (test pin: the pool resolution must be requested
    /// for the plan package on the plan release).
    pub maintenance_pool_calls: std::cell::RefCell<Vec<(String, String)>>,
    /// Maintenance targets `file_maintenance_update` was called with, in call order
    /// (test pin: the filed forge must be pinnable — a Gitea plan must file a Gitea target).
    pub file_maintenance_update_calls: std::cell::RefCell<Vec<MaintenanceTarget>>,
    /// Reject the credentials for this package only (a
    /// test-injected auth failure); `None` answers every package
    /// from `has_open_sr`.
    pub auth_reject_for: Option<String>,
    /// Packages `has_open_sr` was called for, in call order (test
    /// pin: the dispatcher must stop at the first auth rejection,
    /// so a later package is never checked).
    pub has_open_sr_calls: std::cell::RefCell<Vec<String>>,
    /// (owner, repo) pairs `maintainership` was called for, in call
    /// order (test pin: the scmsync owner/repo must reach the
    /// gateway verbatim — a parser that flattens the OBS project
    /// colon must fail the test, not pass on a canned answer).
    pub maintainership_calls: std::cell::RefCell<Vec<(String, String)>>,
    /// (owner, repo) pairs `workflow_reviewers` was called for, in
    /// call order (same pin as `maintainership_calls`).
    pub workflow_reviewers_calls: std::cell::RefCell<Vec<(String, String)>>,
    /// The acting login this fake authenticates as: the
    /// Signature username its client would carry (OBS
    /// authentication is SSH-only). None when the fake carries
    /// no credential naming a login.
    pub acting_login: Option<String>,
    /// The endpoint this fake's Gitea arm answers for, or None
    /// when it carries none: `gitea_endpoint()` answers it, so
    /// a test that needs the endpoint check pins it here. The
    /// tri-state stays distinct: `Malformed` is an unparsable
    /// client base, never the absence of a client.
    pub gitea_endpoint: Option<crate::obs_gateway::ScmsyncEndpoint>,
    /// Per-instance fakes keyed by instance alias: a test that
    /// needs filings to reach different clients per instance
    /// pins one fake per alias here. Empty in every other test,
    /// where the gateway routes every label to itself.
    pub by_instance: BTreeMap<String, FakeObsGateway>,
    /// Error `for_instance` answers for every label: a test
    /// that needs instance resolution itself to fail (an
    /// auth rejection versus an unavailable client) pins it
    /// here instead of routing through a view.
    pub for_instance_err: Option<GeectlError>,
    /// The alias an empty instance label resolves to, mirroring
    /// the real gateway's `default_alias`: None in most tests,
    /// where an empty label takes the gateway itself.
    pub default_alias: Option<String>,
    /// Whether `default_alias` is literally configured,
    /// mirroring the real gateway's flag: false (the default)
    /// is the synthesized `default`.
    pub default_alias_configured: bool,
    /// The instance this fake resolves to, when it IS a
    /// per-instance view: mirrors `GeectlObsGateway::resolved`.
    /// Tests building a view set it directly; `None` resolves
    /// labels through `by_instance` like the root gateway.
    pub resolved: Option<crate::obs_gateway::ResolvedInstance>,
    /// The OBS API URL this fake stands in for, mirroring the
    /// real gateway's pinned URL: the production API by default,
    /// so a test that never pins an instance keeps the Factory
    /// behaviour it had. A test for a foreign instance pins its
    /// own URL here (and on the view in `by_instance`).
    pub obs_url: String,
}

impl FakeObsGateway {
    /// Explicit complete-listing fixture for the
    /// duplicated-binaries and merged-repo installcheck
    /// legs: a complete empty published listing and the
    /// clean merged-repo cell. A test whose gate must go
    /// green calls this so the green is a stated fixture,
    /// never the default fake passing either leg.
    pub fn complete_gate_listings(&mut self) {
        self.published_binary_rows = Ok((Vec::new(), true));
        self.merged_repo_clean_default = true;
    }

    pub fn new() -> Self {
        FakeObsGateway {
            devel_project: Ok(None),
            devel_project_by_key: BTreeMap::new(),
            devel_project_calls: Default::default(),
            devel_project_staged: std::cell::RefCell::new(std::collections::VecDeque::new()),
            build_results_by_key: BTreeMap::new(),
            build_results_calls: Default::default(),
            build_dependencies_by_key: BTreeMap::new(),
            rdeps_by_key: BTreeMap::new(),
            rdeps_calls: Default::default(),
            binary_abi_by_key: BTreeMap::new(),
            binary_abi_calls: Default::default(),
            binary_abi_arch_calls: Default::default(),
            binary_symbols_by_key: BTreeMap::new(),
            binary_symbols_calls: Default::default(),
            candidate_binaries: Ok(crate::duplicated_binaries::CandidateBinaries {
                binaries: vec![crate::duplicated_binaries::CandidateBinary {
                    name: "candidate".to_string(),
                    arch: "x86_64".to_string(),
                }],
                complete: true,
            }),
            published_binary_rows: Ok((Vec::new(), false)),
            published_binary_calls: Default::default(),
            candidate_binaries_calls: Default::default(),
            candidate_rpms: None,
            candidate_rpms_calls: Default::default(),
            merged_repo_cells: None,
            merged_repo_clean_default: false,
            candidate_repo_cells: None,
            candidate_repo_cells_calls: Default::default(),
            merged_repo_cells_calls: Default::default(),
            candidate_repo_cells_mappings: Default::default(),
            merged_repo_cells_mappings: Default::default(),
            repositories_by_project: Default::default(),
            add_repository_calls: Default::default(),
            devel_version: Ok(None),
            resolve_changelog_target_server: Ok(None),
            resolve_changelog_target_server_calls: std::cell::RefCell::new(Vec::new()),
            has_open_sr: Ok(false),
            branch_subproject_packages: Ok(None),
            branch_subproject_packages_by_key: BTreeMap::new(),
            owners: Ok(Vec::new()),
            group_members: Ok(Vec::new()),
            group_members_calls: std::cell::Cell::new(0),
            person_calls: std::cell::Cell::new(0),
            persons: BTreeMap::new(),
            reviewer_role: Ok(ReviewerRole::None),
            package_scmsync: Ok(None),
            maintainership: Err(crate::obs_gateway::missing_gitea_arm()),
            workflow_reviewers: Ok(Vec::new()),
            show_request: Err(GeectlError::new(ErrorKind::NotFound, "no request canned")),
            show_request_by_id: BTreeMap::new(),
            open_requests_for_package: Ok(Vec::new()),
            open_requests_calls: std::cell::RefCell::new(Vec::new()),
            search_requests: Ok(Vec::new()),
            factory_packages_for_devel: Ok(Vec::new()),
            factory_packages_for_devel_calls: Default::default(),
            source_revision_carries_current: Ok(true),
            source_revision_carries_calls: std::cell::RefCell::new(Vec::new()),
            package_log: Ok(Vec::new()),
            package_log_calls: std::cell::RefCell::new(Vec::new()),
            source_file: Err(GeectlError::new(ErrorKind::NotFound, "no file canned")),
            source_file_revs: std::cell::RefCell::new(Vec::new()),
            source_file_failures: std::cell::RefCell::new(0),
            source_file_by_key: BTreeMap::new(),
            source_file_bytes_by_key: BTreeMap::new(),
            source_file_bytes_caps: std::cell::RefCell::new(Vec::new()),
            gitea_blob_caps: std::cell::RefCell::new(Vec::new()),
            gitea_blob_bytes_by_key: BTreeMap::new(),
            gitea_blob_err_by_key: BTreeMap::new(),
            source_file_err_by_key: BTreeMap::new(),
            display_listings: BTreeMap::new(),
            public_files: BTreeMap::new(),
            display_calls: std::cell::Cell::new(0),
            gitea_branch_files: Ok(BTreeMap::new()),
            gitea_branch_files_by_key: BTreeMap::new(),
            gitea_file: Err(GeectlError::new(
                ErrorKind::NotFound,
                "no gitea file canned",
            )),
            gitea_file_by_key: BTreeMap::new(),
            source_files: Ok(BTreeMap::new()),
            source_files_by_key: BTreeMap::new(),
            source_files_err_by_key: BTreeMap::new(),
            source_files_err_sequence: std::cell::RefCell::new(std::collections::VecDeque::new()),
            source_files_by_rev: BTreeMap::new(),
            source_srcmd5: Some(TEST_SOURCE_SRCMD5.to_string()),
            source_srcmd5_sequence: std::cell::RefCell::new(std::collections::VecDeque::new()),
            source_srcmd5_by_rev: BTreeMap::new(),
            source_expansion_floats: false,
            source_expansion_floats_by_rev: BTreeMap::new(),
            source_expanded_files_by_key: BTreeMap::new(),
            source_expanded_files_by_rev: BTreeMap::new(),
            gitea_head_sha: TEST_GITEA_HEAD_SHA.to_string(),
            file_submit_payloads: std::cell::RefCell::new(Vec::new()),
            source_files_at_rev_err_by_key: BTreeMap::new(),
            file_submit: Ok(None),
            file_submit_refusal_rule: None,
            file_submit_filing_error: None,
            file_submit_hook: std::cell::RefCell::new(None),
            source_files_hook: std::cell::RefCell::new(None),
            factory_packages_hook: std::cell::RefCell::new(None),
            file_forward: Ok(None),
            file_forward_payloads: std::cell::RefCell::new(Vec::new()),
            file_create_request: Ok(None),
            file_create_request_refusal_rule: None,
            file_create_request_payloads: std::cell::RefCell::new(Vec::new()),
            file_forward_refusal_rule: None,
            file_forward_filing_error: None,
            file_forward_hook: std::cell::RefCell::new(None),
            file_maintenance_update: Ok(None),
            maintenance_pool: Err(crate::obs_gateway::missing_gitea_arm()),
            gitea_login: Err(crate::obs_gateway::missing_gitea_arm()),
            maintained_instances: Ok(Vec::new()),
            maintenance_branch: Ok(None),
            maintenance_branch_gitea: Err(crate::obs_gateway::missing_gitea_arm()),
            file_change_devel: Ok(None),
            file_delete_request: Ok(None),
            auth_reject_for: None,
            has_open_sr_calls: std::cell::RefCell::new(Vec::new()),
            maintainership_calls: std::cell::RefCell::new(Vec::new()),
            workflow_reviewers_calls: std::cell::RefCell::new(Vec::new()),
            sle_membership: Ok(SleMembershipKind::NotSle),
            sle_membership_calls: std::cell::RefCell::new(Vec::new()),
            project_update_project: Ok(None),
            project_update_project_calls: std::cell::RefCell::new(Vec::new()),
            factory_devel_membership: Ok(true),
            factory_devel_membership_calls: std::cell::RefCell::new(Vec::new()),
            maintained_instances_calls: std::cell::RefCell::new(Vec::new()),
            maintenance_branch_calls: std::cell::RefCell::new(Vec::new()),
            maintenance_branch_gitea_calls: std::cell::RefCell::new(Vec::new()),
            maintenance_pool_calls: std::cell::RefCell::new(Vec::new()),
            file_maintenance_update_calls: std::cell::RefCell::new(Vec::new()),
            acting_login: Some("alice".to_string()),
            gitea_endpoint: None,
            by_instance: BTreeMap::new(),
            for_instance_err: None,
            default_alias: None,
            default_alias_configured: false,
            resolved: None,
            obs_url: geectl::obs::OBS_API_BASE.to_string(),
        }
    }
}

impl FakeObsGateway {
    /// The merged-repo answer both installcheck reads
    /// share: the pinned cells when a test pinned them,
    /// else one clean judged cell per requested mapping
    /// when the clean default is opted into, else no
    /// judged cell. The candidate-only read derives from
    /// this with the target stripped, without counting
    /// as a merged read.
    fn merged_cells_answer(
        &self,
        package: &str,
        mappings: &[crate::installcheck::RepoCellMapping],
    ) -> Result<Vec<crate::installcheck::RepoCell>, GeectlError> {
        if let Some(pinned) = &self.merged_repo_cells {
            return pinned.clone();
        }
        if !self.merged_repo_clean_default {
            // No judged cell pinned: the leg reads Unknown.
            return Ok(Vec::new());
        }
        Ok(mappings
            .iter()
            .map(|mapping| {
                let binary = |evr: &str| crate::installcheck::BinaryPackage {
                    name: package.to_string(),
                    arch: mapping.arch.clone(),
                    evr: evr.to_string(),
                    source: None,
                    provides: vec![],
                    requires: vec![],
                    conflicts: vec![],
                    obsoletes: vec![],
                    files: vec![crate::installcheck::PackageFile {
                        path: format!("/usr/bin/{package}"),
                        is_dir: false,
                        ghost: false,
                        digest: Some(format!("digest-{evr}")),
                        link_target: None,
                        mode: Some("0100755".to_string()),
                        owner: Some("root:root".to_string()),
                    }],
                };
                crate::installcheck::RepoCell {
                    project: mapping.target_project.clone(),
                    source_package: package.to_string(),
                    repository: mapping.candidate_repository.clone(),
                    target_repository: mapping.target_repository.clone(),
                    arch: mapping.arch.clone(),
                    complete: true,
                    judged: true,
                    target_identity: None,
                    candidate: vec![binary("2.0-1")],
                    target: vec![binary("1.0-1")],
                }
            })
            .collect())
    }

    /// The canned answer for one SR filing entry point: the filed
    /// id and superseded ids, or the canned error. Shared by
    /// `file_submit` and `file_forward` so the two entry points
    /// answer identically — only the canned field differs.
    fn canned_filed(
        canned: &Result<Option<(String, Vec<String>)>, GeectlError>,
        refusal_rule: Option<String>,
    ) -> Result<Option<FiledRequest>, crate::obs_gateway::FilingError> {
        match canned {
            Ok(Some((id, superseded))) => Ok(Some(FiledRequest {
                id: id.clone(),
                superseded: superseded.clone(),
                // The fake wires no Gitea client into the filing path,
                // so no freshness check runs; the target is a devel
                // project, so no no-recorded-devel outcome applies.
                freshness: geectl::obs::FreshnessOutcome::SkippedNoClient,
                no_recorded_devel: None,
            })),
            Ok(None) => Ok(None),
            Err(e) => Err(crate::obs_gateway::FilingError::refusal(
                e.clone(),
                refusal_rule.map(String::into_boxed_str),
            )),
        }
    }

    /// Packages `has_open_sr` was called for, in call order.
    pub fn has_open_sr_calls(&self) -> Vec<String> {
        self.has_open_sr_calls.borrow().clone()
    }

    /// (own, package, devel) triples resolve_changelog_target_server
    /// was called with, in call order.
    pub fn resolve_changelog_target_server_calls(&self) -> Vec<ChangelogTargetCall> {
        self.resolve_changelog_target_server_calls.borrow().clone()
    }

    /// (owner, repo) pairs `maintainership` was called for, in call order.
    pub fn maintainership_calls(&self) -> Vec<(String, String)> {
        self.maintainership_calls.borrow().clone()
    }

    /// (owner, repo) pairs `workflow_reviewers` was called for, in call order.
    pub fn workflow_reviewers_calls(&self) -> Vec<(String, String)> {
        self.workflow_reviewers_calls.borrow().clone()
    }

    /// (target project, package) pairs `sle_membership_kind`
    /// was called with, in call order.
    pub fn sle_membership_calls(&self) -> Vec<(String, String)> {
        self.sle_membership_calls.borrow().clone()
    }

    /// Projects `project_update_project` was called for, in
    /// call order.
    pub fn project_update_project_calls(&self) -> Vec<String> {
        self.project_update_project_calls.borrow().clone()
    }

    pub fn package_log_calls(&self) -> Vec<(String, String)> {
        self.package_log_calls.borrow().clone()
    }

    /// Payloads `file_forward` received, in call order.
    pub fn file_forward_payloads(&self) -> Vec<SrPayload> {
        self.file_forward_payloads.borrow().clone()
    }

    /// Packages `maintained_instances` was called for, in call order.
    pub fn maintained_instances_calls(&self) -> Vec<String> {
        self.maintained_instances_calls.borrow().clone()
    }

    /// Packages `maintenance_branch` was called for, in call order.
    pub fn maintenance_branch_calls(&self) -> Vec<String> {
        self.maintenance_branch_calls.borrow().clone()
    }

    /// (package, release, target project) triples
    /// `maintenance_branch_gitea` was called for, in call order.
    pub fn maintenance_branch_gitea_calls(&self) -> Vec<(String, String, Option<String>)> {
        self.maintenance_branch_gitea_calls.borrow().clone()
    }

    /// (package, release) pairs `maintenance_pool` was called for, in call order.
    pub fn maintenance_pool_calls(&self) -> Vec<(String, String)> {
        self.maintenance_pool_calls.borrow().clone()
    }

    /// Maintenance targets `file_maintenance_update` was called with, in call order.
    pub fn file_maintenance_update_calls(&self) -> Vec<MaintenanceTarget> {
        self.file_maintenance_update_calls.borrow().clone()
    }
}

impl Default for FakeObsGateway {
    fn default() -> Self {
        Self::new()
    }
}

impl FakeObsGateway {
    /// The URL a resolution for this fake reports: the stamped
    /// resolution's URL when this fake is a view, else the URL
    /// the fake stands in for — mirroring the real gateway,
    /// whose views answer from the URL stamped at construction.
    fn resolved_url(&self) -> String {
        self.resolved
            .as_ref()
            .map(|resolved| resolved.url.clone())
            .unwrap_or_else(|| self.obs_url.clone())
    }
}

impl ObsGateway for FakeObsGateway {
    fn for_instance(&self, instance: &str) -> Result<&dyn ObsGateway, GeectlError> {
        if let Some(err) = &self.for_instance_err {
            return Err(err.clone());
        }
        // A view answers for the instance it was resolved for,
        // from the same stamped resolution `resolve_instance`
        // answers with: its own alias, plus the empty/default
        // labels only when it is the default instance; any
        // other label has no client here, so it errors instead
        // of silently routing through the wrong instance.
        if let Some(resolved) = &self.resolved {
            if crate::obs_gateway::view_answers_label(resolved, instance) {
                return Ok(self);
            }
            return Err(crate::obs_gateway::no_obs_client_error(instance));
        }
        // Mirrors the real gateway: one fake only routes an empty
        // label to itself; a populated map routes an empty label
        // through the configured default alias when one is set,
        // else to itself; a named alias without a view is an error.
        if self.by_instance.is_empty() {
            // One fake only: the default label names it, like an
            // empty label; any other named alias has no client
            // here, so it errors instead of silently routing
            // through the default.
            if instance.is_empty()
                || instance == "default"
                || Some(instance) == self.default_alias.as_deref()
            {
                return Ok(self);
            }
            return Err(crate::obs_gateway::no_obs_client_error(instance));
        }
        if instance.is_empty() {
            if let Some(alias) = &self.default_alias
                && let Some(view) = self.by_instance.get(alias)
            {
                return Ok(view);
            }
            return Ok(self);
        }
        match self.by_instance.get(instance) {
            Some(view) => Ok(view),
            None if Some(instance) == self.default_alias.as_deref() => Ok(self),
            None => Err(crate::obs_gateway::no_obs_client_error(instance)),
        }
    }
    fn resolve_instance(
        &self,
        instance: &str,
    ) -> Result<crate::obs_gateway::ResolvedInstance, GeectlError> {
        use crate::obs_gateway::ResolvedInstance;
        // A view answers with the instance it was resolved for,
        // only for its own label (empty/default when default).
        if let Some(resolved) = &self.resolved {
            if crate::obs_gateway::view_answers_label(resolved, instance) {
                return Ok(resolved.clone());
            }
            return Err(crate::obs_gateway::no_obs_client_error(instance));
        }
        // Mirrors `for_instance`'s routing, answered as data.
        let default_alias = self
            .default_alias
            .clone()
            .unwrap_or_else(|| "default".to_string());
        if self.by_instance.is_empty() {
            if instance.is_empty()
                || instance == "default"
                || Some(instance) == self.default_alias.as_deref()
            {
                return Ok(ResolvedInstance {
                    alias: default_alias,
                    alias_configured: self.default_alias.is_some() && self.default_alias_configured,
                    is_default: true,
                    url: self.obs_url.clone(),
                });
            }
            return Err(crate::obs_gateway::no_obs_client_error(instance));
        }
        if instance.is_empty() {
            if let Some(alias) = &self.default_alias
                && let Some(view) = self.by_instance.get(alias)
            {
                return Ok(ResolvedInstance {
                    alias: alias.clone(),
                    // A view in the map is a configured instance
                    // unless its stamp says otherwise.
                    alias_configured: view
                        .resolved
                        .as_ref()
                        .map(|resolved| resolved.alias_configured)
                        .unwrap_or(true),
                    is_default: true,
                    url: view.resolved_url(),
                });
            }
            return Ok(ResolvedInstance {
                alias: default_alias,
                alias_configured: self.default_alias.is_some() && self.default_alias_configured,
                is_default: true,
                url: self.obs_url.clone(),
            });
        }
        if let Some(view) = self.by_instance.get(instance) {
            return Ok(ResolvedInstance {
                alias: instance.to_string(),
                alias_configured: view
                    .resolved
                    .as_ref()
                    .map(|resolved| resolved.alias_configured)
                    .unwrap_or(true),
                is_default: Some(instance) == self.default_alias.as_deref(),
                url: view.resolved_url(),
            });
        }
        if Some(instance) == self.default_alias.as_deref() {
            return Ok(ResolvedInstance {
                alias: instance.to_string(),
                alias_configured: self.default_alias_configured,
                is_default: true,
                url: self.obs_url.clone(),
            });
        }
        Err(crate::obs_gateway::no_obs_client_error(instance))
    }
    fn acting_login(&self) -> Option<String> {
        self.acting_login.clone()
    }
    fn gitea_endpoint(&self) -> Option<crate::obs_gateway::ScmsyncEndpoint> {
        self.gitea_endpoint.clone()
    }
    fn branch_subproject_packages(
        &self,
        project: &str,
    ) -> Result<Option<Vec<String>>, GeectlError> {
        if let Some(packages) = self.branch_subproject_packages_by_key.get(project) {
            return Ok(packages.clone());
        }
        self.branch_subproject_packages.clone()
    }
    fn devel_project(
        &self,
        _project: &str,
        package: &str,
    ) -> Result<Option<(String, String)>, GeectlError> {
        self.devel_project_calls.borrow_mut().push(package.into());
        if let Some(staged) = self.devel_project_staged.borrow_mut().pop_front() {
            return Ok(staged);
        }
        if let Some(pair) = self.devel_project_by_key.get(package) {
            return Ok(Some(pair.clone()));
        }
        self.devel_project.clone()
    }

    fn resolve_changelog_target_server(
        &self,
        own: &str,
        package: &str,
        devel: Option<(&str, &str)>,
    ) -> Result<Option<(String, String)>, GeectlError> {
        self.resolve_changelog_target_server_calls
            .borrow_mut()
            .push((
                own.to_string(),
                package.to_string(),
                devel.map(|(project, package)| (project.to_string(), package.to_string())),
            ));
        self.resolve_changelog_target_server.clone()
    }

    fn build_results(
        &self,
        project: &str,
        package: &str,
    ) -> Result<geectl::obs::BuildResults, GeectlError> {
        self.build_results_calls
            .borrow_mut()
            .push((project.to_string(), package.to_string()));
        match self
            .build_results_by_key
            .get(&(project.to_string(), package.to_string()))
        {
            Some(canned) => canned.clone(),
            None => Ok(geectl::obs::BuildResults {
                state: None,
                results: vec![geectl::obs::BuildResult {
                    project: project.to_string(),
                    repository: "openSUSE_Factory".to_string(),
                    arch: "x86_64".to_string(),
                    code: "published".to_string(),
                    state: "published".to_string(),
                    dirty: false,
                    details: None,
                    statuses: vec![geectl::obs::PackageBuildStatus {
                        package: package.to_string(),
                        code: "succeeded".to_string(),
                        details: None,
                    }],
                }],
            }),
        }
    }
    fn build_dependencies(
        &self,
        project: &str,
        repository: &str,
        arch: &str,
        package: Option<&str>,
    ) -> Result<Vec<geectl::obs::PackageDeps>, GeectlError> {
        let key = (
            project.to_string(),
            repository.to_string(),
            arch.to_string(),
            package.map(str::to_string),
        );
        match self.build_dependencies_by_key.get(&key) {
            Some(canned) => canned.clone(),
            None => Ok(vec![geectl::obs::PackageDeps {
                name: package.unwrap_or("fake-graph-root").to_string(),
                source: None,
                dependencies: Vec::new(),
                // The entry produces its own name, like a real
                // graph entry: the rdeps leg reads an empty
                // subpackage list as unread, never as a pass.
                subpackages: vec![package.unwrap_or("fake-graph-root").to_string()],
            }]),
        }
    }

    fn binary_abi(
        &self,
        project: &str,
        package: &str,
        repository: &str,
        arches: Option<&std::collections::BTreeSet<String>>,
    ) -> Result<Option<Vec<crate::gates::BinaryAbi>>, GeectlError> {
        self.binary_abi_calls.borrow_mut().push((
            project.to_string(),
            package.to_string(),
            repository.to_string(),
        ));
        self.binary_abi_arch_calls
            .borrow_mut()
            .push(arches.map(|arches| arches.iter().cloned().collect()));
        match self.binary_abi_by_key.get(&(
            project.to_string(),
            package.to_string(),
            repository.to_string(),
        )) {
            Some(canned) => canned.clone(),
            None => Ok(Some(
                arches
                    .map(|arches| arches.iter().cloned().collect::<Vec<_>>())
                    .unwrap_or_else(|| vec!["x86_64".to_string()])
                    .into_iter()
                    .map(|arch| crate::gates::BinaryAbi {
                        name: package.to_string(),
                        filename: format!("{package}-1.0-1.{arch}.rpm"),
                        sonames: Vec::new(),
                        obsoletes: Vec::new(),
                        evr: Some("1.0-1".to_string()),
                        arch,
                    })
                    .collect(),
            )),
        }
    }
    fn binary_symbols(
        &self,
        project: &str,
        package: &str,
        repository: &str,
        binaries: &[crate::gates::BinaryAbi],
        _download_budget_bytes: usize,
        _extracted_budget_bytes: u64,
    ) -> Result<crate::abi_symbols::SymbolSurface, GeectlError> {
        self.binary_symbols_calls.borrow_mut().push((
            project.to_string(),
            package.to_string(),
            repository.to_string(),
            binaries
                .iter()
                .map(|binary| (binary.arch.clone(), binary.filename.clone()))
                .collect(),
        ));
        match self.binary_symbols_by_key.get(&(
            project.to_string(),
            package.to_string(),
            repository.to_string(),
        )) {
            Some(canned) => canned.clone(),
            None => {
                let mut surface = crate::abi_symbols::SymbolSurface {
                    binaries: binaries.len(),
                    arches: binaries.iter().map(|binary| binary.arch.clone()).collect(),
                    ..crate::abi_symbols::SymbolSurface::default()
                };
                for binary in binaries {
                    for soname in &binary.sonames {
                        let canonical = crate::abi_symbols::canonical_soname(soname);
                        if !surface
                            .entries
                            .iter()
                            .any(|entry| entry.soname == canonical && entry.arch == binary.arch)
                        {
                            surface.entries.push(crate::abi_symbols::SonameSymbols {
                                soname: canonical,
                                arch: binary.arch.clone(),
                                symbols: std::collections::BTreeSet::new(),
                            });
                        }
                    }
                }
                Ok(surface)
            }
        }
    }
    fn dropped_name_rdeps(
        &self,
        projects: &[String],
        submitted: &str,
        dropped_per_project: &[Vec<String>],
    ) -> Result<crate::gates::CheckOutcome, GeectlError> {
        let key = (
            projects.to_vec(),
            submitted.to_string(),
            dropped_per_project.to_vec(),
        );
        self.rdeps_calls.borrow_mut().push(key.clone());
        match self.rdeps_by_key.get(&key) {
            Some(canned) => canned.clone(),
            None => Ok(crate::gates::CheckOutcome::Pass),
        }
    }

    fn candidate_binaries(
        &self,
        project: &str,
        package: &str,
        context: crate::scope::ValidationContext,
        specified_repository: Option<&str>,
    ) -> Result<crate::duplicated_binaries::CandidateBinaries, GeectlError> {
        self.candidate_binaries_calls.borrow_mut().push((
            project.to_string(),
            package.to_string(),
            context,
            specified_repository.map(str::to_string),
        ));
        self.candidate_binaries.clone()
    }
    fn candidate_rpms(
        &self,
        project: &str,
        package: &str,
        context: crate::scope::ValidationContext,
        specified_repository: Option<&str>,
        dest_dir: &std::path::Path,
    ) -> Result<crate::gates::CandidateRpms, GeectlError> {
        self.candidate_rpms_calls.borrow_mut().push((
            project.to_string(),
            package.to_string(),
            context,
            specified_repository.map(str::to_string),
        ));
        if let Some(canned) = &self.candidate_rpms {
            return canned.clone();
        }
        let cell_dir = dest_dir.join("cell-0");
        std::fs::create_dir_all(&cell_dir).expect("stage candidate rpms");
        let mut files = Vec::new();
        for (name, bytes) in [
            (
                format!("{package}-2.0-0.x86_64.rpm"),
                b"binary-rpm".as_slice(),
            ),
            (format!("{package}-2.0-0.src.rpm"), b"source-rpm".as_slice()),
        ] {
            let path = cell_dir.join(&name);
            std::fs::write(&path, bytes).expect("stage candidate rpm");
            let (sha256, size) = crate::gates::sha256_file(&path).expect("digest candidate rpm");
            files.push(crate::gates::CandidateRpm {
                repository: "openSUSE_Factory".to_string(),
                arch: "x86_64".to_string(),
                package: package.to_string(),
                name,
                path,
                sha256,
                size,
            });
        }
        Ok(crate::gates::CandidateRpms {
            files,
            complete: true,
            incomplete_reason: None,
        })
    }
    fn published_binary_sources(
        &self,
        project: &str,
        repository: &str,
        binary: &str,
    ) -> Result<(Vec<crate::duplicated_binaries::PublishedBinaryRow>, bool), GeectlError> {
        self.published_binary_calls.borrow_mut().push((
            project.to_string(),
            repository.to_string(),
            binary.to_string(),
        ));
        self.published_binary_rows.clone()
    }
    fn list_repositories(
        &self,
        project: &str,
    ) -> Result<Vec<geectl::obs::Repository>, GeectlError> {
        match self.repositories_by_project.borrow().get(project) {
            Some(canned) => canned.clone(),
            None => Ok(Vec::new()),
        }
    }
    fn add_repository(
        &self,
        project: &str,
        repository: &geectl::obs::Repository,
        dry_run: &DryRun,
    ) -> Result<geectl::obs::AddRepositoryOutcome, GeectlError> {
        self.add_repository_calls
            .borrow_mut()
            .push((project.to_string(), repository.clone()));
        if !dry_run.live() {
            return Ok(geectl::obs::AddRepositoryOutcome::Unchanged);
        }
        let mut by_project = self.repositories_by_project.borrow_mut();
        let entry = by_project
            .entry(project.to_string())
            .or_insert_with(|| Ok(Vec::new()));
        let repositories = entry.as_mut().map_err(|e| e.clone())?;
        if repositories.iter().any(|r| r.name == repository.name) {
            return Err(GeectlError::new(
                ErrorKind::AlreadyExists,
                format!("repository {:?} already exists", repository.name),
            ));
        }
        repositories.push(repository.clone());
        Ok(geectl::obs::AddRepositoryOutcome::Added)
    }
    fn merged_repo_cells(
        &self,
        _candidate_project: &str,
        package: &str,
        mappings: &[crate::installcheck::RepoCellMapping],
    ) -> Result<Vec<crate::installcheck::RepoCell>, GeectlError> {
        self.merged_repo_cells_calls
            .set(self.merged_repo_cells_calls.get() + 1);
        self.merged_repo_cells_mappings
            .borrow_mut()
            .push(mappings.to_vec());
        self.merged_cells_answer(package, mappings)
    }

    fn candidate_repo_cells(
        &self,
        _candidate_project: &str,
        package: &str,
        mappings: &[crate::installcheck::RepoCellMapping],
    ) -> Result<Vec<crate::installcheck::RepoCell>, GeectlError> {
        self.candidate_repo_cells_calls
            .set(self.candidate_repo_cells_calls.get() + 1);
        self.candidate_repo_cells_mappings
            .borrow_mut()
            .push(mappings.to_vec());
        if let Some(pinned) = &self.candidate_repo_cells {
            return pinned.clone();
        }
        // Derive from the merged answer with the target
        // stripped, without counting a merged read: the
        // production candidate leaf reads no target repodata.
        Ok(self
            .merged_cells_answer(package, mappings)?
            .into_iter()
            .map(|mut cell| {
                cell.target = Vec::new();
                cell
            })
            .collect())
    }

    fn devel_version(&self, _package: &str) -> Result<Option<String>, GeectlError> {
        self.devel_version.clone()
    }

    fn has_open_sr(&self, package: &str) -> Result<bool, GeectlError> {
        self.has_open_sr_calls
            .borrow_mut()
            .push(package.to_string());
        if self.auth_reject_for.as_deref() == Some(package) {
            // A test-injected auth rejection for this package only:
            // the dispatcher must stop at the first one.
            return Err(GeectlError::new(
                geectl::error::ErrorKind::AuthFailed,
                "unauthorized",
            ));
        }
        self.has_open_sr.clone()
    }

    fn owners(&self, _project: &str, _package: &str) -> Result<Vec<Owner>, GeectlError> {
        self.owners.clone()
    }

    fn group_members(&self, _group: &str) -> Result<Vec<String>, GeectlError> {
        self.group_members_calls
            .set(self.group_members_calls.get() + 1);
        self.group_members.clone()
    }

    fn person(&self, login: &str) -> Result<geectl::obs::Person, GeectlError> {
        self.person_calls.set(self.person_calls.get() + 1);
        self.persons.get(login).cloned().unwrap_or_else(|| {
            Err(GeectlError::new(
                ErrorKind::NotFound,
                format!("no person {login:?} canned"),
            ))
        })
    }

    fn reviewer_role(&self, _project: &str, _package: &str) -> Result<ReviewerRole, GeectlError> {
        self.reviewer_role.clone()
    }

    fn package_scmsync(
        &self,
        _project: &str,
        _package: &str,
    ) -> Result<Option<String>, GeectlError> {
        self.package_scmsync.clone()
    }

    fn maintainership(&self, owner: &str, repo: &str) -> Result<Maintainership, GeectlError> {
        self.maintainership_calls
            .borrow_mut()
            .push((owner.to_string(), repo.to_string()));
        self.maintainership.clone()
    }

    fn workflow_reviewers(&self, owner: &str, repo: &str) -> Result<Vec<String>, GeectlError> {
        self.workflow_reviewers_calls
            .borrow_mut()
            .push((owner.to_string(), repo.to_string()));
        self.workflow_reviewers.clone()
    }

    fn show_request(&self, id: &str) -> Result<Request, GeectlError> {
        match self.show_request_by_id.get(id) {
            Some(canned) => canned.clone(),
            None => self.show_request.clone(),
        }
    }

    fn open_requests_for_package(
        &self,
        project: &str,
        package: &str,
    ) -> Result<Vec<String>, GeectlError> {
        self.open_requests_calls
            .borrow_mut()
            .push((project.to_string(), package.to_string()));
        self.open_requests_for_package.clone()
    }

    fn search_requests(&self, _search: &RequestSearch) -> Result<Vec<Request>, GeectlError> {
        self.search_requests.clone()
    }

    fn factory_packages_for_devel(
        &self,
        project: &str,
        package: &str,
    ) -> Result<Vec<String>, GeectlError> {
        let hook = self.factory_packages_hook.borrow().clone();
        if let Some(hook) = hook {
            hook();
        }
        self.factory_packages_for_devel_calls
            .set(self.factory_packages_for_devel_calls.get() + 1);
        let mut names = self.factory_packages_for_devel.clone()?;
        names.extend(
            self.devel_project_by_key
                .iter()
                .filter(|(_, (p, n))| p == project && n == package)
                .map(|(name, _)| name.clone()),
        );
        names.sort();
        names.dedup();
        Ok(names)
    }

    fn source_file(
        &self,
        project: &str,
        package: &str,
        file: &str,
        rev: Option<RevisionSpec>,
    ) -> Result<String, GeectlError> {
        self.source_file_revs
            .borrow_mut()
            .push(rev.as_ref().map(ToString::to_string));
        {
            let mut failures = self.source_file_failures.borrow_mut();
            if *failures > 0 {
                *failures -= 1;
                return Err(GeectlError::new(ErrorKind::ServerError, "flaky read"));
            }
        }
        if let Some(err) = self.source_file_err_by_key.get(&(
            project.to_string(),
            package.to_string(),
            file.to_string(),
        )) {
            return Err(err.clone());
        }
        if let Some(text) = self.source_file_by_key.get(&(
            project.to_string(),
            package.to_string(),
            file.to_string(),
        )) {
            return Ok(text.clone());
        }
        self.source_file.clone()
    }

    fn display_listing(
        &self,
        project: &str,
        package: &str,
    ) -> Option<geectl::obs::DirectoryListing> {
        self.display_calls.set(self.display_calls.get() + 1);
        self.display_listings
            .get(&(project.into(), package.into()))
            .cloned()
    }

    fn public_display_bytes(
        &self,
        file: &crate::obs_gateway::PublicDisplayFile,
    ) -> Option<Vec<u8>> {
        self.display_calls.set(self.display_calls.get() + 1);
        self.public_files
            .get(file.url())
            .filter(|bytes| bytes.len() <= file.limit())
            .cloned()
    }

    fn source_files(
        &self,
        project: &str,
        package: &str,
    ) -> Result<BTreeMap<String, String>, GeectlError> {
        let hook = self.source_files_hook.borrow().clone();
        if let Some(hook) = hook {
            hook();
        }
        if let Some(Some(err)) = self.source_files_err_sequence.borrow_mut().pop_front() {
            return Err(err);
        }
        if let Some(err) = self
            .source_files_err_by_key
            .get(&(project.to_string(), package.to_string()))
        {
            return Err(err.clone());
        }
        if let Some(listing) = self
            .source_files_by_key
            .get(&(project.to_string(), package.to_string()))
        {
            return Ok(listing.clone());
        }
        // Canned file contents imply the listing that carries
        // them, like production: a fixture that cans
        // `alias.spec` for Factory/alias lists that spec, not
        // the default package's. Explicit per-key listings
        // above win; the pinned `source_files` field wins
        // when it names every canned file (fixtures pin real
        // content hashes there for the stamp binding), and
        // the mirror wins when the pinned listing names a
        // different package's files.
        let canned: Vec<String> = self
            .source_file_by_key
            .keys()
            .filter(|(p, pkg, _)| p == project && pkg == package)
            .map(|(_, _, file)| file.clone())
            .collect();
        if !canned.is_empty() {
            match &self.source_files {
                Ok(listing)
                    if !listing.is_empty()
                        && canned.iter().all(|file| listing.contains_key(file)) =>
                {
                    return Ok(listing.clone());
                }
                Err(err) => return Err(err.clone()),
                _ => {}
            }
            return Ok(canned
                .into_iter()
                .map(|file| (file, TEST_SOURCE_SRCMD5.to_string()))
                .collect());
        }
        self.source_files.clone()
    }

    fn source_files_at_rev(
        &self,
        project: &str,
        package: &str,
        rev: &RevisionSpec,
    ) -> Result<BTreeMap<String, String>, GeectlError> {
        if let Some(err) = self.source_files_at_rev_err_by_key.get(&(
            project.to_string(),
            package.to_string(),
            rev.to_string(),
        )) {
            return Err(err.clone());
        }
        if let Some(listing) = self.source_files_by_rev.get(&(
            project.to_string(),
            package.to_string(),
            rev.to_string(),
        )) {
            return Ok(listing.clone());
        }
        self.source_files(project, package)
    }

    fn gitea_branch_files(
        &self,
        owner: &str,
        repo: &str,
        branch: &str,
    ) -> Result<BTreeMap<String, String>, GeectlError> {
        if let Some(listing) = self.gitea_branch_files_by_key.get(&(
            owner.to_string(),
            repo.to_string(),
            branch.to_string(),
        )) {
            return Ok(listing.clone());
        }
        self.gitea_branch_files.clone()
    }

    fn source_tree(
        &self,
        project: &str,
        package: &str,
    ) -> Result<crate::obs_gateway::SourceTree, GeectlError> {
        let srcmd5 = self
            .source_srcmd5_sequence
            .borrow_mut()
            .pop_front()
            .unwrap_or_else(|| self.source_srcmd5.clone());
        let expanded_files = if srcmd5.is_some() && self.source_expansion_floats {
            self.source_expanded_files_by_key
                .get(&(project.to_string(), package.to_string()))
                .cloned()
                .flatten()
        } else {
            None
        };
        Ok(crate::obs_gateway::SourceTree {
            files: self.source_files(project, package)?,
            srcmd5,
            expanded_files,
            expansion_floats: self.source_expansion_floats,
        })
    }

    fn source_tree_at_rev(
        &self,
        project: &str,
        package: &str,
        rev: &RevisionSpec,
    ) -> Result<crate::obs_gateway::SourceTree, GeectlError> {
        let srcmd5 = self
            .source_srcmd5_by_rev
            .get(&(project.to_string(), package.to_string(), rev.to_string()))
            .cloned()
            .unwrap_or_else(|| self.source_srcmd5.clone());
        let expansion_floats = self
            .source_expansion_floats_by_rev
            .get(&(project.to_string(), package.to_string(), rev.to_string()))
            .copied()
            .unwrap_or(self.source_expansion_floats);
        let expanded_files = if srcmd5.is_some() && expansion_floats {
            self.source_expanded_files_by_rev
                .get(&(project.to_string(), package.to_string(), rev.to_string()))
                .cloned()
                .unwrap_or_else(|| {
                    self.source_expanded_files_by_key
                        .get(&(project.to_string(), package.to_string()))
                        .cloned()
                        .flatten()
                })
        } else {
            None
        };
        Ok(crate::obs_gateway::SourceTree {
            files: self.source_files_at_rev(project, package, rev)?,
            srcmd5,
            expanded_files,
            expansion_floats,
        })
    }

    fn gitea_branch_tree(
        &self,
        owner: &str,
        repo: &str,
        branch: &str,
    ) -> Result<crate::obs_gateway::GiteaBranchTree, GeectlError> {
        Ok(crate::obs_gateway::GiteaBranchTree {
            files: self.gitea_branch_files(owner, repo, branch)?,
            head_sha: self.gitea_head_sha.clone(),
        })
    }

    fn gitea_file(
        &self,
        owner: &str,
        repo: &str,
        branch: &str,
        path: &str,
    ) -> Result<String, GeectlError> {
        if let Some(text) = self.gitea_file_by_key.get(&(
            owner.to_string(),
            repo.to_string(),
            branch.to_string(),
            path.to_string(),
        )) {
            return Ok(text.clone());
        }
        self.gitea_file.clone()
    }

    fn source_file_bytes(
        &self,
        project: &str,
        package: &str,
        file: &str,
        max_bytes: usize,
    ) -> Result<Vec<u8>, GeectlError> {
        self.source_file_bytes_caps.borrow_mut().push(max_bytes);
        // Borrow the stored bytes through the cap check and
        // clone only on success: an over-cap canned file is
        // refused without copying it first. The text fallback
        // is already owned, so it checks after conversion.
        if let Some(bytes) = self.source_file_bytes_by_key.get(&(
            project.to_string(),
            package.to_string(),
            file.to_string(),
        )) {
            if bytes.len() > max_bytes {
                return Err(GeectlError::new(
                    ErrorKind::ContentTooLarge,
                    "byte read over cap",
                ));
            }
            return Ok(bytes.clone());
        }
        let bytes = self.source_file(project, package, file, None)?.into_bytes();
        if bytes.len() > max_bytes {
            return Err(GeectlError::new(
                ErrorKind::ContentTooLarge,
                "byte read over cap",
            ));
        }
        Ok(bytes)
    }

    fn gitea_blob_bytes(
        &self,
        owner: &str,
        repo: &str,
        sha: &str,
        max_bytes: usize,
    ) -> Result<Vec<u8>, GeectlError> {
        self.gitea_blob_caps.borrow_mut().push(max_bytes);
        if let Some(err) =
            self.gitea_blob_err_by_key
                .get(&(owner.to_string(), repo.to_string(), sha.to_string()))
        {
            return Err(err.clone());
        }
        // Borrow the stored blob through the cap check and
        // clone only on success: an over-cap canned blob is
        // refused without copying it first.
        let bytes = self
            .gitea_blob_bytes_by_key
            .get(&(owner.to_string(), repo.to_string(), sha.to_string()))
            .ok_or_else(|| GeectlError::new(ErrorKind::NotFound, "no canned blob"))?;
        if bytes.len() > max_bytes {
            return Err(GeectlError::new(
                ErrorKind::ContentTooLarge,
                "blob read over cap",
            ));
        }
        Ok(bytes.clone())
    }

    fn sle_membership_kind(
        &self,
        target_project: &str,
        package: &str,
    ) -> Result<SleMembershipKind, GeectlError> {
        self.sle_membership_calls
            .borrow_mut()
            .push((target_project.to_string(), package.to_string()));
        self.sle_membership.clone()
    }

    fn project_update_project(&self, project: &str) -> Result<Option<String>, GeectlError> {
        self.project_update_project_calls
            .borrow_mut()
            .push(project.to_string());
        self.project_update_project.clone()
    }

    fn factory_devel_membership_allows(&self, source_project: &str) -> Result<bool, GeectlError> {
        self.factory_devel_membership_calls
            .borrow_mut()
            .push(source_project.to_string());
        self.factory_devel_membership.clone()
    }

    fn file_submit(
        &self,
        payload: &SrPayload,
        _dry_run: &DryRun,
    ) -> Result<Option<FiledRequest>, crate::obs_gateway::FilingError> {
        self.file_submit_payloads.borrow_mut().push(payload.clone());
        // Clone the hook out first: the borrow ends with this
        // statement, so a hook that touches the hook cell itself
        // (a one-shot hook clearing itself, say) does not panic
        // on a borrow already held while it runs.
        let hook = self.file_submit_hook.borrow().clone();
        if let Some(hook) = hook {
            hook();
        }
        if let Some(error) = &self.file_submit_filing_error {
            return Err(error.clone());
        }
        Self::canned_filed(&self.file_submit, self.file_submit_refusal_rule.clone())
    }

    fn file_forward(
        &self,
        payload: &SrPayload,
        _dry_run: &DryRun,
    ) -> Result<Option<FiledRequest>, crate::obs_gateway::FilingError> {
        self.file_forward_payloads
            .borrow_mut()
            .push(payload.clone());
        // Clone the hook out first, like `file_submit`.
        let hook = self.file_forward_hook.borrow().clone();
        if let Some(hook) = hook {
            hook();
        }
        if let Some(error) = &self.file_forward_filing_error {
            return Err(error.clone());
        }
        Self::canned_filed(&self.file_forward, self.file_forward_refusal_rule.clone())
    }

    fn file_create_request(
        &self,
        payload: &geectl::obs::CreateRequestPayload,
        _dry_run: &DryRun,
    ) -> Result<Option<FiledRequest>, crate::obs_gateway::FilingError> {
        self.file_create_request_payloads
            .borrow_mut()
            .push(payload.clone());
        Self::canned_filed(
            &self.file_create_request,
            self.file_create_request_refusal_rule.clone(),
        )
    }

    fn source_revision_carries_current(
        &self,
        project: &str,
        package: &str,
        rev: Option<&str>,
    ) -> Result<bool, GeectlError> {
        self.source_revision_carries_calls.borrow_mut().push((
            project.to_string(),
            package.to_string(),
            rev.map(str::to_string),
        ));
        self.source_revision_carries_current.clone()
    }

    fn package_log(
        &self,
        project: &str,
        package: &str,
    ) -> Result<Vec<geectl::obs::HistoryEntry>, GeectlError> {
        self.package_log_calls
            .borrow_mut()
            .push((project.to_string(), package.to_string()));
        self.package_log.clone()
    }

    fn file_maintenance_update(
        &self,
        target: &MaintenanceTarget,
        _dry_run: &DryRun,
    ) -> Result<Option<Submitted>, GeectlError> {
        self.file_maintenance_update_calls
            .borrow_mut()
            .push(target.clone());
        self.file_maintenance_update.clone()
    }

    fn maintenance_pool(
        &self,
        package: &str,
        release: &str,
    ) -> Result<PoolResolution, GeectlError> {
        self.maintenance_pool_calls
            .borrow_mut()
            .push((package.to_string(), release.to_string()));
        self.maintenance_pool.clone()
    }

    fn gitea_login(&self) -> Result<String, GeectlError> {
        self.gitea_login.clone()
    }

    fn maintained_instances(
        &self,
        package: &str,
        _options: &MaintenanceBranchOptions,
    ) -> Result<Vec<MaintainedInstance>, GeectlError> {
        self.maintained_instances_calls
            .borrow_mut()
            .push(package.to_string());
        self.maintained_instances.clone()
    }

    fn maintenance_branch(
        &self,
        package: &str,
        _options: &MaintenanceBranchOptions,
        _dry_run: &DryRun,
    ) -> Result<Option<MaintenanceBranchResult>, GeectlError> {
        self.maintenance_branch_calls
            .borrow_mut()
            .push(package.to_string());
        self.maintenance_branch.clone()
    }

    fn maintenance_branch_gitea(
        &self,
        package: &str,
        release: &str,
        options: &GiteaMaintenanceBranchOptions,
        _dry_run: &DryRun,
    ) -> Result<Option<GiteaMaintenanceBranchResult>, GeectlError> {
        self.maintenance_branch_gitea_calls.borrow_mut().push((
            package.to_string(),
            release.to_string(),
            options.target_project.clone(),
        ));
        self.maintenance_branch_gitea.clone()
    }

    fn file_change_devel(
        &self,
        _payload: &ChangeDevelPayload,
        _dry_run: &DryRun,
    ) -> Result<Option<String>, GeectlError> {
        self.file_change_devel.clone()
    }

    fn file_delete_request(
        &self,
        _payload: &DeletePayload,
        _dry_run: &DryRun,
    ) -> Result<Option<String>, GeectlError> {
        self.file_delete_request.clone()
    }
}

/// The one fake pull-request source: canned search results and
/// canned show, diff, build, and maintainer answers (an error is
/// canned by listing the ref in the matching answers with its
/// kind), plus a recording comment store for the act methods
/// (step 5): posted comments land in `posted_comments` with fresh
/// ids, and `comments_answers` seeds the server-side comments a
/// `comments` read returns.
///
/// A recorded request-changes call (step 6): ref, message, commit
/// pin. The opinion it returns is also recorded in
/// `requested_reviews`, and a later `show` of the same ref returns
/// the PR with that opinion appended, so the post-read
/// verification sees the review it posted.
///
/// The discovery tests scope it per backend (`search_by_backend`,
/// `show_error`, `team_members`, `shown`): the same fake serves
/// the review-queue unit tests, the integration tests, and the
/// discovery tests, so a fake-behaviour fix lands once.
pub type RequestedChange = (String, Option<String>, Option<String>);

/// A canned `list_files` answer, as ((project, package, rev), answer).
pub type ListFilesAnswer = (
    (String, String, Option<String>),
    Result<DirectoryListing, GeectlError>,
);

/// A canned `source_file_capped` answer, as ((project,
/// package, file, rev), answer).
pub type SourceFileAnswer = (
    (String, String, String, Option<String>),
    Result<String, GeectlError>,
);

/// A canned `source_file_bytes_capped` answer, as
/// ((project, package, file, rev), bytes).
pub type SourceFileBytesAnswer = ((String, String, String, Option<String>), Vec<u8>);

/// A canned `expand_link` answer, as ((project, package, rev),
/// answer).
pub type ExpandLinkAnswer = (
    (String, String, Option<String>),
    Result<ExpandedLink, GeectlError>,
);

pub struct FakeSource {
    search_results: Vec<PullRequestSummary>,
    search_error: Option<GeectlError>,
    /// A canned error for one numbered search call (1-based):
    /// a multi-repo search answering, then failing.
    search_error_on_call: Option<(usize, GeectlError)>,
    /// Canned per-backend search answers, as (backend, answer)
    /// pairs, checked before the default search results: the
    /// discovery tests scope a search to one backend.
    search_by_backend: Vec<(
        PullRequestBackend,
        Result<Vec<PullRequestSummary>, GeectlError>,
    )>,
    show_answers: Vec<(String, Result<PullRequest, GeectlError>)>,
    /// A canned show error, checked before the show answers: the
    /// discovery detail read that fails.
    show_error: Option<GeectlError>,
    diff_answers: Vec<(String, Result<String, GeectlError>)>,
    build_answers: Vec<(String, Result<BuildResults, GeectlError>)>,
    /// `build_results` calls served, so a test pins when a
    /// snapshot stops presenting after a noted rejection.
    build_calls: std::cell::Cell<u32>,
    maintainers_answers: Vec<(String, Result<Vec<NamedRole>, GeectlError>)>,
    /// `maintainers` calls served, same pin as `build_calls`.
    maintainers_calls: std::cell::Cell<u32>,
    project_maintainers_answers: Vec<(String, Result<Vec<NamedRole>, GeectlError>)>,
    /// Canned `_maintainership.json` answers, as
    /// ((owner, repo), answer) pairs: the Gitea grace-tier read.
    maintainership_answers: Vec<((String, String), Result<Maintainership, GeectlError>)>,
    comments_answers: Vec<(String, Vec<ReviewComment>)>,
    /// Canned comment-read errors, as (ref, error) pairs: a
    /// comment read the verifier performs that fails.
    comments_errors: Vec<(String, GeectlError)>,
    obs_request_answers: Vec<(u64, Result<Request, GeectlError>)>,
    /// Canned per-action diff answers, as (ref, answer) pairs.
    action_diffs_answers: Vec<(String, Result<Vec<PullRequestActionDiff>, GeectlError>)>,
    /// Canned listing answers, as ((project, package, rev),
    /// answer) triples: the listings a refresh reads to hold
    /// the OBS stamp-key inputs.
    list_files_answers: Vec<ListFilesAnswer>,
    /// `list_files` calls served, so a test pins when the
    /// listings a refresh reads are read once.
    list_files_calls: std::cell::Cell<u32>,
    /// `source_file_capped` calls served, so a test pins when
    /// a validator read is refused before the file is read.
    source_file_calls: std::cell::Cell<u32>,
    /// Canned `source_file_capped` answers, as ((project,
    /// package, file, rev), answer) tuples: the file contents
    /// a validator run reads through the fake.
    source_file_answers: Vec<SourceFileAnswer>,
    /// Canned `source_file_bytes_capped` answers by
    /// (project, package, file, rev); absent reads the text
    /// answer's bytes.
    source_file_bytes_answers: Vec<SourceFileBytesAnswer>,
    /// Default `source_file_capped` content for files with no canned
    /// answer, when a test needs every read to succeed (a
    /// listing too large to answer file by file).
    source_file_default: Option<String>,
    /// Canned `expand_link` answers, as ((project, package, rev),
    /// answer) triples: the expanded file sets a link read
    /// resolves to through the fake.
    expand_link_answers: Vec<ExpandLinkAnswer>,
    whoami_login: String,
    /// `whoami` calls served, so a test pins when the
    /// acting identity is resolved.
    whoami_calls: std::cell::Cell<u32>,
    /// Canned team-membership answers, as ((team id, login),
    /// answer) pairs: a member read the queue performs when
    /// a Gitea review is asked of a team.
    team_member_answers: Vec<((i64, String), Result<bool, GeectlError>)>,
    /// Canned project-maintainer logins for the project-meta
    /// read, as (project, logins) pairs: the discovery bucket-B
    /// check reads them through `ProjectMetaRead`.
    project_maintainers_meta: Vec<(String, Vec<String>)>,
    /// Canned team-member lists, as (team id, member logins): a
    /// member read with no per-pair answer reads membership from
    /// it — a member reads true, a non-member of a known team
    /// reads false, an unknown team errors.
    team_members: std::collections::BTreeMap<i64, Vec<String>>,
    /// How many times `is_team_member` was read: the record
    /// that proves the team cache reads once per team per run,
    /// not once per record.
    team_member_calls: std::cell::Cell<usize>,
    /// Canned group-member answers, as (group, answer) pairs:
    /// the member logins a group read returns when a review
    /// is asked of an OBS group.
    group_members_answers: Vec<(String, Result<Vec<String>, GeectlError>)>,
    /// The OBS group names `group_list` returns.
    group_list_answer: Vec<String>,
    /// Queued `group_list` answers, consumed in order before
    /// `group_list_answer`: a test that needs the directory to
    /// change between reads (a group vanishing mid-run) cans
    /// one answer per read here.
    group_list_sequence: std::cell::RefCell<std::collections::VecDeque<Vec<String>>>,
    /// A canned `group_list` error: a group-directory failure
    /// the tier resolution must survive when the tier resolves
    /// without it.
    group_list_error: Option<GeectlError>,
    /// How many times `group_list` was read: the record that
    /// proves the directory is read once per arm, not once
    /// per record.
    group_list_calls: std::cell::Cell<usize>,
    /// How many times `group_members` was read: the record
    /// that proves each group's members are read once per
    /// arm, not once per record.
    group_members_calls: std::cell::Cell<usize>,
    /// When true, `show` does not append the reviews
    /// recorded by `request_changes`: the post-read then
    /// does not see the review that was just posted, which
    /// is how the post-read mismatch path is exercised.
    suppress_posted_reviews: bool,
    posted_comments: std::cell::RefCell<Vec<(String, ReviewComment)>>,
    next_comment_id: std::cell::Cell<u64>,
    /// Request-changes calls, as (ref, message, commit) in
    /// call order (step 6).
    requested_changes: std::cell::RefCell<Vec<RequestedChange>>,
    /// Opinions recorded by `request_changes`, as (ref,
    /// opinion) pairs, appended to later `show` answers.
    requested_reviews: std::cell::RefCell<Vec<(String, ReviewOpinion)>>,
    /// Calls to `show` served so far, and the call number
    /// `show` fails on (if any): the post-read error path is
    /// exercised by failing the second `show` only.
    show_calls: std::cell::Cell<usize>,
    /// Refs `show` was called with, in call order: the record
    /// that proves the detail reads happen (the discovery fake
    /// recorded the same list).
    shown: std::cell::RefCell<Vec<String>>,
    /// The searches this fake served, in order, each with the
    /// reviewer groups carried alongside the query.
    searches: std::cell::RefCell<Vec<(PullRequestSearch, Vec<String>)>>,
    show_on_call_answers: Vec<(usize, String, Result<PullRequest, GeectlError>)>,
    fail_show_on_call: std::cell::Cell<Option<usize>>,
    /// Whether `comment` fails: the failed-post path is
    /// exercised by failing the post itself.
    fail_comment: std::cell::Cell<bool>,
}

impl FakeSource {
    pub fn new(search_results: Vec<PullRequestSummary>) -> Self {
        FakeSource {
            search_results,
            search_error: None,
            search_error_on_call: None,
            search_by_backend: Vec::new(),
            show_answers: Vec::new(),
            show_error: None,
            diff_answers: Vec::new(),
            build_answers: Vec::new(),
            build_calls: std::cell::Cell::new(0),
            maintainers_answers: Vec::new(),
            maintainers_calls: std::cell::Cell::new(0),
            project_maintainers_answers: Vec::new(),
            maintainership_answers: Vec::new(),
            comments_answers: Vec::new(),
            comments_errors: Vec::new(),
            obs_request_answers: Vec::new(),
            action_diffs_answers: Vec::new(),
            list_files_answers: Vec::new(),
            list_files_calls: std::cell::Cell::new(0),
            source_file_calls: std::cell::Cell::new(0),
            source_file_answers: Vec::new(),
            source_file_bytes_answers: Vec::new(),
            source_file_default: None,
            expand_link_answers: Vec::new(),
            whoami_login: "freshcrab".to_string(),
            whoami_calls: std::cell::Cell::new(0),
            team_member_answers: Vec::new(),
            project_maintainers_meta: Vec::new(),
            team_members: std::collections::BTreeMap::new(),
            team_member_calls: std::cell::Cell::new(0),
            group_members_answers: Vec::new(),
            group_list_answer: Vec::new(),
            group_list_sequence: std::cell::RefCell::new(std::collections::VecDeque::new()),
            group_list_error: None,
            group_list_calls: std::cell::Cell::new(0),
            group_members_calls: std::cell::Cell::new(0),
            suppress_posted_reviews: false,
            posted_comments: std::cell::RefCell::new(Vec::new()),
            next_comment_id: std::cell::Cell::new(0),
            requested_changes: std::cell::RefCell::new(Vec::new()),
            requested_reviews: std::cell::RefCell::new(Vec::new()),
            show_calls: std::cell::Cell::new(0),
            shown: std::cell::RefCell::new(Vec::new()),
            searches: std::cell::RefCell::new(Vec::new()),
            show_on_call_answers: Vec::new(),
            fail_show_on_call: std::cell::Cell::new(None),
            fail_comment: std::cell::Cell::new(false),
        }
    }

    pub fn with_fail_show_on_call(self, call: usize) -> Self {
        self.fail_show_on_call.set(Some(call));
        self
    }

    /// Answer `show` for one call number only (the generic
    /// `with_show` answer serves every other call): the
    /// follow-up re-show is the second `show` in the arm, so a
    /// test drives it with `call` 2.
    pub fn with_show_on_call(
        mut self,
        call: usize,
        reference: &str,
        answer: Result<PullRequest, GeectlError>,
    ) -> Self {
        self.show_on_call_answers
            .push((call, reference.to_string(), answer));
        self
    }

    pub fn with_fail_comment(self) -> Self {
        self.fail_comment.set(true);
        self
    }

    pub fn with_obs_request(mut self, id: u64, answer: Result<Request, GeectlError>) -> Self {
        self.obs_request_answers.push((id, answer));
        self
    }

    pub fn with_action_diffs(
        mut self,
        reference: &str,
        answer: Result<Vec<PullRequestActionDiff>, GeectlError>,
    ) -> Self {
        self.action_diffs_answers
            .push((reference.to_string(), answer));
        self
    }

    pub fn with_list_files(
        mut self,
        project: &str,
        package: &str,
        rev: Option<&str>,
        answer: Result<DirectoryListing, GeectlError>,
    ) -> Self {
        self.list_files_answers.push((
            (
                project.to_string(),
                package.to_string(),
                rev.map(str::to_string),
            ),
            answer,
        ));
        self
    }

    pub fn with_source_file(
        mut self,
        project: &str,
        package: &str,
        file: &str,
        rev: Option<&str>,
        answer: Result<String, GeectlError>,
    ) -> Self {
        self.source_file_answers.push((
            (
                project.to_string(),
                package.to_string(),
                file.to_string(),
                rev.map(str::to_string),
            ),
            answer,
        ));
        self
    }

    pub fn with_source_file_bytes(
        mut self,
        project: &str,
        package: &str,
        file: &str,
        rev: Option<&str>,
        bytes: Vec<u8>,
    ) -> Self {
        self.source_file_bytes_answers.push((
            (
                project.to_string(),
                package.to_string(),
                file.to_string(),
                rev.map(str::to_string),
            ),
            bytes,
        ));
        self
    }

    pub fn with_expand_link(
        mut self,
        project: &str,
        package: &str,
        rev: Option<&str>,
        answer: Result<ExpandedLink, GeectlError>,
    ) -> Self {
        self.expand_link_answers.push((
            (
                project.to_string(),
                package.to_string(),
                rev.map(str::to_string),
            ),
            answer,
        ));
        self
    }

    pub fn with_source_file_default(mut self, text: &str) -> Self {
        self.source_file_default = Some(text.to_string());
        self
    }

    pub fn with_whoami(mut self, login: &str) -> Self {
        self.whoami_login = login.to_string();
        self
    }

    pub fn with_team_member(
        mut self,
        team_id: i64,
        login: &str,
        answer: Result<bool, GeectlError>,
    ) -> Self {
        self.team_member_answers
            .push(((team_id, login.to_string()), answer));
        self
    }

    pub fn with_group_members(
        mut self,
        group: &str,
        answer: Result<Vec<String>, GeectlError>,
    ) -> Self {
        self.group_members_answers.push((group.to_string(), answer));
        self
    }

    pub fn group_list_calls(&self) -> usize {
        self.group_list_calls.get()
    }

    pub fn group_members_calls(&self) -> usize {
        self.group_members_calls.get()
    }

    pub fn team_member_calls(&self) -> usize {
        self.team_member_calls.get()
    }

    pub fn with_group_list(mut self, groups: Vec<String>) -> Self {
        self.group_list_answer = groups;
        self
    }

    pub fn with_group_list_sequence(mut self, answers: Vec<Vec<String>>) -> Self {
        self.group_list_sequence = std::cell::RefCell::new(answers.into_iter().collect());
        self
    }

    pub fn with_group_list_error(mut self, error: GeectlError) -> Self {
        self.group_list_error = Some(error);
        self
    }

    pub fn with_suppressed_posted_reviews(mut self) -> Self {
        self.suppress_posted_reviews = true;
        self
    }

    pub fn with_show(mut self, reference: &str, answer: Result<PullRequest, GeectlError>) -> Self {
        self.show_answers.push((reference.to_string(), answer));
        self
    }

    /// Can a per-backend search answer, checked before the
    /// default search results.
    pub fn with_search(
        mut self,
        backend: PullRequestBackend,
        answer: Result<Vec<PullRequestSummary>, GeectlError>,
    ) -> Self {
        self.search_by_backend.push((backend, answer));
        self
    }

    /// Can a show error, checked before the show answers.
    pub fn with_show_error(mut self, error: GeectlError) -> Self {
        self.show_error = Some(error);
        self
    }

    /// Can a search error, checked before the search results.
    pub fn with_search_error(mut self, error: GeectlError) -> Self {
        self.search_error = Some(error);
        self
    }

    /// Can an error for the numbered search call (1-based),
    /// checked before the search results: earlier searches
    /// answer, that one fails.
    pub fn with_search_error_on_call(mut self, call: usize, error: GeectlError) -> Self {
        self.search_error_on_call = Some((call, error));
        self
    }

    /// Can project-maintainer logins for the project-meta read.
    pub fn with_meta_project_maintainers(mut self, project: &str, logins: Vec<String>) -> Self {
        self.project_maintainers_meta
            .push((project.to_string(), logins));
        self
    }

    /// Can a team-member list for `team_id`: a member read with
    /// no per-pair answer reads membership from it.
    pub fn with_team_members(mut self, team_id: i64, members: Vec<String>) -> Self {
        self.team_members.insert(team_id, members);
        self
    }

    /// Refs `show` was called with, in call order.
    pub fn shown(&self) -> Vec<String> {
        self.shown.borrow().clone()
    }

    pub fn with_diff(mut self, reference: &str, answer: Result<String, GeectlError>) -> Self {
        self.diff_answers.push((reference.to_string(), answer));
        self
    }

    pub fn with_build(
        mut self,
        project: &str,
        package: &str,
        answer: Result<BuildResults, GeectlError>,
    ) -> Self {
        self.build_answers
            .push((format!("{project}/{package}"), answer));
        self
    }

    pub fn with_maintainers(
        mut self,
        project: &str,
        package: &str,
        answer: Result<Vec<NamedRole>, GeectlError>,
    ) -> Self {
        self.maintainers_answers
            .push((format!("{project}/{package}"), answer));
        self
    }

    pub fn with_project_maintainers(
        mut self,
        project: &str,
        answer: Result<Vec<NamedRole>, GeectlError>,
    ) -> Self {
        self.project_maintainers_answers
            .push((project.to_string(), answer));
        self
    }

    pub fn with_maintainership(
        mut self,
        owner: &str,
        repo: &str,
        answer: Result<Maintainership, GeectlError>,
    ) -> Self {
        self.maintainership_answers
            .push(((owner.to_string(), repo.to_string()), answer));
        self
    }

    pub fn with_comments(mut self, reference: &str, comments: Vec<ReviewComment>) -> Self {
        self.comments_answers
            .push((reference.to_string(), comments));
        self
    }

    pub fn with_comments_error(mut self, reference: &str, error: GeectlError) -> Self {
        self.comments_errors.push((reference.to_string(), error));
        self
    }

    /// The comments this fake posted, as (ref, comment) pairs,
    /// in posting order.
    pub fn posted(&self) -> Vec<(String, ReviewComment)> {
        self.posted_comments.borrow().clone()
    }

    pub fn whoami_calls(&self) -> u32 {
        self.whoami_calls.get()
    }

    pub fn list_files_calls(&self) -> u32 {
        self.list_files_calls.get()
    }

    pub fn build_calls(&self) -> u32 {
        self.build_calls.get()
    }

    pub fn maintainers_calls(&self) -> u32 {
        self.maintainers_calls.get()
    }

    pub fn source_file_calls(&self) -> u32 {
        self.source_file_calls.get()
    }

    /// The request-changes calls this fake served, as (ref,
    /// message, commit) in call order.
    pub fn requested(&self) -> Vec<RequestedChange> {
        self.requested_changes.borrow().clone()
    }

    /// The searches this fake served, in order, so a test pins
    /// the query a leg lists with (the reviewer filter) and the
    /// groups carried alongside it.
    pub fn searches(&self) -> Vec<(PullRequestSearch, Vec<String>)> {
        self.searches.borrow().clone()
    }

    /// The answer a recorded search serves: the per-backend
    /// answer wins for its backend, else the fake error or the
    /// default results. Shared by `search` and
    /// `search_with_reviewer_groups` so both record the same way.
    fn serve_search(
        &self,
        query: &PullRequestSearch,
    ) -> Result<Vec<PullRequestSummary>, GeectlError> {
        // Every production search scopes to one backend (the
        // discovery legs and the registry sources all pass
        // `backend: Some(...)`), so an unscoped search is a test
        // bug: fail loudly instead of silently answering with the
        // default results.
        if query.backend.is_none() {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                "unscoped search: pass a backend",
            ));
        }
        // A per-backend answer wins for its backend: the
        // discovery tests scope a search to one backend.
        if let Some(backend) = query.backend {
            for (stored, answer) in &self.search_by_backend {
                if *stored == backend {
                    return match answer {
                        Ok(results) => Ok(results.clone()),
                        Err(e) => {
                            Err(GeectlError::new(e.kind(), e.to_string())
                                .with_status_opt(e.status()))
                        }
                    };
                }
            }
        }
        if let Some((call, e)) = &self.search_error_on_call
            && *call == self.searches.borrow().len()
        {
            return Err(GeectlError::new(e.kind(), e.to_string()).with_status_opt(e.status()));
        }
        match &self.search_error {
            Some(e) => Err(GeectlError::new(e.kind(), e.to_string()).with_status_opt(e.status())),
            None => Ok(self.search_results.clone()),
        }
    }
}

impl PullRequestSource for FakeSource {
    fn search(&self, query: &PullRequestSearch) -> Result<Vec<PullRequestSummary>, GeectlError> {
        self.searches.borrow_mut().push((query.clone(), Vec::new()));
        self.serve_search(query)
    }

    fn search_with_reviewer_groups(
        &self,
        query: &PullRequestSearch,
        reviewer_groups: &[String],
    ) -> Result<Vec<PullRequestSummary>, GeectlError> {
        self.searches
            .borrow_mut()
            .push((query.clone(), reviewer_groups.to_vec()));
        self.serve_search(query)
    }

    fn show(&self, reference: &PullRequestRef) -> Result<PullRequest, GeectlError> {
        let key = reference.to_string();
        self.shown.borrow_mut().push(key.clone());
        self.show_calls.set(self.show_calls.get() + 1);
        if let Some(e) = &self.show_error {
            return Err(GeectlError::new(e.kind(), e.to_string()).with_status_opt(e.status()));
        }
        if self.fail_show_on_call.get() == Some(self.show_calls.get()) {
            return Err(GeectlError::new(
                ErrorKind::ServerError,
                format!(
                    "fake source fails show #{key} on call {}",
                    self.show_calls.get()
                ),
            ));
        }
        // A per-call answer overrides the generic one for its
        // call: the re-show reads the request a second time,
        // and a test drives the second read with a moved head.
        for (stored_call, stored, answer) in &self.show_on_call_answers {
            if *stored_call == self.show_calls.get() && *stored == key {
                return match answer {
                    Ok(pr) => {
                        let mut pr = pr.clone();
                        if !self.suppress_posted_reviews {
                            pr.reviews.extend(
                                self.requested_reviews
                                    .borrow()
                                    .iter()
                                    .filter(|(stored, _)| *stored == key)
                                    .map(|(_, opinion)| opinion.clone()),
                            );
                        }
                        Ok(pr)
                    }
                    Err(e) => {
                        Err(GeectlError::new(e.kind(), e.to_string()).with_status_opt(e.status()))
                    }
                };
            }
        }
        for (stored, answer) in &self.show_answers {
            if *stored == key {
                return match answer {
                    Ok(pr) => {
                        let mut pr = pr.clone();
                        // Reviews recorded by request_changes
                        // on this ref are visible to later
                        // reads, as on the real server, unless
                        // the test suppresses them to exercise
                        // the post-read mismatch path.
                        if !self.suppress_posted_reviews {
                            pr.reviews.extend(
                                self.requested_reviews
                                    .borrow()
                                    .iter()
                                    .filter(|(stored, _)| *stored == key)
                                    .map(|(_, opinion)| opinion.clone()),
                            );
                        }
                        Ok(pr)
                    }
                    Err(e) => {
                        Err(GeectlError::new(e.kind(), e.to_string()).with_status_opt(e.status()))
                    }
                };
            }
        }
        Err(GeectlError::new(
            ErrorKind::NotFound,
            format!("fake source has no show answer for {key}"),
        ))
    }

    fn diff(&self, reference: &PullRequestRef) -> Result<String, GeectlError> {
        let key = reference.to_string();
        for (stored, answer) in &self.diff_answers {
            if *stored == key {
                return match answer {
                    Ok(text) => Ok(text.clone()),
                    Err(e) => {
                        Err(GeectlError::new(e.kind(), e.to_string()).with_status_opt(e.status()))
                    }
                };
            }
        }
        Err(GeectlError::new(
            ErrorKind::NotFound,
            format!("fake source has no diff answer for {key}"),
        ))
    }

    fn build_results(&self, project: &str, package: &str) -> Result<BuildResults, GeectlError> {
        self.build_calls.set(self.build_calls.get() + 1);
        let key = format!("{project}/{package}");
        for (stored, answer) in &self.build_answers {
            if *stored == key {
                return match answer {
                    Ok(matrix) => Ok(matrix.clone()),
                    Err(e) => {
                        Err(GeectlError::new(e.kind(), e.to_string()).with_status_opt(e.status()))
                    }
                };
            }
        }
        Err(GeectlError::new(
            ErrorKind::NotFound,
            format!("fake source has no build answer for {key}"),
        ))
    }

    fn maintainers(&self, project: &str, package: &str) -> Result<Vec<NamedRole>, GeectlError> {
        self.maintainers_calls.set(self.maintainers_calls.get() + 1);
        let key = format!("{project}/{package}");
        for (stored, answer) in &self.maintainers_answers {
            if *stored == key {
                return match answer {
                    Ok(maintainers) => Ok(maintainers.clone()),
                    Err(e) => {
                        Err(GeectlError::new(e.kind(), e.to_string()).with_status_opt(e.status()))
                    }
                };
            }
        }
        // No can for this package: the package has no maintainers
        // on record, which reads No — never UNKNOWN. A failed read
        // must be canned explicitly (see `user_maintains_package`:
        // a read error reads UNKNOWN, an empty list reads No).
        Ok(Vec::new())
    }

    fn project_maintainers(&self, project: &str) -> Result<Vec<NamedRole>, GeectlError> {
        let key = project.to_string();
        for (stored, answer) in &self.project_maintainers_answers {
            if *stored == key {
                return match answer {
                    Ok(maintainers) => Ok(maintainers.clone()),
                    Err(e) => {
                        Err(GeectlError::new(e.kind(), e.to_string()).with_status_opt(e.status()))
                    }
                };
            }
        }
        Err(GeectlError::new(
            ErrorKind::NotFound,
            format!("fake source has no project maintainers answer for {key}"),
        ))
    }

    fn maintainership(&self, owner: &str, repo: &str) -> Result<Maintainership, GeectlError> {
        for ((stored_owner, stored_repo), answer) in &self.maintainership_answers {
            if stored_owner == owner && stored_repo == repo {
                return match answer {
                    Ok(file) => Ok(file.clone()),
                    Err(e) => {
                        Err(GeectlError::new(e.kind(), e.to_string()).with_status_opt(e.status()))
                    }
                };
            }
        }
        Err(GeectlError::new(
            ErrorKind::NotFound,
            format!("fake source has no maintainership answer for {owner}/{repo}"),
        ))
    }

    fn comment(
        &self,
        reference: &PullRequestRef,
        body: &str,
        dry_run: &geectl::obs::DryRun,
    ) -> Result<Option<ReviewComment>, GeectlError> {
        if self.fail_comment.get() {
            return Err(GeectlError::new(
                ErrorKind::ServerError,
                "fake source fails comment",
            ));
        }
        if dry_run.enabled() {
            return Ok(None);
        }
        let id = self.next_comment_id.get() + 1;
        self.next_comment_id.set(id);
        let comment = ReviewComment {
            id,
            author: "freshcrab".to_string(),
            created: "0".to_string(),
            body: body.to_string(),
            parent_id: None,
            diff_target: None,
            diff_file: None,
            diff_line: None,
        };
        self.posted_comments
            .borrow_mut()
            .push((reference.to_string(), comment.clone()));
        Ok(Some(comment))
    }

    fn comments(&self, reference: &PullRequestRef) -> Result<Vec<ReviewComment>, GeectlError> {
        let key = reference.to_string();
        for (stored, error) in &self.comments_errors {
            if *stored == key {
                return Err(GeectlError::new(error.kind(), error.to_string())
                    .with_status_opt(error.status()));
            }
        }
        let mut comments: Vec<ReviewComment> = self
            .comments_answers
            .iter()
            .find(|(stored, _)| *stored == key)
            .map(|(_, comments)| comments.clone())
            .unwrap_or_default();
        comments.extend(
            self.posted_comments
                .borrow()
                .iter()
                .filter(|(stored, _)| *stored == key)
                .map(|(_, comment)| comment.clone()),
        );
        Ok(comments)
    }

    fn request_changes(
        &self,
        reference: &PullRequestRef,
        message: Option<&str>,
        commit: Option<&str>,
        dry_run: &geectl::obs::DryRun,
    ) -> Result<Option<ReviewOpinion>, GeectlError> {
        if dry_run.enabled() {
            return Ok(None);
        }
        self.requested_changes.borrow_mut().push((
            reference.to_string(),
            message.map(str::to_string),
            commit.map(str::to_string),
        ));
        // The reviewer is the form geectl returns: `user
        // <login>` on OBS, the bare login on Gitea.
        let reviewer = match reference {
            PullRequestRef::Obs(_) => "user freshcrab".to_string(),
            PullRequestRef::Gitea { .. } => "freshcrab".to_string(),
        };
        let opinion = ReviewOpinion {
            reviewer,
            team_id: None,
            group: None,
            event_id: None,
            commit_id: commit.map(str::to_string),
            state: OpinionState::ChangesRequested,
            comment: message.unwrap_or_default().to_string(),
            when: None,
        };
        // The server flips the state on the existing review
        // element (keeping its other by_*), so a later read
        // shows the element's describe() string, not the
        // single-target reviewer geectl returns. Record the
        // posted review with the ask's full reviewer string
        // when the show answer carries an Asked review naming
        // the acting user as one part among several; the
        // returned opinion keeps geectl's form.
        let mut visible = opinion.clone();
        for (stored, answer) in &self.show_answers {
            if *stored == reference.to_string() {
                if let Ok(pr) = answer
                    && let Some(asked) = pr.reviews.iter().find(|r| {
                        r.state == OpinionState::Asked
                            && r.reviewer
                                .split(", ")
                                .any(|part| part == visible.reviewer.as_str())
                    })
                {
                    visible.reviewer = asked.reviewer.clone();
                }
                break;
            }
        }
        self.requested_reviews
            .borrow_mut()
            .push((reference.to_string(), visible));
        Ok(Some(opinion))
    }

    fn obs_request(&self, id: u64) -> Result<Request, GeectlError> {
        for (stored, answer) in &self.obs_request_answers {
            if *stored == id {
                return match answer {
                    Ok(request) => Ok(request.clone()),
                    Err(e) => {
                        Err(GeectlError::new(e.kind(), e.to_string()).with_status_opt(e.status()))
                    }
                };
            }
        }
        Err(GeectlError::new(
            ErrorKind::NotFound,
            format!("fake source has no obs_request answer for {id}"),
        ))
    }

    fn action_diffs(
        &self,
        reference: &PullRequestRef,
    ) -> Result<Vec<PullRequestActionDiff>, GeectlError> {
        for (stored, answer) in &self.action_diffs_answers {
            if stored == &reference.to_string() {
                return match answer {
                    Ok(diffs) => Ok(diffs.clone()),
                    Err(e) => {
                        Err(GeectlError::new(e.kind(), e.to_string()).with_status_opt(e.status()))
                    }
                };
            }
        }
        Err(GeectlError::new(
            ErrorKind::NotFound,
            format!("fake source has no action_diffs answer for {reference}"),
        ))
    }

    fn list_files(
        &self,
        project: &str,
        package: &str,
        rev: Option<&str>,
    ) -> Result<DirectoryListing, GeectlError> {
        self.list_files_calls.set(self.list_files_calls.get() + 1);
        for ((stored_project, stored_package, stored_rev), answer) in &self.list_files_answers {
            if stored_project == project
                && stored_package == package
                && stored_rev.as_deref() == rev
            {
                return match answer {
                    Ok(listing) => Ok(listing.clone()),
                    Err(e) => {
                        Err(GeectlError::new(e.kind(), e.to_string()).with_status_opt(e.status()))
                    }
                };
            }
        }
        Err(GeectlError::new(
            ErrorKind::NotFound,
            format!("fake source has no list_files answer for {project}/{package}"),
        ))
    }

    fn source_file_capped(
        &self,
        project: &str,
        package: &str,
        file: &str,
        rev: Option<&str>,
        max_bytes: usize,
    ) -> Result<String, GeectlError> {
        self.source_file_calls.set(self.source_file_calls.get() + 1);
        // The cap refuses like geectl's `cat_capped`: canned
        // text over the cap is a `ContentTooLarge`, never the
        // whole text. The canned text stands in for the
        // encoded bytes, so its length is what the cap bounds.
        let capped = |text: &str| -> Result<String, GeectlError> {
            if text.len() > max_bytes {
                Err(GeectlError::new(
                    ErrorKind::ContentTooLarge,
                    format!("file {project}/{package}/{file} exceeds the {max_bytes}-byte cap"),
                ))
            } else {
                Ok(text.to_string())
            }
        };
        for ((stored_project, stored_package, stored_file, stored_rev), answer) in
            &self.source_file_answers
        {
            if stored_project == project
                && stored_package == package
                && stored_file == file
                && stored_rev.as_deref() == rev
            {
                return match answer {
                    Ok(text) => capped(text),
                    Err(e) => {
                        Err(GeectlError::new(e.kind(), e.to_string()).with_status_opt(e.status()))
                    }
                };
            }
        }
        if let Some(text) = &self.source_file_default {
            return capped(text);
        }
        Err(GeectlError::new(
            ErrorKind::NotFound,
            format!("fake source has no source_file_capped answer for {project}/{package}/{file}"),
        ))
    }

    fn source_file_bytes_capped(
        &self,
        project: &str,
        package: &str,
        file: &str,
        rev: Option<&str>,
        max_bytes: usize,
    ) -> Result<Vec<u8>, GeectlError> {
        for ((stored_project, stored_package, stored_file, stored_rev), bytes) in
            &self.source_file_bytes_answers
        {
            if stored_project == project
                && stored_package == package
                && stored_file == file
                && stored_rev.as_deref() == rev
            {
                if bytes.len() > max_bytes {
                    return Err(GeectlError::new(
                        ErrorKind::ContentTooLarge,
                        format!("file {project}/{package}/{file} exceeds the {max_bytes}-byte cap"),
                    ));
                }
                return Ok(bytes.clone());
            }
        }
        // Fall back to the text answer's bytes.
        self.source_file_capped(project, package, file, rev, max_bytes)
            .map(String::into_bytes)
    }

    fn expand_link(
        &self,
        project: &str,
        package: &str,
        rev: Option<&str>,
    ) -> Result<ExpandedLink, GeectlError> {
        for ((stored_project, stored_package, stored_rev), answer) in &self.expand_link_answers {
            if stored_project == project
                && stored_package == package
                && stored_rev.as_deref() == rev
            {
                return match answer {
                    Ok(expanded) => Ok(expanded.clone()),
                    Err(e) => {
                        Err(GeectlError::new(e.kind(), e.to_string()).with_status_opt(e.status()))
                    }
                };
            }
        }
        Err(GeectlError::new(
            ErrorKind::NotFound,
            format!("fake source has no expand_link answer for {project}/{package}"),
        ))
    }

    fn whoami(&self) -> Result<GiteaUser, GeectlError> {
        self.whoami_calls.set(self.whoami_calls.get() + 1);
        Ok(GiteaUser {
            login: self.whoami_login.clone(),
            full_name: String::new(),
            email: String::new(),
        })
    }

    fn is_team_member(&self, team_id: i64, login: &str) -> Result<bool, GeectlError> {
        self.team_member_calls.set(self.team_member_calls.get() + 1);
        for ((stored_id, stored_login), answer) in &self.team_member_answers {
            if *stored_id == team_id && *stored_login == login {
                return match answer {
                    Ok(member) => Ok(*member),
                    Err(e) => {
                        Err(GeectlError::new(e.kind(), e.to_string()).with_status_opt(e.status()))
                    }
                };
            }
        }
        if let Some(members) = self.team_members.get(&team_id) {
            return Ok(members.iter().any(|member| member == login));
        }
        // No can for this team: nobody is recorded as a member,
        // which reads false — matching the real client, which maps
        // a NotFound membership read to Ok(false). A failing read
        // must be canned explicitly.
        Ok(false)
    }

    fn group_members(&self, group: &str) -> Result<Vec<String>, GeectlError> {
        self.group_members_calls
            .set(self.group_members_calls.get() + 1);
        for (stored, answer) in &self.group_members_answers {
            if *stored == group {
                return match answer {
                    Ok(members) => Ok(members.clone()),
                    Err(e) => {
                        Err(GeectlError::new(e.kind(), e.to_string()).with_status_opt(e.status()))
                    }
                };
            }
        }
        Err(GeectlError::new(
            ErrorKind::NotFound,
            format!("fake source has no group members answer for {group}"),
        ))
    }

    fn group_list(&self) -> Result<Vec<String>, GeectlError> {
        self.group_list_calls.set(self.group_list_calls.get() + 1);
        if let Some(error) = &self.group_list_error {
            return Err(
                GeectlError::new(error.kind(), error.to_string()).with_status_opt(error.status())
            );
        }
        if let Some(next) = self.group_list_sequence.borrow_mut().pop_front() {
            return Ok(next);
        }
        Ok(self.group_list_answer.clone())
    }
}

/// The project-meta read over the same canned source: the
/// discovery checks read project maintainers, scmsync, and
/// reviewers through it. No test cans these answers, so the
/// defaults are the unset-key answers: no maintainers,
/// scmsync present, no reviewers.
impl ProjectMetaRead for FakeSource {
    fn project_maintainers(
        &self,
        project: &str,
        _memberships: &GroupMembershipCache,
    ) -> Result<std::collections::BTreeSet<String>, GeectlError> {
        for (stored, logins) in &self.project_maintainers_meta {
            if stored == project {
                return Ok(logins.iter().cloned().collect());
            }
        }
        Ok(std::collections::BTreeSet::new())
    }

    fn project_has_scmsync(&self, _project: &str) -> Result<bool, GeectlError> {
        Ok(true)
    }

    fn reviewers(&self, _project: &str, _package: &str) -> Result<Vec<String>, GeectlError> {
        Ok(Vec::new())
    }
}

/// A canned gateway for one Factory package: a devel project, a
/// devel version, and an open-SR answer. (Test-only: the worker
/// and dispatcher suites shared a copy each, the dispatcher's
/// taking an ignored package argument.)
#[cfg(test)]
pub(crate) fn gateway_for_foo(devel_version: &str, open_sr: bool) -> FakeObsGateway {
    let mut gateway = FakeObsGateway::new();
    // Explicit complete-listing fixture: this canned world is
    // the green-gate world, so the duplicated-binaries and
    // installcheck legs carry complete evidence here — stated,
    // not the default fake masking either geectl dependency.
    gateway.complete_gate_listings();
    gateway.acting_login = Some("scarabeus_iv".to_string());
    gateway.devel_project = Ok(Some((
        "devel:languages:python".to_string(),
        "foo".to_string(),
    )));
    // The server-side target for the fixture: no link on
    // Factory foo, so the devel pair the step-1 lookup
    // already resolved.
    gateway.resolve_changelog_target_server = Ok(Some((
        "devel:languages:python".to_string(),
        "foo".to_string(),
    )));
    gateway.devel_version = Ok(Some(devel_version.to_string()));
    gateway.has_open_sr = Ok(open_sr);
    gateway
}

/// One project repository definition for the canned Leap
/// gateways: name, architectures, rebuild paths.
#[cfg(test)]
pub(crate) fn repository(
    name: &str,
    arch: &[&str],
    paths: &[(&str, &str)],
) -> geectl::obs::Repository {
    geectl::obs::Repository {
        name: name.to_string(),
        arch: arch.iter().map(|a| a.to_string()).collect(),
        paths: paths
            .iter()
            .map(|(project, repository)| (project.to_string(), repository.to_string()))
            .collect(),
        rebuild: None,
        block: None,
        linkedbuild: None,
        downloads: Vec::new(),
        release_targets: Vec::new(),
        hostsystem: Vec::new(),
    }
}

/// One settled build-results matrix: `package` at `code` in
/// `project`'s `repository`, published and non-dirty. The
/// shape the daemon gate's build leg credits; forged-claim
/// probes pin a failed matrix through `build_results_by_key`.
#[cfg(test)]
pub(crate) fn build_matrix(
    project: &str,
    repository: &str,
    package: &str,
    code: &str,
) -> geectl::obs::BuildResults {
    geectl::obs::BuildResults {
        state: None,
        results: vec![geectl::obs::BuildResult {
            project: project.to_string(),
            repository: repository.to_string(),
            arch: "x86_64".to_string(),
            code: "published".to_string(),
            state: "published".to_string(),
            dirty: false,
            details: None,
            statuses: vec![geectl::obs::PackageBuildStatus {
                package: package.to_string(),
                code: code.to_string(),
                details: None,
            }],
        }],
    }
}

/// A canned gateway for a Leap 16.0 `foo`: the pool resolution
/// and Gitea login the Gitea arm reads, and no OBS instances
/// (a git-maintained release has none).
#[cfg(test)]
pub(crate) fn gateway_for_leap_16_foo() -> FakeObsGateway {
    let mut gateway = FakeObsGateway::new();
    // Explicit complete-listing fixture: this canned world is
    // the green-gate world, so the duplicated-binaries and
    // installcheck legs carry complete evidence here — stated,
    // not the default fake masking either geectl dependency.
    gateway.complete_gate_listings();
    gateway.acting_login = Some("scarabeus_iv".to_string());
    // Production repository shape: the Leap release project
    // builds in `standard`; the candidate branch project
    // carries the specified repository against it.
    gateway.repositories_by_project.borrow_mut().insert(
        "openSUSE:Leap:16.0".to_string(),
        Ok(vec![repository(
            "standard",
            &["x86_64", "aarch64", "ppc64le"],
            &[("openSUSE:Leap:16.0", "standard")],
        )]),
    );
    gateway.repositories_by_project.borrow_mut().insert(
        "home:scarabeus_iv:branches:foo-2.0".to_string(),
        Ok(vec![repository(
            "openSUSE_Leap_16.0",
            &["x86_64", "aarch64", "ppc64le"],
            &[("openSUSE:Leap:16.0", "standard")],
        )]),
    );
    // The candidate build the daemon gate reads: settled
    // succeeded in the specified repository, the only
    // maintenance build evidence the gate credits.
    gateway.build_results_by_key.insert(
        (
            "home:scarabeus_iv:branches:foo-2.0".to_string(),
            "foo".to_string(),
        ),
        Ok(build_matrix(
            "home:scarabeus_iv:branches:foo-2.0",
            "openSUSE_Leap_16.0",
            "foo",
            "succeeded",
        )),
    );
    gateway.maintenance_pool = Ok(PoolResolution {
        owner: "pool".to_string(),
        repo: "foo".to_string(),
        branch: "slfo-1.2".to_string(),
        head: "abc123def456".to_string(),
    });
    gateway.gitea_login = Ok("scarabeus_iv".to_string());
    gateway.maintenance_branch_gitea = Ok(None);
    gateway
}

/// The SLE 15 SP6 maintained instance for `foo`: the source
/// project is the proven update project, and the branch
/// project is the listing's target project.
#[cfg(test)]
pub(crate) fn sle_15_sp6_instance() -> MaintainedInstance {
    MaintainedInstance {
        source_project: "SUSE:SLE-15-SP6:Update".to_string(),
        source_package: "foo".to_string(),
        devel_project: Some("devel:languages:python".to_string()),
        devel_package: Some("foo".to_string()),
        target_project: "home:scarabeus_iv:branches:OBS_Maintained:foo".to_string(),
        target_package: "foo.SUSE_SLE-15-SP6_Update".to_string(),
    }
}

/// The SLE 12 SP5 maintained instance for `foo` (no devel
/// project).
#[cfg(test)]
pub(crate) fn sle_12_sp5_instance() -> MaintainedInstance {
    MaintainedInstance {
        source_project: "SUSE:SLE-12-SP5:Update".to_string(),
        source_package: "foo".to_string(),
        devel_project: None,
        devel_package: None,
        target_project: "home:scarabeus_iv:branches:OBS_Maintained:foo".to_string(),
        target_package: "foo.SUSE_SLE-12-SP5_Update".to_string(),
    }
}

/// Pin the OBS files for the canned Factory `foo`: the branch
/// package in the per-submission branch project carrying
/// `branch_spec`/`branch_changes`, and the devel package
/// carrying `target_spec`/`target_changes`, with both listings
/// keyed apart so the grader verifies each snapshot against
/// its own listing.
#[cfg(test)]
pub(crate) fn can_factory_foo_files(
    gateway: &mut FakeObsGateway,
    branch_spec: &str,
    branch_changes: &str,
    target_spec: &str,
    target_changes: &str,
) {
    let listing = |spec: &str, changes: &str| {
        let source = spec
            .lines()
            .find_map(|line| line.strip_prefix("Source0:"))
            .map(|value| value.trim().rsplit('/').next().unwrap_or("").to_string())
            .unwrap_or_else(|| "foo-1.9.tar.gz".to_string());
        BTreeMap::from([
            ("foo.spec".to_string(), crate::worker::obs_content_md5(spec)),
            (
                "foo.changes".to_string(),
                crate::worker::obs_content_md5(changes),
            ),
            (source, crate::worker::obs_content_md5("tarball")),
        ])
    };
    gateway.source_files = Ok(listing(branch_spec, branch_changes));
    gateway.source_files_by_key.insert(
        ("devel:languages:python".to_string(), "foo".to_string()),
        listing(target_spec, target_changes),
    );
    for (project, spec, changes) in [
        (
            "home:scarabeus_iv:branches:foo-2.0",
            branch_spec,
            branch_changes,
        ),
        ("devel:languages:python", target_spec, target_changes),
    ] {
        gateway.source_file_by_key.insert(
            (
                project.to_string(),
                "foo".to_string(),
                "foo.spec".to_string(),
            ),
            spec.to_string(),
        );
        gateway.source_file_by_key.insert(
            (
                project.to_string(),
                "foo".to_string(),
                "foo.changes".to_string(),
            ),
            changes.to_string(),
        );
    }
}

/// Pin the Gitea files for the canned Leap 16.0 `foo`: the fix
/// branch in the acting login's fork (`foo-leap-16.0`) carrying
/// `branch_spec`/`branch_changes`, and the pool base
/// (`pool/foo` on `slfo-1.2`) carrying
/// `target_spec`/`target_changes`, with both listings keyed
/// apart so the grader verifies each snapshot against its own
/// listing. Listing hashes are git blob SHAs, as the Gitea arm
/// reads them.
#[cfg(test)]
pub(crate) fn can_leap_16_gitea_foo_files(
    gateway: &mut FakeObsGateway,
    branch_spec: &str,
    branch_changes: &str,
    target_spec: &str,
    target_changes: &str,
) {
    let listing = |spec: &str, changes: &str| {
        let version = spec
            .lines()
            .find_map(|line| line.strip_prefix("Version:"))
            .map(str::trim)
            .unwrap_or("1.9");
        let tarball = format!("foo-{version}.tar.gz");
        BTreeMap::from([
            ("foo.spec".to_string(), crate::worker::gitea_blob_sha(spec)),
            (
                "foo.changes".to_string(),
                crate::worker::gitea_blob_sha(changes),
            ),
            (
                tarball.clone(),
                crate::worker::gitea_blob_sha(&format!("tarball:{tarball}")),
            ),
        ])
    };
    gateway.gitea_branch_files = Ok(listing(branch_spec, branch_changes));
    gateway.gitea_branch_files_by_key.insert(
        (
            "pool".to_string(),
            "foo".to_string(),
            "slfo-1.2".to_string(),
        ),
        listing(target_spec, target_changes),
    );
    for (owner, branch, spec, changes) in [
        ("scarabeus_iv", "foo-leap-16.0", branch_spec, branch_changes),
        ("pool", "slfo-1.2", target_spec, target_changes),
    ] {
        gateway.gitea_file_by_key.insert(
            (
                owner.to_string(),
                "foo".to_string(),
                branch.to_string(),
                "foo.spec".to_string(),
            ),
            spec.to_string(),
        );
        gateway.gitea_file_by_key.insert(
            (
                owner.to_string(),
                "foo".to_string(),
                branch.to_string(),
                "foo.changes".to_string(),
            ),
            changes.to_string(),
        );
    }
}

/// Test double for the daemon spec-cleaner step: the branch
/// specs read clean, so gate tests that are not about
/// spec-cleaner do not spawn the container. Forged-claim
/// probes inject their own runner through
/// `Worker::with_spec_cleaner_runner`.
pub struct CleanSpecCleaner;

impl crate::gates::SpecCleanerRunner for CleanSpecCleaner {
    fn clean(&self, specs: &[crate::gates::SpecFileInput]) -> crate::gates::SpecCleanerOutcome {
        crate::gates::SpecCleanerOutcome {
            files: specs
                .iter()
                .map(|spec| crate::gates::CleanedSpecFile {
                    name: spec.name.clone(),
                    cleaned: spec.text.clone(),
                    diff: String::new(),
                    changed: false,
                })
                .collect(),
            verdict: crate::gates::CheckOutcome::Pass,
        }
    }
}

/// The shared clean spec-cleaner test double.
pub static CLEAN_SPEC_CLEANER: CleanSpecCleaner = CleanSpecCleaner;

/// Test double for the daemon rpmcrab leg: the run reads
/// clean, counters reconciling exactly with the inputs it
/// was handed (packages the `.rpm` inputs, specfiles the
/// `.spec` inputs), so gate tests that are not about
/// rpmcrab do not exec the pinned tool. Forged-claim probes
/// inject their own runner through
/// `Worker::with_rpmcrab_runner`.
pub struct CleanRpmcrab;

impl crate::gates::RpmcrabRunner for CleanRpmcrab {
    fn run(&self, inputs: &[std::path::PathBuf]) -> Result<crate::gates::RpmcrabRun, String> {
        let count = |suffix: &str| {
            inputs
                .iter()
                .filter(|path| {
                    path.file_name()
                        .and_then(|name| name.to_str())
                        .is_some_and(|name| name.to_ascii_lowercase().ends_with(suffix))
                })
                .count() as u64
        };
        Ok(crate::gates::RpmcrabRun {
            tool: "rpmcrab 0.4.8".to_string(),
            metrics: crate::api_dto::RpmcrabMetricsDto {
                checks_run: 10,
                checks_skipped: 0,
                packages_parsed: count(".rpm"),
                specfiles_parsed: count(".spec"),
                parse_failures: 0,
                findings_error: 0,
                findings_warning: 0,
                findings_info: 0,
                findings_filtered: 0,
            },
        })
    }
}

/// The shared clean rpmcrab test double.
pub static CLEAN_RPMCRAB: CleanRpmcrab = CleanRpmcrab;

/// Test double for the daemon grader: a clean GO bound to the
/// request's exact tree and evidence, so gate tests that are
/// not about grading do not spawn a container. Forged-claim
/// probes inject their own grader through
/// `Worker::with_daemon_grader`.
pub struct CleanGrader;

impl crate::grader::DaemonGrader for CleanGrader {
    fn grade(&self, request: &crate::grader::GraderRequest<'_>) -> crate::grader::GradeOutcome {
        let evidence = crate::grader::DaemonGraderEvidence {
            tree: request.tree.clone(),
            evidence_digest: request.evidence_digest(),
            tree_digest: crate::grader::evidence_tree_digest(
                &request.tree,
                request.identity,
                request.stamped_files,
            ),
            grader: "daemon-grader:test".to_string(),
            tool: "test grader".to_string(),
            model: "test/model".to_string(),
        };
        crate::grader::GradeOutcome::spawned(
            crate::worker::OcrVerdict::go(
                request.tree.clone(),
                "daemon-grader:test".to_string(),
                Some("test/model".to_string()),
                "2026-12-23T00:00:00Z".to_string(),
            )
            .and_then(|verdict| verdict.with_daemon_evidence(evidence)),
        )
    }

    fn model(&self) -> Option<&str> {
        Some("test/model")
    }
}

/// The shared clean daemon-grader test double.
pub static CLEAN_GRADER: CleanGrader = CleanGrader;

/// Daemon-grader double returning GO with one nit, bound like
/// [`CleanGrader`].
pub struct NitsGrader;

impl crate::grader::DaemonGrader for NitsGrader {
    fn grade(&self, request: &crate::grader::GraderRequest<'_>) -> crate::grader::GradeOutcome {
        let evidence = crate::grader::DaemonGraderEvidence {
            tree: request.tree.clone(),
            evidence_digest: request.evidence_digest(),
            tree_digest: crate::grader::evidence_tree_digest(
                &request.tree,
                request.identity,
                request.stamped_files,
            ),
            grader: "daemon-grader:test".to_string(),
            tool: "test grader".to_string(),
            model: "test/model".to_string(),
        };
        crate::grader::GradeOutcome::spawned(
            crate::worker::OcrVerdict::go_with_nits(
                request.tree.clone(),
                "daemon-grader:test".to_string(),
                Some("test/model".to_string()),
                "2026-12-23T00:00:00Z".to_string(),
                vec![crate::worker::OcrFinding {
                    file: "foo.spec".to_string(),
                    line: 3,
                    evidence: "trailing whitespace".to_string(),
                    grade: crate::worker::OcrGrade::Nit,
                }],
            )
            .and_then(|verdict| verdict.with_daemon_evidence(evidence)),
        )
    }

    fn model(&self) -> Option<&str> {
        Some("test/model")
    }
}

pub static NITS_GRADER: NitsGrader = NitsGrader;

/// A daemon-proven GO verdict bound to `entry`'s gate stamp:
/// the fixture shape the worker gate + dispatcher record, for
/// submitter/status tests that file a stamped filing.
pub fn daemon_go_verdict(entry: &crate::queue::QueueEntry) -> crate::worker::OcrVerdict {
    daemon_verdict(entry, Vec::new())
}

/// A daemon-proven GO-with-nits verdict bound to the stamp.
pub fn daemon_nits_verdict(entry: &crate::queue::QueueEntry) -> crate::worker::OcrVerdict {
    daemon_verdict(
        entry,
        vec![crate::worker::OcrFinding {
            file: "foo.changes".to_string(),
            line: 3,
            evidence: "trailing whitespace".to_string(),
            grade: crate::worker::OcrGrade::Nit,
        }],
    )
}

fn daemon_verdict(
    entry: &crate::queue::QueueEntry,
    findings: Vec<crate::worker::OcrFinding>,
) -> crate::worker::OcrVerdict {
    let stamp = entry.gate_stamp.as_ref().expect("stamped entry");
    let evidence = crate::grader::DaemonGraderEvidence {
        tree: stamp.tree.clone(),
        evidence_digest: stamp
            .adversarial_evidence_digest()
            .unwrap_or(TEST_GRADER_EVIDENCE_DIGEST)
            .to_string(),
        tree_digest: crate::grader::evidence_tree_digest(
            &stamp.tree,
            &stamp.identity,
            &stamp.files,
        ),
        grader: "daemon-grader:test".to_string(),
        tool: "test grader".to_string(),
        model: "test/model".to_string(),
    };
    crate::worker::OcrVerdict::go_with_nits(
        stamp.tree.clone(),
        "daemon-grader:test".to_string(),
        Some("test/model".to_string()),
        "2026-12-23T00:00:00Z".to_string(),
        findings,
    )
    .expect("daemon verdict")
    .with_daemon_evidence(evidence)
    .expect("bound daemon verdict")
}

/// A daemon-proven-shaped clean GO for `tree` with no stamp
/// binding: the forged/claimed shape. Proof classification
/// and graduation require stamp binding, so this fixture
/// classifies attested wherever it is recorded.
pub fn daemon_go_for_tree(tree: &str) -> crate::worker::OcrVerdict {
    let evidence = crate::grader::DaemonGraderEvidence {
        tree: tree.to_string(),
        evidence_digest: TEST_GRADER_EVIDENCE_DIGEST.to_string(),
        tree_digest: "d".repeat(64),
        grader: "daemon-grader:test".to_string(),
        tool: "test grader".to_string(),
        model: "test/model".to_string(),
    };
    crate::worker::OcrVerdict::go(
        tree.to_string(),
        "daemon-grader:test".to_string(),
        Some("test/model".to_string()),
        "2026-12-23T00:00:00Z".to_string(),
    )
    .expect("daemon verdict")
    .with_daemon_evidence(evidence)
    .expect("bound daemon verdict")
}

/// Clean rpmcrab counters for completion fixtures.
pub fn clean_rpmcrab_metrics() -> crate::api_dto::RpmcrabMetricsDto {
    crate::api_dto::RpmcrabMetricsDto {
        checks_run: 10,
        checks_skipped: 0,
        packages_parsed: 1,
        specfiles_parsed: 1,
        parse_failures: 0,
        findings_error: 0,
        findings_warning: 0,
        findings_info: 0,
        findings_filtered: 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tmp_paths_are_unique() {
        assert_ne!(tmp_path("a"), tmp_path("a"));
    }

    #[test]
    fn fake_confirmer_forwards_the_wrapped_spawn_backend() {
        // Only the stop confirmation is faked: the intent
        // backend is the wrapped executor's, so wrapping a
        // spawning executor never records a no-spawn intent
        // beside its container.
        use crate::worker::UpdateExecutor;
        struct Spawning;
        impl UpdateExecutor for Spawning {
            fn execute(
                &self,
                _plan: &crate::worker::UpdatePlan,
                _gateway: &dyn ObsGateway,
                _dry_run: &DryRun,
                _report: &mut dyn FnMut(&str, crate::queue::HandoffProgress) -> Result<(), String>,
                _handoff: Option<&crate::queue::HandoffRecord>,
                _handoff_decision: Option<&crate::queue::HandoffDecision>,
            ) -> Result<crate::worker::Execution, String> {
                Err("not driven".to_string())
            }
            fn stop_spawn(&self, _spawn: &crate::queue::SpawnRecord) -> bool {
                false
            }
            fn spawn_backend(&self) -> Option<crate::config::AgentBackend> {
                Some(crate::config::AgentBackend::Opencode)
            }
        }
        assert_eq!(
            FakeConfirmerExecutor(Spawning).spawn_backend(),
            Some(crate::config::AgentBackend::Opencode)
        );
        assert_eq!(
            FakeConfirmerExecutor(crate::worker::DryRunExecutor).spawn_backend(),
            None
        );
    }

    #[test]
    fn test_tmp_root_lives_under_the_worktree_target_dir() {
        let root = super::test_tmp_root();
        let worktree = super::cargo_target_dir().join("test-tmp");
        let fallback = std::env::temp_dir().join("freshcrab-test-tmp");
        // Last resort: the system temp dir itself, when the
        // fallback's ancestors are symlinked (macOS /var).
        let system_temp = std::env::temp_dir();
        assert!(
            root == worktree || root == fallback || root == system_temp,
            "test temp root is neither the target dir, the fallback, nor the system temp dir: {}",
            root.display()
        );
        assert!(root.is_dir(), "test temp root was not created");
    }

    /// Marker the driver test below sets on the child process so
    /// the probe asserts the fallback instead of the target root.
    const FALLBACK_PROBE_ENV: &str = "FRESHCRAB_TEST_TMP_ROOT_FALLBACK_PROBE";
    /// Marker the driver test below sets on the child process so
    /// it runs the fallback-root drop instead of the standalone
    /// root check.
    const DROP_FALLBACK_PROBE_ENV: &str = "FRESHCRAB_TEST_TMP_DROP_FALLBACK_PROBE";

    /// Marker the driver test below sets on the child process so
    /// the probe asserts the fallback instead of the target root.
    const SYMLINK_PROBE_ENV: &str = "FRESHCRAB_TEST_TMP_ROOT_SYMLINK_PROBE";

    /// Marker the driver test below sets on the child process so
    /// it mounts the tmpfs and runs the sweep instead of no-op'ing.
    const MOUNT_PROBE_ENV: &str = "FRESHCRAB_TEST_TMP_MOUNT_PROBE";

    /// Marker the probe child sets when re-executing itself under
    /// `unshare -rm`, so the inner run mounts instead of re-execing
    /// again.
    const MOUNT_NS_READY_ENV: &str = "FRESHCRAB_TEST_TMP_MOUNT_NS_READY";

    /// Marker the driver test below sets on the child process so
    /// it creates abandoned fixtures instead of no-op'ing.
    const ABANDONED_FIXTURE_PROBE_ENV: &str = "FRESHCRAB_TEST_ABANDONED_FIXTURE_PROBE";
    /// Marker the driver test below sets on the child process so
    /// it resolves the missing root instead of no-op'ing.
    const CONCURRENT_ROOT_INIT_PROBE_ENV: &str = "FRESHCRAB_TEST_CONCURRENT_ROOT_INIT_PROBE";
    /// Marker the driver test below sets on the child process so
    /// the probe asserts the system-temp root instead of the
    /// target root.
    const SHARED_FALLBACK_UNWRITABLE_PROBE_ENV: &str =
        "FRESHCRAB_TEST_SHARED_FALLBACK_UNWRITABLE_PROBE";
    /// Marker the driver test below sets on the child process so
    /// the probe runs with no writable root instead of no-op'ing.
    const NO_WRITABLE_ROOT_PROBE_ENV: &str = "FRESHCRAB_TEST_NO_WRITABLE_ROOT_PROBE";

    #[test]
    fn test_tmp_root_falls_back_when_target_root_is_read_only() {
        // Runs as a child of the driver test below, with
        // CARGO_TARGET_DIR pointed at an external dir whose
        // test-tmp is pre-existing and read-only; the root must
        // be the fallback, never the read-only dir. Standalone
        // it pins the same root the lives-under-target test pins.
        let root = super::test_tmp_root();
        let fallback = std::env::temp_dir().join("freshcrab-test-tmp");
        // Last resort: the system temp dir itself, when the
        // fallback's ancestors are symlinked (macOS /var).
        let system_temp = std::env::temp_dir();
        if std::env::var_os(FALLBACK_PROBE_ENV).is_some() {
            assert!(
                root == fallback || root == system_temp,
                "read-only target root was cached instead of the fallback: {}",
                root.display()
            );
            return;
        }
        let worktree = super::cargo_target_dir().join("test-tmp");
        assert!(
            root == worktree || root == fallback || root == system_temp,
            "test temp root is neither the target dir, the fallback, nor the system temp dir: {}",
            root.display()
        );
    }

    /// The fallback half, pinned end to end: the worktree target
    /// root is writable in this process, so the read-only fixture
    /// runs in a child process (the test binary itself) with
    /// CARGO_TARGET_DIR pointed at an external dir whose test-tmp
    /// is pre-existing and read-only. A permission flip would not
    /// fail the child as root (root ignores read-only bits), so
    /// the fixture is verified read-only before the child runs:
    /// a successful probe skips only this permission-dependent
    /// case instead of failing the suite.
    #[cfg(unix)]
    #[test]
    fn test_tmp_root_falls_back_for_read_only_target_root() {
        use std::os::unix::fs::PermissionsExt;
        let ext = super::test_tempdir().unwrap();
        let target_root = ext.path().join("test-tmp");
        std::fs::create_dir_all(&target_root).unwrap();
        std::fs::set_permissions(&target_root, std::fs::Permissions::from_mode(0o555)).unwrap();
        // Restore write permission on every exit path so the
        // temp dir can be removed.
        struct Restore<'a>(&'a std::path::Path);
        impl Drop for Restore<'_> {
            fn drop(&mut self) {
                let _ = std::fs::set_permissions(self.0, std::fs::Permissions::from_mode(0o755));
            }
        }
        let _restore = Restore(&target_root);
        // Prove the fixture is actually read-only before the
        // child runs; a privileged container (root / DAC override)
        // can still create files under a 0555 dir, so a successful
        // probe skips only this case.
        if super::dir_is_writable(&target_root) {
            eprintln!("skipping: chmod 0555 did not deny writes (running as root?)");
            return;
        }
        run_fallback_probe_child(ext.path());
    }

    /// Deterministic fallback coverage: a regular file occupying
    /// test-tmp fails the root the same way a read-only dir does,
    /// on every user and platform — no permission flip involved.
    #[test]
    fn test_tmp_root_falls_back_when_target_root_is_a_file() {
        let ext = super::test_tempdir().unwrap();
        std::fs::write(ext.path().join("test-tmp"), b"not a directory").unwrap();
        run_fallback_probe_child(ext.path());
    }

    /// Child-process half of
    /// `test_tmp_root_falls_back_to_system_temp_when_shared_fallback_is_not_writable`:
    /// with the probe env set, the worktree root is unusable (a
    /// file occupies test-tmp) and the shared fallback cannot hold
    /// new files, so the root must be the system temp dir itself.
    /// Standalone it pins the same root the lives-under-target
    /// test pins.
    #[test]
    fn test_tmp_root_falls_back_when_shared_fallback_is_not_writable() {
        let root = super::test_tmp_root();
        let fallback = std::env::temp_dir().join("freshcrab-test-tmp");
        let system_temp = std::env::temp_dir();
        if std::env::var_os(SHARED_FALLBACK_UNWRITABLE_PROBE_ENV).is_some() {
            assert_eq!(
                root,
                system_temp,
                "unwritable shared fallback was cached instead of the system temp dir: {}",
                root.display()
            );
            return;
        }
        let worktree = super::cargo_target_dir().join("test-tmp");
        assert!(
            root == worktree || root == fallback || root == system_temp,
            "test temp root is neither the target dir, the fallback, nor the system temp dir: {}",
            root.display()
        );
    }

    /// The fallback half, pinned end to end: the worktree root is
    /// unusable (a file occupies test-tmp) and the shared fallback
    /// dir exists but is read-only, so the resolver must fall
    /// through to the system temp dir itself instead of panicking.
    /// A permission flip would not fail the child as root, so the
    /// fixture is verified read-only before the child runs: a
    /// successful probe skips only this permission-dependent case.
    #[cfg(unix)]
    #[test]
    fn test_tmp_root_falls_back_to_system_temp_when_shared_fallback_is_not_writable() {
        use std::os::unix::fs::PermissionsExt;
        let ext = super::test_tempdir().unwrap();
        std::fs::write(ext.path().join("test-tmp"), b"not a directory").unwrap();
        let tmpbase = ext.path().join("tmpbase");
        let shared = tmpbase.join("freshcrab-test-tmp");
        std::fs::create_dir_all(&shared).unwrap();
        std::fs::set_permissions(&shared, std::fs::Permissions::from_mode(0o555)).unwrap();
        struct Restore<'a>(&'a std::path::Path);
        impl Drop for Restore<'_> {
            fn drop(&mut self) {
                let _ = std::fs::set_permissions(self.0, std::fs::Permissions::from_mode(0o755));
            }
        }
        let _restore = Restore(&shared);
        if super::dir_is_writable(&shared) {
            eprintln!("skipping: chmod 0555 did not deny writes (running as root?)");
            return;
        }
        super::run_child_test_with_env(
            "test_support::tests::test_tmp_root_falls_back_when_shared_fallback_is_not_writable",
            &[
                ("CARGO_TARGET_DIR", ext.path()),
                ("TMPDIR", tmpbase.as_path()),
                (
                    SHARED_FALLBACK_UNWRITABLE_PROBE_ENV,
                    std::path::Path::new("1"),
                ),
            ],
        );
    }

    /// Child-process half of
    /// `test_tmp_root_panics_when_no_candidate_holds_new_files`:
    /// with the probe env set, the worktree root is unusable and
    /// the system temp dir itself cannot hold new files, so
    /// resolving the root must panic. Standalone it pins the same
    /// root the lives-under-target test pins.
    #[test]
    fn test_tmp_root_panics_without_a_writable_root() {
        if std::env::var_os(NO_WRITABLE_ROOT_PROBE_ENV).is_some() {
            let _root = super::test_tmp_root();
            return;
        }
        let root = super::test_tmp_root();
        let worktree = super::cargo_target_dir().join("test-tmp");
        let fallback = std::env::temp_dir().join("freshcrab-test-tmp");
        let system_temp = std::env::temp_dir();
        assert!(
            root == worktree || root == fallback || root == system_temp,
            "test temp root is neither the target dir, the fallback, nor the system temp dir: {}",
            root.display()
        );
    }

    /// The boundary of the fallback chain, pinned end to end: the
    /// worktree root is unusable (a file occupies test-tmp) and the
    /// system temp dir itself cannot hold new files, so resolving
    /// the root panics instead of returning a root nothing can be
    /// written under. The child panics, so it is spawned raw and
    /// its stderr must carry the panic message.
    #[cfg(unix)]
    #[test]
    fn test_tmp_root_panics_when_no_candidate_holds_new_files() {
        use std::os::unix::fs::PermissionsExt;
        let ext = super::test_tempdir().unwrap();
        std::fs::write(ext.path().join("test-tmp"), b"not a directory").unwrap();
        let tmpbase = ext.path().join("tmpbase");
        std::fs::create_dir_all(&tmpbase).unwrap();
        std::fs::set_permissions(&tmpbase, std::fs::Permissions::from_mode(0o555)).unwrap();
        struct Restore<'a>(&'a std::path::Path);
        impl Drop for Restore<'_> {
            fn drop(&mut self) {
                let _ = std::fs::set_permissions(self.0, std::fs::Permissions::from_mode(0o755));
            }
        }
        let _restore = Restore(&tmpbase);
        if super::dir_is_writable(&tmpbase) {
            eprintln!("skipping: chmod 0555 did not deny writes (running as root?)");
            return;
        }
        let exe = std::env::current_exe().unwrap();
        let out = std::process::Command::new(exe)
            .arg("--exact")
            .arg("test_support::tests::test_tmp_root_panics_without_a_writable_root")
            .arg("--nocapture")
            .env("CARGO_TARGET_DIR", ext.path())
            .env("TMPDIR", tmpbase.as_path())
            .env(NO_WRITABLE_ROOT_PROBE_ENV, "1")
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            !out.status.success(),
            "resolving the root succeeded with no writable candidate\nstdout:\n{stdout}\nstderr:\n{stderr}"
        );
        assert!(
            stderr.contains("test temp root cannot be created"),
            "child did not panic on the missing root\nstdout:\n{stdout}\nstderr:\n{stderr}"
        );
    }

    /// Dropping a test temp dir whose root is not verifiable
    /// leaves the directory in place: no verified handle exists
    /// there, so a path-based removal could delete a directory
    /// swapped in after the identity check. Runs as a child of
    /// the driver test below, with CARGO_TARGET_DIR pointed at a
    /// dir whose test-tmp is a file and TMPDIR pointed under a
    /// symlink, so the root is the (untrusted) system temp dir.
    /// Standalone it pins the same root the lives-under-target
    /// test pins.
    #[test]
    fn test_tempdir_drop_leaves_the_directory_under_an_unverified_root() {
        let root = super::test_tmp_root();
        let fallback = std::env::temp_dir().join("freshcrab-test-tmp");
        let system_temp = std::env::temp_dir();
        if std::env::var_os(DROP_FALLBACK_PROBE_ENV).is_some() {
            // The fallback is untrusted (a symlinked ancestor),
            // so the root is the system temp dir itself.
            assert_eq!(
                root, system_temp,
                "drop probe did not run under the unverified system temp root"
            );
            // The drop must not remove the directory: with no
            // verified handle it cannot prove the path still
            // names our directory at removal time.
            let dir = super::test_tempdir().unwrap();
            let path = dir.path().to_path_buf();
            drop(dir);
            assert!(
                path.is_dir(),
                "dropping a temp dir under an unverified root removed it"
            );
            assert!(
                path.join(super::TEST_TMP_OWNERSHIP_MARKER).is_file(),
                "dropping a temp dir under an unverified root removed its marker"
            );
            assert!(
                super::held_test_tmp_lock_file(&path).is_none(),
                "dropping a temp dir under an unverified root leaked its lock registration"
            );
            // Teardown: the drop left our own directory behind;
            // remove it (and its ownership files) by path.
            std::fs::remove_dir_all(&path).unwrap();
            return;
        }
        let worktree = super::cargo_target_dir().join("test-tmp");
        assert!(
            root == worktree || root == fallback || root == system_temp,
            "test temp root is neither the target dir, the fallback, nor the system temp dir: {}",
            root.display()
        );
    }

    /// The unverified-root half, pinned end to end: the worktree
    /// target root is writable in this process, so the drop runs
    /// in a child process (the test binary itself) with
    /// CARGO_TARGET_DIR pointed at a dir whose test-tmp is a file
    /// (forcing the fallback) and TMPDIR pointed under a symlink
    /// (so the fallback root is unverified). A file and a symlink
    /// force the state deterministically, on every user and
    /// platform — no permission flip involved.
    #[test]
    #[cfg(unix)]
    fn test_tempdir_drop_is_fail_closed_under_an_unverified_root() {
        let ext = super::test_tempdir().unwrap();
        let real = ext.path().join("real");
        std::fs::create_dir(&real).unwrap();
        let link = ext.path().join("link");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        std::fs::write(ext.path().join("test-tmp"), b"not a directory").unwrap();
        run_child_test_with_env(
            "test_support::tests::test_tempdir_drop_leaves_the_directory_under_an_unverified_root",
            &[
                ("CARGO_TARGET_DIR", ext.path()),
                ("TMPDIR", link.as_path()),
                (DROP_FALLBACK_PROBE_ENV, std::path::Path::new("1")),
            ],
        );
    }

    /// Run the fallback probe test in a child process (the test
    /// binary itself) with CARGO_TARGET_DIR pointed at `target_dir`,
    /// asserting it passes exactly once; the child's output is
    /// included on failure.
    fn run_fallback_probe_child(target_dir: &std::path::Path) {
        let exe = std::env::current_exe().unwrap();
        let out = std::process::Command::new(exe)
            .arg("--exact")
            .arg("test_support::tests::test_tmp_root_falls_back_when_target_root_is_read_only")
            .arg("--nocapture")
            .env("CARGO_TARGET_DIR", target_dir)
            .env(FALLBACK_PROBE_ENV, "1")
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            out.status.success(),
            "fallback probe failed in child\nstdout:\n{stdout}\nstderr:\n{stderr}"
        );
        assert!(
            stdout.contains("1 passed"),
            "child ran no test\nstdout:\n{stdout}\nstderr:\n{stderr}"
        );
    }

    #[test]
    fn test_tmp_root_falls_back_when_target_root_is_symlinked() {
        // Runs as a child of the driver test below, with
        // CARGO_TARGET_DIR pointed at a symlink to an external dir;
        // the root must be the fallback, never the linked tree.
        // Standalone it pins the same root the lives-under-target
        // test pins.
        let root = super::test_tmp_root();
        let fallback = std::env::temp_dir().join("freshcrab-test-tmp");
        // Last resort: the system temp dir itself, when the
        // fallback's ancestors are symlinked (macOS /var).
        let system_temp = std::env::temp_dir();
        if std::env::var_os(SYMLINK_PROBE_ENV).is_some() {
            assert!(
                root == fallback || root == system_temp,
                "symlinked target root was trusted instead of the fallback: {}",
                root.display()
            );
            return;
        }
        let worktree = super::cargo_target_dir().join("test-tmp");
        assert!(
            root == worktree || root == fallback || root == system_temp,
            "test temp root is neither the target dir, the fallback, nor the system temp dir: {}",
            root.display()
        );
    }

    /// The symlink half, pinned end to end: the worktree target
    /// root is a real directory in this process, so the symlinked
    /// override runs in a child process (the test binary itself)
    /// with CARGO_TARGET_DIR pointed at a symlink to an external
    /// dir. Before the fix the resolver canonicalized the link away
    /// and trusted the linked tree; now the link fails trust
    /// validation and the child falls back.
    #[cfg(unix)]
    #[test]
    fn test_tmp_root_falls_back_for_symlinked_target_root() {
        let ext = super::test_tempdir().unwrap();
        let real = ext.path().join("real");
        std::fs::create_dir(&real).unwrap();
        let link = ext.path().join("link");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        run_child_test_with_env(
            "test_support::tests::test_tmp_root_falls_back_when_target_root_is_symlinked",
            &[
                ("CARGO_TARGET_DIR", link.as_path()),
                (SYMLINK_PROBE_ENV, std::path::Path::new("1")),
            ],
        );
    }

    /// The sweep reaps a dead process's subdir and keeps the live
    /// ones. The dead pid is the largest pid value, which no process
    /// holds; the live one is pid 1. A subdir named with this
    /// process's own pid is a stale leftover from a previous run
    /// with a recycled pid — the sweep holds its lock, which proves
    /// the named owner dead — so it is reaped too; the current run's
    /// own dir survives because its lock is held, not because of its
    /// name. Unix only: pid liveness is a Unix probe, so anywhere
    /// else every pid reads alive and nothing is reaped by pid.
    #[test]
    #[cfg(all(unix, feature = "test-support"))]
    fn sweep_reaps_dead_and_recycled_pid_subdirs_and_keeps_live_ones() {
        let dir = super::test_tempdir().unwrap();
        let root = dir.path();
        let dead = owned_dir_under(root, &i32::MAX.to_string());
        std::fs::write(dead.join("queue.json"), "{}").unwrap();
        let recycled = owned_dir_under(root, &std::process::id().to_string());
        std::fs::write(recycled.join("queue.json"), "{}").unwrap();
        let init = owned_dir_under(root, "1");
        super::sweep_stale_test_tmp_at(
            root,
            SystemTime::now(),
            std::time::Duration::ZERO,
            TEST_TMP_PID_DIR_MAX_AGE,
        );
        assert!(!dead.exists(), "dead pid subdir was not reaped");
        assert!(!recycled.exists(), "recycled own-pid subdir was not reaped");
        assert!(init.exists(), "live pid 1 subdir was reaped");
    }

    /// A dead process's subdir is not reaped inside the grace: the
    /// grace bounds how stale a reaped dir must be, so a just-finished
    /// run waits one more sweep.
    #[test]
    #[cfg(unix)]
    fn sweep_honours_the_reap_grace_for_dead_pid_subdirs() {
        let dir = super::test_tempdir().unwrap();
        let root = dir.path();
        // Marked, so the grace — not the missing marker — is what
        // keeps it: without the marker the test would pass vacuously.
        let dead = owned_dir_under(root, &i32::MAX.to_string());
        super::sweep_stale_test_tmp_at(
            root,
            SystemTime::now(),
            TEST_TMP_REAP_GRACE,
            TEST_TMP_PID_DIR_MAX_AGE,
        );
        assert!(
            dead.exists(),
            "fresh dead pid subdir was reaped inside the grace"
        );
    }

    /// Child-process half of
    /// `sweep_reaps_real_abandoned_fixtures_after_the_grace`: with
    /// the probe env set, create one fixture with each real helper
    /// under the child's test-temp root and abandon both — the
    /// `TestTempDir` is forgotten instead of dropped, the fixture
    /// dir has no teardown by design — then exit, so the locks are
    /// released by process death exactly as a crashed run leaves
    /// them. Standalone this is a no-op.
    #[test]
    #[cfg(unix)]
    fn create_abandoned_fixtures_probe() {
        if std::env::var_os(ABANDONED_FIXTURE_PROBE_ENV).is_none() {
            return;
        }
        let tempdir = super::test_tempdir().unwrap();
        std::mem::forget(tempdir);
        let fixture = super::test_tmp_fixture_dir("abandoned").unwrap();
        assert!(fixture.is_dir(), "fixture helper created no directory");
    }

    /// The grace period, pinned on the fixtures the helpers
    /// actually create instead of fabricated pid names: a tempfile
    /// random name and a text-prefixed fixture name carry no pid,
    /// so the pid probe cannot apply — the grace bounds them
    /// because the lock proves the owner gone. Both are abandoned
    /// by a child process that exits without cleanup, so their
    /// locks are released by process death; the sweep keeps them
    /// inside the grace and reaps them past it, and the reap is by
    /// the grace, not the age backstop — 120s is far short of it.
    #[test]
    #[cfg(unix)]
    fn sweep_reaps_real_abandoned_fixtures_after_the_grace() {
        let ext = super::test_tempdir().unwrap();
        super::run_child_test_with_env(
            "test_support::tests::create_abandoned_fixtures_probe",
            &[
                ("CARGO_TARGET_DIR", ext.path()),
                (ABANDONED_FIXTURE_PROBE_ENV, std::path::Path::new("1")),
            ],
        );
        let root = ext.path().join("test-tmp");
        let names: Vec<String> = std::fs::read_dir(&root)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(
            names.len(),
            2,
            "abandoned-fixture probe left {names:?} under the root"
        );
        for name in &names {
            assert!(
                name.split('-')
                    .next()
                    .is_some_and(|head| head.parse::<u32>().is_err()),
                "real helper fixture carries a pid-first name: {name}"
            );
        }
        assert!(
            names.iter().any(|name| name.starts_with("abandoned-")),
            "no text-prefixed fixture was abandoned: {names:?}"
        );
        super::sweep_stale_test_tmp_at(
            &root,
            SystemTime::now(),
            TEST_TMP_REAP_GRACE,
            TEST_TMP_PID_DIR_MAX_AGE,
        );
        assert_eq!(
            std::fs::read_dir(&root).unwrap().count(),
            2,
            "real abandoned fixtures were reaped inside the grace"
        );
        let past_grace = SystemTime::now() + std::time::Duration::from_secs(120);
        super::sweep_stale_test_tmp_at(
            &root,
            past_grace,
            TEST_TMP_REAP_GRACE,
            TEST_TMP_PID_DIR_MAX_AGE,
        );
        assert_eq!(
            std::fs::read_dir(&root).unwrap().count(),
            0,
            "real abandoned fixtures were not reaped past the grace"
        );
    }

    /// Age alone reaps a marked pid subdir older than any test
    /// process can live, even when its pid still answers (a recycled
    /// pid) — but only when its lock is free: a dir whose owner
    /// still holds the lock is never reaped by age (see
    /// `sweep_keeps_an_aged_dir_whose_ownership_lock_is_held`).
    /// A subdir named with this process's own pid is a recycled pid
    /// from a previous run, not the current run's dir — the current
    /// run's dir survives because its lock is held — so it is reaped
    /// by age too. A legacy entry past its rotation stays: without the
    /// marker it is not positively ours.
    #[test]
    #[cfg(unix)]
    fn sweep_reaps_by_age() {
        let dir = super::test_tempdir().unwrap();
        let root = dir.path();
        let old_pid = owned_dir_under(root, "1");
        let recycled = owned_dir_under(root, &std::process::id().to_string());
        let old_legacy = root.join("freshcrab-test-review-1-ThreadId(1)-old-0-1.json");
        std::fs::write(&old_legacy, "{}").unwrap();
        let eight_days = SystemTime::now() + std::time::Duration::from_secs(8 * 24 * 60 * 60);
        super::sweep_stale_test_tmp_at(
            root,
            eight_days,
            TEST_TMP_REAP_GRACE,
            TEST_TMP_PID_DIR_MAX_AGE,
        );
        assert!(!old_pid.exists(), "ancient pid subdir was not reaped");
        assert!(
            old_legacy.exists(),
            "ancient legacy entry was reaped without the ownership marker"
        );
        assert!(!recycled.exists(), "recycled own-pid subdir was not reaped");
    }

    /// At the real now, the same entries are all fresh and stay.
    #[test]
    fn sweep_keeps_fresh_entries() {
        let dir = super::test_tempdir().unwrap();
        let root = dir.path();
        let own = owned_dir_under(root, &std::process::id().to_string());
        let legacy = root.join("freshcrab-test-review-1-ThreadId(1)-new-0-1.json");
        std::fs::write(&legacy, "{}").unwrap();
        super::sweep_stale_test_tmp_at(
            root,
            SystemTime::now(),
            TEST_TMP_REAP_GRACE,
            TEST_TMP_PID_DIR_MAX_AGE,
        );
        assert!(own.exists(), "fresh own pid subdir was reaped");
        assert!(legacy.exists(), "fresh legacy entry was reaped");
    }

    /// The sentinel regression: a symlink at the root must not be
    /// swept. Without the trust check, read_dir follows the link and
    /// the sweep lists the linked tree — and would remove a marked
    /// directory there.
    #[test]
    #[cfg(unix)]
    fn sweep_refuses_a_symlinked_root() {
        let victim = super::test_tempdir().unwrap();
        let sentinel = victim.path().join("unrelated-old-file");
        std::fs::write(&sentinel, "not ours").unwrap();
        // A marked stale directory is the real regression: a regular
        // file survives the sweep even without the guard — only real
        // directories are ever removed — so the file alone cannot
        // prove the trust check refused the root. This dir would
        // otherwise qualify: marked, dead pid, far past every
        // threshold.
        let marked = owned_dir_under(victim.path(), &i32::MAX.to_string());
        let holder = super::test_tempdir().unwrap();
        let link = holder.path().join("test-tmp");
        std::os::unix::fs::symlink(victim.path(), &link).unwrap();
        let far_future = SystemTime::now() + std::time::Duration::from_secs(30 * 24 * 60 * 60);
        super::sweep_stale_test_tmp_at(
            &link,
            far_future,
            TEST_TMP_REAP_GRACE,
            TEST_TMP_PID_DIR_MAX_AGE,
        );
        assert!(
            sentinel.exists(),
            "sweep followed a symlinked root and removed an unrelated entry"
        );
        assert!(
            marked.exists(),
            "sweep followed a symlinked root and removed a marked dir"
        );
        assert!(
            std::fs::symlink_metadata(&link)
                .map(|meta| meta.file_type().is_symlink())
                .unwrap_or(false),
            "sweep removed the symlinked root itself"
        );
    }

    /// A test temp dir the sweep may reap: a directory carrying the
    /// ownership marker, as `test_tempdir` creates it — lock file
    /// first, then marker, the lock left free so the owner reads gone.
    fn owned_dir_under(root: &std::path::Path, name: &str) -> std::path::PathBuf {
        let dir = root.join(name);
        std::fs::create_dir(&dir).unwrap();
        std::fs::File::create_new(dir.join(super::TEST_TMP_OWNERSHIP_LOCK)).unwrap();
        std::fs::File::create_new(dir.join(super::TEST_TMP_OWNERSHIP_MARKER)).unwrap();
        dir
    }

    /// The ownership rule: inside a real root, an unrelated old
    /// sentinel stays — a dead-pid dir without the marker, a dir
    /// wearing only a numeric prefix, an old legacy dir and file —
    /// while a marked dead-pid dir in the same root is reaped. A
    /// name or an age alone never qualifies a directory.
    #[test]
    #[cfg(unix)]
    fn sweep_leaves_unmarked_entries_alone() {
        let dir = super::test_tempdir().unwrap();
        let root = dir.path();
        let marked = owned_dir_under(root, &i32::MAX.to_string());
        let unmarked_dead = root.join((i32::MAX - 1).to_string());
        std::fs::create_dir(&unmarked_dead).unwrap();
        let numeric_prefix = root.join("12345-build-output");
        std::fs::create_dir(&numeric_prefix).unwrap();
        let old_dir = root.join("unrelated-old-dir");
        std::fs::create_dir(&old_dir).unwrap();
        let old_file = root.join("unrelated-old-file");
        std::fs::write(&old_file, "not ours").unwrap();
        let far_future = SystemTime::now() + std::time::Duration::from_secs(30 * 24 * 60 * 60);
        super::sweep_stale_test_tmp_at(
            root,
            far_future,
            TEST_TMP_REAP_GRACE,
            TEST_TMP_PID_DIR_MAX_AGE,
        );
        assert!(!marked.exists(), "marked dead pid subdir was not reaped");
        assert!(
            unmarked_dead.exists(),
            "unmarked dead pid subdir was reaped"
        );
        assert!(
            numeric_prefix.exists(),
            "numeric-prefixed dir was reaped on its prefix alone"
        );
        assert!(old_dir.exists(), "unrelated old dir was reaped");
        assert!(old_file.exists(), "unrelated old file was reaped");
    }

    /// A symlink wearing the marker name proves nothing: the sweep
    /// only reaps a directory whose marker is a regular file. The
    /// dead-pid dir here would otherwise qualify — dead owner, far
    /// past every threshold — but its marker is a link, so it stays.
    #[test]
    #[cfg(unix)]
    fn sweep_leaves_a_dir_whose_marker_is_a_symlink() {
        let dir = super::test_tempdir().unwrap();
        let root = dir.path();
        let dead = root.join(i32::MAX.to_string());
        std::fs::create_dir(&dead).unwrap();
        // A real unlocked lock: without it the absent-lock guard
        // alone would make this pass, and the marker check would
        // never be exercised.
        std::fs::File::create_new(dead.join(super::TEST_TMP_OWNERSHIP_LOCK)).unwrap();
        let target = root.join("marker-target");
        std::fs::write(&target, "not ours").unwrap();
        std::os::unix::fs::symlink(&target, dead.join(super::TEST_TMP_OWNERSHIP_MARKER)).unwrap();
        let far_future = SystemTime::now() + std::time::Duration::from_secs(30 * 24 * 60 * 60);
        super::sweep_stale_test_tmp_at(
            root,
            far_future,
            TEST_TMP_REAP_GRACE,
            TEST_TMP_PID_DIR_MAX_AGE,
        );
        assert!(dead.exists(), "dir with a symlinked marker was reaped");
    }

    /// The symlinked-parent regression: `target` points at a shared
    /// build directory and `test-tmp` is a real directory under it,
    /// so the last-component check accepts the root — but a component
    /// on the path is a symlink, so the sweep must refuse the root
    /// outright and leave the unrelated old sentinel inside it alone.
    #[test]
    #[cfg(unix)]
    fn sweep_refuses_a_symlinked_parent() {
        let shared = super::test_tempdir().unwrap();
        let holder = super::test_tempdir().unwrap();
        let link = holder.path().join("target");
        std::os::unix::fs::symlink(shared.path(), &link).unwrap();
        let root = link.join("test-tmp");
        std::fs::create_dir(&root).unwrap();
        let sentinel = root.join("unrelated-old-dir");
        std::fs::create_dir(&sentinel).unwrap();
        // Marked and dead, so the trust check is the only thing
        // keeping it: without the check the sweep would list the
        // linked tree and reap it.
        let marked = owned_dir_under(&root, &i32::MAX.to_string());
        let far_future = SystemTime::now() + std::time::Duration::from_secs(30 * 24 * 60 * 60);
        super::sweep_stale_test_tmp_at(
            &root,
            far_future,
            TEST_TMP_REAP_GRACE,
            TEST_TMP_PID_DIR_MAX_AGE,
        );
        assert!(
            sentinel.exists(),
            "sweep followed a symlinked parent and removed an unrelated entry"
        );
        assert!(
            marked.exists(),
            "sweep followed a symlinked parent and removed a marked dir"
        );
        assert!(
            std::fs::symlink_metadata(&link)
                .map(|meta| meta.file_type().is_symlink())
                .unwrap_or(false),
            "sweep removed the symlinked parent itself"
        );
    }

    /// A real directory is a trusted root; a missing path and a plain
    /// file are not.
    #[test]
    fn trusted_root_accepts_only_real_directories() {
        let dir = super::test_tempdir().unwrap();
        assert!(super::is_trusted_test_tmp_root(dir.path()));
        assert!(!super::is_trusted_test_tmp_root(
            &dir.path().join("missing")
        ));
        let file = dir.path().join("plain-file");
        std::fs::write(&file, "x").unwrap();
        assert!(!super::is_trusted_test_tmp_root(&file));
    }

    /// A symlink to a directory is not a trusted root, however
    /// plausible its target looks.
    #[test]
    #[cfg(unix)]
    fn trusted_root_rejects_a_symlink() {
        let dir = super::test_tempdir().unwrap();
        let target = dir.path().join("target");
        std::fs::create_dir(&target).unwrap();
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        assert!(!super::is_trusted_test_tmp_root(&link));
    }

    /// A symlinked parent is not a trusted root, even when the root
    /// itself is a real directory: the last component alone cannot
    /// see the link above it.
    #[test]
    #[cfg(unix)]
    fn trusted_root_rejects_a_symlinked_parent() {
        let dir = super::test_tempdir().unwrap();
        let target = dir.path().join("target");
        std::fs::create_dir(&target).unwrap();
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        let root = link.join("test-tmp");
        std::fs::create_dir(&root).unwrap();
        assert!(!super::is_trusted_test_tmp_root(&root));
    }

    /// The ownership lock is the liveness proof: an aged, marked
    /// directory whose lock is held by a live owner stays, however
    /// old it reads — age never overrides a live owner, and a pid
    /// probe reporting ESRCH for a live peer across PID namespaces
    /// cannot reap it either.
    #[test]
    fn sweep_keeps_an_aged_dir_whose_ownership_lock_is_held() {
        let dir = super::test_tempdir().unwrap();
        let root = dir.path();
        let aged = owned_dir_under(root, &i32::MAX.to_string());
        // Hold the lock as a live owner would: the sweep opens a
        // second descriptor and must see the lock taken.
        let lock = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(aged.join(super::TEST_TMP_OWNERSHIP_LOCK))
            .unwrap();
        {
            use fs2::FileExt;
            lock.try_lock_exclusive().unwrap();
        }
        let far_future = SystemTime::now() + std::time::Duration::from_secs(30 * 24 * 60 * 60);
        super::sweep_stale_test_tmp_at(
            root,
            far_future,
            TEST_TMP_REAP_GRACE,
            TEST_TMP_PID_DIR_MAX_AGE,
        );
        assert!(
            aged.exists(),
            "aged dir with a live owner was reaped: the lock did not veto the sweep"
        );
    }

    /// Fifty live siblings must not stall the sweep: a held lock
    /// is skipped with one nonblocking attempt, never retried to
    /// the fork/exec budget — fifty retries at 1s each would
    /// add fifty seconds to first use in each new test binary.
    /// One eligible stale sibling is still reaped in the same pass.
    #[test]
    #[cfg(all(unix, feature = "test-support"))]
    fn sweep_skips_many_held_locks_without_waiting() {
        let dir = super::test_tempdir().unwrap();
        let root = dir.path();
        // Fifty marked dirs whose locks are held by live owners:
        // each carries a dead pid by name, so only the lock veto
        // keeps it — and the veto must be cheap.
        let mut held = Vec::new();
        for i in 0..50 {
            let live = owned_dir_under(root, &(i32::MAX - i).to_string());
            let lock = std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(live.join(super::TEST_TMP_OWNERSHIP_LOCK))
                .unwrap();
            {
                use fs2::FileExt;
                lock.try_lock_exclusive().unwrap();
            }
            held.push((live, lock));
        }
        // One eligible stale sibling: a free lock, a dead pid,
        // past the grace.
        let stale = owned_dir_under(root, &(i32::MAX - 100).to_string());
        let started = std::time::Instant::now();
        super::sweep_stale_test_tmp_at(
            root,
            SystemTime::now(),
            std::time::Duration::ZERO,
            TEST_TMP_PID_DIR_MAX_AGE,
        );
        let elapsed = started.elapsed();
        assert!(
            elapsed < std::time::Duration::from_secs(2),
            "sweep over 50 held locks took {elapsed:?}: a held lock must be skipped, not retried"
        );
        assert!(!stale.exists(), "eligible stale sibling was not reaped");
        for (live, _lock) in &held {
            assert!(live.exists(), "live dir {live:?} was reaped");
        }
    }

    /// The lock veto holds on the real path too: a fixture the
    /// helpers created, whose owner still runs, is never reaped by
    /// age — not even past the backstop.
    #[test]
    #[cfg(unix)]
    fn sweep_keeps_a_real_fixture_whose_lock_is_held() {
        let fixture = super::test_tmp_fixture_dir("held-lock-real").unwrap();
        let far_future = SystemTime::now() + std::time::Duration::from_secs(8 * 24 * 60 * 60);
        super::sweep_stale_test_tmp_at(
            &super::test_tmp_root(),
            far_future,
            TEST_TMP_REAP_GRACE,
            TEST_TMP_PID_DIR_MAX_AGE,
        );
        assert!(
            fixture.is_dir(),
            "real fixture with a live owner was reaped by age"
        );
        // Teardown: unmark and remove the fixture the test kept.
        super::test_tmp_unmark_owned(&fixture);
        std::fs::remove_dir(&fixture).unwrap();
    }

    /// The converse: an aged, marked directory whose lock is free —
    /// the owner is gone — is reaped. The lock saves a live owner;
    /// it does not save a dead one.
    #[test]
    #[cfg(unix)]
    fn sweep_reaps_an_aged_dir_whose_ownership_lock_is_free() {
        let dir = super::test_tempdir().unwrap();
        let root = dir.path();
        let aged = owned_dir_under(root, &i32::MAX.to_string());
        let far_future = SystemTime::now() + std::time::Duration::from_secs(30 * 24 * 60 * 60);
        super::sweep_stale_test_tmp_at(
            root,
            far_future,
            TEST_TMP_REAP_GRACE,
            TEST_TMP_PID_DIR_MAX_AGE,
        );
        assert!(!aged.exists(), "aged dir with a free lock was not reaped");
    }

    /// A half-created directory is never reaped: a lock file without
    /// a marker is a creator paused between taking the lock and
    /// publishing the marker — the lock is created before the marker
    /// is published — and a marker without a lock file means a
    /// creator that has not finished, or a planted entry. A name
    /// alone never qualifies either. Both would otherwise qualify:
    /// dead pid, far past every threshold.
    #[test]
    #[cfg(unix)]
    fn sweep_leaves_a_half_created_dir_alone() {
        let dir = super::test_tempdir().unwrap();
        let root = dir.path();
        let no_lock = root.join(i32::MAX.to_string());
        std::fs::create_dir(&no_lock).unwrap();
        std::fs::File::create_new(no_lock.join(super::TEST_TMP_OWNERSHIP_MARKER)).unwrap();
        let no_marker = root.join((i32::MAX - 1).to_string());
        std::fs::create_dir(&no_marker).unwrap();
        std::fs::File::create_new(no_marker.join(super::TEST_TMP_OWNERSHIP_LOCK)).unwrap();
        let far_future = SystemTime::now() + std::time::Duration::from_secs(30 * 24 * 60 * 60);
        super::sweep_stale_test_tmp_at(
            root,
            far_future,
            TEST_TMP_REAP_GRACE,
            TEST_TMP_PID_DIR_MAX_AGE,
        );
        assert!(
            no_lock.exists(),
            "marked dir without a lock file was reaped"
        );
        assert!(
            no_marker.exists(),
            "lock-only dir without a marker was reaped"
        );
    }

    /// The own dir carries the ownership marker as a regular file and
    /// its lock is held for the run: a second descriptor in this
    /// process cannot take it while the run lives, so no other
    /// process's sweep can reap the own dir either. Two calls make
    /// two different directories.
    #[test]
    fn test_tempdir_marks_and_locks_its_dir() {
        let dir = super::test_tempdir().unwrap();
        let marker = dir.path().join(super::TEST_TMP_OWNERSHIP_MARKER);
        assert!(
            std::fs::symlink_metadata(&marker)
                .map(|meta| meta.is_file())
                .unwrap_or(false),
            "test_tempdir dir carries no ownership marker as a regular file: {}",
            dir.path().display()
        );
        let lock_path = dir.path().join(super::TEST_TMP_OWNERSHIP_LOCK);
        let probe = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&lock_path)
            .unwrap();
        use fs2::FileExt;
        assert!(
            probe.try_lock_exclusive().is_err(),
            "own dir lock was acquirable while the run holds it"
        );
        let dir2 = super::test_tempdir().unwrap();
        assert_ne!(dir.path(), dir2.path(), "test_tempdir reused a dir");
    }

    /// The ancestor check runs before any creation: with `target` a
    /// symlink at a shared build directory, resolving the root must
    /// not create `test-tmp` inside the linked tree — the trust check
    /// after creation can only refuse to use the dir, it cannot undo
    /// the creation.
    #[test]
    #[cfg(unix)]
    fn resolve_test_tmp_root_creates_nothing_through_a_symlinked_parent() {
        let shared = super::test_tempdir().unwrap();
        let holder = super::test_tempdir().unwrap();
        let link = holder.path().join("target");
        std::os::unix::fs::symlink(shared.path(), &link).unwrap();
        let worktree = link.join("test-tmp");
        let (base, trusted) = super::resolve_test_tmp_root_for(&worktree);
        assert_ne!(base, worktree, "a symlinked parent was used as the base");
        assert!(!trusted, "the shared fallback is trusted for sweeping");
        assert!(
            !shared.path().join("test-tmp").exists(),
            "resolving the base created a dir inside the linked tree"
        );
    }

    /// The fallback base never leads through a symlinked parent:
    /// with the fallback dir already existing through a link, the base
    /// is the system temp dir itself, so the own dir is created there
    /// and not inside the linked tree. A real fallback dir is used as
    /// the base and created.
    #[test]
    #[cfg(unix)]
    fn fallback_base_falls_through_a_symlinked_parent() {
        let shared = super::test_tempdir().unwrap();
        let holder = super::test_tempdir().unwrap();
        let link = holder.path().join("freshcrab-test-tmp");
        std::os::unix::fs::symlink(shared.path(), &link).unwrap();
        let system_temp = std::env::temp_dir();
        assert_eq!(super::test_tmp_fallback_base(&link), system_temp);
        let real = holder.path().join("real-fallback");
        assert_eq!(
            super::test_tmp_fallback_base(&real),
            real,
            "a real fallback dir was not used as the base"
        );
        assert!(real.is_dir(), "real fallback dir was not created");
    }

    /// The ancestor check tolerates components that do not exist yet
    /// and refuses a file component: creation makes the missing ones
    /// real directories.
    #[test]
    fn existing_ancestors_check_tolerates_missing_components() {
        let dir = super::test_tempdir().unwrap();
        let missing = dir.path().join("not-yet").join("test-tmp");
        assert!(super::existing_ancestors_are_real_dirs(&missing));
        let file = dir.path().join("plain-file");
        std::fs::write(&file, "x").unwrap();
        assert!(!super::existing_ancestors_are_real_dirs(
            &file.join("test-tmp")
        ));
    }

    /// Root selection: a real worktree dir is trusted and swept; a
    /// symlinked worktree falls through to the shared fallback, which
    /// is never swept.
    #[test]
    #[cfg(unix)]
    fn resolve_test_tmp_root_trusts_only_a_real_worktree_dir() {
        let dir = super::test_tempdir().unwrap();
        let real = dir.path().join("real");
        let (base, trusted) = super::resolve_test_tmp_root_for(&real);
        assert_eq!(base, real);
        assert!(trusted, "a real worktree dir is not trusted");
        let target = dir.path().join("target");
        std::fs::create_dir(&target).unwrap();
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        let (base, trusted) = super::resolve_test_tmp_root_for(&link);
        assert_ne!(base, link, "a symlinked worktree was used as the base");
        assert!(!trusted, "the shared fallback is trusted for sweeping");
    }

    /// Concurrent creation of the same missing root: threads racing
    /// `create_verified_dir` on one missing path must all get the
    /// directory — the loser of the mkdir race opens the winner's
    /// directory instead of failing the walk and falling back.
    #[test]
    #[cfg(unix)]
    fn create_verified_dir_is_safe_under_concurrent_creation() {
        let holder = super::test_tempdir().unwrap();
        for round in 0..8 {
            let missing = holder.path().join(format!("missing-{round}"));
            std::thread::scope(|scope| {
                let mut handles = Vec::new();
                for _ in 0..8 {
                    handles.push(scope.spawn(|| super::create_verified_dir(&missing)));
                }
                for handle in handles {
                    assert!(
                        handle.join().unwrap().is_some(),
                        "concurrent creation of the same missing root failed the walk"
                    );
                }
            });
            assert!(missing.is_dir(), "raced root was not created");
        }
    }

    /// Child-process half of
    /// `test_tmp_root_init_does_not_split_across_concurrent_processes`:
    /// with the probe env set, resolve the test-temp root and assert
    /// it is the worktree root — a process that lost the creation
    /// race must open the winner's root, not fall back to the
    /// shared temp dir. Standalone it pins the same root the
    /// lives-under-target test pins.
    #[test]
    fn test_tmp_root_init_shares_the_missing_root_across_concurrent_processes() {
        let root = super::test_tmp_root();
        let worktree = super::cargo_target_dir().join("test-tmp");
        let fallback = std::env::temp_dir().join("freshcrab-test-tmp");
        let system_temp = std::env::temp_dir();
        if std::env::var_os(CONCURRENT_ROOT_INIT_PROBE_ENV).is_some() {
            assert_eq!(
                root,
                worktree,
                "concurrent root init fell back instead of sharing the missing root: {}",
                root.display()
            );
            return;
        }
        assert!(
            root == worktree || root == fallback || root == system_temp,
            "test temp root is neither the target dir, the fallback, nor the system temp dir: {}",
            root.display()
        );
    }

    /// Concurrent initialization of the same missing root, end to
    /// end: eight processes resolving a root that does not exist
    /// yet must all land on the same worktree root — none may fall
    /// back to the shared temp dir because it lost the creation
    /// race. All children are spawned before any is waited for, so
    /// their initializations overlap.
    #[test]
    fn test_tmp_root_init_does_not_split_across_concurrent_processes() {
        let ext = super::test_tempdir().unwrap();
        let exe = std::env::current_exe().unwrap();
        let mut children = Vec::new();
        for _ in 0..8 {
            children.push(
                std::process::Command::new(&exe)
                    .arg("--exact")
                    .arg("test_support::tests::test_tmp_root_init_shares_the_missing_root_across_concurrent_processes")
                    .arg("--nocapture")
                    .env("CARGO_TARGET_DIR", ext.path())
                    .env(CONCURRENT_ROOT_INIT_PROBE_ENV, "1")
                    .stdout(std::process::Stdio::piped())
                    .stderr(std::process::Stdio::piped())
                    .spawn()
                    .unwrap(),
            );
        }
        for child in children {
            let out = child.wait_with_output().unwrap();
            let stdout = String::from_utf8_lossy(&out.stdout);
            let stderr = String::from_utf8_lossy(&out.stderr);
            assert!(
                out.status.success(),
                "concurrent root-init child failed\nstdout:\n{stdout}\nstderr:\n{stderr}"
            );
            assert!(
                stdout.contains("1 passed"),
                "concurrent root-init child ran no test\nstdout:\n{stdout}\nstderr:\n{stderr}"
            );
        }
        assert!(
            ext.path().join("test-tmp").is_dir(),
            "concurrent root init created no shared root"
        );
    }

    /// A verified directory handle names a real directory and refuses
    /// a symlink or a plain file: the handle is what the sweep lists
    /// and removes through, never a re-resolved path.
    #[test]
    #[cfg(unix)]
    fn open_verified_dir_accepts_a_real_dir_and_rejects_a_symlink() {
        let dir = super::test_tempdir().unwrap();
        assert!(super::open_verified_dir(dir.path()).is_some());
        let target = dir.path().join("target");
        std::fs::create_dir(&target).unwrap();
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        assert!(super::open_verified_dir(&link).is_none());
        let file = dir.path().join("plain-file");
        std::fs::write(&file, "x").unwrap();
        assert!(super::open_verified_dir(&file).is_none());
    }

    /// The handle verification sees a path swapped after the open:
    /// the old directory is renamed away and a new one created at
    /// the same path, so the handle's inode no longer matches the
    /// path and the sweep must not trust it.
    #[test]
    #[cfg(unix)]
    fn dir_fd_matches_path_detects_a_path_swapped_after_open() {
        let dir = super::test_tempdir().unwrap();
        let victim = dir.path().join("victim");
        std::fs::create_dir(&victim).unwrap();
        let fd = super::open_verified_dir(&victim).unwrap();
        assert!(super::dir_fd_matches_path(&fd, &victim));
        let moved = dir.path().join("victim-moved");
        std::fs::rename(&victim, &moved).unwrap();
        std::fs::create_dir(&victim).unwrap();
        assert!(!super::dir_fd_matches_path(&fd, &victim));
    }

    /// The driver helper refuses a vacuous run: a filter
    /// matching nothing exits 0, so the helper must fail when
    /// the child runs zero tests.
    #[test]
    #[should_panic(expected = "ran no test")]
    fn run_child_test_rejects_a_vacuous_run() {
        super::run_child_test("test_support::tests::no_such_test_runs_here");
    }

    /// No test writes artifacts to the system temp dir directly: every
    /// temp path goes through `test_tmp_root()` (files) or
    /// `test_tempdir()` (self-cleaning dirs), so the files live under
    /// target/test-tmp with the worktree. The sanctioned direct uses
    /// are matched by line shape below (the fallback line, the
    /// last-resort system-temp line, the helper's own construction,
    /// and the production checkout scratch dir), so a new direct use
    /// anywhere else still fails the scan.
    #[test]
    fn no_unsanctioned_system_temp_dir_use() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
        let forbidden = [
            "::temp_dir",
            "TempDir::new",
            "::tempdir",
            "tempfile::Builder",
            "NamedTempFile",
            " tempdir()",
            " temp_dir()",
        ];
        let mut files = vec![];
        collect_rs_files(&root.join("src"), &mut files);
        collect_rs_files(&root.join("tests"), &mut files);
        let mut offenders: Vec<String> = vec![];
        for file in files {
            let text = std::fs::read_to_string(&file).unwrap();
            for (n, line) in text.lines().enumerate() {
                // Comment lines cannot write files; anything else is
                // checked whole, so a `//` inside a string literal
                // cannot hide a call after it on the same line.
                if line.trim_start().starts_with("//") {
                    continue;
                }
                let trimmed = line.trim();
                // Sanctioned direct uses, matched by line shape so
                // the matchers themselves spell no forbidden token:
                // the fallback line in `test_tmp_root()` (and the
                // pinning test's identical line), the last-resort
                // system-temp line in `test_tmp_fallback_base()` (and
                // the pinning test's), the helper's own construction,
                // the production checkout scratch dir in
                // `follow_up_write_obs` (review_queue/request_changes.rs), the production
                // spec-cleaner/rpmcrab scratch dirs in
                // `gates.rs`, and the production built-RPM
                // download scratch dir in `worker/executor_grader.rs` (runtime
                // dirs, auto-deleted on drop).
                let sanctioned = (file.ends_with("test_support.rs")
                    && trimmed.starts_with("let fallback = ")
                    && trimmed.contains("freshcrab-test-tmp"))
                    || (file.ends_with("test_support.rs")
                        && trimmed.starts_with("let system_temp = "))
                    || (file.ends_with("test_support.rs")
                        && trimmed.contains("new_in(test_tmp_root())"))
                    || (file.ends_with("request_changes.rs")
                        && trimmed.starts_with("let dir = ")
                        && trimmed.contains(".map_err(|e| {"))
                    || (file.ends_with("gates.rs")
                        && trimmed.starts_with("let dir = ")
                        && trimmed.contains(".map_err(|e|"))
                    || (file.ends_with("executor_grader.rs")
                        && trimmed.starts_with("let dir = ")
                        && trimmed.contains(".map_err(|e|"));
                if sanctioned {
                    continue;
                }
                // A bare string literal spelling a forbidden pattern
                // out is this test's own pattern list, not a use.
                if forbidden.iter().any(|pat| trimmed == format!("\"{pat}\",")) {
                    continue;
                }
                if forbidden.iter().any(|pat| line.contains(pat)) {
                    offenders.push(format!("{}:{}: {line}", file.display(), n + 1));
                }
            }
        }
        assert!(
            offenders.is_empty(),
            "direct system temp dir use (route through test_tmp_root/test_tempdir):\n{}",
            offenders.join("\n")
        );
    }

    fn collect_rs_files(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                collect_rs_files(&path, out);
            } else if path.extension().is_some_and(|e| e == "rs") {
                out.push(path);
            }
        }
    }

    #[test]
    fn fake_source_search_requires_a_backend() {
        // Every production search scopes to one backend, so an
        // unscoped search is a test bug: the fake fails loudly
        // instead of silently answering with the default results.
        let source = FakeSource::new(vec![]);
        let query = PullRequestSearch {
            backend: None,
            ..PullRequestSearch::default()
        };
        let error = source.search(&query).unwrap_err();
        assert!(
            error
                .to_string()
                .contains("unscoped search: pass a backend")
        );
        // A scoped search still answers with the default results.
        let query = PullRequestSearch {
            backend: Some(PullRequestBackend::Obs),
            ..PullRequestSearch::default()
        };
        assert!(source.search(&query).unwrap().is_empty());
    }

    #[test]
    fn fake_source_uncanned_maintainers_reads_no() {
        // An uncanned package has no maintainers on record, which
        // reads No — never UNKNOWN. A failing read must be canned
        // explicitly.
        let source = FakeSource::new(vec![]);
        assert!(
            source
                .maintainers("openSUSE:Factory", "foo")
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn fake_source_unknown_team_reads_not_a_member() {
        // An unknown team reads false, matching the real client
        // (a NotFound membership read maps to Ok(false)). A
        // failing read must be canned explicitly.
        let source = FakeSource::new(vec![]);
        assert!(!source.is_team_member(7, "someone").unwrap());
    }

    #[test]
    fn fake_for_instance_keys_empty_labels_off_default_alias() {
        // The fake mirrors the real gateway: an empty label
        // resolves through the configured default alias, not
        // the literal "default" key.
        let mut gateway = FakeObsGateway::new();
        gateway.acting_login = Some("root-user".to_string());
        let mut suse = FakeObsGateway::new();
        suse.acting_login = Some("suse-user".to_string());
        let mut default = FakeObsGateway::new();
        default.acting_login = Some("default-user".to_string());
        gateway.by_instance.insert("suse".to_string(), suse);
        gateway.by_instance.insert("default".to_string(), default);
        gateway.default_alias = Some("suse".to_string());
        assert_eq!(
            gateway.for_instance("").unwrap().acting_login().as_deref(),
            Some("suse-user")
        );
        assert_eq!(
            gateway
                .for_instance("suse")
                .unwrap()
                .acting_login()
                .as_deref(),
            Some("suse-user")
        );
        assert_eq!(
            gateway
                .for_instance("default")
                .unwrap()
                .acting_login()
                .as_deref(),
            Some("default-user")
        );
        assert!(gateway.for_instance("missing").is_err());
    }

    #[test]
    fn fake_for_instance_on_a_view_answers_for_its_own_alias() {
        // The fake mirrors the real gateway: a stamped view
        // answers for_instance for its own alias, and errors for
        // any other named alias.
        use crate::obs_gateway::ResolvedInstance;
        let mut gateway = FakeObsGateway::new();
        let mut suse = FakeObsGateway::new();
        suse.acting_login = Some("suse-user".to_string());
        suse.resolved = Some(ResolvedInstance {
            alias: "suse".to_string(),
            alias_configured: true,
            is_default: false,
            url: geectl::obs::OBS_API_BASE.to_string(),
        });
        gateway.by_instance.insert("suse".to_string(), suse);
        let view = gateway.for_instance("suse").unwrap();
        assert_eq!(
            view.for_instance("suse").unwrap().acting_login().as_deref(),
            Some("suse-user")
        );
        // Not the default instance: default work is a misroute.
        assert!(view.for_instance("").is_err());
        assert!(view.for_instance("default").is_err());
        assert!(view.for_instance("missing").is_err());
    }

    #[test]
    fn fake_resolve_instance_reports_the_routed_alias_and_defaultness() {
        // The fake mirrors the real gateway's routing answer: the
        // filing alias resolves to itself and is the default, a
        // view literally named `default` on another URL is not.
        use crate::obs_gateway::ResolvedInstance;
        let mut gateway = FakeObsGateway::new();
        gateway
            .by_instance
            .insert("suse".to_string(), FakeObsGateway::new());
        gateway
            .by_instance
            .insert("default".to_string(), FakeObsGateway::new());
        gateway.default_alias = Some("suse".to_string());
        assert_eq!(
            gateway.resolve_instance("").unwrap(),
            ResolvedInstance {
                alias: "suse".to_string(),
                alias_configured: true,
                is_default: true,
                url: geectl::obs::OBS_API_BASE.to_string(),
            }
        );
        assert_eq!(
            gateway.resolve_instance("suse").unwrap(),
            ResolvedInstance {
                alias: "suse".to_string(),
                alias_configured: true,
                is_default: true,
                url: geectl::obs::OBS_API_BASE.to_string(),
            }
        );
        assert_eq!(
            gateway.resolve_instance("default").unwrap(),
            ResolvedInstance {
                alias: "default".to_string(),
                alias_configured: true,
                is_default: false,
                url: geectl::obs::OBS_API_BASE.to_string(),
            }
        );
        assert!(gateway.resolve_instance("missing").is_err());
        // A stamped default view answers the empty/default
        // labels with its own resolution — mirroring the
        // resolution `from_instance_clients` stamps on real views.
        let mut view = FakeObsGateway::new();
        view.resolved = Some(ResolvedInstance {
            alias: "suse".to_string(),
            alias_configured: true,
            is_default: true,
            url: geectl::obs::OBS_API_BASE.to_string(),
        });
        assert_eq!(
            view.resolve_instance("default").unwrap(),
            ResolvedInstance {
                alias: "suse".to_string(),
                alias_configured: true,
                is_default: true,
                url: geectl::obs::OBS_API_BASE.to_string(),
            }
        );
    }

    #[test]
    fn fake_resolve_instance_on_a_single_fake() {
        use crate::obs_gateway::ResolvedInstance;
        let gateway = FakeObsGateway::new();
        assert_eq!(
            gateway.resolve_instance("").unwrap(),
            ResolvedInstance {
                alias: "default".to_string(),
                alias_configured: false,
                is_default: true,
                url: geectl::obs::OBS_API_BASE.to_string(),
            }
        );
        assert_eq!(
            gateway.resolve_instance("default").unwrap(),
            ResolvedInstance {
                alias: "default".to_string(),
                alias_configured: false,
                is_default: true,
                url: geectl::obs::OBS_API_BASE.to_string(),
            }
        );
        assert!(gateway.resolve_instance("suse").is_err());
    }

    #[test]
    fn fake_empty_label_does_not_fall_back_to_a_literal_default_view() {
        // The fake mirrors the real gateway: with no default
        // alias configured, an empty label takes the gateway
        // itself, not a view literally named `default`.
        use crate::obs_gateway::ResolvedInstance;
        let mut gateway = FakeObsGateway::new();
        gateway.acting_login = Some("root-user".to_string());
        let mut default = FakeObsGateway::new();
        default.acting_login = Some("default-user".to_string());
        gateway.by_instance.insert("default".to_string(), default);
        assert_eq!(
            gateway.for_instance("").unwrap().acting_login().as_deref(),
            Some("root-user")
        );
        assert_eq!(
            gateway.resolve_instance("").unwrap(),
            ResolvedInstance {
                alias: "default".to_string(),
                alias_configured: false,
                is_default: true,
                url: geectl::obs::OBS_API_BASE.to_string(),
            }
        );
    }

    #[test]
    fn fake_resolve_instance_reports_the_view_stamped_url() {
        // A view's stamped resolution carries its URL: the root
        // reports that URL for the alias, not the view's own
        // `obs_url` field.
        use crate::obs_gateway::ResolvedInstance;
        let mut gateway = FakeObsGateway::new();
        let mut suse = FakeObsGateway::new();
        suse.obs_url = "https://api.other.example".to_string();
        suse.resolved = Some(ResolvedInstance {
            alias: "suse".to_string(),
            alias_configured: true,
            is_default: false,
            url: "https://api.suse.example".to_string(),
        });
        gateway.by_instance.insert("suse".to_string(), suse);
        assert_eq!(
            gateway.resolve_instance("suse").unwrap(),
            ResolvedInstance {
                alias: "suse".to_string(),
                alias_configured: true,
                is_default: false,
                url: "https://api.suse.example".to_string(),
            }
        );
    }

    /// A symlink at the lock name must not be swept: the flock
    /// would land on the linked file's inode, and the acquired
    /// "ownership" would prove nothing about this directory.
    #[test]
    #[cfg(unix)]
    fn sweep_leaves_a_dir_whose_lock_is_a_symlink() {
        let dir = super::test_tempdir().unwrap();
        let root = dir.path();
        let dead = root.join(i32::MAX.to_string());
        std::fs::create_dir(&dead).unwrap();
        std::fs::File::create_new(dead.join(super::TEST_TMP_OWNERSHIP_MARKER)).unwrap();
        let target = root.join("lock-target");
        std::fs::write(&target, "not ours").unwrap();
        std::os::unix::fs::symlink(&target, dead.join(super::TEST_TMP_OWNERSHIP_LOCK)).unwrap();
        let far_future = SystemTime::now() + std::time::Duration::from_secs(30 * 24 * 60 * 60);
        super::sweep_stale_test_tmp_at(
            root,
            far_future,
            TEST_TMP_REAP_GRACE,
            TEST_TMP_PID_DIR_MAX_AGE,
        );
        assert!(dead.exists(), "dir with a symlinked lock was reaped");
    }

    /// The anchored walk refuses a symlinked ancestor, not just a
    /// symlinked final component: a link anywhere on the path
    /// refuses the open, so the sweep never lists a linked tree.
    #[test]
    #[cfg(unix)]
    fn open_verified_dir_refuses_a_symlinked_ancestor() {
        let dir = super::test_tempdir().unwrap();
        let real = dir.path().join("real");
        std::fs::create_dir(&real).unwrap();
        let holder = super::test_tempdir().unwrap();
        let link = holder.path().join("link");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        let under = link.join("child");
        std::fs::create_dir(&under).unwrap();
        assert!(
            super::open_verified_dir(&under).is_none(),
            "open_verified_dir accepted a dir under a symlinked ancestor"
        );
        assert!(
            super::open_verified_dir(&real).is_some(),
            "open_verified_dir refused a real dir"
        );
    }

    /// The name-identity check sees a directory swapped in at the
    /// same name: the handle's inode no longer matches the name,
    /// so the entry must not be removed by name.
    #[test]
    #[cfg(unix)]
    fn dir_fd_matches_name_at_detects_a_swapped_entry() {
        let dir = super::test_tempdir().unwrap();
        let root = super::open_verified_dir(dir.path()).unwrap();
        let victim = dir.path().join("victim");
        std::fs::create_dir(&victim).unwrap();
        let fd = super::open_verified_dir(&victim).unwrap();
        let name = std::ffi::CString::new("victim").unwrap();
        assert!(super::dir_fd_matches_name_at(&root, &name, &fd));
        let moved = dir.path().join("victim-moved");
        std::fs::rename(&victim, &moved).unwrap();
        std::fs::create_dir(&victim).unwrap();
        assert!(
            !super::dir_fd_matches_name_at(&root, &name, &fd),
            "dir_fd_matches_name_at accepted a swapped-in directory"
        );
    }

    /// A failed removal leaves the marker and the lock in place, so
    /// a later sweep can retry: the entry is not half-removed into
    /// an unmarked directory the sweep will never touch again.
    #[test]
    #[cfg(unix)]
    fn sweep_leaves_a_dir_with_an_unremovable_child_and_reaps_it_after_repair() {
        let dir = super::test_tempdir().unwrap();
        let root = dir.path();
        let dead = owned_dir_under(root, &i32::MAX.to_string());
        let child = dead.join("child");
        std::fs::create_dir(&child).unwrap();
        std::fs::write(child.join("file"), "x").unwrap();
        // Read-only: the file inside cannot be unlinked without
        // write permission on the child directory.
        let probe = child.join(".removal-probe");
        std::fs::write(&probe, "x").unwrap();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&child, std::fs::Permissions::from_mode(0o555)).unwrap();
        // A privileged container (root / DAC override) can still
        // remove from a 0555 directory, so a successful probe skips
        // only this permission-dependent case instead of failing
        // the suite.
        if std::fs::remove_file(&probe).is_ok() {
            eprintln!("skipping: chmod 0555 did not deny removal (running as root?)");
            std::fs::set_permissions(&child, std::fs::Permissions::from_mode(0o755)).unwrap();
            return;
        }
        let far_future = SystemTime::now() + std::time::Duration::from_secs(30 * 24 * 60 * 60);
        super::sweep_stale_test_tmp_at(
            root,
            far_future,
            TEST_TMP_REAP_GRACE,
            TEST_TMP_PID_DIR_MAX_AGE,
        );
        assert!(dead.exists(), "dir with an unremovable child was reaped");
        assert!(
            dead.join(super::TEST_TMP_OWNERSHIP_MARKER).exists(),
            "failed sweep removed the marker: the dir can never be retried"
        );
        assert!(
            dead.join(super::TEST_TMP_OWNERSHIP_LOCK).exists(),
            "failed sweep removed the lock: the dir can never be retried"
        );
        // Repair the permissions and sweep again: the retry reaps it.
        std::fs::set_permissions(&child, std::fs::Permissions::from_mode(0o755)).unwrap();
        super::sweep_stale_test_tmp_at(
            root,
            far_future,
            TEST_TMP_REAP_GRACE,
            TEST_TMP_PID_DIR_MAX_AGE,
        );
        assert!(!dead.exists(), "repaired dir was not reaped on retry");
    }

    /// A FIFO inside a stale marked directory is unlinked: the
    /// removal verifies by re-statting by name, never opening the
    /// entry, so a dead owner's FIFO is removed like any other file
    /// instead of hanging the sweep waiting for a writer.
    #[test]
    #[cfg(unix)]
    fn sweep_reaps_a_stale_dir_containing_a_fifo() {
        let dir = super::test_tempdir().unwrap();
        let root = dir.path();
        let dead = owned_dir_under(root, &i32::MAX.to_string());
        let status = std::process::Command::new("mkfifo")
            .arg(dead.join("queue.json"))
            .status()
            .unwrap();
        assert!(status.success(), "mkfifo failed: {status}");
        let far_future = SystemTime::now() + std::time::Duration::from_secs(30 * 24 * 60 * 60);
        super::sweep_stale_test_tmp_at(
            root,
            far_future,
            TEST_TMP_REAP_GRACE,
            TEST_TMP_PID_DIR_MAX_AGE,
        );
        assert!(!dead.exists(), "stale dir containing a FIFO was not reaped");
    }

    /// A symlink inside a stale marked directory is unlinked, and
    /// its target is left alone: the removal verifies by re-statting
    /// by name, and opening a link to verify would refuse it and
    /// leave the directory unreapable.
    #[test]
    #[cfg(unix)]
    fn sweep_reaps_a_stale_dir_containing_a_symlink() {
        let dir = super::test_tempdir().unwrap();
        let root = dir.path();
        let dead = owned_dir_under(root, &i32::MAX.to_string());
        let target = root.join("link-target");
        std::fs::write(&target, "not ours").unwrap();
        std::os::unix::fs::symlink(&target, dead.join("link")).unwrap();
        let far_future = SystemTime::now() + std::time::Duration::from_secs(30 * 24 * 60 * 60);
        super::sweep_stale_test_tmp_at(
            root,
            far_future,
            TEST_TMP_REAP_GRACE,
            TEST_TMP_PID_DIR_MAX_AGE,
        );
        assert!(
            !dead.exists(),
            "stale dir containing a symlink was not reaped"
        );
        assert!(
            target.exists(),
            "sweep followed the symlink and removed its target"
        );
    }

    /// Child-process half of `sweep_reaps_a_stale_dir_containing_a_socket`:
    /// binds a Unix socket by relative name from inside the directory
    /// named by `FRESHCRAB_TEST_BIND_SOCKET_DIR`. A no-op when the
    /// suite runs it without the variable set. The `set_current_dir`
    /// here is confined to this child process — it dies with it.
    #[test]
    #[cfg(unix)]
    fn bind_socket_by_relative_name() {
        let Some(dir) = std::env::var_os("FRESHCRAB_TEST_BIND_SOCKET_DIR") else {
            return;
        };
        std::env::set_current_dir(&dir).unwrap();
        let socket = std::os::unix::net::UnixListener::bind("sock").unwrap();
        drop(socket);
    }

    /// A socket inside a stale marked directory is unlinked: the
    /// removal verifies by re-statting by name, never opening the
    /// entry, so a socket does not leave the directory unreapable.
    #[test]
    #[cfg(unix)]
    fn sweep_reaps_a_stale_dir_containing_a_socket() {
        let dir = super::test_tempdir().unwrap();
        let root = dir.path();
        let dead = owned_dir_under(root, &i32::MAX.to_string());
        // The socket path must stay under sun_path: bind by a
        // relative name from inside the fixture dir instead of the
        // absolute path, which exceeds the limit under a long
        // checkout. The bind runs in a child process, so the
        // working-directory change never touches the test runner.
        super::run_child_test_with_env(
            "test_support::tests::bind_socket_by_relative_name",
            &[("FRESHCRAB_TEST_BIND_SOCKET_DIR", dead.as_path())],
        );
        assert!(dead.join("sock").exists(), "child did not bind the socket");
        let far_future = SystemTime::now() + std::time::Duration::from_secs(30 * 24 * 60 * 60);
        super::sweep_stale_test_tmp_at(
            root,
            far_future,
            TEST_TMP_REAP_GRACE,
            TEST_TMP_PID_DIR_MAX_AGE,
        );
        assert!(
            !dead.exists(),
            "stale dir containing a socket was not reaped"
        );
    }

    /// A file whose permissions deny opening is still unlinked: the
    /// removal verifies by re-statting by name, never opening the
    /// file, so an unreadable file does not leave the directory
    /// unreapable.
    #[test]
    #[cfg(unix)]
    fn sweep_reaps_a_stale_dir_containing_an_unreadable_file() {
        let dir = super::test_tempdir().unwrap();
        let root = dir.path();
        let dead = owned_dir_under(root, &i32::MAX.to_string());
        let unreadable = dead.join("secret");
        std::fs::write(&unreadable, "x").unwrap();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&unreadable, std::fs::Permissions::from_mode(0o000)).unwrap();
        let far_future = SystemTime::now() + std::time::Duration::from_secs(30 * 24 * 60 * 60);
        super::sweep_stale_test_tmp_at(
            root,
            far_future,
            TEST_TMP_REAP_GRACE,
            TEST_TMP_PID_DIR_MAX_AGE,
        );
        assert!(
            !dead.exists(),
            "stale dir containing an unreadable file was not reaped"
        );
    }

    /// A subdir named with this process's own pid is a recycled pid
    /// from a previous run, not the current run's dir — the current
    /// run's dir survives because its lock is held — so the stale
    /// one is reaped and the locked one is kept.
    #[test]
    #[cfg(unix)]
    fn sweep_reaps_a_recycled_own_pid_subdir_and_keeps_the_current_locked_one() {
        let dir = super::test_tempdir().unwrap();
        let root = dir.path();
        let pid = std::process::id();
        let stale = owned_dir_under(root, &format!("{pid}-stale"));
        let current = owned_dir_under(root, &format!("{pid}-live"));
        // Hold the lock as the current run would: the sweep opens a
        // second descriptor and must see the lock taken.
        let lock = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(current.join(super::TEST_TMP_OWNERSHIP_LOCK))
            .unwrap();
        {
            use fs2::FileExt;
            lock.try_lock_exclusive().unwrap();
        }
        let far_future = SystemTime::now() + std::time::Duration::from_secs(30 * 24 * 60 * 60);
        super::sweep_stale_test_tmp_at(
            root,
            far_future,
            TEST_TMP_REAP_GRACE,
            TEST_TMP_PID_DIR_MAX_AGE,
        );
        assert!(!stale.exists(), "recycled own-pid subdir was not reaped");
        assert!(current.exists(), "current locked own-pid subdir was reaped");
    }

    /// A creator paused between creating its directory and marking
    /// it is not swept: the unmarked dir is left alone, and once
    /// the creator finishes — marker published, lock held — it
    /// survives while the creator lives, and is reaped only after
    /// the creator releases the lock.
    #[test]
    #[cfg(unix)]
    fn sweep_leaves_a_paused_creator_dir_alone_until_it_is_marked() {
        let dir = super::test_tempdir().unwrap();
        let root = dir.path();
        let paused = root.join("paused-creator");
        std::fs::create_dir(&paused).unwrap();
        let far_future = SystemTime::now() + std::time::Duration::from_secs(30 * 24 * 60 * 60);
        super::sweep_stale_test_tmp_at(
            root,
            far_future,
            TEST_TMP_REAP_GRACE,
            TEST_TMP_PID_DIR_MAX_AGE,
        );
        assert!(paused.exists(), "unmarked paused-creator dir was reaped");
        // The creator finishes: lock file, flock held, marker.
        let lock = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(paused.join(super::TEST_TMP_OWNERSHIP_LOCK))
            .unwrap();
        {
            use fs2::FileExt;
            lock.try_lock_exclusive().unwrap();
        }
        std::fs::File::create_new(paused.join(super::TEST_TMP_OWNERSHIP_MARKER)).unwrap();
        super::sweep_stale_test_tmp_at(
            root,
            far_future,
            TEST_TMP_REAP_GRACE,
            TEST_TMP_PID_DIR_MAX_AGE,
        );
        assert!(paused.exists(), "marked dir with a live creator was reaped");
        // The creator releases the lock: the next sweep reaps it.
        drop(lock);
        super::sweep_stale_test_tmp_at(
            root,
            far_future,
            TEST_TMP_REAP_GRACE,
            TEST_TMP_PID_DIR_MAX_AGE,
        );
        assert!(!paused.exists(), "released creator dir was not reaped");
    }

    /// Unmarking refuses a directory replaced at the name: the
    /// other fixture's marker and lock survive, and the removal the
    /// caller wanted fails closed instead of stripping them.
    #[test]
    #[cfg(unix)]
    fn test_tmp_unmark_owned_refuses_a_replaced_directory() {
        let a = super::test_tempdir().unwrap();
        let b = super::test_tempdir().unwrap();
        let a_path = a.path().to_path_buf();
        let a_old = a.path().with_file_name(format!(
            "{}-old",
            a.path().file_name().unwrap().to_string_lossy()
        ));
        std::fs::rename(&a_path, &a_old).unwrap();
        std::fs::rename(b.path(), &a_path).unwrap();
        super::test_tmp_unmark_owned(&a_path);
        assert!(
            a_path.join(super::TEST_TMP_OWNERSHIP_MARKER).is_file(),
            "replaced fixture lost its marker to the unmark"
        );
        assert!(
            a_path.join(super::TEST_TMP_OWNERSHIP_LOCK).is_file(),
            "replaced fixture lost its lock to the unmark"
        );
        assert!(
            a_old.join(super::TEST_TMP_OWNERSHIP_MARKER).is_file(),
            "moved-aside fixture lost its marker"
        );
        // Teardown: put both fixtures back where the registry
        // expects them, so each unmarks through its own held lock.
        std::fs::rename(&a_path, b.path()).unwrap();
        std::fs::rename(&a_old, &a_path).unwrap();
        super::test_tmp_unmark_owned(&a_path);
        std::fs::remove_dir(&a_path).unwrap();
        super::test_tmp_unmark_owned(b.path());
        std::fs::remove_dir(b.path()).unwrap();
    }

    /// A directory renamed away and back keeps its held lock: the
    /// registry prune on a concurrent mark must not drop a lock
    /// whose path only transiently does not exist — dropping it
    /// releases the live flock, and unmark then silently no-ops
    /// while another process's sweep can reap the live directory.
    #[test]
    #[cfg(unix)]
    fn held_lock_survives_a_rename_away_and_concurrent_mark() {
        let b = super::test_tmp_fixture_dir("held-lock-rename").unwrap();
        let b_away = b.with_file_name(format!("{}-away", b.file_name().unwrap().to_string_lossy()));
        std::fs::rename(&b, &b_away).unwrap();
        // A concurrent mark prunes the registry: the prune must
        // not drop B's entry while its path transiently does not
        // exist, or its flock is released.
        let _other = super::test_tempdir().unwrap();
        std::fs::rename(&b_away, &b).unwrap();
        // The lock is still held: a sweep-style acquire must fail.
        let dirfd = super::open_verified_dir(&b).expect("fixture dir did not open verified");
        assert!(
            matches!(
                super::acquire_test_tmp_ownership_lock_at(&dirfd),
                super::TestTmpLock::Held
            ),
            "a renamed-away directory lost its held lock to the registry prune"
        );
        // Teardown still works: unmark removes both ownership files.
        super::test_tmp_unmark_owned(&b);
        assert!(
            !b.join(super::TEST_TMP_OWNERSHIP_MARKER).exists(),
            "unmark left the marker behind"
        );
        assert!(
            !b.join(super::TEST_TMP_OWNERSHIP_LOCK).exists(),
            "unmark left the lock behind"
        );
        std::fs::remove_dir(&b).unwrap();
    }

    /// Dropping a test temp dir whose path was swapped for a foreign
    /// directory keeps the foreign directory: the drop removes only
    /// the directory this process marked, never whatever happens to
    /// sit at the path.
    #[test]
    #[cfg(unix)]
    fn test_tempdir_drop_keeps_a_swapped_in_directory() {
        let dir = super::test_tempdir().unwrap();
        let path = dir.path().to_path_buf();
        let orig = path.with_file_name(format!(
            "{}-orig",
            path.file_name().unwrap().to_string_lossy()
        ));
        std::fs::rename(&path, &orig).unwrap();
        let foreign = super::test_tmp_fixture_dir("swapped-in").unwrap();
        std::fs::write(foreign.join("sentinel.txt"), "foreign").unwrap();
        std::fs::rename(&foreign, &path).unwrap();
        drop(dir);
        assert!(
            path.join("sentinel.txt").is_file(),
            "dropping the temp dir deleted the swapped-in foreign directory"
        );
        assert!(
            orig.exists(),
            "dropping the temp dir removed the moved-aside original"
        );
        // Teardown: both dirs are removed directly. Unmark cannot
        // release the foreign dir — its registry entry is keyed by
        // its pre-rename path, and the entry at this path belongs to
        // the original — so the test removes its own fixture itself.
        std::fs::remove_dir_all(&orig).unwrap();
        std::fs::remove_dir_all(&path).unwrap();
    }

    /// Dropping a test temp dir whose directory was removed,
    /// recreated and marked again in the same process must not
    /// delete the replacement: the re-marking replaces the
    /// registry entry for the path, so a drop that checks the
    /// current entry by path would empty and unlink the new
    /// fixture. The replacement and its lock must survive the
    /// old handle's drop.
    #[test]
    #[cfg(unix)]
    fn test_tempdir_drop_keeps_a_directory_removed_recreated_and_remarked() {
        let dir = super::test_tempdir().unwrap();
        let path = dir.path().to_path_buf();
        // Remove the original, recreate at the same path, and mark
        // the replacement in this process: the re-marking replaces
        // the registry entry for the path.
        std::fs::remove_dir_all(&path).unwrap();
        std::fs::create_dir(&path).unwrap();
        super::test_tmp_mark_owned(&path).unwrap();
        std::fs::write(path.join("sentinel.txt"), "replacement").unwrap();
        drop(dir);
        assert!(
            path.join("sentinel.txt").is_file(),
            "dropping the old temp dir deleted the recreated replacement"
        );
        assert!(
            path.join(super::TEST_TMP_OWNERSHIP_MARKER).is_file(),
            "dropping the old temp dir unmarked the replacement"
        );
        // The replacement's lock must still be held: opening the
        // lock file again and trying to take it must fail while
        // this process holds the replacement's lock.
        let lock = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(path.join(super::TEST_TMP_OWNERSHIP_LOCK))
            .unwrap();
        assert!(
            lock.try_lock_exclusive().is_err(),
            "dropping the old temp dir released the replacement's lock"
        );
        // Teardown: unmark the replacement and remove it directly.
        super::test_tmp_unmark_owned(&path);
        std::fs::remove_dir_all(&path).unwrap();
    }

    /// Dropping a test temp dir whose directory was swapped after
    /// the ownership check keeps the replacement: the drop checks
    /// ownership by path, then reopens the name to remove it, and
    /// a directory swapped in between those steps must not lose
    /// its contents — the removal proves the opened directory is
    /// the one this process holds the lock for, through the
    /// handle, before emptying it. Replays the drop's two steps
    /// with the swap injected between them, so the window is
    /// pinned instead of merely the swap-before-drop case.
    #[test]
    #[cfg(unix)]
    fn remove_test_tempdir_refuses_a_directory_swapped_after_the_ownership_check() {
        let dir = super::test_tempdir().unwrap();
        let path = dir.path().to_path_buf();
        // The drop's first step: the ownership check passes while
        // the original is still at the path.
        assert!(
            super::test_tmp_dir_still_owned(&path, &dir.lock),
            "fresh test temp dir failed its own ownership check"
        );
        // The swap: the original moves aside and a live
        // replacement — another fixture, with its own marker and
        // lock — takes the name.
        let orig = path.with_file_name(format!(
            "{}-orig",
            path.file_name().unwrap().to_string_lossy()
        ));
        std::fs::rename(&path, &orig).unwrap();
        let replacement = super::test_tmp_fixture_dir("swapped-in-after-check").unwrap();
        std::fs::write(replacement.join("sentinel.txt"), "replacement").unwrap();
        std::fs::rename(&replacement, &path).unwrap();
        // The drop's second step, replayed: the removal must
        // refuse, and the replacement's sentinel must survive.
        assert_eq!(super::remove_test_tempdir(&path, &dir.lock), Some(false));
        assert!(
            path.join("sentinel.txt").is_file(),
            "removal after the ownership check deleted the replacement's sentinel"
        );
        assert!(
            orig.exists(),
            "removal after the ownership check removed the moved-aside original"
        );
        // Teardown: both dirs are removed directly. Unmark cannot
        // release the replacement — its registry entry is keyed by
        // its pre-rename path, and the entry at this path belongs
        // to the original — so the test removes its own fixtures
        // itself, as the swap-before-drop test does.
        std::fs::remove_dir_all(&orig).unwrap();
        std::fs::remove_dir_all(&path).unwrap();
    }

    /// A refused cleanup releases only its own lock: dropping a
    /// temp dir whose marker was replaced by a symlink refuses the
    /// removal — the marker is no longer a regular file — but the
    /// drop must still release this handle's registration, and
    /// only that one. If the marker disappears while the lock
    /// stays linked, the registry must not keep holding the
    /// descriptor and flock for the process lifetime.
    #[test]
    #[cfg(unix)]
    fn test_tempdir_drop_releases_only_its_own_lock_on_refused_cleanup() {
        use fs2::FileExt;
        let dir = super::test_tempdir().unwrap();
        let path = dir.path().to_path_buf();
        // Break the marker without touching the lock: the
        // ownership check still passes — it never looks at the
        // marker — but the handle-anchored removal refuses on the
        // non-regular marker.
        std::fs::remove_file(path.join(super::TEST_TMP_OWNERSHIP_MARKER)).unwrap();
        std::os::unix::fs::symlink("/nonexistent", path.join(super::TEST_TMP_OWNERSHIP_MARKER))
            .unwrap();
        // A second, live fixture keeps its own lock: the release
        // must not touch any registration but this handle's.
        let other = super::test_tempdir().unwrap();
        let other_path = other.path().to_path_buf();
        drop(dir);
        // The refused directory is left in place for a later sweep.
        assert!(path.is_dir(), "refused cleanup removed the directory");
        // This handle's lock is released: taking it again succeeds.
        let lock = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(path.join(super::TEST_TMP_OWNERSHIP_LOCK))
            .unwrap();
        assert!(
            lock.try_lock_exclusive().is_ok(),
            "refused cleanup kept its own lock held"
        );
        // The other fixture's lock is untouched.
        let other_lock = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(other_path.join(super::TEST_TMP_OWNERSHIP_LOCK))
            .unwrap();
        assert!(
            other_lock.try_lock_exclusive().is_err(),
            "refused cleanup released another fixture's lock"
        );
        // Teardown: remove the refused directory directly; the
        // other fixture drops normally at the end of the test.
        std::fs::remove_dir_all(&path).unwrap();
    }

    /// A drop that finds its directory gone still releases its
    /// own lock: removing the directory leaves the registration in
    /// place — the lock file is unlinked, so the entry is pruned
    /// only on the next mark — and the drop must not rely on that
    /// pruning to free the descriptor and flock.
    #[test]
    fn test_tempdir_drop_releases_its_lock_when_the_directory_is_gone() {
        let dir = super::test_tempdir().unwrap();
        let path = dir.path().to_path_buf();
        std::fs::remove_dir_all(&path).unwrap();
        drop(dir);
        assert!(
            super::held_test_tmp_lock_file(&path).is_none(),
            "drop of a removed directory kept its lock registration"
        );
    }

    /// Dropping the `TempDir` a `TestTempDir` wraps must never remove
    /// a directory by path: `test_tempdir()` disarms the `TempDir`
    /// before marking, so a marking failure drops a disarmed handle
    /// and the verified-removal success path drops a disarmed handle
    /// too. This pins the disarm directly — the inner `TempDir` is
    /// taken out and dropped on its own, bypassing `TestTempDir::drop`,
    /// and the directory must still be there.
    #[test]
    fn test_tempdir_inner_drop_removes_nothing() {
        let mut dir = super::test_tempdir().unwrap();
        let path = dir.path().to_path_buf();
        let inner = dir.inner.take().expect("TestTempDir holds a TempDir");
        drop(inner);
        assert!(
            path.is_dir(),
            "dropping the disarmed TempDir removed the directory"
        );
        // Teardown: the dir is still marked and locked; unmark it
        // and remove it directly (the wrapper now holds no handle).
        super::test_tmp_unmark_owned(&path);
        std::fs::remove_dir_all(&path).unwrap();
    }

    /// A directory recreated at a `TestTempDir`'s path after the
    /// verified removal must survive the handle's drop: the verified
    /// removal owns deletion, and the disarmed `TempDir` drop must
    /// not remove by path. This replays the success path's sequence
    /// — verified removal, recreation, inner drop — with the
    /// recreation injected by the test, so the window the drop
    /// closes is pinned.
    #[test]
    #[cfg(unix)]
    fn test_tempdir_drop_leaves_a_directory_recreated_after_verified_removal() {
        let mut dir = super::test_tempdir().unwrap();
        let path = dir.path().to_path_buf();
        // The verified removal the drop performs, replayed here so
        // the test can recreate a directory at the path before the
        // inner handle is dropped.
        assert_eq!(super::remove_test_tempdir(&path, &dir.lock), Some(true));
        let recreated = path.clone();
        std::fs::create_dir(&recreated).unwrap();
        std::fs::write(recreated.join("sentinel.txt"), "recreated").unwrap();
        // Release the lock the verified removal left behind, as the
        // drop does on its success path.
        super::release_test_tmp_lock(&path, &dir.lock);
        let inner = dir.inner.take().expect("TestTempDir holds a TempDir");
        drop(inner);
        assert!(
            recreated.join("sentinel.txt").is_file(),
            "dropping the TempDir after verified removal deleted the recreated directory"
        );
        // Teardown: the recreated dir is the test's own, unmarked.
        std::fs::remove_dir_all(&recreated).unwrap();
    }

    /// The device check pins same-device and cross-device pairs:
    /// fixture dirs share a device, a tmpfs dir does not.
    #[test]
    #[cfg(unix)]
    fn dir_fds_share_device_pins_same_and_other_devices() {
        use std::os::unix::fs::MetadataExt;
        let a = super::test_tempdir().unwrap();
        let b = super::test_tempdir().unwrap();
        let open = |p: &std::path::Path| {
            rustix::fs::open(
                p,
                rustix::fs::OFlags::RDONLY
                    | rustix::fs::OFlags::DIRECTORY
                    | rustix::fs::OFlags::CLOEXEC,
                rustix::fs::Mode::empty(),
            )
            .unwrap()
        };
        let a_fd = open(a.path());
        let b_fd = open(b.path());
        assert!(
            super::dir_fds_share_device(&a_fd, &b_fd),
            "same-device fixture dirs were reported on different devices"
        );
        assert!(
            super::dir_fds_share_device(&a_fd, &a_fd),
            "a directory was not on the same device as itself"
        );
        // A directory on another device (tmpfs /dev/shm vs the
        // worktree) is refused — skipped where the box has no
        // second device to compare against.
        let shm = std::path::PathBuf::from(format!(
            "/dev/shm/freshcrab-device-probe-{}",
            std::process::id()
        ));
        if std::fs::create_dir(&shm).is_ok() {
            struct Remove(std::path::PathBuf);
            impl Drop for Remove {
                fn drop(&mut self) {
                    let _ = std::fs::remove_dir(&self.0);
                }
            }
            let _remove = Remove(shm.clone());
            let shm_fd = open(&shm);
            let shm_dev = std::fs::metadata(&shm).unwrap().dev();
            let a_dev = std::fs::metadata(a.path()).unwrap().dev();
            if shm_dev != a_dev {
                assert!(
                    !super::dir_fds_share_device(&a_fd, &shm_fd),
                    "cross-device directory was reported on the same device"
                );
            }
        }
    }

    /// The lock acquired through a directory handle is retained
    /// with close-on-exec: a child process must not inherit it and
    /// keep the flock alive past this process.
    #[test]
    #[cfg(unix)]
    fn acquired_ownership_lock_at_is_close_on_exec() {
        let parent = super::test_tempdir().unwrap();
        let dir = parent.path().join("lock-target");
        std::fs::create_dir(&dir).unwrap();
        std::fs::File::create_new(dir.join(super::TEST_TMP_OWNERSHIP_LOCK)).unwrap();
        let dirfd = super::open_verified_dir(&dir).expect("fixture dir did not open verified");
        let file = match super::acquire_test_tmp_ownership_lock_at(&dirfd) {
            super::TestTmpLock::Acquired(file) => file,
            _ => panic!("unheld lock file was not acquirable"),
        };
        let flags = rustix::io::fcntl_getfd(&file).expect("fcntl F_GETFD failed");
        assert!(
            flags.contains(rustix::io::FdFlags::CLOEXEC),
            "retained lock descriptor lacks CLOEXEC and would leak into children"
        );
    }

    /// Marker the driver test below sets on the child process so
    /// it forces the `openat2`-unavailable path instead of using
    /// the syscall.
    const FORCE_NO_OPENAT2_ENV: &str = "FRESHCRAB_TEST_TMP_FORCE_NO_OPENAT2";

    /// Whether `unshare -rm` can create a user and mount namespace
    /// on this host: a probe that runs nothing but `true` inside
    /// the namespace, so a failure proves the setup is unavailable
    /// — not that the mount test failed. On hosts where unprivileged
    /// user namespaces are disabled, `unshare` fails writing
    /// uid_map before the child test starts.
    #[cfg(unix)]
    fn user_mount_namespaces_available() -> bool {
        std::process::Command::new("unshare")
            .arg("-rm")
            .arg("true")
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .map(|s| s.success())
            .unwrap_or(false)
    }

    /// The sweep never descends into a mounted subtree: a tmpfs
    /// mounted inside a stale fixture is left in place, and the
    /// fixture is left marked for a later sweep to retry. Runs as
    /// a child of the driver test below. The first level re-executes
    /// the test binary under `unshare -rm`, so the mount lives in
    /// a private namespace and dies with the inner process; the
    /// mount itself goes through the `mount` binary, so no unsafe
    /// code is needed anywhere. Standalone this is a no-op —
    /// mounting in the suite process would disturb every other
    /// test.
    #[test]
    #[cfg(unix)]
    fn sweep_does_not_descend_across_a_mount() {
        if std::env::var_os(MOUNT_PROBE_ENV).is_none() {
            return;
        }
        if std::env::var_os(MOUNT_NS_READY_ENV).is_none() {
            // Probe namespace support separately from the mount
            // test: where user namespaces are unavailable, `unshare`
            // fails writing uid_map before the child test starts,
            // and that is a skip — not a failure of the sweep. Once
            // the test runs inside a namespace, its failure is a
            // real failure.
            if !user_mount_namespaces_available() {
                eprintln!("skipping: user namespaces are unavailable here");
                return;
            }
            let exe = std::env::current_exe().unwrap();
            let mut cmd = std::process::Command::new("unshare");
            cmd.arg("-rm")
                .arg(&exe)
                .arg("--exact")
                .arg("test_support::tests::sweep_does_not_descend_across_a_mount")
                .arg("--nocapture")
                .env(MOUNT_PROBE_ENV, "1")
                .env(MOUNT_NS_READY_ENV, "1")
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::piped());
            // Forward the forced-unavailable flag into the
            // namespace, so the driver that sets it pins the
            // fallback in the run that actually mounts.
            if std::env::var_os(FORCE_NO_OPENAT2_ENV).is_some() {
                cmd.env(FORCE_NO_OPENAT2_ENV, "1");
            }
            let out = cmd.output();
            let Ok(out) = out else {
                eprintln!("skipping: cannot run unshare here");
                return;
            };
            let stdout = String::from_utf8_lossy(&out.stdout);
            let stderr = String::from_utf8_lossy(&out.stderr);
            assert!(
                out.status.success() && stdout.contains("1 passed"),
                "mount probe failed in child\nstdout:\n{stdout}\nstderr:\n{stderr}"
            );
            return;
        }
        // Forcing the unavailable-syscall path: the driver below
        // sets this when it wants the mount-aware fallback instead
        // of `openat2`. Linux only — the flag does not exist
        // elsewhere.
        #[cfg(target_os = "linux")]
        if std::env::var_os(FORCE_NO_OPENAT2_ENV).is_some() {
            super::force_openat2_unavailable_for_tests();
        }
        let dir = super::test_tempdir().unwrap();
        let root = dir.path();
        let stale = owned_dir_under(root, "stale-with-mount");
        let sub = stale.join("sub");
        std::fs::create_dir(&sub).unwrap();
        // A second stale fixture carrying a same-filesystem bind
        // mount: the bind target shares the fixture's device, so the
        // device check passes it — only the open-time mount-point
        // refusal keeps the sweep out of the bound tree.
        let stale_bind = owned_dir_under(root, "stale-with-bind");
        let bind_src = root.join("bind-src");
        std::fs::create_dir(&bind_src).unwrap();
        std::fs::write(bind_src.join("sentinel.txt"), "bound").unwrap();
        let bind = stale_bind.join("bind");
        std::fs::create_dir(&bind).unwrap();
        // Keep mounts private first: without this, the tmpfs would
        // propagate to the parent namespace.
        let private = std::process::Command::new("mount")
            .arg("--make-rprivate")
            .arg("/")
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        let mounted = private
            && std::process::Command::new("mount")
                .arg("-t")
                .arg("tmpfs")
                .arg("tmpfs")
                .arg(&sub)
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .status()
                .map(|s| s.success())
                .unwrap_or(false);
        let bound = private
            && std::process::Command::new("mount")
                .arg("--bind")
                .arg(&bind_src)
                .arg(&bind)
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .status()
                .map(|s| s.success())
                .unwrap_or(false);
        if !mounted && !bound {
            eprintln!("skipping: cannot mount a tmpfs or a bind mount here");
            return;
        }
        if mounted {
            let planted = sub.join("planted");
            std::fs::write(&planted, "x").unwrap();
        }
        let far_future = SystemTime::now() + std::time::Duration::from_secs(30 * 24 * 60 * 60);
        super::sweep_stale_test_tmp_at(
            root,
            far_future,
            TEST_TMP_REAP_GRACE,
            TEST_TMP_PID_DIR_MAX_AGE,
        );
        if mounted {
            assert!(stale.exists(), "fixture with a mounted subtree was reaped");
            assert!(
                sub.join("planted").exists(),
                "sweep deleted from the mounted subtree"
            );
        }
        if bound {
            assert!(
                stale_bind.exists(),
                "fixture with a bind-mounted subtree was reaped"
            );
            assert!(
                bind.join("sentinel.txt").is_file(),
                "sweep deleted from the bind-mounted subtree"
            );
            assert!(
                bind_src.join("sentinel.txt").is_file(),
                "sweep deleted the bind mount's source tree"
            );
        }
        // Unmount before teardown, or the fixture cannot be removed.
        if mounted {
            let _ = std::process::Command::new("umount")
                .arg(&sub)
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .status();
        }
        if bound {
            let _ = std::process::Command::new("umount")
                .arg(&bind)
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .status();
        }
    }

    /// Driver for the mount test above: the child runs the sweep
    /// in its own mount namespace.
    #[test]
    #[cfg(unix)]
    fn sweep_does_not_descend_across_a_mount_driver() {
        run_child_test_with_env(
            "test_support::tests::sweep_does_not_descend_across_a_mount",
            &[(MOUNT_PROBE_ENV, std::path::Path::new("1"))],
        );
    }

    /// The mount test above, with `openat2` forced unavailable:
    /// the same tmpfs and bind mounts must still be refused, this
    /// time by the mount-id fallback instead of the syscall.
    #[test]
    #[cfg(unix)]
    fn sweep_does_not_descend_across_a_mount_without_openat2_driver() {
        run_child_test_with_env(
            "test_support::tests::sweep_does_not_descend_across_a_mount",
            &[
                (MOUNT_PROBE_ENV, std::path::Path::new("1")),
                (FORCE_NO_OPENAT2_ENV, std::path::Path::new("1")),
            ],
        );
    }

    /// The `openat2`-unavailable fallback still descends on the
    /// same mount: a stale fixture with no mount inside it is
    /// reaped, so old kernels keep the sweep working. Runs as a
    /// child of the driver below, so the process-global force flag
    /// never leaks into the suite process.
    #[test]
    #[cfg(target_os = "linux")]
    fn sweep_reaps_a_stale_fixture_without_openat2() {
        if std::env::var_os(FORCE_NO_OPENAT2_ENV).is_none() {
            return;
        }
        super::force_openat2_unavailable_for_tests();
        let dir = super::test_tempdir().unwrap();
        let root = dir.path();
        let stale = owned_dir_under(root, &i32::MAX.to_string());
        std::fs::write(stale.join("sentinel.txt"), "stale").unwrap();
        let far_future = SystemTime::now() + std::time::Duration::from_secs(30 * 24 * 60 * 60);
        super::sweep_stale_test_tmp_at(
            root,
            far_future,
            TEST_TMP_REAP_GRACE,
            TEST_TMP_PID_DIR_MAX_AGE,
        );
        assert!(
            !stale.exists(),
            "fallback without openat2 left a same-mount stale fixture behind"
        );
    }

    /// Driver for the fallback test above: the child forces the
    /// unavailable-syscall path in its own process.
    #[test]
    #[cfg(target_os = "linux")]
    fn sweep_reaps_a_stale_fixture_without_openat2_driver() {
        run_child_test_with_env(
            "test_support::tests::sweep_reaps_a_stale_fixture_without_openat2",
            &[(FORCE_NO_OPENAT2_ENV, std::path::Path::new("1"))],
        );
    }

    /// The mount test skips when user namespaces are unavailable:
    /// where `unshare` runs but its setup fails — the locked-down
    /// runner refusing the uid_map write — the namespace probe sees
    /// the failed setup and the test skips instead of failing on
    /// the child. A shim `unshare` that fails exactly like the
    /// runner proves the skip path.
    #[test]
    #[cfg(unix)]
    fn sweep_does_not_descend_across_a_mount_skips_when_namespace_setup_fails() {
        let shim_dir = super::test_tmp_fixture_dir("unshare-shim").unwrap();
        let shim = shim_dir.join("unshare");
        std::fs::write(
            &shim,
            "#!/bin/sh\necho 'unshare: write failed /proc/self/uid_map: Operation not permitted' >&2\nexit 1\n",
        )
        .unwrap();
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&shim, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        let mut paths = vec![shim_dir.clone()];
        if let Some(path) = std::env::var_os("PATH") {
            paths.extend(std::env::split_paths(&path));
        }
        let path = std::env::join_paths(paths).expect("PATH join for the unshare shim");
        let path_buf = std::path::PathBuf::from(path);
        run_child_test_with_env(
            "test_support::tests::sweep_does_not_descend_across_a_mount",
            &[
                (MOUNT_PROBE_ENV, std::path::Path::new("1")),
                ("PATH", path_buf.as_path()),
            ],
        );
        // Teardown: remove the shim dir so repeated runs do not
        // leave a marked dir for the 7-day sweep backstop.
        super::test_tmp_unmark_owned(&shim_dir);
        std::fs::remove_dir_all(&shim_dir).unwrap();
    }

    /// The sweep never empties a live marked directory nested
    /// inside a stale fixture: the name check passes for a
    /// directory swapped in at the name, so a nested fixture is
    /// only emptied when its lock proves its owner gone. A nested
    /// fixture whose lock is held keeps its contents, and the
    /// stale fixture around it is kept for a later sweep.
    #[test]
    #[cfg(unix)]
    fn sweep_leaves_a_live_marked_directory_nested_in_a_stale_fixture() {
        let dir = super::test_tempdir().unwrap();
        let root = dir.path();
        let stale = owned_dir_under(root, &i32::MAX.to_string());
        let nested = stale.join("nested-live");
        std::fs::create_dir(&nested).unwrap();
        super::test_tmp_mark_owned(&nested).unwrap();
        std::fs::write(nested.join("sentinel.txt"), "live").unwrap();
        let far_future = SystemTime::now() + std::time::Duration::from_secs(30 * 24 * 60 * 60);
        super::sweep_stale_test_tmp_at(
            root,
            far_future,
            TEST_TMP_REAP_GRACE,
            TEST_TMP_PID_DIR_MAX_AGE,
        );
        assert!(
            nested.join("sentinel.txt").is_file(),
            "sweep deleted the contents of a live nested fixture"
        );
        assert!(
            stale.exists(),
            "sweep reaped a stale fixture it could not empty"
        );
        // Teardown: unmark the nested fixture, then remove the
        // stale fixture directly, so the outer temp dir drops
        // cleanly.
        super::test_tmp_unmark_owned(&nested);
        std::fs::remove_dir_all(&stale).unwrap();
    }

    /// A relative CARGO_TARGET_DIR is resolved against the crate
    /// root, and the value is returned as given — never
    /// canonicalized — so a symlinked component survives to trust
    /// validation instead of being erased before the resolver sees
    /// it.
    #[test]
    fn cargo_target_dir_from_absolutizes_a_relative_value() {
        let manifest = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
        let relative = super::cargo_target_dir_from(Some("target".into()));
        assert!(
            relative.is_absolute(),
            "relative target dir stayed relative"
        );
        assert!(relative.ends_with("target"));
        let absolute = super::cargo_target_dir_from(Some(manifest.to_path_buf().into()));
        assert_eq!(
            absolute,
            manifest.to_path_buf(),
            "absolute target dir was canonicalized instead of returned as given"
        );
        assert_eq!(
            super::cargo_target_dir_from(None),
            manifest.join("target"),
            "missing CARGO_TARGET_DIR did not fall back to target/"
        );
        assert_eq!(
            super::cargo_target_dir_from(Some("".into())),
            manifest.join("target"),
            "empty CARGO_TARGET_DIR did not fall back to target/"
        );
    }

    /// A symlinked CARGO_TARGET_DIR survives to the resolver
    /// uncanonicalized: the link is the path the trust check sees.
    #[test]
    #[cfg(unix)]
    fn cargo_target_dir_from_keeps_a_symlinked_value() {
        let dir = super::test_tempdir().unwrap();
        let real = dir.path().join("real");
        std::fs::create_dir(&real).unwrap();
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        assert_eq!(
            super::cargo_target_dir_from(Some(link.clone().into())),
            link,
            "symlinked target dir was canonicalized away"
        );
    }

    /// The worktree root is created through verified handles: a
    /// symlinked ancestor refuses it, and a real directory is
    /// usable.
    #[test]
    #[cfg(unix)]
    fn worktree_root_is_usable_refuses_a_symlinked_ancestor() {
        let dir = super::test_tempdir().unwrap();
        let real = dir.path().join("real");
        std::fs::create_dir(&real).unwrap();
        assert!(
            super::worktree_root_is_usable(&real),
            "a real worktree root was refused"
        );
        let holder = super::test_tempdir().unwrap();
        let link = holder.path().join("link");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        assert!(
            !super::worktree_root_is_usable(&link),
            "a worktree root under a symlinked ancestor was usable"
        );
    }

    /// A leftover directory — lock file present, marker missing —
    /// is completed by marking: the marker appears and the lock is
    /// held, and marking it again is a no-op.
    #[test]
    #[cfg(unix)]
    fn test_tmp_mark_owned_completes_a_leftover() {
        let dir = super::test_tempdir().unwrap();
        let leftover = dir.path().join("leftover");
        std::fs::create_dir(&leftover).unwrap();
        std::fs::File::create_new(leftover.join(super::TEST_TMP_OWNERSHIP_LOCK)).unwrap();
        super::test_tmp_mark_owned(&leftover).unwrap();
        assert!(
            leftover.join(super::TEST_TMP_OWNERSHIP_MARKER).is_file(),
            "marking a leftover did not publish the marker"
        );
        // The lock is now held: a second flock attempt fails.
        let probe = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(leftover.join(super::TEST_TMP_OWNERSHIP_LOCK))
            .unwrap();
        {
            use fs2::FileExt;
            assert!(
                probe.try_lock_exclusive().is_err(),
                "marking a leftover did not hold the lock"
            );
        }
        super::test_tmp_mark_owned(&leftover).unwrap();
    }

    /// Explicit cleanup still rides out a transient hold: a lock
    /// released a few milliseconds into the call — a forked child
    /// in its fork-to-exec window — must not fail the marking, so
    /// the explicit path keeps the brief retry the sweep no
    /// longer pays.
    #[test]
    #[cfg(unix)]
    fn test_tmp_mark_owned_retries_a_transient_hold() {
        let dir = super::test_tempdir().unwrap();
        let leftover = dir.path().join("transient-hold");
        std::fs::create_dir(&leftover).unwrap();
        let lock_path = leftover.join(super::TEST_TMP_OWNERSHIP_LOCK);
        std::fs::File::create_new(&lock_path).unwrap();
        // Hold the lock on another thread and release it after
        // 10ms: the marking must wait it out, not fail WouldBlock.
        // flock conflicts across separate opens even in one
        // process, so the thread stands in for the forked child.
        let release = std::sync::Arc::new(std::sync::Barrier::new(2));
        let holder_release = release.clone();
        let holder = std::thread::spawn(move || {
            let file = std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(&lock_path)
                .unwrap();
            {
                use fs2::FileExt;
                file.try_lock_exclusive().unwrap();
            }
            holder_release.wait();
            std::thread::sleep(std::time::Duration::from_millis(10));
            drop(file);
        });
        release.wait();
        super::test_tmp_mark_owned(&leftover).unwrap();
        holder.join().unwrap();
        assert!(
            leftover.join(super::TEST_TMP_OWNERSHIP_MARKER).is_file(),
            "marking a transiently held leftover did not publish the marker"
        );
        super::test_tmp_unmark_owned(&leftover);
        std::fs::remove_dir(&leftover).unwrap();
    }

    /// A directory removed and recreated at the same path is not
    /// trusted on the strength of two regular filenames: the
    /// retained lock belongs to the removed directory, so the fast
    /// path must not return without taking the lock for the new one.
    #[test]
    #[cfg(unix)]
    fn test_tmp_mark_owned_rechecks_a_recreated_directory() {
        let dir = super::test_tempdir().unwrap();
        let target = dir.path().join("target");
        std::fs::create_dir(&target).unwrap();
        super::test_tmp_mark_owned(&target).unwrap();
        // Remove the marked directory and recreate it at the same
        // path with a fresh marker and lock another creator made.
        std::fs::remove_dir_all(&target).unwrap();
        std::fs::create_dir(&target).unwrap();
        std::fs::File::create_new(target.join(super::TEST_TMP_OWNERSHIP_MARKER)).unwrap();
        std::fs::File::create_new(target.join(super::TEST_TMP_OWNERSHIP_LOCK)).unwrap();
        super::test_tmp_mark_owned(&target).unwrap();
        // The lock is now held for the recreated directory: a second
        // flock attempt fails. On the filename-only fast path the call
        // returned without taking it, so the probe succeeds.
        let probe = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(target.join(super::TEST_TMP_OWNERSHIP_LOCK))
            .unwrap();
        {
            use fs2::FileExt;
            assert!(
                probe.try_lock_exclusive().is_err(),
                "marking a recreated directory did not hold the lock"
            );
        }
    }

    /// A leftover whose lock is held by a live process fails
    /// closed: the caller never reuses a live directory.
    #[test]
    #[cfg(unix)]
    fn test_tmp_mark_owned_refuses_a_live_directory() {
        let dir = super::test_tempdir().unwrap();
        let live = dir.path().join("live");
        std::fs::create_dir(&live).unwrap();
        let lock = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(live.join(super::TEST_TMP_OWNERSHIP_LOCK))
            .unwrap();
        {
            use fs2::FileExt;
            lock.try_lock_exclusive().unwrap();
        }
        let err = super::test_tmp_mark_owned(&live).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::WouldBlock);
        assert!(
            !live.join(super::TEST_TMP_OWNERSHIP_MARKER).exists(),
            "marking a live directory published the marker"
        );
    }

    /// Marking a directory swapped for a live fixture fails
    /// and leaves the live fixture intact: the marking-failure
    /// path in `test_tmp_fixture_dir` only returns the error and
    /// leaves the directory for a later sweep — it never strips
    /// the ownership files of whatever sits at the path.
    #[test]
    #[cfg(unix)]
    fn test_tmp_mark_owned_refuses_a_swapped_in_live_fixture() {
        let live = super::test_tmp_fixture_dir("mark-swap-live").unwrap();
        std::fs::write(live.join("sentinel.txt"), b"live").unwrap();
        // A fresh directory at the name the fixture function
        // would create, then swapped for the live fixture: the
        // interleaving where path-based marking-failure cleanup
        // would remove the marker, the lock and the directory.
        let fresh = super::test_tmp_fixture_dir("mark-swap-fresh").unwrap();
        let fresh_away = fresh.with_file_name(format!(
            "{}-away",
            fresh.file_name().unwrap().to_string_lossy()
        ));
        std::fs::rename(&fresh, &fresh_away).unwrap();
        std::fs::rename(&live, &fresh).unwrap();
        let err = super::test_tmp_mark_owned(&fresh).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::WouldBlock);
        assert!(
            fresh.join("sentinel.txt").is_file(),
            "swapped-in live fixture lost its contents to the marking failure"
        );
        assert!(
            fresh.join(super::TEST_TMP_OWNERSHIP_MARKER).is_file(),
            "swapped-in live fixture lost its marker to the marking failure"
        );
        assert!(
            fresh.join(super::TEST_TMP_OWNERSHIP_LOCK).is_file(),
            "swapped-in live fixture lost its lock to the marking failure"
        );
        // Teardown: put both fixtures back where the registry
        // expects them, so each unmarks through its own held lock.
        std::fs::remove_file(fresh.join("sentinel.txt")).unwrap();
        std::fs::rename(&fresh, &live).unwrap();
        std::fs::rename(&fresh_away, &fresh).unwrap();
        super::test_tmp_unmark_owned(&live);
        std::fs::remove_dir(&live).unwrap();
        super::test_tmp_unmark_owned(&fresh);
        std::fs::remove_dir(&fresh).unwrap();
    }
}
