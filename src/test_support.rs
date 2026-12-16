//! Shared test support: the queue/store construction helpers and
//! the fake OBS gateway every suite builds by hand otherwise.
//! Deliberately not `#[cfg(test)]`, like `FakeHttpClient`:
//! integration tests build on these too.

use crate::dry_run::DryRun;
use crate::forward::ReviewerRole;
use crate::obs_gateway::ObsGateway;
use crate::queue::Queue;
#[cfg(test)]
use crate::sources::HostTokens;
use geectl::error::{ErrorKind, GeectlError};
use geectl::gitea::{GiteaMaintenanceBranchOptions, GiteaMaintenanceBranchResult, PoolResolution};
use geectl::maintainership::Maintainership;
use geectl::obs::{
    ChangeDevelPayload, DeletePayload, ExpandedLink, FiledRequest, MaintainedInstance,
    MaintenanceBranchOptions, MaintenanceBranchResult, Owner, Request, RequestSearch, RevisionSpec,
    SrPayload,
};
use geectl::pull_request::{MaintenanceTarget, Submitted};
use std::collections::BTreeMap;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::discovery::{GroupMembershipCache, ProjectMetaRead};
use crate::review_queue::PullRequestSource;
use geectl::gitea::GiteaUser;
use geectl::obs::{BuildResults, DirectoryListing, NamedRole};
use geectl::pull_request::{
    OpinionState, PullRequest, PullRequestBackend, PullRequestRef, PullRequestSearch,
    PullRequestSummary, ReviewComment, ReviewOpinion,
};

/// A live (non-dry) run for tests.
pub fn live() -> DryRun {
    DryRun::new(false)
}

/// A dry run for tests.
pub fn dry() -> DryRun {
    DryRun::new(true)
}

/// A credentialed OBS client over `http` for tests: geectl 0.4.0
/// builds no client without credentials, so the suites that used
/// to construct the credential-less `ObsClient::new` build one
/// with a Basic pair here. The fake HTTP layer matches on URL
/// only and ignores the pair, so the values are arbitrary.
pub fn test_obs_client(http: &dyn geectl::http::HttpClient) -> geectl::obs::ObsClient<'_> {
    test_obs_client_with_base(http, geectl::obs::OBS_API_BASE)
}

/// A credentialed OBS client over `http` for a custom API base,
/// for tests: the same Basic pair as `test_obs_client`, for the
/// instances whose base is not the default.
pub fn test_obs_client_with_base<'a>(
    http: &'a dyn geectl::http::HttpClient,
    base: &str,
) -> geectl::obs::ObsClient<'a> {
    geectl::obs::ObsClient::with_base_and_credentials(
        http,
        base,
        geectl::auth::Credentials::Basic {
            username: "test".to_string(),
            password: "test".to_string(),
        },
    )
    .expect("test credentials are a Basic pair")
}

/// The URL the credentialed `ObsClient` requests for a package file:
/// `{base}/source/{project}/{package}/{file}` — the authenticated
/// route geectl 0.4.0 reads, never the `/public/` route the
/// credential-less client used; segments are encoded the way the
/// client's builder encodes them. Fixtures that feed an `ObsClient`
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
/// root cannot collide. Falls back to the system temp dir when the
/// target dir cannot hold new files, so a read-only checkout still
/// runs; panics when neither dir can hold new files.
pub fn test_tmp_root() -> std::path::PathBuf {
    static ROOT: std::sync::OnceLock<std::path::PathBuf> = std::sync::OnceLock::new();
    ROOT.get_or_init(|| {
        let root = cargo_target_dir().join("test-tmp");
        if dir_is_writable(&root) {
            return root;
        }
        let fallback = std::env::temp_dir().join("freshcrab-test-tmp");
        if dir_is_writable(&fallback) {
            return fallback;
        }
        panic!(
            "test temp root cannot be created: neither {} nor {} holds new files",
            root.display(),
            fallback.display()
        );
    })
    .clone()
}

/// The cargo target dir for this checkout: `CARGO_TARGET_DIR` when
/// cargo builds elsewhere, else `target/` under the crate root.
fn cargo_target_dir() -> std::path::PathBuf {
    std::env::var_os("CARGO_TARGET_DIR")
        .filter(|v| !v.is_empty())
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("target"))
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
    let exe = std::env::current_exe().expect("test binary path");
    let out = std::process::Command::new(exe)
        .arg("--exact")
        .arg(test)
        .arg("--nocapture")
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
/// target/test-tmp with the worktree.
pub fn test_tempdir() -> std::io::Result<tempfile::TempDir> {
    tempfile::TempDir::new_in(test_tmp_root())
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

/// A fake gateway for tests: canned results per operation, returned
/// on every call. The filed-submit result carries the request id and
/// the superseded ids (`FiledRequest` is not `Clone`, so the fake
/// stores the parts and builds it fresh per call). Tests set the
/// fields they need; unset operations return the empty default
/// (no devel project, no devel version, no open SR, no maintained
/// instances, nothing filed).
pub struct FakeObsGateway {
    pub devel_project: Result<Option<(String, String)>, GeectlError>,
    /// Devel project by Factory package, checked before
    /// `devel_project`: tests that need the devel name to follow
    /// the queried package pin it here instead of the single
    /// canned answer.
    pub devel_project_by_key: BTreeMap<String, (String, String)>,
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
    pub reviewer_role: Result<ReviewerRole, GeectlError>,
    pub package_scmsync: Result<Option<String>, GeectlError>,
    pub maintainership: Result<Maintainership, GeectlError>,
    pub workflow_reviewers: Result<Vec<String>, GeectlError>,
    pub show_request: Result<Request, GeectlError>,
    pub open_requests_for_package: Result<Vec<String>, GeectlError>,
    pub search_requests: Result<Vec<Request>, GeectlError>,
    /// Whether a canned declined revision still carries the
    /// current tree. Defaults to carrying: a test that does not
    /// set it reads the decline as unfixed, like production
    /// before the carries check existed.
    pub source_revision_carries_current: Result<bool, GeectlError>,
    /// The canned package log, newest first. Defaults to empty:
    /// a test that does not set it reads no first revision.
    pub package_log: Result<Vec<geectl::obs::HistoryEntry>, GeectlError>,
    /// (project, package) pairs `package_log` was called for, in
    /// call order (test pin: the first-revision read must query
    /// the devel package's log, never Factory's — a package
    /// Factory does not hold has no Factory history to read).
    pub package_log_calls: std::cell::RefCell<Vec<(String, String)>>,
    pub source_file: Result<String, GeectlError>,
    /// Leading transient failures to inject on `source_file`
    /// reads: each read consumes one and fails with a transient
    /// error before the canned answer, so a test can pin an
    /// inline retry around a flaky read.
    pub source_file_failures: std::cell::RefCell<usize>,
    /// File contents by (project, package, file), checked before
    /// `source_file`: tests that need distinct branch vs target
    /// content pin it here instead of the single canned file.
    pub source_file_by_key: BTreeMap<(String, String, String), String>,
    pub gitea_branch_files: Result<BTreeMap<String, String>, GeectlError>,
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
    /// Tree listings by (project, package, revision), checked
    /// before `source_files`: tests that need the listing at the
    /// reviewed revision to differ from the current one pin it
    /// here instead of the single canned listing.
    pub source_files_by_rev: BTreeMap<(String, String, String), BTreeMap<String, String>>,
    pub source_files_at_rev_err_by_key: BTreeMap<(String, String, String), GeectlError>,
    pub maintained_instances: Result<Vec<MaintainedInstance>, GeectlError>,
    pub file_submit: Result<Option<(String, Vec<String>)>, GeectlError>,
    /// The validator refusal rule a canned `file_submit` error
    /// carries, if any: the fake has no validator report, so a
    /// test that needs a refusal streak pins the rule here.
    pub file_submit_refusal_rule: Option<String>,
    /// Hook run at POST time inside `file_submit`: tests pin
    /// pre-POST state through it (e.g. that the filing intent is
    /// already durable on disk when the POST runs).
    pub file_submit_hook: std::cell::RefCell<Option<std::rc::Rc<dyn Fn()>>>,
    /// The canned `file_forward` answer, separate from
    /// `file_submit`: forwards file through `file_forward`
    /// only, so a test that cans only `file_submit` proves the
    /// routing instead of passing on the wrong entry point.
    pub file_forward: Result<Option<(String, Vec<String>)>, GeectlError>,
    /// The validator refusal rule a canned `file_forward` error
    /// carries, if any — see `file_submit_refusal_rule`.
    pub file_forward_refusal_rule: Option<String>,
    pub file_maintenance_update: Result<Option<Submitted>, GeectlError>,
    pub maintenance_pool: Result<PoolResolution, GeectlError>,
    pub gitea_login: Result<String, GeectlError>,
    pub maintenance_branch: Result<Option<MaintenanceBranchResult>, GeectlError>,
    pub maintenance_branch_gitea: Result<Option<GiteaMaintenanceBranchResult>, GeectlError>,
    pub file_change_devel: Result<Option<String>, GeectlError>,
    pub file_delete_request: Result<Option<String>, GeectlError>,
    /// Packages `maintained_instances` was called for, in call order
    /// (test pin: routing must refuse a not-maintained release before
    /// any listing lookup, so no round-trip is spent on it).
    pub maintained_instances_calls: std::cell::RefCell<Vec<String>>,
    /// Packages `maintenance_branch` was called for, in call order
    /// (test pin: the executor's Leap branch step must request the
    /// branch for the plan's package).
    pub maintenance_branch_calls: std::cell::RefCell<Vec<String>>,
    /// (package, release) pairs `maintenance_branch_gitea` was called
    /// for, in call order (test pin: the executor Gitea branch step
    /// must request the branch for the plan package on the plan release — a wrong-codestream bug must fail the test).
    pub maintenance_branch_gitea_calls: std::cell::RefCell<Vec<(String, String)>>,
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
    /// The acting login this fake authenticates as: the Basic
    /// username its client would carry. None when the fake
    /// carries no Basic credentials.
    pub acting_login: Option<String>,
    /// Per-instance fakes keyed by instance alias: a test that
    /// needs filings to reach different clients per instance
    /// pins one fake per alias here. Empty in every other test,
    /// where the gateway routes every label to itself.
    pub by_instance: BTreeMap<String, FakeObsGateway>,
    /// The alias an empty instance label resolves to, mirroring
    /// the real gateway's `default_alias`: None in most tests,
    /// where an empty label takes the gateway itself.
    pub default_alias: Option<String>,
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
    pub fn new() -> Self {
        FakeObsGateway {
            devel_project: Ok(None),
            devel_project_by_key: BTreeMap::new(),
            devel_version: Ok(None),
            resolve_changelog_target_server: Ok(None),
            resolve_changelog_target_server_calls: std::cell::RefCell::new(Vec::new()),
            has_open_sr: Ok(false),
            branch_subproject_packages: Ok(None),
            branch_subproject_packages_by_key: BTreeMap::new(),
            owners: Ok(Vec::new()),
            group_members: Ok(Vec::new()),
            reviewer_role: Ok(ReviewerRole::None),
            package_scmsync: Ok(None),
            maintainership: Err(crate::obs_gateway::missing_gitea_arm()),
            workflow_reviewers: Ok(Vec::new()),
            show_request: Err(GeectlError::new(ErrorKind::NotFound, "no request canned")),
            open_requests_for_package: Ok(Vec::new()),
            search_requests: Ok(Vec::new()),
            source_revision_carries_current: Ok(true),
            package_log: Ok(Vec::new()),
            package_log_calls: std::cell::RefCell::new(Vec::new()),
            source_file: Err(GeectlError::new(ErrorKind::NotFound, "no file canned")),
            source_file_failures: std::cell::RefCell::new(0),
            source_file_by_key: BTreeMap::new(),
            gitea_branch_files: Ok(BTreeMap::new()),
            gitea_file: Err(GeectlError::new(
                ErrorKind::NotFound,
                "no gitea file canned",
            )),
            gitea_file_by_key: BTreeMap::new(),
            source_files: Ok(BTreeMap::new()),
            source_files_by_key: BTreeMap::new(),
            source_files_err_by_key: BTreeMap::new(),
            source_files_by_rev: BTreeMap::new(),
            source_files_at_rev_err_by_key: BTreeMap::new(),
            maintained_instances: Ok(Vec::new()),
            file_submit: Ok(None),
            file_submit_refusal_rule: None,
            file_submit_hook: std::cell::RefCell::new(None),
            file_forward: Ok(None),
            file_forward_refusal_rule: None,
            file_maintenance_update: Ok(None),
            maintenance_pool: Err(crate::obs_gateway::missing_gitea_arm()),
            gitea_login: Err(crate::obs_gateway::missing_gitea_arm()),
            maintenance_branch: Ok(None),
            maintenance_branch_gitea: Err(crate::obs_gateway::missing_gitea_arm()),
            file_change_devel: Ok(None),
            file_delete_request: Ok(None),
            auth_reject_for: None,
            has_open_sr_calls: std::cell::RefCell::new(Vec::new()),
            maintainership_calls: std::cell::RefCell::new(Vec::new()),
            workflow_reviewers_calls: std::cell::RefCell::new(Vec::new()),
            maintained_instances_calls: std::cell::RefCell::new(Vec::new()),
            maintenance_branch_calls: std::cell::RefCell::new(Vec::new()),
            maintenance_branch_gitea_calls: std::cell::RefCell::new(Vec::new()),
            maintenance_pool_calls: std::cell::RefCell::new(Vec::new()),
            file_maintenance_update_calls: std::cell::RefCell::new(Vec::new()),
            acting_login: None,
            by_instance: BTreeMap::new(),
            default_alias: None,
            resolved: None,
            obs_url: geectl::obs::OBS_API_BASE.to_string(),
        }
    }
}

impl FakeObsGateway {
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
            Err(e) => Err(crate::obs_gateway::FilingError {
                error: e.clone(),
                validator_refusal_rule: refusal_rule,
            }),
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

    /// Packages `maintained_instances` was called for, in call order.
    pub fn maintained_instances_calls(&self) -> Vec<String> {
        self.maintained_instances_calls.borrow().clone()
    }

    pub fn package_log_calls(&self) -> Vec<(String, String)> {
        self.package_log_calls.borrow().clone()
    }

    /// Packages `maintenance_branch` was called for, in call order.
    pub fn maintenance_branch_calls(&self) -> Vec<String> {
        self.maintenance_branch_calls.borrow().clone()
    }

    /// (package, release) pairs `maintenance_branch_gitea` was called for, in call order.
    pub fn maintenance_branch_gitea_calls(&self) -> Vec<(String, String)> {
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
        // A view answers for the instance it was resolved for,
        // from the same stamped resolution `resolve_instance`
        // answers with: its own alias, an empty label, or the
        // default label answer itself; any other named alias has
        // no client here, so it errors instead of silently
        // routing through the wrong instance.
        if let Some(resolved) = &self.resolved {
            if instance.is_empty() || instance == "default" || instance == resolved.alias {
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
            if let Some(alias) = &self.default_alias {
                if let Some(view) = self.by_instance.get(alias) {
                    return Ok(view);
                }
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
        // A view answers with the instance it was resolved for.
        if let Some(resolved) = &self.resolved {
            return Ok(resolved.clone());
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
                    is_default: true,
                    url: self.obs_url.clone(),
                });
            }
            return Err(crate::obs_gateway::no_obs_client_error(instance));
        }
        if instance.is_empty() {
            if let Some(alias) = &self.default_alias {
                if let Some(view) = self.by_instance.get(alias) {
                    return Ok(ResolvedInstance {
                        alias: alias.clone(),
                        is_default: true,
                        url: view.resolved_url(),
                    });
                }
            }
            return Ok(ResolvedInstance {
                alias: default_alias,
                is_default: true,
                url: self.obs_url.clone(),
            });
        }
        if let Some(view) = self.by_instance.get(instance) {
            return Ok(ResolvedInstance {
                alias: instance.to_string(),
                is_default: Some(instance) == self.default_alias.as_deref(),
                url: view.resolved_url(),
            });
        }
        if Some(instance) == self.default_alias.as_deref() {
            return Ok(ResolvedInstance {
                alias: instance.to_string(),
                is_default: true,
                url: self.obs_url.clone(),
            });
        }
        Err(crate::obs_gateway::no_obs_client_error(instance))
    }
    fn acting_login(&self) -> Option<String> {
        self.acting_login.clone()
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
        self.group_members.clone()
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

    fn show_request(&self, _id: &str) -> Result<Request, GeectlError> {
        self.show_request.clone()
    }

    fn open_requests_for_package(
        &self,
        _project: &str,
        _package: &str,
    ) -> Result<Vec<String>, GeectlError> {
        self.open_requests_for_package.clone()
    }

    fn search_requests(&self, _search: &RequestSearch) -> Result<Vec<Request>, GeectlError> {
        self.search_requests.clone()
    }

    fn source_file(
        &self,
        project: &str,
        package: &str,
        file: &str,
        _rev: Option<RevisionSpec>,
    ) -> Result<String, GeectlError> {
        {
            let mut failures = self.source_file_failures.borrow_mut();
            if *failures > 0 {
                *failures -= 1;
                return Err(GeectlError::new(ErrorKind::ServerError, "flaky read"));
            }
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

    fn source_files(
        &self,
        project: &str,
        package: &str,
    ) -> Result<BTreeMap<String, String>, GeectlError> {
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
        _owner: &str,
        _repo: &str,
        _branch: &str,
    ) -> Result<BTreeMap<String, String>, GeectlError> {
        self.gitea_branch_files.clone()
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

    fn file_submit(
        &self,
        _payload: &SrPayload,
        _dry_run: &DryRun,
    ) -> Result<Option<FiledRequest>, crate::obs_gateway::FilingError> {
        // Clone the hook out first: the borrow ends with this
        // statement, so a hook that touches the hook cell itself
        // (a one-shot hook clearing itself, say) does not panic
        // on a borrow already held while it runs.
        let hook = self.file_submit_hook.borrow().clone();
        if let Some(hook) = hook {
            hook();
        }
        Self::canned_filed(&self.file_submit, self.file_submit_refusal_rule.clone())
    }

    fn file_forward(
        &self,
        _payload: &SrPayload,
        _dry_run: &DryRun,
    ) -> Result<Option<FiledRequest>, crate::obs_gateway::FilingError> {
        Self::canned_filed(&self.file_forward, self.file_forward_refusal_rule.clone())
    }

    fn source_revision_carries_current(
        &self,
        _project: &str,
        _package: &str,
        _rev: Option<&str>,
    ) -> Result<bool, GeectlError> {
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
        _options: &GiteaMaintenanceBranchOptions,
        _dry_run: &DryRun,
    ) -> Result<Option<GiteaMaintenanceBranchResult>, GeectlError> {
        self.maintenance_branch_gitea_calls
            .borrow_mut()
            .push((package.to_string(), release.to_string()));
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

/// A canned `source_file` answer, as ((project, package, file,
/// rev), answer).
pub type SourceFileAnswer = (
    (String, String, String, Option<String>),
    Result<String, GeectlError>,
);

/// A canned `expand_link` answer, as ((project, package, rev),
/// answer).
pub type ExpandLinkAnswer = (
    (String, String, Option<String>),
    Result<ExpandedLink, GeectlError>,
);

pub struct FakeSource {
    search_results: Vec<PullRequestSummary>,
    search_error: Option<GeectlError>,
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
    maintainers_answers: Vec<(String, Result<Vec<NamedRole>, GeectlError>)>,
    project_maintainers_answers: Vec<(String, Result<Vec<NamedRole>, GeectlError>)>,
    comments_answers: Vec<(String, Vec<ReviewComment>)>,
    /// Canned comment-read errors, as (ref, error) pairs: a
    /// comment read the verifier performs that fails.
    comments_errors: Vec<(String, GeectlError)>,
    obs_request_answers: Vec<(u64, Result<Request, GeectlError>)>,
    /// Canned listing answers, as ((project, package, rev),
    /// answer) triples: the listings a refresh reads to hold
    /// the OBS stamp-key inputs.
    list_files_answers: Vec<ListFilesAnswer>,
    /// `list_files` calls served, so a test pins when the
    /// listings a refresh reads are read once.
    list_files_calls: std::cell::Cell<u32>,
    /// `source_file` calls served, so a test pins when a
    /// validator read is refused before the file is read.
    source_file_calls: std::cell::Cell<u32>,
    /// Canned `source_file` answers, as ((project, package, file,
    /// rev), answer) tuples: the file contents a validator run
    /// reads through the fake.
    source_file_answers: Vec<SourceFileAnswer>,
    /// Default `source_file` content for files with no canned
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
            search_by_backend: Vec::new(),
            show_answers: Vec::new(),
            show_error: None,
            diff_answers: Vec::new(),
            build_answers: Vec::new(),
            maintainers_answers: Vec::new(),
            project_maintainers_answers: Vec::new(),
            comments_answers: Vec::new(),
            comments_errors: Vec::new(),
            obs_request_answers: Vec::new(),
            list_files_answers: Vec::new(),
            list_files_calls: std::cell::Cell::new(0),
            source_file_calls: std::cell::Cell::new(0),
            source_file_answers: Vec::new(),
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
                        Err(e) => Err(GeectlError::new(e.kind(), e.to_string())),
                    };
                }
            }
        }
        match &self.search_error {
            Some(e) => Err(GeectlError::new(e.kind(), e.to_string())),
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
            return Err(GeectlError::new(e.kind(), e.to_string()));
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
                    Err(e) => Err(GeectlError::new(e.kind(), e.to_string())),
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
                    Err(e) => Err(GeectlError::new(e.kind(), e.to_string())),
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
                    Err(e) => Err(GeectlError::new(e.kind(), e.to_string())),
                };
            }
        }
        Err(GeectlError::new(
            ErrorKind::NotFound,
            format!("fake source has no diff answer for {key}"),
        ))
    }

    fn build_results(&self, project: &str, package: &str) -> Result<BuildResults, GeectlError> {
        let key = format!("{project}/{package}");
        for (stored, answer) in &self.build_answers {
            if *stored == key {
                return match answer {
                    Ok(matrix) => Ok(matrix.clone()),
                    Err(e) => Err(GeectlError::new(e.kind(), e.to_string())),
                };
            }
        }
        Err(GeectlError::new(
            ErrorKind::NotFound,
            format!("fake source has no build answer for {key}"),
        ))
    }

    fn maintainers(&self, project: &str, package: &str) -> Result<Vec<NamedRole>, GeectlError> {
        let key = format!("{project}/{package}");
        for (stored, answer) in &self.maintainers_answers {
            if *stored == key {
                return match answer {
                    Ok(maintainers) => Ok(maintainers.clone()),
                    Err(e) => Err(GeectlError::new(e.kind(), e.to_string())),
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
                    Err(e) => Err(GeectlError::new(e.kind(), e.to_string())),
                };
            }
        }
        Err(GeectlError::new(
            ErrorKind::NotFound,
            format!("fake source has no project maintainers answer for {key}"),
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
                return Err(GeectlError::new(error.kind(), error.to_string()));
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
                if let Ok(pr) = answer {
                    if let Some(asked) = pr.reviews.iter().find(|r| {
                        r.state == OpinionState::Asked
                            && r.reviewer
                                .split(", ")
                                .any(|part| part == visible.reviewer.as_str())
                    }) {
                        visible.reviewer = asked.reviewer.clone();
                    }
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
                    Err(e) => Err(GeectlError::new(e.kind(), e.to_string())),
                };
            }
        }
        Err(GeectlError::new(
            ErrorKind::NotFound,
            format!("fake source has no obs_request answer for {id}"),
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
                    Err(e) => Err(GeectlError::new(e.kind(), e.to_string())),
                };
            }
        }
        Err(GeectlError::new(
            ErrorKind::NotFound,
            format!("fake source has no list_files answer for {project}/{package}"),
        ))
    }

    fn source_file(
        &self,
        project: &str,
        package: &str,
        file: &str,
        rev: Option<&str>,
    ) -> Result<String, GeectlError> {
        self.source_file_calls.set(self.source_file_calls.get() + 1);
        for ((stored_project, stored_package, stored_file, stored_rev), answer) in
            &self.source_file_answers
        {
            if stored_project == project
                && stored_package == package
                && stored_file == file
                && stored_rev.as_deref() == rev
            {
                return match answer {
                    Ok(text) => Ok(text.clone()),
                    Err(e) => Err(GeectlError::new(e.kind(), e.to_string())),
                };
            }
        }
        if let Some(text) = &self.source_file_default {
            return Ok(text.clone());
        }
        Err(GeectlError::new(
            ErrorKind::NotFound,
            format!("fake source has no source_file answer for {project}/{package}/{file}"),
        ))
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
                    Err(e) => Err(GeectlError::new(e.kind(), e.to_string())),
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
                    Err(e) => Err(GeectlError::new(e.kind(), e.to_string())),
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
                    Err(e) => Err(GeectlError::new(e.kind(), e.to_string())),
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
            return Err(GeectlError::new(error.kind(), error.to_string()));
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
/// defaults match the old discovery fake's unset keys: no
/// maintainers, scmsync present, no reviewers.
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

/// The 15.6 maintained instance for `foo`: the source project is
/// the update project, and the branch project is the listing's
/// target project.
#[cfg(test)]
pub(crate) fn leap_15_6_instance() -> MaintainedInstance {
    MaintainedInstance {
        source_project: "openSUSE:Leap:15.6:Update".to_string(),
        source_package: "foo".to_string(),
        devel_project: Some("devel:languages:python".to_string()),
        devel_package: Some("foo".to_string()),
        target_project: "home:scarabeus_iv:branches:OBS_Maintained:foo".to_string(),
        target_package: "foo.openSUSE_Leap_15.6_Update".to_string(),
    }
}

/// The 15.5 maintained instance for `foo` (no devel project).
#[cfg(test)]
pub(crate) fn leap_15_5_instance() -> MaintainedInstance {
    MaintainedInstance {
        source_project: "openSUSE:Leap:15.5:Update".to_string(),
        source_package: "foo".to_string(),
        devel_project: None,
        devel_package: None,
        target_project: "home:scarabeus_iv:branches:OBS_Maintained:foo".to_string(),
        target_package: "foo.openSUSE_Leap_15.5_Update".to_string(),
    }
}

/// A canned gateway for a Leap 16.0 `foo`: the pool resolution
/// and Gitea login the Gitea arm reads, and no OBS instances
/// (a git-maintained release has none).
#[cfg(test)]
pub(crate) fn gateway_for_leap_16_foo() -> FakeObsGateway {
    let mut gateway = FakeObsGateway::new();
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

/// A canned gateway for a Leap `foo`: the maintained-instances
/// listing for 15.6 (plus the 15.5 instance the listing carries).
#[cfg(test)]
pub(crate) fn gateway_for_leap_foo() -> FakeObsGateway {
    let mut gateway = FakeObsGateway::new();
    gateway.maintained_instances = Ok(vec![leap_15_6_instance(), leap_15_5_instance()]);
    // The server-side target for the fixture: the branch
    // package's link origin is the maintained source.
    gateway.resolve_changelog_target_server = Ok(Some((
        "openSUSE:Leap:15.6:Update".to_string(),
        "foo".to_string(),
    )));
    gateway
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tmp_paths_are_unique() {
        assert_ne!(tmp_path("a"), tmp_path("a"));
    }

    #[test]
    fn test_tmp_root_lives_under_the_worktree_target_dir() {
        let root = super::test_tmp_root();
        let worktree = super::cargo_target_dir().join("test-tmp");
        let fallback = std::env::temp_dir().join("freshcrab-test-tmp");
        assert!(
            root == worktree || root == fallback,
            "test temp root is neither the target dir nor the fallback: {}",
            root.display()
        );
        assert!(root.is_dir(), "test temp root was not created");
    }

    /// Marker the driver test below sets on the child process so
    /// the probe asserts the fallback instead of the target root.
    const FALLBACK_PROBE_ENV: &str = "FRESHCRAB_TEST_TMP_ROOT_FALLBACK_PROBE";

    #[test]
    fn test_tmp_root_falls_back_when_target_root_is_read_only() {
        // Runs as a child of the driver test below, with
        // CARGO_TARGET_DIR pointed at an external dir whose
        // test-tmp is pre-existing and read-only; the root must
        // be the fallback, never the read-only dir. Standalone
        // it pins the same root the lives-under-target test pins.
        let root = super::test_tmp_root();
        let fallback = std::env::temp_dir().join("freshcrab-test-tmp");
        if std::env::var_os(FALLBACK_PROBE_ENV).is_some() {
            assert_eq!(
                root,
                fallback,
                "read-only target root was cached instead of the fallback: {}",
                root.display()
            );
            return;
        }
        let worktree = super::cargo_target_dir().join("test-tmp");
        assert!(
            root == worktree || root == fallback,
            "test temp root is neither the target dir nor the fallback: {}",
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
    /// helper's own construction, and the production checkout scratch
    /// dir), so a new direct use anywhere else still fails the scan.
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
                // pinning test's identical line), the helper's own
                // construction, and the production checkout scratch
                // dir in `follow_up_write_obs` (a runtime dir,
                // auto-deleted on drop).
                let sanctioned = (file.ends_with("test_support.rs")
                    && trimmed.starts_with("let fallback = ")
                    && trimmed.contains("freshcrab-test-tmp"))
                    || (file.ends_with("test_support.rs")
                        && trimmed.contains("new_in(test_tmp_root())"))
                    || (file.ends_with("review_queue.rs")
                        && trimmed.starts_with("let dir = ")
                        && trimmed.contains(".map_err(|e| {"));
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
        assert!(error
            .to_string()
            .contains("unscoped search: pass a backend"));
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
        assert!(source
            .maintainers("openSUSE:Factory", "foo")
            .unwrap()
            .is_empty());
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
            is_default: false,
            url: geectl::obs::OBS_API_BASE.to_string(),
        });
        gateway.by_instance.insert("suse".to_string(), suse);
        let view = gateway.for_instance("suse").unwrap();
        assert_eq!(
            view.for_instance("suse").unwrap().acting_login().as_deref(),
            Some("suse-user")
        );
        assert_eq!(
            view.for_instance("").unwrap().acting_login().as_deref(),
            Some("suse-user")
        );
        assert_eq!(
            view.for_instance("default")
                .unwrap()
                .acting_login()
                .as_deref(),
            Some("suse-user")
        );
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
                is_default: true,
                url: geectl::obs::OBS_API_BASE.to_string(),
            }
        );
        assert_eq!(
            gateway.resolve_instance("suse").unwrap(),
            ResolvedInstance {
                alias: "suse".to_string(),
                is_default: true,
                url: geectl::obs::OBS_API_BASE.to_string(),
            }
        );
        assert_eq!(
            gateway.resolve_instance("default").unwrap(),
            ResolvedInstance {
                alias: "default".to_string(),
                is_default: false,
                url: geectl::obs::OBS_API_BASE.to_string(),
            }
        );
        assert!(gateway.resolve_instance("missing").is_err());
        // A stamped view answers with its own resolution,
        // whatever label it is asked about — mirroring the
        // resolution `from_instance_clients` stamps on real views.
        let mut view = FakeObsGateway::new();
        view.resolved = Some(ResolvedInstance {
            alias: "suse".to_string(),
            is_default: true,
            url: geectl::obs::OBS_API_BASE.to_string(),
        });
        assert_eq!(
            view.resolve_instance("default").unwrap(),
            ResolvedInstance {
                alias: "suse".to_string(),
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
                is_default: true,
                url: geectl::obs::OBS_API_BASE.to_string(),
            }
        );
        assert_eq!(
            gateway.resolve_instance("default").unwrap(),
            ResolvedInstance {
                alias: "default".to_string(),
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
            is_default: false,
            url: "https://api.suse.example".to_string(),
        });
        gateway.by_instance.insert("suse".to_string(), suse);
        assert_eq!(
            gateway.resolve_instance("suse").unwrap(),
            ResolvedInstance {
                alias: "suse".to_string(),
                is_default: false,
                url: "https://api.suse.example".to_string(),
            }
        );
    }
}
