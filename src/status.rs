//! The live unified status view (from `sr-status.py`): the acting
//! login's own OBS submit requests and Gitea pull requests
//! across all configured instances, declines first, with
//! STALE checks on the OBS rows. Store-read sections stream
//! first, before any forge read; then the live view. First, a
//! held-filings section lists the testing-mode filings the
//! submitter held for human review (solo filings and held
//! batch filings alike), and a batches section lists
//! the batched coordinated-release records (members, branch
//! subproject, stamp, combined verdict, pending filing, SR id)
//! the batch records are read from:
//! that section reads the queue store, never the forges, and is
//! labelled store-read so it is never mistaken for live forge
//! state. Below it, an escalated section lists the entries the
//! daemon parked for human triage, with the escalation reason —
//! so a content-silence escalation shows its frozen step there —
//! alongside escalated review records and escalated batches
//! (a batch escalation leaves member state untouched, so the
//! batch record is the only place it stands). `--packages`
//! narrows the entries and batches (a batch matches through any
//! member): review records carry no package, so they render
//! unfiltered. Below it, an in-progress section lists the items
//! holding a live assignment lock with the lock's step and refs
//! (a batch run holds its lock on the batch record, member
//! locks empty, and an unfinished spawn with no lock stands
//! there too),
//! and a parked section lists the escalated review records with
//! their reconciliation state.
//! Below it, an orphaned section lists the review records whose
//! instance left the config, grouped under the missing instance
//! with the orphan count and the credential source each missing
//! instance's records name. Each live instance names its
//! credential source under its header, from its records'
//! credential references.
//! Below it, a budget section shows the money control from the
//! budget ledger: month spend against the month caps, today
//! against the day's allowances, and the live reservations the
//! observer holds.
//!
//! The live section is live, never store-read: it searches the forges on
//! every run, so a stale store cannot present an old request as
//! open. Each search is creator-scoped to the acting login and
//! state-scoped per arm (open/declined on OBS, open/closed on
//! Gitea): an unscoped search reads every creator's history —
//! the OBS leg timed out and the Gitea leg failed
//! `search_too_broad`. A leg whose acting login cannot be
//! resolved fails closed instead of searching unbounded.
//! The row cap keeps all declines and drops excess
//! non-decline rows, announcing the cut (`N of M shown`) — the
//! script's `--limit 40` is the default `--limit`, and the cap is
//! disclosed, never silent. A failed search leg warns loudly and
//! the view shows the leg that worked. Two deadlines bound the
//! view: each search leg carries the search deadline from its
//! own start (past it a leg fails as `search deadline reached`,
//! like any other failed leg; legs sharing a credential run
//! serialized, so a follower is never charged for its
//! representative's latency), and the detail phase carries the
//! detail deadline, which gates only the per-item lookups (the
//! detail budget).
//! STALE is not checked for multi-action requests or requests
//! pinning no revision — those rows read "not checked" with the
//! reason.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, mpsc};
use std::time::Duration;

use crate::batch::BatchRecord;
use crate::config::{Config, load_config};
use crate::credential_policy::SshPullRequestClient;
use crate::discovery::{
    SourceHead, SourceListing, StaleState, StatusOpts, StatusRow, StatusView, is_decline,
    select_status_summaries, status_view, unchecked_stale_reason,
};
use crate::ident::package_of_target;
use crate::notify::strip_newlines;
use crate::observer::{BudgetSnapshot, Observer, TokenAttribution};
use crate::queue::{
    ItemLock, PendingFiling, Queue, QueueEntry, StatusQueue, UnknownItemRecord, VerdictProof,
};
use crate::review_queue::{
    CredentialRef, Instance, InstanceScan, ReviewRecord, acting_login_result, action_cap_rows,
    enumerate_instances, format_cap, format_cap_with, instance_clients, parked_follow_up_intent,
    today_action_usage,
};
use crate::sources::jira::{JiraSource, jira_credentials};
use crate::sources::redmine::{RedmineSource, redmine_api_key};
use crate::sources::{ForgeKind, SourceHealth};
use crate::worker::public_escalation_reason;
use geectl::error::{ErrorKind, GeectlError};
use geectl::pull_request::{
    PullRequestBackend, PullRequestSearch, PullRequestSearchResult, PullRequestStatus,
    PullRequestSummary,
};

/// Source-head reads for an instance with no OBS arm: every read
/// fails, so STALE checks read "not checked" instead of inventing
/// a file comparison.
struct NoHeads;

impl SourceHead for NoHeads {
    fn files_at(
        &self,
        _project: &str,
        _package: &str,
        _rev: Option<&str>,
    ) -> Result<SourceListing, GeectlError> {
        Err(GeectlError::new(
            ErrorKind::ServerError,
            "no OBS arm on this instance: source files unavailable",
        ))
    }
}

/// One reason a status answer is degraded: the surface that
/// failed, the path it read (when it read a file), and the
/// detail. Reasons are collected once, in one place, so every
/// status surface (text, `--json`, `--in-flight`) reports the
/// same degradation instead of each section repeating — or
/// dropping — its own copy.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct DegradedReason {
    /// The failing surface: `queue`, `config`, `mode`,
    /// `budget`, `review-ruleset`, `releaser-audit`,
    /// `instance`, or `forge`.
    pub source: String,
    /// The file the surface read, when it read one.
    pub path: Option<String>,
    /// What failed, in one line.
    pub detail: String,
}

/// The verdict one status run answers with: `ok` only when
/// every surface it read actually read — the queue store
/// present and readable (a missing store is not an empty one),
/// the config loaded, the budget ledger readable, the review
/// ruleset loaded, and every
/// live leg answered. Anything else is `degraded` with the
/// reasons named, and the caller exits non-zero: a degraded
/// view must never read as a clean bill of health to a script
/// that only checks the exit code.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct StatusVerdict {
    /// `ok` or `degraded`, derived from `reasons` at
    /// construction and never set independently.
    state: String,
    /// Every degradation found, in read order; empty iff `ok`.
    reasons: Vec<DegradedReason>,
}

impl StatusVerdict {
    fn from_reasons(mut reasons: Vec<DegradedReason>) -> Self {
        // One naming per failure: the same unscannable instance
        // can arrive from two enumeration arms.
        let mut seen = std::collections::HashSet::new();
        reasons.retain(|reason| {
            seen.insert((
                reason.source.clone(),
                reason.path.clone(),
                reason.detail.clone(),
            ))
        });
        let state = if reasons.is_empty() { "ok" } else { "degraded" };
        StatusVerdict {
            state: state.to_string(),
            reasons,
        }
    }

    /// `ok` or `degraded`.
    pub fn state(&self) -> &str {
        &self.state
    }

    /// Every degradation found; empty iff `ok`.
    pub fn reasons(&self) -> &[DegradedReason] {
        &self.reasons
    }

    /// Whether any surface degraded.
    pub fn degraded(&self) -> bool {
        !self.reasons.is_empty()
    }

    /// The verdict block the text view ends with: the state and
    /// one line per reason, each naming its source and path.
    fn render(&self) -> String {
        let mut out = format!("verdict: {}\n", self.state);
        for reason in &self.reasons {
            match &reason.path {
                Some(path) => out.push_str(&format!(
                    "degraded: {} ({}): {}\n",
                    strip_newlines(&reason.source),
                    strip_newlines(path),
                    strip_newlines(&reason.detail)
                )),
                None => out.push_str(&format!(
                    "degraded: {}: {}\n",
                    strip_newlines(&reason.source),
                    strip_newlines(&reason.detail)
                )),
            }
        }
        out
    }
}

/// The data one status run renders from, built once: the queue
/// store, the config, and the budget ledger are each read a single
/// time, so every section renders the same generation of the store
/// instead of re-reading it per section — a torn read, where the
/// daemon saves per cycle while status reads lock-free, let
/// section N render generation G and section N+1 generation G+1.
/// The web UI reads the same store (the daemon's in-memory queue
/// and observer) and the same config file, but builds its own
/// snapshot: `Queue` holds the flock `File` and `Observer` is not
/// `Clone`, so the handler cannot take this struct itself. The
/// two differ on config-load policy: this view falls back to
/// the defaults with the error recorded
/// (`config_warning_for`), while the daemon API keeps serving
/// the last good config (`config_warning_last_good_for`).
pub(crate) struct StatusData {
    /// The queue store path the sections name in their headers.
    pub(crate) queue_path: String,
    /// The queue store, or `None` when it could not be read: the
    /// sections render their unreadable warning from
    /// `queue_error` instead.
    pub(crate) queue: Option<StatusQueue>,
    /// The queue-store read error, unstripped; the sections strip
    /// it when they render their warning.
    pub(crate) queue_error: Option<String>,
    /// The loaded config, or the defaults when it could not be
    /// read (see `config_error`): a broken config never blocks
    /// the read-only view.
    pub(crate) config: Config,
    /// The config-load error, unstripped; `None` when the config
    /// loaded. The caps and budget sections share one fallback
    /// warning built from it; the orphaned section is the named
    /// exception — without the configured hosts the orphan call
    /// cannot be made, so it renders no section at all.
    pub(crate) config_error: Option<String>,
    /// An invalid `FRESHCRAB_DRY_RUN` value: the namespace
    /// fell back to the config value. Tracked separately from
    /// `config_error` — the config itself loaded, so the view
    /// must not claim defaults are in use or suppress the
    /// orphan section over a bad env value.
    pub(crate) mode_warning: Option<String>,
    /// The budget ledger, read-only, or `None` when it could not
    /// be read: the budget section renders its unreadable warning
    /// from `observer_error` instead.
    pub(crate) observer: Option<Observer>,
    /// The ledger-read error, unstripped.
    pub(crate) observer_error: Option<String>,
    /// The ledger path the budget section names.
    pub(crate) ledger_path: std::path::PathBuf,
    /// The config path this run read, named in the verdict and
    /// the JSON document so a wrong path is visible, not silent.
    pub(crate) config_path: String,
    /// The queue store file does not exist: distinct from a
    /// present-but-empty store. A missing store means no daemon
    /// has written it (or the path is wrong) — the empty view
    /// it renders is not evidence of an idle system.
    pub(crate) queue_missing: bool,
    /// True when `FRESHCRAB_DRY_RUN` or config `dry_run` selects
    /// the shadow fork: every section reads the `.dry-run`
    /// preview. The env var selects even when the config cannot
    /// be read; without a valid env value, an unreadable config
    /// selects live: the defaults never silently switch the view
    /// to the preview.
    pub(crate) shadow: bool,
    /// True when a valid `FRESHCRAB_DRY_RUN` value selected
    /// the namespace: the config value never decided the fork,
    /// so an unreadable config cannot have selected the wrong
    /// one and does not fail the in-flight gate closed.
    pub(crate) env_selected_namespace: bool,
    /// The review ruleset path this run resolved, named in
    /// the verdict and the JSON document.
    pub(crate) review_ruleset_path: String,
    /// The ruleset load error, unstripped; `None` when the
    /// ruleset loaded. A ruleset that cannot load means
    /// review classification is dead, however healthy the
    /// rest of the view reads.
    pub(crate) review_ruleset_error: Option<String>,
    /// The releaser audit store path beside the queue
    /// store, shadow-resolved like it, named in the
    /// verdict when the trail cannot be read.
    pub(crate) releaser_audit_path: std::path::PathBuf,
    /// The releaser audit trail, or the read error: a torn
    /// or forged trail degrades the view instead of
    /// reading as no decisions recorded.
    pub(crate) releaser_audit: Result<Vec<crate::releaser::AuditRecord>, String>,
}

impl StatusData {
    /// Read the store, the config, and the ledger once each. A
    /// store that cannot be read warns on stderr once — the
    /// sections carry the warning in the view itself — and the
    /// run still renders the live view. A config that cannot be
    /// read falls back to the defaults; a ledger that cannot be
    /// read warns on stderr once, and the budget section warns
    /// in the view.
    pub(crate) fn load(queue_path: &str, config_path: &str, review_ruleset_path: &str) -> Self {
        Self::load_with_env_and_ruleset(
            queue_path,
            config_path,
            review_ruleset_path,
            std::env::var("FRESHCRAB_DRY_RUN").ok(),
        )
    }

    #[cfg(test)]
    pub(crate) fn load_with_env(
        queue_path: &str,
        config_path: &str,
        review_ruleset_path: &str,
        env: Option<String>,
    ) -> Self {
        Self::load_with_env_and_ruleset(queue_path, config_path, review_ruleset_path, env)
    }

    fn load_with_env_and_ruleset(
        queue_path: &str,
        config_path: &str,
        review_ruleset_path: &str,
        env: Option<String>,
    ) -> Self {
        // Namespace first: `FRESHCRAB_DRY_RUN` over config
        // `dry_run`, the same precedence the daemon resolves, so
        // status reads the preview an env-dry daemon persists.
        // The env var resolves first, so it still selects the
        // namespace when the config cannot be read; only the
        // config fallback defaults to live then — the default
        // config is dry, and falling back to it would silently
        // switch the view on a broken config. An invalid env
        // value warns and falls back to that config value,
        // never silently ignored; it is tracked as a mode
        // warning, not a config error, so a loaded config is
        // never reported as defaults. Status is read-only: a
        // missing shadow reads the live seed in memory and
        // writes nothing.
        let (config, config_error) = match load_config(config_path) {
            Ok(config) => (config, None),
            Err(e) => (Config::default(), Some(e.to_string())),
        };
        let config_dry_run = if config_error.is_some() {
            false
        } else {
            config.dry_run
        };
        let env_selected_namespace = env
            .as_deref()
            .is_some_and(|value| crate::dry_run::parse_env_bool(value).is_some());
        let (shadow, mode_warning) = match crate::dry_run::resolve(None, env, config_dry_run) {
            Ok(resolved) => (resolved.enabled(), None),
            Err(e) => (config_dry_run, Some(e)),
        };
        let display_queue_path = if shadow {
            crate::dry_run::shadow_path_str(queue_path)
        } else {
            queue_path.to_string()
        };
        let (queue, queue_error, queue_missing) =
            match StatusQueue::open_for_mode(queue_path, shadow) {
                Ok(queue) => {
                    let missing = queue.missing();
                    (Some(queue), None, missing)
                }
                Err(e) => {
                    eprintln!("status: cannot read queue store {display_queue_path}: {e}");
                    (None, Some(e.to_string()), false)
                }
            };
        let ledger_path = Observer::ledger_path_for_mode(&config.observer, queue_path, shadow);
        let (observer, observer_error) =
            match Observer::load_readonly_for_mode(&config.observer, queue_path, shadow) {
                Ok(observer) => (Some(observer), None),
                Err(e) => {
                    eprintln!(
                        "status: cannot read budget ledger {}: {e}",
                        ledger_path.display()
                    );
                    (None, Some(e.to_string()))
                }
            };
        let review_ruleset_error = crate::review_queue::Ruleset::load(review_ruleset_path)
            .err()
            .map(|e| e.to_string().chars().take(300).collect());
        let releaser_audit_path = crate::releaser::audit_path_for_mode(queue_path, shadow);
        let releaser_audit = crate::releaser::load_audit_records(&releaser_audit_path);
        if let Err(error) = &releaser_audit {
            eprintln!(
                "status: cannot read releaser audit {}: {error}",
                releaser_audit_path.display()
            );
        }
        StatusData {
            queue_path: display_queue_path,
            queue,
            queue_error,
            config,
            config_error,
            mode_warning,
            observer,
            observer_error,
            ledger_path,
            config_path: config_path.to_string(),
            queue_missing,
            shadow,
            env_selected_namespace,
            review_ruleset_path: review_ruleset_path.to_string(),
            review_ruleset_error,
            releaser_audit_path,
            releaser_audit,
        }
    }

    /// The store-read degradation reasons: a missing or
    /// unreadable queue store, an unreadable config (the view
    /// fell back to defaults), an unreadable budget ledger,
    /// and an unloadable review ruleset. The live view
    /// appends its leg failures to these.
    pub(crate) fn degraded_reasons(&self) -> Vec<DegradedReason> {
        let mut reasons = Vec::new();
        if self.queue_missing {
            reasons.push(DegradedReason {
                source: "queue".to_string(),
                path: Some(self.queue_path.clone()),
                detail: if self.shadow {
                    "queue store missing: neither the dry-run shadow nor the live seed it previews exists; an empty preview is not an idle system".to_string()
                } else {
                    "queue store missing: no daemon has written it, or the path is wrong; an empty view is not an idle system".to_string()
                },
            });
        } else if let Some(error) = &self.queue_error {
            reasons.push(DegradedReason {
                source: "queue".to_string(),
                path: Some(self.queue_path.clone()),
                detail: format!("queue store unreadable: {error}"),
            });
        }
        if let Some(error) = &self.config_error {
            reasons.push(DegradedReason {
                source: "config".to_string(),
                path: Some(self.config_path.clone()),
                detail: format!("config unreadable, showing defaults: {error}"),
            });
        }
        if let Some(warning) = &self.mode_warning {
            reasons.push(DegradedReason {
                source: "mode".to_string(),
                path: None,
                detail: format!(
                    "invalid dry-run mode selection, namespace fell back to the config value: {warning}"
                ),
            });
        }
        if let Some(error) = &self.observer_error {
            reasons.push(DegradedReason {
                source: "budget".to_string(),
                path: Some(self.ledger_path.display().to_string()),
                detail: format!("budget ledger unreadable: {error}"),
            });
        }
        if let Some(error) = &self.review_ruleset_error {
            reasons.push(DegradedReason {
                source: "review-ruleset".to_string(),
                path: Some(self.review_ruleset_path.clone()),
                detail: format!("review classification dead: {error}"),
            });
        }
        if let Err(error) = &self.releaser_audit {
            reasons.push(DegradedReason {
                source: "releaser-audit".to_string(),
                path: Some(self.releaser_audit_path.display().to_string()),
                detail: format!("releaser audit trail unreadable: {error}"),
            });
        }
        reasons
    }

    /// The store-read verdict (no live legs).
    pub(crate) fn verdict(&self) -> StatusVerdict {
        StatusVerdict::from_reasons(self.degraded_reasons())
    }

    /// The degradation reasons that affect which namespace was
    /// read: an unreadable config the namespace fell back from
    /// (to live, so the answer may read the wrong fork) and an
    /// invalid dry-run mode selection (the namespace fell back
    /// to the config value). An unreadable config beside a
    /// valid `FRESHCRAB_DRY_RUN` is not one: the env value
    /// selected the namespace over the config, so idle is
    /// provable from the fork that was read. A budget-ledger
    /// failure names no namespace and is not one either: it
    /// must not block a restart. A review-ruleset failure
    /// names no namespace either and is not one. A
    /// releaser-audit failure names no namespace either
    /// and is not one.
    pub(crate) fn namespace_reasons(&self) -> Vec<DegradedReason> {
        self.degraded_reasons()
            .into_iter()
            .filter(|reason| match reason.source.as_str() {
                "config" => !self.env_selected_namespace,
                "mode" => true,
                _ => false,
            })
            .collect()
    }

    /// The dry-run shadow banner one text status surface
    /// prints ahead of its answer, naming what reads the
    /// preview (`sections below read`, `the in-flight answer
    /// reads`): one wording for every surface, so a preview
    /// answer never reads as live and the label cannot drift
    /// between surfaces. Empty in live mode.
    pub(crate) fn shadow_banner(&self, reads: &str) -> String {
        if self.shadow {
            format!(
                "== dry-run shadow preview: {reads} the .dry-run fork; live state is unchanged and never adopted from shadow\n"
            )
        } else {
            String::new()
        }
    }

    /// The store-unreadable warning for one section, in the view:
    /// the section name, the stored read error, and the store
    /// path — the same line every section rendered from its own
    /// re-read, now from the one build.
    pub(crate) fn store_warning(&self, section: &str) -> String {
        // The error itself is named once, in the verdict block;
        // every section repeating it buried the view under the
        // same line (nine copies for one corrupt store).
        format!(
            "warning: {section} unreadable (see verdict; store-read from {})\n",
            strip_newlines(&self.queue_path)
        )
    }

    /// The config-fallback warning for one config-load error, in
    /// the view: one wording for every surface that renders on the
    /// defaults when the config cannot be read. `None` when the
    /// config loaded. The ledger path the default budget comes
    /// from is named by the budget section's header (or its ledger
    /// warning when no section renders), so the warning itself
    /// carries no path.
    pub(crate) fn config_warning_for(config_error: Option<&str>) -> Option<String> {
        config_error.map(|e| {
            format!(
                "config unreadable: {} (showing defaults)",
                strip_newlines(e)
            )
        })
    }

    /// The defaults-fallback warning, in the view, for this
    /// run's config error; the daemon API's last-good warning
    /// is `config_warning_last_good_for`. The orphaned section
    /// is the named exception: it renders no section at all on
    /// an unreadable config, and says so in its own wording
    /// (see `orphaned_section`) — a wrong section is worse
    /// than none.
    pub(crate) fn config_warning(&self) -> Option<String> {
        Self::config_warning_for(self.config_error.as_deref())
    }

    /// The config warning for a surface that keeps serving the
    /// last good config on a failed reload (the daemon API): the
    /// same line as `config_warning_for`, naming the last good
    /// config instead of the defaults, so the warning never
    /// claims values are defaults when they are the operator's
    /// last loaded ones.
    pub(crate) fn config_warning_last_good_for(config_error: Option<&str>) -> Option<String> {
        config_error.map(|e| {
            format!(
                "config unreadable: {} (showing last good config)",
                strip_newlines(e)
            )
        })
    }
}

/// The status performance budget, in seconds: store sections
/// render first with no forge reads, then each live search leg
/// gets [`STATUS_SEARCH_DEADLINE_SECS`] from its own start plus
/// [`STATUS_DETAIL_BUDGET_SECS`] for STALE detail lookups.
/// Distinct credential groups run in parallel; legs sharing a
/// credential run serialized, so a rejected credential is never
/// re-presented in parallel and a follower's deadline starts
/// when the follower does — a deadline shared across the
/// serialized pair starves the follower before it starts. The
/// per-leg budget is sized for a slow authenticated OBS search,
/// which paginates and reads each item back. Partial results
/// render past a leg's deadline. A status view answers in
/// seconds, never minutes.
pub const STATUS_SEARCH_DEADLINE_SECS: u64 = 15;
pub const STATUS_DETAIL_BUDGET_SECS: u64 = 4;

/// The deadline `secs` from now, checked: a caller-supplied
/// seconds count that no `Instant` can represent is a descriptive
/// error, never a panic on the addition.
fn deadline_after(secs: u64, label: &str) -> Result<std::time::Instant, String> {
    std::time::Instant::now()
        .checked_add(Duration::from_secs(secs))
        .ok_or_else(|| format!("{label} deadline of {secs} seconds is too large to represent"))
}

/// Successful acting logins for one status run, keyed by
/// (instance index, backend, credential key): the open leg and
/// its serialized follower share an instance and credential, so
/// a Gitea `whoami` is paid once per run, not once per leg. A
/// distinct instance or credential resolves its own login — the
/// same token can name a different login on another instance.
type ActingLoginCache = Arc<Mutex<HashMap<(usize, &'static str, u64), String>>>;

/// Spawn one search leg (one instance, one backend) on a worker
/// thread, returning its result channel: the caller collects
/// legs in parallel against each leg's own search deadline and
/// abandons a leg past it as `search deadline reached`, warning
/// in the view exactly like any other failed leg.
///
/// The search is one opaque blocking call (`SshPullRequestClient::search_result`
/// paginates and reads each item back, and geectl bounds each HTTP
/// request, not the leg), so the deadline needs a thread. The
/// client travels as an `Arc` because the thread needs owned data
/// — the geectl clients borrow the HTTP client, and a borrowed
/// client cannot cross into a spawned thread.
///
/// An abandoned worker keeps running detached until its search
/// returns (a blocked read cannot be interrupted); the view
/// never waits for it. A thread that cannot be created fails
/// the leg instead of panicking.
fn spawn_search_leg(
    http: &Arc<dyn geectl::http::HttpClient + Send + Sync>,
    instance_index: usize,
    instance: &Instance,
    backend: PullRequestBackend,
    state: PullRequestStatus,
    credential_key: u64,
    login_cache: &ActingLoginCache,
) -> Result<mpsc::Receiver<Result<PullRequestSearchResult, GeectlError>>, GeectlError> {
    let (tx, rx) = mpsc::channel();
    let http = Arc::clone(http);
    let instance = instance.clone();
    let login_cache = Arc::clone(login_cache);
    // `thread::spawn` panics when the thread cannot be created;
    // a spawn failure is a failed leg like any other, so it maps
    // to a leg error and the view warns instead of dying.
    if let Err(e) = std::thread::Builder::new().spawn(move || {
        let clients = instance_clients(&*http, &instance);
        let client = SshPullRequestClient::new(clients.obs.as_ref(), clients.gitea.as_ref());
        // Creator-scope to the acting login, resolved inside the
        // deadline (the Gitea `whoami` is a server read): an
        // unscoped search reads every creator's open and
        // declined/closed history. Unresolvable fails the leg —
        // never an unbounded search.
        let cache_key = (instance_index, backend.as_str(), credential_key);
        let cached = login_cache
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .get(&cache_key)
            .cloned();
        let creator = match cached.map(Ok).unwrap_or_else(|| {
            acting_login_result(&client, backend, &instance).inspect(|login| {
                login_cache
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .insert(cache_key, login.clone());
            })
        }) {
            Ok(creator) => creator,
            Err(e) => {
                let _ = tx.send(Err(GeectlError::new(
                    e.kind(),
                    format!("cannot resolve the acting login ({e}); refusing an unbounded search"),
                )));
                return;
            }
        };
        // One state per leg: open rows never wait on, or get
        // lost to, the creator's declined/closed history leg.
        let query = PullRequestSearch {
            backend: Some(backend),
            states: vec![state],
            creator: Some(creator),
            ..PullRequestSearch::default()
        };
        let _ = tx.send(client.search_result(&query));
    }) {
        return Err(GeectlError::new(
            ErrorKind::InternalError,
            format!("failed to spawn search thread: {e}"),
        ));
    }
    Ok(rx)
}

/// Render the live status view over all configured instances.
/// `queue_path` is the queue store the held-filings section reads
/// (the top-level `--queue`, default `queue.json`).
///
/// `packages` scopes the rows to those packages (by target
/// package, both backends); `None` shows everything. `limit` is
/// the row cap per instance (0 = uncapped). The rendered view goes
/// to stdout; progress and leg failures go to stderr, and leg
/// failures also warn in the view itself, so a total failure never
/// reads as a bare `0 row(s)` with exit 0. With no scannable
/// instances the view is a single `no scannable instances` line,
/// never empty output.
pub fn run_status(
    geectl_http: Arc<dyn geectl::http::HttpClient + Send + Sync>,
    packages: Option<&[String]>,
    limit: usize,
    queue_path: &str,
    config_path: &str,
) -> Result<String, String> {
    let mut out = Vec::new();
    let review_ruleset_path = crate::review_queue::resolve_review_ruleset_path(
        crate::review_queue::DEFAULT_REVIEW_RULESET_PATH,
        false,
        config_path,
    );
    run_status_to(
        geectl_http,
        packages,
        limit,
        queue_path,
        config_path,
        &review_ruleset_path,
        &mut out,
    )?;
    String::from_utf8(out).map_err(|e| e.to_string())
}

/// Stream the status view: store sections first (no forge reads,
/// flushed immediately), then the live section inside its
/// performance budget.
pub fn run_status_to(
    geectl_http: Arc<dyn geectl::http::HttpClient + Send + Sync>,
    packages: Option<&[String]>,
    limit: usize,
    queue_path: &str,
    config_path: &str,
    review_ruleset_path: &str,
    writer: &mut dyn std::io::Write,
) -> Result<StatusVerdict, String> {
    let scan = enumerate_instances().map_err(|e| format!("cannot enumerate instances: {e}"))?;
    run_status_on_to(
        geectl_http,
        packages,
        limit,
        &scan,
        STATUS_SEARCH_DEADLINE_SECS,
        queue_path,
        config_path,
        review_ruleset_path,
        writer,
    )
}

/// Render the live status view over a pre-enumerated instance
/// scan: the same view `run_status` renders, with the instance
/// enumeration injected so tests drive it with a canned scan
/// instead of the machine's real config. The search legs carry the
/// default search deadline; `run_status_on_with_search_deadline`
/// takes it explicitly.
pub fn run_status_on(
    geectl_http: Arc<dyn geectl::http::HttpClient + Send + Sync>,
    packages: Option<&[String]>,
    limit: usize,
    scan: &InstanceScan,
    queue_path: &str,
    config_path: &str,
    review_ruleset_path: &str,
) -> Result<String, String> {
    let mut out = Vec::new();
    run_status_on_to(
        geectl_http,
        packages,
        limit,
        scan,
        STATUS_SEARCH_DEADLINE_SECS,
        queue_path,
        config_path,
        review_ruleset_path,
        &mut out,
    )?;
    String::from_utf8(out).map_err(|e| e.to_string())
}

/// The `run_status_on` view with the per-leg search deadline
/// explicit, in seconds from each leg's own start: tests pin a
/// short deadline to prove a stalled leg warns instead of
/// stalling the view. The detail budget stays
/// [`STATUS_DETAIL_BUDGET_SECS`] regardless of this deadline. A
/// deadline too large to represent as an `Instant` is an error,
/// never a panic.
#[allow(clippy::too_many_arguments)]
pub fn run_status_on_with_search_deadline(
    geectl_http: Arc<dyn geectl::http::HttpClient + Send + Sync>,
    packages: Option<&[String]>,
    limit: usize,
    scan: &InstanceScan,
    search_deadline_secs: u64,
    queue_path: &str,
    config_path: &str,
    review_ruleset_path: &str,
) -> Result<String, String> {
    let mut out = Vec::new();
    run_status_on_to(
        geectl_http,
        packages,
        limit,
        scan,
        search_deadline_secs,
        queue_path,
        config_path,
        review_ruleset_path,
        &mut out,
    )?;
    String::from_utf8(out).map_err(|e| e.to_string())
}

/// Rows without STALE checks when the detail phase cannot run
/// (budget expired, an orphaned search/detail thread still
/// presenting the credential, a rejected credential, a thread
/// that failed): the shared `status_view` selection and row
/// labels, so declines read "declined", Gitea rows "not an OBS
/// submit request", multi-action rows "N actions" — only a
/// single-action non-decline OBS row, the kind whose check the
/// detail phase would have run, carries `unchecked_reason`
/// (and its "(not fetched: …)" note). The truncation warning
/// rides alongside `warning`, never silently dropped.
fn fallback_view(
    summaries: &[PullRequestSummary],
    limit: usize,
    warning: String,
    unchecked_reason: &str,
) -> StatusView {
    let total = summaries.len();
    let (selected, truncated, warnings) = select_status_summaries(summaries, limit);
    let failures = vec![warning];
    let mut rows: Vec<StatusRow> = selected
        .iter()
        .map(|summary| {
            let (reason, note) = match unchecked_stale_reason(summary) {
                Some(reason) => (reason, String::new()),
                None => (
                    unchecked_reason.to_string(),
                    format!("(not fetched: {unchecked_reason})"),
                ),
            };
            StatusRow {
                reference: summary.reference.to_string(),
                title: summary.title.clone(),
                author: summary.author.clone(),
                status: summary.status,
                stale: StaleState::NotChecked { reason },
                note,
            }
        })
        .collect();
    // The same stable declines-first ordering `status_view`
    // applies after its detail phase (no fallback row is STALE,
    // so the decline key is the whole order): selection backfill
    // can interleave an open row between declines, and a detail
    // timeout must not reorder the displayed rows.
    rows.sort_by_key(|row| !is_decline(row.status));
    StatusView {
        shown: rows.len(),
        rows,
        total,
        truncated,
        warnings,
        failures,
    }
}

/// Identity of the credential a leg presents, hashed: legs
/// sharing a backend and credential form one auth group, so a
/// rejection skips only that group, never a distinct credential
/// on another instance. No secret material is retained.
fn credential_key(instance: &Instance, backend: PullRequestBackend) -> u64 {
    use std::hash::{Hash, Hasher};
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    backend.as_str().hash(&mut hasher);
    let credentials = match backend {
        PullRequestBackend::Obs => instance.obs_credentials.as_ref(),
        PullRequestBackend::Gitea => instance.gitea_credentials.as_ref(),
    };
    match credentials {
        Some(geectl::auth::Credentials::Basic { username, password }) => {
            "basic".hash(&mut hasher);
            username.hash(&mut hasher);
            password.hash(&mut hasher);
        }
        Some(geectl::auth::Credentials::Bearer { token }) => {
            "bearer".hash(&mut hasher);
            token.hash(&mut hasher);
        }
        Some(geectl::auth::Credentials::Signature { username, key }) => {
            "signature".hash(&mut hasher);
            username.hash(&mut hasher);
            key.describe().hash(&mut hasher);
        }
        Some(geectl::auth::Credentials::SshKey { path }) => {
            "ssh".hash(&mut hasher);
            path.hash(&mut hasher);
        }
        Some(geectl::auth::Credentials::None) | None => "none".hash(&mut hasher),
    }
    hasher.finish()
}

#[allow(clippy::too_many_arguments)]
fn run_status_on_to(
    geectl_http: Arc<dyn geectl::http::HttpClient + Send + Sync>,
    packages: Option<&[String]>,
    limit: usize,
    scan: &InstanceScan,
    search_deadline_secs: u64,
    queue_path: &str,
    config_path: &str,
    review_ruleset_path: &str,
    writer: &mut dyn std::io::Write,
) -> Result<StatusVerdict, String> {
    // An unrepresentable search deadline fails before anything
    // streams: a partial store view followed by the error would
    // read as a truncated status, not a rejected deadline.
    deadline_after(search_deadline_secs, "search")?;
    // The store, config, and ledger are read once, up front (see
    // `StatusData`): every section below renders from this one
    // build, so no section can disagree with another about the
    // same run — and the live loop's credential-source rows borrow
    // the held queue's records instead of cloning them into a
    // second vec. A store that cannot be read leaves no records:
    // the source rows read unknown, and the orphaned section below
    // carries the store warning.
    let data = StatusData::load(queue_path, config_path, review_ruleset_path);
    let mut reasons = data.degraded_reasons();
    let records: &[ReviewRecord] = data.queue.as_ref().map_or(&[], |queue| queue.reviews());
    // Store sections first, flushed before any forge read: the
    // operator sees held/escalated/in-progress state instantly
    // even when a forge leg stalls to its deadline.
    let mut store = data.shadow_banner("sections below read");
    store.push_str(&held_filings_section(&data, packages));
    store.push_str(&batches_section(&data, packages));
    store.push_str(&held_forwards_section(&data, packages));
    store.push_str(&escalated_section(&data, packages));
    store.push_str(&in_progress_section(&data, packages));
    store.push_str(&parked_section(&data));
    store.push_str(&orphaned_section(scan, &data));
    store.push_str(&review_action_caps_section(&data));
    store.push_str(&last_cycle_dispatch_section(&data));
    store.push_str(&budget_section(&data));
    store.push_str(&jira_source_section(&data));
    store.push_str(&redmine_source_section(&data));
    store.push_str(&releaser_section(&data));
    store.push_str(&unknown_items_section(&data));
    writer
        .write_all(store.as_bytes())
        .and_then(|()| writer.flush())
        .map_err(|e| e.to_string())?;
    for (alias, reason) in &scan.unscannable {
        eprintln!(
            "status: instance {} unscannable: {}",
            strip_newlines(alias),
            strip_newlines(reason)
        );
    }
    let mut out = String::new();
    // Unscannable instances warn in the view itself, like search
    // failures: stderr alone vanishes when stdout is piped.
    for (alias, reason) in &scan.unscannable {
        out.push_str(&format!(
            "warning: instance {} unscannable: {}\n",
            strip_newlines(alias),
            strip_newlines(reason)
        ));
        reasons.push(DegradedReason {
            source: "instance".to_string(),
            path: None,
            detail: format!("instance {alias} unscannable: {reason}"),
        });
    }
    if scan.instances.is_empty() {
        reasons.push(DegradedReason {
            source: "instance".to_string(),
            path: None,
            detail: "no scannable instances".to_string(),
        });
        // No scannable instance: say so instead of printing
        // nothing — empty output reads as a broken view.
        out.push_str("no scannable instances\n");
    }
    // Search phase, then detail/render phase: every leg spawns
    // and collects against its own search deadline before any
    // STALE detail lookup runs, so detail work can never steal
    // a later instance's search budget. Credential groups run
    // in parallel waves (below).
    let mut all_clients = Vec::new();
    let mut all_summaries: Vec<Vec<PullRequestSummary>> = Vec::new();
    let mut all_warnings: Vec<Vec<String>> = Vec::new();
    for instance in &scan.instances {
        all_clients.push(instance_clients(&*geectl_http, instance));
        all_summaries.push(Vec::new());
        all_warnings.push(Vec::new());
    }
    let mut auth_failed_keys: std::collections::HashSet<u64> = std::collections::HashSet::new();
    let mut search_orphaned_keys: std::collections::HashSet<u64> = std::collections::HashSet::new();
    // Legs grouped by credential: one representative per group
    // spawns in the first wave (all groups in parallel), the
    // rest in the second, so a rejected credential is never
    // re-presented while distinct credentials never wait on
    // each other.
    let mut legs: Vec<(usize, PullRequestBackend, PullRequestStatus, u64)> = Vec::new();
    for (index, instance) in scan.instances.iter().enumerate() {
        let clients = &all_clients[index];
        for backend in [PullRequestBackend::Obs, PullRequestBackend::Gitea] {
            let present = match backend {
                PullRequestBackend::Obs => clients.obs.is_some(),
                PullRequestBackend::Gitea => clients.gitea.is_some(),
            };
            if !present {
                if let Some(error) = match backend {
                    PullRequestBackend::Obs => {
                        instance.obs_error.as_ref().or(clients.obs_error.as_ref())
                    }
                    PullRequestBackend::Gitea => instance
                        .gitea_error
                        .as_ref()
                        .or(clients.gitea_error.as_ref()),
                } {
                    all_warnings[index].push(format!(
                        "{} {} arm unavailable: {error}",
                        instance.alias,
                        backend.as_str()
                    ));
                }
                continue;
            }
            let terminal = match backend {
                PullRequestBackend::Obs => PullRequestStatus::Declined,
                PullRequestBackend::Gitea => PullRequestStatus::Closed,
            };
            for state in [PullRequestStatus::Open, terminal] {
                legs.push((index, backend, state, credential_key(instance, backend)));
            }
        }
    }
    // One representative leg per credential group spawns first,
    // all groups in parallel; the group's remaining legs spawn
    // as soon as its representative completes — never behind
    // another group's slow leg, and never at all when the
    // representative's credential was rejected.
    // Open legs first across each credential group: terminal
    // history never queues ahead of another instance open leg.
    legs.sort_by_key(|leg| leg.2 != PullRequestStatus::Open);
    let mut seen_keys: std::collections::HashSet<u64> = std::collections::HashSet::new();
    let mut representatives = Vec::new();
    let mut followers: Vec<(usize, PullRequestBackend, PullRequestStatus, u64)> = Vec::new();
    for leg in legs {
        if seen_keys.contains(&leg.3) {
            followers.push(leg);
        } else {
            seen_keys.insert(leg.3);
            representatives.push(leg);
        }
    }
    type SpawnedLeg = (
        usize,
        PullRequestBackend,
        PullRequestStatus,
        u64,
        std::time::Instant,
        Result<mpsc::Receiver<Result<PullRequestSearchResult, GeectlError>>, GeectlError>,
    );
    let login_cache: ActingLoginCache = Arc::new(Mutex::new(HashMap::new()));
    // Each leg's deadline starts at its own spawn: a serialized
    // follower is judged on its own latency, never charged for
    // the representative it waited behind. A deadline that
    // cannot be represented at spawn time (the `Instant`
    // ceiling; the entry check already refused a count that was
    // unrepresentable before streaming) fails the leg as a
    // reached deadline instead of panicking, and still releases
    // its group so followers warn the same way.
    let spawn_leg = |index: usize,
                     backend: PullRequestBackend,
                     state: PullRequestStatus,
                     key: u64|
     -> SpawnedLeg {
        match deadline_after(search_deadline_secs, "search") {
            Ok(deadline) => (
                index,
                backend,
                state,
                key,
                deadline,
                spawn_search_leg(
                    &geectl_http,
                    index,
                    &scan.instances[index],
                    backend,
                    state,
                    key,
                    &login_cache,
                ),
            ),
            Err(_) => (
                index,
                backend,
                state,
                key,
                std::time::Instant::now(),
                Err(GeectlError::new(
                    ErrorKind::Timeout,
                    "search deadline reached",
                )),
            ),
        }
    };
    let mut spawned: Vec<SpawnedLeg> = Vec::new();
    for (index, backend, state, key) in representatives {
        spawned.push(spawn_leg(index, backend, state, key));
    }
    while !spawned.is_empty() || !followers.is_empty() {
        let mut progressed = false;
        let mut index = 0;
        while index < spawned.len() {
            // `orphaned` only when the deadline abandons a live
            // thread: a timeout the thread itself reports (its
            // HTTP read timed out, it ended) or a leg that never
            // spawned leaves nothing presenting the credential.
            let ready = match &spawned[index].5 {
                Ok(rx) => match rx.try_recv() {
                    Ok(result) => Some((Ok(result), false)),
                    Err(mpsc::TryRecvError::Empty) => {
                        if std::time::Instant::now() >= spawned[index].4 {
                            Some((
                                Err(GeectlError::new(
                                    ErrorKind::Timeout,
                                    "search deadline reached",
                                )),
                                true,
                            ))
                        } else {
                            None
                        }
                    }
                    Err(mpsc::TryRecvError::Disconnected) => Some((
                        Err(GeectlError::new(
                            ErrorKind::InternalError,
                            "search thread ended without a result",
                        )),
                        false,
                    )),
                },
                Err(_) => Some((
                    Err(GeectlError::new(
                        ErrorKind::InternalError,
                        "search thread failed to spawn",
                    )),
                    false,
                )),
            };
            let Some((result, orphaned)) = ready else {
                index += 1;
                continue;
            };
            progressed = true;
            let (leg_index, backend, state, key, _deadline, leg) = spawned.remove(index);
            let result = match leg {
                Err(e) => Err(e),
                Ok(_) => result,
            };
            let instance = &scan.instances[leg_index];
            match result.and_then(|result| result) {
                Ok(found) => {
                    for skipped in &found.skipped_items {
                        eprintln!(
                            "status: {} skipped search item {}: {}",
                            strip_newlines(&instance.alias),
                            strip_newlines(&skipped.reference.to_string()),
                            strip_newlines(&skipped.error)
                        );
                    }
                    if !found.skipped_items.is_empty() {
                        all_warnings[leg_index].push(format!(
                            "{} {} skipped search items: {}",
                            instance.alias,
                            backend.as_str(),
                            found.skipped_items.len()
                        ));
                    }
                    all_summaries[leg_index].extend(found.summaries);
                }
                Err(e) => {
                    if orphaned && !search_orphaned_keys.contains(&key) {
                        search_orphaned_keys.insert(key);
                    }
                    if e.kind() == ErrorKind::AuthFailed && !auth_failed_keys.contains(&key) {
                        auth_failed_keys.insert(key);
                    }
                    let error = strip_newlines(&e.to_string());
                    eprintln!(
                        "status: {} {} search failed: {error}",
                        strip_newlines(&instance.alias),
                        backend.as_str()
                    );
                    all_warnings[leg_index].push(format!(
                        "{} {} {} search failed: {error}",
                        instance.alias,
                        backend.as_str(),
                        state.as_str()
                    ));
                }
            }
            // Followers of this credential group run one at a
            // time: a rejection on any leg stops the rest
            // instead of parallel siblings re-presenting it.
            let mut remaining = Vec::new();
            let mut released_one = false;
            for (follower_index, follower_backend, state, follower_key) in followers {
                if follower_key != key || released_one {
                    remaining.push((follower_index, follower_backend, state, follower_key));
                    continue;
                }
                let follower = &scan.instances[follower_index];
                if auth_failed_keys.contains(&key) {
                    all_warnings[follower_index].push(format!(
                        "{} {} {} search skipped: authentication already rejected for this credential",
                        follower.alias,
                        follower_backend.as_str(),
                        state.as_str()
                    ));
                } else {
                    released_one = true;
                    spawned.push(spawn_leg(follower_index, follower_backend, state, key));
                }
            }
            followers = remaining;
        }
        if !progressed {
            std::thread::sleep(Duration::from_millis(5));
        }
    }
    // Detail budget runs from the detail phase, shared across
    // instances: four seconds total, not per instance, and
    // independent of the search deadline — a short explicit
    // search deadline bounds the search legs, not the STALE
    // lookups. The constant budget is unrepresentable only at
    // the `Instant` ceiling; there the budget reads as already
    // reached and rows render unchecked.
    let mut detail_orphaned_keys: std::collections::HashSet<u64> = std::collections::HashSet::new();
    let summary_filter = package_filter(packages);
    let detail_deadline = deadline_after(STATUS_DETAIL_BUDGET_SECS, "detail")
        .unwrap_or_else(|_| std::time::Instant::now());
    for (index, instance) in scan.instances.iter().enumerate() {
        let obs_auth_failed =
            auth_failed_keys.contains(&credential_key(instance, PullRequestBackend::Obs));
        let mut summaries = std::mem::take(&mut all_summaries[index]);
        let mut warnings = all_warnings[index].clone();
        warnings.sort();
        // Legs complete in arrival order; render deterministically.
        summaries.sort_by_cached_key(|summary| {
            let reference = summary.reference.to_string();
            let digits: String = reference
                .chars()
                .rev()
                .take_while(|c| c.is_ascii_digit())
                .collect::<String>()
                .chars()
                .rev()
                .collect();
            (
                std::cmp::Reverse(digits.parse::<u64>().unwrap_or(0)),
                reference,
            )
        });
        if let Some(filter) = &summary_filter {
            // Both legs here (OBS, Gitea) are strict one-slash
            // forges, so the OBS split reads both: a name fitting
            // no shape reads "" and is kept, never dropped on a
            // guessed segment.
            summaries.retain(|summary| {
                let package = package_of_target(ForgeKind::Obs, &summary.target.repository);
                package.is_empty() || filter.contains(package)
            });
        }
        let total = summaries.len();
        // Detail lookups run in a thread collected against the
        // detail deadline: one stalled HTTP read cannot blow
        // the budget; past it rows render without STALE checks.
        let fallback_summaries = summaries.clone();
        let obs_key = credential_key(instance, PullRequestBackend::Obs);
        // An abandoned detail thread may still present this
        // credential; do not start another beside it.
        let search_orphaned = search_orphaned_keys.contains(&obs_key);
        let detail_orphaned = detail_orphaned_keys.contains(&obs_key);
        let view = if obs_auth_failed {
            // The credential was already rejected: detail would
            // run without OBS credentials and every OBS row would
            // read as a fetch failure. Rows render unchecked
            // under the rejection instead.
            fallback_view(
                &fallback_summaries,
                limit,
                "OBS authentication rejected".to_string(),
                "authentication rejected",
            )
        } else if search_orphaned || detail_orphaned {
            // An abandoned thread may still present this
            // credential: rows render unchecked, naming which
            // phase orphaned it — a search orphan is not the
            // detail budget, which has only just started.
            let reason = if search_orphaned {
                "search thread still presenting credential"
            } else {
                "detail budget reached"
            };
            fallback_view(&fallback_summaries, limit, reason.to_string(), reason)
        } else if std::time::Instant::now() >= detail_deadline {
            // An earlier instance consumed the shared detail
            // budget: go straight to the fallback instead of
            // spawning a thread only to collect it with a zero
            // timeout racing the new worker.
            fallback_view(
                &fallback_summaries,
                limit,
                "detail budget reached".to_string(),
                "detail budget reached",
            )
        } else {
            let (tx, rx) = mpsc::channel();
            let http = Arc::clone(&geectl_http);
            let thread_instance = instance.clone();
            // The exact shared deadline instant: the detail
            // thread checks against the same instant this loop
            // collects against, so an abandoned thread stops
            // starting lookups at the deadline — a seconds count
            // rounded up would let it run past it.
            let spawned = std::thread::Builder::new().spawn(move || {
                let clients = instance_clients(&*http, &thread_instance);
                let obs = &clients.obs;
                let client = SshPullRequestClient::new(obs.as_ref(), clients.gitea.as_ref());
                let no_heads = NoHeads;
                let heads: &dyn SourceHead = match obs {
                    Some(obs) => obs,
                    None => &no_heads,
                };
                let view = status_view(
                    &client,
                    heads,
                    summaries,
                    StatusOpts {
                        row_limit: Some(limit),
                        detail_deadline,
                        ..StatusOpts::default()
                    },
                );
                let _ = tx.send((view, crate::error::auth_rejection_noted()));
            });
            match spawned {
                Ok(_) => match rx.recv_timeout(
                    detail_deadline.saturating_duration_since(std::time::Instant::now()),
                ) {
                    Ok((view, auth_rejected)) => {
                        if auth_rejected && !auth_failed_keys.contains(&obs_key) {
                            auth_failed_keys.insert(obs_key);
                        }
                        view
                    }
                    Err(mpsc::RecvTimeoutError::Timeout) => {
                        detail_orphaned_keys.insert(obs_key);
                        fallback_view(
                            &fallback_summaries,
                            limit,
                            "detail budget reached".to_string(),
                            "detail budget reached",
                        )
                    }
                    Err(mpsc::RecvTimeoutError::Disconnected) => fallback_view(
                        &fallback_summaries,
                        limit,
                        "detail thread failed".to_string(),
                        "detail thread failed",
                    ),
                },
                Err(e) => fallback_view(
                    &fallback_summaries,
                    limit,
                    format!("detail thread failed to spawn: {e}"),
                    "detail thread failed to spawn",
                ),
            }
        };
        if view.truncated {
            out.push_str(&format!(
                "== {} ({}): {} of {} shown\n",
                strip_newlines(&instance.alias),
                strip_newlines(&instance.url),
                view.shown,
                view.total
            ));
        } else {
            out.push_str(&format!(
                "== {} ({}): {} row(s)\n",
                strip_newlines(&instance.alias),
                strip_newlines(&instance.url),
                total
            ));
        }
        // The credential source this instance's records name: the
        // source component of their credential references, so the
        // operator sees which variable supplies the instance's
        // credentials with no secret material ever printing. An
        // instance with no record naming a source reads unknown —
        // its records predate the reference, or it holds none yet.
        let sources = credential_sources(
            &records
                .iter()
                .filter(|record| record.instance == instance.alias)
                .collect::<Vec<_>>(),
        );
        if sources.is_empty() {
            out.push_str("credential source: unknown\n");
        } else {
            // The joined sources render stripped, like the
            // orphaned row: a newline in a source name must not
            // forge a row in the view.
            out.push_str(&format!(
                "credential source: {}\n",
                strip_newlines(&sources.join(", "))
            ));
        }
        for row in &view.rows {
            // Fresh rows carry no STALE text: the stale segment is
            // omitted entirely, never rendered as an empty field
            // (which left a double space in the row).
            let stale = stale_string(&row.stale);
            let stale = if stale.is_empty() {
                String::new()
            } else {
                format!(" {stale}")
            };
            // Forge-controlled fields render stripped, never raw:
            // a newline in a reference, author, title, stale
            // reason, or note would forge rows in the operator
            // view (see `notify::strip_newlines`).
            let note = strip_newlines(&row.note);
            out.push_str(&format!(
                "{} {}{} {} \u{2014} {}{}\n",
                strip_newlines(&row.reference),
                row.status.as_str(),
                strip_newlines(&stale),
                strip_newlines(&row.author),
                strip_newlines(&row.title),
                if note.is_empty() {
                    String::new()
                } else {
                    format!(" [{note}]")
                }
            ));
        }
        // Error strings render stripped too: a multi-line search
        // or arm error would otherwise inject extra warning-styled
        // lines into the view.
        for warning in &view.warnings {
            out.push_str(&format!("warning: {}\n", strip_newlines(warning)));
        }
        for warning in view.failures.iter().chain(warnings.iter()) {
            out.push_str(&format!("warning: {}\n", strip_newlines(warning)));
        }
        // Every live failure is a degradation: a failed or
        // skipped leg, or a STALE check that could not run,
        // means the rows above are partial, and the verdict
        // (and exit code) must say so. The row-cap cut is the
        // operator's own limit, announced in the header, and
        // arrives in `view.warnings` — structurally separate
        // from failures, never filtered by warning text.
        // Leg warnings already name the instance (`default obs
        // open search failed`); detail failures do not (`detail
        // budget reached`), so the alias prefixes only the
        // latter.
        let details = view
            .failures
            .iter()
            .map(|warning| format!("{}: {warning}", instance.alias))
            .chain(warnings.iter().cloned());
        for detail in details {
            if !reasons.iter().any(|reason| reason.detail == detail) {
                reasons.push(DegradedReason {
                    source: "forge".to_string(),
                    path: None,
                    detail,
                });
            }
        }
    }
    let verdict = StatusVerdict::from_reasons(reasons);
    out.push_str(&verdict.render());
    writer
        .write_all(out.as_bytes())
        .and_then(|()| writer.flush())
        .map_err(|e| e.to_string())?;
    Ok(verdict)
}

/// One in-flight entry: the package, its instance, the
/// step it last reported, who holds it, and since when (epoch
/// seconds). For a lock the holder is the lock's holder and the
/// time is the lock's `locked_at`; for a spawn without a lock
/// the holder is the spawn's run id and the time is the spawn's
/// `started_at`.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub(crate) struct InFlightEntry {
    pub package: String,
    pub instance: String,
    pub step: Option<String>,
    pub locked_by: String,
    pub since: u64,
}

/// The in-flight entries: an entry, batch or review record
/// with a live (non-reclaimable) lock, whatever its phase, an
/// unfinished spawn record at any phase, or a
/// dispatch-intent orphan (an
/// intent naming no spawn record's run: the crash shape, where a
/// worker may be running beside the entry). A live lock is work
/// in progress even on a pending entry — a filing the submitter
/// holds the lock for is being filed, not idle — so the lock leg
/// never reads the phase. The spawn leg reads every phase
/// too: an escalated entry with an unfinished spawn is an
/// unresolved worker a restart must not run beside, and only
/// a proven-finished spawn (cap-stopped, settlement
/// deferred) is filing evidence, not work in flight. The
/// orphan leg reads every phase:
/// an unresolved intent stands whatever the entry status until
/// reclaim resolves it, and a restart beside a possible orphan
/// worker is exactly what the gate exists to prevent — except
/// the current assignment's own intent beside its live lock
/// (the saved pre-spawn state), which is that assignment, not
/// a second dispatch (see `orphan_intents`). A stale or
/// reclaimable lock is dead work and must not block a restart.
/// Store-read only, so the answer survives a container restart
/// (it reads the store, not session flags).
pub(crate) fn in_flight_entries(data: &StatusData, now: u64) -> Vec<InFlightEntry> {
    let Some(queue) = &data.queue else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for entry in queue.entries() {
        let mut assignment_counted = false;
        if let Some(lock) = &entry.lock
            && !lock.reclaimable(now)
        {
            assignment_counted = true;
            out.push(InFlightEntry {
                package: entry.package.clone(),
                instance: entry.instance.clone(),
                step: lock.step.clone(),
                locked_by: lock.locked_by.clone(),
                since: lock.locked_at.parse::<u64>().unwrap_or(0),
            });
        }
        // The spawn leg stands beside a stale lock too: the
        // lock is dead work, the unfinished spawn is not. A
        // live lock already counted the assignment, so the
        // spawn row only fills in when no live lock did.
        if !assignment_counted && let Some(spawn) = entry.unfinished_spawn() {
            out.push(InFlightEntry {
                package: entry.package.clone(),
                instance: entry.instance.clone(),
                step: None,
                locked_by: spawn.run_id.clone(),
                since: spawn.started_at.parse::<u64>().unwrap_or(0),
            });
        }
        for intent in orphan_intents(entry, assignment_counted) {
            out.push(InFlightEntry {
                package: entry.package.clone(),
                instance: entry.instance.clone(),
                step: Some("dispatch-intent-orphan".to_string()),
                locked_by: intent.run_id.clone(),
                since: intent.recorded_at.parse::<u64>().unwrap_or(0),
            });
        }
    }
    // A batch run holds its lock and spawn mirror on the
    // batch record, member locks untouched: a live batch is
    // in flight exactly like a locked entry, or the restart
    // gate reads idle mid-batch. The row names the batch by
    // its decide fingerprint.
    for batch in queue.batches() {
        let mut counted = false;
        if let Some(lock) = &batch.lock
            && !lock.reclaimable(now)
        {
            counted = true;
            out.push(InFlightEntry {
                package: format!("batch:{}", batch.id),
                instance: String::new(),
                step: lock.step.clone(),
                locked_by: lock.locked_by.clone(),
                since: lock.locked_at.parse::<u64>().unwrap_or(0),
            });
        }
        if !counted && let Some(spawn) = batch.spawn_record.as_ref().filter(|spawn| !spawn.finished)
        {
            out.push(InFlightEntry {
                package: format!("batch:{}", batch.id),
                instance: String::new(),
                step: None,
                locked_by: spawn.run_id.clone(),
                since: spawn.started_at.parse::<u64>().unwrap_or(0),
            });
        }
    }
    // Review records hold the same assignment lock for
    // server-act work: a live one is in flight exactly like an
    // entry lock, whatever the record status. The row names
    // the record by its location; records carry no package.
    for record in queue.reviews() {
        if let Some(lock) = &record.lock
            && !lock.reclaimable(now)
        {
            out.push(InFlightEntry {
                package: record.location(),
                instance: record.instance.clone(),
                step: lock.step.clone(),
                locked_by: lock.locked_by.clone(),
                since: lock.locked_at.parse::<u64>().unwrap_or(0),
            });
        }
    }
    out
}

/// Whether `intent` is the current assignment's own dispatch
/// intent, as opposed to a distinct orphan run beside it. The
/// dispatcher persists the lock and the intent together
/// before starting the worker, both stamped with the same
/// `dispatched_at`, so the saved pre-spawn state is a
/// dispatcher lock whose `locked_at` is the intent's
/// `recorded_at`. A claim naming its run records that run on
/// the lock (`external_run`, the provisional `unnamed_run`, or
/// the holder itself). Any other intent beside a lock — an
/// extra run, or one predating the assignment — is a distinct
/// possible orphan and stands.
fn intent_belongs_to_lock(lock: &ItemLock, intent: &crate::queue::DispatchIntent) -> bool {
    lock.external_run.as_deref() == Some(intent.run_id.as_str())
        || lock
            .unnamed_run
            .as_ref()
            .is_some_and(|run| run.id == intent.run_id)
        || lock.locked_by == intent.run_id
        || (lock.locked_by == crate::dispatcher::DISPATCHER_EXECUTOR
            && intent.recorded_at == lock.locked_at)
}

/// The dispatch-intent orphans on `entry` that count beside
/// its assignment: every intent naming no spawn record's run,
/// minus the current assignment's own intent when that
/// assignment is already counted as a row by the calling view
/// (`assignment_counted`). One dispatch is one row — the
/// pre-spawn lock-plus-intent state never emits a lock row
/// and an orphan row for the same run. Distinct extra runs
/// always stand, and when the assignment is not counted (a
/// stale, reclaimable lock in the in-flight gate) its intent
/// stands as the orphan it is. A spawn record settles the
/// question the other way: an intent naming another run
/// beside a spawn is by definition a distinct extra run.
fn orphan_intents(
    entry: &QueueEntry,
    assignment_counted: bool,
) -> Vec<crate::queue::DispatchIntent> {
    let mut intents = entry.distinct_orphan_intents();
    if assignment_counted
        && entry.spawn_record.is_none()
        && let Some(lock) = &entry.lock
        && let Some(position) = intents
            .iter()
            .position(|intent| intent_belongs_to_lock(lock, intent))
    {
        intents.remove(position);
    }
    intents
}

/// The dispatch-intent orphans across `entries`, with their
/// entry: the shared predicate the CLI in-progress section
/// and the dashboard render from, so the crash-orphan shape
/// is visible on both surfaces and the two cannot drift.
/// Both surfaces render a row for every lock, so the current
/// assignment's own intent is reconciled away here (see
/// `orphan_intents`); distinct extra runs stand. Identity
/// fields (container, handover paths) never render from this
/// predicate: run, backend, and recorded time are the
/// operator facts.
pub fn dispatch_orphan_entries(
    entries: &[QueueEntry],
) -> Vec<(&QueueEntry, crate::queue::DispatchIntent)> {
    entries
        .iter()
        .flat_map(|entry| {
            orphan_intents(entry, entry.lock.is_some())
                .into_iter()
                .map(move |intent| (entry, intent))
        })
        .collect()
}

/// One open item in the `status --json` document, in the board's
/// `open --json` shape: the entry's freshcrab status, its
/// board phase, the lock's step and holder, the escalation
/// reason / ask / options when it waits on a human, whether it
/// is stale, and the per-entry event journal. The ask and options
/// read only while the entry waits on a human: a handoff record
/// on another status is fix-work routing, not an open question,
/// so a pending entry carrying one shows no ask here.
fn open_item_json(entry: &QueueEntry, now: u64) -> serde_json::Value {
    let waiting = entry.status == "escalated";
    // Worker text leaves the store scrubbed exactly as the
    // served API record scrubs it: an OCR NO-GO excerpt
    // collapses, ordinary text crosses verbatim.
    let events: Vec<crate::queue::QueueEvent> = entry
        .events
        .iter()
        .map(|event| {
            let mut event = event.clone();
            event.blocker = event
                .blocker
                .as_deref()
                .map(public_escalation_reason)
                .map(str::to_owned);
            event.ask = event
                .ask
                .as_deref()
                .map(public_escalation_reason)
                .map(str::to_owned);
            event.options = event
                .options
                .iter()
                .map(|option| public_escalation_reason(option).to_owned())
                .collect();
            event.next = event
                .next
                .as_deref()
                .map(public_escalation_reason)
                .map(str::to_owned);
            event
        })
        .collect();
    serde_json::json!({
        "package": entry.package,
        "batch_id": entry.batch_id,
        "sr_id": entry.sr_id,
        "filed_at": entry.filed_at,
        "instance": entry.instance,
        "status": entry.status,
        "phase": Queue::board_phase(entry),
        "step": entry.lock.as_ref().and_then(|lock| lock.step.clone()),
        "agent": entry.lock.as_ref().map(|lock| lock.locked_by.clone()),
        "blocker": entry
            .escalation_reason
            .as_deref()
            .map(public_escalation_reason),
        "ask": if waiting {
            entry
                .handoff
                .as_ref()
                .map(|handoff| public_escalation_reason(&handoff.unknown).to_owned())
        } else {
            None
        },
        "options": if waiting {
            entry
                .handoff
                .as_ref()
                .map(|handoff| {
                    handoff
                        .options
                        .iter()
                        .map(|option| public_escalation_reason(option).to_owned())
                        .collect::<Vec<_>>()
                })
                .unwrap_or_default()
        } else {
            Vec::new()
        },
        // Inventory, not a count: every unresolved intent,
        // including the current assignment's own pre-spawn
        // intent, so the operator can name the run beside the
        // lock holder. The row/count views reconcile that
        // intent away (see `orphan_intents`); this projection
        // must not lose it.
        "dispatch_intents": entry
            .distinct_orphan_intents()
            .iter()
            .map(|intent| {
                serde_json::json!({
                    "run_id": intent.run_id,
                    "backend": intent.backend.as_str(),
                    "recorded_at": intent.recorded_at,
                })
            })
            .collect::<Vec<_>>(),
        "stale": Queue::board_stale(entry, now),
        "updated_at": entry.updated_at,
        "events": events,
    })
}

/// The `status --json` document: the store-read view the
/// orchestrator reads where it read the board's `open --json`.
/// No live forge scan — the store, the config, and the ledger are
/// read once, like the text view's store sections. `open` lists
/// the open items (every entry whose status is not `done`) in the
/// board's open shape; `counts` tallies the open items by status;
/// `budget` is the month/today spend with the attribution
/// breakdown, or `null` when the ledger cannot be read;
/// `in_flight` is the same answer `--in-flight` gates on,
/// fail-closed: an unreadable store reads as busy, never idle.
/// `packages` narrows the open items (and the counts) to the
/// named packages, and `batches` lists the batched
/// coordinated-release records with a member in the filter
/// (every batch unfiltered): the batch record
/// (batch id, branch subproject, per-member filing trees the
/// combined stamp recomputes from, verdict, pending filing,
/// the one worker run, the daily-SR-cap count, the scaled
/// observer reservation amount and its committed portion, and
/// the SR id mirrored onto every member, done members
/// included) reads from here, never from the raw queue store;
/// the budget and in-flight answers are global
/// and ignore it. `queue_error` names the queue load failure, or
/// is `null` when the store read — an unreadable store reads as
/// empty open items, so the failure must be visible in the
/// document, not silent. `queue_missing` marks a store that does
/// not exist, distinct from present-empty; `config_error`,
/// `budget_error`, and `review_ruleset_error` name those load
/// failures the same way; `paths` names the queue, config,
/// ledger, and review-ruleset files read; `verdict` is
/// the store-read verdict (the caller exits 1 when degraded);
/// and `shadow` with `queue_path` labels the namespace read —
/// in dry-run the document previews the `.dry-run` fork, and a
/// script must be able to tell that from live.
pub fn run_status_json(
    packages: Option<&[String]>,
    queue_path: &str,
    config_path: &str,
    review_ruleset_path: &str,
) -> Result<(String, StatusVerdict), String> {
    let data = StatusData::load(queue_path, config_path, review_ruleset_path);
    let now = crate::queue::now_unix();
    // The `--packages` filter prepared once, like every other
    // status section: the open list asks per entry.
    let filter = package_filter(packages);
    let open: Vec<&QueueEntry> = match &data.queue {
        Some(queue) => queue
            .entries()
            .iter()
            .filter(|entry| {
                entry.status != "done"
                    && filter
                        .as_ref()
                        .is_none_or(|filter| filter.contains(entry.package.as_str()))
            })
            .collect(),
        None => Vec::new(),
    };
    let batches: Vec<&BatchRecord> = match &data.queue {
        Some(queue) => queue
            .batches()
            .iter()
            .filter(|batch| batch_matches_filter(batch, filter.as_ref()))
            .collect(),
        None => Vec::new(),
    };
    let counts = serde_json::json!({
        "batches": batches.len(),
        "batches_in_progress": batches
            .iter()
            .filter(|batch| batch_in_progress(batch))
            .count(),
        "batches_escalated": batches
            .iter()
            .filter(|batch| batch.status == "escalated")
            .count(),
        "batches_held_filings": batches
            .iter()
            .filter(|batch| batch_held_filing(batch))
            .count(),
        "open": open.len(),
        "pending": open.iter().filter(|entry| entry.status == "pending").count(),
        "in_progress": open.iter().filter(|entry| entry.status == "in_progress").count(),
        "blocked": open.iter().filter(|entry| entry.status == "blocked").count(),
        "escalated": open.iter().filter(|entry| entry.status == "escalated").count(),
    });
    let budget = data.observer.as_ref().map(|observer| {
        let mut snapshot = observer.snapshot();
        for row in snapshot
            .attribution_today
            .iter_mut()
            .chain(&mut snapshot.attribution_month)
        {
            row.overflow = row.overflow_status();
        }
        serde_json::json!({
            "month": snapshot.month,
            "spent_month": snapshot.spent_month,
            "spent_today": snapshot.spent_today,
            "attribution_today": snapshot.attribution_today,
            "attribution_month": snapshot.attribution_month,
        })
    });
    let in_flight = in_flight_entries(&data, now);
    // Fail-closed, like `--in-flight`: a queue that cannot be
    // loaded is busy, never idle — the entries are empty because
    // the store did not read, not because no work is in flight.
    // A missing store fails closed like an unreadable one: it
    // proves nothing about work in flight.
    let in_flight_busy = data.queue_missing
        || data.queue_error.is_some()
        || !data.namespace_reasons().is_empty()
        || !in_flight.is_empty();
    let verdict = data.verdict();
    let mut doc = serde_json::json!({
        "batches": batches
            .iter()
            .map(|batch| batch_json(batch, &data))
            .collect::<Vec<_>>(),
        "open": null,
        "counts": counts,
        "budget": budget,
        "in_flight": {
            "in_flight": in_flight_busy,
            "entries": in_flight,
        },
        "queue_error": data.queue_error,
        "queue_missing": data.queue_missing,
        "config_error": data.config_error,
        "mode_warning": data.mode_warning,
        "budget_error": data.observer_error,
        "review_ruleset_error": data.review_ruleset_error,
        "paths": {
            "queue": data.queue_path,
            "config": data.config_path,
            "ledger": data.ledger_path.display().to_string(),
            "review_ruleset": data.review_ruleset_path,
        },
        "verdict": verdict,
        "shadow": data.shadow,
        "queue_path": data.queue_path,
    });
    // Move the items in directly: json! would copy every event journal again.
    doc["open"] = serde_json::Value::Array(
        open.into_iter()
            .map(|entry| open_item_json(entry, now))
            .collect(),
    );
    let text = serde_json::to_string_pretty(&doc)
        .map_err(|e| format!("cannot serialize status JSON: {e}"))?;
    Ok((text, verdict))
}

/// The `--in-flight --json` document, built in one place so
/// every branch — busy, idle, and the fail-closed error —
/// carries the same namespace label: `shadow` and `queue_path`
/// name the store read (the `.dry-run` fork in dry-run, like
/// `status --json`), beside the answer and the verdict.
fn in_flight_json(
    data: &StatusData,
    busy: bool,
    entries: Vec<InFlightEntry>,
    error: Option<&str>,
) -> Result<String, String> {
    let mut doc = serde_json::json!({
        "in_flight": busy,
        "entries": entries,
        "verdict": data.verdict(),
        "shadow": data.shadow,
        "queue_path": data.queue_path,
    });
    if let Some(error) = error {
        doc["error"] = serde_json::Value::String(error.to_string());
    }
    let text = serde_json::to_string_pretty(&doc)
        .map_err(|e| format!("cannot serialize in-flight JSON: {e}"))?;
    Ok(format!("{text}\n"))
}

/// Render the `--in-flight` answer: with `json`, the
/// `{"in_flight": bool, "entries": [...], "verdict": {...},
/// "shadow": bool, "queue_path": path}` document (the
/// fail-closed form adds `error`); without it, a short human
/// line. Returns the text and whether work is in flight — the
/// caller exits 1 when busy, 0 when idle, so a restart timer
/// waits while work is live. Store-read only. A queue that
/// cannot be loaded fails closed, never idle: without JSON the
/// load error is returned, so the caller exits 1; with JSON
/// the document carries the error and reports busy, so a JSON
/// consumer sees the failure and the restart timer waits.
/// Namespace-affecting degradation (an unreadable config
/// the namespace fell back from, or an invalid dry-run mode
/// selection: the answer may have read the wrong fork)
/// fails closed the same way, naming the reason; an
/// unreadable config beside a valid `FRESHCRAB_DRY_RUN`
/// does not block — the env value selected the namespace
/// over the config, so idle is provable — and neither does
/// a budget-ledger failure. The
/// answer labels its namespace like every status surface: in
/// dry-run the JSON carries `shadow: true` and the shadow
/// `queue_path`, the text answer carries the shadow banner,
/// and the missing-store error names the shadow path — a
/// preview lock must never read as a live one to the restart
/// gate.
pub fn run_status_in_flight(
    queue_path: &str,
    config_path: &str,
    review_ruleset_path: &str,
    json: bool,
) -> Result<(String, bool), String> {
    let data = StatusData::load(queue_path, config_path, review_ruleset_path);
    let queue_failure = if data.queue_missing {
        // The display path: in dry-run that is the shadow fork,
        // so the error and the verdict reason name the same
        // store, never the live seed the preview reads.
        Some(format!(
            "queue store missing at {}: cannot prove idle",
            data.queue_path
        ))
    } else {
        data.queue_error.clone()
    };
    if let Some(error) = &queue_failure {
        if json {
            return Ok((in_flight_json(&data, true, Vec::new(), Some(error))?, true));
        }
        return Err(format!(
            "{}{error}",
            data.shadow_banner("the in-flight answer reads")
        ));
    }
    let entries = in_flight_entries(&data, crate::queue::now_unix());
    // Namespace-affecting degradation fails closed like an
    // unreadable queue: the answer may have read the wrong
    // fork, so idle is unprovable. Budget degradation is not
    // namespace-affecting and never blocks (see
    // `namespace_reasons`).
    let namespace_reasons = data.namespace_reasons();
    let busy = !entries.is_empty() || !namespace_reasons.is_empty();
    if json {
        let error = if namespace_reasons.is_empty() {
            None
        } else {
            Some(
                namespace_reasons
                    .iter()
                    .map(|reason| format!("{}: {}", reason.source, reason.detail))
                    .collect::<Vec<_>>()
                    .join("; "),
            )
        };
        Ok((
            in_flight_json(&data, busy, entries, error.as_deref())?,
            busy,
        ))
    } else if busy {
        let mut out = data.shadow_banner("the in-flight answer reads");
        for reason in &namespace_reasons {
            out.push_str(&format!(
                "in flight: cannot prove idle: degraded: {}: {}\n",
                strip_newlines(&reason.source),
                strip_newlines(&reason.detail)
            ));
        }
        for entry in &entries {
            out.push_str(&format!(
                "in flight: {} ({}), held by {} since {}\n",
                strip_newlines(&entry.package),
                strip_newlines(entry.step.as_deref().unwrap_or("no step")),
                strip_newlines(&entry.locked_by),
                entry.since
            ));
        }
        Ok((out, true))
    } else {
        Ok((
            format!(
                "{}idle: no work in flight\n",
                data.shadow_banner("the in-flight answer reads")
            ),
            false,
        ))
    }
}

/// The package a held filing filters under, derived from the
/// store alone so the section stays store-read. A submit SR
/// targets the devel project under the branch package name
/// (the devel name for a renamed package — see
/// `filing_for_submit`, and the submitter's open-SR
/// pre-check, which names the same recorded package); an SLE
/// maintenance incident filters by the entry package, the
/// name its held row carries — its source package is the
/// maintained instance's dotted name, which no operator
/// scopes `--packages` by, and filtering on it (or on
/// nothing) would hide the held incident from the review
/// surface; a Gitea maintenance PR targets `owner/repo`, so
/// the filter reads the repo name. None when the filing
/// names no filter package: the row drops under a packages
/// filter.
fn held_target_package<'a>(entry: &'a QueueEntry, filing: &'a PendingFiling) -> Option<&'a str> {
    match filing.kind.as_str() {
        "submit" => filing.source_packages.first().map(String::as_str),
        "maintenance-obs" => Some(entry.package.as_str()),
        "maintenance-gitea" => filing.gitea_repo.as_deref(),
        _ => None,
    }
}

/// The held-filings section: testing-mode filings the submitter
/// held for human review, read from the queue store (never the
/// forges). A held filing is an entry whose `testing` mark is set
/// and whose pending filing is still recorded; a live filing
/// (unmarked) never appears here, and a held filing whose filing
/// was filed or dropped leaves the section with it.
///
/// The section renders whenever the store reads, with its count,
/// so an empty store reads as "none held" instead of a missing
/// section.
/// `--packages` scopes the rows to those packages by target
/// name, like the live rows (see `held_target_package`); the row
/// cap does not apply here — held filings are the review surface,
/// and the queue bounds them. The gate verdict is
/// judged from the store alone (see `held_gate_verdict`): the
/// submitter re-checks the live branch tree before filing, so a
/// GREEN here is the stored verdict (stamp legs plus a clean GO,
/// or a GO with nits a stamp-bound waiver covers, named as such),
/// not a live re-hash.
///
/// A store that cannot be read warns in the view (and on stderr)
/// and the live view still renders: a broken store must not take
/// the live view down with it.
///
/// The store-read section predicates, shared by the status view
/// and the web UI dashboard: both render the
/// same sections from the same data, so the filtering lives once,
/// here. Each helper is a pure read over the queue store; the
/// sections below (and the dashboard) only render what these
/// return. `--packages` narrowing stays in the status sections:
/// it filters entries only, because review records carry no
/// package. The predicates take slices, not the store: the
/// dashboard runs them over its snapshot, status over the live
/// queue.
pub fn held_filings(entries: &[QueueEntry]) -> Vec<(&QueueEntry, &PendingFiling)> {
    entries
        .iter()
        .filter(|entry| entry.testing)
        .filter_map(|entry| entry.pending_filing.as_ref().map(|filing| (entry, filing)))
        .collect()
}

/// The withheld forwards: review records whose forward is
/// withheld pending human review — held for testing
/// review, or refused a hold for a missing fingerprint (see
/// `ReviewRecord::forward_withheld`). The store-read predicate,
/// read by the status view: the filtering lives once, here.
/// A terminal record is never held: the submitter files no
/// terminal forward, so the view filters terminal like the
/// other predicates.
pub(crate) fn held_forwards(reviews: &[ReviewRecord]) -> Vec<&ReviewRecord> {
    reviews
        .iter()
        .filter(|record| record.forward_withheld() && record.status != "terminal")
        .collect()
}

/// The devel package a held forward files under, from the
/// record's binding target repository (`devel-project/package`).
/// None when the record carries no binding or the repository
/// names no package: the row still renders, without a package.
fn held_forward_package(record: &ReviewRecord) -> Option<&str> {
    record.forward_package()
}

/// The entries the daemon parked for human triage.
pub fn escalated_entries(entries: &[QueueEntry]) -> Vec<&QueueEntry> {
    entries
        .iter()
        .filter(|entry| entry.status == "escalated")
        .collect()
}

/// The review records the daemon parked for human triage.
pub fn escalated_records(reviews: &[ReviewRecord]) -> Vec<&ReviewRecord> {
    reviews
        .iter()
        .filter(|record| record.status == "escalated")
        .collect()
}

/// The entries holding a live assignment lock, with the lock.
pub fn in_progress_entries(entries: &[QueueEntry]) -> Vec<(&QueueEntry, &ItemLock)> {
    entries
        .iter()
        .filter_map(|entry| entry.lock.as_ref().map(|lock| (entry, lock)))
        .collect()
}

/// The review records holding a live assignment lock, with the lock.
pub fn in_progress_records(reviews: &[ReviewRecord]) -> Vec<(&ReviewRecord, &ItemLock)> {
    reviews
        .iter()
        .filter_map(|record| record.lock.as_ref().map(|lock| (record, lock)))
        .collect()
}

/// Whether a batch filing is held for testing review: the
/// batch testing mark stands and its one pending filing is
/// still recorded. Members carry no pending filing of their
/// own while batched, so the held-filings predicate over
/// entries alone reads a held batch as "none held".
pub fn batch_held_filing(batch: &BatchRecord) -> bool {
    batch.testing && batch.pending_filing.is_some()
}

/// The testing-held batch filings, with their filing.
pub fn held_batch_filings(batches: &[BatchRecord]) -> Vec<(&BatchRecord, &PendingFiling)> {
    batches
        .iter()
        .filter(|batch| batch_held_filing(batch))
        .filter_map(|batch| batch.pending_filing.as_ref().map(|filing| (batch, filing)))
        .collect()
}

/// The batches the daemon parked for human triage.
/// `escalate_batch` leaves member state untouched, so the
/// escalated predicate over entries alone reads an escalated
/// batch as "none escalated".
pub fn escalated_batches(batches: &[BatchRecord]) -> Vec<&BatchRecord> {
    batches
        .iter()
        .filter(|batch| batch.status == "escalated")
        .collect()
}

/// Whether a batch run is in progress: its assignment lock
/// stands (member locks stay empty while batched) or its one
/// worker spawn is unfinished beside no lock — the same two
/// legs the in-flight gate counts, so the in-progress section
/// and the restart gate cannot disagree mid-batch.
pub fn batch_in_progress(batch: &BatchRecord) -> bool {
    batch.lock.is_some()
        || batch
            .spawn_record
            .as_ref()
            .is_some_and(|spawn| !spawn.finished)
}

/// The batches with a run in progress (see
/// `batch_in_progress`).
pub fn in_progress_batches(batches: &[BatchRecord]) -> Vec<&BatchRecord> {
    batches
        .iter()
        .filter(|batch| batch_in_progress(batch))
        .collect()
}

/// The parked review records: the escalated records with their
/// reconciliation state. Parked is the same set as
/// `escalated_records` — the two sections render the same records
/// under different headings — so this delegates rather than
/// repeating the predicate.
pub fn parked_records(reviews: &[ReviewRecord]) -> Vec<&ReviewRecord> {
    escalated_records(reviews)
}

/// The non-terminal review records whose instance left the config,
/// grouped by the missing instance (BTreeMap order, so the
/// sections render deterministically). `present` is the set of
/// instance names still configured (see
/// `present_instance_names`).
pub fn orphaned_records<'a>(
    reviews: &'a [ReviewRecord],
    present: &'a std::collections::HashSet<String>,
) -> std::collections::BTreeMap<&'a str, Vec<&'a ReviewRecord>> {
    let mut orphaned: std::collections::BTreeMap<&str, Vec<&ReviewRecord>> =
        std::collections::BTreeMap::new();
    for record in reviews {
        if record.status == "terminal" {
            continue;
        }
        if present.contains(&record.instance) {
            continue;
        }
        orphaned
            .entry(record.instance.as_str())
            .or_default()
            .push(record);
    }
    orphaned
}

/// The `--packages` filter prepared for per-row questions:
/// exact package-name membership, decided once per section
/// instead of re-scanning the list per row.
fn package_filter(packages: Option<&[String]>) -> Option<std::collections::HashSet<&str>> {
    packages.map(|packages| packages.iter().map(String::as_str).collect())
}

fn held_filings_section(data: &StatusData, packages: Option<&[String]>) -> String {
    let mut out = String::new();
    let Some(queue) = data.queue.as_ref() else {
        return data.store_warning("held filings");
    };
    let filter = package_filter(packages);
    let held: Vec<(&QueueEntry, &PendingFiling)> = held_filings(queue.entries())
        .into_iter()
        .filter(|(entry, filing)| {
            filter.as_ref().is_none_or(|filter| {
                held_target_package(entry, filing).is_some_and(|package| filter.contains(package))
            })
        })
        .collect();
    // A testing-held batch pending filing is the same review
    // surface: members carry no pending filing of their own,
    // so without the batch rows the section reads "none held"
    // over a held coordinated release. The packages filter
    // reaches a batch through any member, like the batches
    // section.
    let held_batches: Vec<(&BatchRecord, &PendingFiling)> = held_batch_filings(queue.batches())
        .into_iter()
        .filter(|(batch, _)| batch_matches_filter(batch, filter.as_ref()))
        .collect();
    if held.is_empty() && held_batches.is_empty() {
        out.push_str(&format!(
            "== held filings (store-read from {}): none held\n",
            strip_newlines(&data.queue_path)
        ));
        return out;
    }
    out.push_str(&format!(
        "== held filings (store-read from {}): {} held\n",
        strip_newlines(&data.queue_path),
        held.len() + held_batches.len()
    ));
    for (entry, filing) in held {
        out.push_str(&format!("{}\n", held_row(entry, filing)));
    }
    for (batch, filing) in held_batches {
        out.push_str(&format!("{}\n", held_batch_row(batch, filing)));
    }
    out
}

/// Whether a batch's combined verdict carries nits for
/// `stamp`, and whether the stamp-bound waiver covers them:
/// `Some(false)` while a GO carries findings no waiver
/// covers, `Some(true)` when the waiver covers exactly this
/// stamp, and none for a clean GO or a NO-GO (whose findings
/// block, they are not nits). One reading for the held row
/// and the batches row, so the two surfaces cannot disagree
/// on whether nits stand.
fn batch_nits_waived(batch: &BatchRecord, stamp: &str) -> Option<bool> {
    let verdict = batch.ocr_verdict.as_ref()?;
    if verdict.kind() != crate::worker::OcrVerdictKind::Go || verdict.findings().is_empty() {
        return None;
    }
    Some(batch.nits_waived_stamp.as_deref() == Some(stamp))
}

/// The gate verdict of a held batch filing, judged from the
/// store alone like `held_gate_verdict`: no batch stamp reads
/// "no stamp", a stamp that does not bind the filing tree (or
/// no combined verdict on it) reads STALE, a combined NO-GO
/// reads NO-GO, a GO carrying unwaived nits reads WAIT-NITS
/// (the solo shape — the filing waits for the fix loop or a
/// waiver, so GREEN would lie), and a clean GO — or one whose
/// nits a stamp-bound waiver covers, named as such — reads
/// GREEN with its provenance: attested evidence never reads
/// as proven.
fn held_batch_gate_verdict(batch: &BatchRecord, filing: &PendingFiling) -> String {
    let Some(stamp) = &batch.batch_stamp else {
        return "no stamp".to_string();
    };
    if stamp != &filing.tree {
        return "STALE".to_string();
    }
    match &batch.ocr_verdict {
        Some(verdict) if verdict.tree() == filing.tree => match verdict.kind() {
            crate::worker::OcrVerdictKind::Go => match batch_nits_waived(batch, &filing.tree) {
                Some(false) => "WAIT-NITS".to_string(),
                waived => format!(
                    "GREEN/{}{}",
                    if verdict.is_daemon_proven() {
                        "daemon-proven"
                    } else {
                        "attested"
                    },
                    if waived == Some(true) {
                        "/nits-waived"
                    } else {
                        ""
                    }
                ),
            },
            crate::worker::OcrVerdictKind::NoGo => "NO-GO".to_string(),
        },
        _ => "STALE".to_string(),
    }
}

/// One held batch filing, one line, in the held-row shape: the
/// `batch:<id>` fingerprint `freshcrab decide` answers, kind,
/// target, tree (first 12 hex), gate verdict, branch
/// subproject, the member set, and whether the exact stamp is
/// already approved or still awaiting review. Store-controlled
/// fields render stripped, like the solo held rows.
fn held_batch_row(batch: &BatchRecord, filing: &PendingFiling) -> String {
    let tree = filing.tree.get(..12).unwrap_or(&filing.tree);
    let state = if batch.testing_approved_stamp.as_deref() == Some(filing.tree.as_str()) {
        "approved"
    } else {
        "awaiting review"
    };
    format!(
        "batch:{} {} {} tree {} gate {} branch {} members [{}] fingerprint batch:{} {}",
        strip_newlines(&batch.id),
        strip_newlines(&filing.kind),
        strip_newlines(&filing.target_project),
        strip_newlines(tree),
        held_batch_gate_verdict(batch, filing),
        strip_newlines(&filing.source_project),
        batch
            .members
            .iter()
            .map(|member| strip_newlines(member))
            .collect::<Vec<_>>()
            .join(","),
        strip_newlines(&batch.id),
        state
    )
}

/// Whether a batch renders under the `--packages` filter: no
/// filter renders every batch; a filter renders a batch with
/// at least one member named, so one member name reaches the
/// whole coordinated release.
fn batch_matches_filter(
    batch: &BatchRecord,
    filter: Option<&std::collections::HashSet<&str>>,
) -> bool {
    filter.is_none_or(|filter| {
        batch
            .members
            .iter()
            .any(|member| filter.contains(member.as_str()))
    })
}

/// The batches section: batched coordinated-release records
/// read from the queue store, one row per batch with the
/// batch record fields — batch id, release
/// key, members, branch subproject, combined stamp, verdict,
/// pending filing, testing hold and SR id. The section renders
/// whenever the store reads, with its count, so an empty store
/// reads as "none" instead of a missing section. A batch held
/// in testing mode is the decide surface's input: the row
/// carries the `batch:<id>` fingerprint `freshcrab decide`
/// answers.
fn batches_section(data: &StatusData, packages: Option<&[String]>) -> String {
    let Some(queue) = data.queue.as_ref() else {
        return data.store_warning("batches");
    };
    let filter = package_filter(packages);
    let batches: Vec<&BatchRecord> = queue
        .batches()
        .iter()
        .filter(|batch| batch_matches_filter(batch, filter.as_ref()))
        .collect();
    if batches.is_empty() {
        return format!(
            "== batches (store-read from {}): none\n",
            strip_newlines(&data.queue_path)
        );
    }
    let mut out = format!(
        "== batches (store-read from {}): {} batch(es)\n",
        strip_newlines(&data.queue_path),
        batches.len()
    );
    for batch in batches {
        out.push_str(&format!("{}\n", batch_row(batch, data)));
    }
    out
}

/// The daily-SR-cap evidence beside a batch: the configured
/// cap, the distinct SRs filed today (the counter the cap
/// gates read, so a filed batch moving it by exactly one is
/// visible), the slots reserved in this store read, and the
/// slots remaining. One computation for the text row and the
/// JSON record, so the two surfaces cannot disagree.
struct BatchCapEvidence {
    cap: Option<u32>,
    filed_today: usize,
    reserved_slots: usize,
    remaining: Option<u32>,
}

fn batch_cap_evidence(data: &StatusData) -> Option<BatchCapEvidence> {
    let queue = data.queue.as_ref()?;
    let cap = data.config.daily_sr_cap;
    Some(BatchCapEvidence {
        cap,
        filed_today: queue.srs_filed_today(),
        reserved_slots: queue.reserved_sr_slots(),
        remaining: queue.cap_remaining(cap),
    })
}

/// The scaled observer reservation evidence beside a batch:
/// every member whose scaled estimate already committed (in
/// charge order), the whole scaled estimate for the standing
/// member set, and the committed amounts split by who stands
/// where. Priced from the config settings through the same
/// estimate math the dispatcher reserves and commits
/// (`ObserverSettings::batch_estimate_portion`), so the
/// amount movement reads from status without the ledger or
/// the raw queue store. `budget_charged` order is charge
/// order — the first charged member committed the base
/// estimate, each later one the increment — so each charged
/// name prices at its own position: a split-out member that
/// charged the base before leaving keeps that charge named
/// and priced as the split-out portion, and the standing
/// members price at the increments they actually committed,
/// never the base re-applied. `committed` is the total
/// actually committed, split-out charge included.
struct BatchReservationEvidence {
    charged_members: Vec<String>,
    split_out_charged_members: Vec<String>,
    scaled: crate::observer::TokenUsage,
    committed: crate::observer::TokenUsage,
    standing_committed: crate::observer::TokenUsage,
    split_out_committed: crate::observer::TokenUsage,
}

fn batch_reservation_evidence(batch: &BatchRecord, data: &StatusData) -> BatchReservationEvidence {
    let settings = &data.config.observer;
    let mut split_out_charged_members = Vec::new();
    let mut standing_committed = crate::observer::TokenUsage::default();
    let mut split_out_committed = crate::observer::TokenUsage::default();
    for (index, member) in batch.budget_charged.iter().enumerate() {
        let portion = settings.batch_estimate_portion(index, 1);
        let target = if batch.members.contains(member) {
            &mut standing_committed
        } else {
            split_out_charged_members.push(member.clone());
            &mut split_out_committed
        };
        target.input = target.input.saturating_add(portion.input);
        target.output = target.output.saturating_add(portion.output);
    }
    BatchReservationEvidence {
        scaled: settings.batch_action_unit_estimate(batch.members.len()),
        committed: settings.batch_estimate_portion(0, batch.budget_charged.len()),
        charged_members: batch.budget_charged.clone(),
        split_out_charged_members,
        standing_committed,
        split_out_committed,
    }
}

/// One batch, one line. Store-controlled fields render
/// stripped, like the held-filings rows: a newline in a member
/// or project name would forge rows in the operator view.
/// Absent legs read as a dash, never as proven: no stamp, no
/// verdict, no pending filing, no spawn and no SR id are
/// exactly the NOT-PROVEN shape the proof record must state.
/// The escalation reason renders on the row, like the
/// escalated section: the status word alone does not say why
/// the batch waits on a human.
fn batch_row(batch: &BatchRecord, data: &StatusData) -> String {
    let dash = |value: &Option<String>| {
        value
            .as_deref()
            .map(strip_newlines)
            .unwrap_or_else(|| "\u{2014}".to_string())
    };
    let stamp = batch
        .batch_stamp
        .as_deref()
        .map(|stamp| strip_newlines(stamp.get(..12).unwrap_or(stamp)))
        .unwrap_or_else(|| "\u{2014}".to_string());
    let verdict = match &batch.ocr_verdict {
        Some(verdict) => format!(
            "{}/{}{}{}",
            match verdict.kind() {
                crate::worker::OcrVerdictKind::Go => "GO",
                crate::worker::OcrVerdictKind::NoGo => "NO-GO",
            },
            strip_newlines(verdict.grader()),
            if verdict.is_daemon_proven() {
                "/daemon-proven"
            } else {
                "/attested"
            },
            // A GO carrying nits names them on the row, waived
            // or not: the plain GO shape reads as clean.
            match batch_nits_waived(batch, verdict.tree()) {
                Some(true) => "/nits-waived",
                Some(false) => "/nits",
                None => "",
            }
        ),
        None => "\u{2014}".to_string(),
    };
    let filing = match &batch.pending_filing {
        Some(filing) => format!(
            "{} {}:{} -> {}",
            strip_newlines(&filing.kind),
            strip_newlines(&filing.source_project),
            filing
                .source_packages
                .iter()
                .map(|package| strip_newlines(package))
                .collect::<Vec<_>>()
                .join(","),
            strip_newlines(&filing.target_project)
        ),
        None => "\u{2014}".to_string(),
    };
    let proven: Vec<String> = batch
        .member_filings
        .iter()
        .map(|filing| strip_newlines(&filing.package))
        .collect();
    let spawn = match &batch.spawn_record {
        Some(spawn) => format!(
            "{}/{}",
            strip_newlines(&spawn.run_id),
            if spawn.finished {
                "finished"
            } else {
                "unfinished"
            }
        ),
        None => "\u{2014}".to_string(),
    };
    let reservation = batch_reservation_evidence(batch, data);
    let cap = match batch_cap_evidence(data) {
        Some(cap) => format!(
            "{}/{}",
            cap.filed_today,
            cap.cap
                .map(|cap| cap.to_string())
                .unwrap_or_else(|| "unlimited".to_string())
        ),
        None => "\u{2014}".to_string(),
    };
    format!(
        "batch {} {} {} {} members [{}] proven [{}] branch {} stamp {} verdict {} filing {} testing {} sr {} fingerprint batch:{} spawn {} charged [{}] cap {} reservation {}/{} tokens{}{}",
        strip_newlines(&batch.id),
        strip_newlines(&batch.status),
        strip_newlines(&batch.release_key()),
        batch.members.len(),
        batch
            .members
            .iter()
            .map(|member| strip_newlines(member))
            .collect::<Vec<_>>()
            .join(","),
        proven.join(","),
        dash(&batch.branch_project),
        stamp,
        verdict,
        filing,
        if batch.testing { "held" } else { "no" },
        dash(&batch.sr_id),
        strip_newlines(&batch.id),
        spawn,
        reservation
            .charged_members
            .iter()
            .map(|member| strip_newlines(member))
            .collect::<Vec<_>>()
            .join(","),
        cap,
        reservation.committed.input,
        reservation.committed.output,
        match &batch.blocking_member {
            Some(member) => format!(" blocked-by {}", strip_newlines(member)),
            None => String::new(),
        },
        escalation_reason_suffix(batch.escalation_reason.as_deref())
    )
}

/// One batch as a `status --json` record: every field,
/// with absent legs `null` — never an attested stand-in
/// for a leg that has not run. The member
/// filing trees let the combined `batch_stamp` recompute from
/// this document alone; `member_sr_ids` carries the SR id
/// mirrored onto every member (done members included, who
/// leave the open list); `spawn_record` names the one worker
/// run; `daily_sr_cap` and `observer_reservation` carry the
/// cap count and the scaled reservation amount movement.
fn batch_json(batch: &BatchRecord, data: &StatusData) -> serde_json::Value {
    let cap = batch_cap_evidence(data);
    let reservation = batch_reservation_evidence(batch, data);
    serde_json::json!({
        "id": batch.id,
        "status": batch.status,
        "devel_project": batch.devel_project,
        "factory_version": batch.factory_version,
        "upstream_version": batch.upstream_version,
        "members": batch.members,
        "proven_members": batch
            .member_filings
            .iter()
            .map(|filing| filing.package.clone())
            .collect::<Vec<_>>(),
        "member_filings": batch.member_filings.iter().map(|filing| {
            serde_json::json!({
                "package": filing.package,
                "filing": {
                    "kind": filing.filing.kind,
                    "source_project": filing.filing.source_project,
                    "source_packages": filing.filing.source_packages,
                    "target_project": filing.filing.target_project,
                    "tree": filing.filing.tree,
                },
            })
        }).collect::<Vec<_>>(),
        "member_sr_ids": batch.members.iter().map(|member| {
            let entry = data.queue.as_ref().and_then(|queue| {
                queue.entries().iter().find(|entry| {
                    &entry.package == member && entry.batch_id.as_deref() == Some(batch.id.as_str())
                })
            });
            serde_json::json!({
                "package": member,
                "sr_id": entry.and_then(|entry| entry.sr_id.clone()),
                "filed_at": entry.and_then(|entry| entry.filed_at.clone()),
                "status": entry.map(|entry| entry.status.clone()),
            })
        }).collect::<Vec<_>>(),
        "member_outcomes": batch.member_outcomes.iter().map(|outcome| {
            serde_json::json!({
                "package": outcome.package,
                "state": outcome.state,
                "step": outcome.step,
                "detail": public_escalation_reason(&outcome.detail),
            })
        }).collect::<Vec<_>>(),
        "branch_project": batch.branch_project,
        "batch_stamp": batch.batch_stamp,
        "verdict": batch.ocr_verdict.as_ref().map(|verdict| {
            serde_json::json!({
                "kind": match verdict.kind() {
                    crate::worker::OcrVerdictKind::Go => "GO",
                    crate::worker::OcrVerdictKind::NoGo => "NO-GO",
                },
                "grader": verdict.grader(),
                "tree": verdict.tree(),
                "daemon_proven": verdict.is_daemon_proven(),
                "findings_count": verdict.findings().len(),
            })
        }),
        "pending_filing": batch.pending_filing.as_ref().map(|filing| {
            serde_json::json!({
                "kind": filing.kind,
                "source_project": filing.source_project,
                "source_packages": filing.source_packages,
                "target_project": filing.target_project,
                "tree": filing.tree,
            })
        }),
        "testing": batch.testing,
        "testing_approved_stamp": batch.testing_approved_stamp,
        "nits_waived_stamp": batch.nits_waived_stamp,
        "sr_id": batch.sr_id,
        "filed_at": batch.filed_at,
        "spawn_record": batch.spawn_record.as_ref().map(|spawn| {
            serde_json::json!({
                "run_id": spawn.run_id,
                "finished": spawn.finished,
                "started_at": spawn.started_at,
                "backend": spawn.backend.as_str(),
            })
        }),
        "attempts": batch.attempts,
        "budget_charged": batch.budget_charged,
        "daily_sr_cap": cap.as_ref().map(|cap| {
            serde_json::json!({
                "cap": cap.cap,
                "filed_today": cap.filed_today,
                "reserved_slots": cap.reserved_slots,
                "remaining": cap.remaining,
            })
        }),
        "observer_reservation": {
            "charged_members": reservation.charged_members,
            "split_out_charged_members": reservation.split_out_charged_members,
            "scaled_input_tokens": reservation.scaled.input,
            "scaled_output_tokens": reservation.scaled.output,
            "committed_input_tokens": reservation.committed.input,
            "committed_output_tokens": reservation.committed.output,
            "standing_committed_input_tokens": reservation.standing_committed.input,
            "standing_committed_output_tokens": reservation.standing_committed.output,
            "split_out_committed_input_tokens": reservation.split_out_committed.input,
            "split_out_committed_output_tokens": reservation.split_out_committed.output,
        },
        "blocking_member": batch.blocking_member,
        "escalation_reason": batch
            .escalation_reason
            .as_deref()
            .map(public_escalation_reason),
        "decision": batch.decision.as_deref().map(public_escalation_reason),
        "decided_by": batch.decided_by,
        "fingerprint": format!("batch:{}", batch.id),
        "updated_at": batch.updated_at,
    })
}

/// The held-forwards section: withheld forwards the submitter
/// held for human review, read from the queue store (never the
/// forges). A held forward is a record whose forward is withheld
/// (`forward_withheld` — held, or refused a hold for a missing
/// fingerprint); a filed forward clears the mark and leaves the
/// section with it. The section renders whenever the store reads, with its
/// count, so an empty store reads as "none held" instead of a
/// missing section. `--packages` scopes the rows to those packages
/// by devel package name (see `held_forward_package`).
fn held_forwards_section(data: &StatusData, packages: Option<&[String]>) -> String {
    let mut out = String::new();
    let Some(queue) = data.queue.as_ref() else {
        return data.store_warning("held forwards");
    };
    let filter = package_filter(packages);
    let held: Vec<&ReviewRecord> = held_forwards(queue.reviews())
        .into_iter()
        .filter(|record| {
            filter.as_ref().is_none_or(|filter| {
                held_forward_package(record).is_some_and(|package| filter.contains(package))
            })
        })
        .collect();
    if held.is_empty() {
        out.push_str(&format!(
            "== held forwards (store-read from {}): none held\n",
            strip_newlines(&data.queue_path)
        ));
        return out;
    }
    out.push_str(&format!(
        "== held forwards (store-read from {}): {} held\n",
        strip_newlines(&data.queue_path),
        held.len()
    ));
    for record in held {
        out.push_str(&format!("{}\n", held_forward_row(record)));
    }
    out
}

/// One held forward, one line: devel package, location
/// (instance + reference — the reference alone does not
/// identify the record across instances), the fingerprint for
/// the testing review (the handle for `freshcrab
/// decide --fingerprint`), and whether the exact forward is
/// approved. Store-controlled fields render stripped, like the
/// held-filings rows: a newline in a project name would forge
/// rows in the operator view. A held forward with no fingerprint
/// carries no snapshot to decide on, so the fingerprint reads as
/// a dash and the state stays awaiting review.
fn held_forward_row(record: &ReviewRecord) -> String {
    let package = held_forward_package(record).unwrap_or("—");
    let fingerprint = record
        .testing_review_fingerprint()
        .map(|fingerprint| strip_newlines(&fingerprint))
        .unwrap_or_else(|| "—".to_string());
    let state = if record.testing_review_approved() {
        "approved"
    } else {
        "awaiting review"
    };
    format!(
        "{} forward {} fingerprint {} {}",
        strip_newlines(package),
        strip_newlines(&record.location()),
        fingerprint,
        state
    )
}

/// The review-action caps section: today's per-kind usage
/// against the day cap, read from the queue store's
/// `action_history` plus the config caps — store-read, like the
/// held-filings section, and labelled so. The counts are the
/// same ones the budget enforces (`today_action_usage`), so the
/// view and the cap can never disagree about "today". The run
/// cap does not appear here: it bounds one run, not the day.
/// A kind at its cap reads "(cap reached)". The section is not
/// scoped by `--packages`: the caps are one global budget per
/// run, not per package.
///
/// A store that cannot be read warns in the view (and on
/// stderr) and the section renders nothing further, like the
/// held-filings section. A config that cannot be read warns
/// and the default caps show, so a broken config never blocks
/// the read-only view — but the caps shown are then the
/// defaults, never the instance's tuned values, and the warning
/// says so.
fn review_action_caps_section(data: &StatusData) -> String {
    let mut out = String::new();
    let Some(queue) = data.queue.as_ref() else {
        return data.store_warning("review action caps");
    };
    // A config that cannot be read falls back to the defaults (see
    // `StatusData`): the caps shown are then the defaults, never
    // the instance's tuned values, and the warning says so. No
    // stderr line here: status runs before the config load, so a
    // missing config must not surface as a config-read error on
    // stderr (see `status_ignores_missing_config`) — the warning
    // in the view itself is the disclosure.
    let config = &data.config;
    let config_warning = data.config_warning();
    let caps = action_cap_rows(&today_action_usage(queue.reviews()), config);
    let mut kinds = String::new();
    for row in &caps.rows {
        if !kinds.is_empty() {
            kinds.push_str(", ");
        }
        kinds.push_str(&format!(
            "{} {}/{}",
            row.kind,
            row.used,
            format_cap(row.day_cap)
        ));
        if row.cap_reached {
            kinds.push_str(" (cap reached)");
        }
    }
    let total = format!("total {}/{}", caps.total_used, format_cap(caps.total_cap));
    let total = if caps.total_reached {
        format!("{total} (cap reached)")
    } else {
        total
    };
    out.push_str(&format!(
        "== review action caps today (store-read from {}): {kinds}, {total}\n",
        strip_newlines(&data.queue_path)
    ));
    if let Some(warning) = config_warning {
        out.push_str(&format!("warning: {warning}\n"));
    }
    out
}

/// Format micro-dollars as dollars with two decimals: the money
/// figures the budget section prints. Sub-cent fractions
/// truncate: the ledger holds whole micros, and the display
/// resolution is cents.
pub fn format_micros(micros: u64) -> String {
    format!(
        "${}.{:02}",
        micros / 1_000_000,
        (micros % 1_000_000) / 10_000
    )
}

/// Render the budget section from a snapshot: the money control
/// for the snapshot's month — month spend against the month caps,
/// today against the day's allowances, the pacing inputs
/// (remaining month budget over the days remaining), and the live
/// reservations the observer holds. Caps and allowances read
/// `unlimited` when unset; live reservations read `none` when the
/// observer holds none; the pacing line reads only when a cap is
/// set — with no cap there is nothing to pace. Pure rendering, so
/// tests pin the displayed values against a constructed snapshot
/// without a ledger on disk.
fn render_budget_section(snapshot: &BudgetSnapshot, ledger_path: &str) -> String {
    let mut out = String::new();
    let (spent_tokens, spent_micros) = snapshot.spent_month;
    let (token_cap, money_cap) = snapshot.month_caps;
    let cap_tokens = format_cap_with(token_cap, |cap| cap.to_string());
    let cap_money = format_cap_with(money_cap, format_micros);
    out.push_str(&format!(
        "== budget (ledger-read from {}): {}\n",
        strip_newlines(ledger_path),
        strip_newlines(&snapshot.month)
    ));
    out.push_str(&format!(
        "month {spent_tokens}/{cap_tokens} tokens, {}/{cap_money}\n",
        format_micros(spent_micros)
    ));
    let (today_tokens, today_micros) = snapshot.spent_today;
    let (allowance_tokens, allowance_micros) = snapshot.daily_allowances;
    let allowance_tokens = format_cap_with(allowance_tokens, |allowance| allowance.to_string());
    let allowance_money = format_cap_with(allowance_micros, format_micros);
    out.push_str(&format!(
        "today {today_tokens}/{allowance_tokens} tokens, {}/{allowance_money}\n",
        format_micros(today_micros)
    ));
    let (pacing_tokens, pacing_micros, days_remaining) = snapshot.pacing;
    if pacing_tokens.is_some() || pacing_micros.is_some() {
        let pacing_tokens = format_cap_with(pacing_tokens, |remaining| remaining.to_string());
        let pacing_money = format_cap_with(pacing_micros, format_micros);
        let days = if days_remaining == 1 {
            "1 day".to_string()
        } else {
            format!("{days_remaining} days")
        };
        out.push_str(&format!(
            "pacing {pacing_tokens} tokens ({pacing_money}) over {days} remaining\n"
        ));
    }
    let (reserved_tokens, reserved_micros) = snapshot.reserved;
    if reserved_tokens == 0 && reserved_micros == 0 {
        out.push_str("live reservations: none\n");
    } else {
        out.push_str(&format!(
            "live reservations: {reserved_tokens} tokens ({})\n",
            format_micros(reserved_micros)
        ));
    }
    // The metered-use breakdown by package and phase:
    // today's rows under today's total, the month's under the
    // month's, fresh and cached tokens apart — the rendered
    // breakdown covers the same scopes as the totals above it,
    // like the `--json` document already does. Metered use, not
    // ledger spend — see `TokenAttribution`.
    if !snapshot.attribution_today.is_empty() {
        out.push_str("by package and phase today (metered use):\n");
        for row in &snapshot.attribution_today {
            out.push_str(&attribution_row_line(row));
        }
    }
    if !snapshot.attribution_month.is_empty() {
        out.push_str("by package and phase (metered use):\n");
        for row in &snapshot.attribution_month {
            out.push_str(&attribution_row_line(row));
        }
    }
    out
}

/// One attribution row as a budget-section line: the package,
/// step, model/backend, fresh and cached tokens, priced cost.
fn attribution_row_line(row: &TokenAttribution) -> String {
    format!(
        "  {} {} {}/{}: {} fresh + {} cached tokens ({})\n",
        strip_newlines(&row.package),
        strip_newlines(&row.step),
        strip_newlines(&row.model),
        strip_newlines(&row.backend),
        u128::from(row.input) + u128::from(row.output),
        u128::from(row.cache_read) + u128::from(row.cache_write),
        match row.overflow_status() {
            Some(false) => format_micros(row.cost_micros),
            Some(true) if row.overflow_unknown =>
                "overflow; values clamped; legacy data; accuracy unknown".into(),
            Some(true) => "overflow; values clamped".into(),
            None => "legacy data; accuracy unknown".into(),
        }
    )
}

/// The budget section: the money control in the status view, read
/// from the budget ledger (never the forges). The section renders
/// whenever the ledger reads, with the current month, so an empty
/// ledger reads as zero spend instead of a missing section. A
/// ledger that cannot be read warns in the view (and on stderr)
/// and the live view still renders, like the held-filings section
/// — a missing ledger is never silently treated as zero spend. A
/// config that cannot be read warns and the default (unlimited)
/// budget shows, so a broken config never blocks the read-only
/// view — but the caps shown are then the defaults, never the
/// lab's tuned values, and the warning says so; the section header
/// names the default ledger path the numbers come from (the review
/// action caps section above carries the same config warning for
/// the caps). The section is not scoped by `--packages`: the
/// budget is one global control, not per package. The read never
/// writes: a stale-month rollover stays in memory, so a status
/// run never persists a ledger change.
fn budget_section(data: &StatusData) -> String {
    let mut out = String::new();
    // The ledger path the section reads comes from the loaded
    // config, or from the defaults when the config cannot be read
    // — the section header names it either way, so the operator
    // sees which file the default budget comes from.
    let ledger_path = &data.ledger_path;
    let config_warning = data.config_warning();
    let Some(observer) = data.observer.as_ref() else {
        out.push_str(&format!(
            "warning: budget unreadable: {} (ledger-read from {})\n",
            strip_newlines(data.observer_error.as_deref().unwrap_or("unknown")),
            strip_newlines(&ledger_path.display().to_string())
        ));
        // The config warning rides along too: the caps the
        // section would have shown come from the defaults, and
        // the ledger warning alone would hide that.
        if let Some(warning) = &config_warning {
            out.push_str(&format!("warning: {warning}\n"));
        }
        return out;
    };
    out.push_str(&render_budget_section(
        &observer.snapshot(),
        &ledger_path.display().to_string(),
    ));
    if let Some(warning) = &config_warning {
        out.push_str(&format!("warning: {warning}\n"));
    }
    out
}

/// The Jira source section: the Jira source health and the
/// configured projects, from the loaded config and the
/// `JIRA_USER` + `JIRA_TOKEN` credential — a config read, never
/// a poll, so the view stays read-only and a down or
/// unconfigured Jira never fails it. The health read is the
/// source's own (`JiraSource::health_for`), so the view and the
/// poll cannot disagree about what counts as configured. The
/// section renders always, configured or not, like the held
/// filings section: a missing Jira reads as its reason, never
/// as a missing section.
fn jira_source_section(data: &StatusData) -> String {
    render_jira_source_section(&data.config, &jira_credentials())
}

/// The Jira source section, rendered from the config and the
/// credential directly: the pure shape the tests pin, so no
/// test has to set environment variables.
fn render_jira_source_section(config: &Config, credentials: &Option<(String, String)>) -> String {
    let mut out = String::new();
    out.push_str("== jira ==\n");
    // The poll builds the source only for a `forges` entry:
    // selection and credentials retained for re-enabling are
    // not a configured source while the entry is absent.
    let health = if config.has_forge(ForgeKind::Jira) {
        JiraSource::health_for(
            &config.jira_search,
            &config.jira_projects,
            &config.jira_assignees,
            &config.jira_base_url,
            credentials,
        )
    } else {
        SourceHealth::NotConfigured {
            reason: "jira is not listed in forges".to_string(),
        }
    };
    match health {
        // "configured", not "up": the health read is a pure config
        // check that never contacts Jira, so "up" would claim a
        // reachability the view never verifies — a down instance
        // would still read "up".
        SourceHealth::Up => out.push_str("health: configured\n"),
        SourceHealth::Down { reason } => {
            out.push_str(&format!("health: down ({})\n", strip_newlines(&reason)))
        }
        SourceHealth::NotConfigured { reason } => out.push_str(&format!(
            "health: not configured ({})\n",
            strip_newlines(&reason)
        )),
    }
    if config.jira_projects.is_empty() {
        out.push_str("projects: none\n");
    } else {
        out.push_str(&format!(
            "projects: {}\n",
            strip_newlines(&config.jira_projects.join(", "))
        ));
    }
    out
}

/// The Redmine source section: the Redmine source health and
/// the configured assignee user ids, from the loaded config and
/// the `REDMINE_API_KEY` credential — a config read, never a
/// poll, so the view stays read-only and a down or unconfigured
/// Redmine never fails it. The health read is the source's own
/// (`RedmineSource::health_for`), so the view and the poll
/// cannot disagree about what counts as configured. The section
/// renders always, configured or not, like the Jira section: a
/// missing Redmine reads as its reason, never as a missing
/// section.
fn redmine_source_section(data: &StatusData) -> String {
    render_redmine_source_section(&data.config, &redmine_api_key())
}

/// The Redmine source section, rendered from the config and the
/// key directly: the pure shape the tests pin, so no test has
/// to set environment variables.
fn render_redmine_source_section(config: &Config, api_key: &Option<String>) -> String {
    let mut out = String::new();
    out.push_str("== redmine ==\n");
    // As the Jira section: no `forges` entry, no poll, so
    // retained assignees and key read not configured.
    let health = if config.has_forge(ForgeKind::Redmine) {
        RedmineSource::health_for(&config.redmine_assignees, &config.redmine_base_url, api_key)
    } else {
        SourceHealth::NotConfigured {
            reason: "redmine is not listed in forges".to_string(),
        }
    };
    match health {
        // "configured", not "up": the health read is a pure
        // config check that never contacts Redmine, so "up"
        // would claim a reachability the view never verifies.
        SourceHealth::Up => out.push_str("health: configured\n"),
        SourceHealth::Down { reason } => {
            out.push_str(&format!("health: down ({})\n", strip_newlines(&reason)))
        }
        SourceHealth::NotConfigured { reason } => out.push_str(&format!(
            "health: not configured ({})\n",
            strip_newlines(&reason)
        )),
    }
    if config.redmine_assignees.is_empty() {
        out.push_str("assignees: none\n");
    } else {
        let ids: Vec<String> = config
            .redmine_assignees
            .iter()
            .map(|id| id.to_string())
            .collect();
        out.push_str(&format!("assignees: {}\n", ids.join(", ")));
    }
    out
}

/// The releaser section: the configured role mode and
/// what execution does under it, from the loaded config,
/// and the audit trail beside the queue store. Store
/// reads, never a forge read, so the view stays
/// read-only. The section renders always, disabled
/// included, like the source sections: the scaffold state
/// reads as its refusal, never as a missing section, and
/// an unreadable trail reads as unreadable, never as no
/// decisions recorded.
fn releaser_section(data: &StatusData) -> String {
    let mut section = crate::releaser::status_section(data.config.releaser_mode);
    section.push_str(&crate::releaser::audit_status_line(&data.releaser_audit));
    section
}

/// The gate verdict for a held filing, judged from the store
/// alone: the entry's gate stamp names the filing's tree and
/// carries a GREEN build and a PASS review, and the recorded OCR
/// verdict is a clean GO for this tree, or a GO with nits a
/// stamp-bound waiver covers. GREEN/<provenance>
/// means the stored legs and the verdict leg both bind the tree,
/// labelled by who stands behind the evidence (`attested` for
/// executor/grader-reported legs, `proven` only when the daemon
/// verified every leg);
/// WAIT-NITS means a GO with nits no stamp-bound waiver covers
/// (the filing waits for the fix loop or a waiver); a waived GO
/// with nits reads GREEN with the waiver named
/// (`GREEN/<provenance>/nits-waived`, the batch shape), never
/// plain clean; ATTESTED-GO means an attested GO bound to no stamp
/// evidence (live filing escalates it); UNBOUND-GO means a
/// daemon-proven GO whose evidence does not bind this entry's
/// stamp (the filing drops to be rebuilt graded); NO-GO means
/// a recorded NO-GO (the submitter refuses it); STALE means a
/// stamp exists but does not prove this filing's tree (moved
/// tree, a missing build/review leg, no verdict recorded, or
/// a verdict for another tree); "no stamp"
/// means the entry carries no gate stamp at all. The stored legs
/// and the verdict classification are shared with the submitter
/// (`QueueEntry::stored_stamp_proves_tree`,
/// `QueueEntry::ocr_verdict_proof`): the live branch re-hash is
/// the submitter's leg, not checked here — this section is
/// store-read, and a GREEN here is the stored verdict.
fn held_gate_verdict(entry: &QueueEntry, filing: &PendingFiling) -> String {
    if entry.gate_stamp.is_none() {
        return "no stamp".to_string();
    }
    if !entry.stored_stamp_proves_tree(filing) {
        return "STALE".to_string();
    }
    match entry.ocr_verdict_proof(filing) {
        // GREEN carries its provenance: attested evidence never
        // reads as proven on the operator surface.
        VerdictProof::CleanGo => format!("GREEN/{}", entry.evidence_provenance().label()),
        VerdictProof::GoWithNits if entry.ocr_nits_waived(filing) => {
            format!("GREEN/{}/nits-waived", entry.evidence_provenance().label())
        }
        VerdictProof::GoWithNits => "WAIT-NITS".to_string(),
        VerdictProof::AttestedGo { .. } => "ATTESTED-GO".to_string(),
        VerdictProof::UnboundDaemonGo { .. } => "UNBOUND-GO".to_string(),
        VerdictProof::NoGo => "NO-GO".to_string(),
        VerdictProof::NoVerdict | VerdictProof::WrongTree | VerdictProof::UnknownProvenance => {
            "STALE".to_string()
        }
    }
}

/// One held filing, one line: package, kind, target, tree (first
/// 12 hex), gate verdict, branch project, the fingerprint for the
/// testing review (`testing-review:<full tree>`, the handle for
/// `freshcrab decide --fingerprint`), and the filing description's
/// first line. Store-controlled fields render stripped, like the
/// forge-controlled live rows: a newline in a description or
/// project name would forge rows in the operator view.
fn held_row(entry: &QueueEntry, filing: &PendingFiling) -> String {
    let tree = filing.tree.get(..12).unwrap_or(&filing.tree);
    // The branch project names the branch; a filing recorded
    // without one falls back to the fork head label. A filing
    // with neither renders the
    // branch as unknown, never as an empty field.
    let branch = if filing.source_project.is_empty() {
        filing.gitea_head.as_deref().unwrap_or("—")
    } else {
        filing.source_project.as_str()
    };
    let description = filing
        .description
        .lines()
        .next()
        .map(strip_newlines)
        .unwrap_or_default();
    let description = if description.is_empty() {
        String::new()
    } else {
        format!(" — {description}")
    };
    // Each trailing part carries its own leading space when present,
    // so the row reads clean with or without a fingerprint.
    let fingerprint = entry
        .testing_review_fingerprint()
        .map(|fingerprint| format!(" fingerprint {}", strip_newlines(&fingerprint)))
        .unwrap_or_default();
    format!(
        "{} {} {} tree {} gate {} branch {}{}{}",
        strip_newlines(&entry.package),
        strip_newlines(&filing.kind),
        strip_newlines(&filing.target_project),
        strip_newlines(tree),
        held_gate_verdict(entry, filing),
        strip_newlines(branch),
        fingerprint,
        description
    )
}

/// The escalated section: entries the daemon parked for human
/// triage, read from the queue store (never the forges), plus the
/// escalated review records. Each entry row is the package and
/// the escalation reason, one line: a content-silence escalation
/// carries the frozen step and refs in its reason, so the frozen
/// step shows here. The section renders whenever the store reads,
/// with its count, so an empty store reads as "none escalated"
/// instead of a missing section. `--packages` scopes the entry
/// rows to those packages, like the live rows; review records
/// carry no package, so they render unfiltered. The row cap does
/// not apply here — escalated entries are the triage surface, and
/// they accumulate until a human clears them. A store that cannot
/// be read warns in the view (and on stderr) and the live view
/// still renders, like the held-filings section.
/// The unknown items needing human review: the durable list's
/// entries, as a human-review summary — the queue parsed, and
/// these could not be classified, each with its id, target and
/// reason, so a human can triage them. Listed items are never
/// acted upon and never fail the gate on their own; the section
/// keeps them visible instead of silently dropping them. An empty
/// list renders its none line like the other sections; an
/// unreadable store warns like them too.
fn unknown_items_section(data: &StatusData) -> String {
    let mut out = String::new();
    let Some(queue) = data.queue.as_ref() else {
        return data.store_warning("unknown items needing human review");
    };
    let items = queue.unknown_items();
    if items.is_empty() {
        out.push_str(&format!(
            "== unknown items needing human review (store-read from {}): none need human review\n",
            strip_newlines(&data.queue_path)
        ));
        return out;
    }
    out.push_str(&format!(
        "== unknown items needing human review (store-read from {}): {} need human review\n",
        strip_newlines(&data.queue_path),
        items.len()
    ));
    out.push_str(&format!(
        "we parsed your queue and these {} need human review because they could not be classified:\n",
        items.len()
    ));
    for item in items {
        out.push_str(&format!("{}\n", unknown_item_row(item)));
    }
    out
}

/// One listed unknown item as a human-review row: the list key,
/// the target it was listed for, and the reason it could not be
/// classified — everything a human needs to triage it without
/// re-reading the forge.
fn unknown_item_row(item: &UnknownItemRecord) -> String {
    format!(
        "{} ({}): {}",
        strip_newlines(&item.key),
        strip_newlines(&item.target),
        strip_newlines(public_escalation_reason(&item.reason))
    )
}

fn escalated_section(data: &StatusData, packages: Option<&[String]>) -> String {
    let mut out = String::new();
    let Some(queue) = data.queue.as_ref() else {
        return data.store_warning("escalated entries");
    };
    let filter = package_filter(packages);
    let escalated: Vec<&QueueEntry> = escalated_entries(queue.entries())
        .into_iter()
        .filter(|entry| {
            filter
                .as_ref()
                .is_none_or(|filter| filter.contains(entry.package.as_str()))
        })
        .collect();
    // Review records escalate in place too (see
    // `ReviewQueue::escalate_content_silence_records`): the
    // section lists them alongside the entries, so a parked
    // review record has the same status surface as a parked
    // entry. Records carry no package, so the package filter
    // narrows entries only.
    let escalated_records: Vec<&ReviewRecord> = escalated_records(queue.reviews());
    // A batch escalation stands on the batch record alone
    // (member state untouched): without the batch rows the
    // section reads "none escalated" over a batch waiting on
    // a human. The packages filter reaches a batch through
    // any member, like the batches section.
    let escalated_batches: Vec<&BatchRecord> = escalated_batches(queue.batches())
        .into_iter()
        .filter(|batch| batch_matches_filter(batch, filter.as_ref()))
        .collect();
    if escalated.is_empty() && escalated_records.is_empty() && escalated_batches.is_empty() {
        out.push_str(&format!(
            "== escalated (store-read from {}): none escalated\n",
            strip_newlines(&data.queue_path)
        ));
        return out;
    }
    out.push_str(&format!(
        "== escalated (store-read from {}): {} escalated\n",
        strip_newlines(&data.queue_path),
        escalated.len() + escalated_records.len() + escalated_batches.len()
    ));
    for entry in escalated {
        out.push_str(&format!("{}\n", escalated_row(entry)));
    }
    for record in escalated_records {
        out.push_str(&format!("{}\n", escalated_record_row(record)));
    }
    for batch in escalated_batches {
        out.push_str(&format!("{}\n", escalated_batch_row(batch)));
    }
    out
}

/// One escalated batch, one line: the `batch:<id>`
/// fingerprint and the escalation reason (which names the
/// release, the member count and the blocking member).
/// Store-controlled fields render stripped, like the entry
/// rows. A batch without a reason renders `batch:<id>
/// escalated`, defensive like the entry rows.
fn escalated_batch_row(batch: &BatchRecord) -> String {
    let reason = escalation_reason_suffix(batch.escalation_reason.as_deref());
    format!("batch:{} escalated{}", strip_newlines(&batch.id), reason)
}

/// The escalation reason as a row suffix: ` — <reason>` when the
/// row carries one, empty otherwise.
fn escalation_reason_suffix(reason: Option<&str>) -> String {
    let reason = reason
        .map(public_escalation_reason)
        .map(strip_newlines)
        .unwrap_or_default();
    if reason.is_empty() {
        String::new()
    } else {
        format!(" — {reason}")
    }
}

/// One escalated entry, one line: package and the escalation
/// reason. Store-controlled fields render stripped, like the
/// held-filings rows: a newline in a reason would forge rows in
/// the operator view. An entry without a reason renders
/// `<package> escalated` (a store file from before
/// escalation_reason existed carries none, so this is defensive).
fn escalated_row(entry: &QueueEntry) -> String {
    let reason = escalation_reason_suffix(entry.escalation_reason.as_deref());
    format!("{} escalated{}", strip_newlines(&entry.package), reason)
}

/// One escalated review record, one line: instance and
/// reference and the escalation reason. Store-controlled
/// fields render stripped, like the entry rows: a newline in
/// a reason would forge rows in the operator view. A record
/// without a reason renders `<instance> <reference> escalated`
/// (a store file from before escalation_reason existed carries
/// none, so this is defensive).
fn escalated_record_row(record: &ReviewRecord) -> String {
    let reason = escalation_reason_suffix(record.escalation_reason.as_deref());
    format!(
        "{} {} escalated{}",
        strip_newlines(&record.instance),
        strip_newlines(&record.reference),
        reason
    )
}

/// The lock's progress signal as one line: the step reached
/// and the artifact refs produced. A lock that reached no step
/// yet reads "no step yet"; a lock with no refs reads "no refs
/// yet". Store-controlled fields render stripped, like the row
/// fields: a newline in a step or a ref would forge rows in the
/// operator view. The gate-stamp tree truncates to its first 12
/// hex, like the held-filings rows.
fn lock_progress_text(lock: &ItemLock) -> String {
    let step = match &lock.step {
        Some(step) => format!("step {}", strip_newlines(step)),
        None => "no step yet".to_string(),
    };
    let mut refs = Vec::new();
    if let Some(branch) = &lock.progress.branch_project {
        refs.push(format!("branch {}", strip_newlines(branch)));
    }
    if let Some(tree) = &lock.progress.gate_stamp_tree {
        let tree = tree.get(..12).unwrap_or(tree);
        refs.push(format!("tree {}", strip_newlines(tree)));
    }
    if lock.progress.pending_filing {
        refs.push("filing pending".to_string());
    }
    let refs = if refs.is_empty() {
        "no refs yet".to_string()
    } else {
        refs.join(", ")
    };
    format!("{step}, {refs}")
}

/// A lock age as `45m` / `3h` / `2d`, the dashboard's
/// duration shape.
fn lock_age_text(secs: u64) -> String {
    if secs >= 86_400 {
        format!("{}d", secs / 86_400)
    } else if secs >= 3_600 {
        format!("{}h", secs / 3_600)
    } else if secs >= 60 {
        format!("{}m", secs / 60)
    } else {
        format!("{secs}s")
    }
}

/// The stale/reclaimable label for a lock, with ages: a
/// reclaimable lock (held past the reclaim bound with no
/// progress) names both ages, a merely stale one (no progress
/// past the worker limit) names the progress age, and a live
/// lock carries no label. Shared by the status view and the
/// dashboard so the two surfaces cannot drift.
pub fn lock_staleness_label(lock: &ItemLock, now: u64) -> Option<String> {
    let progress_age = now.saturating_sub(lock.last_progress_at.parse::<u64>().unwrap_or(0));
    if lock.reclaimable(now) {
        let held_age = now.saturating_sub(lock.locked_at.parse::<u64>().unwrap_or(0));
        Some(format!(
            "reclaimable lock (held {}, no progress for {})",
            lock_age_text(held_age),
            lock_age_text(progress_age)
        ))
    } else if lock.is_stale(now) {
        Some(format!(
            "stale lock (no progress for {})",
            lock_age_text(progress_age)
        ))
    } else {
        None
    }
}

/// The staleness label as a row suffix: ` — <label>` when the
/// lock is stale or reclaimable, empty while it is live.
fn lock_staleness_suffix(lock: &ItemLock, now: u64) -> String {
    match lock_staleness_label(lock, now) {
        Some(label) => format!(" \u{2014} {label}"),
        None => String::new(),
    }
}

/// One in-progress updater entry, one line: the package, the lock
/// holder, and the lock's step and refs.
fn in_progress_entry_row(entry: &QueueEntry, lock: &ItemLock, now: u64) -> String {
    format!(
        "{} in progress \u{2014} held by {} \u{2014} {}{}",
        strip_newlines(&entry.package),
        strip_newlines(&lock.locked_by),
        lock_progress_text(lock),
        lock_staleness_suffix(lock, now)
    )
}

/// One in-progress review record, one line: the record's
/// location, the lock holder, and the lock's step and refs.
fn in_progress_record_row(record: &ReviewRecord, lock: &ItemLock, now: u64) -> String {
    format!(
        "{} in progress \u{2014} held by {} \u{2014} {}{}",
        strip_newlines(&record.location()),
        strip_newlines(&lock.locked_by),
        lock_progress_text(lock),
        lock_staleness_suffix(lock, now)
    )
}

/// One in-progress batch, one line: the `batch:<id>`
/// fingerprint, the lock holder and the lock's step and refs
/// while the batch lock stands; a spawn-only batch (lock
/// released, worker possibly still running) names the
/// unfinished spawn run instead.
fn in_progress_batch_row(batch: &BatchRecord, now: u64) -> String {
    match &batch.lock {
        Some(lock) => format!(
            "batch:{} in progress \u{2014} held by {} \u{2014} {}{}",
            strip_newlines(&batch.id),
            strip_newlines(&lock.locked_by),
            lock_progress_text(lock),
            lock_staleness_suffix(lock, now)
        ),
        None => {
            let spawn = batch
                .spawn_record
                .as_ref()
                .expect("in-progress batch without a lock carries a spawn");
            format!(
                "batch:{} in progress \u{2014} spawn run {} unfinished \u{2014} started {}",
                strip_newlines(&batch.id),
                strip_newlines(&spawn.run_id),
                strip_newlines(&format_cycle_time(&spawn.started_at))
            )
        }
    }
}

/// The in-progress section: items holding a live assignment lock
/// and dispatch-intent orphans (a worker may run beside them),
/// read from the queue store (never the forges). Each row is the
/// item, the lock holder, and the lock's step and refs — the
/// progress signal the holder reported — so a human sees what a
/// running worker reached and what it produced, instead of the
/// lock staying invisible until it goes stale. Updater entries
/// scope by `--packages`; review records carry no package, so
/// they always show (like the caps section, which is also
/// unscoped). The section renders whenever the store reads, with
/// its count, so an empty store reads as "none in progress"
/// instead of a missing section. A store that cannot be read
/// warns in the view (and on stderr) and the live view still
/// renders, like the held-filings section.
fn in_progress_section(data: &StatusData, packages: Option<&[String]>) -> String {
    let mut out = String::new();
    let Some(queue) = data.queue.as_ref() else {
        return data.store_warning("in progress");
    };
    let filter = package_filter(packages);
    let now = crate::queue::now_unix();
    let mut rows: Vec<String> = Vec::new();
    for (entry, lock) in in_progress_entries(queue.entries()) {
        if filter
            .as_ref()
            .is_none_or(|filter| filter.contains(entry.package.as_str()))
        {
            rows.push(in_progress_entry_row(entry, lock, now));
        }
    }
    for (record, lock) in in_progress_records(queue.reviews()) {
        rows.push(in_progress_record_row(record, lock, now));
    }
    // A batch run holds its lock (and spawn mirror) on the
    // batch record with member locks empty: without the batch
    // rows the section reads "none in progress" mid-batch,
    // contradicting the in-flight gate. The packages filter
    // reaches a batch through any member, like the batches
    // section.
    for batch in in_progress_batches(queue.batches()) {
        if batch_matches_filter(batch, filter.as_ref()) {
            rows.push(in_progress_batch_row(batch, now));
        }
    }
    // An unfinished spawn beside no lock is a worker possibly
    // still running (the in-flight gate counts it): the
    // section lists it too, or it reads idle over live work.
    // A locked entry already rendered its assignment row
    // above; one assignment is one row.
    for entry in queue.entries() {
        if entry.lock.is_none()
            && let Some(spawn) = entry.unfinished_spawn()
            && filter
                .as_ref()
                .is_none_or(|filter| filter.contains(entry.package.as_str()))
        {
            rows.push(format!(
                "{} in progress \u{2014} spawn run {} unfinished \u{2014} started {}",
                strip_newlines(&entry.package),
                strip_newlines(&spawn.run_id),
                strip_newlines(&format_cycle_time(&spawn.started_at))
            ));
        }
    }
    for (entry, intent) in dispatch_orphan_entries(queue.entries()) {
        if filter
            .as_ref()
            .is_none_or(|filter| filter.contains(entry.package.as_str()))
        {
            rows.push(format!(
                "{} dispatch-intent orphan \u{2014} run {} \u{2014} backend {} \u{2014} recorded {}",
                strip_newlines(&entry.package),
                strip_newlines(&intent.run_id),
                intent.backend.as_str().unwrap_or("none"),
                strip_newlines(&format_cycle_time(&intent.recorded_at))
            ));
        }
    }
    if rows.is_empty() {
        out.push_str(&format!(
            "== in progress (store-read from {}): none in progress\n",
            strip_newlines(&data.queue_path)
        ));
        return out;
    }
    out.push_str(&format!(
        "== in progress (store-read from {}): {} in progress\n",
        strip_newlines(&data.queue_path),
        rows.len()
    ));
    for row in rows {
        out.push_str(&format!("{row}\n"));
    }
    out
}

/// One parked review record, one line: the record's location and
/// its reconciliation state. A reconcile candidate names its
/// intent; any other parked record names its escalation reason
/// (or that none was recorded), so the human sees why it stays
/// parked instead of a bare ref. Store-controlled fields render
/// stripped, like the held-filings rows: a newline in a reason
/// would forge rows in the operator view.
fn parked_row(record: &ReviewRecord) -> String {
    let location = strip_newlines(&record.location());
    match parked_follow_up_intent(record) {
        Some(intent) => format!(
            "{location} parked \u{2014} intent {} (reconcile candidate)",
            strip_newlines(public_escalation_reason(&intent))
        ),
        None => {
            let reason = record
                .escalation_reason
                .as_deref()
                .map(public_escalation_reason)
                .map(strip_newlines)
                .unwrap_or_default();
            let reason = if reason.is_empty() {
                "no reason recorded".to_string()
            } else {
                reason
            };
            format!("{location} parked \u{2014} no follow-up intent: {reason}")
        }
    }
}

/// The parked section: review records the daemon parked for
/// human triage, read from the queue store (never the forges).
/// Each row is the record and its reconciliation state: a record
/// carrying a follow-up intent the reconcile pass can name reads
/// as a reconcile candidate with the intent, so the human sees
/// what the pass will re-read the server for; any other parked
/// record reads with its escalation reason. The reconcile pass
/// itself reports per cycle; this section is the durable state it
/// works from. The section renders whenever the store reads, with
/// its count, so an empty store reads as "none parked" instead of
/// a missing section. `--packages` does not scope it: review
/// records carry no package (like the caps section, which is
/// also unscoped). A store that cannot be read warns in the view
/// (and on stderr) and the live view still renders, like the
/// held-filings section.
fn parked_section(data: &StatusData) -> String {
    let mut out = String::new();
    let Some(queue) = data.queue.as_ref() else {
        return data.store_warning("parked");
    };
    let parked: Vec<&ReviewRecord> = parked_records(queue.reviews());
    if parked.is_empty() {
        out.push_str(&format!(
            "== parked (store-read from {}): none parked\n",
            strip_newlines(&data.queue_path)
        ));
        return out;
    }
    out.push_str(&format!(
        "== parked (store-read from {}): {} parked\n",
        strip_newlines(&data.queue_path),
        parked.len()
    ));
    for record in parked {
        out.push_str(&format!("{}\n", parked_row(record)));
    }
    out
}

/// The credential source a stored credential reference names:
/// the source component of "<forge>:<instance>:<source>" — the
/// environment variable name, never the value. A malformed or
/// empty reference names nothing. Parsed through the shared
/// `CredentialRef` codec, so a `:` in the instance cannot shift
/// the source.
fn credential_ref_source(credential_ref: &str) -> Option<(String, String)> {
    CredentialRef::parse(credential_ref).map(|parsed| (parsed.forge, parsed.source))
}

/// The distinct credential sources a set of records names, as
/// `backend source` pairs sorted by backend then source, so the
/// same records always render the same line. A record with no
/// source (empty or malformed reference) names nothing.
pub fn credential_sources(records: &[&ReviewRecord]) -> Vec<String> {
    let mut sources: Vec<(String, String)> = records
        .iter()
        .filter_map(|record| credential_ref_source(&record.credential_ref))
        .collect();
    sources.sort();
    sources.dedup();
    sources
        .into_iter()
        .map(|(forge, source)| format!("{forge} {source}"))
        .collect()
}

/// The instance names the current scan covers: the geectl aliases
/// the scan enumerates — scannable and unscannable both, since an
/// unscannable instance is still configured, only unreadable —
/// plus the instance labels the config's `forges:` list names,
/// through the one mapping (`forge_instance_labels`) the daemon's
/// `poll_and_ingest` builds its `label_to_alias` from (a GitHub
/// record is keyed by its host, not by a geectl alias). A record
/// whose instance is absent from this set is orphaned: its
/// instance left the configuration. The scan alone would orphan
/// every GitHub, GitLab, and bug record, whose instances are
/// hosts, never geectl aliases.
pub fn present_instance_names(
    scan: &InstanceScan,
    config: &Config,
) -> std::collections::HashSet<String> {
    let mut present: std::collections::HashSet<String> = scan
        .instances
        .iter()
        .map(|instance| instance.alias.clone())
        .collect();
    for (alias, _) in &scan.unscannable {
        present.insert(alias.clone());
    }
    present.extend(crate::sources::registry::forge_instance_labels(config));
    present
}

fn orphaned_row(record: &ReviewRecord) -> String {
    format!(
        "{} orphaned \u{2014} instance {} not in the current scan",
        strip_newlines(&record.location()),
        strip_newlines(&record.instance)
    )
}

/// One missing instance's orphan line: its orphan count and the
/// credential source its records name, so the operator reads how
/// much is stranded on the instance and which variable supplied
/// its credentials, before the record rows underneath.
fn orphaned_instance_row(instance: &str, records: &[&ReviewRecord]) -> String {
    let sources = credential_sources(records);
    let sources = if sources.is_empty() {
        "unknown".to_string()
    } else {
        sources.join(", ")
    };
    format!(
        "orphaned instance {}: {} record(s), credential source: {}",
        strip_newlines(instance),
        records.len(),
        strip_newlines(&sources)
    )
}

/// The orphaned section: review records whose instance left the
/// config, read from the queue store (never the forges). A record
/// whose instance is absent from the current scan — neither
/// scannable nor unscannable, nor a GitHub/GitLab host or the
/// Bugzilla host the config still names — is orphaned: it stays
/// stored with its last-known state, it is never re-checked, and
/// it never terminalizes by absence, so the view lists it under
/// the missing instance until the instance returns or the
/// operator clears it. Terminal records are not orphaned: they
/// are decided, and the section is the watch over records still
/// waiting on an instance. The section renders whenever the store
/// reads, with its count, so an empty store reads as "none
/// orphaned" instead of a missing section. `--packages` does not
/// scope it: review records carry no package (like the parked
/// section, which is also unscoped). A store that cannot be read
/// warns in the view (and on stderr) and the live view still
/// renders, like the parked section. A config that cannot be read
/// warns and renders no section: without the configured hosts the
/// orphan call cannot be made — a GitHub record would read as
/// orphaned on the defaults' empty forges — so a wrong section
/// is worse than none.
fn orphaned_section(scan: &InstanceScan, data: &StatusData) -> String {
    let mut out = String::new();
    let Some(queue) = data.queue.as_ref() else {
        return data.store_warning("orphaned");
    };
    if let Some(e) = data.config_error.as_ref() {
        // No stderr line: like the caps section, a missing
        // config must not surface as a config-read error on
        // stderr — the warning in the view is the disclosure.
        out.push_str(&format!(
            "warning: orphaned unreadable: config unreadable: {} (showing no orphan section)\n",
            strip_newlines(e)
        ));
        return out;
    }
    let config = &data.config;
    let present = present_instance_names(scan, config);
    // Grouped by missing instance, aliases sorted: the operator
    // reads which instance is gone first, then what it held.
    let orphaned = orphaned_records(queue.reviews(), &present);
    let total: usize = orphaned.values().map(Vec::len).sum();
    if total == 0 {
        out.push_str(&format!(
            "== orphaned (store-read from {}): none orphaned\n",
            strip_newlines(&data.queue_path)
        ));
        return out;
    }
    out.push_str(&format!(
        "== orphaned (store-read from {}): {} orphaned on {} missing instance(s)\n",
        strip_newlines(&data.queue_path),
        total,
        orphaned.len()
    ));
    for (instance, records) in &orphaned {
        out.push_str(&format!("{}\n", orphaned_instance_row(instance, records)));
        for record in records {
            out.push_str(&format!("{}\n", orphaned_row(record)));
        }
    }
    out
}

/// Render a stored epoch-seconds timestamp the way the status
/// view prints it: RFC 3339 in UTC, or the raw value when it does
/// not parse (a store written by hand, or a clock that went
/// backwards).
pub fn format_cycle_time(at: &str) -> String {
    let Ok(secs) = at.parse::<i64>() else {
        return at.to_string();
    };
    let Ok(dt) = time::OffsetDateTime::from_unix_timestamp(secs) else {
        return at.to_string();
    };
    dt.format(&time::format_description::well_known::Rfc3339)
        .unwrap_or_else(|_| at.to_string())
}

/// The last-cycle dispatch section: the per-forge dispatched/
/// skipped counts the last pipeline pass recorded, read from the
/// queue store (never the forges). The counts
/// are the same events the cycle log's `pipeline by forge` line
/// printed, so the operator reads the assignment where they
/// already read cycle output — and in the status view, which is
/// the durable read of the last cycle. The section renders
/// whenever the store reads, with the time of the last pass that
/// changed the counts, so a store with no recorded pass reads as
/// "none recorded" instead of a missing section. A store that cannot be read warns in the
/// view (and on stderr) and the live view still renders, like
/// the held-filings section.
fn last_cycle_dispatch_section(data: &StatusData) -> String {
    let mut out = String::new();
    let Some(queue) = data.queue.as_ref() else {
        return data.store_warning("last cycle dispatch");
    };
    let Some(record) = queue.last_cycle_dispatch() else {
        out.push_str(&format!(
            "== last cycle dispatch (store-read from {}): none recorded\n",
            strip_newlines(&data.queue_path)
        ));
        return out;
    };
    let at = format_cycle_time(&record.at);
    // The stored time is the last pass that changed the
    // counts (`record_last_cycle_dispatch` keeps it while
    // identical passes repeat), so the header says so: a
    // bare "at" reads as the last cycle ran then, which a
    // gated queue disproves by hours.
    out.push_str(&format!(
        "== last cycle dispatch (store-read from {}), counts last changed at {}\n",
        strip_newlines(&data.queue_path),
        strip_newlines(&at)
    ));
    if record.by_forge.is_empty() {
        out.push_str("none dispatched or skipped\n");
        return out;
    }
    out.push_str(&format!(
        "{}\n",
        crate::dispatcher::format_dispatch_by_forge(&record.by_forge)
    ));
    out
}

fn stale_string(stale: &StaleState) -> String {
    match stale {
        StaleState::Fresh => String::new(),
        StaleState::Stale { reason } => format!("STALE: {reason}"),
        StaleState::NotChecked { reason } => format!("STALE not checked: {reason}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::http::FakeHttpClient;
    use crate::queue::{DedupChecks, UpdateKind};
    use crate::review_queue::{Instance, ReviewAction, ReviewQueue, ReviewRecord};
    use crate::target::Target;
    use crate::worker::{OcrFinding, OcrGrade, OcrVerdict};
    use std::collections::BTreeMap;

    fn shipped_ruleset_path() -> String {
        format!("{}/review_ruleset.json", env!("CARGO_MANIFEST_DIR"))
    }

    #[test]
    fn run_status_accepts_a_fake_http_client() {
        // The view takes any HTTP client, so tests can drive it
        // with a fake instead of the concrete Ureq client — and a
        // canned scan, so the test never reads the machine's real
        // config.
        let scan = InstanceScan {
            instances: Vec::new(),
            unscannable: Vec::new(),
        };
        let view = run_status_on(
            Arc::new(FakeHttpClient::new()),
            None,
            40,
            &scan,
            &missing_queue_path(),
            &missing_config_path(),
            &shipped_ruleset_path(),
        )
        .unwrap();
        assert!(!view.is_empty());
    }

    #[test]
    fn jira_source_section_shows_health_and_projects_when_configured() {
        let config = Config {
            forges: vec![crate::config::ForgeEntry {
                forge: "jira".to_string(),
                instance: "jira".to_string(),
            }],
            jira_search: "issuetype = Bug".to_string(),
            jira_projects: vec!["FOO".to_string(), "BAR".to_string()],
            jira_assignees: vec!["abc123".to_string()],
            jira_base_url: "https://example.atlassian.net".to_string(),
            ..Config::default()
        };
        let credentials = Some(("user@example.com".to_string(), "token".to_string()));
        let section = render_jira_source_section(&config, &credentials);
        assert!(section.contains("== jira ==\n"), "section was: {section}");
        assert!(
            section.contains("health: configured\n"),
            "section was: {section}"
        );
        assert!(
            section.contains("projects: FOO, BAR\n"),
            "section was: {section}"
        );
    }

    #[test]
    fn redmine_source_section_shows_health_and_assignees_when_configured() {
        let config = Config {
            forges: vec![crate::config::ForgeEntry {
                forge: "redmine".to_string(),
                instance: "redmine".to_string(),
            }],
            redmine_assignees: vec![7, 9],
            redmine_base_url: "https://progress.example.org".to_string(),
            ..Config::default()
        };
        let section = render_redmine_source_section(&config, &Some("key".to_string()));
        assert!(
            section.contains("== redmine ==\n"),
            "section was: {section}"
        );
        assert!(
            section.contains("health: configured\n"),
            "section was: {section}"
        );
        assert!(
            section.contains("assignees: 7, 9\n"),
            "section was: {section}"
        );
    }

    #[test]
    fn redmine_source_section_names_the_first_missing_piece() {
        let config = Config {
            forges: vec![crate::config::ForgeEntry {
                forge: "redmine".to_string(),
                instance: "redmine".to_string(),
            }],
            ..Config::default()
        };
        let section = render_redmine_source_section(&config, &None);
        assert!(
            section.contains("health: not configured (no redmine_assignees configured)\n"),
            "section was: {section}"
        );
        assert!(
            section.contains("assignees: none\n"),
            "section was: {section}"
        );
    }

    #[test]
    fn jira_source_section_names_the_first_missing_piece() {
        // No search configured: the reason names it, whatever the
        // environment holds — the search check runs before the
        // credential check, so this pins without env vars.
        let config = Config {
            forges: vec![crate::config::ForgeEntry {
                forge: "jira".to_string(),
                instance: "jira".to_string(),
            }],
            ..Config::default()
        };
        let section = render_jira_source_section(&config, &None);
        assert!(
            section.contains("health: not configured (no jira_search configured)\n"),
            "section was: {section}"
        );
        assert!(
            section.contains("projects: none\n"),
            "section was: {section}"
        );
    }

    #[test]
    fn jira_source_section_names_missing_credentials_last() {
        // Full selection, no credential: the reason names the
        // credential, not a selection piece.
        let config = Config {
            forges: vec![crate::config::ForgeEntry {
                forge: "jira".to_string(),
                instance: "jira".to_string(),
            }],
            jira_search: "issuetype = Bug".to_string(),
            jira_projects: vec!["FOO".to_string()],
            jira_assignees: vec!["abc123".to_string()],
            jira_base_url: "https://example.atlassian.net".to_string(),
            ..Config::default()
        };
        let section = render_jira_source_section(&config, &None);
        assert!(
            section.contains(
                "health: not configured (no Jira credentials configured (JIRA_USER + JIRA_TOKEN))\n"
            ),
            "section was: {section}"
        );
    }

    #[test]
    fn source_sections_read_not_configured_when_not_listed_in_forges() {
        // Selection and credentials retained for re-enabling
        // are not a configured source while the forge is not
        // listed: the poll builds no source for it.
        let config = Config {
            jira_search: "issuetype = Bug".to_string(),
            jira_projects: vec!["FOO".to_string()],
            jira_assignees: vec!["abc123".to_string()],
            jira_base_url: "https://example.atlassian.net".to_string(),
            redmine_assignees: vec![7],
            redmine_base_url: "https://progress.example.org".to_string(),
            ..Config::default()
        };
        let jira = render_jira_source_section(
            &config,
            &Some(("user@example.com".to_string(), "token".to_string())),
        );
        assert!(
            jira.contains("health: not configured (jira is not listed in forges)\n"),
            "section was: {jira}"
        );
        let redmine = render_redmine_source_section(&config, &Some("key".to_string()));
        assert!(
            redmine.contains("health: not configured (redmine is not listed in forges)\n"),
            "section was: {redmine}"
        );
    }

    #[test]
    fn releaser_section_shows_mode_and_refusal() {
        // The section renders from the loaded config under
        // every mode, disabled included: the scaffold state
        // reads as its refusal, never as a missing section.
        let data = StatusData::load(
            &missing_queue_path(),
            &missing_config_path(),
            &shipped_ruleset_path(),
        );
        let section = releaser_section(&data);
        assert!(
            section.contains("== releaser ==\n"),
            "section was: {section}"
        );
        assert!(
            section.contains("mode: disabled\n"),
            "section was: {section}"
        );
        assert!(
            section.contains("execution: refused (role disabled)\n"),
            "section was: {section}"
        );
        assert!(
            section.contains("audit: no records recorded\n"),
            "section was: {section}"
        );
    }

    #[test]
    fn releaser_section_names_a_torn_audit_trail_and_degrades() {
        // A torn trail beside the queue store reads as
        // unreadable in the section and degrades the
        // verdict: never as no decisions recorded.
        let dir = crate::test_support::test_tempdir().unwrap();
        let queue_path = dir.path().join("queue.json");
        std::fs::write(dir.path().join("releaser-audit.jsonl"), "{torn\n").unwrap();
        let data = StatusData::load_with_env(
            queue_path.to_str().unwrap(),
            &missing_config_path(),
            &shipped_ruleset_path(),
            Some("false".to_string()),
        );
        let section = releaser_section(&data);
        assert!(
            section.contains("audit: unreadable: "),
            "section was: {section}"
        );
        assert!(
            data.degraded_reasons()
                .iter()
                .any(|reason| reason.source == "releaser-audit"),
            "reasons were: {:?}",
            data.degraded_reasons()
        );
    }

    #[test]
    fn run_status_shows_jira_health_and_projects() {
        // A config with a Jira search but no projects: the
        // section names the missing piece whatever the
        // environment holds — the projects check runs before the
        // credential check, so this pins without env vars.
        let config_path = missing_config_path();
        std::fs::write(
            &config_path,
            "forges:\n  - jira\njira_search: issuetype = Bug\njira_assignees:\n  - abc123\njira_base_url: https://example.atlassian.net\n",
        )
        .unwrap();
        let view = run_status_on(
            Arc::new(FakeHttpClient::new()),
            None,
            40,
            &InstanceScan {
                instances: Vec::new(),
                unscannable: Vec::new(),
            },
            &missing_queue_path(),
            &config_path,
            &shipped_ruleset_path(),
        )
        .unwrap();
        assert!(view.contains("== jira ==\n"), "view was: {view}");
        assert!(
            view.contains("health: not configured (no jira_projects configured)\n"),
            "view was: {view}"
        );
        assert!(view.contains("projects: none\n"), "view was: {view}");
        let _ = std::fs::remove_file(&config_path);
    }

    #[test]
    fn run_status_call_site_budget_binds() {
        // Eleven OBS rows at three detail lookups each need 33
        // lookups: the call-site default budget (100) covers them
        // all, so every row gets its STALE check. A hardcoded
        // budget of 10 would leave rows 4..11 unchecked with a
        // "(not fetched: detail budget reached)" note.
        let search_url = "https://api.opensuse.org/search/request?match=%40creator%3D%27freshcrab%27%20and%20state%5B%40name%3D%27new%27%20or%20%40name%3D%27review%27%5D";
        let mut http = FakeHttpClient::new();
        let mut collection = String::from("<collection matches=\"11\">");
        for id in 1..=11u64 {
            collection.push_str(&format!(
                "<request creator=\"freshcrab\" id=\"{id}\">\
  <action type=\"submit\">\
    <source package=\"foo\" project=\"home:alice\" />\
    <target package=\"foo\" project=\"openSUSE:Factory\" />\
  </action>\
  <state name=\"review\" when=\"2010-12-27T01:36:29\" who=\"alice\" />\
</request>"
            ));
            let show = format!(
                "<request creator=\"freshcrab\" id=\"{id}\">\
  <action type=\"submit\">\
    <source package=\"foo\" project=\"home:alice\" rev=\"3\" />\
    <target package=\"foo\" project=\"openSUSE:Factory\" />\
  </action>\
  <state name=\"review\" when=\"2010-12-27T01:36:29\" who=\"alice\" />\
</request>"
            );
            http = http.with(
                &format!("https://api.opensuse.org/request/{id}?withhistory=1"),
                &show,
            );
        }
        collection.push_str("</collection>");
        http = http
            .with(search_url, &collection)
            .with(
                "https://api.opensuse.org/source/home:alice/foo",
                "<directory name=\"foo\" srcmd5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"><entry name=\"foo.spec\" md5=\"11111111111111111111111111111111\" size=\"10\" mtime=\"1700000000\"/></directory>",
            )
            .with(
                "https://api.opensuse.org/source/home:alice/foo?rev=3",
                "<directory name=\"foo\" srcmd5=\"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\"><entry name=\"foo.spec\" md5=\"22222222222222222222222222222222\" size=\"10\" mtime=\"1600000000\"/></directory>",
            );
        let scan = InstanceScan {
            instances: vec![Instance {
                alias: "default".to_string(),
                alias_configured: false,
                url: "https://api.opensuse.org".to_string(),
                obs_credentials: Some(geectl::auth::Credentials::Signature {
                    username: "freshcrab".to_string(),
                    key: geectl::auth::SignatureKey::File("id_ed25519".into()),
                }),
                gitea_credentials: None,
                obs_descriptor: None,
                gitea_descriptor: None,
                obs_error: None,
                devel_gitea_credentials: None,
                gitea_error: None,
            }],
            unscannable: Vec::new(),
        };
        let view = run_status_on(
            Arc::new(http),
            None,
            40,
            &scan,
            &missing_queue_path(),
            &missing_config_path(),
            &shipped_ruleset_path(),
        )
        .unwrap();
        assert!(view.contains("11 row(s)"), "view was: {view}");
        assert!(
            !view.contains("(not fetched: detail budget reached)"),
            "a row past the budget went unchecked; view was: {view}"
        );
        // "STALE" appears twice per row: the stale status and
        // the refile note.
        assert_eq!(
            view.matches("STALE").count(),
            22,
            "not every row got its STALE check; view was: {view}"
        );
    }

    #[test]
    fn run_status_strips_hostile_instance_alias_and_url() {
        // A hostile instance alias/url must not forge lines in the
        // view header: the header renders stripped, on one line.
        let scan = InstanceScan {
            instances: vec![Instance {
                alias: "bad\nalias".to_string(),
                alias_configured: false,
                url: "https://example.invalid\nforged".to_string(),
                obs_credentials: None,
                gitea_credentials: None,
                obs_descriptor: None,
                gitea_descriptor: None,
                obs_error: None,
                devel_gitea_credentials: None,
                gitea_error: None,
            }],
            unscannable: Vec::new(),
        };
        let http = FakeHttpClient::new();
        let view = run_status_on(
            Arc::new(http),
            None,
            40,
            &scan,
            &missing_queue_path(),
            &missing_config_path(),
            &shipped_ruleset_path(),
        )
        .unwrap();
        // Twenty lines: the live header, its credential-source
        // row (unknown: the missing store names no source), the
        // held-filings, batches, held-forwards, escalated-entries,
        // in-progress, parked, and orphaned sections (all
        // store-read sections render even for a missing store),
        // the items-needing-human-review section (its store
        // warning for the missing store),
        // the caps usage line, the last-cycle dispatch line, the
        // budget warning line (no ledger beside the missing
        // store), the Jira section (header, health, projects —
        // not configured: no Jira selection in the missing
        // config), the Redmine section (header, health,
        // assignees — not configured likewise), the releaser
        // section (header, role, mode, execution, decisions,
        // audit — disabled in the missing config, no trail
        // beside the missing store), and the config
        // warning twice — once for the
        // default caps, once for the default budget (no config
        // file, so both sections warn).
        assert_eq!(view.lines().count(), 31, "view was: {view}");
        assert!(
            view.contains("== badalias (https://example.invalidforged): 0 row(s)"),
            "view was: {view}"
        );
        assert!(
            view.contains("== held filings (store-read from"),
            "held-filings section missing; view was: {view}"
        );
    }

    #[test]
    fn run_status_gitea_arm_renders_open_and_closed_rows() {
        // The Gitea arm of the per-backend split: [Open, Closed]
        // passes geectl's validate_states for the Gitea arm and
        // queries `state=all` with client-side exact filtering,
        // so the view shows both the open pull request and the
        // closed-not-merged one (a decline). The OBS arm is pinned
        // by run_status_call_site_budget_binds; without this pin a
        // future edit re-adding an unproducible state (e.g.
        // Declined) to the Gitea arm would fail only at runtime,
        // dropping every Gitea row from the view.
        let search_url = "https://src.opensuse.org/api/v1/repos/issues/search?type=pulls&state=open&created_by=scarabeusiv&page=1&limit=50";
        let open_122 = r#"{"number": 122, "user": {"login": "scarabeusiv"}, "title": "change_review_state", "body": "A test PR body.", "labels": [], "state": "open", "pull_request": {"merged": false, "draft": false}, "repository": {"full_name": "openSUSE/geectl"}}"#;
        let closed_123 = r#"{"number": 123, "user": {"login": "scarabeusiv"}, "title": "close_review_state", "body": "A test PR body.", "labels": [], "state": "closed", "pull_request": {"merged": false, "draft": false}, "repository": {"full_name": "openSUSE/geectl"}}"#;
        let pr_122 = r#"{"number": 122, "user": {"login": "scarabeusiv"}, "title": "change_review_state", "body": "A test PR body.", "labels": [{"name": "bug"}], "state": "open", "draft": false, "merged": false, "mergeable": true, "head": {"label": "scarabeusiv:change-review-state", "ref": "change-review-state", "sha": "e490820bfabf010f5f267335067a52757aca72af2f62b02e38dad0d43a50f7aa", "repo": {"full_name": "scarabeusiv/geectl"}}, "base": {"label": "main", "ref": "main", "sha": "e490820bfabf010f5f267335067a52757aca72af2f62b02e38dad0d43a50f7aa", "repo": {"full_name": "openSUSE/geectl"}}}"#;
        let pr_123 = r#"{"number": 123, "user": {"login": "scarabeusiv"}, "title": "close_review_state", "body": "A test PR body.", "labels": [{"name": "bug"}], "state": "closed", "draft": false, "merged": false, "mergeable": true, "head": {"label": "scarabeusiv:close-review-state", "ref": "close-review-state", "sha": "e490820bfabf010f5f267335067a52757aca72af2f62b02e38dad0d43a50f7aa", "repo": {"full_name": "scarabeusiv/geectl"}}, "base": {"label": "main", "ref": "main", "sha": "e490820bfabf010f5f267335067a52757aca72af2f62b02e38dad0d43a50f7aa", "repo": {"full_name": "openSUSE/geectl"}}}"#;
        let http = FakeHttpClient::new()
            .with(
                "https://src.opensuse.org/api/v1/user",
                r#"{"login": "scarabeusiv"}"#,
            )
            .with(search_url, &format!("[{open_122}]"))
            .with(
                "https://src.opensuse.org/api/v1/repos/issues/search?type=pulls&state=closed&created_by=scarabeusiv&page=1&limit=50",
                &format!("[{closed_123}]"),
            )
            .with(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls/122",
                pr_122,
            )
            .with(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls/123",
                pr_123,
            );
        let scan = InstanceScan {
            instances: vec![Instance {
                alias: "gitea".to_string(),
                alias_configured: false,
                url: "https://src.opensuse.org".to_string(),
                obs_credentials: None,
                gitea_credentials: Some(geectl::auth::Credentials::Bearer {
                    token: "test-token".into(),
                }),
                obs_descriptor: None,
                gitea_descriptor: None,
                obs_error: None,
                devel_gitea_credentials: None,
                gitea_error: None,
            }],
            unscannable: Vec::new(),
        };
        let view = run_status_on(
            Arc::new(http),
            None,
            40,
            &scan,
            &missing_queue_path(),
            &missing_config_path(),
            &shipped_ruleset_path(),
        )
        .unwrap();
        assert!(view.contains("2 row(s)"), "view was: {view}");
        assert!(
            view.contains("gitea:openSUSE/geectl#122"),
            "view was: {view}"
        );
        assert!(
            view.contains("gitea:openSUSE/geectl#123"),
            "view was: {view}"
        );
        // The closed-not-merged row counts as a decline, so it
        // sorts first.
        assert!(
            view.find("gitea:openSUSE/geectl#123").unwrap()
                < view.find("gitea:openSUSE/geectl#122").unwrap(),
            "decline did not sort first; view was: {view}"
        );
    }

    /// An OBS-only instance with an empty search result: the
    /// missing Gitea arm is skipped silently (no credential error
    /// — the expected never-forwarded refusal), so the view is
    /// just `0 row(s)` with no warning.
    fn obs_only_scan(obs_error: Option<&str>, gitea_error: Option<&str>) -> InstanceScan {
        InstanceScan {
            instances: vec![Instance {
                alias: "default".to_string(),
                alias_configured: false,
                url: "https://api.opensuse.org".to_string(),
                obs_credentials: Some(geectl::auth::Credentials::Signature {
                    username: "freshcrab".to_string(),
                    key: geectl::auth::SignatureKey::File("id_ed25519".into()),
                }),
                gitea_credentials: None,
                obs_descriptor: None,
                gitea_descriptor: None,
                obs_error: obs_error.map(String::from),
                devel_gitea_credentials: None,
                gitea_error: gitea_error.map(String::from),
            }],
            unscannable: Vec::new(),
        }
    }

    #[test]
    fn run_status_single_arm_instance_without_credential_error_warns_nothing() {
        let _clock = crate::observer::PinnedToday::pin();
        let search_url = "https://api.opensuse.org/search/request?match=%40creator%3D%27freshcrab%27%20and%20state%5B%40name%3D%27new%27%20or%20%40name%3D%27review%27%5D";
        let http = FakeHttpClient::new()
            .with(search_url, "<collection matches=\"0\"></collection>")
            .with(
                "https://api.opensuse.org/search/request?match=%40creator%3D%27freshcrab%27%20and%20state%5B%40name%3D%27declined%27%5D",
                "<collection matches=\"0\"></collection>",
            );
        // A real empty store and a real (empty) config, so the
        // store-read sections render instead of warning: the
        // test pins that the single arm itself warns nothing. An
        // empty budget ledger sits beside the store, so the budget
        // section renders instead of warning too.
        let (queue_path, _) = budget_paths();
        let config_path = missing_config_path();
        {
            let mut queue = Queue::open(&queue_path).unwrap();
            queue.save(&live()).unwrap();
        }
        std::fs::write(&config_path, "").unwrap();
        let (year, month, _) = crate::observer::today_utc();
        write_budget_ledger(&queue_path, &format!("{year:04}-{month:02}"), &[]);
        let view = run_status_on(
            Arc::new(http),
            None,
            40,
            &obs_only_scan(None, None),
            &queue_path,
            &config_path,
            &shipped_ruleset_path(),
        )
        .unwrap();
        assert!(view.contains("0 row(s)"), "view was: {view}");
        assert!(!view.contains("warning:"), "view was: {view}");
        let _ = std::fs::remove_dir_all(budget_dir(&queue_path));
        let _ = std::fs::remove_file(&config_path);
    }

    #[test]
    fn run_status_missing_arm_with_credential_error_warns_in_the_view() {
        let search_url = "https://api.opensuse.org/search/request?match=%40creator%3D%27freshcrab%27%20and%20state%5B%40name%3D%27new%27%20or%20%40name%3D%27review%27%5D";
        let http = FakeHttpClient::new()
            .with(search_url, "<collection matches=\"0\"></collection>")
            .with(
                "https://api.opensuse.org/search/request?match=%40creator%3D%27freshcrab%27%20and%20state%5B%40name%3D%27declined%27%5D",
                "<collection matches=\"0\"></collection>",
            );
        let view = run_status_on(
            Arc::new(http),
            None,
            40,
            &obs_only_scan(None, Some("gitea credentials half-configured")),
            &missing_queue_path(),
            &missing_config_path(),
            &shipped_ruleset_path(),
        )
        .unwrap();
        assert!(view.contains("0 row(s)"), "view was: {view}");
        assert!(
            view.contains(
                "warning: default gitea arm unavailable: gitea credentials half-configured"
            ),
            "view was: {view}"
        );
        // The leg warning already names the instance, so the
        // verdict reason carries the alias exactly once.
        assert!(
            view.contains(
                "degraded: forge: default gitea arm unavailable: gitea credentials half-configured"
            ),
            "view was: {view}"
        );
        assert!(!view.contains("default: default"), "view was: {view}");
    }

    #[test]
    fn run_status_failed_search_warns_in_the_view() {
        // No canned search response: the OBS search fails, so the
        // view must say so on stdout — a bare `0 row(s)` with
        // exit 0 would read as an empty view, not a failed leg.
        let http = FakeHttpClient::new();
        let view = run_status_on(
            Arc::new(http),
            None,
            40,
            &obs_only_scan(None, None),
            &missing_queue_path(),
            &missing_config_path(),
            &shipped_ruleset_path(),
        )
        .unwrap();
        assert!(view.contains("0 row(s)"), "view was: {view}");
        assert!(
            view.contains("warning: default obs open search failed:"),
            "view was: {view}"
        );
        // The leg warning already names the instance, so the
        // verdict reason carries the alias exactly once.
        assert!(
            view.contains("degraded: forge: default obs open search failed:"),
            "view was: {view}"
        );
        assert!(!view.contains("default: default"), "view was: {view}");
    }

    #[test]
    fn run_status_failed_client_construction_warns_in_the_view() {
        // Credentials are present but the instance URL is not a
        // bare http(s) URL, so the OBS client fails to build: the
        // view must warn instead of rendering a bare `0 row(s)`
        // with exit 0.
        let http = FakeHttpClient::new();
        let scan = InstanceScan {
            instances: vec![Instance {
                alias: "default".to_string(),
                alias_configured: false,
                url: "not a url".to_string(),
                obs_credentials: Some(geectl::auth::Credentials::Signature {
                    username: "freshcrab".to_string(),
                    key: geectl::auth::SignatureKey::File("id_ed25519".into()),
                }),
                gitea_credentials: None,
                obs_descriptor: None,
                gitea_descriptor: None,
                obs_error: None,
                devel_gitea_credentials: None,
                gitea_error: None,
            }],
            unscannable: Vec::new(),
        };
        let view = run_status_on(
            Arc::new(http),
            None,
            40,
            &scan,
            &missing_queue_path(),
            &missing_config_path(),
            &shipped_ruleset_path(),
        )
        .unwrap();
        assert!(view.contains("0 row(s)"), "view was: {view}");
        assert!(
            view.contains("warning: default obs arm unavailable:"),
            "view was: {view}"
        );
    }

    #[test]
    fn run_status_newlines_in_forge_fields_render_single_line() {
        // A newline in a forge-controlled title or author must not
        // forge a row: the row renders on one line, newlines stripped.
        let search_url = "https://src.opensuse.org/api/v1/repos/issues/search?type=pulls&state=open&created_by=scarabeusiv%0Aforged&page=1&limit=50";
        let open_122 = r#"{"number": 122, "user": {"login": "scarabeusiv\nforged"}, "title": "line1\nline2", "body": "A test PR body.", "labels": [], "state": "open", "pull_request": {"merged": false, "draft": false}, "repository": {"full_name": "openSUSE/geectl"}}"#;
        let pr_122 = r#"{"number": 122, "user": {"login": "scarabeusiv\nforged"}, "title": "line1\nline2", "body": "A test PR body.", "labels": [{"name": "bug"}], "state": "open", "draft": false, "merged": false, "mergeable": true, "head": {"label": "scarabeusiv:change-review-state", "ref": "change-review-state", "sha": "e490820bfabf010f5f267335067a52757aca72af2f62b02e38dad0d43a50f7aa", "repo": {"full_name": "scarabeusiv/geectl"}}, "base": {"label": "main", "ref": "main", "sha": "e490820bfabf010f5f267335067a52757aca72af2f62b02e38dad0d43a50f7aa", "repo": {"full_name": "openSUSE/geectl"}}}"#;
        let http = FakeHttpClient::new()
            .with(
                "https://src.opensuse.org/api/v1/user",
                r#"{"login": "scarabeusiv\nforged"}"#,
            )
            .with(search_url, &format!("[{open_122}]"))
            .with(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls/122",
                pr_122,
            );
        let scan = InstanceScan {
            instances: vec![Instance {
                alias: "gitea".to_string(),
                alias_configured: false,
                url: "https://src.opensuse.org".to_string(),
                obs_credentials: None,
                gitea_credentials: Some(geectl::auth::Credentials::Bearer {
                    token: "test-token".into(),
                }),
                obs_descriptor: None,
                gitea_descriptor: None,
                obs_error: None,
                devel_gitea_credentials: None,
                gitea_error: None,
            }],
            unscannable: Vec::new(),
        };
        let view = run_status_on(
            Arc::new(http),
            None,
            40,
            &scan,
            &missing_queue_path(),
            &missing_config_path(),
            &shipped_ruleset_path(),
        )
        .unwrap();
        assert!(view.contains("1 row(s)"), "view was: {view}");
        // The title's newline is stripped, not rendered: the row
        // is one line carrying both halves.
        let row_lines: Vec<&str> = view
            .lines()
            .filter(|line| line.contains("line1") || line.contains("line2"))
            .collect();
        assert_eq!(row_lines.len(), 1, "view was: {view}");
        assert!(row_lines[0].contains("line1line2"), "view was: {view}");
        assert!(
            row_lines[0].contains("scarabeusivforged"),
            "view was: {view}"
        );
    }

    #[test]
    fn run_status_skipped_search_items_warn_in_the_view() {
        // A search item the read-back could not fetch (404) is
        // skipped, not shown: without a view warning the piped
        // view reads as complete with silently fewer rows.
        let search_url = "https://src.opensuse.org/api/v1/repos/issues/search?type=pulls&state=open&created_by=scarabeusiv&page=1&limit=50";
        let open_122 = r#"{"number": 122, "user": {"login": "scarabeusiv"}, "title": "change_review_state", "body": "A test PR body.", "labels": [], "state": "open", "pull_request": {"merged": false, "draft": false}, "repository": {"full_name": "openSUSE/geectl"}}"#;
        let http = FakeHttpClient::new()
            .with(
                "https://src.opensuse.org/api/v1/user",
                r#"{"login": "scarabeusiv"}"#,
            )
            .with(search_url, &format!("[{open_122}]"))
            .with_status(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls/122",
                404,
                "not found",
            );
        let scan = InstanceScan {
            instances: vec![Instance {
                alias: "gitea".to_string(),
                alias_configured: false,
                url: "https://src.opensuse.org".to_string(),
                obs_credentials: None,
                gitea_credentials: Some(geectl::auth::Credentials::Bearer {
                    token: "test-token".into(),
                }),
                obs_descriptor: None,
                gitea_descriptor: None,
                obs_error: None,
                devel_gitea_credentials: None,
                gitea_error: None,
            }],
            unscannable: Vec::new(),
        };
        let view = run_status_on(
            Arc::new(http),
            None,
            40,
            &scan,
            &missing_queue_path(),
            &missing_config_path(),
            &shipped_ruleset_path(),
        )
        .unwrap();
        assert!(view.contains("0 row(s)"), "view was: {view}");
        assert!(
            view.contains("warning: gitea gitea skipped search items: 1"),
            "view was: {view}"
        );
    }

    #[test]
    fn run_status_multiline_warning_renders_single_line() {
        let _clock = crate::observer::PinnedToday::pin();
        // A multi-line arm error must not inject extra
        // warning-styled lines into the view.
        let search_url = "https://api.opensuse.org/search/request?match=%40creator%3D%27freshcrab%27%20and%20state%5B%40name%3D%27new%27%20or%20%40name%3D%27review%27%5D";
        let http = FakeHttpClient::new()
            .with(search_url, "<collection matches=\"0\"></collection>")
            .with(
                "https://api.opensuse.org/search/request?match=%40creator%3D%27freshcrab%27%20and%20state%5B%40name%3D%27declined%27%5D",
                "<collection matches=\"0\"></collection>",
            );
        // A real (empty) config and an empty budget ledger, so
        // the only warning line in the view is the arm error the
        // test pins.
        let config_path = missing_config_path();
        std::fs::write(&config_path, "").unwrap();
        let (queue_path, _) = budget_paths();
        let (year, month, _) = crate::observer::today_utc();
        write_budget_ledger(&queue_path, &format!("{year:04}-{month:02}"), &[]);
        let view = run_status_on(
            Arc::new(http),
            None,
            40,
            &obs_only_scan(
                None,
                Some("gitea credentials half-configured\ninjected line"),
            ),
            &queue_path,
            &config_path,
            &shipped_ruleset_path(),
        )
        .unwrap();
        assert!(view.contains("0 row(s)"), "view was: {view}");
        assert!(
            view.contains(
                "warning: default gitea arm unavailable: gitea credentials half-configuredinjected line"
            ),
            "view was: {view}"
        );
        assert_eq!(
            view.lines()
                .filter(|line| line.starts_with("warning:"))
                .count(),
            1,
            "view was: {view}"
        );
        let _ = std::fs::remove_dir_all(budget_dir(&queue_path));
        let _ = std::fs::remove_file(&config_path);
    }

    #[test]
    fn run_status_search_deadline_reached_warns_in_the_view() {
        // A stalled search leg must fail the leg, not the view: the
        // Gitea search never answers inside the deadline, so the
        // view warns `search deadline reached` and renders the
        // (empty) leg instead of stalling. The deadline is 1 s
        // against a 60 s stall, so the test proves the wait ends at
        // the deadline — an implementation without one would sit in
        // the stall for the full 60 s and render rows instead.
        let search_url = "https://src.opensuse.org/api/v1/repos/issues/search?type=pulls&state=open&created_by=scarabeusiv&page=1&limit=50";
        let http = FakeHttpClient::new()
            .with(
                "https://src.opensuse.org/api/v1/user",
                r#"{"login": "scarabeusiv"}"#,
            )
            .with_stalled(search_url);
        let scan = InstanceScan {
            instances: vec![Instance {
                alias: "gitea".to_string(),
                alias_configured: false,
                url: "https://src.opensuse.org".to_string(),
                obs_credentials: None,
                gitea_credentials: Some(geectl::auth::Credentials::Bearer {
                    token: "token".into(),
                }),
                obs_descriptor: None,
                gitea_descriptor: None,
                obs_error: None,
                devel_gitea_credentials: None,
                gitea_error: None,
            }],
            unscannable: Vec::new(),
        };
        let view = run_status_on_with_search_deadline(
            Arc::new(http),
            None,
            40,
            &scan,
            1,
            &missing_queue_path(),
            &missing_config_path(),
            &shipped_ruleset_path(),
        )
        .unwrap();
        assert!(view.contains("0 row(s)"), "view was: {view}");
        assert!(
            view.contains("warning: gitea gitea open search failed:"),
            "view was: {view}"
        );
        assert!(view.contains("search deadline reached"), "view was: {view}");
    }

    #[test]
    fn run_status_slow_serialized_legs_each_get_the_search_deadline() {
        // Slow-but-healthy legs sharing one credential run
        // serialized (open, then declined): each leg is judged
        // against the search deadline from its own start, so a
        // representative that spends most of the deadline does
        // not starve its follower. Both legs answer in 600 ms
        // against a 1 s deadline; a deadline shared across the
        // serialized pair would abandon the follower.
        let open_url = "https://api.opensuse.org/search/request?match=%40creator%3D%27freshcrab%27%20and%20state%5B%40name%3D%27new%27%20or%20%40name%3D%27review%27%5D";
        let declined_url = "https://api.opensuse.org/search/request?match=%40creator%3D%27freshcrab%27%20and%20state%5B%40name%3D%27declined%27%5D";
        let http = FakeHttpClient::new()
            .with(open_url, "<collection matches=\"0\"></collection>")
            .with_delay(open_url, Duration::from_millis(600))
            .with(declined_url, "<collection matches=\"0\"></collection>")
            .with_delay(declined_url, Duration::from_millis(600));
        let view = run_status_on_with_search_deadline(
            Arc::new(http),
            None,
            40,
            &obs_only_scan(None, None),
            1,
            &missing_queue_path(),
            &missing_config_path(),
            &shipped_ruleset_path(),
        )
        .unwrap();
        assert!(view.contains("0 row(s)"), "view was: {view}");
        assert!(
            !view.contains("search deadline reached"),
            "slow serialized leg starved: {view}"
        );
    }

    #[test]
    fn run_status_unresolved_acting_login_refuses_unbounded_search() {
        // No acting login, no search: the OBS fixture carries
        // a refused form (the SSH-only client refuses it at
        // construction, so the arm is unavailable) and a Gitea
        // `whoami` that fails leaves the creator unknown, so
        // both legs fail closed
        // instead of reading every creator's history (the OBS
        // timeout / Gitea `search_too_broad` failure). The canned
        // search answers would render rows if either leg searched
        // unscoped.
        let obs_search = "https://api.opensuse.org/search/request?match=state%5B%40name%3D%27new%27%20or%20%40name%3D%27review%27%5D";
        let gitea_search = "https://src.opensuse.org/api/v1/repos/issues/search?type=pulls&state=all&page=1&limit=50";
        let http = FakeHttpClient::new()
            .with(obs_search, "<collection matches=\"0\"></collection>")
            .with(gitea_search, "[]");
        let scan = InstanceScan {
            instances: vec![
                Instance {
                    alias: "obs".to_string(),
                    alias_configured: false,
                    url: "https://api.opensuse.org".to_string(),
                    obs_credentials: Some(geectl::auth::Credentials::Bearer {
                        token: "token".into(),
                    }),
                    gitea_credentials: None,
                    obs_descriptor: None,
                    gitea_descriptor: None,
                    obs_error: None,
                    devel_gitea_credentials: None,
                    gitea_error: None,
                },
                Instance {
                    alias: "gitea".to_string(),
                    alias_configured: false,
                    url: "https://src.opensuse.org".to_string(),
                    obs_credentials: None,
                    gitea_credentials: Some(geectl::auth::Credentials::Bearer {
                        token: "token".into(),
                    }),
                    obs_descriptor: None,
                    gitea_descriptor: None,
                    obs_error: None,
                    devel_gitea_credentials: None,
                    gitea_error: None,
                },
            ],
            unscannable: Vec::new(),
        };
        let view = run_status_on(
            Arc::new(http),
            None,
            40,
            &scan,
            &missing_queue_path(),
            &missing_config_path(),
            &shipped_ruleset_path(),
        )
        .unwrap();
        assert_eq!(view.matches("0 row(s)").count(), 2, "view was: {view}");
        assert_eq!(
            view.matches("refusing an unbounded search").count(),
            4,
            "view was: {view}"
        );
        // The failure reason rides the warning: the OBS arm
        // names the SSH-only refusal, the Gitea legs the
        // unresolved login.
        assert!(
            view.contains("OBS authentication is SSH-only"),
            "view was: {view}"
        );
    }

    #[test]
    fn run_status_empty_acting_login_refuses_unbounded_search() {
        // A `whoami` answering an empty login scopes nothing: a
        // creator filter on "" paginates the instance-wide set.
        // The leg fails closed like an unresolved login.
        let http = FakeHttpClient::new()
            .with(
                "https://src.opensuse.org/api/v1/user",
                r#"{"login": "  "}"#,
            )
            .with(
                "https://src.opensuse.org/api/v1/repos/issues/search?type=pulls&state=open&created_by=%20%20&page=1&limit=50",
                "[]",
            );
        let scan = InstanceScan {
            instances: vec![Instance {
                alias: "gitea".to_string(),
                alias_configured: false,
                url: "https://src.opensuse.org".to_string(),
                obs_credentials: None,
                gitea_credentials: Some(geectl::auth::Credentials::Bearer {
                    token: "token".into(),
                }),
                obs_descriptor: None,
                gitea_descriptor: None,
                obs_error: None,
                devel_gitea_credentials: None,
                gitea_error: None,
            }],
            unscannable: Vec::new(),
        };
        let view = run_status_on(
            Arc::new(http),
            None,
            40,
            &scan,
            &missing_queue_path(),
            &missing_config_path(),
            &shipped_ruleset_path(),
        )
        .unwrap();
        assert!(view.contains("0 row(s)"), "view was: {view}");
        assert!(
            view.contains("the acting login is empty"),
            "view was: {view}"
        );
        assert!(
            view.contains("refusing an unbounded search"),
            "view was: {view}"
        );
    }

    #[test]
    fn run_status_auth_rejection_skips_later_instances() {
        // A rejected Gitea credential is presented once: the
        // second instance, sharing that credential, is skipped
        // with a warning even though its canned `whoami` and
        // search would succeed. The third instance carries a
        // distinct credential: its `whoami` and both searches
        // run and its rows render — the rejection skips only
        // its own credential group, never every later instance.
        let open_124 = r#"{"number": 124, "user": {"login": "scarabeusiv"}, "title": "distinct_credential_open", "body": "A test PR body.", "labels": [], "state": "open", "pull_request": {"merged": false, "draft": false}, "repository": {"full_name": "openSUSE/geectl"}}"#;
        let closed_125 = r#"{"number": 125, "user": {"login": "scarabeusiv"}, "title": "distinct_credential_closed", "body": "A test PR body.", "labels": [], "state": "closed", "pull_request": {"merged": false, "draft": false}, "repository": {"full_name": "openSUSE/geectl"}}"#;
        let pr_124 = r#"{"number": 124, "user": {"login": "scarabeusiv"}, "title": "distinct_credential_open", "body": "A test PR body.", "labels": [], "state": "open", "draft": false, "merged": false, "mergeable": true, "head": {"label": "scarabeusiv:distinct-open", "ref": "distinct-open", "sha": "e490820bfabf010f5f267335067a52757aca72af2f62b02e38dad0d43a50f7aa", "repo": {"full_name": "scarabeusiv/geectl"}}, "base": {"label": "main", "ref": "main", "sha": "e490820bfabf010f5f267335067a52757aca72af2f62b02e38dad0d43a50f7aa", "repo": {"full_name": "openSUSE/geectl"}}}"#;
        let pr_125 = r#"{"number": 125, "user": {"login": "scarabeusiv"}, "title": "distinct_credential_closed", "body": "A test PR body.", "labels": [], "state": "closed", "draft": false, "merged": false, "mergeable": true, "head": {"label": "scarabeusiv:distinct-closed", "ref": "distinct-closed", "sha": "e490820bfabf010f5f267335067a52757aca72af2f62b02e38dad0d43a50f7aa", "repo": {"full_name": "scarabeusiv/geectl"}}, "base": {"label": "main", "ref": "main", "sha": "e490820bfabf010f5f267335067a52757aca72af2f62b02e38dad0d43a50f7aa", "repo": {"full_name": "openSUSE/geectl"}}}"#;
        let http = FakeHttpClient::new()
            .with_status("https://src.opensuse.org/api/v1/user", 401, "unauthorized")
            .with(
                "https://gitea.example.com/api/v1/user",
                r#"{"login": "scarabeusiv"}"#,
            )
            .with(
                "https://gitea.example.com/api/v1/repos/issues/search?type=pulls&state=open&created_by=scarabeusiv&page=1&limit=50",
                "[]",
            )
            .with(
                "https://gitea2.example.com/api/v1/user",
                r#"{"login": "scarabeusiv"}"#,
            )
            .with(
                "https://gitea2.example.com/api/v1/repos/issues/search?type=pulls&state=open&created_by=scarabeusiv&page=1&limit=50",
                &format!("[{open_124}]"),
            )
            .with(
                "https://gitea2.example.com/api/v1/repos/issues/search?type=pulls&state=closed&created_by=scarabeusiv&page=1&limit=50",
                &format!("[{closed_125}]"),
            )
            .with(
                "https://gitea2.example.com/api/v1/repos/openSUSE/geectl/pulls/124",
                pr_124,
            )
            .with(
                "https://gitea2.example.com/api/v1/repos/openSUSE/geectl/pulls/125",
                pr_125,
            );
        let instance = |alias: &str, url: &str| Instance {
            alias: alias.to_string(),
            alias_configured: false,
            url: url.to_string(),
            obs_credentials: None,
            gitea_credentials: Some(geectl::auth::Credentials::Bearer {
                token: "token".into(),
            }),
            obs_descriptor: None,
            gitea_descriptor: None,
            obs_error: None,
            devel_gitea_credentials: None,
            gitea_error: None,
        };
        let scan = InstanceScan {
            instances: vec![
                instance("first", "https://src.opensuse.org"),
                instance("second", "https://gitea.example.com"),
                Instance {
                    alias: "third".to_string(),
                    alias_configured: false,
                    url: "https://gitea2.example.com".to_string(),
                    obs_credentials: None,
                    gitea_credentials: Some(geectl::auth::Credentials::Bearer {
                        token: "distinct-token".into(),
                    }),
                    obs_descriptor: None,
                    gitea_descriptor: None,
                    obs_error: None,
                    devel_gitea_credentials: None,
                    gitea_error: None,
                },
            ],
            unscannable: Vec::new(),
        };
        let view = run_status_on(
            Arc::new(http),
            None,
            40,
            &scan,
            &missing_queue_path(),
            &missing_config_path(),
            &shipped_ruleset_path(),
        )
        .unwrap();
        assert!(
            view.contains("second gitea open search skipped: authentication already rejected"),
            "view was: {view}"
        );
        assert!(
            view.contains("second gitea closed search skipped: authentication already rejected"),
            "view was: {view}"
        );
        // The distinct credential is not skipped: both its legs
        // ran and both rows render under its header.
        assert!(
            view.contains("== third (https://gitea2.example.com): 2 row(s)"),
            "view was: {view}"
        );
        assert!(
            view.contains("gitea:openSUSE/geectl#124"),
            "view was: {view}"
        );
        assert!(
            view.contains("gitea:openSUSE/geectl#125"),
            "view was: {view}"
        );
        assert!(
            !view.contains("third gitea open search skipped"),
            "view was: {view}"
        );
        assert!(
            !view.contains("third gitea closed search skipped"),
            "view was: {view}"
        );
    }

    #[test]
    fn fallback_view_labels_rows_like_status_view_and_warns_on_truncation() {
        // The detail-budget fallback shares status_view's
        // selection and labels: a decline reads "declined" and a
        // Gitea row "not an OBS submit request" — only the
        // non-decline OBS row, whose check the detail phase
        // would have run, blames the detail budget — and the
        // row-limit cut warns instead of truncating silently.
        use geectl::pull_request::{PullRequestEndpoint, PullRequestRef};
        let summary = |reference: PullRequestRef, status: PullRequestStatus| PullRequestSummary {
            reference,
            title: "title".to_string(),
            author: "alice".to_string(),
            status,
            source: PullRequestEndpoint {
                repository: "home:alice/foo".to_string(),
                ..PullRequestEndpoint::default()
            },
            target: PullRequestEndpoint {
                repository: "devel:foo/foo".to_string(),
                ..PullRequestEndpoint::default()
            },
            action_count: 1,
        };
        let gitea = |number: u64| PullRequestRef::Gitea {
            owner: "alice".to_string(),
            repo: "foo".to_string(),
            number,
        };
        let mut multi = summary(PullRequestRef::Obs(6), PullRequestStatus::Open);
        multi.action_count = 3;
        let summaries = vec![
            summary(PullRequestRef::Obs(1), PullRequestStatus::Open),
            summary(PullRequestRef::Obs(2), PullRequestStatus::Declined),
            summary(gitea(3), PullRequestStatus::Open),
            summary(gitea(4), PullRequestStatus::Closed),
            multi,
            summary(PullRequestRef::Obs(5), PullRequestStatus::Open),
        ];
        let view = fallback_view(
            &summaries,
            5,
            "detail budget reached".to_string(),
            "detail budget reached",
        );
        assert_eq!(view.total, 6);
        assert_eq!(view.shown, 5);
        assert!(view.truncated);
        assert!(
            view.failures
                .iter()
                .any(|failure| failure == "detail budget reached"),
            "failures were: {:?}",
            view.failures
        );
        assert!(
            view.warnings
                .iter()
                .any(|warning| warning.contains("5 of 6 shown") && warning.contains("row limit 5")),
            "warnings were: {:?}",
            view.warnings
        );
        let reason = |reference: &str| {
            view.rows
                .iter()
                .find(|row| row.reference == reference)
                .map(|row| match &row.stale {
                    StaleState::NotChecked { reason } => (reason.clone(), row.note.clone()),
                    other => panic!("row {reference} not NotChecked: {other:?}"),
                })
        };
        // Declines (OBS declined, Gitea closed) keep their own
        // label and no note; the Gitea open row is not an OBS
        // submit request; only the OBS open row carries the
        // detail-budget reason and its not-fetched note.
        assert_eq!(
            reason("obs:2"),
            Some(("declined".to_string(), String::new()))
        );
        assert_eq!(
            reason("gitea:alice/foo#4"),
            Some(("declined".to_string(), String::new()))
        );
        assert_eq!(
            reason("gitea:alice/foo#3"),
            Some(("not an OBS submit request".to_string(), String::new()))
        );
        assert_eq!(
            reason("obs:1"),
            Some((
                "detail budget reached".to_string(),
                "(not fetched: detail budget reached)".to_string()
            ))
        );
        // A multi-action OBS row pins no single revision: its
        // own label, never the detail budget.
        assert_eq!(
            reason("obs:6"),
            Some(("3 actions".to_string(), String::new()))
        );
    }

    #[test]
    fn run_status_legs_parallel_partial_past_deadline() {
        // Every leg stalled, a 1 s deadline per leg: the two
        // credential groups run in parallel and each group's
        // serialized follower gets its own deadline, so the
        // search phase finishes near 2 s (two waves), not 4 s
        // sequential and not 1 s with the followers starved
        // before they start. Every leg warns while the store
        // sections still render.
        let obs_search = "https://api.opensuse.org/search/request?match=%40creator%3D%27freshcrab%27%20and%20state%5B%40name%3D%27new%27%20or%20%40name%3D%27review%27%5D";
        let obs_declined = "https://api.opensuse.org/search/request?match=%40creator%3D%27freshcrab%27%20and%20state%5B%40name%3D%27declined%27%5D";
        let gitea_search = "https://api.opensuse.org/api/v1/repos/issues/search?type=pulls&state=open&created_by=scarabeusiv&page=1&limit=50";
        let gitea_closed = "https://api.opensuse.org/api/v1/repos/issues/search?type=pulls&state=closed&created_by=scarabeusiv&page=1&limit=50";
        let http = FakeHttpClient::new()
            .with(
                "https://api.opensuse.org/api/v1/user",
                r#"{"login": "scarabeusiv"}"#,
            )
            .with_stalled(obs_search)
            .with_stalled(obs_declined)
            .with_stalled(gitea_search)
            .with_stalled(gitea_closed);
        let scan = InstanceScan {
            instances: vec![Instance {
                alias: "default".to_string(),
                alias_configured: false,
                url: "https://api.opensuse.org".to_string(),
                obs_credentials: Some(geectl::auth::Credentials::Signature {
                    username: "freshcrab".to_string(),
                    key: geectl::auth::SignatureKey::File("id_ed25519".into()),
                }),
                gitea_credentials: Some(geectl::auth::Credentials::Bearer {
                    token: "token".into(),
                }),
                obs_descriptor: None,
                gitea_descriptor: None,
                obs_error: None,
                devel_gitea_credentials: None,
                gitea_error: None,
            }],
            unscannable: Vec::new(),
        };
        let started = std::time::Instant::now();
        let view = run_status_on_with_search_deadline(
            Arc::new(http),
            None,
            40,
            &scan,
            1,
            &missing_queue_path(),
            &missing_config_path(),
            &shipped_ruleset_path(),
        )
        .unwrap();
        assert!(
            started.elapsed() < Duration::from_millis(2900),
            "credential groups ran sequentially: {:?}",
            started.elapsed()
        );
        assert!(
            !view.contains("before the leg started"),
            "follower starved by a shared deadline: {view}"
        );
        assert_eq!(
            view.matches("search deadline reached").count(),
            8,
            "view was: {view}"
        );
        assert!(view.contains("== held filings"), "view was: {view}");
    }

    #[test]
    fn run_status_unrepresentable_search_deadline_errors_instead_of_panicking() {
        // The public entry point takes an arbitrary u64: u64::MAX
        // seconds cannot be represented as an Instant deadline, so
        // it returns a descriptive error instead of panicking on
        // the deadline addition.
        let scan = InstanceScan {
            instances: Vec::new(),
            unscannable: Vec::new(),
        };
        let error = run_status_on_with_search_deadline(
            Arc::new(FakeHttpClient::new()),
            None,
            40,
            &scan,
            u64::MAX,
            &missing_queue_path(),
            &missing_config_path(),
            &shipped_ruleset_path(),
        )
        .unwrap_err();
        assert!(error.contains("search deadline"), "error was: {error}");
    }

    #[test]
    fn fallback_view_orders_declines_first_like_status_view() {
        // Limit 4 over four declines and one open row: selection
        // backfills as decline, decline, open, decline, and the
        // fallback must apply status_view's stable declines-first
        // ordering so a detail timeout does not reorder the rows.
        use geectl::pull_request::{PullRequestEndpoint, PullRequestRef};
        let summary = |id: u64, status: PullRequestStatus| PullRequestSummary {
            reference: PullRequestRef::Obs(id),
            title: "title".to_string(),
            author: "alice".to_string(),
            status,
            source: PullRequestEndpoint {
                repository: "home:alice/foo".to_string(),
                ..PullRequestEndpoint::default()
            },
            target: PullRequestEndpoint {
                repository: "devel:foo/foo".to_string(),
                ..PullRequestEndpoint::default()
            },
            action_count: 1,
        };
        let summaries = vec![
            summary(1, PullRequestStatus::Declined),
            summary(2, PullRequestStatus::Declined),
            summary(3, PullRequestStatus::Declined),
            summary(4, PullRequestStatus::Declined),
            summary(5, PullRequestStatus::Open),
        ];
        let view = fallback_view(
            &summaries,
            4,
            "detail budget reached".to_string(),
            "detail budget reached",
        );
        let references: Vec<&str> = view.rows.iter().map(|row| row.reference.as_str()).collect();
        assert_eq!(references, ["obs:1", "obs:2", "obs:3", "obs:5"]);
    }

    #[test]
    fn run_status_gitea_whoami_resolved_once_per_instance_credential() {
        // The open leg and its serialized closed follower share
        // one instance and credential: the successful whoami is
        // reused, so the follower's search budget does not pay
        // it again.
        let http = Arc::new(
            FakeHttpClient::new()
                .with(
                    "https://src.opensuse.org/api/v1/user",
                    r#"{"login": "scarabeusiv"}"#,
                )
                .with(
                    "https://src.opensuse.org/api/v1/repos/issues/search?type=pulls&state=open&created_by=scarabeusiv&page=1&limit=50",
                    "[]",
                )
                .with(
                    "https://src.opensuse.org/api/v1/repos/issues/search?type=pulls&state=closed&created_by=scarabeusiv&page=1&limit=50",
                    "[]",
                ),
        );
        let scan = InstanceScan {
            instances: vec![Instance {
                alias: "gitea".to_string(),
                alias_configured: false,
                url: "https://src.opensuse.org".to_string(),
                obs_credentials: None,
                gitea_credentials: Some(geectl::auth::Credentials::Bearer {
                    token: "token".into(),
                }),
                obs_descriptor: None,
                gitea_descriptor: None,
                obs_error: None,
                devel_gitea_credentials: None,
                gitea_error: None,
            }],
            unscannable: Vec::new(),
        };
        let view = run_status_on(
            Arc::clone(&http) as Arc<dyn geectl::http::HttpClient + Send + Sync>,
            None,
            40,
            &scan,
            &missing_queue_path(),
            &missing_config_path(),
            &shipped_ruleset_path(),
        )
        .unwrap();
        assert!(view.contains("0 row(s)"), "view was: {view}");
        let whoami_calls = http
            .bearer_gets()
            .iter()
            .chain(http.gets().iter())
            .filter(|url| url.as_str() == "https://src.opensuse.org/api/v1/user")
            .count();
        assert_eq!(whoami_calls, 1, "bearer gets: {:?}", http.bearer_gets());
    }

    #[test]
    fn run_status_detail_budget_is_independent_of_search_deadline() {
        // A 1 s explicit search deadline does not shorten the
        // 4 s detail budget: a stalled STALE lookup is collected
        // against the full detail budget, so the view returns
        // well past the search deadline with the budget warning.
        let search_url = "https://api.opensuse.org/search/request?match=%40creator%3D%27freshcrab%27%20and%20state%5B%40name%3D%27new%27%20or%20%40name%3D%27review%27%5D";
        let collection = "<collection matches=\"1\"><request creator=\"freshcrab\" id=\"1\"><action type=\"submit\"><source package=\"foo\" project=\"home:alice\" /><target package=\"foo\" project=\"openSUSE:Factory\" /></action><state name=\"review\" when=\"2010-12-27T01:36:29\" who=\"alice\" /></request></collection>";
        let http = FakeHttpClient::new()
            .with(search_url, collection)
            .with(
                "https://api.opensuse.org/search/request?match=%40creator%3D%27freshcrab%27%20and%20state%5B%40name%3D%27declined%27%5D",
                "<collection matches=\"0\"></collection>",
            )
            .with_stalled("https://api.opensuse.org/request/1?withhistory=1");
        let started = std::time::Instant::now();
        let view = run_status_on_with_search_deadline(
            Arc::new(http),
            None,
            40,
            &obs_only_scan(None, None),
            1,
            &missing_queue_path(),
            &missing_config_path(),
            &shipped_ruleset_path(),
        )
        .unwrap();
        assert!(
            started.elapsed() >= Duration::from_secs(2),
            "detail budget was shortened by the search deadline: {:?}",
            started.elapsed()
        );
        assert!(view.contains("detail budget reached"), "view was: {view}");
        // A detail failure names no instance itself, so the
        // verdict reason prefixes the alias exactly once.
        assert!(
            view.contains("degraded: forge: default: detail budget reached"),
            "view was: {view}"
        );
    }

    #[test]
    fn status_live_budget_is_seconds() {
        // The whole live phase fits the budget: a serialized
        // open/terminal pair per credential group, each leg on
        // its own deadline, plus detail lookups — in seconds
        // not minutes.
        assert_eq!(
            2 * STATUS_SEARCH_DEADLINE_SECS + STATUS_DETAIL_BUDGET_SECS,
            34
        );
    }

    #[test]
    fn run_status_store_sections_precede_live() {
        // Store sections render first: held filings appear before
        // the live instance header even though the live leg runs.
        let search_url = "https://api.opensuse.org/search/request?match=%40creator%3D%27freshcrab%27%20and%20state%5B%40name%3D%27new%27%20or%20%40name%3D%27review%27%5D";
        let http = FakeHttpClient::new()
            .with(search_url, "<collection matches=\"0\"></collection>")
            .with(
                "https://api.opensuse.org/search/request?match=%40creator%3D%27freshcrab%27%20and%20state%5B%40name%3D%27declined%27%5D",
                "<collection matches=\"0\"></collection>",
            );
        let view = run_status_on(
            Arc::new(http),
            None,
            40,
            &obs_only_scan(None, None),
            &missing_queue_path(),
            &missing_config_path(),
            &shipped_ruleset_path(),
        )
        .unwrap();
        assert!(
            view.find("== held filings").unwrap() < view.find("== default (").unwrap(),
            "view was: {view}"
        );
    }

    use crate::test_support::live;

    /// A queue path no store exists at: the held section reads an
    /// empty queue, so the live-view tests above keep asserting on
    /// the live view alone. Unique per call so parallel tests never
    /// share it.
    fn missing_queue_path() -> String {
        use std::sync::atomic::{AtomicU64, Ordering};
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let n = COUNTER.fetch_add(1, Ordering::SeqCst);
        format!(
            "{}/freshcrab-status-test-queue-{}-{n}.json",
            crate::test_support::test_tmp_root().display(),
            std::process::id()
        )
    }

    /// A config path no file exists at: the caps section reads
    /// the default caps with a warning, so the live-view tests
    /// above keep asserting on the live view alone. Unique per
    /// call so parallel tests never share it.
    fn missing_config_path() -> String {
        use std::sync::atomic::{AtomicU64, Ordering};
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let n = COUNTER.fetch_add(1, Ordering::SeqCst);
        format!(
            "{}/freshcrab-status-test-config-{}-{n}.yaml",
            crate::test_support::test_tmp_root().display(),
            std::process::id()
        )
    }

    fn gate_files() -> BTreeMap<String, String> {
        BTreeMap::from([
            (
                "foo.spec".to_string(),
                "d41d8cd98f00b204e9800998ecf8427e".to_string(),
            ),
            (
                "foo.changes".to_string(),
                "d41d8cd98f00b204e9800998ecf8427e".to_string(),
            ),
        ])
    }

    /// A stamped entry for `foo`: a GREEN gate stamp (build `obs`
    /// + PASS review) over `gate_files`.
    fn stamped_entry() -> QueueEntry {
        let mut entry = QueueEntry::new(
            "foo",
            "1.9",
            "2.0",
            "repology",
            &Target::Factory,
            UpdateKind::Routine,
        );
        assert!(entry.record_gate_green_stamped(
            gate_files(),
            crate::provenance::EvidenceProvenance::Attested,
            crate::test_support::attested_gate_checks()
        ));
        assert!(
            entry.record_gate_identity(&crate::queue::StampIdentity::obs(
                "foo",
                crate::test_support::TEST_SOURCE_SRCMD5,
            ))
        );
        let tree = entry.gate_stamp.as_ref().unwrap().tree.clone();
        assert!(
            entry.record_gate_build_stamped("obs", crate::provenance::EvidenceProvenance::Attested)
        );
        assert!(entry.record_gate_review_stamped(
            &tree[..12],
            crate::test_support::TEST_GRADER_EVIDENCE_DIGEST,
            crate::provenance::EvidenceProvenance::Proven
        ));
        entry
    }

    use crate::test_support::go_verdict;

    fn nogo_verdict(tree: &str) -> OcrVerdict {
        OcrVerdict::no_go(
            tree.to_string(),
            "ocr-run-1".to_string(),
            None,
            "2026-12-09T17:30:00Z".to_string(),
            vec![OcrFinding {
                file: "src/submitter.rs".to_string(),
                line: 632,
                evidence: "verdict leg missing".to_string(),
                grade: OcrGrade::Low,
            }],
        )
        .expect("a NO-GO with one low validates")
    }

    fn submit_filing(tree: String) -> PendingFiling {
        PendingFiling {
            kind: "submit".to_string(),
            source_project: "home:alice:branches:devel:languages:python".to_string(),
            source_packages: vec!["foo".to_string()],
            target_project: "devel:languages:python".to_string(),
            target_releaseproject: None,
            description: "Update foo to 2.0".to_string(),
            changes_entry: "- Update to 2.0".to_string(),
            cves: Vec::new(),
            tree,
            identity: crate::queue::StampIdentity {
                source_revs: [(
                    "foo".to_string(),
                    crate::test_support::TEST_SOURCE_SRCMD5.to_string(),
                )]
                .into_iter()
                .collect(),
                gitea_head_sha: None,
            },
            gitea_owner: None,
            gitea_repo: None,
            gitea_head: None,
            gitea_base: None,
            gitea_title: None,
            retry_after: None,
            validator_refusal_rule: None,
            validator_refusal_count: 0,
        }
    }

    /// Add `entry` to `queue`, record `filing` for it, and mark it
    /// a testing entry, like the dispatcher + submitter do in a
    /// testing run. Returns the filing's tree.
    fn add_held(queue: &mut Queue, entry: QueueEntry, filing: PendingFiling) -> String {
        let package = entry.package.clone();
        let tree = filing.tree.clone();
        queue.add(entry, DedupChecks::none(), &live()).unwrap();
        queue
            .record_pending_filing(&package, filing, &live())
            .unwrap();
        queue.mark_testing_for(&package, "", &live()).unwrap();
        tree
    }

    /// A canned store holding one GREEN held filing for `foo`,
    /// saved to `path`. Returns the filing's tree.
    fn store_with_held_foo(path: &str) -> String {
        let mut queue = Queue::open(path).unwrap();
        let entry = stamped_entry();
        let tree = entry.gate_stamp.as_ref().unwrap().tree.clone();
        let tree = add_held(&mut queue, entry, submit_filing(tree));
        let entry = queue.find("foo").unwrap().clone();
        queue
            .record_daemon_ocr_verdict(
                "foo",
                "",
                crate::test_support::daemon_go_verdict(&entry),
                &tree,
                &live(),
            )
            .unwrap();
        queue.save(&live()).unwrap();
        drop(queue);
        tree
    }

    fn empty_scan() -> InstanceScan {
        InstanceScan {
            instances: Vec::new(),
            unscannable: Vec::new(),
        }
    }

    /// A canned store holding one entry for `foo` escalated for
    /// content silence, frozen at step build with refs, saved to
    /// `path`.
    fn store_with_escalated_foo(path: &str) {
        let mut queue = Queue::open(path).unwrap();
        queue
            .add(
                QueueEntry::new(
                    "foo",
                    "1.0",
                    "1.1",
                    "repology",
                    &Target::Factory,
                    UpdateKind::Routine,
                ),
                DedupChecks::none(),
                &live(),
            )
            .unwrap();
        queue.set_status("foo", "in_progress", &live()).unwrap();
        queue.lock_entry("foo", "worker-1", 1000, &live()).unwrap();
        queue
            .heartbeat_entry(
                "foo",
                Some("validate".to_string()),
                crate::queue::HandoffProgress {
                    branch_project: Some("home:foo:branches:bar".to_string()),
                    gate_stamp_tree: Some("deadbeef".to_string()),
                    identity: Default::default(),
                    pending_filing: false,
                },
                1000,
                &live(),
            )
            .unwrap();
        queue
            .heartbeat_entry(
                "foo",
                None,
                crate::queue::HandoffProgress::default(),
                4600,
                &live(),
            )
            .unwrap();
        assert_eq!(queue.escalate_content_silence(4600, &live()).unwrap(), 1);
        queue.save(&live()).unwrap();
        drop(queue);
    }

    #[test]
    fn escalated_section_lists_a_content_silence_escalation() {
        // The section pins against a canned store: one entry
        // escalated for content silence renders with its frozen
        // step and refs in the reason.
        let path = missing_queue_path();
        store_with_escalated_foo(&path);
        let view = run_status_on(
            Arc::new(FakeHttpClient::new()),
            None,
            40,
            &empty_scan(),
            &path,
            &missing_config_path(),
            &shipped_ruleset_path(),
        )
        .unwrap();
        assert!(
            view.contains("== escalated (store-read from"),
            "escalated section missing; view was: {view}"
        );
        assert!(
            view.contains("foo escalated"),
            "escalated row missing; view was: {view}"
        );
        assert!(
            view.contains("frozen at step 'validate'"),
            "frozen step missing; view was: {view}"
        );
        assert!(
            view.contains("branch project home:foo:branches:bar"),
            "frozen refs missing; view was: {view}"
        );
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn unknown_items_section_renders_none_when_empty() {
        let path = missing_queue_path();
        let mut queue = Queue::open(&path).unwrap();
        queue.save(&live()).unwrap();
        drop(queue);
        let view = run_status_on(
            Arc::new(FakeHttpClient::new()),
            None,
            40,
            &empty_scan(),
            &path,
            &missing_config_path(),
            &shipped_ruleset_path(),
        )
        .unwrap();
        assert!(
            view.contains("== unknown items needing human review (store-read from"),
            "unknown-items section missing; view was: {view}"
        );
        assert_eq!(
            view.matches("== unknown items needing human review")
                .count(),
            1,
            "unknown-items section rendered more than once; view was: {view}"
        );
        assert!(
            view.contains("none need human review"),
            "empty unknown-items section missing; view was: {view}"
        );
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn unknown_items_section_lists_a_listed_item() {
        let path = missing_queue_path();
        let mut queue = Queue::open(&path).unwrap();
        queue.merge_unknown_items(
            "default",
            &[crate::discovery::UnknownItem {
                handle: "obs:1".to_string(),
                target: "home:alice/foo".to_string(),
                reason: "target repository is not project/package".to_string(),
            }],
            &std::collections::BTreeSet::from(["obs:1".to_string()]),
            true,
            "2026-12-14T15:00:00Z",
            &live(),
        );
        queue.save(&live()).unwrap();
        drop(queue);
        let view = run_status_on(
            Arc::new(FakeHttpClient::new()),
            None,
            40,
            &empty_scan(),
            &path,
            &missing_config_path(),
            &shipped_ruleset_path(),
        )
        .unwrap();
        assert!(
            view.contains(
                "default:obs:1 (home:alice/foo): target repository is not project/package"
            ),
            "listed unknown item missing; view was: {view}"
        );
        assert_eq!(
            view.matches("== unknown items needing human review")
                .count(),
            1,
            "unknown-items section rendered more than once; view was: {view}"
        );
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn unknown_item_row_scrubs_reason_like_served_surfaces() {
        let item = UnknownItemRecord {
            key: "default:obs:1".to_string(),
            alias: "default".to_string(),
            target: "home:alice/foo".to_string(),
            reason: "OCR NO-GO on tree abc: SECRET finding excerpt".to_string(),
            first_seen: String::new(),
            last_seen: String::new(),
        };
        assert_eq!(
            unknown_item_row(&item),
            "default:obs:1 (home:alice/foo): OCR NO-GO (see OCR findings)"
        );
        assert!(!unknown_item_row(&item).contains("SECRET"));
        // Ordinary discovery text crosses verbatim.
        let ordinary = UnknownItemRecord {
            reason: "target repository is not project/package".to_string(),
            ..item
        };
        assert_eq!(
            unknown_item_row(&ordinary),
            "default:obs:1 (home:alice/foo): target repository is not project/package"
        );
    }

    #[test]
    fn escalated_section_renders_none_when_empty() {
        let path = missing_queue_path();
        let view = run_status_on(
            Arc::new(FakeHttpClient::new()),
            None,
            40,
            &empty_scan(),
            &path,
            &missing_config_path(),
            &shipped_ruleset_path(),
        )
        .unwrap();
        assert!(
            view.contains("== escalated (store-read from"),
            "escalated section missing; view was: {view}"
        );
        assert!(
            view.contains("none escalated"),
            "empty escalated section missing; view was: {view}"
        );
    }

    fn store_with_escalated_review_record(path: &str) {
        let mut store = Queue::open(path).unwrap();
        let mut queue = ReviewQueue::new(&mut store);
        queue.upsert(ReviewRecord::new(
            "obs:123", "default", "obs", "bump foo", "someone", None,
        ));
        queue
            .lock_record("default", "obs:123", "worker-1", 1000, &live())
            .unwrap();
        assert!(queue.heartbeat_record(
            "default",
            "obs:123",
            Some("follow-up".to_string()),
            crate::queue::HandoffProgress {
                branch_project: Some("home:fluff:branches:obs:123".to_string()),
                gate_stamp_tree: Some("def456".to_string()),
                identity: Default::default(),
                pending_filing: false,
            },
            1000,
            &live()
        ));
        assert!(queue.heartbeat_record(
            "default",
            "obs:123",
            None,
            crate::queue::HandoffProgress::default(),
            4600,
            &live()
        ));
        assert_eq!(queue.escalate_content_silence_records(4600, &live()), 1);
        queue.save(&live()).unwrap();
    }

    #[test]
    fn escalated_section_lists_a_review_content_silence_escalation() {
        // The section pins against a canned store: one review
        // record escalated for content silence renders with its
        // instance, reference, frozen step and refs in the reason.
        let path = missing_queue_path();
        store_with_escalated_review_record(&path);
        let view = run_status_on(
            Arc::new(FakeHttpClient::new()),
            None,
            40,
            &empty_scan(),
            &path,
            &missing_config_path(),
            &shipped_ruleset_path(),
        )
        .unwrap();
        assert!(
            view.contains("== escalated (store-read from"),
            "escalated section missing; view was: {view}"
        );
        assert!(
            view.contains("default obs:123 escalated"),
            "escalated review row missing; view was: {view}"
        );
        assert!(
            view.contains("frozen at step 'follow-up'"),
            "frozen step missing; view was: {view}"
        );
        assert!(
            view.contains("branch project home:fluff:branches:obs:123"),
            "frozen refs missing; view was: {view}"
        );
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn escalated_section_packages_filter_narrows_entries_only() {
        // `--packages` scopes the entry rows: an escalated entry
        // for another package drops out, while an escalated review
        // record — records carry no package — still renders.
        let path = missing_queue_path();
        store_with_escalated_foo(&path);
        store_with_escalated_review_record(&path);
        let view = run_status_on(
            Arc::new(FakeHttpClient::new()),
            Some(&["bar".to_string()]),
            40,
            &empty_scan(),
            &path,
            &missing_config_path(),
            &shipped_ruleset_path(),
        )
        .unwrap();
        assert!(
            !view.contains("foo escalated"),
            "entry for another package leaked through the filter; view was: {view}"
        );
        assert!(
            view.contains("default obs:123 escalated"),
            "escalated review record missing under --packages; view was: {view}"
        );
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(format!("{path}.lock"));
    }

    /// A canned store holding one locked updater entry for
    /// `foo` (step build, branch + tree refs, filing pending) and
    /// one locked review record (step comment, tree ref), saved to
    /// `path`.
    fn store_with_in_progress(path: &str) {
        let mut queue = Queue::open(path).unwrap();
        queue
            .add(
                QueueEntry::new(
                    "foo",
                    "1.0",
                    "1.1",
                    "repology",
                    &Target::Factory,
                    UpdateKind::Routine,
                ),
                DedupChecks::none(),
                &live(),
            )
            .unwrap();
        queue.set_status("foo", "in_progress", &live()).unwrap();
        queue.lock_entry("foo", "worker-1", 1000, &live()).unwrap();
        queue
            .heartbeat_entry(
                "foo",
                Some("build".to_string()),
                crate::queue::HandoffProgress {
                    branch_project: Some("home:foo:branches:bar".to_string()),
                    gate_stamp_tree: Some("deadbeefcafebabe".to_string()),
                    identity: Default::default(),
                    pending_filing: true,
                },
                1000,
                &live(),
            )
            .unwrap();
        let mut records = ReviewQueue::new(&mut queue);
        records.upsert(ReviewRecord::new(
            "obs:42",
            "default",
            "obs",
            "Some title",
            "author",
            None,
        ));
        records
            .lock_record("default", "obs:42", "worker-2", 1000, &live())
            .unwrap();
        records.heartbeat_record(
            "default",
            "obs:42",
            Some("comment".to_string()),
            crate::queue::HandoffProgress {
                branch_project: None,
                gate_stamp_tree: Some("0123456789abcdef".to_string()),
                identity: Default::default(),
                pending_filing: false,
            },
            1000,
            &live(),
        );
        records.save(&live()).unwrap();
        drop(records);
        queue.save(&live()).unwrap();
        drop(queue);
    }

    /// A canned store holding one locked updater entry for `foo`
    /// that reached no step and produced no refs, saved to `path`.
    fn store_with_locked_no_progress(path: &str) {
        let mut queue = Queue::open(path).unwrap();
        queue
            .add(
                QueueEntry::new(
                    "foo",
                    "1.0",
                    "1.1",
                    "repology",
                    &Target::Factory,
                    UpdateKind::Routine,
                ),
                DedupChecks::none(),
                &live(),
            )
            .unwrap();
        queue.set_status("foo", "in_progress", &live()).unwrap();
        queue.lock_entry("foo", "worker-1", 1000, &live()).unwrap();
        queue.save(&live()).unwrap();
        drop(queue);
    }

    /// A canned store holding one escalated review record for
    /// `obs:42` with `reason`, saved to `path`.
    fn store_with_parked_record(path: &str, reason: &str) {
        let mut queue = Queue::open(path).unwrap();
        let mut records = ReviewQueue::new(&mut queue);
        records.upsert(ReviewRecord::new(
            "obs:42",
            "default",
            "obs",
            "Some title",
            "author",
            None,
        ));
        records.escalate("default", "obs:42", reason, None, "fp-1");
        records.save(&live()).unwrap();
        drop(records);
        queue.save(&live()).unwrap();
        drop(queue);
    }

    /// A canned store holding one listed unknown item for
    /// `default:obs:59129`, saved to `path`.
    fn store_with_unknown_items(path: &str) {
        let mut queue = Queue::open(path).unwrap();
        queue.merge_unknown_items(
            "default",
            &[crate::discovery::UnknownItem {
                handle: "obs:59129".to_string(),
                target: "home:alice/ptest".to_string(),
                reason: "target repository is not project/package".to_string(),
            }],
            &std::collections::BTreeSet::new(),
            true,
            "2026-12-14T15:00:00Z",
            &live(),
        );
        queue.save(&live()).unwrap();
        drop(queue);
    }

    #[test]
    fn unknown_items_section_lists_entries_with_id_target_and_reason() {
        // The section is a human-review summary: the count, the
        // plain sentence, and one row per item with its id, target
        // and reason, so a human can triage them.
        let path = missing_queue_path();
        store_with_unknown_items(&path);
        let view = run_status_on(
            Arc::new(FakeHttpClient::new()),
            None,
            40,
            &empty_scan(),
            &path,
            &missing_config_path(),
            &shipped_ruleset_path(),
        )
        .unwrap();
        assert!(
            view.contains("== unknown items needing human review (store-read from"),
            "unknown-items section missing; view was: {view}"
        );
        assert_eq!(
            view.matches("== unknown items needing human review")
                .count(),
            1,
            "unknown-items section rendered more than once; view was: {view}"
        );
        assert!(
            view.contains("1 need human review"),
            "count missing; view was: {view}"
        );
        assert!(
            view.contains(
                "we parsed your queue and these 1 need human review because they could not be classified:"
            ),
            "summary sentence missing; view was: {view}"
        );
        assert!(
            view.contains(
                "default:obs:59129 (home:alice/ptest): target repository is not project/package"
            ),
            "unknown-item row missing; view was: {view}"
        );
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn lock_staleness_label_names_stale_and_reclaimable_with_ages() {
        // Live lock: no label. No progress past the worker
        // limit: stale with the progress age. Held past the
        // reclaim bound as well: reclaimable with both ages.
        let now = 1_000_000;
        let mut lock = ItemLock::new("worker", now - 60);
        assert_eq!(lock_staleness_label(&lock, now), None);
        lock.last_progress_at = (now - 45 * 60).to_string();
        assert_eq!(
            lock_staleness_label(&lock, now).as_deref(),
            Some("stale lock (no progress for 45m)")
        );
        lock.locked_at = (now - 3 * 3600).to_string();
        lock.last_progress_at = (now - 2 * 3600).to_string();
        assert_eq!(
            lock_staleness_label(&lock, now).as_deref(),
            Some("reclaimable lock (held 3h, no progress for 2h)")
        );
    }

    #[test]
    fn in_progress_section_lists_locked_items_with_step_and_refs() {
        // The section pins against a canned store: a locked entry
        // and a locked record render with the holder, the step
        // reached, and the refs produced.
        let path = missing_queue_path();
        store_with_in_progress(&path);
        let view = run_status_on(
            Arc::new(FakeHttpClient::new()),
            None,
            40,
            &empty_scan(),
            &path,
            &missing_config_path(),
            &shipped_ruleset_path(),
        )
        .unwrap();
        assert!(
            view.contains("== in progress (store-read from"),
            "in progress section missing; view was: {view}"
        );
        assert!(
            view.contains("foo in progress"),
            "in-progress entry row missing; view was: {view}"
        );
        assert!(
            view.contains("held by worker-1"),
            "lock holder missing; view was: {view}"
        );
        assert!(
            view.contains("step build"),
            "entry step missing; view was: {view}"
        );
        assert!(
            view.contains("branch home:foo:branches:bar"),
            "entry branch ref missing; view was: {view}"
        );
        assert!(
            view.contains("tree deadbeefcafe"),
            "entry tree ref missing or untruncated; view was: {view}"
        );
        assert!(
            view.contains("filing pending"),
            "pending filing missing; view was: {view}"
        );
        assert!(
            view.contains("default obs:42 in progress"),
            "in-progress record row missing; view was: {view}"
        );
        assert!(
            view.contains("held by worker-2"),
            "record lock holder missing; view was: {view}"
        );
        assert!(
            view.contains("step comment"),
            "record step missing; view was: {view}"
        );
        assert!(
            view.contains("tree 0123456789ab"),
            "record tree ref missing or untruncated; view was: {view}"
        );
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn in_progress_section_names_a_lock_with_no_step_or_refs() {
        // A lock that reached no step and produced no refs reads
        // as such, never as an empty step or an empty refs field.
        let path = missing_queue_path();
        store_with_locked_no_progress(&path);
        let view = run_status_on(
            Arc::new(FakeHttpClient::new()),
            None,
            40,
            &empty_scan(),
            &path,
            &missing_config_path(),
            &shipped_ruleset_path(),
        )
        .unwrap();
        assert!(
            view.contains("foo in progress"),
            "in-progress entry row missing; view was: {view}"
        );
        assert!(
            view.contains("no step yet"),
            "missing step not named; view was: {view}"
        );
        assert!(
            view.contains("no refs yet"),
            "missing refs not named; view was: {view}"
        );
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn in_progress_section_renders_none_when_empty() {
        let path = missing_queue_path();
        let view = run_status_on(
            Arc::new(FakeHttpClient::new()),
            None,
            40,
            &empty_scan(),
            &path,
            &missing_config_path(),
            &shipped_ruleset_path(),
        )
        .unwrap();
        assert!(
            view.contains("== in progress (store-read from"),
            "in progress section missing; view was: {view}"
        );
        assert!(
            view.contains("none in progress"),
            "empty in progress section missing; view was: {view}"
        );
    }

    #[test]
    fn parked_section_lists_a_reconcile_candidate_with_its_intent() {
        // The section pins against a canned store: a record parked
        // over a crash-window intent renders as a reconcile
        // candidate with the intent the pass will re-read for.
        let path = missing_queue_path();
        store_with_parked_record(
            &path,
            "unreconciled action intent: follow-up write on obs:42",
        );
        let view = run_status_on(
            Arc::new(FakeHttpClient::new()),
            None,
            40,
            &empty_scan(),
            &path,
            &missing_config_path(),
            &shipped_ruleset_path(),
        )
        .unwrap();
        assert!(
            view.contains("== parked (store-read from"),
            "parked section missing; view was: {view}"
        );
        assert!(
            view.contains("default obs:42 parked"),
            "parked record row missing; view was: {view}"
        );
        assert!(
            view.contains("intent follow-up write on obs:42"),
            "parked intent missing; view was: {view}"
        );
        assert!(
            view.contains("reconcile candidate"),
            "reconcile candidacy missing; view was: {view}"
        );
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn parked_section_lists_a_non_candidate_with_its_reason() {
        // A deterministic pre-write failure carries no follow-up
        // intent, so the record is no reconcile candidate: the row
        // names that and shows the reason it stays parked.
        let path = missing_queue_path();
        store_with_parked_record(&path, "follow-up write invalid: comment body too long");
        let view = run_status_on(
            Arc::new(FakeHttpClient::new()),
            None,
            40,
            &empty_scan(),
            &path,
            &missing_config_path(),
            &shipped_ruleset_path(),
        )
        .unwrap();
        assert!(
            view.contains("default obs:42 parked"),
            "parked record row missing; view was: {view}"
        );
        assert!(
            view.contains("no follow-up intent"),
            "non-candidate not named; view was: {view}"
        );
        assert!(
            view.contains("follow-up write invalid: comment body too long"),
            "park reason missing; view was: {view}"
        );
        assert!(
            !view.contains("reconcile candidate"),
            "non-candidate must not read as a candidate; view was: {view}"
        );
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn parked_section_renders_none_when_empty() {
        let path = missing_queue_path();
        let view = run_status_on(
            Arc::new(FakeHttpClient::new()),
            None,
            40,
            &empty_scan(),
            &path,
            &missing_config_path(),
            &shipped_ruleset_path(),
        )
        .unwrap();
        assert!(
            view.contains("== parked (store-read from"),
            "parked section missing; view was: {view}"
        );
        assert!(
            view.contains("none parked"),
            "empty parked section missing; view was: {view}"
        );
    }

    /// A canned store holding one record on a missing instance
    /// (`gone`) and one on a present instance (`default`), for
    /// the orphaned-section tests.
    fn store_with_orphaned_record(path: &str) {
        let mut queue = Queue::open(path).unwrap();
        let mut records = ReviewQueue::new(&mut queue);
        records.upsert(ReviewRecord::new(
            "obs:42",
            "gone",
            "obs",
            "Some title",
            "author",
            None,
        ));
        records.upsert(ReviewRecord::new(
            "obs:43",
            "default",
            "obs",
            "Other title",
            "author",
            None,
        ));
        records.save(&live()).unwrap();
        drop(records);
        queue.save(&live()).unwrap();
        drop(queue);
    }

    /// A scan with one present instance (`default`, no
    /// credentials — its live legs are skipped, which the
    /// store-read sections ignore) and no unscannable entries.
    fn scan_with_default() -> InstanceScan {
        InstanceScan {
            instances: vec![Instance {
                alias: "default".to_string(),
                alias_configured: false,
                url: "https://api.opensuse.org".to_string(),
                obs_credentials: None,
                gitea_credentials: None,
                obs_descriptor: None,
                gitea_descriptor: None,
                obs_error: None,
                devel_gitea_credentials: None,
                gitea_error: None,
            }],
            unscannable: Vec::new(),
        }
    }

    #[test]
    fn orphaned_section_lists_records_on_a_missing_instance() {
        // The section pins against a canned store: a record whose
        // instance left the scan renders under the missing
        // instance, while a record on a present instance does not.
        let path = missing_queue_path();
        store_with_orphaned_record(&path);
        // A real (empty) config: the orphan call needs the
        // configured hosts, so a missing config warns and renders
        // no section instead of listing.
        let config_path = missing_config_path();
        std::fs::write(&config_path, "").unwrap();
        let view = run_status_on(
            Arc::new(FakeHttpClient::new()),
            None,
            40,
            &scan_with_default(),
            &path,
            &config_path,
            &shipped_ruleset_path(),
        )
        .unwrap();
        assert!(
            view.contains("== orphaned (store-read from"),
            "orphaned section missing; view was: {view}"
        );
        assert!(
            view.contains("gone obs:42 orphaned"),
            "orphaned record row missing; view was: {view}"
        );
        assert!(
            !view.contains("default obs:43 orphaned"),
            "present-instance record must not read as orphaned; view was: {view}"
        );
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(format!("{path}.lock"));
        let _ = std::fs::remove_file(&config_path);
    }

    #[test]
    fn orphaned_section_ignores_terminal_and_unscannable_instances() {
        // A terminal record on a missing instance is decided, not
        // orphaned; a record on an unscannable instance is still
        // configured (just unreadable), so it is not orphaned
        // either.
        let path = missing_queue_path();
        let mut queue = Queue::open(&path).unwrap();
        let mut records = ReviewQueue::new(&mut queue);
        records.upsert(ReviewRecord::new(
            "obs:44",
            "gone",
            "obs",
            "Terminal title",
            "author",
            None,
        ));
        records.mark_terminal("gone", "obs:44");
        records.upsert(ReviewRecord::new(
            "obs:45",
            "broken",
            "obs",
            "Unscannable title",
            "author",
            None,
        ));
        records.save(&live()).unwrap();
        drop(records);
        queue.save(&live()).unwrap();
        drop(queue);
        let scan = InstanceScan {
            instances: vec![Instance {
                alias: "default".to_string(),
                alias_configured: false,
                url: "https://api.opensuse.org".to_string(),
                obs_credentials: None,
                gitea_credentials: None,
                obs_descriptor: None,
                gitea_descriptor: None,
                obs_error: None,
                devel_gitea_credentials: None,
                gitea_error: None,
            }],
            unscannable: vec![(
                "broken".to_string(),
                "no OBS credentials and no Gitea token configured for this instance".to_string(),
            )],
        };
        // A real (empty) config: the orphan call needs the
        // configured hosts, so a missing config warns and renders
        // no section instead of listing.
        let config_path = missing_config_path();
        std::fs::write(&config_path, "").unwrap();
        let view = run_status_on(
            Arc::new(FakeHttpClient::new()),
            None,
            40,
            &scan,
            &path,
            &config_path,
            &shipped_ruleset_path(),
        )
        .unwrap();
        assert!(
            view.contains("none orphaned"),
            "terminal and unscannable records must not orphan; view was: {view}"
        );
        assert!(
            !view.contains("gone obs:44 orphaned"),
            "terminal record must not read as orphaned; view was: {view}"
        );
        assert!(
            !view.contains("broken obs:45 orphaned"),
            "unscannable-instance record must not read as orphaned; view was: {view}"
        );
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(format!("{path}.lock"));
        let _ = std::fs::remove_file(&config_path);
    }

    #[test]
    fn orphaned_section_renders_none_when_empty() {
        let path = missing_queue_path();
        // A real (empty) config: the orphan call needs the
        // configured hosts, so a missing config warns and renders
        // no section instead of "none orphaned".
        let config_path = missing_config_path();
        std::fs::write(&config_path, "").unwrap();
        let view = run_status_on(
            Arc::new(FakeHttpClient::new()),
            None,
            40,
            &empty_scan(),
            &path,
            &config_path,
            &shipped_ruleset_path(),
        )
        .unwrap();
        assert!(
            view.contains("== orphaned (store-read from"),
            "orphaned section missing; view was: {view}"
        );
        assert!(
            view.contains("none orphaned"),
            "empty orphaned section missing; view was: {view}"
        );
        let _ = std::fs::remove_file(&config_path);
    }

    /// A canned store holding review records with credential
    /// references: two OBS records on `gone` (one naming its
    /// source, one with an empty reference), one GitHub record on
    /// the removed host `ghe.example.com`, one GitHub record on
    /// the configured host `github.com`, one bug record on
    /// `bugzilla.opensuse.org`, and one OBS record on the present
    /// instance `default`.
    fn store_with_credential_refs(path: &str) {
        let mut queue = Queue::open(path).unwrap();
        let mut records = ReviewQueue::new(&mut queue);
        let mut obs_gone = ReviewRecord::new("obs:42", "gone", "obs", "Gone title", "author", None);
        obs_gone.credential_ref = "obs:gone:GEECTL_OBS_USERNAME_GONE".to_string();
        records.upsert(obs_gone);
        let mut obs_gone_empty =
            ReviewRecord::new("obs:43", "gone", "obs", "Gone title two", "author", None);
        obs_gone_empty.credential_ref = String::new();
        records.upsert(obs_gone_empty);
        let mut github_gone = ReviewRecord::new(
            "github:org/repo#7",
            "ghe.example.com",
            "github",
            "Gone GitHub title",
            "author",
            None,
        );
        github_gone.credential_ref =
            "github:ghe.example.com:GITHUB_TOKEN_GHE_EXAMPLE_COM".to_string();
        records.upsert(github_gone);
        let mut github_kept = ReviewRecord::new(
            "github:org/other#8",
            "github.com",
            "github",
            "Kept GitHub title",
            "author",
            None,
        );
        github_kept.credential_ref = "github:github.com:GITHUB_TOKEN".to_string();
        records.upsert(github_kept);
        let mut bug_kept = ReviewRecord::new(
            "bugzilla:1234567",
            "bugzilla.opensuse.org",
            "bugwarden",
            "Kept bug title",
            "author",
            None,
        );
        bug_kept.credential_ref = String::new();
        records.upsert(bug_kept);
        let mut obs_kept =
            ReviewRecord::new("obs:44", "default", "obs", "Kept title", "author", None);
        obs_kept.credential_ref = "obs:default:GEECTL_OBS_USERNAME".to_string();
        records.upsert(obs_kept);
        records.save(&live()).unwrap();
        drop(records);
        queue.save(&live()).unwrap();
        drop(queue);
    }

    #[test]
    fn status_shows_credential_source_per_live_instance() {
        // The live header names the credential source its
        // records' references name, per backend, sorted — and
        // nothing when no record names one.
        let path = missing_queue_path();
        let mut queue = Queue::open(&path).unwrap();
        let mut records = ReviewQueue::new(&mut queue);
        let mut obs = ReviewRecord::new("obs:42", "default", "obs", "Some title", "author", None);
        obs.credential_ref = "obs:default:GEECTL_OBS_USERNAME".to_string();
        records.upsert(obs);
        let mut gitea = ReviewRecord::new(
            "gitea:org/repo#7",
            "default",
            "gitea",
            "Gitea title",
            "author",
            None,
        );
        gitea.credential_ref = "gitea:default:GEECTL_GITEA_TOKEN".to_string();
        records.upsert(gitea);
        let mut stale =
            ReviewRecord::new("obs:43", "default", "obs", "Stale title", "author", None);
        stale.credential_ref = String::new();
        records.upsert(stale);
        records.save(&live()).unwrap();
        drop(records);
        queue.save(&live()).unwrap();
        drop(queue);
        let config_path = missing_config_path();
        std::fs::write(&config_path, "").unwrap();
        let view = run_status_on(
            Arc::new(FakeHttpClient::new()),
            None,
            40,
            &scan_with_default(),
            &path,
            &config_path,
            &shipped_ruleset_path(),
        )
        .unwrap();
        assert!(
            view.contains("credential source: gitea GEECTL_GITEA_TOKEN, obs GEECTL_OBS_USERNAME"),
            "credential source row missing; view was: {view}"
        );
        assert!(
            !view.contains("credential source: unknown"),
            "a named source must not read as unknown; view was: {view}"
        );
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(format!("{path}.lock"));
        let _ = std::fs::remove_file(&config_path);
    }

    #[test]
    fn status_shows_unknown_credential_source_without_records() {
        // An instance with no records names no source: the row
        // reads unknown instead of guessing.
        let config_path = missing_config_path();
        std::fs::write(&config_path, "").unwrap();
        let view = run_status_on(
            Arc::new(FakeHttpClient::new()),
            None,
            40,
            &scan_with_default(),
            &missing_queue_path(),
            &config_path,
            &shipped_ruleset_path(),
        )
        .unwrap();
        assert!(
            view.contains("credential source: unknown"),
            "unknown credential source row missing; view was: {view}"
        );
        let _ = std::fs::remove_file(&config_path);
    }

    #[test]
    fn status_strips_newlines_from_the_live_credential_source_row() {
        // A newline in a credential source name must not forge a
        // row in the view: the live row renders stripped, like
        // the orphaned row.
        let path = missing_queue_path();
        let mut queue = Queue::open(&path).unwrap();
        let mut records = ReviewQueue::new(&mut queue);
        let mut obs = ReviewRecord::new("obs:42", "default", "obs", "Some title", "author", None);
        obs.credential_ref = "obs:default:GEECTL_OBS_USER\nFORGED-ROW".to_string();
        records.upsert(obs);
        records.save(&live()).unwrap();
        drop(records);
        queue.save(&live()).unwrap();
        drop(queue);
        let config_path = missing_config_path();
        std::fs::write(&config_path, "").unwrap();
        let view = run_status_on(
            Arc::new(FakeHttpClient::new()),
            None,
            40,
            &scan_with_default(),
            &path,
            &config_path,
            &shipped_ruleset_path(),
        )
        .unwrap();
        assert!(
            view.contains("credential source: obs GEECTL_OBS_USERFORGED-ROW"),
            "stripped credential source row missing; view was: {view}"
        );
        assert!(
            !view.lines().any(|line| line.trim() == "FORGED-ROW"),
            "a newline in the source forged a row; view was: {view}"
        );
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(format!("{path}.lock"));
        let _ = std::fs::remove_file(&config_path);
    }

    #[test]
    fn credential_ref_source_names_nothing_for_a_malformed_reference() {
        // Missing parts, an empty forge, or an empty source name
        // nothing: the row reads unknown instead of rendering a
        // half-parsed reference.
        assert_eq!(credential_ref_source(""), None);
        assert_eq!(credential_ref_source("obs"), None);
        assert_eq!(credential_ref_source("obs:default"), None);
        assert_eq!(credential_ref_source(":default:GEECTL_OBS_USERNAME"), None);
        assert_eq!(credential_ref_source("obs:default:"), None);
        assert_eq!(
            credential_ref_source("obs:default:GEECTL_OBS_USERNAME"),
            Some(("obs".to_string(), "GEECTL_OBS_USERNAME".to_string()))
        );
    }

    #[test]
    fn orphaned_section_counts_per_missing_instance_with_sources() {
        // The orphan line per missing instance carries its orphan
        // count and the credential source its records name. A
        // GitHub record on a configured host is not orphaned, nor
        // is a bug record on the configured Bugzilla host — only
        // hosts that left the config orphan.
        let path = missing_queue_path();
        store_with_credential_refs(&path);
        let config_path = missing_config_path();
        std::fs::write(
            &config_path,
            "forges:\n  - github:github.com\n  - bugwarden\n",
        )
        .unwrap();
        let view = run_status_on(
            Arc::new(FakeHttpClient::new()),
            None,
            40,
            &scan_with_default(),
            &path,
            &config_path,
            &shipped_ruleset_path(),
        )
        .unwrap();
        assert!(
            view.contains("== orphaned (store-read from"),
            "orphaned section missing; view was: {view}"
        );
        assert!(
            view.contains("3 orphaned on 2 missing instance(s)"),
            "orphan header count missing; view was: {view}"
        );
        assert!(
            view.contains(
                "orphaned instance ghe.example.com: 1 record(s), credential source: github GITHUB_TOKEN_GHE_EXAMPLE_COM"
            ),
            "removed-host orphan line missing; view was: {view}"
        );
        assert!(
            view.contains(
                "orphaned instance gone: 2 record(s), credential source: obs GEECTL_OBS_USERNAME_GONE"
            ),
            "gone-instance orphan line missing; view was: {view}"
        );
        assert!(
            !view.contains("orphaned instance github.com"),
            "configured-host record must not read as orphaned; view was: {view}"
        );
        assert!(
            !view.contains("orphaned instance bugzilla.opensuse.org"),
            "configured-Bugzilla record must not read as orphaned; view was: {view}"
        );
        assert!(
            !view.contains("orphaned instance default"),
            "present-instance record must not read as orphaned; view was: {view}"
        );
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(format!("{path}.lock"));
        let _ = std::fs::remove_file(&config_path);
    }

    #[test]
    fn orphaned_section_with_missing_config_warns_without_false_orphans() {
        // Without a config the orphan call cannot be made: the
        // section warns and renders no orphan lines, instead of
        // reading every GitHub record as orphaned on the
        // defaults' empty forges.
        let path = missing_queue_path();
        store_with_credential_refs(&path);
        let view = run_status_on(
            Arc::new(FakeHttpClient::new()),
            None,
            40,
            &scan_with_default(),
            &path,
            &missing_config_path(),
            &shipped_ruleset_path(),
        )
        .unwrap();
        assert!(
            view.contains("orphaned unreadable: config unreadable"),
            "missing-config warning missing; view was: {view}"
        );
        assert!(
            !view.contains("orphaned instance "),
            "no orphan lines may render without a config; view was: {view}"
        );
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn orphaned_section_warns_on_an_unreadable_store() {
        // A corrupt store warns in the view and the live view
        // still renders: a broken store must not take the live
        // view down with it.
        let path = missing_queue_path();
        std::fs::write(&path, "not json").unwrap();
        let view = run_status_on(
            Arc::new(FakeHttpClient::new()),
            None,
            40,
            &empty_scan(),
            &path,
            &missing_config_path(),
            &shipped_ruleset_path(),
        )
        .unwrap();
        assert!(view.contains("no scannable instances"), "view was: {view}");
        assert!(
            view.contains("warning: orphaned unreadable (see verdict"),
            "view was: {view}"
        );
        let _ = std::fs::remove_file(&path);
    }

    /// A canned store holding a last-cycle dispatch record:
    /// two dispatched and one skipped on obs/default, one skipped
    /// on obs/other, at epoch 0.
    fn store_with_last_cycle_dispatch(path: &str) {
        let mut queue = Queue::open(path).unwrap();
        queue.record_last_cycle_dispatch(
            0,
            std::collections::BTreeMap::from([
                (
                    "obs/default".to_string(),
                    crate::dispatcher::ForgeDispatchCounts {
                        dispatched: 2,
                        skipped: 1,
                        cap_stopped: 0,
                    },
                ),
                (
                    "obs/other".to_string(),
                    crate::dispatcher::ForgeDispatchCounts {
                        dispatched: 0,
                        skipped: 1,
                        cap_stopped: 0,
                    },
                ),
            ]),
            &live(),
        );
        queue.save(&live()).unwrap();
        drop(queue);
    }

    #[test]
    fn format_cycle_time_renders_epoch_zero_as_rfc3339() {
        assert_eq!(format_cycle_time("0"), "1970-01-01T00:00:00Z");
    }

    #[test]
    fn format_cycle_time_passes_through_an_unparsable_value() {
        assert_eq!(format_cycle_time("not a time"), "not a time");
    }

    #[test]
    fn format_cycle_time_passes_through_an_out_of_range_value() {
        // An integer that parses but is no real time (past year
        // 9999) renders as-is, like any other unparsable value.
        assert_eq!(format_cycle_time("253402300800"), "253402300800");
    }

    #[test]
    fn last_cycle_dispatch_section_lists_per_forge_counts() {
        // The section pins against a canned store: the counts the
        // last cycle recorded render per (forge, instance) with
        // the cycle time, in the same shape as the cycle log line.
        let path = missing_queue_path();
        store_with_last_cycle_dispatch(&path);
        let view = run_status_on(
            Arc::new(FakeHttpClient::new()),
            None,
            40,
            &empty_scan(),
            &path,
            &missing_config_path(),
            &shipped_ruleset_path(),
        )
        .unwrap();
        assert!(
            view.contains("== last cycle dispatch (store-read from"),
            "last cycle dispatch section missing; view was: {view}"
        );
        assert!(
            view.contains("), counts last changed at 1970-01-01T00:00:00Z"),
            "counts-last-changed header missing; view was: {view}"
        );
        assert!(
            view.contains("obs/default dispatched 2 skipped 1 cap-stopped 0"),
            "obs/default counts missing; view was: {view}"
        );
        assert!(
            view.contains("obs/other dispatched 0 skipped 1"),
            "obs/other counts missing; view was: {view}"
        );
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn last_cycle_dispatch_section_renders_none_when_empty() {
        let path = missing_queue_path();
        let view = run_status_on(
            Arc::new(FakeHttpClient::new()),
            None,
            40,
            &empty_scan(),
            &path,
            &missing_config_path(),
            &shipped_ruleset_path(),
        )
        .unwrap();
        assert!(
            view.contains("== last cycle dispatch (store-read from"),
            "last cycle dispatch section missing; view was: {view}"
        );
        assert!(
            view.contains("none recorded"),
            "empty last cycle dispatch section missing; view was: {view}"
        );
    }

    #[test]
    fn last_cycle_dispatch_section_warns_on_unreadable_store() {
        // A corrupt store warns in the view and the live view
        // still renders: a broken store must not take the live
        // view down with it.
        let path = missing_queue_path();
        std::fs::write(&path, "not json").unwrap();
        let view = run_status_on(
            Arc::new(FakeHttpClient::new()),
            None,
            40,
            &empty_scan(),
            &path,
            &missing_config_path(),
            &shipped_ruleset_path(),
        )
        .unwrap();
        assert!(view.contains("no scannable instances"), "view was: {view}");
        assert!(
            view.contains("warning: last cycle dispatch unreadable (see verdict"),
            "view was: {view}"
        );
        let _ = std::fs::remove_file(&path);
    }

    /// A store holding one formed batch of three members moving
    /// 1.0 -> 2.0 in one devel project, nothing proven yet: the
    /// NOT-PROVEN shape the proof record must state plainly.
    fn store_with_batch(path: &str) -> String {
        let mut queue = Queue::open(path).unwrap();
        for package in ["foo", "bar", "baz"] {
            queue
                .add(
                    QueueEntry::new(
                        package,
                        "1.0",
                        "2.0",
                        "repology",
                        &Target::Factory,
                        UpdateKind::Routine,
                    ),
                    DedupChecks::none(),
                    &live(),
                )
                .unwrap();
        }
        let report = queue.regroup_batches(3, &live(), &std::collections::BTreeSet::new(), |_| {
            crate::batch::DevelResolution::Resolved("KDE:Gear".into())
        });
        assert_eq!(report.formed, 1);
        let id = queue.batches()[0].id.clone();
        queue.save(&live()).unwrap();
        id
    }

    #[test]
    fn batches_section_lists_the_batch_with_absent_legs_dashed() {
        let path = missing_queue_path();
        let id = store_with_batch(&path);
        let view = run_status_on(
            Arc::new(FakeHttpClient::new()),
            None,
            40,
            &empty_scan(),
            &path,
            &missing_config_path(),
            &shipped_ruleset_path(),
        )
        .unwrap();
        assert!(
            view.contains(&format!("== batches (store-read from {path}): 1 batch(es)")),
            "view was: {view}"
        );
        assert!(
            view.contains(&format!(
                "batch {id} pending KDE:Gear 1.0 -> 2.0 3 members [bar,baz,foo] proven [] branch — stamp — verdict — filing — testing no sr — fingerprint batch:{id} spawn — charged [] cap 0/10 reservation 0/0 tokens"
            )),
            "view was: {view}"
        );
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn batch_lock_counts_in_flight() {
        // A batch run holds its lock on the batch record with
        // member locks empty: the restart gate must still read
        // busy, naming the batch fingerprint.
        let path = missing_queue_path();
        let id = store_with_batch(&path);
        let mut queue = Queue::open(&path).unwrap();
        assert!(queue.entries().iter().all(|entry| entry.lock.is_none()));
        // No lock yet: idle.
        let data = StatusData::load(&path, &missing_config_path(), &shipped_ruleset_path());
        assert!(in_flight_entries(&data, crate::queue::now_unix()).is_empty());
        drop(data);
        queue
            .lock_batch(&id, "dispatcher", crate::queue::now_unix(), &live())
            .unwrap();
        queue.save(&live()).unwrap();
        drop(queue);
        let data = StatusData::load(&path, &missing_config_path(), &shipped_ruleset_path());
        let in_flight = in_flight_entries(&data, crate::queue::now_unix());
        assert_eq!(in_flight.len(), 1);
        assert_eq!(in_flight[0].package, format!("batch:{id}"));
        assert_eq!(in_flight[0].locked_by, "dispatcher");
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn batch_spawn_counts_in_flight_without_a_live_lock() {
        // The batch spawn leg beside the lock leg: an
        // unfinished batch spawn with no lock is in flight
        // (the restart gate must not read idle mid-batch), a
        // finished spawn is not, and a live lock beside an
        // unfinished spawn is one row, not two.
        let path = missing_queue_path();
        let id = store_with_batch(&path);
        let spawn = |finished: bool| {
            let mut spawn =
                crate::queue::SpawnRecord::new("run-batch", "container", "container", "workdir");
            spawn.finished = finished;
            spawn
        };
        let mut queue = Queue::open(&path).unwrap();
        queue.set_batch_spawn(&id, Some(spawn(false)), &live());
        queue.save(&live()).unwrap();
        drop(queue);
        let data = StatusData::load(&path, &missing_config_path(), &shipped_ruleset_path());
        let in_flight = in_flight_entries(&data, crate::queue::now_unix());
        assert_eq!(in_flight.len(), 1);
        assert_eq!(in_flight[0].package, format!("batch:{id}"));
        assert_eq!(in_flight[0].locked_by, "run-batch");
        assert_eq!(in_flight[0].step, None);
        drop(data);

        let mut queue = Queue::open(&path).unwrap();
        queue.set_batch_spawn(&id, Some(spawn(true)), &live());
        queue.save(&live()).unwrap();
        drop(queue);
        let data = StatusData::load(&path, &missing_config_path(), &shipped_ruleset_path());
        assert!(in_flight_entries(&data, crate::queue::now_unix()).is_empty());
        drop(data);

        let mut queue = Queue::open(&path).unwrap();
        queue.set_batch_spawn(&id, Some(spawn(false)), &live());
        queue
            .lock_batch(&id, "dispatcher", crate::queue::now_unix(), &live())
            .unwrap();
        queue.save(&live()).unwrap();
        drop(queue);
        let data = StatusData::load(&path, &missing_config_path(), &shipped_ruleset_path());
        let in_flight = in_flight_entries(&data, crate::queue::now_unix());
        assert_eq!(in_flight.len(), 1);
        assert_eq!(in_flight[0].locked_by, "dispatcher");
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn batches_section_respects_the_packages_filter() {
        let path = missing_queue_path();
        store_with_batch(&path);
        let member = vec!["foo".to_string()];
        let view = run_status_on(
            Arc::new(FakeHttpClient::new()),
            Some(&member),
            40,
            &empty_scan(),
            &path,
            &missing_config_path(),
            &shipped_ruleset_path(),
        )
        .unwrap();
        assert!(view.contains("1 batch(es)"), "view was: {view}");
        let other = vec!["unrelated".to_string()];
        let view = run_status_on(
            Arc::new(FakeHttpClient::new()),
            Some(&other),
            40,
            &empty_scan(),
            &path,
            &missing_config_path(),
            &shipped_ruleset_path(),
        )
        .unwrap();
        assert!(
            view.contains(&format!("== batches (store-read from {path}): none")),
            "view was: {view}"
        );
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn status_json_carries_the_batch_evidence_record() {
        let path = missing_queue_path();
        let id = store_with_batch(&path);
        let (text, _verdict) =
            run_status_json(None, &path, &missing_config_path(), &shipped_ruleset_path()).unwrap();
        let doc: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert_eq!(doc["counts"]["batches"], 1);
        let batch = &doc["batches"][0];
        assert_eq!(batch["id"], id);
        assert_eq!(batch["devel_project"], "KDE:Gear");
        assert_eq!(batch["factory_version"], "1.0");
        assert_eq!(batch["upstream_version"], "2.0");
        assert_eq!(batch["members"], serde_json::json!(["bar", "baz", "foo"]));
        assert_eq!(batch["proven_members"], serde_json::json!([]));
        // Absent legs read null, never attested stand-ins.
        for leg in [
            "branch_project",
            "batch_stamp",
            "verdict",
            "pending_filing",
            "sr_id",
            "spawn_record",
        ] {
            assert!(batch[leg].is_null(), "{leg} must read null: {batch}");
        }
        assert_eq!(batch["fingerprint"], format!("batch:{id}"));
        assert_eq!(batch["member_filings"], serde_json::json!([]));
        assert!(
            batch["member_sr_ids"]
                .as_array()
                .unwrap()
                .iter()
                .all(|member| member["sr_id"].is_null()),
            "batch was: {batch}"
        );
        assert_eq!(batch["daily_sr_cap"]["filed_today"], 0);
        assert_eq!(batch["observer_reservation"]["committed_input_tokens"], 0);
        // Member entries name their batch.
        let open = doc["open"].as_array().unwrap();
        assert_eq!(open.len(), 3);
        assert!(open.iter().all(|entry| entry["batch_id"] == id));
        let _ = std::fs::remove_file(&path);
    }

    /// A store holding one fully proven batch of foo/bar/baz
    /// moving 1.0 -> 2.0: member gate stamps, clean GO verdicts,
    /// member filings, branch subproject and the one pending
    /// batch filing recorded (testing-held when `testing`).
    fn store_with_proven_batch(path: &str, testing: bool) -> String {
        let mut queue = Queue::open(path).unwrap();
        for package in ["foo", "bar", "baz"] {
            let mut entry = QueueEntry::new(
                package,
                "1.0",
                "2.0",
                "repology",
                &Target::Factory,
                UpdateKind::Routine,
            );
            entry.gate_stamp = Some(crate::queue::GateStamp {
                tree: format!("tree-{package}"),
                files: [("x.spec".to_string(), "b".repeat(32))].into(),
                identity: crate::queue::StampIdentity::obs(package, &"a".repeat(32)),
                review: None,
                build: None,
                rpms: None,
                provenance: Default::default(),
                checks: Vec::new(),
                recorded_at: "100".to_string(),
            });
            queue.add(entry, DedupChecks::none(), &live()).unwrap();
        }
        let report = queue.regroup_batches(3, &live(), &std::collections::BTreeSet::new(), |_| {
            crate::batch::DevelResolution::Resolved("KDE:Gear".into())
        });
        assert_eq!(report.formed, 1);
        let id = queue.batches()[0].id.clone();
        queue.set_batch_branch_project(&id, "home:alice:branches:kde-gear-2.0", &live());
        for package in ["foo", "bar", "baz"] {
            let tree = format!("tree-{package}");
            queue
                .record_ocr_verdict(
                    package,
                    "",
                    OcrVerdict::go(tree.clone(), "grader".to_string(), None, "100".to_string())
                        .unwrap(),
                    &tree,
                    &live(),
                )
                .unwrap();
            let mut filing = submit_filing(tree);
            filing.source_project = "home:alice:branches:kde-gear-2.0".to_string();
            filing.source_packages = vec![package.to_string()];
            filing.target_project = "KDE:Gear".to_string();
            filing.identity = crate::queue::StampIdentity::obs(package, &"a".repeat(32));
            queue
                .record_batch_member_filing(&id, package, filing, &live())
                .unwrap();
        }
        queue
            .record_batch_pending_filing(&id, testing, &live())
            .unwrap();
        queue.save(&live()).unwrap();
        id
    }

    fn batch_view(path: &str, packages: Option<&[String]>) -> String {
        run_status_on(
            Arc::new(FakeHttpClient::new()),
            packages,
            40,
            &empty_scan(),
            path,
            &missing_config_path(),
            &shipped_ruleset_path(),
        )
        .unwrap()
    }

    #[test]
    fn batch_lock_shows_in_the_in_progress_section() {
        // Mid-batch the lock stands on the batch record with
        // member locks empty: the in-progress section must not
        // read "none in progress" beside the batches row.
        let path = missing_queue_path();
        let id = store_with_batch(&path);
        let mut queue = Queue::open(&path).unwrap();
        queue
            .lock_batch(&id, "dispatcher", crate::queue::now_unix(), &live())
            .unwrap();
        queue.save(&live()).unwrap();
        drop(queue);
        let view = batch_view(&path, None);
        assert!(
            view.contains(&format!(
                "== in progress (store-read from {path}): 1 in progress"
            )),
            "view was: {view}"
        );
        assert!(
            view.contains(&format!("batch:{id} in progress")),
            "view was: {view}"
        );
        assert!(!view.contains("none in progress"), "view was: {view}");
        let (text, _verdict) =
            run_status_json(None, &path, &missing_config_path(), &shipped_ruleset_path()).unwrap();
        let doc: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert_eq!(doc["counts"]["batches_in_progress"], 1);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn escalated_batch_shows_in_the_escalated_section_with_its_reason() {
        // escalate_batch leaves member state untouched: the
        // escalated section and the batches row must both carry
        // the batch and its reason, never "none escalated".
        let path = missing_queue_path();
        let id = store_with_batch(&path);
        let mut queue = Queue::open(&path).unwrap();
        queue.escalate_batch(&id, "member build failed", Some("bar"), None, &live());
        queue.save(&live()).unwrap();
        drop(queue);
        let view = batch_view(&path, None);
        assert!(
            view.contains(&format!(
                "== escalated (store-read from {path}): 1 escalated"
            )),
            "view was: {view}"
        );
        assert!(
            view.contains(&format!(
                "batch:{id} escalated \u{2014} batch KDE:Gear 1.0 -> 2.0 (3 members) blocked by bar: member build failed"
            )),
            "view was: {view}"
        );
        // The batches row renders the reason too, not only the
        // status word and the blocking member.
        assert!(
            view.matches("blocked by bar: member build failed").count() >= 2,
            "view was: {view}"
        );
        assert!(!view.contains("none escalated"), "view was: {view}");
        // The packages filter reaches the batch through a member.
        let member = vec!["foo".to_string()];
        assert!(batch_view(&path, Some(&member)).contains("1 escalated"));
        let other = vec!["unrelated".to_string()];
        assert!(batch_view(&path, Some(&other)).contains("none escalated"));
        let (text, _verdict) =
            run_status_json(None, &path, &missing_config_path(), &shipped_ruleset_path()).unwrap();
        let doc: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert_eq!(doc["counts"]["batches_escalated"], 1);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn testing_held_batch_shows_in_the_held_filings_section() {
        // A testing-held batch pending filing is the human
        // review surface: held filings must list it beside the
        // held solo filings, never "none held".
        let path = missing_queue_path();
        let id = store_with_proven_batch(&path, true);
        let view = batch_view(&path, None);
        assert!(
            view.contains(&format!("== held filings (store-read from {path}): 1 held")),
            "view was: {view}"
        );
        assert!(
            view.contains(&format!("batch:{id} submit KDE:Gear tree ")),
            "view was: {view}"
        );
        assert!(
            view.contains(&format!("fingerprint batch:{id}")),
            "view was: {view}"
        );
        assert!(
            !view.contains(&format!(
                "== held filings (store-read from {path}): none held"
            )),
            "view was: {view}"
        );
        let (text, _verdict) =
            run_status_json(None, &path, &missing_config_path(), &shipped_ruleset_path()).unwrap();
        let doc: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert_eq!(doc["counts"]["batches_held_filings"], 1);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn status_json_batch_evidence_carries_every_proof_leg() {
        // Every #1184 leg reads from status output alone:
        // per-package member filing trees (the batch stamp
        // recomputes from them), the one worker run, the cap
        // count, the scaled reservation amount, and the SR id
        // mirrored onto every member, done members included.
        let path = missing_queue_path();
        let id = store_with_proven_batch(&path, true);
        let config_path = format!("{path}.config.yaml");
        std::fs::write(
            &config_path,
            "daily_sr_cap: 1\nobserver:\n  prices:\n    - test-model=1.00:2.00\n  action_unit_model: test-model\n  action_unit_estimate_input_tokens: 1000\n  action_unit_estimate_output_tokens: 500\n  batch_per_package_estimate_input_tokens: 100\n  batch_per_package_estimate_output_tokens: 50\n",
        )
        .unwrap();
        let mut queue = Queue::open(&path).unwrap();
        let mut spawn = crate::queue::SpawnRecord::new("run-1", "c1", "worker", "/srv/work/run-1");
        spawn.finished = true;
        queue.set_batch_spawn(&id, Some(spawn), &live());
        queue.mark_batch_budget_charged(
            &id,
            &["bar".to_string(), "baz".to_string(), "foo".to_string()],
            &live(),
        );
        queue.save(&live()).unwrap();
        drop(queue);
        // Before filing: open members carry their (absent) SR id.
        let (text, _verdict) =
            run_status_json(None, &path, &config_path, &shipped_ruleset_path()).unwrap();
        let doc: serde_json::Value = serde_json::from_str(&text).unwrap();
        let open = doc["open"].as_array().unwrap();
        assert_eq!(open.len(), 3);
        assert!(open.iter().all(|entry| entry["sr_id"].is_null()));
        let batch = &doc["batches"][0];
        assert_eq!(batch["daily_sr_cap"]["cap"], 1);
        assert_eq!(batch["daily_sr_cap"]["filed_today"], 0);
        assert_eq!(batch["daily_sr_cap"]["remaining"], 1);
        // File it: the SR mirrors onto every member and the cap
        // moves by exactly one.
        let mut queue = Queue::open(&path).unwrap();
        queue.mark_batch_filed(&id, "4242", "", &live()).unwrap();
        queue.save(&live()).unwrap();
        drop(queue);
        let (text, _verdict) =
            run_status_json(None, &path, &config_path, &shipped_ruleset_path()).unwrap();
        let doc: serde_json::Value = serde_json::from_str(&text).unwrap();
        let batch = &doc["batches"][0];
        let member_filings = batch["member_filings"].as_array().unwrap();
        assert_eq!(member_filings.len(), 3);
        let member_trees: Vec<(String, String)> = member_filings
            .iter()
            .map(|filing| {
                (
                    filing["package"].as_str().unwrap().to_string(),
                    filing["filing"]["tree"].as_str().unwrap().to_string(),
                )
            })
            .collect();
        assert_eq!(
            crate::batch::batch_stamp(&member_trees),
            batch["batch_stamp"].as_str().unwrap()
        );
        let member_sr_ids = batch["member_sr_ids"].as_array().unwrap();
        assert_eq!(member_sr_ids.len(), 3);
        assert!(
            member_sr_ids
                .iter()
                .all(|member| member["sr_id"] == "4242" && member["status"] == "done"),
            "member_sr_ids was: {member_sr_ids:?}"
        );
        assert_eq!(batch["spawn_record"]["run_id"], "run-1");
        assert_eq!(batch["spawn_record"]["finished"], true);
        assert_eq!(batch["daily_sr_cap"]["cap"], 1);
        assert_eq!(batch["daily_sr_cap"]["filed_today"], 1);
        assert_eq!(batch["daily_sr_cap"]["remaining"], 0);
        // Scaled reservation: base 1000/500 plus 100/50 per
        // additional member, committed for all three charged.
        assert_eq!(batch["observer_reservation"]["scaled_input_tokens"], 1200);
        assert_eq!(batch["observer_reservation"]["scaled_output_tokens"], 600);
        assert_eq!(
            batch["observer_reservation"]["committed_input_tokens"],
            1200
        );
        assert_eq!(
            batch["observer_reservation"]["committed_output_tokens"],
            600
        );
        assert_eq!(
            batch["observer_reservation"]["charged_members"],
            serde_json::json!(["bar", "baz", "foo"])
        );
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(&config_path);
    }

    #[test]
    fn held_batch_go_with_nits_reads_wait_nits_until_waived() {
        // A combined GO carrying a member's nits is the solo
        // WAIT-NITS shape: the held row must not read GREEN
        // while the nits stand unwaived, the batches row and
        // the JSON evidence must carry the nits marker, and a
        // stamp-bound waiver reads GREEN with the waiver named
        // instead of silently clean.
        let path = missing_queue_path();
        let id = store_with_proven_batch(&path, true);
        let mut queue = Queue::open(&path).unwrap();
        queue
            .record_ocr_verdict(
                "foo",
                "",
                OcrVerdict::go_with_nits(
                    "tree-foo".to_string(),
                    "grader".to_string(),
                    None,
                    "100".to_string(),
                    vec![OcrFinding {
                        file: "foo.spec".to_string(),
                        line: 3,
                        evidence: "nit".to_string(),
                        grade: OcrGrade::Nit,
                    }],
                )
                .unwrap(),
                "tree-foo",
                &live(),
            )
            .unwrap();
        queue
            .record_batch_pending_filing(&id, true, &live())
            .unwrap();
        queue.save(&live()).unwrap();
        drop(queue);
        let view = batch_view(&path, None);
        assert!(
            view.contains(&format!("batch:{id} submit KDE:Gear tree ")),
            "view was: {view}"
        );
        assert!(view.contains("gate WAIT-NITS"), "view was: {view}");
        assert!(!view.contains("gate GREEN"), "view was: {view}");
        assert!(view.contains("/attested/nits filing"), "view was: {view}");
        let (text, _verdict) =
            run_status_json(None, &path, &missing_config_path(), &shipped_ruleset_path()).unwrap();
        let doc: serde_json::Value = serde_json::from_str(&text).unwrap();
        let batch = &doc["batches"][0];
        assert_eq!(batch["verdict"]["kind"], "GO");
        assert_eq!(batch["verdict"]["findings_count"], 1);
        assert!(batch["nits_waived_stamp"].is_null(), "batch was: {batch}");
        // Waive on the standing stamp (the escalated hold is
        // the decide surface): the held row reads GREEN with
        // the waiver named, never plain clean.
        let mut queue = Queue::open(&path).unwrap();
        queue.escalate_batch(&id, "nits hold", Some("foo"), None, &live());
        queue
            .record_batch_decision(&id, "waive-nits", "operator", &live())
            .unwrap();
        let stamp = queue.batch(&id).unwrap().batch_stamp.clone().unwrap();
        queue.save(&live()).unwrap();
        drop(queue);
        let view = batch_view(&path, None);
        assert!(
            view.contains("gate GREEN/attested/nits-waived"),
            "view was: {view}"
        );
        assert!(
            view.contains("/attested/nits-waived filing"),
            "view was: {view}"
        );
        let (text, _verdict) =
            run_status_json(None, &path, &missing_config_path(), &shipped_ruleset_path()).unwrap();
        let doc: serde_json::Value = serde_json::from_str(&text).unwrap();
        let batch = &doc["batches"][0];
        assert_eq!(batch["verdict"]["findings_count"], 1);
        assert_eq!(batch["nits_waived_stamp"], stamp);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn batch_reservation_evidence_prices_the_split_out_charge() {
        // The first-charged member committed the base estimate;
        // when it splits out, the standing charged member's
        // portion is only the increment. The evidence prices
        // each part at what it actually committed and names
        // the split-out charge instead of re-applying the base
        // to the standing member and hiding the split-out.
        let path = missing_queue_path();
        let id = store_with_batch(&path);
        let config_path = format!("{path}.config.yaml");
        std::fs::write(
            &config_path,
            "observer:\n  prices:\n    - test-model=1.00:2.00\n  action_unit_model: test-model\n  action_unit_estimate_input_tokens: 1000\n  action_unit_estimate_output_tokens: 500\n  batch_per_package_estimate_input_tokens: 100\n  batch_per_package_estimate_output_tokens: 50\n",
        )
        .unwrap();
        let mut queue = Queue::open(&path).unwrap();
        queue.mark_batch_budget_charged(&id, &["bar".to_string()], &live());
        assert!(!queue.split_batch_member(&id, "bar", &live()));
        queue.save(&live()).unwrap();
        drop(queue);
        let reservation = |path: &str, config_path: &str| {
            let (text, _verdict) =
                run_status_json(None, path, config_path, &shipped_ruleset_path()).unwrap();
            let doc: serde_json::Value = serde_json::from_str(&text).unwrap();
            doc["batches"][0]["observer_reservation"].clone()
        };
        // Only the split-out member charged: standing committed
        // is zero, the base stands as the split-out charge.
        let evidence = reservation(&path, &config_path);
        assert_eq!(evidence["charged_members"], serde_json::json!(["bar"]));
        assert_eq!(
            evidence["split_out_charged_members"],
            serde_json::json!(["bar"])
        );
        assert_eq!(evidence["standing_committed_input_tokens"], 0);
        assert_eq!(evidence["split_out_committed_input_tokens"], 1000);
        assert_eq!(evidence["split_out_committed_output_tokens"], 500);
        assert_eq!(evidence["committed_input_tokens"], 1000);
        assert_eq!(evidence["committed_output_tokens"], 500);
        // A standing member charges next at the increment.
        let mut queue = Queue::open(&path).unwrap();
        queue.mark_batch_budget_charged(&id, &["foo".to_string()], &live());
        queue.save(&live()).unwrap();
        drop(queue);
        let evidence = reservation(&path, &config_path);
        assert_eq!(
            evidence["charged_members"],
            serde_json::json!(["bar", "foo"])
        );
        assert_eq!(
            evidence["split_out_charged_members"],
            serde_json::json!(["bar"])
        );
        assert_eq!(evidence["standing_committed_input_tokens"], 100);
        assert_eq!(evidence["standing_committed_output_tokens"], 50);
        assert_eq!(evidence["split_out_committed_input_tokens"], 1000);
        assert_eq!(evidence["committed_input_tokens"], 1100);
        assert_eq!(evidence["committed_output_tokens"], 550);
        // The text row names every charged member and the
        // total actually committed.
        let view = run_status_on(
            Arc::new(FakeHttpClient::new()),
            None,
            40,
            &empty_scan(),
            &path,
            &config_path,
            &shipped_ruleset_path(),
        )
        .unwrap();
        assert!(view.contains("charged [bar,foo]"), "view was: {view}");
        assert!(
            view.contains("reservation 1100/550 tokens"),
            "view was: {view}"
        );
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(&config_path);
    }

    #[test]
    fn held_filings_section_lists_a_green_filing() {
        // The section pins against a canned store: one GREEN held
        // filing for foo, one live (unmarked) filing for bar, and
        // one testing-marked entry with no filing for baz. Only
        // foo is held, so only foo renders.
        let path = missing_queue_path();
        let tree = store_with_held_foo(&path);
        let mut queue = Queue::open(&path).unwrap();
        let bar = QueueEntry::new(
            "bar",
            "1.0",
            "1.1",
            "repology",
            &Target::Factory,
            UpdateKind::Routine,
        );
        queue.add(bar, DedupChecks::none(), &live()).unwrap();
        let mut bar_filing = submit_filing(tree.clone());
        bar_filing.source_packages = vec!["bar".to_string()];
        queue
            .record_pending_filing("bar", bar_filing, &live())
            .unwrap();
        let baz = QueueEntry::new(
            "baz",
            "1.0",
            "1.1",
            "repology",
            &Target::Factory,
            UpdateKind::Routine,
        );
        queue.add(baz, DedupChecks::none(), &live()).unwrap();
        queue.mark_testing_for("baz", "", &live()).unwrap();
        queue.save(&live()).unwrap();
        drop(queue);
        let view = run_status_on(
            Arc::new(FakeHttpClient::new()),
            None,
            40,
            &empty_scan(),
            &path,
            &missing_config_path(),
            &shipped_ruleset_path(),
        )
        .unwrap();
        assert!(
            view.contains(&format!("== held filings (store-read from {path}): 1 held")),
            "view was: {view}"
        );
        assert!(
            view.contains(&format!(
                "foo submit devel:languages:python tree {} gate GREEN/attested branch home:alice:branches:devel:languages:python fingerprint testing-review:{} — Update foo to 2.0",
                &tree[..12], tree.as_str()
            )),
            "view was: {view}"
        );
        assert!(!view.contains("bar submit"), "view was: {view}");
        assert!(!view.contains("baz"), "view was: {view}");
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn status_config_error_reads_live_and_dry_status_writes_nothing() {
        let dir = crate::test_support::test_tempdir().unwrap();
        let queue_path = dir.path().join("queue.json");
        let queue_str = queue_path.to_str().unwrap();
        {
            let mut queue = Queue::open(queue_str).unwrap();
            queue
                .add(
                    QueueEntry::new(
                        "foo",
                        "1.0",
                        "1.1",
                        "test",
                        &crate::target::Target::Factory,
                        crate::queue::UpdateKind::Routine,
                    ),
                    crate::queue::DedupChecks::none(),
                    &live(),
                )
                .unwrap();
            queue.save(&live()).unwrap();
        }
        let settings = crate::config::Config::default().observer;
        drop(
            Observer::initialize(&settings, queue_str, &crate::dry_run::DryRun::new(false))
                .unwrap(),
        );
        // Broken config: defaults must not select the shadow.
        let broken = dir.path().join("broken.yaml");
        std::fs::write(&broken, "dry_run: [").unwrap();
        let data = StatusData::load_with_env(
            queue_str,
            broken.to_str().unwrap(),
            &shipped_ruleset_path(),
            None,
        );
        assert!(data.config_error.is_some());
        assert!(!data.shadow, "config error must not select shadow");
        assert_eq!(data.queue_path, queue_str);
        assert_eq!(data.queue.as_ref().unwrap().entries().len(), 1);
        assert!(!dir.path().join("queue.json.dry-run").exists());
        // Dry config: shadow preview, read-only (seed in memory).
        let dry_config = dir.path().join("dry.yaml");
        std::fs::write(&dry_config, "dry_run: true\n").unwrap();
        let data = StatusData::load_with_env(
            queue_str,
            dry_config.to_str().unwrap(),
            &shipped_ruleset_path(),
            None,
        );
        assert!(data.shadow);
        assert!(
            !data.queue_missing,
            "missing shadow over a present live seed is not a missing store"
        );
        assert_eq!(data.queue.as_ref().unwrap().entries().len(), 1);
        assert!(data.observer.is_some(), "{:?}", data.observer_error);
        assert!(
            !dir.path().join("queue.json.dry-run").exists(),
            "status must not seed the shadow queue"
        );
        assert!(
            !dir.path().join("budget.json.dry-run").exists(),
            "status must not seed the shadow ledger"
        );
        // Env selects the namespace over config, both ways.
        let live_config = dir.path().join("live.yaml");
        std::fs::write(&live_config, "dry_run: false\n").unwrap();
        let data = StatusData::load_with_env(
            queue_str,
            live_config.to_str().unwrap(),
            &shipped_ruleset_path(),
            Some("true".to_string()),
        );
        assert!(data.shadow, "env dry selects shadow over live config");
        let data = StatusData::load_with_env(
            queue_str,
            dry_config.to_str().unwrap(),
            &shipped_ruleset_path(),
            Some("false".to_string()),
        );
        assert!(!data.shadow, "env live selects live over dry config");
        let data = StatusData::load_with_env(
            queue_str,
            live_config.to_str().unwrap(),
            &shipped_ruleset_path(),
            Some("maybe".to_string()),
        );
        assert!(!data.shadow);
        // Valid config + invalid env: the config loaded, so
        // no config error and no defaults claim — the bad env
        // value is a separate mode warning, and the orphan
        // section is not suppressed.
        assert!(data.config_error.is_none(), "{:?}", data.config_error);
        assert!(
            data.mode_warning
                .as_deref()
                .is_some_and(|e| e.contains("FRESHCRAB_DRY_RUN")),
            "{:?}",
            data.mode_warning
        );
        assert!(data.config_warning().is_none());
        assert!(
            data.degraded_reasons()
                .iter()
                .any(|reason| reason.source == "mode"),
            "{:?}",
            data.degraded_reasons()
        );
        let orphaned = orphaned_section(&empty_scan(), &data);
        assert!(
            !orphaned.contains("showing no orphan section"),
            "orphan section must not be suppressed by a bad env value: {orphaned}"
        );
        // Env still selects the namespace when the config is
        // unreadable: only the config fallback defaults to live.
        let data = StatusData::load_with_env(
            queue_str,
            broken.to_str().unwrap(),
            &shipped_ruleset_path(),
            Some("true".to_string()),
        );
        assert!(data.shadow, "env dry selects shadow over broken config");
        assert_eq!(data.queue_path, format!("{queue_str}.dry-run"));
        assert_eq!(data.queue.as_ref().unwrap().entries().len(), 1);
        assert!(data.config_error.is_some());
        assert!(
            !dir.path().join("queue.json.dry-run").exists(),
            "status must not seed the shadow queue"
        );
        let data = StatusData::load_with_env(
            queue_str,
            broken.to_str().unwrap(),
            &shipped_ruleset_path(),
            Some("false".to_string()),
        );
        assert!(!data.shadow, "env live selects live over broken config");
        assert_eq!(data.queue_path, queue_str);
        assert!(data.config_error.is_some());
        // An invalid env value is not swallowed by the broken
        // config either: both surface, separately, fallback
        // is live.
        let data = StatusData::load_with_env(
            queue_str,
            broken.to_str().unwrap(),
            &shipped_ruleset_path(),
            Some("maybe".to_string()),
        );
        assert!(!data.shadow);
        assert!(
            data.config_error
                .as_deref()
                .is_some_and(|e| e.contains("config error")),
            "{:?}",
            data.config_error
        );
        assert!(
            data.mode_warning
                .as_deref()
                .is_some_and(|e| e.contains("FRESHCRAB_DRY_RUN")),
            "{:?}",
            data.mode_warning
        );
        // Neither shadow nor live seed: the preview store is
        // missing and the verdict must say so, not render an
        // empty preview as an idle system.
        let absent = dir.path().join("absent.json");
        let data = StatusData::load_with_env(
            absent.to_str().unwrap(),
            dry_config.to_str().unwrap(),
            &shipped_ruleset_path(),
            None,
        );
        assert!(data.shadow);
        assert!(
            data.queue_missing,
            "missing shadow and live seed is missing"
        );
        assert!(
            data.degraded_reasons()
                .iter()
                .any(|reason| reason.detail.contains("neither the dry-run shadow")),
            "{:?}",
            data.degraded_reasons()
        );
    }

    #[test]
    fn held_forwards_section_lists_a_testing_held_forward() {
        // A testing-held forward renders in its own section
        // with the decide fingerprint; an unheld record never
        // appears there.
        let path = missing_queue_path();
        let mut store = Queue::open(&path).unwrap();
        let mut records = ReviewQueue::new(&mut store);
        let mut held = ReviewRecord::new(
            "obs:123",
            "default",
            "obs",
            "bump foo",
            "someone",
            Some(crate::review_queue::ReviewBinding {
                source_repository: "home:alice:branches:devel:languages:python".to_string(),
                source_commit: Some("abc".to_string()),
                target_repository: "devel:languages:python/foo".to_string(),
                target_commit: Some("def".to_string()),
            }),
        );
        held.signal_snapshot = Some(
            serde_json::to_value(crate::review_queue::SignalSnapshot::unknown(vec![]))
                .expect("snapshot serializes"),
        );
        held.ruleset_version = Some("1".to_string());
        records.upsert(held);
        records.upsert(ReviewRecord::new(
            "obs:124", "default", "obs", "bump bar", "someone", None,
        ));
        records.record_testing_held("default", "obs:123", &live());
        records.save(&live()).unwrap();
        let fingerprint = records
            .find("default", "obs:123")
            .unwrap()
            .testing_review_fingerprint()
            .expect("held with a snapshot");
        drop(records);
        drop(store);
        let view = run_status_on(
            Arc::new(FakeHttpClient::new()),
            None,
            40,
            &empty_scan(),
            &path,
            &missing_config_path(),
            &shipped_ruleset_path(),
        )
        .unwrap();
        assert!(
            view.contains(&format!(
                "== held forwards (store-read from {path}): 1 held"
            )),
            "view was: {view}"
        );
        assert!(
            view.contains(&format!(
                "foo forward default obs:123 fingerprint {fingerprint} awaiting review"
            )),
            "view was: {view}"
        );
        assert!(!view.contains("obs:124"), "view was: {view}");
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn held_forwards_section_lists_a_refusal_only_forward() {
        // A refusal-only record — hold refused for a
        // missing fingerprint — is withheld too, so it lists in
        // the held-forwards section. The row distinguishes it
        // from a held forward: no fingerprint to decide on, so
        // the fingerprint reads as a dash.
        let path = missing_queue_path();
        let mut store = Queue::open(&path).unwrap();
        let mut records = ReviewQueue::new(&mut store);
        let refused = ReviewRecord::new(
            "obs:123",
            "default",
            "obs",
            "bump foo",
            "someone",
            Some(crate::review_queue::ReviewBinding {
                source_repository: "home:alice:branches:devel:languages:python".to_string(),
                source_commit: Some("abc".to_string()),
                target_repository: "devel:languages:python/foo".to_string(),
                target_commit: Some("def".to_string()),
            }),
        );
        records.upsert(refused);
        records.upsert(ReviewRecord::new(
            "obs:124", "default", "obs", "bump bar", "someone", None,
        ));
        records.record_testing_hold_refused("default", "obs:123", &live());
        records.save(&live()).unwrap();
        drop(records);
        drop(store);
        let view = run_status_on(
            Arc::new(FakeHttpClient::new()),
            None,
            40,
            &empty_scan(),
            &path,
            &missing_config_path(),
            &shipped_ruleset_path(),
        )
        .unwrap();
        assert!(
            view.contains(&format!(
                "== held forwards (store-read from {path}): 1 held"
            )),
            "view was: {view}"
        );
        assert!(
            view.contains("foo forward default obs:123 fingerprint — awaiting review"),
            "view was: {view}"
        );
        assert!(!view.contains("obs:124"), "view was: {view}");
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn held_forwards_section_excludes_terminal_records() {
        // A terminal record is never a held forward: the
        // submitter files no terminal forward, so the section
        // filters terminal like the other predicates.
        let path = missing_queue_path();
        let mut store = Queue::open(&path).unwrap();
        let mut records = ReviewQueue::new(&mut store);
        let mut terminal = ReviewRecord::new(
            "obs:123",
            "default",
            "obs",
            "bump foo",
            "someone",
            Some(crate::review_queue::ReviewBinding {
                source_repository: "home:alice:branches:devel:languages:python".to_string(),
                source_commit: Some("abc".to_string()),
                target_repository: "devel:languages:python/foo".to_string(),
                target_commit: Some("def".to_string()),
            }),
        );
        terminal.signal_snapshot = Some(
            serde_json::to_value(crate::review_queue::SignalSnapshot::unknown(vec![]))
                .expect("snapshot serializes"),
        );
        terminal.ruleset_version = Some("1".to_string());
        terminal.testing_held = true;
        terminal.status = "terminal".to_string();
        records.upsert(terminal);
        records.save(&live()).unwrap();
        drop(records);
        drop(store);
        let view = run_status_on(
            Arc::new(FakeHttpClient::new()),
            None,
            40,
            &empty_scan(),
            &path,
            &missing_config_path(),
            &shipped_ruleset_path(),
        )
        .unwrap();
        assert!(
            view.contains(&format!(
                "== held forwards (store-read from {path}): none held"
            )),
            "view was: {view}"
        );
        assert!(!view.contains("obs:123"), "view was: {view}");
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn held_filings_section_marks_a_moved_tree_stale_and_a_missing_stamp() {
        // A filing whose tree the stamp does not name is STALE; an
        // entry with a filing and a testing mark but no stamp at
        // all reads "no stamp".
        let path = missing_queue_path();
        let mut queue = Queue::open(&path).unwrap();
        let entry = stamped_entry();
        let mut stale_filing = submit_filing("0".repeat(64));
        stale_filing.source_packages = vec!["foo".to_string()];
        add_held(&mut queue, entry, stale_filing);
        let unstamped = QueueEntry::new(
            "bar",
            "1.0",
            "1.1",
            "repology",
            &Target::Factory,
            UpdateKind::Routine,
        );
        let mut bar_filing = submit_filing("a".repeat(64));
        bar_filing.source_packages = vec!["bar".to_string()];
        bar_filing.target_project = "devel:bar".to_string();
        bar_filing.description = "Update bar to 1.1".to_string();
        add_held(&mut queue, unstamped, bar_filing);
        queue.save(&live()).unwrap();
        drop(queue);
        let view = run_status_on(
            Arc::new(FakeHttpClient::new()),
            None,
            40,
            &empty_scan(),
            &path,
            &missing_config_path(),
            &shipped_ruleset_path(),
        )
        .unwrap();
        assert!(
            view.contains("== held filings (store-read from"),
            "view was: {view}"
        );
        assert!(
            view.contains("foo submit devel:languages:python tree 000000000000 gate STALE"),
            "view was: {view}"
        );
        assert!(
            view.contains("bar submit devel:bar tree aaaaaaaaaaaa gate no stamp"),
            "view was: {view}"
        );
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn held_filings_section_shows_a_nogo_and_a_go_with_nits() {
        // The verdict leg reaches the display: a recorded NO-GO
        // reads NO-GO and a GO with nits reads WAIT-NITS, even
        // though the stored stamp legs prove the tree in both
        // cases — the submitter refuses the first and waits on
        // the second, so GREEN would lie.
        let path = missing_queue_path();
        let mut queue = Queue::open(&path).unwrap();
        let nogo_entry = stamped_entry();
        let nogo_tree = nogo_entry.gate_stamp.as_ref().unwrap().tree.clone();
        let nogo_tree = add_held(&mut queue, nogo_entry, submit_filing(nogo_tree));
        queue
            .record_ocr_verdict("foo", "", nogo_verdict(&nogo_tree), &nogo_tree, &live())
            .unwrap();
        let mut nits_entry = stamped_entry();
        nits_entry.package = "bar".to_string();
        let nits_tree = nits_entry.gate_stamp.as_ref().unwrap().tree.clone();
        assert!(
            nits_entry.record_gate_identity(&crate::queue::StampIdentity::obs(
                "bar",
                crate::test_support::TEST_SOURCE_SRCMD5,
            ))
        );
        let mut nits_filing = submit_filing(nits_tree);
        nits_filing.source_packages = vec!["bar".to_string()];
        nits_filing.identity.source_revs = [(
            "bar".to_string(),
            crate::test_support::TEST_SOURCE_SRCMD5.to_string(),
        )]
        .into_iter()
        .collect();
        let nits_tree = add_held(&mut queue, nits_entry, nits_filing);
        let entry = queue.find("bar").unwrap().clone();
        queue
            .record_daemon_ocr_verdict(
                "bar",
                "",
                crate::test_support::daemon_nits_verdict(&entry),
                &nits_tree,
                &live(),
            )
            .unwrap();
        queue.save(&live()).unwrap();
        drop(queue);
        let view = run_status_on(
            Arc::new(FakeHttpClient::new()),
            None,
            40,
            &empty_scan(),
            &path,
            &missing_config_path(),
            &shipped_ruleset_path(),
        )
        .unwrap();
        assert!(
            view.contains(&format!(
                "foo submit devel:languages:python tree {} gate NO-GO",
                &nogo_tree[..12]
            )),
            "view was: {view}"
        );
        assert!(
            view.contains(&format!(
                "bar submit devel:languages:python tree {} gate WAIT-NITS",
                &nits_tree[..12]
            )),
            "view was: {view}"
        );
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn held_filings_section_names_a_waived_go_with_nits() {
        // Batch parity for the solo held row: a GO with nits
        // whose stamp-bound waiver covers exactly this tree
        // reads GREEN with the waiver named, never WAIT-NITS
        // and never plain clean; a waiver bound to another
        // tree waives nothing and still reads WAIT-NITS.
        let path = missing_queue_path();
        let mut queue = Queue::open(&path).unwrap();
        let mut waived_entry = stamped_entry();
        waived_entry.package = "bar".to_string();
        assert!(
            waived_entry.record_gate_identity(&crate::queue::StampIdentity::obs(
                "bar",
                crate::test_support::TEST_SOURCE_SRCMD5,
            ))
        );
        let waived_tree = waived_entry.gate_stamp.as_ref().unwrap().tree.clone();
        let mut waived_filing = submit_filing(waived_tree);
        waived_filing.source_packages = vec!["bar".to_string()];
        waived_filing.identity.source_revs = [(
            "bar".to_string(),
            crate::test_support::TEST_SOURCE_SRCMD5.to_string(),
        )]
        .into_iter()
        .collect();
        waived_entry.pending_filing = Some(waived_filing.clone());
        let fingerprint = waived_entry.ocr_review_fingerprint().unwrap();
        waived_entry.pending_filing = None;
        waived_entry.handoff_decision = Some(crate::queue::HandoffDecision::new(
            &fingerprint,
            "approve",
            "operator",
            None,
            None,
        ));
        let waived_tree = add_held(&mut queue, waived_entry, waived_filing);
        let entry = queue.find("bar").unwrap().clone();
        queue
            .record_daemon_ocr_verdict(
                "bar",
                "",
                crate::test_support::daemon_nits_verdict(&entry),
                &waived_tree,
                &live(),
            )
            .unwrap();
        let mut stale_entry = stamped_entry();
        stale_entry.package = "baz".to_string();
        assert!(
            stale_entry.record_gate_identity(&crate::queue::StampIdentity::obs(
                "baz",
                crate::test_support::TEST_SOURCE_SRCMD5,
            ))
        );
        let stale_tree = stale_entry.gate_stamp.as_ref().unwrap().tree.clone();
        let mut stale_filing = submit_filing(stale_tree);
        stale_filing.source_packages = vec!["baz".to_string()];
        stale_filing.identity.source_revs = [(
            "baz".to_string(),
            crate::test_support::TEST_SOURCE_SRCMD5.to_string(),
        )]
        .into_iter()
        .collect();
        let mut other_filing = stale_filing.clone();
        other_filing.tree = "f".repeat(64);
        stale_entry.pending_filing = Some(other_filing);
        let fingerprint = stale_entry.ocr_review_fingerprint().unwrap();
        stale_entry.pending_filing = None;
        stale_entry.handoff_decision = Some(crate::queue::HandoffDecision::new(
            &fingerprint,
            "approve",
            "operator",
            None,
            None,
        ));
        let stale_tree = add_held(&mut queue, stale_entry, stale_filing);
        let entry = queue.find("baz").unwrap().clone();
        queue
            .record_daemon_ocr_verdict(
                "baz",
                "",
                crate::test_support::daemon_nits_verdict(&entry),
                &stale_tree,
                &live(),
            )
            .unwrap();
        queue.save(&live()).unwrap();
        drop(queue);
        let view = run_status_on(
            Arc::new(FakeHttpClient::new()),
            None,
            40,
            &empty_scan(),
            &path,
            &missing_config_path(),
            &shipped_ruleset_path(),
        )
        .unwrap();
        assert!(
            view.contains(&format!(
                "bar submit devel:languages:python tree {} gate GREEN/attested/nits-waived",
                &waived_tree[..12]
            )),
            "view was: {view}"
        );
        assert!(
            view.contains(&format!(
                "baz submit devel:languages:python tree {} gate WAIT-NITS",
                &stale_tree[..12]
            )),
            "view was: {view}"
        );
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn held_filings_section_shows_attested_and_unbound_go_labels() {
        // The two unbound-GO labels reach the display: an
        // attested GO bound to no stamp evidence reads
        // ATTESTED-GO and a daemon-proven GO whose evidence
        // does not bind this entry's stamp reads UNBOUND-GO,
        // even though the stored stamp legs prove the tree in
        // both cases — neither files as GREEN, and neither is
        // STALE: the stamp proves the tree, the verdict leg is
        // what does not bind.
        let path = missing_queue_path();
        let mut queue = Queue::open(&path).unwrap();
        let mut attested_entry = stamped_entry();
        let attested_tree = attested_entry.gate_stamp.as_ref().unwrap().tree.clone();
        attested_entry.ocr_verdict = Some(go_verdict(&attested_tree));
        let attested_tree = add_held(&mut queue, attested_entry, submit_filing(attested_tree));
        let mut unbound_entry = stamped_entry();
        unbound_entry.package = "bar".to_string();
        assert!(
            unbound_entry.record_gate_identity(&crate::queue::StampIdentity::obs(
                "bar",
                crate::test_support::TEST_SOURCE_SRCMD5,
            ))
        );
        let unbound_tree = unbound_entry.gate_stamp.as_ref().unwrap().tree.clone();
        let unbound_verdict = crate::test_support::daemon_go_for_tree(&unbound_tree);
        assert!(unbound_verdict.is_daemon_proven());
        unbound_entry.ocr_verdict = Some(unbound_verdict);
        let mut unbound_filing = submit_filing(unbound_tree);
        unbound_filing.source_packages = vec!["bar".to_string()];
        unbound_filing.identity.source_revs = [(
            "bar".to_string(),
            crate::test_support::TEST_SOURCE_SRCMD5.to_string(),
        )]
        .into_iter()
        .collect();
        let unbound_tree = add_held(&mut queue, unbound_entry, unbound_filing);
        queue.save(&live()).unwrap();
        drop(queue);
        let view = run_status_on(
            Arc::new(FakeHttpClient::new()),
            None,
            40,
            &empty_scan(),
            &path,
            &missing_config_path(),
            &shipped_ruleset_path(),
        )
        .unwrap();
        assert!(
            view.contains(&format!(
                "foo submit devel:languages:python tree {} gate ATTESTED-GO",
                &attested_tree[..12]
            )),
            "view was: {view}"
        );
        assert!(
            view.contains(&format!(
                "bar submit devel:languages:python tree {} gate UNBOUND-GO",
                &unbound_tree[..12]
            )),
            "view was: {view}"
        );
        assert!(!view.contains("gate GREEN"), "view was: {view}");
        assert!(!view.contains("gate STALE"), "view was: {view}");
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn held_filings_section_marks_a_missing_or_wrong_tree_verdict_stale() {
        // No verdict recorded, or a verdict for another tree, is
        // STALE: the stored stamp legs prove the tree, but the
        // submitter drops the filing as unproved without a verdict
        // for this tree, so GREEN would lie.
        let path = missing_queue_path();
        let mut queue = Queue::open(&path).unwrap();
        let plain_entry = stamped_entry();
        let plain_tree = plain_entry.gate_stamp.as_ref().unwrap().tree.clone();
        let plain_tree = add_held(&mut queue, plain_entry, submit_filing(plain_tree));
        let mut wrong_tree_entry = stamped_entry();
        wrong_tree_entry.package = "bar".to_string();
        wrong_tree_entry.ocr_verdict = Some(go_verdict(&"f".repeat(64)));
        let wrong_tree = wrong_tree_entry.gate_stamp.as_ref().unwrap().tree.clone();
        let mut wrong_tree_filing = submit_filing(wrong_tree);
        wrong_tree_filing.source_packages = vec!["bar".to_string()];
        let wrong_tree = add_held(&mut queue, wrong_tree_entry, wrong_tree_filing);
        queue.save(&live()).unwrap();
        drop(queue);
        let view = run_status_on(
            Arc::new(FakeHttpClient::new()),
            None,
            40,
            &empty_scan(),
            &path,
            &missing_config_path(),
            &shipped_ruleset_path(),
        )
        .unwrap();
        assert!(
            view.contains(&format!(
                "foo submit devel:languages:python tree {} gate STALE",
                &plain_tree[..12]
            )),
            "view was: {view}"
        );
        assert!(
            view.contains(&format!(
                "bar submit devel:languages:python tree {} gate STALE",
                &wrong_tree[..12]
            )),
            "view was: {view}"
        );
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn held_filings_section_respects_the_packages_filter() {
        // `--packages` scopes the held rows like the live rows.
        let path = missing_queue_path();
        let tree = store_with_held_foo(&path);
        let mut queue = Queue::open(&path).unwrap();
        let mut bar_entry = stamped_entry();
        bar_entry.package = "bar".to_string();
        let mut bar_filing = submit_filing(tree.clone());
        bar_filing.source_packages = vec!["bar".to_string()];
        bar_filing.description = "Update bar to 1.1".to_string();
        add_held(&mut queue, bar_entry, bar_filing);
        queue.save(&live()).unwrap();
        drop(queue);
        let view = run_status_on(
            Arc::new(FakeHttpClient::new()),
            Some(&["bar".to_string()]),
            40,
            &empty_scan(),
            &path,
            &missing_config_path(),
            &shipped_ruleset_path(),
        )
        .unwrap();
        assert!(
            view.contains("== held filings (store-read from"),
            "view was: {view}"
        );
        assert!(view.contains("bar submit"), "view was: {view}");
        assert!(!view.contains("foo submit"), "view was: {view}");
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn held_filings_section_filters_by_target_package_for_renamed_package() {
        // A renamed devel package (Factory `foo`, devel
        // `foo-renamed`): the held row filters by the target name,
        // like the live row — `--packages foo-renamed` shows it,
        // `--packages foo` does not.
        let path = missing_queue_path();
        let mut queue = Queue::open(&path).unwrap();
        let entry = stamped_entry();
        let tree = entry.gate_stamp.as_ref().unwrap().tree.clone();
        let mut filing = submit_filing(tree);
        filing.source_packages = vec!["foo-renamed".to_string()];
        add_held(&mut queue, entry, filing);
        queue.save(&live()).unwrap();
        drop(queue);
        let renamed = run_status_on(
            Arc::new(FakeHttpClient::new()),
            Some(&["foo-renamed".to_string()]),
            40,
            &empty_scan(),
            &path,
            &missing_config_path(),
            &shipped_ruleset_path(),
        )
        .unwrap();
        assert!(renamed.contains("foo submit"), "view was: {renamed}");
        let factory = run_status_on(
            Arc::new(FakeHttpClient::new()),
            Some(&["foo".to_string()]),
            40,
            &empty_scan(),
            &path,
            &missing_config_path(),
            &shipped_ruleset_path(),
        )
        .unwrap();
        assert!(!factory.contains("foo submit"), "view was: {factory}");
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn held_filings_section_filters_maintenance_incident_by_entry_package() {
        // A held SLE maintenance incident filters by the entry
        // package its row carries: `--packages foo` shows it on
        // the review surface, even though its source package is
        // the instance's dotted name.
        let path = missing_queue_path();
        let mut queue = Queue::open(&path).unwrap();
        let entry = stamped_entry();
        let tree = entry.gate_stamp.as_ref().unwrap().tree.clone();
        let filing = PendingFiling {
            kind: "maintenance-obs".to_string(),
            source_project: "home:alice:branches:OBS_Maintained:foo".to_string(),
            source_packages: vec!["foo.SUSE_SLE-15-SP6_Update".to_string()],
            target_project: "fixture:Maintenance".to_string(),
            target_releaseproject: Some("SUSE:SLE-15-SP6:Update".to_string()),
            description: "Maintenance update for foo".to_string(),
            changes_entry: String::new(),
            cves: Vec::new(),
            tree,
            identity: Default::default(),
            gitea_owner: None,
            gitea_repo: None,
            gitea_head: None,
            gitea_base: None,
            gitea_title: None,
            retry_after: None,
            validator_refusal_rule: None,
            validator_refusal_count: 0,
        };
        add_held(&mut queue, entry, filing);
        queue.save(&live()).unwrap();
        drop(queue);
        let view = run_status_on(
            Arc::new(FakeHttpClient::new()),
            Some(&["foo".to_string()]),
            40,
            &empty_scan(),
            &path,
            &missing_config_path(),
            &shipped_ruleset_path(),
        )
        .unwrap();
        assert!(view.contains("foo maintenance-obs"), "view was: {view}");
        // A filter naming another package still scopes it out.
        let other = run_status_on(
            Arc::new(FakeHttpClient::new()),
            Some(&["bar".to_string()]),
            40,
            &empty_scan(),
            &path,
            &missing_config_path(),
            &shipped_ruleset_path(),
        )
        .unwrap();
        assert!(!other.contains("foo maintenance-obs"), "view was: {other}");
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn held_filings_section_filters_gitea_maintenance_by_repo() {
        // A Gitea maintenance PR targets `owner/repo`, so the live
        // filter reads the repo name; the held row matches.
        let path = missing_queue_path();
        let mut queue = Queue::open(&path).unwrap();
        let entry = stamped_entry();
        let tree = entry.gate_stamp.as_ref().unwrap().tree.clone();
        let filing = PendingFiling {
            kind: "maintenance-gitea".to_string(),
            source_project: String::new(),
            source_packages: vec!["foo".to_string()],
            target_project: "openSUSE".to_string(),
            target_releaseproject: None,
            description: "Maintenance update for foo".to_string(),
            changes_entry: String::new(),
            cves: Vec::new(),
            tree,
            identity: Default::default(),
            gitea_owner: Some("openSUSE".to_string()),
            gitea_repo: Some("pool-leap-16.0".to_string()),
            gitea_head: Some("scarabeus_iv:foo-leap-16.0".to_string()),
            gitea_base: Some("main".to_string()),
            gitea_title: Some("Update foo".to_string()),
            retry_after: None,
            validator_refusal_rule: None,
            validator_refusal_count: 0,
        };
        add_held(&mut queue, entry, filing);
        queue.save(&live()).unwrap();
        drop(queue);
        let by_package = run_status_on(
            Arc::new(FakeHttpClient::new()),
            Some(&["foo".to_string()]),
            40,
            &empty_scan(),
            &path,
            &missing_config_path(),
            &shipped_ruleset_path(),
        )
        .unwrap();
        assert!(
            !by_package.contains("foo maintenance-gitea"),
            "view was: {by_package}"
        );
        let by_repo = run_status_on(
            Arc::new(FakeHttpClient::new()),
            Some(&["pool-leap-16.0".to_string()]),
            40,
            &empty_scan(),
            &path,
            &missing_config_path(),
            &shipped_ruleset_path(),
        )
        .unwrap();
        assert!(
            by_repo.contains("foo maintenance-gitea"),
            "view was: {by_repo}"
        );
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn held_filings_section_strips_hostile_description() {
        // A newline in a store-controlled description must not
        // forge a row: the row renders the description's first
        // line only, on one line, and the second line appears
        // nowhere in the view.
        let path = missing_queue_path();
        let mut queue = Queue::open(&path).unwrap();
        let entry = stamped_entry();
        let tree = entry.gate_stamp.as_ref().unwrap().tree.clone();
        let mut filing = submit_filing(tree);
        filing.description = "line1\nline2".to_string();
        add_held(&mut queue, entry, filing);
        queue.save(&live()).unwrap();
        drop(queue);
        let view = run_status_on(
            Arc::new(FakeHttpClient::new()),
            None,
            40,
            &empty_scan(),
            &path,
            &missing_config_path(),
            &shipped_ruleset_path(),
        )
        .unwrap();
        let row_lines: Vec<&str> = view.lines().filter(|line| line.contains("line1")).collect();
        assert_eq!(row_lines.len(), 1, "view was: {view}");
        assert!(row_lines[0].ends_with("— line1"), "view was: {view}");
        assert!(!view.contains("line2"), "view was: {view}");
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn held_filings_section_warns_on_unreadable_store() {
        // A corrupt store warns in the view and the live view
        // still renders: a broken store must not take the live
        // view down with it.
        let path = missing_queue_path();
        std::fs::write(&path, "not json").unwrap();
        let view = run_status_on(
            Arc::new(FakeHttpClient::new()),
            None,
            40,
            &empty_scan(),
            &path,
            &missing_config_path(),
            &shipped_ruleset_path(),
        )
        .unwrap();
        assert!(view.contains("no scannable instances"), "view was: {view}");
        assert!(
            view.contains("warning: held filings unreadable (see verdict"),
            "view was: {view}"
        );
        let _ = std::fs::remove_file(&path);
    }

    /// A store with three actions landed today, one per kind
    /// except follow-up, plus one follow-up from yesterday: the
    /// section shows today's per-kind usage against the config
    /// day caps, and yesterday's action does not count.
    fn caps_store(path: &str, config: &str) -> String {
        // Pin the test clock here, not in the caller: the
        // stamps below read it, and a future caller that
        // forgets to pin would let them straddle midnight.
        let _clock = crate::observer::PinnedToday::pin_unless_pinned();
        let queue_path = path.to_string();
        let config_path = missing_config_path();
        std::fs::write(&config_path, config).unwrap();
        let now = crate::queue::now_unix();
        let day_start = now - (now % 86_400);
        let mut record =
            ReviewRecord::new("obs:123", "default", "obs", "bump foo", "someone", None);
        for (kind, at) in [
            ("comment", now.to_string()),
            ("comment", now.to_string()),
            ("request-changes", now.to_string()),
            ("follow-up", (day_start - 1).to_string()),
        ] {
            record.action_history.push(ReviewAction {
                action: kind.to_string(),
                id: format!("{kind}-{at}"),
                at,
                fingerprint: "fp".to_string(),
            });
        }
        let mut store = Queue::open(&queue_path).unwrap();
        store.reviews_mut().push(record);
        store.save(&live()).unwrap();
        drop(store);
        config_path
    }

    const CAPS_CONFIG: &str = "dry_run: false\nmax_review_actions_per_day: 100\nmax_comment_actions_per_day: 60\nmax_request_changes_actions_per_day: 40\nmax_follow_up_actions_per_day: 20\nmax_accept_actions_per_day: 60\n";

    #[test]
    fn review_action_caps_section_shows_today_usage_against_the_day_cap() {
        let _clock = crate::observer::PinnedToday::pin();
        // An empty budget ledger beside the store, so the budget
        // section renders instead of warning: the test pins the
        // caps line with no warnings anywhere in the view.
        let (queue_path, _) = budget_paths();
        let config_path = caps_store(&queue_path, CAPS_CONFIG);
        let (year, month, _) = crate::observer::today_utc();
        write_budget_ledger(&queue_path, &format!("{year:04}-{month:02}"), &[]);
        let view = run_status_on(
            Arc::new(FakeHttpClient::new()),
            None,
            40,
            &empty_scan(),
            &queue_path,
            &config_path,
            &shipped_ruleset_path(),
        )
        .unwrap();
        assert!(
            view.contains(&format!(
                "== review action caps today (store-read from {queue_path}): comment 2/60, request-changes 1/40, follow-up 0/20, accept 0/60, total 3/100"
            )),
            "view was: {view}"
        );
        assert!(!view.contains("warning:"), "view was: {view}");
        let _ = std::fs::remove_dir_all(budget_dir(&queue_path));
        let _ = std::fs::remove_file(&config_path);
    }

    #[test]
    fn review_action_caps_section_marks_a_kind_at_its_cap() {
        let _clock = crate::observer::PinnedToday::pin();
        // 60 comments today is the comment day cap: the kind
        // reads "(cap reached)" while the total (60 of 100)
        // does not.
        let queue_path = missing_queue_path();
        let config_path = missing_config_path();
        std::fs::write(&config_path, CAPS_CONFIG).unwrap();
        let now = crate::queue::now_unix();
        let mut record =
            ReviewRecord::new("obs:123", "default", "obs", "bump foo", "someone", None);
        for i in 0..60 {
            record.action_history.push(ReviewAction {
                action: "comment".to_string(),
                id: format!("c{i}"),
                at: now.to_string(),
                fingerprint: format!("fpc{i}"),
            });
        }
        let mut store = Queue::open(&queue_path).unwrap();
        store.reviews_mut().push(record);
        store.save(&live()).unwrap();
        drop(store);
        let view = run_status_on(
            Arc::new(FakeHttpClient::new()),
            None,
            40,
            &empty_scan(),
            &queue_path,
            &config_path,
            &shipped_ruleset_path(),
        )
        .unwrap();
        assert!(
            view.contains("comment 60/60 (cap reached)"),
            "view was: {view}"
        );
        assert!(view.contains("total 60/100"), "view was: {view}");
        assert!(
            !view.contains("total 60/100 (cap reached)"),
            "view was: {view}"
        );
        let _ = std::fs::remove_file(&queue_path);
        let _ = std::fs::remove_file(&config_path);
    }

    #[test]
    fn review_action_caps_section_warns_on_an_unreadable_store() {
        // A malformed store warns and renders no usage line: the
        // view must never present invented counts. (A missing
        // store reads as empty, so the warning needs corrupt
        // content, not a missing path.)
        let queue_path = missing_queue_path();
        std::fs::write(&queue_path, "not json").unwrap();
        let view = run_status_on(
            Arc::new(FakeHttpClient::new()),
            None,
            40,
            &empty_scan(),
            &queue_path,
            &missing_config_path(),
            &shipped_ruleset_path(),
        )
        .unwrap();
        assert!(
            view.contains("warning: review action caps unreadable (see verdict"),
            "view was: {view}"
        );
        assert!(
            !view.contains("== review action caps today"),
            "view was: {view}"
        );
        let _ = std::fs::remove_file(&queue_path);
    }

    #[test]
    fn review_action_caps_section_falls_back_to_default_caps_on_an_unreadable_config() {
        // A real empty store with no config file: the section
        // still renders, against the default caps, with a
        // warning that says so.
        let queue_path = missing_queue_path();
        {
            let mut queue = Queue::open(&queue_path).unwrap();
            queue.save(&live()).unwrap();
        }
        let view = run_status_on(
            Arc::new(FakeHttpClient::new()),
            None,
            40,
            &empty_scan(),
            &queue_path,
            &missing_config_path(),
            &shipped_ruleset_path(),
        )
        .unwrap();
        assert!(
            view.contains(&format!(
                "== review action caps today (store-read from {queue_path}): comment 0/60, request-changes 0/40, follow-up 0/20, accept 0/60, total 0/100"
            )),
            "view was: {view}"
        );
        assert!(
            view.contains("warning: config unreadable:"),
            "view was: {view}"
        );
        let _ = std::fs::remove_file(&queue_path);
    }

    /// A queue path and a config path in their own fresh temp dir,
    /// so the budget ledger beside the queue file is unique per
    /// test and no test can see another's ledger.
    fn budget_paths() -> (String, String) {
        let dir =
            crate::test_support::test_tmp_fixture_dir("freshcrab-status-test-budget").unwrap();
        (
            format!("{}/queue.json", dir.display()),
            format!("{}/config.yaml", dir.display()),
        )
    }

    /// A config with the observer budget: token cap, money cap in
    /// micros, and the `cheap` model priced at 1.00 in / 2.00 out
    /// per million tokens.
    fn write_budget_config(path: &str, token_cap: u64, money_cap_micros: u64) {
        std::fs::write(
            path,
            format!(
                "dry_run: false\nobserver:\n  token_cap: {token_cap}\n  money_cap_micros: {money_cap_micros}\n  prices:\n    - cheap=1.00:2.00\n"
            ),
        )
        .unwrap();
    }

    /// A budget ledger beside `queue_path` for `month`, with the
    /// given day entries: (day key, input tokens, output tokens,
    /// cost micros), all for the `obs` client at the config price.
    fn write_budget_ledger(queue_path: &str, month: &str, days: &[(&str, u64, u64, u64)]) {
        let mut days_json = serde_json::Map::new();
        for (key, input, output, micros) in days {
            days_json.insert(
                (*key).to_string(),
                serde_json::json!({
                    "clients": { "obs": {
                        "input_tokens": input,
                        "output_tokens": output,
                        "cost_micros": micros,
                    } },
                }),
            );
        }
        let ledger = serde_json::json!({
            "version": crate::observer::BUDGET_LEDGER_VERSION,
            "month": month,
            "days": days_json,
            "carries": {},
        });
        let dir = std::path::Path::new(queue_path)
            .parent()
            .unwrap()
            .to_path_buf();
        std::fs::write(
            dir.join("budget.json"),
            serde_json::to_string_pretty(&ledger).unwrap(),
        )
        .unwrap();
    }

    /// The temp dir of a budget test's queue path, for cleanup.
    fn budget_dir(queue_path: &str) -> std::path::PathBuf {
        std::path::Path::new(queue_path)
            .parent()
            .unwrap()
            .to_path_buf()
    }

    /// A budget ledger beside `queue_path` for `month`, with one
    /// day carrying an attribution row: the stored shape
    /// `record_attributed` / `record_external_metered` write.
    fn write_attribution_ledger(queue_path: &str, month: &str, day: &str) {
        let ledger = serde_json::json!({
            "version": crate::observer::BUDGET_LEDGER_VERSION,
            "month": month,
            "days": {
                day: {
                    "clients": { "obs": {
                        "input_tokens": 100,
                        "output_tokens": 50,
                        "cost_micros": 1000,
                    } },
                    "attribution": [ {
                        "package": "alpha",
                        "step": "updating",
                        "model": "test-model",
                        "backend": "opencode",
                        "input": 100,
                        "output": 50,
                        "cache_read": 20,
                        "cache_write": 5,
                        "cost_micros": 1000,
                    } ],
                },
            },
            "carries": {},
        });
        let dir = budget_dir(queue_path);
        std::fs::write(
            dir.join("budget.json"),
            serde_json::to_string_pretty(&ledger).unwrap(),
        )
        .unwrap();
    }

    #[test]
    fn status_json_and_text_agree_on_legacy_row_accuracy() {
        let _clock = crate::observer::PinnedToday::pin();
        let (queue_path, config_path) = budget_paths();
        std::fs::write(&config_path, "").unwrap();
        let (year, month, day) = crate::observer::today_utc();
        let month = format!("{year:04}-{month:02}");
        let day = format!("{month}-{day:02}");
        write_attribution_ledger(&queue_path, &month, &day);
        let path = budget_dir(&queue_path).join("budget.json");
        let mut ledger: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        let rows = ledger["days"][&day]["attribution"].as_array_mut().unwrap();
        let mut unknown = rows[0].clone();
        unknown["package"] = "beta".into();
        unknown["cost_micros"] = u64::MAX.into();
        rows.push(unknown.clone());
        unknown["package"] = "gamma".into();
        unknown["overflow"] = true.into();
        rows.push(unknown.clone());
        unknown["package"] = "mixed".into();
        rows.push(unknown.clone());
        unknown.as_object_mut().unwrap().remove("overflow");
        rows.push(unknown);
        std::fs::write(&path, serde_json::to_vec(&ledger).unwrap()).unwrap();
        let json: serde_json::Value = serde_json::from_str(
            &run_status_json(None, &queue_path, &config_path, &shipped_ruleset_path())
                .unwrap()
                .0,
        )
        .unwrap();
        let text = run_status_on(
            Arc::new(FakeHttpClient::new()),
            None,
            40,
            &empty_scan(),
            &queue_path,
            &config_path,
            &shipped_ruleset_path(),
        )
        .unwrap();
        for period in ["attribution_today", "attribution_month"] {
            let rows = &json["budget"][period];
            assert_eq!(rows[0]["overflow"], false);
            assert!(rows[1].get("overflow").is_none());
            assert_eq!(rows[2]["overflow"], true);
            assert!(rows[2].get("overflow_unknown").is_none());
            assert_eq!(rows[3]["overflow"], true);
            assert_eq!(rows[3]["overflow_unknown"], true);
        }
        for (package, label) in [
            ("alpha", "$0.00"),
            ("beta", "accuracy unknown"),
            ("gamma", "values clamped"),
            (
                "mixed",
                "overflow; values clamped; legacy data; accuracy unknown",
            ),
        ] {
            assert!(
                text.lines()
                    .any(|line| line.contains(package) && line.contains(label)),
                "{text}"
            );
        }
        let _ = std::fs::remove_dir_all(budget_dir(&queue_path));
        let _ = std::fs::remove_file(&config_path);
    }

    #[test]
    fn status_json_lists_open_items_in_the_board_shape() {
        let (queue_path, config_path) = budget_paths();
        let now = crate::queue::now_unix();
        {
            let mut queue = Queue::open(&queue_path).unwrap();
            let entry = QueueEntry::new(
                "alpha",
                "1",
                "2",
                "event",
                &crate::target::Target::Factory,
                crate::queue::UpdateKind::Routine,
            );
            queue
                .add(entry, crate::queue::DedupChecks::none(), &live())
                .unwrap();
            let entry = QueueEntry::new(
                "beta",
                "1",
                "2",
                "event",
                &crate::target::Target::Factory,
                crate::queue::UpdateKind::Routine,
            );
            queue
                .add(entry, crate::queue::DedupChecks::none(), &live())
                .unwrap();
            let entry = QueueEntry::new(
                "gamma",
                "1",
                "2",
                "event",
                &crate::target::Target::Factory,
                crate::queue::UpdateKind::Routine,
            );
            queue
                .add(entry, crate::queue::DedupChecks::none(), &live())
                .unwrap();
            // alpha works the updating phase; beta waits on a
            // human with an ask and options; gamma is done.
            queue
                .record_external_event(
                    "alpha",
                    "",
                    &crate::queue::ExternalEvent {
                        to: "updating".to_string(),
                        agent: "worker-1".to_string(),
                        event: "transition".to_string(),
                        blocker: None,
                        ask: None,
                        options: Vec::new(),
                        factory_version: None,
                        upstream_version: None,
                    },
                    &live(),
                )
                .unwrap();
            queue
                .record_external_event(
                    "beta",
                    "",
                    &crate::queue::ExternalEvent {
                        to: "waiting-user".to_string(),
                        agent: "worker-2".to_string(),
                        event: "ask".to_string(),
                        blocker: Some("no devel project".to_string()),
                        ask: Some("which unblock path?".to_string()),
                        options: vec!["drop it".to_string(), "ship it".to_string()],
                        factory_version: None,
                        upstream_version: None,
                    },
                    &live(),
                )
                .unwrap();
            queue.set_status_for("gamma", "", "done", &live()).unwrap();
            queue.save(&live()).unwrap();
        }
        std::fs::write(&config_path, "").unwrap();
        let (year, month, day) = crate::observer::today_utc();
        let month_key = format!("{year:04}-{month:02}");
        let day_key = format!("{month_key}-{day:02}");
        write_attribution_ledger(&queue_path, &month_key, &day_key);
        let text = run_status_json(None, &queue_path, &config_path, &shipped_ruleset_path())
            .unwrap()
            .0;
        let doc: serde_json::Value = serde_json::from_str(&text).unwrap();
        let open = doc["open"].as_array().unwrap();
        assert_eq!(open.len(), 2, "doc was: {text}");
        let alpha = open.iter().find(|item| item["package"] == "alpha").unwrap();
        assert_eq!(alpha["phase"], "updating");
        assert_eq!(alpha["step"], "updating");
        assert_eq!(alpha["agent"], "worker-1");
        assert_eq!(alpha["stale"], false);
        assert!(
            !alpha["events"].as_array().unwrap().is_empty(),
            "doc was: {text}"
        );
        let beta = open.iter().find(|item| item["package"] == "beta").unwrap();
        assert_eq!(beta["phase"], "waiting-user");
        assert_eq!(beta["ask"], "which unblock path?");
        assert_eq!(beta["options"], serde_json::json!(["drop it", "ship it"]));
        assert_eq!(doc["counts"]["open"], 2);
        assert_eq!(doc["counts"]["in_progress"], 1);
        assert_eq!(doc["counts"]["escalated"], 1);
        let rows = doc["budget"]["attribution_month"].as_array().unwrap();
        assert_eq!(rows.len(), 1, "doc was: {text}");
        assert_eq!(rows[0]["package"], "alpha");
        assert_eq!(rows[0]["cache_read"], 20);
        assert_eq!(doc["in_flight"]["in_flight"], true);
        let flight = doc["in_flight"]["entries"].as_array().unwrap();
        assert_eq!(flight.len(), 1, "doc was: {text}");
        assert_eq!(flight[0]["package"], "alpha");
        assert_eq!(flight[0]["locked_by"], "worker-1");
        assert!(
            flight[0]["since"].as_u64().unwrap() <= now + 5,
            "doc was: {text}"
        );
        let _ = std::fs::remove_dir_all(budget_dir(&queue_path));
        let _ = std::fs::remove_file(&config_path);
    }

    #[test]
    fn status_surfaces_scrub_ocr_excerpts_like_the_api() {
        // The status text and JSON leave the queue store for
        // the operator (and the orchestrator reading
        // `status --json`), so worker text carrying an OCR
        // NO-GO excerpt collapses there exactly as on the
        // served API record; ordinary reasons cross verbatim.
        let mut entry = QueueEntry::new(
            "alpha",
            "1",
            "2",
            "event",
            &Target::Factory,
            UpdateKind::Routine,
        );
        entry.status = "escalated".to_string();
        entry.escalation_reason = Some("OCR NO-GO SECRET-REASON".to_string());
        let mut handoff = crate::queue::HandoffRecord::new(
            crate::queue::HandoffKind::Human,
            "fixing",
            crate::queue::HandoffProgress::default(),
            Vec::new(),
            "OCR NO-GO SECRET-ASK",
            "evidence",
            1,
            "worker-1",
            None,
        );
        handoff.options = vec![
            "OCR NO-GO SECRET-OPTION".to_string(),
            "retry the build".to_string(),
        ];
        entry.handoff = Some(handoff);
        entry.events.push(crate::queue::QueueEvent {
            time: "100".to_string(),
            package: "alpha".to_string(),
            instance: String::new(),
            from: "updating".to_string(),
            to: "escalated".to_string(),
            event: "ask".to_string(),
            agent: "worker-1".to_string(),
            blocker: Some("OCR NO-GO SECRET-EVENT-BLOCKER".to_string()),
            ask: Some("OCR NO-GO SECRET-EVENT-ASK".to_string()),
            options: vec!["OCR NO-GO SECRET-EVENT-OPTION".to_string()],
            next: Some("OCR NO-GO SECRET-EVENT-NEXT".to_string()),
        });
        let doc = open_item_json(&entry, 200).to_string();
        for marker in [
            "SECRET-REASON",
            "SECRET-ASK",
            "SECRET-OPTION",
            "SECRET-EVENT-BLOCKER",
            "SECRET-EVENT-ASK",
            "SECRET-EVENT-OPTION",
            "SECRET-EVENT-NEXT",
        ] {
            assert!(!doc.contains(marker), "{marker} crossed status JSON: {doc}");
        }
        assert!(doc.contains("OCR NO-GO (see OCR findings)"));
        assert!(doc.contains("retry the build"));
        assert!(!escalated_row(&entry).contains("SECRET-REASON"));
        let mut record = ReviewRecord::new("obs:9", "default", "obs", "bump foo", "alice", None);
        record.escalation_reason = Some("OCR NO-GO SECRET-RECORD-REASON".to_string());
        assert!(!escalated_record_row(&record).contains("SECRET-RECORD-REASON"));
        assert!(!parked_row(&record).contains("SECRET-RECORD-REASON"));
        let batch: BatchRecord = serde_json::from_value(serde_json::json!({
            "id": "batch-escalated",
            "devel_project": "KDE:Gear",
            "factory_version": "1.0",
            "upstream_version": "2.0",
            "members": ["foo"],
            "status": "escalated",
            "escalation_reason": "OCR NO-GO SECRET-BATCH-REASON",
            "decision": "OCR NO-GO SECRET-BATCH-DECISION",
            "member_outcomes": [{
                "package": "foo",
                "state": "failed",
                "step": "validate",
                "detail": "OCR NO-GO SECRET-OUTCOME-DETAIL"
            }],
            "created_at": "100",
            "updated_at": "100"
        }))
        .unwrap();
        assert!(!escalated_batch_row(&batch).contains("SECRET-BATCH-REASON"));
        let data = StatusData::load(
            &missing_queue_path(),
            &missing_config_path(),
            &shipped_ruleset_path(),
        );
        let doc = batch_json(&batch, &data).to_string();
        for marker in [
            "SECRET-BATCH-REASON",
            "SECRET-BATCH-DECISION",
            "SECRET-OUTCOME-DETAIL",
        ] {
            assert!(!doc.contains(marker), "{marker} crossed batch JSON: {doc}");
        }
        assert!(doc.contains("OCR NO-GO (see OCR findings)"));
        // An ordinary reason crosses verbatim on every row.
        entry.escalation_reason = Some("needs a human".to_string());
        assert!(escalated_row(&entry).contains("needs a human"));
    }

    #[test]
    fn status_json_shows_no_ask_off_waiting_user() {
        // The ask is the open question for a waiting-user entry:
        // a pending entry carrying a handoff record (the hotfix
        // fix-work router enqueues with one) shows no ask and no
        // options — the handoff is routing data, not a question.
        let (queue_path, config_path) = budget_paths();
        {
            let mut queue = Queue::open(&queue_path).unwrap();
            let mut entry = QueueEntry::new(
                "delta",
                "1",
                "2",
                "event",
                &crate::target::Target::Factory,
                crate::queue::UpdateKind::Routine,
            );
            entry.handoff = Some(crate::queue::HandoffRecord::new(
                crate::queue::HandoffKind::Human,
                "fixing",
                crate::queue::HandoffProgress::default(),
                Vec::new(),
                "which fix?",
                "fix-work routing",
                1,
                "worker-1",
                None,
            ));
            queue
                .add(entry, crate::queue::DedupChecks::none(), &live())
                .unwrap();
            queue.save(&live()).unwrap();
        }
        std::fs::write(&config_path, "").unwrap();
        let text = run_status_json(None, &queue_path, &config_path, &shipped_ruleset_path())
            .unwrap()
            .0;
        let doc: serde_json::Value = serde_json::from_str(&text).unwrap();
        let open = doc["open"].as_array().unwrap();
        assert_eq!(open.len(), 1, "doc was: {text}");
        let delta = &open[0];
        assert_eq!(delta["package"], "delta");
        assert_eq!(delta["phase"], "queued");
        assert!(delta["ask"].is_null(), "doc was: {text}");
        assert_eq!(delta["options"], serde_json::json!([]), "doc was: {text}");
        let _ = std::fs::remove_dir_all(budget_dir(&queue_path));
        let _ = std::fs::remove_file(&config_path);
    }

    #[test]
    fn in_flight_reports_busy_and_idle_with_the_gate_exit() {
        let (queue_path, config_path) = budget_paths();
        {
            let mut queue = Queue::open(&queue_path).unwrap();
            let entry = QueueEntry::new(
                "alpha",
                "1",
                "2",
                "event",
                &crate::target::Target::Factory,
                crate::queue::UpdateKind::Routine,
            );
            queue
                .add(entry, crate::queue::DedupChecks::none(), &live())
                .unwrap();
            queue
                .record_external_event(
                    "alpha",
                    "",
                    &crate::queue::ExternalEvent {
                        to: "updating".to_string(),
                        agent: "worker-1".to_string(),
                        event: "transition".to_string(),
                        blocker: None,
                        ask: None,
                        options: Vec::new(),
                        factory_version: None,
                        upstream_version: None,
                    },
                    &live(),
                )
                .unwrap();
            queue.save(&live()).unwrap();
        }
        std::fs::write(&config_path, "").unwrap();
        let (text, busy) =
            run_status_in_flight(&queue_path, &config_path, &shipped_ruleset_path(), true).unwrap();
        assert!(busy, "text was: {text}");
        let doc: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert_eq!(doc["in_flight"], true);
        let (text, busy) =
            run_status_in_flight(&queue_path, &config_path, &shipped_ruleset_path(), false)
                .unwrap();
        assert!(busy, "text was: {text}");
        assert!(text.contains("in flight: alpha"), "text was: {text}");
        let _ = std::fs::remove_dir_all(budget_dir(&queue_path));
        let _ = std::fs::remove_file(&config_path);
        // A stale lock is dead work: it must not block a restart.
        // The lock is taken at epoch 1000, so it is reclaimable
        // at any real now.
        let (queue_path, config_path) = budget_paths();
        {
            let mut queue = Queue::open(&queue_path).unwrap();
            let entry = QueueEntry::new(
                "alpha",
                "1",
                "2",
                "event",
                &crate::target::Target::Factory,
                crate::queue::UpdateKind::Routine,
            );
            queue
                .add(entry, crate::queue::DedupChecks::none(), &live())
                .unwrap();
            queue
                .lock_entry_for("alpha", "", "worker-1", 1000, &live())
                .unwrap();
            queue
                .set_status_for("alpha", "", "in_progress", &live())
                .unwrap();
            queue.save(&live()).unwrap();
        }
        std::fs::write(&config_path, "").unwrap();
        let (text, busy) =
            run_status_in_flight(&queue_path, &config_path, &shipped_ruleset_path(), false)
                .unwrap();
        assert!(!busy, "text was: {text}");
        assert!(text.contains("idle"), "text was: {text}");
        let _ = std::fs::remove_dir_all(budget_dir(&queue_path));
        let _ = std::fs::remove_file(&config_path);
    }

    #[test]
    fn in_flight_counts_a_pending_entry_with_a_live_lock() {
        // A live lock is work in progress whatever the phase: a
        // pending entry whose filing a worker holds is being
        // filed, not idle, so the restart check waits for it.
        let (queue_path, config_path) = budget_paths();
        {
            let mut queue = Queue::open(&queue_path).unwrap();
            let entry = QueueEntry::new(
                "alpha",
                "1",
                "2",
                "event",
                &crate::target::Target::Factory,
                crate::queue::UpdateKind::Routine,
            );
            queue
                .add(entry, crate::queue::DedupChecks::none(), &live())
                .unwrap();
            queue
                .record_pending_filing(
                    "alpha",
                    crate::queue::PendingFiling {
                        kind: "submit".to_string(),
                        source_project: "home:alice:branches:devel:languages:python".to_string(),
                        source_packages: vec!["alpha".to_string()],
                        target_project: "devel:languages:python".to_string(),
                        target_releaseproject: None,
                        description: "Update alpha to 2.0".to_string(),
                        changes_entry: String::new(),
                        cves: Vec::new(),
                        tree: "a".repeat(64),
                        identity: Default::default(),
                        gitea_owner: None,
                        gitea_repo: None,
                        gitea_head: None,
                        gitea_base: None,
                        gitea_title: None,
                        retry_after: None,
                        validator_refusal_rule: None,
                        validator_refusal_count: 0,
                    },
                    &live(),
                )
                .unwrap();
            queue
                .lock_entry_for("alpha", "", "worker-1", crate::queue::now_unix(), &live())
                .unwrap();
            queue.save(&live()).unwrap();
        }
        std::fs::write(&config_path, "").unwrap();
        let (text, busy) =
            run_status_in_flight(&queue_path, &config_path, &shipped_ruleset_path(), true).unwrap();
        assert!(busy, "text was: {text}");
        let doc: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert_eq!(doc["in_flight"], true);
        assert_eq!(doc["entries"][0]["package"], "alpha");
        let _ = std::fs::remove_dir_all(budget_dir(&queue_path));
        let _ = std::fs::remove_file(&config_path);
    }

    #[test]
    fn in_flight_counts_a_live_review_record_lock() {
        // A review record holding a live lock is server-act work
        // in flight: the restart gate must wait for it like an
        // entry lock, in text, in `--in-flight --json`, and in
        // the `status --json` in-flight answer. A reclaimable
        // review lock is dead work and must not block.
        for (locked_at, busy_expected) in [(crate::queue::now_unix(), true), (1000, false)] {
            let (queue_path, config_path) = budget_paths();
            {
                let mut queue = Queue::open(&queue_path).unwrap();
                let mut records = ReviewQueue::new(&mut queue);
                records.upsert(ReviewRecord::new(
                    "obs:42",
                    "default",
                    "obs",
                    "Some title",
                    "author",
                    None,
                ));
                records
                    .lock_record("default", "obs:42", "worker-2", locked_at, &live())
                    .unwrap();
                records.save(&live()).unwrap();
                drop(records);
                queue.save(&live()).unwrap();
            }
            std::fs::write(&config_path, "dry_run: false\n").unwrap();
            let (text, busy) =
                run_status_in_flight(&queue_path, &config_path, &shipped_ruleset_path(), true)
                    .unwrap();
            assert_eq!(busy, busy_expected, "text was: {text}");
            let doc: serde_json::Value = serde_json::from_str(&text).unwrap();
            assert_eq!(doc["in_flight"], busy_expected, "doc was: {text}");
            if busy_expected {
                assert_eq!(doc["entries"][0]["package"], "default obs:42");
                assert_eq!(doc["entries"][0]["instance"], "default");
                assert_eq!(doc["entries"][0]["locked_by"], "worker-2");
            }
            let (text, busy) =
                run_status_in_flight(&queue_path, &config_path, &shipped_ruleset_path(), false)
                    .unwrap();
            assert_eq!(busy, busy_expected, "text was: {text}");
            if busy_expected {
                assert!(
                    text.contains("in flight: default obs:42"),
                    "text was: {text}"
                );
            } else {
                assert!(text.contains("idle"), "text was: {text}");
            }
            let status_text =
                run_status_json(None, &queue_path, &config_path, &shipped_ruleset_path())
                    .unwrap()
                    .0;
            let status_doc: serde_json::Value = serde_json::from_str(&status_text).unwrap();
            assert_eq!(
                status_doc["in_flight"]["in_flight"], busy_expected,
                "status doc was: {status_text}"
            );
            let _ = std::fs::remove_dir_all(budget_dir(&queue_path));
            let _ = std::fs::remove_file(&config_path);
        }
    }

    #[test]
    fn in_flight_counts_an_escalated_unfinished_spawn() {
        // An escalated entry with an unfinished spawn is an
        // unresolved worker at any phase; a proven-finished
        // spawn is filing evidence, not work in flight.
        for finished in [false, true] {
            let (queue_path, config_path) = budget_paths();
            {
                let mut queue = Queue::open(&queue_path).unwrap();
                let mut entry = QueueEntry::new(
                    "alpha",
                    "1",
                    "2",
                    "event",
                    &crate::target::Target::Factory,
                    crate::queue::UpdateKind::Routine,
                );
                entry.status = "escalated".to_string();
                let mut spawn = crate::queue::SpawnRecord::new(
                    "run-esc",
                    "cid-esc",
                    "renamed-esc",
                    "/srv/work/run-esc",
                );
                spawn.finished = finished;
                entry.spawn_record = Some(spawn);
                queue
                    .add(entry, crate::queue::DedupChecks::none(), &live())
                    .unwrap();
                queue.save(&live()).unwrap();
            }
            std::fs::write(&config_path, "").unwrap();
            let (text, busy) =
                run_status_in_flight(&queue_path, &config_path, &shipped_ruleset_path(), true)
                    .unwrap();
            assert_eq!(busy, !finished, "finished={finished} text was: {text}");
            let _ = std::fs::remove_dir_all(budget_dir(&queue_path));
            let _ = std::fs::remove_file(&config_path);
        }
    }

    #[test]
    fn in_flight_fails_closed_on_namespace_degradation_not_budget() {
        // A config that cannot be read selects the live
        // namespace by fallback: the gate may be reading the
        // wrong fork, so idle is unprovable and the answer
        // fails closed naming the config. A budget-ledger
        // failure does not affect which namespace was read and
        // must not block a restart.
        let (queue_path, config_path) = budget_paths();
        std::fs::write(&queue_path, "{\"entries\":[]}").unwrap();
        std::fs::write(&config_path, "dry_run: [not-a-bool\n").unwrap();
        let (text, busy) =
            run_status_in_flight(&queue_path, &config_path, &shipped_ruleset_path(), true).unwrap();
        assert!(busy, "text was: {text}");
        let doc: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert_eq!(doc["in_flight"], true, "doc was: {text}");
        assert!(
            doc["error"]
                .as_str()
                .is_some_and(|error| error.contains("config")),
            "doc was: {text}"
        );
        let (text, busy) =
            run_status_in_flight(&queue_path, &config_path, &shipped_ruleset_path(), false)
                .unwrap();
        assert!(busy, "text was: {text}");
        assert!(text.contains("config"), "text was: {text}");
        assert!(!text.contains("idle: no work"), "text was: {text}");
        let status_text = run_status_json(None, &queue_path, &config_path, &shipped_ruleset_path())
            .unwrap()
            .0;
        let status_doc: serde_json::Value = serde_json::from_str(&status_text).unwrap();
        assert_eq!(
            status_doc["in_flight"]["in_flight"], true,
            "status doc was: {status_text}"
        );
        let _ = std::fs::remove_dir_all(budget_dir(&queue_path));
        let _ = std::fs::remove_file(&config_path);

        // Budget-only degradation: idle still answers idle.
        let (queue_path, config_path) = budget_paths();
        std::fs::write(&queue_path, "{\"entries\":[]}").unwrap();
        std::fs::write(&config_path, "dry_run: false\n").unwrap();
        std::fs::write(budget_dir(&queue_path).join("budget.json"), "not json").unwrap();
        let (text, busy) =
            run_status_in_flight(&queue_path, &config_path, &shipped_ruleset_path(), true).unwrap();
        assert!(!busy, "text was: {text}");
        let doc: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert_eq!(doc["in_flight"], false, "doc was: {text}");
        assert_eq!(doc["verdict"]["state"], "degraded", "doc was: {text}");
        let (text, busy) =
            run_status_in_flight(&queue_path, &config_path, &shipped_ruleset_path(), false)
                .unwrap();
        assert!(!busy, "text was: {text}");
        assert!(text.contains("idle"), "text was: {text}");
        let _ = std::fs::remove_dir_all(budget_dir(&queue_path));
        let _ = std::fs::remove_file(&config_path);
    }

    #[test]
    fn namespace_reasons_name_mode_but_not_budget() {
        // An invalid dry-run mode selection is
        // namespace-affecting; a budget failure is not. The
        // in-flight gate reads exactly this split.
        let (queue_path, config_path) = budget_paths();
        std::fs::write(&queue_path, "{\"entries\":[]}").unwrap();
        std::fs::write(&config_path, "dry_run: false\n").unwrap();
        std::fs::write(budget_dir(&queue_path).join("budget.json"), "not json").unwrap();
        let data = StatusData::load_with_env(
            &queue_path,
            &config_path,
            &shipped_ruleset_path(),
            Some("maybe".to_string()),
        );
        let sources: Vec<String> = data
            .namespace_reasons()
            .iter()
            .map(|reason| reason.source.clone())
            .collect();
        assert_eq!(sources, ["mode"]);
        let _ = std::fs::remove_dir_all(budget_dir(&queue_path));
        let _ = std::fs::remove_file(&config_path);
    }

    #[test]
    fn namespace_reasons_env_selection_survives_unreadable_config() {
        // A valid FRESHCRAB_DRY_RUN selects the namespace over
        // the config, so an unreadable config cannot have
        // selected the wrong fork: idle is provable and the
        // config degradation must not fail the gate closed.
        // Without a valid env value the unreadable config
        // selects live by fallback and still blocks.
        let (queue_path, config_path) = budget_paths();
        std::fs::write(&queue_path, "{\"entries\":[]}").unwrap();
        std::fs::write(&config_path, "dry_run: [not-a-bool\n").unwrap();
        for (env, shadow) in [
            ("false", false),
            ("true", true),
            ("0", false),
            ("yes", true),
        ] {
            let data = StatusData::load_with_env(
                &queue_path,
                &config_path,
                &shipped_ruleset_path(),
                Some(env.to_string()),
            );
            assert!(data.config_error.is_some(), "env {env}");
            assert_eq!(data.shadow, shadow, "env {env}");
            assert!(
                data.namespace_reasons().is_empty(),
                "env {env}: {:?}",
                data.namespace_reasons()
            );
        }
        for env in [None, Some("maybe".to_string()), Some(String::new())] {
            let data = StatusData::load_with_env(
                &queue_path,
                &config_path,
                &shipped_ruleset_path(),
                env.clone(),
            );
            assert!(
                !data.namespace_reasons().is_empty(),
                "env {env:?} must still block"
            );
        }
        let _ = std::fs::remove_dir_all(budget_dir(&queue_path));
        let _ = std::fs::remove_file(&config_path);
    }

    #[test]
    fn in_flight_text_rows_strip_store_controlled_fields() {
        // Package, step, and holder are store-controlled: a
        // newline in any of them must not forge an extra
        // in-flight row in the restart gate's text answer.
        let (queue_path, config_path) = budget_paths();
        {
            let mut queue = Queue::open(&queue_path).unwrap();
            let mut entry = QueueEntry::new(
                "alpha\nin flight: forged",
                "1",
                "2",
                "event",
                &crate::target::Target::Factory,
                crate::queue::UpdateKind::Routine,
            );
            let mut lock = ItemLock::new("worker\nforged", crate::queue::now_unix());
            lock.step = Some("build\nforged".to_string());
            entry.lock = Some(lock);
            queue
                .add(entry, crate::queue::DedupChecks::none(), &live())
                .unwrap();
            queue.save(&live()).unwrap();
        }
        std::fs::write(&config_path, "dry_run: false\n").unwrap();
        let (text, busy) =
            run_status_in_flight(&queue_path, &config_path, &shipped_ruleset_path(), false)
                .unwrap();
        assert!(busy, "text was: {text}");
        assert_eq!(text.lines().count(), 1, "text was: {text}");
        assert!(!text.contains("\nforged"), "text was: {text}");
        let _ = std::fs::remove_dir_all(budget_dir(&queue_path));
        let _ = std::fs::remove_file(&config_path);
    }

    #[test]
    fn in_flight_counts_unfinished_spawn_beside_stale_lock() {
        // A reclaimable (stale) lock is dead work, but the
        // unfinished spawn beside it is still an unresolved
        // worker: the spawn row stands even though a lock
        // record exists.
        let (queue_path, config_path) = budget_paths();
        {
            let mut queue = Queue::open(&queue_path).unwrap();
            let mut entry = QueueEntry::new(
                "alpha",
                "1",
                "2",
                "event",
                &crate::target::Target::Factory,
                crate::queue::UpdateKind::Routine,
            );
            entry.status = "in_progress".to_string();
            entry.spawn_record = Some(crate::queue::SpawnRecord::new(
                "run-stale-lock",
                "cid-stale",
                "renamed-stale",
                "/srv/work/run-stale-lock",
            ));
            entry.lock = Some(crate::queue::ItemLock::new("worker-1", 1000));
            queue
                .add(entry, crate::queue::DedupChecks::none(), &live())
                .unwrap();
            queue.save(&live()).unwrap();
        }
        std::fs::write(&config_path, "").unwrap();
        let (text, busy) =
            run_status_in_flight(&queue_path, &config_path, &shipped_ruleset_path(), true).unwrap();
        assert!(busy, "text was: {text}");
        let doc: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert_eq!(doc["entries"][0]["locked_by"], "run-stale-lock", "{text}");
        let _ = std::fs::remove_dir_all(budget_dir(&queue_path));
        let _ = std::fs::remove_file(&config_path);
    }

    #[test]
    fn in_flight_counts_a_dispatch_intent_orphan() {
        // A dispatch intent with no spawn record is the crash
        // orphan: a worker may be running beside it, so the
        // restart gate must not read idle, and the status
        // document must name the orphan run.
        let (queue_path, config_path) = budget_paths();
        {
            let mut queue = Queue::open(&queue_path).unwrap();
            let mut entry = QueueEntry::new(
                "alpha",
                "1",
                "2",
                "event",
                &crate::target::Target::Factory,
                crate::queue::UpdateKind::Routine,
            );
            let mut intent = crate::queue::DispatchIntent::new("run-orphan", "1700000000");
            intent.container_id = Some("cid-secret".to_string());
            intent.handover_path = Some("/secret/handover.json".to_string());
            entry.dispatch_intent = Some(intent);
            queue
                .add(entry, crate::queue::DedupChecks::none(), &live())
                .unwrap();
            queue.save(&live()).unwrap();
        }
        std::fs::write(&config_path, "").unwrap();
        let (text, busy) =
            run_status_in_flight(&queue_path, &config_path, &shipped_ruleset_path(), true).unwrap();
        assert!(busy, "text was: {text}");
        let doc: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert_eq!(doc["in_flight"], true);
        assert_eq!(doc["entries"][0]["package"], "alpha");
        assert_eq!(doc["entries"][0]["locked_by"], "run-orphan");
        let status_text = run_status_json(None, &queue_path, &config_path, &shipped_ruleset_path())
            .unwrap()
            .0;
        let status_doc: serde_json::Value = serde_json::from_str(&status_text).unwrap();
        let open = status_doc["open"]
            .as_array()
            .unwrap()
            .iter()
            .find(|item| item["package"] == "alpha")
            .unwrap();
        // Exact projection: run, backend, recorded time only —
        // no container or handover keys (exact equality pins
        // their absence, unlike a substring search the
        // in-flight locked_by would satisfy on its own).
        assert_eq!(
            open["dispatch_intents"],
            serde_json::json!([{
                "run_id": "run-orphan",
                "backend": "unknown",
                "recorded_at": "1700000000",
            }]),
            "status doc was: {status_text}"
        );
        assert!(
            !status_text.contains("cid-secret") && !status_text.contains("/secret/"),
            "identity crossed into the status doc: {status_text}"
        );
        let _ = std::fs::remove_dir_all(budget_dir(&queue_path));
        let _ = std::fs::remove_file(&config_path);
    }

    #[test]
    fn saved_pre_spawn_lock_and_intent_count_once() {
        // The saved pre-spawn state: the dispatcher persists
        // the lock and the dispatch intent together (same
        // dispatched_at) before starting the worker. That is
        // one dispatch, not a lock row plus an orphan row, in
        // the in-flight gate and the CLI in-progress section.
        // A distinct extra run beside it still counts, and a
        // stale (reclaimable) lock does not swallow its orphan:
        // the gate counts the orphan run itself.
        let (queue_path, config_path) = budget_paths();
        let now = crate::queue::now_unix();
        {
            let mut queue = Queue::open(&queue_path).unwrap();
            let entry = |package: &str, locked_at: u64, run: &str| {
                let mut entry = QueueEntry::new(
                    package,
                    "1",
                    "2",
                    "event",
                    &crate::target::Target::Factory,
                    crate::queue::UpdateKind::Routine,
                );
                entry.lock = Some(ItemLock::new("dispatcher", locked_at));
                entry.dispatch_intent = Some(crate::queue::DispatchIntent::new(
                    run,
                    &locked_at.to_string(),
                ));
                entry
            };
            queue
                .add(
                    entry("alpha", now, "run-alpha"),
                    crate::queue::DedupChecks::none(),
                    &live(),
                )
                .unwrap();
            let mut beta = entry("beta", now, "run-beta");
            beta.dispatch_orphans
                .push(crate::queue::DispatchIntent::new(
                    "run-extra",
                    &now.to_string(),
                ));
            queue
                .add(beta, crate::queue::DedupChecks::none(), &live())
                .unwrap();
            queue
                .add(
                    entry("gamma", now - 7200, "run-gamma"),
                    crate::queue::DedupChecks::none(),
                    &live(),
                )
                .unwrap();
            queue.save(&live()).unwrap();
        }
        std::fs::write(&config_path, "").unwrap();
        let (text, busy) =
            run_status_in_flight(&queue_path, &config_path, &shipped_ruleset_path(), true).unwrap();
        assert!(busy, "text was: {text}");
        let doc: serde_json::Value = serde_json::from_str(&text).unwrap();
        let holders: Vec<&str> = doc["entries"]
            .as_array()
            .unwrap()
            .iter()
            .map(|entry| entry["locked_by"].as_str().unwrap())
            .collect();
        assert_eq!(
            holders,
            ["dispatcher", "dispatcher", "run-extra", "run-gamma"],
            "text was: {text}"
        );
        let view = run_status_on(
            Arc::new(FakeHttpClient::new()),
            None,
            40,
            &empty_scan(),
            &queue_path,
            &config_path,
            &shipped_ruleset_path(),
        )
        .unwrap();
        assert!(
            view.contains("): 4 in progress"),
            "CLI section double-counted the pre-spawn dispatch; view was: {view}"
        );
        assert!(
            view.contains("run-extra") && !view.contains("run-alpha"),
            "extra run missing or current intent rendered as orphan; view was: {view}"
        );
        assert!(
            view.contains(&format!("recorded {}", format_cycle_time(&now.to_string())))
                && !view.contains(&format!("recorded {now}")),
            "orphan row must format the recorded epoch as UTC; view was: {view}"
        );
        // The JSON open items are inventory, not a count: the
        // current assignment's own intent the count views
        // reconcile away still stands in `dispatch_intents`,
        // beside the distinct extra and stale-lock runs.
        // Projecting `orphan_intents` here would lose
        // run-alpha (and run-beta) without the count
        // assertions above noticing.
        let status_text = run_status_json(None, &queue_path, &config_path, &shipped_ruleset_path())
            .unwrap()
            .0;
        let status_doc: serde_json::Value = serde_json::from_str(&status_text).unwrap();
        let intents_of = |package: &str| {
            status_doc["open"]
                .as_array()
                .unwrap()
                .iter()
                .find(|item| item["package"] == package)
                .unwrap()["dispatch_intents"]
                .clone()
        };
        let intent = |run: &str, recorded_at: u64| {
            serde_json::json!({
                "run_id": run,
                "backend": "unknown",
                "recorded_at": recorded_at.to_string(),
            })
        };
        assert_eq!(
            intents_of("alpha"),
            serde_json::json!([intent("run-alpha", now)]),
            "status doc was: {status_text}"
        );
        assert_eq!(
            intents_of("beta"),
            serde_json::json!([intent("run-beta", now), intent("run-extra", now)]),
            "status doc was: {status_text}"
        );
        assert_eq!(
            intents_of("gamma"),
            serde_json::json!([intent("run-gamma", now - 7200)]),
            "status doc was: {status_text}"
        );
        let _ = std::fs::remove_dir_all(budget_dir(&queue_path));
        let _ = std::fs::remove_file(&config_path);
    }

    #[test]
    fn orphan_intents_reconciles_only_the_current_assignment() {
        // Sibling shapes of the pre-spawn double count: a
        // claim naming its run reconciles that run only; a
        // distinct intent beside a spawn record is an extra
        // run and stands; an intent that does not match the
        // dispatcher lock's stamp is not that assignment's
        // intent and stands.
        let entry = |lock: ItemLock, run: &str, recorded_at: &str| {
            let mut entry = QueueEntry::new(
                "alpha",
                "1",
                "2",
                "event",
                &crate::target::Target::Factory,
                crate::queue::UpdateKind::Routine,
            );
            entry.lock = Some(lock);
            entry.dispatch_intent = Some(crate::queue::DispatchIntent::new(run, recorded_at));
            entry
        };
        let runs = |entry: &QueueEntry| {
            orphan_intents(entry, true)
                .iter()
                .map(|intent| intent.run_id.clone())
                .collect::<Vec<_>>()
        };
        let mut lock = ItemLock::new("worker-1", 1000);
        lock.external_run = Some("run-claimed".to_string());
        assert!(runs(&entry(lock, "run-claimed", "900")).is_empty());

        let mut spawned = entry(ItemLock::new("dispatcher", 1000), "run-extra", "1000");
        spawned.spawn_record = Some(crate::queue::SpawnRecord::new(
            "run-spawn",
            "container",
            "container",
            "1000",
        ));
        assert_eq!(runs(&spawned), ["run-extra"]);

        let mismatched = entry(ItemLock::new("dispatcher", 1000), "run-old", "900");
        assert_eq!(runs(&mismatched), ["run-old"]);
    }

    #[test]
    fn in_flight_fails_closed_on_an_unreadable_queue() {
        // A corrupt store is not idle: the text answer errors,
        // and the JSON answer reports busy with the load error
        // in the document, so the restart timer waits.
        let (queue_path, config_path) = budget_paths();
        std::fs::write(&queue_path, "not json").unwrap();
        std::fs::write(&config_path, "").unwrap();
        assert!(
            run_status_in_flight(&queue_path, &config_path, &shipped_ruleset_path(), false)
                .is_err()
        );
        let (text, busy) =
            run_status_in_flight(&queue_path, &config_path, &shipped_ruleset_path(), true).unwrap();
        assert!(busy, "text was: {text}");
        let doc: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert_eq!(doc["in_flight"], true);
        assert!(doc["error"].is_string(), "doc was: {text}");
        // The plain `status --json` view agrees on the same file:
        // its in-flight answer fails closed too.
        let status_text = run_status_json(None, &queue_path, &config_path, &shipped_ruleset_path())
            .unwrap()
            .0;
        let status_doc: serde_json::Value = serde_json::from_str(&status_text).unwrap();
        assert_eq!(status_doc["in_flight"]["in_flight"], true);
        let _ = std::fs::remove_dir_all(budget_dir(&queue_path));
        let _ = std::fs::remove_file(&config_path);
    }

    #[test]
    fn in_flight_labels_the_shadow_preview() {
        // The in-flight answer is a status surface like the text
        // view and `status --json`: a preview answer must never
        // read as live. Both JSON branches carry `shadow` and
        // the shadow `queue_path`, the text answer carries the
        // banner, and the missing-store error names the shadow
        // path, not the live seed it previews.
        // Missing both shadow and live seed: fail closed, labelled.
        let (queue_path, config_path) = budget_paths();
        let shadow_path = format!("{queue_path}.dry-run");
        std::fs::write(&config_path, "dry_run: true\n").unwrap();
        let (text, busy) =
            run_status_in_flight(&queue_path, &config_path, &shipped_ruleset_path(), true).unwrap();
        assert!(busy, "text was: {text}");
        let doc: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert_eq!(doc["shadow"], true, "doc was: {text}");
        assert_eq!(doc["queue_path"], shadow_path, "doc was: {text}");
        assert!(
            doc["error"].as_str().is_some_and(
                |error| error.contains(&format!("queue store missing at {shadow_path}"))
            ),
            "doc was: {text}"
        );
        let error = run_status_in_flight(&queue_path, &config_path, &shipped_ruleset_path(), false)
            .unwrap_err();
        assert!(
            error.contains("dry-run shadow preview"),
            "error was: {error}"
        );
        assert!(error.contains(&shadow_path), "error was: {error}");
        assert!(
            !std::path::Path::new(&shadow_path).exists(),
            "status must not seed the shadow queue"
        );
        let _ = std::fs::remove_dir_all(budget_dir(&queue_path));
        let _ = std::fs::remove_file(&config_path);
        // Live-seed preview: a missing shadow over a present
        // live store reads the seed in memory, busy and labelled,
        // and still seeds nothing on disk.
        let (queue_path, config_path) = budget_paths();
        let shadow_path = format!("{queue_path}.dry-run");
        {
            let mut queue = Queue::open(&queue_path).unwrap();
            let entry = QueueEntry::new(
                "alpha",
                "1",
                "2",
                "event",
                &crate::target::Target::Factory,
                crate::queue::UpdateKind::Routine,
            );
            queue
                .add(entry, crate::queue::DedupChecks::none(), &live())
                .unwrap();
            queue
                .record_external_event(
                    "alpha",
                    "",
                    &crate::queue::ExternalEvent {
                        to: "updating".to_string(),
                        agent: "worker-1".to_string(),
                        event: "transition".to_string(),
                        blocker: None,
                        ask: None,
                        options: Vec::new(),
                        factory_version: None,
                        upstream_version: None,
                    },
                    &live(),
                )
                .unwrap();
            queue.save(&live()).unwrap();
        }
        std::fs::write(&config_path, "dry_run: true\n").unwrap();
        let (text, busy) =
            run_status_in_flight(&queue_path, &config_path, &shipped_ruleset_path(), true).unwrap();
        assert!(busy, "text was: {text}");
        let doc: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert_eq!(doc["shadow"], true, "doc was: {text}");
        assert_eq!(doc["queue_path"], shadow_path, "doc was: {text}");
        assert_eq!(doc["entries"][0]["package"], "alpha", "doc was: {text}");
        let (text, busy) =
            run_status_in_flight(&queue_path, &config_path, &shipped_ruleset_path(), false)
                .unwrap();
        assert!(busy, "text was: {text}");
        assert!(text.contains("dry-run shadow preview"), "text was: {text}");
        assert!(text.contains("in flight: alpha"), "text was: {text}");
        assert!(
            !std::path::Path::new(&shadow_path).exists(),
            "status must not seed the shadow queue"
        );
        let _ = std::fs::remove_dir_all(budget_dir(&queue_path));
        let _ = std::fs::remove_file(&config_path);
        // Idle answers label by namespace: banner and
        // `shadow: true` in the preview, neither in live.
        for (config, shadow) in [("dry_run: true\n", true), ("dry_run: false\n", false)] {
            let (queue_path, config_path) = budget_paths();
            std::fs::write(&queue_path, "{\"entries\":[]}").unwrap();
            std::fs::write(&config_path, config).unwrap();
            let (text, busy) =
                run_status_in_flight(&queue_path, &config_path, &shipped_ruleset_path(), true)
                    .unwrap();
            assert!(!busy, "text was: {text}");
            let doc: serde_json::Value = serde_json::from_str(&text).unwrap();
            assert_eq!(doc["shadow"], shadow, "doc was: {text}");
            let expected_path = if shadow {
                format!("{queue_path}.dry-run")
            } else {
                queue_path.clone()
            };
            assert_eq!(doc["queue_path"], expected_path, "doc was: {text}");
            let (text, busy) =
                run_status_in_flight(&queue_path, &config_path, &shipped_ruleset_path(), false)
                    .unwrap();
            assert!(!busy, "text was: {text}");
            assert!(text.contains("idle: no work in flight"), "text was: {text}");
            assert_eq!(
                text.contains("dry-run shadow preview"),
                shadow,
                "text was: {text}"
            );
            let _ = std::fs::remove_dir_all(budget_dir(&queue_path));
            let _ = std::fs::remove_file(&config_path);
        }
        // An unreadable shadow fails closed through the same
        // labelled error branch as a missing one.
        let (queue_path, config_path) = budget_paths();
        let shadow_path = format!("{queue_path}.dry-run");
        std::fs::write(&shadow_path, "not json").unwrap();
        std::fs::write(&config_path, "dry_run: true\n").unwrap();
        let (text, busy) =
            run_status_in_flight(&queue_path, &config_path, &shipped_ruleset_path(), true).unwrap();
        assert!(busy, "text was: {text}");
        let doc: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert_eq!(doc["shadow"], true, "doc was: {text}");
        assert_eq!(doc["queue_path"], shadow_path, "doc was: {text}");
        assert!(
            doc["error"]
                .as_str()
                .is_some_and(|error| error.contains(&shadow_path)),
            "doc was: {text}"
        );
        let error = run_status_in_flight(&queue_path, &config_path, &shipped_ruleset_path(), false)
            .unwrap_err();
        assert!(
            error.contains("dry-run shadow preview"),
            "error was: {error}"
        );
        let _ = std::fs::remove_dir_all(budget_dir(&queue_path));
        let _ = std::fs::remove_file(&config_path);
    }

    #[test]
    fn status_json_surfaces_a_queue_load_error() {
        // The `status --json` document reads an unreadable store
        // as empty open items — so the load failure must be
        // visible in the document, not silent.
        let (queue_path, config_path) = budget_paths();
        std::fs::write(&queue_path, "not json").unwrap();
        std::fs::write(&config_path, "").unwrap();
        let text = run_status_json(None, &queue_path, &config_path, &shipped_ruleset_path())
            .unwrap()
            .0;
        let doc: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert!(doc["queue_error"].is_string(), "doc was: {text}");
        assert_eq!(doc["open"], serde_json::json!([]));
        // The in-flight answer fails closed on the same file:
        // busy, never idle, like the `--in-flight` view.
        assert_eq!(doc["in_flight"]["in_flight"], true);
        let (in_flight_text, in_flight_busy) =
            run_status_in_flight(&queue_path, &config_path, &shipped_ruleset_path(), true).unwrap();
        assert!(in_flight_busy, "text was: {in_flight_text}");
        let in_flight_doc: serde_json::Value = serde_json::from_str(&in_flight_text).unwrap();
        assert_eq!(in_flight_doc["in_flight"], true);
        let _ = std::fs::remove_dir_all(budget_dir(&queue_path));
        let _ = std::fs::remove_file(&config_path);
    }

    #[test]
    fn status_json_missing_store_is_degraded_not_empty_ok() {
        // Missing is not empty: no queue file, no config, no
        // ledger must read degraded with paths and reasons, and
        // the in-flight answer must fail closed — never an
        // empty/idle ok a script would trust.
        let (queue_path, config_path) = budget_paths();
        let _ = std::fs::remove_file(&queue_path);
        let _ = std::fs::remove_file(&config_path);
        let (text, verdict) =
            run_status_json(None, &queue_path, &config_path, &shipped_ruleset_path()).unwrap();
        assert!(verdict.degraded(), "verdict was: {verdict:?}");
        let doc: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert_eq!(doc["verdict"]["state"], "degraded");
        assert_eq!(doc["queue_missing"], true);
        assert_eq!(doc["paths"]["queue"], queue_path);
        assert_eq!(doc["paths"]["config"], config_path);
        assert!(doc["config_error"].is_string(), "doc was: {text}");
        assert!(doc["budget_error"].is_string(), "doc was: {text}");
        let sources: Vec<&str> = doc["verdict"]["reasons"]
            .as_array()
            .unwrap()
            .iter()
            .map(|reason| reason["source"].as_str().unwrap())
            .collect();
        assert_eq!(sources, ["queue", "config", "budget"]);
        assert_eq!(doc["in_flight"]["in_flight"], true);
        let (in_flight_text, busy) =
            run_status_in_flight(&queue_path, &config_path, &shipped_ruleset_path(), true).unwrap();
        assert!(busy, "text was: {in_flight_text}");
        assert!(
            run_status_in_flight(&queue_path, &config_path, &shipped_ruleset_path(), false)
                .is_err()
        );
    }

    #[test]
    fn status_json_present_empty_store_is_ok() {
        // The other side of missing-vs-empty: a present empty
        // store, a readable config, and an initialized ledger
        // verdict ok with no reasons.
        let (queue_path, config_path) = budget_paths();
        std::fs::write(&queue_path, "{\"entries\":[]}").unwrap();
        std::fs::write(&config_path, "").unwrap();
        crate::observer::Observer::initialize(
            &crate::config::Config::default().observer,
            &queue_path,
            &crate::dry_run::DryRun::new(false),
        )
        .unwrap();
        let (text, verdict) =
            run_status_json(None, &queue_path, &config_path, &shipped_ruleset_path()).unwrap();
        assert!(!verdict.degraded(), "verdict was: {verdict:?} doc: {text}");
        let doc: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert_eq!(doc["verdict"]["state"], "ok");
        assert_eq!(doc["queue_missing"], false);
        assert_eq!(doc["in_flight"]["in_flight"], false);
        let _ = std::fs::remove_dir_all(budget_dir(&queue_path));
        let _ = std::fs::remove_file(&queue_path);
        let _ = std::fs::remove_file(&config_path);
    }

    #[test]
    fn status_json_missing_ruleset_is_degraded_but_not_in_flight() {
        // A missing ruleset kills review classification: the
        // verdict degrades with the ruleset named, while the
        // in-flight answer still proves idle (the failure
        // names no namespace and blocks no restart).
        let (queue_path, config_path) = budget_paths();
        std::fs::write(&queue_path, "{\"entries\":[]}").unwrap();
        std::fs::write(&config_path, "").unwrap();
        crate::observer::Observer::initialize(
            &crate::config::Config::default().observer,
            &queue_path,
            &crate::dry_run::DryRun::new(false),
        )
        .unwrap();
        let missing = budget_dir(&queue_path)
            .join("review_ruleset.json")
            .display()
            .to_string();
        let _ = std::fs::remove_file(&missing);
        let (text, verdict) = run_status_json(None, &queue_path, &config_path, &missing).unwrap();
        assert!(verdict.degraded(), "verdict was: {verdict:?} doc: {text}");
        let doc: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert_eq!(doc["verdict"]["state"], "degraded");
        assert_eq!(doc["paths"]["review_ruleset"], missing);
        assert!(
            doc["review_ruleset_error"]
                .as_str()
                .is_some_and(|e| e.contains("cannot read ruleset file")),
            "doc was: {text}"
        );
        let reasons = doc["verdict"]["reasons"].as_array().unwrap();
        assert_eq!(reasons.len(), 1, "doc was: {text}");
        assert_eq!(reasons[0]["source"], "review-ruleset");
        assert_eq!(reasons[0]["path"], missing);
        let (in_flight_text, busy) =
            run_status_in_flight(&queue_path, &config_path, &missing, true).unwrap();
        assert!(!busy, "text was: {in_flight_text}");
        let _ = std::fs::remove_dir_all(budget_dir(&queue_path));
        let _ = std::fs::remove_file(&queue_path);
        let _ = std::fs::remove_file(&config_path);
    }

    #[test]
    fn corrupt_store_error_named_once_in_verdict() {
        // One corrupt store, one naming of its error: sections
        // point at the verdict instead of repeating the error.
        let path = missing_queue_path();
        std::fs::write(&path, "not json").unwrap();
        let view = run_status_on(
            Arc::new(FakeHttpClient::new()),
            None,
            40,
            &empty_scan(),
            &path,
            &missing_config_path(),
            &shipped_ruleset_path(),
        )
        .unwrap();
        assert_eq!(
            view.matches("invalid queue file").count(),
            1,
            "view was: {view}"
        );
        assert!(view.contains("verdict: degraded"), "view was: {view}");
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn format_micros_renders_dollars_and_cents() {
        assert_eq!(format_micros(0), "$0.00");
        assert_eq!(format_micros(1_500_000), "$1.50");
        assert_eq!(format_micros(2_000_000), "$2.00");
        assert_eq!(format_micros(50_000_000), "$50.00");
        // Sub-cent fractions truncate: the display resolution
        // is cents.
        assert_eq!(format_micros(1_999_999), "$1.99");
    }

    #[test]
    fn budget_section_shows_month_spend_against_caps() {
        let _clock = crate::observer::PinnedToday::pin();
        // The money control as the view renders it: month spend
        // against the month caps (tokens and money), today against
        // the day's allowance, and live reservations. The ledger
        // carries today's spend plus, except on the 1st, an
        // earlier day in the same month, so the month line is the
        // sum of the days and the today line is today only.
        let (queue_path, config_path) = budget_paths();
        write_budget_config(&config_path, 10_000_000, 50_000_000);
        let (year, month, day) = crate::observer::today_utc();
        let today_key = format!("{year:04}-{month:02}-{day:02}");
        let month_key = format!("{year:04}-{month:02}");
        // Today: 800_000 in + 400_000 out at 1.00/2.00 per
        // million = 1_200_000 tokens, 1_600_000 micros ($1.60).
        let mut days: Vec<(&str, u64, u64, u64)> = vec![(&today_key, 800_000, 400_000, 1_600_000)];
        let mut month_tokens = 1_200_000u64;
        let mut month_micros = 1_600_000u64;
        let prior_key;
        if day > 1 {
            // An earlier day: 200_000 in + 100_000 out =
            // 300_000 tokens, 400_000 micros ($0.40).
            prior_key = format!("{year:04}-{month:02}-{:02}", day - 1);
            days.push((&prior_key, 200_000, 100_000, 400_000));
            month_tokens += 300_000;
            month_micros += 400_000;
        }
        write_budget_ledger(&queue_path, &month_key, &days);
        let view = run_status_on(
            Arc::new(FakeHttpClient::new()),
            None,
            40,
            &empty_scan(),
            &queue_path,
            &config_path,
            &shipped_ruleset_path(),
        )
        .unwrap();
        let ledger_path = format!("{}/budget.json", budget_dir(&queue_path).display());
        assert!(
            view.contains(&format!(
                "== budget (ledger-read from {ledger_path}): {month_key}"
            )),
            "budget header missing; view was: {view}"
        );
        assert!(
            view.contains(&format!(
                "month {month_tokens}/10000000 tokens, {}/$50.00",
                format_micros(month_micros)
            )),
            "month line missing; view was: {view}"
        );
        // The today line carries the observer's own allowances:
        // the view renders the gate's numbers, never a second
        // computation of them.
        let config = crate::config::load_config(&config_path).unwrap();
        let observer =
            crate::observer::Observer::load_readonly(&config.observer, &queue_path).unwrap();
        let (allowance_tokens, allowance_micros) = observer.snapshot().daily_allowances;
        let allowance_tokens = allowance_tokens.unwrap();
        let allowance_micros = allowance_micros.unwrap();
        assert!(
            view.contains(&format!(
                "today 1200000/{allowance_tokens} tokens, $1.60/{}",
                format_micros(allowance_micros)
            )),
            "today line missing; view was: {view}"
        );
        assert!(
            view.contains("live reservations: none"),
            "reservations line missing; view was: {view}"
        );
        // The pacing line carries the remainder rule's inputs:
        // the month budget remaining after this month's spend,
        // over the days remaining in the month.
        assert!(
            view.contains(&format!(
                "pacing {} tokens ({}) over ",
                10_000_000 - month_tokens,
                format_micros(50_000_000 - month_micros)
            )),
            "pacing line missing; view was: {view}"
        );
        let _ = std::fs::remove_dir_all(budget_dir(&queue_path));
    }

    #[test]
    fn budget_section_renders_live_reservations() {
        // The reserved line reads the observer's live holds: a
        // reservation granted in this process renders with its
        // tokens and micros, not "none". A status process loads a
        // fresh observer, so in production this reads none — the
        // render is pinned here against an observer that holds
        // one.
        let (queue_path, _) = budget_paths();
        let mut prices = BTreeMap::new();
        prices.insert(
            "cheap".to_string(),
            crate::config::ModelPrice {
                input_per_million_micros: 1_000_000,
                output_per_million_micros: 2_000_000,
            },
        );
        let settings = crate::config::ObserverSettings {
            token_cap: Some(10_000_000),
            money_cap_micros: Some(50_000_000),
            model_prices: prices,
            budget_file: String::new(),
            action_unit_model: "cheap".to_string(),
            action_unit_estimate_input_tokens: 100_000,
            action_unit_estimate_output_tokens: 50_000,
            batch_per_package_estimate_input_tokens: 0,
            batch_per_package_estimate_output_tokens: 0,
        };
        let mut observer =
            crate::observer::Observer::initialize(&settings, &queue_path, &live()).unwrap();
        assert!(matches!(
            observer.check_action_unit().unwrap(),
            crate::observer::BudgetDecision::Proceed(_)
        ));
        let rendered = render_budget_section(&observer.snapshot(), "budget.json");
        assert!(
            rendered.contains("live reservations: 150000 tokens ($0.20)"),
            "reservations line missing; rendered was: {rendered}"
        );
        let _ = std::fs::remove_dir_all(budget_dir(&queue_path));
    }

    #[test]
    fn budget_section_renders_today_attribution_rows() {
        // Each token total shown has its matching breakdown:
        // today's rows under today's total, the month's under the
        // month's — the rendered view covers the same scopes as
        // the `--json` document already does.
        let row = crate::observer::TokenAttribution {
            package: "alpha".to_string(),
            step: "build".to_string(),
            model: "test-model".to_string(),
            backend: "opencode".to_string(),
            input: 100,
            output: 50,
            cache_read: 20,
            cache_write: 5,
            cost_micros: 225,
            overflow: Some(false),
            overflow_unknown: false,
        };
        let wide = TokenAttribution {
            package: "wide".into(),
            input: u64::MAX,
            output: 1,
            cache_read: u64::MAX,
            cache_write: 2,
            cost_micros: 1_000_000,
            ..row.clone()
        };
        let clamped = TokenAttribution {
            package: "clamped".into(),
            cost_micros: u64::MAX,
            overflow: Some(true),
            ..row.clone()
        };
        let legacy = TokenAttribution {
            package: "legacy".into(),
            overflow: None,
            ..clamped.clone()
        };
        let rows = vec![row, wide, clamped, legacy];
        let snapshot = crate::observer::BudgetSnapshot {
            month: "2026-12".to_string(),
            spent_month: (1000, 2_000_000),
            month_caps: (Some(100_000), Some(50_000_000)),
            spent_today: (100, 200_000),
            daily_allowances: (Some(10_000), Some(5_000_000)),
            reserved: (0, 0),
            pacing: (Some(99_000), Some(48_000_000), 20),
            attribution_today: rows.clone(),
            attribution_month: rows,
        };
        let rendered = render_budget_section(&snapshot, "budget.json");
        assert!(
            rendered.contains("by package and phase today (metered use):"),
            "rendered was: {rendered}"
        );
        assert!(
            rendered.contains("alpha build test-model/opencode: 150 fresh + 25 cached tokens"),
            "rendered was: {rendered}"
        );
        for line in [
            "wide build test-model/opencode: 18446744073709551616 fresh + 18446744073709551617 cached tokens ($1.00)",
            "clamped build test-model/opencode: 150 fresh + 25 cached tokens (overflow; values clamped)",
            "legacy build test-model/opencode: 150 fresh + 25 cached tokens (legacy data; accuracy unknown)",
        ] {
            assert_eq!(rendered.matches(line).count(), 2, "{rendered}");
        }
        assert!(!rendered.contains(&format_micros(u64::MAX)));
        assert!(
            rendered.contains("by package and phase (metered use):"),
            "rendered was: {rendered}"
        );
    }

    #[test]
    fn budget_section_renders_unlimited_caps() {
        let _clock = crate::observer::PinnedToday::pin();
        // A config with no observer section: the budget is
        // unlimited, and the section says so instead of showing
        // a zero cap.
        let (queue_path, config_path) = budget_paths();
        std::fs::write(&config_path, "observer:\n").unwrap();
        let (year, month, _) = crate::observer::today_utc();
        let month_key = format!("{year:04}-{month:02}");
        write_budget_ledger(&queue_path, &month_key, &[]);
        let view = run_status_on(
            Arc::new(FakeHttpClient::new()),
            None,
            40,
            &empty_scan(),
            &queue_path,
            &config_path,
            &shipped_ruleset_path(),
        )
        .unwrap();
        assert!(
            view.contains("month 0/unlimited tokens, $0.00/unlimited"),
            "unlimited month line missing; view was: {view}"
        );
        assert!(
            view.contains("today 0/unlimited tokens, $0.00/unlimited"),
            "unlimited today line missing; view was: {view}"
        );
        assert!(
            !view.contains("pacing "),
            "pacing line rendered with no cap to pace; view was: {view}"
        );
        let _ = std::fs::remove_dir_all(budget_dir(&queue_path));
    }

    #[test]
    fn budget_section_warns_on_a_missing_ledger() {
        // No budget file beside the queue: the section warns in
        // the view and the live view still renders — a missing
        // ledger is never silently treated as zero spend.
        let (queue_path, config_path) = budget_paths();
        write_budget_config(&config_path, 10_000_000, 50_000_000);
        let view = run_status_on(
            Arc::new(FakeHttpClient::new()),
            None,
            40,
            &empty_scan(),
            &queue_path,
            &config_path,
            &shipped_ruleset_path(),
        )
        .unwrap();
        assert!(view.contains("no scannable instances"), "view was: {view}");
        assert!(
            view.contains("warning: budget unreadable:"),
            "budget warning missing; view was: {view}"
        );
        assert!(
            !view.contains("== budget (ledger-read from"),
            "budget section rendered without a ledger; view was: {view}"
        );
        let _ = std::fs::remove_dir_all(budget_dir(&queue_path));
    }

    #[test]
    fn budget_section_warns_and_shows_defaults_on_an_unreadable_config() {
        let _clock = crate::observer::PinnedToday::pin();
        // A ledger that reads and a config that does not: the
        // section renders against the default (unlimited) budget
        // with a warning that says so.
        let (queue_path, _) = budget_paths();
        let (year, month, day) = crate::observer::today_utc();
        let today_key = format!("{year:04}-{month:02}-{day:02}");
        let month_key = format!("{year:04}-{month:02}");
        write_budget_ledger(
            &queue_path,
            &month_key,
            &[(&today_key, 800_000, 400_000, 1_600_000)],
        );
        let view = run_status_on(
            Arc::new(FakeHttpClient::new()),
            None,
            40,
            &empty_scan(),
            &queue_path,
            &missing_config_path(),
            &shipped_ruleset_path(),
        )
        .unwrap();
        assert!(
            view.contains("month 1200000/unlimited tokens, $1.60/unlimited"),
            "default month line missing; view was: {view}"
        );
        assert!(
            view.contains("warning: config unreadable:"),
            "config warning missing; view was: {view}"
        );
        assert!(
            view.contains("(showing defaults)"),
            "unified fallback wording missing; view was: {view}"
        );
        let _ = std::fs::remove_dir_all(budget_dir(&queue_path));
    }

    #[test]
    fn budget_section_warns_on_both_when_the_ledger_and_config_are_unreadable() {
        // Neither the ledger nor the config reads: the view warns
        // about both — the ledger warning alone would hide that
        // the caps shown (none: no section renders) come from the
        // defaults, never the lab's tuned values.
        let (queue_path, _) = budget_paths();
        let view = run_status_on(
            Arc::new(FakeHttpClient::new()),
            None,
            40,
            &empty_scan(),
            &queue_path,
            &missing_config_path(),
            &shipped_ruleset_path(),
        )
        .unwrap();
        assert!(
            view.contains("warning: budget unreadable:"),
            "budget warning missing; view was: {view}"
        );
        assert!(
            view.contains("warning: config unreadable:"),
            "config warning missing; view was: {view}"
        );
        assert!(
            view.contains("(showing defaults)"),
            "unified fallback wording missing; view was: {view}"
        );
        let _ = std::fs::remove_dir_all(budget_dir(&queue_path));
    }

    #[test]
    fn budget_section_reads_zero_for_a_stale_month() {
        let _clock = crate::observer::PinnedToday::pin();
        // A ledger from a past month: the month line reads zero
        // for the current month, and the read leaves the file on
        // disk untouched — a status run never persists a rollover.
        let (queue_path, config_path) = budget_paths();
        write_budget_config(&config_path, 10_000_000, 50_000_000);
        let (year, month, _) = crate::observer::today_utc();
        let (past_year, past_month) = if month == 1 {
            (year - 1, 12)
        } else {
            (year, month - 1)
        };
        let past_key = format!("{past_year:04}-{past_month:02}");
        let month_key = format!("{year:04}-{month:02}");
        write_budget_ledger(
            &queue_path,
            &past_key,
            &[("2000-01-01", 800_000, 400_000, 1_600_000)],
        );
        let view = run_status_on(
            Arc::new(FakeHttpClient::new()),
            None,
            40,
            &empty_scan(),
            &queue_path,
            &config_path,
            &shipped_ruleset_path(),
        )
        .unwrap();
        let ledger_path = format!("{}/budget.json", budget_dir(&queue_path).display());
        assert!(
            view.contains(&format!(
                "== budget (ledger-read from {ledger_path}): {month_key}"
            )),
            "budget header missing; view was: {view}"
        );
        assert!(
            view.contains("month 0/10000000 tokens, $0.00/$50.00"),
            "stale month line missing; view was: {view}"
        );
        let on_disk: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&ledger_path).unwrap()).unwrap();
        assert_eq!(on_disk["month"], past_key);
        let _ = std::fs::remove_dir_all(budget_dir(&queue_path));
    }

    #[test]
    fn verdict_state_and_reasons_read_true() {
        // The accessors report the construction: no reasons is
        // `ok` with an empty reason list, reasons are
        // `degraded` with exactly those reasons, deduplicated.
        let ok = StatusVerdict::from_reasons(Vec::new());
        assert_eq!(ok.state(), "ok");
        assert!(ok.reasons().is_empty());
        assert!(!ok.degraded());
        let reason = DegradedReason {
            source: "queue".to_string(),
            path: Some("/tmp/q.json".to_string()),
            detail: "missing".to_string(),
        };
        let degraded = StatusVerdict::from_reasons(vec![reason.clone(), reason.clone()]);
        assert_eq!(degraded.state(), "degraded");
        assert_eq!(degraded.reasons(), [reason]);
        assert!(degraded.degraded());
    }

    #[test]
    fn config_warning_last_good_names_last_good_config() {
        // The daemon API surface keeps serving the last good
        // config, so its warning names that, never the
        // defaults; no error is no warning. The error text is
        // stripped onto one line like every status surface.
        assert_eq!(StatusData::config_warning_last_good_for(None), None);
        assert_eq!(
            StatusData::config_warning_last_good_for(Some("bad\nconfig")),
            Some("config unreadable: badconfig (showing last good config)".to_string())
        );
    }

    #[test]
    fn orphan_intents_reconciles_unnamed_run_claim() {
        // A provisional unnamed claim records its run on the
        // lock: that run's intent is the current assignment's
        // own and reconciles away, while a different run's
        // intent beside the same lock is a distinct orphan.
        let entry = |run: &str| {
            let mut entry = QueueEntry::new(
                "alpha",
                "1",
                "2",
                "event",
                &crate::target::Target::Factory,
                crate::queue::UpdateKind::Routine,
            );
            let mut lock = ItemLock::new("worker-1", 1000);
            lock.unnamed_run = Some(crate::queue::UnnamedRun {
                id: "run-unnamed".to_string(),
                at: 1000,
            });
            entry.lock = Some(lock);
            entry.dispatch_intent = Some(crate::queue::DispatchIntent::new(run, "900"));
            entry
        };
        let runs = |entry: &QueueEntry| {
            orphan_intents(entry, true)
                .iter()
                .map(|intent| intent.run_id.clone())
                .collect::<Vec<_>>()
        };
        assert!(runs(&entry("run-unnamed")).is_empty());
        assert_eq!(runs(&entry("run-other")), ["run-other"]);
    }

    #[test]
    fn run_status_row_limit_caps_live_rows() {
        // The caller's row limit reaches the live view: three
        // open rows at limit 2 render two, announcing the cut,
        // never the default limit's three.
        let search_url = "https://api.opensuse.org/search/request?match=%40creator%3D%27freshcrab%27%20and%20state%5B%40name%3D%27new%27%20or%20%40name%3D%27review%27%5D";
        let mut http = FakeHttpClient::new();
        let mut collection = String::from("<collection matches=\"3\">");
        for id in 1..=3u64 {
            collection.push_str(&format!(
                "<request creator=\"freshcrab\" id=\"{id}\">\
  <action type=\"submit\">\
    <source package=\"foo\" project=\"home:alice\" />\
    <target package=\"foo\" project=\"openSUSE:Factory\" />\
  </action>\
  <state name=\"review\" when=\"2010-12-27T01:36:29\" who=\"alice\" />\
</request>"
            ));
            let show = format!(
                "<request creator=\"freshcrab\" id=\"{id}\">\
  <action type=\"submit\">\
    <source package=\"foo\" project=\"home:alice\" rev=\"3\" />\
    <target package=\"foo\" project=\"openSUSE:Factory\" />\
  </action>\
  <state name=\"review\" when=\"2010-12-27T01:36:29\" who=\"alice\" />\
</request>"
            );
            http = http.with(
                &format!("https://api.opensuse.org/request/{id}?withhistory=1"),
                &show,
            );
        }
        collection.push_str("</collection>");
        http = http
            .with(search_url, &collection)
            .with(
                "https://api.opensuse.org/source/home:alice/foo",
                "<directory name=\"foo\" srcmd5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"><entry name=\"foo.spec\" md5=\"11111111111111111111111111111111\" size=\"10\" mtime=\"1700000000\"/></directory>",
            )
            .with(
                "https://api.opensuse.org/source/home:alice/foo?rev=3",
                "<directory name=\"foo\" srcmd5=\"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\"><entry name=\"foo.spec\" md5=\"22222222222222222222222222222222\" size=\"10\" mtime=\"1600000000\"/></directory>",
            );
        let scan = InstanceScan {
            instances: vec![Instance {
                alias: "default".to_string(),
                alias_configured: false,
                url: "https://api.opensuse.org".to_string(),
                obs_credentials: Some(geectl::auth::Credentials::Signature {
                    username: "freshcrab".to_string(),
                    key: geectl::auth::SignatureKey::File("id_ed25519".into()),
                }),
                gitea_credentials: None,
                obs_descriptor: None,
                gitea_descriptor: None,
                obs_error: None,
                devel_gitea_credentials: None,
                gitea_error: None,
            }],
            unscannable: Vec::new(),
        };
        let view = run_status_on(
            Arc::new(http),
            None,
            2,
            &scan,
            &missing_queue_path(),
            &missing_config_path(),
            &shipped_ruleset_path(),
        )
        .unwrap();
        assert!(
            view.contains("== default (https://api.opensuse.org): 2 of 3 shown"),
            "view was: {view}"
        );
    }
    fn predicate_batch() -> BatchRecord {
        serde_json::from_value(serde_json::json!({
            "id": "batch-predicate",
            "devel_project": "KDE:Gear",
            "factory_version": "1.0",
            "upstream_version": "2.0",
            "members": ["foo"],
            "status": "pending",
            "created_at": "100",
            "updated_at": "100"
        }))
        .unwrap()
    }

    #[test]
    fn batch_held_filing_requires_testing_mark_and_pending_filing() {
        // Both legs stand: the batch filing is held.
        let mut held = predicate_batch();
        held.testing = true;
        held.pending_filing = Some(submit_filing("tree".to_string()));
        assert!(batch_held_filing(&held));
        // The testing mark alone holds nothing: no filing was
        // recorded for the batch.
        let mut mark_only = predicate_batch();
        mark_only.testing = true;
        assert!(!batch_held_filing(&mark_only));
        // A recorded filing alone is a live filing, not a held
        // one: the batch was never marked for testing review.
        let mut filing_only = predicate_batch();
        filing_only.pending_filing = Some(submit_filing("tree".to_string()));
        assert!(!batch_held_filing(&filing_only));
        // Neither leg: nothing held.
        assert!(!batch_held_filing(&predicate_batch()));
        // The selector returns exactly the held batch, with its
        // filing.
        let batches = vec![mark_only, held, filing_only];
        let selected = held_batch_filings(&batches);
        assert_eq!(selected.len(), 1);
        assert_eq!(selected[0].0.id, "batch-predicate");
        assert_eq!(selected[0].1.kind, "submit");
    }

    #[test]
    fn batch_in_progress_reads_lock_or_unfinished_spawn() {
        // Neither leg: the batch is not running.
        assert!(!batch_in_progress(&predicate_batch()));
        // An unfinished spawn beside no lock is a run in
        // progress.
        let mut spawning = predicate_batch();
        spawning.spawn_record = Some(crate::queue::SpawnRecord::new(
            "run-1", "cid", "worker", ".",
        ));
        assert!(batch_in_progress(&spawning));
        // A finished spawn beside no lock is filing evidence,
        // not a live run.
        let mut finished = predicate_batch();
        let mut spawn = crate::queue::SpawnRecord::new("run-1", "cid", "worker", ".");
        spawn.finished = true;
        finished.spawn_record = Some(spawn);
        assert!(!batch_in_progress(&finished));
        // The assignment lock alone is a run in progress, even
        // beside a finished spawn.
        let mut locked = finished.clone();
        locked.lock = Some(ItemLock::new("worker", 100));
        assert!(batch_in_progress(&locked));
        // The selector returns exactly the running batches.
        let batches = vec![predicate_batch(), spawning, finished, locked];
        assert_eq!(in_progress_batches(&batches).len(), 2);
    }
}
