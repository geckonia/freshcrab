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
        if self.config_error.is_none() && crate::sources::registry::no_forge_legs(&self.config) {
            reasons.push(DegradedReason {
                source: "forge".to_string(),
                path: None,
                detail: "no forges configured; no forge leg is polled".to_string(),
            });
        }
        if self.config_error.is_none() {
            for health in crate::sources::registry::configured_watch_health(
                &self.config,
                &crate::sources::env_token,
            ) {
                reasons.push(DegradedReason {
                    source: "forge".to_string(),
                    path: None,
                    detail: format!(
                        "{} {} cannot poll: {}",
                        health.forge.as_str(),
                        health.instance,
                        health.reason
                    ),
                });
            }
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

/// The detail thread's options: the row limit and the exact
/// shared detail deadline instant the collecting loop uses,
/// so an abandoned thread stops starting lookups at the same
/// instant the loop stops waiting for it.
fn detail_status_opts(limit: usize, detail_deadline: std::time::Instant) -> StatusOpts {
    StatusOpts {
        row_limit: Some(limit),
        detail_deadline,
        ..StatusOpts::default()
    }
}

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
    store.push_str(&forge_health_section(&data));
    store.push_str(&jira_source_section(&data));
    store.push_str(&redmine_source_section(&data));
    store.push_str(&releaser_section(&data));
    store.push_str(&unknown_items_section(&data));
    writer
        .write_all(store.as_bytes())
        .and_then(|()| writer.flush())
        .map_err(|e| e.to_string())?;
    for entry in &scan.unscannable {
        eprintln!(
            "status: instance {} unscannable: {}",
            strip_newlines(&entry.alias),
            strip_newlines(&entry.reason)
        );
    }
    let mut out = String::new();
    // Unscannable instances warn in the view itself, like search
    // failures: stderr alone vanishes when stdout is piped.
    for entry in &scan.unscannable {
        out.push_str(&format!(
            "warning: instance {} unscannable: {}\n",
            strip_newlines(&entry.alias),
            strip_newlines(&entry.reason)
        ));
        reasons.push(DegradedReason {
            source: "instance".to_string(),
            path: None,
            detail: format!("instance {} unscannable: {}", entry.alias, entry.reason),
        });
    }
    if data.config_error.is_none() {
        for leg in crate::sources::registry::geectl_watch_health(&data.config, scan) {
            // An unscannable instance already names the
            // failure: health ties the leg to that entry.
            if leg.explained_by_unscannable {
                continue;
            }
            out.push_str(&format!(
                "warning: {} {} cannot poll: {}\n",
                leg.forge.as_str(),
                strip_newlines(&leg.instance),
                strip_newlines(&leg.reason)
            ));
            reasons.push(DegradedReason {
                source: "forge".to_string(),
                path: None,
                detail: format!(
                    "{} {} cannot poll: {}",
                    leg.forge.as_str(),
                    leg.instance,
                    leg.reason
                ),
            });
        }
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
                    detail_status_opts(limit, detail_deadline),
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
        "unknown_items": data.queue.as_ref().map_or(0, |queue| queue.unknown_items().len()),
        "inconclusive": data.queue.as_ref().map_or(0, |queue| {
            queue.reviews().iter().filter(|record| record.status == "inconclusive").count()
        }),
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
        .filter(|record| record.needs_manual_handling())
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
/// exactly the UNJUDGED shape the proof record must state.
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

/// The configured direct-forge legs that cannot poll, from
/// the shared derivation the verdict and banner read: a
/// GitHub entry with no repos or token, and every sibling
/// shape, reads here by name instead of polling nothing
/// silently. OBS/Gitea legs read through the instance scan.
/// A config naming no forge at all, and one naming only
/// OBS/Gitea legs, name that shape instead of reading the
/// empty direct-leg list as healthy.
fn forge_health_section(data: &StatusData) -> String {
    let mut out = String::from("== forge health ==\n");
    if data.config_error.is_some() {
        out.push_str("health: unknown (config unreadable)\n");
        return out;
    }
    if crate::sources::registry::no_forge_legs(&data.config) {
        out.push_str("health: no forges configured; no forge leg is polled\n");
        return out;
    }
    let health =
        crate::sources::registry::configured_watch_health(&data.config, &crate::sources::env_token);
    if health.is_empty() {
        if crate::sources::registry::forge_instance_labels(&data.config).is_empty() {
            out.push_str(
                "health: no direct forge legs configured; OBS/Gitea legs read through the instance scan\n",
            );
        } else {
            out.push_str("health: every configured direct forge leg can poll\n");
        }
    } else {
        for leg in &health {
            out.push_str(&format!(
                "health: {} {} cannot poll ({})\n",
                leg.forge.as_str(),
                strip_newlines(&leg.instance),
                strip_newlines(&leg.reason)
            ));
        }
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
/// with its count, so an empty store reads as "none needing
/// human review" instead of a missing section. The record
/// set is the manual-handling set (escalated and
/// inconclusive), so the header counts human review, never
/// inconclusive records as escalated. `--packages` scopes the entry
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
    // section reads "none needing human review" over a batch waiting on
    // a human. The packages filter reaches a batch through
    // any member, like the batches section.
    let escalated_batches: Vec<&BatchRecord> = escalated_batches(queue.batches())
        .into_iter()
        .filter(|batch| batch_matches_filter(batch, filter.as_ref()))
        .collect();
    if escalated.is_empty() && escalated_records.is_empty() && escalated_batches.is_empty() {
        out.push_str(&format!(
            "== escalated (store-read from {}): none needing human review\n",
            strip_newlines(&data.queue_path)
        ));
        return out;
    }
    // The count names human review, not escalation: the
    // record set carries inconclusive records beside the
    // escalated ones.
    out.push_str(&format!(
        "== escalated (store-read from {}): {} needing human review\n",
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

/// One parked review record, one line: instance, reference,
/// its manual-handling state, and why it needs a human (the
/// shared `manual_handling_reason`, so an inconclusive record
/// names the reconciliation failure here like the dashboard
/// does, not a bare status word). Store-controlled fields
/// render stripped, like the entry rows: a newline in a
/// reason would forge rows in the operator view.
fn escalated_record_row(record: &ReviewRecord) -> String {
    let reason = escalation_reason_suffix(record.manual_handling_reason().as_deref());
    format!(
        "{} {} {}{}",
        strip_newlines(&record.instance),
        strip_newlines(&record.reference),
        strip_newlines(&record.status),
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
/// intent; any other parked record names its manual-handling
/// reason — the shared `manual_handling_reason` the escalated
/// section renders, so an inconclusive record names the
/// reconciliation failure here too, scrubbed the same way —
/// so the human sees why it stays parked instead of a bare
/// ref. Store-controlled fields render stripped, like the
/// held-filings rows: a newline in a reason would forge rows
/// in the operator view.
fn parked_row(record: &ReviewRecord) -> String {
    let location = strip_newlines(&record.location());
    match parked_follow_up_intent(record) {
        Some(intent) => format!(
            "{location} parked \u{2014} intent {} (reconcile candidate)",
            strip_newlines(public_escalation_reason(&intent))
        ),
        None => {
            let manual_reason = record.manual_handling_reason();
            let reason = manual_reason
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
/// record reads with its manual-handling reason. The reconcile pass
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
    for entry in &scan.unscannable {
        present.insert(entry.alias.clone());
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
mod tests;
