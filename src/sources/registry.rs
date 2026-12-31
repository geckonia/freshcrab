//! The source registry: the configured forges, polled each cycle.
//!
//! Built from the config's `forges:` list, fresh each poll cycle:
//! the daemon core rebuilds the registry from the current config
//! before polling, so a newly configured forge is picked up on the
//! next cycle with no restart, and existing items are re-evaluated
//! against it (the registry only polls; re-evaluation is the queue
//! store's job, in the daemon core).
//!
//! OBS and Gitea poll through geectl's unified pull-request surface
//! (`geectl::pull_request::PullRequestClient`): the OBS arm reads
//! open submit requests, the Gitea arm open pull requests. The
//! daemon core owns the clients (and the instances behind them);
//! each source takes the client and the instance label, and the
//! queue handle keys on that label. A forge listed in the config
//! with no client is registered inert, so the poll report names the
//! gap instead of silently skipping the forge.
//!
//! `poll_all` polls every registered source in `scope` — the
//! watch scope and limit the daemon core passes each cycle (the
//! scoping decision is the core's job; the sources only apply
//! them). A down forge is skipped — its outcome is recorded and
//! polling continues on the other forges — until it returns. A
//! malformed forge response is recorded the same way, as a
//! per-forge outcome naming the forge (`WrongResponse`, carrying
//! only a fixed description — never the forge's own text): its items
//! wait, but the other forges still poll
//! and their items stand — one malformed answer never discards
//! the cycle's progress, and is never read as an empty list. A
//! transient HTTP 5xx is not malformed: it is the forge down for
//! this cycle, skipped like any other down forge.

use crate::config::{Config, ForgeEntry};
use crate::credential_policy::SshPullRequestClient;
use crate::error::map_search_error;
use crate::http::HttpClient;
use crate::metrics::Metrics;
use crate::notify::strip_newlines;
use crate::queue::QueueEntry;
use crate::sources::bugwarden::BugwardenSource;
use crate::sources::github::GitHubSource;
use crate::sources::gitlab::GitLabSource;
use crate::sources::jira::JiraSource;
use crate::sources::redmine::RedmineSource;
use crate::sources::{
    BatchedSummaries, ForgeDescription, ForgeKind, ForgeSource, HostTokens, InertSource, ItemKind,
    PartialPoll, PollPage, PollScope, RowDedup, RowVerdict, SourceError, SourceHealth, SourceItem,
    gitea_handle, obs_handle, summary_is_open_on_arm,
};
use crate::target::MaintenanceRoute;
use geectl::error::ErrorKind;
use geectl::pull_request::{
    PullRequestBackend, PullRequestRef, PullRequestSearch, PullRequestSearchResult,
    PullRequestStatus, PullRequestSummary,
};
use std::collections::HashSet;

/// The (forge kind, instance label) for one `forges:` entry: the
/// label is the host the registry polls, and the alias is the label
/// itself for forges with no geectl instance (GitHub, GitLab,
/// Bugzilla, Jira, Redmine). `None` for a forge name this
/// mapping does not
/// know — the caller skips it. One mapping: the daemon's poll and
/// the status view's orphan check both read through it, so a forge
/// is added once, not in both.
pub fn forge_instance_label(entry: &ForgeEntry) -> Option<(ForgeKind, String)> {
    match entry.kind()? {
        ForgeKind::GitHub => Some((
            ForgeKind::GitHub,
            ForgeKind::GitHub.normalize_host(&entry.instance),
        )),
        ForgeKind::GitLab => Some((
            ForgeKind::GitLab,
            ForgeKind::GitLab.normalize_host(&entry.instance),
        )),
        ForgeKind::Bugwarden => Some((
            ForgeKind::Bugwarden,
            crate::sources::bugwarden::BUGZILLA_HOST.to_string(),
        )),
        ForgeKind::Jira => Some((ForgeKind::Jira, entry.instance.clone())),
        ForgeKind::Redmine => Some((ForgeKind::Redmine, entry.instance.clone())),
        ForgeKind::Obs | ForgeKind::Gitea => None,
    }
}

/// The instance labels the config's `forges:` list names, for
/// forges with no geectl instance: the hosts the registry polls.
/// The status view's orphan check reads this — a record whose
/// instance is absent from the scan and from these labels left
/// the configuration.
pub fn forge_instance_labels(config: &Config) -> HashSet<String> {
    config
        .forges
        .iter()
        .filter_map(forge_instance_label)
        .map(|(_, label)| label)
        .collect()
}

/// Check a geectl search answer for the arm the search ran on: an
/// arm geectl skipped for missing credentials is NotConfigured
/// (the registry reports it as skipped, never as an empty poll),
/// and an item skipped on a failed read-back skips the arm for
/// this cycle instead of reading as a partial list — unless the
/// read-back failed as NotFound, which is a pull request deleted
/// between search and read-back: that item is dropped and the poll
/// stands. A read-back skipped on a refusal keeps its refusal
/// kind, the one classification (`crate::error::geectl_refusal`)
/// every sequence reads: AuthFailed is a rejected credential,
/// loud like `map_search_error` reads it, never a Down skip the
/// other sources poll past; RateLimited stops the scoped
/// searches with the answered repos standing; missing
/// credentials are NotConfigured. (geectl 0.3.0 reports
/// only NotFound read-backs as skipped items; any other read-back
/// failure aborts the search, and the OBS arm never produces
/// them.)
fn check_search_result(
    result: &PullRequestSearchResult,
    backend: PullRequestBackend,
    name: &str,
) -> Result<(), SourceError> {
    if result.skipped.contains(&backend) {
        return Err(SourceError::NotConfigured(format!(
            "{name} credentials are not configured: geectl skipped the {name} arm"
        )));
    }
    let refusal = result
        .skipped_items
        .iter()
        .filter_map(|item| {
            crate::error::geectl_refusal(&geectl::error::GeectlError::new(
                item.kind,
                item.error.clone(),
            ))
        })
        .min_by_key(|refusal| match refusal {
            crate::sources::Refusal::Auth => 0,
            crate::sources::Refusal::RateLimited => 1,
            crate::sources::Refusal::NotConfigured => 2,
            crate::sources::Refusal::Forbidden => 3,
        });
    match refusal {
        Some(crate::sources::Refusal::Auth) => {
            let reason = format!(
                "geectl search read-back failed ({:?}): the forge rejected the credentials",
                ErrorKind::AuthFailed
            );
            crate::error::note_auth_rejection(reason.clone());
            return Err(SourceError::AuthRejected(reason));
        }
        Some(crate::sources::Refusal::RateLimited) => {
            return Err(SourceError::RateLimited(format!(
                "geectl search read-back failed ({:?}): rate limit reached",
                ErrorKind::RateLimited
            )));
        }
        Some(crate::sources::Refusal::NotConfigured) => {
            return Err(SourceError::NotConfigured(format!(
                "geectl search read-back failed: {name} credentials are not configured"
            )));
        }
        Some(crate::sources::Refusal::Forbidden) | None => {}
    }
    let unread: Vec<_> = result
        .skipped_items
        .iter()
        .filter(|item| item.kind != ErrorKind::NotFound)
        .collect();
    if !unread.is_empty() {
        return Err(SourceError::Down(format!(
            "{} pull request(s) skipped on a failed read-back: the {name} arm is skipped this cycle",
            unread.len()
        )));
    }
    Ok(())
}

/// Map one retained summary to a queue item. The caller has
/// already admitted the summary with
/// `summary_is_open_on_arm` and the scope filter, so this
/// only builds the handle and item — it does not revalidate
/// the status or the arm. `None` only for a reference the
/// predicate would have rejected, which no retained summary
/// carries.
fn summary_to_item(
    summary: &PullRequestSummary,
    forge: ForgeKind,
    instance: &str,
) -> Option<SourceItem> {
    let handle = match (forge, &summary.reference) {
        (ForgeKind::Obs, PullRequestRef::Obs(id)) => obs_handle(instance, *id),
        (
            ForgeKind::Gitea,
            PullRequestRef::Gitea {
                owner,
                repo,
                number,
            },
        ) => gitea_handle(instance, owner, repo, *number),
        _ => return None,
    };
    Some(SourceItem::new(
        handle,
        forge,
        instance.to_string(),
        summary.title.clone(),
        summary.author.clone(),
        ItemKind::Submission,
        summary.status.as_str().to_string(),
        summary.target.repository.clone(),
    ))
}

/// One arm's summaries as a poll page: identity dedup, arm and
/// status validation, and the scope filter all run before the
/// limit, so a repeated, wrong-arm, non-open, or out-of-scope
/// summary never consumes a limit slot a unique in-scope open
/// summary needs. A repeat truncates the page — the raw list
/// no longer proves complete enumeration, the same rule the
/// REST polls' `RowDedup` carries — and drops only when a copy
/// is already kept: a copy the validation or scope filters
/// dropped never poisons a valid later copy. A wrong-arm or
/// non-open summary truncates the same way: the arm asked for
/// open rows on its own backend, so such a row is a malformed
/// answer, checked before the scope filter so a named scope
/// that cannot admit it still blocks a complete reading. The
/// geectl search is scoped server-side where the arm can
/// (exact target pairs on OBS, one repo at most on Gitea);
/// the scope filter here is the client-side backstop, so a
/// summary outside the named scope never admits however the
/// search listed it.
fn summaries_to_page(
    summaries: &[PullRequestSummary],
    forge: ForgeKind,
    instance: &str,
    scope: &PollScope,
) -> PollPage {
    // The dedup key is the reference identity: a
    // case-variant Gitea reference is the same identity.
    let key = |summary: &PullRequestSummary| {
        crate::ident::identity_reference(&summary.reference.to_string())
    };
    // The shared RowDedup rule, not a local copy: a repeat
    // truncates and drops only when a copy is already kept.
    let prepared_scope = scope.prepare(forge);
    let mut dedup: RowDedup<String> = RowDedup::new();
    let mut truncated = false;
    let mut items: Vec<SourceItem> = Vec::new();
    for summary in summaries {
        let identity = key(summary);
        if dedup.observe(&identity, &mut truncated) == RowVerdict::DropKeptRepeat {
            continue;
        }
        if !summary_is_open_on_arm(summary, forge) {
            truncated = true;
            continue;
        }
        // Scope before construction: a rejected row clones
        // none of its fields into an item nobody keeps.
        if !prepared_scope.admits(&summary.target.repository) {
            continue;
        }
        let Some(item) = summary_to_item(summary, forge, instance) else {
            truncated = true;
            continue;
        };
        dedup.mark_kept(identity);
        items.push(item);
    }
    if scope.limit.is_some_and(|limit| items.len() > limit) {
        truncated = true;
    }
    let items = match scope.limit {
        Some(limit) => items.into_iter().take(limit).collect(),
        None => items,
    };
    PollPage { items, truncated }
}

/// Run one arm's scoped searches — a Gitea search per repo,
/// an OBS search per target batch — under the shared
/// partial-failure rule (`PartialPoll`): a unit whose
/// search fails does not discard the units that answered —
/// their summaries stand and the page truncates, the same
/// isolation review discovery keeps between its searches.
/// The units collect through `BatchedSummaries`: a request
/// targeting pairs in different batches is listed by each
/// batch, and that cross-unit repeat is expected overlap,
/// never the duplicate row `summaries_to_page` truncates on.
/// A credential refusal stops the sequence at once: it is
/// never re-presented to the next unit. When no search
/// answered, the first failure stands as the poll's error,
/// so a down arm still reads down, never as an empty page.
fn collect_scoped_searches<T>(
    arm: &str,
    units: Vec<T>,
    scope: impl Fn(&T) -> String,
    mut search: impl FnMut(T) -> Result<Vec<PullRequestSummary>, SourceError>,
) -> Result<(Vec<PullRequestSummary>, bool), SourceError> {
    let mut summaries = BatchedSummaries::new();
    let mut partial = PartialPoll::new();
    for unit in units {
        let label = scope(&unit);
        match search(unit) {
            Ok(found) => {
                partial.note_answered();
                summaries.extend_unit(found);
            }
            Err(error) => {
                eprintln!(
                    "{arm} poll: search for {} failed ({error})",
                    strip_newlines(&label)
                );
                if !partial.note_failure(error)? {
                    break;
                }
            }
        }
    }
    let truncated = partial.truncated();
    partial.finish()?;
    Ok((summaries.into_summaries(), truncated))
}

/// The scope label one Gitea search logs under: its repo,
/// or the global search.
fn gitea_search_scope(repo: &Option<(String, String)>) -> String {
    repo.as_ref()
        .map(|(owner, name)| format!("{owner}/{name}"))
        .unwrap_or_else(|| "global".to_string())
}

/// The OBS source: open submit requests via geectl's library.
pub struct ObsSource<'a> {
    client: &'a SshPullRequestClient<'a>,
    instance: String,
}

impl<'a> ObsSource<'a> {
    /// An OBS source polling through `client`. `instance` is the
    /// instance label the daemon core owns (config alias or base
    /// URL); the queue handle keys on it.
    pub fn new(client: &'a SshPullRequestClient<'a>, instance: &str) -> Self {
        ObsSource {
            client,
            instance: instance.to_string(),
        }
    }
}

impl ForgeSource for ObsSource<'_> {
    fn kind(&self) -> ForgeKind {
        ForgeKind::Obs
    }

    fn describe(&self) -> ForgeDescription {
        ForgeDescription {
            kind: ForgeKind::Obs,
            instance: self.instance.clone(),
            label: format!("obs ({})", self.instance),
        }
    }

    fn health(&self) -> SourceHealth {
        SourceHealth::Up
    }

    fn poll(&self, scope: &PollScope) -> Result<PollPage, SourceError> {
        // The client type carries the SSH-only proof, and its
        // search runs under the auth guard: a refused form
        // cannot be constructed, and a credential already
        // rejected this cycle is not presented again.
        let queries = obs_poll_queries(scope);
        if queries.is_empty() {
            return Ok(PollPage::empty());
        }
        let (summaries, search_truncated) = collect_scoped_searches(
            "obs",
            queries,
            |query| {
                if query.targets.is_empty() {
                    "global".to_string()
                } else {
                    format!("{} target(s)", query.targets.len())
                }
            },
            |query| {
                let result = self
                    .client
                    .search_result(&query)
                    .map_err(map_search_error)?;
                check_search_result(&result, PullRequestBackend::Obs, "OBS")?;
                Ok(result.summaries)
            },
        )?;
        let mut page = summaries_to_page(&summaries, ForgeKind::Obs, &self.instance, scope);
        page.truncated = page.truncated || search_truncated;
        Ok(page)
    }
}

/// The OBS poll's searches, empty when it searches
/// nothing: an admit-nothing scope, or a named scope no
/// entry of which names an OBS target. The broad default
/// (no repositories named) keeps the one global search; a
/// named scope scopes the searches to its exact
/// `project/package` target pairs in bounded batches, so
/// the server lists only what the scope can admit instead
/// of every open request for the client filter to drop,
/// and no one search carries the whole list.
fn obs_poll_queries(scope: &PollScope) -> Vec<PullRequestSearch> {
    if scope.admit_none {
        return Vec::new();
    }
    let query = |targets| PullRequestSearch {
        backend: Some(PullRequestBackend::Obs),
        states: vec![PullRequestStatus::Open],
        targets,
        ..Default::default()
    };
    if scope.repositories.is_empty() {
        return vec![query(Vec::new())];
    }
    let targets = crate::ident::obs_search_targets(scope.repositories.iter().map(String::as_str));
    crate::ident::obs_search_target_batches(targets)
        .into_iter()
        .map(query)
        .collect()
}

/// The Gitea source: open pull requests via geectl's library.
pub struct GiteaSource<'a> {
    client: &'a SshPullRequestClient<'a>,
    instance: String,
}

impl<'a> GiteaSource<'a> {
    /// A Gitea source polling through `client`. `instance` is the
    /// instance label the daemon core owns; the queue handle keys
    /// on it.
    pub fn new(client: &'a SshPullRequestClient<'a>, instance: &str) -> Self {
        GiteaSource {
            client,
            instance: instance.to_string(),
        }
    }
}

impl ForgeSource for GiteaSource<'_> {
    fn kind(&self) -> ForgeKind {
        ForgeKind::Gitea
    }

    fn describe(&self) -> ForgeDescription {
        ForgeDescription {
            kind: ForgeKind::Gitea,
            instance: self.instance.clone(),
            label: format!("gitea ({})", self.instance),
        }
    }

    fn health(&self) -> SourceHealth {
        SourceHealth::Up
    }

    fn poll(&self, scope: &PollScope) -> Result<PollPage, SourceError> {
        // A named scope scopes the search to its Gitea
        // `owner/repo` entries: the global search has no
        // bounded result set and fails `search_too_broad` on a
        // busy instance, while the scope filter would drop
        // everything outside the named repos anyway. A scope
        // naming only OBS-shaped entries admits no Gitea
        // target, so it searches nothing. The broad default
        // (no repositories named) keeps the global search.
        let repos: Vec<Option<(String, String)>> = if scope.admit_none {
            // Admits nothing: no search.
            Vec::new()
        } else if scope.repositories.is_empty() {
            vec![None]
        } else {
            crate::ident::gitea_search_repos(scope.repositories.iter().map(String::as_str))
                .into_iter()
                .map(Some)
                .collect()
        };
        if repos.is_empty() {
            return Ok(PollPage::empty());
        }
        let (summaries, search_truncated) =
            collect_scoped_searches("gitea", repos, gitea_search_scope, |repo| {
                let query = PullRequestSearch {
                    backend: Some(PullRequestBackend::Gitea),
                    states: vec![PullRequestStatus::Open],
                    repo,
                    ..Default::default()
                };
                let result = self
                    .client
                    .search_result(&query)
                    .map_err(map_search_error)?;
                check_search_result(&result, PullRequestBackend::Gitea, "Gitea")?;
                Ok(result.summaries)
            })?;
        let mut page = summaries_to_page(&summaries, ForgeKind::Gitea, &self.instance, scope);
        page.truncated = page.truncated || search_truncated;
        Ok(page)
    }
}

/// What one poll cycle found on one forge.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ForgePoll {
    /// The forge polled.
    pub forge: ForgeKind,
    /// The instance polled.
    pub instance: String,
    /// What the poll did: polled, skipped down, skipped
    /// unconfigured, or skipped on a malformed response. A wrong
    /// response is a per-forge outcome here, never a failed
    /// `poll_all`: the other forges still poll, and their items
    /// stand.
    pub outcome: PollOutcome,
}

/// The outcome of polling one forge.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PollOutcome {
    /// Polled: the count of items found, and whether the poll
    /// truncated (a truncated poll may omit open items, never a
    /// complete list).
    Polled { count: usize, truncated: bool },
    /// Skipped: the forge is down. Its items wait until it returns.
    SkippedDown { reason: String },
    /// Skipped: the forge is not configured.
    SkippedNotConfigured { reason: String },
    /// Skipped: the forge answered with something unusable. Its
    /// items wait until it returns — but the other forges still
    /// poll, and their items stand: one malformed answer never
    /// discards the cycle's progress.
    SkippedWrongResponse { reason: String },
    /// Rejected: the forge refused the credentials. Never a skip:
    /// the poll stops the cycle loudly instead of polling on with
    /// the other forges. Its items wait until the token is fixed.
    AuthRejected { reason: String },
    /// Not polled: an auth rejection was already noted when this
    /// forge's turn came, so its credential was never presented.
    /// Named like every other outcome — an unpolled forge must
    /// not vanish from the report, and a poll that starts with a
    /// noted rejection must not read as a zero-forge complete
    /// poll.
    SkippedAuthRejected { reason: String },
}

/// The result of one poll cycle: the items found on every forge
/// that answered, plus one outcome per registered forge, so a skip
/// is always named, never silent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PollReport {
    /// The items found, in registry order.
    pub items: Vec<SourceItem>,
    /// One outcome per registered forge, in registry order.
    pub outcomes: Vec<ForgePoll>,
}

/// The forges down this cycle: (forge, instance) pairs the poll
/// recorded as down or malformed, so dispatch skips their items
/// without a gate read. One set, one shape: the poll produces
/// it, `cycle()` carries it, the pipeline and dispatcher
/// consume it. A forge that polled — or was
/// unconfigured — is never in the set; a down forge's items wait
/// until it returns, re-evaluated next cycle.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DownSet {
    /// (forge, instance) pairs, in registry order, deduped.
    entries: Vec<(ForgeKind, String)>,
}

impl DownSet {
    /// Build from one poll's per-forge outcomes: the down forges
    /// and the malformed-response forges. A malformed answer is
    /// unreadable the same way a down forge is, so its items wait
    /// the same way.
    pub fn from_outcomes(outcomes: &[ForgePoll]) -> Self {
        let mut entries: Vec<(ForgeKind, String)> = Vec::new();
        for outcome in outcomes {
            if !matches!(
                outcome.outcome,
                PollOutcome::SkippedDown { .. } | PollOutcome::SkippedWrongResponse { .. }
            ) {
                continue;
            }
            if entries
                .iter()
                .any(|(forge, instance)| *forge == outcome.forge && *instance == outcome.instance)
            {
                continue;
            }
            entries.push((outcome.forge, outcome.instance.clone()));
        }
        DownSet { entries }
    }

    /// Map the set's instance labels to the aliases entries are
    /// keyed by: the poll records config labels (the URL
    /// host, the geectl alias, or the forge name for the default
    /// instance) while `QueueEntry::instance` carries the alias, so
    /// an exact match across the two spellings would miss a down
    /// instance whose label is not its alias. The map is keyed per
    /// (forge, label), like the ingest side: one host can serve two
    /// forges under different aliases. Labels with no alias mapping
    /// stay as they are. Entries that map to the same
    /// (forge, alias) dedupe, first-seen wins.
    pub fn normalize_instances(
        &mut self,
        label_to_alias: &std::collections::HashMap<(ForgeKind, String), String>,
    ) {
        let mut seen: Vec<(ForgeKind, String)> = Vec::new();
        for (forge, instance) in self.entries.drain(..) {
            let alias = label_to_alias
                .get(&(forge, instance.clone()))
                .cloned()
                .unwrap_or(instance);
            if !seen.iter().any(|(f, i)| *f == forge && *i == alias) {
                seen.push((forge, alias));
            }
        }
        self.entries = seen;
    }

    /// The down entry matching (forge, instance), if any: an exact
    /// match only. An entry with no instance ("") matches nothing
    /// here — the dispatcher resolves it to the filing instance
    /// first: an unstamped entry's OBS work runs on the
    /// filing instance, so matching any down entry for the forge
    /// would skip work a healthy instance could do.
    pub fn matching(&self, forge: ForgeKind, instance: &str) -> Option<(ForgeKind, String)> {
        self.entries
            .iter()
            .find(|(f, i)| *f == forge && i == instance)
            .map(|(forge, instance)| (*forge, instance.clone()))
    }

    /// The down-forge match for one queue entry: which (forge,
    /// instance) is down, and the skip reason naming it. Every
    /// entry checks OBS (the gate reads it first); a Gitea-routed
    /// entry also checks the maintenance Gitea instance, whose
    /// pool its worker reads. An unstamped entry's OBS
    /// work runs on the filing instance, so its lookup uses the
    /// filing alias; a stamped entry checks its own instance
    /// first, then the filing one, since the gate's devel lookup
    /// always reads the filing instance's client.
    pub fn matching_for_entry(
        &self,
        entry: &QueueEntry,
        filing_alias: Option<&str>,
        maintenance_gitea_alias: Option<&str>,
    ) -> Option<DownMatch> {
        let filing_instance = filing_alias.unwrap_or("");
        let obs_instance = if entry.instance.is_empty() {
            filing_instance
        } else {
            &entry.instance
        };
        let matched = self
            .matching(ForgeKind::Obs, obs_instance)
            .or_else(|| {
                if !filing_instance.is_empty() && filing_instance != obs_instance {
                    self.matching(ForgeKind::Obs, filing_instance)
                } else {
                    None
                }
            })
            .or_else(|| {
                if matches!(entry.target.maintenance_route(), MaintenanceRoute::Gitea) {
                    maintenance_gitea_alias.and_then(|alias| self.matching(ForgeKind::Gitea, alias))
                } else {
                    None
                }
            });
        matched.map(|(forge, instance)| {
            // An unstamped entry names no instance: the matched
            // down entry is the forge's own label or a placeholder
            // alias, so the reason names the forge only. A stamped
            // entry's reason names the alias the match ran under
            // (own, filing, or maintenance Gitea).
            let reason = if entry.instance.is_empty() {
                format!("skipped (forge down): {} is down", forge.as_str())
            } else {
                format!(
                    "skipped (forge down): {} on {} is down",
                    forge.as_str(),
                    strip_newlines(&instance)
                )
            };
            DownMatch {
                forge,
                instance,
                reason,
            }
        })
    }
}

/// A down-forge match for one queue entry (see
/// `DownSet::matching_for_entry`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DownMatch {
    /// The down forge.
    pub forge: ForgeKind,
    /// The down instance (the alias the match ran under).
    pub instance: String,
    /// The skip reason naming the forge (and instance, for a
    /// stamped entry).
    pub reason: String,
}

/// The registry: one boxed source per configured forge, in config
/// order. Rebuilt from the config each poll cycle (see
/// [`build_registry`]).
pub struct SourceRegistry<'a> {
    sources: Vec<Box<dyn ForgeSource + 'a>>,
}

impl<'a> SourceRegistry<'a> {
    /// The registered forges, in config order.
    pub fn forges(&self) -> Vec<ForgeKind> {
        self.sources.iter().map(|s| s.kind()).collect()
    }

    /// The per-forge poll stage names this registry records
    /// (`poll:<forge>:<instance>`, one per registered source):
    /// the live set the metrics store prunes against, so a
    /// retired instance's stage does not survive a config reload.
    pub fn poll_stage_names(&self) -> HashSet<String> {
        self.sources
            .iter()
            .map(|source| {
                let description = source.describe();
                crate::metrics::poll_stage(description.kind.as_str(), &description.instance)
            })
            .collect()
    }

    /// Poll every registered source in `scope`. A down,
    /// unconfigured, or malformed-response forge is recorded as a
    /// skip and polling continues on the others; a malformed
    /// response never fails the cycle — its outcome names the
    /// forge, and the items the healthy forges already returned
    /// stand. An auth rejection is recorded as an auth rejection,
    /// never a skip: the caller stops the cycle loudly on it. The
    /// core must pass the scope on every cycle: the registry never
    /// polls unscoped on its own.
    pub fn poll_all(&self, scope: &PollScope) -> PollReport {
        self.poll_all_scoped(|_| scope.clone(), None)
    }

    /// Poll every registered source, with the scope the core
    /// passes per forge: `scope_for` names the scope each forge
    /// polls in. The core decides scope, the sources only apply
    /// it — a forge whose vocabulary the watch list cannot name
    /// (Bugzilla's `product/component` against the OBS
    /// `project/package` list) polls in the broad scope instead
    /// of a scope that would drop every row.
    pub fn poll_all_scoped(
        &self,
        scope_for: impl Fn(ForgeKind) -> PollScope,
        metrics: Option<&Metrics>,
    ) -> PollReport {
        let mut items = Vec::new();
        let mut outcomes = Vec::new();
        for (index, source) in self.sources.iter().enumerate() {
            // An auth rejection stops the poll: the remaining
            // sources share the credential set (the daemon trips
            // one breaker for all of them), so presenting to
            // each in turn only repeats the rejection. Every
            // unpolled source still gets a named outcome.
            if crate::error::auth_rejection_noted() {
                for unpolled in &self.sources[index..] {
                    let description = unpolled.describe();
                    outcomes.push(ForgePoll {
                        forge: description.kind,
                        instance: description.instance,
                        outcome: PollOutcome::SkippedAuthRejected {
                            // Name the noted rejection, not this
                            // forge's credential: it was never
                            // presented, and the rejection may
                            // have come from another stage.
                            // The cause only: the daemon renders
                            // "was not polled ({reason})", so a
                            // "not polled:" prefix here would
                            // repeat the status.
                            reason: match crate::error::peek_auth_rejection() {
                                Some(noted) => {
                                    format!(
                                        "auth rejection already noted this cycle ({})",
                                        noted.reason
                                    )
                                }
                                None => "auth rejection already noted this cycle".to_string(),
                            },
                        },
                    });
                }
                break;
            }
            let description = source.describe();
            let _poll_timer = metrics.map(|m| {
                m.timer_quiet(crate::metrics::poll_stage(
                    description.kind.as_str(),
                    &description.instance,
                ))
            });
            match source.poll(&scope_for(description.kind)) {
                Ok(page) => {
                    let count = page.items.len();
                    items.extend(page.items);
                    outcomes.push(ForgePoll {
                        forge: description.kind,
                        instance: description.instance,
                        outcome: PollOutcome::Polled {
                            count,
                            truncated: page.truncated,
                        },
                    });
                }
                // A rate limit that escapes the poll (no unit
                // answered) records as a down skip, like Down:
                // the quota is this forge's, the other forges
                // still poll.
                Err(SourceError::Down(reason) | SourceError::RateLimited(reason)) => {
                    outcomes.push(ForgePoll {
                        forge: description.kind,
                        instance: description.instance,
                        outcome: PollOutcome::SkippedDown { reason },
                    })
                }
                Err(SourceError::NotConfigured(reason)) => outcomes.push(ForgePoll {
                    forge: description.kind,
                    instance: description.instance,
                    outcome: PollOutcome::SkippedNotConfigured { reason },
                }),
                Err(SourceError::WrongResponse(trace)) => outcomes.push(ForgePoll {
                    forge: description.kind,
                    instance: description.instance,
                    outcome: PollOutcome::SkippedWrongResponse { reason: trace },
                }),
                Err(SourceError::AuthRejected(reason)) => {
                    crate::error::note_auth_rejection(reason.clone());
                    outcomes.push(ForgePoll {
                        forge: description.kind,
                        instance: description.instance,
                        outcome: PollOutcome::AuthRejected { reason },
                    });
                }
                // A forbidden that escapes the poll is loud too:
                // the token may not do this at all, which is a
                // configuration problem like a rejected token, not
                // a skip. (Inside the poll the GitHub enrichment
                // loop already scoped 403s per repository.)
                Err(SourceError::Forbidden(reason)) => {
                    crate::error::note_auth_rejection(reason.clone());
                    outcomes.push(ForgePoll {
                        forge: description.kind,
                        instance: description.instance,
                        outcome: PollOutcome::AuthRejected { reason },
                    });
                }
            }
        }
        PollReport { items, outcomes }
    }
}

/// One configured forge leg that cannot poll: the forge, its
/// instance label, and the missing piece, for status and the
/// operator banner. Credential values are never carried;
/// only variable names appear in reasons.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WatchHealth {
    pub forge: ForgeKind,
    pub instance: String,
    pub reason: String,
    /// The instance scan's unscannable report already names
    /// this leg's cause, so a surface that prints both (the
    /// status verdict) does not degrade twice for one cause.
    /// The UI banner still shows the leg: it has no scan
    /// report beside it.
    pub explained_by_unscannable: bool,
}

/// The configured direct-forge legs that cannot poll, derived
/// from config plus credential presence (`read` is the process
/// environment in production, a canned map in tests): GitHub
/// token/repos, GitLab token, Bugwarden search/assignees, Jira
/// and Redmine selection/credentials — the same missing-piece
/// rules the sources' own `health()` applies, so status and
/// the banner cannot drift from the poll. OBS and Gitea legs
/// are judged against the instance scan by
/// `geectl_watch_health`, which the callers merge in.
/// Deduplicated by forge and instance.
pub fn configured_watch_health(
    config: &Config,
    read: &dyn Fn(&str) -> Option<String>,
) -> Vec<WatchHealth> {
    let mut out: Vec<WatchHealth> = Vec::new();
    let mut seen: HashSet<(ForgeKind, String)> = HashSet::new();
    for entry in &config.forges {
        let Some((kind, instance)) = forge_instance_label(entry) else {
            continue;
        };
        if !seen.insert((kind, instance.clone())) {
            continue;
        }
        let reason = match kind {
            ForgeKind::Obs | ForgeKind::Gitea => None,
            ForgeKind::Bugwarden => {
                if config.bugzilla_search.trim().is_empty() {
                    Some("no bugzilla_search configured".to_string())
                } else if config.bugzilla_assignees.is_empty() {
                    Some("no bugzilla_assignees configured".to_string())
                } else {
                    None
                }
            }
            ForgeKind::GitHub => {
                let var = crate::sources::token_var_for_host(
                    crate::sources::github::TOKEN_ENV,
                    crate::sources::github::DEFAULT_HOST,
                    &instance,
                );
                if read(&var).is_none() {
                    Some(format!("no {var} configured"))
                } else if config.github_repos_for_host(&instance).is_empty() {
                    Some(if instance == crate::sources::github::DEFAULT_HOST {
                        "no github_repos configured".to_string()
                    } else {
                        format!(
                            "no github_repos_{} configured",
                            crate::sources::host_suffix(&instance)
                        )
                    })
                } else {
                    None
                }
            }
            ForgeKind::GitLab => {
                let var = crate::sources::token_var_for_host(
                    crate::sources::gitlab::TOKEN_ENV,
                    crate::sources::gitlab::DEFAULT_HOST,
                    &instance,
                );
                read(&var).is_none().then(|| format!("no {var} configured"))
            }
            ForgeKind::Jira => match JiraSource::health_for(
                &config.jira_search,
                &config.jira_projects,
                &config.jira_assignees,
                &config.jira_base_url,
                &crate::sources::jira::jira_credentials_from(
                    read(crate::sources::jira::USER_ENV),
                    read(crate::sources::jira::TOKEN_ENV),
                ),
            ) {
                SourceHealth::NotConfigured { reason } => Some(reason),
                _ => None,
            },
            ForgeKind::Redmine => match RedmineSource::health_for(
                &config.redmine_assignees,
                &config.redmine_base_url,
                &read(crate::sources::redmine::API_KEY_ENV),
            ) {
                SourceHealth::NotConfigured { reason } => Some(reason),
                _ => None,
            },
        };
        if let Some(reason) = reason {
            out.push(WatchHealth {
                forge: kind,
                instance,
                reason,
                explained_by_unscannable: false,
            });
        }
    }
    out
}

/// True when the config names no forge leg at all: nothing
/// is polled, which every health surface names instead of
/// reading the empty leg list as healthy. One derivation:
/// the status section and verdict and the operator banner
/// all read it, so the shape cannot read healthy on one
/// surface and degraded on another.
pub fn no_forge_legs(config: &Config) -> bool {
    config.forges.is_empty()
}

/// The configured OBS/Gitea legs that cannot poll, judged
/// against the instance scan: a leg whose label no scanned
/// instance answers to, whose instance carries no
/// credentials on that arm, or whose client construction
/// the daemon would refuse registers inert in the registry
/// ("no client for instance") — health names it here instead
/// of leaving it silent. Deduplicated by forge and label.
pub fn geectl_watch_health(
    config: &Config,
    scan: &crate::review_queue::InstanceScan,
) -> Vec<WatchHealth> {
    let mut out = Vec::new();
    let mut seen: HashSet<(ForgeKind, String)> = HashSet::new();
    for entry in &config.forges {
        let Some(kind) = entry.kind() else { continue };
        if !matches!(kind, ForgeKind::Obs | ForgeKind::Gitea) {
            continue;
        }
        let label = entry.instance.clone();
        if !seen.insert((kind, label.clone())) {
            continue;
        }
        let matching: Vec<&crate::review_queue::Instance> = scan
            .instances
            .iter()
            .filter(|instance| {
                crate::review_queue::client_labels(instance, kind.as_str())
                    .iter()
                    .any(|candidate| candidate == &label)
            })
            .collect();
        let build_errors: Vec<crate::review_queue::ArmBuildError> = matching
            .iter()
            .filter_map(|instance| crate::review_queue::arm_buildable(instance, kind).err())
            // A health-check HTTP client that cannot construct
            // judges nothing: the daemon polls with its own.
            .filter(|error| {
                !matches!(
                    error,
                    crate::review_queue::ArmBuildError::HttpUnavailable(_)
                )
            })
            .collect();
        if build_errors.len() < matching.len() {
            continue;
        }
        let forge_name = if kind == ForgeKind::Obs {
            "OBS"
        } else {
            "Gitea"
        };
        let reason = if matching.is_empty() {
            format!("no {forge_name} client for instance {label}")
        } else if build_errors.iter().all(|error| {
            matches!(
                error,
                crate::review_queue::ArmBuildError::MissingCredentials
            )
        }) {
            format!("no {forge_name} credentials for instance {label}")
        } else {
            // Name the construction refusal, not a sibling
            // arm's missing credentials.
            let refusal = build_errors
                .iter()
                .find(|error| {
                    !matches!(
                        error,
                        crate::review_queue::ArmBuildError::MissingCredentials
                    )
                })
                .unwrap_or(&build_errors[0]);
            format!("cannot build the {forge_name} client for instance {label}: {refusal}")
        };
        // Explained when the scan's unscannable report already
        // names this leg's cause, tied by instance identity —
        // never by parsing the reason text, and never to any
        // unscannable entry at all. A synthesized-default entry
        // explains only its own forge's leg: the shared
        // `default` alias must not let an unscannable Gitea
        // default suppress a distinct OBS leg. A configured
        // alias is unscannable on both arms and explains either
        // forge's leg for that instance, named by alias or by
        // the URL host the leg label carries; a bare leg is
        // explained by this forge's default entry.
        let explained_by_unscannable = scan.unscannable.iter().any(|entry| {
            if entry.forge.is_some_and(|forge| forge != kind) {
                return false;
            }
            entry.alias == label
                || crate::url::url_host(&entry.url) == label
                || (label == kind.as_str() && entry.alias == "default")
                || matching.iter().any(|instance| {
                    entry.alias == instance.alias
                        && geectl::auth::same_api_url(&entry.url, &instance.url).unwrap_or(false)
                })
        });
        out.push(WatchHealth {
            forge: kind,
            instance: label,
            reason,
            explained_by_unscannable,
        });
    }
    out
}

/// Build the registry from the config's `forges:` list, fresh for
/// one poll cycle. The daemon core calls this each cycle with the
/// current config, so a newly configured forge is picked up on the
/// next cycle with no restart.
///
/// `obs` / `gitea` are the unified pull-request clients the core
/// built, one per configured instance, keyed by the instance label
/// the config entry carries (`obs:api.opensuse.org`); `http` is the
/// shared HTTP client the bugwarden source reads Bugzilla through
/// and the GitHub/GitLab sources read their forges through;
/// `bugzilla_api_key` is the Bugzilla API key when one is configured
/// (None for public reads), read by the caller from the environment
/// or a mounted secret; `github_tokens` / `gitlab_tokens` are the
/// per-host GitHub/GitLab tokens the same way, keyed by normalized
/// host (a host with no entry, or a `None` entry, reads the forge
/// unconfigured). The GitHub arm also reads the config's per-host
/// `github_repos` lists: a GitHub entry with no repos for its host
/// polls nothing.
/// The instance labels come from the config,
/// not from geectl (geectl exposes no OBS base-URL accessor): the
/// queue handle keys on them, so a second instance is a second
/// entry with its own client. A forge listed with no client for its
/// instance (or, for bugwarden, no search) is registered inert, so
/// the poll report names it. Two entries resolving to the same
/// client register one source: the dedupe key is (forge kind,
/// resolved client), so a bare `obs` and `obs:api.opensuse.org`
/// poll the default instance once, while two genuinely distinct
/// instances still poll separately; the GitHub/GitLab arms dedupe
/// the same way on (forge kind, resolved host).
/// The Jira and Redmine arms build the live source when the
/// selection and the credential are configured, else the inert
/// stand-in with the reason — the same direct-source shape as
/// GitHub and GitLab. `redmine_api_key` is the Redmine API key
/// when one is configured, read by the caller from the
/// environment or a mounted secret.
// The registry takes its inputs flat, one per forge credential;
// a bundle struct would hide which credential each arm needs.
#[allow(clippy::too_many_arguments)]
pub fn build_registry<'a>(
    config: &Config,
    obs: &[(&str, &'a SshPullRequestClient<'a>)],
    gitea: &[(&str, &'a SshPullRequestClient<'a>)],
    http: &'a dyn HttpClient,
    bugzilla_api_key: Option<String>,
    github_tokens: &HostTokens,
    gitlab_tokens: &HostTokens,
    jira_credentials: Option<(String, String)>,
    redmine_api_key: Option<String>,
) -> SourceRegistry<'a> {
    let mut sources: Vec<Box<dyn ForgeSource + 'a>> = Vec::new();
    // The clients already resolved: (forge kind, client identity).
    // Two entries naming one instance under different labels
    // resolve to the same client, so the second registration would
    // poll that instance twice.
    let mut seen: HashSet<(ForgeKind, *const SshPullRequestClient<'a>)> = HashSet::new();
    // The hosts the direct sources already resolved: two entries
    // naming one host under different labels poll it once, the
    // same as the client dedupe above.
    let mut seen_hosts: HashSet<(ForgeKind, String)> = HashSet::new();
    for entry in &config.forges {
        let Some(kind) = entry.kind() else {
            // The config parser rejects unknown forge names at load,
            // so this is unreachable for a loaded config; skip
            // defensively rather than panicking the poll cycle.
            continue;
        };
        match kind {
            ForgeKind::Obs => match client_for(obs, &entry.instance) {
                Some(client) => {
                    if !seen.insert((ForgeKind::Obs, client as *const SshPullRequestClient<'a>)) {
                        continue;
                    }
                    sources.push(Box::new(ObsSource::new(client, &entry.instance)));
                }
                None => sources.push(Box::new(InertSource::with_instance(
                    ForgeKind::Obs,
                    &entry.instance,
                    format!("no OBS client for instance {}", entry.instance),
                ))),
            },
            ForgeKind::Gitea => match client_for(gitea, &entry.instance) {
                Some(client) => {
                    if !seen.insert((ForgeKind::Gitea, client as *const SshPullRequestClient<'a>)) {
                        continue;
                    }
                    sources.push(Box::new(GiteaSource::new(client, &entry.instance)));
                }
                None => sources.push(Box::new(InertSource::with_instance(
                    ForgeKind::Gitea,
                    &entry.instance,
                    format!("no Gitea client for instance {}", entry.instance),
                ))),
            },
            ForgeKind::Bugwarden => {
                sources.push(Box::new(BugwardenSource::new(
                    http,
                    &config.bugzilla_search,
                    &config.bugzilla_assignees,
                    bugzilla_api_key.clone(),
                )));
            }
            ForgeKind::GitHub => {
                let host = ForgeKind::GitHub.normalize_host(&entry.instance);
                // The registry is rebuilt each cycle, so the
                // enrichment start is seeded from the wall clock
                // (see `GitHubSource::rotation_seed`): successive
                // cycles usually start at different offsets and
                // the tail refreshes instead of the same first
                // ten items every poll.
                let github = GitHubSource::new(
                    http,
                    &entry.instance,
                    config.github_repos_for_host(&host),
                    github_tokens.get(&host).cloned().flatten(),
                );
                github.set_enrichment_start(GitHubSource::rotation_seed(crate::queue::now_unix()));
                register_direct_source(&mut sources, &mut seen_hosts, Box::new(github))
            }
            ForgeKind::GitLab => {
                let host = ForgeKind::GitLab.normalize_host(&entry.instance);
                register_direct_source(
                    &mut sources,
                    &mut seen_hosts,
                    Box::new(GitLabSource::new(
                        http,
                        &entry.instance,
                        gitlab_tokens.get(&host).cloned().flatten(),
                    )),
                )
            }
            ForgeKind::Jira => register_direct_source(
                &mut sources,
                &mut seen_hosts,
                Box::new(JiraSource::new(
                    http,
                    &entry.instance,
                    &config.jira_base_url,
                    &config.jira_search,
                    &config.jira_projects,
                    &config.jira_assignees,
                    jira_credentials.clone(),
                )),
            ),
            ForgeKind::Redmine => register_direct_source(
                &mut sources,
                &mut seen_hosts,
                Box::new(RedmineSource::new(
                    http,
                    &entry.instance,
                    &config.redmine_base_url,
                    &config.redmine_assignees,
                    redmine_api_key.clone(),
                )),
            ),
        }
    }
    SourceRegistry { sources }
}

/// The client for `instance` in a per-instance client list, or
/// None when the core built no client for that label.
fn client_for<'a>(
    clients: &[(&str, &'a SshPullRequestClient<'a>)],
    instance: &str,
) -> Option<&'a SshPullRequestClient<'a>> {
    clients
        .iter()
        .find(|(label, _)| *label == instance)
        .map(|(_, client)| *client)
}

/// Register a source polled directly over the shared HTTP client,
/// or an inert stand-in naming the gap when it is not configured:
/// a token the environment does not carry, or (GitHub) a repo list
/// the config does not carry. The stand-in reports the source's
/// own reason, so the poll report names the gap instead of
/// silently skipping the forge. Two entries resolving to the same
/// host register one source: a bare `github` and `github:github.com`
/// poll the default host once.
fn register_direct_source<'a>(
    sources: &mut Vec<Box<dyn ForgeSource + 'a>>,
    seen_hosts: &mut HashSet<(ForgeKind, String)>,
    source: Box<dyn ForgeSource + 'a>,
) {
    let host = source.describe().instance.clone();
    if !seen_hosts.insert((source.kind(), host.clone())) {
        return;
    }
    match source.health() {
        SourceHealth::NotConfigured { reason } => {
            sources.push(Box::new(InertSource::with_instance(
                source.kind(),
                &host,
                reason,
            )));
        }
        _ => sources.push(source),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::load_config_text;
    use crate::http::FakeHttpClient;
    use crate::test_support::token_map;

    fn summary(
        reference: PullRequestRef,
        status: PullRequestStatus,
        target: &str,
    ) -> PullRequestSummary {
        PullRequestSummary {
            reference,
            title: "title".to_string(),
            author: "alice".to_string(),
            status,
            source: geectl::pull_request::PullRequestEndpoint {
                repository: "home:alice/foo".to_string(),
                branch: None,
                commit: None,
            },
            target: geectl::pull_request::PullRequestEndpoint {
                repository: target.to_string(),
                branch: None,
                commit: None,
            },
            action_count: 1,
        }
    }

    #[test]
    fn summaries_dedupe_identity_before_the_limit() {
        // A repeated summary neither duplicates the item nor
        // consumes a limit slot a unique summary needs; the
        // repeat still truncates the page.
        let summaries = vec![
            summary(
                PullRequestRef::Obs(1),
                PullRequestStatus::Open,
                "devel:foo/foo",
            ),
            summary(
                PullRequestRef::Obs(1),
                PullRequestStatus::Open,
                "devel:foo/foo",
            ),
            summary(
                PullRequestRef::Obs(2),
                PullRequestStatus::Open,
                "devel:bar/bar",
            ),
        ];
        let scope = PollScope {
            limit: Some(2),
            ..PollScope::default()
        };
        let page = summaries_to_page(&summaries, ForgeKind::Obs, "default", &scope);
        assert_eq!(page.items.len(), 2);
        assert!(page.items[0].handle.ends_with(":1"));
        assert!(page.items[1].handle.ends_with(":2"));
        assert!(page.truncated);
    }

    #[test]
    fn summaries_drop_wrong_arm_and_non_open_rows_truncated() {
        // The arm search asked for open rows on its own backend:
        // a summary from the other arm, or carrying a non-open
        // status, is malformed for this poll. It drops before
        // the limit and truncates, never ingests under this
        // forge.
        let summaries = vec![
            summary(
                PullRequestRef::Gitea {
                    owner: "alice".to_string(),
                    repo: "foo".to_string(),
                    number: 1,
                },
                PullRequestStatus::Open,
                "alice/foo",
            ),
            summary(
                PullRequestRef::Obs(2),
                PullRequestStatus::Declined,
                "devel:foo/foo",
            ),
            summary(
                PullRequestRef::Obs(3),
                PullRequestStatus::Open,
                "devel:foo/foo",
            ),
        ];
        let scope = PollScope {
            limit: Some(1),
            ..PollScope::default()
        };
        let page = summaries_to_page(&summaries, ForgeKind::Obs, "default", &scope);
        assert_eq!(page.items.len(), 1);
        assert_eq!(page.items[0].forge, ForgeKind::Obs);
        assert!(page.items[0].handle.ends_with(":3"));
        assert!(page.truncated);
        // The Gitea arm mirrors it: an OBS summary drops there.
        let page = summaries_to_page(&summaries, ForgeKind::Gitea, "default", &scope);
        assert_eq!(page.items.len(), 1);
        assert_eq!(page.items[0].forge, ForgeKind::Gitea);
        assert!(page.truncated);
    }

    #[test]
    fn summaries_scope_dropped_copy_does_not_poison_a_later_copy() {
        // A copy the scope filter drops never poisons a valid
        // later copy of the same identity; the repeat still
        // truncates.
        let summaries = vec![
            summary(
                PullRequestRef::Obs(1),
                PullRequestStatus::Open,
                "devel:bar/bar",
            ),
            summary(
                PullRequestRef::Obs(1),
                PullRequestStatus::Open,
                "devel:foo/foo",
            ),
        ];
        let scope = PollScope {
            repositories: vec!["devel:foo/foo".to_string()],
            ..PollScope::default()
        };
        let page = summaries_to_page(&summaries, ForgeKind::Obs, "default", &scope);
        assert_eq!(page.items.len(), 1);
        assert_eq!(page.items[0].target, "devel:foo/foo");
        assert!(page.truncated);
    }

    #[test]
    fn forge_instance_labels_maps_each_forge_once() {
        let config = Config {
            forges: vec![
                ForgeEntry {
                    forge: "github".to_string(),
                    instance: "github.example.com".to_string(),
                },
                ForgeEntry {
                    forge: "gitlab".to_string(),
                    instance: "gitlab.example.com".to_string(),
                },
                ForgeEntry {
                    forge: "bugwarden".to_string(),
                    instance: String::new(),
                },
                ForgeEntry {
                    forge: "obs".to_string(),
                    instance: "api.opensuse.org".to_string(),
                },
                ForgeEntry {
                    forge: "jira".to_string(),
                    instance: "jira.example.com".to_string(),
                },
                ForgeEntry {
                    forge: "redmine".to_string(),
                    instance: "redmine.example.com".to_string(),
                },
            ],
            ..Default::default()
        };
        let labels = forge_instance_labels(&config);
        assert!(labels.contains("github.example.com"));
        assert!(labels.contains("gitlab.example.com"));
        assert!(labels.contains("bugzilla.opensuse.org"));
        assert!(labels.contains("jira.example.com"));
        assert!(labels.contains("redmine.example.com"));
        assert_eq!(labels.len(), 5);
    }

    #[test]
    fn registry_polls_bugwarden_and_skips_inert_forges() {
        let config = load_config_text(
            "forges:\n  - bugwarden\n  - github\n  - gitlab\n  - jira\nbugzilla_search: foo\nbugzilla_assignees:\n  - a@example.com\n",
        )
        .unwrap();
        let http = FakeHttpClient::new().with(
            "https://bugzilla.opensuse.org/rest/bug?quicksearch=foo&include_fields=id,summary,status,creator,assigned_to,product,component&bug_status=UNCONFIRMED,CONFIRMED,IN_PROGRESS,REOPENED&limit=101&assigned_to=a%40example.com",
            r#"{"bugs": [{"id": 1, "summary": "a bug", "status": "CONFIRMED", "creator": "a", "assigned_to": "a@example.com", "product": "p", "component": "c"}]}"#,
        );
        let registry = build_registry(
            &config,
            &[],
            &[],
            &http,
            None,
            &HostTokens::new(),
            &HostTokens::new(),
            None,
            None,
        );
        assert_eq!(
            registry.forges(),
            vec![
                ForgeKind::Bugwarden,
                ForgeKind::GitHub,
                ForgeKind::GitLab,
                ForgeKind::Jira
            ]
        );
        let report = registry.poll_all(&PollScope::default());
        assert_eq!(report.items.len(), 1);
        assert_eq!(report.items[0].handle, "bugzilla:bugzilla.opensuse.org:1");
        assert_eq!(report.outcomes.len(), 4);
        assert!(matches!(
            report.outcomes[0].outcome,
            PollOutcome::Polled {
                count: 1,
                truncated: false
            }
        ));
        for outcome in &report.outcomes[1..] {
            assert!(matches!(
                outcome.outcome,
                PollOutcome::SkippedNotConfigured { .. }
            ));
        }
    }

    #[test]
    fn poll_all_stops_after_auth_rejection() {
        use std::cell::Cell;
        use std::rc::Rc;
        struct Counting {
            calls: Rc<Cell<usize>>,
            reject: bool,
        }
        impl ForgeSource for Counting {
            fn kind(&self) -> ForgeKind {
                ForgeKind::Obs
            }
            fn describe(&self) -> ForgeDescription {
                ForgeDescription {
                    kind: ForgeKind::Obs,
                    instance: "counting".to_string(),
                    label: "counting".to_string(),
                }
            }
            fn health(&self) -> SourceHealth {
                SourceHealth::Up
            }
            fn poll(&self, _scope: &PollScope) -> Result<PollPage, SourceError> {
                self.calls.set(self.calls.get() + 1);
                if self.reject {
                    Err(SourceError::AuthRejected("rejected".to_string()))
                } else {
                    Ok(PollPage {
                        items: Vec::new(),
                        truncated: false,
                    })
                }
            }
        }
        let _ = crate::error::take_auth_rejection();
        let first = Rc::new(Cell::new(0));
        let second = Rc::new(Cell::new(0));
        let registry = SourceRegistry {
            sources: vec![
                Box::new(Counting {
                    calls: first.clone(),
                    reject: true,
                }),
                Box::new(Counting {
                    calls: second.clone(),
                    reject: false,
                }),
            ],
        };
        let report = registry.poll_all(&PollScope::default());
        assert_eq!(first.get(), 1);
        assert_eq!(
            second.get(),
            0,
            "second source presented after auth rejection"
        );
        // The unpolled second source is named, not dropped.
        assert_eq!(report.outcomes.len(), 2);
        assert!(matches!(
            report.outcomes[0].outcome,
            PollOutcome::AuthRejected { .. }
        ));
        assert!(matches!(
            report.outcomes[1].outcome,
            PollOutcome::SkippedAuthRejected { .. }
        ));
        assert!(crate::error::take_auth_rejection().is_some());
        // A rejection noted before the poll starts names every
        // source as unpolled: the report never reads as a
        // zero-forge complete poll, and no credential is
        // presented.
        crate::error::note_auth_rejection("rejected earlier".to_string());
        let report = registry.poll_all(&PollScope::default());
        assert_eq!(first.get(), 1);
        assert_eq!(second.get(), 0);
        assert_eq!(report.outcomes.len(), 2);
        assert!(
            report
                .outcomes
                .iter()
                .all(|outcome| matches!(outcome.outcome, PollOutcome::SkippedAuthRejected { .. }))
        );
        // The skip reason names the noted rejection, not a
        // forge credential that was never presented — and it is
        // the cause only, with no "not polled" prefix: the
        // daemon renders "was not polled ({reason})".
        assert!(
            report.outcomes.iter().all(|outcome| matches!(
                &outcome.outcome,
                PollOutcome::SkippedAuthRejected { reason }
                    if reason == "auth rejection already noted this cycle (rejected earlier)"
            )),
            "{:?}",
            report.outcomes
        );
        assert!(crate::error::take_auth_rejection().is_some());
    }

    #[test]
    fn poll_stage_names_cover_the_registered_sources() {
        let config = load_config_text(
            "forges:\n  - github:github.com\n  - gitlab:gitlab.example\n  - bugwarden\n  - jira\n",
        )
        .unwrap();
        let http = FakeHttpClient::new();
        let registry = build_registry(
            &config,
            &[],
            &[],
            &http,
            None,
            &HostTokens::new(),
            &HostTokens::new(),
            None,
            None,
        );
        // The stage names come from the sources' own describe():
        // GitHub and GitLab name the normalized host, Bugwarden
        // its fixed host, Jira its instance label.
        let names = registry.poll_stage_names();
        assert_eq!(names.len(), 4);
        assert!(names.contains("poll:github:github.com"));
        assert!(names.contains("poll:gitlab:gitlab.example"));
        assert!(names.contains("poll:bugwarden:bugzilla.opensuse.org"));
        assert!(names.contains("poll:jira:jira"));
    }

    /// The Jira search URL the configured source requests, from the
    /// one shared JQL definition: a wiring that rebuilt the shape
    /// would request a different URL and fail here.
    fn jira_search_url() -> String {
        "https://example.atlassian.net/rest/api/3/search/jql?jql=%28issuetype%20%3D%20Bug%29%20AND%20project%20IN%20%28FACTORY%29%20AND%20statusCategory%20%21%3D%20Done%20AND%20assignee%20IN%20%28%22557058%3Af14b7e17-b5c0-4a14-bbae-37296b8c50a0%22%29&fields=key,summary,status,assignee,reporter,project,issuetype&maxResults=100"
            .to_string()
    }

    /// One Jira issue in the search answer, in the shape the poll
    /// maps: the key, an open status, the configured assignee and
    /// project.
    fn jira_search_body() -> String {
        r#"{"issues": [{"key": "FACTORY-1", "fields": {"summary": "summary of FACTORY-1", "status": {"name": "Open", "statusCategory": {"key": "new"}}, "assignee": {"accountId": "557058:f14b7e17-b5c0-4a14-bbae-37296b8c50a0", "displayName": "Ann Assignee"}, "reporter": {"accountId": "reporter-id", "displayName": "Rex Porter"}, "project": {"key": "FACTORY"}, "issuetype": {"name": "Bug"}}}], "isLast": true}"#.to_string()
    }

    /// The configured Jira selection, as a config text: the base
    /// fragment, the assignee accountIds, the project keys, and the
    /// instance base URL.
    fn jira_config_text() -> &'static str {
        "forges:\n  - jira\njira_search: issuetype = Bug\njira_assignees:\n  - 557058:f14b7e17-b5c0-4a14-bbae-37296b8c50a0\njira_projects:\n  - FACTORY\njira_base_url: https://example.atlassian.net\n"
    }

    /// The (`JIRA_USER`, `JIRA_TOKEN`) pair the wiring passes
    /// through to the source.
    fn jira_credentials() -> Option<(String, String)> {
        Some(("jira@example.com".to_string(), "api-token".to_string()))
    }

    #[test]
    fn registry_builds_live_jira_source_when_configured() {
        let config = load_config_text(jira_config_text()).unwrap();
        let http = FakeHttpClient::new().with(&jira_search_url(), &jira_search_body());
        let registry = build_registry(
            &config,
            &[],
            &[],
            &http,
            None,
            &HostTokens::new(),
            &HostTokens::new(),
            jira_credentials(),
            None,
        );
        assert_eq!(registry.forges(), vec![ForgeKind::Jira]);
        let report = registry.poll_all(&PollScope::default());
        assert_eq!(report.items.len(), 1);
        assert_eq!(report.items[0].handle, "jira:jira:FACTORY-1");
        assert!(matches!(
            report.outcomes[0].outcome,
            PollOutcome::Polled {
                count: 1,
                truncated: false
            }
        ));
    }

    #[test]
    fn registry_registers_jira_inert_when_credentials_missing() {
        let config = load_config_text(jira_config_text()).unwrap();
        let http = FakeHttpClient::new();
        let registry = build_registry(
            &config,
            &[],
            &[],
            &http,
            None,
            &HostTokens::new(),
            &HostTokens::new(),
            None,
            None,
        );
        assert_eq!(registry.forges(), vec![ForgeKind::Jira]);
        let report = registry.poll_all(&PollScope::default());
        assert!(report.items.is_empty());
        assert!(matches!(
            report.outcomes[0].outcome,
            PollOutcome::SkippedNotConfigured { ref reason }
            if reason == "no Jira credentials configured (JIRA_USER + JIRA_TOKEN)"
        ));
    }

    #[test]
    fn registry_registers_jira_inert_when_selection_missing() {
        let config = load_config_text(
            "forges:\n  - jira\njira_assignees:\n  - 557058:f14b7e17-b5c0-4a14-bbae-37296b8c50a0\njira_projects:\n  - FACTORY\njira_base_url: https://example.atlassian.net\n",
        )
        .unwrap();
        let http = FakeHttpClient::new();
        let registry = build_registry(
            &config,
            &[],
            &[],
            &http,
            None,
            &HostTokens::new(),
            &HostTokens::new(),
            jira_credentials(),
            None,
        );
        assert_eq!(registry.forges(), vec![ForgeKind::Jira]);
        let report = registry.poll_all(&PollScope::default());
        assert!(report.items.is_empty());
        assert!(matches!(
            report.outcomes[0].outcome,
            PollOutcome::SkippedNotConfigured { ref reason }
            if reason == "no jira_search configured"
        ));
    }

    /// The configured Redmine selection, as a config text: the
    /// assignee user ids and the instance base URL.
    fn redmine_config_text() -> &'static str {
        "forges:\n  - redmine\nredmine_assignees:\n  - '7'\nredmine_base_url: https://progress.example.org\n"
    }

    #[test]
    fn registry_builds_live_redmine_source_when_configured() {
        let config = load_config_text(redmine_config_text()).unwrap();
        let http = FakeHttpClient::new().with_header(
            "https://progress.example.org/issues.json?status_id=open&assigned_to_id=7&limit=100&offset=0",
            crate::sources::redmine::API_KEY_HEADER,
            "redmine-key-9",
            r#"{"issues": [{"id": 101, "project": {"id": 3, "name": "Factory"}, "author": {"id": 5, "name": "Ann"}, "assigned_to": {"id": 7, "name": "Bob"}, "subject": "a task"}], "total_count": 1, "offset": 0, "limit": 100}"#,
        );
        let registry = build_registry(
            &config,
            &[],
            &[],
            &http,
            None,
            &HostTokens::new(),
            &HostTokens::new(),
            None,
            Some("redmine-key-9".to_string()),
        );
        assert_eq!(registry.forges(), vec![ForgeKind::Redmine]);
        let report = registry.poll_all(&PollScope::default());
        assert_eq!(report.items.len(), 1);
        assert_eq!(report.items[0].handle, "redmine:redmine:101");
        assert!(matches!(
            report.outcomes[0].outcome,
            PollOutcome::Polled {
                count: 1,
                truncated: false
            }
        ));
    }

    #[test]
    fn registry_registers_redmine_inert_when_key_missing() {
        let config = load_config_text(redmine_config_text()).unwrap();
        let http = FakeHttpClient::new();
        let registry = build_registry(
            &config,
            &[],
            &[],
            &http,
            None,
            &HostTokens::new(),
            &HostTokens::new(),
            None,
            None,
        );
        assert_eq!(registry.forges(), vec![ForgeKind::Redmine]);
        let report = registry.poll_all(&PollScope::default());
        assert!(report.items.is_empty());
        assert!(matches!(
            report.outcomes[0].outcome,
            PollOutcome::SkippedNotConfigured { ref reason }
            if reason == "no Redmine API key configured (REDMINE_API_KEY)"
        ));
    }

    #[test]
    fn registry_without_clients_registers_obs_and_gitea_inert() {
        let config = load_config_text("forges:\n  - obs\n  - gitea\n").unwrap();
        let http = FakeHttpClient::new();
        let registry = build_registry(
            &config,
            &[],
            &[],
            &http,
            None,
            &HostTokens::new(),
            &HostTokens::new(),
            None,
            None,
        );
        let report = registry.poll_all(&PollScope::default());
        assert!(report.items.is_empty());
        assert_eq!(report.outcomes.len(), 2);
        for outcome in &report.outcomes {
            assert!(matches!(
                outcome.outcome,
                PollOutcome::SkippedNotConfigured { .. }
            ));
        }
    }

    #[test]
    fn down_forge_is_skipped_and_polling_continues() {
        let config =
            load_config_text("forges:\n  - bugwarden\n  - github\nbugzilla_search: foo\nbugzilla_assignees:\n  - a@example.com\n").unwrap();
        let http = FakeHttpClient::new().with_status(
            "https://bugzilla.opensuse.org/rest/bug?quicksearch=foo&include_fields=id,summary,status,creator,assigned_to,product,component&bug_status=UNCONFIRMED,CONFIRMED,IN_PROGRESS,REOPENED&limit=101&assigned_to=a%40example.com",
            500,
            "internal error",
        );
        let registry = build_registry(
            &config,
            &[],
            &[],
            &http,
            None,
            &HostTokens::new(),
            &HostTokens::new(),
            None,
            None,
        );
        let report = registry.poll_all(&PollScope::default());
        assert!(report.items.is_empty());
        assert!(matches!(
            report.outcomes[0].outcome,
            PollOutcome::SkippedDown { .. }
        ));
        assert!(matches!(
            report.outcomes[1].outcome,
            PollOutcome::SkippedNotConfigured { .. }
        ));
    }

    #[test]
    fn down_set_collects_down_and_wrong_response_only() {
        // The down set is the skip list dispatch consults: down
        // forges and malformed-response forges, in registry order;
        // polled and unconfigured forges are never in it.
        let outcomes = vec![
            ForgePoll {
                forge: ForgeKind::Obs,
                instance: "default".to_string(),
                outcome: PollOutcome::Polled {
                    count: 3,
                    truncated: false,
                },
            },
            ForgePoll {
                forge: ForgeKind::Obs,
                instance: "other".to_string(),
                outcome: PollOutcome::SkippedDown {
                    reason: "down".to_string(),
                },
            },
            ForgePoll {
                forge: ForgeKind::Gitea,
                instance: "other".to_string(),
                outcome: PollOutcome::SkippedNotConfigured {
                    reason: "no client".to_string(),
                },
            },
            ForgePoll {
                forge: ForgeKind::Bugwarden,
                instance: "other".to_string(),
                outcome: PollOutcome::SkippedWrongResponse {
                    reason: "malformed".to_string(),
                },
            },
            ForgePoll {
                forge: ForgeKind::Obs,
                instance: "other".to_string(),
                outcome: PollOutcome::SkippedDown {
                    reason: "down again".to_string(),
                },
            },
        ];
        let down = DownSet::from_outcomes(&outcomes);
        // Deduped: the duplicate Obs/"other" outcome contributes
        // one entry.
        assert_eq!(down.entries.len(), 2);
        // Exact matches, in registry order, deduped.
        assert_eq!(
            down.matching(ForgeKind::Obs, "other"),
            Some((ForgeKind::Obs, "other".to_string()))
        );
        assert_eq!(
            down.matching(ForgeKind::Bugwarden, "other"),
            Some((ForgeKind::Bugwarden, "other".to_string()))
        );
        // Polled and unconfigured forges are never in the set.
        assert_eq!(down.matching(ForgeKind::Obs, "default"), None);
        assert_eq!(down.matching(ForgeKind::Gitea, "other"), None);
        // An entry with no instance matches nothing here — the
        // dispatcher resolves it to the filing instance first;
        // the set itself never wildcards.
        assert_eq!(down.matching(ForgeKind::Obs, ""), None);
        assert_eq!(down.matching(ForgeKind::Gitea, ""), None);
        assert_eq!(down.matching(ForgeKind::GitHub, ""), None);
    }

    #[test]
    fn down_set_matching_for_entry_resolves_entry_to_down_instance() {
        use crate::queue::{QueueEntry, UpdateKind};
        use crate::target::Target;
        let outcomes = vec![
            ForgePoll {
                forge: ForgeKind::Obs,
                instance: "default".to_string(),
                outcome: PollOutcome::SkippedDown {
                    reason: "down".to_string(),
                },
            },
            ForgePoll {
                forge: ForgeKind::Obs,
                instance: "filing".to_string(),
                outcome: PollOutcome::SkippedDown {
                    reason: "down".to_string(),
                },
            },
            ForgePoll {
                forge: ForgeKind::Gitea,
                instance: "gitea-pool".to_string(),
                outcome: PollOutcome::SkippedDown {
                    reason: "down".to_string(),
                },
            },
        ];
        let down = DownSet::from_outcomes(&outcomes);
        let entry = |instance: &str, target: &Target| {
            let mut entry =
                QueueEntry::new("foo", "1.9", "2.0", "obs:42", target, UpdateKind::Routine);
            entry.instance = instance.to_string();
            entry
        };
        // Stamped entry: its own instance first.
        let matched = down
            .matching_for_entry(
                &entry("default", &Target::Factory),
                Some("filing"),
                Some("gitea-pool"),
            )
            .unwrap();
        assert_eq!(matched.forge, ForgeKind::Obs);
        assert_eq!(matched.instance, "default");
        assert_eq!(
            matched.reason,
            "skipped (forge down): obs on default is down"
        );
        // Stamped entry, own instance healthy: the filing fallback.
        let matched = down
            .matching_for_entry(
                &entry("healthy", &Target::Factory),
                Some("filing"),
                Some("gitea-pool"),
            )
            .unwrap();
        assert_eq!(matched.instance, "filing");
        // Unstamped entry: the filing alias is its OBS instance,
        // and the reason names the forge only.
        let matched = down
            .matching_for_entry(
                &entry("", &Target::Factory),
                Some("filing"),
                Some("gitea-pool"),
            )
            .unwrap();
        assert_eq!(matched.instance, "filing");
        assert_eq!(matched.reason, "skipped (forge down): obs is down");
        // Gitea-routed entry: the maintenance Gitea alias.
        let gitea_target = Target::Leap {
            version: "16.0".to_string(),
        };
        let matched = down
            .matching_for_entry(
                &entry("healthy", &gitea_target),
                Some("healthy"),
                Some("gitea-pool"),
            )
            .unwrap();
        assert_eq!(matched.forge, ForgeKind::Gitea);
        assert_eq!(matched.instance, "gitea-pool");
        // No down instance anywhere: no match.
        assert!(
            down.matching_for_entry(&entry("healthy", &Target::Factory), Some("healthy"), None)
                .is_none()
        );
        // No filing alias and a healthy own instance: no match.
        assert!(
            down.matching_for_entry(&entry("healthy", &Target::Factory), None, None)
                .is_none()
        );
    }

    #[test]
    fn down_set_normalize_maps_poll_labels_to_aliases() {
        // Poll labels are config labels; entries are keyed by
        // alias: a down instance labeled by its host or
        // forge name must match an entry stamped with its alias.
        let outcomes = vec![
            ForgePoll {
                forge: ForgeKind::Obs,
                instance: "api.opensuse.org".to_string(),
                outcome: PollOutcome::SkippedDown {
                    reason: "down".to_string(),
                },
            },
            ForgePoll {
                forge: ForgeKind::Obs,
                instance: "obs".to_string(),
                outcome: PollOutcome::SkippedDown {
                    reason: "down".to_string(),
                },
            },
            ForgePoll {
                forge: ForgeKind::Gitea,
                instance: "gitea".to_string(),
                outcome: PollOutcome::SkippedDown {
                    reason: "down".to_string(),
                },
            },
            ForgePoll {
                forge: ForgeKind::GitHub,
                instance: "github.com".to_string(),
                outcome: PollOutcome::SkippedDown {
                    reason: "down".to_string(),
                },
            },
        ];
        let mut label_to_alias: std::collections::HashMap<(ForgeKind, String), String> =
            std::collections::HashMap::new();
        label_to_alias.insert(
            (ForgeKind::Obs, "api.opensuse.org".to_string()),
            "default".to_string(),
        );
        label_to_alias.insert((ForgeKind::Obs, "obs".to_string()), "default".to_string());
        label_to_alias.insert(
            (ForgeKind::Gitea, "gitea".to_string()),
            "default".to_string(),
        );
        let mut down = DownSet::from_outcomes(&outcomes);
        down.normalize_instances(&label_to_alias);
        // Both OBS labels map to the one default alias (deduped);
        // the GitHub host has no mapping and stays as it is.
        assert_eq!(down.entries.len(), 3);
        assert_eq!(
            down.matching(ForgeKind::Obs, "default"),
            Some((ForgeKind::Obs, "default".to_string()))
        );
        assert_eq!(
            down.matching(ForgeKind::Gitea, "default"),
            Some((ForgeKind::Gitea, "default".to_string()))
        );
        assert_eq!(
            down.matching(ForgeKind::GitHub, "github.com"),
            Some((ForgeKind::GitHub, "github.com".to_string()))
        );
        assert_eq!(down.matching(ForgeKind::Obs, "api.opensuse.org"), None);
        assert_eq!(down.matching(ForgeKind::Obs, "obs"), None);
    }

    #[test]
    fn down_set_normalize_keeps_shared_host_aliases_per_forge() {
        // One host can serve two forges under different aliases.
        // The same poll label must resolve to each
        // forge's own alias, not to one shared alias. A
        // forge-agnostic label map would collapse both entries
        // onto one alias and fail this test.
        let outcomes = vec![
            ForgePoll {
                forge: ForgeKind::Obs,
                instance: "forge.example.com".to_string(),
                outcome: PollOutcome::SkippedDown {
                    reason: "down".to_string(),
                },
            },
            ForgePoll {
                forge: ForgeKind::Gitea,
                instance: "forge.example.com".to_string(),
                outcome: PollOutcome::SkippedDown {
                    reason: "down".to_string(),
                },
            },
        ];
        let mut label_to_alias: std::collections::HashMap<(ForgeKind, String), String> =
            std::collections::HashMap::new();
        label_to_alias.insert(
            (ForgeKind::Obs, "forge.example.com".to_string()),
            "obs-prod".to_string(),
        );
        label_to_alias.insert(
            (ForgeKind::Gitea, "forge.example.com".to_string()),
            "gitea-prod".to_string(),
        );
        let mut down = DownSet::from_outcomes(&outcomes);
        down.normalize_instances(&label_to_alias);
        // Two entries, one per forge, each under its own alias.
        assert_eq!(down.entries.len(), 2);
        assert_eq!(
            down.matching(ForgeKind::Obs, "obs-prod"),
            Some((ForgeKind::Obs, "obs-prod".to_string()))
        );
        assert_eq!(
            down.matching(ForgeKind::Gitea, "gitea-prod"),
            Some((ForgeKind::Gitea, "gitea-prod".to_string()))
        );
        // Neither alias leaks across forges, and the raw host
        // label resolves to nothing.
        assert_eq!(down.matching(ForgeKind::Obs, "gitea-prod"), None);
        assert_eq!(down.matching(ForgeKind::Gitea, "obs-prod"), None);
        assert_eq!(down.matching(ForgeKind::Obs, "forge.example.com"), None);
        assert_eq!(down.matching(ForgeKind::Gitea, "forge.example.com"), None);
    }

    #[test]
    fn wrong_response_is_a_named_outcome_and_polling_continues() {
        // A malformed forge response is a per-forge outcome, not a
        // failed cycle: the forge is named, its items wait, and
        // the forges after it still poll.
        let config = load_config_text(
            "forges:\n  - bugwarden\n  - github\n  - gitlab\n  - jira\nbugzilla_search: foo\nbugzilla_assignees:\n  - a@example.com\n",
        )
        .unwrap();
        let http = FakeHttpClient::new().with(
            "https://bugzilla.opensuse.org/rest/bug?quicksearch=foo&include_fields=id,summary,status,creator,assigned_to,product,component&bug_status=UNCONFIRMED,CONFIRMED,IN_PROGRESS,REOPENED&limit=101&assigned_to=a%40example.com",
            "{not json",
        );
        let registry = build_registry(
            &config,
            &[],
            &[],
            &http,
            None,
            &HostTokens::new(),
            &HostTokens::new(),
            None,
            None,
        );
        let report = registry.poll_all(&PollScope::default());
        assert!(report.items.is_empty());
        assert_eq!(report.outcomes.len(), 4);
        assert_eq!(report.outcomes[0].forge, ForgeKind::Bugwarden);
        assert!(matches!(
            report.outcomes[0].outcome,
            PollOutcome::SkippedWrongResponse { .. }
        ));
        for outcome in &report.outcomes[1..] {
            assert!(matches!(
                outcome.outcome,
                PollOutcome::SkippedNotConfigured { .. }
            ));
        }
    }

    #[test]
    fn gitea_scoped_search_failure_keeps_the_repos_that_answered() {
        // One watched repo's search failing (renamed, deleted,
        // too broad) must not discard the other repos' rows:
        // they stand, the page truncates, and only an arm where
        // no search answered reads as the failure. An auth
        // rejection stops the sequence — the credential is
        // never re-presented to the next repo.
        let repos = vec![
            Some(("openSUSE".to_string(), "foo".to_string())),
            Some(("openSUSE".to_string(), "gone".to_string())),
            Some(("openSUSE".to_string(), "bar".to_string())),
        ];
        let (summaries, truncated) =
            collect_scoped_searches("gitea", repos.clone(), gitea_search_scope, |repo| {
                let (_, name) = repo.unwrap();
                if name == "gone" {
                    return Err(SourceError::Down("search failed".to_string()));
                }
                Ok(vec![summary(
                    PullRequestRef::Gitea {
                        owner: "openSUSE".to_string(),
                        repo: name.clone(),
                        number: 1,
                    },
                    PullRequestStatus::Open,
                    &format!("openSUSE/{name}"),
                )])
            })
            .unwrap();
        assert_eq!(summaries.len(), 2);
        assert!(truncated);

        let err = collect_scoped_searches("gitea", repos.clone(), gitea_search_scope, |_| {
            Err(SourceError::Down("search failed".to_string()))
        })
        .unwrap_err();
        assert!(matches!(err, SourceError::Down(_)));

        let mut presented = 0;
        let err = collect_scoped_searches("gitea", repos, gitea_search_scope, |_| {
            presented += 1;
            Err(SourceError::AuthRejected("bad token".to_string()))
        })
        .unwrap_err();
        assert!(matches!(err, SourceError::AuthRejected(_)));
        assert_eq!(presented, 1, "rejected credential re-presented");
    }

    #[test]
    fn gitea_scoped_search_forbidden_stops_the_sequence() {
        // A forbidden is a credential refusal like an auth
        // rejection (the registry reads it loud when it escapes
        // the poll): the sequence stops and the credential is
        // never re-presented to the next repo, instead of the
        // failure truncating past and the next repo answering
        // over it.
        let repos = vec![
            Some(("openSUSE".to_string(), "foo".to_string())),
            Some(("openSUSE".to_string(), "bar".to_string())),
        ];
        let mut presented = 0;
        let err = collect_scoped_searches("gitea", repos, gitea_search_scope, |_| {
            presented += 1;
            Err(SourceError::Forbidden("no access".to_string()))
        })
        .unwrap_err();
        assert!(matches!(err, SourceError::Forbidden(_)));
        assert_eq!(presented, 1, "refused credential re-presented");
    }

    #[test]
    fn gitea_scoped_search_rate_limit_stops_the_sequence() {
        // A geectl RateLimited search (the map_search_error arm,
        // not a keyed-source string) stops the scoped searches:
        // the repo that answered stands truncated and the next
        // repo search never presents against the exhausted quota.
        let repos = vec![
            Some(("openSUSE".to_string(), "foo".to_string())),
            Some(("openSUSE".to_string(), "bar".to_string())),
            Some(("openSUSE".to_string(), "baz".to_string())),
        ];
        let mut presented = 0;
        let (summaries, truncated) =
            collect_scoped_searches("gitea", repos, gitea_search_scope, |repo| {
                presented += 1;
                let (_, name) = repo.unwrap();
                if name == "bar" {
                    return Err(map_search_error(geectl::error::GeectlError::new(
                        ErrorKind::RateLimited,
                        "http status: 429",
                    )));
                }
                Ok(vec![summary(
                    PullRequestRef::Gitea {
                        owner: "openSUSE".to_string(),
                        repo: name.clone(),
                        number: 1,
                    },
                    PullRequestStatus::Open,
                    &format!("openSUSE/{name}"),
                )])
            })
            .unwrap();
        assert_eq!(presented, 2, "rate-limited credential re-presented");
        assert_eq!(summaries.len(), 1);
        assert!(truncated);
    }

    #[test]
    fn gitea_poll_scopes_a_named_scope_and_skips_an_obs_only_scope() {
        // No Gitea client behind the source: a search that ran
        // would error, so an Ok empty page proves no search
        // ran, and an Err proves the repo-scoped search did.
        let client = SshPullRequestClient::new(None, None);
        let source = GiteaSource::new(&client, "default");
        let obs_only = PollScope {
            repositories: vec!["devel:foo/foo".to_string()],
            limit: None,
            admit_none: false,
        };
        let page = source.poll(&obs_only).unwrap();
        assert!(page.items.is_empty());
        assert!(page.truncated, "searched nothing, never complete");
        let named = PollScope {
            repositories: vec!["openSUSE/foo".to_string()],
            limit: None,
            admit_none: false,
        };
        assert!(source.poll(&named).is_err());
        let admit_none = PollScope::listed(&[]);
        let page = source.poll(&admit_none).unwrap();
        assert!(page.items.is_empty());
    }

    #[test]
    fn obs_poll_queries_scope_a_named_scope_to_exact_targets() {
        // Broad default: the one global search, no targets.
        let broad = obs_poll_queries(&PollScope::default());
        assert_eq!(broad.len(), 1);
        assert!(broad[0].targets.is_empty());
        assert_eq!(broad[0].backend, Some(PullRequestBackend::Obs));
        // A named scope: exact pairs only, repeats deduped,
        // a bare entry names no target, and a malformed
        // entry names none either — it cannot poison the
        // search for the valid pairs.
        let named = PollScope {
            repositories: vec![
                "openSUSE:Factory/geectl".to_string(),
                "devel:tools/geectl".to_string(),
                "openSUSE:Factory/geectl".to_string(),
                "devel:tools/foo~bar".to_string(),
                "tmux".to_string(),
            ],
            limit: None,
            admit_none: false,
        };
        let named_queries = obs_poll_queries(&named);
        assert_eq!(named_queries.len(), 1);
        assert_eq!(
            named_queries[0].targets,
            vec![
                ("openSUSE:Factory".to_string(), "geectl".to_string()),
                ("devel:tools".to_string(), "geectl".to_string()),
            ]
        );
        // A large named scope batches: no search carries
        // more than the batch bound, and the batches keep
        // every target once, in order.
        let large = PollScope {
            repositories: (0..200)
                .map(|i| format!("openSUSE:Factory/pkg{i}"))
                .collect(),
            limit: None,
            admit_none: false,
        };
        let queries = obs_poll_queries(&large);
        assert!(queries.len() > 1, "queries: {}", queries.len());
        assert!(queries.iter().all(|query| query.targets.len() <= 25));
        let batched: Vec<(String, String)> = queries
            .into_iter()
            .flat_map(|query| query.targets)
            .collect();
        assert_eq!(batched.len(), 200);
        assert_eq!(
            batched[0],
            ("openSUSE:Factory".to_string(), "pkg0".to_string())
        );
        assert_eq!(
            batched[199],
            ("openSUSE:Factory".to_string(), "pkg199".to_string())
        );
        // Admit-nothing and a scope naming no OBS target
        // search nothing — never the global search.
        assert!(obs_poll_queries(&PollScope::listed(&[])).is_empty());
        let bare = PollScope {
            repositories: vec!["tmux".to_string()],
            limit: None,
            admit_none: false,
        };
        assert!(obs_poll_queries(&bare).is_empty());
        // The poll itself: no OBS client behind the source,
        // so an Ok empty page proves no search ran.
        let client = SshPullRequestClient::new(None, None);
        let source = ObsSource::new(&client, "default");
        let page = source.poll(&bare).unwrap();
        assert!(page.items.is_empty());
        assert!(page.truncated, "searched nothing, never complete");
        assert!(source.poll(&named).is_err());
    }

    #[test]
    fn obs_poll_refuses_a_refused_obs_credential() {
        // The OBS source polls through the wrapped unified
        // client: a Basic, Bearer, or blank-Signature OBS arm
        // refuses on the SSH-only policy at wrap time, before
        // any search presents it, echoing no secret.
        for credentials in [
            geectl::auth::Credentials::Basic {
                username: "alice".to_string(),
                password: "probe-secret".into(),
            },
            geectl::auth::Credentials::Bearer {
                token: "probe-secret".into(),
            },
            geectl::auth::Credentials::Signature {
                username: "  ".to_string(),
                key: geectl::auth::SignatureKey::File("id_ed25519".into()),
            },
        ] {
            let http = FakeHttpClient::new();
            let obs = geectl::obs::ObsClient::with_credentials(&http, credentials).unwrap();
            let raw = geectl::pull_request::PullRequestClient::new(Some(&obs), None);
            let err = match SshPullRequestClient::from_raw(raw) {
                Ok(_) => panic!("refused OBS arm wrapped"),
                Err(err) => err,
            };
            assert!(err.to_string().contains("SSH"), "{err}");
            assert!(!err.to_string().contains("probe-secret"), "{err}");
            assert!(http.gets().is_empty(), "presented: {:?}", http.gets());
            assert!(http.authed_gets().is_empty());
            assert!(http.bearer_gets().is_empty());
        }
    }

    #[test]
    fn obs_poll_does_not_re_present_a_rejected_credential() {
        // A rejection noted earlier this cycle: the poll search
        // must refuse without presenting, like every guarded
        // credential-presenting call, not search anyway.
        let http = FakeHttpClient::new();
        let obs = crate::credential_policy::SshObsClient::with_credentials(
            &http,
            geectl::auth::Credentials::Signature {
                username: "alice".to_string(),
                key: geectl::auth::SignatureKey::File("id_ed25519".into()),
            },
        )
        .unwrap();
        let client = SshPullRequestClient::new(Some(&obs), None);
        let source = ObsSource::new(&client, "default");
        crate::error::note_auth_rejection("authentication rejected: probe".to_string());
        let err = source.poll(&PollScope::default()).unwrap_err();
        let _ = crate::error::take_auth_rejection();
        assert!(matches!(err, SourceError::AuthRejected(_)), "{err:?}");
        assert!(http.gets().is_empty(), "presented: {:?}", http.gets());
        assert!(http.authed_gets().is_empty());
    }

    #[test]
    fn obs_scoped_search_failure_keeps_the_batches_that_answered() {
        // A target batch whose search fails does not discard
        // the batches that answered: their summaries stand
        // and the page truncates. Only an arm where no batch
        // answered reads as the failure, and an auth
        // rejection stops the sequence — the credential is
        // never re-presented to the next batch.
        let scope = PollScope {
            repositories: (0..60)
                .map(|i| format!("openSUSE:Factory/pkg{i}"))
                .collect(),
            limit: None,
            admit_none: false,
        };
        let queries = obs_poll_queries(&scope);
        assert_eq!(queries.len(), 3);
        let label = |query: &PullRequestSearch| format!("{} target(s)", query.targets.len());
        let (summaries, truncated) =
            collect_scoped_searches("obs", queries.clone(), label, |query| {
                if query.targets.iter().any(|(_, package)| package == "pkg30") {
                    return Err(SourceError::Down("search failed".to_string()));
                }
                Ok(vec![summary(
                    PullRequestRef::Obs(1),
                    PullRequestStatus::Open,
                    "openSUSE:Factory/geectl",
                )])
            })
            .unwrap();
        // Both answered batches listed the same request: the
        // cross-batch repeat collects once, as overlap.
        assert_eq!(summaries.len(), 1);
        assert!(truncated);

        let err = collect_scoped_searches("obs", queries.clone(), label, |_| {
            Err(SourceError::Down("search failed".to_string()))
        })
        .unwrap_err();
        assert!(matches!(err, SourceError::Down(_)));

        let mut presented = 0;
        let err = collect_scoped_searches("obs", queries, label, |_| {
            presented += 1;
            Err(SourceError::AuthRejected("bad token".to_string()))
        })
        .unwrap_err();
        assert!(matches!(err, SourceError::AuthRejected(_)));
        assert_eq!(presented, 1, "rejected credential re-presented");
    }

    #[test]
    fn obs_scoped_search_cross_batch_repeat_reads_complete() {
        // A multi-action request targeting exact pairs in
        // different batches is returned by each batch search:
        // the repeat across units is expected overlap, not a
        // duplicate row, so the poll reads complete instead of
        // truncating every cycle while the request stays open.
        // A repeat within one batch search still truncates:
        // that list no longer proves complete enumeration.
        let scope = PollScope {
            repositories: (0..60)
                .map(|i| format!("openSUSE:Factory/pkg{i}"))
                .collect(),
            limit: None,
            admit_none: false,
        };
        let queries = obs_poll_queries(&scope);
        assert_eq!(queries.len(), 3);
        let label = |query: &PullRequestSearch| format!("{} target(s)", query.targets.len());
        let multi_action = || {
            let mut summary = summary(
                PullRequestRef::Obs(1),
                PullRequestStatus::Open,
                "openSUSE:Factory/pkg0",
            );
            summary.action_count = 2;
            summary
        };
        let (summaries, truncated) =
            collect_scoped_searches("obs", queries.clone(), label, |_| Ok(vec![multi_action()]))
                .unwrap();
        assert_eq!(summaries.len(), 1);
        assert!(!truncated);
        let page = summaries_to_page(&summaries, ForgeKind::Obs, "default", &scope);
        assert_eq!(page.items.len(), 1);
        assert!(!page.truncated);
        // The second batch listing the same request twice is a
        // within-search duplicate even though the first batch
        // already listed it: the page still truncates.
        let mut call = 0;
        let (summaries, truncated) = collect_scoped_searches("obs", queries, label, |_| {
            call += 1;
            if call == 2 {
                Ok(vec![multi_action(), multi_action()])
            } else {
                Ok(vec![multi_action()])
            }
        })
        .unwrap();
        assert!(!truncated);
        let page = summaries_to_page(&summaries, ForgeKind::Obs, "default", &scope);
        assert_eq!(page.items.len(), 1);
        assert!(page.truncated);
    }

    #[test]
    fn empty_forge_list_polls_nothing() {
        let config = load_config_text("").unwrap();
        let http = FakeHttpClient::new();
        let registry = build_registry(
            &config,
            &[],
            &[],
            &http,
            None,
            &HostTokens::new(),
            &HostTokens::new(),
            None,
            None,
        );
        let report = registry.poll_all(&PollScope::default());
        assert!(report.items.is_empty());
        assert!(report.outcomes.is_empty());
    }

    #[test]
    fn skipped_arm_is_not_configured_not_an_empty_poll() {
        use geectl::pull_request::SkippedSearchItem;
        // The arm geectl skipped for missing credentials reads as
        // skipped, never as a poll with zero items.
        let result = PullRequestSearchResult {
            summaries: vec![],
            searched: vec![],
            skipped: vec![PullRequestBackend::Obs],
            skipped_items: vec![],
        };
        assert!(matches!(
            check_search_result(&result, PullRequestBackend::Obs, "OBS"),
            Err(SourceError::NotConfigured(_))
        ));
        // A NotFound skipped item is a pull request deleted
        // between search and read-back: the item is dropped and
        // the poll stands on the summaries the search did read.
        let result = PullRequestSearchResult {
            summaries: vec![],
            searched: vec![PullRequestBackend::Obs],
            skipped: vec![],
            skipped_items: vec![SkippedSearchItem {
                reference: PullRequestRef::Obs(140328),
                kind: ErrorKind::NotFound,
                error: "gone".to_string(),
            }],
        };
        assert!(check_search_result(&result, PullRequestBackend::Obs, "OBS").is_ok());
        // Any other skipped kind is a read-back the search could
        // not complete, so the arm is skipped this cycle. (geectl
        // 0.3.0 aborts the search on any other read-back failure
        // instead of reporting it, so this arm is defensive.)
        let result = PullRequestSearchResult {
            summaries: vec![],
            searched: vec![PullRequestBackend::Obs],
            skipped: vec![],
            skipped_items: vec![SkippedSearchItem {
                reference: PullRequestRef::Obs(140328),
                kind: ErrorKind::ServerError,
                error: "boom".to_string(),
            }],
        };
        assert!(matches!(
            check_search_result(&result, PullRequestBackend::Obs, "OBS"),
            Err(SourceError::Down(_))
        ));
        // An AuthFailed skipped item is a rejected credential:
        // loud AuthRejected, never a Down skip other sources
        // poll past.
        let result = PullRequestSearchResult {
            summaries: vec![],
            searched: vec![PullRequestBackend::Gitea],
            skipped: vec![],
            skipped_items: vec![SkippedSearchItem {
                reference: PullRequestRef::Obs(140328),
                kind: ErrorKind::AuthFailed,
                error: "unauthorized".to_string(),
            }],
        };
        assert!(matches!(
            check_search_result(&result, PullRequestBackend::Gitea, "Gitea"),
            Err(SourceError::AuthRejected(_))
        ));
        let _ = crate::error::take_auth_rejection();
        // Neither: the poll stands.
        let result = PullRequestSearchResult {
            summaries: vec![],
            searched: vec![PullRequestBackend::Obs],
            skipped: vec![],
            skipped_items: vec![],
        };
        assert!(check_search_result(&result, PullRequestBackend::Obs, "OBS").is_ok());
    }

    #[test]
    fn configured_instance_label_flows_into_the_report() {
        // A configured instance is what the report names: the
        // registry no longer hardcodes "obs" as the label.
        let config = load_config_text("forges:\n  - obs:api.opensuse.org\n").unwrap();
        let http = FakeHttpClient::new();
        let registry = build_registry(
            &config,
            &[],
            &[],
            &http,
            None,
            &HostTokens::new(),
            &HostTokens::new(),
            None,
            None,
        );
        let report = registry.poll_all(&PollScope::default());
        assert_eq!(report.outcomes.len(), 1);
        assert_eq!(report.outcomes[0].instance, "api.opensuse.org");
        assert!(matches!(
            report.outcomes[0].outcome,
            PollOutcome::SkippedNotConfigured { .. }
        ));
    }

    #[test]
    fn same_instance_under_two_labels_registers_one_source() {
        // A bare `obs` and `obs:api.opensuse.org` both resolve to
        // the default instance: the registry polls it once, not
        // once per label.
        let config = load_config_text("forges:\n  - obs\n  - obs:api.opensuse.org\n").unwrap();
        let http = FakeHttpClient::new();
        let client = SshPullRequestClient::new(None, None);
        let registry = build_registry(
            &config,
            &[("obs", &client), ("api.opensuse.org", &client)],
            &[],
            &http,
            None,
            &HostTokens::new(),
            &HostTokens::new(),
            None,
            None,
        );
        assert_eq!(registry.forges(), vec![ForgeKind::Obs]);
        let report = registry.poll_all(&PollScope::default());
        assert_eq!(report.outcomes.len(), 1);
        assert_eq!(report.outcomes[0].instance, "obs");
    }

    #[test]
    fn distinct_instances_register_two_sources() {
        // Two genuinely distinct instances are two sources, even
        // on the same forge.
        let config =
            load_config_text("forges:\n  - obs:api.opensuse.org\n  - obs:staging.opensuse.org\n")
                .unwrap();
        let http = FakeHttpClient::new();
        let first = SshPullRequestClient::new(None, None);
        let second = SshPullRequestClient::new(None, None);
        let registry = build_registry(
            &config,
            &[
                ("api.opensuse.org", &first),
                ("staging.opensuse.org", &second),
            ],
            &[],
            &http,
            None,
            &HostTokens::new(),
            &HostTokens::new(),
            None,
            None,
        );
        assert_eq!(registry.forges(), vec![ForgeKind::Obs, ForgeKind::Obs]);
        let report = registry.poll_all(&PollScope::default());
        assert_eq!(report.outcomes.len(), 2);
        assert_eq!(report.outcomes[0].instance, "api.opensuse.org");
        assert_eq!(report.outcomes[1].instance, "staging.opensuse.org");
    }

    #[test]
    fn github_configured_with_token_and_repos_polls() {
        let config =
            load_config_text("forges:\n  - github\ngithub_repos:\n  - geckonia/freshcrab\n")
                .unwrap();
        let http = FakeHttpClient::new()
            .with("https://api.github.com/user", r#"{"login": "octocat"}"#)
            .with(
                "https://api.github.com/repos/geckonia/freshcrab/pulls?state=open&per_page=100",
                r#"[{"number": 12, "title": "fix the thing", "state": "open", "user": {"login": "alice"}, "assignees": [], "requested_reviewers": [], "requested_teams": []}]"#,
            );
        let registry = build_registry(
            &config,
            &[],
            &[],
            &http,
            None,
            &token_map("github.com", "tok-secret"),
            &HostTokens::new(),
            None,
            None,
        );
        assert_eq!(registry.forges(), vec![ForgeKind::GitHub]);
        let report = registry.poll_all(&PollScope::default());
        assert_eq!(report.items.len(), 1);
        assert_eq!(
            report.items[0].handle,
            "github:github.com:geckonia/freshcrab#12"
        );
        assert_eq!(report.outcomes.len(), 1);
        assert_eq!(report.outcomes[0].instance, "github.com");
        assert!(matches!(
            report.outcomes[0].outcome,
            PollOutcome::Polled {
                count: 1,
                truncated: false
            }
        ));
    }

    #[test]
    fn github_without_token_registers_inert_naming_the_gap() {
        let config =
            load_config_text("forges:\n  - github\ngithub_repos:\n  - geckonia/freshcrab\n")
                .unwrap();
        let http = FakeHttpClient::new();
        let registry = build_registry(
            &config,
            &[],
            &[],
            &http,
            None,
            &HostTokens::new(),
            &HostTokens::new(),
            None,
            None,
        );
        assert_eq!(registry.forges(), vec![ForgeKind::GitHub]);
        let report = registry.poll_all(&PollScope::default());
        assert!(report.items.is_empty());
        assert_eq!(report.outcomes.len(), 1);
        assert_eq!(report.outcomes[0].instance, "github.com");
        assert!(matches!(
            &report.outcomes[0].outcome,
            PollOutcome::SkippedNotConfigured { reason }
                if reason == "no GITHUB_TOKEN configured"
        ));
    }

    #[test]
    fn github_with_blank_token_is_not_configured() {
        // A whitespace-only token is no token: the source filters
        // it, so the registry still registers inert.
        let config =
            load_config_text("forges:\n  - github\ngithub_repos:\n  - geckonia/freshcrab\n")
                .unwrap();
        let http = FakeHttpClient::new();
        let registry = build_registry(
            &config,
            &[],
            &[],
            &http,
            None,
            &token_map("github.com", "   "),
            &HostTokens::new(),
            None,
            None,
        );
        let report = registry.poll_all(&PollScope::default());
        assert!(report.items.is_empty());
        assert!(matches!(
            &report.outcomes[0].outcome,
            PollOutcome::SkippedNotConfigured { reason }
                if reason == "no GITHUB_TOKEN configured"
        ));
    }

    #[test]
    fn github_without_repos_registers_inert() {
        let config = load_config_text("forges:\n  - github\n").unwrap();
        let http = FakeHttpClient::new();
        let registry = build_registry(
            &config,
            &[],
            &[],
            &http,
            None,
            &token_map("github.com", "tok-secret"),
            &HostTokens::new(),
            None,
            None,
        );
        let report = registry.poll_all(&PollScope::default());
        assert!(report.items.is_empty());
        assert!(matches!(
            &report.outcomes[0].outcome,
            PollOutcome::SkippedNotConfigured { reason }
                if reason == "no github_repos configured"
        ));
    }

    #[test]
    fn gitlab_configured_with_token_polls() {
        let config = load_config_text("forges:\n  - gitlab\n").unwrap();
        let http = FakeHttpClient::new()
            .with("https://gitlab.com/api/v4/user", r#"{"username": "octocat"}"#)
            .with(
                "https://gitlab.com/api/v4/merge_requests?state=opened&scope=all&per_page=100",
                r#"[{"iid": 7, "project_id": 42, "title": "fix the thing", "state": "opened", "author": {"username": "alice"}, "assignees": [], "reviewers": [], "references": {"full": "group/project!7"}}]"#,
            );
        let registry = build_registry(
            &config,
            &[],
            &[],
            &http,
            None,
            &HostTokens::new(),
            &token_map("gitlab.com", "tok-secret"),
            None,
            None,
        );
        assert_eq!(registry.forges(), vec![ForgeKind::GitLab]);
        let report = registry.poll_all(&PollScope::default());
        assert_eq!(report.items.len(), 1);
        assert_eq!(report.items[0].handle, "gitlab:gitlab.com:42!7");
        assert_eq!(report.outcomes.len(), 1);
        assert_eq!(report.outcomes[0].instance, "gitlab.com");
        assert!(matches!(
            report.outcomes[0].outcome,
            PollOutcome::Polled {
                count: 1,
                truncated: false
            }
        ));
    }

    #[test]
    fn gitlab_without_token_registers_inert_naming_the_gap() {
        let config = load_config_text("forges:\n  - gitlab\n").unwrap();
        let http = FakeHttpClient::new();
        let registry = build_registry(
            &config,
            &[],
            &[],
            &http,
            None,
            &HostTokens::new(),
            &HostTokens::new(),
            None,
            None,
        );
        assert_eq!(registry.forges(), vec![ForgeKind::GitLab]);
        let report = registry.poll_all(&PollScope::default());
        assert!(report.items.is_empty());
        assert_eq!(report.outcomes.len(), 1);
        assert_eq!(report.outcomes[0].instance, "gitlab.com");
        assert!(matches!(
            &report.outcomes[0].outcome,
            PollOutcome::SkippedNotConfigured { reason }
                if reason == "no GITLAB_TOKEN configured"
        ));
    }

    #[test]
    fn gitlab_instance_label_is_the_host_polled() {
        // The token is keyed to the configured host, not the
        // default: the per-host map serves gitlab.example.com
        // with its own token.
        let config = load_config_text("forges:\n  - gitlab:gitlab.example.com\n").unwrap();
        let http = FakeHttpClient::new()
            .with(
                "https://gitlab.example.com/api/v4/user",
                r#"{"username": "octocat"}"#,
            )
            .with(
                "https://gitlab.example.com/api/v4/merge_requests?state=opened&scope=all&per_page=100",
                "[]",
            );
        let registry = build_registry(
            &config,
            &[],
            &[],
            &http,
            None,
            &HostTokens::new(),
            &token_map("gitlab.example.com", "tok-secret"),
            None,
            None,
        );
        let report = registry.poll_all(&PollScope::default());
        assert_eq!(report.outcomes.len(), 1);
        assert_eq!(report.outcomes[0].instance, "gitlab.example.com");
        assert!(matches!(
            report.outcomes[0].outcome,
            PollOutcome::Polled {
                count: 0,
                truncated: false
            }
        ));
    }

    #[test]
    fn same_github_host_under_two_labels_registers_one_source() {
        // A bare `github` and `github:github.com` resolve to the
        // same host: the registry polls it once, not once per label.
        let config = load_config_text(
            "forges:\n  - github\n  - github:github.com\ngithub_repos:\n  - geckonia/freshcrab\n",
        )
        .unwrap();
        let http = FakeHttpClient::new()
            .with("https://api.github.com/user", r#"{"login": "octocat"}"#)
            .with(
                "https://api.github.com/repos/geckonia/freshcrab/pulls?state=open&per_page=100",
                "[]",
            );
        let registry = build_registry(
            &config,
            &[],
            &[],
            &http,
            None,
            &token_map("github.com", "tok-secret"),
            &HostTokens::new(),
            None,
            None,
        );
        assert_eq!(registry.forges(), vec![ForgeKind::GitHub]);
        let report = registry.poll_all(&PollScope::default());
        assert_eq!(report.outcomes.len(), 1);
        assert_eq!(report.outcomes[0].instance, "github.com");
    }

    #[test]
    fn two_github_hosts_poll_with_their_own_tokens() {
        // Two hosts are two sources, each polling with its own
        // token: the same repo on both hosts, each through its own
        // list, returns both hosts' items, keyed by host. with_bearer
        // pins the binding on the wire: each host's reads require
        // its own token, so a swapped map reads an auth rejection
        // instead of polling.
        let config = load_config_text(
            "forges:\n  - github\n  - github:ghe.example.com\ngithub_repos:\n  - geckonia/freshcrab\ngithub_repos_GHE_EXAMPLE_COM:\n  - geckonia/freshcrab\n",
        )
        .unwrap();
        let http = FakeHttpClient::new()
            .with_bearer(
                "https://api.github.com/user",
                "tok-default",
                r#"{"login": "octocat"}"#,
            )
            .with_bearer(
                "https://api.github.com/repos/geckonia/freshcrab/pulls?state=open&per_page=100",
                "tok-default",
                r#"[{"number": 12, "title": "fix the thing", "state": "open", "user": {"login": "alice"}, "assignees": [], "requested_reviewers": [], "requested_teams": []}]"#,
            )
            .with_bearer(
                "https://ghe.example.com/api/v3/user",
                "tok-ghe",
                r#"{"login": "octocat"}"#,
            )
            .with_bearer(
                "https://ghe.example.com/api/v3/repos/geckonia/freshcrab/pulls?state=open&per_page=100",
                "tok-ghe",
                r#"[{"number": 34, "title": "fix the other thing", "state": "open", "user": {"login": "bob"}, "assignees": [], "requested_reviewers": [], "requested_teams": []}]"#,
            );
        let mut github_tokens = HostTokens::new();
        github_tokens.insert("github.com".to_string(), Some("tok-default".to_string()));
        github_tokens.insert("ghe.example.com".to_string(), Some("tok-ghe".to_string()));
        let registry = build_registry(
            &config,
            &[],
            &[],
            &http,
            None,
            &github_tokens,
            &HostTokens::new(),
            None,
            None,
        );
        assert_eq!(
            registry.forges(),
            vec![ForgeKind::GitHub, ForgeKind::GitHub]
        );
        let report = registry.poll_all(&PollScope::default());
        assert_eq!(report.items.len(), 2);
        assert_eq!(report.outcomes.len(), 2);
        for outcome in &report.outcomes {
            assert!(matches!(
                outcome.outcome,
                PollOutcome::Polled {
                    count: 1,
                    truncated: false
                }
            ));
        }
        assert_eq!(
            report.items[0].handle,
            "github:github.com:geckonia/freshcrab#12"
        );
        assert_eq!(
            report.items[1].handle,
            "github:ghe.example.com:geckonia/freshcrab#34"
        );
    }

    #[test]
    fn two_github_hosts_poll_only_their_own_repos() {
        // Each host polls its own list: the default host reads
        // `github_repos`, the second host reads its suffixed key,
        // and a repo listed for one host never polls on the other.
        let config = load_config_text(
            "forges:\n  - github\n  - github:ghe.example.com\ngithub_repos:\n  - geckonia/freshcrab\ngithub_repos_GHE_EXAMPLE_COM:\n  - geckonia/other\n",
        )
        .unwrap();
        let http = FakeHttpClient::new()
            .with_bearer(
                "https://api.github.com/user",
                "tok-default",
                r#"{"login": "octocat"}"#,
            )
            .with_bearer(
                "https://api.github.com/repos/geckonia/freshcrab/pulls?state=open&per_page=100",
                "tok-default",
                r#"[{"number": 12, "title": "fix the thing", "state": "open", "user": {"login": "alice"}, "assignees": [], "requested_reviewers": [], "requested_teams": []}]"#,
            )
            .with_bearer(
                "https://ghe.example.com/api/v3/user",
                "tok-ghe",
                r#"{"login": "octocat"}"#,
            )
            .with_bearer(
                "https://ghe.example.com/api/v3/repos/geckonia/other/pulls?state=open&per_page=100",
                "tok-ghe",
                r#"[{"number": 34, "title": "fix the other thing", "state": "open", "user": {"login": "bob"}, "assignees": [], "requested_reviewers": [], "requested_teams": []}]"#,
            );
        let mut github_tokens = HostTokens::new();
        github_tokens.insert("github.com".to_string(), Some("tok-default".to_string()));
        github_tokens.insert("ghe.example.com".to_string(), Some("tok-ghe".to_string()));
        let registry = build_registry(
            &config,
            &[],
            &[],
            &http,
            None,
            &github_tokens,
            &HostTokens::new(),
            None,
            None,
        );
        assert_eq!(
            registry.forges(),
            vec![ForgeKind::GitHub, ForgeKind::GitHub]
        );
        let report = registry.poll_all(&PollScope::default());
        assert_eq!(report.items.len(), 2);
        assert_eq!(
            report.items[0].handle,
            "github:github.com:geckonia/freshcrab#12"
        );
        assert_eq!(
            report.items[1].handle,
            "github:ghe.example.com:geckonia/other#34"
        );
    }

    #[test]
    fn second_github_host_without_token_registers_inert_not_down() {
        // A host with no token is unconfigured, never down: its
        // outcome names the gap and the configured host still polls.
        let config = load_config_text(
            "forges:\n  - github\n  - github:ghe.example.com\ngithub_repos:\n  - geckonia/freshcrab\n",
        )
        .unwrap();
        let http = FakeHttpClient::new()
            .with("https://api.github.com/user", r#"{"login": "octocat"}"#)
            .with(
                "https://api.github.com/repos/geckonia/freshcrab/pulls?state=open&per_page=100",
                r#"[{"number": 12, "title": "fix the thing", "state": "open", "user": {"login": "alice"}, "assignees": [], "requested_reviewers": [], "requested_teams": []}]"#,
            );
        let github_tokens = token_map("github.com", "tok-default");
        let registry = build_registry(
            &config,
            &[],
            &[],
            &http,
            None,
            &github_tokens,
            &HostTokens::new(),
            None,
            None,
        );
        assert_eq!(
            registry.forges(),
            vec![ForgeKind::GitHub, ForgeKind::GitHub]
        );
        let report = registry.poll_all(&PollScope::default());
        assert_eq!(report.items.len(), 1);
        assert_eq!(report.outcomes.len(), 2);
        assert_eq!(report.outcomes[0].instance, "github.com");
        assert!(matches!(
            report.outcomes[0].outcome,
            PollOutcome::Polled {
                count: 1,
                truncated: false
            }
        ));
        assert_eq!(report.outcomes[1].instance, "ghe.example.com");
        assert!(matches!(
            &report.outcomes[1].outcome,
            PollOutcome::SkippedNotConfigured { reason }
                if reason == "no GITHUB_TOKEN_GHE_EXAMPLE_COM configured"
        ));
    }

    #[test]
    fn two_gitlab_hosts_poll_with_their_own_tokens() {
        // Two hosts are two sources, each polling with its own
        // token, keyed by host. with_bearer pins the binding on the
        // wire: each host's reads require its own token, so a
        // swapped map reads an auth rejection instead of polling.
        let config =
            load_config_text("forges:\n  - gitlab\n  - gitlab:gitlab.example.com\n").unwrap();
        let http = FakeHttpClient::new()
            .with_bearer(
                "https://gitlab.com/api/v4/user",
                "tok-default",
                r#"{"username": "octocat"}"#,
            )
            .with_bearer(
                "https://gitlab.com/api/v4/merge_requests?state=opened&scope=all&per_page=100",
                "tok-default",
                r#"[{"iid": 7, "project_id": 42, "title": "fix the thing", "state": "opened", "author": {"username": "alice"}, "assignees": [], "reviewers": [], "references": {"full": "group/project!7"}}]"#,
            )
            .with_bearer(
                "https://gitlab.example.com/api/v4/user",
                "tok-gitlab-example",
                r#"{"username": "octocat"}"#,
            )
            .with_bearer(
                "https://gitlab.example.com/api/v4/merge_requests?state=opened&scope=all&per_page=100",
                "tok-gitlab-example",
                r#"[{"iid": 8, "project_id": 43, "title": "fix the other thing", "state": "opened", "author": {"username": "bob"}, "assignees": [], "reviewers": [], "references": {"full": "other/project!8"}}]"#,
            );
        let mut gitlab_tokens = HostTokens::new();
        gitlab_tokens.insert("gitlab.com".to_string(), Some("tok-default".to_string()));
        gitlab_tokens.insert(
            "gitlab.example.com".to_string(),
            Some("tok-gitlab-example".to_string()),
        );
        let registry = build_registry(
            &config,
            &[],
            &[],
            &http,
            None,
            &HostTokens::new(),
            &gitlab_tokens,
            None,
            None,
        );
        assert_eq!(
            registry.forges(),
            vec![ForgeKind::GitLab, ForgeKind::GitLab]
        );
        let report = registry.poll_all(&PollScope::default());
        assert_eq!(report.items.len(), 2);
        assert_eq!(report.outcomes.len(), 2);
        for outcome in &report.outcomes {
            assert!(matches!(
                outcome.outcome,
                PollOutcome::Polled {
                    count: 1,
                    truncated: false
                }
            ));
        }
        assert_eq!(report.items[0].handle, "gitlab:gitlab.com:42!7");
        assert_eq!(report.items[1].handle, "gitlab:gitlab.example.com:43!8");
    }

    #[test]
    fn second_gitlab_host_without_token_registers_inert_not_down() {
        // A host with no token is unconfigured, never down, and the
        // reason names the variable that would serve it.
        let config =
            load_config_text("forges:\n  - gitlab\n  - gitlab:gitlab.example.com\n").unwrap();
        let http = FakeHttpClient::new()
            .with_bearer(
                "https://gitlab.com/api/v4/user",
                "tok-default",
                r#"{"username": "octocat"}"#,
            )
            .with_bearer(
                "https://gitlab.com/api/v4/merge_requests?state=opened&scope=all&per_page=100",
                "tok-default",
                r#"[{"iid": 7, "project_id": 42, "title": "fix the thing", "state": "opened", "author": {"username": "alice"}, "assignees": [], "reviewers": [], "references": {"full": "group/project!7"}}]"#,
            );
        let gitlab_tokens = token_map("gitlab.com", "tok-default");
        let registry = build_registry(
            &config,
            &[],
            &[],
            &http,
            None,
            &HostTokens::new(),
            &gitlab_tokens,
            None,
            None,
        );
        assert_eq!(
            registry.forges(),
            vec![ForgeKind::GitLab, ForgeKind::GitLab]
        );
        let report = registry.poll_all(&PollScope::default());
        assert_eq!(report.items.len(), 1);
        assert_eq!(report.outcomes.len(), 2);
        assert_eq!(report.outcomes[0].instance, "gitlab.com");
        assert!(matches!(
            report.outcomes[0].outcome,
            PollOutcome::Polled {
                count: 1,
                truncated: false
            }
        ));
        assert_eq!(report.outcomes[1].instance, "gitlab.example.com");
        assert!(matches!(
            &report.outcomes[1].outcome,
            PollOutcome::SkippedNotConfigured { reason }
                if reason == "no GITLAB_TOKEN_GITLAB_EXAMPLE_COM configured"
        ));
    }

    #[test]
    fn configured_watch_health_names_each_missing_piece() {
        let config = load_config_text(
            "forges:\n  - github\n  - gitlab\n  - bugwarden\n  - jira\n  - redmine\n",
        )
        .unwrap();
        let none = |_: &str| None;
        let health = configured_watch_health(&config, &none);
        let reasons: Vec<(&str, &str)> = health
            .iter()
            .map(|h| (h.forge.as_str(), h.reason.as_str()))
            .collect();
        assert_eq!(
            reasons,
            vec![
                ("github", "no GITHUB_TOKEN configured"),
                ("gitlab", "no GITLAB_TOKEN configured"),
                ("bugwarden", "no bugzilla_search configured"),
                ("jira", "no jira_search configured"),
                ("redmine", "no redmine_assignees configured"),
            ]
        );
        // Token present but no repos: the repo list is named.
        let token_only = |var: &str| (var == "GITHUB_TOKEN").then(|| "x".to_string());
        let health = configured_watch_health(&config, &token_only);
        assert!(
            health
                .iter()
                .any(|h| h.forge == ForgeKind::GitHub && h.reason == "no github_repos configured"),
            "{health:?}"
        );
    }

    #[test]
    fn geectl_watch_health_names_absent_and_credentialless_legs() {
        let config =
            load_config_text("forges:\n  - obs:missing.example\n  - gitea:src.example\n").unwrap();
        let scan = crate::review_queue::InstanceScan {
            instances: vec![crate::review_queue::Instance {
                alias: "src".to_string(),
                alias_configured: true,
                url: "https://src.example".to_string(),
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
        let health = geectl_watch_health(&config, &scan);
        let reasons: Vec<(&str, &str, &str)> = health
            .iter()
            .map(|h| (h.forge.as_str(), h.instance.as_str(), h.reason.as_str()))
            .collect();
        assert_eq!(
            reasons,
            vec![
                (
                    "obs",
                    "missing.example",
                    "no OBS client for instance missing.example"
                ),
                (
                    "gitea",
                    "src.example",
                    "no Gitea credentials for instance src.example"
                ),
            ]
        );

        // An absent Gitea leg spells the forge name, and an
        // unrelated unscannable entry explains nothing.
        let config = load_config_text("forges:\n  - gitea:missing.example\n").unwrap();
        let mut scan = scan;
        scan.unscannable
            .push(crate::review_queue::UnscannableInstance::new(
                "default",
                "https://api.opensuse.org",
                Some(ForgeKind::Obs),
                "OBS default (https://api.opensuse.org): no credentials",
            ));
        let health = geectl_watch_health(&config, &scan);
        assert_eq!(health.len(), 1);
        assert_eq!(
            health[0].reason,
            "no Gitea client for instance missing.example"
        );
        assert!(!health[0].explained_by_unscannable);

        // The unscannable OBS default explains the host-label
        // leg: one cause, not two degraded reasons.
        let config = load_config_text("forges:\n  - obs:api.opensuse.org\n").unwrap();
        let health = geectl_watch_health(&config, &scan);
        assert_eq!(health.len(), 1);
        assert!(health[0].explained_by_unscannable);

        // A matching instance whose client construction is
        // refused names the refusal, not silence.
        let scan = crate::review_queue::InstanceScan {
            instances: vec![crate::review_queue::Instance {
                alias: "broken".to_string(),
                alias_configured: true,
                url: "not a url".to_string(),
                obs_credentials: None,
                gitea_credentials: Some(geectl::auth::Credentials::Bearer {
                    token: String::from("fix").into(),
                }),
                obs_descriptor: None,
                gitea_descriptor: None,
                obs_error: None,
                devel_gitea_credentials: None,
                gitea_error: None,
            }],
            unscannable: Vec::new(),
        };
        let config = load_config_text("forges:\n  - gitea:broken\n").unwrap();
        let health = geectl_watch_health(&config, &scan);
        assert_eq!(health.len(), 1);
        assert!(
            health[0]
                .reason
                .starts_with("cannot build the Gitea client for instance broken: "),
            "{}",
            health[0].reason
        );
    }

    #[test]
    fn geectl_watch_health_explains_by_instance_identity_not_reason_text() {
        // A configured alias unscannable with an unqualified
        // reason explains the host-label leg for its URL, on
        // either forge: the alias is not the label and the
        // reason carries no forge prefix to parse.
        let config =
            load_config_text("forges:\n  - obs:api.example\n  - gitea:api.example\n").unwrap();
        let scan = crate::review_queue::InstanceScan {
            instances: Vec::new(),
            unscannable: vec![crate::review_queue::UnscannableInstance::new(
                "prod",
                "https://api.example",
                None,
                "no OBS credentials and no Gitea token configured for this instance",
            )],
        };
        let health = geectl_watch_health(&config, &scan);
        assert_eq!(health.len(), 2, "{health:?}");
        assert!(
            health.iter().all(|leg| leg.explained_by_unscannable),
            "{health:?}"
        );

        // The shared `default` alias does not cross forges: an
        // unscannable Gitea default explains neither the OBS
        // host-label leg whose matching instance cannot build
        // nor a bare OBS leg, while the OBS default explains
        // the bare OBS leg and not the bare Gitea leg.
        let config = load_config_text("forges:\n  - obs:api.opensuse.org\n").unwrap();
        let scan = crate::review_queue::InstanceScan {
            instances: vec![crate::review_queue::Instance {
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
            unscannable: vec![crate::review_queue::UnscannableInstance::new(
                "default",
                "https://src.opensuse.org",
                Some(ForgeKind::Gitea),
                "Gitea default (https://src.opensuse.org): no credentials",
            )],
        };
        let health = geectl_watch_health(&config, &scan);
        assert_eq!(health.len(), 1, "{health:?}");
        assert!(!health[0].explained_by_unscannable, "{health:?}");

        let config = load_config_text("forges:\n  - obs\n  - gitea\n").unwrap();
        let scan = crate::review_queue::InstanceScan {
            instances: Vec::new(),
            unscannable: vec![crate::review_queue::UnscannableInstance::new(
                "default",
                "https://api.opensuse.org",
                Some(ForgeKind::Obs),
                "OBS default (https://api.opensuse.org): no credentials",
            )],
        };
        let health = geectl_watch_health(&config, &scan);
        assert_eq!(health.len(), 2, "{health:?}");
        assert!(health[0].explained_by_unscannable, "{health:?}");
        assert!(!health[1].explained_by_unscannable, "{health:?}");
    }

    #[test]
    fn no_forge_legs_names_only_the_empty_forges_list() {
        assert!(no_forge_legs(&Config::default()));
        let config = load_config_text("forges:\n  - obs\n").unwrap();
        assert!(!no_forge_legs(&config));
    }
}
