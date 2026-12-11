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

use crate::config::Config;
use crate::http::HttpClient;
use crate::sources::bugwarden::BugwardenSource;
use crate::sources::github::GitHubSource;
use crate::sources::gitlab::GitLabSource;
use crate::sources::jira::JiraSource;
use crate::sources::{
    gitea_handle, obs_handle, ForgeDescription, ForgeKind, ForgeSource, HostTokens, InertSource,
    ItemKind, PollPage, PollScope, SourceError, SourceHealth, SourceItem,
};
use geectl::error::{ErrorKind, GeectlError};
use geectl::pull_request::{
    PullRequestBackend, PullRequestClient, PullRequestRef, PullRequestSearch,
    PullRequestSearchResult, PullRequestStatus, PullRequestSummary,
};
use std::collections::HashSet;

/// Map a geectl search error to a source error: a malformed forge
/// response is a wrong response; a transient failure — auth,
/// network, timeout, config, or a transient HTTP 5xx — is the
/// forge down for this cycle, skipped until it returns. Neither
/// carries the geectl error's text: it quotes what the forge sent,
/// so a proxy-echoed body would land in the outcome — and in the
/// daemon's stderr report — verbatim. Both carry only a fixed
/// string naming the failure kind.
fn map_search_error(e: GeectlError) -> SourceError {
    if e.kind() == ErrorKind::ServerError && !is_transient_server_error(&e) {
        SourceError::WrongResponse(format!(
            "geectl search failed with a malformed forge response ({:?})",
            e.kind()
        ))
    } else {
        SourceError::Down(format!(
            "geectl search failed ({:?}): the forge is down for this cycle",
            e.kind()
        ))
    }
}

/// True when a geectl `ServerError` is a transient HTTP failure (429
/// or 5xx). geectl 0.3.0 exposes no HTTP status on its errors, so
/// the signal is the context its HTTP layer writes for one:
/// `"<url> returned <code>"`, with the server's own diagnosis
/// appended as `": <summary>"` when the error body carried one.
/// The status is the code in that one position: the FIRST
/// shape-valid `returned` anchors the match — an http(s) URL token
/// right before it, exactly three digits right after it, and a
/// valid tail (the end of the string, the `": "` summary
/// separator, or a closing wrapper char when the phrase itself is
/// quoted). The geectl occurrence always precedes any server text
/// (geectl 0.3.0 builds the `returned` context exactly once, in
/// `http.rs::status_action`, and the summary follows it), so a
/// later `returned` lives in the summary and is server text, and
/// a prose `returned` before the URL is not the status position.
/// A `ServerError` without that shape is a malformed wire answer
/// (an unparsable document, a body over the cap), not a failure
/// to retry — and if geectl ever changes the shape, the error
/// lands as a wrong response, loudly and per-forge, instead of
/// silently reclassifying.
fn is_transient_server_error(e: &GeectlError) -> bool {
    let context = e.context.trim_end();
    // Scan `returned` occurrences left to right and take the FIRST
    // shape-valid one: an http(s) URL token right before it,
    // exactly three digits right after it, and a valid tail. The
    // geectl occurrence always precedes any server text (geectl
    // 0.3.0 builds the `returned` context exactly once, in
    // `http.rs::status_action`, and the summary follows it), so a
    // later `returned` lives in the summary: a 5xx mentioned there
    // does not make a 404 answer transient, and a prose `returned`
    // before the URL does not demote a 5xx to a wrong response.
    let mut rest = context;
    while let Some(idx) = rest.find(" returned ") {
        let before = &rest[..idx];
        let after = &rest[idx + " returned ".len()..];
        // The status position is the URL token immediately before
        // this `returned`: a prefix before it is geectl context
        // words, and the token may be wrapped in punctuation
        // (quotes, backticks, parens) or start a new line — strip
        // the wrapping and the token itself is the bare http(s) URL.
        if let Some(url_token) = before.split_whitespace().last() {
            let url = url_token.trim_matches(|c| {
                matches!(c, '"' | '\'' | '`' | '(' | ')' | '[' | ']' | '<' | '>')
            });
            if url.starts_with("http://") || url.starts_with("https://") {
                let mut chars = after.chars();
                let code = match (chars.next(), chars.next(), chars.next()) {
                    (Some('4'), Some('2'), Some('9')) => Some(true),
                    (Some('5'), Some(a), Some(b)) if a.is_ascii_digit() && b.is_ascii_digit() => {
                        Some(true)
                    }
                    (Some(a), Some(b), Some(c))
                        if a.is_ascii_digit() && b.is_ascii_digit() && c.is_ascii_digit() =>
                    {
                        Some(false)
                    }
                    _ => None,
                };
                if let Some(transient) = code {
                    // Exactly three digits, then the end of the
                    // string, the summary separator, or a closing
                    // wrapper char (the `<url> returned <code>`
                    // phrase itself may be quoted): a fourth digit
                    // is a longer number, not an HTTP status, and
                    // any other tail is not geectl's shape.
                    let tail = chars.as_str();
                    let tail = tail
                        .strip_prefix(|c| matches!(c, '"' | '\'' | '`' | ')' | ']' | '>'))
                        .unwrap_or(tail);
                    if tail.is_empty() || tail.starts_with(':') {
                        return transient;
                    }
                }
            }
        }
        rest = after;
    }
    false
}

/// Check a geectl search answer for the arm the search ran on: an
/// arm geectl skipped for missing credentials is NotConfigured
/// (the registry reports it as skipped, never as an empty poll),
/// and an item skipped on a failed read-back skips the arm for
/// this cycle instead of reading as a partial list — unless the
/// read-back failed as NotFound, which is a pull request deleted
/// between search and read-back: that item is dropped and the poll
/// stands. (geectl 0.3.0 reports only NotFound read-backs as
/// skipped items; any other read-back failure aborts the search,
/// and the OBS arm never produces them.)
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

/// Map one pull-request summary to a queue item.
fn summary_to_item(
    summary: &PullRequestSummary,
    forge: ForgeKind,
    instance: &str,
) -> Result<SourceItem, SourceError> {
    let handle = match &summary.reference {
        PullRequestRef::Obs(id) => obs_handle(instance, *id),
        PullRequestRef::Gitea {
            owner,
            repo,
            number,
        } => gitea_handle(instance, owner, repo, *number),
    };
    Ok(SourceItem {
        handle,
        forge,
        instance: instance.to_string(),
        title: summary.title.clone(),
        author: summary.author.clone(),
        kind: ItemKind::Submission,
        status: summary.status.as_str().to_string(),
        target: summary.target.repository.clone(),
        assignees: Vec::new(),
        asked_reviewers: Vec::new(),
        asked_teams: Vec::new(),
    })
}

/// The OBS source: open submit requests via geectl's library.
pub struct ObsSource<'a> {
    client: &'a PullRequestClient<'a>,
    instance: String,
}

impl<'a> ObsSource<'a> {
    /// An OBS source polling through `client`. `instance` is the
    /// instance label the daemon core owns (config alias or base
    /// URL); the queue handle keys on it.
    pub fn new(client: &'a PullRequestClient<'a>, instance: &str) -> Self {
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
        let query = PullRequestSearch {
            backend: Some(PullRequestBackend::Obs),
            states: vec![PullRequestStatus::Open],
            ..Default::default()
        };
        let result = self.client.search(&query).map_err(map_search_error)?;
        check_search_result(&result, PullRequestBackend::Obs, "OBS")?;
        // The geectl search itself is unscoped (no per-project
        // filter on the OBS arm): the scope filter applies to the
        // polled items. It runs on the summary's target before the
        // map: an out-of-scope summary is never cloned into an
        // item first.
        let items: Vec<SourceItem> = result
            .summaries
            .iter()
            .filter(|summary| scope.admits(&summary.target.repository))
            .map(|summary| summary_to_item(summary, ForgeKind::Obs, &self.instance))
            .collect::<Result<Vec<SourceItem>, SourceError>>()?;
        let truncated = scope.limit.is_some_and(|limit| items.len() > limit);
        let items = match scope.limit {
            Some(limit) => items.into_iter().take(limit).collect(),
            None => items,
        };
        Ok(PollPage { items, truncated })
    }
}

/// The Gitea source: open pull requests via geectl's library.
pub struct GiteaSource<'a> {
    client: &'a PullRequestClient<'a>,
    instance: String,
}

impl<'a> GiteaSource<'a> {
    /// A Gitea source polling through `client`. `instance` is the
    /// instance label the daemon core owns; the queue handle keys
    /// on it.
    pub fn new(client: &'a PullRequestClient<'a>, instance: &str) -> Self {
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
        let query = PullRequestSearch {
            backend: Some(PullRequestBackend::Gitea),
            states: vec![PullRequestStatus::Open],
            ..Default::default()
        };
        let result = self.client.search(&query).map_err(map_search_error)?;
        check_search_result(&result, PullRequestBackend::Gitea, "Gitea")?;
        // The geectl search itself is unscoped for a list of repos
        // (its repo filter takes one repo): the scope filter applies
        // to the polled items. It runs on the summary's target
        // before the map: an out-of-scope summary is never cloned
        // into an item first.
        let items: Vec<SourceItem> = result
            .summaries
            .iter()
            .filter(|summary| scope.admits(&summary.target.repository))
            .map(|summary| summary_to_item(summary, ForgeKind::Gitea, &self.instance))
            .collect::<Result<Vec<SourceItem>, SourceError>>()?;
        let truncated = scope.limit.is_some_and(|limit| items.len() > limit);
        let items = match scope.limit {
            Some(limit) => items.into_iter().take(limit).collect(),
            None => items,
        };
        Ok(PollPage { items, truncated })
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
/// without a gate read. One set, one shape (gap 10, leaf 1): the
/// poll produces it, `cycle()` carries it, the pipeline and
/// dispatcher consume it. A forge that polled — or was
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
    /// keyed by (#264): the poll records config labels (the URL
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
    /// first (#264): an unstamped entry's OBS work runs on the
    /// filing instance, so matching any down entry for the forge
    /// would skip work a healthy instance could do.
    pub fn matching(&self, forge: ForgeKind, instance: &str) -> Option<(ForgeKind, String)> {
        self.entries
            .iter()
            .find(|(f, i)| *f == forge && i == instance)
            .map(|(forge, instance)| (*forge, instance.clone()))
    }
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

    /// Poll every registered source in `scope`. A down,
    /// unconfigured, or malformed-response forge is recorded as a
    /// skip and polling continues on the others; a malformed
    /// response never fails the cycle — its outcome names the
    /// forge, and the items the healthy forges already returned
    /// stand. The core must pass the scope on every cycle: the
    /// registry never polls unscoped on its own.
    pub fn poll_all(&self, scope: &PollScope) -> PollReport {
        self.poll_all_scoped(|_| scope.clone())
    }

    /// Poll every registered source, with the scope the core
    /// passes per forge: `scope_for` names the scope each forge
    /// polls in. The core decides scope, the sources only apply
    /// it — a forge whose vocabulary the watch list cannot name
    /// (Bugzilla's `product/component` against the OBS
    /// `project/package` list) polls in the broad scope instead
    /// of a scope that would drop every row.
    pub fn poll_all_scoped(&self, scope_for: impl Fn(ForgeKind) -> PollScope) -> PollReport {
        let mut items = Vec::new();
        let mut outcomes = Vec::new();
        for source in &self.sources {
            let description = source.describe();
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
                Err(SourceError::Down(reason)) => outcomes.push(ForgePoll {
                    forge: description.kind,
                    instance: description.instance,
                    outcome: PollOutcome::SkippedDown { reason },
                }),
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
            }
        }
        PollReport { items, outcomes }
    }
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
pub fn build_registry<'a>(
    config: &Config,
    obs: &[(&str, &'a PullRequestClient<'a>)],
    gitea: &[(&str, &'a PullRequestClient<'a>)],
    http: &'a dyn HttpClient,
    bugzilla_api_key: Option<String>,
    github_tokens: &HostTokens,
    gitlab_tokens: &HostTokens,
) -> SourceRegistry<'a> {
    let mut sources: Vec<Box<dyn ForgeSource + 'a>> = Vec::new();
    // The clients already resolved: (forge kind, client identity).
    // Two entries naming one instance under different labels
    // resolve to the same client, so the second registration would
    // poll that instance twice.
    let mut seen: HashSet<(ForgeKind, *const PullRequestClient<'a>)> = HashSet::new();
    // The hosts the direct sources already resolved: two entries
    // naming one host under different labels poll it once, the
    // same as the client dedupe above.
    let mut seen_hosts: HashSet<(ForgeKind, String)> = HashSet::new();
    for entry in &config.forges {
        let Ok(kind) = entry.forge.parse::<ForgeKind>() else {
            // The config parser rejects unknown forge names at load,
            // so this is unreachable for a loaded config; skip
            // defensively rather than panicking the poll cycle.
            continue;
        };
        match kind {
            ForgeKind::Obs => match client_for(obs, &entry.instance) {
                Some(client) => {
                    if !seen.insert((ForgeKind::Obs, client as *const PullRequestClient<'a>)) {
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
                    if !seen.insert((ForgeKind::Gitea, client as *const PullRequestClient<'a>)) {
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
                let host = crate::sources::github::normalize_host(&entry.instance);
                register_direct_source(
                    &mut sources,
                    &mut seen_hosts,
                    Box::new(GitHubSource::new(
                        http,
                        &entry.instance,
                        config.github_repos_for_host(&host),
                        github_tokens.get(&host).cloned().flatten(),
                    )),
                )
            }
            ForgeKind::GitLab => register_direct_source(
                &mut sources,
                &mut seen_hosts,
                Box::new(GitLabSource::new(
                    http,
                    &entry.instance,
                    gitlab_tokens
                        .get(&crate::sources::gitlab::normalize_host(&entry.instance))
                        .cloned()
                        .flatten(),
                )),
            ),
            ForgeKind::Jira => {
                sources.push(Box::new(JiraSource::with_instance(http, &entry.instance)))
            }
        }
    }
    SourceRegistry { sources }
}

/// The client for `instance` in a per-instance client list, or
/// None when the core built no client for that label.
fn client_for<'a>(
    clients: &[(&str, &'a PullRequestClient<'a>)],
    instance: &str,
) -> Option<&'a PullRequestClient<'a>> {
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

    /// One host's token as a per-host map, for the single-host fixtures.
    fn token_map(host: &str, token: &str) -> HostTokens {
        HostTokens::from([(host.to_string(), Some(token.to_string()))])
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
        // dispatcher resolves it to the filing instance first
        // (#264); the set itself never wildcards.
        assert_eq!(down.matching(ForgeKind::Obs, ""), None);
        assert_eq!(down.matching(ForgeKind::Gitea, ""), None);
        assert_eq!(down.matching(ForgeKind::GitHub, ""), None);
    }

    #[test]
    fn down_set_normalize_maps_poll_labels_to_aliases() {
        // Poll labels are config labels; entries are keyed by
        // alias (#264): a down instance labeled by its host or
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
        // One host can serve two forges under different aliases
        // (#389, #398): the same poll label must resolve to each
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
        );
        let report = registry.poll_all(&PollScope::default());
        assert!(report.items.is_empty());
        assert!(report.outcomes.is_empty());
    }

    #[test]
    fn transient_5xx_is_down_malformed_is_wrong_response() {
        // A transient HTTP 5xx skips the forge for this cycle; a
        // malformed wire answer is a wrong response.
        let transient = GeectlError::new(
            ErrorKind::ServerError,
            "https://api.opensuse.org/request returned 500",
        );
        assert!(matches!(map_search_error(transient), SourceError::Down(_)));
        let rate_limited = GeectlError::new(
            ErrorKind::ServerError,
            "https://api.opensuse.org/request returned 429",
        );
        assert!(matches!(
            map_search_error(rate_limited),
            SourceError::Down(_)
        ));
        // The server's diagnosis follows the code after ": " and
        // is server text: a 5xx mentioned there does not make a
        // non-transient answer transient.
        let with_summary = GeectlError::new(
            ErrorKind::ServerError,
            "https://api.opensuse.org/request returned 500: upstream timeout",
        );
        assert!(matches!(
            map_search_error(with_summary),
            SourceError::Down(_)
        ));
        let summary_mentions_5xx = GeectlError::new(
            ErrorKind::ServerError,
            "https://api.opensuse.org/request returned 404: the gateway returned 500",
        );
        assert!(matches!(
            map_search_error(summary_mentions_5xx),
            SourceError::WrongResponse(_)
        ));
        // Plusky's counterexample: the summary quotes a 5xx URL,
        // but the answer's own status is 404 — the FIRST
        // shape-valid `returned` decides, so this is a wrong
        // response, not a transient failure.
        let summary_quotes_5xx_url = GeectlError::new(
            ErrorKind::ServerError,
            "https://api.opensuse.org/request returned 404: see https://evil.example/x returned 500",
        );
        assert!(matches!(
            map_search_error(summary_quotes_5xx_url),
            SourceError::WrongResponse(_)
        ));
        // Wire data quoted in the context is not the status
        // position: the text before `returned` is prose here, not
        // the bare URL.
        let quoted_5xx = GeectlError::new(
            ErrorKind::ServerError,
            "unexpected Gitea issue-search response: repository \"x returned 500 y\" is not owner/repo",
        );
        assert!(matches!(
            map_search_error(quoted_5xx),
            SourceError::WrongResponse(_)
        ));
        // A prefixed geectl context still carries the transient
        // status: the FIRST shape-valid `returned` anchors the
        // match, so context words before it do not demote a 5xx
        // to a wrong response — even when the prefix itself
        // contains `returned`.
        let prefixed = GeectlError::new(
            ErrorKind::ServerError,
            "search failed: https://api.opensuse.org/request returned 500",
        );
        assert!(matches!(map_search_error(prefixed), SourceError::Down(_)));
        let prefix_returns = GeectlError::new(
            ErrorKind::ServerError,
            "search failed: the request returned an error: https://api.opensuse.org/request returned 500",
        );
        assert!(matches!(
            map_search_error(prefix_returns),
            SourceError::Down(_)
        ));
        // A URL token wrapped in punctuation is still the status
        // position: the wrapping is stripped before the check.
        let backticked_url = GeectlError::new(
            ErrorKind::ServerError,
            "search failed: `https://api.opensuse.org/request` returned 503",
        );
        assert!(matches!(
            map_search_error(backticked_url),
            SourceError::Down(_)
        ));
        let paren_url = GeectlError::new(
            ErrorKind::ServerError,
            "search failed: (https://api.opensuse.org/request) returned 500",
        );
        assert!(matches!(map_search_error(paren_url), SourceError::Down(_)));
        let quoted_url = GeectlError::new(
            ErrorKind::ServerError,
            "unexpected response: \"https://example.com/x returned 500\"",
        );
        assert!(matches!(map_search_error(quoted_url), SourceError::Down(_)));
        // ... and so is a URL starting a new line.
        let newline_url = GeectlError::new(
            ErrorKind::ServerError,
            "search failed:\nhttps://api.opensuse.org/request returned 500",
        );
        assert!(matches!(
            map_search_error(newline_url),
            SourceError::Down(_)
        ));
        // A longer number is not a three-digit HTTP status.
        let four_digits = GeectlError::new(
            ErrorKind::ServerError,
            "https://api.opensuse.org/request returned 5000",
        );
        assert!(matches!(
            map_search_error(four_digits),
            SourceError::WrongResponse(_)
        ));
        let malformed = GeectlError::new(
            ErrorKind::ServerError,
            "unexpected OBS XML document: unclosed tag",
        );
        assert!(matches!(
            map_search_error(malformed),
            SourceError::WrongResponse(_)
        ));
        let timeout = GeectlError::new(ErrorKind::Timeout, "timed out");
        assert!(matches!(map_search_error(timeout), SourceError::Down(_)));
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
        let client = PullRequestClient::new(None, None);
        let registry = build_registry(
            &config,
            &[("obs", &client), ("api.opensuse.org", &client)],
            &[],
            &http,
            None,
            &HostTokens::new(),
            &HostTokens::new(),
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
        let first = PullRequestClient::new(None, None);
        let second = PullRequestClient::new(None, None);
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
}
