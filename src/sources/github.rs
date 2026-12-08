//! The GitHub source: open pull requests in the configured repos,
//! polled into the queue.
//!
//! GitHub is not geectl-covered, so this source reads it directly
//! over the shared HTTP client, following the bugwarden pattern
//! (`src/sources/bugwarden.rs`): a plain GET on the REST API, the
//! limit-plus-one probe, a shared page budget, and a client-side
//! scope filter as the authoritative backstop. No client crate, no
//! search API: the search index can lag behind the live state, and
//! the list endpoint is fresh and reads the primary bucket. The
//! poll reads only; it files nothing.
//!
//! The poll reads the acting identity once per cycle (`GET /user`)
//! and one list per scoped repo
//! (`GET /repos/{owner}/{repo}/pulls?state=open`), with the list
//! carrying author, requested reviewers, requested teams, and
//! assignees, so the discovery classifier needs no per-row detail
//! read. A team ask is re-verified through the membership read
//! (`GET /orgs/{org}/teams/{team}/memberships/{username}`), cached
//! per team per cycle.

use crate::http::{HttpClient, HttpError};
use crate::sources::{
    github_handle, map_keyed_error, parse_failure_description, ForgeDescription, ForgeKind,
    ForgeSource, ItemKind, PollPage, PollScope, SourceError, SourceHealth, SourceItem,
    MAX_POLL_PAGES, POLL_LIMIT,
};
use serde::Deserialize;
use std::cell::RefCell;
use std::collections::HashMap;

/// The GitHub REST base for github.com. An Enterprise host reads
/// `https://<host>/api/v3` instead.
const GITHUB_CLOUD_BASE: &str = "https://api.github.com";

/// The most pull requests one list page asks for. GitHub caps
/// `per_page` at 100 and silently serves 100 for a larger value,
/// so asking for more would read a full page as the last one: the
/// page size stays at the cap, and the probe continues onto the
/// next page whenever a page arrives full.
const GITHUB_MAX_PER_PAGE: u32 = 100;

/// The acting user: the `login` from `GET /user`. Required: a
/// response without it is malformed.
#[derive(Debug, Clone, Deserialize)]
struct GitHubUser {
    login: String,
}

/// One team from a pull request's `requested_teams`: the list
/// carries the slug, which is what the membership read takes.
#[derive(Debug, Clone, Deserialize)]
struct GitHubTeam {
    slug: String,
}

/// One pull request from the list answer. Unknown fields are
/// ignored; the answer shape is GitHub's, not freshcrab's. The
/// list carries `requested_reviewers` and `requested_teams` too,
/// so the discovery classifier reads the asks off the row
/// instead of a per-row detail read. The ask fields are required:
/// a row without one of them is malformed, never an item with an
/// empty ask — an unreadable ask reads UNKNOWN, never dropped.
#[derive(Debug, Clone, Deserialize)]
struct GitHubPullRequest {
    number: u64,
    #[serde(default)]
    title: String,
    #[serde(default)]
    state: String,
    user: GitHubUser,
    assignees: Vec<GitHubUser>,
    requested_reviewers: Vec<GitHubUser>,
    requested_teams: Vec<GitHubTeam>,
}

/// A team membership answer: `state` is `active` for a member,
/// `pending` for an invited non-member.
#[derive(Debug, Clone, Deserialize)]
struct GitHubTeamMembership {
    state: String,
}

/// The host for a forges-entry instance label: a bare host, the
/// `github.com` default, or a full base URL
/// (`https://<host>/api/v3`), reduced to the host so the instance
/// key stays one spelling. Mirrors the GitLab spelling.
pub(crate) fn normalize_host(host: &str) -> String {
    let host = host.trim();
    let host = host
        .strip_prefix("https://")
        .or_else(|| host.strip_prefix("http://"))
        .unwrap_or(host);
    let host = host.trim_end_matches('/');
    let host = host.strip_suffix("/api/v3").unwrap_or(host);
    let host = host.trim_end_matches('/');
    match host {
        "" | "github" | "github.com" => "github.com".to_string(),
        other => other.to_string(),
    }
}

/// The GitHub source: polls GitHub for open pull requests into the
/// queue.
pub struct GitHubSource<'a> {
    http: &'a dyn HttpClient,
    host: String,
    repos: Vec<String>,
    token: Option<String>,
    /// The acting login from `GET /user`, read once per cycle and
    /// kept for the discovery legs.
    identity: RefCell<Option<String>>,
    /// Team membership reads, cached per team per cycle: the
    /// classifier re-verifies a team ask per pull request, and the
    /// membership of one team does not change mid-cycle.
    memberships: RefCell<HashMap<(String, String, String), bool>>,
}

impl<'a> GitHubSource<'a> {
    /// A GitHub source polling `repos` (the validated
    /// `github_repos` list, `owner/repo` spellings) on `host`
    /// (`github.com` by default; an Enterprise host via the
    /// forges-entry instance label). `token` is the `GITHUB_TOKEN`
    /// the caller read from the environment; empty or unset reads
    /// NotConfigured.
    pub fn new(
        http: &'a dyn HttpClient,
        host: &str,
        repos: &[String],
        token: Option<String>,
    ) -> Self {
        GitHubSource {
            http,
            host: normalize_host(host),
            repos: repos.to_vec(),
            token: token.filter(|token| !token.trim().is_empty()),
            identity: RefCell::new(None),
            memberships: RefCell::new(HashMap::new()),
        }
    }

    /// The REST base for this host: the cloud base for github.com,
    /// the Enterprise base otherwise.
    fn api_base(&self) -> String {
        if self.host == "github.com" {
            GITHUB_CLOUD_BASE.to_string()
        } else {
            format!("https://{}/api/v3", self.host)
        }
    }

    /// True when the source is configured to poll: a token and at
    /// least one repo. A GitHub entry with no repos polls nothing.
    pub fn is_configured(&self) -> bool {
        self.token.is_some() && !self.repos.is_empty()
    }

    /// The acting login from `GET /user`, once read.
    pub fn identity_login(&self) -> Option<String> {
        self.identity.borrow().clone()
    }

    /// The acting identity: `GET /user` once, cached. A 404 here
    /// reads Down (the token is wrong); it is not a per-repo skip.
    fn fetch_identity(&self, token: &str) -> Result<String, SourceError> {
        if let Some(login) = self.identity.borrow().clone() {
            return Ok(login);
        }
        let url = format!("{}/user", self.api_base());
        let body = self
            .http
            .get_bearer(&url, token)
            .map_err(|error| match error {
                HttpError::NotFound(_) => SourceError::Down("github token rejected".to_string()),
                error => map_keyed_error(
                    error,
                    "github rate limit reached",
                    "github token rejected",
                    "github request failed",
                ),
            })?;
        let user: GitHubUser = serde_json::from_str(&body).map_err(|error| {
            SourceError::WrongResponse(parse_failure_description(&error, "github user response"))
        })?;
        self.identity.borrow_mut().replace(user.login.clone());
        Ok(user.login)
    }

    /// One page of a repo's open pull requests. Page 1 omits the
    /// `page` parameter, so a single-page poll requests exactly the
    /// URL the list builds. `Ok(None)` is a 404: the repo is
    /// skipped with a named warning, not a poll failure.
    fn fetch_pulls(
        &self,
        token: &str,
        owner: &str,
        repo: &str,
        page: u32,
        page_size: u32,
    ) -> Result<Option<Vec<GitHubPullRequest>>, SourceError> {
        let mut url = format!(
            "{}/repos/{owner}/{repo}/pulls?state=open&per_page={page_size}",
            self.api_base()
        );
        if page > 1 {
            url.push_str(&format!("&page={page}"));
        }
        let body = match self.http.get_bearer(&url, token) {
            Ok(body) => body,
            Err(HttpError::NotFound(_)) => return Ok(None),
            Err(error) => {
                return Err(map_keyed_error(
                    error,
                    "github rate limit reached",
                    "github token rejected",
                    "github request failed",
                ))
            }
        };
        let pulls: Vec<GitHubPullRequest> = serde_json::from_str(&body).map_err(|error| {
            SourceError::WrongResponse(parse_failure_description(&error, "github pulls response"))
        })?;
        Ok(Some(pulls))
    }

    /// Whether `username` is an active member of the `org` team
    /// `team` (the team slug): the re-verification read for a team
    /// review ask, cached per team per cycle. A 404 is not a
    /// member, never a failure; a pending invitation is not a
    /// membership.
    pub fn is_team_member(
        &self,
        org: &str,
        team: &str,
        username: &str,
    ) -> Result<bool, SourceError> {
        let Some(token) = self.token.as_deref() else {
            return Err(SourceError::NotConfigured(
                "no GITHUB_TOKEN configured".to_string(),
            ));
        };
        let key = (org.to_string(), team.to_string(), username.to_string());
        if let Some(member) = self.memberships.borrow().get(&key) {
            return Ok(*member);
        }
        let url = format!(
            "{}/orgs/{org}/teams/{team}/memberships/{username}",
            self.api_base()
        );
        let member = match self.http.get_bearer(&url, token) {
            Ok(body) => {
                let membership: GitHubTeamMembership =
                    serde_json::from_str(&body).map_err(|error| {
                        SourceError::WrongResponse(parse_failure_description(
                            &error,
                            "github team membership response",
                        ))
                    })?;
                membership.state == "active"
            }
            Err(HttpError::NotFound(_)) => false,
            Err(error) => {
                return Err(map_keyed_error(
                    error,
                    "github rate limit reached",
                    "github token rejected",
                    "github request failed",
                ))
            }
        };
        self.memberships.borrow_mut().insert(key, member);
        Ok(member)
    }
}

impl ForgeSource for GitHubSource<'_> {
    fn kind(&self) -> ForgeKind {
        ForgeKind::GitHub
    }

    fn describe(&self) -> ForgeDescription {
        ForgeDescription {
            kind: ForgeKind::GitHub,
            instance: self.host.clone(),
            label: format!("github ({})", self.host),
        }
    }

    fn health(&self) -> SourceHealth {
        if self.token.is_none() {
            SourceHealth::NotConfigured {
                reason: "no GITHUB_TOKEN configured".to_string(),
            }
        } else if self.repos.is_empty() {
            SourceHealth::NotConfigured {
                reason: "no github_repos configured".to_string(),
            }
        } else {
            SourceHealth::Up
        }
    }

    fn poll(&self, scope: &PollScope) -> Result<PollPage, SourceError> {
        let Some(token) = self.token.as_deref() else {
            return Err(SourceError::NotConfigured(
                "no GITHUB_TOKEN configured".to_string(),
            ));
        };
        if self.repos.is_empty() {
            return Err(SourceError::NotConfigured(
                "no github_repos configured".to_string(),
            ));
        }
        // The identity read opens the cycle: a rejected token
        // fails the poll here, before any repo is read.
        let _identity = self.fetch_identity(token)?;
        // The poll asks for one more than the limit per page and
        // reports truncated when more in-scope items arrive than
        // the limit takes, so a count of exactly the limit is a
        // complete list, never a silent truncation. Pages are
        // fetched per repo until the limit's worth of in-scope
        // items is found or the repos are exhausted: the scope
        // filter runs client-side before the truncation, so
        // in-scope items past the first window are found instead
        // of hidden by it. The sweep is capped at MAX_POLL_PAGES
        // pages shared across the repos: a narrow scope over many
        // repos must not turn one poll into an unbounded sweep,
        // and hitting the cap reports truncated (more may exist).
        // A repo the poll could not read reports truncated too:
        // a 404 skips the repo, and a malformed entry is never
        // read, so the list omits that repo's items and is a
        // prefix, never a complete list.
        let limit = scope
            .limit
            .map(|limit| u32::try_from(limit).unwrap_or(u32::MAX))
            .unwrap_or(POLL_LIMIT);
        let page_size = limit.saturating_add(1).min(GITHUB_MAX_PER_PAGE);
        let mut items: Vec<SourceItem> = Vec::new();
        let mut truncated = false;
        let mut pages: u32 = 0;
        'repos: for repo in &self.repos {
            let Some((owner, name)) = repo.split_once('/') else {
                eprintln!(
                    "github: skipping malformed github_repos entry {repo:?}: expected owner/repo"
                );
                truncated = true;
                continue;
            };
            if owner.is_empty() || name.is_empty() {
                eprintln!(
                    "github: skipping malformed github_repos entry {repo:?}: expected owner/repo"
                );
                truncated = true;
                continue;
            }
            let target = format!("{owner}/{name}");
            let mut page: u32 = 1;
            loop {
                if pages >= MAX_POLL_PAGES {
                    truncated = true;
                    break 'repos;
                }
                let pulls = match self.fetch_pulls(token, owner, name, page, page_size)? {
                    Some(pulls) => pulls,
                    None => {
                        eprintln!("github: skipping repo {target}: not found");
                        truncated = true;
                        break;
                    }
                };
                pages += 1;
                let exhausted = pulls.len() < page_size as usize;
                for pull in pulls {
                    if !scope.admits(&target) {
                        continue;
                    }
                    items.push(SourceItem {
                        handle: github_handle(&self.host, owner, name, pull.number),
                        forge: ForgeKind::GitHub,
                        instance: self.host.clone(),
                        title: pull.title,
                        author: pull.user.login,
                        kind: ItemKind::Submission,
                        status: if pull.state.is_empty() {
                            "open".to_string()
                        } else {
                            pull.state
                        },
                        target: target.clone(),
                        assignees: pull
                            .assignees
                            .into_iter()
                            .map(|assignee| assignee.login)
                            .collect(),
                        asked_reviewers: pull
                            .requested_reviewers
                            .into_iter()
                            .map(|reviewer| reviewer.login)
                            .collect(),
                        asked_teams: pull
                            .requested_teams
                            .into_iter()
                            .map(|team| team.slug)
                            .collect(),
                    });
                }
                if items.len() > limit as usize {
                    truncated = true;
                    break 'repos;
                }
                if exhausted {
                    break;
                }
                page = page.saturating_add(1);
            }
        }
        items.truncate(limit as usize);
        Ok(PollPage { items, truncated })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::http::FakeHttpClient;

    const TOKEN: &str = "tok-secret";

    fn user_json() -> &'static str {
        r#"{"login": "octocat"}"#
    }

    fn user_url() -> String {
        "https://api.github.com/user".to_string()
    }

    fn pulls_url(owner: &str, repo: &str, page_size: u32) -> String {
        format!("https://api.github.com/repos/{owner}/{repo}/pulls?state=open&per_page={page_size}")
    }

    fn pulls_url_page(owner: &str, repo: &str, page_size: u32, page: u32) -> String {
        format!("{}&page={page}", pulls_url(owner, repo, page_size))
    }

    fn repos() -> Vec<String> {
        vec![
            "geckonia/freshcrab".to_string(),
            "geckonia/geectl".to_string(),
        ]
    }

    fn pulls_json() -> &'static str {
        r#"[
            {"number": 12, "title": "fix the thing", "state": "open", "user": {"login": "alice"}, "assignees": [{"login": "octocat"}, {"login": "bob"}], "requested_reviewers": [{"login": "carol"}], "requested_teams": [{"slug": "reviewers"}]},
            {"number": 13, "title": "another", "state": "open", "user": {"login": "dave"}, "assignees": [], "requested_reviewers": [], "requested_teams": []}
        ]"#
    }

    fn new_source<'a>(http: &'a FakeHttpClient, repos: &[String]) -> GitHubSource<'a> {
        GitHubSource::new(http, "github.com", repos, Some(TOKEN.to_string()))
    }

    fn many_pulls_json(count: u64) -> String {
        let pulls: Vec<String> = (1..=count)
            .map(|number| {
                format!(
                    r#"{{"number": {number}, "title": "pr {number}", "state": "open", "user": {{"login": "author{number}"}}, "assignees": [], "requested_reviewers": [], "requested_teams": []}}"#
                )
            })
            .collect();
        format!("[{}]", pulls.join(","))
    }

    #[test]
    fn poll_maps_pull_requests_to_items() {
        let http = FakeHttpClient::new()
            .with(&user_url(), user_json())
            .with(
                &pulls_url("geckonia", "freshcrab", GITHUB_MAX_PER_PAGE),
                pulls_json(),
            )
            .with(
                &pulls_url("geckonia", "geectl", GITHUB_MAX_PER_PAGE),
                pulls_json(),
            );
        let source = new_source(&http, &repos());
        let page = source.poll(&PollScope::default()).unwrap();
        assert!(!page.truncated);
        assert_eq!(page.items.len(), 4);
        let item = &page.items[0];
        assert_eq!(item.handle, "github:github.com:geckonia/freshcrab#12");
        assert_eq!(item.forge, ForgeKind::GitHub);
        assert_eq!(item.instance, "github.com");
        assert_eq!(item.kind, ItemKind::Submission);
        assert_eq!(item.title, "fix the thing");
        assert_eq!(item.author, "alice");
        assert_eq!(item.status, "open");
        assert_eq!(item.target, "geckonia/freshcrab");
        assert_eq!(item.assignees, vec!["octocat", "bob"]);
        assert_eq!(item.asked_reviewers, vec!["carol"]);
        assert_eq!(item.asked_teams, vec!["reviewers"]);
        assert!(page.items[1].assignees.is_empty());
        assert!(page.items[1].asked_reviewers.is_empty());
        assert!(page.items[1].asked_teams.is_empty());
        assert_eq!(page.items[2].handle, "github:github.com:geckonia/geectl#12");
        // The identity read ran, and the reads went over the bearer
        // path: no plain GET was made.
        assert_eq!(source.identity_login().as_deref(), Some("octocat"));
        assert!(http.gets().is_empty());
        assert!(http.bearer_gets().contains(&user_url()));
    }

    #[test]
    fn poll_reports_truncated_when_a_repo_entry_is_malformed() {
        // A malformed entry is never read, so the list omits its
        // items and reports truncated the same way a 404 does.
        let http = FakeHttpClient::new().with(&user_url(), user_json()).with(
            &pulls_url("geckonia", "freshcrab", GITHUB_MAX_PER_PAGE),
            pulls_json(),
        );
        let source = new_source(
            &http,
            &["geckonia/freshcrab".to_string(), "not-a-repo".to_string()],
        );
        let page = source.poll(&PollScope::default()).unwrap();
        assert!(page.truncated);
        assert_eq!(page.items.len(), 2);
    }

    #[test]
    fn normalize_host_trims_and_strips_scheme_and_slash() {
        assert_eq!(normalize_host(""), "github.com");
        assert_eq!(normalize_host("github"), "github.com");
        assert_eq!(normalize_host("github.com"), "github.com");
        assert_eq!(normalize_host("github.com/"), "github.com");
        assert_eq!(normalize_host("github.com/api/v3"), "github.com");
        assert_eq!(normalize_host("github.com//api/v3"), "github.com");
        assert_eq!(normalize_host("github.com//api/v3//"), "github.com");
        assert_eq!(normalize_host("https://github.com"), "github.com");
        assert_eq!(normalize_host("https://github.com/"), "github.com");
        assert_eq!(normalize_host("http://github.com"), "github.com");
        assert_eq!(normalize_host("ghe.example.com/"), "ghe.example.com");
        assert_eq!(
            normalize_host("https://ghe.example.com/api/v3"),
            "ghe.example.com"
        );
        assert_eq!(
            normalize_host("https://ghe.example.com/api/v3/"),
            "ghe.example.com"
        );
        assert_eq!(
            normalize_host("https://ghe.example.com//api/v3"),
            "ghe.example.com"
        );
        assert_eq!(normalize_host("  ghe.example.com  "), "ghe.example.com");
        // A host that is not the default never silently resolves
        // to it: it stays verbatim and fails loudly downstream.
        assert_eq!(normalize_host("not-a-host"), "not-a-host");
    }

    #[test]
    fn respelled_host_builds_the_same_base_url() {
        // `github:github.com/` is the same host as `github`, and
        // builds the cloud base, never a doubled-slash URL.
        let http = FakeHttpClient::new();
        let source = GitHubSource::new(&http, "github.com/", &repos(), Some(TOKEN.to_string()));
        assert_eq!(source.api_base(), "https://api.github.com");
        assert_eq!(source.describe().instance, "github.com");
        let enterprise = GitHubSource::new(
            &http,
            "https://ghe.example.com/api/v3/",
            &repos(),
            Some(TOKEN.to_string()),
        );
        assert_eq!(enterprise.api_base(), "https://ghe.example.com/api/v3");
        // A doubled slash before the API suffix reduces to the same
        // host and the same base, never a doubled-slash URL.
        let doubled = GitHubSource::new(
            &http,
            "https://ghe.example.com//api/v3",
            &repos(),
            Some(TOKEN.to_string()),
        );
        assert_eq!(doubled.api_base(), "https://ghe.example.com/api/v3");
        assert_eq!(doubled.describe().instance, "ghe.example.com");
        let cloud = GitHubSource::new(
            &http,
            "github.com//api/v3",
            &repos(),
            Some(TOKEN.to_string()),
        );
        assert_eq!(cloud.api_base(), "https://api.github.com");
        assert_eq!(cloud.describe().instance, "github.com");
    }
    #[test]
    fn identity_read_once_per_cycle() {
        // The identity is cached on the source: a second poll on
        // the same source re-reads the repos, not the identity.
        let http = FakeHttpClient::new().with(&user_url(), user_json()).with(
            &pulls_url("geckonia", "freshcrab", GITHUB_MAX_PER_PAGE),
            pulls_json(),
        );
        let source = new_source(&http, &repos()[..1]);
        source.poll(&PollScope::default()).unwrap();
        source.poll(&PollScope::default()).unwrap();
        assert_eq!(
            http.bearer_gets()
                .iter()
                .filter(|url| url.as_str() == user_url())
                .count(),
            1
        );
    }

    #[test]
    fn no_token_is_not_configured() {
        let http = FakeHttpClient::new();
        let no_token = GitHubSource::new(&http, "github.com", &repos(), None);
        assert!(!no_token.is_configured());
        assert!(matches!(
            no_token.health(),
            SourceHealth::NotConfigured { .. }
        ));
        assert!(matches!(
            no_token.poll(&PollScope::default()),
            Err(SourceError::NotConfigured(_))
        ));
        let empty_token = GitHubSource::new(&http, "github.com", &repos(), Some("   ".to_string()));
        assert!(!empty_token.is_configured());
        assert!(matches!(
            empty_token.poll(&PollScope::default()),
            Err(SourceError::NotConfigured(_))
        ));
    }

    #[test]
    fn no_repos_is_not_configured() {
        // A GitHub entry with no repos polls nothing.
        let http = FakeHttpClient::new().with(&user_url(), user_json());
        let source = new_source(&http, &[]);
        assert!(!source.is_configured());
        assert!(matches!(
            source.health(),
            SourceHealth::NotConfigured { .. }
        ));
        assert!(matches!(
            source.poll(&PollScope::default()),
            Err(SourceError::NotConfigured(_))
        ));
        // The identity was never read: an unconfigured source
        // makes no request at all.
        assert!(http.bearer_gets().is_empty());
    }

    #[test]
    fn repo_404_skipped_with_named_warning() {
        // One bad repo must not blind the others: the 404 repo is
        // skipped and the poll still returns the other repo's
        // items. The skipped repo makes the list incomplete, so
        // the poll reports truncated and the sweep never treats
        // it as a complete list.
        let http = FakeHttpClient::new()
            .with(&user_url(), user_json())
            .with_status(
                &pulls_url("geckonia", "freshcrab", GITHUB_MAX_PER_PAGE),
                404,
                "not found",
            )
            .with(
                &pulls_url("geckonia", "geectl", GITHUB_MAX_PER_PAGE),
                pulls_json(),
            );
        let source = new_source(&http, &repos());
        let page = source.poll(&PollScope::default()).unwrap();
        assert!(page.truncated);
        assert_eq!(page.items.len(), 2);
        assert_eq!(page.items[0].handle, "github:github.com:geckonia/geectl#12");
        assert!(page
            .items
            .iter()
            .all(|item| item.target == "geckonia/geectl"));
    }

    #[test]
    fn auth_rejection_with_fixed_string() {
        // A rejected token fails the poll with a fixed string: the
        // error carries neither the token nor the request URL.
        let http = FakeHttpClient::new().with_status(&user_url(), 401, "unauthorized");
        let source = new_source(&http, &repos());
        let err = source.poll(&PollScope::default()).unwrap_err();
        assert!(matches!(err, SourceError::Down(_)));
        let text = err.to_string();
        assert_eq!(text, "source down: github token rejected");
        assert!(!text.contains(TOKEN));
        assert!(!text.contains("api.github.com"));
        // The same rejection on a repo list reads the same way.
        let http = FakeHttpClient::new()
            .with(&user_url(), user_json())
            .with_status(
                &pulls_url("geckonia", "freshcrab", GITHUB_MAX_PER_PAGE),
                403,
                "forbidden",
            );
        let source = new_source(&http, &repos());
        let err = source.poll(&PollScope::default()).unwrap_err();
        assert_eq!(err.to_string(), "source down: github token rejected");
        assert!(!err.to_string().contains(TOKEN));
    }

    #[test]
    fn identity_404_reads_down() {
        // A 404 on the identity read is a wrong token, not a
        // per-repo skip: the whole poll fails.
        let http = FakeHttpClient::new().with_status(&user_url(), 404, "not found");
        let source = new_source(&http, &repos());
        let err = source.poll(&PollScope::default()).unwrap_err();
        assert_eq!(err.to_string(), "source down: github token rejected");
    }

    #[test]
    fn rate_limit_reads_down_with_fixed_string() {
        let http = FakeHttpClient::new()
            .with(&user_url(), user_json())
            .with_status(
                &pulls_url("geckonia", "freshcrab", GITHUB_MAX_PER_PAGE),
                429,
                "too many requests",
            );
        let source = new_source(&http, &repos());
        let err = source.poll(&PollScope::default()).unwrap_err();
        assert!(matches!(err, SourceError::Down(_)));
        let text = err.to_string();
        assert_eq!(text, "source down: github rate limit reached");
        assert!(!text.contains(TOKEN));
        assert!(!text.contains("api.github.com"));
    }

    #[test]
    fn malformed_response_is_wrong_response() {
        // The list answer is an array: a body opening with `[`
        // then failing is a syntax error, not a mistyped value.
        let http = FakeHttpClient::new().with(&user_url(), user_json()).with(
            &pulls_url("geckonia", "freshcrab", GITHUB_MAX_PER_PAGE),
            "[not json",
        );
        let source = new_source(&http, &repos());
        let err = source.poll(&PollScope::default()).unwrap_err();
        assert!(matches!(err, SourceError::WrongResponse(_)));
        // The error carries only a fixed description of the parse
        // failure, never the body.
        assert!(err.to_string().contains("invalid JSON syntax"));
        assert!(!err.to_string().contains("[not json"));
    }

    #[test]
    fn malformed_response_data_error_carries_no_forge_text() {
        // A serde data error quotes the offending value, so the
        // error carries only a fixed description of the failure:
        // neither the mistyped value nor any other field lands in
        // the diagnostic.
        let body = r#"[{"number": "not-a-number", "title": "t", "state": "open", "user": {"login": "alice"}, "assignees": [], "requested_reviewers": [], "requested_teams": []}]"#;
        let http = FakeHttpClient::new().with(&user_url(), user_json()).with(
            &pulls_url("geckonia", "freshcrab", GITHUB_MAX_PER_PAGE),
            body,
        );
        let source = new_source(&http, &repos());
        let err = source.poll(&PollScope::default()).unwrap_err();
        assert!(matches!(err, SourceError::WrongResponse(_)));
        assert!(!err.to_string().contains("not-a-number"));
        assert!(err.to_string().contains("unexpected value"));
    }

    #[test]
    fn malformed_identity_is_wrong_response() {
        let http = FakeHttpClient::new().with(&user_url(), "{not json");
        let source = new_source(&http, &repos());
        let err = source.poll(&PollScope::default()).unwrap_err();
        assert!(matches!(err, SourceError::WrongResponse(_)));
        assert!(err.to_string().contains("invalid JSON syntax"));
    }

    #[test]
    fn missing_pull_request_field_is_wrong_response() {
        // A list row without its number or one of its ask fields
        // is malformed, never an item with a default: the fields
        // are required, so a shape change fails loudly instead of
        // polling a wrong handle or dropping the row silently.
        // Each body omits exactly one required field.
        for body in [
            r#"[{"title": "t", "state": "open", "user": {"login": "alice"}, "assignees": [], "requested_reviewers": [], "requested_teams": []}]"#,
            r#"[{"number": 12, "title": "t", "state": "open", "user": {"login": "alice"}, "requested_reviewers": [], "requested_teams": []}]"#,
            r#"[{"number": 12, "title": "t", "state": "open", "user": {"login": "alice"}, "assignees": [], "requested_teams": []}]"#,
            r#"[{"number": 12, "title": "t", "state": "open", "user": {"login": "alice"}, "assignees": [], "requested_reviewers": []}]"#,
        ] {
            let http = FakeHttpClient::new().with(&user_url(), user_json()).with(
                &pulls_url("geckonia", "freshcrab", GITHUB_MAX_PER_PAGE),
                body,
            );
            let source = new_source(&http, &repos());
            let err = source.poll(&PollScope::default()).unwrap_err();
            assert!(matches!(err, SourceError::WrongResponse(_)));
            assert!(err.to_string().contains("unexpected value"));
        }
    }

    #[test]
    fn poll_reports_truncation_at_the_limit() {
        // One more pull request than the limit: truncated, and only
        // the limit's worth of items come back.
        let scope = PollScope {
            repositories: Vec::new(),
            limit: Some(1),
        };
        let http = FakeHttpClient::new()
            .with(&user_url(), user_json())
            .with(&pulls_url("geckonia", "freshcrab", 2), pulls_json());
        let source = new_source(&http, &repos()[..1]);
        let page = source.poll(&scope).unwrap();
        assert!(page.truncated);
        assert_eq!(page.items.len(), 1);
        // Exactly the limit: complete, never truncated.
        let http = FakeHttpClient::new().with(&user_url(), user_json()).with(
            &pulls_url("geckonia", "freshcrab", 2),
            r#"[{"number": 12, "title": "only", "state": "open", "user": {"login": "alice"}, "assignees": [], "requested_reviewers": [], "requested_teams": []}]"#,
        );
        let source = new_source(&http, &repos()[..1]);
        let page = source.poll(&scope).unwrap();
        assert!(!page.truncated);
        assert_eq!(page.items.len(), 1);
    }

    #[test]
    fn poll_continues_past_a_full_page() {
        // The page size stays at GitHub's 100 cap, so a full page
        // is not the last one: the poll fetches the next page, and
        // only an empty page proves the repo exhausted.
        let http = FakeHttpClient::new()
            .with(&user_url(), user_json())
            .with(
                &pulls_url("geckonia", "freshcrab", GITHUB_MAX_PER_PAGE),
                &many_pulls_json(GITHUB_MAX_PER_PAGE as u64),
            )
            .with(
                &pulls_url_page("geckonia", "freshcrab", GITHUB_MAX_PER_PAGE, 2),
                &many_pulls_json(1),
            );
        let source = new_source(&http, &repos()[..1]);
        let page = source.poll(&PollScope::default()).unwrap();
        assert!(page.truncated);
        assert_eq!(page.items.len(), POLL_LIMIT as usize);
        // A full first page and an empty second page is complete:
        // exactly the limit's worth, no more.
        let http = FakeHttpClient::new()
            .with(&user_url(), user_json())
            .with(
                &pulls_url("geckonia", "freshcrab", GITHUB_MAX_PER_PAGE),
                &many_pulls_json(GITHUB_MAX_PER_PAGE as u64),
            )
            .with(
                &pulls_url_page("geckonia", "freshcrab", GITHUB_MAX_PER_PAGE, 2),
                "[]",
            );
        let source = new_source(&http, &repos()[..1]);
        let page = source.poll(&PollScope::default()).unwrap();
        assert!(!page.truncated);
        assert_eq!(page.items.len(), POLL_LIMIT as usize);
    }

    #[test]
    fn poll_caps_the_page_sweep() {
        // A narrow scope over many repos stops after
        // MAX_POLL_PAGES pages and reports truncated instead of
        // sweeping every repo in one poll.
        let mut http = FakeHttpClient::new().with(&user_url(), user_json());
        let mut many_repos = Vec::new();
        for index in 0..MAX_POLL_PAGES + 1 {
            let repo = format!("repo{index}");
            many_repos.push(format!("geckonia/{repo}"));
            http = http.with(
                &pulls_url("geckonia", &repo, GITHUB_MAX_PER_PAGE),
                r#"[{"number": 1, "title": "one", "state": "open", "user": {"login": "alice"}, "assignees": [], "requested_reviewers": [], "requested_teams": []}]"#,
            );
        }
        let source = new_source(&http, &many_repos);
        let page = source.poll(&PollScope::default()).unwrap();
        assert!(page.truncated);
        assert_eq!(page.items.len(), MAX_POLL_PAGES as usize);
    }

    #[test]
    fn poll_applies_the_scope_as_backstop() {
        // The scope filter runs client-side: only the admitted
        // repo's pull requests enter the queue.
        let http = FakeHttpClient::new()
            .with(&user_url(), user_json())
            .with(
                &pulls_url("geckonia", "freshcrab", GITHUB_MAX_PER_PAGE),
                pulls_json(),
            )
            .with(
                &pulls_url("geckonia", "geectl", GITHUB_MAX_PER_PAGE),
                pulls_json(),
            );
        let source = new_source(&http, &repos());
        let scope = PollScope {
            repositories: vec!["geckonia/geectl".to_string()],
            limit: None,
        };
        let page = source.poll(&scope).unwrap();
        assert!(!page.truncated);
        assert_eq!(page.items.len(), 2);
        assert_eq!(page.items[0].handle, "github:github.com:geckonia/geectl#12");
    }

    #[test]
    fn enterprise_host_uses_the_enterprise_base() {
        let http = FakeHttpClient::new()
            .with("https://ghe.example.com/api/v3/user", user_json())
            .with(
                "https://ghe.example.com/api/v3/repos/geckonia/freshcrab/pulls?state=open&per_page=100",
                pulls_json(),
            );
        let source = GitHubSource::new(
            &http,
            "ghe.example.com",
            &repos()[..1],
            Some(TOKEN.to_string()),
        );
        let page = source.poll(&PollScope::default()).unwrap();
        assert_eq!(page.items.len(), 2);
        assert_eq!(
            page.items[0].handle,
            "github:ghe.example.com:geckonia/freshcrab#12"
        );
        assert_eq!(source.describe().instance, "ghe.example.com");
        assert_eq!(source.describe().label, "github (ghe.example.com)");
    }

    #[test]
    fn team_membership_active_and_cached() {
        let url = "https://api.github.com/orgs/geckonia/teams/reviewers/memberships/octocat";
        let http = FakeHttpClient::new().with(url, r#"{"state": "active", "role": "member"}"#);
        let source = new_source(&http, &repos());
        assert!(source
            .is_team_member("geckonia", "reviewers", "octocat")
            .unwrap());
        // The second read is served from the cache: no second
        // request was made.
        assert!(source
            .is_team_member("geckonia", "reviewers", "octocat")
            .unwrap());
        assert_eq!(
            http.bearer_gets()
                .iter()
                .filter(|got| got.as_str() == url)
                .count(),
            1
        );
    }

    #[test]
    fn team_membership_not_found_and_pending() {
        // A 404 is not a member, never a failure; a pending
        // invitation is not a membership either.
        let missing = "https://api.github.com/orgs/geckonia/teams/reviewers/memberships/ghost";
        let pending = "https://api.github.com/orgs/geckonia/teams/reviewers/memberships/waiting";
        let http = FakeHttpClient::new()
            .with_status(missing, 404, "not found")
            .with(pending, r#"{"state": "pending"}"#);
        let source = new_source(&http, &repos());
        assert!(!source
            .is_team_member("geckonia", "reviewers", "ghost")
            .unwrap());
        assert!(!source
            .is_team_member("geckonia", "reviewers", "waiting")
            .unwrap());
    }

    #[test]
    fn team_membership_rejection_is_down() {
        let url = "https://api.github.com/orgs/geckonia/teams/reviewers/memberships/octocat";
        let http = FakeHttpClient::new().with_status(url, 401, "unauthorized");
        let source = new_source(&http, &repos());
        let err = source
            .is_team_member("geckonia", "reviewers", "octocat")
            .unwrap_err();
        assert_eq!(err.to_string(), "source down: github token rejected");
        assert!(!err.to_string().contains(TOKEN));
    }
}
