//! Direct upstream confirmation.
//!
//! A candidate version is confirmed against the upstream source itself,
//! not just an aggregator. The check is: does the upstream project have
//! a release (or tag) for exactly this version?
//!
//! [`GithubReleasesChecker`] implements the check for projects hosted on
//! GitHub: it lists the repository releases via the GitHub API and looks
//! for a tag whose version (leading `v`/`V` stripped) equals the candidate
//! (by RPM comparison). The repository (owner/repo) is supplied per
//! package by the caller; the package name plays no part in it.
//!
//! [`GitlabTagsChecker`] is the GitLab counterpart: it lists the
//! repository tags via the GitLab API and dates them by their commit
//! date. The host and the project path are supplied per package by the
//! caller.
//!
//! Both list reads paginate: a full page probes the next one, up to a
//! page cap. A list still full at the cap is truncated — absence is
//! unproven, so the check errors instead of reporting "no release".
//! A GitHub draft or prerelease never confirms: only a stable release
//! names a consumable version.
//!
//! A checker is built per package check, and its pages are kept for
//! that check: confirmation and the publication-date veto scan the
//! same list, so the second scan reuses the pages the first read.
//! The request bound for one check is the page cap in total, not
//! the cap per scan.
//!
//! A credential answer settles at sweep scope:
//! [`CredentialSettle`] is shared by every checker one sweep
//! builds, keyed per forge/host/token, so a dead (401) or
//! throttled (429) token is presented once per sweep — never
//! once per package. A 403 is a permission denial for one
//! repository, so it settles only that repository: an
//! unrelated accessible repository sharing the host and
//! token still confirms. A checker built without a shared
//! handle settles its own check only.

use crate::http::{HttpClient, HttpError};
use crate::validate::{is_gitlab_host, is_gitlab_project, is_owner_repo};
use crate::version::{compare_versions, parse_rfc3339_to_epoch, strip_version_prefix};
use serde::Deserialize;
use std::cmp::Ordering;

/// A direct upstream check. Returns true when the upstream project has a
/// release for exactly `version`.
pub trait UpstreamChecker {
    fn confirm(&self, package: &str, version: &str) -> Result<bool, HttpError>;

    /// True when the upstream release for `candidate` is newer (by
    /// release date) than the release for `current`. None when either
    /// version has no dated release upstream — the caller keeps the
    /// string verdict then. The default is None (no dates known);
    /// checkers that list dated releases override it.
    fn newer_by_date(
        &self,
        _package: &str,
        _candidate: &str,
        _current: &str,
    ) -> Result<Option<bool>, HttpError> {
        Ok(None)
    }

    /// Tag-aware `newer_by_date`: the same date comparison, but
    /// both versions are looked up on the tag stream `filter`
    /// names, so a tag-tracked package (say `rust-v2.0` for
    /// version `2.0`) gets its dates. The default is the untagged
    /// comparison, for checkers that list no tags.
    fn newer_by_date_tagged(
        &self,
        package: &str,
        candidate: &str,
        current: &str,
        _filter: &TagFilter,
    ) -> Result<Option<bool>, HttpError> {
        self.newer_by_date(package, candidate, current)
    }

    /// True when the upstream project has a release for exactly
    /// `version` on the tag stream `filter` names. The default
    /// cannot verify a tag stream, so it never confirms: a checker
    /// that lists tags overrides this. The watcher calls this —
    /// never `confirm` — when a package tracks a tag stream, so
    /// the collector shortcuts cannot confirm a sibling stream's
    /// version (see `confirmed_candidate`).
    fn confirm_tagged(
        &self,
        _package: &str,
        _version: &str,
        _filter: &TagFilter,
    ) -> Result<bool, HttpError> {
        Ok(false)
    }
}

/// A tag-stream selector from a package track: which upstream tags
/// count for the package. `Prefix` is the `tag_prefix:` field;
/// `Regex` is the `tag_regex:` field, compiled at config load
/// (see `crate::config::Track`).
#[derive(Debug, Clone)]
pub enum TagFilter {
    /// Tags must start with this prefix.
    Prefix(String),
    /// Tags must match this regex.
    Regex(regex::Regex),
}

impl TagFilter {
    /// True when `tag` is on this stream and names `version`: the
    /// tag with the stream marker stripped (the matched prefix, or
    /// the text up to the end of the regex match), an optional
    /// leading `v`/`V` stripped from both sides, compared with
    /// RPM comparison. A regex
    /// that consumes the version matches nothing, so anchor it to
    /// the stream prefix (e.g. `^rust-v`), never to the version
    /// itself. The match must start at the tag: an unanchored
    /// pattern behaves as if anchored, so it can never match
    /// mid-tag.
    pub fn version_on_stream(&self, tag: &str, version: &str) -> bool {
        let rest = match self {
            TagFilter::Prefix(prefix) => match tag.strip_prefix(prefix.as_str()) {
                Some(rest) => rest,
                None => return false,
            },
            TagFilter::Regex(re) => match re.find(tag) {
                // The match must start at the tag: an unanchored
                // pattern behaves as if anchored, so `rust-v`
                // never matches `my-rust-v2.0` mid-tag.
                Some(m) if m.start() == 0 => &tag[m.end()..],
                _ => return false,
            },
        };
        compare_versions(strip_version_prefix(rest), strip_version_prefix(version))
            == Ordering::Equal
    }
}

/// Sweep-scoped credential settle: the first credential
/// answer for a forge/host/token is recorded and read back
/// by every later checker in the sweep, so a dead token or
/// an exhausted quota is presented once per sweep, not once
/// per package. A 403 records against its repository only
/// (the last key part): a permission denial says nothing
/// about unrelated repositories on the same host and token,
/// while a 401/429 records with no repository and settles
/// the credential itself. Host and repository key parts
/// are lowercased: forge paths are case-insensitive, so
/// `Owner/Foo` and `owner/foo` are one denial. The watcher
/// builds one handle
/// per sweep (a rotated token or a reset quota lands next
/// sweep); a checker built without one gets a private
/// handle settling its own check only.
/// No `Debug`: keys carry token values.
type SettledAnswers =
    std::collections::HashMap<(&'static str, String, Option<String>, Option<String>), HttpError>;

/// One settle key: host and repository lowercased (forge
/// paths are case-insensitive), token verbatim.
fn settle_key(
    forge: &'static str,
    host: &str,
    token: Option<&str>,
    repository: Option<&str>,
) -> (&'static str, String, Option<String>, Option<String>) {
    (
        forge,
        host.to_ascii_lowercase(),
        token.map(str::to_string),
        repository.map(str::to_ascii_lowercase),
    )
}

#[derive(Clone, Default)]
pub struct CredentialSettle {
    settled: std::sync::Arc<std::sync::Mutex<SettledAnswers>>,
}

impl CredentialSettle {
    pub fn new() -> Self {
        CredentialSettle::default()
    }

    /// The settled credential answer for this
    /// forge/host/token/repository: a credential-wide
    /// answer (401/429) first, then this repository's own
    /// permission denial (403).
    fn get(
        &self,
        forge: &'static str,
        host: &str,
        token: Option<&str>,
        repository: &str,
    ) -> Option<HttpError> {
        let settled = self
            .settled
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        settled
            .get(&settle_key(forge, host, token, None))
            .or_else(|| settled.get(&settle_key(forge, host, token, Some(repository))))
            .cloned()
    }

    /// Record a credential answer; the first one wins. A
    /// 403 is recorded against `repository` only; a
    /// 401/429 against the credential itself.
    fn record(
        &self,
        forge: &'static str,
        host: &str,
        token: Option<&str>,
        repository: &str,
        error: &HttpError,
    ) {
        let scope = if error.is_forbidden() {
            Some(repository)
        } else if error.is_auth_rejected() || error.is_rate_limited() {
            None
        } else {
            return;
        };
        self.settled
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .entry(settle_key(forge, host, token, scope))
            .or_insert_with(|| error.clone());
    }
}

/// Entries asked for per list page: both forges cap `per_page` at
/// 100 and silently serve 100 for a larger value, so asking for more
/// would read a full page as the last one.
const UPSTREAM_PAGE_SIZE: usize = 100;

/// The most list pages one upstream check reads, across the
/// confirmation and date scans together: pages are reused within
/// the check, so this caps the check's forge requests. A list
/// still full at the cap is truncated: the check errors, never
/// reports the version absent on a prefix of the list.
const MAX_UPSTREAM_PAGES: u32 = 10;

/// The page-`page` form of a list URL that already carries
/// `?per_page=100`: page 1 is the bare URL, later pages append
/// `&page=N` — the shape the forge sources page with.
fn page_url(base: &str, page: u32) -> String {
    if page <= 1 {
        base.to_string()
    } else {
        format!("{base}&page={page}")
    }
}

/// The truncation error for a list still full at the page cap.
fn truncated_error(kind: &str) -> HttpError {
    HttpError::Other(format!(
        "upstream {kind} list truncated at {} entries; absence is unproven",
        MAX_UPSTREAM_PAGES as usize * UPSTREAM_PAGE_SIZE
    ))
}

/// True when `tag` names `version`: a leading `v`/`V` stripped
/// from both — a candidate read as `v2.0` names the same
/// release as `2.0`, whichever side carries the prefix —
/// compared with RPM comparison.
fn tag_matches(tag: &str, version: &str) -> bool {
    compare_versions(strip_version_prefix(tag), strip_version_prefix(version)) == Ordering::Equal
}

/// An upstream check that confirms nothing.
pub struct NoUpstreamChecker;

impl UpstreamChecker for NoUpstreamChecker {
    fn confirm(&self, _package: &str, _version: &str) -> Result<bool, HttpError> {
        Ok(false)
    }
}

#[derive(Debug, Deserialize)]
struct GithubRelease {
    // Required, like `draft`/`prerelease`: a release entry
    // without them is malformed, never a stable release by
    // default.
    tag_name: String,
    /// When the release was published (RFC 3339). Absent on old
    /// releases and on draft releases.
    #[serde(default)]
    published_at: Option<String>,
    /// A draft release names no consumable version.
    draft: bool,
    /// A prerelease names no stable version.
    prerelease: bool,
}

impl GithubRelease {
    /// True for a stable release: neither draft nor prerelease.
    fn is_stable(&self) -> bool {
        !self.draft && !self.prerelease
    }
}

/// Parse a GitHub releases list body. A body that fails to parse is
/// an error, never an empty list.
fn parse_github_releases(body: &str) -> Result<Vec<GithubRelease>, HttpError> {
    serde_json::from_str(body)
        .map_err(|e| HttpError::Other(format!("invalid GitHub releases response: {e}")))
}

/// The release whose tag matches `version` (leading `v`/`V` stripped,
/// compared with RPM comparison), if any.
fn matching_release<'a>(releases: &'a [GithubRelease], version: &str) -> Option<&'a GithubRelease> {
    releases
        .iter()
        .find(|release| release.is_stable() && tag_matches(&release.tag_name, version))
}

/// Parse a GitHub releases list and check whether any tag matches
/// `version` (leading `v`/`V` stripped, compared with RPM comparison).
/// A body that fails to parse is an error, never a non-match: a
/// 200-with-garbage must fail the confirm, not read as "no release".
pub fn github_has_release(body: &str, version: &str) -> Result<bool, HttpError> {
    let releases = parse_github_releases(body)?;
    Ok(matching_release(&releases, version).is_some())
}

/// The release whose tag is on `filter`'s stream and names
/// `version`, if any.
fn matching_tagged_release<'a>(
    releases: &'a [GithubRelease],
    version: &str,
    filter: &TagFilter,
) -> Option<&'a GithubRelease> {
    releases
        .iter()
        .find(|release| release.is_stable() && filter.version_on_stream(&release.tag_name, version))
}

/// Parse a GitHub releases list and check whether any tag on
/// `filter`'s stream names `version`. A body that fails to parse
/// is an error, never a non-match: a 200-with-garbage must fail
/// the confirm, not read as "no release".
pub fn github_has_tagged_release(
    body: &str,
    version: &str,
    filter: &TagFilter,
) -> Result<bool, HttpError> {
    let releases = parse_github_releases(body)?;
    Ok(matching_tagged_release(&releases, version, filter).is_some())
}

/// The release date (`published_at`) of the release whose tag matches
/// `version`, or None when there is no such release or it carries no
/// date. A body that fails to parse is an error, never a missing
/// date: a 200-with-garbage must fail the date check, not degrade
/// both dates to None and fall back to the string verdict.
pub fn github_release_date(body: &str, version: &str) -> Result<Option<String>, HttpError> {
    let releases = parse_github_releases(body)?;
    Ok(matching_release(&releases, version).and_then(|release| release.published_at.clone()))
}

/// The release date (`published_at`) of the release whose tag is
/// on `filter`'s stream and names `version`, or None when there
/// is no such release or it carries no date. The tagged twin of
/// `github_release_date`: the untagged lookup strips only a
/// leading `v`, so it never finds a prefixed tag like `rust-v2.0`.
pub fn github_release_date_tagged(
    body: &str,
    version: &str,
    filter: &TagFilter,
) -> Result<Option<String>, HttpError> {
    let releases = parse_github_releases(body)?;
    Ok(matching_tagged_release(&releases, version, filter)
        .and_then(|release| release.published_at.clone()))
}

/// Compare two release dates: Some(true) when the candidate is
/// strictly newer, None when either date is missing or
/// unparsable -- an unparsable date is no date, so no verdict.
fn newer_by_dates(candidate: Option<String>, current: Option<String>) -> Option<bool> {
    match (candidate, current) {
        (Some(candidate), Some(current)) => match (
            parse_rfc3339_to_epoch(&candidate),
            parse_rfc3339_to_epoch(&current),
        ) {
            (Some(candidate), Some(current)) => Some(candidate > current),
            _ => None,
        },
        // Either version undated: no verdict.
        _ => None,
    }
}

pub struct GithubReleasesChecker<'a> {
    http: &'a dyn HttpClient,
    /// The repository, as `owner/repo`.
    repo: String,
    /// The forge token, when the operator configured one: the
    /// unauthenticated GitHub quota (60/hour per IP) cannot
    /// confirm a sweep, so a configured token is presented
    /// (5000/hour). Absent reads unauthenticated, as before.
    token: Option<String>,
    /// Pause before the one transient retry on a page read.
    retry_delay: std::time::Duration,
    /// Sweep-scoped credential settle (see
    /// [`CredentialSettle`]): a 401/429 answer is read back
    /// by later candidates, the date veto, and every later
    /// package in the sweep instead of re-presenting the
    /// token; a 403 is read back for this repository only.
    settle: CredentialSettle,
    /// Pages read so far in this check, in page order: the
    /// date scan reuses the confirmation scan's pages instead
    /// of re-reading the forge.
    pages: std::cell::RefCell<Vec<Vec<GithubRelease>>>,
}

impl<'a> GithubReleasesChecker<'a> {
    pub fn new(http: &'a dyn HttpClient, repo: &str) -> Self {
        GithubReleasesChecker {
            http,
            repo: repo.to_string(),
            token: None,
            retry_delay: crate::http::TRANSIENT_RETRY_DELAY,
            settle: CredentialSettle::new(),
            pages: std::cell::RefCell::new(Vec::new()),
        }
    }

    /// Present `token` on the releases read (see the field).
    pub fn with_token(mut self, token: Option<String>) -> Self {
        self.token = token;
        self
    }

    /// Settle credential answers in the sweep's shared
    /// handle instead of this check alone.
    pub fn with_credential_settle(mut self, settle: CredentialSettle) -> Self {
        self.settle = settle;
        self
    }

    /// Set the transient-retry pause (tests use zero).
    pub fn with_retry_delay(mut self, delay: std::time::Duration) -> Self {
        self.retry_delay = delay;
        self
    }
}

impl<'a> GithubReleasesChecker<'a> {
    /// The releases-list URL, after the repository-shape validation:
    /// the repo is caller-supplied config, so validate it before
    /// interpolating it into the URL (a `?` or `/` in it would rewrite
    /// the request). The grammar lives in one place
    /// (`crate::validate::is_owner_repo`) and config load enforces
    /// the same predicate for `track.repo` and `github_repos`, so a
    /// repo that loads is one this checker accepts.
    fn releases_url(&self, page: u32) -> Result<String, HttpError> {
        if !is_owner_repo(&self.repo) {
            return Err(HttpError::Other(format!(
                "invalid GitHub repository: {:?}",
                self.repo
            )));
        }
        Ok(page_url(
            &format!(
                "https://api.github.com/repos/{}/releases?per_page={UPSTREAM_PAGE_SIZE}",
                self.repo
            ),
            page,
        ))
    }

    /// Make page `page` (1-based) available in the page cache,
    /// fetching any missing pages up to it, and return its
    /// entry count. A page already read in this check is not
    /// re-read.
    fn ensure_page(&self, page: u32) -> Result<usize, HttpError> {
        // A page already read still serves from cache; the
        // settled credential answer only stops new reads.
        if (self.pages.borrow().len() as u32) < page
            && let Some(error) = self.settle.get(
                "github",
                "api.github.com",
                self.token.as_deref(),
                &self.repo,
            )
        {
            return Err(error);
        }
        while (self.pages.borrow().len() as u32) < page {
            let next = self.pages.borrow().len() as u32 + 1;
            let url = self.releases_url(next)?;
            // One transient retry: a disconnect confirming a
            // candidate loses it the same way a collector
            // disconnect loses a source.
            let body =
                match crate::http::retry_transient_once(self.retry_delay, || match &self.token {
                    Some(token) => self.http.get_bearer(&url, token),
                    None => self.http.get(&url),
                }) {
                    Ok(body) => body,
                    Err(error) => {
                        self.settle.record(
                            "github",
                            "api.github.com",
                            self.token.as_deref(),
                            &self.repo,
                            &error,
                        );
                        return Err(error);
                    }
                };
            let releases = parse_github_releases(&body)?;
            self.pages.borrow_mut().push(releases);
        }
        Ok(self.pages.borrow()[(page - 1) as usize].len())
    }

    /// True when a stable release on any page matches: pages are
    /// read until a match, a short page (the list is exhausted),
    /// or the page cap (truncated: an error, never absent).
    fn confirm_with(&self, matcher: impl Fn(&GithubRelease) -> bool) -> Result<bool, HttpError> {
        for page in 1..=MAX_UPSTREAM_PAGES {
            let count = self.ensure_page(page)?;
            let exhausted = count < UPSTREAM_PAGE_SIZE;
            if self.pages.borrow()[(page - 1) as usize]
                .iter()
                .any(|release| release.is_stable() && matcher(release))
            {
                return Ok(true);
            }
            if exhausted {
                return Ok(false);
            }
        }
        Err(truncated_error("release"))
    }

    /// The publication dates of the stable releases matching the
    /// candidate and current matchers, read across pages until
    /// both versions have matched or the list is exhausted.
    /// Match presence is tracked apart from the date: a matched
    /// release with no `published_at` is undated (no verdict),
    /// not unmatched — the scan stops there instead of paging
    /// on for a duplicate that could supply a different date.
    /// A list still full at the cap with a version unmatched is
    /// truncated: an error, so the caller keeps its string
    /// verdict instead of reading a prefix as the whole list.
    fn dates_with(
        &self,
        candidate: impl Fn(&GithubRelease) -> bool,
        current: impl Fn(&GithubRelease) -> bool,
    ) -> Result<(Option<String>, Option<String>), HttpError> {
        // Outer None: no match yet. Some(None): matched, undated.
        let mut candidate_date: Option<Option<String>> = None;
        let mut current_date: Option<Option<String>> = None;
        for page in 1..=MAX_UPSTREAM_PAGES {
            let count = self.ensure_page(page)?;
            let exhausted = count < UPSTREAM_PAGE_SIZE;
            for release in &self.pages.borrow()[(page - 1) as usize] {
                if !release.is_stable() {
                    continue;
                }
                if candidate_date.is_none() && candidate(release) {
                    candidate_date = Some(release.published_at.clone());
                }
                if current_date.is_none() && current(release) {
                    current_date = Some(release.published_at.clone());
                }
            }
            if candidate_date.is_some() && current_date.is_some() {
                return Ok((candidate_date.flatten(), current_date.flatten()));
            }
            if exhausted {
                return Ok((candidate_date.flatten(), current_date.flatten()));
            }
        }
        Err(truncated_error("release"))
    }
}

impl<'a> UpstreamChecker for GithubReleasesChecker<'a> {
    fn confirm(&self, _package: &str, version: &str) -> Result<bool, HttpError> {
        self.confirm_with(|release| tag_matches(&release.tag_name, version))
    }

    fn confirm_tagged(
        &self,
        _package: &str,
        version: &str,
        filter: &TagFilter,
    ) -> Result<bool, HttpError> {
        self.confirm_with(|release| filter.version_on_stream(&release.tag_name, version))
    }

    fn newer_by_date(
        &self,
        _package: &str,
        candidate: &str,
        current: &str,
    ) -> Result<Option<bool>, HttpError> {
        let (candidate_date, current_date) = self.dates_with(
            |release| tag_matches(&release.tag_name, candidate),
            |release| tag_matches(&release.tag_name, current),
        )?;
        Ok(newer_by_dates(candidate_date, current_date))
    }

    fn newer_by_date_tagged(
        &self,
        _package: &str,
        candidate: &str,
        current: &str,
        filter: &TagFilter,
    ) -> Result<Option<bool>, HttpError> {
        // The tagged stream: the untagged lookup strips only a
        // leading `v`, so it never finds a prefixed tag like
        // `rust-v2.0` and the date veto silently never fired for
        // tag-tracked packages.
        let (candidate_date, current_date) = self.dates_with(
            |release| filter.version_on_stream(&release.tag_name, candidate),
            |release| filter.version_on_stream(&release.tag_name, current),
        )?;
        Ok(newer_by_dates(candidate_date, current_date))
    }
}

#[derive(Debug, Deserialize)]
struct GitlabTag {
    // Required: a tag entry without a name is malformed.
    name: String,
    /// The tag's commit, carrying the commit date. Absent on a tag
    /// the API returns without commit data.
    #[serde(default)]
    commit: Option<GitlabCommit>,
}

#[derive(Debug, Deserialize)]
struct GitlabCommit {
    /// When the commit was made (RFC 3339).
    #[serde(default)]
    committed_date: Option<String>,
}

/// The tag whose name matches `version` (leading `v`/`V` stripped,
/// compared with RPM comparison), if any.
fn matching_tag<'a>(tags: &'a [GitlabTag], version: &str) -> Option<&'a GitlabTag> {
    tags.iter().find(|tag| tag_matches(&tag.name, version))
}

/// Parse a GitLab tags list body. A body that fails to parse is an
/// error, never an empty list.
fn parse_gitlab_tags(body: &str) -> Result<Vec<GitlabTag>, HttpError> {
    serde_json::from_str(body)
        .map_err(|e| HttpError::Other(format!("invalid GitLab tags response: {e}")))
}

/// The tag whose name is on `filter`'s stream and names `version`,
/// if any.
fn matching_tagged_tag<'a>(
    tags: &'a [GitlabTag],
    version: &str,
    filter: &TagFilter,
) -> Option<&'a GitlabTag> {
    tags.iter()
        .find(|tag| filter.version_on_stream(&tag.name, version))
}

/// Parse a GitLab tags list and check whether any tag matches
/// `version` (leading `v`/`V` stripped, compared with RPM comparison).
/// A body that fails to parse is an error, never a non-match: a
/// 200-with-garbage must fail the confirm, not read as "no release".
pub fn gitlab_has_release(body: &str, version: &str) -> Result<bool, HttpError> {
    let tags = parse_gitlab_tags(body)?;
    Ok(matching_tag(&tags, version).is_some())
}

/// The commit date (`committed_date`) of the tag matching `version`,
/// or None when there is no such tag or it carries no date. A body
/// that fails to parse is an error, never a missing date.
pub fn gitlab_release_date(body: &str, version: &str) -> Result<Option<String>, HttpError> {
    let tags = parse_gitlab_tags(body)?;
    Ok(matching_tag(&tags, version)
        .and_then(|tag| tag.commit.as_ref())
        .and_then(|commit| commit.committed_date.clone()))
}

/// Parse a GitLab tags list and check whether any tag on
/// `filter`'s stream names `version`. A body that fails to parse
/// is an error, never a non-match: a 200-with-garbage must fail
/// the confirm, not read as "no release".
pub fn gitlab_has_tagged_release(
    body: &str,
    version: &str,
    filter: &TagFilter,
) -> Result<bool, HttpError> {
    let tags = parse_gitlab_tags(body)?;
    Ok(matching_tagged_tag(&tags, version, filter).is_some())
}

/// The commit date (`committed_date`) of the tag on `filter`'s
/// stream naming `version`, or None when there is no such tag or
/// it carries no date. The tagged twin of `gitlab_release_date`:
/// the untagged lookup strips only a leading `v`/`V`, so it never
/// finds a prefixed tag like `rust-v2.0`.
pub fn gitlab_release_date_tagged(
    body: &str,
    version: &str,
    filter: &TagFilter,
) -> Result<Option<String>, HttpError> {
    let tags = parse_gitlab_tags(body)?;
    Ok(matching_tagged_tag(&tags, version, filter)
        .and_then(|tag| tag.commit.as_ref())
        .and_then(|commit| commit.committed_date.clone()))
}

/// The upstream check for projects hosted on GitLab: it lists the
/// repository tags via the GitLab API and looks for a tag whose
/// version (leading `v`/`V` stripped) equals the candidate (by RPM
/// comparison). The host (`gitlab.com`, or a self-hosted instance)
/// and the project path (`group/project`, subgroups included) are
/// supplied per package by the caller.
pub struct GitlabTagsChecker<'a> {
    http: &'a dyn HttpClient,
    host: String,
    project: String,
    /// The forge token for this host, when configured: sent
    /// as a bearer token, like the GitLab source poll —
    /// `PRIVATE-TOKEN` is not interchangeable for OAuth
    /// access tokens. Absent reads unauthenticated, as
    /// before.
    token: Option<String>,
    /// Pause before the one transient retry on a page read.
    retry_delay: std::time::Duration,
    /// Sweep-scoped credential settle (see
    /// [`CredentialSettle`]), keyed by this host.
    settle: CredentialSettle,
    /// Pages read so far in this check, in page order: the
    /// date scan reuses the confirmation scan's pages instead
    /// of re-reading the forge.
    pages: std::cell::RefCell<Vec<Vec<GitlabTag>>>,
}

impl<'a> GitlabTagsChecker<'a> {
    pub fn new(http: &'a dyn HttpClient, host: &str, project: &str) -> Self {
        GitlabTagsChecker {
            http,
            host: host.to_string(),
            project: project.to_string(),
            token: None,
            retry_delay: crate::http::TRANSIENT_RETRY_DELAY,
            settle: CredentialSettle::new(),
            pages: std::cell::RefCell::new(Vec::new()),
        }
    }

    /// Present `token` on the tags read (see the field).
    pub fn with_token(mut self, token: Option<String>) -> Self {
        self.token = token;
        self
    }

    /// Settle credential answers in the sweep's shared
    /// handle instead of this check alone.
    pub fn with_credential_settle(mut self, settle: CredentialSettle) -> Self {
        self.settle = settle;
        self
    }

    /// Set the transient-retry pause (tests use zero).
    pub fn with_retry_delay(mut self, delay: std::time::Duration) -> Self {
        self.retry_delay = delay;
        self
    }
}

impl<'a> GitlabTagsChecker<'a> {
    /// The tags-list URL, after the host/project-shape validation:
    /// both are caller-supplied config, so validate them before
    /// interpolating them into the URL (a `?` or `/` in the host
    /// would rewrite the request; the project path is encoded
    /// segment by segment). Dot-only segments (`.`, `..`) are
    /// rejected too.
    fn tags_url(&self, page: u32) -> Result<String, HttpError> {
        if !is_gitlab_host(&self.host) || !is_gitlab_project(&self.project) {
            return Err(HttpError::Other(format!(
                "invalid GitLab project: {:?} on {:?}",
                self.project, self.host
            )));
        }
        Ok(page_url(
            &format!(
                "https://{}/api/v4/projects/{}/repository/tags?per_page={UPSTREAM_PAGE_SIZE}",
                self.host,
                crate::collectors::encode_path(&self.project)
            ),
            page,
        ))
    }

    /// Make page `page` (1-based) available in the page cache,
    /// fetching any missing pages up to it, and return its
    /// entry count. A page already read in this check is not
    /// re-read.
    fn ensure_page(&self, page: u32) -> Result<usize, HttpError> {
        // A page already read still serves from cache; the
        // settled credential answer only stops new reads.
        if (self.pages.borrow().len() as u32) < page
            && let Some(error) =
                self.settle
                    .get("gitlab", &self.host, self.token.as_deref(), &self.project)
        {
            return Err(error);
        }
        while (self.pages.borrow().len() as u32) < page {
            let next = self.pages.borrow().len() as u32 + 1;
            let url = self.tags_url(next)?;
            let body =
                match crate::http::retry_transient_once(self.retry_delay, || match &self.token {
                    Some(token) => self.http.get_bearer(&url, token),
                    None => self.http.get(&url),
                }) {
                    Ok(body) => body,
                    Err(error) => {
                        self.settle.record(
                            "gitlab",
                            &self.host,
                            self.token.as_deref(),
                            &self.project,
                            &error,
                        );
                        return Err(error);
                    }
                };
            let tags = parse_gitlab_tags(&body)?;
            self.pages.borrow_mut().push(tags);
        }
        Ok(self.pages.borrow()[(page - 1) as usize].len())
    }

    /// True when a tag on any page matches: pages are read until
    /// a match, a short page (the list is exhausted), or the
    /// page cap (truncated: an error, never absent).
    fn confirm_with(&self, matcher: impl Fn(&GitlabTag) -> bool) -> Result<bool, HttpError> {
        for page in 1..=MAX_UPSTREAM_PAGES {
            let count = self.ensure_page(page)?;
            let exhausted = count < UPSTREAM_PAGE_SIZE;
            if self.pages.borrow()[(page - 1) as usize]
                .iter()
                .any(&matcher)
            {
                return Ok(true);
            }
            if exhausted {
                return Ok(false);
            }
        }
        Err(truncated_error("tag"))
    }

    /// The commit dates of the tags matching the candidate and
    /// current matchers, read across pages until both versions
    /// have matched or the list is exhausted. Match presence is
    /// tracked apart from the date: a matched tag with no
    /// `committed_date` is undated (no verdict), not unmatched —
    /// the scan stops there instead of paging on for a duplicate
    /// that could supply a different date. A list still full at
    /// the cap with a version unmatched is truncated: an error,
    /// so the caller keeps its string verdict.
    fn dates_with(
        &self,
        candidate: impl Fn(&GitlabTag) -> bool,
        current: impl Fn(&GitlabTag) -> bool,
    ) -> Result<(Option<String>, Option<String>), HttpError> {
        // Outer None: no match yet. Some(None): matched, undated.
        let mut candidate_date: Option<Option<String>> = None;
        let mut current_date: Option<Option<String>> = None;
        for page in 1..=MAX_UPSTREAM_PAGES {
            let count = self.ensure_page(page)?;
            let exhausted = count < UPSTREAM_PAGE_SIZE;
            for tag in &self.pages.borrow()[(page - 1) as usize] {
                // Only a matching tag's date is cloned; the
                // dates of unrelated tags on the page are not.
                let date = tag
                    .commit
                    .as_ref()
                    .and_then(|commit| commit.committed_date.as_deref());
                if candidate_date.is_none() && candidate(tag) {
                    candidate_date = Some(date.map(str::to_string));
                }
                if current_date.is_none() && current(tag) {
                    current_date = Some(date.map(str::to_string));
                }
            }
            if candidate_date.is_some() && current_date.is_some() {
                return Ok((candidate_date.flatten(), current_date.flatten()));
            }
            if exhausted {
                return Ok((candidate_date.flatten(), current_date.flatten()));
            }
        }
        Err(truncated_error("tag"))
    }
}

impl<'a> UpstreamChecker for GitlabTagsChecker<'a> {
    fn confirm(&self, _package: &str, version: &str) -> Result<bool, HttpError> {
        self.confirm_with(|tag| tag_matches(&tag.name, version))
    }

    fn newer_by_date(
        &self,
        _package: &str,
        candidate: &str,
        current: &str,
    ) -> Result<Option<bool>, HttpError> {
        let (candidate_date, current_date) = self.dates_with(
            |tag| tag_matches(&tag.name, candidate),
            |tag| tag_matches(&tag.name, current),
        )?;
        Ok(newer_by_dates(candidate_date, current_date))
    }

    fn confirm_tagged(
        &self,
        _package: &str,
        version: &str,
        filter: &TagFilter,
    ) -> Result<bool, HttpError> {
        self.confirm_with(|tag| filter.version_on_stream(&tag.name, version))
    }

    fn newer_by_date_tagged(
        &self,
        _package: &str,
        candidate: &str,
        current: &str,
        filter: &TagFilter,
    ) -> Result<Option<bool>, HttpError> {
        // The tagged stream: the untagged lookup strips only a
        // leading `v`, so it never finds a prefixed tag like
        // `rust-v2.0` and the date veto silently never fired for
        // tag-tracked packages.
        let (candidate_date, current_date) = self.dates_with(
            |tag| filter.version_on_stream(&tag.name, candidate),
            |tag| filter.version_on_stream(&tag.name, current),
        )?;
        Ok(newer_by_dates(candidate_date, current_date))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::http::FakeHttpClient;

    const FIXTURE: &str = r#"[
        {"tag_name": "v2.0", "draft": false, "prerelease": false},
        {"tag_name": "v1.9", "draft": false, "prerelease": false},
        {"tag_name": "2.0.1", "draft": false, "prerelease": false}
    ]"#;

    #[test]
    fn tag_with_v_prefix_matches() {
        assert!(github_has_release(FIXTURE, "2.0").unwrap());
    }

    #[test]
    fn github_confirm_presents_the_token_when_one_is_configured() {
        // Unauthenticated GitHub reads cap at 60/hour per IP:
        // a 352-package sweep confirm-fails most packages with
        // 403 once the quota is gone, and which packages fail
        // depends on quota timing. With a token the same read
        // is credentialed (5000/hour).
        use crate::http::FakeHttpClient;
        let http = FakeHttpClient::new().with_bearer(
            "https://api.github.com/repos/owner/foo/releases?per_page=100",
            "tok-fixture",
            r#"[{"tag_name": "v2.0", "draft": false, "prerelease": false}]"#,
        );
        let checker = GithubReleasesChecker::new(&http, "owner/foo")
            .with_token(Some("tok-fixture".to_string()));
        assert!(checker.confirm("foo", "2.0").unwrap());
        assert_eq!(http.bearer_gets().len(), 1);
        assert!(http.gets().is_empty());
    }

    #[test]
    fn gitlab_confirm_presents_the_token_when_one_is_configured() {
        use crate::http::FakeHttpClient;
        // The poll presents this token as a bearer token;
        // PRIVATE-TOKEN is not interchangeable for OAuth
        // access tokens, so confirmation must use the same
        // bearer presentation or polling can work while
        // confirmation fails.
        let http = FakeHttpClient::new().with_bearer(
            "https://gitlab.com/api/v4/projects/group%2Ffoo/repository/tags?per_page=100",
            "tok-fixture",
            r#"[{"name": "v2.0", "commit": {"committed_date": "2026-01-01T00:00:00Z"}}]"#,
        );
        let checker = GitlabTagsChecker::new(&http, "gitlab.com", "group/foo")
            .with_token(Some("tok-fixture".to_string()));
        assert!(checker.confirm("foo", "2.0").unwrap());
        assert_eq!(http.bearer_gets().len(), 1);
        assert!(http.header_gets().is_empty());
        assert!(http.gets().is_empty());
    }

    #[test]
    fn confirm_transient_disconnect_is_retried_once() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        struct Flaky {
            calls: AtomicUsize,
        }
        impl HttpClient for Flaky {
            fn get(&self, _url: &str) -> Result<String, HttpError> {
                if self.calls.fetch_add(1, Ordering::SeqCst) == 0 {
                    return Err(HttpError::Transient("io: Peer disconnected".to_string()));
                }
                Ok(r#"[{"tag_name": "v2.0", "draft": false, "prerelease": false}]"#.to_string())
            }
            fn post(
                &self,
                _url: &str,
                _body: &str,
                _auth: Option<(&str, &str)>,
            ) -> Result<String, HttpError> {
                unreachable!()
            }
        }
        let http = Flaky {
            calls: AtomicUsize::new(0),
        };
        let checker = GithubReleasesChecker::new(&http, "owner/foo")
            .with_retry_delay(std::time::Duration::ZERO);
        assert!(checker.confirm("foo", "2.0").unwrap());
        assert_eq!(http.calls.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn rejected_token_is_presented_once_per_checker() {
        // A rejected forge token is never re-presented: the
        // confirm loop tries every candidate and the date
        // veto asks again, all through one checker, so a
        // 401 must settle the checker instead of presenting
        // the dead token per candidate.
        use crate::http::FakeHttpClient;
        let http = FakeHttpClient::new().with_status(
            "https://api.github.com/repos/owner/foo/releases?per_page=100",
            401,
            "bad credentials",
        );
        let checker = GithubReleasesChecker::new(&http, "owner/foo")
            .with_token(Some("tok-fixture".to_string()));
        assert!(
            checker
                .confirm("foo", "2.0")
                .unwrap_err()
                .is_auth_rejected()
        );
        assert!(
            checker
                .confirm("foo", "1.9")
                .unwrap_err()
                .is_auth_rejected()
        );
        assert!(
            checker
                .newer_by_date("foo", "2.0", "1.9")
                .unwrap_err()
                .is_auth_rejected()
        );
        assert_eq!(http.bearer_gets().len(), 1, "dead token re-presented");
        let http = FakeHttpClient::new().with_status(
            "https://gitlab.com/api/v4/projects/group%2Ffoo/repository/tags?per_page=100",
            401,
            "bad credentials",
        );
        let checker = GitlabTagsChecker::new(&http, "gitlab.com", "group/foo")
            .with_token(Some("tok-fixture".to_string()));
        assert!(
            checker
                .confirm("foo", "2.0")
                .unwrap_err()
                .is_auth_rejected()
        );
        assert!(
            checker
                .confirm("foo", "1.9")
                .unwrap_err()
                .is_auth_rejected()
        );
        assert_eq!(http.bearer_gets().len(), 1, "dead token re-presented");
        // A 403 is a permission denial for this repository:
        // it cannot change inside one package check, so it
        // settles the checker too instead of re-asking per
        // candidate (other repositories still ask — see
        // `forbidden_settles_only_its_repository_in_one_sweep`).
        let http = FakeHttpClient::new().with_status(
            "https://api.github.com/repos/owner/foo/releases?per_page=100",
            403,
            "forbidden",
        );
        let checker = GithubReleasesChecker::new(&http, "owner/foo")
            .with_token(Some("tok-fixture".to_string()));
        assert!(checker.confirm("foo", "2.0").unwrap_err().is_forbidden());
        assert!(checker.confirm("foo", "1.9").unwrap_err().is_forbidden());
        assert_eq!(http.bearer_gets().len(), 1, "403 re-asked per candidate");
    }

    #[test]
    fn unauthenticated_quota_403_settles_the_whole_host() {
        // GitHub answers an exhausted unauthenticated quota
        // with a corroborated 403, not 429: that is a
        // host-wide rate limit, settled once for the sweep,
        // never re-asked per repository like a plain
        // repository-local denial.
        use crate::http::FakeHttpClient;
        let http = FakeHttpClient::new().with_status_headers(
            "https://api.github.com/repos/owner/foo/releases?per_page=100",
            403,
            &[("x-ratelimit-remaining", "0")],
            r#"{"message":"API rate limit exceeded"}"#,
        );
        let settle = CredentialSettle::new();
        let first =
            GithubReleasesChecker::new(&http, "owner/foo").with_credential_settle(settle.clone());
        assert!(first.confirm("foo", "2.0").unwrap_err().is_rate_limited());
        let second = GithubReleasesChecker::new(&http, "owner/bar").with_credential_settle(settle);
        assert!(second.confirm("bar", "2.0").unwrap_err().is_rate_limited());
        assert_eq!(http.gets().len(), 1, "{:?}", http.gets());
    }

    #[test]
    fn forbidden_settles_only_its_repository_in_one_sweep() {
        // A 403 is a permission denial for one repository:
        // it settles that repository for the sweep (never
        // re-asked per package) but an unrelated accessible
        // repository sharing the host and token still
        // confirms. GitLab projects are the same shape.
        use crate::http::FakeHttpClient;
        let http = FakeHttpClient::new()
            .with_status(
                "https://api.github.com/repos/owner/restricted/releases?per_page=100",
                403,
                "forbidden",
            )
            .with_bearer(
                "https://api.github.com/repos/owner/open/releases?per_page=100",
                "tok-fixture",
                r#"[{"tag_name": "v2.0", "draft": false, "prerelease": false}]"#,
            );
        let settle = CredentialSettle::new();
        let denied = GithubReleasesChecker::new(&http, "owner/restricted")
            .with_token(Some("tok-fixture".to_string()))
            .with_credential_settle(settle.clone());
        assert!(
            denied
                .confirm("restricted", "2.0")
                .unwrap_err()
                .is_forbidden()
        );
        let accessible = GithubReleasesChecker::new(&http, "owner/open")
            .with_token(Some("tok-fixture".to_string()))
            .with_credential_settle(settle.clone());
        assert!(
            accessible.confirm("open", "2.0").unwrap(),
            "one restricted repository blocked an accessible one"
        );
        // The denied repository itself is not re-asked.
        let denied_again = GithubReleasesChecker::new(&http, "owner/restricted")
            .with_token(Some("tok-fixture".to_string()))
            .with_credential_settle(settle.clone());
        assert!(
            denied_again
                .confirm("restricted", "1.9")
                .unwrap_err()
                .is_forbidden()
        );
        assert!(
            denied_again
                .newer_by_date("restricted", "2.0", "1.9")
                .is_err()
        );
        // Repository paths are case-insensitive: the same
        // repository spelled differently is the same denial,
        // not a fresh presentation.
        let denied_case = GithubReleasesChecker::new(&http, "Owner/Restricted")
            .with_token(Some("tok-fixture".to_string()))
            .with_credential_settle(settle);
        assert!(
            denied_case
                .confirm("restricted", "2.0")
                .unwrap_err()
                .is_forbidden()
        );
        assert_eq!(http.bearer_gets().len(), 2, "{:?}", http.bearer_gets());

        let http = FakeHttpClient::new()
            .with_status(
                "https://gitlab.com/api/v4/projects/group%2Frestricted/repository/tags?per_page=100",
                403,
                "forbidden",
            )
            .with_bearer(
                "https://gitlab.com/api/v4/projects/group%2Fopen/repository/tags?per_page=100",
                "tok-fixture",
                r#"[{"name": "v2.0"}]"#,
            );
        let settle = CredentialSettle::new();
        let denied = GitlabTagsChecker::new(&http, "gitlab.com", "group/restricted")
            .with_token(Some("tok-fixture".to_string()))
            .with_credential_settle(settle.clone());
        assert!(
            denied
                .confirm("restricted", "2.0")
                .unwrap_err()
                .is_forbidden()
        );
        let accessible = GitlabTagsChecker::new(&http, "gitlab.com", "group/open")
            .with_token(Some("tok-fixture".to_string()))
            .with_credential_settle(settle.clone());
        assert!(
            accessible.confirm("open", "2.0").unwrap(),
            "one restricted project blocked an accessible one"
        );
        let denied_case = GitlabTagsChecker::new(&http, "GitLab.com", "Group/Restricted")
            .with_token(Some("tok-fixture".to_string()))
            .with_credential_settle(settle);
        assert!(
            denied_case
                .confirm("restricted", "2.0")
                .unwrap_err()
                .is_forbidden()
        );
        assert_eq!(http.bearer_gets().len(), 2, "{:?}", http.bearer_gets());
    }

    #[test]
    fn credential_answer_settles_across_checkers_in_one_sweep() {
        // Production builds a checker per package: a 429
        // answer (quota, not one repository's permission)
        // must settle the sweep's shared handle, so the
        // next package reads it back instead of
        // re-presenting the token. A different token or host
        // is a different credential and still asks.
        use crate::http::FakeHttpClient;
        let http = FakeHttpClient::new()
            .with_status(
                "https://api.github.com/repos/owner/foo/releases?per_page=100",
                429,
                "no",
            )
            .with_status(
                "https://api.github.com/repos/owner/bar/releases?per_page=100",
                429,
                "no",
            );
        let settle = CredentialSettle::new();
        let first = GithubReleasesChecker::new(&http, "owner/foo")
            .with_token(Some("tok-fixture".to_string()))
            .with_credential_settle(settle.clone());
        assert!(first.confirm("foo", "2.0").is_err());
        let second = GithubReleasesChecker::new(&http, "owner/bar")
            .with_token(Some("tok-fixture".to_string()))
            .with_credential_settle(settle.clone());
        assert!(second.confirm("bar", "2.0").is_err());
        assert!(second.newer_by_date("bar", "2.0", "1.9").is_err());
        assert_eq!(
            http.bearer_gets().len(),
            1,
            "429 re-asked for the next package"
        );
        // A different token is not settled by this answer.
        let other = GithubReleasesChecker::new(&http, "owner/bar")
            .with_token(Some("tok-other".to_string()))
            .with_credential_settle(settle);
        assert!(other.confirm("bar", "2.0").is_err());
        assert_eq!(http.bearer_gets().len(), 2);
        // GitLab settles per host: one host's answer does
        // not silence another host with the same token.
        let http = FakeHttpClient::new()
            .with_status(
                "https://gitlab.com/api/v4/projects/group%2Ffoo/repository/tags?per_page=100",
                429,
                "no",
            )
            .with_status(
                "https://gitlab.example/api/v4/projects/group%2Ffoo/repository/tags?per_page=100",
                429,
                "no",
            );
        let settle = CredentialSettle::new();
        let first = GitlabTagsChecker::new(&http, "gitlab.com", "group/foo")
            .with_token(Some("tok-fixture".to_string()))
            .with_credential_settle(settle.clone());
        assert!(first.confirm("foo", "2.0").is_err());
        let again = GitlabTagsChecker::new(&http, "gitlab.com", "group/bar")
            .with_token(Some("tok-fixture".to_string()))
            .with_credential_settle(settle.clone());
        assert!(again.confirm("bar", "2.0").is_err());
        assert_eq!(http.bearer_gets().len(), 1, "429 re-asked on same host");
        let other_host = GitlabTagsChecker::new(&http, "gitlab.example", "group/foo")
            .with_token(Some("tok-fixture".to_string()))
            .with_credential_settle(settle);
        assert!(other_host.confirm("foo", "2.0").is_err());
        assert_eq!(http.bearer_gets().len(), 2);
    }

    #[test]
    fn invalid_repo_is_an_error_not_a_request() {
        use crate::http::FakeHttpClient;
        let http = FakeHttpClient::new();
        let checker = GithubReleasesChecker::new(&http, "owner/repo?per_page=1");
        assert!(checker.confirm("foo", "2.0").is_err());
        let checker = GithubReleasesChecker::new(&http, "not-a-repo");
        assert!(checker.confirm("foo", "2.0").is_err());
        // Dot-only segments fail the repository-name check.
        let checker = GithubReleasesChecker::new(&http, "owner/..");
        assert!(checker.confirm("foo", "2.0").is_err());
        let checker = GithubReleasesChecker::new(&http, "../repo");
        assert!(checker.confirm("foo", "2.0").is_err());
        // Characters outside the repository-name charset fail too.
        let checker = GithubReleasesChecker::new(&http, "owner/repo!");
        assert!(checker.confirm("foo", "2.0").is_err());
        let checker = GithubReleasesChecker::new(&http, "owner/repo#frag");
        assert!(checker.confirm("foo", "2.0").is_err());
        // A well-formed repo builds the expected URL and reaches the
        // HTTP client: a canned release list for that URL confirms.
        let http = FakeHttpClient::new().with(
            "https://api.github.com/repos/owner/repo/releases?per_page=100",
            FIXTURE,
        );
        let checker = GithubReleasesChecker::new(&http, "owner/repo");
        assert!(checker.confirm("foo", "2.0").unwrap());
    }

    #[test]
    fn tag_without_v_prefix_matches() {
        assert!(github_has_release(FIXTURE, "2.0.1").unwrap());
    }

    #[test]
    fn tag_with_capital_v_prefix_matches() {
        // `V2.0` names 2.0 like `v2.0`, on both forges and on a
        // tagged stream after its prefix.
        let body = r#"[{"tag_name": "V2.0", "draft": false, "prerelease": false}]"#;
        assert!(github_has_release(body, "2.0").unwrap());
        assert!(gitlab_has_release(r#"[{"name": "V2.0"}]"#, "2.0").unwrap());
        let filter = TagFilter::Prefix("rust-".to_string());
        let body = r#"[{"tag_name": "rust-V2.0", "draft": false, "prerelease": false}]"#;
        assert!(github_has_tagged_release(body, "2.0", &filter).unwrap());
    }

    #[test]
    fn prefixed_candidate_version_matches() {
        // The `v`/`V` prefix strips from the candidate as well
        // as the tag: a candidate read as `v2.0` names the same
        // release as `2.0`, whichever side carries the prefix,
        // on both forges and on a tagged stream.
        let body = r#"[{"tag_name": "v2.0", "draft": false, "prerelease": false}]"#;
        assert!(github_has_release(body, "v2.0").unwrap());
        assert!(github_has_release(body, "V2.0").unwrap());
        let body = r#"[{"tag_name": "2.0", "draft": false, "prerelease": false}]"#;
        assert!(github_has_release(body, "v2.0").unwrap());
        assert!(gitlab_has_release(r#"[{"name": "2.0"}]"#, "V2.0").unwrap());
        let filter = TagFilter::Prefix("rust-".to_string());
        let body = r#"[{"tag_name": "rust-v2.0", "draft": false, "prerelease": false}]"#;
        assert!(github_has_tagged_release(body, "v2.0", &filter).unwrap());
        // A different version still does not match.
        assert!(!github_has_release(body, "v2.1").unwrap());
    }

    #[test]
    fn tag_separator_equivalence_is_pinned() {
        // compare_versions skips separators, so `v1-0` and `v1_0` name
        // version 1.0. Pin it: a future exact-string compare
        // must change this deliberately, not by accident.
        for tag in ["v1-0", "v1_0", "v1.0"] {
            let body = format!(r#"[{{"tag_name": "{tag}", "draft": false, "prerelease": false}}]"#);
            assert!(github_has_release(&body, "1.0").unwrap(), "{tag}");
        }
    }

    #[test]
    fn github_release_missing_required_fields_is_an_error() {
        // A release without `tag_name`, `draft`, or `prerelease`
        // is not a stable release by default: the fields are
        // required, so a malformed entry fails the read instead
        // of confirming.
        for body in [
            r#"[{"draft": false, "prerelease": false}]"#,
            r#"[{"tag_name": "v2.0", "prerelease": false}]"#,
            r#"[{"tag_name": "v2.0", "draft": false}]"#,
            r#"[{"tag_name": "v2.0", "draft": null, "prerelease": false}]"#,
        ] {
            assert!(github_has_release(body, "2.0").is_err(), "{body}");
        }
        // The GitLab twin: a tag without `name` fails the read.
        assert!(gitlab_has_release(r#"[{"commit": {}}]"#, "2.0").is_err());
    }

    #[test]
    fn tagged_release_needs_the_stream_prefix() {
        let filter = TagFilter::Prefix("rust-v".to_string());
        assert!(
            github_has_tagged_release(
                r#"[{"tag_name": "rust-v2.0", "draft": false, "prerelease": false}, {"tag_name": "rusty-v8-2.0", "draft": false, "prerelease": false}]"#,
                "2.0",
                &filter
            )
            .unwrap()
        );
        // The sibling tag alone never names the version.
        assert!(
            !github_has_tagged_release(
                r#"[{"tag_name": "rusty-v8-2.0", "draft": false, "prerelease": false}]"#,
                "2.0",
                &filter
            )
            .unwrap()
        );
        // A `v` after the prefix is stripped, like the untagged path.
        assert!(
            github_has_tagged_release(
                r#"[{"tag_name": "rust-vv2.0", "draft": false, "prerelease": false}]"#,
                "2.0",
                &filter
            )
            .unwrap()
        );
    }

    #[test]
    fn tagged_release_regex_matches_the_stream_prefix() {
        let filter = TagFilter::Regex(regex::Regex::new("^rust-v").unwrap());
        assert!(
            github_has_tagged_release(
                r#"[{"tag_name": "rust-v2.0", "draft": false, "prerelease": false}]"#,
                "2.0",
                &filter
            )
            .unwrap()
        );
        // The sibling tag does not match the stream.
        assert!(
            !github_has_tagged_release(
                r#"[{"tag_name": "rusty-v8-2.0", "draft": false, "prerelease": false}]"#,
                "2.0",
                &filter
            )
            .unwrap()
        );
    }

    #[test]
    fn missing_version_does_not_match() {
        assert!(!github_has_release(FIXTURE, "3.0").unwrap());
    }

    #[test]
    fn invalid_json_is_an_error() {
        assert!(github_has_release("not json", "2.0").is_err());
    }

    const DATED_FIXTURE: &str = r#"[
        {"tag_name": "v2.0", "draft": false, "prerelease": false, "published_at": "2024-01-15T10:30:00Z"},
        {"tag_name": "v1.9", "draft": false, "prerelease": false, "published_at": "2023-05-01T00:00:00Z"},
        {"tag_name": "2.0.1", "draft": false, "prerelease": false}
    ]"#;

    #[test]
    fn release_date_returns_published_at_for_matching_tag() {
        assert_eq!(
            github_release_date(DATED_FIXTURE, "2.0").unwrap(),
            Some("2024-01-15T10:30:00Z".to_string())
        );
        assert_eq!(
            github_release_date(DATED_FIXTURE, "1.9").unwrap(),
            Some("2023-05-01T00:00:00Z".to_string())
        );
    }

    #[test]
    fn release_date_missing_version_or_date_is_none() {
        assert_eq!(github_release_date(DATED_FIXTURE, "3.0").unwrap(), None);
        // 2.0.1 exists as a tag but carries no published_at.
        assert_eq!(github_release_date(DATED_FIXTURE, "2.0.1").unwrap(), None);
        // A body that fails to parse is an error, never a
        // missing date (same class as github_has_release).
        assert!(github_release_date("not json", "2.0").is_err());
    }

    #[test]
    fn newer_by_date_older_candidate_is_false() {
        // flowgrind shape: 0.12 sorts higher than 0.8.2 but is older.
        let body = r#"[
            {"tag_name": "v0.12", "draft": false, "prerelease": false, "published_at": "2009-01-15T00:00:00Z"},
            {"tag_name": "v0.8.2", "draft": false, "prerelease": false, "published_at": "2021-06-01T00:00:00Z"}
        ]"#;
        let http = FakeHttpClient::new().with(
            "https://api.github.com/repos/owner/flowgrind/releases?per_page=100",
            body,
        );
        let checker = GithubReleasesChecker::new(&http, "owner/flowgrind");
        assert_eq!(
            checker.newer_by_date("flowgrind", "0.12", "0.8.2").unwrap(),
            Some(false)
        );
    }

    #[test]
    fn newer_by_date_newer_candidate_is_true() {
        let http = FakeHttpClient::new().with(
            "https://api.github.com/repos/owner/foo/releases?per_page=100",
            DATED_FIXTURE,
        );
        let checker = GithubReleasesChecker::new(&http, "owner/foo");
        assert_eq!(
            checker.newer_by_date("foo", "2.0", "1.9").unwrap(),
            Some(true)
        );
    }

    #[test]
    fn newer_by_date_unknown_version_is_none() {
        let http = FakeHttpClient::new().with(
            "https://api.github.com/repos/owner/foo/releases?per_page=100",
            DATED_FIXTURE,
        );
        let checker = GithubReleasesChecker::new(&http, "owner/foo");
        // 1.9 exists; 3.0 has no release.
        assert_eq!(checker.newer_by_date("foo", "3.0", "1.9").unwrap(), None);
        assert_eq!(checker.newer_by_date("foo", "2.0", "3.0").unwrap(), None);
    }

    #[test]
    fn newer_by_date_equal_dates_is_false() {
        // Strictly newer: the same release date is not newer.
        let body = r#"[
            {"tag_name": "v2.0", "draft": false, "prerelease": false, "published_at": "2024-01-15T10:30:00Z"},
            {"tag_name": "v1.9", "draft": false, "prerelease": false, "published_at": "2024-01-15T10:30:00Z"}
        ]"#;
        let http = FakeHttpClient::new().with(
            "https://api.github.com/repos/owner/foo/releases?per_page=100",
            body,
        );
        let checker = GithubReleasesChecker::new(&http, "owner/foo");
        assert_eq!(
            checker.newer_by_date("foo", "2.0", "1.9").unwrap(),
            Some(false)
        );
    }

    #[test]
    fn newer_by_date_unparsable_date_is_none() {
        let body = r#"[
            {"tag_name": "v2.0", "draft": false, "prerelease": false, "published_at": "yesterday"},
            {"tag_name": "v1.9", "draft": false, "prerelease": false, "published_at": "2023-05-01T00:00:00Z"}
        ]"#;
        let http = FakeHttpClient::new().with(
            "https://api.github.com/repos/owner/foo/releases?per_page=100",
            body,
        );
        let checker = GithubReleasesChecker::new(&http, "owner/foo");
        assert_eq!(checker.newer_by_date("foo", "2.0", "1.9").unwrap(), None);
    }

    #[test]
    fn newer_by_date_garbage_body_is_an_error() {
        // A garbage releases list fails the date check instead of
        // degrading both dates to None.
        let http = FakeHttpClient::new().with(
            "https://api.github.com/repos/owner/foo/releases?per_page=100",
            "not json",
        );
        let checker = GithubReleasesChecker::new(&http, "owner/foo");
        let result = checker.newer_by_date("foo", "2.0", "1.9");
        // The URL actually fetched: a canned garbage body for the
        // right URL must not mask a checker querying the wrong one.
        assert_eq!(
            http.gets(),
            vec!["https://api.github.com/repos/owner/foo/releases?per_page=100".to_string()]
        );
        assert!(result.is_err());
    }

    #[test]
    fn newer_by_date_tagged_older_candidate_on_stream_is_false() {
        // The tag-tracked twin of the flowgrind case: the
        // candidate sorts higher but dates older, on the tracked
        // `rust-v*` stream. The untagged lookup cannot see these
        // tags at all (it strips only a leading `v`/`V`), so it
        // returns no verdict -- the tagged lookup is what makes
        // the veto fire for tag-tracked packages.
        let body = r#"[
            {"tag_name": "rust-v2.0", "draft": false, "prerelease": false, "published_at": "2009-01-15T00:00:00Z"},
            {"tag_name": "rust-v1.9", "draft": false, "prerelease": false, "published_at": "2021-06-01T00:00:00Z"}
        ]"#;
        let http = FakeHttpClient::new().with(
            "https://api.github.com/repos/owner/rust/releases?per_page=100",
            body,
        );
        let checker = GithubReleasesChecker::new(&http, "owner/rust");
        let filter = TagFilter::Prefix("rust-v".to_string());
        assert_eq!(
            checker
                .newer_by_date_tagged("rust", "2.0", "1.9", &filter)
                .unwrap(),
            Some(false)
        );
        assert_eq!(checker.newer_by_date("rust", "2.0", "1.9").unwrap(), None);
    }

    #[test]
    fn newer_by_date_tagged_newer_candidate_on_stream_is_true() {
        let body = r#"[
            {"tag_name": "rust-v2.0", "draft": false, "prerelease": false, "published_at": "2024-01-15T00:00:00Z"},
            {"tag_name": "rust-v1.9", "draft": false, "prerelease": false, "published_at": "2023-05-01T00:00:00Z"}
        ]"#;
        let http = FakeHttpClient::new().with(
            "https://api.github.com/repos/owner/rust/releases?per_page=100",
            body,
        );
        let checker = GithubReleasesChecker::new(&http, "owner/rust");
        let filter = TagFilter::Prefix("rust-v".to_string());
        assert_eq!(
            checker
                .newer_by_date_tagged("rust", "2.0", "1.9", &filter)
                .unwrap(),
            Some(true)
        );
    }

    #[test]
    fn newer_by_date_tagged_ignores_the_sibling_stream() {
        // Only the tracked stream's dates count: the sibling
        // `rusty-v8-2.0` tag must not stand in for 2.0's date.
        let body = r#"[
            {"tag_name": "rusty-v8-2.0", "draft": false, "prerelease": false, "published_at": "2024-01-15T00:00:00Z"},
            {"tag_name": "rust-v1.9", "draft": false, "prerelease": false, "published_at": "2023-05-01T00:00:00Z"}
        ]"#;
        let http = FakeHttpClient::new().with(
            "https://api.github.com/repos/owner/rust/releases?per_page=100",
            body,
        );
        let checker = GithubReleasesChecker::new(&http, "owner/rust");
        let filter = TagFilter::Prefix("rust-v".to_string());
        assert_eq!(
            checker
                .newer_by_date_tagged("rust", "2.0", "1.9", &filter)
                .unwrap(),
            None
        );
    }

    const GITLAB_TAGS_FIXTURE: &str = r#"[
        {"name": "v2.0", "commit": {"committed_date": "2024-01-15T10:30:00Z"}},
        {"name": "v1.9", "commit": {"committed_date": "2023-05-01T00:00:00Z"}},
        {"name": "2.0.1"}
    ]"#;

    const GITLAB_TAGS_URL: &str =
        "https://gitlab.com/api/v4/projects/group%2Ffoo/repository/tags?per_page=100";

    #[test]
    fn gitlab_tag_with_v_prefix_matches() {
        assert!(gitlab_has_release(GITLAB_TAGS_FIXTURE, "2.0").unwrap());
    }

    #[test]
    fn gitlab_tag_without_v_prefix_matches() {
        assert!(gitlab_has_release(GITLAB_TAGS_FIXTURE, "2.0.1").unwrap());
    }

    #[test]
    fn gitlab_missing_version_does_not_match() {
        assert!(!gitlab_has_release(GITLAB_TAGS_FIXTURE, "3.0").unwrap());
    }

    #[test]
    fn gitlab_invalid_json_is_an_error() {
        assert!(gitlab_has_release("not json", "2.0").is_err());
        assert!(gitlab_release_date("not json", "2.0").is_err());
    }

    #[test]
    fn gitlab_release_date_returns_commit_date_for_matching_tag() {
        assert_eq!(
            gitlab_release_date(GITLAB_TAGS_FIXTURE, "2.0").unwrap(),
            Some("2024-01-15T10:30:00Z".to_string())
        );
        assert_eq!(
            gitlab_release_date(GITLAB_TAGS_FIXTURE, "1.9").unwrap(),
            Some("2023-05-01T00:00:00Z".to_string())
        );
        // 2.0.1 exists as a tag but carries no commit date.
        assert_eq!(
            gitlab_release_date(GITLAB_TAGS_FIXTURE, "2.0.1").unwrap(),
            None
        );
        assert_eq!(
            gitlab_release_date(GITLAB_TAGS_FIXTURE, "3.0").unwrap(),
            None
        );
    }

    #[test]
    fn regex_filter_match_must_start_at_the_tag() {
        // An unanchored pattern behaves as if anchored: it never
        // matches mid-tag, so `rust-v` matches `rust-v2.0` but
        // not `my-rust-v2.0`.
        let filter = TagFilter::Regex(regex::Regex::new("rust-v").unwrap());
        assert!(filter.version_on_stream("rust-v2.0", "2.0"));
        assert!(!filter.version_on_stream("my-rust-v2.0", "2.0"));
    }

    #[test]
    fn gitlab_invalid_host_or_project_is_an_error_not_a_request() {
        use crate::http::FakeHttpClient;
        let http = FakeHttpClient::new();
        // A `?` in the host would rewrite the request URL.
        let checker = GitlabTagsChecker::new(&http, "gitlab.com?x=1", "group/foo");
        assert!(checker.confirm("foo", "2.0").is_err());
        // A `..` segment is not a project path.
        let checker = GitlabTagsChecker::new(&http, "gitlab.com", "group/../foo");
        assert!(checker.confirm("foo", "2.0").is_err());
        // Neither invalid shape issued a request: the error is
        // the validation, not a failed fetch.
        assert!(http.gets().is_empty());
        // A well-formed host/project builds the expected URL: the
        // project path encodes `/` as `%2F`.
        let http = FakeHttpClient::new().with(GITLAB_TAGS_URL, GITLAB_TAGS_FIXTURE);
        let checker = GitlabTagsChecker::new(&http, "gitlab.com", "group/foo");
        assert!(checker.confirm("foo", "2.0").unwrap());
        assert_eq!(http.gets(), vec![GITLAB_TAGS_URL.to_string()]);
        // An explicit `:port` is part of the host, not a rewrite.
        let port_url = "https://gitlab.example.com:8443/api/v4/projects/group%2Ffoo/repository/tags?per_page=100";
        let http = FakeHttpClient::new().with(port_url, GITLAB_TAGS_FIXTURE);
        let checker = GitlabTagsChecker::new(&http, "gitlab.example.com:8443", "group/foo");
        assert!(checker.confirm("foo", "2.0").unwrap());
        assert_eq!(http.gets(), vec![port_url.to_string()]);
        // A non-numeric port is not a host.
        let gets_before = http.gets().len();
        let checker = GitlabTagsChecker::new(&http, "gitlab.com:abc", "group/foo");
        assert!(checker.confirm("foo", "2.0").is_err());
        assert_eq!(http.gets().len(), gets_before);
    }

    #[test]
    fn gitlab_newer_by_date_older_candidate_is_false() {
        let body = r#"[
            {"name": "v0.12", "commit": {"committed_date": "2009-01-15T00:00:00Z"}},
            {"name": "v0.8.2", "commit": {"committed_date": "2021-06-01T00:00:00Z"}}
        ]"#;
        let http = FakeHttpClient::new().with(
            "https://gitlab.com/api/v4/projects/owner%2Fflowgrind/repository/tags?per_page=100",
            body,
        );
        let checker = GitlabTagsChecker::new(&http, "gitlab.com", "owner/flowgrind");
        assert_eq!(
            checker.newer_by_date("flowgrind", "0.12", "0.8.2").unwrap(),
            Some(false)
        );
    }

    #[test]
    fn gitlab_newer_by_date_newer_candidate_is_true() {
        let http = FakeHttpClient::new().with(GITLAB_TAGS_URL, GITLAB_TAGS_FIXTURE);
        let checker = GitlabTagsChecker::new(&http, "gitlab.com", "group/foo");
        assert_eq!(
            checker.newer_by_date("foo", "2.0", "1.9").unwrap(),
            Some(true)
        );
    }

    #[test]
    fn gitlab_newer_by_date_unknown_version_is_none() {
        let http = FakeHttpClient::new().with(GITLAB_TAGS_URL, GITLAB_TAGS_FIXTURE);
        let checker = GitlabTagsChecker::new(&http, "gitlab.com", "group/foo");
        assert_eq!(checker.newer_by_date("foo", "3.0", "1.9").unwrap(), None);
        assert_eq!(checker.newer_by_date("foo", "2.0", "3.0").unwrap(), None);
    }

    #[test]
    fn gitlab_confirm_tagged_finds_prefixed_tag() {
        // The tag-tracked twin of the GitHub confirm: only the
        // tracked `rust-v*` stream confirms 2.0 — the untagged
        // lookup cannot see these tags at all (it strips only a
        // leading `v`/`V`), so without the override a GitLab
        // tag-tracked package never confirms.
        let body = r#"[
            {"name": "rust-v2.0", "commit": {"committed_date": "2024-01-15T10:30:00Z"}},
            {"name": "rust-v1.9", "commit": {"committed_date": "2023-05-01T00:00:00Z"}}
        ]"#;
        let http = FakeHttpClient::new().with(GITLAB_TAGS_URL, body);
        let checker = GitlabTagsChecker::new(&http, "gitlab.com", "group/foo");
        let filter = TagFilter::Prefix("rust-v".to_string());
        assert!(checker.confirm_tagged("foo", "2.0", &filter).unwrap());
        assert!(!checker.confirm("foo", "2.0").unwrap());
        assert!(!checker.confirm_tagged("foo", "3.0", &filter).unwrap());
    }

    #[test]
    fn gitlab_newer_by_date_tagged_older_candidate_on_stream_is_false() {
        // The tag-tracked twin of the flowgrind case: the
        // candidate sorts higher but dates older, on the tracked
        // `rust-v*` stream. The untagged lookup cannot see these
        // tags at all, so it returns no verdict -- the tagged
        // lookup is what makes the veto fire for tag-tracked
        // packages.
        let body = r#"[
            {"name": "rust-v2.0", "commit": {"committed_date": "2009-01-15T00:00:00Z"}},
            {"name": "rust-v1.9", "commit": {"committed_date": "2021-06-01T00:00:00Z"}}
        ]"#;
        let http = FakeHttpClient::new().with(GITLAB_TAGS_URL, body);
        let checker = GitlabTagsChecker::new(&http, "gitlab.com", "group/foo");
        let filter = TagFilter::Prefix("rust-v".to_string());
        assert_eq!(
            checker
                .newer_by_date_tagged("foo", "2.0", "1.9", &filter)
                .unwrap(),
            Some(false)
        );
        assert_eq!(checker.newer_by_date("foo", "2.0", "1.9").unwrap(), None);
    }

    #[test]
    fn gitlab_newer_by_date_tagged_newer_candidate_on_stream_is_true() {
        let body = r#"[
            {"name": "rust-v2.0", "commit": {"committed_date": "2024-01-15T10:30:00Z"}},
            {"name": "rust-v1.9", "commit": {"committed_date": "2023-05-01T00:00:00Z"}}
        ]"#;
        let http = FakeHttpClient::new().with(GITLAB_TAGS_URL, body);
        let checker = GitlabTagsChecker::new(&http, "gitlab.com", "group/foo");
        let filter = TagFilter::Prefix("rust-v".to_string());
        assert_eq!(
            checker
                .newer_by_date_tagged("foo", "2.0", "1.9", &filter)
                .unwrap(),
            Some(true)
        );
    }

    #[test]
    fn gitlab_newer_by_date_tagged_ignores_the_sibling_stream() {
        // Only the tracked stream's dates count: the sibling
        // `rusty-v8-2.0` tag must not stand in for 2.0's date.
        let body = r#"[
            {"name": "rusty-v8-2.0", "commit": {"committed_date": "2024-01-15T10:30:00Z"}},
            {"name": "rust-v1.9", "commit": {"committed_date": "2023-05-01T00:00:00Z"}}
        ]"#;
        let http = FakeHttpClient::new().with(GITLAB_TAGS_URL, body);
        let checker = GitlabTagsChecker::new(&http, "gitlab.com", "group/foo");
        let filter = TagFilter::Prefix("rust-v".to_string());
        assert_eq!(
            checker
                .newer_by_date_tagged("foo", "2.0", "1.9", &filter)
                .unwrap(),
            None
        );
    }

    fn full_github_page(tag_prefix: &str) -> String {
        let rows: Vec<String> = (0..100)
            .map(|i| {
                format!(
                    r#"{{"tag_name": "{tag_prefix}{i}.0", "draft": false, "prerelease": false}}"#
                )
            })
            .collect();
        format!("[{}]", rows.join(","))
    }

    #[test]
    fn github_prerelease_and_draft_do_not_confirm() {
        // A prerelease or draft release is not a stable upstream
        // release: it never confirms a candidate, and its date
        // never stands in for the stable release date.
        let body = r#"[
            {"tag_name": "v2.0", "draft": false, "prerelease": true, "published_at": "2024-01-15T10:30:00Z"},
            {"tag_name": "v1.9", "prerelease": false, "draft": true, "published_at": "2023-05-01T00:00:00Z"}
        ]"#;
        assert!(!github_has_release(body, "2.0").unwrap());
        assert!(!github_has_release(body, "1.9").unwrap());
        assert_eq!(github_release_date(body, "2.0").unwrap(), None);
        // A stable release for the same version still confirms.
        let body = r#"[
            {"tag_name": "v2.0", "draft": false, "prerelease": true},
            {"tag_name": "v2.0", "prerelease": false, "draft": false}
        ]"#;
        assert!(github_has_release(body, "2.0").unwrap());
    }

    #[test]
    fn github_confirm_reads_past_the_first_page() {
        // The matching release sits past the first 100: a
        // first-page-only read reports it absent.
        let http = FakeHttpClient::new()
            .with(
                "https://api.github.com/repos/owner/foo/releases?per_page=100",
                &full_github_page("v9."),
            )
            .with(
                "https://api.github.com/repos/owner/foo/releases?per_page=100&page=2",
                r#"[{"tag_name": "v2.0", "draft": false, "prerelease": false}]"#,
            );
        let checker = GithubReleasesChecker::new(&http, "owner/foo");
        assert!(checker.confirm("foo", "2.0").unwrap());
        assert_eq!(http.gets().len(), 2);
    }

    #[test]
    fn github_confirm_truncated_list_is_an_error_not_absent() {
        // Every page up to the cap arrives full with no match:
        // the list is truncated, so absence is unproven — an
        // error, never a clean "no release".
        let mut http = FakeHttpClient::new();
        for page in 1..=10 {
            let url = if page == 1 {
                "https://api.github.com/repos/owner/foo/releases?per_page=100".to_string()
            } else {
                format!("https://api.github.com/repos/owner/foo/releases?per_page=100&page={page}")
            };
            http = http.with(&url, &full_github_page("v9."));
        }
        let checker = GithubReleasesChecker::new(&http, "owner/foo");
        assert!(checker.confirm("foo", "2.0").is_err());
        assert_eq!(http.gets().len(), 10);
    }

    #[test]
    fn github_newer_by_date_reads_dates_across_pages() {
        let page1 = full_github_page("v9.");
        let http = FakeHttpClient::new()
            .with(
                "https://api.github.com/repos/owner/foo/releases?per_page=100",
                &page1,
            )
            .with(
                "https://api.github.com/repos/owner/foo/releases?per_page=100&page=2",
                r#"[
                    {"tag_name": "v2.0", "draft": false, "prerelease": false, "published_at": "2009-01-15T00:00:00Z"},
                    {"tag_name": "v1.9", "draft": false, "prerelease": false, "published_at": "2021-06-01T00:00:00Z"}
                ]"#,
            );
        let checker = GithubReleasesChecker::new(&http, "owner/foo");
        assert_eq!(
            checker.newer_by_date("foo", "2.0", "1.9").unwrap(),
            Some(false)
        );
    }

    #[test]
    fn gitlab_confirm_reads_past_the_first_page() {
        let rows: Vec<String> = (0..100)
            .map(|i| format!(r#"{{"name": "v9.{i}.0"}}"#))
            .collect();
        let page1 = format!("[{}]", rows.join(","));
        let http = FakeHttpClient::new().with(GITLAB_TAGS_URL, &page1).with(
            "https://gitlab.com/api/v4/projects/group%2Ffoo/repository/tags?per_page=100&page=2",
            r#"[{"name": "v2.0"}]"#,
        );
        let checker = GitlabTagsChecker::new(&http, "gitlab.com", "group/foo");
        assert!(checker.confirm("foo", "2.0").unwrap());
        assert_eq!(http.gets().len(), 2);
    }

    fn github_page_url(page: u32) -> String {
        if page == 1 {
            "https://api.github.com/repos/owner/foo/releases?per_page=100".to_string()
        } else {
            format!("https://api.github.com/repos/owner/foo/releases?per_page=100&page={page}")
        }
    }

    fn gitlab_page_url(page: u32) -> String {
        if page == 1 {
            GITLAB_TAGS_URL.to_string()
        } else {
            format!(
                "https://gitlab.com/api/v4/projects/group%2Ffoo/repository/tags?per_page=100&page={page}"
            )
        }
    }

    fn full_gitlab_page(tag_prefix: &str) -> String {
        let rows: Vec<String> = (0..100)
            .map(|i| {
                format!(
                    r#"{{"name": "{tag_prefix}{i}.0", "commit": {{"committed_date": "2020-01-01T00:00:00Z"}}}}"#
                )
            })
            .collect();
        format!("[{}]", rows.join(","))
    }

    #[test]
    fn github_confirm_and_date_veto_share_pages() {
        // One package check confirms, then date-vetoes: both
        // scans read the same pages, so the second scan reuses
        // the first instead of re-reading the forge. The bound
        // for the whole check is the page cap, not twice it.
        let http = FakeHttpClient::new()
            .with(&github_page_url(1), &full_github_page("v9."))
            .with(
                &github_page_url(2),
                r#"[
                    {"tag_name": "v2.0", "draft": false, "prerelease": false, "published_at": "2009-01-15T00:00:00Z"},
                    {"tag_name": "v1.9", "draft": false, "prerelease": false, "published_at": "2021-06-01T00:00:00Z"}
                ]"#,
            );
        let checker = GithubReleasesChecker::new(&http, "owner/foo");
        assert!(checker.confirm("foo", "2.0").unwrap());
        assert_eq!(http.gets().len(), 2);
        assert_eq!(
            checker.newer_by_date("foo", "2.0", "1.9").unwrap(),
            Some(false)
        );
        assert_eq!(http.gets().len(), 2);
        assert!(http.gets().len() <= MAX_UPSTREAM_PAGES as usize);
    }

    #[test]
    fn github_tagged_confirm_and_date_share_pages_and_skip_prereleases() {
        // The tagged path: a prerelease on the tracked stream
        // neither confirms nor dates; the stable release past
        // page 1 does both, and the date scan reuses the
        // confirmation pages.
        let mut rows: Vec<String> = (0..99)
            .map(|i| {
                format!(r#"{{"tag_name": "rust-v9.{i}.0", "draft": false, "prerelease": false}}"#)
            })
            .collect();
        rows.push(
            r#"{"tag_name": "rust-v2.0", "draft": false, "prerelease": true, "published_at": "2025-01-01T00:00:00Z"}"#
                .to_string(),
        );
        let page1 = format!("[{}]", rows.join(","));
        let http = FakeHttpClient::new()
            .with(
                "https://api.github.com/repos/owner/rust/releases?per_page=100",
                &page1,
            )
            .with(
                "https://api.github.com/repos/owner/rust/releases?per_page=100&page=2",
                r#"[
                    {"tag_name": "rust-v2.0", "draft": false, "prerelease": false, "published_at": "2009-01-15T00:00:00Z"},
                    {"tag_name": "rust-v1.9", "draft": false, "prerelease": false, "published_at": "2021-06-01T00:00:00Z"}
                ]"#,
            );
        let checker = GithubReleasesChecker::new(&http, "owner/rust");
        let filter = TagFilter::Prefix("rust-v".to_string());
        assert!(checker.confirm_tagged("rust", "2.0", &filter).unwrap());
        assert_eq!(http.gets().len(), 2);
        assert_eq!(
            checker
                .newer_by_date_tagged("rust", "2.0", "1.9", &filter)
                .unwrap(),
            Some(false)
        );
        assert_eq!(http.gets().len(), 2);
    }

    #[test]
    fn github_full_cap_is_unknown_for_both_scans_within_one_bound() {
        // Every page full, no match: confirmation is unknown
        // (an error, never absent), the date scan is unknown
        // the same way, and together they read the cap once.
        let mut http = FakeHttpClient::new();
        for page in 1..=MAX_UPSTREAM_PAGES {
            http = http.with(&github_page_url(page), &full_github_page("v9."));
        }
        let checker = GithubReleasesChecker::new(&http, "owner/foo");
        assert!(checker.confirm("foo", "2.0").is_err());
        assert_eq!(http.gets().len(), MAX_UPSTREAM_PAGES as usize);
        assert!(checker.newer_by_date("foo", "2.0", "1.9").is_err());
        assert_eq!(http.gets().len(), MAX_UPSTREAM_PAGES as usize);
    }

    #[test]
    fn github_short_page_absence_is_shared() {
        // A short final page proves absence: confirmation
        // reads false, the date scan finds no dates, and the
        // pages are read once.
        let http = FakeHttpClient::new()
            .with(&github_page_url(1), &full_github_page("v9."))
            .with(
                &github_page_url(2),
                r#"[{"tag_name": "v1.9", "draft": false, "prerelease": false}]"#,
            );
        let checker = GithubReleasesChecker::new(&http, "owner/foo");
        assert!(!checker.confirm("foo", "2.0").unwrap());
        assert_eq!(checker.newer_by_date("foo", "2.0", "1.9").unwrap(), None);
        assert_eq!(http.gets().len(), 2);
    }

    #[test]
    fn gitlab_confirm_and_date_veto_share_pages() {
        let http = FakeHttpClient::new()
            .with(&gitlab_page_url(1), &full_gitlab_page("v9."))
            .with(
                &gitlab_page_url(2),
                r#"[
                    {"name": "v2.0", "commit": {"committed_date": "2009-01-15T00:00:00Z"}},
                    {"name": "v1.9", "commit": {"committed_date": "2021-06-01T00:00:00Z"}}
                ]"#,
            );
        let checker = GitlabTagsChecker::new(&http, "gitlab.com", "group/foo");
        assert!(checker.confirm("foo", "2.0").unwrap());
        assert_eq!(http.gets().len(), 2);
        assert_eq!(
            checker.newer_by_date("foo", "2.0", "1.9").unwrap(),
            Some(false)
        );
        assert_eq!(http.gets().len(), 2);
        assert!(http.gets().len() <= MAX_UPSTREAM_PAGES as usize);
    }

    #[test]
    fn gitlab_tagged_confirm_and_date_share_pages() {
        let http = FakeHttpClient::new()
            .with(&gitlab_page_url(1), &full_gitlab_page("rust-v9."))
            .with(
                &gitlab_page_url(2),
                r#"[
                    {"name": "rust-v2.0", "commit": {"committed_date": "2009-01-15T00:00:00Z"}},
                    {"name": "rust-v1.9", "commit": {"committed_date": "2021-06-01T00:00:00Z"}}
                ]"#,
            );
        let checker = GitlabTagsChecker::new(&http, "gitlab.com", "group/foo");
        let filter = TagFilter::Prefix("rust-v".to_string());
        assert!(checker.confirm_tagged("foo", "2.0", &filter).unwrap());
        assert_eq!(http.gets().len(), 2);
        assert_eq!(
            checker
                .newer_by_date_tagged("foo", "2.0", "1.9", &filter)
                .unwrap(),
            Some(false)
        );
        assert_eq!(http.gets().len(), 2);
    }

    #[test]
    fn gitlab_full_cap_and_short_page_bounds() {
        // Full at the cap: unknown for both scans, cap read
        // once. Short final page: absence proven, read once.
        let mut http = FakeHttpClient::new();
        for page in 1..=MAX_UPSTREAM_PAGES {
            http = http.with(&gitlab_page_url(page), &full_gitlab_page("v9."));
        }
        let checker = GitlabTagsChecker::new(&http, "gitlab.com", "group/foo");
        assert!(checker.confirm("foo", "2.0").is_err());
        assert!(checker.newer_by_date("foo", "2.0", "1.9").is_err());
        assert_eq!(http.gets().len(), MAX_UPSTREAM_PAGES as usize);

        let http = FakeHttpClient::new()
            .with(&gitlab_page_url(1), &full_gitlab_page("v9."))
            .with(&gitlab_page_url(2), r#"[{"name": "v1.9"}]"#);
        let checker = GitlabTagsChecker::new(&http, "gitlab.com", "group/foo");
        assert!(!checker.confirm("foo", "2.0").unwrap());
        assert_eq!(checker.newer_by_date("foo", "2.0", "1.9").unwrap(), None);
        assert_eq!(http.gets().len(), 2);
    }

    #[test]
    fn github_undated_match_stops_the_date_scan() {
        // Both versions match on a full first page, but one
        // carries no published_at: its date is unknown (None),
        // not unproven absence — no further page is read, and a
        // later duplicate cannot supply a different date.
        let page = |extra: &[&str]| {
            let mut rows: Vec<String> = (0..100 - extra.len())
                .map(|i| {
                    format!(r#"{{"tag_name": "v9.{i}.0", "draft": false, "prerelease": false}}"#)
                })
                .collect();
            rows.extend(extra.iter().map(|row| row.to_string()));
            format!("[{}]", rows.join(","))
        };
        // Candidate undated, duplicate dated newer than current.
        let http = FakeHttpClient::new().with(
            &github_page_url(1),
            &page(&[
                r#"{"tag_name": "v2.0", "draft": false, "prerelease": false}"#,
                r#"{"tag_name": "v2.0", "draft": false, "prerelease": false, "published_at": "2025-01-15T00:00:00Z"}"#,
                r#"{"tag_name": "v1.9", "draft": false, "prerelease": false, "published_at": "2021-06-01T00:00:00Z"}"#,
            ]),
        );
        let checker = GithubReleasesChecker::new(&http, "owner/foo");
        assert_eq!(checker.newer_by_date("foo", "2.0", "1.9").unwrap(), None);
        assert_eq!(http.gets().len(), 1);
        // Current undated, duplicate dated older than candidate.
        let http = FakeHttpClient::new().with(
            &github_page_url(1),
            &page(&[
                r#"{"tag_name": "v2.0", "draft": false, "prerelease": false, "published_at": "2025-01-15T00:00:00Z"}"#,
                r#"{"tag_name": "v1.9", "draft": false, "prerelease": false}"#,
                r#"{"tag_name": "v1.9", "draft": false, "prerelease": false, "published_at": "2021-06-01T00:00:00Z"}"#,
            ]),
        );
        let checker = GithubReleasesChecker::new(&http, "owner/foo");
        assert_eq!(checker.newer_by_date("foo", "2.0", "1.9").unwrap(), None);
        assert_eq!(http.gets().len(), 1);
    }

    #[test]
    fn gitlab_undated_match_stops_the_date_scan() {
        // The GitLab twin: a matching tag with no committed_date
        // is matched-but-undated — unknown date, no further
        // page, and a later duplicate cannot supply a date.
        let page = |extra: &[&str]| {
            let mut rows: Vec<String> = (0..100 - extra.len())
                .map(|i| format!(r#"{{"name": "v9.{i}.0"}}"#))
                .collect();
            rows.extend(extra.iter().map(|row| row.to_string()));
            format!("[{}]", rows.join(","))
        };
        // Candidate undated, duplicate dated newer than current.
        let http = FakeHttpClient::new().with(
            &gitlab_page_url(1),
            &page(&[
                r#"{"name": "v2.0", "commit": {}}"#,
                r#"{"name": "v2.0", "commit": {"committed_date": "2025-01-15T00:00:00Z"}}"#,
                r#"{"name": "v1.9", "commit": {"committed_date": "2021-06-01T00:00:00Z"}}"#,
            ]),
        );
        let checker = GitlabTagsChecker::new(&http, "gitlab.com", "group/foo");
        assert_eq!(checker.newer_by_date("foo", "2.0", "1.9").unwrap(), None);
        assert_eq!(http.gets().len(), 1);
        // Current undated, duplicate dated older than candidate.
        let http = FakeHttpClient::new().with(
            &gitlab_page_url(1),
            &page(&[
                r#"{"name": "v2.0", "commit": {"committed_date": "2025-01-15T00:00:00Z"}}"#,
                r#"{"name": "v1.9"}"#,
                r#"{"name": "v1.9", "commit": {"committed_date": "2021-06-01T00:00:00Z"}}"#,
            ]),
        );
        let checker = GitlabTagsChecker::new(&http, "gitlab.com", "group/foo");
        assert_eq!(checker.newer_by_date("foo", "2.0", "1.9").unwrap(), None);
        assert_eq!(http.gets().len(), 1);
    }

    #[test]
    fn github_date_scan_extends_the_confirmation_cache() {
        // Confirmation matches on a full first page and stops;
        // the date scan needs the current version on page 2, so
        // it extends the cache by exactly that page.
        let mut rows: Vec<String> = (0..99)
            .map(|i| format!(r#"{{"tag_name": "v9.{i}.0", "draft": false, "prerelease": false}}"#))
            .collect();
        rows.push(r#"{"tag_name": "v2.0", "draft": false, "prerelease": false, "published_at": "2009-01-15T00:00:00Z"}"#.to_string());
        let page1 = format!("[{}]", rows.join(","));
        let http = FakeHttpClient::new()
            .with(&github_page_url(1), &page1)
            .with(
                &github_page_url(2),
                r#"[{"tag_name": "v1.9", "draft": false, "prerelease": false, "published_at": "2021-06-01T00:00:00Z"}]"#,
            );
        let checker = GithubReleasesChecker::new(&http, "owner/foo");
        assert!(checker.confirm("foo", "2.0").unwrap());
        assert_eq!(http.gets().len(), 1);
        assert_eq!(
            checker.newer_by_date("foo", "2.0", "1.9").unwrap(),
            Some(false)
        );
        assert_eq!(http.gets().len(), 2);
        assert!(http.gets().len() <= MAX_UPSTREAM_PAGES as usize);
    }

    #[test]
    fn gitlab_date_scan_extends_the_confirmation_cache() {
        let mut rows: Vec<String> = (0..99)
            .map(|i| format!(r#"{{"name": "v9.{i}.0"}}"#))
            .collect();
        rows.push(
            r#"{"name": "v2.0", "commit": {"committed_date": "2009-01-15T00:00:00Z"}}"#.to_string(),
        );
        let page1 = format!("[{}]", rows.join(","));
        let http = FakeHttpClient::new()
            .with(&gitlab_page_url(1), &page1)
            .with(
                &gitlab_page_url(2),
                r#"[{"name": "v1.9", "commit": {"committed_date": "2021-06-01T00:00:00Z"}}]"#,
            );
        let checker = GitlabTagsChecker::new(&http, "gitlab.com", "group/foo");
        assert!(checker.confirm("foo", "2.0").unwrap());
        assert_eq!(http.gets().len(), 1);
        assert_eq!(
            checker.newer_by_date("foo", "2.0", "1.9").unwrap(),
            Some(false)
        );
        assert_eq!(http.gets().len(), 2);
        assert!(http.gets().len() <= MAX_UPSTREAM_PAGES as usize);
    }
}
