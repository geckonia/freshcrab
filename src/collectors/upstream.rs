//! Direct upstream confirmation.
//!
//! A candidate version is confirmed against the upstream source itself,
//! not just an aggregator. The check is: does the upstream project have
//! a release (or tag) for exactly this version?
//!
//! [`GithubReleasesChecker`] implements the check for projects hosted on
//! GitHub: it lists the repository releases via the GitHub API and looks
//! for a tag whose version (leading `v` stripped) equals the candidate
//! (by RPM comparison). The repository (owner/repo) is supplied per
//! package by the caller; the package name plays no part in it.

use crate::http::{HttpClient, HttpError};
use crate::validate::is_owner_repo;
use crate::version::{parse_rfc3339_to_epoch, rpmvercmp};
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
    /// leading `v` stripped, compared with RPM comparison. A regex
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
        let rest = rest.strip_prefix('v').unwrap_or(rest);
        rpmvercmp(rest, version) == Ordering::Equal
    }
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
    #[serde(default)]
    tag_name: String,
    /// When the release was published (RFC 3339). Absent on old
    /// releases and on draft releases.
    #[serde(default)]
    published_at: Option<String>,
}

/// The release whose tag matches `version` (leading `v` stripped,
/// compared with RPM comparison), if any.
fn matching_release<'a>(releases: &'a [GithubRelease], version: &str) -> Option<&'a GithubRelease> {
    releases.iter().find(|release| {
        let tag = release
            .tag_name
            .strip_prefix('v')
            .unwrap_or(&release.tag_name);
        rpmvercmp(tag, version) == Ordering::Equal
    })
}

/// Parse a GitHub releases list and check whether any tag matches
/// `version` (leading `v` stripped, compared with RPM comparison).
/// A body that fails to parse is an error, never a non-match: a
/// 200-with-garbage must fail the confirm, not read as "no release".
pub fn github_has_release(body: &str, version: &str) -> Result<bool, HttpError> {
    let releases: Vec<GithubRelease> = serde_json::from_str(body)
        .map_err(|e| HttpError::Other(format!("invalid GitHub releases response: {e}")))?;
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
        .find(|release| filter.version_on_stream(&release.tag_name, version))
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
    let releases: Vec<GithubRelease> = serde_json::from_str(body)
        .map_err(|e| HttpError::Other(format!("invalid GitHub releases response: {e}")))?;
    Ok(matching_tagged_release(&releases, version, filter).is_some())
}

/// The release date (`published_at`) of the release whose tag matches
/// `version`, or None when there is no such release or it carries no
/// date. A body that fails to parse is an error, never a missing
/// date: a 200-with-garbage must fail the date check, not degrade
/// both dates to None and fall back to the string verdict.
pub fn github_release_date(body: &str, version: &str) -> Result<Option<String>, HttpError> {
    let releases: Vec<GithubRelease> = serde_json::from_str(body)
        .map_err(|e| HttpError::Other(format!("invalid GitHub releases response: {e}")))?;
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
    let releases: Vec<GithubRelease> = serde_json::from_str(body)
        .map_err(|e| HttpError::Other(format!("invalid GitHub releases response: {e}")))?;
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
}

impl<'a> GithubReleasesChecker<'a> {
    pub fn new(http: &'a dyn HttpClient, repo: &str) -> Self {
        GithubReleasesChecker {
            http,
            repo: repo.to_string(),
        }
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
    fn releases_url(&self) -> Result<String, HttpError> {
        if !is_owner_repo(&self.repo) {
            return Err(HttpError::Other(format!(
                "invalid GitHub repository: {:?}",
                self.repo
            )));
        }
        Ok(format!(
            "https://api.github.com/repos/{}/releases?per_page=100",
            self.repo
        ))
    }
}

impl<'a> UpstreamChecker for GithubReleasesChecker<'a> {
    fn confirm(&self, _package: &str, version: &str) -> Result<bool, HttpError> {
        let url = self.releases_url()?;
        let body = self.http.get(&url)?;
        github_has_release(&body, version)
    }

    fn confirm_tagged(
        &self,
        _package: &str,
        version: &str,
        filter: &TagFilter,
    ) -> Result<bool, HttpError> {
        let url = self.releases_url()?;
        let body = self.http.get(&url)?;
        github_has_tagged_release(&body, version, filter)
    }

    fn newer_by_date(
        &self,
        _package: &str,
        candidate: &str,
        current: &str,
    ) -> Result<Option<bool>, HttpError> {
        // One fetch serves both dates: the list holds every release
        // with its tag and publication date.
        let url = self.releases_url()?;
        let body = self.http.get(&url)?;
        let candidate_date = github_release_date(&body, candidate)?;
        let current_date = github_release_date(&body, current)?;
        Ok(newer_by_dates(candidate_date, current_date))
    }

    fn newer_by_date_tagged(
        &self,
        _package: &str,
        candidate: &str,
        current: &str,
        filter: &TagFilter,
    ) -> Result<Option<bool>, HttpError> {
        // Same one-fetch shape, but both dates come from the
        // tagged stream: the untagged lookup strips only a leading
        // `v`, so it never finds a prefixed tag like `rust-v2.0`
        // and the date veto silently never fired for tag-tracked
        // packages.
        let url = self.releases_url()?;
        let body = self.http.get(&url)?;
        let candidate_date = github_release_date_tagged(&body, candidate, filter)?;
        let current_date = github_release_date_tagged(&body, current, filter)?;
        Ok(newer_by_dates(candidate_date, current_date))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::http::FakeHttpClient;

    const FIXTURE: &str = r#"[
        {"tag_name": "v2.0"},
        {"tag_name": "v1.9"},
        {"tag_name": "2.0.1"}
    ]"#;

    #[test]
    fn tag_with_v_prefix_matches() {
        assert!(github_has_release(FIXTURE, "2.0").unwrap());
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
    fn tagged_release_needs_the_stream_prefix() {
        let filter = TagFilter::Prefix("rust-v".to_string());
        assert!(github_has_tagged_release(
            r#"[{"tag_name": "rust-v2.0"}, {"tag_name": "rusty-v8-2.0"}]"#,
            "2.0",
            &filter
        )
        .unwrap());
        // The sibling tag alone never names the version.
        assert!(
            !github_has_tagged_release(r#"[{"tag_name": "rusty-v8-2.0"}]"#, "2.0", &filter)
                .unwrap()
        );
        // A `v` after the prefix is stripped, like the untagged path.
        assert!(
            github_has_tagged_release(r#"[{"tag_name": "rust-vv2.0"}]"#, "2.0", &filter).unwrap()
        );
    }

    #[test]
    fn tagged_release_regex_matches_the_stream_prefix() {
        let filter = TagFilter::Regex(regex::Regex::new("^rust-v").unwrap());
        assert!(
            github_has_tagged_release(r#"[{"tag_name": "rust-v2.0"}]"#, "2.0", &filter).unwrap()
        );
        // The sibling tag does not match the stream.
        assert!(
            !github_has_tagged_release(r#"[{"tag_name": "rusty-v8-2.0"}]"#, "2.0", &filter)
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
        {"tag_name": "v2.0", "published_at": "2024-01-15T10:30:00Z"},
        {"tag_name": "v1.9", "published_at": "2023-05-01T00:00:00Z"},
        {"tag_name": "2.0.1"}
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
            {"tag_name": "v0.12", "published_at": "2009-01-15T00:00:00Z"},
            {"tag_name": "v0.8.2", "published_at": "2021-06-01T00:00:00Z"}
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
            {"tag_name": "v2.0", "published_at": "2024-01-15T10:30:00Z"},
            {"tag_name": "v1.9", "published_at": "2024-01-15T10:30:00Z"}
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
            {"tag_name": "v2.0", "published_at": "yesterday"},
            {"tag_name": "v1.9", "published_at": "2023-05-01T00:00:00Z"}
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
        // tags at all (it strips only a leading `v`), so it
        // returns no verdict -- the tagged lookup is what makes
        // the veto fire for tag-tracked packages.
        let body = r#"[
            {"tag_name": "rust-v2.0", "published_at": "2009-01-15T00:00:00Z"},
            {"tag_name": "rust-v1.9", "published_at": "2021-06-01T00:00:00Z"}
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
            {"tag_name": "rust-v2.0", "published_at": "2024-01-15T00:00:00Z"},
            {"tag_name": "rust-v1.9", "published_at": "2023-05-01T00:00:00Z"}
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
            {"tag_name": "rusty-v8-2.0", "published_at": "2024-01-15T00:00:00Z"},
            {"tag_name": "rust-v1.9", "published_at": "2023-05-01T00:00:00Z"}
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

    #[test]
    fn regex_filter_match_must_start_at_the_tag() {
        // An unanchored pattern behaves as if anchored: it never
        // matches mid-tag, so `rust-v` matches `rust-v2.0` but
        // not `my-rust-v2.0`.
        let filter = TagFilter::Regex(regex::Regex::new("rust-v").unwrap());
        assert!(filter.version_on_stream("rust-v2.0", "2.0"));
        assert!(!filter.version_on_stream("my-rust-v2.0", "2.0"));
    }
}
