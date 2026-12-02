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
    /// the request). Dot-only segments (`.`, `..`) are rejected too:
    /// they pass the charset check but fail the repository-name check.
    fn releases_url(&self) -> Result<String, HttpError> {
        let segments: Vec<&str> = self.repo.split('/').collect();
        let valid = segments.len() == 2
            && segments.iter().all(|seg| {
                !seg.is_empty()
                    && !seg.chars().all(|ch| ch == '.')
                    && seg
                        .chars()
                        .all(|ch| ch.is_ascii_alphanumeric() || ch == '-' || ch == '_' || ch == '.')
            });
        if !valid {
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
        match (candidate_date, current_date) {
            (Some(candidate), Some(current)) => {
                match (
                    parse_rfc3339_to_epoch(&candidate),
                    parse_rfc3339_to_epoch(&current),
                ) {
                    (Some(candidate), Some(current)) => Ok(Some(candidate > current)),
                    // An unparsable date is no date: no verdict.
                    _ => Ok(None),
                }
            }
            // Either version undated: no verdict.
            _ => Ok(None),
        }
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
}
