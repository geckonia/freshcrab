//! crates.io collector (registry-driven).
//!
//! Endpoint: `GET https://crates.io/api/v1/crates/<name>` returns a JSON
//! object with `crate.max_stable_version` (the newest non-pre-release)
//! and a `versions` list carrying each version's `num`, `yanked` flag
//! and `created_at`. A `max_stable_version` that is itself a
//! pre-release, or missing from the versions list, falls back to the
//! newest dated stable version (the skill's `probe_crates` rule); when
//! no stable version exists there is no candidate. Yanked versions
//! never count.
//!
//! Only used where `Source0` needs it (see
//! `crate::collectors::source0`): the package name is the registry
//! name from the `Source0` URL.

use crate::collectors::{
    Candidate, Collector, VersionOutcome, encode_path, is_semver_prerelease_version,
};
use crate::http::{HttpClient, HttpError};
use crate::version::{parse_rfc3339_to_epoch, rpmvercmp};
use serde::Deserialize;

pub const CRATES_API: &str = "https://crates.io/api/v1/crates";

#[derive(Debug, Deserialize)]
struct CratesResponse {
    #[serde(rename = "crate")]
    krate: CratesCrate,
    // Required: a body with no `versions` key is a shape change,
    // not an empty result — without it a `max_stable_version`
    // would be silently discarded and the read would come back a
    // clean miss (the Anitya `items` rule).
    versions: Vec<CratesVersion>,
}

#[derive(Debug, Deserialize)]
struct CratesCrate {
    name: String,
    #[serde(default)]
    max_stable_version: Option<String>,
    #[serde(default)]
    newest_version: Option<String>,
    #[serde(default)]
    max_version: Option<String>,
}

#[derive(Debug, Deserialize)]
struct CratesVersion {
    num: String,
    #[serde(default)]
    yanked: bool,
    #[serde(default)]
    created_at: Option<String>,
}

/// Parse a crates.io crate response. Returns the latest stable version,
/// or `NoStable` when the crate exists but has no stable version at
/// all — a prerelease-only or all-yanked crate is
/// present-but-no-stable, never a miss (see `VersionOutcome`). A body that
/// fails to parse, or is structurally incomplete (no `versions` key,
/// or an empty versions list), is an error, never a miss: a
/// 200-with-garbage must read Lost, not NotFound (see
/// `collect_outcomes`). Tolerated boundary: a fully-shaped body whose
/// versions carry no `created_at` still reads as
/// present-but-no-stable (`NoStable`, which vetoes the fallback)
/// when the preferred version is unusable — per-version dates are
/// tolerated as absent by the date fallback, so a dateless response
/// is indistinguishable from a crate with no dated stable version.
pub fn parse_crates_response(body: &str, package: &str) -> Result<VersionOutcome, HttpError> {
    let response: CratesResponse = serde_json::from_str(body)
        .map_err(|e| HttpError::Other(format!("invalid crates.io response: {e}")))?;
    if !response.krate.name.eq_ignore_ascii_case(package) {
        return Err(HttpError::Other(format!(
            "invalid crates.io response: name {} does not match {package}",
            response.krate.name
        )));
    }
    // A crate with no versions at all is structurally incomplete:
    // a real crate always lists at least one version, so an empty
    // list is a malformed 200, not a no-stable miss — and without
    // it the `max_stable_version` above would be discarded.
    if response.versions.is_empty() {
        return Err(HttpError::Other(
            "invalid crates.io response: empty versions".to_string(),
        ));
    }
    // Live versions only: a yanked version is not consumable.
    let live: Vec<&CratesVersion> = response
        .versions
        .iter()
        .filter(|version| !version.yanked)
        .collect();
    let preferred = response
        .krate
        .max_stable_version
        .or(response.krate.newest_version)
        .or(response.krate.max_version)
        .map(|version| version.trim().to_string())
        .filter(|version| !version.is_empty());
    if let Some(version) = preferred.filter(|version| {
        !is_semver_prerelease_version(version) && live.iter().any(|live| live.num == *version)
    }) {
        return Ok(VersionOutcome::Found(Candidate {
            collector: "crates",
            version,
            multi_source: false,
        }));
    }
    // The preferred version is a pre-release, yanked, or missing from
    // the versions list: the newest dated stable version is the latest
    // stable instead.
    let mut dated: Vec<(i64, String)> = live
        .iter()
        .filter(|version| !version.num.trim().is_empty())
        .filter(|version| !is_semver_prerelease_version(&version.num))
        .filter_map(|version| {
            let date = version.created_at.as_deref()?;
            let epoch = parse_rfc3339_to_epoch(date)?;
            Some((epoch, version.num.clone()))
        })
        .collect();
    dated.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| rpmvercmp(&a.1, &b.1)));
    match dated.pop() {
        Some((_, version)) => Ok(VersionOutcome::Found(Candidate {
            collector: "crates",
            version,
            multi_source: false,
        })),
        // No dated stable version: the versions list is non-empty
        // (an empty list reads Lost above), so the crate exists —
        // present-but-no-stable, not a miss.
        None => Ok(VersionOutcome::NoStable),
    }
}

pub struct CratesCollector<'a> {
    http: &'a dyn HttpClient,
}

impl<'a> CratesCollector<'a> {
    pub fn new(http: &'a dyn HttpClient) -> Self {
        CratesCollector { http }
    }
}

impl<'a> Collector for CratesCollector<'a> {
    fn name(&self) -> &'static str {
        "crates"
    }

    fn latest_version(&self, package: &str) -> Result<VersionOutcome, HttpError> {
        // Only registry-named packages reach this collector; the
        // caller maps the Source0 URL to the crate name. Here the
        // package is already the crate name.
        let url = format!("{CRATES_API}/{}", encode_path(package));
        // A 404 is a fact about the registry, not a loss: the crate
        // is unknown there. Only Repology, PyPI, npm and crates.io map
        // a 404 to `NotFound` — a 404 on Anitya or Distrowatch means
        // the endpoint or table is gone, so it reads Lost (see
        // `collect_outcomes`). A 200 with no stable version is not a
        // 404: the parse returns `NoStable` for that.
        match self.http.get(&url) {
            Ok(body) => parse_crates_response(&body, package),
            Err(e) if e.is_not_found() => Ok(VersionOutcome::NotFound),
            Err(e) => Err(e),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn max_stable_version_extracted() {
        let body = r#"{
            "crate": {"name": "foo", "max_stable_version": "2.0.0", "newest_version": "2.0.0", "max_version": "2.0.0"},
            "versions": [
                {"num": "1.0.0", "yanked": false, "created_at": "2022-01-01T00:00:00Z"},
                {"num": "2.0.0", "yanked": false, "created_at": "2024-01-15T10:30:00Z"}
            ]
        }"#;
        let candidate = parse_crates_response(body, "foo")
            .unwrap()
            .candidate()
            .unwrap();
        assert_eq!(candidate.version, "2.0.0");
        assert_eq!(candidate.collector, "crates");
    }

    #[test]
    fn max_stable_wins_over_later_dated_backport() {
        // `max_stable_version` is 2.0.0; 1.9.1 is a backport
        // dated later. The preferred stable must win, like npm's
        // `dist-tags.latest`: the dated fallback only runs when
        // the preferred version is unusable.
        let body = r#"{
            "crate": {"name": "foo", "max_stable_version": "2.0.0"},
            "versions": [
                {"num": "1.9.1", "yanked": false, "created_at": "2024-06-01T00:00:00Z"},
                {"num": "2.0.0", "yanked": false, "created_at": "2024-01-15T10:30:00Z"}
            ]
        }"#;
        let candidate = parse_crates_response(body, "foo")
            .unwrap()
            .candidate()
            .unwrap();
        assert_eq!(candidate.version, "2.0.0");
    }

    #[test]
    fn stable_preferred_absent_from_versions_falls_back_to_dated_stable() {
        // A stable `max_stable_version` absent from the versions
        // list was never published: the dated fallback returns
        // the newest dated stable instead of queueing an
        // unpublished version.
        let body = r#"{
            "crate": {"name": "foo", "max_stable_version": "2.0.0"},
            "versions": [
                {"num": "1.0.0", "yanked": false, "created_at": "2022-01-01T00:00:00Z"},
                {"num": "1.9.1", "yanked": false, "created_at": "2024-06-01T00:00:00Z"}
            ]
        }"#;
        let candidate = parse_crates_response(body, "foo")
            .unwrap()
            .candidate()
            .unwrap();
        assert_eq!(candidate.version, "1.9.1");
    }

    #[test]
    fn prerelease_preferred_falls_back_to_newest_dated_stable() {
        let body = r#"{
            "crate": {"name": "foo", "max_stable_version": "3.0.0-beta.1", "newest_version": "3.0.0-beta.1"},
            "versions": [
                {"num": "1.0.0", "yanked": false, "created_at": "2022-01-01T00:00:00Z"},
                {"num": "2.0.0", "yanked": false, "created_at": "2024-01-15T10:30:00Z"},
                {"num": "3.0.0-beta.1", "yanked": false, "created_at": "2024-06-01T00:00:00Z"}
            ]
        }"#;
        let candidate = parse_crates_response(body, "foo")
            .unwrap()
            .candidate()
            .unwrap();
        assert_eq!(candidate.version, "2.0.0");
    }

    #[test]
    fn yanked_versions_never_count() {
        let body = r#"{
            "crate": {"name": "foo", "max_stable_version": "2.0.0"},
            "versions": [
                {"num": "1.0.0", "yanked": false, "created_at": "2022-01-01T00:00:00Z"},
                {"num": "2.0.0", "yanked": true, "created_at": "2024-01-15T10:30:00Z"}
            ]
        }"#;
        // The preferred version is yanked: the newest dated live
        // stable is 1.0.0.
        let candidate = parse_crates_response(body, "foo")
            .unwrap()
            .candidate()
            .unwrap();
        assert_eq!(candidate.version, "1.0.0");
    }

    #[test]
    fn no_stable_version_is_no_stable() {
        // A prerelease-only crate is present-but-no-stable: the
        // crate exists on crates.io, so it must never read as a
        // miss.
        let body = r#"{
            "crate": {"name": "foo", "max_stable_version": "3.0.0-beta.1"},
            "versions": [
                {"num": "3.0.0-beta.1", "yanked": false, "created_at": "2024-06-01T00:00:00Z"}
            ]
        }"#;
        assert_eq!(
            parse_crates_response(body, "foo").unwrap(),
            VersionOutcome::NoStable
        );
    }

    #[test]
    fn same_second_tie_breaks_by_version_not_string() {
        // `9.0.0` sorts after `10.0.0` lexicographically; version
        // order must win the tie.
        let body = r#"{
            "crate": {"name": "foo", "max_stable_version": "11.0.0-beta.1"},
            "versions": [
                {"num": "9.0.0", "yanked": false, "created_at": "2024-01-15T10:30:00Z"},
                {"num": "10.0.0", "yanked": false, "created_at": "2024-01-15T10:30:00Z"},
                {"num": "11.0.0-beta.1", "yanked": false, "created_at": "2024-06-01T00:00:00Z"}
            ]
        }"#;
        let candidate = parse_crates_response(body, "foo")
            .unwrap()
            .candidate()
            .unwrap();
        assert_eq!(candidate.version, "10.0.0");
    }

    #[test]
    fn invalid_json_is_err() {
        assert!(parse_crates_response("not json", "foo").is_err());
    }

    #[test]
    fn missing_versions_is_err() {
        // Without a `versions` list the `max_stable_version` is
        // silently discarded and the read comes back a miss.
        let body = r#"{"crate": {"name": "foo", "max_stable_version": "2.0.0"}}"#;
        assert!(parse_crates_response(body, "foo").is_err());
    }

    #[test]
    fn empty_versions_is_err() {
        let body = r#"{"crate": {"name": "foo", "max_stable_version": "2.0.0"}, "versions": []}"#;
        assert!(parse_crates_response(body, "foo").is_err());
    }

    #[test]
    fn empty_crate_object_is_err() {
        let body = r#"{"crate": {"name": "foo"}}"#;
        assert!(parse_crates_response(body, "foo").is_err());
    }

    #[test]
    fn proxy_error_object_is_err() {
        assert!(parse_crates_response(r#"{"error": "proxy failure"}"#, "foo").is_err());
    }

    #[test]
    fn not_found_is_none_not_lost() {
        use crate::http::FakeHttpClient;
        let http = FakeHttpClient::new().with_status(
            "https://crates.io/api/v1/crates/unknown-crate",
            404,
            "not found",
        );
        let collector = CratesCollector::new(&http);
        assert_eq!(
            collector.latest_version("unknown-crate").unwrap(),
            VersionOutcome::NotFound
        );
    }

    #[test]
    fn numeric_post_release_preferred_is_prerelease() {
        // SemVer: `2.0.0-1` is a pre-release — `max_stable_version`
        // must not win over the stable 1.9.0.
        let body = r#"{
            "crate": {"name": "foo", "max_stable_version": "2.0.0-1"},
            "versions": [
                {"num": "1.9.0", "yanked": false, "created_at": "2024-01-15T10:30:00Z"},
                {"num": "2.0.0-1", "yanked": false, "created_at": "2024-06-01T00:00:00Z"}
            ]
        }"#;
        let candidate = parse_crates_response(body, "foo")
            .unwrap()
            .candidate()
            .unwrap();
        assert_eq!(candidate.version, "1.9.0");
    }

    #[test]
    fn numeric_post_release_dated_is_prerelease() {
        let body = r#"{
            "crate": {"name": "foo", "max_stable_version": "3.0.0-beta.1"},
            "versions": [
                {"num": "1.9.0", "yanked": false, "created_at": "2024-01-15T10:30:00Z"},
                {"num": "2.0.0-1", "yanked": false, "created_at": "2024-07-01T00:00:00Z"},
                {"num": "3.0.0-beta.1", "yanked": false, "created_at": "2024-06-01T00:00:00Z"}
            ]
        }"#;
        let candidate = parse_crates_response(body, "foo")
            .unwrap()
            .candidate()
            .unwrap();
        assert_eq!(candidate.version, "1.9.0");
    }

    #[test]
    fn blank_num_excluded_from_dated_fallback() {
        let body = r#"{
            "crate": {"name": "foo", "max_stable_version": "3.0.0-beta.1"},
            "versions": [
                {"num": "", "yanked": false, "created_at": "2024-06-01T00:00:00Z"},
                {"num": "1.0.0", "yanked": false, "created_at": "2024-01-15T10:30:00Z"},
                {"num": "3.0.0-beta.1", "yanked": false, "created_at": "2024-06-01T00:00:00Z"}
            ]
        }"#;
        let candidate = parse_crates_response(body, "foo")
            .unwrap()
            .candidate()
            .unwrap();
        assert_eq!(candidate.version, "1.0.0");
    }

    #[test]
    fn wrong_crate_name_is_err() {
        use crate::http::FakeHttpClient;
        let http = FakeHttpClient::new().with(
            "https://crates.io/api/v1/crates/foo",
            r#"{"crate": {"name": "bar", "max_stable_version": "9.9.9"}, "versions": [{"num": "9.9.9", "yanked": false, "created_at": "2024-01-15T10:30:00Z"}]}"#,
        );
        assert!(CratesCollector::new(&http).latest_version("foo").is_err());
    }
}
