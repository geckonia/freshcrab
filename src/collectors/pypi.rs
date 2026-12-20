//! PyPI collector (Python packages only).
//!
//! Endpoint: `GET https://pypi.org/pypi/<name>/json` returns a JSON object
//! with `info.version` and a `releases` map. `info.version` is the
//! latest release by version order — including pre-releases — so a
//! pre-release `info.version` falls back to the newest dated stable
//! version from `releases` (the same latest-stable rule as the npm
//! and crates.io collectors); when no stable release exists there is
//! no candidate. A fully yanked release is never a candidate, on
//! either path (the crates.io live-list rule). Only used for
//! packages whose OBS name starts with
//! `python3-` or `python-` (see `crate::collectors::pypi_name`); the
//! prefix is stripped for the PyPI name.

use crate::collectors::{Candidate, Collector, VersionOutcome, encode_path, is_prerelease_version};
use crate::http::{HttpClient, HttpError};
use crate::version::{parse_rfc3339_to_epoch, rpmvercmp};
use serde::Deserialize;
use std::collections::HashMap;

pub const PYPI_API: &str = "https://pypi.org/pypi";

#[derive(Debug, Deserialize)]
struct PypiResponse {
    info: PypiInfo,
    #[serde(default)]
    releases: HashMap<String, Vec<PypiReleaseFile>>,
}

#[derive(Debug, Deserialize)]
struct PypiInfo {
    name: String,
    version: String,
}

/// PEP 503 name normalization: lowercase, runs of `-`, `_` and `.`
/// collapse to one `-`.
fn normalize_pypi_name(name: &str) -> String {
    let mut normalized = String::with_capacity(name.len());
    let mut separator = false;
    for ch in name.chars() {
        if matches!(ch, '-' | '_' | '.') {
            separator = true;
        } else {
            if separator {
                normalized.push('-');
            }
            separator = false;
            normalized.extend(ch.to_lowercase());
        }
    }
    if separator {
        normalized.push('-');
    }
    normalized
}

#[derive(Debug, Deserialize)]
struct PypiReleaseFile {
    #[serde(default)]
    upload_time_iso_8601: Option<String>,
    // A yanked file reports `"yanked": true` or a yank reason string
    // (`"yanked": "broken"`); `false` means live.
    #[serde(default, deserialize_with = "de_yanked")]
    yanked: bool,
}

/// Deserialize a PyPI `yanked` value: a boolean, or a reason string
/// (any string means yanked). A plain `bool` field would fail to
/// parse a real yanked file, whose reason is a string.
fn de_yanked<'de, D>(deserializer: D) -> Result<bool, D::Error>
where
    D: serde::Deserializer<'de>,
{
    struct Yanked;
    impl serde::de::Visitor<'_> for Yanked {
        type Value = bool;
        fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
            f.write_str("a boolean or a yank reason string")
        }
        fn visit_bool<E>(self, value: bool) -> Result<bool, E> {
            Ok(value)
        }
        fn visit_str<E>(self, _value: &str) -> Result<bool, E> {
            Ok(true)
        }
        fn visit_string<E>(self, _value: String) -> Result<bool, E> {
            Ok(true)
        }
        fn visit_unit<E>(self) -> Result<bool, E> {
            Ok(false)
        }
    }
    deserializer.deserialize_any(Yanked)
}

/// Parse a PyPI JSON response. Returns the latest stable version,
/// `NotFound` for a genuine miss (an empty version and no stable
/// release), or `NoStable` when the project answered but has no
/// stable release to download (prerelease-only, or every stable
/// release fully yanked) — present-but-no-stable is not a miss (see
/// `VersionOutcome`).
/// A body that fails to parse is an error, never a miss: a
/// 200-with-garbage must read Lost, not NotFound (see
/// `collect_outcomes`). Tolerated boundary: a fully-shaped body whose
/// release files carry no upload time still reads as
/// present-but-no-stable (`NoStable`, which vetoes the fallback)
/// when `info.version` is unusable — per-file dates are tolerated as
/// absent by the date fallback, so a dateless response is
/// indistinguishable from a package with no dated stable release.
/// But no releases at all is incomplete when `info.version` names a
/// version the fallback must resolve: a pre-release version with an
/// empty releases map reads Lost. A stable version absent from a
/// populated releases map, or backed by no files, is contradictory
/// evidence and reads Lost too. (A fully yanked version cannot
/// reach the guard: with no releases map yanked-ness is unknowable,
/// so a stable version returns via the early return.) An empty
/// `info.version` with no releases stays a genuine miss, and a
/// usable stable version needs no releases map.
pub fn parse_pypi_response(body: &str, package: &str) -> Result<VersionOutcome, HttpError> {
    let response: PypiResponse = serde_json::from_str(body)
        .map_err(|e| HttpError::Other(format!("invalid PyPI response: {e}")))?;
    if normalize_pypi_name(&response.info.name) != normalize_pypi_name(package) {
        return Err(HttpError::Other(format!(
            "invalid PyPI response: name {} does not match {package}",
            response.info.name
        )));
    }
    // A release is fully yanked when every file in it is yanked; a
    // yanked release is not consumable, so it is never a candidate.
    // A version absent from `releases` is not known-yanked.
    let fully_yanked = |version: &str| -> bool {
        response
            .releases
            .get(version)
            .is_some_and(|files| !files.is_empty() && files.iter().all(|file| file.yanked))
    };
    let version = response.info.version.trim().to_string();
    if !version.is_empty() && !is_prerelease_version(&version) && !fully_yanked(&version) {
        // Corroborate against a populated releases map: a version
        // the map never published, or one backed by no files, is
        // contradictory evidence and reads Lost, never a queued
        // unpublished version. An empty map carries no evidence
        // either way, so a stable version still returns (see
        // `version_extracted`).
        if !response.releases.is_empty() {
            match response.releases.get(&version) {
                None => {
                    return Err(HttpError::Other(format!(
                        "invalid PyPI response: version {version} not in releases"
                    )));
                }
                Some(files) if files.is_empty() => {
                    return Err(HttpError::Other(format!(
                        "invalid PyPI response: version {version} has no files"
                    )));
                }
                Some(_) => {}
            }
        }
        return Ok(VersionOutcome::Found(Candidate {
            collector: "pypi",
            version,
            multi_source: false,
        }));
    }
    // `info.version` names a version but is unusable (a pre-release
    // or fully yanked): the dated fallback needs the releases map,
    // so a body with no releases at all is structurally incomplete
    // and reads Lost, not a miss. An empty `info.version` with no
    // releases stays a genuine miss (see `empty_version_is_none`),
    // and a usable stable version needs no releases map (see
    // `version_extracted`) — only the named-but-unresolvable case
    // is rejected.
    if !version.is_empty() && response.releases.is_empty() {
        return Err(HttpError::Other(
            "invalid PyPI response: empty releases".to_string(),
        ));
    }
    // `info.version` is a pre-release (or absent): the newest dated
    // stable version is the latest stable instead. A version's date
    // is its newest file upload.
    let mut dated: Vec<(i64, String)> = response
        .releases
        .iter()
        .filter(|(version, _)| !version.trim().is_empty())
        .filter(|(version, _)| !is_prerelease_version(version))
        .filter(|(version, _)| !fully_yanked(version))
        .filter_map(|(version, files)| {
            let epoch = files
                .iter()
                .filter_map(|file| file.upload_time_iso_8601.as_deref())
                .filter_map(parse_rfc3339_to_epoch)
                .max()?;
            Some((epoch, version.clone()))
        })
        .collect();
    dated.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| rpmvercmp(&a.1, &b.1)));
    match dated.pop() {
        Some((_, version)) => Ok(VersionOutcome::Found(Candidate {
            collector: "pypi",
            version,
            multi_source: false,
        })),
        // No dated stable version: a miss only when the response
        // carries nothing at all (an empty version with no
        // releases). A named version or a populated releases map
        // means the project answered — present-but-no-stable.
        None => {
            if version.is_empty() && response.releases.is_empty() {
                Ok(VersionOutcome::NotFound)
            } else {
                Ok(VersionOutcome::NoStable)
            }
        }
    }
}

pub struct PypiCollector<'a> {
    http: &'a dyn HttpClient,
}

impl<'a> PypiCollector<'a> {
    pub fn new(http: &'a dyn HttpClient) -> Self {
        PypiCollector { http }
    }
}

impl<'a> Collector for PypiCollector<'a> {
    fn name(&self) -> &'static str {
        "pypi"
    }

    fn latest_version(&self, package: &str) -> Result<VersionOutcome, HttpError> {
        // Only Python packages reach this collector; the caller maps the
        // OBS name to the PyPI name. Here the package is already the
        // PyPI name.
        let url = format!("{PYPI_API}/{}/json", encode_path(package));
        // A 404 is a fact about PyPI, not a loss: the package is
        // unknown there. Only Repology, PyPI, npm and crates.io map
        // a 404 to `NotFound` — a 404 on Anitya or Distrowatch means
        // the endpoint or table is gone, so it reads Lost (see
        // `collect_outcomes`). A 200 with no stable version is not
        // a 404: the parse returns `NoStable` for that.
        match self.http.get(&url) {
            Ok(body) => parse_pypi_response(&body, package),
            Err(e) if e.is_not_found() => Ok(VersionOutcome::NotFound),
            Err(e) => Err(e),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn version_extracted() {
        let body = r#"{"info": {"name": "requests", "version": "2.32.3"}}"#;
        let candidate = parse_pypi_response(body, "requests")
            .unwrap()
            .candidate()
            .unwrap();
        assert_eq!(candidate.version, "2.32.3");
        assert_eq!(candidate.collector, "pypi");
    }

    #[test]
    fn prerelease_info_version_falls_back_to_newest_dated_stable() {
        let body = r#"{
            "info": {"name": "requests", "version": "2.0rc1"},
            "releases": {
                "1.9": [{"upload_time_iso_8601": "2023-05-01T00:00:00Z"}],
                "2.0rc1": [{"upload_time_iso_8601": "2024-06-01T00:00:00Z"}]
            }
        }"#;
        let candidate = parse_pypi_response(body, "requests")
            .unwrap()
            .candidate()
            .unwrap();
        assert_eq!(candidate.version, "1.9");
    }

    #[test]
    fn only_prereleases_is_no_stable() {
        // A prerelease-only release set is present-but-no-stable:
        // the project exists on PyPI, so it must never read as a
        // miss.
        let body = r#"{
            "info": {"name": "requests", "version": "2.0rc1"},
            "releases": {
                "2.0rc1": [{"upload_time_iso_8601": "2024-06-01T00:00:00Z"}]
            }
        }"#;
        assert_eq!(
            parse_pypi_response(body, "requests").unwrap(),
            VersionOutcome::NoStable
        );
    }

    #[test]
    fn fully_yanked_only_is_no_stable() {
        // Every stable release fully yanked is the same shape: the
        // project answered, nothing consumable exists.
        let body = r#"{
            "info": {"name": "requests", "version": "2.0rc1"},
            "releases": {
                "2.0": [{"upload_time_iso_8601": "2024-06-01T00:00:00Z", "yanked": true}],
                "2.0rc1": [{"upload_time_iso_8601": "2024-06-01T00:00:00Z"}]
            }
        }"#;
        assert_eq!(
            parse_pypi_response(body, "requests").unwrap(),
            VersionOutcome::NoStable
        );
    }

    #[test]
    fn same_second_tie_breaks_by_version_not_string() {
        // `9.0.0` sorts after `10.0.0` lexicographically; version
        // order must win the tie.
        let body = r#"{
            "info": {"name": "requests", "version": "11.0.0rc1"},
            "releases": {
                "9.0.0": [{"upload_time_iso_8601": "2024-01-15T10:30:00Z"}],
                "10.0.0": [{"upload_time_iso_8601": "2024-01-15T10:30:00Z"}],
                "11.0.0rc1": [{"upload_time_iso_8601": "2024-06-01T00:00:00Z"}]
            }
        }"#;
        let candidate = parse_pypi_response(body, "requests")
            .unwrap()
            .candidate()
            .unwrap();
        assert_eq!(candidate.version, "10.0.0");
    }

    #[test]
    fn fully_yanked_release_excluded_from_fallback() {
        // `info.version` is a pre-release, so the fallback runs. The
        // newest dated stable (2.0) is fully yanked — one file yanked
        // by flag, one by reason string — so the live 1.9 wins.
        let body = r#"{
            "info": {"name": "requests", "version": "2.0rc1"},
            "releases": {
                "1.9": [{"upload_time_iso_8601": "2023-05-01T00:00:00Z", "yanked": false}],
                "2.0": [
                    {"upload_time_iso_8601": "2024-06-01T00:00:00Z", "yanked": true},
                    {"upload_time_iso_8601": "2024-06-01T00:00:00Z", "yanked": "broken"}
                ],
                "2.0rc1": [{"upload_time_iso_8601": "2024-06-01T00:00:00Z"}]
            }
        }"#;
        let candidate = parse_pypi_response(body, "requests")
            .unwrap()
            .candidate()
            .unwrap();
        assert_eq!(candidate.version, "1.9");
    }

    #[test]
    fn yanked_info_version_falls_back_to_newest_live_stable() {
        // `info.version` is stable but fully yanked: it must not be
        // returned as the candidate.
        let body = r#"{
            "info": {"name": "requests", "version": "2.0.0"},
            "releases": {
                "1.9.0": [{"upload_time_iso_8601": "2023-05-01T00:00:00Z", "yanked": false}],
                "2.0.0": [{"upload_time_iso_8601": "2024-06-01T00:00:00Z", "yanked": "withdrawn"}]
            }
        }"#;
        let candidate = parse_pypi_response(body, "requests")
            .unwrap()
            .candidate()
            .unwrap();
        assert_eq!(candidate.version, "1.9.0");
    }

    #[test]
    fn partially_yanked_release_still_counts() {
        // Only fully yanked releases are excluded: one live file
        // keeps the release consumable.
        let body = r#"{
            "info": {"name": "requests", "version": "2.0rc1"},
            "releases": {
                "1.9": [{"upload_time_iso_8601": "2023-05-01T00:00:00Z", "yanked": false}],
                "2.0": [
                    {"upload_time_iso_8601": "2024-06-01T00:00:00Z", "yanked": true},
                    {"upload_time_iso_8601": "2024-06-01T00:00:00Z", "yanked": false}
                ],
                "2.0rc1": [{"upload_time_iso_8601": "2024-06-01T00:00:00Z"}]
            }
        }"#;
        let candidate = parse_pypi_response(body, "requests")
            .unwrap()
            .candidate()
            .unwrap();
        assert_eq!(candidate.version, "2.0");
    }

    #[test]
    fn empty_version_is_none() {
        let body = r#"{"info": {"name": "requests", "version": ""}}"#;
        assert_eq!(
            parse_pypi_response(body, "requests").unwrap(),
            VersionOutcome::NotFound
        );
    }

    #[test]
    fn invalid_json_is_err() {
        assert!(parse_pypi_response("not json", "requests").is_err());
    }

    #[test]
    fn missing_releases_with_prerelease_version_is_err() {
        // A version with nothing to fall back to is structurally
        // incomplete, not a miss: the watcher must read pypi Lost.
        let body = r#"{"info": {"name": "requests", "version": "2.0rc1"}}"#;
        assert!(parse_pypi_response(body, "requests").is_err());
    }

    #[test]
    fn empty_releases_with_prerelease_version_is_err() {
        let body = r#"{"info": {"name": "requests", "version": "2.0rc1"}, "releases": {}}"#;
        assert!(parse_pypi_response(body, "requests").is_err());
    }

    #[test]
    fn empty_version_and_empty_releases_is_none() {
        // The documented genuine miss: an empty version with no
        // stable release stays `NotFound`, it does not read Lost —
        // and it does not read `NoStable` either, nothing answered.
        let body = r#"{"info": {"name": "requests", "version": ""}, "releases": {}}"#;
        assert_eq!(
            parse_pypi_response(body, "requests").unwrap(),
            VersionOutcome::NotFound
        );
    }

    #[test]
    fn proxy_error_object_is_err() {
        assert!(parse_pypi_response(r#"{"error": "proxy failure"}"#, "requests").is_err());
    }

    #[test]
    fn post_release_exception_kept_for_python() {
        // PEP 440: `1.0-1` is a post-release, newer than `1.0` —
        // the numeric post-release exception stays for PyPI.
        let body = r#"{
            "info": {"name": "requests", "version": "1.0-1"},
            "releases": {
                "1.0-1": [{"upload_time_iso_8601": "2024-06-01T00:00:00Z"}]
            }
        }"#;
        let candidate = parse_pypi_response(body, "requests")
            .unwrap()
            .candidate()
            .unwrap();
        assert_eq!(candidate.version, "1.0-1");
    }

    #[test]
    fn info_version_absent_from_populated_releases_is_err() {
        // `info.version` names a version the release map never
        // published: contradictory evidence reads Lost.
        let body = r#"{
            "info": {"name": "requests", "version": "9.9.9"},
            "releases": {
                "1.0.0": [{"upload_time_iso_8601": "2024-01-15T10:30:00Z"}]
            }
        }"#;
        assert!(parse_pypi_response(body, "requests").is_err());
    }

    #[test]
    fn info_version_backed_by_no_files_is_err() {
        // A release with no files cannot be downloaded: it is not
        // a candidate, even though the version key exists.
        let body = r#"{
            "info": {"name": "requests", "version": "1.0.0"},
            "releases": {"1.0.0": []}
        }"#;
        assert!(parse_pypi_response(body, "requests").is_err());
    }

    #[test]
    fn blank_release_key_excluded_from_dated_fallback() {
        let body = r#"{
            "info": {"name": "requests", "version": "2.0rc1"},
            "releases": {
                "": [{"upload_time_iso_8601": "2024-06-01T00:00:00Z"}],
                "1.9": [{"upload_time_iso_8601": "2023-05-01T00:00:00Z"}],
                "2.0rc1": [{"upload_time_iso_8601": "2024-06-01T00:00:00Z"}]
            }
        }"#;
        let candidate = parse_pypi_response(body, "requests")
            .unwrap()
            .candidate()
            .unwrap();
        assert_eq!(candidate.version, "1.9");
    }

    #[test]
    fn wrong_project_name_is_err() {
        use crate::http::FakeHttpClient;
        let http = FakeHttpClient::new().with(
            "https://pypi.org/pypi/foo/json",
            r#"{"info": {"name": "bar", "version": "9.9.9"}, "releases": {"9.9.9": [{"upload_time_iso_8601": "2024-01-15T10:30:00Z"}]}}"#,
        );
        assert!(PypiCollector::new(&http).latest_version("foo").is_err());
    }

    #[test]
    fn pep503_name_spelling_matches() {
        let body = r#"{"info": {"name": "Foo_Bar", "version": "1.0"}, "releases": {"1.0": [{"upload_time_iso_8601": "2024-01-15T10:30:00Z"}]}}"#;
        assert_eq!(
            parse_pypi_response(body, "foo-bar")
                .unwrap()
                .candidate()
                .unwrap()
                .version,
            "1.0"
        );
        let edge = r#"{"info": {"name": "-foo-bar", "version": "1.0"}, "releases": {"1.0": [{"upload_time_iso_8601": "2024-01-15T10:30:00Z"}]}}"#;
        assert!(parse_pypi_response(edge, "foo-bar").is_err());
    }
}
