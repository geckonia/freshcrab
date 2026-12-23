//! PyPI collector (Python packages only).
//!
//! Endpoint: `GET https://pypi.org/pypi/<name>/json` returns a JSON object
//! with `info.version` and a `releases` map. `info.version` is the
//! latest release by version order — including pre-releases — so a
//! pre-release `info.version` falls back to the highest stable
//! version by PEP 440 order from `releases`, with the upload date
//! breaking ties between PEP 440-equal versions (the same
//! latest-stable rule as the npm and crates.io collectors); when
//! no stable release exists there is no candidate. A fully yanked release is never a candidate, on
//! either path (the crates.io live-list rule). Only used for
//! packages whose OBS name starts with
//! `python3-` or `python-` (see `crate::collectors::pypi_name`); the
//! prefix is stripped for the PyPI name.

use crate::collectors::{Candidate, Collector, VersionOutcome, encode_path, is_prerelease_version};
use crate::http::{HttpClient, HttpError};
use crate::version::parse_rfc3339_to_epoch;
use serde::Deserialize;
use std::collections::HashMap;

pub const PYPI_API: &str = "https://pypi.org/pypi";

/// Largest project-JSON body read, in bytes. The body lists every
/// release file ever uploaded, so it grows without bound as a
/// project ages; the cap sits well past plain `get`'s 10 MiB read
/// cap and a body past it errors instead of truncating, so a
/// partial release list can never read as complete.
const MAX_PYPI_BYTES: usize = 64 * 1024 * 1024;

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

/// Parse `version` as PEP 440, or None when it does not parse:
/// classification and ordering share `pep440_rs`, the same parser
/// behind `is_prerelease_version`.
fn parse_pep440(version: &str) -> Option<pep440_rs::Version> {
    use std::str::FromStr;
    pep440_rs::Version::from_str(version.trim()).ok()
}

/// Parse a PyPI JSON response. Returns the latest stable version,
/// `NotFound` for a genuine miss (an empty version and no stable
/// release), or `NoStable` when the project answered but has no
/// stable release to download (prerelease-only, or every stable
/// release fully yanked) — present-but-no-stable is not a miss (see
/// `VersionOutcome`).
/// A body that fails to parse is an error, never a miss: a
/// 200-with-garbage must read Lost, not NotFound (see
/// `collect_outcomes`). The fallback orders by PEP 440, so a
/// stable release whose files carry no upload time still counts;
/// its date only breaks ties between PEP 440-equal versions.
/// But no releases at all is incomplete when `info.version` names a
/// version the fallback must resolve: a pre-release version with an
/// empty releases map reads Lost. A stable version with no
/// PEP 440-equal release in a populated releases map (`1.0` is
/// corroborated by a `1.0.0` release), or backed by no files, is
/// contradictory evidence and reads Lost too. (A fully yanked version cannot
/// reach the guard: with no releases map yanked-ness is unknowable,
/// so a stable version returns via the early return.) An empty
/// `info.version` with no releases stays a genuine miss, and a
/// usable stable version needs no releases map.
pub fn parse_pypi_response(body: &str, package: &str) -> Result<VersionOutcome, HttpError> {
    if body.len() > MAX_PYPI_BYTES {
        return Err(HttpError::Other(format!(
            "invalid PyPI response: body exceeds {MAX_PYPI_BYTES} bytes"
        )));
    }
    let mut response: PypiResponse = serde_json::from_str(body)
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
    let version = crate::collectors::trim_owned(std::mem::take(&mut response.info.version));
    // The releases that are the same version as `info.version`
    // under PEP 440: `1.0` and `1.0.0` are one version, so its
    // files may sit under either key — corroboration and
    // yanked-ness aggregate over every equal key.
    let parsed_info = parse_pep440(&version);
    let equal_releases: Vec<&Vec<PypiReleaseFile>> = match &parsed_info {
        Some(parsed) => response
            .releases
            .iter()
            .filter(|(release, _)| parse_pep440(release).as_ref() == Some(parsed))
            .map(|(_, files)| files)
            .collect(),
        None => Vec::new(),
    };
    let info_fully_yanked = equal_releases.iter().any(|files| !files.is_empty())
        && equal_releases
            .iter()
            .flat_map(|files| files.iter())
            .all(|file| file.yanked);
    if !version.is_empty() && !is_prerelease_version(&version) && !info_fully_yanked {
        // Corroborate against a populated releases map: a version
        // the map never published, or one backed by no files, is
        // contradictory evidence and reads Lost, never a queued
        // unpublished version. An empty map carries no evidence
        // either way, so a stable version still returns (see
        // `version_extracted`).
        if !response.releases.is_empty() {
            if equal_releases.is_empty() {
                return Err(HttpError::Other(format!(
                    "invalid PyPI response: version {version} not in releases"
                )));
            }
            if equal_releases.iter().all(|files| files.is_empty()) {
                return Err(HttpError::Other(format!(
                    "invalid PyPI response: version {version} has no files"
                )));
            }
        }
        return Ok(VersionOutcome::Found(Candidate {
            collector: "pypi",
            version,
            multi_source: false,
        }));
    }
    // `info.version` names a version but is unusable (a pre-release
    // or fully yanked): the fallback needs the releases map,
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
    // `info.version` is a pre-release (or absent): the highest
    // stable version by PEP 440 order is the latest stable
    // instead — a backport uploaded after it does not win on
    // date. The upload date breaks ties between PEP 440-equal
    // versions (`1.0` against `1.0.0`); a version's date is its
    // newest file upload, and a release with no parseable date
    // loses that tie-break but still counts on order. A release
    // backed by no files is not downloadable and never counts.
    // An unparsable release key is a malformed body, not a
    // release to skip silently: the fallback cannot prove the
    // highest stable while a key it cannot order might be a
    // newer stable, so the read is Lost — the crates.io
    // fail-closed rule. Every key is checked, yanked or
    // fileless included, like crates.io checks every index
    // version.
    for version in response.releases.keys() {
        if parse_pep440(version).is_none() {
            return Err(HttpError::Other(format!(
                "invalid PyPI response: version {version} is not PEP 440"
            )));
        }
    }
    let mut stable: Vec<(pep440_rs::Version, i64, String)> = response
        .releases
        .iter()
        .filter(|(_, files)| !files.is_empty())
        .filter(|(version, _)| !fully_yanked(version))
        .filter_map(|(version, files)| {
            let parsed = parse_pep440(version)?;
            if parsed.any_prerelease() {
                return None;
            }
            let epoch = files
                .iter()
                .filter_map(|file| file.upload_time_iso_8601.as_deref())
                .filter_map(parse_rfc3339_to_epoch)
                .max()
                .unwrap_or(i64::MIN);
            Some((parsed, epoch, version.trim().to_string()))
        })
        .collect();
    stable.sort_by(|a, b| {
        a.0.cmp(&b.0)
            .then_with(|| a.1.cmp(&b.1))
            .then_with(|| a.2.cmp(&b.2))
    });
    match stable.pop() {
        Some((_, _, version)) => Ok(VersionOutcome::Found(Candidate {
            collector: "pypi",
            version,
            multi_source: false,
        })),
        // No stable version: a miss only when the response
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
    /// Pause before the one transient retry (see
    /// `latest_version`).
    retry_delay: std::time::Duration,
}

impl<'a> PypiCollector<'a> {
    pub fn new(http: &'a dyn HttpClient) -> Self {
        PypiCollector {
            http,
            retry_delay: crate::http::TRANSIENT_RETRY_DELAY,
        }
    }

    /// Set the transient-retry pause (tests use zero).
    pub fn with_retry_delay(mut self, delay: std::time::Duration) -> Self {
        self.retry_delay = delay;
        self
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
        // The read is bounded well past plain `get`'s cap (see
        // `MAX_PYPI_BYTES`): a large project body reads whole, a
        // body past the bound errors rather than truncating.
        match crate::http::retry_transient_once(self.retry_delay, || {
            self.http.get_bounded(&url, MAX_PYPI_BYTES)
        }) {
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
    fn transient_disconnect_is_retried_once() {
        // Zero-delay like Anitya: the retry pause is
        // settable, so the transient-then-success path is
        // exercised without a real sleep.
        use std::sync::atomic::{AtomicUsize, Ordering};
        struct Flaky {
            calls: AtomicUsize,
        }
        impl HttpClient for Flaky {
            fn get(&self, _url: &str) -> Result<String, HttpError> {
                if self.calls.fetch_add(1, Ordering::SeqCst) == 0 {
                    return Err(HttpError::Transient("io: Peer disconnected".to_string()));
                }
                Ok(r#"{"info": {"name": "requests", "version": "2.32.3"}}"#.to_string())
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
        let candidate = PypiCollector::new(&http)
            .with_retry_delay(std::time::Duration::ZERO)
            .latest_version("requests")
            .unwrap()
            .candidate()
            .unwrap();
        assert_eq!(candidate.version, "2.32.3");
        assert_eq!(http.calls.load(Ordering::SeqCst), 2);
    }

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
    fn prerelease_info_version_falls_back_to_highest_stable() {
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
    fn unparsable_release_key_in_fallback_is_lost() {
        // A release key the fallback cannot order might be a
        // newer stable: skipping it silently would prove a
        // highest stable the body does not prove. Lost, like
        // crates.io.
        let body = r#"{
            "info": {"name": "requests", "version": "2.0rc1"},
            "releases": {
                "1.9": [{"upload_time_iso_8601": "2023-05-01T00:00:00Z"}],
                "not-a-version!": [{"upload_time_iso_8601": "2024-06-01T00:00:00Z"}],
                "2.0rc1": [{"upload_time_iso_8601": "2024-06-01T00:00:00Z"}]
            }
        }"#;
        assert!(parse_pypi_response(body, "requests").is_err());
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
        // highest stable (2.0) is fully yanked — one file yanked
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
    fn blank_release_key_in_fallback_is_lost() {
        let body = r#"{
            "info": {"name": "requests", "version": "2.0rc1"},
            "releases": {
                "": [{"upload_time_iso_8601": "2024-06-01T00:00:00Z"}],
                "1.9": [{"upload_time_iso_8601": "2023-05-01T00:00:00Z"}],
                "2.0rc1": [{"upload_time_iso_8601": "2024-06-01T00:00:00Z"}]
            }
        }"#;
        assert!(parse_pypi_response(body, "requests").is_err());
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

    #[test]
    fn prerelease_info_fallback_picks_highest_stable_not_backport() {
        // The fallback orders by PEP 440, not by date: 1.9.1 is a
        // backport uploaded after 2.0, so the highest stable
        // release is 2.0.
        let body = r#"{
            "info": {"name": "requests", "version": "3.0rc1"},
            "releases": {
                "1.9.1": [{"upload_time_iso_8601": "2024-06-01T00:00:00Z"}],
                "2.0": [{"upload_time_iso_8601": "2024-01-15T10:30:00Z"}],
                "3.0rc1": [{"upload_time_iso_8601": "2024-07-01T00:00:00Z"}]
            }
        }"#;
        let candidate = parse_pypi_response(body, "requests")
            .unwrap()
            .candidate()
            .unwrap();
        assert_eq!(candidate.version, "2.0");
    }

    #[test]
    fn pep440_equal_release_corroborates_info_version() {
        // PEP 440: `1.0` and `1.0.0` are the same version, so a
        // releases map keyed `1.0.0` corroborates `info.version`
        // `1.0` instead of reading as an unpublished version.
        let body = r#"{
            "info": {"name": "requests", "version": "1.0"},
            "releases": {
                "1.0.0": [{"upload_time_iso_8601": "2024-01-15T10:30:00Z"}]
            }
        }"#;
        let candidate = parse_pypi_response(body, "requests")
            .unwrap()
            .candidate()
            .unwrap();
        assert_eq!(candidate.version, "1.0");
    }

    #[test]
    fn pep440_equal_fully_yanked_release_falls_back() {
        // Yanked-ness aggregates over PEP 440-equal keys: a
        // fully yanked `1.0.0` release yanks `info.version`
        // `1.0`, so the live 0.9 wins.
        let body = r#"{
            "info": {"name": "requests", "version": "1.0"},
            "releases": {
                "0.9": [{"upload_time_iso_8601": "2023-05-01T00:00:00Z", "yanked": false}],
                "1.0.0": [{"upload_time_iso_8601": "2024-06-01T00:00:00Z", "yanked": "withdrawn"}]
            }
        }"#;
        let candidate = parse_pypi_response(body, "requests")
            .unwrap()
            .candidate()
            .unwrap();
        assert_eq!(candidate.version, "0.9");
    }

    #[test]
    fn pep440_equal_release_with_no_files_is_err() {
        // Corroboration by an equal key backed by no files is
        // still no downloadable release: it reads Lost.
        let body = r#"{
            "info": {"name": "requests", "version": "1.0"},
            "releases": {"1.0.0": []}
        }"#;
        assert!(parse_pypi_response(body, "requests").is_err());
    }

    #[test]
    fn dateless_stable_counts_in_fallback() {
        // PEP 440 order needs no date: a stable release whose
        // files carry no upload time is still the fallback
        // candidate, not present-but-no-stable.
        let body = r#"{
            "info": {"name": "requests", "version": "3.0rc1"},
            "releases": {
                "2.0": [{}],
                "3.0rc1": [{"upload_time_iso_8601": "2024-06-01T00:00:00Z"}]
            }
        }"#;
        let candidate = parse_pypi_response(body, "requests")
            .unwrap()
            .candidate()
            .unwrap();
        assert_eq!(candidate.version, "2.0");
    }

    #[test]
    fn pep440_epoch_orders_the_fallback() {
        // PEP 440 grammar, not string or RPM order: an epoch
        // release outranks a higher plain release uploaded later.
        let body = r#"{
            "info": {"name": "requests", "version": "3.0rc1"},
            "releases": {
                "2.0": [{"upload_time_iso_8601": "2024-06-01T00:00:00Z"}],
                "1!1.0": [{"upload_time_iso_8601": "2023-05-01T00:00:00Z"}],
                "3.0rc1": [{"upload_time_iso_8601": "2024-07-01T00:00:00Z"}]
            }
        }"#;
        let candidate = parse_pypi_response(body, "requests")
            .unwrap()
            .candidate()
            .unwrap();
        assert_eq!(candidate.version, "1!1.0");
    }

    #[test]
    fn pep440_equal_fallback_tie_breaks_by_date() {
        // `1.0` and `1.0.0` are PEP 440-equal, so the fallback
        // tie-breaks on upload date.
        let body = r#"{
            "info": {"name": "requests", "version": "3.0rc1"},
            "releases": {
                "1.0": [{"upload_time_iso_8601": "2024-06-01T00:00:00Z"}],
                "1.0.0": [{"upload_time_iso_8601": "2024-01-15T10:30:00Z"}],
                "3.0rc1": [{"upload_time_iso_8601": "2024-07-01T00:00:00Z"}]
            }
        }"#;
        let candidate = parse_pypi_response(body, "requests")
            .unwrap()
            .candidate()
            .unwrap();
        assert_eq!(candidate.version, "1.0");
    }

    #[test]
    fn fallback_candidate_version_is_trimmed() {
        let body = r#"{
            "info": {"name": "requests", "version": "3.0rc1"},
            "releases": {
                " 2.0 ": [{"upload_time_iso_8601": "2024-01-15T10:30:00Z"}],
                "3.0rc1": [{"upload_time_iso_8601": "2024-06-01T00:00:00Z"}]
            }
        }"#;
        let candidate = parse_pypi_response(body, "requests")
            .unwrap()
            .candidate()
            .unwrap();
        assert_eq!(candidate.version, "2.0");
    }

    #[test]
    fn project_json_past_the_plain_get_cap_still_reads() {
        // The project JSON lists every release file ever
        // uploaded, so it grows past plain `get`'s 10 MiB read
        // cap as a project ages and would read Lost. The
        // collector's bounded read sits well past that cap.
        use crate::http::DefaultCappedHttpClient;
        let pad = "x".repeat(11 * 1024 * 1024);
        let body = format!(
            r#"{{"info": {{"name": "foo", "version": "1.0"}}, "releases": {{"1.0": [{{"upload_time_iso_8601": "2024-01-15T10:30:00Z"}}]}}, "pad": "{pad}"}}"#
        );
        let http = DefaultCappedHttpClient::new(body);
        let candidate = PypiCollector::new(&http)
            .latest_version("foo")
            .unwrap()
            .candidate()
            .unwrap();
        assert_eq!(candidate.version, "1.0");
    }
}
