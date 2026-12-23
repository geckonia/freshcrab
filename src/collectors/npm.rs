//! npm collector (registry-driven).
//!
//! Endpoint: `GET https://registry.npmjs.org/<name>` returns the packument:
//! `dist-tags.latest` is the latest stable, `versions` lists every
//! published version with `time` giving each version's publication
//! date. A `latest` tag that points at a pre-release falls back to the
//! highest stable version by SemVer precedence, with the publication
//! date breaking ties between equal-precedence versions; when no
//! stable version exists there is no candidate.
//!
//! Only used where `Source0` needs it (see
//! `crate::collectors::source0`): the package name is the registry
//! name from the `Source0` URL, scoped names included (`@scope/name`).

use crate::collectors::{
    Candidate, Collector, VersionOutcome, is_semver_prerelease_version, parse_semver_version,
};
use crate::http::{HttpClient, HttpError};
use crate::version::parse_rfc3339_to_epoch;
use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, utf8_percent_encode};
use serde::Deserialize;
use std::collections::HashMap;

pub const NPM_API: &str = "https://registry.npmjs.org";

/// Largest packument body read, in bytes. The packument lists
/// every version ever published with its metadata, so a
/// long-lived package runs past plain `get`'s 10 MiB read cap
/// (typescript past 16 MiB); the cap sits well past that and a
/// body past it errors instead of truncating, so a partial
/// version list can never read as complete.
const MAX_PACKUMENT_BYTES: usize = 64 * 1024 * 1024;

/// Bytes percent-encoded in an npm name: everything except
/// alphanumerics and `-_.~@` — the registry's own form keeps `@`
/// raw and encodes `/` (so `@scope/name` reads `@scope%2Fname`).
const NPM_ENCODE_SET: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'_')
    .remove(b'.')
    .remove(b'~')
    .remove(b'@');

#[derive(Debug, Deserialize)]
struct NpmPackument {
    name: String,
    // Every field is required: a body with no `dist-tags`,
    // `versions` or `time` key is a shape change, not an empty
    // result — `{}` or a proxy error object must read Lost, never
    // a clean miss (the Anitya `items` rule). The `dist-tags`
    // rename stays: without it serde never populates the field and
    // every packument silently falls through to the fallback.
    #[serde(rename = "dist-tags")]
    dist_tags: NpmDistTags,
    versions: HashMap<String, serde_json::Value>,
    time: HashMap<String, String>,
}

#[derive(Debug, Default, Deserialize)]
struct NpmDistTags {
    #[serde(default)]
    latest: Option<String>,
}

/// Parse an npm packument. Returns the latest stable version, or
/// `NoStable` when the package exists but has no stable version at
/// all — a prerelease-only packument is present-but-no-stable, never
/// a miss: collapsing it into `NotFound` lets the watcher fall back
/// to another source's newer version that Source0 cannot download
/// (see `VersionOutcome`). A body that fails to
/// parse, or is structurally incomplete (a required key missing, or
/// no versions at all), is an error, never a miss: a 200-with-garbage
/// must read Lost, not NotFound (see `collect_outcomes`). A *stable*
/// `latest` tag naming a version absent from `versions` is
/// contradictory evidence and reads Lost too; a pre-release `latest`
/// absent from `versions` is ignored and the fallback runs
/// instead. The fallback orders by SemVer precedence, so a stable
/// version with no `time` entry still counts; its date only
/// breaks ties between equal-precedence versions.
pub fn parse_npm_response(body: &str, package: &str) -> Result<VersionOutcome, HttpError> {
    if body.len() > MAX_PACKUMENT_BYTES {
        return Err(HttpError::Other(format!(
            "invalid npm response: body exceeds {MAX_PACKUMENT_BYTES} bytes"
        )));
    }
    let packument: NpmPackument = serde_json::from_str(body)
        .map_err(|e| HttpError::Other(format!("invalid npm response: {e}")))?;
    if !packument.name.eq_ignore_ascii_case(package) {
        return Err(HttpError::Other(format!(
            "invalid npm response: name {} does not match {package}",
            packument.name
        )));
    }
    // A packument with no versions at all is structurally
    // incomplete: a real package always publishes at least one
    // version, so an empty map is a malformed 200, not a
    // no-stable miss.
    if packument.versions.is_empty() {
        return Err(HttpError::Other(
            "invalid npm response: empty versions".to_string(),
        ));
    }
    let latest = packument
        .dist_tags
        .latest
        .map(crate::collectors::trim_owned)
        .filter(|version| !version.is_empty());
    if let Some(version) = latest {
        if is_semver_prerelease_version(&version) {
            // The `latest` tag points at a pre-release: fall through
            // to the fallback below.
        } else if packument.versions.contains_key(&version) {
            return Ok(VersionOutcome::Found(Candidate {
                collector: "npm",
                version,
                multi_source: false,
            }));
        } else {
            // The tag names a version the registry never published:
            // contradictory evidence reads Lost, never a queued
            // unpublished version.
            return Err(HttpError::Other(format!(
                "invalid npm response: latest {version} not in versions"
            )));
        }
    }
    // The `latest` tag points at a pre-release (or is absent): the
    // highest stable version by SemVer precedence is the latest
    // stable instead — a backport published after it does not win
    // on date. The publication date breaks ties between
    // equal-precedence versions (build-metadata variants, padded
    // legacy cores); a version with no parseable date loses that
    // tie-break but still counts on precedence.
    // An unparsable version key is a malformed body, not a
    // version to skip silently: the fallback cannot prove the
    // highest stable while a key it cannot order might be a
    // newer stable, so the read is Lost — the crates.io
    // fail-closed rule.
    let mut stable: Vec<(semver::Version, i64, String)> = Vec::new();
    for version in packument.versions.keys() {
        let parsed = parse_semver_version(version).ok_or_else(|| {
            HttpError::Other(format!(
                "invalid npm response: version {version} is not SemVer"
            ))
        })?;
        if !parsed.pre.is_empty() {
            continue;
        }
        let epoch = packument
            .time
            .get(version)
            .and_then(|date| parse_rfc3339_to_epoch(date))
            .unwrap_or(i64::MIN);
        stable.push((parsed, epoch, version.trim().to_string()));
    }
    // `cmp_precedence`, not `Ord`: the total order compares
    // build metadata, which carries no precedence and must not
    // outrank the date tie-break.
    stable.sort_by(|a, b| {
        a.0.cmp_precedence(&b.0)
            .then_with(|| a.1.cmp(&b.1))
            .then_with(|| a.2.cmp(&b.2))
    });
    match stable.pop() {
        Some((_, _, version)) => Ok(VersionOutcome::Found(Candidate {
            collector: "npm",
            version,
            multi_source: false,
        })),
        // No stable version: the packument answered, so the
        // package exists — present-but-no-stable, not a miss.
        None => Ok(VersionOutcome::NoStable),
    }
}

pub struct NpmCollector<'a> {
    http: &'a dyn HttpClient,
    /// Pause before the one transient retry (see
    /// `latest_version`).
    retry_delay: std::time::Duration,
}

impl<'a> NpmCollector<'a> {
    pub fn new(http: &'a dyn HttpClient) -> Self {
        NpmCollector {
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

impl<'a> Collector for NpmCollector<'a> {
    fn name(&self) -> &'static str {
        "npm"
    }

    fn latest_version(&self, package: &str) -> Result<VersionOutcome, HttpError> {
        // Only registry-named packages reach this collector; the
        // caller maps the Source0 URL to the npm name. Here the
        // package is already the npm name, scoped names included:
        // `@` stays raw, `/` encodes (the registry's own form).
        let encoded = utf8_percent_encode(package, NPM_ENCODE_SET).to_string();
        let url = format!("{NPM_API}/{encoded}");
        // A 404 is a fact about the registry, not a loss: the package
        // is unknown there. Only Repology, PyPI, npm and crates.io map
        // a 404 to `NotFound` — a 404 on Anitya or Distrowatch means
        // the endpoint or table is gone, so it reads Lost (see
        // `collect_outcomes`). A 200 with no stable version is not a
        // 404: the parse returns `NoStable` for that.
        // The read is bounded well past plain `get`'s cap (see
        // `MAX_PACKUMENT_BYTES`): a large packument reads whole,
        // a body past the bound errors rather than truncating.
        match crate::http::retry_transient_once(self.retry_delay, || {
            self.http.get_bounded(&url, MAX_PACKUMENT_BYTES)
        }) {
            Ok(body) => parse_npm_response(&body, package),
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
                Ok(r#"{"name": "foo", "dist-tags": {"latest": "2.0.0"}, "versions": {"2.0.0": {}}, "time": {"2.0.0": "2024-01-15T10:30:00Z"}}"#.to_string())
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
        let candidate = NpmCollector::new(&http)
            .with_retry_delay(std::time::Duration::ZERO)
            .latest_version("foo")
            .unwrap()
            .candidate()
            .unwrap();
        assert_eq!(candidate.version, "2.0.0");
        assert_eq!(http.calls.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn latest_tag_extracted() {
        let body = r#"{"name": "foo", "dist-tags": {"latest": "2.0.0"}, "versions": {"2.0.0": {}}, "time": {"2.0.0": "2024-01-15T10:30:00Z"}}"#;
        let candidate = parse_npm_response(body, "foo")
            .unwrap()
            .candidate()
            .unwrap();
        assert_eq!(candidate.version, "2.0.0");
        assert_eq!(candidate.collector, "npm");
    }

    #[test]
    fn stable_tag_wins_over_later_dated_backport() {
        // `latest` is 2.0.0; 1.9.1 is a backport dated later. The tag
        // must win: without the `dist-tags` rename the tag never
        // deserializes and the fallback runs instead.
        let body = r#"{
            "name": "foo",
            "dist-tags": {"latest": "2.0.0"},
            "versions": {"1.9.1": {}, "2.0.0": {}},
            "time": {
                "1.9.1": "2024-06-01T00:00:00Z",
                "2.0.0": "2024-01-15T10:30:00Z"
            }
        }"#;
        let candidate = parse_npm_response(body, "foo")
            .unwrap()
            .candidate()
            .unwrap();
        assert_eq!(candidate.version, "2.0.0");
    }

    #[test]
    fn prerelease_latest_falls_back_to_highest_stable() {
        let body = r#"{
            "name": "foo",
            "dist-tags": {"latest": "3.0.0-beta.1"},
            "versions": {"1.0.0": {}, "2.0.0": {}, "3.0.0-beta.1": {}},
            "time": {
                "1.0.0": "2022-01-01T00:00:00Z",
                "2.0.0": "2024-01-15T10:30:00Z",
                "3.0.0-beta.1": "2024-06-01T00:00:00Z"
            }
        }"#;
        let candidate = parse_npm_response(body, "foo")
            .unwrap()
            .candidate()
            .unwrap();
        assert_eq!(candidate.version, "2.0.0");
    }

    #[test]
    fn unparsable_version_key_in_fallback_is_lost() {
        // A version key the fallback cannot order might be a
        // newer stable: skipping it silently would prove a
        // highest stable the body does not prove. Lost, like
        // crates.io.
        let body = r#"{
            "name": "foo",
            "dist-tags": {"latest": "3.0.0-beta.1"},
            "versions": {"2.0.0": {}, "not-a-version": {}, "3.0.0-beta.1": {}},
            "time": {"2.0.0": "2024-01-15T10:30:00Z"}
        }"#;
        assert!(parse_npm_response(body, "foo").is_err());
    }

    #[test]
    fn no_stable_version_is_no_stable() {
        // A prerelease-only packument is present-but-no-stable: the
        // package exists on npm, so it must never read as a miss.
        let body = r#"{
            "name": "foo",
            "dist-tags": {"latest": "3.0.0-beta.1"},
            "versions": {"3.0.0-beta.1": {}},
            "time": {"3.0.0-beta.1": "2024-06-01T00:00:00Z"}
        }"#;
        assert_eq!(
            parse_npm_response(body, "foo").unwrap(),
            VersionOutcome::NoStable
        );
    }

    #[test]
    fn same_second_tie_breaks_by_version_not_string() {
        // `9.0.0` sorts after `10.0.0` lexicographically; version
        // order must win the tie.
        let body = r#"{
            "name": "foo",
            "dist-tags": {"latest": "11.0.0-beta.1"},
            "versions": {"9.0.0": {}, "10.0.0": {}, "11.0.0-beta.1": {}},
            "time": {
                "9.0.0": "2024-01-15T10:30:00Z",
                "10.0.0": "2024-01-15T10:30:00Z",
                "11.0.0-beta.1": "2024-06-01T00:00:00Z"
            }
        }"#;
        let candidate = parse_npm_response(body, "foo")
            .unwrap()
            .candidate()
            .unwrap();
        assert_eq!(candidate.version, "10.0.0");
    }

    #[test]
    fn empty_latest_falls_back() {
        let body = r#"{"name": "foo", "dist-tags": {"latest": ""}, "versions": {"1.0.0": {}}, "time": {"1.0.0": "2024-01-15T10:30:00Z"}}"#;
        let candidate = parse_npm_response(body, "foo")
            .unwrap()
            .candidate()
            .unwrap();
        assert_eq!(candidate.version, "1.0.0");
    }

    #[test]
    fn invalid_json_is_err() {
        assert!(parse_npm_response("not json", "foo").is_err());
    }

    #[test]
    fn empty_object_is_err() {
        // `{}` must not default every field: reading it as a miss
        // would let the watcher fall back to another source
        // instead of reporting the registry Lost.
        assert!(parse_npm_response("{}", "foo").is_err());
    }

    #[test]
    fn proxy_error_object_is_err() {
        assert!(parse_npm_response(r#"{"error": "proxy failure"}"#, "foo").is_err());
    }

    #[test]
    fn missing_dist_tags_is_err() {
        let body = r#"{"name": "foo", "versions": {"2.0.0": {}}, "time": {"2.0.0": "2024-01-15T10:30:00Z"}}"#;
        assert!(parse_npm_response(body, "foo").is_err());
    }

    #[test]
    fn missing_versions_is_err() {
        let body = r#"{"name": "foo", "dist-tags": {"latest": "2.0.0"}, "time": {"2.0.0": "2024-01-15T10:30:00Z"}}"#;
        assert!(parse_npm_response(body, "foo").is_err());
    }

    #[test]
    fn empty_versions_is_err() {
        let body =
            r#"{"name": "foo", "dist-tags": {"latest": "2.0.0"}, "versions": {}, "time": {}}"#;
        assert!(parse_npm_response(body, "foo").is_err());
    }

    #[test]
    fn missing_time_is_err() {
        let body =
            r#"{"name": "foo", "dist-tags": {"latest": "2.0.0"}, "versions": {"2.0.0": {}}}"#;
        assert!(parse_npm_response(body, "foo").is_err());
    }

    #[test]
    fn scoped_name_encodes_slash_keeps_at() {
        use crate::http::FakeHttpClient;
        let http = FakeHttpClient::new().with(
            "https://registry.npmjs.org/@scope%2Fpkg",
            r#"{"name": "@scope/pkg", "dist-tags": {"latest": "1.0.0"}, "versions": {"1.0.0": {}}, "time": {"1.0.0": "2024-01-15T10:30:00Z"}}"#,
        );
        let collector = NpmCollector::new(&http);
        let candidate = collector
            .latest_version("@scope/pkg")
            .unwrap()
            .candidate()
            .unwrap();
        assert_eq!(candidate.version, "1.0.0");
        assert_eq!(
            http.gets(),
            vec!["https://registry.npmjs.org/@scope%2Fpkg".to_string()]
        );
    }

    #[test]
    fn not_found_is_none_not_lost() {
        use crate::http::FakeHttpClient;
        let http = FakeHttpClient::new().with_status(
            "https://registry.npmjs.org/unknown-pkg",
            404,
            "not found",
        );
        let collector = NpmCollector::new(&http);
        assert_eq!(
            collector.latest_version("unknown-pkg").unwrap(),
            VersionOutcome::NotFound
        );
    }

    #[test]
    fn numeric_post_release_latest_is_prerelease() {
        // SemVer: `2.0.0-1` is a pre-release, not a PEP 440
        // post-release — the `latest` tag must not win over the
        // stable 1.9.0.
        let body = r#"{
            "name": "foo",
            "dist-tags": {"latest": "2.0.0-1"},
            "versions": {"1.9.0": {}, "2.0.0-1": {}},
            "time": {
                "1.9.0": "2024-01-15T10:30:00Z",
                "2.0.0-1": "2024-06-01T00:00:00Z"
            }
        }"#;
        let candidate = parse_npm_response(body, "foo")
            .unwrap()
            .candidate()
            .unwrap();
        assert_eq!(candidate.version, "1.9.0");
    }

    #[test]
    fn numeric_post_release_in_fallback_is_prerelease() {
        // The fallback applies the same SemVer rule: the highest
        // version must be a stable one.
        let body = r#"{
            "name": "foo",
            "dist-tags": {"latest": "3.0.0-beta.1"},
            "versions": {"1.9.0": {}, "2.0.0-1": {}, "3.0.0-beta.1": {}},
            "time": {
                "1.9.0": "2024-01-15T10:30:00Z",
                "2.0.0-1": "2024-07-01T00:00:00Z",
                "3.0.0-beta.1": "2024-06-01T00:00:00Z"
            }
        }"#;
        let candidate = parse_npm_response(body, "foo")
            .unwrap()
            .candidate()
            .unwrap();
        assert_eq!(candidate.version, "1.9.0");
    }

    #[test]
    fn latest_not_in_versions_is_err() {
        // `latest` names a version the registry never published:
        // contradictory evidence reads Lost, never a queued
        // unpublished version.
        let body = r#"{
            "name": "foo",
            "dist-tags": {"latest": "9.9.9"},
            "versions": {"1.0.0": {}},
            "time": {"1.0.0": "2024-01-15T10:30:00Z"}
        }"#;
        assert!(parse_npm_response(body, "foo").is_err());
    }

    #[test]
    fn prerelease_latest_absent_from_versions_falls_back_to_highest_stable() {
        // A pre-release `latest` absent from `versions` is not
        // contradictory evidence: the tag is ignored and the
        // fallback returns the highest stable — only
        // a *stable* absent `latest` reads Lost (see the sibling
        // test above).
        let body = r#"{
            "name": "foo",
            "dist-tags": {"latest": "9.9.9-beta.1"},
            "versions": {"1.0.0": {}},
            "time": {"1.0.0": "2024-01-15T10:30:00Z"}
        }"#;
        let candidate = parse_npm_response(body, "foo")
            .unwrap()
            .candidate()
            .unwrap();
        assert_eq!(candidate.version, "1.0.0");
    }

    #[test]
    fn blank_version_key_in_fallback_is_lost() {
        // A blank key in `versions` is an unparsable version
        // key: the fallback reads Lost, like any other key it
        // cannot order.
        let body = r#"{
            "name": "foo",
            "dist-tags": {"latest": "3.0.0-beta.1"},
            "versions": {"": {}, "1.0.0": {}, "3.0.0-beta.1": {}},
            "time": {
                "": "2024-06-01T00:00:00Z",
                "1.0.0": "2024-01-15T10:30:00Z",
                "3.0.0-beta.1": "2024-06-01T00:00:00Z"
            }
        }"#;
        assert!(parse_npm_response(body, "foo").is_err());
    }

    #[test]
    fn wrong_package_name_is_err() {
        use crate::http::FakeHttpClient;
        let http = FakeHttpClient::new().with(
            "https://registry.npmjs.org/foo",
            r#"{"name": "bar", "dist-tags": {"latest": "9.9.9"}, "versions": {"9.9.9": {}}, "time": {"9.9.9": "2024-01-15T10:30:00Z"}}"#,
        );
        assert!(NpmCollector::new(&http).latest_version("foo").is_err());
    }

    #[test]
    fn prerelease_latest_fallback_picks_highest_stable_not_backport() {
        // The fallback orders by SemVer, not by date: 1.9.1 is a
        // backport published after 2.0.0, so the highest stable
        // version is 2.0.0.
        let body = r#"{
            "name": "foo",
            "dist-tags": {"latest": "3.0.0-beta.1"},
            "versions": {"1.9.1": {}, "2.0.0": {}, "3.0.0-beta.1": {}},
            "time": {
                "1.9.1": "2024-06-01T00:00:00Z",
                "2.0.0": "2024-01-15T10:30:00Z",
                "3.0.0-beta.1": "2024-07-01T00:00:00Z"
            }
        }"#;
        let candidate = parse_npm_response(body, "foo")
            .unwrap()
            .candidate()
            .unwrap();
        assert_eq!(candidate.version, "2.0.0");
    }

    #[test]
    fn dateless_stable_counts_in_fallback() {
        // Precedence needs no date: a stable version with no
        // `time` entry is still the fallback candidate, not
        // present-but-no-stable.
        let body = r#"{"name": "foo", "dist-tags": {"latest": "3.0.0-beta.1"}, "versions": {"2.0.0": {}, "3.0.0-beta.1": {}}, "time": {}}"#;
        let candidate = parse_npm_response(body, "foo")
            .unwrap()
            .candidate()
            .unwrap();
        assert_eq!(candidate.version, "2.0.0");
    }

    #[test]
    fn equal_precedence_fallback_tie_breaks_by_date() {
        // Build metadata carries no SemVer precedence, so the
        // later-published equal-precedence version (`build.1`,
        // against string order) wins the fallback.
        let body = r#"{
            "name": "foo",
            "dist-tags": {"latest": "3.0.0-beta.1"},
            "versions": {"2.0.0+build.1": {}, "2.0.0+build.2": {}, "3.0.0-beta.1": {}},
            "time": {
                "2.0.0+build.1": "2024-06-01T00:00:00Z",
                "2.0.0+build.2": "2024-01-15T10:30:00Z",
                "3.0.0-beta.1": "2024-07-01T00:00:00Z"
            }
        }"#;
        let candidate = parse_npm_response(body, "foo")
            .unwrap()
            .candidate()
            .unwrap();
        assert_eq!(candidate.version, "2.0.0+build.1");
    }

    #[test]
    fn fallback_candidate_version_is_trimmed() {
        let body = r#"{"name": "foo", "dist-tags": {"latest": "3.0.0-beta.1"}, "versions": {" 2.0.0 ": {}, "3.0.0-beta.1": {}}, "time": {" 2.0.0 ": "2024-01-15T10:30:00Z", "3.0.0-beta.1": "2024-06-01T00:00:00Z"}}"#;
        let candidate = parse_npm_response(body, "foo")
            .unwrap()
            .candidate()
            .unwrap();
        assert_eq!(candidate.version, "2.0.0");
    }

    #[test]
    fn packument_past_the_plain_get_cap_still_reads() {
        // The packument lists every version ever published, so a
        // long-lived package (typescript, past 16 MiB) exceeds
        // plain `get`'s 10 MiB read cap and reads Lost. The
        // collector's bounded read sits well past that size.
        use crate::http::DefaultCappedHttpClient;
        let pad = "x".repeat(17 * 1024 * 1024);
        let body = format!(
            r#"{{"name": "foo", "dist-tags": {{"latest": "1.0.0"}}, "versions": {{"1.0.0": {{"pad": "{pad}"}}}}, "time": {{"1.0.0": "2024-01-15T10:30:00Z"}}}}"#
        );
        let http = DefaultCappedHttpClient::new(body);
        let candidate = NpmCollector::new(&http)
            .latest_version("foo")
            .unwrap()
            .candidate()
            .unwrap();
        assert_eq!(candidate.version, "1.0.0");
    }
}
