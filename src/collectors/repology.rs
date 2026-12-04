//! Repology collector (primary).
//!
//! Repology aggregates package versions across hundreds of distros and
//! upstreams. Endpoint: `GET /api/v1/project/<name>` returns a JSON array
//! of packages with `repo`, `version`, and `status` (one of `newest`,
//! `devel`, `unique`, `outdated`, `legacy`, `rolling`, `noscheme`,
//! `incorrect`, `untrusted`, `ignored`).
//!
//! The collector takes the highest version (by RPM comparison) among
//! entries with status `newest`, but only when at least two distinct
//! repos report that version: `newest` is a max, not a consensus, so
//! one inflated repo entry confirms only with another source. A single
//! `newest` repo returns the candidate as not-multi-source, so the
//! confirmation rule falls through to agreement with another collector
//! or to the direct upstream check. When no entry is `newest`, it falls
//! back to the highest version among release statuses (`unique`,
//! `outdated`, `legacy`, `rolling`). Development, incorrect, untrusted,
//! and ignored entries stay out.
//!
//! Rate limit: 1 request per second. Every request identifies itself with
//! a User-Agent linking to the project repository (see `crate::http`).

use crate::collectors::{encode_path, Candidate, Collector};
use crate::http::{HttpClient, HttpError};
use crate::version::rpmvercmp;
use serde::Deserialize;
use std::cell::Cell;
use std::time::{Duration, Instant};

/// The Repology rate limit: 1 request per second.
pub const MIN_INTERVAL: Duration = Duration::from_secs(1);

pub const REPOLOGY_API: &str = "https://repology.org/api/v1";

/// Statuses that denote a real release (used for the fallback max).
const RELEASE_STATUSES: &[&str] = &["newest", "unique", "outdated", "legacy", "rolling"];

/// A JSON null reads as the field's default: serde's `default`
/// covers a missing field, not an explicit null, so one
/// `version: null` entry failed the whole Vec parse (Err ->
/// Lost) when usable entries were present.
fn null_as_default<'de, D>(deserializer: D) -> Result<String, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Option::<String>::deserialize(deserializer).map(|value| value.unwrap_or_default())
}

#[derive(Debug, Deserialize)]
struct RepologyPackage {
    #[serde(default, deserialize_with = "null_as_default")]
    repo: String,
    // Defaulted like the other fields: one entry missing its
    // version — or carrying an explicit null — must not fail
    // the whole Vec parse (Err -> Lost) when usable entries
    // are present — it flows through the empty-filter in
    // `max_version` like an empty version.
    #[serde(default, deserialize_with = "null_as_default")]
    version: String,
    #[serde(default, deserialize_with = "null_as_default")]
    status: String,
}

/// Parse a Repology `/api/v1/project/<name>` response. Returns the newest
/// version, or None for a response with no usable release entry. A body
/// that fails to parse is an error, never a miss: a 200-with-garbage
/// must read Lost, not NotFound (see `collect_outcomes`).
pub fn parse_repology_response(body: &str) -> Result<Option<Candidate>, HttpError> {
    let mut packages: Vec<RepologyPackage> = serde_json::from_str(body)
        .map_err(|e| HttpError::Other(format!("invalid Repology response: {e}")))?;
    // Versions are normalized once, here, at parse: rpmvercmp
    // does not ignore trailing separators, so a padded version
    // would fail equality against the trimmed best and drop a
    // distinct repo. Normalizing at every compare instead kept
    // producing a new untrimmed compare each round; a version
    // entering the collector is normalized once, and every
    // compare below reads the normalized value.
    for package in &mut packages {
        package.version = package.version.trim().to_string();
    }
    if packages.is_empty() {
        return Ok(None);
    }

    // Prefer the highest version among `newest` entries — but only
    // when at least two distinct repos report that version. A single
    // `newest` entry is a max, not a consensus: one inflated repo entry
    // confirms only with another source. With a single newest repo the
    // candidate is returned as not-multi-source, so the confirmation
    // rule falls through to agreement with another collector or to the
    // direct upstream check.
    let newest: Vec<&RepologyPackage> = packages.iter().filter(|p| p.status == "newest").collect();
    if let Some(best) = max_version(&newest) {
        // Versions are normalized at parse, so this compare reads
        // the normalized values: a padded newest entry matches the
        // best and keeps its repo, preserving self-confirmation.
        // An empty repo is not a source: an explicit null reads as
        // "" through `null_as_default`, and counting it would let
        // one real newest plus one null-repo newest self-confirm
        // on a single real source, so empty repos are filtered
        // before counting, the same way empty versions are
        // filtered in `max_version`.
        let repos: std::collections::HashSet<&str> = newest
            .iter()
            .filter(|p| rpmvercmp(&p.version, &best) == std::cmp::Ordering::Equal)
            .filter(|p| !p.repo.is_empty())
            .map(|p| p.repo.as_str())
            .collect();
        return Ok(Some(Candidate {
            collector: "repology",
            version: best,
            multi_source: repos.len() >= 2,
        }));
    }

    // Fallback: highest version among release statuses.
    let release: Vec<&RepologyPackage> = packages
        .iter()
        .filter(|p| RELEASE_STATUSES.contains(&p.status.as_str()))
        .collect();
    Ok(max_version(&release).map(|version| Candidate {
        collector: "repology",
        version,
        multi_source: false,
    }))
}

/// The highest version (by RPM comparison) in the list, or None.
/// An empty version is not a version: it is skipped, like the
/// other collectors map an empty best to None — an all-empty
/// newest must never confirm as a self-confirming empty
/// candidate that shadows real candidates.
fn max_version(packages: &[&RepologyPackage]) -> Option<String> {
    packages
        .iter()
        .map(|p| p.version.clone())
        .filter(|version| !version.is_empty())
        .max_by(|a, b| rpmvercmp(a, b))
}

pub struct RepologyCollector<'a> {
    http: &'a dyn HttpClient,
    min_interval: Duration,
    last_request: Cell<Option<Instant>>,
}

impl<'a> RepologyCollector<'a> {
    /// A collector that paces requests to the Repology rate limit
    /// (1 request per second).
    pub fn new(http: &'a dyn HttpClient) -> Self {
        RepologyCollector {
            http,
            min_interval: MIN_INTERVAL,
            last_request: Cell::new(None),
        }
    }

    /// A collector with a custom minimum interval between requests (used
    /// by the tests to disable pacing).
    pub fn with_interval(http: &'a dyn HttpClient, min_interval: Duration) -> Self {
        RepologyCollector {
            http,
            min_interval,
            last_request: Cell::new(None),
        }
    }

    /// Sleep until `min_interval` has passed since the last request.
    fn pace(&self) {
        if let Some(last) = self.last_request.get() {
            let elapsed = last.elapsed();
            if elapsed < self.min_interval {
                std::thread::sleep(self.min_interval - elapsed);
            }
        }
        self.last_request.set(Some(Instant::now()));
    }
}

impl<'a> Collector for RepologyCollector<'a> {
    fn name(&self) -> &'static str {
        "repology"
    }

    fn latest_version(&self, package: &str) -> Result<Option<Candidate>, HttpError> {
        self.pace();
        let url = format!("{REPOLOGY_API}/project/{}", encode_path(package));
        // A 404 is a fact about Repology, not a loss: the project
        // is unknown there. Only Repology and PyPI map a 404 to
        // None — a 404 on Anitya or Distrowatch means the endpoint
        // or table is gone, so it reads Lost (see
        // `collect_outcomes`).
        match self.http.get(&url) {
            Ok(body) => parse_repology_response(&body),
            Err(e) if e.is_not_found() => Ok(None),
            Err(e) => Err(e),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const FIXTURE: &str = r#"[
        {"repo": "opensuse_tumbleweed", "version": "1.9", "status": "outdated"},
        {"repo": "fedora_41", "version": "2.0", "status": "newest"},
        {"repo": "debian_12", "version": "2.0", "status": "newest"},
        {"repo": "arch", "version": "2.1", "status": "devel"},
        {"repo": "gentoo", "version": "0.5", "status": "incorrect"}
    ]"#;

    #[test]
    fn newest_wins_over_outdated() {
        let candidate = parse_repology_response(FIXTURE).unwrap().unwrap();
        assert_eq!(candidate.version, "2.0");
        assert!(candidate.multi_source);
        assert_eq!(candidate.collector, "repology");
    }

    #[test]
    fn devel_and_incorrect_are_ignored() {
        // 2.1 is `devel` and 0.5 is `incorrect`; neither may win.
        let candidate = parse_repology_response(FIXTURE).unwrap().unwrap();
        assert_ne!(candidate.version, "2.1");
        assert_ne!(candidate.version, "0.5");
    }

    #[test]
    fn fallback_to_release_max_when_no_newest() {
        let body = r#"[
            {"repo": "opensuse_tumbleweed", "version": "1.9", "status": "outdated"},
            {"repo": "debian_12", "version": "1.10", "status": "outdated"}
        ]"#;
        let candidate = parse_repology_response(body).unwrap().unwrap();
        // 1.10 > 1.9 by RPM comparison.
        assert_eq!(candidate.version, "1.10");
        assert!(!candidate.multi_source);
    }

    #[test]
    fn empty_response_is_none() {
        assert_eq!(parse_repology_response("[]").unwrap(), None);
    }

    #[test]
    fn single_newest_repo_does_not_confirm() {
        // Hostile: one repo at `newest` is a max, not a consensus.
        // The candidate is returned as not-multi-source, so the
        // confirmation rule falls through to agreement / upstream.
        let body = r#"[
            {"repo": "opensuse_tumbleweed", "version": "1.9", "status": "outdated"},
            {"repo": "fedora_41", "version": "2.0", "status": "newest"}
        ]"#;
        let candidate = parse_repology_response(body).unwrap().unwrap();
        assert_eq!(candidate.version, "2.0");
        assert!(!candidate.multi_source);
    }

    #[test]
    fn two_newest_repos_confirm() {
        // Two distinct repos at the same `newest` version: multi-source.
        let body = r#"[
            {"repo": "fedora_41", "version": "2.0", "status": "newest"},
            {"repo": "debian_12", "version": "2.0", "status": "newest"}
        ]"#;
        let candidate = parse_repology_response(body).unwrap().unwrap();
        assert_eq!(candidate.version, "2.0");
        assert!(candidate.multi_source);
    }

    #[test]
    fn null_repo_newest_does_not_self_confirm() {
        // An explicit `repo: null` reads as "" through
        // `null_as_default`: one real newest plus one null-repo
        // newest at the same version is a single real source, not
        // a consensus, so the empty repo must not count.
        let body = r#"[
            {"repo": "fedora_41", "version": "2.0", "status": "newest"},
            {"repo": null, "version": "2.0", "status": "newest"}
        ]"#;
        let candidate = parse_repology_response(body).unwrap().unwrap();
        assert_eq!(candidate.version, "2.0");
        assert!(!candidate.multi_source);
        // Two real repos still confirm, with a null-repo third
        // entry alongside.
        let body = r#"[
            {"repo": "fedora_41", "version": "2.0", "status": "newest"},
            {"repo": "debian_12", "version": "2.0", "status": "newest"},
            {"repo": null, "version": "2.0", "status": "newest"}
        ]"#;
        let candidate = parse_repology_response(body).unwrap().unwrap();
        assert_eq!(candidate.version, "2.0");
        assert!(candidate.multi_source);
    }

    #[test]
    fn padded_newest_versions_still_confirm() {
        // A trailing space on one newest entry must not drop its
        // repo: rpmvercmp does not ignore trailing separators, and
        // versions are trimmed once at parse, so the compare only
        // ever sees trimmed values.
        let body = r#"[
            {"repo": "fedora_41", "version": "2.0", "status": "newest"},
            {"repo": "debian_12", "version": "2.0 ", "status": "newest"}
        ]"#;
        let candidate = parse_repology_response(body).unwrap().unwrap();
        assert_eq!(candidate.version, "2.0");
        assert!(candidate.multi_source);
    }

    #[test]
    fn two_newest_repos_at_different_versions_do_not_confirm() {
        // Two `newest` entries, but only one repo at the max version:
        // still a single source for the max.
        let body = r#"[
            {"repo": "fedora_41", "version": "2.0", "status": "newest"},
            {"repo": "debian_12", "version": "1.9", "status": "newest"}
        ]"#;
        let candidate = parse_repology_response(body).unwrap().unwrap();
        assert_eq!(candidate.version, "2.0");
        assert!(!candidate.multi_source);
    }

    #[test]
    fn empty_versions_read_as_no_candidate() {
        // All-empty `newest` versions map to None, like
        // Anitya/PyPI/Distrowatch — an empty best never confirms
        // as a self-confirming empty candidate.
        let body = r#"[
            {"repo": "fedora_41", "version": "", "status": "newest"},
            {"repo": "debian_12", "version": "", "status": "newest"}
        ]"#;
        assert_eq!(parse_repology_response(body).unwrap(), None);
        // An empty `newest` does not shadow a real release version.
        let body = r#"[
            {"repo": "fedora_41", "version": "", "status": "newest"},
            {"repo": "opensuse_tumbleweed", "version": "1.9", "status": "outdated"}
        ]"#;
        let candidate = parse_repology_response(body).unwrap().unwrap();
        assert_eq!(candidate.version, "1.9");
        // A whitespace-only `newest` is not a version either.
        let body = r#"[
            {"repo": "fedora_41", "version": " ", "status": "newest"},
            {"repo": "opensuse_tumbleweed", "version": "1.9", "status": "outdated"}
        ]"#;
        let candidate = parse_repology_response(body).unwrap().unwrap();
        assert_eq!(candidate.version, "1.9");
    }

    #[test]
    fn entry_missing_its_version_field_does_not_poison_the_read() {
        // A missing `version` field defaults to empty, like an
        // empty version: the entry drops out of the max, and the
        // usable entries still read — one malformed entry must
        // not fail the whole response (Err -> Lost).
        let body = r#"[
            {"repo": "fedora_41", "status": "newest"},
            {"repo": "debian_12", "version": "2.0", "status": "newest"},
            {"repo": "opensuse_tumbleweed", "version": "2.0", "status": "newest"}
        ]"#;
        let candidate = parse_repology_response(body).unwrap().unwrap();
        assert_eq!(candidate.version, "2.0");
        assert!(candidate.multi_source);
        // All entries missing `version`: no usable entry, None —
        // not an error.
        let body = r#"[
            {"repo": "fedora_41", "status": "newest"},
            {"repo": "debian_12", "status": "newest"}
        ]"#;
        assert_eq!(parse_repology_response(body).unwrap(), None);
    }

    #[test]
    fn entry_with_explicit_null_version_does_not_poison_the_read() {
        // An explicit `version: null` defaults like a missing
        // field: serde's `default` covers a missing field, not a
        // null, so one null entry failed the whole Vec parse
        // (Err -> Lost) when usable entries were present.
        let body = r#"[
            {"repo": "fedora_41", "version": null, "status": "newest"},
            {"repo": "debian_12", "version": "2.0", "status": "newest"},
            {"repo": "opensuse_tumbleweed", "version": "2.0", "status": "newest"}
        ]"#;
        let candidate = parse_repology_response(body).unwrap().unwrap();
        assert_eq!(candidate.version, "2.0");
        assert!(candidate.multi_source);
        // All entries null: no usable entry, None — not an error.
        let body = r#"[
            {"repo": "fedora_41", "version": null, "status": "newest"},
            {"repo": "debian_12", "version": null, "status": "newest"}
        ]"#;
        assert_eq!(parse_repology_response(body).unwrap(), None);
    }

    #[test]
    fn invalid_json_is_err() {
        assert!(parse_repology_response("not json").is_err());
    }

    #[test]
    fn pacing_enforces_min_interval() {
        use crate::http::FakeHttpClient;
        let http = FakeHttpClient::new().with(
            "https://repology.org/api/v1/project/foo",
            r#"[{"repo": "fedora_41", "version": "2.0", "status": "newest"}]"#,
        );
        let collector = RepologyCollector::with_interval(&http, Duration::from_millis(100));
        let start = Instant::now();
        collector.latest_version("foo").unwrap();
        collector.latest_version("foo").unwrap();
        // The second request waits for the interval (the first is free).
        assert!(start.elapsed() >= Duration::from_millis(90));
    }

    #[test]
    fn zero_interval_does_not_pace() {
        use crate::http::FakeHttpClient;
        let http = FakeHttpClient::new().with(
            "https://repology.org/api/v1/project/foo",
            r#"[{"repo": "fedora_41", "version": "2.0", "status": "newest"}]"#,
        );
        let collector = RepologyCollector::with_interval(&http, Duration::from_secs(0));
        let start = Instant::now();
        collector.latest_version("foo").unwrap();
        collector.latest_version("foo").unwrap();
        assert!(start.elapsed() < Duration::from_millis(50));
    }
}
