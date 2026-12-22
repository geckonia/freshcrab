//! crates.io collector (registry-driven).
//!
//! Source: the sparse index, `GET https://index.crates.io/<path>`
//! where `<path>` is derived from the crate name (see
//! `index_path`). The body is NDJSON, one object per published
//! version carrying `name`, `vers`, the `yanked` flag and
//! `pubtime`. The candidate is the highest live stable version by
//! SemVer precedence, with `pubtime` breaking ties between
//! equal-precedence versions (build-metadata variants); yanked
//! versions never count, and a crate with no live stable version
//! has no candidate. The index is the version list crates.io
//! recommends for this read: it carries every version in one
//! file, where the crate API endpoint's `versions` list is
//! being removed.
//!
//! Only used where `Source0` needs it (see
//! `crate::collectors::source0`): the package name is the registry
//! name from the `Source0` URL.

use crate::collectors::{Candidate, Collector, VersionOutcome, encode_path};
use crate::http::{HttpClient, HttpError};
use crate::version::parse_rfc3339_to_epoch;
use serde::Deserialize;
use std::collections::HashSet;

pub const CRATES_INDEX: &str = "https://index.crates.io";

/// Largest sparse-index body read, in bytes. The biggest index
/// files (a long-lived crate with many dependencies per version)
/// run to a few MiB; the cap sits well past them and a body past
/// it errors instead of truncating, so a partial version list
/// can never read as complete.
const MAX_INDEX_BYTES: usize = 32 * 1024 * 1024;

#[derive(Debug, Deserialize)]
struct IndexEntry {
    name: String,
    vers: String,
    // Required: a line with no `yanked` flag is a shape change,
    // not a live version — defaulting it would let a yanked
    // version back in as a candidate.
    yanked: bool,
    #[serde(default)]
    pubtime: Option<String>,
}

/// The sparse-index path for a crate name: the lowercased name
/// under `1/` (one character), `2/` (two), `3/<first>/` (three)
/// or `<first two>/<next two>/` (four or more). None for an empty
/// name, which names no crate.
fn index_path(package: &str) -> Option<String> {
    let name = package.to_ascii_lowercase();
    let chars: Vec<char> = name.chars().collect();
    let segment = |range: std::ops::Range<usize>| -> String {
        encode_path(&chars[range].iter().collect::<String>())
    };
    let encoded = encode_path(&name);
    match chars.len() {
        0 => None,
        1 => Some(format!("1/{encoded}")),
        2 => Some(format!("2/{encoded}")),
        3 => Some(format!("3/{}/{encoded}", segment(0..1))),
        _ => Some(format!("{}/{}/{encoded}", segment(0..2), segment(2..4))),
    }
}

/// Parse a sparse-index body. Returns the highest live stable
/// version, or `NoStable` when the crate exists but has no live
/// stable version at all — a prerelease-only or all-yanked crate
/// is present-but-no-stable, never a miss (see `VersionOutcome`).
/// The parse fails closed: an empty body, a line that is not an
/// index entry, a name that does not match the requested crate,
/// a duplicate or unparsable version, or an unparsable
/// `pubtime` is an error, never a miss or a partial list — a
/// 200-with-garbage must read Lost, not NotFound (see
/// `collect_outcomes`). A missing `pubtime` only loses the
/// tie-break between equal-precedence versions; precedence
/// itself needs no date.
pub fn parse_crates_response(body: &str, package: &str) -> Result<VersionOutcome, HttpError> {
    if body.len() > MAX_INDEX_BYTES {
        return Err(HttpError::Other(format!(
            "invalid crates.io index response: body exceeds {MAX_INDEX_BYTES} bytes"
        )));
    }
    let mut seen: HashSet<String> = HashSet::new();
    let mut best: Option<(semver::Version, i64, String)> = None;
    let mut entries = 0usize;
    for line in body.lines() {
        let entry: IndexEntry = serde_json::from_str(line)
            .map_err(|e| HttpError::Other(format!("invalid crates.io index response: {e}")))?;
        entries += 1;
        if !entry.name.eq_ignore_ascii_case(package) {
            return Err(HttpError::Other(format!(
                "invalid crates.io index response: name {} does not match {package}",
                entry.name
            )));
        }
        if !seen.insert(entry.vers.clone()) {
            return Err(HttpError::Other(format!(
                "invalid crates.io index response: duplicate version {}",
                entry.vers
            )));
        }
        // Every index version is full SemVer; one that does not
        // parse as written is a malformed body, not a version to
        // skip silently or pad into shape.
        let parsed = semver::Version::parse(&entry.vers).map_err(|_| {
            HttpError::Other(format!(
                "invalid crates.io index response: version {} is not SemVer",
                entry.vers
            ))
        })?;
        let epoch = match entry.pubtime.as_deref() {
            Some(pubtime) => parse_rfc3339_to_epoch(pubtime).ok_or_else(|| {
                HttpError::Other(format!(
                    "invalid crates.io index response: pubtime {pubtime} does not parse"
                ))
            })?,
            None => i64::MIN,
        };
        // Live stable versions only: a yanked version is not
        // consumable and a pre-release is not the latest stable.
        if entry.yanked || !parsed.pre.is_empty() {
            continue;
        }
        let candidate = (parsed, epoch, entry.vers);
        // `cmp_precedence`, not `Ord`: the total order compares
        // build metadata, which carries no precedence and must
        // not outrank the pubtime tie-break.
        if best.as_ref().is_none_or(|current| {
            candidate
                .0
                .cmp_precedence(&current.0)
                .then_with(|| candidate.1.cmp(&current.1))
                .then_with(|| candidate.2.cmp(&current.2))
                .is_gt()
        }) {
            best = Some(candidate);
        }
    }
    if entries == 0 {
        // A real crate lists at least one version, so an empty
        // body is a malformed 200, not a no-stable miss.
        return Err(HttpError::Other(
            "invalid crates.io index response: empty index".to_string(),
        ));
    }
    match best {
        Some((_, _, version)) => Ok(VersionOutcome::Found(Candidate {
            collector: "crates",
            version,
            multi_source: false,
        })),
        None => Ok(VersionOutcome::NoStable),
    }
}

pub struct CratesCollector<'a> {
    http: &'a dyn HttpClient,
    /// Pause before the one transient retry (see
    /// `latest_version`).
    retry_delay: std::time::Duration,
}

impl<'a> CratesCollector<'a> {
    pub fn new(http: &'a dyn HttpClient) -> Self {
        CratesCollector {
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

impl<'a> Collector for CratesCollector<'a> {
    fn name(&self) -> &'static str {
        "crates"
    }

    fn latest_version(&self, package: &str) -> Result<VersionOutcome, HttpError> {
        // Only registry-named packages reach this collector; the
        // caller maps the Source0 URL to the crate name. Here the
        // package is already the crate name.
        let Some(path) = index_path(package) else {
            return Err(HttpError::Other(
                "invalid crates.io index request: empty crate name".to_string(),
            ));
        };
        let url = format!("{CRATES_INDEX}/{path}");
        // A 404 is a fact about the registry, not a loss: the crate
        // is unknown there. Only Repology, PyPI, npm and crates.io map
        // a 404 to `NotFound` — a 404 on Anitya or Distrowatch means
        // the endpoint or table is gone, so it reads Lost (see
        // `collect_outcomes`). A 200 with no live stable version is
        // not a 404: the parse returns `NoStable` for that. The read
        // is bounded: an index body past the cap errors rather than
        // truncating into a partial version list.
        match crate::http::retry_transient_once(self.retry_delay, || {
            self.http.get_bounded(&url, MAX_INDEX_BYTES)
        }) {
            Ok(body) => parse_crates_response(&body, package),
            Err(e) if e.is_not_found() => Ok(VersionOutcome::NotFound),
            Err(e) => Err(e),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(name: &str, vers: &str, yanked: bool, pubtime: &str) -> String {
        format!(r#"{{"name":"{name}","vers":"{vers}","yanked":{yanked},"pubtime":"{pubtime}"}}"#)
    }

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
                Ok(entry("foo", "2.0.0", false, "2024-01-15T10:30:00Z").to_string())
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
        let candidate = CratesCollector::new(&http)
            .with_retry_delay(std::time::Duration::ZERO)
            .latest_version("foo")
            .unwrap()
            .candidate()
            .unwrap();
        assert_eq!(candidate.version, "2.0.0");
        assert_eq!(http.calls.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn highest_stable_version_extracted() {
        // Real index lines carry deps, features and a checksum
        // beside the fields read here.
        let body = [
            entry("foo", "1.0.0", false, "2022-01-01T00:00:00Z"),
            r#"{"name":"foo","vers":"2.0.0","deps":[{"name":"bar","req":"^1","features":[],"optional":false,"default_features":true,"target":null,"kind":"normal"}],"cksum":"00","features":{"default":[]},"yanked":false,"pubtime":"2024-01-15T10:30:00Z"}"#.to_string(),
        ]
        .join("\n");
        let candidate = parse_crates_response(&body, "foo")
            .unwrap()
            .candidate()
            .unwrap();
        assert_eq!(candidate.version, "2.0.0");
        assert_eq!(candidate.collector, "crates");
    }

    #[test]
    fn sparse_index_picks_highest_stable_not_backport() {
        // The sparse index lists every version; the highest live
        // stable version wins over a later-dated backport and a
        // newer pre-release.
        let body = concat!(
            r#"{"name":"foo","vers":"2.0.0","yanked":false,"pubtime":"2024-01-15T10:30:00Z"}"#,
            "\n",
            r#"{"name":"foo","vers":"1.9.1","yanked":false,"pubtime":"2024-06-01T00:00:00Z"}"#,
            "\n",
            r#"{"name":"foo","vers":"3.0.0-beta.1","yanked":false,"pubtime":"2024-07-01T00:00:00Z"}"#,
            "\n",
        );
        let candidate = parse_crates_response(body, "foo")
            .unwrap()
            .candidate()
            .unwrap();
        assert_eq!(candidate.version, "2.0.0");
    }

    #[test]
    fn yanked_versions_never_count() {
        // The highest stable version is yanked: the highest live
        // stable version is 1.0.0, even though a backport is dated
        // later than both.
        let body = [
            entry("foo", "1.0.0", false, "2022-01-01T00:00:00Z"),
            entry("foo", "2.0.0", true, "2024-01-15T10:30:00Z"),
            entry("foo", "1.9.1", false, "2024-06-01T00:00:00Z"),
        ]
        .join("\n");
        let candidate = parse_crates_response(&body, "foo")
            .unwrap()
            .candidate()
            .unwrap();
        assert_eq!(candidate.version, "1.9.1");
    }

    #[test]
    fn no_stable_version_is_no_stable() {
        // A prerelease-only crate is present-but-no-stable: the
        // crate exists on crates.io, so it must never read as a
        // miss. An all-yanked stable set reads the same.
        let body = entry("foo", "3.0.0-beta.1", false, "2024-06-01T00:00:00Z");
        assert_eq!(
            parse_crates_response(&body, "foo").unwrap(),
            VersionOutcome::NoStable
        );
        let body = entry("foo", "2.0.0", true, "2024-06-01T00:00:00Z");
        assert_eq!(
            parse_crates_response(&body, "foo").unwrap(),
            VersionOutcome::NoStable
        );
    }

    #[test]
    fn equal_precedence_tie_breaks_by_pubtime() {
        // Build metadata carries no SemVer precedence, so the
        // later-published of two equal-precedence versions wins;
        // a version with no `pubtime` loses that tie-break but
        // still counts on precedence alone.
        // The later-published variant is `build.1`, against
        // string order: the date, not the build label, decides.
        let body = [
            entry("foo", "2.0.0+build.2", false, "2024-01-15T10:30:00Z"),
            entry("foo", "2.0.0+build.1", false, "2024-06-01T00:00:00Z"),
            entry("foo", "1.0.0", false, "2024-07-01T00:00:00Z"),
        ]
        .join("\n");
        let candidate = parse_crates_response(&body, "foo")
            .unwrap()
            .candidate()
            .unwrap();
        assert_eq!(candidate.version, "2.0.0+build.1");

        let body = r#"{"name":"foo","vers":"2.0.0","yanked":false}"#;
        let candidate = parse_crates_response(body, "foo")
            .unwrap()
            .candidate()
            .unwrap();
        assert_eq!(candidate.version, "2.0.0");

        // Against a dated equal-precedence version, the dateless
        // one loses the tie-break.
        let body = [
            r#"{"name":"foo","vers":"2.0.0+build.9","yanked":false}"#.to_string(),
            entry("foo", "2.0.0+build.1", false, "2024-01-15T10:30:00Z"),
        ]
        .join("\n");
        let candidate = parse_crates_response(&body, "foo")
            .unwrap()
            .candidate()
            .unwrap();
        assert_eq!(candidate.version, "2.0.0+build.1");
    }

    #[test]
    fn numeric_post_release_is_prerelease() {
        // SemVer: `2.0.0-1` is a pre-release, not a PEP 440
        // post-release — it must not win over the stable 1.9.0.
        let body = [
            entry("foo", "1.9.0", false, "2024-01-15T10:30:00Z"),
            entry("foo", "2.0.0-1", false, "2024-06-01T00:00:00Z"),
        ]
        .join("\n");
        let candidate = parse_crates_response(&body, "foo")
            .unwrap()
            .candidate()
            .unwrap();
        assert_eq!(candidate.version, "1.9.0");
    }

    #[test]
    fn malformed_index_is_err() {
        // Every shape failure reads Lost, never a miss or a
        // partial list: garbage, an empty body, the old crate API
        // shape, a missing `yanked` flag, a duplicate version, an
        // unparsable version and an unparsable `pubtime`.
        for body in [
            "not json",
            "",
            r#"{"crate": {"name": "foo", "max_stable_version": "2.0.0"}, "versions": null}"#,
            r#"{"name":"foo","vers":"2.0.0","pubtime":"2024-01-15T10:30:00Z"}"#,
            r#"{"name":"foo","vers":"banana","yanked":false,"pubtime":"2024-01-15T10:30:00Z"}"#,
            r#"{"name":"foo","vers":"2.0","yanked":false,"pubtime":"2024-01-15T10:30:00Z"}"#,
            r#"{"name":"foo","vers":"2.0.0","yanked":false,"pubtime":"not-a-date"}"#,
        ] {
            assert!(parse_crates_response(body, "foo").is_err(), "{body}");
        }
        let duplicate = [
            entry("foo", "2.0.0", false, "2024-01-15T10:30:00Z"),
            entry("foo", "2.0.0", true, "2024-01-15T10:30:00Z"),
        ]
        .join("\n");
        assert!(parse_crates_response(&duplicate, "foo").is_err());
        // A garbage line after a good one is still an error: the
        // good prefix must not read as the complete list.
        let truncated = format!(
            "{}\n{{\"name\":\"foo\",\"vers\":",
            entry("foo", "2.0.0", false, "2024-01-15T10:30:00Z")
        );
        assert!(parse_crates_response(&truncated, "foo").is_err());
    }

    #[test]
    fn wrong_crate_name_is_err() {
        // Name corroboration covers every line, not just the
        // first: another crate's entry anywhere in the body is
        // contradictory evidence.
        let body = [
            entry("foo", "1.0.0", false, "2024-01-15T10:30:00Z"),
            entry("bar", "9.9.9", false, "2024-01-15T10:30:00Z"),
        ]
        .join("\n");
        assert!(parse_crates_response(&body, "foo").is_err());
        // The canonical index name corroborates a differently
        // cased request name.
        let body = entry("Foo", "1.0.0", false, "2024-01-15T10:30:00Z");
        assert!(parse_crates_response(&body, "foo").is_ok());
    }

    #[test]
    fn index_paths_follow_name_length() {
        assert_eq!(index_path("a").as_deref(), Some("1/a"));
        assert_eq!(index_path("ab").as_deref(), Some("2/ab"));
        assert_eq!(index_path("abc").as_deref(), Some("3/a/abc"));
        assert_eq!(index_path("abcd").as_deref(), Some("ab/cd/abcd"));
        assert_eq!(index_path("serde").as_deref(), Some("se/rd/serde"));
        // The path is the lowercased name; `-` and `_` stay
        // distinct, as they name distinct crates.
        assert_eq!(index_path("Foo_Bar").as_deref(), Some("fo/o_/foo_bar"));
        assert_eq!(index_path("foo-bar").as_deref(), Some("fo/o-/foo-bar"));
        assert_eq!(index_path(""), None);
        // An empty name errors at the collector instead of
        // reading some index path.
        use crate::http::FakeHttpClient;
        let http = FakeHttpClient::new();
        assert!(CratesCollector::new(&http).latest_version("").is_err());
    }

    #[test]
    fn collector_reads_the_index_path() {
        use crate::http::FakeHttpClient;
        let http = FakeHttpClient::new().with(
            "https://index.crates.io/fo/o_/foo_bar",
            &entry("foo_bar", "1.0.0", false, "2024-01-15T10:30:00Z"),
        );
        let candidate = CratesCollector::new(&http)
            .latest_version("Foo_Bar")
            .unwrap()
            .candidate()
            .unwrap();
        assert_eq!(candidate.version, "1.0.0");
        assert_eq!(
            http.gets(),
            vec!["https://index.crates.io/fo/o_/foo_bar".to_string()]
        );
    }

    #[test]
    fn not_found_is_none_not_lost() {
        use crate::http::FakeHttpClient;
        let http = FakeHttpClient::new().with_status(
            "https://index.crates.io/un/kn/unknown-crate",
            404,
            "not found",
        );
        let collector = CratesCollector::new(&http);
        assert_eq!(
            collector.latest_version("unknown-crate").unwrap(),
            VersionOutcome::NotFound
        );
    }
}
