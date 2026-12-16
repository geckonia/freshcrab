//! Version collectors, in priority order.
//!
//! 1. Repology (primary) — aggregates package versions across hundreds of
//!    distros and upstreams, JSON API.
//! 2. Anitya / release-monitoring.org — tracks upstream releases (GitHub,
//!    GitLab, PyPI, ...), JSON API.
//! 3. PyPI JSON API — for Python packages only (name starts with
//!    `python3-` or `python-`; the prefix is stripped for the PyPI name).
//! 4. Distrowatch — secondary signal only (HTML table).
//!
//! Freshmeat is defunct and is not used.
//!
//! A candidate version is confirmed before queueing when any of these
//! hold: it came from Repology with status `newest` in at least two
//! distinct repos (a single `newest` entry is a max, not a consensus,
//! so it does not confirm on its own), at least two collectors agree on
//! the same version, or the direct upstream check confirms it. A
//! Distrowatch-only candidate is never confirmed on its own.

use crate::http::HttpError;
use crate::version::rpmvercmp;
use std::cmp::Ordering;

use percent_encoding::{utf8_percent_encode, AsciiSet, NON_ALPHANUMERIC};

/// Bytes percent-encoded in a URL path segment: everything except
/// alphanumerics and `-_.+:` (see `encode_path`). Note `~` is encoded
/// here, unlike in a query value.
const PATH_ENCODE_SET: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'_')
    .remove(b'.')
    .remove(b'+')
    .remove(b':');

/// Bytes percent-encoded in a URL query value: everything except
/// alphanumerics and `-_.~` (see `encode_query`).
const QUERY_ENCODE_SET: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'_')
    .remove(b'.')
    .remove(b'~');

pub mod anitya;
pub mod distrowatch;
pub mod pypi;
pub mod repology;
pub mod repology_dump;
pub mod repology_limiter;
pub mod upstream;

/// A candidate version from one collector.
#[derive(Debug, Clone, PartialEq)]
pub struct Candidate {
    /// The collector that produced this candidate.
    pub collector: &'static str,
    /// The version string.
    pub version: String,
    /// True when the version is corroborated by multiple sources (e.g.
    /// Repology status `newest` in at least two distinct repos).
    pub multi_source: bool,
}

/// Percent-encode a value interpolated into a URL path segment. Keeps
/// unreserved characters, `+`, and `:` as-is; everything else becomes
/// `%XX`. `+` is a literal plus in a path segment, and `:` is legal
/// there (OBS project names are `openSUSE:Factory`-shaped). Package and
/// project names come from config / the CLI / the network, so they are
/// always encoded — a name containing `/`, `?`, `&` or `=`
/// would otherwise rewrite the request URL.
pub(crate) fn encode_path(value: &str) -> String {
    utf8_percent_encode(value, PATH_ENCODE_SET).to_string()
}

/// Percent-encode a value interpolated into a URL query value. Unlike
/// a path segment, a query value decodes `+` as a space, so `+` (and
/// `:`) are encoded here too. Keeps unreserved characters and `~`.
pub(crate) fn encode_query(value: &str) -> String {
    utf8_percent_encode(value, QUERY_ENCODE_SET).to_string()
}

/// A version collector. `latest_version` returns the newest version the
/// collector knows for `package`, or None for an unknown package.
pub trait Collector {
    fn name(&self) -> &'static str;
    fn latest_version(&self, package: &str) -> Result<Option<Candidate>, HttpError>;
}

/// Query all collectors in priority order and return the candidates found.
/// A collector that errors is skipped; the failure is recorded in the
/// outcomes (see `collect_outcomes`) and reported once, deduped, by the
/// caller — so an outage reads differently from "no updates" without
/// one warning line per package.
/// One source's read outcome for a package: the
/// per-source state the daemon records on queue items, never
/// text-only. `NotFound` is an answer with no version (a Repology
/// or PyPI 404, an empty Anitya list, a Distrowatch miss). Only a
/// failed read is `Lost`, with the reason — a 404 from any other
/// collector is a failed read, not a fact about the package.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CollectorOutcome {
    pub name: &'static str,
    pub read: CollectorRead,
}

/// Whether one source answered for a package. `NotFound` means
/// the source answered with no version for this package (an empty
/// Anitya items list, a Distrowatch miss, a Repology or PyPI
/// 404 — the two map their own 404 to `Ok(None)`); it is not a
/// version: only `Ok` (a version returned) determines the package.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CollectorRead {
    /// The source returned a version.
    Ok,
    /// The source answered with no version.
    NotFound,
    /// The source did not answer: the item degrades, never silently.
    /// Carries the HTTP error, variant and all: a 404 stays
    /// `NotFound`, so downstream can tell a miss from an outage
    /// without re-parsing the message.
    Lost(HttpError),
}

/// Collect with per-source outcomes: the candidates
/// plus one outcome per source, so the watcher can record the
/// per-source state on queue items and name lost sources in the
/// coverage verdict instead of swallowing the failure in a
/// warning line.
pub fn collect_outcomes(
    package: &str,
    collectors: &[Box<dyn Collector + '_>],
) -> (Vec<Candidate>, Vec<CollectorOutcome>) {
    summarize(collectors.iter().map(|c| probe(c.as_ref(), package)))
}

type Probe = (&'static str, Result<Option<Candidate>, HttpError>);

pub(crate) fn probe(collector: &dyn Collector, package: &str) -> Probe {
    let result = collector.latest_version(package);
    (collector.name(), result)
}

pub(crate) fn summarize(
    results: impl IntoIterator<Item = Probe>,
) -> (Vec<Candidate>, Vec<CollectorOutcome>) {
    let mut out = Vec::new();
    let mut outcomes = Vec::new();
    for (name, result) in results {
        let read = match result {
            Ok(Some(candidate)) => {
                out.push(candidate);
                CollectorRead::Ok
            }
            Ok(None) => CollectorRead::NotFound,
            // Every error reads Lost — including a 404. A 404 is a
            // fact about the source only where the collector says
            // so: Repology and PyPI map their own 404 to `Ok(None)`
            // above, so a 404 reaching here (Anitya, Distrowatch)
            // means the endpoint or table is gone, and the sweep
            // must read Partial, never Complete.
            // No warning line here: the caller reports lost sources
            // once per source (the watcher's deduped WARNING), so N
            // packages with one source down emit one line, not N+1.
            Err(e) => CollectorRead::Lost(e),
        };
        outcomes.push(CollectorOutcome { name, read });
    }
    (out, outcomes)
}

/// The confirmed candidate, if any. Returns the full candidate (with the
/// collector that produced it) so the caller can report the source.
///
/// `candidates` are in priority order (first = highest priority).
/// `upstream` is an optional direct upstream checker; when present and it
/// confirms the primary candidate, that also confirms it. An upstream
/// check that errors fails the confirmation (the caller logs it): a
/// garbage upstream response never reads as "no release".
/// `tag_filter` is the package's tag-stream selector, when it tracks one:
/// with a filter only the checker path confirms, never the shortcuts
/// below — the collectors cannot tell a sibling tag stream from the
/// tracked one, so their agreement is not a confirmation.
pub fn confirmed_candidate(
    candidates: &[Candidate],
    upstream: Option<&dyn upstream::UpstreamChecker>,
    package: &str,
    tag_filter: Option<&upstream::TagFilter>,
) -> Result<Option<Candidate>, HttpError> {
    let Some(primary) = candidates.first().cloned() else {
        return Ok(None);
    };
    let version = primary.version.clone();

    // A tag track narrows confirmation to the upstream checker: the
    // collector shortcuts below cannot verify a tag stream, so they
    // never confirm a tracked package — a sibling stream's version
    // that two collectors agree on still needs a tag on the tracked
    // stream. Without a checker nothing confirms: the caller notes
    // the unverifiable track instead of queueing on it.
    if let Some(filter) = tag_filter {
        let Some(checker) = upstream else {
            return Ok(None);
        };
        if checker.confirm_tagged(package, &version, filter)? {
            return Ok(Some(primary));
        }
        return Ok(None);
    }

    // A multi-source candidate (e.g. Repology `newest` in at least two
    // distinct repos) confirms on its own.
    if primary.multi_source {
        return Ok(Some(primary));
    }

    // At least two collectors agree on the same version.
    let agreeing = candidates
        .iter()
        .skip(1)
        .any(|c| rpmvercmp(&c.version, &version) == Ordering::Equal);
    if agreeing {
        return Ok(Some(primary));
    }

    // Direct upstream check: an error fails the confirmation
    // instead of defaulting to false — a garbage upstream
    // response must not read as "no release".
    if let Some(checker) = upstream {
        if checker.confirm(package, &version)? {
            return Ok(Some(primary));
        }
    }

    Ok(None)
}

/// True when the package name denotes a Python package (for the PyPI
/// collector). The PyPI name is the OBS name with the `python3-` or
/// `python-` prefix stripped.
pub fn pypi_name(package: &str) -> Option<String> {
    let rest = package
        .strip_prefix("python3-")
        .or_else(|| package.strip_prefix("python-"))?;
    // A bare `python-` / `python3-` prefix maps to an empty PyPI name,
    // which would query `/pypi//json`; treat it as an empty name.
    if rest.is_empty() {
        None
    } else {
        Some(rest.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn candidate(collector: &'static str, version: &str, multi_source: bool) -> Candidate {
        Candidate {
            collector,
            version: version.to_string(),
            multi_source,
        }
    }

    #[test]
    fn encode_path_keeps_safe_chars_and_escapes_the_rest() {
        assert_eq!(encode_path("curl"), "curl");
        assert_eq!(encode_path("python3-requests"), "python3-requests");
        assert_eq!(encode_path("openSUSE:Factory"), "openSUSE:Factory");
        assert_eq!(encode_path("gcc-c++"), "gcc-c++");
        assert_eq!(encode_path("foo/bar?x=1&y=2"), "foo%2Fbar%3Fx%3D1%26y%3D2");
        // Every kept char passes through: alphanumerics and `-_.+:`.
        assert_eq!(encode_path("aZ09-_.+:"), "aZ09-_.+:");
        // `~` is not in the path set (unlike query): it encodes.
        assert_eq!(encode_path("~"), "%7E");
        // Non-ASCII encodes as UTF-8 bytes, uppercase hex.
        assert_eq!(encode_path("λ"), "%CE%BB");
        assert_eq!(encode_path("𝄞"), "%F0%9D%84%9E");
    }

    #[test]
    fn encode_query_encodes_plus() {
        // A query value decodes `+` as a space, so `+` must be encoded
        // (a path segment keeps it raw); `:` encodes here too, `~` passes.
        assert_eq!(encode_query("gcc-c++"), "gcc-c%2B%2B");
        assert_eq!(encode_query("foo bar"), "foo%20bar");
        assert_eq!(encode_query("curl"), "curl");
        assert_eq!(encode_query("a+b:c"), "a%2Bb%3Ac");
        // Every kept char passes through: alphanumerics and `-_.~`.
        assert_eq!(encode_query("aZ09-_.~"), "aZ09-_.~");
        // Non-ASCII encodes as UTF-8 bytes, uppercase hex.
        assert_eq!(encode_query("λ"), "%CE%BB");
    }

    #[test]
    fn repology_newest_confirms_on_its_own() {
        let candidates = vec![candidate("repology", "2.0", true)];
        let confirmed = confirmed_candidate(&candidates, None, "foo", None)
            .unwrap()
            .unwrap();
        assert_eq!(confirmed.version, "2.0");
        assert_eq!(confirmed.collector, "repology");
    }

    #[test]
    fn two_collectors_agreeing_confirms() {
        let candidates = vec![
            candidate("anitya", "2.0", false),
            candidate("distrowatch", "2.0", false),
        ];
        let confirmed = confirmed_candidate(&candidates, None, "foo", None)
            .unwrap()
            .unwrap();
        assert_eq!(confirmed.version, "2.0");
        // The primary (highest-priority) collector is the source.
        assert_eq!(confirmed.collector, "anitya");
    }

    #[test]
    fn single_non_multi_source_collector_does_not_confirm() {
        let candidates = vec![candidate("distrowatch", "2.0", false)];
        assert_eq!(
            confirmed_candidate(&candidates, None, "foo", None),
            Ok(None)
        );
    }

    #[test]
    fn no_candidates_means_none() {
        let candidates: Vec<Candidate> = vec![];
        assert_eq!(
            confirmed_candidate(&candidates, None, "foo", None),
            Ok(None)
        );
    }

    struct FailingUpstream;

    impl upstream::UpstreamChecker for FailingUpstream {
        fn confirm(&self, _package: &str, _version: &str) -> Result<bool, HttpError> {
            Err(HttpError::Other("garbage upstream body".to_string()))
        }
    }

    #[test]
    fn upstream_confirm_error_fails_the_confirmation() {
        // A garbage upstream response is an error, never a
        // "no release" — the caller logs it and treats the
        // candidate as unconfirmed.
        let candidates = vec![candidate("distrowatch", "2.0", false)];
        let err =
            confirmed_candidate(&candidates, Some(&FailingUpstream), "foo", None).unwrap_err();
        assert!(matches!(err, HttpError::Other(_)));
    }

    #[test]
    fn tag_filter_confirms_only_the_tracked_stream() {
        use crate::http::FakeHttpClient;
        // The sibling stream has 2.0; the tracked stream stops at 1.9.
        let http = FakeHttpClient::new().with(
            "https://api.github.com/repos/owner/rust/releases?per_page=100",
            r#"[{"tag_name": "rusty-v8-2.0"}, {"tag_name": "rust-v1.9"}]"#,
        );
        let checker = upstream::GithubReleasesChecker::new(&http, "owner/rust");
        let filter = upstream::TagFilter::Prefix("rust-v".to_string());
        // Two collectors agree on 2.0 — without the filter that would
        // confirm. With it, only the checker path counts, and the
        // sibling tag is not on the tracked stream.
        let candidates = vec![
            candidate("repology", "2.0", true),
            candidate("anitya", "2.0", false),
        ];
        assert_eq!(
            confirmed_candidate(&candidates, Some(&checker), "rust", Some(&filter)),
            Ok(None)
        );
        // The tracked stream does have 2.0: it confirms.
        let http = FakeHttpClient::new().with(
            "https://api.github.com/repos/owner/rust/releases?per_page=100",
            r#"[{"tag_name": "rusty-v8-2.0"}, {"tag_name": "rust-v2.0"}]"#,
        );
        let checker = upstream::GithubReleasesChecker::new(&http, "owner/rust");
        assert_eq!(
            confirmed_candidate(&candidates, Some(&checker), "rust", Some(&filter))
                .unwrap()
                .unwrap()
                .version,
            "2.0"
        );
    }

    #[test]
    fn tag_filter_without_a_checker_confirms_nothing() {
        // Multi-source agreement is not a tag-stream proof: without a
        // checker a tracked package never confirms.
        let candidates = vec![candidate("repology", "2.0", true)];
        let filter = upstream::TagFilter::Prefix("rust-v".to_string());
        assert_eq!(
            confirmed_candidate(&candidates, None, "rust", Some(&filter)),
            Ok(None)
        );
    }

    #[test]
    fn tag_regex_filter_matches_the_stream() {
        use crate::http::FakeHttpClient;
        let http = FakeHttpClient::new().with(
            "https://api.github.com/repos/owner/rust/releases?per_page=100",
            r#"[{"tag_name": "rust-v2.0"}]"#,
        );
        let checker = upstream::GithubReleasesChecker::new(&http, "owner/rust");
        let candidates = vec![candidate("repology", "2.0", true)];
        let filter = upstream::TagFilter::Regex(regex::Regex::new("^rust-v").unwrap());
        assert_eq!(
            confirmed_candidate(&candidates, Some(&checker), "rust", Some(&filter))
                .unwrap()
                .unwrap()
                .version,
            "2.0"
        );
        // A regex that consumes the version matches nothing: the
        // version follows the match, so `^rust-v2` leaves `.0`.
        let filter = upstream::TagFilter::Regex(regex::Regex::new("^rust-v2").unwrap());
        assert_eq!(
            confirmed_candidate(&candidates, Some(&checker), "rust", Some(&filter)),
            Ok(None)
        );
    }

    #[test]
    fn pypi_name_strips_prefix() {
        assert_eq!(pypi_name("python3-requests"), Some("requests".to_string()));
        assert_eq!(pypi_name("python-foo"), Some("foo".to_string()));
        assert_eq!(pypi_name("foo"), None);
        assert_eq!(pypi_name("python3"), None);
        // A bare prefix is an empty PyPI name.
        assert_eq!(pypi_name("python-"), None);
        assert_eq!(pypi_name("python3-"), None);
    }

    // A fake collector that fails with a canned HTTP error, so
    // collect_outcomes' error mapping is pinned without network.
    struct FailingCollector {
        name: &'static str,
        not_found: bool,
    }

    impl Collector for FailingCollector {
        fn name(&self) -> &'static str {
            self.name
        }

        fn latest_version(&self, _package: &str) -> Result<Option<Candidate>, HttpError> {
            if self.not_found {
                Err(HttpError::NotFound("http status: 404".to_string()))
            } else {
                Err(HttpError::Other("http status: 500".to_string()))
            }
        }
    }

    #[test]
    fn collect_outcomes_maps_404_to_not_found_not_lost() {
        // A 404 is a fact about the source, not a loss: an unknown
        // package reads NotFound, with no lost-source warning.
        use crate::http::FakeHttpClient;
        let http = FakeHttpClient::new().with_status(
            "https://repology.org/api/v1/project/unknown-pkg",
            404,
            "not found",
        );
        let collectors: Vec<Box<dyn Collector + '_>> =
            vec![Box::new(repology::RepologyCollector::new(&http))];
        let (candidates, outcomes) = collect_outcomes("unknown-pkg", &collectors);
        assert!(candidates.is_empty());
        assert_eq!(
            outcomes,
            vec![CollectorOutcome {
                name: "repology",
                read: CollectorRead::NotFound,
            }]
        );
    }

    #[test]
    fn collect_outcomes_maps_other_errors_to_lost() {
        // Any other failure is still a loss: the arm above must
        // not swallow real outages into NotFound.
        let failing: Vec<Box<dyn Collector + '_>> = vec![Box::new(FailingCollector {
            name: "repology",
            not_found: false,
        })];
        let (candidates, outcomes) = collect_outcomes("foo", &failing);
        assert!(candidates.is_empty());
        assert_eq!(outcomes.len(), 1);
        assert!(matches!(outcomes[0].read, CollectorRead::Lost(_)));
    }

    #[test]
    fn collect_outcomes_maps_404_to_lost_for_other_collectors() {
        // A 404 is a fact only where the collector says so
        // (Repology, PyPI): a 404 from Anitya means its endpoint
        // is gone, so the sweep reads Partial, never Complete.
        let failing: Vec<Box<dyn Collector + '_>> = vec![Box::new(FailingCollector {
            name: "anitya",
            not_found: true,
        })];
        let (candidates, outcomes) = collect_outcomes("foo", &failing);
        assert!(candidates.is_empty());
        assert_eq!(outcomes.len(), 1);
        assert!(
            matches!(outcomes[0].read, CollectorRead::Lost(_)),
            "anitya 404 read as {:?}, not Lost",
            outcomes[0].read
        );
    }

    #[test]
    fn collect_outcomes_maps_pypi_404_to_not_found() {
        // PyPI maps its own 404 to None, like Repology: an
        // unknown Python package reads NotFound, not Lost.
        use crate::http::FakeHttpClient;
        let http = FakeHttpClient::new().with_status(
            "https://pypi.org/pypi/requests/json",
            404,
            "not found",
        );
        let collectors: Vec<Box<dyn Collector + '_>> =
            vec![Box::new(pypi::PypiCollector::new(&http))];
        let (candidates, outcomes) = collect_outcomes("requests", &collectors);
        assert!(candidates.is_empty());
        assert_eq!(
            outcomes,
            vec![CollectorOutcome {
                name: "pypi",
                read: CollectorRead::NotFound,
            }]
        );
    }

    #[test]
    fn collect_outcomes_maps_garbage_body_to_lost() {
        // A 200-with-garbage is a failed read, not a miss: the
        // source answered nothing usable, so the sweep reads
        // Partial, never Complete.
        use crate::http::FakeHttpClient;
        let http = FakeHttpClient::new().with(
            "https://release-monitoring.org/api/v2/projects/?name=foo",
            "not json",
        );
        let collectors: Vec<Box<dyn Collector + '_>> =
            vec![Box::new(anitya::AnityaCollector::new(&http))];
        let (candidates, outcomes) = collect_outcomes("foo", &collectors);
        // The URL actually fetched: a canned garbage body for the
        // right URL must not mask a collector querying the wrong one.
        assert_eq!(
            http.gets(),
            vec!["https://release-monitoring.org/api/v2/projects/?name=foo".to_string()]
        );
        assert!(candidates.is_empty());
        assert_eq!(outcomes.len(), 1);
        assert!(
            matches!(outcomes[0].read, CollectorRead::Lost(_)),
            "garbage Anitya body read as {:?}, not Lost",
            outcomes[0].read
        );
    }

    #[test]
    fn collect_outcomes_maps_repology_garbage_body_to_lost() {
        // Same, through Repology: its parse failure is an error,
        // never a miss.
        use crate::http::FakeHttpClient;
        let http =
            FakeHttpClient::new().with("https://repology.org/api/v1/project/foo", "not json");
        let collectors: Vec<Box<dyn Collector + '_>> = vec![Box::new(
            repology::RepologyCollector::with_interval(&http, std::time::Duration::from_secs(0)),
        )];
        let (candidates, outcomes) = collect_outcomes("foo", &collectors);
        // The URL actually fetched: a canned garbage body for the
        // right URL must not mask a collector querying the wrong one.
        assert_eq!(
            http.gets(),
            vec!["https://repology.org/api/v1/project/foo".to_string()]
        );
        assert!(candidates.is_empty());
        assert_eq!(outcomes.len(), 1);
        assert!(
            matches!(outcomes[0].read, CollectorRead::Lost(_)),
            "garbage Repology body read as {:?}, not Lost",
            outcomes[0].read
        );
    }

    #[test]
    fn collect_outcomes_maps_anitya_404_to_lost_via_real_collector() {
        // The 404→Lost pin above runs through a fake; this one
        // drives the real Anitya collector, so a regression in its
        // own mapping (or URL) is caught too.
        use crate::http::FakeHttpClient;
        let http = FakeHttpClient::new().with_status(
            "https://release-monitoring.org/api/v2/projects/?name=foo",
            404,
            "not found",
        );
        let collectors: Vec<Box<dyn Collector + '_>> =
            vec![Box::new(anitya::AnityaCollector::new(&http))];
        let (candidates, outcomes) = collect_outcomes("foo", &collectors);
        // The URL actually fetched: a canned 404 for the right URL
        // must not mask a collector querying the wrong one.
        assert_eq!(
            http.gets(),
            vec!["https://release-monitoring.org/api/v2/projects/?name=foo".to_string()]
        );
        assert!(candidates.is_empty());
        assert_eq!(outcomes.len(), 1);
        assert!(
            matches!(outcomes[0].read, CollectorRead::Lost(_)),
            "Anitya 404 read as {:?}, not Lost",
            outcomes[0].read
        );
    }

    #[test]
    fn collect_outcomes_maps_distrowatch_404_to_lost_via_real_collector() {
        // Same, through the real Distrowatch collector: a 404 on
        // its table means the table is gone, so it reads Lost.
        use crate::http::FakeHttpClient;
        let http = FakeHttpClient::new().with_status(
            "https://distrowatch.com/table.php?distribution=opensuse",
            404,
            "not found",
        );
        let collectors: Vec<Box<dyn Collector + '_>> =
            vec![Box::new(distrowatch::DistrowatchCollector::new(&http))];
        let (candidates, outcomes) = collect_outcomes("foo", &collectors);
        // The URL actually fetched: a canned 404 for the right URL
        // must not mask a collector querying the wrong one.
        assert_eq!(
            http.gets(),
            vec!["https://distrowatch.com/table.php?distribution=opensuse".to_string()]
        );
        assert!(candidates.is_empty());
        assert_eq!(outcomes.len(), 1);
        assert!(
            matches!(outcomes[0].read, CollectorRead::Lost(_)),
            "Distrowatch 404 read as {:?}, not Lost",
            outcomes[0].read
        );
    }
}
