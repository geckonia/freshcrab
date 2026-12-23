//! Anitya / release-monitoring.org collector (second).
//!
//! Anitya tracks upstream releases (GitHub, GitLab, PyPI, ...). Endpoint:
//! `GET /api/v2/projects/?name=<name>&items_per_page=250` returns a JSON
//! object with an `items` array and a `total_items` count; each item
//! carries `stable_versions`, newest first. The candidate is the
//! first stable-shaped entry: the item's `version` field may name
//! a prerelease, so it never decides. No authentication is
//! needed for these read-only queries.

use crate::collectors::{
    Candidate, Collector, VersionOutcome, encode_query, is_prerelease_shaped_version,
    sane_candidate_version,
};
use crate::http::{HttpClient, HttpError};
use crate::version::{strip_version_prefix, versions_equal};
use serde::Deserialize;

pub const ANITYA_API: &str = "https://release-monitoring.org/api/v2";

#[derive(Debug, Deserialize)]
struct AnityaResponse {
    /// Required: a body with no `items` field is a shape change,
    /// not an empty result — `{}` must read Lost, never a clean
    /// miss.
    items: Vec<AnityaProject>,
    /// The full result count across pages, when the response
    /// carries it. More items than the page returned means the
    /// page is truncated: a matching project, or a disagreeing
    /// duplicate of one, could sit on a later page, so the read
    /// is Lost rather than a partial decision.
    #[serde(default)]
    total_items: Option<usize>,
}

#[derive(Debug, Deserialize)]
struct AnityaProject {
    name: String,
    /// Stable versions, newest first. Absent, empty, or an
    /// explicit null means the project has no stable release to
    /// candidate: null is the empty list, not a shape change, so
    /// one project's null never poisons a multi-project response.
    #[serde(default)]
    stable_versions: Option<Vec<String>>,
}

impl AnityaProject {
    /// The project's candidate version: its first
    /// stable-shaped stable version. Every entry is
    /// shape-validated first: an empty or garbage entry
    /// (`""`, `foo`) anywhere in the list is a shape change
    /// and reads Lost, never silently skipped for a later
    /// entry and never picked as the stable candidate. A
    /// prerelease-shaped entry (`2.0-rc1` in
    /// `stable_versions`) never outranks a stable one later
    /// in the list; with no stable-shaped entry at all the
    /// first entry is the candidate, demoted downstream in
    /// `confirmed_candidate`.
    fn candidate_version(&self) -> Result<Option<String>, HttpError> {
        let Some(versions) = self.stable_versions.as_deref() else {
            return Ok(None);
        };
        if versions.is_empty() {
            return Ok(None);
        }
        // Normalized like the other collectors: `v2.0`
        // and `2.0` name one release, so duplicate
        // projects spelling it differently agree instead
        // of reading as a disagreement.
        let normalized: Vec<String> = versions
            .iter()
            .map(|version| strip_version_prefix(version.trim()).to_string())
            .collect();
        // A version entry starts with a digit (an epoch or a
        // release number) and carries only version
        // characters: `foo`, `vfoo`, and an empty entry are
        // garbage, not versions, however sane their
        // characters are on their own.
        if normalized.iter().any(|version| {
            !version.bytes().next().is_some_and(|b| b.is_ascii_digit())
                || !sane_candidate_version(version)
        }) {
            return Err(HttpError::Other(
                "invalid Anitya response: stable version entry is not a version".to_string(),
            ));
        }
        let stable = normalized
            .iter()
            .find(|version| !is_prerelease_shaped_version(version));
        Ok(Some(
            stable.cloned().unwrap_or_else(|| normalized[0].clone()),
        ))
    }
}

/// Parse an Anitya `/api/v2/projects/?name=<name>` response. Returns
/// the first stable version of the project whose name matches
/// `package` case-insensitively, or None for a genuine miss (no
/// items, or no stable version on the matching project). Items
/// naming only other projects are contradictory evidence and read
/// Lost, as do duplicate matching projects that disagree on the
/// candidate version and a truncated page (`total_items` beyond
/// the items returned). A body that fails to parse is an error,
/// never a miss: a 200-with-garbage must read Lost, not NotFound
/// (see `collect_outcomes`).
pub fn parse_anitya_response(body: &str, package: &str) -> Result<Option<Candidate>, HttpError> {
    let response: AnityaResponse = serde_json::from_str(body)
        .map_err(|e| HttpError::Other(format!("invalid Anitya response: {e}")))?;
    if let Some(total_items) = response.total_items
        && total_items != response.items.len()
    {
        return Err(HttpError::Other(format!(
            "invalid Anitya response: total_items {total_items} for {} items",
            response.items.len()
        )));
    }
    let mut candidate: Option<Option<String>> = None;
    for project in response
        .items
        .iter()
        .filter(|project| project.name.eq_ignore_ascii_case(package))
    {
        let version = project.candidate_version()?;
        // Duplicate agreement is by version order, not string
        // equality: `2.0` and `2.0.0` name one release, and a
        // string compare read them as a disagreement (Lost)
        // forever.
        let agrees = match (&candidate, &version) {
            (None, _) => false,
            (Some(None), None) => true,
            (Some(Some(existing)), Some(version)) => versions_equal(existing, version),
            (Some(_), _) => false,
        };
        match &candidate {
            None => candidate = Some(version),
            Some(_) if agrees => {}
            Some(_) => {
                return Err(HttpError::Other(format!(
                    "invalid Anitya response: duplicate projects named {package} disagree"
                )));
            }
        }
    }
    let Some(version) = candidate else {
        if response.items.is_empty() {
            return Ok(None);
        }
        return Err(HttpError::Other(format!(
            "invalid Anitya response: no project named {package}"
        )));
    };
    Ok(version.map(|version| Candidate {
        collector: "anitya",
        version,
        multi_source: false,
    }))
}

pub struct AnityaCollector<'a> {
    http: &'a dyn HttpClient,
    /// Pause before the one transient retry (see
    /// `latest_version`).
    retry_delay: std::time::Duration,
}

impl<'a> AnityaCollector<'a> {
    pub fn new(http: &'a dyn HttpClient) -> Self {
        AnityaCollector {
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

impl<'a> Collector for AnityaCollector<'a> {
    fn name(&self) -> &'static str {
        "anitya"
    }

    fn latest_version(&self, package: &str) -> Result<VersionOutcome, HttpError> {
        // The name goes into a query value (`?name=`), where `+`
        // decodes as a space — so it uses the query encoder, not the
        // path encoder (which keeps `+` raw). The page size asks
        // for 250 items, so a name with many same-named projects is
        // read whole; a result still larger than the page reads
        // Lost in the parse, never partial.
        let url = format!(
            "{ANITYA_API}/projects/?name={}&items_per_page=250",
            encode_query(package)
        );
        let body = crate::http::retry_transient_once(self.retry_delay, || self.http.get(&url))?;
        // No stable version means no candidate, which reads
        // `NotFound` like an untracked project: Anitya is a
        // corroborating source, never the deciding registry, so
        // the distinction carries no veto. The parse keeps its
        // `Option` shape.
        parse_anitya_response(&body, package).map(|outcome| match outcome {
            Some(candidate) => VersionOutcome::Found(candidate),
            None => VersionOutcome::NotFound,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn duplicate_projects_agree_across_v_prefix_spelling() {
        // Duplicate matching projects naming `v2.0` and `2.0`
        // agree on the release; only a real disagreement is
        // Lost.
        let body = r#"{
            "items": [
                {"name": "foo", "stable_versions": ["v2.0"]},
                {"name": "foo", "stable_versions": ["2.0"]}
            ],
            "total_items": 2
        }"#;
        let candidate = parse_anitya_response(body, "foo").unwrap().unwrap();
        assert_eq!(candidate.version, "2.0");
    }

    #[test]
    fn duplicate_projects_agree_across_version_spelling() {
        // `2.0` and `2.0.0` are one release: duplicate projects
        // spelling it differently agree, not Lost forever.
        let body = r#"{
            "items": [
                {"name": "foo", "stable_versions": ["2.0"]},
                {"name": "foo", "stable_versions": ["2.0.0"]}
            ],
            "total_items": 2
        }"#;
        let candidate = parse_anitya_response(body, "foo").unwrap().unwrap();
        assert_eq!(candidate.version, "2.0");
    }

    #[test]
    fn prerelease_shaped_stable_version_does_not_outrank_stable() {
        // A prerelease-shaped entry in `stable_versions` is
        // skipped for the first stable-shaped entry; with no
        // stable entry it is still the candidate, demoted
        // downstream.
        let body = r#"{"items": [{"name": "foo", "stable_versions": ["2.0-rc1", "2.0"]}], "total_items": 1}"#;
        assert_eq!(
            parse_anitya_response(body, "foo").unwrap().unwrap().version,
            "2.0"
        );
        let body =
            r#"{"items": [{"name": "foo", "stable_versions": ["2.0-rc1"]}], "total_items": 1}"#;
        assert_eq!(
            parse_anitya_response(body, "foo").unwrap().unwrap().version,
            "2.0-rc1"
        );
    }

    #[test]
    fn first_item_version() {
        let body = r#"{
            "items": [
                {"name": "foo", "version": "2.0", "stable_versions": ["2.0", "1.9"], "versions": ["2.0", "1.9"]}
            ],
            "items_per_page": 250, "page": 1, "total_items": 1
        }"#;
        let candidate = parse_anitya_response(body, "foo").unwrap().unwrap();
        assert_eq!(candidate.version, "2.0");
        assert_eq!(candidate.collector, "anitya");
        assert!(!candidate.multi_source);
    }

    #[test]
    fn candidate_is_first_stable_version_not_latest() {
        // `version` may name a prerelease; the candidate is the
        // first stable version.
        let body = r#"{"items": [{"name": "foo", "version": "2.1rc1", "stable_versions": ["2.0", "1.9"]}], "total_items": 1}"#;
        assert_eq!(
            parse_anitya_response(body, "foo").unwrap().unwrap().version,
            "2.0"
        );
    }

    #[test]
    fn no_stable_version_is_no_candidate() {
        for body in [
            r#"{"items": [{"name": "foo", "version": "2.1rc1", "stable_versions": []}]}"#,
            r#"{"items": [{"name": "foo", "version": "2.1rc1"}]}"#,
        ] {
            assert_eq!(parse_anitya_response(body, "foo").unwrap(), None, "{body}");
        }
    }

    #[test]
    fn null_stable_versions_reads_as_no_stable() {
        // An explicit null is the empty list, not a shape change:
        // it must not poison a multi-project response. A matching
        // project with null has no candidate, a null on another
        // project does not hide the matching one, and duplicates
        // treat null like [] (agreeing with it, disagreeing with a
        // version).
        let matching_null = r#"{"items": [
            {"name": "bar", "stable_versions": ["9.9"]},
            {"name": "foo", "version": "2.1rc1", "stable_versions": null}
        ], "total_items": 2}"#;
        assert_eq!(parse_anitya_response(matching_null, "foo").unwrap(), None);
        let other_null = r#"{"items": [
            {"name": "bar", "stable_versions": null},
            {"name": "foo", "stable_versions": ["2.0"]}
        ], "total_items": 2}"#;
        assert_eq!(
            parse_anitya_response(other_null, "foo")
                .unwrap()
                .unwrap()
                .version,
            "2.0"
        );
        let agreeing_null = r#"{"items": [
            {"name": "foo", "stable_versions": null},
            {"name": "Foo", "stable_versions": []}
        ], "total_items": 2}"#;
        assert_eq!(parse_anitya_response(agreeing_null, "foo").unwrap(), None);
        let disagreeing_null = r#"{"items": [
            {"name": "foo", "stable_versions": null},
            {"name": "foo", "stable_versions": ["2.0"]}
        ], "total_items": 2}"#;
        assert!(parse_anitya_response(disagreeing_null, "foo").is_err());
    }

    #[test]
    fn name_match_is_case_insensitive() {
        let body = r#"{"items": [{"name": "Foo", "stable_versions": ["2.0"]}]}"#;
        assert_eq!(
            parse_anitya_response(body, "foo").unwrap().unwrap().version,
            "2.0"
        );
    }

    #[test]
    fn duplicate_matching_projects_must_agree() {
        let agreeing = r#"{"items": [
            {"name": "foo", "stable_versions": ["2.0"]},
            {"name": "Foo", "stable_versions": ["2.0"]}
        ], "total_items": 2}"#;
        assert_eq!(
            parse_anitya_response(agreeing, "foo")
                .unwrap()
                .unwrap()
                .version,
            "2.0"
        );
        for body in [
            r#"{"items": [
                {"name": "foo", "stable_versions": ["2.0"]},
                {"name": "foo", "stable_versions": ["1.9"]}
            ], "total_items": 2}"#,
            r#"{"items": [
                {"name": "foo", "stable_versions": ["2.0"]},
                {"name": "Foo", "stable_versions": []}
            ], "total_items": 2}"#,
        ] {
            assert!(parse_anitya_response(body, "foo").is_err(), "{body}");
        }
    }

    #[test]
    fn later_stable_version_entries_are_shape_validated() {
        // Every entry is validated, not only the first or the
        // picked one: an empty or garbage later entry is a
        // shape change, never silently skipped for a stable
        // entry after it, and a garbage entry is never picked
        // as the stable candidate.
        for body in [
            r#"{"items": [{"name": "foo", "stable_versions": ["2.0-rc1", "", "2.0"]}]}"#,
            r#"{"items": [{"name": "foo", "stable_versions": ["2.0", ""]}]}"#,
            r#"{"items": [{"name": "foo", "stable_versions": ["2.0", "foo"]}]}"#,
            r#"{"items": [{"name": "foo", "stable_versions": ["foo"]}]}"#,
            r#"{"items": [{"name": "foo", "stable_versions": ["2.0-rc1", "foo"]}]}"#,
            r#"{"items": [{"name": "foo", "stable_versions": ["  ", "2.0"]}]}"#,
            r#"{"items": [{"name": "foo", "stable_versions": ["vfoo", "2.0"]}]}"#,
        ] {
            assert!(parse_anitya_response(body, "foo").is_err(), "{body}");
        }
        // A garbage entry on another project does not poison
        // the queried one.
        let body = r#"{"items": [
            {"name": "bar", "stable_versions": ["foo"]},
            {"name": "foo", "stable_versions": ["2.0"]}
        ], "total_items": 2}"#;
        assert_eq!(
            parse_anitya_response(body, "foo").unwrap().unwrap().version,
            "2.0"
        );
    }

    #[test]
    fn empty_first_stable_version_is_err() {
        let body = r#"{"items": [{"name": "foo", "stable_versions": ["", "2.0"]}]}"#;
        assert!(parse_anitya_response(body, "foo").is_err());
    }

    #[test]
    fn truncated_page_is_err() {
        // More items exist than the page returned: a matching or
        // disagreeing duplicate could be on a later page, so the
        // read is Lost, never a partial decision.
        let body = r#"{"items": [{"name": "foo", "stable_versions": ["2.0"]}], "items_per_page": 250, "page": 1, "total_items": 251}"#;
        assert!(parse_anitya_response(body, "foo").is_err());
    }

    #[test]
    fn no_items_is_none() {
        let body = r#"{"items": [], "items_per_page": 250, "page": 1, "total_items": 0}"#;
        assert_eq!(parse_anitya_response(body, "foo").unwrap(), None);
    }

    #[test]
    fn missing_items_is_err() {
        // A body with no `items` field is a shape change, not an
        // empty result: `{}` or an error object must read Lost,
        // never a clean miss.
        assert!(parse_anitya_response("{}", "foo").is_err());
        assert!(parse_anitya_response(r#"{"error": "upstream changed"}"#, "foo").is_err());
    }

    #[test]
    fn missing_stable_version_is_none() {
        let body = r#"{"items": [{"name": "foo"}]}"#;
        assert_eq!(parse_anitya_response(body, "foo").unwrap(), None);
    }

    #[test]
    fn invalid_json_is_err() {
        assert!(parse_anitya_response("not json", "foo").is_err());
    }

    #[test]
    fn plus_in_name_is_query_encoded() {
        // `gcc-c++` must reach Anitya as `gcc-c%2B%2B`: a raw `+` in a
        // query value decodes as a space and the query goes wrong.
        use crate::http::FakeHttpClient;
        let http = FakeHttpClient::new().with(
            "https://release-monitoring.org/api/v2/projects/?name=gcc-c%2B%2B&items_per_page=250",
            r#"{"items": [{"name": "gcc-c++", "stable_versions": ["14.2"]}]}"#,
        );
        let collector = AnityaCollector::new(&http);
        let candidate = collector
            .latest_version("gcc-c++")
            .unwrap()
            .candidate()
            .unwrap();
        assert_eq!(candidate.version, "14.2");
        assert_eq!(
            http.gets(),
            vec![
                "https://release-monitoring.org/api/v2/projects/?name=gcc-c%2B%2B&items_per_page=250"
                    .to_string()
            ]
        );
    }

    #[test]
    fn transient_disconnect_is_retried_once() {
        // A peer disconnect is transport noise, not an answer:
        // one bounded retry keeps a flaky read from losing the
        // source for the package (and flipping coverage run to
        // run on which packages happened to disconnect).
        use std::sync::atomic::{AtomicUsize, Ordering};
        struct Flaky {
            calls: AtomicUsize,
        }
        impl HttpClient for Flaky {
            fn get(&self, _url: &str) -> Result<String, HttpError> {
                if self.calls.fetch_add(1, Ordering::SeqCst) == 0 {
                    return Err(HttpError::Transient("io: Peer disconnected".to_string()));
                }
                Ok(
                    r#"{"items": [{"name": "foo", "stable_versions": ["2.0"]}], "total_items": 1}"#
                        .to_string(),
                )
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
        let collector = AnityaCollector::new(&http).with_retry_delay(std::time::Duration::ZERO);
        let candidate = collector
            .latest_version("foo")
            .unwrap()
            .candidate()
            .unwrap();
        assert_eq!(candidate.version, "2.0");
        assert_eq!(http.calls.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn wrong_project_name_is_err() {
        use crate::http::FakeHttpClient;
        let http = FakeHttpClient::new().with(
            "https://release-monitoring.org/api/v2/projects/?name=foo&items_per_page=250",
            r#"{"items": [{"name": "bar", "stable_versions": ["9.9"]}]}"#,
        );
        assert!(AnityaCollector::new(&http).latest_version("foo").is_err());
    }

    #[test]
    fn matching_project_wins_over_first_item() {
        let body = r#"{"items": [{"name": "bar", "stable_versions": ["9.9"]}, {"name": "foo", "stable_versions": ["2.0"]}]}"#;
        assert_eq!(
            parse_anitya_response(body, "foo").unwrap().unwrap().version,
            "2.0"
        );
    }
}
