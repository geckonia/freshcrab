//! Anitya / release-monitoring.org collector (second).
//!
//! Anitya tracks upstream releases (GitHub, GitLab, PyPI, ...). Endpoint:
//! `GET /api/v2/projects/?name=<name>` returns a JSON object with an
//! `items` array; each item has a `version` field holding the latest known
//! version. No authentication is needed for these read-only queries.

use crate::collectors::{encode_query, Candidate, Collector, VersionOutcome};
use crate::http::{HttpClient, HttpError};
use serde::Deserialize;

pub const ANITYA_API: &str = "https://release-monitoring.org/api/v2";

#[derive(Debug, Deserialize)]
struct AnityaResponse {
    /// Required: a body with no `items` field is a shape change,
    /// not an empty result — `{}` must read Lost, never a clean
    /// miss.
    items: Vec<AnityaProject>,
}

#[derive(Debug, Deserialize)]
struct AnityaProject {
    #[serde(default)]
    version: Option<String>,
}

/// Parse an Anitya `/api/v2/projects/?name=<name>` response. Returns the
/// latest version of the first matching project, or None for a genuine
/// miss (no items, or no version on the first item). A body that fails
/// to parse is an error, never a miss: a 200-with-garbage must read
/// Lost, not NotFound (see `collect_outcomes`).
pub fn parse_anitya_response(body: &str) -> Result<Option<Candidate>, HttpError> {
    let response: AnityaResponse = serde_json::from_str(body)
        .map_err(|e| HttpError::Other(format!("invalid Anitya response: {e}")))?;
    let Some(version) = response
        .items
        .first()
        .and_then(|project| project.version.clone())
    else {
        return Ok(None);
    };
    if version.trim().is_empty() {
        return Ok(None);
    }
    Ok(Some(Candidate {
        collector: "anitya",
        version: version.trim().to_string(),
        multi_source: false,
    }))
}

pub struct AnityaCollector<'a> {
    http: &'a dyn HttpClient,
}

impl<'a> AnityaCollector<'a> {
    pub fn new(http: &'a dyn HttpClient) -> Self {
        AnityaCollector { http }
    }
}

impl<'a> Collector for AnityaCollector<'a> {
    fn name(&self) -> &'static str {
        "anitya"
    }

    fn latest_version(&self, package: &str) -> Result<VersionOutcome, HttpError> {
        // The name goes into a query value (`?name=`), where `+`
        // decodes as a space — so it uses the query encoder, not the
        // path encoder (which keeps `+` raw).
        let url = format!("{ANITYA_API}/projects/?name={}", encode_query(package));
        let body = self.http.get(&url)?;
        // Anitya tracks releases, it has no stable-release concept:
        // no items means untracked, which reads `NotFound`. The
        // parse keeps its `Option` shape.
        parse_anitya_response(&body).map(|outcome| match outcome {
            Some(candidate) => VersionOutcome::Found(candidate),
            None => VersionOutcome::NotFound,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn first_item_version() {
        let body = r#"{
            "items": [
                {"name": "foo", "version": "2.0", "versions": ["2.0", "1.9"]},
                {"name": "foo", "version": "1.9", "versions": ["1.9"]}
            ],
            "items_per_page": 25, "page": 1, "total_items": 2
        }"#;
        let candidate = parse_anitya_response(body).unwrap().unwrap();
        assert_eq!(candidate.version, "2.0");
        assert_eq!(candidate.collector, "anitya");
        assert!(!candidate.multi_source);
    }

    #[test]
    fn no_items_is_none() {
        let body = r#"{"items": [], "items_per_page": 25, "page": 1, "total_items": 0}"#;
        assert_eq!(parse_anitya_response(body).unwrap(), None);
    }

    #[test]
    fn missing_items_is_err() {
        // A body with no `items` field is a shape change, not an
        // empty result: `{}` or an error object must read Lost,
        // never a clean miss.
        assert!(parse_anitya_response("{}").is_err());
        assert!(parse_anitya_response(r#"{"error": "upstream changed"}"#).is_err());
    }

    #[test]
    fn missing_version_is_none() {
        let body = r#"{"items": [{"name": "foo"}]}"#;
        assert_eq!(parse_anitya_response(body).unwrap(), None);
    }

    #[test]
    fn invalid_json_is_err() {
        assert!(parse_anitya_response("not json").is_err());
    }

    #[test]
    fn plus_in_name_is_query_encoded() {
        // `gcc-c++` must reach Anitya as `gcc-c%2B%2B`: a raw `+` in a
        // query value decodes as a space and the query goes wrong.
        use crate::http::FakeHttpClient;
        let http = FakeHttpClient::new().with(
            "https://release-monitoring.org/api/v2/projects/?name=gcc-c%2B%2B",
            r#"{"items": [{"name": "gcc-c++", "version": "14.2"}]}"#,
        );
        let collector = AnityaCollector::new(&http);
        let candidate = collector
            .latest_version("gcc-c++")
            .unwrap()
            .candidate()
            .unwrap();
        assert_eq!(candidate.version, "14.2");
    }
}
