//! PyPI collector (Python packages only).
//!
//! Endpoint: `GET https://pypi.org/pypi/<name>/json` returns a JSON object
//! with `info.version`. Only used for packages whose OBS name starts with
//! `python3-` or `python-` (see `crate::collectors::pypi_name`); the
//! prefix is stripped for the PyPI name.

use crate::collectors::{encode_path, Candidate, Collector};
use crate::http::{HttpClient, HttpError};
use serde::Deserialize;

pub const PYPI_API: &str = "https://pypi.org/pypi";

#[derive(Debug, Deserialize)]
struct PypiResponse {
    info: PypiInfo,
}

#[derive(Debug, Deserialize)]
struct PypiInfo {
    version: String,
}

/// Parse a PyPI JSON response. Returns the version, or None for a
/// genuine miss (an empty version). A body that fails to parse is an
/// error, never a miss: a 200-with-garbage must read Lost, not
/// NotFound (see `collect_outcomes`).
pub fn parse_pypi_response(body: &str) -> Result<Option<Candidate>, HttpError> {
    let response: PypiResponse = serde_json::from_str(body)
        .map_err(|e| HttpError::Other(format!("invalid PyPI response: {e}")))?;
    let version = response.info.version;
    if version.trim().is_empty() {
        return Ok(None);
    }
    Ok(Some(Candidate {
        collector: "pypi",
        version: version.trim().to_string(),
        multi_source: false,
    }))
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

    fn latest_version(&self, package: &str) -> Result<Option<Candidate>, HttpError> {
        // Only Python packages reach this collector; the caller maps the
        // OBS name to the PyPI name. Here the package is already the
        // PyPI name.
        let url = format!("{PYPI_API}/{}/json", encode_path(package));
        // A 404 is a fact about PyPI, not a loss: the package is
        // unknown there. Only Repology and PyPI map a 404 to None
        // — a 404 on Anitya or Distrowatch means the endpoint or
        // table is gone, so it reads Lost (see `collect_outcomes`).
        match self.http.get(&url) {
            Ok(body) => parse_pypi_response(&body),
            Err(e) if e.is_not_found() => Ok(None),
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
        let candidate = parse_pypi_response(body).unwrap().unwrap();
        assert_eq!(candidate.version, "2.32.3");
        assert_eq!(candidate.collector, "pypi");
    }

    #[test]
    fn empty_version_is_none() {
        let body = r#"{"info": {"name": "requests", "version": ""}}"#;
        assert_eq!(parse_pypi_response(body).unwrap(), None);
    }

    #[test]
    fn invalid_json_is_err() {
        assert!(parse_pypi_response("not json").is_err());
    }
}
