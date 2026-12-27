//! SUSE CSAF/VEX corroboration for operator-listed public
//! Leap CVEs.
//!
//! SUSE publishes one CSAF 2.0 VEX document per CVE under
//! `https://ftp.suse.com/pub/projects/security/csaf-vex/<year>/cve-<year>-<number>.json`.
//! The tree is CVE-keyed: there is no proven package index, so
//! this collector never discovers CVEs for a package — it only
//! corroborates a CVE the operator already listed publicly in
//! `leap_cves:`. An embargoed listing never reaches this
//! module: the watcher holds the package before any public
//! probe, so no embargoed id is fetched, logged, or carried
//! here.
//!
//! Corroboration is exact and fail-closed. The document must
//! be a `csaf_vex` 2.0 document naming the listed CVE, its
//! product tree must relate the package as a component of the
//! exact Leap product (`openSUSE Leap 16.0` / `16.1`, the
//! products proven live in the CSAF tree), and the
//! vulnerability's `product_status` must place that exact
//! product/package id in exactly one known status. Anything
//! else — an unread or malformed document, a different CVE, a
//! missing relationship, an absent product/package, a
//! conflicting or unknown status, or a Leap release with no
//! proven CSAF product mapping (15.6) — is
//! [`CsafVerdict::Uncorroborated`], never a fixed or
//! not-affected verdict. Corroboration is evidence beside the
//! changelog rule, which stays the deciding test: an
//! uncorroborated or even CSAF-fixed CVE the Leap changelog
//! does not name still queues from the operator list, and a
//! corroborated CVE creates no work on its own.

use crate::cve::CveId;
use crate::http::HttpClient;
use serde::Deserialize;
use std::collections::BTreeMap;
use std::fmt;

/// The CSAF/VEX tree root: one document per CVE, by year.
pub const CSAF_VEX_BASE: &str = "https://ftp.suse.com/pub/projects/security/csaf-vex";

/// Largest CSAF document read, in bytes. A per-CVE document
/// naming every affected product/package is kilobytes; the
/// cap errors instead of truncating, so a partial document
/// can never read as a complete product list.
const MAX_CSAF_BYTES: usize = 4 * 1024 * 1024;

/// The Leap releases with a proven CSAF product mapping:
/// the CSAF tree names `openSUSE Leap 16.0` and
/// `openSUSE Leap 16.1` products. Leap 15.6 in CSAF is
/// unproven, so no product name is guessed for it and no
/// document is fetched on its behalf.
const CSAF_LEAP_VERSIONS: &[&str] = &["16.0", "16.1"];

/// The CSAF product status of one exact product/package id.
/// Only the statuses this collector judges; an exact id under
/// any other status key is uncorroborated, never mapped onto
/// the nearest known status.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CsafStatus {
    KnownAffected,
    Fixed,
    KnownNotAffected,
    UnderInvestigation,
}

impl fmt::Display for CsafStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let name = match self {
            CsafStatus::KnownAffected => "known_affected",
            CsafStatus::Fixed => "fixed",
            CsafStatus::KnownNotAffected => "known_not_affected",
            CsafStatus::UnderInvestigation => "under_investigation",
        };
        write!(f, "{name}")
    }
}

/// The corroboration verdict for one operator-listed public
/// CVE on one Leap release and package.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CsafVerdict {
    /// The CSAF document places the exact Leap
    /// product/package in this status.
    Corroborated(CsafStatus),
    /// No exact corroboration could be judged; the reason
    /// names why. Never a fixed or not-affected verdict: the
    /// operator listing and the changelog rule decide.
    Uncorroborated(String),
}

impl fmt::Display for CsafVerdict {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CsafVerdict::Corroborated(status) => {
                write!(f, "CSAF corroborated: {status}")
            }
            CsafVerdict::Uncorroborated(reason) => {
                write!(f, "CSAF uncorroborated: {reason}")
            }
        }
    }
}

/// One corroboration record: the package, Leap release, and
/// public CVE judged, with the verdict. Carried on the
/// watcher coverage so a testing-mode operator sees the
/// evidence beside the queued entry; never an embargoed id
/// (the watcher holds embargoed packages before this runs).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CsafCorroboration {
    pub package: String,
    pub leap_version: String,
    pub cve: String,
    pub verdict: CsafVerdict,
}

/// The CSAF document URL for a public CVE: the year-keyed
/// per-CVE document. The id shape is `CveId`-validated, so
/// the interpolation carries digits and dashes only.
fn csaf_url(cve: &CveId) -> String {
    let lower = cve.as_str().to_ascii_lowercase();
    let year = lower.split('-').nth(1).unwrap_or_default();
    format!("{CSAF_VEX_BASE}/{year}/{lower}.json")
}

/// Corroborate one operator-listed public CVE for `package`
/// on Leap `leap_version` against the SUSE CSAF/VEX tree.
/// Fail-closed: every unread, malformed, mismatched, or
/// unproven-mapping outcome is
/// [`CsafVerdict::Uncorroborated`]. A Leap release with no
/// proven CSAF product mapping fetches nothing.
pub fn corroborate(
    http: &dyn HttpClient,
    leap_version: &str,
    package: &str,
    cve: &CveId,
) -> CsafVerdict {
    if !CSAF_LEAP_VERSIONS.contains(&leap_version) {
        return CsafVerdict::Uncorroborated(format!(
            "no proven CSAF product mapping for Leap {leap_version}; no document fetched"
        ));
    }
    let body = match http.get_bounded(&csaf_url(cve), MAX_CSAF_BYTES) {
        Ok(body) => body,
        Err(error) => {
            return CsafVerdict::Uncorroborated(format!("CSAF fetch failed: {error}"));
        }
    };
    judge_document(&body, leap_version, package, cve)
}

#[derive(Debug, Deserialize)]
struct CsafDocument {
    document: DocumentMeta,
    #[serde(default)]
    product_tree: ProductTree,
    #[serde(default)]
    vulnerabilities: Vec<Vulnerability>,
}

#[derive(Debug, Deserialize)]
struct DocumentMeta {
    category: String,
    csaf_version: String,
}

#[derive(Debug, Default, Deserialize)]
struct ProductTree {
    #[serde(default)]
    relationships: Vec<Relationship>,
}

#[derive(Debug, Deserialize)]
struct Relationship {
    category: String,
    full_product_name: FullProductName,
    product_reference: String,
    relates_to_product_reference: String,
}

#[derive(Debug, Deserialize)]
struct FullProductName {
    product_id: String,
}

#[derive(Debug, Deserialize)]
struct Vulnerability {
    cve: String,
    #[serde(default)]
    product_status: BTreeMap<String, Vec<String>>,
}

/// Judge one CSAF document body for the exact Leap
/// product/package. Pure: the fetch is `corroborate`'s, the
/// judgement is pinned here against live-shaped fixtures.
fn judge_document(body: &str, leap_version: &str, package: &str, cve: &CveId) -> CsafVerdict {
    let uncorroborated = |reason: &str| CsafVerdict::Uncorroborated(reason.to_string());
    let document: CsafDocument = match serde_json::from_str(body) {
        Ok(document) => document,
        Err(_) => return uncorroborated("CSAF document does not parse"),
    };
    if document.document.category != "csaf_vex" || document.document.csaf_version != "2.0" {
        return uncorroborated("CSAF document is not a csaf_vex 2.0 document");
    }
    let product = format!("openSUSE Leap {leap_version}");
    let product_package = format!("{product}:{package}");
    // The product tree must relate this package as a component
    // of this Leap product under the exact full product id: a
    // status entry naming the id without the relationship is
    // a shape this collector does not judge.
    let related = document.product_tree.relationships.iter().any(|rel| {
        rel.category == "default_component_of"
            && rel.product_reference == package
            && rel.relates_to_product_reference == product
            && rel.full_product_name.product_id == product_package
    });
    if !related {
        return uncorroborated("CSAF product tree does not relate the package to the Leap product");
    }
    let mut verdict: Option<CsafVerdict> = None;
    for vulnerability in &document.vulnerabilities {
        if !vulnerability.cve.eq_ignore_ascii_case(cve.as_str()) {
            continue;
        }
        let mut statuses: Vec<CsafStatus> = Vec::new();
        let mut unknown_status = false;
        for (status, product_ids) in &vulnerability.product_status {
            if !product_ids.iter().any(|id| id == &product_package) {
                continue;
            }
            match status.as_str() {
                "known_affected" => statuses.push(CsafStatus::KnownAffected),
                "fixed" => statuses.push(CsafStatus::Fixed),
                "known_not_affected" => statuses.push(CsafStatus::KnownNotAffected),
                "under_investigation" => statuses.push(CsafStatus::UnderInvestigation),
                _ => unknown_status = true,
            }
        }
        let judged = match (statuses.as_slice(), unknown_status) {
            ([status], false) => CsafVerdict::Corroborated(*status),
            ([], false) => uncorroborated(
                "CSAF document does not place the Leap product/package in any status",
            ),
            _ => uncorroborated(
                "CSAF document places the Leap product/package in conflicting or unknown statuses",
            ),
        };
        match &verdict {
            None => verdict = Some(judged),
            // A second vulnerability entry for the same CVE
            // must agree exactly; disagreement is unjudgeable.
            Some(existing) if *existing == judged => {}
            Some(_) => {
                return uncorroborated("CSAF document carries conflicting entries for the CVE");
            }
        }
    }
    verdict.unwrap_or_else(|| uncorroborated("CSAF document does not name the listed CVE"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::http::FakeHttpClient;

    fn cve() -> CveId {
        CveId::parse("CVE-2026-12345").unwrap()
    }

    /// A live-shaped CSAF document (the probed Leap 16.x
    /// shape): Leap 16.0/16.1 products, the package related
    /// as a component of each, statuses as given.
    fn document(statuses: &str) -> String {
        format!(
            r#"{{
  "document": {{"category": "csaf_vex", "csaf_version": "2.0"}},
  "product_tree": {{"relationships": [
    {{"category": "default_component_of",
      "full_product_name": {{"name": "foo as component of openSUSE Leap 16.0", "product_id": "openSUSE Leap 16.0:foo"}},
      "product_reference": "foo",
      "relates_to_product_reference": "openSUSE Leap 16.0"}},
    {{"category": "default_component_of",
      "full_product_name": {{"name": "foo as component of openSUSE Leap 16.1", "product_id": "openSUSE Leap 16.1:foo"}},
      "product_reference": "foo",
      "relates_to_product_reference": "openSUSE Leap 16.1"}}
  ]}},
  "vulnerabilities": [{{"cve": "CVE-2026-12345", "product_status": {statuses}}}]
}}"#
        )
    }

    #[test]
    fn judge_document_exact_product_package_status() {
        let body =
            document(r#"{"known_affected": ["openSUSE Leap 16.0:foo", "openSUSE Leap 16.1:foo"]}"#);
        for version in ["16.0", "16.1"] {
            assert_eq!(
                judge_document(&body, version, "foo", &cve()),
                CsafVerdict::Corroborated(CsafStatus::KnownAffected),
                "Leap {version}"
            );
        }
        // Each known status judges as itself, never mapped
        // onto another.
        for (key, status) in [
            ("fixed", CsafStatus::Fixed),
            ("known_not_affected", CsafStatus::KnownNotAffected),
            ("under_investigation", CsafStatus::UnderInvestigation),
        ] {
            let body = document(&format!(r#"{{"{key}": ["openSUSE Leap 16.0:foo"]}}"#));
            assert_eq!(
                judge_document(&body, "16.0", "foo", &cve()),
                CsafVerdict::Corroborated(status),
                "{key}"
            );
        }
    }

    #[test]
    fn judge_document_fail_closed_shapes() {
        let uncorroborated = |body: &str, version: &str, package: &str| {
            assert!(
                matches!(
                    judge_document(body, version, package, &cve()),
                    CsafVerdict::Uncorroborated(_)
                ),
                "{body}"
            );
        };
        // Malformed, wrong category/version, wrong CVE.
        uncorroborated("not json", "16.0", "foo");
        uncorroborated(
            &document(r#"{"known_affected": ["openSUSE Leap 16.0:foo"]}"#)
                .replace("csaf_vex", "csaf_security_advisory"),
            "16.0",
            "foo",
        );
        uncorroborated(
            &document(r#"{"known_affected": ["openSUSE Leap 16.0:foo"]}"#)
                .replace("CVE-2026-12345", "CVE-2026-99999"),
            "16.0",
            "foo",
        );
        // Absent product/package: never not-affected. A
        // sibling package or the SLE product does not judge
        // the Leap package.
        uncorroborated(
            &document(r#"{"known_not_affected": ["openSUSE Leap 16.0:bar"]}"#),
            "16.0",
            "foo",
        );
        uncorroborated(
            &document(r#"{"known_affected": ["SUSE Linux Enterprise Server 16.0:foo"]}"#),
            "16.0",
            "foo",
        );
        // No relationship for the package: a status id alone
        // is not judged.
        uncorroborated(
            &document(r#"{"known_affected": ["openSUSE Leap 16.0:foo"]}"#),
            "16.0",
            "bar",
        );
        // Conflicting and unknown statuses.
        uncorroborated(
            &document(
                r#"{"known_affected": ["openSUSE Leap 16.0:foo"], "fixed": ["openSUSE Leap 16.0:foo"]}"#,
            ),
            "16.0",
            "foo",
        );
        uncorroborated(
            &document(r#"{"first_affected": ["openSUSE Leap 16.0:foo"]}"#),
            "16.0",
            "foo",
        );
        // The 16.1 status does not judge 16.0.
        uncorroborated(
            &document(r#"{"known_affected": ["openSUSE Leap 16.1:foo"]}"#),
            "16.0",
            "foo",
        );
    }

    #[test]
    fn corroborate_fetches_the_year_keyed_document() {
        let http = FakeHttpClient::new().with(
            "https://ftp.suse.com/pub/projects/security/csaf-vex/2026/cve-2026-12345.json",
            &document(r#"{"known_affected": ["openSUSE Leap 16.0:foo"]}"#),
        );
        assert_eq!(
            corroborate(&http, "16.0", "foo", &cve()),
            CsafVerdict::Corroborated(CsafStatus::KnownAffected)
        );
        assert_eq!(
            http.gets(),
            vec![
                "https://ftp.suse.com/pub/projects/security/csaf-vex/2026/cve-2026-12345.json"
                    .to_string()
            ]
        );
    }

    #[test]
    fn corroborate_unproven_leap_fetches_nothing() {
        // Leap 15.6 in CSAF is unproven: no product name is
        // guessed and no document is fetched.
        let http = FakeHttpClient::new();
        let verdict = corroborate(&http, "15.6", "foo", &cve());
        assert!(
            matches!(&verdict, CsafVerdict::Uncorroborated(reason) if reason.contains("no proven CSAF product mapping")),
            "{verdict}"
        );
        assert!(http.gets().is_empty(), "{:?}", http.gets());
    }

    #[test]
    fn corroborate_fetch_failure_is_uncorroborated() {
        // A 404 (no CSAF document for the listed CVE) is
        // uncorroborated, never not-affected.
        let http = FakeHttpClient::new();
        let verdict = corroborate(&http, "16.0", "foo", &cve());
        assert!(
            matches!(&verdict, CsafVerdict::Uncorroborated(reason) if reason.contains("CSAF fetch failed")),
            "{verdict}"
        );
    }
}
