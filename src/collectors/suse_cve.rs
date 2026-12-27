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
//!
//! Discovery ([`discover`]) reads the tree's `changes.csv`
//! index (most-recent-first) from a persisted watermark with
//! a per-sweep document/byte budget and a judged-document
//! cache, so a sweep never rescans the whole tree: the
//! measured cost of the 200 most recently changed documents
//! was 120 MB / 89 s, and roughly a thousand documents change
//! per day (bulk regeneration days far more). Only exact
//! Leap 16.0/16.1 `known_affected` product/package hits are
//! discovered; the watcher admits a hit only for an explicit
//! sweep package on a swept Leap release, and the Leap
//! changelog still decides queueing. An incomplete scan
//! (budget, unread or truncated index, fetch failure) is
//! reported as such and the watermark does not advance
//! past unjudged entries; a corrupt state file fails
//! closed and is never
//! silently reset, which would skip history.

use crate::cve::CveId;
use crate::http::HttpClient;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::io::{BufRead, BufReader, Read};
use std::path::Path;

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

/// The `changes.csv` index beside the CSAF/VEX documents:
/// `"path","changed"` lines, most-recent-first.
const CSAF_CHANGES_URL: &str = "https://ftp.suse.com/pub/projects/security/csaf-vex/changes.csv";

/// Per-sweep discovery budgets. The measured cost of the 200
/// most recently changed documents was 120 MB / 89 s
/// sequential; a sweep fetches at most this many documents
/// and this many document bytes, whichever bound hits first,
/// and judges the rest from the cache on later sweeps. The
/// scanned-entry bound charges uncached entries only: a
/// cache hit (or an embargoed entry, judged redacted with
/// no fetch) is already-judged progress, and charging it
/// would rescan the same newest window every sweep and
/// wedge a backlog larger than the bound. The index byte
/// cap bounds the prefix walk itself, cache hits included,
/// so a bulk-regeneration day cannot make one sweep walk
/// the whole index.
const MAX_DISCOVERY_DOCS_PER_SWEEP: usize = 64;
const MAX_DISCOVERY_BYTES_PER_SWEEP: usize = 16 * 1024 * 1024;
const MAX_DISCOVERY_UNCACHED_SCANNED_PER_SWEEP: usize = 8192;
const MAX_DISCOVERY_INDEX_BYTES: usize = 1024 * 1024;

/// Bounds on the persisted discovery state: cache entries
/// kept while a scan catches up to its watermark, hits one
/// document may carry, and the state file size read back. A
/// state past any bound is corrupt/unjudgeable, never
/// silently truncated or reset.
const MAX_DISCOVERY_CACHE_ENTRIES: usize = 16384;
const MAX_DISCOVERY_HITS_PER_DOC: usize = 512;
const MAX_DISCOVERY_STATE_BYTES: u64 = 8 * 1024 * 1024;
const DISCOVERY_STATE_VERSION: u32 = 1;

/// One discovered exact Leap `known_affected` hit: the
/// package, the Leap release, and the public CVE whose
/// document places that product/package in
/// `known_affected` and in no other status.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct CsafDiscoveryHit {
    pub package: String,
    pub leap_version: String,
    pub cve: String,
}

/// The discovery report for one sweep. `hits` is what the
/// scan judged; the watcher filters it to the explicit
/// sweep list and swept Leap releases before admission and
/// replaces it with the admitted hits, counting embargoed
/// suppressions into `redacted`. `complete` is true only
/// when the scan reached entries older than the watermark
/// it started from with every newer entry judged or
/// cached; on bootstrap (no watermark) reaching the end
/// of the index completes, but with a watermark an index
/// that ends first shrank or was truncated and proves
/// nothing about the entries between. Anything else —
/// budget, unread or truncated index, fetch failure — is
/// incomplete and the watermark does not advance past
/// unjudged entries. `scanned` counts the uncached entries
/// charged to the scanned-entry bound; cache hits and
/// embargoed entries are counted in their own fields.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CsafDiscoveryReport {
    pub hits: Vec<CsafDiscoveryHit>,
    pub scanned: usize,
    pub fetched: usize,
    pub cache_hits: usize,
    pub unjudgeable: usize,
    pub redacted: usize,
    pub complete: bool,
    pub budget_exhausted: bool,
    pub watermark_before: Option<String>,
    pub watermark_after: Option<String>,
    pub error: Option<String>,
}

impl CsafDiscoveryReport {
    fn failed(error: String) -> Self {
        CsafDiscoveryReport {
            hits: Vec::new(),
            scanned: 0,
            fetched: 0,
            cache_hits: 0,
            unjudgeable: 0,
            redacted: 0,
            complete: false,
            budget_exhausted: false,
            watermark_before: None,
            watermark_after: None,
            error: Some(error),
        }
    }

    /// The one-line discovery report for the discovery log.
    /// Public hits only: an embargoed package/CVE is counted
    /// in `redacted`, never named here.
    pub fn log_line(&self) -> String {
        let mut line = format!(
            "leap CSAF discovery: scanned {} uncached changed document(s), fetched {}, cache hits {}, unjudgeable {}, admitted hit(s) {}",
            self.scanned,
            self.fetched,
            self.cache_hits,
            self.unjudgeable,
            self.hits.len()
        );
        for hit in &self.hits {
            line.push_str(&format!(
                "; {} {} on leap-{} known_affected",
                hit.cve, hit.package, hit.leap_version
            ));
        }
        if self.redacted > 0 {
            line.push_str(&format!(
                "; {} embargoed entr(ies) suppressed (redacted)",
                self.redacted
            ));
        }
        if self.complete {
            line.push_str(&format!(
                "; scan complete to watermark {}",
                self.watermark_after.as_deref().unwrap_or("none")
            ));
        } else if self.budget_exhausted {
            line.push_str(
                "; scan incomplete (per-sweep budget exhausted, cache progress kept, watermark not advanced past unjudged entries)",
            );
        } else {
            line.push_str("; scan incomplete");
        }
        if let Some(error) = &self.error {
            line.push_str(&format!("; error: {error}"));
        }
        line
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct DiscoveryState {
    version: u32,
    watermark: Option<String>,
    cache: BTreeMap<String, CacheEntry>,
}

impl Default for DiscoveryState {
    fn default() -> Self {
        DiscoveryState {
            version: DISCOVERY_STATE_VERSION,
            watermark: None,
            cache: BTreeMap::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct CacheEntry {
    changed: String,
    hits: Vec<CachedHit>,
    unjudgeable: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct CachedHit {
    package: String,
    leap_version: String,
}

/// A `changes.csv` timestamp shape (`YYYY-MM-DDTHH:MM:SSZ`):
/// lexical order is chronological order only for this exact
/// shape, so anything else is unjudgeable, never compared.
fn valid_timestamp(value: &str) -> bool {
    let bytes = value.as_bytes();
    bytes.len() == 20
        && bytes[4] == b'-'
        && bytes[7] == b'-'
        && bytes[10] == b'T'
        && bytes[13] == b':'
        && bytes[16] == b':'
        && bytes[19] == b'Z'
        && bytes.iter().enumerate().all(|(index, byte)| {
            matches!(index, 4 | 7 | 10 | 13 | 16 | 19) || byte.is_ascii_digit()
        })
}

/// A `changes.csv` document path (`<year>/cve-<...>.json`)
/// and the CVE it names. The year directory is the tree's,
/// not necessarily the CVE's year, so the path is used
/// verbatim after this shape check; a path escaping the
/// tree or naming no valid CVE is unjudgeable.
fn parse_changes_path(path: &str) -> Option<CveId> {
    let (year, file) = path.split_once('/')?;
    if year.len() != 4 || !year.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    let stem = file.strip_suffix(".json")?;
    if stem.contains('/') || !stem.starts_with("cve-") {
        return None;
    }
    CveId::parse(&stem.to_ascii_uppercase()).ok()
}

/// One `changes.csv` line: `"path","timestamp"`, exact.
fn parse_changes_line(line: &str) -> Option<(String, String, CveId)> {
    let line = line.strip_suffix('\r').unwrap_or(line);
    let (path, changed) = line.split_once("\",\"")?;
    let path = path.strip_prefix('"')?;
    let changed = changed.strip_suffix('"')?;
    if !valid_timestamp(changed) {
        return None;
    }
    let cve = parse_changes_path(path)?;
    Some((path.to_string(), changed.to_string(), cve))
}

fn valid_package_name(package: &str) -> bool {
    !package.is_empty()
        && package.len() <= 128
        && package
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'+'))
}

/// Load the persisted discovery state. Absent is the
/// bootstrap state; present-but-unreadable, oversized, or
/// malformed is an error the caller reports fail-closed —
/// resetting it would silently skip every change between
/// the lost watermark and now.
fn load_discovery_state(path: &Path) -> Result<DiscoveryState, String> {
    match crate::atomic::verified_state_file_presence(path) {
        Ok(crate::atomic::FilePresence::VerifiedAbsent) => {
            return Ok(DiscoveryState::default());
        }
        Ok(crate::atomic::FilePresence::Regular) => {}
        Err(_) => {
            return Err(format!(
                "CSAF discovery state {} is present but not a regular file; discovery refused",
                path.display()
            ));
        }
    }
    let mut body = String::new();
    let file = std::fs::File::open(path).map_err(|error| {
        format!(
            "cannot read CSAF discovery state {}: {error}",
            path.display()
        )
    })?;
    file.take(MAX_DISCOVERY_STATE_BYTES + 1)
        .read_to_string(&mut body)
        .map_err(|error| {
            format!(
                "cannot read CSAF discovery state {}: {error}",
                path.display()
            )
        })?;
    if body.len() as u64 > MAX_DISCOVERY_STATE_BYTES {
        return Err(format!(
            "CSAF discovery state {} exceeds {MAX_DISCOVERY_STATE_BYTES} bytes; discovery refused",
            path.display()
        ));
    }
    let state: DiscoveryState = serde_json::from_str(&body).map_err(|_| {
        format!(
            "CSAF discovery state {} does not parse; discovery refused, state not reset",
            path.display()
        )
    })?;
    let valid = state.version == DISCOVERY_STATE_VERSION
        && state.watermark.as_deref().is_none_or(valid_timestamp)
        && state.cache.len() <= MAX_DISCOVERY_CACHE_ENTRIES
        && state.cache.iter().all(|(path, entry)| {
            parse_changes_path(path).is_some()
                && valid_timestamp(&entry.changed)
                && entry.hits.len() <= MAX_DISCOVERY_HITS_PER_DOC
                && entry.hits.iter().all(|hit| {
                    valid_package_name(&hit.package)
                        && CSAF_LEAP_VERSIONS.contains(&hit.leap_version.as_str())
                })
        });
    if !valid {
        return Err(format!(
            "CSAF discovery state {} has an unjudgeable shape; discovery refused, state not reset",
            path.display()
        ));
    }
    Ok(state)
}

fn save_discovery_state(path: &Path, state: &DiscoveryState) -> Result<(), String> {
    let body = serde_json::to_string(state)
        .map_err(|error| format!("cannot encode CSAF discovery state: {error}"))?;
    crate::atomic::atomic_write_private(path, &body)
}

/// Judge one fetched document for discovery: the exact Leap
/// 16.0/16.1 `known_affected` hits, or `Err(())` when the
/// document is unjudgeable (malformed, wrong category, no
/// entry for the path CVE, conflicting entries/statuses, an
/// unknown status on a Leap product/package, or more hits
/// than the bound). A hit needs the product-tree
/// relationship and `known_affected` as its only status,
/// exactly as corroboration judges one package.
fn judge_discovery_document(body: &str, cve: &CveId) -> Result<Vec<CachedHit>, ()> {
    let document: CsafDocument = serde_json::from_str(body).map_err(|_| ())?;
    if document.document.category != "csaf_vex" || document.document.csaf_version != "2.0" {
        return Err(());
    }
    // Candidate product/packages from the product tree.
    let mut candidates: BTreeSet<(String, String)> = BTreeSet::new();
    for rel in &document.product_tree.relationships {
        if rel.category != "default_component_of" {
            continue;
        }
        let Some(version) = CSAF_LEAP_VERSIONS
            .iter()
            .find(|version| rel.relates_to_product_reference == format!("openSUSE Leap {version}"))
        else {
            continue;
        };
        let package = &rel.product_reference;
        if !valid_package_name(package)
            || rel.full_product_name.product_id != format!("openSUSE Leap {version}:{package}")
        {
            return Err(());
        }
        candidates.insert((package.clone(), (*version).to_string()));
    }
    let mut judged: Option<BTreeSet<(String, String)>> = None;
    for vulnerability in &document.vulnerabilities {
        if !vulnerability.cve.eq_ignore_ascii_case(cve.as_str()) {
            continue;
        }
        let mut hits: BTreeSet<(String, String)> = BTreeSet::new();
        for (package, version) in &candidates {
            let product_package = format!("openSUSE Leap {version}:{package}");
            let mut statuses: Vec<&str> = Vec::new();
            for (status, product_ids) in &vulnerability.product_status {
                if product_ids.iter().any(|id| id == &product_package) {
                    statuses.push(status.as_str());
                }
            }
            match statuses.as_slice() {
                ["known_affected"] => {
                    hits.insert((package.clone(), version.clone()));
                }
                [] | ["fixed"] | ["known_not_affected"] | ["under_investigation"] => {}
                // Conflicting or unknown statuses on a Leap
                // product/package: the document does not
                // judge cleanly, so no hit is taken from it.
                _ => return Err(()),
            }
        }
        // A Leap product/package in a status with no
        // product-tree relationship is a shape discovery
        // does not judge.
        for product_ids in vulnerability.product_status.values() {
            for id in product_ids {
                for version in CSAF_LEAP_VERSIONS {
                    if let Some(package) = id.strip_prefix(&format!("openSUSE Leap {version}:"))
                        && !candidates.contains(&(package.to_string(), version.to_string()))
                    {
                        return Err(());
                    }
                }
            }
        }
        match &judged {
            None => judged = Some(hits),
            Some(existing) if *existing == hits => {}
            Some(_) => return Err(()),
        }
    }
    let hits = judged.ok_or(())?;
    if hits.len() > MAX_DISCOVERY_HITS_PER_DOC {
        return Err(());
    }
    Ok(hits
        .into_iter()
        .map(|(package, leap_version)| CachedHit {
            package,
            leap_version,
        })
        .collect())
}

/// Run one bounded CSAF discovery scan: stream the
/// `changes.csv` prefix newer than the persisted watermark,
/// judge each changed document from the cache or a budgeted
/// fetch, and persist watermark/cache progress. The
/// watermark advances to the newest index timestamp only
/// when every entry newer than the old watermark was judged
/// (complete: the scan reached an entry older than the old
/// watermark; an index ending first is truncated/shrunk
/// and the watermark is kept); on bootstrap (no watermark)
/// it advances to the oldest judged entry, claiming
/// coverage only for the judged window and reporting the
/// scan incomplete. A
/// document naming an embargoed CVE is never fetched,
/// cached, or named: it is counted redacted and the scan
/// continues past it. Fetch failures are not cached (a
/// transient failure must not permanently skip a document)
/// and keep the scan incomplete.
pub fn discover(
    http: &dyn HttpClient,
    state_path: &Path,
    embargoed_cves: &BTreeSet<String>,
) -> CsafDiscoveryReport {
    let mut state = match load_discovery_state(state_path) {
        Ok(state) => state,
        Err(error) => return CsafDiscoveryReport::failed(error),
    };
    let watermark_before = state.watermark.clone();
    let mut report = CsafDiscoveryReport {
        hits: Vec::new(),
        scanned: 0,
        fetched: 0,
        cache_hits: 0,
        unjudgeable: 0,
        redacted: 0,
        complete: false,
        budget_exhausted: false,
        watermark_before: watermark_before.clone(),
        watermark_after: watermark_before.clone(),
        error: None,
    };
    let (reader, status, _total, _identity) = match http.get_stream(CSAF_CHANGES_URL, None) {
        Ok(streamed) => streamed,
        Err(error) => {
            report.error = Some(format!("CSAF changes index fetch failed: {error}"));
            return report;
        }
    };
    if !(200..300).contains(&status) {
        report.error = Some(format!("CSAF changes index fetch failed: HTTP {status}"));
        return report;
    }
    // The index prefix read is byte-capped at the reader, so
    // one unjudgeable line cannot load unbounded memory
    // before the cap check below sees it.
    let mut lines = BufReader::new(reader.take((MAX_DISCOVERY_INDEX_BYTES + 1) as u64));
    let mut index_bytes = 0usize;
    let mut fetched_bytes = 0usize;
    let mut newest: Option<String> = None;
    let mut previous: Option<String> = None;
    let mut oldest_judged: Option<String> = None;
    let mut fetch_failures = 0usize;
    let mut reached_watermark = false;
    let mut index_truncated = false;
    let mut state_dirty = false;
    loop {
        let mut line = String::new();
        match lines.read_line(&mut line) {
            Ok(0) => {
                // End of the index. On bootstrap the whole
                // index was the prefix, so EOF judged
                // everything. With a watermark, EOF before
                // an entry older than it means the index
                // shrank or was truncated mid-regeneration:
                // the missing middle was never judged, so
                // the scan stays incomplete and the
                // watermark is kept, exactly as the
                // rolled-back-index guard below refuses a
                // newest entry older than the watermark.
                if watermark_before.is_none() {
                    reached_watermark = true;
                } else {
                    index_truncated = true;
                }
                break;
            }
            Ok(read) => {
                index_bytes += read;
                if index_bytes > MAX_DISCOVERY_INDEX_BYTES {
                    report.budget_exhausted = true;
                    break;
                }
            }
            Err(error) => {
                report.error = Some(format!("CSAF changes index read failed: {error}"));
                break;
            }
        }
        let Some((path, changed, cve)) = parse_changes_line(line.trim_end_matches('\n')) else {
            report.error = Some(
                "CSAF changes index carries an unjudgeable line; scan stopped, watermark not advanced"
                    .to_string(),
            );
            break;
        };
        if let Some(previous) = &previous
            && changed > *previous
        {
            report.error = Some(
                "CSAF changes index is not most-recent-first; scan stopped, watermark not advanced"
                    .to_string(),
            );
            break;
        }
        previous = Some(changed.clone());
        if newest.is_none() {
            newest = Some(changed.clone());
        }
        if let Some(watermark) = &watermark_before
            && changed < *watermark
        {
            reached_watermark = true;
            break;
        }
        if embargoed_cves.contains(cve.as_str()) {
            // Never fetched, cached, or named: the public
            // tree is not probed for an undisclosed CVE.
            // Judged redacted with no fetch, so it is not
            // charged to the scanned-entry bound.
            report.redacted += 1;
            oldest_judged = Some(changed);
            continue;
        }
        let cached = state
            .cache
            .get(&path)
            .filter(|entry| entry.changed == changed)
            .cloned();
        let entry = match cached {
            Some(entry) => {
                // Already-judged progress: not charged to
                // the scanned-entry bound, or a cached
                // backlog over the bound would rescan the
                // same newest window every sweep and never
                // reach the uncached remainder. The index
                // byte cap still bounds this prefix walk.
                report.cache_hits += 1;
                entry
            }
            None => {
                if report.scanned >= MAX_DISCOVERY_UNCACHED_SCANNED_PER_SWEEP {
                    report.budget_exhausted = true;
                    break;
                }
                report.scanned += 1;
                // Strict byte bound: a fetch starts only
                // when a whole maximum-size document still
                // fits the budget, so fetched bytes never
                // cross it. The deferred document fetches
                // first on a later sweep.
                if report.fetched >= MAX_DISCOVERY_DOCS_PER_SWEEP
                    || fetched_bytes + MAX_CSAF_BYTES > MAX_DISCOVERY_BYTES_PER_SWEEP
                {
                    report.budget_exhausted = true;
                    report.scanned -= 1;
                    break;
                }
                if state.cache.len() >= MAX_DISCOVERY_CACHE_ENTRIES
                    && !state.cache.contains_key(&path)
                {
                    report.error = Some(format!(
                        "CSAF discovery cache is full ({MAX_DISCOVERY_CACHE_ENTRIES} entries) before the scan reached its watermark; discovery blocked, no entry evicted"
                    ));
                    report.scanned -= 1;
                    break;
                }
                let url = format!("{CSAF_VEX_BASE}/{path}");
                report.fetched += 1;
                match http.get_bounded(&url, MAX_CSAF_BYTES) {
                    Ok(body) => {
                        fetched_bytes += body.len();
                        match judge_discovery_document(&body, &cve) {
                            Ok(hits) => CacheEntry {
                                changed: changed.clone(),
                                hits,
                                unjudgeable: false,
                            },
                            Err(()) => CacheEntry {
                                changed: changed.clone(),
                                hits: Vec::new(),
                                unjudgeable: true,
                            },
                        }
                    }
                    Err(error) if error.is_body_too_large() => {
                        // Oversized at this changed timestamp:
                        // deterministic, cached unjudgeable,
                        // charged at the cap.
                        fetched_bytes += MAX_CSAF_BYTES;
                        CacheEntry {
                            changed: changed.clone(),
                            hits: Vec::new(),
                            unjudgeable: true,
                        }
                    }
                    Err(_error) => {
                        // Transient-shaped: not cached, the
                        // scan stays incomplete and the
                        // watermark does not advance.
                        fetch_failures += 1;
                        oldest_judged = Some(changed);
                        continue;
                    }
                }
            }
        };
        if entry.unjudgeable {
            report.unjudgeable += 1;
        }
        for hit in &entry.hits {
            report.hits.push(CsafDiscoveryHit {
                package: hit.package.clone(),
                leap_version: hit.leap_version.clone(),
                cve: cve.as_str().to_string(),
            });
        }
        if state.cache.get(&path) != Some(&entry) {
            state.cache.insert(path, entry);
            state_dirty = true;
        }
        oldest_judged = Some(changed);
    }
    report.hits.sort();
    report.hits.dedup();
    if fetch_failures > 0 && report.error.is_none() {
        report.error = Some(format!(
            "{fetch_failures} CSAF document fetch(es) failed; scan incomplete, watermark not advanced"
        ));
    }
    // A rolled-back or truncated index whose newest entry is
    // older than the watermark proves nothing about the
    // changes since it: refuse rather than regress the
    // watermark and rescan history as new.
    if let (Some(before), Some(newest)) = (&watermark_before, &newest)
        && newest < before
        && report.error.is_none()
    {
        report.error = Some(format!(
            "CSAF changes index newest entry {newest} is older than the watermark {before}; index unjudgeable, watermark kept"
        ));
        reached_watermark = false;
    }
    if index_truncated
        && let Some(before) = &watermark_before
        && report.error.is_none()
    {
        report.error = Some(format!(
            "CSAF changes index ended before any entry older than the watermark {before}; index truncated or shrunk, watermark kept"
        ));
    }
    if newest.is_none() && report.error.is_none() {
        report.error = Some("CSAF changes index is empty; nothing judged".to_string());
        reached_watermark = false;
    }
    report.complete =
        reached_watermark && fetch_failures == 0 && report.error.is_none() && newest.is_some();
    if report.complete {
        report.watermark_after = newest.clone();
    } else if watermark_before.is_none()
        && fetch_failures == 0
        && report.error.is_none()
        && let Some(oldest) = &oldest_judged
    {
        // Bootstrap: coverage is claimed only for the judged
        // window; older history stays the operator list's.
        report.watermark_after = Some(oldest.clone());
    }
    if state.watermark != report.watermark_after {
        state.watermark = report.watermark_after.clone();
        state_dirty = true;
    }
    // Prune cache entries older than the watermark: the
    // next scan stops above them. Entries at the watermark
    // stay for the same-timestamp rescan.
    if let Some(watermark) = &report.watermark_after {
        let before = state.cache.len();
        state
            .cache
            .retain(|_path, entry| entry.changed >= *watermark);
        state_dirty = state_dirty || state.cache.len() != before;
    }
    if state_dirty && let Err(error) = save_discovery_state(state_path, &state) {
        // Hits already judged stand (the queue dedups a
        // re-admission), but progress was not persisted:
        // report it loud and incomplete.
        report.complete = false;
        report.error = Some(format!(
            "CSAF discovery state save failed: {error}; scan progress not persisted"
        ));
    }
    report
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

    fn discovery_document(cve: &str, package: &str, status: &str) -> String {
        format!(
            r#"{{
  "document": {{"category": "csaf_vex", "csaf_version": "2.0"}},
  "product_tree": {{"relationships": [
    {{"category": "default_component_of",
      "full_product_name": {{"name": "{package} as component of openSUSE Leap 16.0", "product_id": "openSUSE Leap 16.0:{package}"}},
      "product_reference": "{package}",
      "relates_to_product_reference": "openSUSE Leap 16.0"}}
  ]}},
  "vulnerabilities": [{{"cve": "{cve}", "product_status": {{"{status}": ["openSUSE Leap 16.0:{package}"]}}}}]
}}"#
        )
    }

    fn discovery_http() -> FakeHttpClient {
        FakeHttpClient::new()
            .with(
                CSAF_CHANGES_URL,
                "\"2026/cve-2026-22222.json\",\"2026-12-27T00:43:33Z\"\n\"2026/cve-2026-11111.json\",\"2026-12-26T00:43:33Z\"\n\"2026/cve-2026-00001.json\",\"2026-12-20T00:43:33Z\"\n",
            )
            .with(
                "https://ftp.suse.com/pub/projects/security/csaf-vex/2026/cve-2026-22222.json",
                &discovery_document("CVE-2026-22222", "foo", "known_affected"),
            )
            .with(
                "https://ftp.suse.com/pub/projects/security/csaf-vex/2026/cve-2026-11111.json",
                &discovery_document("CVE-2026-11111", "bar", "fixed"),
            )
            .with(
                "https://ftp.suse.com/pub/projects/security/csaf-vex/2026/cve-2026-00001.json",
                &discovery_document("CVE-2026-00001", "foo", "known_affected"),
            )
    }

    #[test]
    fn discover_bootstrap_judges_window_and_caches() {
        // Bootstrap: no watermark, the scan judges the index
        // prefix within budget and claims coverage only for
        // the judged window. Only known_affected hits count;
        // a fixed document discovers nothing.
        let dir = crate::test_support::test_tempdir().unwrap();
        let state = dir.path().join("csaf.json");
        let http = discovery_http();
        let report = discover(&http, &state, &BTreeSet::new());
        assert!(report.error.is_none(), "{report:?}");
        assert_eq!(report.scanned, 3);
        assert_eq!(report.fetched, 3);
        assert_eq!(
            report.hits,
            vec![
                CsafDiscoveryHit {
                    package: "foo".to_string(),
                    leap_version: "16.0".to_string(),
                    cve: "CVE-2026-00001".to_string(),
                },
                CsafDiscoveryHit {
                    package: "foo".to_string(),
                    leap_version: "16.0".to_string(),
                    cve: "CVE-2026-22222".to_string(),
                },
            ]
        );
        // The whole fixture index was judged: complete, and
        // the watermark is the newest change.
        assert!(report.complete, "{report:?}");
        assert_eq!(
            report.watermark_after.as_deref(),
            Some("2026-12-27T00:43:33Z")
        );
        // Second sweep: the watermark stops the scan at the
        // same-timestamp entry, judged from cache — no
        // document is fetched again.
        let report = discover(&http, &state, &BTreeSet::new());
        assert!(report.complete, "{report:?}");
        assert_eq!(report.fetched, 0, "{report:?}");
        assert_eq!(report.cache_hits, 1, "{report:?}");
        assert_eq!(report.hits.len(), 1, "{report:?}");
    }

    #[test]
    fn discover_corrupt_state_fails_closed() {
        // A corrupt state file is never reset: resetting
        // would silently skip the changes since the lost
        // watermark. Nothing is fetched or admitted.
        let dir = crate::test_support::test_tempdir().unwrap();
        let state = dir.path().join("csaf.json");
        std::fs::write(&state, "not json").unwrap();
        let http = discovery_http();
        let report = discover(&http, &state, &BTreeSet::new());
        assert!(report.error.is_some(), "{report:?}");
        assert!(report.hits.is_empty());
        assert!(!report.complete);
        assert!(http.gets().is_empty(), "{:?}", http.gets());
        assert_eq!(std::fs::read_to_string(&state).unwrap(), "not json");
    }

    #[test]
    fn discover_embargoed_cve_is_never_fetched() {
        // A changes entry naming an embargoed CVE is counted
        // redacted: not fetched, not cached, not named.
        let dir = crate::test_support::test_tempdir().unwrap();
        let state = dir.path().join("csaf.json");
        let http = discovery_http();
        let embargoed: BTreeSet<String> = ["CVE-2026-22222".to_string()].into_iter().collect();
        let report = discover(&http, &state, &embargoed);
        assert_eq!(report.redacted, 1, "{report:?}");
        assert!(
            http.gets().iter().all(|url| !url.contains("22222")),
            "{:?}",
            http.gets()
        );
        assert!(
            !report.log_line().contains("22222"),
            "{}",
            report.log_line()
        );
        let saved = std::fs::read_to_string(&state).unwrap();
        assert!(!saved.contains("22222"), "{saved}");
    }

    #[test]
    fn discover_fetch_failure_keeps_watermark() {
        // A document that cannot be fetched is not cached
        // and the scan stays incomplete: the watermark does
        // not advance past it, so the next sweep retries.
        let dir = crate::test_support::test_tempdir().unwrap();
        let state = dir.path().join("csaf.json");
        std::fs::write(
            &state,
            r#"{"version":1,"watermark":"2026-12-25T00:00:00Z","cache":{}}"#,
        )
        .unwrap();
        let http = FakeHttpClient::new().with(
            CSAF_CHANGES_URL,
            "\"2026/cve-2026-22222.json\",\"2026-12-27T00:43:33Z\"\n\"2026/cve-2026-00001.json\",\"2026-12-20T00:43:33Z\"\n",
        );
        let report = discover(&http, &state, &BTreeSet::new());
        assert!(!report.complete, "{report:?}");
        assert_eq!(
            report.watermark_after.as_deref(),
            Some("2026-12-25T00:00:00Z")
        );
        assert!(report.hits.is_empty());
    }

    #[test]
    fn discover_malformed_index_stops_scan() {
        let dir = crate::test_support::test_tempdir().unwrap();
        let state = dir.path().join("csaf.json");
        let http = FakeHttpClient::new().with(CSAF_CHANGES_URL, "not,a,changes,line\n");
        let report = discover(&http, &state, &BTreeSet::new());
        assert!(report.error.is_some(), "{report:?}");
        assert!(!report.complete);
        assert_eq!(report.watermark_after, None);
    }

    #[test]
    fn judge_discovery_document_fail_closed_shapes() {
        let cve = CveId::parse("CVE-2026-22222").unwrap();
        // Conflicting statuses: no hit is taken.
        let body = discovery_document("CVE-2026-22222", "foo", "known_affected").replace(
            r#"{"known_affected": ["openSUSE Leap 16.0:foo"]}"#,
            r#"{"known_affected": ["openSUSE Leap 16.0:foo"], "fixed": ["openSUSE Leap 16.0:foo"]}"#,
        );
        assert!(judge_discovery_document(&body, &cve).is_err());
        // A status id with no product-tree relationship.
        let body = discovery_document("CVE-2026-22222", "foo", "known_affected").replace(
            "openSUSE Leap 16.0:foo\"]",
            "openSUSE Leap 16.0:foo\", \"openSUSE Leap 16.0:bar\"]",
        );
        assert!(judge_discovery_document(&body, &cve).is_err(), "{body}");
        // A different CVE than the path names.
        let body = discovery_document("CVE-2026-99999", "foo", "known_affected");
        assert!(judge_discovery_document(&body, &cve).is_err());
    }

    #[test]
    fn discover_budget_exhaustion_keeps_cache_progress() {
        // More documents changed since the watermark than
        // the per-sweep fetch budget: the first scan stops
        // at the budget, reports incomplete, and keeps the
        // watermark; the second judges the prefix from
        // cache, fetches only the remainder, and completes.
        let dir = crate::test_support::test_tempdir().unwrap();
        let state = dir.path().join("csaf.json");
        std::fs::write(
            &state,
            r#"{"version":1,"watermark":"2026-12-26T00:00:00Z","cache":{}}"#,
        )
        .unwrap();
        let total = MAX_DISCOVERY_DOCS_PER_SWEEP + 5;
        let mut index = String::new();
        let mut http = FakeHttpClient::new();
        for n in 0..total {
            // Most-recent-first: descending seconds.
            let second = 59 - (n % 60);
            let minute = 59 - (n / 60);
            index.push_str(&format!(
                "\"2026/cve-2026-{}.json\",\"2026-12-27T00:{minute:02}:{second:02}Z\"\n",
                30000 + n
            ));
            http = http.with(
                &format!(
                    "https://ftp.suse.com/pub/projects/security/csaf-vex/2026/cve-2026-{}.json",
                    30000 + n
                ),
                &discovery_document(
                    &format!("CVE-2026-{}", 30000 + n),
                    "foo",
                    "known_not_affected",
                ),
            );
        }
        // An older-than-watermark tail entry: reaching it,
        // not EOF, is what completes a watermark scan.
        index.push_str("\"2026/cve-2026-00001.json\",\"2026-12-20T00:00:00Z\"\n");
        let http = http.with(CSAF_CHANGES_URL, &index);
        let report = discover(&http, &state, &BTreeSet::new());
        assert!(report.budget_exhausted, "{report:?}");
        assert!(!report.complete, "{report:?}");
        assert_eq!(report.fetched, MAX_DISCOVERY_DOCS_PER_SWEEP);
        assert_eq!(
            report.watermark_after.as_deref(),
            Some("2026-12-26T00:00:00Z")
        );
        let report = discover(&http, &state, &BTreeSet::new());
        assert!(report.complete, "{report:?}");
        assert_eq!(report.cache_hits, MAX_DISCOVERY_DOCS_PER_SWEEP);
        assert_eq!(report.fetched, 5, "{report:?}");
    }

    #[test]
    fn discover_oversized_document_is_cached_unjudgeable() {
        // A document past the per-document cap is
        // deterministic at its changed timestamp: cached
        // unjudgeable and counted, never a fetch failure
        // blocking the watermark forever.
        let dir = crate::test_support::test_tempdir().unwrap();
        let state = dir.path().join("csaf.json");
        let big = "x".repeat(MAX_CSAF_BYTES + 1);
        let http = FakeHttpClient::new()
            .with(
                CSAF_CHANGES_URL,
                "\"2026/cve-2026-22222.json\",\"2026-12-27T00:43:33Z\"\n",
            )
            .with(
                "https://ftp.suse.com/pub/projects/security/csaf-vex/2026/cve-2026-22222.json",
                &big,
            );
        let report = discover(&http, &state, &BTreeSet::new());
        assert!(report.complete, "{report:?}");
        assert_eq!(report.unjudgeable, 1, "{report:?}");
        assert!(report.error.is_none(), "{report:?}");
    }

    #[test]
    fn discover_truncated_index_keeps_watermark() {
        // An index that ends before any entry older than the
        // watermark shrank or was truncated mid-regeneration:
        // the entries between the watermark and the newest
        // entry were never judged, so the scan is incomplete
        // and the watermark does not advance past them. The
        // judged newest entry stays cached, and a restored
        // index completes from that progress.
        let dir = crate::test_support::test_tempdir().unwrap();
        let state = dir.path().join("csaf.json");
        std::fs::write(
            &state,
            r#"{"version":1,"watermark":"2026-12-25T00:00:00Z","cache":{}}"#,
        )
        .unwrap();
        let http = FakeHttpClient::new()
            .with(
                CSAF_CHANGES_URL,
                "\"2026/cve-2026-22222.json\",\"2026-12-27T00:00:00Z\"\n",
            )
            .with(
                "https://ftp.suse.com/pub/projects/security/csaf-vex/2026/cve-2026-22222.json",
                &discovery_document("CVE-2026-22222", "foo", "known_affected"),
            );
        let report = discover(&http, &state, &BTreeSet::new());
        assert!(!report.complete, "{report:?}");
        assert!(
            report
                .error
                .as_deref()
                .is_some_and(|error| error.contains("truncated")),
            "{report:?}"
        );
        assert_eq!(
            report.watermark_after.as_deref(),
            Some("2026-12-25T00:00:00Z")
        );
        assert_eq!(report.fetched, 1, "{report:?}");
        let saved = std::fs::read_to_string(&state).unwrap();
        assert!(saved.contains("2026-12-25T00:00:00Z"), "{saved}");
        assert!(saved.contains("cve-2026-22222"), "{saved}");
        // The restored index carries the missing middle and
        // an older-than-watermark tail: the scan completes,
        // judging the newest entry from cache.
        let http = FakeHttpClient::new()
            .with(
                CSAF_CHANGES_URL,
                "\"2026/cve-2026-22222.json\",\"2026-12-27T00:00:00Z\"\n\"2026/cve-2026-11111.json\",\"2026-12-26T00:00:00Z\"\n\"2026/cve-2026-00001.json\",\"2026-12-20T00:00:00Z\"\n",
            )
            .with(
                "https://ftp.suse.com/pub/projects/security/csaf-vex/2026/cve-2026-11111.json",
                &discovery_document("CVE-2026-11111", "bar", "fixed"),
            );
        let report = discover(&http, &state, &BTreeSet::new());
        assert!(report.complete, "{report:?}");
        assert_eq!(report.cache_hits, 1, "{report:?}");
        assert_eq!(report.fetched, 1, "{report:?}");
        assert_eq!(
            report.watermark_after.as_deref(),
            Some("2026-12-27T00:00:00Z")
        );
    }

    #[test]
    fn discover_cached_backlog_over_scanned_cap_catches_up() {
        // A backlog larger than the scanned-entry cap, all
        // but a few entries already judged and cached: cache
        // hits do not count toward the scanned cap, so the
        // sweep walks past them (the index byte cap bounds
        // the prefix), fetches the uncached remainder, and
        // completes instead of rescanning the same newest
        // window every sweep.
        let dir = crate::test_support::test_tempdir().unwrap();
        let state = dir.path().join("csaf.json");
        let cached = MAX_DISCOVERY_UNCACHED_SCANNED_PER_SWEEP + 808;
        let mut index = String::new();
        let mut cache = String::new();
        for n in 0..cached {
            index.push_str(&format!(
                "\"2026/cve-2026-{}.json\",\"2026-12-27T00:00:00Z\"\n",
                40000 + n
            ));
            if n > 0 {
                cache.push(',');
            }
            cache.push_str(&format!(
                "\"2026/cve-2026-{}.json\":{{\"changed\":\"2026-12-27T00:00:00Z\",\"hits\":[],\"unjudgeable\":false}}",
                40000 + n
            ));
        }
        let mut http = FakeHttpClient::new();
        for n in 0..5 {
            index.push_str(&format!(
                "\"2026/cve-2026-{}.json\",\"2026-12-26T12:00:00Z\"\n",
                50000 + n
            ));
            http = http.with(
                &format!(
                    "https://ftp.suse.com/pub/projects/security/csaf-vex/2026/cve-2026-{}.json",
                    50000 + n
                ),
                &discovery_document(
                    &format!("CVE-2026-{}", 50000 + n),
                    "foo",
                    "known_not_affected",
                ),
            );
        }
        index.push_str("\"2026/cve-2026-00001.json\",\"2026-12-20T00:00:00Z\"\n");
        std::fs::write(
            &state,
            format!(
                "{{\"version\":1,\"watermark\":\"2026-12-26T00:00:00Z\",\"cache\":{{{cache}}}}}"
            ),
        )
        .unwrap();
        let http = http.with(CSAF_CHANGES_URL, &index);
        let report = discover(&http, &state, &BTreeSet::new());
        assert!(report.complete, "{report:?}");
        assert!(!report.budget_exhausted, "{report:?}");
        assert_eq!(report.cache_hits, cached, "{report:?}");
        assert_eq!(report.fetched, 5, "{report:?}");
        assert_eq!(report.scanned, 5, "{report:?}");
        assert_eq!(
            report.watermark_after.as_deref(),
            Some("2026-12-27T00:00:00Z")
        );
    }

    #[test]
    fn discover_rolled_back_index_keeps_watermark() {
        // An index whose newest entry is older than the
        // watermark is unjudgeable: the watermark never
        // regresses and history is not rescanned as new.
        let dir = crate::test_support::test_tempdir().unwrap();
        let state = dir.path().join("csaf.json");
        std::fs::write(
            &state,
            r#"{"version":1,"watermark":"2026-12-27T00:00:00Z","cache":{}}"#,
        )
        .unwrap();
        let http = FakeHttpClient::new().with(
            CSAF_CHANGES_URL,
            "\"2026/cve-2026-22222.json\",\"2026-12-20T00:43:33Z\"\n",
        );
        let report = discover(&http, &state, &BTreeSet::new());
        assert!(!report.complete, "{report:?}");
        assert!(report.error.is_some(), "{report:?}");
        assert_eq!(
            report.watermark_after.as_deref(),
            Some("2026-12-27T00:00:00Z")
        );
        assert_eq!(report.fetched, 0, "{report:?}");
    }
}
