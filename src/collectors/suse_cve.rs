//! SUSE CSAF/VEX corroboration for operator-listed public Leap CVEs.
//! One CSAF 2.0 VEX document per CVE under
//! `https://ftp.suse.com/pub/projects/security/csaf-vex/`; the tree
//! is CVE-keyed with no package index, so this never discovers CVEs
//! for a package, only corroborates a CVE listed in `leap_cves:`.
//! Embargoed listings never reach here: the watcher holds the
//! package before any public probe.
//!
//! Corroboration is exact and fail-closed: a `csaf_vex` 2.0 document
//! naming the listed CVE, relating the package as a component of the
//! exact Leap product, with that product/package id in exactly one
//! known status. Anything else is [`CsafVerdict::Uncorroborated`].
//! It is evidence beside the changelog rule, which decides queueing.
//! Discovery ([`discover`]) reads the `changes.csv` index from a
//! persisted watermark under a per-sweep budget with a judged cache;
//! only exact Leap 16.0/16.1 `known_affected` hits are discovered,
//! admitted only for explicit sweep packages. An incomplete scan is
//! reported and the watermark does not advance past unjudged
//! entries; a corrupt state file fails closed, never silently reset.
//! Backlog beyond the cache compacts into persisted intervals; only
//! an unclaimable segment fails loud with the watermark kept.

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

/// The Leap releases CSAF discovery judges: admission is
/// scoped to the maintained set on every bound, and only
/// the git-maintained releases (16.0/16.1) have a proven
/// maintained set. Leap 15.6 is end-of-life and refused as a
/// target, so discovery does not judge or admit it.
const CSAF_DISCOVERY_LEAP_VERSIONS: &[&str] = &["16.0", "16.1"];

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
/// Any Leap release version judges the same exact
/// `openSUSE Leap <version>` product/package shape: a
/// document that does not name that product is
/// uncorroborated, never a verdict for another release.
/// Fail-closed: every unread, malformed, or mismatched
/// outcome is [`CsafVerdict::Uncorroborated`]. A version
/// that is not a Leap release shape fetches nothing.
pub fn corroborate(
    http: &dyn HttpClient,
    leap_version: &str,
    package: &str,
    cve: &CveId,
) -> CsafVerdict {
    if !crate::target::is_leap_version(leap_version) {
        return CsafVerdict::Uncorroborated(format!(
            "Leap {leap_version} is not a release version; no document fetched"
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
    #[serde(default)]
    tracking: Option<DocumentTracking>,
}

#[derive(Debug, Deserialize)]
struct DocumentTracking {
    #[serde(default)]
    id: Option<String>,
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
/// and judges the rest from the cache on later sweeps. Cache
/// hits, compacted-segment entries, and embargoed entries
/// (judged redacted with no fetch) are already-judged
/// progress and charge neither budget, so a judged backlog
/// larger than either bound still catches up. The index
/// byte cap bounds the prefix walk itself: the live index
/// is ~4 MiB for the whole tree, so the cap covers any
/// backlog the tree can carry today with headroom, while a
/// hostile or runaway index still cannot make one sweep
/// walk unboundedly. A backlog prefix past the cap reports
/// incomplete with the watermark kept, never a silent skip.
const MAX_DISCOVERY_DOCS_PER_SWEEP: usize = 64;
/// Unjudgeable retries per sweep, count-bounded beside
/// the byte bound so small unchanged documents cannot
/// exhaust the fetched-document budget every sweep.
const MAX_DISCOVERY_RETRIES_PER_SWEEP: usize = 8;
const MAX_DISCOVERY_BYTES_PER_SWEEP: usize = 16 * 1024 * 1024;
const MAX_DISCOVERY_INDEX_BYTES: usize = 32 * 1024 * 1024;

/// Bounds on the persisted discovery state: cache entries
/// kept while a scan catches up to its watermark, compacted
/// judged intervals, hits one document may carry, and the
/// state file size read back. A state past any bound is
/// corrupt/unjudgeable, never silently truncated or reset.
/// The cache bound does not wedge catch-up: a contiguous
/// judged segment compacts into an interval and its cache
/// entries are evicted (see [`compact_judged_run`]). A
/// backlog fragmented by gaps into more than
/// `MAX_DISCOVERY_COMPACTED_INTERVALS` disjoint intervals
/// refuses a new interval and fails loud cache-full with
/// the watermark kept, never a silent skip.
const MAX_DISCOVERY_CACHE_ENTRIES: usize = 16384;
const MAX_DISCOVERY_COMPACTED_INTERVALS: usize = 1024;
const MAX_DISCOVERY_HITS_PER_DOC: usize = 512;
const MAX_DISCOVERY_STATE_BYTES: u64 = 8 * 1024 * 1024;
const DISCOVERY_STATE_VERSION: u32 = 3;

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
/// judged by fetch; cache hits (including compacted-segment
/// entries, whose hits were reported in the sweep that
/// judged them) and embargoed entries are counted in their
/// own fields.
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
    /// Judged segments compacted out of the cache, sorted by
    /// `after`, disjoint and non-touching. Absent in a v1
    /// state, which loads and migrates on the next save.
    #[serde(default)]
    compacted: Vec<CompactedInterval>,
}

impl Default for DiscoveryState {
    fn default() -> Self {
        DiscoveryState {
            version: DISCOVERY_STATE_VERSION,
            watermark: None,
            cache: BTreeMap::new(),
            compacted: Vec::new(),
        }
    }
}

/// One compacted judged segment: every index entry with
/// `after < changed <= through` was judged and its hits
/// reported in the sweep that judged it, so later sweeps
/// skip the segment without fetching or re-reporting it.
/// The claim is timestamp-bounded exactly like the
/// watermark: a document that changes again carries a
/// newer timestamp above `through` and is judged as new,
/// and an entry appearing backdated inside the interval
/// is the same index trust the watermark already makes.
/// No path or CVE id is stored, so an embargoed entry
/// inside the segment is never cached or named by it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct CompactedInterval {
    after: String,
    through: String,
}

impl CompactedInterval {
    fn contains(&self, changed: &str) -> bool {
        self.after.as_str() < changed && changed <= self.through.as_str()
    }
}

/// One contiguous run of entries judged in a single scan,
/// down to its oldest entry (`oldest`). A fetch
/// failure or a deferred entry ends the run: compaction
/// must never claim the gap it left. The run below a gap
/// carries the gap bound above it (`gap_above`): when the
/// gap shares the timestamp of the first judged entries
/// below it, compaction claims only below that timestamp
/// (`claim_through`, the highest judged timestamp strictly
/// below the gap) and the same-timestamp judged entries
/// stay cached, so the interval never contains the
/// unjudged gap entry.
#[derive(Debug, Clone)]
struct JudgedRun {
    oldest: String,
    gap_above: Option<String>,
    claim_through: Option<String>,
}

/// Merge `interval` into the sorted disjoint interval set,
/// unioning overlapping or touching intervals. Returns
/// false, changing nothing, when a new disjoint interval
/// would pass the interval bound: the caller must not
/// evict cache entries whose claim cannot be persisted.
fn merge_compacted_interval(
    intervals: &mut Vec<CompactedInterval>,
    interval: CompactedInterval,
) -> bool {
    let merges = intervals.iter().any(|existing| {
        existing.after.as_str() <= interval.through.as_str()
            && interval.after.as_str() <= existing.through.as_str()
    });
    if !merges && intervals.len() >= MAX_DISCOVERY_COMPACTED_INTERVALS {
        return false;
    }
    let mut merged = interval;
    intervals.retain(|existing| {
        if existing.after.as_str() <= merged.through.as_str()
            && merged.after.as_str() <= existing.through.as_str()
        {
            if existing.after < merged.after {
                merged.after = existing.after.clone();
            }
            if existing.through > merged.through {
                merged.through = existing.through.clone();
            }
            false
        } else {
            true
        }
    });
    let at = intervals.partition_point(|existing| existing.after < merged.after);
    intervals.insert(at, merged);
    true
}

/// Compact the judged segment `(after, run.claim_through]`
/// into a persisted interval and evict its cache entries,
/// returning how many were evicted. The scan walked every
/// index entry in that timestamp range contiguously and
/// judged each one (fetch, cache, compacted skip, or
/// embargoed redaction), so the interval claim is exact;
/// entries at `after` itself stay cached, because
/// same-timestamp entries below the scan point are not
/// judged yet, and entries at the gap timestamp above the
/// run stay cached, because `claim_through` is strictly
/// below it. Returns the evicted count, or `None` when
/// the segment has no claimable span or its interval
/// cannot be persisted (nothing is evicted then).
fn compact_judged_run(state: &mut DiscoveryState, run: &JudgedRun, after: &str) -> Option<usize> {
    let claim_through = run.claim_through.as_ref()?;
    if claim_through.as_str() <= after {
        return None;
    }
    // A segment carrying an unjudgeable entry never
    // compacts: the interval would claim it judged and
    // evict the only record that it was not.
    if state.cache.values().any(|entry| {
        entry.unjudgeable
            && after < entry.changed.as_str()
            && entry.changed.as_str() <= claim_through.as_str()
    }) {
        return None;
    }
    let interval = CompactedInterval {
        after: after.to_string(),
        through: claim_through.clone(),
    };
    if !merge_compacted_interval(&mut state.compacted, interval.clone()) {
        return None;
    }
    let before = state.cache.len();
    state
        .cache
        .retain(|_path, entry| !interval.contains(&entry.changed));
    Some(before - state.cache.len())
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
    if !(bytes.len() == 20
        && bytes[4] == b'-'
        && bytes[7] == b'-'
        && bytes[10] == b'T'
        && bytes[13] == b':'
        && bytes[16] == b':'
        && bytes[19] == b'Z'
        && bytes.iter().enumerate().all(|(index, byte)| {
            matches!(index, 4 | 7 | 10 | 13 | 16 | 19) || byte.is_ascii_digit()
        }))
    {
        return false;
    }
    // Calendar ranges, not just shape: an impossible date
    // (`9999-99-99T99:99:99Z`) sorts first, becomes the
    // watermark, and wedges discovery until manual state
    // surgery.
    let field = |range: std::ops::Range<usize>| value[range].parse::<u32>().unwrap_or(u32::MAX);
    let (year, month, day) = (field(0..4), field(5..7), field(8..10));
    let (hour, minute, second) = (field(11..13), field(14..16), field(17..19));
    if !(1..=12).contains(&month) || hour > 23 || minute > 59 || second > 59 {
        return false;
    }
    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let days_in_month = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        _ if leap => 29,
        _ => 28,
    };
    (1..=days_in_month).contains(&day)
}

/// A timestamp implausibly far in the future is
/// unjudgeable, never a watermark: a valid-calendar
/// `9999-01-01` entry would otherwise sort first and
/// wedge discovery the same way. One day of clock skew
/// is tolerated.
fn timestamp_not_future(value: &str) -> bool {
    let Some(epoch) = crate::version::parse_rfc3339_to_epoch(value) else {
        return false;
    };
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_secs() as i64)
        .unwrap_or(0);
    epoch <= now + 86_400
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
    if !timestamp_judgeable(changed) {
        return None;
    }
    let cve = parse_changes_path(path)?;
    Some((path.to_string(), changed.to_string(), cve))
}

/// A timestamp the state may carry: a real calendar
/// instant, not implausibly future. The one predicate
/// the index lines and the persisted state both read.
fn timestamp_judgeable(value: &str) -> bool {
    valid_timestamp(value) && timestamp_not_future(value)
}

fn valid_package_name(package: &str) -> bool {
    !package.is_empty()
        && package.len() <= 128
        && package
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'+'))
}

/// The shape the loader accepts, checked identically on
/// save: saving must never persist a state the loader
/// would refuse, which would wedge discovery on a state
/// this code wrote itself.
fn discovery_state_shape_valid(state: &DiscoveryState) -> bool {
    let intervals_valid = state.compacted.len() <= MAX_DISCOVERY_COMPACTED_INTERVALS
        && state.compacted.iter().all(|interval| {
            timestamp_judgeable(&interval.after)
                && timestamp_judgeable(&interval.through)
                && interval.after < interval.through
                && state
                    .watermark
                    .as_deref()
                    .is_none_or(|watermark| watermark <= interval.after.as_str())
        })
        && state
            .compacted
            .windows(2)
            .all(|pair| pair[0].through < pair[1].after)
        && state.cache.values().all(|entry| {
            !state
                .compacted
                .iter()
                .any(|interval| interval.contains(&entry.changed))
        });
    ((state.version == 1 && state.compacted.is_empty())
        || state.version == 2
        || state.version == DISCOVERY_STATE_VERSION)
        && intervals_valid
        && state.watermark.as_deref().is_none_or(timestamp_judgeable)
        && state.cache.len() <= MAX_DISCOVERY_CACHE_ENTRIES
        && state.cache.iter().all(|(path, entry)| {
            parse_changes_path(path).is_some()
                && timestamp_judgeable(&entry.changed)
                && entry.hits.len() <= MAX_DISCOVERY_HITS_PER_DOC
                && entry.hits.iter().all(|hit| {
                    valid_package_name(&hit.package)
                        && CSAF_DISCOVERY_LEAP_VERSIONS.contains(&hit.leap_version.as_str())
                })
        })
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
    let mut state = state;
    // Pre-fix state repairs its timestamps before the
    // stricter current-state shape rules judge it: a
    // calendar-invalid or future watermark, interval, or
    // cache timestamp persisted before those rules is
    // dropped or rewound by the migration below, never
    // rejected permanently. A dropped interval or cache
    // entry claimed a span nobody can bound, so the
    // watermark resets to a full rescan; a dropped
    // watermark rewinds to the oldest surviving claim.
    let pre_fix = state.version < DISCOVERY_STATE_VERSION;
    let mut full_rescan = false;
    let mut watermark_repaired = false;
    if pre_fix {
        let intervals = state.compacted.len();
        state.compacted.retain(|interval| {
            timestamp_judgeable(&interval.after) && timestamp_judgeable(&interval.through)
        });
        full_rescan |= state.compacted.len() != intervals;
        let entries = state.cache.len();
        state
            .cache
            .retain(|_, entry| timestamp_judgeable(&entry.changed));
        full_rescan |= state.cache.len() != entries;
        if state
            .watermark
            .as_deref()
            .is_some_and(|watermark| !timestamp_judgeable(watermark))
        {
            state.watermark = None;
            watermark_repaired = true;
        }
    }
    if !discovery_state_shape_valid(&state) {
        return Err(format!(
            "CSAF discovery state {} has an unjudgeable shape; discovery refused, state not reset",
            path.display()
        ));
    }
    if pre_fix {
        // Pre-fix state may claim history nobody judged:
        // compacted intervals could evict unjudgeable
        // entries, and a complete scan could advance the
        // watermark past one and prune its cache entry.
        // Drop the intervals and rewind the watermark to
        // the oldest claimed segment or surviving cache
        // entry — never raise it, and a bootstrap (None)
        // watermark stays None — so the claimed history
        // rescans once under the refusal. With no interval
        // and no surviving cache entry the only honest
        // rewind is a full rescan.
        let interval_oldest = state
            .compacted
            .iter()
            .map(|interval| interval.after.clone())
            .min();
        let cache_oldest = state
            .cache
            .values()
            .map(|entry| entry.changed.clone())
            .min();
        let oldest_claimed = state
            .compacted
            .iter()
            .map(|interval| interval.after.clone())
            .chain(state.cache.values().map(|entry| entry.changed.clone()))
            .min();
        state.compacted.clear();
        state.watermark = if full_rescan {
            None
        } else {
            match (state.watermark.take(), oldest_claimed) {
                // Only the newest record retained (oldest
                // at or above the watermark) proves nothing
                // about coverage below it: a completed
                // legacy scan pruned the older segment,
                // unjudgeable records included. Clear for
                // a full rescan instead of keeping a
                // watermark the older record can never
                // re-enter under.
                (Some(watermark), Some(_))
                    if cache_oldest
                        .as_deref()
                        .is_some_and(|oldest| oldest >= watermark.as_str())
                        && interval_oldest
                            .as_deref()
                            .is_none_or(|after| after >= watermark.as_str()) =>
                {
                    None
                }
                (Some(watermark), Some(oldest)) => Some(watermark.min(oldest)),
                (Some(_), None) => None,
                // A repaired watermark rewinds to the
                // oldest surviving claim; a bootstrap
                // watermark stays None.
                (None, Some(oldest)) if watermark_repaired => Some(oldest),
                (None, _) => None,
            }
        };
    }
    state.version = DISCOVERY_STATE_VERSION;
    let valid = discovery_state_shape_valid(&state);
    if !valid {
        return Err(format!(
            "CSAF discovery state {} has an unjudgeable shape; discovery refused, state not reset",
            path.display()
        ));
    }
    Ok(state)
}

fn save_discovery_state(path: &Path, state: &DiscoveryState) -> Result<(), String> {
    let mut state = state.clone();
    state.version = DISCOVERY_STATE_VERSION;
    // Never persist a state the loader would refuse, for
    // shape or size: that would wedge discovery on a state
    // this code wrote itself.
    if !discovery_state_shape_valid(&state) {
        return Err(
            "CSAF discovery state has an unjudgeable shape; progress not persisted".to_string(),
        );
    }
    let body = serde_json::to_string(&state)
        .map_err(|error| format!("cannot encode CSAF discovery state: {error}"))?;
    if body.len() as u64 > MAX_DISCOVERY_STATE_BYTES {
        return Err(format!(
            "CSAF discovery state encodes to {} bytes, over the {MAX_DISCOVERY_STATE_BYTES} byte bound; progress not persisted",
            body.len()
        ));
    }
    crate::atomic::atomic_write_private(path, &body)
}

/// Judge one fetched document for discovery: the exact Leap
/// 16.0/16.1 `known_affected` hits, or `Err(())` when the
/// document is unjudgeable (malformed, wrong category, no
/// entry for the path CVE, conflicting entries/statuses, an
/// unknown status on a Leap product/package, or more hits
/// than the bound). A hit needs the product-tree
/// relationship and `known_affected` as its only status,
/// exactly as corroboration judges one package. A document
/// with no vulnerability entries at all — the live shape
/// for a public CVE with no SUSE product status yet, which
/// also carries no product tree — judges clean with no
/// hits only when its tracking id names the path CVE and
/// the product tree carries no Leap discovery candidate
/// left unjudged by the absent entry; a missing or
/// mismatched tracking id, a Leap candidate beside no
/// vulnerability entry, and vulnerability entries naming
/// only a different CVE, stay unjudgeable.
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
        let Some(version) = CSAF_DISCOVERY_LEAP_VERSIONS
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
    if document.vulnerabilities.is_empty() {
        let tracking_matches = document
            .document
            .tracking
            .as_ref()
            .and_then(|tracking| tracking.id.as_deref())
            .is_some_and(|id| id.eq_ignore_ascii_case(cve.as_str()));
        return if tracking_matches && candidates.is_empty() {
            Ok(Vec::new())
        } else {
            Err(())
        };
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
                // `recommended` is the live fixed shape: the
                // candidate is a NEVRA id naming the fixed
                // build. Judged no-hit, like `fixed`; a
                // conflicting known_affected + recommended
                // on one exact id still falls through to
                // unjudgeable below.
                []
                | ["fixed"]
                | ["known_not_affected"]
                | ["under_investigation"]
                | ["recommended"] => {}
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
                for version in CSAF_DISCOVERY_LEAP_VERSIONS {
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

fn extend_run(
    current: &mut Option<JudgedRun>,
    pending_gap_above: &mut Option<String>,
    changed: &str,
) {
    match current {
        None => {
            let gap_above = pending_gap_above.take();
            let claim_through = gap_above
                .as_deref()
                .is_none_or(|gap| changed < gap)
                .then(|| changed.to_string());
            *current = Some(JudgedRun {
                oldest: changed.to_string(),
                gap_above,
                claim_through,
            });
        }
        Some(run) => {
            run.oldest = changed.to_string();
            if run.claim_through.is_none()
                && run.gap_above.as_deref().is_none_or(|gap| changed < gap)
            {
                run.claim_through = Some(changed.to_string());
            }
        }
    }
}

fn close_run(runs: &mut Vec<JudgedRun>, current: &mut Option<JudgedRun>) {
    if let Some(run) = current.take() {
        runs.push(run);
    }
}

/// Close the judged run above an unjudged gap entry (a
/// deferred or fetch-failed document) and carry the gap
/// timestamp as the bound above the next run, so its
/// compaction never claims the gap — including when the
/// gap shares the timestamp of the judged entries below
/// it. Consecutive gaps overwrite the bound: the latest
/// gap is the one adjacent above the next run.
fn close_run_for_gap(
    runs: &mut Vec<JudgedRun>,
    current: &mut Option<JudgedRun>,
    pending_gap_above: &mut Option<String>,
    gap_changed: &str,
) {
    close_run(runs, current);
    *pending_gap_above = Some(gap_changed.to_string());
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
/// scan incomplete — unless that entry is above a
/// compacted interval's start, where advancing would
/// persist a shape the loader rejects, so the bootstrap
/// watermark stays unset and progress is kept in the
/// cache and intervals. A backlog larger than the cache
/// bound compacts each contiguous judged segment into a
/// persisted interval and evicts its cache entries, so
/// catch-up progresses in-band without manual state
/// deletion and without skipping unjudged entries: a fetch
/// failure or a deferred entry is a gap no interval
/// claims, including when the gap shares the timestamp of
/// the judged entries below it (compaction claims only
/// below the gap timestamp and same-timestamp judged
/// entries stay cached), and a scan stopped on an
/// unjudgeable index line, out-of-order entry, or index
/// read error does not compact at scan end over the entry
/// it stopped at. A document
/// naming an embargoed CVE is never fetched, cached, or
/// named: it is counted redacted and the scan continues
/// past it. Fetch failures are not cached (a transient
/// failure must not permanently skip a document) and keep
/// the scan incomplete.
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
    let mut retry_bytes = 0usize;
    let mut retry_count = 0usize;
    let mut newest: Option<String> = None;
    let mut previous: Option<String> = None;
    let mut oldest_judged: Option<String> = None;
    let mut fetch_failures = 0usize;
    let mut reached_watermark = false;
    let mut index_truncated = false;
    let mut state_dirty = false;
    // Contiguous judged runs this scan, for compaction; a
    // fetch failure or deferred entry closes the run and
    // bounds the next run from above so no interval claims
    // the gap, at its timestamp or any other.
    let mut runs: Vec<JudgedRun> = Vec::new();
    let mut current_run: Option<JudgedRun> = None;
    let mut pending_gap_above: Option<String> = None;
    // The scan stopped on an unjudgeable index line, an
    // out-of-order entry, or an index read error: the entry
    // it stopped at (or the corrected entry) may lie inside
    // the judged segment above it, so that segment does not
    // compact at scan end.
    let mut index_unjudgeable = false;
    let mut deferred = 0usize;
    let mut evicted = 0usize;
    let mut index_cap_exhausted = false;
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
                    index_cap_exhausted = true;
                    break;
                }
            }
            Err(error) => {
                report.error = Some(format!("CSAF changes index read failed: {error}"));
                index_unjudgeable = true;
                break;
            }
        }
        let Some((path, changed, cve)) = parse_changes_line(line.trim_end_matches('\n')) else {
            report.error = Some(
                "CSAF changes index carries an unjudgeable line; scan stopped, watermark not advanced"
                    .to_string(),
            );
            index_unjudgeable = true;
            break;
        };
        if let Some(previous) = &previous
            && changed > *previous
        {
            report.error = Some(
                "CSAF changes index is not most-recent-first; scan stopped, watermark not advanced"
                    .to_string(),
            );
            index_unjudgeable = true;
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
            // Judged redacted with no fetch, charged to
            // neither budget. Checked before the compacted
            // skip so an embargoed entry inside a compacted
            // segment is still counted redacted, never
            // silently absorbed by the interval.
            report.redacted += 1;
            extend_run(&mut current_run, &mut pending_gap_above, &changed);
            oldest_judged = Some(changed);
            continue;
        }
        if state
            .compacted
            .iter()
            .any(|interval| interval.contains(&changed))
        {
            // Already judged and reported in an earlier
            // sweep, then compacted out of the cache: skip
            // without fetching or re-reporting its hits.
            report.cache_hits += 1;
            extend_run(&mut current_run, &mut pending_gap_above, &changed);
            oldest_judged = Some(changed);
            continue;
        }
        // An unjudgeable entry is never trusted from
        // cache: it refetches every sweep, so a parser
        // fix judges it without state surgery, and the
        // wedge stays visible until it does.
        let cached = state
            .cache
            .get(&path)
            .filter(|entry| entry.changed == changed && !entry.unjudgeable)
            .cloned();
        let entry = match cached {
            Some(entry) => {
                // Already-judged progress: charged to
                // neither budget, or a cached backlog would
                // rescan the same newest window every sweep
                // and never reach the uncached remainder.
                // The index byte cap still bounds this
                // prefix walk.
                report.cache_hits += 1;
                entry
            }
            None => {
                // Unjudgeable retries are bounded separately:
                // unchanged oversized documents charge the
                // full cap on every refetch, so a few near
                // the top would consume the whole sweep
                // budget and later records would never be
                // fetched. One maximum-size retry per sweep;
                // further unjudgeable entries stay as gaps
                // (run split, watermark held) and the scan
                // continues past them.
                let is_retry = state
                    .cache
                    .get(&path)
                    .is_some_and(|entry| entry.changed == changed && entry.unjudgeable);
                if is_retry
                    && (retry_bytes >= MAX_CSAF_BYTES
                        || retry_count >= MAX_DISCOVERY_RETRIES_PER_SWEEP)
                {
                    report.unjudgeable += 1;
                    report.budget_exhausted = true;
                    close_run_for_gap(
                        &mut runs,
                        &mut current_run,
                        &mut pending_gap_above,
                        &changed,
                    );
                    continue;
                }
                // Strict byte bound: a fetch starts only
                // when a whole maximum-size document still
                // fits the budget, so fetched bytes never
                // cross it. The deferred document fetches
                // first on a later sweep.
                if report.fetched >= MAX_DISCOVERY_DOCS_PER_SWEEP
                    || fetched_bytes + MAX_CSAF_BYTES > MAX_DISCOVERY_BYTES_PER_SWEEP
                {
                    report.budget_exhausted = true;
                    break;
                }
                if state.cache.len() >= MAX_DISCOVERY_CACHE_ENTRIES
                    && !state.cache.contains_key(&path)
                {
                    // Cache full: compact the contiguous
                    // judged segment above this entry into a
                    // persisted interval and evict its cache
                    // entries, then fetch this entry into
                    // the freed cache. When nothing above it
                    // can compact (a newer entry on top of a
                    // full cache, or a same-timestamp
                    // segment), defer this entry and keep
                    // walking: the judged segment below it
                    // compacts at the next uncached entry or
                    // at scan end, freeing the cache for the
                    // next sweep. Either way catch-up
                    // progresses in-band; the deferred entry
                    // is a gap no interval claims and the
                    // watermark does not advance past it.
                    let freed = current_run
                        .as_ref()
                        .and_then(|run| compact_judged_run(&mut state, run, &changed));
                    if freed.is_some() {
                        state_dirty = true;
                    }
                    match freed {
                        Some(count) if count > 0 => {
                            evicted += count;
                        }
                        _ if state.cache.len() < MAX_DISCOVERY_CACHE_ENTRIES => {}
                        _ => {
                            deferred += 1;
                            report.budget_exhausted = true;
                            close_run_for_gap(
                                &mut runs,
                                &mut current_run,
                                &mut pending_gap_above,
                                &changed,
                            );
                            continue;
                        }
                    }
                }
                if is_retry {
                    retry_count += 1;
                }
                report.scanned += 1;
                let url = format!("{CSAF_VEX_BASE}/{path}");
                report.fetched += 1;
                match http.get_bounded(&url, MAX_CSAF_BYTES) {
                    Ok(body) => {
                        fetched_bytes += body.len();
                        if is_retry {
                            retry_bytes += body.len();
                        }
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
                        if is_retry {
                            retry_bytes += MAX_CSAF_BYTES;
                        }
                        CacheEntry {
                            changed: changed.clone(),
                            hits: Vec::new(),
                            unjudgeable: true,
                        }
                    }
                    Err(_error) => {
                        // Transient-shaped: not cached, the
                        // scan stays incomplete and the
                        // watermark does not advance. The
                        // failure is a gap: close the judged
                        // run and bound the next run above so
                        // compaction never claims it.
                        fetch_failures += 1;
                        close_run_for_gap(
                            &mut runs,
                            &mut current_run,
                            &mut pending_gap_above,
                            &changed,
                        );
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
        let unjudgeable = entry.unjudgeable;
        if state.cache.get(&path) != Some(&entry) {
            state.cache.insert(path, entry);
            state_dirty = true;
        }
        if unjudgeable {
            // Split the judged run at the gap: judged
            // spans above and below stay independently
            // compactable instead of one persistent bad
            // record rejecting the whole span.
            close_run_for_gap(
                &mut runs,
                &mut current_run,
                &mut pending_gap_above,
                &changed,
            );
        } else {
            extend_run(&mut current_run, &mut pending_gap_above, &changed);
            oldest_judged = Some(changed);
        }
    }
    close_run(&mut runs, &mut current_run);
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
    if report.unjudgeable > 0 && report.error.is_none() {
        // An unjudgeable document was never judged: the
        // watermark must not advance past it, or its CVE
        // is silently skipped forever once the cache entry
        // prunes — even after a parser fix. Hits judged
        // beside it still stand.
        report.error = Some(format!(
            "{} CSAF document(s) unjudgeable; scan incomplete, watermark not advanced past them",
            report.unjudgeable
        ));
    }
    report.complete = reached_watermark
        && fetch_failures == 0
        && deferred == 0
        && report.unjudgeable == 0
        && report.error.is_none()
        && newest.is_some();
    if report.complete {
        report.watermark_after = newest.clone();
        // The watermark passes every compacted segment:
        // the intervals have done their work.
        if !state.compacted.is_empty() {
            state.compacted.clear();
            state_dirty = true;
        }
    } else {
        if watermark_before.is_none()
            && fetch_failures == 0
            && deferred == 0
            && report.error.is_none()
            && let Some(oldest) = &oldest_judged
            && state
                .compacted
                .iter()
                .all(|interval| oldest.as_str() <= interval.after.as_str())
        {
            // Bootstrap: coverage is claimed only for the
            // judged window; older history stays the
            // operator list's. The advance is refused while
            // the oldest judged entry is above a compacted
            // interval's start (inside or above the
            // interval): the loader requires the watermark
            // at or below every interval start, so advancing
            // there would persist a state it rejects. The
            // bootstrap watermark stays unset and the cache
            // and interval progress is kept for the next
            // sweep.
            report.watermark_after = Some(oldest.clone());
        }
        // End-of-sweep compaction: a cache that ends the
        // sweep near full (or a state that would encode
        // past the loader's bound) compacts its judged runs
        // now, so the next sweep's fetch budget fits without
        // a deferred walk. Runs compact largest-eviction
        // first; a run with no claimable span (one
        // timestamp, or only the gap timestamp above it)
        // evicts nothing and stays cached. A scan stopped
        // on an unjudgeable index does not compact here: the
        // entry it stopped at may lie inside the segment
        // above it. Fetch-failure and deferred gaps do
        // compact: their runs are gap-bounded on both sides.
        let mut state_bytes = serde_json::to_string(&state)
            .map(|body| body.len() as u64)
            .unwrap_or(u64::MAX);
        if !index_unjudgeable
            && (state.cache.len() + MAX_DISCOVERY_DOCS_PER_SWEEP > MAX_DISCOVERY_CACHE_ENTRIES
                || state_bytes > MAX_DISCOVERY_STATE_BYTES)
        {
            let mut candidates = runs.clone();
            candidates.sort_by_key(|run| {
                std::cmp::Reverse(
                    state
                        .cache
                        .values()
                        .filter(|entry| {
                            run.oldest.as_str() < entry.changed.as_str()
                                && run
                                    .claim_through
                                    .as_deref()
                                    .is_some_and(|claim| entry.changed.as_str() <= claim)
                        })
                        .count(),
                )
            });
            for run in &candidates {
                if state.cache.len() + MAX_DISCOVERY_DOCS_PER_SWEEP <= MAX_DISCOVERY_CACHE_ENTRIES
                    && state_bytes <= MAX_DISCOVERY_STATE_BYTES
                {
                    break;
                }
                if let Some(count) = compact_judged_run(&mut state, run, &run.oldest.clone()) {
                    evicted += count;
                    state_dirty = true;
                    state_bytes = serde_json::to_string(&state)
                        .map(|body| body.len() as u64)
                        .unwrap_or(u64::MAX);
                }
            }
        }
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
    if deferred > 0
        && evicted == 0
        && state.cache.len() >= MAX_DISCOVERY_CACHE_ENTRIES
        && report.error.is_none()
    {
        // No judged segment could compact (or prune) to
        // free the cache: a same-timestamp or fragmented
        // backlog over the cache bound. Fail loud with the
        // watermark kept, never a silent skip; this is the
        // stated bound of the interval claim.
        report.error = Some(format!(
            "CSAF discovery cache is full ({MAX_DISCOVERY_CACHE_ENTRIES} entries) and no judged segment could be compacted to free it; discovery blocked, watermark kept"
        ));
    }
    if index_cap_exhausted
        && report.fetched == 0
        && deferred == 0
        && !reached_watermark
        && report.error.is_none()
    {
        // The walk cap broke inside already-judged entries
        // and nothing was fetched: the backlog prefix is
        // past the walk bound and no sweep can reach the
        // unjudged remainder. Fail loud, watermark kept.
        report.error = Some(format!(
            "CSAF changes index prefix exceeds the {MAX_DISCOVERY_INDEX_BYTES} byte walk cap before the watermark; discovery blocked, watermark kept"
        ));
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
    fn corroborate_any_leap_release_judges_exact_product() {
        // A Leap release outside the releases the tree
        // currently names judges the same exact product
        // shape: the document naming that product
        // corroborates, and a document without it is
        // uncorroborated rather than refused up front.
        let body = document(r#"{"known_affected": ["openSUSE Leap 16.0:foo"]}"#)
            .replace("16.0", "16.2")
            .replace("16.1", "16.2");
        let http = FakeHttpClient::new().with(
            "https://ftp.suse.com/pub/projects/security/csaf-vex/2026/cve-2026-12345.json",
            &body,
        );
        assert_eq!(
            corroborate(&http, "16.2", "foo", &cve()),
            CsafVerdict::Corroborated(CsafStatus::KnownAffected)
        );
        assert_eq!(http.gets().len(), 1, "{:?}", http.gets());
        // A document without the 16.2 product is
        // uncorroborated, not refused up front.
        let http = FakeHttpClient::new().with(
            "https://ftp.suse.com/pub/projects/security/csaf-vex/2026/cve-2026-12345.json",
            &document(r#"{"known_affected": ["openSUSE Leap 16.0:foo"]}"#),
        );
        assert!(matches!(
            corroborate(&http, "16.2", "foo", &cve()),
            CsafVerdict::Uncorroborated(_)
        ));
        assert_eq!(http.gets().len(), 1, "{:?}", http.gets());
        // A version that is not a release shape fetches
        // nothing.
        let http = FakeHttpClient::new();
        let verdict = corroborate(&http, "16", "foo", &cve());
        assert!(
            matches!(&verdict, CsafVerdict::Uncorroborated(reason) if reason.contains("not a release version")),
            "{verdict}"
        );
        assert!(http.gets().is_empty(), "{:?}", http.gets());
    }

    #[test]
    fn corroborate_leap_156_exact_product_package() {
        // The CSAF tree names openSUSE Leap 15.6 in the same
        // shape as 16.x for known_affected /
        // known_not_affected: a bare
        // `openSUSE Leap 15.6:<package>` id related as a
        // component of the Leap 15.6 product. The
        // recommended entry beside it carries a NEVRA id
        // and judges nothing for the bare package.
        let body = r#"{
  "document": {"category": "csaf_vex", "csaf_version": "2.0"},
  "product_tree": {"relationships": [
    {"category": "default_component_of",
      "full_product_name": {"name": "foo as component of openSUSE Leap 15.6", "product_id": "openSUSE Leap 15.6:foo"},
      "product_reference": "foo",
      "relates_to_product_reference": "openSUSE Leap 15.6"},
    {"category": "default_component_of",
      "full_product_name": {"name": "bar-1.0-150600.1.1 as component of openSUSE Leap 15.6", "product_id": "openSUSE Leap 15.6:bar-1.0-150600.1.1"},
      "product_reference": "bar-1.0-150600.1.1",
      "relates_to_product_reference": "openSUSE Leap 15.6"}
  ]},
  "vulnerabilities": [{"cve": "CVE-2026-12345", "product_status": {
    "known_affected": ["openSUSE Leap 15.6:foo"],
    "recommended": ["openSUSE Leap 15.6:bar-1.0-150600.1.1"]}}]
}"#;
        let http = FakeHttpClient::new().with(
            "https://ftp.suse.com/pub/projects/security/csaf-vex/2026/cve-2026-12345.json",
            body,
        );
        assert_eq!(
            corroborate(&http, "15.6", "foo", &cve()),
            CsafVerdict::Corroborated(CsafStatus::KnownAffected)
        );
        assert_eq!(http.gets().len(), 1, "{:?}", http.gets());
        // The 15.6 status does not judge 16.0, and a package
        // named only by a recommended NEVRA id is
        // uncorroborated, never fixed by name-stripping.
        assert!(matches!(
            judge_document(body, "16.0", "foo", &cve()),
            CsafVerdict::Uncorroborated(_)
        ));
        assert!(matches!(
            judge_document(body, "15.6", "bar", &cve()),
            CsafVerdict::Uncorroborated(_)
        ));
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
            r#"{"version":3,"watermark":"2026-12-25T00:00:00Z","cache":{}}"#,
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
        // Conflicting known_affected + recommended on one
        // exact id stays unjudgeable.
        let body = discovery_document("CVE-2026-22222", "foo", "known_affected").replace(
            r#"{"known_affected": ["openSUSE Leap 16.0:foo"]}"#,
            r#"{"known_affected": ["openSUSE Leap 16.0:foo"], "recommended": ["openSUSE Leap 16.0:foo"]}"#,
        );
        assert!(judge_discovery_document(&body, &cve).is_err());
    }

    #[test]
    fn judge_discovery_document_recommended_nevra_is_no_hit() {
        // Live shape: a fixed package rides `recommended`
        // under a NEVRA product id related as a component
        // of the Leap product. That candidate is judged
        // no-hit, like `fixed`; it must not make the whole
        // document unjudgeable and lose the known_affected
        // hit beside it.
        let cve = CveId::parse("CVE-2026-22222").unwrap();
        let body = r#"{
  "document": {"category": "csaf_vex", "csaf_version": "2.0"},
  "product_tree": {"relationships": [
    {"category": "default_component_of",
      "full_product_name": {"name": "foo as component of openSUSE Leap 16.0", "product_id": "openSUSE Leap 16.0:foo"},
      "product_reference": "foo",
      "relates_to_product_reference": "openSUSE Leap 16.0"},
    {"category": "default_component_of",
      "full_product_name": {"name": "bar-2.0-160000.1.1 as component of openSUSE Leap 16.0", "product_id": "openSUSE Leap 16.0:bar-2.0-160000.1.1"},
      "product_reference": "bar-2.0-160000.1.1",
      "relates_to_product_reference": "openSUSE Leap 16.0"},
    {"category": "default_component_of",
      "full_product_name": {"name": "baz as component of openSUSE Leap 15.6", "product_id": "openSUSE Leap 15.6:baz"},
      "product_reference": "baz",
      "relates_to_product_reference": "openSUSE Leap 15.6"}
  ]},
  "vulnerabilities": [{"cve": "CVE-2026-22222", "product_status": {
    "known_affected": ["openSUSE Leap 16.0:foo", "openSUSE Leap 15.6:baz"],
    "recommended": ["openSUSE Leap 16.0:bar-2.0-160000.1.1"]}}]
}"#;
        // Only the Leap 16.0 hit is discovered: 15.6 has no
        // proven maintained set, so discovery does not
        // judge it, and the recommended NEVRA is no hit.
        assert_eq!(
            judge_discovery_document(body, &cve).unwrap(),
            vec![CachedHit {
                package: "foo".to_string(),
                leap_version: "16.0".to_string(),
            }]
        );
        // Recommended alone judges clean with no hits.
        let body = discovery_document("CVE-2026-22222", "bar-2.0-160000.1.1", "recommended");
        assert_eq!(judge_discovery_document(&body, &cve).unwrap(), Vec::new());
    }

    #[test]
    fn judge_discovery_document_no_vulnerabilities_is_no_hit() {
        // Live shape: a public CVE with no SUSE product
        // status yet carries no product_tree and no
        // vulnerabilities section; the document tracking
        // id names the path CVE. That is a clean no-hit,
        // not an unjudgeable document masking real shape
        // breaks in the unjudgeable count.
        let cve = CveId::parse("CVE-2026-22222").unwrap();
        let body = r#"{
  "document": {"category": "csaf_vex", "csaf_version": "2.0",
    "tracking": {"id": "CVE-2026-22222", "status": "interim"}}
}"#;
        assert_eq!(judge_discovery_document(body, &cve).unwrap(), Vec::new());
        // A tracking id naming a different CVE, or no
        // tracking id at all, proves nothing about this
        // path: unjudgeable, never a clean no-hit.
        let body = body.replace("CVE-2026-22222", "CVE-2026-99999");
        assert!(judge_discovery_document(&body, &cve).is_err(), "{body}");
        let body = r#"{
  "document": {"category": "csaf_vex", "csaf_version": "2.0"}
}"#;
        assert!(judge_discovery_document(body, &cve).is_err());
        // A Leap discovery candidate in the product tree
        // with no vulnerability entry judging it is not
        // the live no-status shape (which carries no
        // product tree): unjudgeable, never a clean
        // no-hit masking a shape break.
        let body = r#"{
  "document": {"category": "csaf_vex", "csaf_version": "2.0",
    "tracking": {"id": "CVE-2026-22222", "status": "interim"}},
  "product_tree": {"relationships": [
    {"category": "default_component_of",
      "full_product_name": {"name": "foo as component of openSUSE Leap 16.0", "product_id": "openSUSE Leap 16.0:foo"},
      "product_reference": "foo",
      "relates_to_product_reference": "openSUSE Leap 16.0"}]}
}"#;
        assert!(judge_discovery_document(body, &cve).is_err(), "{body}");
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
            r#"{"version":3,"watermark":"2026-12-26T00:00:00Z","cache":{}}"#,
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
        // unjudgeable and counted; the watermark does not
        // advance past a document nobody judged.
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
        assert!(!report.complete, "{report:?}");
        assert_eq!(report.unjudgeable, 1, "{report:?}");
        assert!(report.watermark_after.is_none(), "{report:?}");
        assert!(
            report
                .error
                .as_deref()
                .is_some_and(|error| error.contains("unjudgeable")),
            "{report:?}"
        );
    }

    #[test]
    fn discover_oversized_retries_do_not_starve_later_records() {
        // Four unchanged oversized documents near the top
        // must not consume the whole sweep budget on
        // retries: one bounded retry, the rest stay gaps,
        // and the judged record below them still fetches.
        let dir = crate::test_support::test_tempdir().unwrap();
        let state = dir.path().join("csaf.json");
        let mut cache = String::new();
        let mut index = String::new();
        let big = "x".repeat(MAX_CSAF_BYTES + 1);
        let mut http = FakeHttpClient::new();
        for n in 0..4 {
            let cve = 40000 + n;
            let changed = format!("2026-12-27T00:43:3{}Z", 9 - n);
            if n > 0 {
                cache.push(',');
            }
            cache.push_str(&format!(
                "\"2026/cve-2026-{cve}.json\":{{\"changed\":\"{changed}\",\"unjudgeable\":true,\"hits\":[]}}"
            ));
            index.push_str(&format!("\"2026/cve-2026-{cve}.json\",\"{changed}\"\n"));
            http = http.with(
                &format!(
                    "https://ftp.suse.com/pub/projects/security/csaf-vex/2026/cve-2026-{cve}.json"
                ),
                &big,
            );
        }
        index.push_str("\"2026/cve-2026-22222.json\",\"2026-12-27T00:43:33Z\"\n");
        let http = http.with(CSAF_CHANGES_URL, &index).with(
            "https://ftp.suse.com/pub/projects/security/csaf-vex/2026/cve-2026-22222.json",
            &discovery_document("CVE-2026-22222", "foo", "known_affected"),
        );
        std::fs::write(
            &state,
            format!("{{\"version\":3,\"watermark\":null,\"cache\":{{{cache}}},\"compacted\":[]}}"),
        )
        .unwrap();
        let report = discover(&http, &state, &BTreeSet::new());
        assert_eq!(report.unjudgeable, 4, "{report:?}");
        assert_eq!(report.fetched, 2, "{report:?}");
        assert_eq!(report.hits.len(), 1, "{report:?}");
        assert!(!report.complete, "{report:?}");
        assert!(report.watermark_after.is_none(), "{report:?}");
    }

    #[test]
    fn valid_timestamp_rejects_impossible_calendar_and_future() {
        assert!(valid_timestamp("2026-12-27T00:43:33Z"));
        assert!(!valid_timestamp("9999-99-99T99:99:99Z"));
        assert!(!valid_timestamp("2026-02-30T00:00:00Z"));
        assert!(!valid_timestamp("2026-13-01T00:00:00Z"));
        assert!(!valid_timestamp("2026-01-01T24:00:00Z"));
        assert!(
            parse_changes_line("\"2026/cve-2026-22222.json\",\"9999-01-01T00:00:00Z\"").is_none()
        );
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
            r#"{"version":3,"watermark":"2026-12-25T00:00:00Z","cache":{}}"#,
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
    fn discover_cached_backlog_over_fetch_budget_catches_up() {
        // A cached backlog far larger than the per-sweep
        // fetch budget, all but a few entries already judged
        // and cached: cache hits charge neither budget, so
        // the sweep walks past them (the index byte cap
        // bounds the prefix), fetches the uncached
        // remainder, and completes instead of rescanning the
        // same newest window every sweep.
        let dir = crate::test_support::test_tempdir().unwrap();
        let state = dir.path().join("csaf.json");
        let cached = 9000;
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
                "{{\"version\":3,\"watermark\":\"2026-12-26T00:00:00Z\",\"cache\":{{{cache}}},\"compacted\":[]}}"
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
            r#"{"version":3,"watermark":"2026-12-27T00:00:00Z","cache":{}}"#,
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
    /// Descending distinct timestamps: entry `n` changed `n`
    /// seconds before 2026-12-27T23:59:59Z (negative `n` is
    /// newer). Backlog fixtures span at most a day, so the
    /// date stays in December 2026.
    fn backlog_ts(n: i64) -> String {
        let total = 27 * 86400 + 86399 - n;
        let day = total / 86400;
        let rem = total % 86400;
        format!(
            "2026-12-{day:02}T{:02}:{:02}:{:02}Z",
            rem / 3600,
            (rem % 3600) / 60,
            rem % 60
        )
    }

    fn backlog_path(n: i64) -> String {
        format!("2026/cve-2026-{}.json", 40000 + n)
    }

    /// A backlog index over entries `range` (most-recent-first)
    /// plus an older-than-watermark tail, a seeded v1 state
    /// caching `cached` of them, and canned documents for
    /// `docs`. The watermark is 2026-12-20, below every
    /// backlog entry and above the tail.
    fn backlog_fixture(
        range: std::ops::RangeInclusive<i64>,
        cached: &[i64],
        docs: &[i64],
    ) -> (String, FakeHttpClient) {
        let mut index = String::new();
        for n in range {
            index.push_str(&format!("\"{}\",\"{}\"\n", backlog_path(n), backlog_ts(n)));
        }
        index.push_str("\"2026/cve-2026-00001.json\",\"2026-12-19T00:00:00Z\"\n");
        let mut cache = String::new();
        for (i, n) in cached.iter().enumerate() {
            if i > 0 {
                cache.push(',');
            }
            let hits = if *n == 0 {
                r#"[{"package":"foo","leap_version":"16.0"}]"#
            } else {
                "[]"
            };
            cache.push_str(&format!(
                "\"{}\":{{\"changed\":\"{}\",\"hits\":{hits},\"unjudgeable\":false}}",
                backlog_path(*n),
                backlog_ts(*n)
            ));
        }
        let state = format!(
            "{{\"version\":3,\"watermark\":\"2026-12-20T00:00:00Z\",\"cache\":{{{cache}}},\"compacted\":[]}}"
        );
        let mut http = FakeHttpClient::new();
        for n in docs {
            http = http.with(
                &format!("{CSAF_VEX_BASE}/{}", backlog_path(*n)),
                &discovery_document(
                    &format!("CVE-2026-{}", 40000 + n),
                    "foo",
                    "known_not_affected",
                ),
            );
        }
        (state, http.with(CSAF_CHANGES_URL, &index))
    }

    #[test]
    fn discover_backlog_over_cache_bound_completes() {
        // A backlog larger than the cache bound: the judged
        // segment compacts into a persisted interval, its
        // cache entries are evicted, and the scan fetches the
        // uncached remainder and completes in the same sweep
        // instead of wedging on a full cache. The hit judged
        // in the compacted segment is still reported.
        let dir = crate::test_support::test_tempdir().unwrap();
        let state = dir.path().join("csaf.json");
        let cached: Vec<i64> = (0..MAX_DISCOVERY_CACHE_ENTRIES as i64).collect();
        let docs: Vec<i64> =
            (MAX_DISCOVERY_CACHE_ENTRIES as i64..MAX_DISCOVERY_CACHE_ENTRIES as i64 + 5).collect();
        let (seed, http) = backlog_fixture(0..=docs[4], &cached, &docs);
        std::fs::write(&state, seed).unwrap();
        let report = discover(&http, &state, &BTreeSet::new());
        assert!(report.error.is_none(), "{report:?}");
        assert!(report.complete, "{report:?}");
        assert_eq!(report.fetched, 5, "{report:?}");
        assert_eq!(
            report.watermark_after.as_deref(),
            Some(backlog_ts(0).as_str())
        );
        assert_eq!(
            report.hits,
            vec![CsafDiscoveryHit {
                package: "foo".to_string(),
                leap_version: "16.0".to_string(),
                cve: "CVE-2026-40000".to_string(),
            }]
        );
    }

    #[test]
    fn discover_backlog_over_cache_and_budget_progresses_each_sweep() {
        // Backlog over both the cache bound and the per-sweep
        // fetch budget: every sweep fetches a full budget of
        // the uncached remainder (compacting judged segments
        // as the cache fills) until the watermark advances.
        // No sweep fetches zero or repeats the wedge error.
        let dir = crate::test_support::test_tempdir().unwrap();
        let state = dir.path().join("csaf.json");
        let cached: Vec<i64> = (0..MAX_DISCOVERY_CACHE_ENTRIES as i64).collect();
        let uncached = MAX_DISCOVERY_DOCS_PER_SWEEP as i64 * 2 + 2;
        let docs: Vec<i64> = (MAX_DISCOVERY_CACHE_ENTRIES as i64
            ..MAX_DISCOVERY_CACHE_ENTRIES as i64 + uncached)
            .collect();
        let (seed, http) = backlog_fixture(0..=*docs.last().unwrap(), &cached, &docs);
        std::fs::write(&state, seed).unwrap();
        for expected in [
            MAX_DISCOVERY_DOCS_PER_SWEEP,
            MAX_DISCOVERY_DOCS_PER_SWEEP,
            2,
        ] {
            let report = discover(&http, &state, &BTreeSet::new());
            assert!(report.error.is_none(), "{report:?}");
            assert_eq!(report.fetched, expected, "{report:?}");
            if expected == 2 {
                assert!(report.complete, "{report:?}");
                assert_eq!(
                    report.watermark_after.as_deref(),
                    Some(backlog_ts(0).as_str())
                );
            } else {
                assert!(!report.complete, "{report:?}");
                assert_eq!(
                    report.watermark_after.as_deref(),
                    Some("2026-12-20T00:00:00Z")
                );
            }
        }
    }

    #[test]
    fn discover_full_cache_with_new_entry_on_top_recovers() {
        // The cache is already full when a newer document
        // changes on top of the judged segment: the new entry
        // defers for one sweep while the segment below it
        // compacts and frees the cache, then the next sweep
        // fetches it and completes. No manual state deletion.
        let dir = crate::test_support::test_tempdir().unwrap();
        let state = dir.path().join("csaf.json");
        let cached: Vec<i64> = (0..MAX_DISCOVERY_CACHE_ENTRIES as i64).collect();
        let older = MAX_DISCOVERY_CACHE_ENTRIES as i64;
        let (seed, http) = backlog_fixture(-1..=older, &cached, &[-1, older]);
        std::fs::write(&state, seed).unwrap();
        let report = discover(&http, &state, &BTreeSet::new());
        assert!(report.error.is_none(), "{report:?}");
        assert!(!report.complete, "{report:?}");
        assert!(report.budget_exhausted, "{report:?}");
        assert_eq!(report.fetched, 1, "{report:?}");
        let report = discover(&http, &state, &BTreeSet::new());
        assert!(report.error.is_none(), "{report:?}");
        assert!(report.complete, "{report:?}");
        assert_eq!(report.fetched, 1, "{report:?}");
        assert_eq!(
            report.watermark_after.as_deref(),
            Some(backlog_ts(-1).as_str())
        );
    }

    #[test]
    fn discover_compaction_never_covers_a_fetch_failure_gap() {
        // A fetch failure inside the judged segment is a gap
        // compaction must not claim: the segment below it
        // compacts, the failed document stays unjudged, and
        // the next sweep retries and judges it before the
        // watermark advances past it.
        let dir = crate::test_support::test_tempdir().unwrap();
        let state = dir.path().join("csaf.json");
        let gap = 8000;
        let cached: Vec<i64> = (0..=MAX_DISCOVERY_CACHE_ENTRIES as i64)
            .filter(|n| *n != gap)
            .collect();
        let older = MAX_DISCOVERY_CACHE_ENTRIES as i64 + 1;
        let (seed, http) = backlog_fixture(0..=older, &cached, &[older]);
        std::fs::write(&state, seed).unwrap();
        let report = discover(&http, &state, &BTreeSet::new());
        assert!(!report.complete, "{report:?}");
        assert_eq!(
            report.watermark_after.as_deref(),
            Some("2026-12-20T00:00:00Z")
        );
        // The gap document is now fetchable: it is fetched,
        // not skipped as compacted, and the scan completes.
        let (_, http) = backlog_fixture(0..=older, &[], &[gap, older]);
        let report = discover(&http, &state, &BTreeSet::new());
        assert!(report.error.is_none(), "{report:?}");
        assert!(report.complete, "{report:?}");
        assert_eq!(report.fetched, 1, "{report:?}");
        assert!(
            http.gets()
                .iter()
                .any(|url| url.contains(&format!("{}", 40000 + gap))),
            "{:?}",
            http.gets()
        );
    }

    #[test]
    fn discover_compacted_segment_skips_embargoed_without_naming() {
        // An embargoed entry inside a compacted segment is
        // counted redacted on every sweep, never fetched,
        // cached, or named in the report or the saved state.
        let dir = crate::test_support::test_tempdir().unwrap();
        let state = dir.path().join("csaf.json");
        let cached: Vec<i64> = (0..MAX_DISCOVERY_CACHE_ENTRIES as i64).collect();
        let uncached = MAX_DISCOVERY_DOCS_PER_SWEEP as i64 + 5;
        let docs: Vec<i64> = (MAX_DISCOVERY_CACHE_ENTRIES as i64
            ..MAX_DISCOVERY_CACHE_ENTRIES as i64 + uncached)
            .collect();
        let (seed, http) = backlog_fixture(0..=*docs.last().unwrap(), &cached, &docs);
        std::fs::write(&state, seed).unwrap();
        let embargoed: BTreeSet<String> = ["CVE-2026-40010".to_string()].into_iter().collect();
        for _ in 0..2 {
            let report = discover(&http, &state, &embargoed);
            assert!(report.error.is_none(), "{report:?}");
            assert_eq!(report.redacted, 1, "{report:?}");
            assert!(
                !report.log_line().contains("40010"),
                "{}",
                report.log_line()
            );
            assert!(
                http.gets().iter().all(|url| !url.contains("40010")),
                "{:?}",
                http.gets()
            );
            let saved = std::fs::read_to_string(&state).unwrap();
            assert!(!saved.contains("40010"), "embargoed id in saved state");
        }
    }

    #[test]
    fn discover_index_prefix_over_old_byte_cap_progresses() {
        // A compacted segment whose index prefix alone is
        // over the old 1 MiB walk cap: the walk reaches the
        // uncached remainder, fetches it, and completes
        // instead of breaking inside already-judged entries
        // every sweep.
        let dir = crate::test_support::test_tempdir().unwrap();
        let state = dir.path().join("csaf.json");
        let compacted = 21000i64;
        let docs: Vec<i64> = (compacted..compacted + 5).collect();
        let (_, http) = backlog_fixture(0..=docs[4], &[], &docs);
        std::fs::write(
            &state,
            format!(
                "{{\"version\":3,\"watermark\":\"2026-12-20T00:00:00Z\",\"cache\":{{}},\"compacted\":[{{\"after\":\"{}\",\"through\":\"{}\"}}]}}",
                backlog_ts(compacted),
                backlog_ts(0)
            ),
        )
        .unwrap();
        let report = discover(&http, &state, &BTreeSet::new());
        assert!(report.error.is_none(), "{report:?}");
        assert!(report.complete, "{report:?}");
        assert_eq!(report.fetched, 5, "{report:?}");
        assert_eq!(report.cache_hits, compacted as usize, "{report:?}");
    }

    #[test]
    fn discover_same_timestamp_backlog_over_cache_fails_closed() {
        // Exotic bound: more entries at one timestamp than
        // the cache holds cannot compact by timestamp
        // interval without claiming unjudged same-timestamp
        // entries. The scan fails loud, fetches nothing past
        // the bound, and keeps the watermark — never a
        // silent skip.
        let dir = crate::test_support::test_tempdir().unwrap();
        let state = dir.path().join("csaf.json");
        let mut index = String::new();
        let mut cache = String::new();
        for n in 0..MAX_DISCOVERY_CACHE_ENTRIES {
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
        index.push_str("\"2026/cve-2026-60000.json\",\"2026-12-27T00:00:00Z\"\n");
        index.push_str("\"2026/cve-2026-00001.json\",\"2026-12-19T00:00:00Z\"\n");
        std::fs::write(
            &state,
            format!(
                "{{\"version\":3,\"watermark\":\"2026-12-20T00:00:00Z\",\"cache\":{{{cache}}},\"compacted\":[]}}"
            ),
        )
        .unwrap();
        let http = FakeHttpClient::new().with(CSAF_CHANGES_URL, &index).with(
            "https://ftp.suse.com/pub/projects/security/csaf-vex/2026/cve-2026-60000.json",
            &discovery_document("CVE-2026-60000", "foo", "known_not_affected"),
        );
        let report = discover(&http, &state, &BTreeSet::new());
        assert!(!report.complete, "{report:?}");
        assert!(report.error.is_some(), "{report:?}");
        assert_eq!(report.fetched, 0, "{report:?}");
        assert_eq!(
            report.watermark_after.as_deref(),
            Some("2026-12-20T00:00:00Z")
        );
    }

    /// An unjudged gap entry at the newest timestamp, a
    /// cached segment whose first entry shares that
    /// timestamp, and one older uncached entry. The gap
    /// document is fetchable only when `gap_fetchable`.
    fn same_timestamp_gap_fixture(
        cached_count: usize,
        gap_fetchable: bool,
    ) -> (String, FakeHttpClient) {
        let gap_path = "2026/cve-2026-60000.json";
        let mut index = format!("\"{gap_path}\",\"{}\"\n", backlog_ts(0));
        let mut cache = String::new();
        for n in 0..cached_count as i64 {
            index.push_str(&format!("\"{}\",\"{}\"\n", backlog_path(n), backlog_ts(n)));
            if n > 0 {
                cache.push(',');
            }
            cache.push_str(&format!(
                "\"{}\":{{\"changed\":\"{}\",\"hits\":[],\"unjudgeable\":false}}",
                backlog_path(n),
                backlog_ts(n)
            ));
        }
        let older = cached_count as i64;
        index.push_str(&format!(
            "\"{}\",\"{}\"\n",
            backlog_path(older),
            backlog_ts(older)
        ));
        index.push_str("\"2026/cve-2026-00001.json\",\"2026-12-19T00:00:00Z\"\n");
        let mut http = FakeHttpClient::new().with(
            &format!("{CSAF_VEX_BASE}/{}", backlog_path(older)),
            &discovery_document(
                &format!("CVE-2026-{}", 40000 + older),
                "foo",
                "known_not_affected",
            ),
        );
        if gap_fetchable {
            http = http.with(
                &format!("{CSAF_VEX_BASE}/{gap_path}"),
                &discovery_document("CVE-2026-60000", "foo", "known_not_affected"),
            );
        }
        let seed = format!(
            "{{\"version\":3,\"watermark\":\"2026-12-20T00:00:00Z\",\"cache\":{{{cache}}},\"compacted\":[]}}"
        );
        (seed, http.with(CSAF_CHANGES_URL, &index))
    }

    #[test]
    fn discover_compaction_never_covers_same_timestamp_deferred_gap() {
        // The deferred entry shares the timestamp of the
        // first judged entry below it: compaction of the
        // segment below must claim only below the gap
        // timestamp (same-timestamp judged entries stay
        // cached), so the next sweep fetches the deferred
        // document instead of skipping it as compacted.
        let dir = crate::test_support::test_tempdir().unwrap();
        let state = dir.path().join("csaf.json");
        let (seed, http) = same_timestamp_gap_fixture(MAX_DISCOVERY_CACHE_ENTRIES, true);
        std::fs::write(&state, seed).unwrap();
        let report = discover(&http, &state, &BTreeSet::new());
        assert!(report.error.is_none(), "{report:?}");
        assert!(!report.complete, "{report:?}");
        assert_eq!(report.fetched, 1, "{report:?}");
        assert_eq!(
            report.watermark_after.as_deref(),
            Some("2026-12-20T00:00:00Z")
        );
        let report = discover(&http, &state, &BTreeSet::new());
        assert!(report.error.is_none(), "{report:?}");
        assert!(report.complete, "{report:?}");
        assert_eq!(report.fetched, 1, "{report:?}");
        assert_eq!(
            report.watermark_after.as_deref(),
            Some(backlog_ts(0).as_str())
        );
        assert_eq!(
            http.gets()
                .iter()
                .filter(|url| url.contains("60000"))
                .count(),
            1,
            "{:?}",
            http.gets()
        );
    }

    #[test]
    fn discover_compaction_never_covers_same_timestamp_fetch_failure_gap() {
        // The fetch-failed entry shares the timestamp of
        // the first judged entry below it, and the cache
        // fills below the gap: end-of-sweep compaction of
        // the segment below must claim only below the gap
        // timestamp, so the next sweep retries the failed
        // document instead of skipping it as compacted.
        let dir = crate::test_support::test_tempdir().unwrap();
        let state = dir.path().join("csaf.json");
        let (seed, http) = same_timestamp_gap_fixture(MAX_DISCOVERY_CACHE_ENTRIES - 1, false);
        std::fs::write(&state, seed).unwrap();
        let report = discover(&http, &state, &BTreeSet::new());
        assert!(report.error.is_some(), "{report:?}");
        assert!(!report.complete, "{report:?}");
        assert_eq!(report.fetched, 2, "{report:?}");
        assert_eq!(
            report.watermark_after.as_deref(),
            Some("2026-12-20T00:00:00Z")
        );
        let (_, http) = same_timestamp_gap_fixture(MAX_DISCOVERY_CACHE_ENTRIES - 1, true);
        let report = discover(&http, &state, &BTreeSet::new());
        assert!(report.error.is_none(), "{report:?}");
        assert!(report.complete, "{report:?}");
        assert_eq!(report.fetched, 1, "{report:?}");
        assert_eq!(
            report.watermark_after.as_deref(),
            Some(backlog_ts(0).as_str())
        );
        assert!(
            http.gets().iter().any(|url| url.contains("60000")),
            "{:?}",
            http.gets()
        );
    }

    #[test]
    fn discover_bootstrap_watermark_never_lands_inside_compacted_interval() {
        // Bootstrap with a persisted compacted interval: the
        // fetch budget exhausts on newer entries, the
        // compacted segment walks, and the budget break
        // below it must not advance the bootstrap watermark
        // to the oldest judged entry inside the interval —
        // that shape is one the loader rejects, so saving it
        // would wedge every later sweep. The watermark stays
        // unset, progress is kept, and the next sweep
        // completes.
        let dir = crate::test_support::test_tempdir().unwrap();
        let state = dir.path().join("csaf.json");
        std::fs::write(
            &state,
            r#"{"version":3,"watermark":null,"cache":{},"compacted":[{"after":"2026-12-26T00:00:00Z","through":"2026-12-27T00:00:00Z"}]}"#,
        )
        .unwrap();
        let mut index = String::new();
        let mut http = FakeHttpClient::new();
        for n in 0..MAX_DISCOVERY_DOCS_PER_SWEEP {
            let minute = 59 - (n / 60);
            let second = 59 - (n % 60);
            index.push_str(&format!(
                "\"2026/cve-2026-{}.json\",\"2026-12-28T00:{minute:02}:{second:02}Z\"\n",
                70000 + n
            ));
            http = http.with(
                &format!(
                    "https://ftp.suse.com/pub/projects/security/csaf-vex/2026/cve-2026-{}.json",
                    70000 + n
                ),
                &discovery_document(
                    &format!("CVE-2026-{}", 70000 + n),
                    "foo",
                    "known_not_affected",
                ),
            );
        }
        index.push_str("\"2026/cve-2026-71000.json\",\"2026-12-26T12:00:00Z\"\n");
        index.push_str("\"2026/cve-2026-71001.json\",\"2026-12-26T06:00:00Z\"\n");
        index.push_str("\"2026/cve-2026-71002.json\",\"2026-12-25T00:00:00Z\"\n");
        let http = http.with(CSAF_CHANGES_URL, &index).with(
            "https://ftp.suse.com/pub/projects/security/csaf-vex/2026/cve-2026-71002.json",
            &discovery_document("CVE-2026-71002", "foo", "known_not_affected"),
        );
        let report = discover(&http, &state, &BTreeSet::new());
        assert!(report.error.is_none(), "{report:?}");
        assert!(report.budget_exhausted, "{report:?}");
        assert!(!report.complete, "{report:?}");
        assert_eq!(report.fetched, MAX_DISCOVERY_DOCS_PER_SWEEP, "{report:?}");
        assert_eq!(report.watermark_after, None, "{report:?}");
        let report = discover(&http, &state, &BTreeSet::new());
        assert!(report.error.is_none(), "{report:?}");
        assert!(report.complete, "{report:?}");
        assert_eq!(report.fetched, 1, "{report:?}");
        assert_eq!(
            report.watermark_after.as_deref(),
            Some("2026-12-28T00:59:59Z")
        );
    }

    #[test]
    fn save_discovery_state_refuses_loader_rejected_shape() {
        // Saving validates the full shape the loader checks,
        // not only the encoded size: a watermark inside a
        // compacted interval, or a cache entry inside one,
        // is refused and nothing is persisted.
        let dir = crate::test_support::test_tempdir().unwrap();
        let state = dir.path().join("csaf.json");
        let interval = CompactedInterval {
            after: "2026-12-26T00:00:00Z".to_string(),
            through: "2026-12-27T00:00:00Z".to_string(),
        };
        for invalid in [
            DiscoveryState {
                version: DISCOVERY_STATE_VERSION,
                watermark: Some("2026-12-26T12:00:00Z".to_string()),
                cache: BTreeMap::new(),
                compacted: vec![interval.clone()],
            },
            DiscoveryState {
                version: DISCOVERY_STATE_VERSION,
                watermark: Some("2026-12-20T00:00:00Z".to_string()),
                cache: [(
                    "2026/cve-2026-40000.json".to_string(),
                    CacheEntry {
                        changed: "2026-12-26T12:00:00Z".to_string(),
                        hits: Vec::new(),
                        unjudgeable: false,
                    },
                )]
                .into_iter()
                .collect(),
                compacted: vec![interval],
            },
        ] {
            assert!(save_discovery_state(&state, &invalid).is_err());
            assert!(!state.exists());
        }
    }

    #[test]
    fn discover_index_error_does_not_compact_over_unjudged_entry() {
        // The scan stops on an out-of-order entry whose
        // timestamp lies inside the judged segment above it:
        // end-of-sweep compaction must not claim that
        // timestamp, so a corrected index judges the entry
        // instead of skipping it as compacted.
        let dir = crate::test_support::test_tempdir().unwrap();
        let state = dir.path().join("csaf.json");
        let cached: Vec<i64> = (0..MAX_DISCOVERY_CACHE_ENTRIES as i64).collect();
        let (seed, _) = backlog_fixture(0..=cached[cached.len() - 1], &cached, &[]);
        std::fs::write(&state, seed).unwrap();
        let mut index = String::new();
        for n in &cached {
            index.push_str(&format!(
                "\"{}\",\"{}\"\n",
                backlog_path(*n),
                backlog_ts(*n)
            ));
        }
        index.push_str(&format!(
            "\"2026/cve-2026-60000.json\",\"{}\"\n",
            backlog_ts(100)
        ));
        index.push_str("\"2026/cve-2026-00001.json\",\"2026-12-19T00:00:00Z\"\n");
        let http = FakeHttpClient::new().with(CSAF_CHANGES_URL, &index);
        let report = discover(&http, &state, &BTreeSet::new());
        assert!(report.error.is_some(), "{report:?}");
        assert!(!report.complete, "{report:?}");
        assert_eq!(report.fetched, 0, "{report:?}");
        assert_eq!(
            report.watermark_after.as_deref(),
            Some("2026-12-20T00:00:00Z")
        );
        // Corrected index: the entry sits in order at its
        // timestamp and is fetched, not skipped.
        let mut index = String::new();
        for n in &cached {
            index.push_str(&format!(
                "\"{}\",\"{}\"\n",
                backlog_path(*n),
                backlog_ts(*n)
            ));
            if *n == 100 {
                index.push_str(&format!(
                    "\"2026/cve-2026-60000.json\",\"{}\"\n",
                    backlog_ts(100)
                ));
            }
        }
        index.push_str("\"2026/cve-2026-00001.json\",\"2026-12-19T00:00:00Z\"\n");
        let http = FakeHttpClient::new().with(CSAF_CHANGES_URL, &index).with(
            "https://ftp.suse.com/pub/projects/security/csaf-vex/2026/cve-2026-60000.json",
            &discovery_document("CVE-2026-60000", "foo", "known_not_affected"),
        );
        let report = discover(&http, &state, &BTreeSet::new());
        assert!(report.error.is_none(), "{report:?}");
        assert!(report.complete, "{report:?}");
        assert_eq!(report.fetched, 1, "{report:?}");
        assert!(
            http.gets().iter().any(|url| url.contains("60000")),
            "{:?}",
            http.gets()
        );
    }

    #[test]
    fn compacted_interval_bound_refuses_new_disjoint_interval() {
        // The stated bound: at 1,024 disjoint intervals a
        // new disjoint interval is refused (nothing evicted,
        // the caller defers loud cache-full), while an
        // interval merging into the existing set still
        // lands.
        let mut intervals: Vec<CompactedInterval> = (0..MAX_DISCOVERY_COMPACTED_INTERVALS as i64)
            .rev()
            .map(|i| CompactedInterval {
                after: backlog_ts(i * 3 + 2),
                through: backlog_ts(i * 3),
            })
            .collect();
        assert!(!merge_compacted_interval(
            &mut intervals,
            CompactedInterval {
                after: backlog_ts(4000),
                through: backlog_ts(3999),
            }
        ));
        assert_eq!(intervals.len(), MAX_DISCOVERY_COMPACTED_INTERVALS);
        assert!(merge_compacted_interval(
            &mut intervals,
            CompactedInterval {
                after: backlog_ts(3),
                through: backlog_ts(2),
            }
        ));
        assert_eq!(intervals.len(), MAX_DISCOVERY_COMPACTED_INTERVALS - 1);
    }

    #[test]
    fn discover_corrupt_compacted_state_fails_closed() {
        // A compacted interval with no span, or intervals in
        // a v1 state, is an unjudgeable shape: discovery
        // refuses and the state is not reset.
        let dir = crate::test_support::test_tempdir().unwrap();
        let state = dir.path().join("csaf.json");
        for seed in [
            r#"{"version":2,"watermark":"2026-12-20T00:00:00Z","cache":{},"compacted":[{"after":"2026-12-27T00:00:00Z","through":"2026-12-26T00:00:00Z"}]}"#,
            r#"{"version":1,"watermark":"2026-12-20T00:00:00Z","cache":{},"compacted":[{"after":"2026-12-26T00:00:00Z","through":"2026-12-27T00:00:00Z"}]}"#,
        ] {
            std::fs::write(&state, seed).unwrap();
            let http = discovery_http();
            let report = discover(&http, &state, &BTreeSet::new());
            assert!(report.error.is_some(), "{seed}: {report:?}");
            assert!(report.hits.is_empty());
            assert!(http.gets().is_empty(), "{:?}", http.gets());
            assert_eq!(std::fs::read_to_string(&state).unwrap(), seed);
        }
    }

    #[test]
    fn pre_fix_state_migration_rewinds_never_raises_watermark() {
        // v1/v2 state may claim history nobody judged: the
        // migration drops compacted intervals and rewinds
        // the watermark to the oldest claimed segment or
        // surviving cache entry, never raises it, keeps a
        // bootstrap None, and resets to a full rescan when
        // nothing survives to rewind to.
        let dir = crate::test_support::test_tempdir().unwrap();
        let path = dir.path().join("csaf.json");
        let cases: [(&str, Option<&str>); 7] = [
            // Watermark below the interval: kept, not raised
            // to interval.after.
            (
                r#"{"version":2,"watermark":"2026-12-20T00:00:00Z","cache":{},"compacted":[{"after":"2026-12-26T00:00:00Z","through":"2026-12-27T00:00:00Z"}]}"#,
                Some("2026-12-20T00:00:00Z"),
            ),
            // Bootstrap watermark with intervals: stays None,
            // intervals dropped.
            (
                r#"{"version":2,"watermark":null,"cache":{},"compacted":[{"after":"2026-12-26T00:00:00Z","through":"2026-12-27T00:00:00Z"}]}"#,
                None,
            ),
            // Watermark with no interval/cache: full rescan.
            (
                r#"{"version":2,"watermark":"2026-12-20T00:00:00Z","cache":{},"compacted":[]}"#,
                None,
            ),
            // v1 watermark claims the same unjudged history.
            (
                r#"{"version":1,"watermark":"2026-12-20T00:00:00Z","cache":{},"compacted":[]}"#,
                None,
            ),
            // Surviving cache entry bounds the rewind.
            (
                r#"{"version":2,"watermark":"2026-12-28T00:00:00Z","cache":{"2026/cve-2026-0001.json":{"changed":"2026-12-25T00:00:00Z","unjudgeable":true,"hits":[]}},"compacted":[]}"#,
                Some("2026-12-25T00:00:00Z"),
            ),
            // Only the newest record retained at the
            // watermark: coverage below it cannot be
            // established, full rescan.
            (
                r#"{"version":2,"watermark":"2026-12-28T00:00:00Z","cache":{"2026/cve-2026-0001.json":{"changed":"2026-12-28T00:00:00Z","unjudgeable":false,"hits":[]}},"compacted":[]}"#,
                None,
            ),
            // Sole surviving entry above the watermark:
            // same unestablished coverage below it.
            (
                r#"{"version":2,"watermark":"2026-12-28T00:00:00Z","cache":{"2026/cve-2026-0001.json":{"changed":"2026-12-29T00:00:00Z","unjudgeable":false,"hits":[]}},"compacted":[]}"#,
                None,
            ),
        ];
        for (seed, expected) in cases {
            std::fs::write(&path, seed).unwrap();
            let state = load_discovery_state(&path).unwrap();
            assert_eq!(state.version, DISCOVERY_STATE_VERSION, "{seed}");
            assert!(state.compacted.is_empty(), "{seed}: {state:?}");
            assert_eq!(state.watermark.as_deref(), expected, "{seed}");
        }
    }

    #[test]
    fn pre_fix_state_invalid_timestamps_repair_before_shape_rules() {
        // Pre-fix fields carrying a calendar-invalid or
        // future timestamp are repaired by the migration
        // (dropped or rewound), never rejected forever
        // by the stricter current-state shape rules. A
        // current-version state with a future watermark
        // still refuses.
        let dir = crate::test_support::test_tempdir().unwrap();
        let path = dir.path().join("csaf.json");
        let cases: [(&str, Option<&str>); 4] = [
            // Invalid watermark, nothing surviving: full
            // rescan.
            (
                r#"{"version":2,"watermark":"2026-02-30T00:00:00Z","cache":{},"compacted":[]}"#,
                None,
            ),
            // Future watermark rewound to the surviving
            // cache entry.
            (
                r#"{"version":2,"watermark":"9999-01-01T00:00:00Z","cache":{"2026/cve-2026-0001.json":{"changed":"2026-12-25T00:00:00Z","unjudgeable":true,"hits":[]}},"compacted":[]}"#,
                Some("2026-12-25T00:00:00Z"),
            ),
            // Invalid compacted interval dropped; its
            // claimed span cannot bound a rewind, so the
            // watermark resets to a full rescan.
            (
                r#"{"version":2,"watermark":"2026-12-20T00:00:00Z","cache":{},"compacted":[{"after":"2026-13-01T00:00:00Z","through":"2026-12-27T00:00:00Z"}]}"#,
                None,
            ),
            // Invalid cache timestamp dropped with a full
            // rescan, never a watermark past it.
            (
                r#"{"version":2,"watermark":"2026-12-28T00:00:00Z","cache":{"2026/cve-2026-0001.json":{"changed":"9999-99-99T99:99:99Z","unjudgeable":true,"hits":[]}},"compacted":[]}"#,
                None,
            ),
        ];
        for (seed, expected) in cases {
            std::fs::write(&path, seed).unwrap();
            let state = load_discovery_state(&path).unwrap_or_else(|err| panic!("{seed}: {err}"));
            assert_eq!(state.version, DISCOVERY_STATE_VERSION, "{seed}");
            assert!(state.compacted.is_empty(), "{seed}: {state:?}");
            assert_eq!(state.watermark.as_deref(), expected, "{seed}");
            assert!(
                state
                    .cache
                    .values()
                    .all(|entry| valid_timestamp(&entry.changed)),
                "{seed}: {state:?}"
            );
        }
        std::fs::write(
            &path,
            r#"{"version":3,"watermark":"9999-01-01T00:00:00Z","cache":{},"compacted":[]}"#,
        )
        .unwrap();
        assert!(load_discovery_state(&path).is_err());
    }
}
