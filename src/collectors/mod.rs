//! Version collectors, in priority order.
//!
//! 1. Repology (primary) — aggregates package versions across hundreds of
//!    distros and upstreams, JSON API.
//! 2. Anitya / release-monitoring.org — tracks upstream releases (GitHub,
//!    GitLab, PyPI, ...), JSON API.
//! 3. PyPI JSON API — for Python packages only (name starts with
//!    `python3-` or `python-`; the prefix is stripped for the PyPI name).
//! 4. npm registry — where `Source0` serves the package from npm
//!    (`registry.npmjs.org`), the name comes from the `Source0` URL.
//! 5. crates.io — where `Source0` serves the package from crates.io,
//!    the name comes from the `Source0` URL.
//! 6. Distrowatch — secondary signal only (HTML table).
//!
//! Beside the version collectors, `suse_cve` corroborates an
//! operator-listed public Leap CVE against the SUSE CSAF/VEX
//! tree (CVE-keyed, exact Leap 15.6/16.x product/package)
//! and discovers Leap 16.x known_affected hits from its
//! changes index: it discovers no versions.
//!
//! Freshmeat is defunct and is not used.
//!
//! A candidate version is confirmed before queueing when any of these
//! hold: it came from Repology with status `newest` in at least two
//! distinct repos (a single `newest` entry is a max, not a consensus,
//! so it does not confirm on its own), at least two collectors agree on
//! the same version, or the direct upstream check confirms it. A
//! Distrowatch-only candidate is never confirmed on its own.
//! Candidates are tried stable first, then newest first within
//! each class: a prerelease-shaped candidate never outranks a
//! stable release, a stale primary collector does not suppress
//! a newer version the other collectors confirm, and an
//! unconfirmed newer candidate does not veto a confirmed older
//! one. An upstream error on a newer candidate rides back with
//! the confirmed older one, never silently dropped.
//!
//! When `Source0` is served by a package registry (PyPI, npm,
//! crates.io), that registry decides: its latest stable is the
//! candidate, no second source is needed, and a lost registry leaves
//! the package undetermined instead of falling back to a forge tag
//! (see `crate::collectors::source0` and the watcher).

use crate::http::HttpError;
use crate::version::{compare_versions, strip_version_prefix, versions_equal};

use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, utf8_percent_encode};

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

/// Trim an owned string in place, reusing its allocation:
/// an unpadded value keeps the exact buffer it arrived in
/// instead of paying a second allocation for an equal copy,
/// and a padded one is drained/truncated in the same buffer.
pub(crate) fn trim_owned(mut value: String) -> String {
    let trimmed = value.trim();
    let start = trimmed.as_ptr() as usize - value.as_ptr() as usize;
    let end = start + trimmed.len();
    value.drain(..start);
    value.truncate(end - start);
    // A heavily padded field does not keep its padded
    // capacity in whatever map stores the trimmed value.
    if value.capacity() > value.len().saturating_mul(2).max(64) {
        value.shrink_to_fit();
    }
    value
}

pub mod anitya;
pub mod crates;
pub mod distrowatch;
pub mod npm;
pub mod pypi;
pub mod repology;
pub mod repology_dump;
pub mod repology_limiter;
pub mod source0;
pub mod suse_cve;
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

/// What one collector found for a package. The three outcomes are
/// distinct on purpose: a package the source never heard of
/// (`NotFound`) and a package the source knows but has no stable
/// release for (`NoStable`) must never collapse into one answer —
/// the first lets the normal confirmation flow run, the second
/// vetoes it for the deciding registry, because a newer version
/// elsewhere is not a release this package can consume (see the
/// watcher). A 200 that answers neither way is an error, never a
/// miss: a 200-with-garbage must read Lost, not `NotFound`.
#[derive(Debug, Clone, PartialEq)]
pub enum VersionOutcome {
    /// The collector returned a version.
    Found(Candidate),
    /// The source answered: no such package here (a 404, an empty
    /// Anitya list, a Distrowatch miss).
    NotFound,
    /// The source answered and the package exists, but it has no
    /// stable release to download (a prerelease-only npm packument,
    /// a fully-yanked PyPI release set, a crates.io crate with no
    /// live stable version).
    NoStable,
}

impl VersionOutcome {
    /// The candidate, when the collector found a version.
    pub fn candidate(self) -> Option<Candidate> {
        match self {
            VersionOutcome::Found(candidate) => Some(candidate),
            _ => None,
        }
    }

    /// The candidate, by reference, when the collector found one.
    pub fn as_candidate(&self) -> Option<&Candidate> {
        match self {
            VersionOutcome::Found(candidate) => Some(candidate),
            _ => None,
        }
    }
}

/// A version collector. `latest_version` returns what the collector
/// found for `package`: a version, an unknown package, or a package
/// with no stable release.
pub trait Collector {
    fn name(&self) -> &'static str;
    fn latest_version(&self, package: &str) -> Result<VersionOutcome, HttpError>;
}

/// Query all collectors in priority order and return the candidates found.
/// A collector that errors is skipped; the failure is recorded in the
/// outcomes (see `collect_outcomes`) and reported once, deduped, by the
/// caller — so an outage reads differently from "no updates" without
/// one warning line per package.
/// One source's read outcome for a package: the
/// per-source state the daemon records on queue items, never
/// text-only. `NotFound` is an answer with no version (a Repology,
/// PyPI, npm or crates.io 404, an empty Anitya list, a Distrowatch
/// miss). `NoStable` is an answer with no version either, but the
/// package exists — the two must never collapse (see
/// `VersionOutcome`). Only a failed read is `Lost`, with the reason
/// — a 404 from Anitya or Distrowatch is a failed read, not a fact
/// about the package.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CollectorOutcome {
    pub name: &'static str,
    pub read: CollectorRead,
}

/// Whether one source answered for a package. `NotFound` means
/// the source answered with no version for this package (an empty
/// Anitya items list, a Distrowatch miss, a Repology, PyPI, npm or
/// crates.io 404 — the four map their own 404 to
/// `VersionOutcome::NotFound`); it is not a version: only `Ok` (a
/// version returned) determines the package.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CollectorRead {
    /// The source returned a version.
    Ok,
    /// The source answered with no version.
    NotFound,
    /// The source answered and the package exists, but it has no
    /// stable release to download. It is not a version and not a
    /// loss: it records Ok without determining the package, like
    /// `NotFound` — but a deciding registry answering `NoStable`
    /// vetoes the fallback to other collectors' candidates (see
    /// the watcher), where `NotFound` lets the normal
    /// confirmation flow run.
    NoStable,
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

type Probe = (&'static str, Result<VersionOutcome, HttpError>);

/// The longest candidate version the collector boundary
/// accepts, in bytes: a real version is far shorter, and
/// the cap keeps a garbage answer out of specs, URLs and
/// queue items downstream.
const MAX_CANDIDATE_VERSION_BYTES: usize = 256;

/// True for a candidate version sane enough to leave the
/// collector boundary: non-empty, within the cap, carrying
/// an alphanumeric character, and spelled only with the
/// characters a version carries — alphanumerics and
/// `. _ + ~ ^ -`, plus one epoch separator alone — RPM
/// `epoch:` or PEP 440 `epoch!` (digits before it, a
/// version after it, one separator in all, and an epoch
/// the comparator can order: past `u64` it saturates, so
/// the ordering is unproven).
/// Anything else — whitespace, a control character, a
/// macro `%`, a path separator, a shell/spec/URL
/// metacharacter — is a garbage answer, not a version.
/// This is the one check every collector's candidate
/// passes, in `probe` below and in the discovery probe,
/// so no collector's own parse has to restate it.
pub(crate) fn sane_candidate_version(version: &str) -> bool {
    if version.is_empty() || version.len() > MAX_CANDIDATE_VERSION_BYTES {
        return false;
    }
    // One epoch separator: RPM `epoch:version` or the PEP 440
    // `epoch!version` the PyPI collector deliberately emits.
    // Either way the epoch is u64-orderable digits and the rest
    // carries no second separator.
    let rest = match version.split_once([':', '!']) {
        Some((epoch, rest)) => {
            if epoch.is_empty()
                || !epoch.bytes().all(|b| b.is_ascii_digit())
                || epoch.parse::<u64>().is_err()
                || rest.contains([':', '!'])
            {
                return false;
            }
            rest
        }
        None => version,
    };
    rest.bytes().any(|b| b.is_ascii_alphanumeric())
        && rest.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'+' | b'~' | b'^' | b'-')
        })
}

pub(crate) fn probe(collector: &dyn Collector, package: &str) -> Probe {
    // The collector boundary: an insane candidate version
    // is a garbage answer, so it reads as a failed read
    // (Lost in `summarize`), never as a candidate another
    // collector could corroborate into the queue. The
    // version itself is not echoed: it may carry the
    // control characters that condemned it.
    // A collector panicking on a garbage answer is a lost
    // source, not a dead daemon: the panic is caught at this
    // boundary — the sequential, parallel and discovery
    // probes all pass through here — and reads Lost like any
    // other failed read. The returned error does not echo
    // the panic payload, which may carry the garbage that
    // caused it; the panic hook's own stderr line stands.
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        collector.latest_version(package)
    }))
    .unwrap_or_else(|_| {
        Err(HttpError::Other(format!(
            "invalid {} response: collector panicked",
            collector.name()
        )))
    })
    .and_then(|outcome| match outcome {
        VersionOutcome::Found(candidate) if !sane_candidate_version(&candidate.version) => {
            Err(HttpError::Other(format!(
                "invalid {} response: candidate version is not sane",
                collector.name()
            )))
        }
        outcome => Ok(outcome),
    });
    (collector.name(), result)
}

pub(crate) fn summarize(
    results: impl IntoIterator<Item = Probe>,
) -> (Vec<Candidate>, Vec<CollectorOutcome>) {
    let mut out = Vec::new();
    let mut outcomes = Vec::new();
    for (name, result) in results {
        let read = match result {
            Ok(VersionOutcome::Found(candidate)) => {
                out.push(candidate);
                CollectorRead::Ok
            }
            Ok(VersionOutcome::NotFound) => CollectorRead::NotFound,
            Ok(VersionOutcome::NoStable) => CollectorRead::NoStable,
            // Every error reads Lost — including a 404. A 404 is a
            // fact about the source only where the collector says
            // so: Repology, PyPI, npm and crates.io map their own 404
            // to `VersionOutcome::NotFound` above, so a 404 reaching
            // here (Anitya, Distrowatch) means the endpoint or table
            // is gone, and the sweep must read Partial, never
            // Complete.
            // No warning line here: the caller reports lost sources
            // once per source (the watcher's deduped WARNING), so N
            // packages with one source down emit one line, not N+1.
            Err(e) => CollectorRead::Lost(e),
        };
        outcomes.push(CollectorOutcome { name, read });
    }
    (out, outcomes)
}

/// The outcome of confirming candidates: the confirmed candidate,
/// if any, plus the first upstream error deferred while trying
/// newer candidates and the newest candidate the tag stream
/// proved absent. They travel together so a fallback that
/// succeeds after an earlier error or tag rejection cannot
/// silently drop either — the caller records them (the watcher
/// folds the error into coverage, and names the rejection
/// whenever nothing queues in the end).
#[derive(Debug, Clone, PartialEq)]
pub struct Confirmation {
    /// The confirmed candidate, with the collector that produced
    /// it, so the caller can report the source.
    pub candidate: Option<Candidate>,
    /// The first upstream confirm error, when a candidate's check
    /// errored. Present whether or not a later (older) candidate
    /// confirmed; only the first error is kept.
    pub deferred_error: Option<HttpError>,
    /// The newest candidate the tracked tag stream proved absent
    /// (the checker answered, and the version has no tag there).
    /// Present whether or not an older candidate confirmed; a
    /// candidate whose check errored is never recorded here —
    /// absence is unknown, not proven.
    pub tag_rejected: Option<Candidate>,
}

/// The confirmed candidate, if any, with any deferred upstream
/// error (see [`Confirmation`]).
///
/// `candidates` are in priority order (first = highest priority); they
/// are tried stable first, then newest first by `compare_versions`
/// within each class, priority order breaking ties, and the first
/// candidate that confirms wins. Trying only the
/// primary would let a stale primary suppress a newer version the
/// other collectors agree on, and would queue an older confirmed
/// version over a newer confirmed one. `upstream` is an optional
/// direct upstream checker; when present and it confirms a candidate,
/// that also confirms it. An upstream check that errors is deferred
/// while the remaining candidates are tried — a lone newer candidate
/// whose check errors does not veto a confirmed older one — and
/// rides back in [`Confirmation::deferred_error`] whether or not an
/// older candidate confirms, so the failure stays visible instead
/// of reading as "no release". A candidate the tag stream proves
/// absent rides back in [`Confirmation::tag_rejected`] the same
/// way. `tag_filter` is
/// the package's tag-stream selector, when it tracks one: with a
/// filter only the checker path confirms, never the shortcuts
/// below — the collectors cannot tell a sibling tag stream from
/// the tracked one, so their agreement is not a confirmation.
pub fn confirmed_candidate(
    candidates: &[Candidate],
    upstream: Option<&dyn upstream::UpstreamChecker>,
    package: &str,
    tag_filter: Option<&upstream::TagFilter>,
) -> Confirmation {
    confirmed_candidate_with_corroboration(candidates, candidates, upstream, package, tag_filter)
}

/// `confirmed_candidate` with a separate corroboration pool: only
/// `eligible` candidates may win, while every candidate in
/// `corroborators` (the eligible ones included) may agree with an
/// eligible version. A registry track selects which collector may
/// queue; the other collectors corroborate the tracked candidate
/// without ever queueing in its place, even when they agree on a
/// newer version among themselves.
pub(crate) fn confirmed_candidate_with_corroboration(
    eligible: &[Candidate],
    corroborators: &[Candidate],
    upstream: Option<&dyn upstream::UpstreamChecker>,
    package: &str,
    tag_filter: Option<&upstream::TagFilter>,
) -> Confirmation {
    let mut ordered: Vec<&Candidate> = eligible.iter().collect();
    // Stable candidates are tried before prerelease-shaped ones,
    // whatever the raw version order says: `compare_versions` is
    // RPM order, where `2.0-rc1` sorts after `2.0`, so a
    // multi-source prerelease would otherwise self-confirm
    // before the stable release is even tried. A prerelease
    // confirms only when no stable candidate does — the
    // registry policy (a registry never candidates a
    // prerelease) applied to the generic collectors, without
    // dropping a prerelease-shaped version outright: a release
    // merely named like one can still confirm when it is the
    // only candidate. The sort is stable, so priority order
    // breaks ties among candidates equal on class and version:
    // the source reported for an agreed version is the
    // highest-priority collector that produced it.
    ordered.sort_by(|a, b| {
        is_prerelease_shaped_version(&a.version)
            .cmp(&is_prerelease_shaped_version(&b.version))
            .then_with(|| {
                compare_versions(
                    strip_version_prefix(&b.version),
                    strip_version_prefix(&a.version),
                )
            })
    });

    // The first upstream error, deferred: remaining candidates are
    // still tried, and it rides back in the Confirmation whether
    // or not an older candidate confirms.
    let mut deferred_error: Option<HttpError> = None;
    // The first tag-rejected candidate in tried order (stable
    // first, then newest): the first rejection recorded is the
    // one worth naming.
    let mut tag_rejected: Option<Candidate> = None;

    for candidate in ordered {
        // Normalize the tag prefix once, at confirmation, so
        // every downstream comparison reads the version itself:
        // a leading `v`/`V` is a tag prefix, not part of the
        // version, so `v2.0` and `2.0` are the same version.
        let mut normalized = candidate.clone();
        normalized.version = strip_version_prefix(&normalized.version).to_string();
        let candidate = &normalized;
        let version = &candidate.version;

        // A tag track narrows confirmation to the upstream checker:
        // the collector shortcuts below cannot verify a tag stream,
        // so they never confirm a tracked package — a sibling
        // stream's version that two collectors agree on still needs
        // a tag on the tracked stream. Without a checker nothing
        // confirms: the caller notes the unverifiable track instead
        // of queueing on it. A version the tracked stream does not
        // carry does not end the search: a lower candidate may be
        // on the tracked stream.
        if let Some(filter) = tag_filter {
            let Some(checker) = upstream else {
                return Confirmation {
                    candidate: None,
                    deferred_error,
                    tag_rejected,
                };
            };
            match checker.confirm_tagged(package, version, filter) {
                Ok(true) => {
                    return Confirmation {
                        candidate: Some(candidate.clone()),
                        deferred_error,
                        tag_rejected,
                    };
                }
                Ok(false) => {
                    if tag_rejected.is_none() {
                        tag_rejected = Some(candidate.clone());
                    }
                }
                Err(error) => {
                    if deferred_error.is_none() {
                        deferred_error = Some(error);
                    }
                }
            }
            continue;
        }

        // A multi-source candidate (e.g. Repology `newest` in at
        // least two distinct repos) confirms on its own.
        if candidate.multi_source {
            return Confirmation {
                candidate: Some(candidate.clone()),
                deferred_error,
                tag_rejected,
            };
        }

        // At least two distinct collectors agree on the same
        // version: this candidate's collector plus another one in
        // the corroboration pool. The same collector twice is one
        // source, not an agreement.
        let agreeing = corroborators.iter().any(|other| {
            other.collector != candidate.collector
                && versions_equal(strip_version_prefix(&other.version), version)
        });
        if agreeing {
            return Confirmation {
                candidate: Some(candidate.clone()),
                deferred_error,
                tag_rejected,
            };
        }

        // Direct upstream check: an error is deferred instead of
        // defaulting to false or vetoing the remaining candidates —
        // a garbage upstream response must not read as "no
        // release", and a confirmed older candidate still queues.
        if let Some(checker) = upstream {
            match checker.confirm(package, version) {
                Ok(true) => {
                    return Confirmation {
                        candidate: Some(candidate.clone()),
                        deferred_error,
                        tag_rejected,
                    };
                }
                Ok(false) => {}
                Err(error) => {
                    if deferred_error.is_none() {
                        deferred_error = Some(error);
                    }
                }
            }
        }
    }

    Confirmation {
        candidate: None,
        deferred_error,
        tag_rejected,
    }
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

/// True when `version` is prerelease-*shaped* under the generic
/// spelling rules the non-registry collectors share: a hyphen
/// suffix carrying a word (`2.0-rc1`, `2.0-alpha`), a known
/// prerelease marker as a separated or attached segment
/// (`1.0rc1`, `1.0.0.CR1`, `1.0candidate1`, `1.0ea1`,
/// `1.0_beta2`, `1.0.preview1`, `1.0a1`, `1.0m1`,
/// `1.0nightly`), or a tilde segment (`2.0~rc1`, which RPM
/// order already sorts before the release). This is a shape
/// test, not a grammar: the registries classify by their own
/// grammar (`is_prerelease_version` for PEP 440,
/// `is_semver_prerelease_version` for SemVer) and never
/// candidate a prerelease, while Repology, Anitya and
/// Distrowatch report upstream spellings with no grammar at
/// all — a `newest` or `stable_versions` entry can still name
/// a release candidate. A numeric hyphen suffix is a
/// post-release, not a prerelease (`1.0-1` is PEP 440 post),
/// as are the stable hyphen suffixes (`-post`, `-final`,
/// `-stable`, `-release`, `-ga`, `-lts`, `-sp1`, `-patch1`,
/// `-hotfix1`, `-bugfix1`, `-r1`, `-rev2`); a bare trailing
/// letter is a letter release (`3.8a`, `1.0m`), and build
/// metadata after `+` carries no prerelease meaning
/// (`1.0+beta`). A stable suffix never hides a later
/// prerelease segment (`1.0-lts-rc1`,
/// `1.0-release-candidate`); `release` alone stays stable.
/// Markers match a whole letter run, so `ea`/`cr` inside a
/// longer word (`1.0seal1`, `1.0cream1`) are not markers.
pub(crate) fn is_prerelease_shaped_version(version: &str) -> bool {
    const MARKERS: &[&str] = &[
        "alpha",
        "beta",
        "candidate",
        "releasecandidate",
        "preview",
        "snapshot",
        "prerelease",
        "milestone",
        "nightly",
        "earlyaccess",
        "rc",
        "cr",
        "ea",
        "dev",
        "pre",
    ];
    const STABLE_SUFFIXES: &[&str] = &[
        "post", "final", "stable", "release", "ga", "lts", "sp", "patch", "hotfix", "bugfix", "r",
        "rev",
    ];
    let version = strip_version_prefix(version.trim());
    // An epoch (`1:2.0`, `1!2.0`) is not part of the shape.
    let version = match version.split_once([':', '!']) {
        Some((epoch, rest)) if !epoch.is_empty() && epoch.bytes().all(|b| b.is_ascii_digit()) => {
            rest
        }
        _ => version,
    };
    // Build metadata after `+` is not a prerelease segment.
    let version = version.split('+').next().unwrap_or(version);
    let version = version.to_ascii_lowercase();
    if version.contains('~') {
        return true;
    }
    // A hyphen suffix carrying a word is a prerelease segment,
    // unless the word names a post/final release. A numeric
    // suffix (`1.0-1`) is a post-release.
    if let Some((_, suffix)) = version.split_once('-') {
        let word: String = suffix
            .chars()
            .take_while(|c| c.is_ascii_alphabetic())
            .collect();
        if !word.is_empty() && !STABLE_SUFFIXES.contains(&word.as_str()) {
            return true;
        }
    }
    // Marker segments, separated or attached: every letter
    // run in a segment is read (`1.0_beta2`, `1.0.preview1`,
    // `1.0rc1`, `1.0nightly`, `1.0-patch1rc1`), so a marker
    // behind a stable suffix or a digit run is not hidden.
    // The single-letter markers (`a`/`b`/`c` alpha/beta/
    // candidate, `m` milestone) need a following digit:
    // a bare trailing letter (`3.8a`, `1.0m`) is a letter
    // release.
    for segment in version.split(['.', '_', '-']) {
        let bytes = segment.as_bytes();
        let mut index = 0;
        while index < bytes.len() {
            if !bytes[index].is_ascii_alphabetic() {
                index += 1;
                continue;
            }
            let start = index;
            while index < bytes.len() && bytes[index].is_ascii_alphabetic() {
                index += 1;
            }
            let word = &segment[start..index];
            let followed_by_digit = index < bytes.len() && bytes[index].is_ascii_digit();
            if MARKERS.contains(&word)
                || (matches!(word, "a" | "b" | "c" | "m") && followed_by_digit)
            {
                return true;
            }
        }
    }
    false
}

/// True when `version` is a pre-release under PEP 440, or does not
/// parse as a PEP 440 version at all: classification fails closed,
/// so an empty or garbage version (`foo`, `1.0foo`) is never the
/// latest *stable* pick. Parsing is `pep440_rs`'s job: `1.0a` is
/// `1.0a0`, a dev segment is a pre-release even after a post
/// segment (`1.0.post1.dev1`), and the local segment after `+` is
/// metadata, so `1.0.0+beta.1` is a stable release, not a beta.
/// PyPI uses this check to pick the latest stable version; npm
/// and crates.io versions are SemVer and go through
/// `is_semver_prerelease_version` instead — the two grammars
/// disagree (`1.0-1` is a PEP 440 post-release but a SemVer
/// pre-release, `1.0.0.0` is PEP 440 but not SemVer), so each
/// registry is classified by its own grammar. RPM versions are
/// neither: they are only ordered (`crate::version::compare_versions`,
/// where `~` sorts before the release), never classified here.
pub fn is_prerelease_version(version: &str) -> bool {
    use std::str::FromStr;
    match pep440_rs::Version::from_str(version.trim()) {
        Ok(parsed) => parsed.any_prerelease(),
        Err(_) => true,
    }
}

/// Parse `version` as SemVer, or None when it does not parse:
/// any `-` suffix after the numeric core is a pre-release
/// (`2.0.0-1` included — SemVer has no PEP 440 post-release
/// exception), an attached suffix (`1.0beta`) and a `v` prefix
/// are not SemVer, and build metadata after `+` carries no
/// precedence. Parsing is the `semver` crate's job, which
/// requires the full `MAJOR.MINOR.PATCH` core; the legacy
/// partial cores npm still carries (`1`, `1.0`, with or without a
/// suffix) are padded to that shape first, so `1.0` stays a
/// stable legacy version and `1.0-beta` a pre-release. npm
/// classifies and orders by this parse; PyPI keeps the PEP 440
/// check.
pub(crate) fn parse_semver_version(version: &str) -> Option<semver::Version> {
    let version = version.trim();
    // Pad a one- or two-segment numeric core (`1`, `1.0`) to
    // `MAJOR.MINOR.PATCH` before the suffix; every other shape
    // goes to the parser as written and stands or falls there.
    let core_end = version.find(['-', '+']).unwrap_or(version.len());
    let (core, suffix) = version.split_at(core_end);
    // Count and validate the core in place: collecting the
    // segments into a Vec (and building the padding with
    // `repeat`) allocated on every version classified, most of
    // which need no padding at all. A short core pads only when
    // every segment is non-empty digits — the same strict shape
    // as before, so `01`, `1.` and `.1` still fail closed at
    // the parser instead of being laundered into stable.
    let segment_count = core.bytes().filter(|b| *b == b'.').count() + 1;
    // Only a short core can pad, so a full (or longer) core skips
    // the digit/empty-segment scan entirely and goes to the
    // parser as written.
    let numeric_core = segment_count <= 2
        && !core.is_empty()
        && core.bytes().all(|b| b.is_ascii_digit() || b == b'.')
        && !core.starts_with('.')
        && !core.ends_with('.')
        && !core.contains("..");
    let padded;
    let candidate = if numeric_core {
        padded = if segment_count == 1 {
            format!("{core}.0.0{suffix}")
        } else {
            format!("{core}.0{suffix}")
        };
        &padded
    } else {
        version
    };
    semver::Version::parse(candidate).ok()
}

/// True when `version` is a pre-release under SemVer, or does not
/// parse as one: classification fails closed, so an empty or
/// garbage version is never the latest *stable* pick.
pub fn is_semver_prerelease_version(version: &str) -> bool {
    match parse_semver_version(version) {
        Some(parsed) => !parsed.pre.is_empty(),
        None => true,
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
    fn trim_owned_reuses_the_allocation() {
        let unpadded = String::from("debian");
        let ptr = unpadded.as_ptr();
        let trimmed = trim_owned(unpadded);
        assert_eq!(trimmed, "debian");
        assert_eq!(trimmed.as_ptr(), ptr, "unpadded value keeps its buffer");
        assert_eq!(trim_owned(String::from("  tmux\t")), "tmux");
        assert_eq!(trim_owned(String::from("   ")), "");
        let padded = trim_owned(format!("{}tmux{}", " ".repeat(4096), " ".repeat(4096)));
        assert_eq!(padded, "tmux");
        assert!(padded.capacity() < 4096, "padded capacity is released");
        assert_eq!(trim_owned(String::new()), "");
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
            .candidate
            .unwrap();
        assert_eq!(confirmed.version, "2.0");
        assert_eq!(confirmed.collector, "repology");
    }

    #[test]
    fn prerelease_shaped_versions_classified() {
        for version in [
            "2.0-rc1",
            "2.0-alpha",
            "1.0rc1",
            "1.0_beta2",
            "1.0.preview1",
            "1.0a1",
            "2.0~rc1",
            "v2.1-dev",
            // Attached/separated milestone and nightly markers
            // are prereleases, like the spelled-out forms.
            "1.0m1",
            "1.0.0M1",
            "1.0.m1",
            "1.0.a1",
            "1.0nightly",
            "1.0.nightly20240101",
            "1.0-nightly",
            // A stable hyphen suffix does not hide a later
            // prerelease segment.
            "1.0-lts-rc1",
            "1.0-patch1-beta",
            "1.0-patch1rc1",
            "1.0-r1-rc1",
            "3.8b1",
            // Candidate / early-access markers, attached or
            // separated: `CR` is the JBoss-style candidate
            // release, `ea` early access. A stable `release`
            // segment does not hide a following `candidate`.
            "1.0.0.CR1",
            "1.0.0.CR",
            "1.0.cr1",
            "1.0candidate1",
            "1.0.0.candidate1",
            "1.0_candidate1",
            "1.0candidate",
            "1.0-release-candidate",
            "1.0-release-candidate1",
            "1.0releasecandidate1",
            "1.0ea1",
            "1.0.0.EA2",
            "1.0_ea1",
            "1.0ea",
            "1.0earlyaccess1",
            "1.0c1",
        ] {
            assert!(is_prerelease_shaped_version(version), "{version}");
        }
        // A numeric hyphen suffix is a PEP 440 post-release, a
        // bare trailing letter a letter release, and build
        // metadata carries no prerelease meaning.
        for version in [
            "2.0",
            "1.0-1",
            "1.0.post1",
            "3.8a",
            "1.0+beta",
            "1!2.0",
            // Stable hyphen suffixes are post/final-class
            // releases, not prereleases.
            "1.0-lts",
            "1.0-lts.1",
            "1.0-sp1",
            "1.0-patch1",
            "1.0-hotfix1",
            "1.0-bugfix1",
            "1.0-r1",
            "1.0-rev2",
            "1.0-final",
            "1.0-ga",
            // Bare trailing letters stay letter releases.
            "1.0m",
            "1.0.m",
            "3.8b",
            "1.0-lts1",
            "1.0-sp1.2",
            "1.0+nightly",
            // `release` alone is a stable suffix, and the
            // JBoss-style stable counterparts of `CR` stay
            // stable.
            "1.0-release",
            "1.0.0.GA",
            "1.0.0.SP1",
            "1.0.0.Final",
            // `ea`/`cr` inside a longer word are not markers:
            // the letter run must match exactly.
            "1.0cream1",
            "1.0scrap1",
            "1.0seal1",
            "1.0ear1",
            // Markers in build metadata carry no meaning, and
            // a bare trailing `c` is a letter release.
            "1.0+ea1",
            "1.0+candidate1",
            "3.8c",
        ] {
            assert!(!is_prerelease_shaped_version(version), "{version}");
        }
    }

    #[test]
    fn stable_candidate_tried_before_multi_source_prerelease() {
        // RPM order puts 2.0-rc1 after 2.0, so the multi-source
        // prerelease self-confirmed before the stable release
        // was tried. The stable candidate wins; the prerelease
        // confirms only when no stable candidate does.
        let candidates = vec![
            candidate("repology", "2.0-rc1", true),
            candidate("anitya", "2.0", false),
            candidate("distrowatch", "2.0", false),
        ];
        let confirmed = confirmed_candidate(&candidates, None, "foo", None)
            .candidate
            .unwrap();
        assert_eq!(confirmed.version, "2.0");
        // A newer prerelease does not outrank a stable release
        // either.
        let candidates = vec![
            candidate("repology", "2.1rc1", true),
            candidate("anitya", "2.0", false),
            candidate("distrowatch", "2.0", false),
        ];
        let confirmed = confirmed_candidate(&candidates, None, "foo", None)
            .candidate
            .unwrap();
        assert_eq!(confirmed.version, "2.0");
        // With no stable candidate confirming, the prerelease
        // still can: it is demoted, not dropped.
        let candidates = vec![candidate("repology", "2.0-rc1", true)];
        let confirmed = confirmed_candidate(&candidates, None, "foo", None)
            .candidate
            .unwrap();
        assert_eq!(confirmed.version, "2.0-rc1");
        // A PEP 440 post-release is stable-shaped and is not
        // demoted below the bare release.
        let candidates = vec![
            candidate("pypi", "1.0-1", false),
            candidate("anitya", "1.0-1", false),
            candidate("repology", "1.0", true),
        ];
        let confirmed = confirmed_candidate(&candidates, None, "foo", None)
            .candidate
            .unwrap();
        assert_eq!(confirmed.version, "1.0-1");
    }

    #[test]
    fn two_collectors_agreeing_confirms() {
        let candidates = vec![
            candidate("anitya", "2.0", false),
            candidate("distrowatch", "2.0", false),
        ];
        let confirmed = confirmed_candidate(&candidates, None, "foo", None)
            .candidate
            .unwrap();
        assert_eq!(confirmed.version, "2.0");
        // The primary (highest-priority) collector is the source.
        assert_eq!(confirmed.collector, "anitya");
    }

    #[test]
    fn stale_primary_does_not_suppress_agreeing_newer_secondaries() {
        // Repology is stale at 2.0 and unconfirmed on its own; the
        // newer secondaries agree on 2.1, so 2.1 confirms instead
        // of the primary suppressing the update.
        let candidates = vec![
            candidate("repology", "2.0", false),
            candidate("anitya", "2.1", false),
            candidate("pypi", "2.1", false),
        ];
        let confirmed = confirmed_candidate(&candidates, None, "foo", None)
            .candidate
            .unwrap();
        assert_eq!(confirmed.version, "2.1");
        assert_eq!(confirmed.collector, "anitya");
    }

    #[test]
    fn newest_confirmed_wins_over_older_multi_source() {
        // Descending order: a confirmed newer version wins even
        // when an older candidate would also confirm on its own.
        let candidates = vec![
            candidate("repology", "2.0", true),
            candidate("anitya", "2.1", false),
            candidate("pypi", "2.1", false),
        ];
        let confirmed = confirmed_candidate(&candidates, None, "foo", None)
            .candidate
            .unwrap();
        assert_eq!(confirmed.version, "2.1");
    }

    #[test]
    fn epoch_candidate_orders_above_plain_newer_version() {
        // Candidate ordering is epoch-aware like downstream
        // comparison: 1!1.0 is newer than 2.0, so the epoch
        // candidate is tried first and confirms by agreement
        // instead of the multi-source 2.0 winning by sort.
        let candidates = vec![
            candidate("repology", "2.0", true),
            candidate("pypi", "1!1.0", false),
            candidate("anitya", "1:1.0", false),
        ];
        let confirmed = confirmed_candidate(&candidates, None, "foo", None)
            .candidate
            .unwrap();
        assert_eq!(confirmed.version, "1!1.0");
        assert_eq!(confirmed.collector, "pypi");
    }

    #[test]
    fn unconfirmed_newest_falls_back_to_confirmed_older() {
        // A lone newer candidate does not confirm, but it does not
        // veto the older multi-source candidate either.
        let candidates = vec![
            candidate("repology", "2.0", true),
            candidate("anitya", "2.1", false),
        ];
        let confirmed = confirmed_candidate(&candidates, None, "foo", None)
            .candidate
            .unwrap();
        assert_eq!(confirmed.version, "2.0");
        assert_eq!(confirmed.collector, "repology");
    }

    #[test]
    fn upstream_confirms_newer_secondary_past_stale_primary() {
        use crate::http::FakeHttpClient;
        let http = FakeHttpClient::new().with(
            "https://api.github.com/repos/owner/foo/releases?per_page=100",
            r#"[{"tag_name": "v2.1", "draft": false, "prerelease": false}]"#,
        );
        let checker = upstream::GithubReleasesChecker::new(&http, "owner/foo");
        let candidates = vec![
            candidate("repology", "2.0", false),
            candidate("anitya", "2.1", false),
        ];
        let confirmed = confirmed_candidate(&candidates, Some(&checker), "foo", None)
            .candidate
            .unwrap();
        assert_eq!(confirmed.version, "2.1");
        assert_eq!(confirmed.collector, "anitya");
    }

    #[test]
    fn tag_filter_tries_lower_candidates_on_the_tracked_stream() {
        use crate::http::FakeHttpClient;
        // 2.1 exists only on the sibling stream; 2.0 is on the
        // tracked stream, so the lower candidate confirms.
        let http = FakeHttpClient::new().with(
            "https://api.github.com/repos/owner/rust/releases?per_page=100",
            r#"[{"tag_name": "rusty-v8-2.1", "draft": false, "prerelease": false}, {"tag_name": "rust-v2.0", "draft": false, "prerelease": false}]"#,
        );
        let checker = upstream::GithubReleasesChecker::new(&http, "owner/rust");
        let filter = upstream::TagFilter::Prefix("rust-v".to_string());
        let candidates = vec![
            candidate("repology", "2.1", true),
            candidate("anitya", "2.0", false),
        ];
        let confirmed = confirmed_candidate(&candidates, Some(&checker), "rust", Some(&filter))
            .candidate
            .unwrap();
        assert_eq!(confirmed.version, "2.0");
        assert_eq!(confirmed.collector, "anitya");
    }

    #[test]
    fn same_collector_twice_is_not_agreement() {
        let candidates = vec![
            candidate("anitya", "2.0", false),
            candidate("anitya", "2.0", false),
        ];
        assert_eq!(
            confirmed_candidate(&candidates, None, "foo", None),
            Confirmation {
                candidate: None,
                deferred_error: None,
                tag_rejected: None,
            }
        );
    }

    #[test]
    fn two_collectors_agreeing_on_a_v_prefixed_version_confirms() {
        // The agreement check strips a leading `v`/`V` from
        // both sides, like the upstream confirm does.
        for (primary, other) in [("v2.0", "2.0"), ("2.0", "V2.0")] {
            let candidates = vec![
                candidate("anitya", primary, false),
                candidate("distrowatch", other, false),
            ];
            let confirmed = confirmed_candidate(&candidates, None, "foo", None)
                .candidate
                .unwrap();
            // The confirmed version is normalized: downstream
            // comparisons read `2.0`, never the tag prefix.
            assert_eq!(confirmed.version, "2.0");
        }
    }

    #[test]
    fn single_non_multi_source_collector_does_not_confirm() {
        let candidates = vec![candidate("distrowatch", "2.0", false)];
        assert_eq!(
            confirmed_candidate(&candidates, None, "foo", None),
            Confirmation {
                candidate: None,
                deferred_error: None,
                tag_rejected: None,
            }
        );
    }

    #[test]
    fn no_candidates_means_none() {
        let candidates: Vec<Candidate> = vec![];
        assert_eq!(
            confirmed_candidate(&candidates, None, "foo", None),
            Confirmation {
                candidate: None,
                deferred_error: None,
                tag_rejected: None,
            }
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
        let confirmation = confirmed_candidate(&candidates, Some(&FailingUpstream), "foo", None);
        assert_eq!(confirmation.candidate, None);
        assert!(matches!(
            confirmation.deferred_error,
            Some(HttpError::Other(_))
        ));
    }

    /// Errors on 2.1, confirms 2.0, tagged or not.
    struct NewerErrorsUpstream;

    impl upstream::UpstreamChecker for NewerErrorsUpstream {
        fn confirm(&self, _package: &str, version: &str) -> Result<bool, HttpError> {
            if version == "2.1" {
                Err(HttpError::Other("garbage upstream body".to_string()))
            } else {
                Ok(true)
            }
        }

        fn confirm_tagged(
            &self,
            package: &str,
            version: &str,
            _filter: &upstream::TagFilter,
        ) -> Result<bool, HttpError> {
            self.confirm(package, version)
        }
    }

    #[test]
    fn upstream_error_on_lone_newer_does_not_veto_confirmed_older() {
        // The lone 2.1 reaches the upstream check and errors; the
        // older multi-source 2.0 confirms without it, so the error
        // is not a veto — but it rides back as the deferred error
        // instead of being dropped with the fallback.
        let candidates = vec![
            candidate("repology", "2.0", true),
            candidate("anitya", "2.1", false),
        ];
        let confirmation =
            confirmed_candidate(&candidates, Some(&NewerErrorsUpstream), "foo", None);
        let confirmed = confirmation.candidate.unwrap();
        assert_eq!(confirmed.version, "2.0");
        assert_eq!(confirmed.collector, "repology");
        assert!(matches!(
            confirmation.deferred_error,
            Some(HttpError::Other(_))
        ));
    }

    #[test]
    fn tag_upstream_error_on_newer_does_not_veto_confirmed_older() {
        // Tag track: the 2.1 check errors upstream, 2.0 is on the
        // tracked stream and confirms; the error rides back as
        // the deferred error, not dropped.
        let filter = upstream::TagFilter::Prefix("rust-v".to_string());
        let candidates = vec![
            candidate("repology", "2.1", true),
            candidate("anitya", "2.0", false),
        ];
        let confirmation = confirmed_candidate(
            &candidates,
            Some(&NewerErrorsUpstream),
            "rust",
            Some(&filter),
        );
        let confirmed = confirmation.candidate.unwrap();
        assert_eq!(confirmed.version, "2.0");
        assert_eq!(confirmed.collector, "anitya");
        assert!(matches!(
            confirmation.deferred_error,
            Some(HttpError::Other(_))
        ));
    }

    /// Errors on every version, naming it.
    struct AlwaysErrorsUpstream;

    impl upstream::UpstreamChecker for AlwaysErrorsUpstream {
        fn confirm(&self, _package: &str, version: &str) -> Result<bool, HttpError> {
            Err(HttpError::Other(format!(
                "garbage upstream body for {version}"
            )))
        }

        fn confirm_tagged(
            &self,
            package: &str,
            version: &str,
            _filter: &upstream::TagFilter,
        ) -> Result<bool, HttpError> {
            self.confirm(package, version)
        }
    }

    #[test]
    fn deferred_upstream_error_returns_when_nothing_confirms() {
        // Deferring is not swallowing: with no candidate confirming,
        // the first (newest) error returns, tagged or not.
        let candidates = vec![
            candidate("repology", "2.0", false),
            candidate("anitya", "2.1", false),
        ];
        let confirmation =
            confirmed_candidate(&candidates, Some(&AlwaysErrorsUpstream), "foo", None);
        assert_eq!(confirmation.candidate, None);
        let err = confirmation.deferred_error.unwrap();
        assert!(
            matches!(&err, HttpError::Other(message) if message.contains("2.1")),
            "{err:?}"
        );
        let filter = upstream::TagFilter::Prefix("rust-v".to_string());
        let confirmation = confirmed_candidate(
            &candidates,
            Some(&AlwaysErrorsUpstream),
            "foo",
            Some(&filter),
        );
        assert_eq!(confirmation.candidate, None);
        let err = confirmation.deferred_error.unwrap();
        assert!(
            matches!(&err, HttpError::Other(message) if message.contains("2.1")),
            "{err:?}"
        );
    }

    #[test]
    fn tag_filter_confirms_only_the_tracked_stream() {
        use crate::http::FakeHttpClient;
        // The sibling stream has 2.0; the tracked stream stops at 1.9.
        let http = FakeHttpClient::new().with(
            "https://api.github.com/repos/owner/rust/releases?per_page=100",
            r#"[{"tag_name": "rusty-v8-2.0", "draft": false, "prerelease": false}, {"tag_name": "rust-v1.9", "draft": false, "prerelease": false}]"#,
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
            Confirmation {
                candidate: None,
                deferred_error: None,
                tag_rejected: Some(candidate("repology", "2.0", true)),
            }
        );
        // The tracked stream does have 2.0: it confirms.
        let http = FakeHttpClient::new().with(
            "https://api.github.com/repos/owner/rust/releases?per_page=100",
            r#"[{"tag_name": "rusty-v8-2.0", "draft": false, "prerelease": false}, {"tag_name": "rust-v2.0", "draft": false, "prerelease": false}]"#,
        );
        let checker = upstream::GithubReleasesChecker::new(&http, "owner/rust");
        assert_eq!(
            confirmed_candidate(&candidates, Some(&checker), "rust", Some(&filter))
                .candidate
                .unwrap()
                .version,
            "2.0"
        );
    }

    #[test]
    fn tag_rejected_rides_back_when_older_candidate_confirms() {
        use crate::http::FakeHttpClient;
        // 2.0 is not on the tracked stream, 1.9 is: the fallback
        // confirms and the passed-over 2.0 rides back with it, so
        // the caller can name the suppression even when the
        // fallback needs no update.
        let http = FakeHttpClient::new().with(
            "https://api.github.com/repos/owner/rust/releases?per_page=100",
            r#"[{"tag_name": "rusty-v8-2.0", "draft": false, "prerelease": false}, {"tag_name": "rust-v1.9", "draft": false, "prerelease": false}]"#,
        );
        let checker = upstream::GithubReleasesChecker::new(&http, "owner/rust");
        let filter = upstream::TagFilter::Prefix("rust-v".to_string());
        let candidates = vec![
            candidate("repology", "2.0", true),
            candidate("anitya", "1.9", false),
        ];
        assert_eq!(
            confirmed_candidate(&candidates, Some(&checker), "rust", Some(&filter)),
            Confirmation {
                candidate: Some(candidate("anitya", "1.9", false)),
                deferred_error: None,
                tag_rejected: Some(candidate("repology", "2.0", true)),
            }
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
            Confirmation {
                candidate: None,
                deferred_error: None,
                tag_rejected: None,
            }
        );
    }

    #[test]
    fn tag_regex_filter_matches_the_stream() {
        use crate::http::FakeHttpClient;
        let http = FakeHttpClient::new().with(
            "https://api.github.com/repos/owner/rust/releases?per_page=100",
            r#"[{"tag_name": "rust-v2.0", "draft": false, "prerelease": false}]"#,
        );
        let checker = upstream::GithubReleasesChecker::new(&http, "owner/rust");
        let candidates = vec![candidate("repology", "2.0", true)];
        let filter = upstream::TagFilter::Regex(regex::Regex::new("^rust-v").unwrap());
        assert_eq!(
            confirmed_candidate(&candidates, Some(&checker), "rust", Some(&filter))
                .candidate
                .unwrap()
                .version,
            "2.0"
        );
        // A regex that consumes the version matches nothing: the
        // version follows the match, so `^rust-v2` leaves `.0`.
        let filter = upstream::TagFilter::Regex(regex::Regex::new("^rust-v2").unwrap());
        assert_eq!(
            confirmed_candidate(&candidates, Some(&checker), "rust", Some(&filter)),
            Confirmation {
                candidate: None,
                deferred_error: None,
                tag_rejected: Some(candidate("repology", "2.0", true)),
            }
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

    #[test]
    fn prerelease_versions_detected() {
        // Semver dash pre-releases.
        assert!(is_prerelease_version("2.0.0-beta.1"));
        assert!(is_prerelease_version("1.0.0-rc.1"));
        assert!(is_prerelease_version("3.0.0-alpha"));
        assert!(is_prerelease_version("1.0.0-next.0"));
        // Separator-delimited keywords and PEP 440 suffixes.
        assert!(is_prerelease_version("1.0.rc1"));
        assert!(is_prerelease_version("1.0_beta"));
        assert!(is_prerelease_version("2.0~dev"));
        assert!(is_prerelease_version("1.2rc1"));
        assert!(is_prerelease_version("1.2a1"));
        assert!(is_prerelease_version("2.0b3"));
        // Separator-delimited PEP 440 pre-release forms.
        assert!(is_prerelease_version("1.0.a1"));
        assert!(is_prerelease_version("1.0_a1"));
        assert!(is_prerelease_version("1.0.b3"));
        assert!(is_prerelease_version("1.0.preview1"));
        assert!(is_prerelease_version("1.0c1"));
        // A PEP 440 post-release (`-` + digits) is newer than the
        // base version, not a pre-release.
        assert!(!is_prerelease_version("1.0-1"));
        // Build metadata is not a pre-release: `+beta.1` is a
        // stable release with metadata, not a beta — and a real
        // pre-release before the `+` still counts.
        assert!(!is_prerelease_version("1.0.0+beta.1"));
        assert!(!is_prerelease_version("1.0.0+rc.1"));
        // The strip itself needs a dotted keyword in the
        // metadata: `+beta.1` reads stable either way (the `+`
        // joins the token), but `+build.rc1` only reads stable
        // with the strip — without it the token scan sees `rc1`.
        assert!(!is_prerelease_version("1.0.0+build.rc1"));
        assert!(!is_prerelease_version("1.0.0+build.beta.2"));
        assert!(is_prerelease_version("1.0.0-alpha.1+build"));
        // Stable versions stay stable.
        assert!(!is_prerelease_version("1.0"));
        assert!(!is_prerelease_version("2.0.1"));
        assert!(!is_prerelease_version("0.12"));
        assert!(!is_prerelease_version("1.0.0"));
        assert!(!is_prerelease_version("1.0+build"));
        assert!(is_prerelease_version(""));
    }

    #[test]
    fn semver_numeric_post_release_is_prerelease() {
        // SemVer has no post-release exception: `2.0.0-1` is a
        // pre-release there, while PEP 440 still treats `1.0-1`
        // as a post-release (see `prerelease_versions_detected`).
        assert!(is_semver_prerelease_version("2.0.0-1"));
        assert!(is_semver_prerelease_version("1.0-1"));
        assert!(is_semver_prerelease_version("2.0.0-beta.1"));
        // Build metadata is not a pre-release under SemVer
        // either; a real pre-release before the `+` still counts.
        assert!(!is_semver_prerelease_version("2.0.0+beta.1"));
        // Same strip pin as the PEP 440 test above: a dotted
        // keyword in the metadata must not read as a pre-release.
        assert!(!is_semver_prerelease_version("2.0.0+build.rc1"));
        assert!(is_semver_prerelease_version("2.0.0-beta.1+build"));
        assert!(!is_semver_prerelease_version("2.0.0"));
        assert!(!is_semver_prerelease_version("1"));
        assert!(!is_semver_prerelease_version("1.0"));
        assert!(is_semver_prerelease_version(""));
        // Malformed cores are never padded into stable: short
        // cores with empty segments or leading zeros, and full
        // cores the parser rejects, all fail closed.
        for version in ["01", "1.", ".1", "1..0", "01.0.0", "1.0.0.0", "1..0.0"] {
            assert!(is_semver_prerelease_version(version), "{version:?}");
        }
    }

    #[test]
    fn unparsable_versions_are_never_stable() {
        // Fail closed: a version with no numeric core, an unknown
        // suffix, or nothing at all is not a stable release — it
        // must never win the latest-stable pick.
        for version in ["", "foo", "not-a-version", "1.0foo", "1.0.0.0x"] {
            assert!(is_prerelease_version(version), "{version:?} PEP 440");
        }
        for version in ["", "foo", "1.0beta", "v1.0.0"] {
            assert!(is_semver_prerelease_version(version), "{version:?} SemVer");
        }
        // PEP 440 forms the keyword scan missed: a bare `a`/`b`/`c`
        // suffix is a pre-release with implicit number 0, and a
        // dev segment after a post-release is still a pre-release.
        assert!(is_prerelease_version("1.0a"));
        assert!(is_prerelease_version("1.0b"));
        assert!(is_prerelease_version("1.0.dev"));
        assert!(is_prerelease_version("1.0.post1.dev1"));
        assert!(is_prerelease_version("1.0a1.post1.dev1"));
        // Repeated or mixed post segments are not PEP 440: an
        // explicit `.postN` and an implicit `-N` are the same
        // segment, so at most one of either may appear. `~` is
        // not a PEP 440 separator at all.
        for version in [
            "1.0-1-2",
            "1.0.post1.post2",
            "1.0-1.post2",
            "1.0.post1-2",
            "1.0~post1",
            "1.0a1a2",
            "1.0.dev1.dev2",
            "1.0.dev1.post1",
        ] {
            assert!(is_prerelease_version(version), "{version:?} PEP 440");
        }
        // One pre, one post and one dev segment, in that order,
        // is the accepted shape.
        assert!(is_prerelease_version("1.0a1.post1"));
        assert!(is_prerelease_version("1.0a1.dev1"));
        // Post-releases and epochs stay stable.
        assert!(!is_prerelease_version("1.0.post1"));
        assert!(!is_prerelease_version("1!2.0"));
        assert!(is_prerelease_version("1!2.0a1"));
        assert!(!is_prerelease_version("v1.0.1"));
    }

    #[test]
    fn version_library_classification_corpus() {
        // PEP 440 (PyPI): pre/dev segments are pre-releases even
        // combined with post/local segments; a post or local
        // segment alone stays stable; anything the grammar does
        // not accept fails closed.
        for version in [
            "1.0a",
            "1.0.dev",
            "1.0a1.post1.dev1",
            "1.0.post1.dev1",
            "1.0b2.post345.dev456",
            "1.0rc1+local",
            "",
            "foo",
            "1.0foo",
            "1.0+build..x",
            "1.0+",
            "1.0..1",
            "999999999999999999999!1.0",
            "1.0min0",
            "1.0~rc1",
        ] {
            assert!(is_prerelease_version(version), "{version:?} PEP 440");
        }
        for version in [
            "1.0",
            "1.0.post1",
            "1.0-1",
            "1!2.0",
            "v1.0.1",
            "1.0+build.rc1",
            "01.0",
            // Four release segments are ordinary PEP 440.
            "1.0.0.0",
        ] {
            assert!(!is_prerelease_version(version), "{version:?} PEP 440");
        }
        // SemVer (npm/crates.io): a `-` suffix is a pre-release,
        // build metadata is not, and anything outside the
        // grammar fails closed — including the four-segment
        // and leading-zero cores PEP 440 accepts above. The
        // legacy partial cores npm still carries (`1`, `1.0`)
        // stay stable, with their suffixes classified too.
        for version in [
            "2.0.0-1",
            "2.0.0-beta.1",
            "1.0-beta",
            "1-beta",
            "",
            "foo",
            "v1.0.0",
            "1.0beta",
            "1.0.0.0",
            "01.0.0",
            "1.0.0-01",
            "1.0.0-alpha..1",
            "1.0.0-alpha_1",
            "1.0.0+",
            "1.0.0+build..x",
            "999999999999999999999.0.0",
        ] {
            assert!(is_semver_prerelease_version(version), "{version:?} SemVer");
        }
        for version in [
            "2.0.0",
            "1.0",
            "1",
            "1.0+build",
            "1+build",
            "2.0.0+build.rc1",
            " 2.0.0 ",
        ] {
            assert!(!is_semver_prerelease_version(version), "{version:?} SemVer");
        }
    }

    #[test]
    fn mixed_case_pep440_markers_classified() {
        // PEP 440 markers are case-insensitive: PyPI carries
        // `1.0RC1`-style spellings, and the registry classifier
        // must read them by marker, not by case — a mixed-case
        // post-release stays stable, a mixed-case pre/dev
        // segment stays a pre-release even beside a post or
        // local segment.
        for version in [
            "1.0A1",
            "1.0Alpha1",
            "1.0B2",
            "1.0Beta2",
            "1.0C1",
            "1.0RC1",
            "1.0Rc1",
            "1.0Preview1",
            "1.0Pre1",
            "1.0.Dev1",
            "1.0DEV1",
            "1.0a1.Dev1",
            "1.0Post1.Dev1",
            "1.0A1.Post1",
            "1.0Alpha1POST1",
            "1.0RC1+Local",
            "1!2.0RC1",
        ] {
            assert!(is_prerelease_version(version), "{version:?} PEP 440");
        }
        for version in [
            "1.0Post1",
            "1.0POST1",
            "1.0.Post1",
            "1.0-Post1",
            "1.0Rev1",
            "1.0R1",
            "1.0+Beta.1",
            "V1.0.1",
        ] {
            assert!(!is_prerelease_version(version), "{version:?} PEP 440");
        }
    }

    #[test]
    fn semver_short_core_padding_stays_strict() {
        // Padding a legacy short core must not launder a
        // malformed one into a stable version: leading zeros,
        // empty segments and attached suffixes fail closed,
        // with or without a pre-release/build suffix.
        for version in [
            "01", "01.0", "1.01", "1.", ".1", "1..0", "1a", "1.0beta", "01-beta", "1.-beta",
            "1.0-", "1+",
        ] {
            assert!(is_semver_prerelease_version(version), "{version:?} SemVer");
        }
        for version in ["1", "1.0", "1+build", "1.0+build"] {
            assert!(!is_semver_prerelease_version(version), "{version:?} SemVer");
        }
        assert!(is_semver_prerelease_version("1-beta"));
        assert!(is_semver_prerelease_version("1.0-beta"));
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

        fn latest_version(&self, _package: &str) -> Result<VersionOutcome, HttpError> {
            if self.not_found {
                Err(HttpError::NotFound("http status: 404".to_string()))
            } else {
                Err(HttpError::Other("http status: 500".to_string()))
            }
        }
    }

    // A fake collector returning one canned candidate version,
    // so the collector-boundary sanity check is pinned without
    // network, whichever collector produced the version.
    struct CannedCollector {
        version: String,
    }

    impl Collector for CannedCollector {
        fn name(&self) -> &'static str {
            "canned"
        }

        fn latest_version(&self, _package: &str) -> Result<VersionOutcome, HttpError> {
            Ok(VersionOutcome::Found(Candidate {
                collector: "canned",
                version: self.version.clone(),
                multi_source: true,
            }))
        }
    }

    #[test]
    fn collect_outcomes_rejects_insane_candidate_versions() {
        // A candidate is written into specs, URLs and queue
        // items downstream: whitespace, control characters, a
        // macro `%`, a path separator, a shell/spec/URL
        // metacharacter, a colon that is not an epoch
        // separator, an epoch past u64, a version with no
        // alphanumeric character, an empty version or a
        // version past the cap is a garbage answer and reads
        // Lost, never a candidate -- even multi-source.
        for version in [
            "",
            " 1.0",
            "1.0 ",
            "1.0 2",
            "1.0\nVersion: 9.9",
            "1.0\t",
            "1.0\u{7}",
            "1.0\u{7f}",
            "1.0\u{a0}",
            "1.0%{version}",
            "1.0/foo",
            "1.0;evil",
            "1.0$(evil)",
            "1.0&evil",
            "1.0|evil",
            "1.0<evil>",
            "1.0#evil",
            "1.0?evil=1",
            "1.0*",
            "1.0,2",
            "1.0@evil",
            "1.0!evil",
            "1!1!1.0",
            "18446744073709551616!1.0",
            "1!1:1.0",
            "1.0[evil]",
            "1.0{evil}",
            "foo:1.0",
            "1:2:3",
            ":1.0",
            "1:",
            "1.0:2",
            "18446744073709551616:1.0",
            "...",
            "---",
            "~",
            "^",
            "1.0\\foo",
        ] {
            let collectors: Vec<Box<dyn Collector + '_>> = vec![Box::new(CannedCollector {
                version: version.to_string(),
            })];
            let (candidates, outcomes) = collect_outcomes("foo", &collectors);
            assert!(candidates.is_empty(), "{version:?} must not candidate");
            assert!(
                matches!(outcomes[0].read, CollectorRead::Lost(_)),
                "{version:?} read as {:?}, not Lost",
                outcomes[0].read
            );
        }
        let collectors: Vec<Box<dyn Collector + '_>> = vec![Box::new(CannedCollector {
            version: "1".repeat(257),
        })];
        let (candidates, outcomes) = collect_outcomes("foo", &collectors);
        assert!(candidates.is_empty(), "257-byte version must not candidate");
        assert!(matches!(outcomes[0].read, CollectorRead::Lost(_)));
        // Hyphen, epoch colon, plus and tilde are version
        // spelling, not insanity; the cap itself fits.
        for version in [
            "1.0".to_string(),
            "2:1.0-1".to_string(),
            "1.0+git1".to_string(),
            "1.0~rc1".to_string(),
            "1.0^git1".to_string(),
            "v2.0".to_string(),
            "18446744073709551615:1.0".to_string(),
            "2:1.0~rc1+git_1".to_string(),
            "1!1.0".to_string(),
            "1".repeat(256),
        ] {
            let collectors: Vec<Box<dyn Collector + '_>> = vec![Box::new(CannedCollector {
                version: version.clone(),
            })];
            let (candidates, outcomes) = collect_outcomes("foo", &collectors);
            assert_eq!(candidates.len(), 1, "{version:?} must candidate");
            assert_eq!(candidates[0].version, version);
            assert_eq!(outcomes[0].read, CollectorRead::Ok);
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
        // (Repology, PyPI, npm, crates.io): a 404 from Anitya means its endpoint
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
        // PyPI maps its own 404 to NotFound, like Repology: an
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
    fn collect_outcomes_maps_npm_and_crates_404_to_not_found() {
        // npm and crates.io map their own 404 to NotFound, like PyPI
        // and Repology: an unknown package reads NotFound, not Lost.
        use crate::http::FakeHttpClient;
        let http = FakeHttpClient::new()
            .with_status("https://registry.npmjs.org/unknown-pkg", 404, "not found")
            .with_status(
                "https://index.crates.io/un/kn/unknown-pkg",
                404,
                "not found",
            );
        let collectors: Vec<Box<dyn Collector + '_>> = vec![
            Box::new(npm::NpmCollector::new(&http)),
            Box::new(crates::CratesCollector::new(&http)),
        ];
        let (candidates, outcomes) = collect_outcomes("unknown-pkg", &collectors);
        assert!(candidates.is_empty());
        assert_eq!(
            outcomes,
            vec![
                CollectorOutcome {
                    name: "npm",
                    read: CollectorRead::NotFound,
                },
                CollectorOutcome {
                    name: "crates",
                    read: CollectorRead::NotFound,
                },
            ]
        );
    }

    #[test]
    fn collect_outcomes_maps_prerelease_only_npm_to_no_stable() {
        // A prerelease-only packument is present-but-no-stable, not
        // a miss: the outcome must carry that distinction through
        // the collection boundary, or the watcher cannot veto the
        // fallback to another source.
        use crate::http::FakeHttpClient;
        let http = FakeHttpClient::new().with(
            "https://registry.npmjs.org/foo",
            r#"{"name": "foo", "dist-tags": {"latest": "3.0.0-beta.1"}, "versions": {"3.0.0-beta.1": {}}, "time": {"3.0.0-beta.1": "2024-06-01T00:00:00Z"}}"#,
        );
        let collectors: Vec<Box<dyn Collector + '_>> =
            vec![Box::new(npm::NpmCollector::new(&http))];
        let (candidates, outcomes) = collect_outcomes("foo", &collectors);
        assert!(candidates.is_empty());
        assert_eq!(
            outcomes,
            vec![CollectorOutcome {
                name: "npm",
                read: CollectorRead::NoStable,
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
            "https://release-monitoring.org/api/v2/projects/?name=foo&items_per_page=250",
            "not json",
        );
        let collectors: Vec<Box<dyn Collector + '_>> =
            vec![Box::new(anitya::AnityaCollector::new(&http))];
        let (candidates, outcomes) = collect_outcomes("foo", &collectors);
        // The URL actually fetched: a canned garbage body for the
        // right URL must not mask a collector querying the wrong one.
        assert_eq!(
            http.gets(),
            vec![
                "https://release-monitoring.org/api/v2/projects/?name=foo&items_per_page=250"
                    .to_string()
            ]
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
            "https://release-monitoring.org/api/v2/projects/?name=foo&items_per_page=250",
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
            vec![
                "https://release-monitoring.org/api/v2/projects/?name=foo&items_per_page=250"
                    .to_string()
            ]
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
