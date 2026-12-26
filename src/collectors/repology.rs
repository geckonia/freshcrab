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
//! Rate limit: 1 request per second, a daily cap well under the
//! ~1000/day block threshold, and a 429 block for the rest of the
//! day — enforced by a shared limiter in the client
//! (`RepologyClient`), never by callers, so no collection path can
//! pace around it. When the API is unavailable, capped, or
//! blocked, the daily database dump answers instead
//! (`RepologyDump`): the dump is streamed and parsed, never
//! restored to PostgreSQL. A lookup never starts that
//! multi-GB download or scan by default — it answers only
//! from the prefetched dump map and otherwise fails closed
//! as deferred, and the daemon's background prefetch
//! downloads and scans outside the poll cycle; only an
//! operator-invoked one-shot check opts in to downloading
//! inline. Every request identifies itself with a
//! User-Agent linking to the project repository (see `crate::http`).
//!
//! Repology refuses that agent: any `User-Agent`
//! containing the lowercase client name `freshcrab`, or a
//! parenthesised URL, answers 403, while `outdated-check/1.0` and
//! a Mozilla agent answer 200 from the same hosts. The agent is
//! kept as-is — DistroWatch requires the corrected form, and
//! Repology's own terms require a descriptive agent — so the API
//! path is expected to 403 (which reads as
//! [`HttpError::Forbidden`], blocks the API for the rest of
//! the day like a 429, and falls back to the dump) and the
//! dump is the live path until Repology unblocks the client
//! name. Do not rename or re-case the client to dodge the
//! block.

use crate::collectors::repology_dump::RepologyDump;

use crate::collectors::repology_limiter::{DAILY_CAP, MIN_INTERVAL, RepologyLimiter};
use crate::collectors::{
    Candidate, Collector, VersionOutcome, encode_path, is_prerelease_shaped_version,
};
use crate::http::{HttpClient, HttpError};
use crate::version::{compare_versions, strip_version_prefix, versions_equal};
use serde::Deserialize;
use std::path::PathBuf;
use std::time::Duration;

/// The dump handle for a state dir under a startup
/// namespace: shadow downloads land in `repology.dry-run/`
/// with the live dump read through, live downloads land
/// beside the queue file. Deferred by default; the daemon
/// shares one handle across cycles and its background
/// prefetch thread.
pub fn dump_for_state_dir<'a>(
    http: &'a dyn HttpClient,
    dir: PathBuf,
    namespace_shadow: bool,
) -> RepologyDump<'a> {
    if namespace_shadow {
        let shadow = crate::dry_run::shadow_dir_path(&dir, "repology", true);
        RepologyDump::shadow(http, dir, shadow)
    } else {
        RepologyDump::new(http, Some(dir))
    }
}

pub const REPOLOGY_API: &str = "https://repology.org/api/v1";

/// Statuses that denote a real release (used for the fallback max).
const RELEASE_STATUSES: &[&str] = &["newest", "unique", "outdated", "legacy", "rolling"];

/// Every status Repology reports. A present status outside
/// this set is a shape change: the entry could be a new
/// release class the candidate rules do not know, so the read
/// is Lost instead of silently ignoring it (or counting it).
/// A missing, null, or empty status is a missing field, like
/// a missing version: the entry drops out and the usable
/// entries still read.
const KNOWN_STATUSES: &[&str] = &[
    "newest",
    "devel",
    "unique",
    "outdated",
    "legacy",
    "rolling",
    "noscheme",
    "incorrect",
    "untrusted",
    "ignored",
];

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
    // Defaulted like `version`: a missing, null, or empty
    // status drops the entry out of every tier instead of
    // failing the whole read as an unknown status.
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
    // Fields are normalized once, here, at parse: compare_versions
    // does not ignore trailing separators, so a padded version
    // would fail equality against the trimmed best and drop a
    // distinct repo, a padded status would miss `newest`, and
    // the same repo padded and unpadded would count as two
    // sources. A `v`/`V` tag prefix is the same class: `v2.0`
    // in one repo and `2.0` in another name one release, and
    // the raw compare reads them as different versions, so
    // the two repos never counted as one best version.
    // Normalizing at every compare instead kept producing a
    // new unnormalized compare each round; a field entering
    // the collector is normalized once, and every compare
    // below reads the normalized value.
    for package in &mut packages {
        package.repo = crate::collectors::trim_owned(std::mem::take(&mut package.repo));
        let version = crate::collectors::trim_owned(std::mem::take(&mut package.version));
        package.version = strip_version_prefix(&version).to_string();
        package.status = crate::collectors::trim_owned(std::mem::take(&mut package.status));
    }
    if packages.is_empty() {
        return Ok(None);
    }
    if let Some(package) = packages.iter().find(|package| {
        !package.status.is_empty() && !KNOWN_STATUSES.contains(&package.status.as_str())
    }) {
        return Err(HttpError::Other(format!(
            "invalid Repology response: unknown status {:?}",
            package.status
        )));
    }

    // Prefer the highest stable-shaped version among `newest`
    // entries — but only as multi-source when at least two
    // distinct repos report that version. A single `newest`
    // entry is a max, not a consensus: one inflated repo entry
    // confirms only with another source. With a single newest
    // repo the candidate is returned as not-multi-source, so
    // the confirmation rule falls through to agreement with
    // another collector or to the direct upstream check.
    // A prerelease-shaped `newest` (`2.0-rc1` in two repos)
    // never outranks a stable release: stable tiers are tried
    // first — stable `newest`, then stable release statuses —
    // and a prerelease-shaped candidate is emitted only when
    // no stable version is reported at all, demoted again in
    // `confirmed_candidate` against other collectors' stable
    // candidates.
    let newest: Vec<&RepologyPackage> = packages.iter().filter(|p| p.status == "newest").collect();
    let release: Vec<&RepologyPackage> = packages
        .iter()
        .filter(|p| RELEASE_STATUSES.contains(&p.status.as_str()))
        .collect();
    // The third tuple element names the tier kind explicitly:
    // only `newest` tiers can self-confirm. Deriving that from
    // the tier vector's address would silently disable
    // multi-source confirmation if a tier were ever copied.
    for (tier, stable_only, is_newest) in [
        (&newest, true, true),
        (&release, true, false),
        (&newest, false, true),
        (&release, false, false),
    ] {
        let entries: Vec<&RepologyPackage> = tier
            .iter()
            .copied()
            .filter(|p| !stable_only || !is_prerelease_shaped_version(&p.version))
            .collect();
        let Some(best) = max_version(&entries) else {
            continue;
        };
        // Versions are normalized at parse, so this compare reads
        // the normalized values: a padded newest entry matches the
        // best and keeps its repo, preserving self-confirmation.
        // An empty repo is not a source: an explicit null reads as
        // "" through `null_as_default`, and counting it would let
        // one real newest plus one null-repo newest self-confirm
        // on a single real source, so empty repos are filtered
        // before counting, the same way empty versions are
        // filtered in `max_version`. Repo identity folds case:
        // `Debian` and `debian` are one repo, not two sources.
        // Only the `newest` tiers can be multi-source; a release
        // fallback candidate never self-confirms.
        let multi_source = is_newest && {
            let repos: std::collections::HashSet<String> = entries
                .iter()
                .filter(|p| versions_equal(&p.version, &best))
                .filter(|p| !p.repo.is_empty())
                .map(|p| p.repo.to_ascii_lowercase())
                .collect();
            repos.len() >= 2
        };
        return Ok(Some(Candidate {
            collector: "repology",
            version: best,
            multi_source,
        }));
    }
    Ok(None)
}

/// The highest version (by RPM comparison) in the list, or None.
/// An empty version is not a version: it is skipped, like the
/// other collectors map an empty best to None — an all-empty
/// newest must never confirm as a self-confirming empty
/// candidate that shadows real candidates. Spellings of one
/// release keep the higher RPM ordering (`2.0.0` over `2.0`);
/// a compare-equal spelling breaks the tie lexicographically,
/// the same selection the dump aggregation makes, so the
/// retained spelling never depends on entry order.
fn max_version(packages: &[&RepologyPackage]) -> Option<String> {
    packages
        .iter()
        .map(|p| p.version.as_str())
        .filter(|version| !version.is_empty())
        .max_by(|a, b| compare_versions(a, b).then_with(|| a.cmp(b)))
        .map(str::to_string)
}

/// The Repology API client: every request goes through the shared
/// limiter, so no caller can bypass pacing by constructing a fresh
/// collector — a per-instance `Cell<Instant>` pace would never
/// engage on the sequential path, which builds a collector per
/// package. The limiter enforces the terms (1 request/second, a
/// daily cap well under the ~1000/day block threshold) and marks
/// the API blocked for the rest of the day after a 429.
pub struct RepologyClient<'a> {
    http: &'a dyn HttpClient,
    limiter: RepologyLimiter,
}

impl<'a> RepologyClient<'a> {
    pub fn new(http: &'a dyn HttpClient) -> Self {
        RepologyClient {
            http,
            limiter: RepologyLimiter::new(MIN_INTERVAL, DAILY_CAP, None),
        }
    }

    pub fn with_limiter(http: &'a dyn HttpClient, limiter: RepologyLimiter) -> Self {
        RepologyClient { http, limiter }
    }

    pub fn http(&self) -> &'a dyn HttpClient {
        self.http
    }

    pub fn limiter(&self) -> &RepologyLimiter {
        &self.limiter
    }

    pub fn get_project(&self, package: &str) -> Result<String, HttpError> {
        // The permit is held across the GET and its response
        // handling: a second request cannot start — and so cannot
        // overlap the first — before the first's 429 is recorded.
        let _permit = self.limiter.acquire()?;
        let url = format!("{REPOLOGY_API}/project/{}", encode_path(package));
        match self.http.get(&url) {
            Ok(body) => Ok(body),
            // A 429 and a 403 both block the API for the rest
            // of the day: the 403 is a client-name refusal, so
            // re-asking per package only burns the 1 req/s
            // pacing and the daily cap for a known answer.
            Err(error) if error.is_rate_limited() || error.is_forbidden() => {
                self.limiter.record_rate_limited();
                Err(error)
            }
            Err(error) => Err(error),
        }
    }
}

pub struct RepologyCollector<'a> {
    client: RepologyClient<'a>,
    dump: RepologyDump<'a>,
}

impl<'a> RepologyCollector<'a> {
    /// A collector with its own limiter and a disabled dump
    /// fallback (no state dir): the shape one-shot reads and
    /// tests use.
    pub fn new(http: &'a dyn HttpClient) -> Self {
        RepologyCollector {
            client: RepologyClient::new(http),
            dump: RepologyDump::new(http, None),
        }
    }

    /// A collector with a custom minimum interval between requests
    /// (used by the tests to disable pacing).
    pub fn with_interval(http: &'a dyn HttpClient, min_interval: Duration) -> Self {
        RepologyCollector {
            client: RepologyClient::with_limiter(
                http,
                RepologyLimiter::new(min_interval, DAILY_CAP, None),
            ),
            dump: RepologyDump::new(http, None),
        }
    }

    /// Share one limiter and one dump cache across collectors: the
    /// sequential path builds a collector per package, and the
    /// per-package collectors must pace and fall back through the
    /// same handles as the template they came from.
    pub fn with_shared(
        http: &'a dyn HttpClient,
        limiter: RepologyLimiter,
        dump: RepologyDump<'a>,
    ) -> Self {
        RepologyCollector {
            client: RepologyClient::with_limiter(http, limiter),
            dump,
        }
    }

    /// The shared handles, for the per-package collectors the
    /// sequential path builds.
    pub fn shared(&self) -> (RepologyLimiter, RepologyDump<'a>) {
        (self.client.limiter.clone(), self.dump.clone())
    }

    /// Point this collector's limiter and dump fallback at a state
    /// dir (beside the queue file): the daily count and the dump
    /// cache live there, so both survive restarts.
    pub fn with_state_dir(&mut self, dir: PathBuf) {
        let http = self.client.http();
        self.client =
            RepologyClient::with_limiter(http, RepologyLimiter::production(Some(dir.clone())));
        self.dump = RepologyDump::new(http, Some(dir));
    }

    /// Dry-run state: limiter counter/block and dump downloads go
    /// to `<dir>/repology.dry-run/`; a fresh live dump is read
    /// through read-only. Live limiter/dump files are never
    /// written, removed, or renamed.
    pub fn with_shadow_state_dir(&mut self, dir: PathBuf) {
        let http = self.client.http();
        let shadow = crate::dry_run::shadow_dir_path(&dir, "repology", true);
        self.client = RepologyClient::with_limiter(
            http,
            RepologyLimiter::production_shadow(dir.clone(), shadow.clone()),
        );
        self.dump = RepologyDump::shadow(http, dir, shadow);
    }

    /// Gate/namespace mismatch state (dry gate over the live
    /// namespace after a reload flip): Repology reads through
    /// the live counter and dump read-only and writes neither
    /// namespace — the shadow preview persists only after a
    /// restart opens the shadow namespace.
    pub fn with_read_only_state_dir(&mut self, dir: PathBuf) {
        let http = self.client.http();
        self.client =
            RepologyClient::with_limiter(http, RepologyLimiter::production_read_only(dir.clone()));
        self.dump = RepologyDump::read_only(http, dir);
    }

    /// Opt in to downloading the dump inside a lookup: the
    /// operator-invoked one-shot check only. The daemon
    /// never opts in — its poll-cycle lookups defer to the
    /// background prefetch.
    pub fn allow_inline_download(&mut self) {
        self.dump = self.dump.clone().allow_inline_download();
    }

    /// The dump download policy this collector's lookups
    /// run under: deferred for daemon cycles, inline only
    /// for the operator-invoked one-shot check.
    pub fn dump_download_policy(&self) -> crate::collectors::repology_dump::DumpDownloadPolicy {
        self.dump.policy()
    }

    /// A collector over a shared dump handle (the daemon's,
    /// warmed by its background prefetch) with the limiter
    /// for the current gate/namespace pairing: a mismatch
    /// reads the live counter and dump read-only, sharing
    /// the warmed map; a match uses the namespace limiter
    /// and the shared dump with its policy forced deferred,
    /// so a shared handle opted inline elsewhere can never
    /// download inside a poll cycle.
    pub fn with_state_dir_and_shared_dump(
        http: &'a dyn HttpClient,
        dir: PathBuf,
        namespace_shadow: bool,
        gate_matches_namespace: bool,
        shared: &RepologyDump<'a>,
    ) -> Self {
        if !gate_matches_namespace {
            RepologyCollector {
                client: RepologyClient::with_limiter(
                    http,
                    RepologyLimiter::production_read_only(dir.clone()),
                ),
                dump: shared.read_only_sharing_cache(dir),
            }
        } else if namespace_shadow {
            let shadow = crate::dry_run::shadow_dir_path(&dir, "repology", true);
            RepologyCollector {
                client: RepologyClient::with_limiter(
                    http,
                    RepologyLimiter::production_shadow(dir, shadow),
                ),
                dump: shared.deferred_clone(),
            }
        } else {
            RepologyCollector {
                client: RepologyClient::with_limiter(http, RepologyLimiter::production(Some(dir))),
                dump: shared.deferred_clone(),
            }
        }
    }
}

impl<'a> Collector for RepologyCollector<'a> {
    fn name(&self) -> &'static str {
        "repology"
    }

    fn latest_version(&self, package: &str) -> Result<VersionOutcome, HttpError> {
        match self.client.get_project(package) {
            // Repology has no stable-release concept: a response
            // with no usable release entry reads as an unknown
            // project (`NotFound`), never `NoStable` — Repology is
            // never the deciding registry, so its miss cannot veto
            // anything; the parse keeps its `Option` shape.
            Ok(body) => parse_repology_response(&body).map(|outcome| match outcome {
                Some(candidate) => VersionOutcome::Found(candidate),
                None => VersionOutcome::NotFound,
            }),
            // A 404 is a fact about Repology, not a loss: the project
            // is unknown there. Only Repology, PyPI, npm and crates.io map
            // a 404 to `NotFound` — a 404 on Anitya or Distrowatch means the
            // endpoint or table is gone, so it reads Lost (see
            // `collect_outcomes`).
            Err(error) if error.is_not_found() => Ok(VersionOutcome::NotFound),
            // A 400 is a fact about the request, not about Repology:
            // the server read the request and refused it, so the
            // request itself is bad — a malformed package name,
            // never a service failure. It never falls back: the
            // dump is keyed by the same name, so a fallback could
            // only turn the error into a silent Ok(None) on a dump
            // miss and hide the bad name. The error propagates and
            // reads Lost at the collection boundary (see
            // `collect_outcomes`).
            Err(error) if error.is_bad_request() => Err(error),
            // The API failed after a real attempt (rate-limited,
            // forbidden, timed out, or otherwise unreadable): the
            // daily dump is the fallback. A dump hit answers, a
            // dump miss reads None, and a dump that cannot be
            // used names its own failure beside the API error —
            // the dump never converts a failed read into a wrong
            // answer, and its failure is never silent. A 404
            // above, a 400 above, and a parse error (after a
            // successful GET) never fall back.
            Err(error)
                if error.is_rate_limited()
                    || error.is_forbidden()
                    || error.is_transient_transport()
                    || matches!(error, HttpError::Other(_)) =>
            {
                match self.dump.lookup(package) {
                    Ok(candidate) => Ok(match candidate {
                        Some(candidate) => VersionOutcome::Found(candidate),
                        // A dump miss reads `NotFound`, like the API
                        // 404 above — never a silent `Ok(None)`.
                        None => VersionOutcome::NotFound,
                    }),
                    // Both legs failed: name both. Reporting
                    // only the API error hid a dump that never
                    // scanned behind the known 403 for every
                    // package in the sweep.
                    Err(dump_error) => Err(HttpError::Other(format!(
                        "{error}; repology dump fallback also failed: {dump_error}"
                    ))),
                }
            }
            Err(error) => Err(error),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Instant;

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
    fn prerelease_newest_does_not_outrank_stable() {
        // A prerelease-shaped `newest` in two repos must not
        // self-confirm over the stable release: the stable
        // `newest` tier wins, with its own multi-source count.
        let body = r#"[
            {"repo": "fedora_41", "version": "2.0-rc1", "status": "newest"},
            {"repo": "debian_12", "version": "2.0-rc1", "status": "newest"},
            {"repo": "arch", "version": "2.0", "status": "newest"},
            {"repo": "gentoo", "version": "2.0", "status": "newest"}
        ]"#;
        let candidate = parse_repology_response(body).unwrap().unwrap();
        assert_eq!(candidate.version, "2.0");
        assert!(candidate.multi_source);
        // With the stable release only in a release status, it
        // still wins over the prerelease `newest`, as a
        // non-multi-source candidate.
        let body = r#"[
            {"repo": "fedora_41", "version": "2.1rc1", "status": "newest"},
            {"repo": "debian_12", "version": "2.1rc1", "status": "newest"},
            {"repo": "arch", "version": "2.0", "status": "outdated"}
        ]"#;
        let candidate = parse_repology_response(body).unwrap().unwrap();
        assert_eq!(candidate.version, "2.0");
        assert!(!candidate.multi_source);
        // No stable version at all: the prerelease candidate is
        // still emitted, demoted downstream.
        let body = r#"[
            {"repo": "fedora_41", "version": "2.0-rc1", "status": "newest"},
            {"repo": "debian_12", "version": "2.0-rc1", "status": "newest"}
        ]"#;
        let candidate = parse_repology_response(body).unwrap().unwrap();
        assert_eq!(candidate.version, "2.0-rc1");
        assert!(candidate.multi_source);
    }

    #[test]
    fn repo_identity_folds_case_and_unknown_status_is_lost() {
        // `Debian` and `debian` are one repo: one source, not a
        // multi-source self-confirmation.
        let body = r#"[
            {"repo": "Debian", "version": "2.0", "status": "newest"},
            {"repo": "debian", "version": "2.0", "status": "newest"}
        ]"#;
        let candidate = parse_repology_response(body).unwrap().unwrap();
        assert!(!candidate.multi_source);
        // A status outside the known set is a shape change and
        // reads Lost, never silently ignored.
        let body = r#"[
            {"repo": "fedora_41", "version": "2.0", "status": "newest"},
            {"repo": "debian_12", "version": "2.1", "status": "beta"}
        ]"#;
        assert!(parse_repology_response(body).is_err());
    }

    #[test]
    fn missing_status_entry_does_not_poison_the_read() {
        // A missing, null, or empty status is a missing field,
        // like a missing version: the entry drops out and the
        // usable entries still read. Only a present-but-unknown
        // status is a shape change (above).
        for entry in [
            r#"{"repo": "arch", "version": "9.9"}"#,
            r#"{"repo": "arch", "version": "9.9", "status": null}"#,
            r#"{"repo": "arch", "version": "9.9", "status": ""}"#,
            r#"{"repo": "arch", "version": "9.9", "status": " "}"#,
        ] {
            let body = format!(
                r#"[
                    {entry},
                    {{"repo": "fedora_41", "version": "2.0", "status": "newest"}},
                    {{"repo": "debian_12", "version": "2.0", "status": "newest"}}
                ]"#
            );
            let candidate = parse_repology_response(&body).unwrap().unwrap();
            assert_eq!(candidate.version, "2.0", "{entry}");
            assert!(candidate.multi_source, "{entry}");
        }
        // All entries missing status: no usable entry, None.
        let body = r#"[{"repo": "arch", "version": "9.9"}]"#;
        assert_eq!(parse_repology_response(body).unwrap(), None);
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
    fn v_prefixed_newest_versions_confirm_across_repos() {
        // `v2.0` and `2.0` name the same release: the prefix is
        // normalized at parse, so two repos spelling it
        // differently still self-confirm at the plain version.
        for prefixed in ["v2.0", "V2.0"] {
            let body = format!(
                r#"[
                    {{"repo": "fedora_41", "version": "{prefixed}", "status": "newest"}},
                    {{"repo": "debian_12", "version": "2.0", "status": "newest"}}
                ]"#
            );
            let candidate = parse_repology_response(&body).unwrap().unwrap();
            assert_eq!(candidate.version, "2.0", "{prefixed}");
            assert!(candidate.multi_source, "{prefixed}");
        }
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
        // repo: compare_versions does not ignore trailing separators, and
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
    fn padded_repo_and_status_are_trimmed_at_parse() {
        // A padded newest status counts on its own: the only
        // other row is a distinct repo, so no unpadded row
        // for the same repo masks a missing status trim —
        // without it this reads as a single source.
        let body = r#"[
            {"repo": "fedora_41", "version": "2.0", "status": " newest "},
            {"repo": "debian_12", "version": "2.0", "status": "newest"}
        ]"#;
        let candidate = parse_repology_response(body).unwrap().unwrap();
        assert_eq!(candidate.version, "2.0");
        assert!(candidate.multi_source);
        // Repo normalizes like status: the same repo padded
        // and unpadded is one source, not a consensus.
        let body = r#"[
            {"repo": " fedora_41 ", "version": "2.0", "status": " newest "},
            {"repo": "fedora_41", "version": "2.0", "status": "newest"}
        ]"#;
        let candidate = parse_repology_response(body).unwrap().unwrap();
        assert_eq!(candidate.version, "2.0");
        assert!(!candidate.multi_source);
        // A whitespace-only repo is no source, like a null repo.
        let body = r#"[
            {"repo": "fedora_41", "version": "2.0", "status": "newest"},
            {"repo": " ", "version": "2.0", "status": "newest"}
        ]"#;
        let candidate = parse_repology_response(body).unwrap().unwrap();
        assert!(!candidate.multi_source);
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
        // Well under the 1s default pacing this guards against,
        // with room for a scheduling pause on a slow runner:
        // 50ms was inside one pause.
        assert!(start.elapsed() < Duration::from_millis(500));
    }

    #[test]
    fn shared_handles_pace_across_collectors() {
        // The sequential path builds a collector per package: two
        // collectors from one template must pace through the same
        // limiter, or the pace never engages across packages.
        use crate::http::FakeHttpClient;
        let http = FakeHttpClient::new().with(
            "https://repology.org/api/v1/project/foo",
            r#"[{"repo": "fedora_41", "version": "2.0", "status": "newest"}]"#,
        );
        let template = RepologyCollector::with_interval(&http, Duration::from_millis(100));
        let (limiter, dump) = template.shared();
        let second = RepologyCollector::with_shared(&http, limiter, dump);
        let start = Instant::now();
        template.latest_version("foo").unwrap();
        second.latest_version("foo").unwrap();
        // The second collector waits on the first's request.
        assert!(start.elapsed() >= Duration::from_millis(90));
    }

    #[test]
    fn rate_limited_api_falls_back_to_dump() {
        // Seed today's dump so no download is needed: the API
        // answer is irrelevant once it 429s.
        use crate::collectors::repology_dump::dump_generation_date_now;
        use crate::http::FakeHttpClient;
        let dir = crate::test_support::test_tempdir().unwrap();
        let sql = "COPY repology.packages (repo, family, subrepo, name, effname, version, origversion, versionclass, maintainers, category, comment, homepage, licenses, downloads, flags, shadow, verfixed, flavors, extrafields) FROM stdin;\ndebian\ttmux\t\\N\ttmux\ttmux\t3.8a\t3.8a\t1\t{}\t\\N\t\\N\t\\N\t{}\t{}\t0\tf\tf\t{}\t{}\nfedora\ttmux\t\\N\ttmux\ttmux\t3.8a\t3.8a\t1\t{}\t\\N\t\\N\t\\N\t{}\t{}\t0\tf\tf\t{}\t{}\n\\.\n";
        let compressed = zstd::stream::encode_all(sql.as_bytes(), 3).unwrap();
        std::fs::write(dir.path().join("repology-dump.sql.zst"), &compressed).unwrap();
        let meta = serde_json::json!({
            "date": dump_generation_date_now(),
            "size": compressed.len(),
        });
        std::fs::write(
            dir.path().join("repology-dump.json"),
            serde_json::to_string(&meta).unwrap(),
        )
        .unwrap();
        let http = FakeHttpClient::new().with_status(
            "https://repology.org/api/v1/project/tmux",
            429,
            "slow down",
        );
        let mut collector = RepologyCollector::with_interval(&http, Duration::ZERO);
        collector.with_state_dir(dir.path().to_path_buf());
        // The one-shot shape: inline opt-in scans the seeded
        // dump inside the lookup. A daemon cycle would defer
        // until its prefetch warmed the map instead.
        collector.allow_inline_download();
        let candidate = collector
            .latest_version("tmux")
            .unwrap()
            .candidate()
            .unwrap();
        assert_eq!(candidate.version, "3.8a");
        assert!(candidate.multi_source);
        // The seeded dump is the file used, not a re-download:
        // the API 429 is the only GET.
        assert_eq!(http.gets().len(), 1);
    }

    #[test]
    fn forbidden_api_falls_back_to_dump() {
        // Repology refuses the freshcrab User-Agent (403): the
        // API path is dead until the client name is unblocked,
        // so a 403 must answer from the seeded dump, not fail
        // the package.
        use crate::collectors::repology_dump::dump_generation_date_now;
        use crate::http::FakeHttpClient;
        let dir = crate::test_support::test_tempdir().unwrap();
        let sql = "COPY repology.packages (repo, family, subrepo, name, effname, version, origversion, versionclass, maintainers, category, comment, homepage, licenses, downloads, flags, shadow, verfixed, flavors, extrafields) FROM stdin;\ndebian\ttmux\t\\N\ttmux\ttmux\t3.8a\t3.8a\t1\t{}\t\\N\t\\N\t\\N\t{}\t{}\t0\tf\tf\t{}\t{}\nfedora\ttmux\t\\N\ttmux\ttmux\t3.8a\t3.8a\t1\t{}\t\\N\t\\N\t\\N\t{}\t{}\t0\tf\tf\t{}\t{}\n\\.\n";
        let compressed = zstd::stream::encode_all(sql.as_bytes(), 3).unwrap();
        std::fs::write(dir.path().join("repology-dump.sql.zst"), &compressed).unwrap();
        let meta = serde_json::json!({
            "date": dump_generation_date_now(),
            "size": compressed.len(),
        });
        std::fs::write(
            dir.path().join("repology-dump.json"),
            serde_json::to_string(&meta).unwrap(),
        )
        .unwrap();
        let http = FakeHttpClient::new().with_status(
            "https://repology.org/api/v1/project/tmux",
            403,
            "forbidden",
        );
        let mut collector = RepologyCollector::with_interval(&http, Duration::ZERO);
        collector.with_state_dir(dir.path().to_path_buf());
        // The one-shot shape: inline opt-in scans the seeded
        // dump inside the lookup. A daemon cycle would defer
        // until its prefetch warmed the map instead.
        collector.allow_inline_download();
        let candidate = collector
            .latest_version("tmux")
            .unwrap()
            .candidate()
            .unwrap();
        assert_eq!(candidate.version, "3.8a");
        assert!(candidate.multi_source);
        // The seeded dump is the file used, not a re-download:
        // the API 403 is the only GET.
        assert_eq!(http.gets().len(), 1);
    }

    #[test]
    fn forbidden_api_is_not_retried_for_the_next_package() {
        // The 403 is a client-name block, not a per-package
        // answer: asking again for every package burns the
        // 1 req/s pacing and the daily cap (481 of 500 in two
        // hardware sweeps) for a known refusal. The first 403
        // blocks the API for the day like a 429; later packages
        // go straight to the dump.
        use crate::http::FakeHttpClient;
        let http = FakeHttpClient::new()
            .with_status("https://repology.org/api/v1/project/tmux", 403, "forbidden")
            .with_status("https://repology.org/api/v1/project/bolt", 403, "forbidden");
        let collector = RepologyCollector::with_interval(&http, Duration::ZERO);
        // No state dir: the dump cannot answer, so both read
        // Lost — but only the first may touch the API.
        assert!(collector.latest_version("tmux").is_err());
        assert!(collector.latest_version("bolt").is_err());
        assert_eq!(http.gets().len(), 1, "{:?}", http.gets());
    }

    #[test]
    fn dump_failure_is_named_not_swallowed_behind_the_api_error() {
        // When the fallback also fails, the lost reason must
        // name the dump failure: reporting only the API 403
        // hid a dump that never scanned (wrong schema) behind
        // a known-refusal message for every package.
        use crate::http::FakeHttpClient;
        let http = FakeHttpClient::new().with_status(
            "https://repology.org/api/v1/project/tmux",
            403,
            "forbidden",
        );
        let collector = RepologyCollector::with_interval(&http, Duration::ZERO);
        let err = collector.latest_version("tmux").unwrap_err();
        // A detail unique to the dump failure itself, not
        // the wrapper's "repology dump fallback also
        // failed": the assertion must fail if the
        // underlying dump error is omitted.
        assert!(
            err.to_string().contains("has no state directory"),
            "underlying dump failure must be named: {err}"
        );
    }

    /// The dump body the branch tests serve: tmux 3.8a in
    /// two repos, as a compressed packages COPY block.
    fn dump_body() -> Vec<u8> {
        let sql = "COPY repology.packages (repo, family, subrepo, name, effname, version, origversion, versionclass, maintainers, category, comment, homepage, licenses, downloads, flags, shadow, verfixed, flavors, extrafields) FROM stdin;\ndebian\ttmux\t\\N\ttmux\ttmux\t3.8a\t3.8a\t1\t{}\t\\N\t\\N\t\\N\t{}\t{}\t0\tf\tf\t{}\t{}\nfedora\ttmux\t\\N\ttmux\ttmux\t3.8a\t3.8a\t1\t{}\t\\N\t\\N\t\\N\t{}\t{}\t0\tf\tf\t{}\t{}\n\\.\n";
        zstd::stream::encode_all(sql.as_bytes(), 3).unwrap()
    }

    #[test]
    fn dump_for_state_dir_live_and_shadow_namespaces() {
        use crate::collectors::repology_dump::{DUMP_BASE_URL, DUMP_LATEST_FILE};
        use crate::http::FakeHttpClient;
        let url = format!("{DUMP_BASE_URL}/{DUMP_LATEST_FILE}");
        // Live namespace: deferred lookup defers, prefetch
        // downloads beside the queue file, lookup answers.
        let dir = crate::test_support::test_tempdir().unwrap();
        let http = FakeHttpClient::new().with_bytes(&url, 200, dump_body());
        let dump = dump_for_state_dir(&http, dir.path().to_path_buf(), false);
        assert!(dump.lookup("tmux").is_err());
        assert_eq!(http.gets().len(), 0);
        dump.prefetch().unwrap();
        assert!(dir.path().join("repology-dump.sql.zst").exists());
        assert_eq!(dump.lookup("tmux").unwrap().unwrap().version, "3.8a");
        // Shadow namespace: the download lands in
        // repology.dry-run/, never beside the live queue.
        let dir = crate::test_support::test_tempdir().unwrap();
        let http = FakeHttpClient::new().with_bytes(&url, 200, dump_body());
        let dump = dump_for_state_dir(&http, dir.path().to_path_buf(), true);
        dump.prefetch().unwrap();
        assert!(
            dir.path()
                .join("repology.dry-run")
                .join("repology-dump.sql.zst")
                .exists()
        );
        assert!(!dir.path().join("repology-dump.sql.zst").exists());
        assert_eq!(dump.lookup("tmux").unwrap().unwrap().version, "3.8a");
    }

    #[test]
    fn shared_dump_collector_branches_force_deferred() {
        use crate::collectors::repology_dump::{
            DUMP_BASE_URL, DUMP_LATEST_FILE, DumpDownloadPolicy,
        };
        use crate::http::FakeHttpClient;
        let dump_url = format!("{DUMP_BASE_URL}/{DUMP_LATEST_FILE}");
        let api_url = "https://repology.org/api/v1/project/tmux";
        // Live match over a shared handle opted inline: the
        // collector clone is forced deferred, so an API
        // failure defers instead of downloading in-cycle.
        let dir = crate::test_support::test_tempdir().unwrap();
        let http = FakeHttpClient::new()
            .with_status(api_url, 403, "forbidden")
            .with_bytes(&dump_url, 200, dump_body());
        let shared =
            RepologyDump::new(&http, Some(dir.path().to_path_buf())).allow_inline_download();
        let collector = RepologyCollector::with_state_dir_and_shared_dump(
            &http,
            dir.path().to_path_buf(),
            false,
            true,
            &shared,
        );
        assert_eq!(
            collector.dump_download_policy(),
            DumpDownloadPolicy::Deferred
        );
        let err = collector.latest_version("tmux").unwrap_err();
        assert!(err.to_string().contains("deferred"), "{err}");
        assert_eq!(http.gets().len(), 1, "only the API GET: {:?}", http.gets());
        assert!(!dir.path().join("repology-dump.sql.zst").exists());
        // Warmed by the prefetch, the same branch answers
        // from the shared map.
        shared.prefetch().unwrap();
        let collector = RepologyCollector::with_state_dir_and_shared_dump(
            &http,
            dir.path().to_path_buf(),
            false,
            true,
            &shared,
        );
        assert_eq!(
            collector
                .latest_version("tmux")
                .unwrap()
                .candidate()
                .unwrap()
                .version,
            "3.8a"
        );
        // Shadow match: namespace limiter seeds the shadow
        // dir, the warmed shadow map answers, policy stays
        // deferred.
        let dir = crate::test_support::test_tempdir().unwrap();
        let http = FakeHttpClient::new()
            .with_status(api_url, 403, "forbidden")
            .with_bytes(&dump_url, 200, dump_body());
        let shared = dump_for_state_dir(&http, dir.path().to_path_buf(), true);
        shared.prefetch().unwrap();
        let collector = RepologyCollector::with_state_dir_and_shared_dump(
            &http,
            dir.path().to_path_buf(),
            true,
            true,
            &shared,
        );
        assert_eq!(
            collector.dump_download_policy(),
            DumpDownloadPolicy::Deferred
        );
        assert!(dir.path().join("repology.dry-run").is_dir());
        assert_eq!(
            collector
                .latest_version("tmux")
                .unwrap()
                .candidate()
                .unwrap()
                .version,
            "3.8a"
        );
        assert!(!dir.path().join("repology-dump.sql.zst").exists());
        // Mismatch: read-only sharing view answers from the
        // warmed current-generation map and seeds no shadow
        // state.
        let dir = crate::test_support::test_tempdir().unwrap();
        let http = FakeHttpClient::new()
            .with_status(api_url, 403, "forbidden")
            .with_bytes(&dump_url, 200, dump_body());
        let shared = dump_for_state_dir(&http, dir.path().to_path_buf(), false);
        shared.prefetch().unwrap();
        let collector = RepologyCollector::with_state_dir_and_shared_dump(
            &http,
            dir.path().to_path_buf(),
            false,
            false,
            &shared,
        );
        assert_eq!(
            collector.dump_download_policy(),
            DumpDownloadPolicy::Deferred
        );
        assert_eq!(
            collector
                .latest_version("tmux")
                .unwrap()
                .candidate()
                .unwrap()
                .version,
            "3.8a"
        );
        assert!(
            !dir.path().join("repology.dry-run").exists(),
            "mismatch must not seed shadow state"
        );
    }

    #[test]
    fn bad_request_bypasses_dump_even_when_the_dump_could_answer() {
        // A 400 is a fact about the request, not about Repology:
        // the dump is keyed by the same name, so falling back
        // could only hide a malformed package name as a silent
        // "unknown project" on a dump miss. The seeded dump holds
        // tmux on purpose: a fallback would answer 3.8a, so the
        // error below proves the dump is never consulted.
        use crate::collectors::repology_dump::dump_generation_date_now;
        use crate::http::FakeHttpClient;
        let dir = crate::test_support::test_tempdir().unwrap();
        let sql = "COPY repology.packages (repo, family, subrepo, name, effname, version, origversion, versionclass, maintainers, category, comment, homepage, licenses, downloads, flags, shadow, verfixed, flavors, extrafields) FROM stdin;\ndebian\ttmux\t\\N\ttmux\ttmux\t3.8a\t3.8a\t1\t{}\t\\N\t\\N\t\\N\t{}\t{}\t0\tf\tf\t{}\t{}\nfedora\ttmux\t\\N\ttmux\ttmux\t3.8a\t3.8a\t1\t{}\t\\N\t\\N\t\\N\t{}\t{}\t0\tf\tf\t{}\t{}\n\\.\n";
        let compressed = zstd::stream::encode_all(sql.as_bytes(), 3).unwrap();
        std::fs::write(dir.path().join("repology-dump.sql.zst"), &compressed).unwrap();
        let meta = serde_json::json!({
            "date": dump_generation_date_now(),
            "size": compressed.len(),
        });
        std::fs::write(
            dir.path().join("repology-dump.json"),
            serde_json::to_string(&meta).unwrap(),
        )
        .unwrap();
        let http = FakeHttpClient::new().with_status(
            "https://repology.org/api/v1/project/tmux",
            400,
            "bad request",
        );
        let mut collector = RepologyCollector::with_interval(&http, Duration::ZERO);
        collector.with_state_dir(dir.path().to_path_buf());
        let err = collector.latest_version("tmux").unwrap_err();
        assert!(err.is_bad_request());
        // The API 400 is the only GET: no dump download was attempted.
        assert_eq!(http.gets().len(), 1);
    }

    #[test]
    fn server_error_without_dump_returns_the_api_error_and_404_is_none() {
        use crate::http::FakeHttpClient;
        let http = FakeHttpClient::new()
            .with_status("https://repology.org/api/v1/project/tmux", 500, "boom")
            .with_status("https://repology.org/api/v1/project/ghost", 404, "nope");
        let collector = RepologyCollector::with_interval(&http, Duration::ZERO);
        // No state dir, so the dump fallback is disabled: the 500
        // surfaces as the original API error, and the 404 is a
        // fact, not a loss.
        assert!(collector.latest_version("tmux").is_err());
        assert_eq!(
            collector.latest_version("ghost").unwrap(),
            VersionOutcome::NotFound
        );
    }

    /// A client whose first GET waits for the test to release it:
    /// the stalled first request the concurrency permit must hold
    /// the second request behind.
    struct GatedClient {
        started: std::sync::atomic::AtomicUsize,
        gate: std::sync::Mutex<Option<std::sync::mpsc::Receiver<()>>>,
        body: String,
    }

    impl GatedClient {
        fn new(gate: std::sync::mpsc::Receiver<()>, body: &str) -> Self {
            GatedClient {
                started: std::sync::atomic::AtomicUsize::new(0),
                gate: std::sync::Mutex::new(Some(gate)),
                body: body.to_string(),
            }
        }

        fn started(&self) -> usize {
            self.started.load(std::sync::atomic::Ordering::SeqCst)
        }
    }

    impl HttpClient for GatedClient {
        fn get(&self, _url: &str) -> Result<String, HttpError> {
            let n = self
                .started
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst)
                + 1;
            if n == 1 {
                // The first GET stalls until the test releases it;
                // the gate is taken out of the mutex first, so a
                // second GET is never blocked on this lock — only on
                // the limiter's permit.
                if let Some(rx) = self.gate.lock().unwrap().take() {
                    let _ = rx.recv();
                }
            }
            Ok(self.body.clone())
        }

        fn post(
            &self,
            _url: &str,
            _body: &str,
            _auth: Option<(&str, &str)>,
        ) -> Result<String, HttpError> {
            Err(HttpError::Other("unused".to_string()))
        }
    }

    #[test]
    fn second_request_waits_for_stalled_first() {
        // A request lasting over a second overlapped another
        // before its 429 was recorded, because the limiter released
        // its mutex before the GET. A stalled first request must hold
        // the second behind it until the first finishes.
        use std::sync::mpsc;
        let (release_tx, release_rx) = mpsc::channel::<()>();
        let http = GatedClient::new(release_rx, "[]");
        let limiter = RepologyLimiter::new(Duration::ZERO, 500, None);
        std::thread::scope(|s| {
            let first =
                s.spawn(|| RepologyClient::with_limiter(&http, limiter.clone()).get_project("foo"));
            // Wait until the first GET started: a test that passes
            // over a GET that never stalled proves nothing.
            let deadline = Instant::now() + Duration::from_secs(5);
            while http.started() == 0 {
                assert!(Instant::now() < deadline, "first GET never started");
                std::thread::sleep(Duration::from_millis(5));
            }
            let second =
                s.spawn(|| RepologyClient::with_limiter(&http, limiter.clone()).get_project("bar"));
            std::thread::sleep(Duration::from_millis(300));
            // The second request never reached the client while the
            // first was stalled: concurrency one holds.
            assert_eq!(http.started(), 1);
            assert!(!second.is_finished());
            drop(release_tx);
            assert!(first.join().unwrap().is_ok());
            assert!(second.join().unwrap().is_ok());
            assert_eq!(http.started(), 2);
        });
    }
}
