//! Source-policy judge: the submission-context rules a spec
//! linter cannot judge without the checkout and the filing
//! target — `_service` modes, stray generated `_service:*`
//! files, and the `Name:`/spec/changes stem against the target
//! package. Factory's source check declines a submission that
//! breaks any of them, so the daemon gate and the review
//! grading judge them before filing or acceptance instead of
//! learning from the decline.
//!
//! Two neighbouring rules are not reimplemented here. Files no
//! `Source:`/`Patch:` entry mentions are geectl's
//! `SourceFilesValidator`, and the URL enforce comparison
//! (download each URL `Source:`, compare with the committed
//! file) is geectl's `SourceUrlValidator`; callers run those
//! beside this judge over the same view, so each rule has one
//! definition. This module supplies the gate's committed side
//! and downloader inputs for the URL validator.
//!
//! The judge is pure over names and the contents the caller
//! already read (specs and `_service`). A rule the inputs
//! cannot judge — no target named, `_service` bytes unread, a
//! macro-bearing `Name:` — is an unknown, never a pass.
//!
//! The gate downloader fetches spec-named URLs in the
//! daemon itself, so it carries the outbound boundary
//! itself rather than relying on a filtering egress proxy
//! the daemon may not sit behind: literal internal hosts
//! and internal naming are never fetched, a public name
//! is resolved here and the whole answer is refused when
//! any resolved address is internal, and the connection
//! goes only to the judged addresses — on the first hop
//! and on every redirect, with no environment proxy in
//! between. Resolution failure fails closed.

use crate::validate::{generated_entry, has_suffix_ignore_case};
use geectl::local_build::{ServiceUrlOutcome, UrlDownloader};
use geectl::validators::{CommittedFiles, EffectivePackage};
use opensuse_source_validator::error::Error as ValidatorError;
use std::collections::{BTreeMap, BTreeSet};

/// The `_service` modes a submission may carry. Any other
/// mode — including an absent mode, which runs the service
/// server-side by default — is declined by Factory's source
/// check, so it refuses here.
const ALLOWED_SERVICE_MODES: &[&str] = &["localonly", "disabled", "buildtime", "manual"];

/// One source-policy problem: its rule and the evidence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyFinding {
    /// The rule that fired.
    pub rule: &'static str,
    /// The human-readable evidence.
    pub message: String,
}

/// One judge run: the findings, plus the rules the inputs
/// could not judge. A clean verdict carries neither.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SourcePolicyVerdict {
    /// Problems proven on the exact names and bytes read.
    pub findings: Vec<PolicyFinding>,
    /// Rules that could not run over these inputs, named.
    pub unknowns: Vec<String>,
}

impl SourcePolicyVerdict {
    fn finding(&mut self, rule: &'static str, message: String) {
        self.findings.push(PolicyFinding { rule, message });
    }

    fn unknown(&mut self, reason: String) {
        self.unknowns.push(reason);
    }
}

/// The git-pool spelling equivalence: `+` and `_` name the
/// same package across the OBS and git spellings.
fn git_normalize(name: &str) -> String {
    name.replace('+', "_")
}

/// The stem of a `.spec`/`.changes` file name, when it is one.
fn text_stem<'a>(name: &'a str, suffix: &str) -> Option<&'a str> {
    has_suffix_ignore_case(name, suffix).then(|| &name[..name.len() - suffix.len()])
}

/// What a listing's `_service:*` entries are. In an OBS
/// listing they are the stored output of the services
/// `_service` defines; in a git tree (the Gitea arm) any
/// `_service:*` file is generated output committed to the
/// checkout, defined service or not.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ListingKind {
    /// An OBS source listing: generated entries are stored
    /// service output.
    Obs,
    /// A git tree listing: generated entries are committed
    /// files.
    GitTree,
}

/// Judge the source policy of one submission view: the file
/// `names` in the listing, the `contents` the caller read
/// (every spec and the `_service` file, when present), and
/// the `target_package` the submission files as.
pub fn judge_source_policy(
    target_package: Option<&str>,
    kind: ListingKind,
    names: &BTreeSet<String>,
    contents: &BTreeMap<String, String>,
) -> SourcePolicyVerdict {
    let mut verdict = SourcePolicyVerdict::default();
    let defined = judge_service_file(names, contents, &mut verdict);
    judge_generated_files(kind, names, defined.as_ref(), &mut verdict);
    judge_name_target(
        target_package,
        kind,
        names,
        contents,
        defined.as_ref(),
        &mut verdict,
    );
    verdict
}

/// [`judge_source_policy`] under an unwind guard: a
/// parser panic over the submitted files is contained
/// and returned as the panic message, so every caller —
/// the daemon gate and the review grading alike — reads
/// it as unknown for that package or review, never a
/// daemon crash.
pub fn judge_source_policy_guarded(
    target_package: Option<&str>,
    kind: ListingKind,
    names: &BTreeSet<String>,
    contents: &BTreeMap<String, String>,
) -> Result<SourcePolicyVerdict, String> {
    guarded_policy_run(|| judge_source_policy(target_package, kind, names, contents))
}

fn guarded_policy_run<F>(run: F) -> Result<SourcePolicyVerdict, String>
where
    F: FnOnce() -> SourcePolicyVerdict,
{
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(run)).map_err(|payload| {
        if let Some(message) = payload.downcast_ref::<&str>() {
            (*message).to_string()
        } else if let Some(message) = payload.downcast_ref::<String>() {
            message.clone()
        } else {
            "unknown panic".to_string()
        }
    })
}

/// The services the `_service` file defines, judging each
/// mode against the allowlist. `None` when the defined set
/// cannot be known (bytes unread or malformed), so the
/// generated-file rule reads unknown instead of guessing.
fn judge_service_file(
    names: &BTreeSet<String>,
    contents: &BTreeMap<String, String>,
    verdict: &mut SourcePolicyVerdict,
) -> Option<BTreeSet<String>> {
    if !names.contains("_service") {
        return Some(BTreeSet::new());
    }
    // Absence from the contents map is the unread mark: the
    // callers read `_service` whenever the listing names it
    // (the review grading's validator content names and the
    // daemon snapshot's text files both carry it), so a
    // present empty string is a verified zero-byte file —
    // malformed XML below, never an unread unknown.
    let Some(text) = contents.get("_service") else {
        verdict.unknown("the _service bytes were not read, so its modes are unjudged".to_string());
        return None;
    };
    let document = match roxmltree::Document::parse(text) {
        Ok(document) => document,
        Err(err) => {
            verdict.finding(
                "service-file-malformed",
                format!("_service is not well-formed XML: {err}"),
            );
            return None;
        }
    };
    // Element and attribute names match exactly and
    // unqualified: OBS parses `_service` case-sensitively, so
    // a `MODE=` or namespace-qualified `x:mode=` attribute is
    // no mode there and the service runs server-side.
    let root = document.root_element();
    if root.tag_name().name() != "services" || root.tag_name().namespace().is_some() {
        verdict.finding(
            "service-file-malformed",
            format!(
                "_service root element is <{}>, not <services>",
                root.tag_name().name()
            ),
        );
        return None;
    }
    let mut defined = BTreeSet::new();
    for service in root.children().filter(|node| node.is_element()) {
        // Anything but a plain unqualified <service> is
        // malformed here, never silently dropped: a
        // namespace-qualified service element still names a
        // service to a non-namespace-aware parser, and its
        // mode rule must judge or refuse.
        if service.tag_name().name() != "service" || service.tag_name().namespace().is_some() {
            verdict.finding(
                "service-file-malformed",
                format!(
                    "_service carries a <{}> element, not a plain <service>",
                    service.tag_name().name()
                ),
            );
            continue;
        }
        let attribute = |wanted: &str| {
            service
                .attributes()
                .find(|attr| attr.name() == wanted && attr.namespace().is_none())
                .map(|attr| attr.value())
        };
        let Some(name) = attribute("name").filter(|name| !name.is_empty()) else {
            verdict.finding(
                "service-file-malformed",
                "_service carries a <service> with no name".to_string(),
            );
            continue;
        };
        defined.insert(name.to_string());
        match attribute("mode") {
            Some(mode) if ALLOWED_SERVICE_MODES.contains(&mode) => {}
            Some(mode) => verdict.finding(
                "service-mode-not-allowed",
                format!(
                    "service {name} runs with mode {mode:?}; only {} are allowed in a submission",
                    ALLOWED_SERVICE_MODES.join(", ")
                ),
            ),
            None => verdict.finding(
                "service-mode-not-allowed",
                format!(
                    "service {name} names no mode, so it runs server-side by default; only {} are allowed in a submission",
                    ALLOWED_SERVICE_MODES.join(", ")
                ),
            ),
        }
    }
    Some(defined)
}

/// A generated `_service:<service>:<file>` entry is the stored
/// output of a defined service. One naming no defined
/// service — or no file at all — is a generated file committed
/// to the checkout, which Factory's source check declines.
fn judge_generated_files(
    kind: ListingKind,
    names: &BTreeSet<String>,
    defined: Option<&BTreeSet<String>>,
    verdict: &mut SourcePolicyVerdict,
) {
    let generated: Vec<&String> = names
        .iter()
        .filter(|name| name.starts_with("_service:"))
        .collect();
    if generated.is_empty() {
        return;
    }
    if kind == ListingKind::GitTree {
        for name in generated {
            verdict.finding(
                "generated-service-file-stray",
                format!("{name} is a generated _service file committed to the checkout"),
            );
        }
        return;
    }
    let Some(defined) = defined else {
        verdict.unknown(
            "generated _service:* files are present but the defined services are unknown"
                .to_string(),
        );
        return;
    };
    for name in generated {
        match generated_entry(name) {
            Some((service, _file)) => {
                if !defined.contains(service) {
                    verdict.finding(
                        "generated-service-file-stray",
                        format!(
                            "{name} is generated output of service {service}, which _service does not define"
                        ),
                    );
                }
            }
            None => verdict.finding(
                "generated-service-file-stray",
                format!("{name} is a generated _service file naming no service output"),
            ),
        }
    }
}

/// The submission builds as the target package: a stem
/// `<target>.spec` and `<target>.changes` in the listing, and
/// the stem spec's `Name:` naming the target. A spec-less
/// view (a kiwi, Dockerfile, or mkosi package) carries no
/// `Name:` to judge; the caller's spec legs already read
/// unknown over it, so only the service rules above judge it.
fn judge_name_target(
    target_package: Option<&str>,
    kind: ListingKind,
    names: &BTreeSet<String>,
    contents: &BTreeMap<String, String>,
    defined: Option<&BTreeSet<String>>,
    verdict: &mut SourcePolicyVerdict,
) {
    // The name a listing entry judges under: a plain entry
    // its own name, a generated entry of a defined service
    // its validated output basename
    // (`_service:obs_scm:foo.spec` is `foo.spec`). Output of
    // an undefined service, a malformed generated name, and
    // any generated entry in a git tree is stray evidence
    // the generated-file rule already refuses; it is no
    // stem evidence here. The original listing key is
    // retained beside the basename for content reads.
    fn effective<'a>(
        name: &'a str,
        kind: ListingKind,
        defined: Option<&BTreeSet<String>>,
    ) -> Option<&'a str> {
        match generated_entry(name) {
            Some((service, file)) => match (kind, defined) {
                (ListingKind::Obs, Some(defined)) if defined.contains(service) => Some(file),
                _ => None,
            },
            None if name.starts_with("_service:") => None,
            None => Some(name),
        }
    }
    // A spec-shaped name anywhere — plain, or generated
    // output of any service — means this view carries a
    // spec to judge; only validated output (above) counts
    // as stem evidence, so an undefined service's spec
    // reads stray plus stem-missing, never spec-less.
    if !names.iter().any(|name| {
        let judged = match generated_entry(name) {
            Some((_service, file)) => file,
            None => name.as_str(),
        };
        text_stem(judged, ".spec").is_some()
    }) {
        return;
    }
    let Some(target) = target_package.filter(|target| !target.is_empty()) else {
        verdict.unknown("no target package names the Name/spec match rule".to_string());
        return;
    };
    // The stem spelling matches case-insensitively, like
    // every other gate predicate: a case-variant stem spec
    // judges instead of refusing for its spelling alone. The
    // Name tag below still names the target exactly.
    let stem_matches = |name: &String, suffix: &str| {
        effective(name, kind, defined)
            .and_then(|effective| text_stem(effective, suffix))
            .is_some_and(|stem| git_normalize(stem).eq_ignore_ascii_case(&git_normalize(target)))
    };
    // A generated entry whose output basename stem-matches
    // could supply the stem when the defined services are
    // unknown (the `_service` bytes unread or malformed):
    // `effective` drops it for want of a definition, but
    // that is unjudged, never a proven missing stem. A
    // defined set that excludes its service, and any
    // generated entry in a git tree, stays proven stray
    // with no stem evidence.
    let possible_generated_stem = |suffix: &str| {
        kind == ListingKind::Obs
            && defined.is_none()
            && names.iter().any(|name| {
                generated_entry(name).is_some_and(|(_service, file)| {
                    text_stem(file, suffix).is_some_and(|stem| {
                        git_normalize(stem).eq_ignore_ascii_case(&git_normalize(target))
                    })
                })
            })
    };
    let stem_specs: Vec<&String> = names
        .iter()
        .filter(|name| stem_matches(name, ".spec"))
        .collect();
    if stem_specs.is_empty() {
        if possible_generated_stem(".spec") {
            verdict.unknown(format!(
                "no plain {target}.spec in the submission, and a generated {target}.spec could supply the stem spec but the defined services are unknown, so the stem spec is unjudged"
            ));
            // A changes stem no entry could supply is still
            // proven missing beside the unjudged spec.
            if !names.iter().any(|name| stem_matches(name, ".changes")) {
                if possible_generated_stem(".changes") {
                    verdict.unknown(format!(
                        "no plain {target}.changes in the submission, and a generated {target}.changes could supply the stem changes file but the defined services are unknown, so the stem changes file is unjudged"
                    ));
                } else {
                    verdict.finding(
                        "changes-target-mismatch",
                        format!("no {target}.changes in the submission; a package submitted as {target} carries its stem changes file"),
                    );
                }
            }
        } else {
            verdict.finding(
                "spec-target-mismatch",
                format!("no {target}.spec in the submission; a package submitted as {target} carries its stem spec"),
            );
        }
        return;
    }
    if !names.iter().any(|name| stem_matches(name, ".changes")) {
        if possible_generated_stem(".changes") {
            verdict.unknown(format!(
                "no plain {target}.changes in the submission, and a generated {target}.changes could supply the stem changes file but the defined services are unknown, so the stem changes file is unjudged"
            ));
        } else {
            verdict.finding(
                "changes-target-mismatch",
                format!("no {target}.changes in the submission; a package submitted as {target} carries its stem changes file"),
            );
        }
    }
    // Every stem spelling judges: case-variant duplicates
    // (`foo.spec` beside `Foo.SPEC`) each carry a Name the
    // build could read.
    for stem_spec in stem_specs {
        let Some(spec_text) = contents.get(stem_spec) else {
            verdict.unknown(format!(
                "the stem spec {stem_spec} was not read, so its Name is unjudged"
            ));
            continue;
        };
        // The Name tag as geectl's validators parse it: one
        // definition of the spec identity across the gate, the
        // filing check, and this judge.
        let view = EffectivePackage::new(vec![(stem_spec.clone(), spec_text.clone())]);
        let name = view.specs().into_iter().next().and_then(|spec| spec.name);
        match name {
            None => verdict.finding(
                "name-target-mismatch",
                format!("{stem_spec} carries no Name tag; a package submitted as {target} builds as Name: {target}"),
            ),
            Some(name) if name.contains('%') => verdict.unknown(format!(
                "{stem_spec} Name {name:?} carries a macro, so the Name/target match is unjudged"
            )),
            Some(name) if git_normalize(&name) != git_normalize(target) => verdict.finding(
                "name-target-mismatch",
                format!(
                    "a package submitted as {target} has to build as Name: {target} - found Name {name:?} in {stem_spec}"
                ),
            ),
            Some(_) => {}
        }
    }
}

/// The committed side of the URL enforce comparison over a
/// branch listing: a plain entry's md5, or the stored
/// generated entry's md5 under its plain name
/// (`_service:download_files:foo.tar.gz` commits
/// `foo.tar.gz`). A listing value that is no md5 digest — a
/// git blob SHA, the `-` no-hash mark — commits the name
/// with no md5 to compare, which the validator reports as
/// its own skip instead of a mismatch.
pub struct ListingCommitted<'a> {
    /// The branch listing: file name to content hash.
    pub listing: &'a BTreeMap<String, String>,
}

impl ListingCommitted<'_> {
    fn generated_md5(&self, name: &str) -> Option<String> {
        self.listing.iter().find_map(|(entry, hash)| {
            let (_service, file) = generated_entry(entry)?;
            (file == name && is_md5_digest(hash)).then(|| hash.to_ascii_lowercase())
        })
    }
}

/// True when `value` is an md5 digest: exactly 32 hex digits.
fn is_md5_digest(value: &str) -> bool {
    value.len() == 32 && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

impl CommittedFiles for ListingCommitted<'_> {
    fn md5(&self, name: &str) -> Result<Option<String>, ValidatorError> {
        // A plain entry present with no md5 digest (the `-`
        // no-hash mark, a git blob SHA) commits the name
        // with no md5 to compare: the generated namesake's
        // digest is a different file's bytes and must not
        // stand in for it. Only an absent plain entry
        // resolves through the generated entry.
        match self.listing.get(name) {
            Some(hash) if is_md5_digest(hash) => Ok(Some(hash.to_ascii_lowercase())),
            Some(_) => Ok(None),
            None => Ok(self.generated_md5(name)),
        }
    }

    fn contains(&self, name: &str) -> bool {
        self.listing.contains_key(name)
            || self
                .listing
                .keys()
                .any(|entry| generated_entry(entry).is_some_and(|(_service, file)| file == name))
    }
}

/// Per-URL download size cap for the gate's URL enforce leg,
/// in bytes. A download past it warns in the validator and
/// never proves the comparison.
#[cfg_attr(any(test, feature = "test-support"), allow(dead_code))]
const SOURCE_URL_MAX_BYTES: u64 = 1 << 30;

/// Aggregate bounds for one gate URL enforce run: a spec
/// naming many URL sources cannot block the gate worker
/// unboundedly in count, time, or bytes. Past a bound the
/// remaining downloads read too-large, which the gate reads
/// Unknown — unproven, never a pass.
#[cfg_attr(any(test, feature = "test-support"), allow(dead_code))]
const SOURCE_URL_MAX_URLS: usize = 32;
#[cfg_attr(any(test, feature = "test-support"), allow(dead_code))]
const SOURCE_URL_TOTAL_BYTES: u64 = 2 << 30;
#[cfg_attr(any(test, feature = "test-support"), allow(dead_code))]
const SOURCE_URL_TOTAL_SECS: u64 = 600;

/// The production URL downloader for the gate's URL enforce
/// leg: an in-process fetch per URL, identity encoding
/// requested, bounded by a
/// global timeout and the size cap. A failed fetch is
/// unreachable, which the validator refuses; the mechanism
/// itself never errors the gate run.
#[cfg_attr(any(test, feature = "test-support"), allow(dead_code))]
pub struct SystemUrlDownloader;

/// The shared system URL downloader.
#[cfg_attr(any(test, feature = "test-support"), allow(dead_code))]
pub static SYSTEM_URL_DOWNLOADER: SystemUrlDownloader = SystemUrlDownloader;

impl UrlDownloader for SystemUrlDownloader {
    fn download_urls(
        &self,
        _workdir: &std::path::Path,
        urls: &[String],
    ) -> Result<Vec<ServiceUrlOutcome>, ValidatorError> {
        let deadline =
            std::time::Instant::now() + std::time::Duration::from_secs(SOURCE_URL_TOTAL_SECS);
        let mut total_bytes = 0u64;
        let mut outcomes = Vec::with_capacity(urls.len());
        for (index, url) in urls.iter().enumerate() {
            if index >= SOURCE_URL_MAX_URLS
                || total_bytes >= SOURCE_URL_TOTAL_BYTES
                || std::time::Instant::now() >= deadline
            {
                outcomes.push(ServiceUrlOutcome::TooLarge);
                continue;
            }
            let cap = SOURCE_URL_MAX_BYTES.min(SOURCE_URL_TOTAL_BYTES - total_bytes);
            // The per-URL bound is a deadline of its own,
            // capped by the aggregate: redirect hops share
            // it, never reset it.
            let url_deadline =
                deadline.min(std::time::Instant::now() + std::time::Duration::from_secs(300));
            let (outcome, bytes_read) = download_url(url, cap, url_deadline);
            total_bytes += bytes_read;
            outcomes.push(outcome);
        }
        Ok(outcomes)
    }
}

/// Whether a URL host is internal: a non-global IP literal
/// or internal naming. The gate fetches spec-named URLs in
/// the daemon, so a submission naming an internal address
/// is unreachable here, never fetched. This judges the
/// name as spelled; the resolver below judges where a
/// public name actually resolves, and refuses the whole
/// answer when any address is internal. A non-http(s)
/// scheme is refused here too: the downloader speaks
/// http(s) only, on the first hop and every redirect.
#[cfg_attr(any(test, feature = "test-support"), allow(dead_code))]
fn host_is_internal(url: &str) -> bool {
    let Ok(parsed) = url::Url::parse(url) else {
        return true;
    };
    if !matches!(parsed.scheme(), "http" | "https") {
        return true;
    }
    let Some(host) = parsed.host_str() else {
        return true;
    };
    // Every trailing dot strips, and an empty label
    // anywhere refuses: `nas.lan..` must not slip the
    // suffix checks past a resolver that normalizes it.
    let host = host.trim_end_matches('.');
    if host.is_empty() || host.split('.').any(|label| label.is_empty()) {
        return true;
    }
    // An IP literal judges by the special-use tables first:
    // a public IPv6 literal carries no dot and is no
    // single-label name.
    let literal = host
        .strip_prefix('[')
        .and_then(|rest| rest.strip_suffix(']'))
        .unwrap_or(host);
    match literal.parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V4(ip)) => return ipv4_is_internal(ip),
        Ok(std::net::IpAddr::V6(ip)) => return ipv6_is_internal(ip),
        Err(_) => {}
    }
    let lower = host.to_ascii_lowercase();
    // Internal naming: localhost, the special-use and
    // de-facto internal suffixes, and any single-label
    // host, which resolves only through local
    // hosts/search domains.
    lower == "localhost"
        || !lower.contains('.')
        || [
            ".localhost",
            ".local",
            // Every .arpa name is infrastructure naming
            // (home.arpa, resolver.arpa, reverse zones),
            // never a public source host.
            ".arpa",
            ".internal",
            ".localdomain",
            ".test",
            // De-facto internal naming under non-delegated
            // TLDs (router/home/corp defaults).
            ".lan",
            ".home",
            ".corp",
            ".intranet",
            ".private",
            ".mail",
            ".domain",
            ".belkin",
            ".ip",
            ".fritz.box",
            ".example",
            ".invalid",
            ".onion",
            ".alt",
        ]
        .iter()
        .any(|suffix| lower.ends_with(suffix) || lower == suffix.trim_start_matches('.'))
}

/// The IPv4 prefixes a source download may not come from,
/// as (network, prefix length): the IANA special-use
/// registry entries that are not globally reachable, plus
/// multicast and reserved space:
/// this-host, private, CGNAT, loopback, link-local, IETF
/// protocol assignments, TEST-NET-1/2/3, benchmarking,
/// multicast, reserved, broadcast, and the deprecated 6to4
/// relay address. Globally reachable registry entries
/// (AS112, AMT, direct-delegation) stay fetchable, as do
/// the two globally reachable anycasts inside
/// `192.0.0.0/24` below; the terminated `192.88.99.0/24`
/// relay space around the blocked relay address is
/// ordinary public space again.
#[cfg_attr(any(test, feature = "test-support"), allow(dead_code))]
const IPV4_SPECIAL_USE: &[(u32, u32)] = &[
    (0x0000_0000, 8),  // 0.0.0.0/8 this-host
    (0x0a00_0000, 8),  // 10.0.0.0/8 private
    (0x6440_0000, 10), // 100.64.0.0/10 CGNAT
    (0x7f00_0000, 8),  // 127.0.0.0/8 loopback
    (0xa9fe_0000, 16), // 169.254.0.0/16 link-local
    (0xac10_0000, 12), // 172.16.0.0/12 private
    (0xc000_0000, 24), // 192.0.0.0/24 IETF special registry
    (0xc000_0200, 24), // 192.0.2.0/24 TEST-NET-1
    (0xc0a8_0000, 16), // 192.168.0.0/16 private
    (0xc612_0000, 15), // 198.18.0.0/15 benchmarking
    (0xc633_6400, 24), // 198.51.100.0/24 TEST-NET-2
    (0xcb00_7100, 24), // 203.0.113.0/24 TEST-NET-3
    (0xc058_6302, 32), // 192.88.99.2/32 6to4 relay (deprecated)
    (0xe000_0000, 4),  // 224.0.0.0/4 multicast
    (0xf000_0000, 4),  // 240.0.0.0/4 reserved + broadcast
];

/// Globally reachable anycasts inside a blocked IPv4
/// prefix: PCP anycast and TURN anycast in `192.0.0.0/24`.
#[cfg_attr(any(test, feature = "test-support"), allow(dead_code))]
const IPV4_FETCHABLE_EXCEPTIONS: &[(u32, u32)] = &[(0xc000_0009, 32), (0xc000_000a, 32)];

#[cfg_attr(any(test, feature = "test-support"), allow(dead_code))]
fn ipv4_is_internal(ip: std::net::Ipv4Addr) -> bool {
    let bits = u32::from(ip);
    let matches = |table: &[(u32, u32)]| {
        table
            .iter()
            .any(|(network, len)| bits >> (32 - len) == network >> (32 - len))
    };
    matches(IPV4_SPECIAL_USE) && !matches(IPV4_FETCHABLE_EXCEPTIONS)
}

/// The IPv6 prefixes a source download may not come from,
/// as (network, prefix length): unspecified/loopback,
/// NAT64 (both — embedding an IPv4 address, blocked
/// whatever the registry reachability flag says), discard
/// (both), the IETF protocol-assignments block (Teredo,
/// benchmarking, ORCHIDv2 and DET identifier space, and
/// the unallocated remainder), documentation (both), 6to4,
/// SRv6 SIDs, unique-local, link-local, site-local,
/// multicast. Globally reachable anycast/service entries
/// (AMT, AS112, direct-delegation AS112) stay fetchable,
/// as do the anycasts inside the protocol-assignments
/// block below.
/// An IPv4-mapped/compatible address judges as the IPv4
/// address it carries, before this table.
#[cfg_attr(any(test, feature = "test-support"), allow(dead_code))]
const IPV6_SPECIAL_USE: &[(u128, u32)] = &[
    (0x0000_0000_0000_0000_0000_0000_0000_0000, 128), // ::/128 unspecified
    (0x0000_0000_0000_0000_0000_0000_0000_0001, 128), // ::1/128 loopback
    (0x0064_ff9b_0000_0000_0000_0000_0000_0000, 96),  // 64:ff9b::/96 NAT64
    (0x0064_ff9b_0001_0000_0000_0000_0000_0000, 48),  // 64:ff9b:1::/48 local NAT64
    (0x0000_0000_0000_0000_ffff_0000_0000_0000, 96),  // ::ffff:0:0:0/96 IPv4-translated
    (0x0100_0000_0000_0000_0000_0000_0000_0000, 64),  // 100::/64 discard
    (0x0100_0000_0000_0001_0000_0000_0000_0000, 64),  // 100:0:0:1::/64 dummy
    (0x2001_0000_0000_0000_0000_0000_0000_0000, 23),  // 2001::/23 IETF protocol assignments
    (0x2001_0db8_0000_0000_0000_0000_0000_0000, 32),  // 2001:db8::/32 documentation
    (0x2002_0000_0000_0000_0000_0000_0000_0000, 16),  // 2002::/16 6to4
    (0x3fff_0000_0000_0000_0000_0000_0000_0000, 20),  // 3fff::/20 documentation
    (0x5f00_0000_0000_0000_0000_0000_0000_0000, 16),  // 5f00::/16 SRv6 SIDs
    (0xfc00_0000_0000_0000_0000_0000_0000_0000, 7),   // fc00::/7 unique-local
    (0xfe80_0000_0000_0000_0000_0000_0000_0000, 10),  // fe80::/10 link-local
    (0xfec0_0000_0000_0000_0000_0000_0000_0000, 10),  // fec0::/10 site-local
    (0xff00_0000_0000_0000_0000_0000_0000_0000, 8),   // ff00::/8 multicast
];

/// Globally reachable entries inside the blocked
/// `2001::/23` block: the anycast addresses, AMT, AS112.
#[cfg_attr(any(test, feature = "test-support"), allow(dead_code))]
const IPV6_FETCHABLE_EXCEPTIONS: &[(u128, u32)] = &[
    (0x2001_0001_0000_0000_0000_0000_0000_0001, 128), // 2001:1::1
    (0x2001_0001_0000_0000_0000_0000_0000_0002, 128), // 2001:1::2
    (0x2001_0001_0000_0000_0000_0000_0000_0003, 128), // 2001:1::3
    (0x2001_0003_0000_0000_0000_0000_0000_0000, 32),  // 2001:3::/32 AMT
    (0x2001_0004_0112_0000_0000_0000_0000_0000, 48),  // 2001:4:112::/48 AS112
];

#[cfg_attr(any(test, feature = "test-support"), allow(dead_code))]
fn ipv6_is_internal(ip: std::net::Ipv6Addr) -> bool {
    if let Some(mapped) = ip.to_ipv4() {
        return ipv4_is_internal(mapped);
    }
    // Outside 2000::/3 is reserved space, never a public
    // source host; every fetchable exception sits inside.
    if ip.segments()[0] & 0xe000 != 0x2000 {
        return true;
    }
    let bits = u128::from(ip);
    let matches = |table: &[(u128, u32)]| {
        table
            .iter()
            .any(|(network, len)| bits >> (128 - len) == network >> (128 - len))
    };
    matches(IPV6_SPECIAL_USE) && !matches(IPV6_FETCHABLE_EXCEPTIONS)
}

/// Whether a resolved address is internal, by the same
/// special-use tables a literal host judges by: a name
/// resolving to an address a literal spelling would refuse
/// is refused the same way.
#[cfg_attr(any(test, feature = "test-support"), allow(dead_code))]
fn ip_is_internal(ip: std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(ip) => ipv4_is_internal(ip),
        std::net::IpAddr::V6(ip) => ipv6_is_internal(ip),
    }
}

/// Judge one DNS answer for the downloader: an empty answer
/// refuses, and any internal address refuses the whole
/// answer, so a public name cannot smuggle an internal
/// address in beside a public one (the worker egress
/// proxy's rule, enforced here for the daemon itself).
/// The returned addresses, deduplicated, are the only ones
/// the connection may go to; the name is never re-resolved
/// at connect time.
#[cfg_attr(any(test, feature = "test-support"), allow(dead_code))]
fn judge_resolved_addresses(
    resolved: Vec<std::net::SocketAddr>,
) -> Result<Vec<std::net::SocketAddr>, String> {
    if resolved.is_empty() {
        return Err("the host resolved to no address".to_string());
    }
    if let Some(addr) = resolved.iter().find(|addr| ip_is_internal(addr.ip())) {
        return Err(format!(
            "the host resolved to internal address {}; refusing the whole answer",
            addr.ip()
        ));
    }
    let mut addrs: Vec<std::net::SocketAddr> = Vec::new();
    for addr in resolved {
        if !addrs.contains(&addr) {
            addrs.push(addr);
        }
    }
    Ok(addrs)
}

/// The downloader's resolver: the daemon-side boundary the
/// fetch cannot skip. It resolves the name itself (bounded
/// by the fetch deadline and the process-wide resolver
/// thread cap, `crate::bounded_net`), judges the whole
/// answer with [`judge_resolved_addresses`], and hands
/// ureq only the judged addresses, so the connection is
/// pinned to them and a second, inward answer at connect
/// time is never consulted. A literal address judges by
/// the same tables. Every failure — no answer, an internal
/// address in the answer, a resolution error or timeout —
/// fails closed as an unreachable download. Built per hop
/// beside the agent, so a redirect target resolves and
/// judges exactly like the first hop.
#[cfg_attr(any(test, feature = "test-support"), allow(dead_code))]
#[derive(Debug)]
struct PublicOnlyResolver {
    deadline: std::time::Instant,
}

#[cfg_attr(any(test, feature = "test-support"), allow(dead_code))]
impl ureq::unversioned::resolver::Resolver for PublicOnlyResolver {
    fn resolve(
        &self,
        uri: &ureq::http::Uri,
        _config: &ureq::config::Config,
        _timeout: ureq::unversioned::transport::NextTimeout,
    ) -> Result<ureq::unversioned::resolver::ResolvedSocketAddrs, ureq::Error> {
        let authority = uri.authority().ok_or(ureq::Error::HostNotFound)?;
        let port = authority
            .port_u16()
            .or_else(|| match uri.scheme_str() {
                Some("http") => Some(80),
                Some("https") => Some(443),
                _ => None,
            })
            .ok_or(ureq::Error::HostNotFound)?;
        let host = authority.host();
        let literal = host
            .strip_prefix('[')
            .and_then(|rest| rest.strip_suffix(']'))
            .unwrap_or(host);
        let resolved = if let Ok(ip) = literal.parse::<std::net::IpAddr>() {
            vec![std::net::SocketAddr::new(ip, port)]
        } else {
            let host = host.to_string();
            let stop = std::sync::atomic::AtomicBool::new(false);
            crate::bounded_net::resolve_bounded(
                &format!("{host}:{port}"),
                self.deadline,
                &stop,
                move || {
                    std::net::ToSocketAddrs::to_socket_addrs(&(host.as_str(), port))
                        .map(|addrs| addrs.collect::<Vec<_>>())
                },
            )
            .map_err(ureq::Error::Io)?
        };
        let judged = judge_resolved_addresses(resolved).map_err(|reason| {
            ureq::Error::Io(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                reason,
            ))
        })?;
        let mut addrs = self.empty();
        for addr in judged {
            // The whole answer judged above; past ureq's
            // address cap the extra judged addresses drop.
            let _ = addrs.try_push(addr);
        }
        Ok(addrs)
    }
}

/// One URL fetch judged as a download outcome, with the
/// bytes actually read (counted toward the aggregate bound
/// whatever the outcome). Redirects follow by hand, at most
/// five hops, and every hop passes the internal-host check
/// and resolves through [`PublicOnlyResolver`]: a public
/// URL cannot bounce the daemon inward, by name, by
/// redirect, or by a DNS answer pointing inward. No
/// environment proxy is consulted — the daemon enforces
/// the boundary itself, and a fetch that cannot prove its
/// destination public is unreachable. Identity
/// encoding is requested; an exact `gzip` content
/// encoding is decoded by ureq to the file bytes the md5
/// judges (the size cap counts decoded bytes; ureq strips
/// the encoding headers on that path, so a second encoding
/// beside gzip is judged on the decoded bytes alone), and
/// any other content encoding ureq leaves visible is
/// unreachable.
#[cfg_attr(any(test, feature = "test-support"), allow(dead_code))]
fn download_url(url: &str, cap: u64, deadline: std::time::Instant) -> (ServiceUrlOutcome, u64) {
    let mut current = url.to_string();
    for _hop in 0..=5 {
        if host_is_internal(&current) {
            return (ServiceUrlOutcome::Unreachable, 0);
        }
        // The agent is rebuilt per hop from the aggregate
        // deadline: a redirect chain cannot reset the time
        // bound hop by hop.
        let remaining = deadline.saturating_duration_since(std::time::Instant::now());
        if remaining.is_zero() {
            return (ServiceUrlOutcome::TooLarge, 0);
        }
        let config = ureq::Agent::config_builder()
            .timeout_global(Some(remaining))
            .max_redirects(0)
            // No proxy from the environment: a proxy would
            // resolve the target itself, past the resolver
            // boundary below, and its absence must not turn
            // the fetch into an unjudged direct one either.
            .proxy(None)
            .build();
        let agent = ureq::Agent::with_parts(
            config,
            ureq::unversioned::transport::DefaultConnector::default(),
            PublicOnlyResolver { deadline },
        );
        let response = agent
            .get(&current)
            .header("Accept-Encoding", "identity")
            .header("User-Agent", crate::http::USER_AGENT)
            .config()
            .http_status_as_error(false)
            .build()
            .call();
        let Ok(response) = response else {
            return (ServiceUrlOutcome::Unreachable, 0);
        };
        if response.status().is_redirection() {
            let Some(location) = response
                .headers()
                .get(ureq::http::header::LOCATION)
                .and_then(|value| value.to_str().ok())
            else {
                return (ServiceUrlOutcome::Unreachable, 0);
            };
            let Ok(next) = url::Url::parse(&current).and_then(|base| base.join(location)) else {
                return (ServiceUrlOutcome::Unreachable, 0);
            };
            current = next.to_string();
            continue;
        }
        if response.status() != ureq::http::StatusCode::OK {
            return (ServiceUrlOutcome::Unreachable, 0);
        }
        if response
            .headers()
            .get_all(ureq::http::header::CONTENT_ENCODING)
            .iter()
            .any(|value| {
                value
                    .to_str()
                    .map_or(true, |encoding| !encoding.eq_ignore_ascii_case("identity"))
            })
        {
            return (ServiceUrlOutcome::Unreachable, 0);
        }
        let body = response.into_body();
        if body.content_length().is_some_and(|len| len > cap) {
            return (ServiceUrlOutcome::TooLarge, 0);
        }
        // A counting reader: bytes read before a mid-body
        // error still count toward the aggregate bound.
        struct CountingReader<R> {
            inner: R,
            count: u64,
        }
        impl<R: std::io::Read> std::io::Read for CountingReader<R> {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                let read = self.inner.read(buf)?;
                self.count += read as u64;
                Ok(read)
            }
        }
        let mut reader = CountingReader {
            inner: std::io::Read::take(body.into_reader(), cap + 1),
            count: 0,
        };
        let mut digest = md5::Context::new();
        return match std::io::copy(&mut reader, &mut digest) {
            Ok(size) if size > cap => (ServiceUrlOutcome::TooLarge, reader.count),
            Ok(size) => (
                ServiceUrlOutcome::Downloaded {
                    md5: format!("{:x}", digest.finalize()),
                    size,
                },
                reader.count,
            ),
            Err(_) => (ServiceUrlOutcome::Unreachable, reader.count),
        };
    }
    (ServiceUrlOutcome::Unreachable, 0)
}

/// The test-support URL downloader: every download reads
/// past the size cap, which the validator warns over instead
/// of refusing, so a test gate run never fetches the network
/// and never proves a URL comparison it did not make. Probes
/// that judge the URL leg inject their own downloader.
#[cfg(any(test, feature = "test-support"))]
pub struct TooLargeUrlDownloader;

/// The shared test-support URL downloader.
#[cfg(any(test, feature = "test-support"))]
pub static TOO_LARGE_URL_DOWNLOADER: TooLargeUrlDownloader = TooLargeUrlDownloader;

#[cfg(any(test, feature = "test-support"))]
impl UrlDownloader for TooLargeUrlDownloader {
    fn download_urls(
        &self,
        _workdir: &std::path::Path,
        urls: &[String],
    ) -> Result<Vec<ServiceUrlOutcome>, ValidatorError> {
        Ok(urls.iter().map(|_| ServiceUrlOutcome::TooLarge).collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn name_set(list: &[&str]) -> BTreeSet<String> {
        list.iter().map(|name| name.to_string()).collect()
    }

    fn content_map(list: &[(&str, &str)]) -> BTreeMap<String, String> {
        list.iter()
            .map(|(name, text)| (name.to_string(), text.to_string()))
            .collect()
    }

    fn clean_view() -> (BTreeSet<String>, BTreeMap<String, String>) {
        (
            name_set(&["foo.spec", "foo.changes", "foo-2.0.tar.gz"]),
            content_map(&[("foo.spec", "Name: foo\nVersion: 2.0\n")]),
        )
    }

    #[test]
    fn policy_panic_is_contained_by_the_guard() {
        let result = guarded_policy_run(|| panic!("policy boom"));
        assert_eq!(result.expect_err("panic contained"), "policy boom");
        let clean =
            guarded_policy_run(SourcePolicyVerdict::default).expect("clean run passes through");
        assert_eq!(clean, SourcePolicyVerdict::default());
    }

    #[test]
    fn clean_submission_judges_clean() {
        let (names, contents) = clean_view();
        let verdict = judge_source_policy(Some("foo"), ListingKind::Obs, &names, &contents);
        assert_eq!(verdict, SourcePolicyVerdict::default(), "{verdict:?}");
    }

    #[test]
    fn allowed_service_modes_pass_and_generated_output_is_defined() {
        let (mut names, mut contents) = clean_view();
        names.insert("_service".to_string());
        names.insert("_service:download_files:foo-2.0.tar.gz".to_string());
        contents.insert(
            "_service".to_string(),
            "<services><service name=\"download_files\" mode=\"manual\"/></services>".to_string(),
        );
        let verdict = judge_source_policy(Some("foo"), ListingKind::Obs, &names, &contents);
        assert_eq!(verdict, SourcePolicyVerdict::default(), "{verdict:?}");
    }

    #[test]
    fn server_side_service_modes_refuse() {
        for (service, label) in [
            ("<service name=\"tar_scm\"/>", "absent mode"),
            ("<service name=\"tar_scm\" mode=\"default\"/>", "default"),
            (
                "<service name=\"tar_scm\" mode=\"serveronly\"/>",
                "serveronly",
            ),
            ("<service name=\"tar_scm\" mode=\"trylocal\"/>", "trylocal"),
            (
                "<service name=\"tar_scm\" mode=\"Manual\"/>",
                "case variant",
            ),
        ] {
            let (mut names, mut contents) = clean_view();
            names.insert("_service".to_string());
            contents.insert(
                "_service".to_string(),
                format!("<services>{service}</services>"),
            );
            let verdict = judge_source_policy(Some("foo"), ListingKind::Obs, &names, &contents);
            assert_eq!(verdict.findings.len(), 1, "{label}: {verdict:?}");
            assert_eq!(
                verdict.findings[0].rule, "service-mode-not-allowed",
                "{label}"
            );
            assert!(verdict.unknowns.is_empty(), "{label}: {verdict:?}");
        }
    }

    #[test]
    fn stray_generated_files_refuse() {
        // No _service at all, an undefined service, and a
        // malformed generated name each refuse.
        for stray in [
            "_service:tar_scm:foo.tar.gz",
            "_service:download_files",
            "_service::foo.tar.gz",
            "_service:tar_scm:",
        ] {
            let (mut names, contents) = clean_view();
            names.insert(stray.to_string());
            let verdict = judge_source_policy(Some("foo"), ListingKind::Obs, &names, &contents);
            assert_eq!(verdict.findings.len(), 1, "{stray}: {verdict:?}");
            assert_eq!(
                verdict.findings[0].rule, "generated-service-file-stray",
                "{stray}"
            );
        }
        // A defined service beside another service's output:
        // only the undefined output refuses.
        let (mut names, mut contents) = clean_view();
        names.insert("_service".to_string());
        names.insert("_service:obs_scm:foo.tar.gz".to_string());
        contents.insert(
            "_service".to_string(),
            "<services><service name=\"download_files\" mode=\"manual\"/></services>".to_string(),
        );
        let verdict = judge_source_policy(Some("foo"), ListingKind::Obs, &names, &contents);
        assert_eq!(verdict.findings.len(), 1, "{verdict:?}");
        assert_eq!(verdict.findings[0].rule, "generated-service-file-stray");
    }

    #[test]
    fn unread_or_malformed_service_file_never_passes() {
        let (mut names, mut contents) = clean_view();
        names.insert("_service".to_string());
        names.insert("_service:tar_scm:foo.tar.gz".to_string());
        // Bytes unread: modes and the defined set are unknown.
        let verdict = judge_source_policy(Some("foo"), ListingKind::Obs, &names, &contents);
        assert!(verdict.findings.is_empty(), "{verdict:?}");
        assert_eq!(verdict.unknowns.len(), 2, "{verdict:?}");
        // Malformed bytes refuse on the exact bytes read.
        contents.insert("_service".to_string(), "<services><service".to_string());
        let verdict = judge_source_policy(Some("foo"), ListingKind::Obs, &names, &contents);
        assert_eq!(verdict.findings.len(), 1, "{verdict:?}");
        assert_eq!(verdict.findings[0].rule, "service-file-malformed");
        // A commented-out service defines nothing.
        contents.insert(
            "_service".to_string(),
            "<services><!-- <service name=\"tar_scm\" mode=\"manual\"/> --></services>".to_string(),
        );
        let verdict = judge_source_policy(Some("foo"), ListingKind::Obs, &names, &contents);
        assert_eq!(verdict.findings.len(), 1, "{verdict:?}");
        assert_eq!(verdict.findings[0].rule, "generated-service-file-stray");
    }

    #[test]
    fn generated_only_spec_and_changes_match_the_target() {
        // A defined service generating the stem spec and
        // changes: the validated output basenames judge
        // against the target, contents read under the
        // original listing keys.
        let names = name_set(&[
            "_service",
            "_service:obs_scm:foo.spec",
            "_service:obs_scm:foo.changes",
        ]);
        let contents = content_map(&[
            (
                "_service",
                "<services><service name=\"obs_scm\" mode=\"manual\"/></services>",
            ),
            ("_service:obs_scm:foo.spec", "Name: foo\nVersion: 2.0\n"),
        ]);
        let verdict = judge_source_policy(Some("foo"), ListingKind::Obs, &names, &contents);
        assert_eq!(verdict, SourcePolicyVerdict::default(), "{verdict:?}");
        // An undefined service's output is no stem evidence:
        // the stray finding stands and the stem is missing.
        let names = name_set(&[
            "_service",
            "_service:other:foo.spec",
            "_service:other:foo.changes",
        ]);
        let verdict = judge_source_policy(Some("foo"), ListingKind::Obs, &names, &contents);
        assert!(
            verdict
                .findings
                .iter()
                .any(|finding| finding.rule == "spec-target-mismatch"),
            "{verdict:?}"
        );
    }

    #[test]
    fn name_spec_and_changes_must_match_the_target() {
        // Name naming another package.
        let (names, contents) = (
            name_set(&["foo.spec", "foo.changes"]),
            content_map(&[("foo.spec", "Name: bar\nVersion: 2.0\n")]),
        );
        let verdict = judge_source_policy(Some("foo"), ListingKind::Obs, &names, &contents);
        assert_eq!(verdict.findings.len(), 1, "{verdict:?}");
        assert_eq!(verdict.findings[0].rule, "name-target-mismatch");
        // No stem spec.
        let (names, contents) = (
            name_set(&["bar.spec", "bar.changes"]),
            content_map(&[("bar.spec", "Name: bar\nVersion: 2.0\n")]),
        );
        let verdict = judge_source_policy(Some("foo"), ListingKind::Obs, &names, &contents);
        assert_eq!(verdict.findings.len(), 1, "{verdict:?}");
        assert_eq!(verdict.findings[0].rule, "spec-target-mismatch");
        // No stem changes beside a matching spec.
        let (names, contents) = (
            name_set(&["foo.spec"]),
            content_map(&[("foo.spec", "Name: foo\nVersion: 2.0\n")]),
        );
        let verdict = judge_source_policy(Some("foo"), ListingKind::Obs, &names, &contents);
        assert_eq!(verdict.findings.len(), 1, "{verdict:?}");
        assert_eq!(verdict.findings[0].rule, "changes-target-mismatch");
        // No Name tag at all.
        let (names, contents) = (
            name_set(&["foo.spec", "foo.changes"]),
            content_map(&[("foo.spec", "Version: 2.0\n")]),
        );
        let verdict = judge_source_policy(Some("foo"), ListingKind::Obs, &names, &contents);
        assert_eq!(verdict.findings.len(), 1, "{verdict:?}");
        assert_eq!(verdict.findings[0].rule, "name-target-mismatch");
    }

    #[test]
    fn unjudgeable_name_inputs_are_unknown_never_pass() {
        // No target named.
        let (names, contents) = clean_view();
        let verdict = judge_source_policy(None, ListingKind::Obs, &names, &contents);
        assert!(verdict.findings.is_empty(), "{verdict:?}");
        assert_eq!(verdict.unknowns.len(), 1, "{verdict:?}");
        // A macro-bearing Name.
        let (names, contents) = (
            name_set(&["foo.spec", "foo.changes"]),
            content_map(&[("foo.spec", "%define pkgname foo\nName: %{pkgname}\n")]),
        );
        let verdict = judge_source_policy(Some("foo"), ListingKind::Obs, &names, &contents);
        assert!(verdict.findings.is_empty(), "{verdict:?}");
        assert_eq!(verdict.unknowns.len(), 1, "{verdict:?}");
        // The stem spec bytes unread.
        let (names, contents) = (name_set(&["foo.spec", "foo.changes"]), content_map(&[]));
        let verdict = judge_source_policy(Some("foo"), ListingKind::Obs, &names, &contents);
        assert!(verdict.findings.is_empty(), "{verdict:?}");
        assert_eq!(verdict.unknowns.len(), 1, "{verdict:?}");
    }

    #[test]
    fn git_spelling_equivalence_matches_plus_and_underscore() {
        let (names, contents) = (
            name_set(&["libfoo__.spec", "libfoo__.changes"]),
            content_map(&[("libfoo__.spec", "Name: libfoo++\nVersion: 2.0\n")]),
        );
        let verdict = judge_source_policy(Some("libfoo++"), ListingKind::Obs, &names, &contents);
        assert_eq!(verdict, SourcePolicyVerdict::default(), "{verdict:?}");
    }

    #[test]
    fn case_variant_stem_spec_judges() {
        let (names, contents) = (
            name_set(&["Foo.SPEC", "foo.changes"]),
            content_map(&[("Foo.SPEC", "Name: foo\nVersion: 2.0\n")]),
        );
        let verdict = judge_source_policy(Some("foo"), ListingKind::Obs, &names, &contents);
        assert_eq!(verdict, SourcePolicyVerdict::default(), "{verdict:?}");
    }

    #[test]
    fn spec_less_view_judges_only_the_service_rules() {
        let (names, contents) = (
            name_set(&["_service", "Dockerfile"]),
            content_map(&[(
                "_service",
                "<services><service name=\"docker\"/></services>",
            )]),
        );
        let verdict = judge_source_policy(Some("foo"), ListingKind::Obs, &names, &contents);
        assert_eq!(verdict.findings.len(), 1, "{verdict:?}");
        assert_eq!(verdict.findings[0].rule, "service-mode-not-allowed");
        assert!(verdict.unknowns.is_empty(), "{verdict:?}");
    }

    #[test]
    fn git_tree_generated_files_refuse_even_when_defined() {
        // In a git tree any `_service:*` file is generated
        // output committed to the checkout; the defined
        // service does not excuse it.
        let (mut names, mut contents) = clean_view();
        names.insert("_service".to_string());
        names.insert("_service:tar_scm:foo-2.0.tar.gz".to_string());
        contents.insert(
            "_service".to_string(),
            "<services><service name=\"tar_scm\" mode=\"manual\"/></services>".to_string(),
        );
        let verdict = judge_source_policy(Some("foo"), ListingKind::GitTree, &names, &contents);
        assert_eq!(verdict.findings.len(), 1, "{verdict:?}");
        assert_eq!(verdict.findings[0].rule, "generated-service-file-stray");
    }

    #[test]
    fn service_xml_names_are_case_sensitive() {
        // OBS parses `_service` case-sensitively: `MODE=` is
        // no mode there, so the service runs server-side.
        let (mut names, mut contents) = clean_view();
        names.insert("_service".to_string());
        contents.insert(
            "_service".to_string(),
            "<services><service name=\"tar_scm\" MODE=\"manual\"/></services>".to_string(),
        );
        let verdict = judge_source_policy(Some("foo"), ListingKind::Obs, &names, &contents);
        assert_eq!(verdict.findings.len(), 1, "{verdict:?}");
        assert_eq!(verdict.findings[0].rule, "service-mode-not-allowed");
    }

    #[test]
    fn internal_url_hosts_are_never_fetched() {
        for url in [
            "http://127.0.0.1/foo.tar.gz",
            "http://10.0.0.5/foo.tar.gz",
            "http://192.168.1.1/foo.tar.gz",
            "http://[::1]/foo.tar.gz",
            "http://localhost/foo.tar.gz",
            "not a url",
        ] {
            assert!(host_is_internal(url), "{url}");
        }
        assert!(!host_is_internal("https://example.org/foo.tar.gz"));
        for url in [
            "http://[::ffff:127.0.0.1]/foo.tar.gz",
            "http://localhost./foo.tar.gz",
            "http://foo.localhost/foo.tar.gz",
            "http://100.64.0.1/foo.tar.gz",
            "http://169.254.169.254/latest/meta-data/",
            "http://224.0.0.1/foo.tar.gz",
            "http://255.255.255.255/foo.tar.gz",
            "http://printer.local/foo.tar.gz",
            "http://nas.home.arpa/foo.tar.gz",
            "http://[64:ff9b::a9fe:a9fe]/foo.tar.gz",
            "http://[2002:7f00:1::]/foo.tar.gz",
            "http://[fec0::1]/foo.tar.gz",
            "http://[100::1]/foo.tar.gz",
            "http://nas/foo.tar.gz",
            "http://metadata.google.internal/foo.tar.gz",
            "http://localhost.localdomain/foo.tar.gz",
            "http://[2001::1]/foo.tar.gz",
            "http://[2001:2::1]/foo.tar.gz",
            "http://[2001:20::1]/foo.tar.gz",
            "http://[5f00::1]/foo.tar.gz",
            "http://[3fff::1]/foo.tar.gz",
            "http://foo.test/foo.tar.gz",
            "http://foo.onion/foo.tar.gz",
            "http://home.arpa/foo.tar.gz",
            "http://10.in-addr.arpa/foo.tar.gz",
            "http://nas.lan/foo.tar.gz",
            "http://host.corp/foo.tar.gz",
            "http://[::ffff:0:127.0.0.1]/foo.tar.gz",
            "http://fritz.box/foo.tar.gz",
            "http://nas.fritz.box/foo.tar.gz",
            "http://speedport.ip/foo.tar.gz",
            "http://nas.lan../foo.tar.gz",
            "http://127.0.0.1../foo.tar.gz",
            "http://[4000::1]/foo.tar.gz",
            "http://[e000::1]/foo.tar.gz",
            "http://192.88.99.2/foo.tar.gz",
            "http://[100:0:0:1::1]/foo.tar.gz",
            "http://[2001:10::1]/foo.tar.gz",
            "http://[2001:30::1]/foo.tar.gz",
        ] {
            assert!(host_is_internal(url), "{url}");
        }
        for url in [
            "https://[2606:4700:4700::1111]/foo.tar.gz",
            "http://192.0.0.9/foo.tar.gz",
            "http://192.31.196.1/foo.tar.gz",
            "http://[2001:3::1]/foo.tar.gz",
            "http://[2001:1::1]/foo.tar.gz",
        ] {
            assert!(!host_is_internal(url), "{url}");
        }
    }

    #[test]
    fn namespace_qualified_mode_is_no_mode() {
        // A namespace-qualified `x:mode=` is no mode to OBS,
        // so the service runs server-side.
        let (mut names, mut contents) = clean_view();
        names.insert("_service".to_string());
        contents.insert(
            "_service".to_string(),
            "<services xmlns:x=\"urn:x\"><service name=\"tar_scm\" x:mode=\"manual\"/></services>"
                .to_string(),
        );
        let verdict = judge_source_policy(Some("foo"), ListingKind::Obs, &names, &contents);
        assert_eq!(verdict.findings.len(), 1, "{verdict:?}");
        assert_eq!(verdict.findings[0].rule, "service-mode-not-allowed");

        // A namespace-qualified service element refuses as
        // malformed, never drops silently.
        let (mut names, mut contents) = clean_view();
        names.insert("_service".to_string());
        contents.insert(
            "_service".to_string(),
            "<services><service xmlns=\"urn:x\" name=\"tar_scm\"/></services>".to_string(),
        );
        let verdict = judge_source_policy(Some("foo"), ListingKind::Obs, &names, &contents);
        assert_eq!(verdict.findings.len(), 1, "{verdict:?}");
        assert_eq!(verdict.findings[0].rule, "service-file-malformed");
    }

    #[test]
    fn empty_service_file_and_duplicate_stem_specs_judge() {
        // A verified zero-byte `_service` (present in the
        // contents map, empty) is malformed XML, a proven
        // policy violation — never the unread unknown an
        // absent entry reads.
        let (mut names, mut contents) = clean_view();
        names.insert("_service".to_string());
        contents.insert("_service".to_string(), String::new());
        let verdict = judge_source_policy(Some("foo"), ListingKind::Obs, &names, &contents);
        assert_eq!(verdict.findings.len(), 1, "{verdict:?}");
        assert_eq!(verdict.findings[0].rule, "service-file-malformed");
        assert!(verdict.unknowns.is_empty(), "{verdict:?}");
        // Absent bytes beside the same listing stay unknown.
        contents.remove("_service");
        let verdict = judge_source_policy(Some("foo"), ListingKind::Obs, &names, &contents);
        assert!(verdict.findings.is_empty(), "{verdict:?}");
        assert_eq!(verdict.unknowns.len(), 1, "{verdict:?}");

        // Case-variant duplicate stem specs each judge: the
        // second carries a foreign Name.
        let (mut names, mut contents) = clean_view();
        names.insert("Foo.SPEC".to_string());
        contents.insert(
            "Foo.SPEC".to_string(),
            "Name: bar\nVersion: 2.0\n".to_string(),
        );
        let verdict = judge_source_policy(Some("foo"), ListingKind::Obs, &names, &contents);
        assert_eq!(verdict.findings.len(), 1, "{verdict:?}");
        assert_eq!(verdict.findings[0].rule, "name-target-mismatch");
    }

    #[test]
    fn listing_committed_normalizes_uppercase_md5() {
        let listing: BTreeMap<String, String> =
            [("foo-2.0.tar.gz".to_string(), "C".repeat(32))].into();
        let committed = ListingCommitted { listing: &listing };
        assert_eq!(
            committed.md5("foo-2.0.tar.gz").unwrap(),
            Some("c".repeat(32))
        );
    }

    #[test]
    fn listing_committed_reads_plain_and_generated_md5s() {
        let listing = BTreeMap::from([
            ("foo.spec".to_string(), "a".repeat(32)),
            (
                "_service:download_files:foo-2.0.tar.gz".to_string(),
                "c".repeat(32),
            ),
            ("bar.tar.gz".to_string(), "d".repeat(40)),
            ("_service".to_string(), "e".repeat(32)),
        ]);
        let committed = ListingCommitted { listing: &listing };
        assert_eq!(committed.md5("foo.spec").unwrap(), Some("a".repeat(32)));
        assert_eq!(
            committed.md5("foo-2.0.tar.gz").unwrap(),
            Some("c".repeat(32))
        );
        // A git blob SHA commits the name with no md5.
        assert_eq!(committed.md5("bar.tar.gz").unwrap(), None);
        assert!(committed.contains("bar.tar.gz"));
        assert!(committed.contains("foo-2.0.tar.gz"));
        assert!(committed.contains("_service"));
        assert!(!committed.contains("missing.tar.gz"));
        assert_eq!(committed.md5("missing.tar.gz").unwrap(), None);
    }

    #[test]
    fn unread_service_definitions_leave_generated_stem_unjudged() {
        // The `_service` bytes unread: a generated foo.spec
        // and foo.changes could supply both stems if their
        // service is defined, so neither stem is a proven
        // missing-stem error.
        let names = name_set(&[
            "_service",
            "_service:obs_scm:foo.spec",
            "_service:obs_scm:foo.changes",
        ]);
        let contents = content_map(&[]);
        let verdict = judge_source_policy(Some("foo"), ListingKind::Obs, &names, &contents);
        assert!(verdict.findings.is_empty(), "{verdict:?}");
        assert!(
            verdict
                .unknowns
                .iter()
                .any(|unknown| unknown.contains("stem spec is unjudged")),
            "{verdict:?}"
        );
        assert!(
            verdict
                .unknowns
                .iter()
                .any(|unknown| unknown.contains("stem changes file is unjudged")),
            "{verdict:?}"
        );
        // No generated entry could supply the foo stem: the
        // missing stem is proven beside the unread service.
        let names = name_set(&[
            "_service",
            "_service:obs_scm:bar.spec",
            "_service:obs_scm:bar.changes",
        ]);
        let verdict = judge_source_policy(Some("foo"), ListingKind::Obs, &names, &contents);
        assert!(
            verdict
                .findings
                .iter()
                .any(|finding| finding.rule == "spec-target-mismatch"),
            "{verdict:?}"
        );
        // A malformed `_service` proves its own finding; the
        // generated stem beside it is still unjudged, never
        // a second proven missing stem.
        let names = name_set(&[
            "_service",
            "_service:obs_scm:foo.spec",
            "_service:obs_scm:foo.changes",
        ]);
        let contents = content_map(&[("_service", "<services><service")]);
        let verdict = judge_source_policy(Some("foo"), ListingKind::Obs, &names, &contents);
        assert_eq!(verdict.findings.len(), 1, "{verdict:?}");
        assert_eq!(verdict.findings[0].rule, "service-file-malformed");
    }

    #[test]
    fn unread_service_definitions_leave_generated_changes_unjudged() {
        // Plain stem spec read and matching, the stem
        // changes only as generated output, definitions
        // unread: the changes stem is unjudged.
        let names = name_set(&["_service", "foo.spec", "_service:obs_scm:foo.changes"]);
        let contents = content_map(&[("foo.spec", "Name: foo\nVersion: 2.0\n")]);
        let verdict = judge_source_policy(Some("foo"), ListingKind::Obs, &names, &contents);
        assert!(verdict.findings.is_empty(), "{verdict:?}");
        assert!(
            verdict
                .unknowns
                .iter()
                .any(|unknown| unknown.contains("stem changes file is unjudged")),
            "{verdict:?}"
        );
        // No changes entry anywhere: proven missing even
        // beside the unread service definitions.
        let names = name_set(&["_service", "foo.spec"]);
        let verdict = judge_source_policy(Some("foo"), ListingKind::Obs, &names, &contents);
        assert!(
            verdict
                .findings
                .iter()
                .any(|finding| finding.rule == "changes-target-mismatch"),
            "{verdict:?}"
        );
    }

    #[test]
    fn listing_committed_plain_entry_without_md5_never_reads_generated_namesake() {
        // A plain entry present with the `-` no-hash mark
        // (or a git blob SHA) commits no md5: the generated
        // namesake's digest must not stand in for it.
        for plain in ["-".to_string(), "d".repeat(40)] {
            let listing = BTreeMap::from([
                ("foo-2.0.tar.gz".to_string(), plain),
                (
                    "_service:download_files:foo-2.0.tar.gz".to_string(),
                    "c".repeat(32),
                ),
            ]);
            let committed = ListingCommitted { listing: &listing };
            assert_eq!(committed.md5("foo-2.0.tar.gz").unwrap(), None);
            assert!(committed.contains("foo-2.0.tar.gz"));
        }
    }

    #[test]
    fn resolved_addresses_judge_the_whole_answer() {
        let addr = |text: &str| text.parse::<std::net::SocketAddr>().unwrap();
        // Empty and mixed answers refuse whole.
        assert!(judge_resolved_addresses(Vec::new()).is_err());
        assert!(
            judge_resolved_addresses(vec![addr("93.184.216.34:443"), addr("10.0.0.5:443")])
                .is_err()
        );
        assert!(
            judge_resolved_addresses(vec![addr("[2606:4700:4700::1111]:443"), addr("[::1]:443")])
                .is_err()
        );
        // An all-public answer passes, deduplicated.
        assert_eq!(
            judge_resolved_addresses(vec![
                addr("93.184.216.34:443"),
                addr("93.184.216.34:443"),
                addr("[2606:4700:4700::1111]:443"),
            ])
            .unwrap(),
            vec![
                addr("93.184.216.34:443"),
                addr("[2606:4700:4700::1111]:443")
            ]
        );
    }

    #[test]
    fn public_only_resolver_refuses_internal_literals() {
        use ureq::unversioned::resolver::Resolver as _;
        let resolver = PublicOnlyResolver {
            deadline: std::time::Instant::now() + std::time::Duration::from_secs(5),
        };
        let config = ureq::Agent::config_builder().proxy(None).build();
        let resolve = |uri: &str| {
            resolver.resolve(
                &uri.parse::<ureq::http::Uri>().unwrap(),
                &config,
                ureq::unversioned::transport::NextTimeout::default(),
            )
        };
        // A literal internal destination refuses in the
        // resolver itself, redirect hop or first hop alike.
        assert!(resolve("http://127.0.0.1/foo.tar.gz").is_err());
        assert!(resolve("http://[::1]/foo.tar.gz").is_err());
        assert!(resolve("https://192.168.1.1/foo.tar.gz").is_err());
        // A public literal resolves to exactly itself.
        let addrs = resolve("https://93.184.216.34/foo.tar.gz").unwrap();
        assert_eq!(
            addrs.iter().collect::<Vec<_>>(),
            vec![&"93.184.216.34:443".parse::<std::net::SocketAddr>().unwrap()]
        );
        // Non-http(s) schemes never fetch.
        assert!(host_is_internal("ftp://example.org/foo.tar.gz"));
        assert!(host_is_internal("file:///etc/passwd"));
    }
}
