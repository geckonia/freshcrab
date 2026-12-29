//! Source-policy judge: the submission-context rules a spec
//! linter cannot judge without the checkout — `_service`
//! modes and stray generated `_service:*` files, beside the
//! duplicate plain-name ambiguity the registry view cannot
//! see. Factory's source check declines a submission that
//! breaks any of them, so the daemon gate and the review
//! grading judge them before filing or acceptance instead of
//! learning from the decline.
//!
//! Neighbouring rules are not reimplemented here. Files no
//! `Source:`/`Patch:` entry mentions are geectl's
//! `SourceFilesValidator`, the URL enforce comparison
//! (download each URL `Source:`, compare with the committed
//! file) is geectl's `SourceUrlValidator`, and a `.changes`
//! file naming no built (sub)package (`45-stale-changes`) is
//! geectl's `StaleChangesValidator`; callers run those beside
//! this judge over the same view, so each rule has one
//! definition. This module supplies the gate's committed side
//! and downloader inputs for the URL validator. The `_service`
//! grammar, the submission mode allowlist, and the stray
//! generated-file judgement are the validator's
//! `judge_service_listing` (the registry's
//! `ServiceModeValidator` core): this judge supplies the
//! listing kind and folds its findings and unknowns in,
//! instead of parsing `_service` itself.
//!
//! The judge is pure over names and the contents the caller
//! already read. A rule the inputs cannot judge — `_service`
//! bytes unread, a duplicate plain name with differing or
//! unread copies — is an unknown, never a pass.
//!
//! The remaining Factory source-validator rules
//! (`obs-service-source_validator`) split three ways. Already
//! typed in geectl and run beside this judge: files present
//! and referenced plus invalid names and the `http:` URL
//! warning (`20-files-present-and-referenced`, upstream
//! #102) in `SourceFilesValidator`/`SourceUrlValidator`,
//! patches applied (`30-patches-applied`) in
//! `PatchesAppliedValidator`, stale `.changes`
//! (`45-stale-changes`) in `StaleChangesValidator`, spec
//! version shape
//! (`50-spec-version`) and the deprecated `rust-packaging`
//! requirement (`80-rust-enforce-audit-capability`) in
//! `SpecShapeValidator`, and the changes sequence
//! (`40-sequence-changes`) in the changelog validator.
//! Ingested here, over the same names-and-contents view:
//! the `_service` mode and generated-file rules above. The
//! remaining ingested rules run from the registry beside
//! this judge,
//! over the effective view the callers build from the same
//! listing: keyring count and signature-without-keyring
//! (`25-keyring-validate`, in `ByteContentValidator`),
//! forbidden `%files` paths (`60-spec-filelist`, in
//! `ForbiddenFilesPathsValidator`), `baselibs.conf`
//! references (`70-baselibs`, in `BaselibsValidator`), the
//! rust audit rule (`80-rust-enforce-audit-capability`, in
//! `RustServiceValidator`), and the `Name:`/spec/changes
//! stem against the target package (in
//! `NameTargetValidator`, whose target arrives through the
//! run context). A registry rule the view cannot judge
//! reports skipped and the callers read it unknown, never
//! a pass. Byte-judging
//! rules — empty or non-validating patches,
//! encrypted/empty zips (`20`), signature verification
//! against the package keyring (`25`) — run beside this
//! judge in geectl's `ByteContentValidator` over the daemon
//! evidence bytes (signed payloads included); skipped byte
//! rules read Unknown, and the signing delta guard
//! (`crate::signing_delta`) refuses a dropped keyring or
//! signature and changed keyring material against the
//! target. Not ingested, with reason: the interactive
//! special-file prompts and the
//! `setBadness` rpmlintrc prompt (`20`) are review prompts,
//! not filing rules, and `setBadness` is rpmcrab's; the
//! `%doc` COPYING/LICENSE warning (`60`) is rpmcrab's
//! licence-marking check. A `tar_scm` checkout directory
//! (upstream #170) is local state and never a listing
//! entry, so it cannot false-positive here. Findings surface to the caller, deduplicated and
//! bounded with a truncation summary naming the bound
//! (upstream #174).
//!
//! The gate downloader fetches spec-named URLs in the
//! daemon itself, so it carries the outbound boundary
//! itself rather than relying on a filtering egress proxy
//! the daemon may not sit behind. That boundary — literal
//! internal hosts and internal naming never fetched, a
//! public name resolved and the whole answer refused when
//! any resolved address is internal, connection only to
//! the judged addresses on the first hop and every
//! redirect, no environment proxy, resolution failure
//! fails closed — is geectl's shared bounded GET
//! (`geectl::bounded_get`, public-only egress); this
//! module keeps only the gate's aggregate bounds (URL
//! count, total bytes, total time) around it.

use crate::diagnostic::bounded_message;
use crate::validate::has_suffix_ignore_case;
use geectl::bounded_get::{BoundedGetEgress, BoundedGetOptions, BoundedGetOutcome, fetch_md5};
use geectl::local_build::{ServiceUrlOutcome, UrlDownloader};
use geectl::validators::CommittedFiles;
use opensuse_source_validator::error::Error as ValidatorError;
use opensuse_source_validator::validators::{
    ServiceListingKind, ServicePolicy, generated_service_entry, judge_service_listing,
};
use std::collections::{BTreeMap, BTreeSet};

/// One source-policy problem: its rule and the evidence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyFinding {
    /// The rule that fired.
    pub rule: &'static str,
    /// The human-readable evidence.
    pub message: String,
}

/// The most entries one verdict category carries before
/// the remainder collapses into a truncation summary: a
/// submitter-controlled file naming a problem per line
/// must not mint a finding per line. The summary keeps
/// the truncation visible, never a silent drop.
const MAX_POLICY_ENTRIES: usize = 64;

/// One judge run: the findings, plus the rules the inputs
/// could not judge. A clean verdict carries neither.
/// Identical entries report once, and each category is
/// capped at [`MAX_POLICY_ENTRIES`] plus its truncation
/// summary.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SourcePolicyVerdict {
    /// Problems proven on the exact names and bytes read.
    pub findings: Vec<PolicyFinding>,
    /// Warnings proven on the exact names and bytes read:
    /// reported to the caller, never a refusal. The rules
    /// still judged here refuse or read unknown; the
    /// warning-severity rules run from the registry beside
    /// this judge, so this stays empty until a local rule
    /// warns again.
    pub warnings: Vec<PolicyFinding>,
    /// Rules that could not run over these inputs, named.
    pub unknowns: Vec<String>,
    findings_truncated: bool,
    unknowns_truncated: bool,
}

impl SourcePolicyVerdict {
    fn finding(&mut self, rule: &'static str, message: String) {
        let message = bounded_message(message);
        if self
            .findings
            .iter()
            .any(|held| held.rule == rule && held.message == message)
        {
            return;
        }
        if self.findings.len() >= MAX_POLICY_ENTRIES {
            if !self.findings_truncated {
                self.findings_truncated = true;
                self.findings.push(PolicyFinding {
                    rule: "source-policy-findings-truncated",
                    message: format!(
                        "further source-policy findings omitted beyond the first {MAX_POLICY_ENTRIES}"
                    ),
                });
            }
            return;
        }
        self.findings.push(PolicyFinding { rule, message });
    }

    fn unknown(&mut self, reason: String) {
        let reason = bounded_message(reason);
        if self.unknowns.contains(&reason) {
            return;
        }
        if self.unknowns.len() >= MAX_POLICY_ENTRIES {
            if !self.unknowns_truncated {
                self.unknowns_truncated = true;
                self.unknowns.push(format!(
                    "further source-policy unknowns omitted beyond the first {MAX_POLICY_ENTRIES}"
                ));
            }
            return;
        }
        self.unknowns.push(reason);
    }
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
    _target_package: Option<&str>,
    kind: ListingKind,
    names: &BTreeSet<String>,
    contents: &BTreeMap<String, String>,
) -> SourcePolicyVerdict {
    let mut verdict = SourcePolicyVerdict::default();
    // The validator's service judgement over the raw listing:
    // modes against the submission allowlist, stray generated
    // files by listing kind, unread or malformed `_service`
    // bytes unknown or refusing, never a pass. Absence from
    // the contents map is the unread mark: the callers read
    // `_service` whenever the listing names it, so a present
    // empty string is a verified zero-byte file — malformed,
    // never an unread unknown.
    let listing = match kind {
        ListingKind::Obs => ServiceListingKind::Obs,
        ListingKind::GitTree => ServiceListingKind::GitTree,
    };
    let judgement = judge_service_listing(
        names.iter().map(String::as_str),
        contents.get("_service").map(|text| text.as_bytes()),
        ServicePolicy::submission(listing),
    );
    for finding in &judgement.findings {
        verdict.finding(finding.rule, finding.message.clone());
    }
    for unknown in &judgement.unknowns {
        verdict.unknown(unknown.clone());
    }
    let defined = judgement.defined.as_ref();
    judge_duplicate_plain_names(kind, names, defined, contents, &mut verdict);
    verdict
}

/// The plain name one listing entry carries in the
/// effective view, or `None` when it is no effective file:
/// a plain entry under its own name, generated output of a
/// defined service under its plain name.
fn effective_plain_name(
    kind: ListingKind,
    name: &str,
    defined: Option<&BTreeSet<String>>,
) -> Option<String> {
    match generated_service_entry(name) {
        Some((service, file)) => match (kind, defined) {
            (ListingKind::Obs, Some(defined)) if defined.contains(service) => {
                Some(file.to_string())
            }
            _ => None,
        },
        None if name.starts_with("_service:") => None,
        None => Some(name.to_string()),
    }
}

/// Duplicate plain names in the effective view: a plain
/// entry and defined generated output (or two generated
/// copies) collapse to one effective name, so which
/// copy's bytes the rules judge is ambiguous when the
/// read copies differ — Unknown, beside any finding the
/// names alone prove. A duplicate whose bytes this judge
/// reads (`baselibs.conf`, spec, changes) is Unknown
/// unless every copy was read with the same bytes:
/// sameness is never assumed from one copy. A duplicate
/// name carrying no judged bytes here (a tarball) is no
/// ambiguity for these rules; the byte-content leg
/// judges its own duplicates over the evidence bytes,
/// collapsing plain and generated copies to the plain
/// name in the daemon evidence and in review grading
/// alike, so differing byte copies read Unknown there.
/// Returns the plain names read Unknown, so a rule
/// judging one copy's bytes does not also claim a
/// finding from it.
fn judge_duplicate_plain_names(
    kind: ListingKind,
    names: &BTreeSet<String>,
    defined: Option<&BTreeSet<String>>,
    contents: &BTreeMap<String, String>,
    verdict: &mut SourcePolicyVerdict,
) -> BTreeSet<String> {
    let mut copies: BTreeMap<String, Vec<&String>> = BTreeMap::new();
    for name in names {
        if let Some(plain) = effective_plain_name(kind, name, defined) {
            copies.entry(plain).or_default().push(name);
        }
    }
    let mut unknown = BTreeSet::new();
    for (plain, copies) in copies {
        if copies.len() < 2 {
            continue;
        }
        let read: Vec<&String> = copies
            .iter()
            .filter_map(|copy| contents.get(*copy))
            .collect();
        let differing = read.iter().any(|bytes| Some(bytes) != read.first());
        let byte_judged = plain == "baselibs.conf"
            || text_stem(&plain, ".spec").is_some()
            || text_stem(&plain, ".changes").is_some();
        let unproven = byte_judged && read.len() < copies.len();
        if differing || unproven {
            verdict.unknown(format!(
                "duplicate entries carry the plain name {plain} with differing or unread bytes, so which copy the source-policy rules judge is unjudged"
            ));
            unknown.insert(plain);
        }
    }
    unknown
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
            let (_service, file) = generated_service_entry(entry)?;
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
            || self.listing.keys().any(|entry| {
                generated_service_entry(entry).is_some_and(|(_service, file)| file == name)
            })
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
            let (outcome, bytes_read) = match fetch_md5(
                url,
                &BoundedGetOptions {
                    max_bytes: cap,
                    deadline: url_deadline,
                    max_redirects: 5,
                    egress: BoundedGetEgress::PublicOnly,
                    user_agent: Some(crate::http::USER_AGENT.to_string()),
                    connect_timeout: None,
                    read_timeout: None,
                },
            ) {
                BoundedGetOutcome::Downloaded {
                    md5,
                    size,
                    bytes_read,
                } => (ServiceUrlOutcome::Downloaded { md5, size }, bytes_read),
                BoundedGetOutcome::TooLarge { bytes_read } => {
                    (ServiceUrlOutcome::TooLarge, bytes_read)
                }
                BoundedGetOutcome::Unreachable { bytes_read, .. } => {
                    (ServiceUrlOutcome::Unreachable, bytes_read)
                }
            };
            total_bytes += bytes_read;
            outcomes.push(outcome);
        }
        Ok(outcomes)
    }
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
    fn duplicate_plain_name_with_differing_bytes_is_unknown() {
        // A plain entry and defined generated output under
        // the same plain name collapse in the effective
        // view: when their read bytes differ, which copy
        // the rules judge is ambiguous, so the verdict is
        // Unknown beside any proven finding. The same
        // bytes judge clean, and a byte-judged duplicate
        // whose generated copy was not read is Unknown —
        // sameness is unproven, never assumed. A duplicate
        // tarball name carries no judged bytes here and
        // stays clean.
        let service = "<services><service name=\"generate\" mode=\"manual\"/></services>";
        // baselibs.conf: plain clean, generated differing.
        let (mut names, mut contents) = clean_view();
        names.insert("_service".to_string());
        names.insert("baselibs.conf".to_string());
        names.insert("_service:generate:baselibs.conf".to_string());
        contents.insert("_service".to_string(), service.to_string());
        contents.insert("baselibs.conf".to_string(), "foo\n".to_string());
        contents.insert(
            "_service:generate:baselibs.conf".to_string(),
            "libgone1\n".to_string(),
        );
        let verdict = judge_source_policy(Some("foo"), ListingKind::Obs, &names, &contents);
        assert!(
            verdict
                .unknowns
                .iter()
                .any(|u| u.contains("baselibs.conf") && u.contains("duplicate")),
            "{verdict:?}"
        );
        // Same bytes on both copies judge clean.
        contents.insert(
            "_service:generate:baselibs.conf".to_string(),
            "foo\n".to_string(),
        );
        let verdict = judge_source_policy(Some("foo"), ListingKind::Obs, &names, &contents);
        assert_eq!(verdict, SourcePolicyVerdict::default(), "{verdict:?}");
        // Generated copy unread: sameness unproven.
        contents.remove("_service:generate:baselibs.conf");
        let verdict = judge_source_policy(Some("foo"), ListingKind::Obs, &names, &contents);
        assert!(
            verdict
                .unknowns
                .iter()
                .any(|u| u.contains("baselibs.conf") && u.contains("duplicate")),
            "{verdict:?}"
        );
        // A duplicate .changes name with differing read
        // bytes is Unknown the same way.
        let (mut names, mut contents) = clean_view();
        names.insert("_service".to_string());
        names.insert("_service:generate:foo.changes".to_string());
        contents.insert("_service".to_string(), service.to_string());
        contents.insert("foo.changes".to_string(), "one\n".to_string());
        contents.insert(
            "_service:generate:foo.changes".to_string(),
            "two\n".to_string(),
        );
        let verdict = judge_source_policy(Some("foo"), ListingKind::Obs, &names, &contents);
        assert!(
            verdict
                .unknowns
                .iter()
                .any(|u| u.contains("foo.changes") && u.contains("duplicate")),
            "{verdict:?}"
        );
        // A duplicate keyring name with differing read
        // bytes is Unknown, never one silently judged copy.
        let (mut names, mut contents) = clean_view();
        names.insert("_service".to_string());
        names.insert("foo.keyring".to_string());
        names.insert("_service:generate:foo.keyring".to_string());
        contents.insert("_service".to_string(), service.to_string());
        contents.insert("foo.keyring".to_string(), "one".to_string());
        contents.insert(
            "_service:generate:foo.keyring".to_string(),
            "two".to_string(),
        );
        let verdict = judge_source_policy(Some("foo"), ListingKind::Obs, &names, &contents);
        assert!(
            verdict
                .unknowns
                .iter()
                .any(|u| u.contains("foo.keyring") && u.contains("duplicate")),
            "{verdict:?}"
        );
    }

    #[test]
    fn duplicate_differing_spec_feeds_no_findings_from_ambiguous_copy() {
        // A plain spec and defined generated output under
        // the same plain name with differing bytes: which
        // copy is effective is unjudged, so no rule that
        // reads spec bytes claims a finding from either copy.
        // The duplicate unknown stands instead.
        let service = "<services><service name=\"generate\" mode=\"manual\"/><service name=\"cargo_vendor\" mode=\"manual\"><param name=\"update\">false</param></service></services>";
        let (mut names, mut contents) = clean_view();
        names.insert("_service".to_string());
        names.insert("_service:generate:foo.spec".to_string());
        names.insert("baselibs.conf".to_string());
        contents.insert("_service".to_string(), service.to_string());
        contents.insert(
            "foo.spec".to_string(),
            "Name: foo\nVersion: 2.0\nSource0: foo-2.0.tar.gz\nBuildRequires: cargo\n%files\n/usr/man/man1/foo.1.gz\n".to_string(),
        );
        contents.insert(
            "_service:generate:foo.spec".to_string(),
            "Name: foo\nVersion: 2.0\nSource0: foo-2.0.tar.gz\n".to_string(),
        );
        contents.insert("baselibs.conf".to_string(), "libgone1\n".to_string());
        let verdict = judge_source_policy(Some("foo"), ListingKind::Obs, &names, &contents);
        assert!(verdict.findings.is_empty(), "{verdict:?}");
        assert!(verdict.warnings.is_empty(), "{verdict:?}");
        assert!(
            verdict
                .unknowns
                .iter()
                .any(|u| u.contains("foo.spec") && u.contains("duplicate")),
            "{verdict:?}"
        );
        // A foreign Name on one ambiguous copy changes
        // nothing either.
        contents.insert(
            "foo.spec".to_string(),
            "Name: bar\nVersion: 2.0\nSource0: foo-2.0.tar.gz\n".to_string(),
        );
        let verdict = judge_source_policy(Some("foo"), ListingKind::Obs, &names, &contents);
        assert!(verdict.findings.is_empty(), "{verdict:?}");
        assert!(
            verdict
                .unknowns
                .iter()
                .any(|u| u.contains("foo.spec") && u.contains("duplicate")),
            "{verdict:?}"
        );
    }

    #[test]
    fn tar_scm_checkout_directory_is_no_listing_entry() {
        // Upstream #170 calibration: a tar_scm checkout
        // directory is local state, never a listing entry, so
        // the tar_scm/obscpio shape judges clean here.
        let (mut names, mut contents) = clean_view();
        names.insert("_service".to_string());
        names.insert("foo-2.0.obscpio".to_string());
        contents.insert(
            "_service".to_string(),
            "<services><service name=\"tar_scm\" mode=\"localonly\"/></services>".to_string(),
        );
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
    fn namespace_qualified_mode_is_no_mode() {
        // A namespace-qualified `x:mode=` is no mode to OBS;
        // the shared strict grammar refuses it as malformed,
        // never passes it as the manual mode it spells.
        let (mut names, mut contents) = clean_view();
        names.insert("_service".to_string());
        contents.insert(
            "_service".to_string(),
            "<services xmlns:x=\"urn:x\"><service name=\"tar_scm\" x:mode=\"manual\"/></services>"
                .to_string(),
        );
        let verdict = judge_source_policy(Some("foo"), ListingKind::Obs, &names, &contents);
        assert_eq!(verdict.findings.len(), 1, "{verdict:?}");
        assert_eq!(verdict.findings[0].rule, "service-file-malformed");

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
    fn empty_service_file_is_malformed_never_unread() {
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
}
