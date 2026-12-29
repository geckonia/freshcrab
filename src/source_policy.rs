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
//! already read (specs, `_service`, `baselibs.conf`). A rule
//! the inputs cannot judge — no target named, `_service`
//! bytes unread, a macro-bearing `Name:` — is an unknown,
//! never a pass.
//!
//! The remaining Factory source-validator rules
//! (`obs-service-source_validator`) split three ways. Already
//! typed in geectl and run beside this judge: files present
//! and referenced plus invalid names and the `http:` URL
//! warning (`20-files-present-and-referenced`, upstream
//! #102) in `SourceFilesValidator`/`SourceUrlValidator`,
//! patches applied (`30-patches-applied`) in
//! `PatchesAppliedValidator`, spec version shape
//! (`50-spec-version`) and the deprecated `rust-packaging`
//! requirement (`80-rust-enforce-audit-capability`) in
//! `SpecShapeValidator`, and the changes sequence
//! (`40-sequence-changes`) in the changelog validator.
//! Ingested here, over the same names-and-contents view:
//! keyring count and signature-without-keyring
//! (`25-keyring-validate`), stale `.changes`
//! (`45-stale-changes`), forbidden `%files` paths
//! (`60-spec-filelist`), `baselibs.conf` references
//! (`70-baselibs`), and the rust audit warnings
//! (`80-rust-enforce-audit-capability`). Byte-judging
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
//! entry, so it cannot false-positive here. Findings and
//! warnings both surface to the caller, deduplicated and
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

use crate::diagnostic::{bounded_message, sampled_join};
use crate::validate::{generated_entry, has_suffix_ignore_case};
use geectl::bounded_get::{BoundedGetEgress, BoundedGetOptions, BoundedGetOutcome, fetch_md5};
use geectl::local_build::{ServiceUrlOutcome, UrlDownloader};
use geectl::validators::{CommittedFiles, EffectivePackage};
use opensuse_source_validator::baselibs::{
    BaselibsReferenceLine, BaselibsUnjudgedReason, baselibs_package_references,
};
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
    /// reported to the caller, never a refusal — the
    /// upstream warning severity, surfaced instead of
    /// dropped, bounded like the findings.
    pub warnings: Vec<PolicyFinding>,
    /// Rules that could not run over these inputs, named.
    pub unknowns: Vec<String>,
    findings_truncated: bool,
    warnings_truncated: bool,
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

    fn warning(&mut self, rule: &'static str, message: String) {
        let message = bounded_message(message);
        if self
            .warnings
            .iter()
            .any(|held| held.rule == rule && held.message == message)
        {
            return;
        }
        if self.warnings.len() >= MAX_POLICY_ENTRIES {
            if !self.warnings_truncated {
                self.warnings_truncated = true;
                self.warnings.push(PolicyFinding {
                    rule: "source-policy-warnings-truncated",
                    message: format!(
                        "further source-policy warnings omitted beyond the first {MAX_POLICY_ENTRIES}"
                    ),
                });
            }
            return;
        }
        self.warnings.push(PolicyFinding { rule, message });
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

    fn findings_truncated(&self) -> bool {
        self.findings_truncated
    }

    fn warnings_truncated(&self) -> bool {
        self.warnings_truncated
    }

    fn unknowns_truncated(&self) -> bool {
        self.unknowns_truncated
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
    let service = judge_service_file(names, contents, &mut verdict);
    let defined = service.defined.as_ref();
    judge_generated_files(kind, names, defined, &mut verdict);
    let effective = effective_names(kind, names, defined);
    let duplicate_unknowns =
        judge_duplicate_plain_names(kind, names, defined, contents, &mut verdict);
    judge_name_target(
        target_package,
        kind,
        names,
        contents,
        defined,
        &duplicate_unknowns,
        &mut verdict,
    );
    judge_keyring(names, &effective, defined, &mut verdict);
    let specs = spec_views(kind, names, defined, contents, &duplicate_unknowns);
    judge_stale_changes(names, &effective, defined, &specs, &mut verdict);
    judge_baselibs(
        kind,
        names,
        defined,
        contents,
        &specs,
        &duplicate_unknowns,
        &mut verdict,
    );
    judge_filelist(&specs, &mut verdict);
    judge_rust_audit(names, &service, &specs, &mut verdict);
    verdict
}

/// The names the submission effectively carries: plain
/// entries under their own names, generated output of a
/// defined service under its plain name. Stray generated
/// output (undefined service, malformed name, any generated
/// entry in a git tree) is no effective file — the
/// generated-file rule already refuses it.
fn effective_names(
    kind: ListingKind,
    names: &BTreeSet<String>,
    defined: Option<&BTreeSet<String>>,
) -> BTreeSet<String> {
    names
        .iter()
        .filter_map(|name| effective_plain_name(kind, name, defined))
        .collect()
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
    match generated_entry(name) {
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

/// One spec of the view as the ingested rules read it: the
/// geectl spec model's parse (one definition of `Name:`,
/// subpackages, sources, and build requirements across the
/// gate and the filing check) beside the text itself.
struct SpecView {
    file: String,
    name: Option<String>,
    subpackages: Vec<String>,
    sources: Vec<String>,
    build_requires: Vec<String>,
    context_inexact: bool,
    text: String,
}

/// The specs the caller read, and the spec names it did
/// not: a rule needing every spec's built names reads the
/// unread list as unknown, never as absence.
struct SpecViews {
    read: Vec<SpecView>,
    unread: Vec<String>,
    /// Any spec-shaped name in the listing at all.
    any_spec: bool,
}

fn spec_views(
    kind: ListingKind,
    names: &BTreeSet<String>,
    defined: Option<&BTreeSet<String>>,
    contents: &BTreeMap<String, String>,
    duplicate_unknowns: &BTreeSet<String>,
) -> SpecViews {
    let mut read = Vec::new();
    let mut unread = Vec::new();
    let mut any_spec = false;
    // Effective spec copies group by plain name: identical
    // copies are one effective spec, and a duplicate whose
    // copies differ or went unread is ambiguous — no copy
    // feeds a rule, and its copies stand unread so the
    // built-name rules read Unknown beside the
    // duplicate unknown. A spec-shaped entry that is no
    // effective file (undefined or unknown defined
    // services, a git-tree generated file) feeds no rule
    // either; it stands unread the same way.
    let mut groups: BTreeMap<String, Vec<&String>> = BTreeMap::new();
    for name in names {
        let judged = match generated_entry(name) {
            Some((_service, file)) => file,
            None => name.as_str(),
        };
        if text_stem(judged, ".spec").is_none() {
            continue;
        }
        any_spec = true;
        match effective_plain_name(kind, name, defined) {
            Some(plain) => groups.entry(plain).or_default().push(name),
            None => unread.push(name.clone()),
        }
    }
    for (plain, copies) in groups {
        if duplicate_unknowns.contains(&plain) {
            unread.extend(copies.iter().map(|copy| (*copy).clone()));
            continue;
        }
        // Identical copies collapse to one view, the plain
        // entry preferred for the file label.
        let chosen = copies
            .iter()
            .find(|copy| copy.as_str() == plain)
            .unwrap_or(&copies[0]);
        match contents.get(*chosen) {
            Some(text) => {
                let parsed = opensuse_source_validator::spec::parse_spec(text);
                read.push(SpecView {
                    file: (*chosen).clone(),
                    name: parsed.name,
                    subpackages: parsed.subpackages,
                    sources: parsed.sources,
                    build_requires: parsed.build_requires,
                    context_inexact: parsed.context_inexact,
                    text: text.clone(),
                });
            }
            None => unread.push((*chosen).clone()),
        }
    }
    SpecViews {
        read,
        unread,
        any_spec,
    }
}

/// Expand the spec's own name macro in one subpackage
/// spelling: `%{name}` anywhere, and bare `%name` only
/// where the macro name ends there — `%namefoo` and
/// `%name_devel` are other macros and stay literal, so
/// the caller's remaining-`%` check reads them unjudged.
fn expand_name_macro(text: &str, name: &str) -> String {
    let mut expanded = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(at) = rest.find('%') {
        expanded.push_str(&rest[..at]);
        let tail = &rest[at..];
        if let Some(after) = tail.strip_prefix("%{name}") {
            expanded.push_str(name);
            rest = after;
        } else if let Some(after) = tail.strip_prefix("%name").filter(|after| {
            !after
                .chars()
                .next()
                .is_some_and(|next| next.is_ascii_alphanumeric() || next == '_')
        }) {
            expanded.push_str(name);
            rest = after;
        } else {
            expanded.push('%');
            rest = &tail[1..];
        }
    }
    expanded.push_str(rest);
    expanded
}

/// Every (sub)package name the read specs build, or `None`
/// when a name is missing or macro-bearing and the built
/// set cannot be known from the text.
fn built_names(specs: &SpecViews) -> Option<BTreeSet<String>> {
    if !specs.unread.is_empty() || specs.read.is_empty() {
        return None;
    }
    let mut built = BTreeSet::new();
    for spec in &specs.read {
        if spec.context_inexact {
            return None;
        }
        let name = spec.name.as_ref()?;
        if name.contains('%') {
            return None;
        }
        built.insert(name.clone());
        for sub in &spec.subpackages {
            // `%package -n %{name}-devel` is the common
            // spelling: expand the name macro against this
            // spec's own Name, any other macro is unjudged.
            let expanded = expand_name_macro(sub, name);
            if expanded.contains('%') {
                return None;
            }
            built.insert(expanded);
        }
    }
    Some(built)
}

/// Upstream `25-keyring-validate`, the name rules: more
/// than one `.keyring` refuses; signatures with no keyring
/// warn. Verifying a signature judges bytes this view does
/// not carry (see the module doc), so a signature beside
/// exactly one keyring is neither refused nor claimed
/// verified here.
fn judge_keyring(
    names: &BTreeSet<String>,
    effective: &BTreeSet<String>,
    defined: Option<&BTreeSet<String>>,
    verdict: &mut SourcePolicyVerdict,
) {
    let keyrings: Vec<&String> = effective
        .iter()
        .filter(|name| name.ends_with(".keyring"))
        .collect();
    let signatures: Vec<&String> = effective
        .iter()
        .filter(|name| {
            [".sig", ".sign", ".asc", ".minisig"]
                .iter()
                .any(|suffix| name.ends_with(suffix))
        })
        .collect();
    // Generated keyring/signature output beside unknown
    // defined services is unjudged, but a proven plain
    // finding stands beside that unknown; only the
    // signature-without-keyring warning waits, since the
    // generated output could be the keyring.
    let generated_unjudged = defined.is_none()
        && names.iter().any(|name| {
            generated_entry(name).is_some_and(|(_service, file)| {
                file.ends_with(".keyring")
                    || [".sig", ".sign", ".asc", ".minisig"]
                        .iter()
                        .any(|suffix| file.ends_with(suffix))
            })
        });
    if generated_unjudged {
        verdict.unknown(
            "generated keyring/signature files are present but the defined services are unknown, so the keyring rule is unjudged for them"
                .to_string(),
        );
    }
    if keyrings.len() > 1 {
        verdict.finding(
            "keyring-multiple",
            format!(
                "expecting one .keyring file, found {}: {}",
                keyrings.len(),
                sampled_join(keyrings.iter().map(|name| name.as_str()))
            ),
        );
    } else if keyrings.is_empty() && !signatures.is_empty() && !generated_unjudged {
        verdict.warning(
            "signature-without-keyring",
            format!(
                "no .keyring file to validate signature(s): {}",
                sampled_join(signatures.iter().map(|name| name.as_str()))
            ),
        );
    }
}

/// Upstream `45-stale-changes`: a `.changes` file naming
/// no built (sub)package and mentioned by no `Source:`
/// entry refuses. A `product_converter` service skips the
/// rule upstream, so unknown defined services (an unread
/// or malformed `_service` could define one) read unknown
/// beside a stale candidate, as does a multibuild flavour
/// name the text cannot expand — never a refusal on a
/// name nobody judged.
fn judge_stale_changes(
    names: &BTreeSet<String>,
    effective: &BTreeSet<String>,
    defined: Option<&BTreeSet<String>>,
    specs: &SpecViews,
    verdict: &mut SourcePolicyVerdict,
) {
    if defined.is_some_and(|defined| defined.contains("product_converter")) {
        return;
    }
    let changes: Vec<&String> = effective
        .iter()
        .filter(|name| text_stem(name, ".changes").is_some())
        .collect();
    if changes.is_empty() || !specs.any_spec {
        return;
    }
    let Some(built) = built_names(specs) else {
        verdict.unknown(
            "the built (sub)package names are unjudged (unread or macro-bearing spec), so the stale-changes rule is unjudged"
                .to_string(),
        );
        return;
    };
    for name in changes {
        if verdict.findings_truncated() && verdict.unknowns_truncated() {
            break;
        }
        let stem = text_stem(name, ".changes").expect("filtered on the suffix");
        // The git-pool spelling equivalence applies to
        // built names too: libfoo++ builds libfoo__.changes.
        if built
            .iter()
            .any(|built| git_normalize(built) == git_normalize(stem))
        {
            continue;
        }
        let mentioned = specs
            .read
            .iter()
            .flat_map(|spec| spec.sources.iter())
            .any(|source| source.contains(name.as_str()));
        if mentioned {
            continue;
        }
        if defined.is_none() {
            verdict.unknown(format!(
                "{name} names no built (sub)package in the spec text, and the defined services are unknown, so a product_converter skip is unjudged and the stale-changes rule is unjudged for it"
            ));
            continue;
        }
        if names.contains("_multibuild") {
            verdict.unknown(format!(
                "{name} names no built (sub)package in the spec text, and _multibuild flavour names are unjudged, so the stale-changes rule is unjudged for it"
            ));
            continue;
        }
        verdict.finding(
            "stale-changes-file",
            format!("{name} is not a subpackage changes file, please remove"),
        );
    }
}

/// Upstream `70-baselibs`: every package reference in
/// `baselibs.conf` names a built (sub)package. The literal
/// reference grammar is the spec model's
/// (`baselibs_package_references`, re-exported by the
/// validator); the submission-context policy stays here:
/// unread `baselibs.conf` bytes are unknown, never a pass,
/// a reference a `_multibuild` flavour could build — a name
/// the spec text does not literally name — is unknown, as
/// in the stale-changes rule, and a line the grammar cannot
/// judge is unknown with its line, never silently passed.
fn judge_baselibs(
    kind: ListingKind,
    names: &BTreeSet<String>,
    defined: Option<&BTreeSet<String>>,
    contents: &BTreeMap<String, String>,
    specs: &SpecViews,
    duplicate_unknowns: &BTreeSet<String>,
    verdict: &mut SourcePolicyVerdict,
) {
    // Duplicate baselibs.conf copies with differing or
    // unread bytes already read Unknown; the plain copy's
    // references prove no finding while which copy is
    // effective is unjudged.
    if duplicate_unknowns.contains("baselibs.conf") {
        return;
    }
    if !names
        .iter()
        .any(|name| effective_plain_name(kind, name, defined).as_deref() == Some("baselibs.conf"))
    {
        // Generated baselibs.conf beside unknown defined
        // services is unjudged, never silently absent.
        if defined.is_none()
            && names.iter().any(|name| {
                generated_entry(name).is_some_and(|(_service, file)| file == "baselibs.conf")
            })
        {
            verdict.unknown(
                "a generated baselibs.conf is present but the defined services are unknown, so its references are unjudged"
                    .to_string(),
            );
        }
        return;
    }
    // The effective copy's bytes: the plain entry, or
    // defined generated output when no plain copy stands.
    // Duplicate copies reaching here carry identical read
    // bytes (differing or unread copies read Unknown
    // above), so any read copy judges.
    let text = names
        .iter()
        .filter(|name| {
            effective_plain_name(kind, name, defined).as_deref() == Some("baselibs.conf")
        })
        .find_map(|name| contents.get(name));
    let Some(text) = text else {
        verdict.unknown(
            "the baselibs.conf bytes were not read, so its references are unjudged".to_string(),
        );
        return;
    };
    let Some(built) = built_names(specs) else {
        verdict.unknown(
            "the built (sub)package names are unjudged (unread or macro-bearing spec), so the baselibs references are unjudged"
                .to_string(),
        );
        return;
    };
    let mut seen: BTreeSet<String> = BTreeSet::new();
    for reference_line in baselibs_package_references(text) {
        match reference_line {
            BaselibsReferenceLine::Unjudged(unjudged) => {
                if verdict.unknowns_truncated() {
                    break;
                }
                let reason = match &unjudged.reason {
                    BaselibsUnjudgedReason::PackageSegmentNamesNoPlainPackage => {
                        "the package segment names no plain package".to_string()
                    }
                    BaselibsUnjudgedReason::TokensAfterPackageSegment => {
                        "tokens after the package segment were not judged".to_string()
                    }
                    BaselibsUnjudgedReason::NotPlainPackageName(token) => {
                        format!("'{token}' is not a plain package name")
                    }
                    BaselibsUnjudgedReason::MultiTokenLine => {
                        "a multi-token line that names no plain package was not judged".to_string()
                    }
                };
                verdict.unknown(format!(
                    "baselibs.conf:{}: {reason}, so the baselibs rule is unjudged for it",
                    unjudged.line
                ));
            }
            BaselibsReferenceLine::Reference(reference) => {
                if !seen.insert(reference.name.clone()) {
                    continue;
                }
                if (names.contains("_multibuild") && verdict.unknowns_truncated())
                    || (!names.contains("_multibuild") && verdict.findings_truncated())
                {
                    break;
                }
                if built
                    .iter()
                    .any(|built| git_normalize(built) == git_normalize(&reference.name))
                {
                    continue;
                }
                if names.contains("_multibuild") {
                    verdict.unknown(format!(
                        "'{}' referenced in baselibs.conf names no built (sub)package in the spec text, and _multibuild flavour names are unjudged, so the baselibs rule is unjudged for it",
                        reference.name
                    ));
                    continue;
                }
                verdict.finding(
                    "baselibs-reference-not-built",
                    format!(
                        "'{}' referenced in baselibs.conf is not being built",
                        reference.name
                    ),
                );
            }
        }
    }
}

/// Upstream `60-spec-filelist`: a literal `/usr/man/`,
/// `/usr/info/`, or `/usr/bin/X11/` path in a `%files`
/// section refuses. Macro spellings (`%{_mandir}`) and
/// paths outside `%files` pass, as upstream; a
/// `%files -f` list is build-generated and judged on the
/// built RPM, not here.
fn judge_filelist(specs: &SpecViews, verdict: &mut SourcePolicyVerdict) {
    if !specs.unread.is_empty() {
        verdict.unknown(format!(
            "the spec bytes were not read for {}, so the forbidden %files paths rule is unjudged for them",
            sampled_join(specs.unread.iter().map(|name| name.as_str()))
        ));
    }
    let mut seen: BTreeSet<(String, String)> = BTreeSet::new();
    for spec in &specs.read {
        if verdict.findings_truncated() {
            break;
        }
        let mut in_files = false;
        for line in spec.text.lines() {
            if verdict.findings_truncated() {
                break;
            }
            let trimmed = line.trim();
            if trimmed.starts_with('#') {
                continue;
            }
            // One section classification, the spec model's:
            // exact and case-insensitive, so every section
            // directive — scriptlets and triggers included —
            // ends %files, and a token merely starting with a
            // section name opens nothing.
            if let Some(token) = trimmed.split_whitespace().next()
                && let Some(section) = opensuse_source_validator::spec::spec_section_name(token)
            {
                in_files = section == "files";
                continue;
            }
            if !in_files {
                continue;
            }
            // Excluded, ghost, and directory entries ship no
            // file at the path: upstream skips those lines.
            if ["%exclude", "%ghost", "%dir"]
                .iter()
                .any(|prefix| trimmed.starts_with(prefix))
            {
                continue;
            }
            for token in trimmed.split_whitespace() {
                let path = token.trim_matches(|c| c == '"' || c == '\'');
                if ["/usr/man/", "/usr/info/", "/usr/bin/X11/"]
                    .iter()
                    .any(|forbidden| path.contains(forbidden))
                    && seen.insert((spec.file.clone(), path.to_string()))
                {
                    verdict.finding(
                        "forbidden-filelist-path",
                        format!("{} uses forbidden file path {path:?}", spec.file),
                    );
                    if verdict.findings_truncated() {
                        break;
                    }
                }
            }
        }
    }
}

/// Upstream `80-rust-enforce-audit-capability`, the
/// warning half (the `rust-packaging` refusal is
/// `SpecShapeValidator`'s): a rust build requirement with
/// no `_service` at all, or any `cargo_vendor` service
/// whose `update` parameter is not `true`, warns. The exempt
/// packages upstream names carry no rust sources of their
/// own.
fn judge_rust_audit(
    names: &BTreeSet<String>,
    service: &ServiceInfo,
    specs: &SpecViews,
    verdict: &mut SourcePolicyVerdict,
) {
    const EXEMPT: &[&str] = &[
        "cargo-audit-advisory-db",
        "obs-service-cargo_vendor",
        "obs-service-cargo_audit",
    ];
    if !specs.unread.is_empty() {
        verdict.unknown(format!(
            "the spec bytes were not read for {}, so the rust audit rule is unjudged for them",
            sampled_join(specs.unread.iter().map(|name| name.as_str()))
        ));
    }
    const RUST_REQUIREMENTS: &[&str] = &[
        "cargo",
        "rust",
        "cargo-packaging",
        "rust+cargo",
        "rust-packaging",
    ];
    for spec in &specs.read {
        if verdict.warnings_truncated() {
            break;
        }
        if spec
            .name
            .as_deref()
            .is_some_and(|name| EXEMPT.contains(&name))
        {
            continue;
        }
        let requires_rust = spec.build_requires.iter().any(|value| {
            value
                .split(|c: char| c.is_whitespace() || c == ',')
                .any(|token| RUST_REQUIREMENTS.contains(&token))
        });
        if !requires_rust {
            continue;
        }
        let label = spec.name.as_deref().unwrap_or(spec.file.as_str());
        if !names.contains("_service") {
            verdict.warning(
                "rust-cargo-vendor-service-missing",
                format!(
                    "{label} depends on rust but does not have obs services configured with cargo_vendor"
                ),
            );
        } else if let Some(update) = service
            .cargo_vendor_updates
            .iter()
            .find(|update| update.as_str() != "true")
        {
            verdict.warning(
                    "cargo-vendor-update-not-true",
                    format!(
                        "{label} uses cargo_vendor, but its update parameter is {update:?}, not \"true\", to apply security updates"
                    ),
                );
        }
    }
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

/// What the `_service` file defines, as the rules read
/// it: the defined service names (`None` when they cannot
/// be known — bytes unread or malformed, a malformed
/// element beside well-formed services included — so
/// dependent rules read unknown instead of guessing) and
/// every `cargo_vendor` `update` parameter set, across
/// every such service.
struct ServiceInfo {
    defined: Option<BTreeSet<String>>,
    cargo_vendor_updates: Vec<String>,
}

/// The services the `_service` file defines, judging each
/// mode against the allowlist.
fn judge_service_file(
    names: &BTreeSet<String>,
    contents: &BTreeMap<String, String>,
    verdict: &mut SourcePolicyVerdict,
) -> ServiceInfo {
    if !names.contains("_service") {
        return ServiceInfo {
            defined: Some(BTreeSet::new()),
            cargo_vendor_updates: Vec::new(),
        };
    }
    // Absence from the contents map is the unread mark: the
    // callers read `_service` whenever the listing names it
    // (the review grading's validator content names and the
    // daemon snapshot's text files both carry it), so a
    // present empty string is a verified zero-byte file —
    // malformed XML below, never an unread unknown.
    let Some(text) = contents.get("_service") else {
        verdict.unknown("the _service bytes were not read, so its modes are unjudged".to_string());
        return ServiceInfo {
            defined: None,
            cargo_vendor_updates: Vec::new(),
        };
    };
    let document = match roxmltree::Document::parse(text) {
        Ok(document) => document,
        Err(err) => {
            verdict.finding(
                "service-file-malformed",
                format!("_service is not well-formed XML: {err}"),
            );
            return ServiceInfo {
                defined: None,
                cargo_vendor_updates: Vec::new(),
            };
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
        return ServiceInfo {
            defined: None,
            cargo_vendor_updates: Vec::new(),
        };
    }
    let mut defined = BTreeSet::new();
    let mut malformed = false;
    let mut cargo_vendor_updates = Vec::new();
    for service in root.children().filter(|node| node.is_element()) {
        // Anything but a plain unqualified <service> is
        // malformed here, never silently dropped: a
        // namespace-qualified service element still names a
        // service to a non-namespace-aware parser, and its
        // mode rule must judge or refuse.
        if service.tag_name().name() != "service" || service.tag_name().namespace().is_some() {
            malformed = true;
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
            malformed = true;
            verdict.finding(
                "service-file-malformed",
                "_service carries a <service> with no name".to_string(),
            );
            continue;
        };
        if name == "cargo_vendor" {
            // Every update parameter of every cargo_vendor
            // service, in file order: the rust audit warns
            // when any of them is not true, so none may
            // overwrite another. An empty value is a set
            // parameter that is not true, never an absent
            // (default-true) one.
            cargo_vendor_updates.extend(
                service
                    .children()
                    .filter(|node| node.is_element())
                    .filter(|param| {
                        param.tag_name().name() == "param"
                            && param.tag_name().namespace().is_none()
                            && param.attributes().any(|attr| {
                                attr.name() == "name"
                                    && attr.namespace().is_none()
                                    && attr.value() == "update"
                            })
                    })
                    .map(|param| param.text().unwrap_or_default().trim().to_string()),
            );
        }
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
    ServiceInfo {
        // A malformed element could define a service the
        // well-formed ones do not name, so the defined set
        // is unknown beside the malformed finding.
        defined: (!malformed).then_some(defined),
        cargo_vendor_updates,
    }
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
            if verdict.findings_truncated() {
                break;
            }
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
        if verdict.findings_truncated() {
            break;
        }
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
    duplicate_unknowns: &BTreeSet<String>,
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
    // build could read. A duplicate plain name whose
    // copies differ or went unread is ambiguous: no
    // copy's Name claims a finding, and the duplicate
    // unknown already stands.
    for stem_spec in stem_specs {
        if verdict.findings_truncated() && verdict.unknowns_truncated() {
            break;
        }
        if effective(stem_spec, kind, defined)
            .is_some_and(|plain| duplicate_unknowns.contains(plain))
        {
            continue;
        }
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
    fn multiple_keyrings_refuse_and_one_keyring_passes() {
        // Upstream 25-keyring-validate: more than one .keyring
        // is an error; exactly one validates the signatures.
        let (mut names, contents) = clean_view();
        names.insert("foo.keyring".to_string());
        names.insert("bar.keyring".to_string());
        names.insert("foo-2.0.tar.gz.asc".to_string());
        let verdict = judge_source_policy(Some("foo"), ListingKind::Obs, &names, &contents);
        assert_eq!(verdict.findings.len(), 1, "{verdict:?}");
        assert_eq!(verdict.findings[0].rule, "keyring-multiple");
        names.remove("bar.keyring");
        let verdict = judge_source_policy(Some("foo"), ListingKind::Obs, &names, &contents);
        assert_eq!(verdict, SourcePolicyVerdict::default(), "{verdict:?}");
    }

    #[test]
    fn stale_changes_refuses_but_subpackage_and_source_mentioned_pass() {
        // Upstream 45-stale-changes: a .changes naming no built
        // (sub)package and no Source: entry is an error.
        let (mut names, mut contents) = clean_view();
        contents.insert(
            "foo.spec".to_string(),
            "Name: foo\nVersion: 2.0\nSource0: foo-2.0.tar.gz\n%package devel\nSummary: d\n"
                .to_string(),
        );
        names.insert("foo-devel.changes".to_string());
        names.insert("gone.changes".to_string());
        let verdict = judge_source_policy(Some("foo"), ListingKind::Obs, &names, &contents);
        assert_eq!(verdict.findings.len(), 1, "{verdict:?}");
        assert_eq!(verdict.findings[0].rule, "stale-changes-file");
        assert!(
            verdict.findings[0].message.contains("gone.changes"),
            "{verdict:?}"
        );
        // Source-mentioned changes pass, as upstream allows.
        contents.insert(
            "foo.spec".to_string(),
            "Name: foo\nVersion: 2.0\nSource0: foo-2.0.tar.gz\nSource1: gone.changes\n%package devel\nSummary: d\n".to_string(),
        );
        let verdict = judge_source_policy(Some("foo"), ListingKind::Obs, &names, &contents);
        assert!(verdict.findings.is_empty(), "{verdict:?}");
    }

    #[test]
    fn stale_changes_unread_spec_is_unknown_never_pass() {
        let (mut names, mut contents) = clean_view();
        contents.clear();
        names.insert("gone.changes".to_string());
        let verdict = judge_source_policy(Some("foo"), ListingKind::Obs, &names, &contents);
        assert!(
            verdict.unknowns.iter().any(|u| u.contains("stale")),
            "{verdict:?}"
        );
    }

    #[test]
    fn baselibs_reference_not_built_refuses() {
        // Upstream 70-baselibs: a baselibs.conf reference naming
        // no built (sub)package is an error; keywords pass.
        let (mut names, mut contents) = clean_view();
        contents.insert(
            "foo.spec".to_string(),
            "Name: foo\nVersion: 2.0\nSource0: foo-2.0.tar.gz\n%package -n libfoo1\nSummary: l\n"
                .to_string(),
        );
        names.insert("baselibs.conf".to_string());
        contents.insert(
            "baselibs.conf".to_string(),
            "libfoo1\n  requires libfoo1-<targettype> = <version>\narch i586\n".to_string(),
        );
        let verdict = judge_source_policy(Some("foo"), ListingKind::Obs, &names, &contents);
        assert_eq!(verdict, SourcePolicyVerdict::default(), "{verdict:?}");
        contents.insert("baselibs.conf".to_string(), "libgone1\n".to_string());
        let verdict = judge_source_policy(Some("foo"), ListingKind::Obs, &names, &contents);
        assert_eq!(verdict.findings.len(), 1, "{verdict:?}");
        assert_eq!(verdict.findings[0].rule, "baselibs-reference-not-built");
        // Unread baselibs.conf bytes are unknown, never a pass.
        contents.remove("baselibs.conf");
        let verdict = judge_source_policy(Some("foo"), ListingKind::Obs, &names, &contents);
        assert!(
            verdict.unknowns.iter().any(|u| u.contains("baselibs")),
            "{verdict:?}"
        );
    }

    #[test]
    fn baselibs_reference_grammar_shapes_are_judged() {
        // The spec-model reference grammar: `package <name>`
        // segments, prefixed bare naming, indented naming,
        // and `+name` are references, header configuration
        // (`targetarch` alone, the `arch <src> <dst>` pair)
        // is not, and an exotic line is unknown, never a
        // silent pass.
        let (mut names, mut contents) = clean_view();
        contents.insert(
            "foo.spec".to_string(),
            "Name: foo\nVersion: 2.0\nSource0: foo-2.0.tar.gz\n%package -n libfoo1\nSummary: l\n"
                .to_string(),
        );
        names.insert("baselibs.conf".to_string());
        contents.insert(
            "baselibs.conf".to_string(),
            "targetarch x86_64\narch i586 x86_64\narch ppc package libfoo1\n+libfoo1\npackage libfoo1\n  libfoo1\n".to_string(),
        );
        let verdict = judge_source_policy(Some("foo"), ListingKind::Obs, &names, &contents);
        assert_eq!(verdict, SourcePolicyVerdict::default(), "{verdict:?}");
        contents.insert(
            "baselibs.conf".to_string(),
            "arch ppc package libgone\narch i586 alsogone\nfoo-<targettype>\n".to_string(),
        );
        let verdict = judge_source_policy(Some("foo"), ListingKind::Obs, &names, &contents);
        assert_eq!(verdict.findings.len(), 2, "{verdict:?}");
        assert!(
            verdict.findings[0].message.contains("libgone"),
            "{verdict:?}"
        );
        assert!(
            verdict
                .unknowns
                .iter()
                .any(|u| u.contains("baselibs.conf:3:")),
            "{verdict:?}"
        );
    }

    #[test]
    fn forbidden_filelist_paths_refuse() {
        // Upstream 60-spec-filelist: literal /usr/man, /usr/info
        // and /usr/bin/X11 paths in %files are errors; the
        // macro spellings and paths outside %files pass.
        for path in [
            "/usr/man/man1/foo.1.gz",
            "/usr/info/foo.info",
            "/usr/bin/X11/foo",
        ] {
            let (names, mut contents) = clean_view();
            contents.insert(
                "foo.spec".to_string(),
                format!("Name: foo\nVersion: 2.0\nSource0: foo-2.0.tar.gz\n%files\n{path}\n"),
            );
            let verdict = judge_source_policy(Some("foo"), ListingKind::Obs, &names, &contents);
            assert_eq!(verdict.findings.len(), 1, "{path}: {verdict:?}");
            assert_eq!(verdict.findings[0].rule, "forbidden-filelist-path");
        }
        let (names, mut contents) = clean_view();
        contents.insert(
            "foo.spec".to_string(),
            "Name: foo\nVersion: 2.0\nSource0: foo-2.0.tar.gz\n%install\ninstall -d %{buildroot}/usr/man\n%files\n%{_mandir}/man1/foo.1.gz\n/usr/share/man/man1/foo.1.gz\n".to_string(),
        );
        let verdict = judge_source_policy(Some("foo"), ListingKind::Obs, &names, &contents);
        assert_eq!(verdict, SourcePolicyVerdict::default(), "{verdict:?}");
    }

    #[test]
    fn signature_without_keyring_warns_never_refuses() {
        let (mut names, contents) = clean_view();
        names.insert("foo-2.0.tar.gz.asc".to_string());
        names.insert("foo-2.0.tar.gz.minisig".to_string());
        let verdict = judge_source_policy(Some("foo"), ListingKind::Obs, &names, &contents);
        assert!(verdict.findings.is_empty(), "{verdict:?}");
        assert_eq!(verdict.warnings.len(), 1, "{verdict:?}");
        assert_eq!(verdict.warnings[0].rule, "signature-without-keyring");
    }

    #[test]
    fn rust_audit_warnings_surface() {
        // Upstream 80: rust BuildRequires with no _service
        // warns; cargo_vendor update != true warns; update
        // true and the exempt packages stay quiet.
        let (names, mut contents) = clean_view();
        contents.insert(
            "foo.spec".to_string(),
            "Name: foo\nVersion: 2.0\nSource0: foo-2.0.tar.gz\nBuildRequires: cargo-packaging\n"
                .to_string(),
        );
        let verdict = judge_source_policy(Some("foo"), ListingKind::Obs, &names, &contents);
        assert_eq!(verdict.warnings.len(), 1, "{verdict:?}");
        assert_eq!(
            verdict.warnings[0].rule,
            "rust-cargo-vendor-service-missing"
        );

        let (mut names, mut contents) = clean_view();
        contents.insert(
            "foo.spec".to_string(),
            "Name: foo\nVersion: 2.0\nSource0: foo-2.0.tar.gz\nBuildRequires: cargo >= 1.0\n"
                .to_string(),
        );
        names.insert("_service".to_string());
        contents.insert(
            "_service".to_string(),
            "<services><service name=\"cargo_vendor\" mode=\"manual\"><param name=\"update\">false</param></service></services>".to_string(),
        );
        let verdict = judge_source_policy(Some("foo"), ListingKind::Obs, &names, &contents);
        assert_eq!(verdict.warnings.len(), 1, "{verdict:?}");
        assert_eq!(verdict.warnings[0].rule, "cargo-vendor-update-not-true");

        contents.insert(
            "_service".to_string(),
            "<services><service name=\"cargo_vendor\" mode=\"manual\"><param name=\"update\">true</param></service></services>".to_string(),
        );
        let verdict = judge_source_policy(Some("foo"), ListingKind::Obs, &names, &contents);
        assert_eq!(verdict, SourcePolicyVerdict::default(), "{verdict:?}");

        // Exempt: no rust sources of its own.
        let (names, mut contents) = clean_view();
        contents.insert(
            "foo.spec".to_string(),
            "Name: obs-service-cargo_vendor\nVersion: 2.0\nSource0: foo-2.0.tar.gz\nBuildRequires: cargo\n".to_string(),
        );
        let verdict = judge_source_policy(Some("foo"), ListingKind::Obs, &names, &contents);
        assert!(verdict.warnings.is_empty(), "{verdict:?}");
    }

    #[test]
    fn stale_changes_expands_name_macro_subpackage() {
        let (mut names, mut contents) = clean_view();
        contents.insert(
            "foo.spec".to_string(),
            "Name: foo\nVersion: 2.0\nSource0: foo-2.0.tar.gz\n%package -n %{name}-devel\nSummary: d\n".to_string(),
        );
        names.insert("foo-devel.changes".to_string());
        let verdict = judge_source_policy(Some("foo"), ListingKind::Obs, &names, &contents);
        assert_eq!(verdict, SourcePolicyVerdict::default(), "{verdict:?}");
    }

    #[test]
    fn name_macro_expands_only_at_a_macro_boundary() {
        // Bare `%name` is the name macro only when the
        // macro name ends there: `%namefoo` and
        // `%name_devel` are other macros, unjudged, so the
        // built set is unknown and the stale-changes rule
        // reads Unknown instead of claiming the expanded
        // spelling built. `%name-devel` and `%{name}foo`
        // expand.
        for (subpackage, changes, clean) in [
            ("%name-devel", "foo-devel.changes", true),
            ("%{name}foo", "foofoo.changes", true),
            ("%namefoo", "foofoo.changes", false),
            ("%name_devel", "foo_devel.changes", false),
        ] {
            let (mut names, mut contents) = clean_view();
            contents.insert(
                "foo.spec".to_string(),
                format!(
                    "Name: foo\nVersion: 2.0\nSource0: foo-2.0.tar.gz\n%package -n {subpackage}\nSummary: d\n"
                ),
            );
            names.insert(changes.to_string());
            let verdict = judge_source_policy(Some("foo"), ListingKind::Obs, &names, &contents);
            if clean {
                assert_eq!(
                    verdict,
                    SourcePolicyVerdict::default(),
                    "{subpackage}: {verdict:?}"
                );
            } else {
                assert!(verdict.findings.is_empty(), "{subpackage}: {verdict:?}");
                assert!(
                    verdict.unknowns.iter().any(|u| u.contains("stale")),
                    "{subpackage}: {verdict:?}"
                );
            }
        }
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
        // reads spec bytes (filelist, rust audit, stale
        // changes, baselibs, Name/target) claims a finding
        // or warning from either copy. The duplicate
        // unknown stands instead.
        let service = "<services><service name=\"generate\" mode=\"manual\"/><service name=\"cargo_vendor\" mode=\"manual\"><param name=\"update\">false</param></service></services>";
        let (mut names, mut contents) = clean_view();
        names.insert("_service".to_string());
        names.insert("_service:generate:foo.spec".to_string());
        names.insert("gone.changes".to_string());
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
        // A Name mismatch on one ambiguous copy is no
        // proven finding either.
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
    fn generated_only_baselibs_conf_judges_its_bytes() {
        // Defined generated output is the effective
        // baselibs.conf when no plain copy stands: its
        // read bytes judge clean or refuse by reference,
        // never unknown for want of a plain copy.
        let service = "<services><service name=\"generate\" mode=\"manual\"/></services>";
        let (mut names, mut contents) = clean_view();
        names.insert("_service".to_string());
        names.insert("_service:generate:baselibs.conf".to_string());
        contents.insert("_service".to_string(), service.to_string());
        contents.insert(
            "_service:generate:baselibs.conf".to_string(),
            "foo\n".to_string(),
        );
        let verdict = judge_source_policy(Some("foo"), ListingKind::Obs, &names, &contents);
        assert_eq!(verdict, SourcePolicyVerdict::default(), "{verdict:?}");
        contents.insert(
            "_service:generate:baselibs.conf".to_string(),
            "libgone1\n".to_string(),
        );
        let verdict = judge_source_policy(Some("foo"), ListingKind::Obs, &names, &contents);
        assert_eq!(verdict.findings.len(), 1, "{verdict:?}");
        assert_eq!(verdict.findings[0].rule, "baselibs-reference-not-built");
        // Unread generated bytes are unknown, never a pass.
        contents.remove("_service:generate:baselibs.conf");
        let verdict = judge_source_policy(Some("foo"), ListingKind::Obs, &names, &contents);
        assert!(
            verdict.unknowns.iter().any(|u| u.contains("baselibs")),
            "{verdict:?}"
        );
    }

    #[test]
    fn baselibs_and_filelist_findings_dedupe_and_cap() {
        // One finding per distinct reference or path, and
        // the emitted set is capped with a truncation
        // summary: a repeated line is one finding, and
        // hundreds of distinct lines stay bounded.
        let (mut names, mut contents) = clean_view();
        names.insert("baselibs.conf".to_string());
        contents.insert("baselibs.conf".to_string(), "libgone1\n".repeat(5000));
        let verdict = judge_source_policy(Some("foo"), ListingKind::Obs, &names, &contents);
        assert_eq!(verdict.findings.len(), 1);
        contents.insert(
            "baselibs.conf".to_string(),
            format!("{}\n", "x".repeat(5000)),
        );
        let verdict = judge_source_policy(Some("foo"), ListingKind::Obs, &names, &contents);
        assert_eq!(verdict.findings.len(), 1);
        assert!(
            verdict.findings[0].message.len() <= 512 + "... (truncated)".len(),
            "{}",
            verdict.findings[0].message.len()
        );
        let distinct: String = (0..500).map(|i| format!("libgone{i}\n")).collect();
        contents.insert("baselibs.conf".to_string(), distinct);
        let verdict = judge_source_policy(Some("foo"), ListingKind::Obs, &names, &contents);
        assert!(verdict.findings.len() <= 65, "{}", verdict.findings.len());
        assert!(
            verdict
                .findings
                .iter()
                .any(|f| f.rule == "source-policy-findings-truncated"),
            "{verdict:?}"
        );

        let (names, mut contents) = clean_view();
        contents.insert(
            "foo.spec".to_string(),
            format!(
                "Name: foo\nVersion: 2.0\nSource0: foo-2.0.tar.gz\n%files\n{}",
                "/usr/man/man1/foo.1.gz\n".repeat(5000)
            ),
        );
        let verdict = judge_source_policy(Some("foo"), ListingKind::Obs, &names, &contents);
        assert_eq!(verdict.findings.len(), 1);
        let distinct: String = (0..500)
            .map(|i| format!("/usr/man/man1/foo{i}.1.gz\n"))
            .collect();
        contents.insert(
            "foo.spec".to_string(),
            format!("Name: foo\nVersion: 2.0\nSource0: foo-2.0.tar.gz\n%files\n{distinct}"),
        );
        let verdict = judge_source_policy(Some("foo"), ListingKind::Obs, &names, &contents);
        assert!(verdict.findings.len() <= 65, "{}", verdict.findings.len());
        assert!(
            verdict
                .findings
                .iter()
                .any(|f| f.rule == "source-policy-findings-truncated"),
            "{verdict:?}"
        );
    }

    #[test]
    fn forbidden_filelist_excluded_ghost_dir_lines_pass() {
        let (names, mut contents) = clean_view();
        contents.insert(
            "foo.spec".to_string(),
            "Name: foo\nVersion: 2.0\nSource0: foo-2.0.tar.gz\n%files\n%exclude /usr/man/man1/foo.1.gz\n%ghost /usr/info/foo.info\n%dir /usr/bin/X11\n".to_string(),
        );
        let verdict = judge_source_policy(Some("foo"), ListingKind::Obs, &names, &contents);
        assert_eq!(verdict, SourcePolicyVerdict::default(), "{verdict:?}");
    }

    #[test]
    fn product_converter_skips_stale_changes_and_unknown_services_leave_it_unjudged() {
        // Upstream 45-stale-changes skips a product_converter
        // package outright. The skip needs the defined set:
        // an unread or malformed _service could define one,
        // so a stale candidate there is Unknown, never a
        // proven stale-changes finding beside the _service
        // unknown/finding.
        let (mut names, mut contents) = clean_view();
        names.insert("gone.changes".to_string());
        names.insert("_service".to_string());
        contents.insert(
            "_service".to_string(),
            "<services><service name=\"product_converter\" mode=\"manual\"/></services>"
                .to_string(),
        );
        let verdict = judge_source_policy(Some("foo"), ListingKind::Obs, &names, &contents);
        assert_eq!(verdict, SourcePolicyVerdict::default(), "{verdict:?}");
        // Unread _service bytes: no stale finding, stale unknown.
        contents.remove("_service");
        let verdict = judge_source_policy(Some("foo"), ListingKind::Obs, &names, &contents);
        assert!(verdict.findings.is_empty(), "{verdict:?}");
        assert!(
            verdict
                .unknowns
                .iter()
                .any(|u| u.contains("stale") && u.contains("product_converter")),
            "{verdict:?}"
        );
        // Malformed _service bytes: the malformed finding is
        // proven, the stale candidate beside it is not.
        contents.insert("_service".to_string(), "<services><service".to_string());
        let verdict = judge_source_policy(Some("foo"), ListingKind::Obs, &names, &contents);
        assert_eq!(verdict.findings.len(), 1, "{verdict:?}");
        assert_eq!(verdict.findings[0].rule, "service-file-malformed");
        assert!(
            verdict.unknowns.iter().any(|u| u.contains("stale")),
            "{verdict:?}"
        );
        // A malformed element beside a well-formed service
        // leaves the defined set unjudged the same way: the
        // element nobody classified could be the converter.
        contents.insert(
            "_service".to_string(),
            "<services><service name=\"tar_scm\" mode=\"manual\"/><bogus/></services>".to_string(),
        );
        let verdict = judge_source_policy(Some("foo"), ListingKind::Obs, &names, &contents);
        assert_eq!(verdict.findings.len(), 1, "{verdict:?}");
        assert_eq!(verdict.findings[0].rule, "service-file-malformed");
        assert!(
            verdict.unknowns.iter().any(|u| u.contains("stale")),
            "{verdict:?}"
        );
    }

    #[test]
    fn multibuild_flavour_names_leave_stale_and_baselibs_unjudged() {
        // A _multibuild flavour builds (sub)packages the spec
        // text does not literally name: a .changes stem or a
        // baselibs.conf reference naming one is Unknown for
        // both rules, never a proven refusal.
        let (mut names, contents) = clean_view();
        names.insert("_multibuild".to_string());
        names.insert("foo-flavour.changes".to_string());
        let verdict = judge_source_policy(Some("foo"), ListingKind::Obs, &names, &contents);
        assert!(verdict.findings.is_empty(), "{verdict:?}");
        assert!(
            verdict.unknowns.iter().any(|u| u.contains("stale")),
            "{verdict:?}"
        );

        let (mut names, mut contents) = clean_view();
        names.insert("_multibuild".to_string());
        names.insert("baselibs.conf".to_string());
        contents.insert("baselibs.conf".to_string(), "libfoo-flavour1\n".to_string());
        let verdict = judge_source_policy(Some("foo"), ListingKind::Obs, &names, &contents);
        assert!(verdict.findings.is_empty(), "{verdict:?}");
        assert!(
            verdict
                .unknowns
                .iter()
                .any(|u| u.contains("baselibs") && u.contains("_multibuild")),
            "{verdict:?}"
        );
        // Control: the same reference without _multibuild refuses.
        names.remove("_multibuild");
        let verdict = judge_source_policy(Some("foo"), ListingKind::Obs, &names, &contents);
        assert_eq!(verdict.findings.len(), 1, "{verdict:?}");
        assert_eq!(verdict.findings[0].rule, "baselibs-reference-not-built");
    }

    #[test]
    fn filelist_paths_judge_only_inside_files_sections() {
        // Every section directive ends %files — the scriptlet
        // and trigger sections included — so a forbidden path
        // in a scriptlet after %files passes, and a later
        // %files section judges again. Section names are the
        // spec model's exact, case-insensitive classification.
        for section in [
            "%triggerprein",
            "%preuntrans",
            "%postuntrans",
            "%filetriggerin",
            "%filetriggerun",
            "%filetriggerpostun",
            "%transfiletriggerin",
            "%transfiletriggerun",
            "%transfiletriggerpostun",
            "%trigger",
            "%filetrigger",
            "%transfiletrigger",
            "%sepolicy",
            "%post",
            "%changelog",
        ] {
            let (names, mut contents) = clean_view();
            contents.insert(
                "foo.spec".to_string(),
                format!(
                    "Name: foo\nVersion: 2.0\nSource0: foo-2.0.tar.gz\n%files\n/usr/share/foo\n{section}\necho /usr/man/man1/foo.1.gz\n"
                ),
            );
            let verdict = judge_source_policy(Some("foo"), ListingKind::Obs, &names, &contents);
            assert_eq!(
                verdict,
                SourcePolicyVerdict::default(),
                "{section}: {verdict:?}"
            );
        }
        // %files reopens after a scriptlet, in any case spelling.
        let (names, mut contents) = clean_view();
        contents.insert(
            "foo.spec".to_string(),
            "Name: foo\nVersion: 2.0\nSource0: foo-2.0.tar.gz\n%files\n/usr/share/foo\n%filetriggerin -- foo\necho /usr/man/man1/foo.1.gz\n%FILES\n/usr/info/foo.info\n"
                .to_string(),
        );
        let verdict = judge_source_policy(Some("foo"), ListingKind::Obs, &names, &contents);
        assert_eq!(verdict.findings.len(), 1, "{verdict:?}");
        assert_eq!(verdict.findings[0].rule, "forbidden-filelist-path");
    }

    #[test]
    fn cargo_vendor_update_warns_when_any_service_is_not_true() {
        // Upstream 80 warns when any cargo_vendor update
        // parameter is not true: a later true (or absent,
        // default-true) parameter never suppresses an
        // earlier false, in either service order, and an
        // empty update value is not true either.
        let service = |update: Option<&str>| match update {
            Some(update) => format!(
                "<service name=\"cargo_vendor\" mode=\"manual\"><param name=\"update\">{update}</param></service>"
            ),
            None => "<service name=\"cargo_vendor\" mode=\"manual\"/>".to_string(),
        };
        for services in [
            vec![service(Some("false")), service(Some("true"))],
            vec![service(Some("true")), service(Some("false"))],
            vec![service(Some("false")), service(None)],
            vec![service(None), service(Some("false"))],
            vec![service(Some(""))],
            vec![
                "<service name=\"cargo_vendor\" mode=\"manual\"><param name=\"update\">true</param><param name=\"update\">false</param></service>"
                    .to_string(),
            ],
        ] {
            let (mut names, mut contents) = clean_view();
            contents.insert(
                "foo.spec".to_string(),
                "Name: foo\nVersion: 2.0\nSource0: foo-2.0.tar.gz\nBuildRequires: cargo\n"
                    .to_string(),
            );
            names.insert("_service".to_string());
            contents.insert(
                "_service".to_string(),
                format!("<services>{}</services>", services.concat()),
            );
            let verdict = judge_source_policy(Some("foo"), ListingKind::Obs, &names, &contents);
            assert_eq!(verdict.warnings.len(), 1, "{services:?}: {verdict:?}");
            assert_eq!(verdict.warnings[0].rule, "cargo-vendor-update-not-true");
        }
        // All true or absent stays quiet.
        for services in [
            vec![service(Some("true")), service(Some("true"))],
            vec![service(Some("true")), service(None)],
            vec![service(None)],
        ] {
            let (mut names, mut contents) = clean_view();
            contents.insert(
                "foo.spec".to_string(),
                "Name: foo\nVersion: 2.0\nSource0: foo-2.0.tar.gz\nBuildRequires: cargo\n"
                    .to_string(),
            );
            names.insert("_service".to_string());
            contents.insert(
                "_service".to_string(),
                format!("<services>{}</services>", services.concat()),
            );
            let verdict = judge_source_policy(Some("foo"), ListingKind::Obs, &names, &contents);
            assert_eq!(
                verdict,
                SourcePolicyVerdict::default(),
                "{services:?}: {verdict:?}"
            );
        }
    }

    #[test]
    fn proven_keyring_finding_stands_beside_generated_unknown() {
        // Two plain keyrings refuse on the exact names read
        // even when generated keyring output beside unknown
        // defined services is unjudged; the unknown rides
        // beside the finding, never instead of it.
        let (mut names, contents) = clean_view();
        names.insert("foo.keyring".to_string());
        names.insert("bar.keyring".to_string());
        names.insert("_service".to_string());
        names.insert("_service:generate:baz.keyring".to_string());
        let verdict = judge_source_policy(Some("foo"), ListingKind::Obs, &names, &contents);
        assert_eq!(verdict.findings.len(), 1, "{verdict:?}");
        assert_eq!(verdict.findings[0].rule, "keyring-multiple");
        assert!(
            verdict.unknowns.iter().any(|u| u.contains("keyring")),
            "{verdict:?}"
        );
    }

    #[test]
    fn generated_baselibs_beside_unknown_services_is_unknown() {
        // A generated baselibs.conf whose defining service
        // is unjudged (unread _service bytes) reads Unknown
        // naming the baselibs rule itself, beside the
        // _service and generated-file unknowns: the reason
        // is the discriminator, since those sibling unknowns
        // already make the verdict Unknown without it.
        let (mut names, contents) = clean_view();
        names.insert("_service".to_string());
        names.insert("_service:generate:baselibs.conf".to_string());
        let verdict = judge_source_policy(Some("foo"), ListingKind::Obs, &names, &contents);
        assert!(verdict.findings.is_empty(), "{verdict:?}");
        assert!(
            verdict.unknowns.iter().any(|u| u
                == "a generated baselibs.conf is present but the defined services are unknown, so its references are unjudged"),
            "{verdict:?}"
        );
        // Control: unknown defined services with no
        // generated baselibs.conf carry no baselibs reason.
        names.remove("_service:generate:baselibs.conf");
        let verdict = judge_source_policy(Some("foo"), ListingKind::Obs, &names, &contents);
        assert!(
            !verdict.unknowns.iter().any(|u| u.contains("baselibs")),
            "{verdict:?}"
        );
    }

    #[test]
    fn signature_warning_waits_beside_generated_keyring_unknown() {
        // A plain signature beside generated keyring output
        // whose defining service is unjudged (unread
        // _service bytes) carries no signature-without-
        // keyring warning: the generated output could be
        // the keyring, so the warning waits beside the
        // keyring unknown instead of claiming none exists.
        let (mut names, contents) = clean_view();
        names.insert("foo-2.0.tar.gz.asc".to_string());
        names.insert("_service".to_string());
        names.insert("_service:generate:baz.keyring".to_string());
        let verdict = judge_source_policy(Some("foo"), ListingKind::Obs, &names, &contents);
        assert!(verdict.findings.is_empty(), "{verdict:?}");
        assert!(verdict.warnings.is_empty(), "{verdict:?}");
        assert!(
            verdict.unknowns.iter().any(|u| u.contains("keyring")),
            "{verdict:?}"
        );
        // Control: the same signature and unread _service
        // with no generated keyring output warns, beside
        // the _service unknown.
        names.remove("_service:generate:baz.keyring");
        let verdict = judge_source_policy(Some("foo"), ListingKind::Obs, &names, &contents);
        assert_eq!(verdict.warnings.len(), 1, "{verdict:?}");
        assert_eq!(verdict.warnings[0].rule, "signature-without-keyring");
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
        // The Name mismatch, and foo.changes stale beside a
        // spec building only bar (upstream 45-stale-changes).
        assert_eq!(verdict.findings.len(), 2, "{verdict:?}");
        assert_eq!(verdict.findings[0].rule, "name-target-mismatch");
        assert_eq!(verdict.findings[1].rule, "stale-changes-file");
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
        // Name/target and stale-changes both unjudged.
        assert_eq!(verdict.unknowns.len(), 2, "{verdict:?}");
        // The stem spec bytes unread.
        let (names, contents) = (name_set(&["foo.spec", "foo.changes"]), content_map(&[]));
        let verdict = judge_source_policy(Some("foo"), ListingKind::Obs, &names, &contents);
        assert!(verdict.findings.is_empty(), "{verdict:?}");
        // Name/target, stale-changes, %files paths and the
        // rust audit all unjudged over the unread spec.
        assert_eq!(verdict.unknowns.len(), 4, "{verdict:?}");
        assert!(
            verdict.unknowns.iter().any(|u| u.contains("%files")),
            "{verdict:?}"
        );
        assert!(
            verdict.unknowns.iter().any(|u| u.contains("rust audit")),
            "{verdict:?}"
        );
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
}
