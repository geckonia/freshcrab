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
//! stale `.changes` (`45-stale-changes`) and the `_service`
//! mode and generated-file rules above. The remaining
//! ingested rules run from the registry beside this judge,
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
//! entry, so it cannot false-positive here. Findings and
//! warnings both surface to the caller, deduplicated and
//! bounded with a truncation summary naming the bound
//! (upstream #174).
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

use crate::diagnostic::bounded_message;
use crate::validate::{generated_entry, has_suffix_ignore_case};
use geectl::local_build::{ServiceUrlOutcome, UrlDownloader};
use geectl::validators::CommittedFiles;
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

    fn findings_truncated(&self) -> bool {
        self.findings_truncated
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
    _target_package: Option<&str>,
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
    let specs = spec_views(kind, names, defined, contents, &duplicate_unknowns);
    judge_stale_changes(names, &effective, defined, &specs, &mut verdict);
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
    name: Option<String>,
    subpackages: Vec<String>,
    sources: Vec<String>,
    context_inexact: bool,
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
                    name: parsed.name,
                    subpackages: parsed.subpackages,
                    sources: parsed.sources,
                    context_inexact: parsed.context_inexact,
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
/// dependent rules read unknown instead of guessing).
struct ServiceInfo {
    defined: Option<BTreeSet<String>>,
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
        return ServiceInfo { defined: None };
    };
    let document = match roxmltree::Document::parse(text) {
        Ok(document) => document,
        Err(err) => {
            verdict.finding(
                "service-file-malformed",
                format!("_service is not well-formed XML: {err}"),
            );
            return ServiceInfo { defined: None };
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
        return ServiceInfo { defined: None };
    }
    let mut defined = BTreeSet::new();
    let mut malformed = false;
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
            // TLDs (router/home/corp defaults). `.home`,
            // `.corp` and `.mail` are the undelegated
            // name-collision strings: no public host ends in
            // them, and internal naming under them is common.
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
        // copy is effective is unjudged, so the stale-changes
        // rule claims no finding from either copy. The
        // duplicate unknown stands instead.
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
    fn multibuild_flavour_names_leave_stale_changes_unjudged() {
        // A _multibuild flavour builds (sub)packages the spec
        // text does not literally name: a .changes stem
        // naming one is Unknown, never a proven refusal.
        let (mut names, contents) = clean_view();
        names.insert("_multibuild".to_string());
        names.insert("foo-flavour.changes".to_string());
        let verdict = judge_source_policy(Some("foo"), ListingKind::Obs, &names, &contents);
        assert!(verdict.findings.is_empty(), "{verdict:?}");
        assert!(
            verdict.unknowns.iter().any(|u| u.contains("stale")),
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
            "http://host.home/foo.tar.gz",
            "http://host.mail/foo.tar.gz",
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
            // The internal suffixes match whole trailing
            // labels only: a public host carrying one as a
            // subdomain label, or merely ending in its
            // letters, stays fetchable.
            "https://host.mail.example.org/foo.tar.gz",
            "https://mail.example.org/foo.tar.gz",
            "https://gmail.com/foo.tar.gz",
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
