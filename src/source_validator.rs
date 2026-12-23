//! Typed remainder of the Factory source validator
//! (`openSUSE/obs-service-source_validator`), judged over the
//! daemon gate evidence: the expanded listing names and the
//! hash-verified spec bytes. No validator script runs here.
//!
//! Inventory, by upstream script. `ingest` is implemented below,
//! `covered` is judged by an existing leg, `warning` is an
//! upstream warning that does not change a filing decision, and
//! `#1099` belongs to the source-policy leg (the `_service`
//! modes, generated files, URL enforce, and Name/target match).
//!
//! - `helpers/check_input_filename`: ingest invalid file names.
//! - `20-files-present-and-referenced`: sources present and
//!   unmentioned files are covered by geectl's source-files
//!   validator; `_service` XML and modes are #1099; an empty or
//!   unparseable patch and a corrupt or encrypted zip are
//!   covered by the build leg, whose settled cell proves
//!   `%prep` ran; the special-file display and the rpmlintrc
//!   `setBadness` scan are #1099/rpmcrab; a hidden `.*.spec`
//!   file is ingest. A tar_scm checkout directory or generated
//!   tarball is not a finding: the expanded listing name
//!   resolves its spec source. Debian `.dsc`/`debian.*` state
//!   is not judged by this RPM gate.
//! - `25-keyring-validate`: ingest more than one keyring as an
//!   error; signature verification needs the keyring, signature,
//!   and signed bytes, which the snapshot does not carry, so a
//!   signature beside a keyring is Unknown, never Pass; a
//!   signature with no keyring is a warning.
//! - `30-patches-applied` and `helpers/check_patches_applied`:
//!   ingest a defined patch that is not applied and an applied
//!   patch number that is not defined; `%autosetup`,
//!   `%autopatch`, a declarative `BuildSystem:`, and a
//!   `%patchlist` entry apply patches; a commented-out or
//!   merely mentioned patch is a warning.
//! - `40-sequence-changes`: covered by geectl's changelog
//!   entry-sequence and changes-format rules, scoped to the
//!   submission; the Debian `_source.changes` form is not
//!   judged by this RPM gate.
//! - `45-stale-changes`: covered by geectl's
//!   changes-file-belongs-to-package rule; a missing `.changes`
//!   file is a warning there and Unknown in the changelog leg.
//! - `50-spec-version`: ingest an empty, dashed, or `AUTO`
//!   version without `get_version_number.sh`, and a version
//!   that does not begin its line; presence and single-token
//!   shape are covered by geectl's version-tag rule; a macro
//!   version is a warning, and its expansion is judged by the
//!   build leg.
//! - `60-spec-filelist`: ingest the forbidden `/usr/man`,
//!   `/usr/info`, and `/usr/bin/X11` file-list paths; `%doc`
//!   on a COPYING or LICENSE file is a warning.
//! - `70-baselibs`: the `baselibs.conf` bytes are not in the
//!   snapshot, so its references are Unknown, never Pass.
//! - `80-rust-enforce-audit-capability`: ingest a
//!   `rust-packaging` build requirement as an error, with the
//!   upstream exempt packages actually exempt; a missing
//!   `Name:` is #1099; the cargo-vendor warnings do not change
//!   a filing decision and reading `_service` is #1099.
//! - An `http:` source URL is not a finding here: URL enforce
//!   is #1099.
//!
//! A warning never reddens the gate and an Unknown never
//! passes it. Every finding is returned to the caller, which
//! surfaces all of them in the gate reason or the daemon log.

use std::collections::{BTreeMap, BTreeSet};

/// How one remainder finding bears on the gate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RemainderSeverity {
    /// The filing would be declined: the gate fails.
    Error,
    /// Upstream warns and exits clean: the gate passes, and
    /// the caller surfaces the finding in the daemon log.
    Warning,
    /// The evidence does not carry the bytes this check
    /// needs: the gate is not proven, never passed.
    Unknown,
}

/// One typed remainder finding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RemainderFinding {
    /// The finding's severity.
    pub severity: RemainderSeverity,
    /// The rule id, kebab-case like the geectl validators.
    pub rule: &'static str,
    /// The finding, naming the file it judges.
    pub message: String,
}

impl RemainderFinding {
    fn error(rule: &'static str, message: String) -> Self {
        Self {
            severity: RemainderSeverity::Error,
            rule,
            message,
        }
    }

    fn warning(rule: &'static str, message: String) -> Self {
        Self {
            severity: RemainderSeverity::Warning,
            rule,
            message,
        }
    }

    fn unknown(rule: &'static str, message: String) -> Self {
        Self {
            severity: RemainderSeverity::Unknown,
            rule,
            message,
        }
    }

    /// The one-line rendering the gate reason and log carry.
    pub(crate) fn render(&self) -> String {
        let severity = match self.severity {
            RemainderSeverity::Error => "error",
            RemainderSeverity::Warning => "warning",
            RemainderSeverity::Unknown => "unknown",
        };
        format!("{severity} {}: {}", self.rule, self.message)
    }
}

/// Packages whose rust build requirement carries no rust
/// sources of their own, exempt from the rust-packaging rule.
const RUST_PACKAGING_EXEMPT: [&str; 3] = [
    "cargo-audit-advisory-db",
    "obs-service-cargo_vendor",
    "obs-service-cargo_audit",
];

/// Judge the remainder over the expanded listing names
/// (`plain_names`: committed names plus service-generated
/// files under their plain names) and the snapshot specs
/// (`specs`: file name and exact bytes).
pub(crate) fn validate(
    plain_names: &BTreeSet<String>,
    specs: &[(&str, &str)],
) -> Vec<RemainderFinding> {
    let mut findings = Vec::new();
    check_file_names(plain_names, &mut findings);
    check_keyring_and_baselibs(plain_names, &mut findings);
    for (spec_name, spec_text) in specs {
        check_spec(spec_name, spec_text, plain_names, &mut findings);
    }
    findings
}

/// `helpers/check_input_filename` plus the hidden-spec rule
/// from `20-files-present-and-referenced`.
fn check_file_names(names: &BTreeSet<String>, findings: &mut Vec<RemainderFinding>) {
    for name in names {
        let invalid = name.starts_with('-')
            || name.contains('/')
            || name.chars().any(|c| {
                c.is_whitespace()
                    || c.is_control()
                    || matches!(
                        c,
                        '[' | ']'
                            | '('
                            | ')'
                            | '<'
                            | '>'
                            | ';'
                            | '|'
                            | '&'
                            | '$'
                            | '\''
                            | '"'
                            | '`'
                    )
            });
        if invalid {
            findings.push(RemainderFinding::error(
                "invalid-input-filename",
                format!("{name:?} is not a valid input file name"),
            ));
        }
        if name.starts_with('.') && name.to_ascii_lowercase().ends_with(".spec") {
            findings.push(RemainderFinding::error(
                "hidden-spec-file",
                format!("{name} is a hidden spec file"),
            ));
        }
    }
}

/// `25-keyring-validate` and `70-baselibs`, as far as the
/// listing names judge them.
fn check_keyring_and_baselibs(names: &BTreeSet<String>, findings: &mut Vec<RemainderFinding>) {
    let keyrings: Vec<&str> = names
        .iter()
        .map(String::as_str)
        .filter(|name| name.to_ascii_lowercase().ends_with(".keyring"))
        .collect();
    let signatures: Vec<&str> = names
        .iter()
        .map(String::as_str)
        .filter(|name| {
            let lower = name.to_ascii_lowercase();
            [".sig", ".sign", ".asc", ".minisig"]
                .iter()
                .any(|suffix| lower.ends_with(suffix))
        })
        .collect();
    if keyrings.len() > 1 {
        findings.push(RemainderFinding::error(
            "multiple-keyrings",
            format!(
                "expecting one keyring file, found {}: {}",
                keyrings.len(),
                keyrings.join(", ")
            ),
        ));
    } else if keyrings.len() == 1 && !signatures.is_empty() {
        findings.push(RemainderFinding::unknown(
            "keyring-signature-unverified",
            format!(
                "signature verification for {} against {} needs bytes the snapshot does not carry",
                signatures.join(", "),
                keyrings[0]
            ),
        ));
    } else if keyrings.is_empty() && !signatures.is_empty() {
        findings.push(RemainderFinding::warning(
            "signature-without-keyring",
            format!("no keyring file validates {}", signatures.join(", ")),
        ));
    }
    if names.contains("baselibs.conf") {
        findings.push(RemainderFinding::unknown(
            "baselibs-unread",
            "baselibs.conf references need bytes the snapshot does not carry".to_string(),
        ));
    }
}

/// The section a spec line sits in, for the checks that read
/// only part of a spec.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Section {
    /// The tag preamble, including a `%package` preamble.
    Preamble,
    /// A `%files` list.
    Files,
    /// A `%patchlist` list.
    PatchList,
    /// Any other section: a script section.
    Other,
    /// Description or changelog free text.
    Text,
}

/// One parsed `Tag:` or `TagN:` line.
struct Tag<'a> {
    /// The tag name without its number, lowercased.
    name: String,
    /// The tag number, when the line carries one.
    number: Option<u32>,
    /// The value after the colon, trimmed.
    value: &'a str,
    /// The line begins in column zero.
    column_zero: bool,
    /// The line is commented out.
    commented: bool,
}

/// Parse a tag line, commented or not. `None` for any other
/// line: a macro line, a section, or free text.
fn parse_tag(line: &str) -> Option<Tag<'_>> {
    let column_zero = !line.starts_with(char::is_whitespace);
    let trimmed = line.trim_start();
    let (commented, body) = match trimmed.strip_prefix('#') {
        Some(rest) => (true, rest.trim_start()),
        None => (false, trimmed),
    };
    let (head, value) = body.split_once(':')?;
    let name_end = head
        .find(|c: char| !c.is_ascii_alphabetic())
        .unwrap_or(head.len());
    if name_end == 0 {
        return None;
    }
    let (name, digits) = head.split_at(name_end);
    let digits = digits.trim();
    let number = if digits.is_empty() {
        None
    } else if digits.bytes().all(|b| b.is_ascii_digit()) {
        Some(digits.parse().ok()?)
    } else {
        return None;
    };
    Some(Tag {
        name: name.to_ascii_lowercase(),
        number,
        value: value.trim(),
        column_zero,
        commented,
    })
}

/// The section a line opens, when it opens one. Macro
/// invocations that apply patches or set values open none.
fn section_opened(line: &str) -> Option<Section> {
    let trimmed = line.trim_start();
    let rest = trimmed.strip_prefix('%')?;
    let word_end = rest
        .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .unwrap_or(rest.len());
    let word = &rest[..word_end];
    match word {
        "files" => Some(Section::Files),
        "patchlist" => Some(Section::PatchList),
        "package" => Some(Section::Preamble),
        "prep"
        | "build"
        | "install"
        | "check"
        | "clean"
        | "pre"
        | "post"
        | "preun"
        | "postun"
        | "pretrans"
        | "posttrans"
        | "verifyscript"
        | "sourcelist"
        | "generate_buildrequires"
        | "conf" => Some(Section::Other),
        "description" | "changelog" => Some(Section::Text),
        _ if word.starts_with("trigger") || word.starts_with("filetrigger") => Some(Section::Other),
        _ => None,
    }
}

/// The patch numbers a line mentions as `%{PATCHn}` and its
/// spelling variants.
fn patch_mentions(line: &str) -> Vec<u32> {
    let mut mentions = Vec::new();
    for token in line.split(|c: char| !(c.is_ascii_alphanumeric() || c == ':')) {
        for prefix in ["PATCH", "Patch", "patch"] {
            if let Some(digits) = token.strip_prefix(prefix)
                && !digits.is_empty()
                && digits.bytes().all(|b| b.is_ascii_digit())
                && let Ok(number) = digits.parse()
            {
                mentions.push(number);
            }
        }
        if let Some(digits) = token.strip_prefix("P:")
            && !digits.is_empty()
            && digits.bytes().all(|b| b.is_ascii_digit())
            && let Ok(number) = digits.parse()
        {
            mentions.push(number);
        }
    }
    mentions
}

/// Judge one spec: version, patches applied, file list, and
/// the rust-packaging rule.
fn check_spec(
    spec_name: &str,
    spec_text: &str,
    plain_names: &BTreeSet<String>,
    findings: &mut Vec<RemainderFinding>,
) {
    let mut section = Section::Preamble;
    let mut package_name: Option<String> = None;
    let mut versions: Vec<&str> = Vec::new();
    let mut indented_version = false;
    let mut build_requires: Vec<String> = Vec::new();
    let mut macro_build_requires = false;
    let mut defined: BTreeMap<u32, String> = BTreeMap::new();
    let mut commented_defined: BTreeSet<u32> = BTreeSet::new();
    let mut applied: BTreeSet<u32> = BTreeSet::new();
    let mut commented_applied: BTreeSet<u32> = BTreeSet::new();
    let mut mentioned: BTreeSet<u32> = BTreeSet::new();
    let mut patchlist: BTreeSet<String> = BTreeSet::new();
    let mut applies_all = false;

    for line in spec_text.lines() {
        if let Some(opened) = section_opened(line) {
            section = opened;
            continue;
        }
        let trimmed = line.trim_start();
        let commented_line = trimmed.starts_with('#');

        if section == Section::Files {
            check_filelist_line(spec_name, line, findings);
            continue;
        }
        if section == Section::PatchList {
            if !commented_line && let Some(entry) = trimmed.split_whitespace().next() {
                let base = entry.rsplit('/').next().unwrap_or(entry);
                patchlist.insert(base.to_string());
            }
            continue;
        }

        if section == Section::Preamble
            && let Some(tag) = parse_tag(line)
        {
            match tag.name.as_str() {
                "name" if !tag.commented && package_name.is_none() => {
                    package_name = tag.value.split_whitespace().next().map(str::to_string);
                }
                "version" if !tag.commented => {
                    if tag.column_zero {
                        versions.push(tag.value);
                    } else {
                        indented_version = true;
                    }
                }
                "buildsystem" if !tag.commented => {
                    applies_all = true;
                }
                "buildrequires" if !tag.commented => {
                    collect_build_requires(
                        tag.value,
                        &mut build_requires,
                        &mut macro_build_requires,
                    );
                }
                "patch" => {
                    let number = tag.number.unwrap_or(0);
                    let file = tag.value.split_whitespace().next().unwrap_or_default();
                    let base = file.rsplit('/').next().unwrap_or(file);
                    if tag.commented {
                        commented_defined.insert(number);
                    } else if let Some(previous) = defined.insert(number, base.to_string())
                        && previous != base
                    {
                        findings.push(RemainderFinding::warning(
                                    "patch-redefined",
                                    format!(
                                        "{spec_name}: patch {number} is defined as both {previous} and {base}"
                                    ),
                                ));
                    }
                }
                _ => {}
            }
            continue;
        }

        if section == Section::Text {
            continue;
        }
        check_patch_application(
            spec_name,
            line,
            &mut applied,
            &mut commented_applied,
            &mut mentioned,
            &mut applies_all,
            findings,
        );
    }

    check_versions(
        spec_name,
        &versions,
        indented_version,
        plain_names,
        findings,
    );
    check_patches_applied(
        spec_name,
        &defined,
        &commented_defined,
        &applied,
        &commented_applied,
        &mentioned,
        &patchlist,
        applies_all,
        findings,
    );
    check_rust_packaging(
        spec_name,
        package_name.as_deref(),
        &build_requires,
        macro_build_requires,
        findings,
    );
}

/// Collect the package names one `BuildRequires:` value names,
/// skipping version operators and their versions and the
/// boolean-dependency keywords. A macro value is unsettled:
/// it can hide any name.
fn collect_build_requires(value: &str, names: &mut Vec<String>, macro_value: &mut bool) {
    let mut tokens = value.split_whitespace().peekable();
    while let Some(token) = tokens.next() {
        let token = token.trim_matches(|c| c == '(' || c == ')' || c == ',');
        if token.is_empty()
            || matches!(
                token,
                "and" | "or" | "with" | "without" | "if" | "unless" | "else"
            )
        {
            continue;
        }
        if matches!(token, "<" | "<=" | "=" | ">=" | ">" | "!=") {
            let _ = tokens.next();
            continue;
        }
        if token.contains('%') {
            *macro_value = true;
            continue;
        }
        names.push(token.to_string());
    }
}

/// `50-spec-version`, minus the presence and single-token
/// shape geectl's version-tag rule judges.
fn check_versions(
    spec_name: &str,
    versions: &[&str],
    indented_version: bool,
    plain_names: &BTreeSet<String>,
    findings: &mut Vec<RemainderFinding>,
) {
    if versions.is_empty() && indented_version {
        findings.push(RemainderFinding::error(
            "spec-version-not-at-line-start",
            format!("{spec_name}: Version: must be at the beginning of a line"),
        ));
    }
    for value in versions {
        let version = value.split_whitespace().next().unwrap_or_default();
        if version.is_empty() {
            findings.push(RemainderFinding::error(
                "spec-version-empty",
                format!("{spec_name}: Version: is empty"),
            ));
        } else if version == "AUTO" {
            if !plain_names.contains("get_version_number.sh") {
                findings.push(RemainderFinding::error(
                    "spec-version-auto-without-script",
                    format!(
                        "{spec_name}: Version: AUTO without get_version_number.sh in the package"
                    ),
                ));
            }
        } else if version.contains('%') {
            findings.push(RemainderFinding::warning(
                "spec-version-macro",
                format!(
                    "{spec_name}: Version: {version} is a macro; the packager is responsible for a non-empty expansion without a dash"
                ),
            ));
        } else if version.contains('-') {
            findings.push(RemainderFinding::error(
                "spec-version-dash",
                format!("{spec_name}: Version: {version} contains a dash"),
            ));
        }
    }
}

/// One line's patch application: `%patch`, `%patchN`,
/// `%patch -P N`, `%apply_patch`, `%autosetup`, `%autopatch`,
/// and a bare `%{PATCHn}` mention, commented or not.
#[allow(clippy::too_many_arguments)]
fn check_patch_application(
    spec_name: &str,
    line: &str,
    applied: &mut BTreeSet<u32>,
    commented_applied: &mut BTreeSet<u32>,
    mentioned: &mut BTreeSet<u32>,
    applies_all: &mut bool,
    findings: &mut Vec<RemainderFinding>,
) {
    let trimmed = line.trim_start();
    let (commented, body) = match trimmed.strip_prefix('#') {
        Some(rest) => (true, rest.trim_start().trim_start_matches('#').trim_start()),
        None => (false, trimmed),
    };
    let mut tokens = body.split_whitespace();
    let Some(first) = tokens.next() else {
        return;
    };
    let record =
        |number: u32, applied: &mut BTreeSet<u32>, commented_applied: &mut BTreeSet<u32>| {
            if commented {
                commented_applied.insert(number);
            } else {
                applied.insert(number);
            }
        };
    match first {
        "%autosetup" | "%autopatch" => {
            if !commented {
                *applies_all = true;
            }
        }
        "%apply_patch" => {
            let mentions = patch_mentions(body);
            if mentions.is_empty() && !commented {
                findings.push(RemainderFinding::warning(
                    "patch-apply-unsettled",
                    format!("{spec_name}: %apply_patch names no patch number: {body}"),
                ));
            }
            for number in mentions {
                record(number, applied, commented_applied);
            }
        }
        "%patch" | "%Patch" => {
            let rest: Vec<&str> = tokens.collect();
            let mut number: Option<u32> = None;
            let mut saw_dash_p = false;
            let mut malformed = false;
            let mut index = 0;
            while index < rest.len() {
                let token = rest[index];
                if token == "-P" {
                    saw_dash_p = true;
                    match rest.get(index + 1) {
                        Some(next) if next.bytes().all(|b| b.is_ascii_digit()) => {
                            number = next.parse().ok();
                            index += 1;
                        }
                        _ => malformed = true,
                    }
                } else if let Some(digits) = token.strip_prefix("-P") {
                    saw_dash_p = true;
                    if !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()) {
                        number = digits.parse().ok();
                    } else {
                        malformed = true;
                    }
                }
                index += 1;
            }
            if malformed {
                if !commented {
                    findings.push(RemainderFinding::error(
                        "patch-apply-malformed",
                        format!(
                            "{spec_name}: %patch -P without a following numeric argument: {body}"
                        ),
                    ));
                }
            } else {
                record(
                    if saw_dash_p { number.unwrap_or(0) } else { 0 },
                    applied,
                    commented_applied,
                );
            }
        }
        _ => {
            if let Some(digits) = first
                .strip_prefix("%patch")
                .or_else(|| first.strip_prefix("%Patch"))
            {
                if !digits.is_empty()
                    && digits.bytes().all(|b| b.is_ascii_digit())
                    && let Ok(number) = digits.parse()
                {
                    record(number, applied, commented_applied);
                    return;
                }
                if digits.starts_with('%') && !commented {
                    findings.push(RemainderFinding::unknown(
                        "patch-apply-unsettled",
                        format!(
                            "{spec_name}: %patch{digits} names a macro patch number the gate cannot settle"
                        ),
                    ));
                    return;
                }
            }
            for number in patch_mentions(body) {
                if !commented {
                    mentioned.insert(number);
                }
            }
        }
    }
}

/// `30-patches-applied`: every defined patch is applied, and
/// every applied number is defined.
#[allow(clippy::too_many_arguments)]
fn check_patches_applied(
    spec_name: &str,
    defined: &BTreeMap<u32, String>,
    commented_defined: &BTreeSet<u32>,
    applied: &BTreeSet<u32>,
    commented_applied: &BTreeSet<u32>,
    mentioned: &BTreeSet<u32>,
    patchlist: &BTreeSet<String>,
    applies_all: bool,
    findings: &mut Vec<RemainderFinding>,
) {
    if !applies_all {
        for (number, file) in defined {
            if applied.contains(number) || patchlist.contains(file) {
                continue;
            }
            if commented_applied.contains(number) {
                findings.push(RemainderFinding::warning(
                    "patch-commented-out",
                    format!("{spec_name}: patch {number} {file} is commented out"),
                ));
            } else if mentioned.contains(number) {
                findings.push(RemainderFinding::warning(
                    "patch-mentioned-not-applied",
                    format!(
                        "{spec_name}: patch {number} {file} is mentioned but not applied via %patch"
                    ),
                ));
            } else {
                findings.push(RemainderFinding::error(
                    "patch-not-applied",
                    format!(
                        "{spec_name}: patch {number} {file} is not applied (or not applied via %patch)"
                    ),
                ));
            }
        }
        for number in commented_defined {
            if !defined.contains_key(number) && !applied.contains(number) {
                findings.push(RemainderFinding::warning(
                    "patch-commented-out",
                    format!("{spec_name}: patch {number} is commented out"),
                ));
            }
        }
    }
    for number in applied {
        if !defined.contains_key(number) {
            findings.push(RemainderFinding::error(
                "patch-referenced-not-defined",
                format!("{spec_name}: patch number {number} is applied but not defined"),
            ));
        }
    }
}

/// `60-spec-filelist`: one `%files` line.
fn check_filelist_line(spec_name: &str, line: &str, findings: &mut Vec<RemainderFinding>) {
    let trimmed = line.trim();
    if trimmed.is_empty() || trimmed.starts_with('#') {
        return;
    }
    for forbidden in ["/usr/man", "/usr/info", "/usr/bin/X11"] {
        let hit = trimmed.split_whitespace().any(|token| {
            token == forbidden
                || token
                    .strip_prefix(forbidden)
                    .is_some_and(|rest| rest.starts_with('/'))
                || token.contains(&format!("{forbidden}/"))
        });
        if hit {
            findings.push(RemainderFinding::error(
                "spec-filelist-forbidden-path",
                format!("{spec_name}: %files uses forbidden path {trimmed:?}"),
            ));
            return;
        }
    }
    if trimmed.starts_with("%doc")
        && trimmed
            .split(|c: char| !(c.is_ascii_alphanumeric() || c == '.'))
            .any(|word| word == "COPYING" || word == "LICENSE")
    {
        findings.push(RemainderFinding::warning(
            "spec-filelist-doc-license",
            format!(
                "{spec_name}: COPYING or LICENSE marked as %doc, mark it as %license instead: {trimmed}"
            ),
        ));
    }
}

/// `80-rust-enforce-audit-capability`: the one error rule.
fn check_rust_packaging(
    spec_name: &str,
    package_name: Option<&str>,
    build_requires: &[String],
    macro_build_requires: bool,
    findings: &mut Vec<RemainderFinding>,
) {
    if !build_requires.iter().any(|name| name == "rust-packaging") {
        if macro_build_requires
            && build_requires
                .iter()
                .any(|name| name == "cargo" || name == "cargo-packaging")
        {
            findings.push(RemainderFinding::warning(
                "rust-packaging-unsettled",
                format!(
                    "{spec_name}: a macro BuildRequires: can hide rust-packaging beside the cargo requirement"
                ),
            ));
        }
        return;
    }
    match package_name {
        Some(name) if RUST_PACKAGING_EXEMPT.contains(&name) => {}
        Some(name) if name.contains('%') => {
            findings.push(RemainderFinding::unknown(
                "rust-packaging-unsettled",
                format!(
                    "{spec_name}: Name: {name} is a macro, so the rust-packaging exemption cannot be settled"
                ),
            ));
        }
        _ => {
            findings.push(RemainderFinding::error(
                "rust-packaging-deprecated",
                format!("{spec_name}: rust-packaging is deprecated, convert to cargo-packaging"),
            ));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn findings(spec: &str, names: &[&str]) -> Vec<RemainderFinding> {
        let plain: BTreeSet<String> = names.iter().map(|name| name.to_string()).collect();
        validate(&plain, &[("foo.spec", spec)])
    }

    fn rules(spec: &str, names: &[&str]) -> Vec<(&'static str, RemainderSeverity)> {
        findings(spec, names)
            .iter()
            .map(|finding| (finding.rule, finding.severity))
            .collect()
    }

    const CLEAN: &str = "Name: foo\nVersion: 2.0\nSource0: foo-2.0.tar.gz\n\n%description\nFoo.\n\n%files\n%{_bindir}/foo\n%{_mandir}/man1/foo.1.gz\n";

    #[test]
    fn clean_spec_has_no_findings() {
        assert_eq!(findings(CLEAN, &["foo.spec", "foo-2.0.tar.gz"]), vec![]);
    }

    #[test]
    fn invalid_and_hidden_names_fail() {
        let found = rules(
            CLEAN,
            &["foo.spec", "bad name.tar.gz", "-x.patch", ".foo.spec"],
        );
        assert!(found.contains(&("invalid-input-filename", RemainderSeverity::Error)));
        assert!(found.contains(&("hidden-spec-file", RemainderSeverity::Error)));
        assert_eq!(
            found
                .iter()
                .filter(|(rule, _)| *rule == "invalid-input-filename")
                .count(),
            2,
            "{found:?}"
        );
    }

    #[test]
    fn keyring_and_baselibs_shapes() {
        assert_eq!(
            rules(CLEAN, &["a.keyring", "b.keyring"]),
            vec![("multiple-keyrings", RemainderSeverity::Error)]
        );
        assert_eq!(
            rules(CLEAN, &["foo.keyring", "foo.tar.gz.sig"]),
            vec![("keyring-signature-unverified", RemainderSeverity::Unknown)]
        );
        assert_eq!(
            rules(CLEAN, &["foo.tar.gz.asc"]),
            vec![("signature-without-keyring", RemainderSeverity::Warning)]
        );
        assert_eq!(
            rules(CLEAN, &["baselibs.conf"]),
            vec![("baselibs-unread", RemainderSeverity::Unknown)]
        );
    }

    #[test]
    fn patch_application_shapes() {
        let base = "Name: foo\nVersion: 2.0\nPatch0: a.patch\nPatch1: b.patch\n\n%prep\n";
        // Both applied, in the two spellings.
        assert_eq!(
            findings(&format!("{base}%patch0 -p1\n%patch -P 1 -p1\n"), &[]),
            vec![]
        );
        // Autosetup, autopatch, declarative, and patchlist apply all.
        assert_eq!(findings(&format!("{base}%autosetup -p1\n"), &[]), vec![]);
        assert_eq!(findings(&format!("{base}%autopatch -p1\n"), &[]), vec![]);
        let declarative = "Name: foo\nVersion: 2.0\nPatch0: a.patch\nBuildSystem: meson\n";
        assert_eq!(findings(declarative, &[]), vec![]);
        let patchlist = format!("{base}%patchlist\na.patch\nb.patch\n");
        assert_eq!(findings(&patchlist, &[]), vec![]);
        // One unapplied is an error naming it; the applied one is not.
        let found = findings(&format!("{base}%patch0 -p1\n"), &[]);
        assert_eq!(found.len(), 1, "{found:?}");
        assert_eq!(found[0].rule, "patch-not-applied");
        assert!(found[0].message.contains("patch 1 b.patch"), "{found:?}");
        // Applied but not defined.
        let found = rules(&format!("{base}%patch0\n%patch1\n%patch7\n"), &[]);
        assert_eq!(
            found,
            vec![("patch-referenced-not-defined", RemainderSeverity::Error)]
        );
        // Commented application and a bare mention warn only.
        assert_eq!(
            rules(&format!("{base}%patch0\n# %patch1 -p1\n"), &[]),
            vec![("patch-commented-out", RemainderSeverity::Warning)]
        );
        assert_eq!(
            rules(&format!("{base}%patch0\npatch -p1 < %{{PATCH1}}\n"), &[]),
            vec![("patch-mentioned-not-applied", RemainderSeverity::Warning)]
        );
        // A spaced patch number defines the patch it names.
        let spaced = "Name: foo\nVersion: 2.0\nPatch 0: a.patch\n\n%prep\n%patch0 -p1\n";
        assert_eq!(findings(spaced, &[]), vec![]);
        // Malformed -P is an error; a macro number is Unknown.
        assert_eq!(
            rules(&format!("{base}%patch0\n%patch -P x\n"), &[]),
            vec![
                ("patch-apply-malformed", RemainderSeverity::Error),
                ("patch-not-applied", RemainderSeverity::Error),
            ]
        );
        let macro_number = rules(&format!("{base}%patch0\n%patch%{{n}}\n"), &[]);
        assert!(
            macro_number.contains(&("patch-apply-unsettled", RemainderSeverity::Unknown)),
            "{macro_number:?}"
        );
    }

    #[test]
    fn version_shapes() {
        let spec = |version: &str| format!("Name: foo\nVersion:{version}\n");
        assert_eq!(
            rules(&spec(" 2.0-beta"), &[]),
            vec![("spec-version-dash", RemainderSeverity::Error)]
        );
        assert_eq!(
            rules(&spec(""), &[]),
            vec![("spec-version-empty", RemainderSeverity::Error)]
        );
        assert_eq!(
            rules(&spec(" AUTO"), &[]),
            vec![("spec-version-auto-without-script", RemainderSeverity::Error)]
        );
        assert_eq!(findings(&spec(" AUTO"), &["get_version_number.sh"]), vec![]);
        assert_eq!(
            rules(&spec(" %{version}"), &[]),
            vec![("spec-version-macro", RemainderSeverity::Warning)]
        );
        assert_eq!(
            rules("Name: foo\n  Version: 2.0\n", &[]),
            vec![("spec-version-not-at-line-start", RemainderSeverity::Error)]
        );
        // No version at all is the changelog leg's version-tag
        // rule, not duplicated here.
        assert_eq!(findings("Name: foo\n", &[]), vec![]);
    }

    #[test]
    fn filelist_shapes() {
        let spec = |files: &str| {
            format!(
                "Name: foo\nVersion: 2.0\n\n%files\n{files}\n\n%changelog\n* Mon Jan 01 2024 - x\n- /usr/man in a changelog entry applies nothing\n"
            )
        };
        for path in [
            "/usr/man/man1/foo.1.gz",
            "/usr/info/foo.info",
            "/usr/bin/X11/foo",
        ] {
            assert_eq!(
                rules(&spec(path), &[]),
                vec![("spec-filelist-forbidden-path", RemainderSeverity::Error)],
                "{path}"
            );
        }
        assert_eq!(findings(&spec("%{_mandir}/man1/foo.1.gz"), &[]), vec![]);
        assert_eq!(
            rules(&spec("%doc COPYING"), &[]),
            vec![("spec-filelist-doc-license", RemainderSeverity::Warning)]
        );
        assert_eq!(findings(&spec("%license COPYING"), &[]), vec![]);
    }

    #[test]
    fn rust_packaging_shapes() {
        let spec = |name: &str, requires: &str| {
            format!("Name: {name}\nVersion: 2.0\nBuildRequires: {requires}\n")
        };
        assert_eq!(
            rules(&spec("foo", "rust-packaging"), &[]),
            vec![("rust-packaging-deprecated", RemainderSeverity::Error)]
        );
        assert_eq!(
            rules(&spec("foo", "cargo-packaging >= 1, rust-packaging"), &[]),
            vec![("rust-packaging-deprecated", RemainderSeverity::Error)]
        );
        for exempt in RUST_PACKAGING_EXEMPT {
            assert_eq!(
                findings(&spec(exempt, "rust-packaging"), &[]),
                vec![],
                "{exempt}"
            );
        }
        assert_eq!(
            rules(&spec("%{name}", "rust-packaging"), &[]),
            vec![("rust-packaging-unsettled", RemainderSeverity::Unknown)]
        );
        assert_eq!(findings(&spec("foo", "cargo-packaging"), &[]), vec![]);
    }

    #[test]
    fn description_text_judges_nothing() {
        // Tag-shaped and patch-shaped description text is not a
        // tag or an application.
        let spec = "Name: foo\nVersion: 2.0\nPatch0: a.patch\n\n%description\nVersion: 1.0-beta\n%patch0 in prose\n\n%prep\n%patch0 -p1\n";
        assert_eq!(findings(spec, &[]), vec![]);
    }
}
