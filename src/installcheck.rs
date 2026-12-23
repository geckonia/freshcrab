//! The merged-repo installcheck leg: a submission judged
//! against the repository it lands in, not only against its
//! own previous build. The per-submission legs (parity,
//! soname, source-binaries) cannot see a candidate that
//! requires a capability nothing in the target provides, a
//! candidate whose replacement drops a capability the rest
//! of the target still requires, or a candidate file that
//! clashes with a co-installable package already in the
//! target. This leg judges exactly those three, over the
//! merged set: the target binaries with the candidate's
//! replacements applied.
//!
//! Semantics, defined here (the staging installcheck this
//! is modelled on passes on empty or unparsable solver
//! output; this leg never does):
//!
//! - Judged cells only: a cell the caller does not mark
//!   judged (outside the gate scope and not a maintenance
//!   specified repository) is not judged at all, and a
//!   snapshot with no judged cell is Unknown, never Pass.
//! - A judged cell whose snapshot is not marked complete,
//!   whose candidate set is empty, or whose target set is
//!   empty is Unknown: an empty installcheck result proves
//!   nothing, and an empty target is an unread repository,
//!   not a repository with nothing in it.
//! - Replacement: a target binary leaves the merged set
//!   when a candidate binary carries the same name on any
//!   arch (an arch switch replaces), or when a candidate
//!   binary obsoletes it, by name or by a provide it
//!   carries, versioned obsoletes judged against the
//!   target EVR. The obsoletes arm is the singlespec-rename
//!   case: a renamed candidate that obsoletes its old name
//!   is not judged against the binary it replaces, so the
//!   rename alone never false-blocks. Obsoletes do not
//!   satisfy requirements — only Provides (and the implicit
//!   self-provide, and owned file paths) do — so a rename
//!   that drops a required capability still fails.
//! - Unresolved: a candidate requirement nothing
//!   co-installable in the merged set provides fails - a
//!   sole provider that conflicts with the requirer does
//!   not resolve it; so does a requirement of a surviving
//!   target binary on a capability the replacement
//!   removes, satisfied before and unresolved after. A requirement already unresolved in the target
//!   before the candidate is pre-existing breakage, not
//!   this submission's, and does not fail the leg.
//! - File conflicts: a candidate file sharing a path with
//!   a surviving target binary's file fails when the two
//!   packages can co-install — neither conflicts with nor
//!   obsoletes the other — and the files are not provably
//!   identical (same digest, or same symlink target).
//!   Directories shared by both are not a conflict; a
//!   directory against a non-directory is. A ghost file
//!   still owns its path: a ghost symlink against a real
//!   file at the same path is a conflict unless the link
//!   targets match, so the ghost spelling cannot hide a
//!   clash. Explicit Conflicts between packages that stay
//!   in the repository is not itself a failure —
//!   alternatives coexist in a repository; it only means
//!   the pair cannot co-install.
//! - Candidate binaries parse strictly: a rich (boolean)
//!   dependency, a malformed capability or EVR, a relative
//!   or `..` file path, a duplicate candidate name+arch,
//!   or a candidate arch outside the cell, `noarch` and the
//!   cell's compat arches (`i586` in an `x86_64` cell) is
//!   Unknown, never a guessed verdict. A provider or
//!   survivor on a well-formed foreign or source arch is
//!   not installable in the cell: it satisfies no
//!   requirement, its own broken requirement is not this
//!   cell's, and its files clash with nothing here. A
//!   malformed name, arch or EVR is not a foreign spelling:
//!   a malformed provider satisfies nothing, and a
//!   malformed survivor or replaced binary touching the
//!   candidate replacement - by name, by a requirement on
//!   a replaced capability, or by a file path the
//!   candidate owns - reads Unknown, never a dropped
//!   Pass. A malformed target binary touching nothing
//!   stays lenient. Target binaries are the whole
//!   repository - multilib arches and
//!   duplicate versions coexist, parenthesised
//!   capabilities (`pkgconfig(foo)`) are ordinary, and an
//!   unparsable target capability only poisons the cell
//!   when it touches a replaced or candidate-required
//!   name. Satisfaction is name-indexed and only
//!   survivors on replaced capability names are
//!   rechecked, so the leg scales to a full repository. A proven failure in any
//!   judged cell still fails the leg even when another
//!   cell is Unknown: red is proven, the rest is unproven.
//!
//! The judge is pure over a supplied snapshot. Reading the
//! merged repository metadata (candidate build plus target
//! repository, per judged cell) is the caller's evidence;
//! until that read exists the gate leg reads Unknown (see
//! `DaemonGateEvidence::installcheck`), never an attested
//! or defaulted Pass.

use crate::duplicated_binaries::{
    compat_host, malformed_arch, malformed_binary_arch, malformed_binary_name, malformed_name,
    normalized_name,
};
use crate::gates::CheckOutcome;
use crate::version::compare_evr;
use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};

/// One capability as RPM records it: a name, optionally
/// versioned (`libfoo.so.1()(64bit)`, `foo >= 1:2.0-1`,
/// `/usr/bin/foo`). Rich boolean dependencies are not a
/// capability this judge parses; they read Unknown.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Capability {
    pub name: String,
    pub op: Option<CapOp>,
    pub evr: Option<String>,
}

/// The comparison a versioned capability carries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CapOp {
    Less,
    LessEq,
    Equal,
    GreaterEq,
    Greater,
}

impl Capability {
    /// Parse one capability string. `None` is unparsable:
    /// empty, a rich (boolean) dependency, an operator
    /// with no EVR, an EVR with no operator, or a
    /// malformed EVR. Parenthesised names are ordinary
    /// RPM capabilities (`pkgconfig(foo)`, `cmake(Foo)`,
    /// `perl(Module)`, `libfoo.so.1()(64bit)`,
    /// `foo(x86-64)`) and parse; a rich dependency is
    /// recognised by its boolean shape - a leading
    /// parenthesis or a boolean keyword - never by the
    /// mere presence of parentheses.
    pub fn parse(text: &str) -> Option<Self> {
        let text = text.trim();
        if text.is_empty() || text.starts_with('(') {
            return None;
        }
        let mut parts = text.split_whitespace();
        let name = parts.next()?;
        if malformed_name(name)
            || name.contains(['<', '>', '=', '!', '&', '|'])
            || !balanced_parens(name)
            || matches!(
                name,
                "and" | "or" | "with" | "without" | "if" | "else" | "unless" | "not"
            )
        {
            return None;
        }
        let (op, evr) = match (parts.next(), parts.next(), parts.next()) {
            (None, None, None) => (None, None),
            (Some(op), Some(evr), None) => {
                let op = match op {
                    "<" => CapOp::Less,
                    "<=" => CapOp::LessEq,
                    "=" => CapOp::Equal,
                    ">=" => CapOp::GreaterEq,
                    ">" => CapOp::Greater,
                    _ => return None,
                };
                if !valid_evr(evr) {
                    return None;
                }
                (Some(op), Some(evr.to_string()))
            }
            _ => return None,
        };
        Some(Self {
            name: name.to_string(),
            op,
            evr,
        })
    }

    /// Whether a provide satisfies this requirement: same
    /// name, and when the requirement is versioned the
    /// provide must be versioned and compare as required.
    /// An unversioned provide never satisfies a versioned
    /// requirement.
    fn satisfied_by(&self, provide: &Capability) -> bool {
        if self.name != provide.name {
            return false;
        }
        match (self.op, &self.evr, &provide.evr) {
            (None, _, _) => true,
            (Some(op), Some(want), Some(have)) => {
                let ord = compare_evr(have, want);
                match op {
                    CapOp::Less => ord == Ordering::Less,
                    CapOp::LessEq => ord != Ordering::Greater,
                    CapOp::Equal => ord == Ordering::Equal,
                    CapOp::GreaterEq => ord != Ordering::Less,
                    CapOp::Greater => ord == Ordering::Greater,
                }
            }
            _ => false,
        }
    }
}

/// Parentheses in a capability name balance and never
/// close before they open.
fn balanced_parens(name: &str) -> bool {
    let mut depth = 0i32;
    for c in name.chars() {
        match c {
            '(' => depth += 1,
            ')' => {
                depth -= 1;
                if depth < 0 {
                    return false;
                }
            }
            _ => {}
        }
    }
    depth == 0
}

/// An EVR the judge can order: optional numeric epoch,
/// then a version with no whitespace or operator
/// characters, optionally `-release`. Anything else is
/// malformed and reads Unknown, never a guessed ordering.
fn valid_evr(evr: &str) -> bool {
    if evr.is_empty()
        || !evr
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "._+~^-:".contains(c))
    {
        return false;
    }
    let rest = match evr.split_once(':') {
        Some((epoch, rest)) => {
            if epoch.is_empty() || !epoch.chars().all(|c| c.is_ascii_digit()) || rest.contains(':')
            {
                return false;
            }
            rest
        }
        None => evr,
    };
    !rest.is_empty() && !rest.starts_with('-') && !rest.ends_with('-')
}

/// One file a binary package owns.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PackageFile {
    /// Absolute path, as recorded.
    pub path: String,
    /// A directory entry: shared directories are not a
    /// conflict.
    pub is_dir: bool,
    /// A `%ghost` entry: the path is owned even though the
    /// payload may not ship it. Ghost ownership still
    /// clashes.
    pub ghost: bool,
    /// Content digest when the metadata carries one. Two
    /// files are provably identical only on equal digests
    /// or equal symlink targets.
    pub digest: Option<String>,
    /// Symlink target when the file is a symlink.
    pub link_target: Option<String>,
    /// File mode as recorded, when carried. Same digest
    /// with a different mode or owner is an RPM file
    /// conflict, not an identical file.
    pub mode: Option<String>,
    /// Owning user:group as recorded, when carried.
    pub owner: Option<String>,
}

/// One binary package in a repository snapshot, with the
/// metadata the judge reads. Capability lists are the
/// recorded strings; the judge parses them and reads
/// Unknown on anything it cannot parse.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BinaryPackage {
    pub name: String,
    pub arch: String,
    pub evr: String,
    pub provides: Vec<String>,
    pub requires: Vec<String>,
    pub conflicts: Vec<String>,
    pub obsoletes: Vec<String>,
    pub files: Vec<PackageFile>,
}

/// One judged cell's merged-repo snapshot: the candidate
/// binaries the submission builds and the target
/// repository binaries they land among, for one
/// project/repository/arch cell.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RepoCell {
    /// The target project whose repository the candidate
    /// lands in; judged scope keys on it.
    pub project: String,
    pub repository: String,
    pub arch: String,
    /// The snapshot is the whole repository for the cell,
    /// read completely. Anything less is Unknown: a
    /// partial listing cannot prove a requirement
    /// unresolved or a file unclashed.
    pub complete: bool,
    /// This cell is a judged cell: in the gate scope, or
    /// the specified repository of a maintenance filing
    /// (judged 1:1 there even outside the devel scope).
    /// Unjudged cells are not judged at all.
    pub judged: bool,
    pub candidate: Vec<BinaryPackage>,
    pub target: Vec<BinaryPackage>,
}

/// The `installcheck` outcome over every judged cell in
/// the snapshot. No snapshot at all (`None`) is the
/// unread case and reads Unknown, exactly like an empty
/// or unparsable solver result: never Pass.
pub fn installcheck_outcome(cells: Option<&[RepoCell]>) -> CheckOutcome {
    let Some(cells) = cells else {
        return CheckOutcome::Unknown {
            reason: "merged-repo metadata was not read, so the installcheck did not run"
                .to_string(),
        };
    };
    let judged: Vec<&RepoCell> = cells.iter().filter(|cell| cell.judged).collect();
    if judged.is_empty() {
        return CheckOutcome::Unknown {
            reason:
                "no judged cell in the merged-repo snapshot, so the installcheck judged nothing"
                    .to_string(),
        };
    }
    // The caller omits judged cells the candidate does
    // not build; a judged cell supplied with an empty
    // candidate set is the empty-result Unknown in
    // judge_cell, never silently skipped - an omitted
    // arch and a failed arch read must not look alike.
    let mut failures: Vec<String> = Vec::new();
    let mut unknowns: Vec<String> = Vec::new();
    for cell in judged {
        match judge_cell(cell) {
            CellVerdict::Pass => {}
            CellVerdict::Fail(problems) => failures.extend(
                problems
                    .into_iter()
                    .map(|p| format!("{}/{}: {p}", cell.repository, cell.arch)),
            ),
            CellVerdict::Unknown(reason) => {
                unknowns.push(format!("{}/{}: {reason}", cell.repository, cell.arch))
            }
        }
    }
    if !failures.is_empty() {
        failures.sort();
        failures.dedup();
        return CheckOutcome::Fail {
            reason: format!("installcheck: {}", failures.join("; ")),
        };
    }
    if !unknowns.is_empty() {
        unknowns.sort();
        unknowns.dedup();
        return CheckOutcome::Unknown {
            reason: format!("installcheck unproven: {}", unknowns.join("; ")),
        };
    }
    CheckOutcome::Pass
}

enum CellVerdict {
    Pass,
    Fail(Vec<String>),
    Unknown(String),
}

/// A binary with its capabilities parsed.
struct Parsed<'a> {
    pkg: &'a BinaryPackage,
    provides: Vec<Capability>,
    requires: Vec<Capability>,
    conflicts: Vec<Capability>,
    obsoletes: Vec<Capability>,
    /// Capability strings that did not parse. Empty for
    /// candidate binaries (strict); a target binary may
    /// carry rich dependencies the judge does not solve,
    /// and they only poison the cell when they touch a
    /// capability the candidate replaces or requires.
    unparsable: Vec<String>,
}

fn parse_one_cap(text: &str, kind: &str) -> Option<Capability> {
    let cap = Capability::parse(text)?;
    // A provide is unversioned or an equality; any other
    // operator on a provide is malformed, never a
    // guessed satisfaction.
    if kind == "provides" && !matches!(cap.op, None | Some(CapOp::Equal)) {
        return None;
    }
    Some(cap)
}

fn parse_caps(pkg: &BinaryPackage, list: &[String], kind: &str) -> Result<Vec<Capability>, String> {
    list.iter()
        .map(|text| {
            parse_one_cap(text, kind)
                .ok_or_else(|| format!("{}: unparsable {kind} capability {text:?}", pkg.name))
        })
        .collect()
}

fn parse_caps_lenient(
    list: &[String],
    kind: &str,
    unparsable: &mut Vec<String>,
) -> Vec<Capability> {
    let mut caps = Vec::new();
    for text in list {
        match parse_one_cap(text, kind) {
            Some(cap) => caps.push(cap),
            None => unparsable.push(text.clone()),
        }
    }
    caps
}

/// Whether a binary carries a malformed identity: a
/// malformed name or arch under the shared validation, or
/// an EVR the judge cannot order. A candidate binary with
/// a malformed identity is Unknown; a target binary with
/// one satisfies nothing, and reads Unknown where it
/// touches the candidate replacement.
fn malformed_identity(pkg: &BinaryPackage) -> bool {
    malformed_binary_name(&pkg.name) || malformed_arch(&pkg.arch) || !valid_evr(&pkg.evr)
}

fn parse_pkg(pkg: &BinaryPackage) -> Result<Parsed<'_>, String> {
    parse_pkg_inner(pkg, true)
}

/// Target binaries parse leniently: a rich dependency or
/// other unparsable capability on an unrelated target
/// package does not poison the cell. It is recorded and
/// only matters when it touches a replaced or required
/// capability (see judge_cell).
fn parse_pkg_lenient(pkg: &BinaryPackage) -> Result<Parsed<'_>, String> {
    parse_pkg_inner(pkg, false)
}

fn parse_pkg_inner(pkg: &BinaryPackage, strict: bool) -> Result<Parsed<'_>, String> {
    if malformed_identity(pkg) {
        if strict {
            return Err(format!(
                "binary {:?} carries a malformed name, arch or EVR",
                pkg.name
            ));
        }
        // A malformed target binary anywhere in the whole
        // repository does not poison the cell; it is
        // recorded unparsable under its name and only
        // matters if that name touches the replacement.
        return Ok(Parsed {
            pkg,
            provides: Vec::new(),
            requires: Vec::new(),
            conflicts: Vec::new(),
            obsoletes: Vec::new(),
            unparsable: vec![pkg.name.clone()],
        });
    }
    let mut seen_files: BTreeMap<&str, &PackageFile> = BTreeMap::new();
    for file in &pkg.files {
        if strict && !valid_path(&file.path) {
            return Err(format!(
                "{}: unparsable file path {:?}",
                pkg.name, file.path
            ));
        }
        if strict
            && let Some(previous) = seen_files.insert(file.path.as_str(), file)
            && previous != file
        {
            return Err(format!(
                "{}: duplicate file {} with differing metadata",
                pkg.name, file.path
            ));
        }
    }
    if strict {
        Ok(Parsed {
            pkg,
            provides: parse_caps(pkg, &pkg.provides, "provides")?,
            requires: parse_caps(pkg, &pkg.requires, "requires")?,
            conflicts: parse_caps(pkg, &pkg.conflicts, "conflicts")?,
            obsoletes: parse_caps(pkg, &pkg.obsoletes, "obsoletes")?,
            unparsable: Vec::new(),
        })
    } else {
        let mut unparsable = Vec::new();
        let provides = parse_caps_lenient(&pkg.provides, "provides", &mut unparsable);
        let requires = parse_caps_lenient(&pkg.requires, "requires", &mut unparsable);
        let conflicts = parse_caps_lenient(&pkg.conflicts, "conflicts", &mut unparsable);
        let obsoletes = parse_caps_lenient(&pkg.obsoletes, "obsoletes", &mut unparsable);
        Ok(Parsed {
            pkg,
            provides,
            requires,
            conflicts,
            obsoletes,
            unparsable,
        })
    }
}

fn valid_path(path: &str) -> bool {
    path.starts_with('/')
        && path.len() > 1
        && !path.ends_with('/')
        && !path.split('/').any(|part| part == ".." || part == ".")
        && !path.contains("//")
        && !path.chars().any(|c| c.is_control())
}

/// The path a file spelling lexically names: empty, `.`
/// and control-bearing segments collapse, `..` pops one
/// segment, and a relative spelling names the same path
/// from the root. A survivor path whose spelling differs
/// from the candidate path it lexically names is
/// malformed evidence touching the candidate, never a
/// non-matching path that proves no clash.
fn normalized_path(path: &str) -> String {
    let mut parts: Vec<String> = Vec::new();
    for part in path.split('/') {
        let part: String = part.chars().filter(|c| !c.is_control()).collect();
        match part.as_str() {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            _ => parts.push(part),
        }
    }
    format!("/{}", parts.join("/"))
}

/// Name-indexed provides over a package set: capability
/// name to (provider, capability) pairs. Every provide a
/// binary contributes is indexed - recorded provides, the
/// implicit self-provide at its EVR, and owned file paths
/// (a file requirement is satisfied by the package that
/// owns the path) - so satisfaction is a map lookup, not
/// a whole-repository scan per requirement.
type ProvideIndex<'a> = BTreeMap<String, Vec<(&'a Parsed<'a>, Capability)>>;

fn provide_index<'a>(pkgs: &[&'a Parsed<'a>]) -> ProvideIndex<'a> {
    let mut index: ProvideIndex<'a> = BTreeMap::new();
    for parsed in pkgs {
        // Malformed identity evidence satisfies nothing:
        // no recorded provide, self-provide or owned file
        // path of a malformed binary resolves a
        // requirement.
        if malformed_identity(parsed.pkg) {
            continue;
        }
        for cap in &parsed.provides {
            index
                .entry(cap.name.clone())
                .or_default()
                .push((parsed, cap.clone()));
        }
        index.entry(parsed.pkg.name.clone()).or_default().push((
            parsed,
            Capability {
                name: parsed.pkg.name.clone(),
                op: Some(CapOp::Equal),
                evr: Some(parsed.pkg.evr.clone()),
            },
        ));
        for file in &parsed.pkg.files {
            index.entry(file.path.clone()).or_default().push((
                parsed,
                Capability {
                    name: file.path.clone(),
                    op: None,
                    evr: None,
                },
            ));
        }
    }
    index
}

/// Whether `requirer`'s requirement resolves in the
/// index through a provider it can co-install with (or
/// itself). A sole provider that conflicts with or
/// obsoletes the requirer does not make the requirement
/// installable.
/// Whether `arch` is installable in a cell of
/// `cell_arch`: the cell arch itself, `noarch`, or a
/// compat arch of the cell (the shared compat table).
fn arch_in_cell(cell_arch: &str, arch: &str) -> bool {
    arch == cell_arch || arch == "noarch" || compat_host(arch) == Some(cell_arch)
}

fn requirement_satisfied(
    cell_arch: &str,
    requirer: &Parsed<'_>,
    req: &Capability,
    index: &ProvideIndex<'_>,
) -> bool {
    index.get(&req.name).is_some_and(|providers| {
        providers.iter().any(|(provider, cap)| {
            req.satisfied_by(cap)
                && (std::ptr::eq(*provider, requirer)
                    || (arch_in_cell(cell_arch, &provider.pkg.arch)
                        && co_installable(requirer, provider)))
        })
    })
}

/// Whether `cap` (a conflicts/obsoletes entry of one
/// package) names `other`: by package name with the
/// version test against the other's EVR, or by a provide
/// the other carries.
fn cap_names(cap: &Capability, other: &Parsed<'_>) -> bool {
    let self_cap = Capability {
        name: other.pkg.name.clone(),
        op: Some(CapOp::Equal),
        evr: Some(other.pkg.evr.clone()),
    };
    (cap.name == other.pkg.name && cap.satisfied_by(&self_cap))
        || other.provides.iter().any(|p| cap.satisfied_by(p))
}

/// Whether two packages can co-install: neither conflicts
/// with nor obsoletes the other.
fn co_installable(a: &Parsed<'_>, b: &Parsed<'_>) -> bool {
    !a.conflicts.iter().any(|c| cap_names(c, b))
        && !b.conflicts.iter().any(|c| cap_names(c, a))
        && !a.obsoletes.iter().any(|c| cap_names(c, b))
        && !b.obsoletes.iter().any(|c| cap_names(c, a))
}

fn judge_cell(cell: &RepoCell) -> CellVerdict {
    if !cell.complete {
        return CellVerdict::Unknown(
            "merged-repo snapshot is not a complete repository read".to_string(),
        );
    }
    if cell.candidate.is_empty() {
        return CellVerdict::Unknown(
            "candidate set is empty, so the installcheck judged no submission".to_string(),
        );
    }
    if cell.target.is_empty() {
        return CellVerdict::Unknown(
            "target repository set is empty, so the merged repo was not read".to_string(),
        );
    }
    if malformed_binary_arch(&cell.arch) {
        return CellVerdict::Unknown(format!(
            "cell arch {:?} is not a binary architecture",
            cell.arch
        ));
    }
    // Candidate binaries are strict, once each; a
    // multilib candidate arch (i586 in an x86_64 cell) is
    // ordinary, a foreign arch (aarch64, src) means the
    // snapshot does not describe this cell's build and
    // reads Unknown. Target binaries are
    // the whole repository: multilib arches and duplicate
    // name+arch versions coexist there, and unparsable
    // capabilities parse leniently (recorded, not fatal).
    let mut seen: BTreeSet<(&str, &str)> = BTreeSet::new();
    let mut candidate: Vec<Parsed<'_>> = Vec::new();
    for pkg in &cell.candidate {
        if !arch_in_cell(&cell.arch, &pkg.arch) {
            return CellVerdict::Unknown(format!(
                "candidate binary {} ({}) is outside the {} cell",
                pkg.name, pkg.arch, cell.arch
            ));
        }
        if !seen.insert((pkg.name.as_str(), pkg.arch.as_str())) {
            return CellVerdict::Unknown(format!(
                "duplicate candidate binary {} ({}) in the snapshot",
                pkg.name, pkg.arch
            ));
        }
        match parse_pkg(pkg) {
            Ok(parsed) => candidate.push(parsed),
            Err(reason) => return CellVerdict::Unknown(reason),
        }
    }
    let mut target: Vec<Parsed<'_>> = Vec::new();
    for pkg in &cell.target {
        match parse_pkg_lenient(pkg) {
            Ok(parsed) => target.push(parsed),
            Err(reason) => return CellVerdict::Unknown(reason),
        }
    }

    // Replacement: same name on any arch (an arch switch
    // replaces, it does not co-install with itself), or
    // obsoleted by a candidate binary - by name or by a
    // provide it carries, the same naming co_installable
    // uses. Replaced target binaries leave the merged set.
    let replaced = |t: &Parsed<'_>| {
        candidate
            .iter()
            .any(|c| c.pkg.name == t.pkg.name || c.obsoletes.iter().any(|o| cap_names(o, t)))
    };
    let survivors: Vec<&Parsed<'_>> = target.iter().filter(|t| !replaced(t)).collect();
    let replaced_pkgs: Vec<&Parsed<'_>> = target.iter().filter(|t| replaced(t)).collect();
    let merged: Vec<&Parsed<'_>> = candidate.iter().chain(survivors.iter().copied()).collect();
    let merged_index = provide_index(&merged);
    let target_index = provide_index(&target.iter().collect::<Vec<_>>());
    // Capability names the replacement removes: only
    // survivor requirements on these can have been broken
    // by the candidate, so only those are rechecked.
    let replaced_names: BTreeSet<String> = replaced_pkgs
        .iter()
        .flat_map(|pkg| {
            pkg.provides
                .iter()
                .map(|cap| cap.name.clone())
                .chain(std::iter::once(pkg.pkg.name.clone()))
                .chain(pkg.pkg.files.iter().map(|file| file.path.clone()))
                .chain(
                    pkg.unparsable
                        .iter()
                        .filter_map(|text| text.split_whitespace().next())
                        .map(|tok| tok.trim_start_matches('(').to_string()),
                )
        })
        .collect();

    // An unparsable target capability that touches a
    // replaced name, or a candidate requirement name,
    // cannot be judged leniently: Unknown.
    let candidate_req_names: BTreeSet<&str> = candidate
        .iter()
        .flat_map(|cand| cand.requires.iter().map(|req| req.name.as_str()))
        .collect();
    for surv in &survivors {
        for text in &surv.unparsable {
            // Substring, fail-closed: a rich dependency
            // naming the dropped soname anywhere in its
            // boolean shape touches the replacement, and
            // so does a whitespace/control spelling of the
            // name.
            let normalized_text = normalized_name(text);
            let normalized_touch = |name: &str| {
                let normalized = normalized_name(name);
                !normalized.is_empty() && normalized_text.contains(&normalized)
            };
            let touched = replaced_names.iter().any(|name| {
                (!name.is_empty() && text.contains(name.as_str())) || normalized_touch(name)
            }) || candidate_req_names
                .iter()
                .any(|name| text.contains(name) || normalized_touch(name));
            if touched {
                return CellVerdict::Unknown(format!(
                    "{}: unparsable capability {text:?} touches the candidate replacement",
                    surv.pkg.name
                ));
            }
        }
    }

    let mut problems: Vec<String> = Vec::new();
    // Candidate requirements must resolve in the merged
    // set through a co-installable provider.
    for cand in &candidate {
        for req in &cand.requires {
            if !requirement_satisfied(&cell.arch, cand, req, &merged_index) {
                problems.push(format!(
                    "{} requires {}, which nothing co-installable in the merged repo provides",
                    cand.pkg.name,
                    cap_text(req)
                ));
            }
        }
    }
    // Surviving target requirements the candidate broke:
    // on a replaced capability name, satisfied before,
    // unresolved after.
    for surv in &survivors {
        for req in &surv.requires {
            if arch_in_cell(&cell.arch, &surv.pkg.arch)
                && replaced_names.contains(&req.name)
                && requirement_satisfied(&cell.arch, surv, req, &target_index)
                && !requirement_satisfied(&cell.arch, surv, req, &merged_index)
            {
                problems.push(format!(
                    "{} requires {}, which the candidate replacement drops from the merged repo",
                    surv.pkg.name,
                    cap_text(req)
                ));
            }
        }
    }
    // File conflicts: candidate files against co-installable
    // survivors and against each other. Only paths the
    // candidate owns are indexed on the survivor side, and
    // only candidate entries are paired - survivor-survivor
    // pairs (shared directories with tens of thousands of
    // owners) are never enumerated.
    let candidate_paths: BTreeSet<&str> = candidate
        .iter()
        .flat_map(|cand| cand.pkg.files.iter().map(|file| file.path.as_str()))
        .collect();
    let mut survivor_owners: BTreeMap<&str, Vec<(&Parsed<'_>, &PackageFile)>> = BTreeMap::new();
    for surv in &survivors {
        // A foreign-arch survivor cannot co-install in
        // this cell, so its files clash with nothing here.
        if !arch_in_cell(&cell.arch, &surv.pkg.arch) {
            continue;
        }
        for file in &surv.pkg.files {
            if candidate_paths.contains(file.path.as_str()) {
                survivor_owners
                    .entry(file.path.as_str())
                    .or_default()
                    .push((surv, file));
            }
        }
    }
    let mut candidate_owners: BTreeMap<&str, Vec<(&Parsed<'_>, &PackageFile)>> = BTreeMap::new();
    for cand in &candidate {
        for file in &cand.pkg.files {
            candidate_owners
                .entry(file.path.as_str())
                .or_default()
                .push((cand, file));
        }
    }
    let check_pair = |a_pkg: &Parsed<'_>,
                      a_file: &PackageFile,
                      b_pkg: &Parsed<'_>,
                      b_file: &PackageFile,
                      problems: &mut Vec<String>| {
        if a_pkg.pkg.name == b_pkg.pkg.name && a_pkg.pkg.arch == b_pkg.pkg.arch {
            return;
        }
        if !co_installable(a_pkg, b_pkg) {
            return;
        }
        if a_file.is_dir && b_file.is_dir {
            // Shared directories are not a conflict unless
            // both sides record a mode/owner and they differ.
            let mode_clash = matches!((&a_file.mode, &b_file.mode), (Some(x), Some(y)) if x != y);
            let owner_clash =
                matches!((&a_file.owner, &b_file.owner), (Some(x), Some(y)) if x != y);
            if !mode_clash && !owner_clash {
                return;
            }
        } else if provably_identical(a_file, b_file) {
            return;
        }
        problems.push(format!(
            "file {} is owned by both {} and {}, which can co-install",
            a_file.path, a_pkg.pkg.name, b_pkg.pkg.name
        ));
    };
    for (path, entries) in &candidate_owners {
        for (i, (a_pkg, a_file)) in entries.iter().enumerate() {
            for (b_pkg, b_file) in &entries[i + 1..] {
                check_pair(a_pkg, a_file, b_pkg, b_file, &mut problems);
            }
            if let Some(survivors_at_path) = survivor_owners.get(path) {
                for (b_pkg, b_file) in survivors_at_path {
                    check_pair(a_pkg, a_file, b_pkg, b_file, &mut problems);
                }
            }
        }
    }
    if !problems.is_empty() {
        problems.sort();
        problems.dedup();
        return CellVerdict::Fail(problems);
    }
    // Malformed identity evidence touching the candidate
    // replacement cannot be judged, and a proven failure
    // above already dominates it: a replaced binary whose
    // name, arch or EVR is malformed (what the replacement
    // removes cannot be read whole), a malformed survivor
    // whose name collapses to a candidate, replaced or
    // obsoleted name, whose recorded requirements name a
    // replaced capability, or whose files own a candidate
    // path, and any survivor file path spelled so it only
    // lexically names a candidate path. A malformed
    // survivor touching none of these stays lenient.
    if replaced_pkgs.iter().any(|pkg| malformed_identity(pkg.pkg)) {
        return CellVerdict::Unknown(
            "a replaced target binary carries a malformed name, arch or EVR, so what the replacement removes cannot be read whole"
                .to_string(),
        );
    }
    let touch_names: BTreeSet<&str> = candidate
        .iter()
        .map(|cand| cand.pkg.name.as_str())
        .chain(replaced_pkgs.iter().map(|pkg| pkg.pkg.name.as_str()))
        .chain(
            candidate
                .iter()
                .flat_map(|cand| cand.obsoletes.iter().map(|cap| cap.name.as_str())),
        )
        .collect();
    let replaced_normalized: BTreeSet<String> = replaced_names
        .iter()
        .map(|name| normalized_name(name))
        .filter(|name| !name.is_empty())
        .collect();
    for surv in &survivors {
        let malformed_path_touch = surv.pkg.files.iter().any(|file| {
            let normalized = normalized_path(&file.path);
            normalized != file.path && candidate_paths.contains(normalized.as_str())
        });
        if malformed_path_touch {
            return CellVerdict::Unknown(format!(
                "{:?}: a survivor file path is spelled so it only lexically names a candidate path",
                surv.pkg.name
            ));
        }
        if !malformed_identity(surv.pkg) {
            continue;
        }
        let name_touch = touch_names.contains(normalized_name(&surv.pkg.name).as_str());
        let requirement_touch = surv.pkg.requires.iter().any(|text| {
            text.split_whitespace().next().is_some_and(|token| {
                replaced_normalized.contains(&normalized_name(token.trim_start_matches('(')))
            })
        });
        let file_touch = surv
            .pkg
            .files
            .iter()
            .any(|file| candidate_paths.contains(file.path.as_str()));
        if name_touch || requirement_touch || file_touch {
            return CellVerdict::Unknown(format!(
                "{:?}: malformed name, arch or EVR on a survivor touching the candidate replacement",
                surv.pkg.name
            ));
        }
    }
    CellVerdict::Pass
}

fn provably_identical(a: &PackageFile, b: &PackageFile) -> bool {
    if a.is_dir || b.is_dir {
        return false;
    }
    // Mode and owner are part of identity: same digest
    // with a different mode or owner is a file conflict,
    // and a one-sided missing mode/owner proves nothing.
    if a.mode != b.mode || a.owner != b.owner {
        return false;
    }
    match (&a.digest, &b.digest) {
        (Some(x), Some(y)) if x == y && a.link_target == b.link_target => return true,
        _ => {}
    }
    match (&a.link_target, &b.link_target) {
        (Some(x), Some(y)) => x == y,
        _ => false,
    }
}

fn cap_text(cap: &Capability) -> String {
    match (cap.op, &cap.evr) {
        (Some(op), Some(evr)) => {
            let op = match op {
                CapOp::Less => "<",
                CapOp::LessEq => "<=",
                CapOp::Equal => "=",
                CapOp::GreaterEq => ">=",
                CapOp::Greater => ">",
            };
            format!("{} {op} {evr}", cap.name)
        }
        _ => cap.name.clone(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn file(path: &str) -> PackageFile {
        PackageFile {
            path: path.to_string(),
            is_dir: false,
            ghost: false,
            digest: Some(format!("digest-{path}")),
            link_target: None,
            mode: Some("0100644".to_string()),
            owner: Some("root:root".to_string()),
        }
    }

    fn pkg(name: &str, evr: &str) -> BinaryPackage {
        BinaryPackage {
            name: name.to_string(),
            arch: "x86_64".to_string(),
            evr: evr.to_string(),
            provides: vec![],
            requires: vec![],
            conflicts: vec![],
            obsoletes: vec![],
            files: vec![file(&format!("/usr/bin/{name}"))],
        }
    }

    fn cell(candidate: Vec<BinaryPackage>, target: Vec<BinaryPackage>) -> RepoCell {
        RepoCell {
            project: "openSUSE:Factory".to_string(),
            repository: "standard".to_string(),
            arch: "x86_64".to_string(),
            complete: true,
            judged: true,
            candidate,
            target,
        }
    }

    fn outcome(candidate: Vec<BinaryPackage>, target: Vec<BinaryPackage>) -> CheckOutcome {
        installcheck_outcome(Some(&[cell(candidate, target)]))
    }

    #[test]
    fn clean_replacement_passes() {
        let mut cand = pkg("foo", "2.0-1");
        cand.requires = vec!["libbar.so.1()(64bit)".to_string()];
        let mut lib = pkg("libbar1", "1.0-1");
        lib.provides = vec!["libbar.so.1()(64bit)".to_string()];
        assert_eq!(
            outcome(vec![cand], vec![pkg("foo", "1.0-1"), lib]),
            CheckOutcome::Pass
        );
    }

    #[test]
    fn foreign_arch_candidate_or_provider_is_unknown() {
        // A candidate arch outside the cell, noarch and the
        // cell's compat arches is Unknown, never Pass: the
        // snapshot does not describe this cell's build.
        for arch in ["aarch64", "armv7l", "src", "nosrc"] {
            let mut cand = pkg("foo", "2.0-1");
            cand.arch = arch.to_string();
            let outcome = outcome(vec![cand], vec![pkg("foo", "1.0-1")]);
            assert!(
                matches!(outcome, CheckOutcome::Unknown { .. }),
                "{arch}: {outcome:?}"
            );
        }
        // Compat and noarch candidates judge normally.
        for arch in ["i586", "noarch"] {
            let mut cand = pkg("foo", "2.0-1");
            cand.arch = arch.to_string();
            assert_eq!(
                outcome(vec![cand], vec![pkg("foo", "1.0-1")]),
                CheckOutcome::Pass,
                "{arch}"
            );
        }
        // A sole provider on a foreign arch does not satisfy
        // the candidate requirement: it is not installable
        // in this cell.
        let mut cand = pkg("foo", "2.0-1");
        cand.requires = vec!["libbar.so.1()(64bit)".to_string()];
        let mut lib = pkg("libbar1", "1.0-1");
        lib.arch = "aarch64".to_string();
        lib.provides = vec!["libbar.so.1()(64bit)".to_string()];
        let outcome = outcome(vec![cand], vec![pkg("foo", "1.0-1"), lib]);
        assert!(matches!(outcome, CheckOutcome::Fail { .. }), "{outcome:?}");
    }

    #[test]
    fn unresolved_candidate_requirement_fails() {
        let mut cand = pkg("foo", "2.0-1");
        cand.requires = vec!["libgone.so.2()(64bit)".to_string()];
        assert!(matches!(
            outcome(vec![cand], vec![pkg("foo", "1.0-1")]),
            CheckOutcome::Fail { .. }
        ));
    }

    #[test]
    fn versioned_requirement_needs_versioned_provide() {
        let mut cand = pkg("foo", "2.0-1");
        cand.requires = vec!["bar >= 2.0".to_string()];
        // Unversioned provide does not satisfy.
        let mut bar = pkg("bar", "3.0-1");
        bar.provides = vec!["bar".to_string()];
        // Self-provide at 3.0-1 does satisfy >= 2.0.
        assert_eq!(
            outcome(vec![cand.clone()], vec![pkg("foo", "1.0-1"), bar]),
            CheckOutcome::Pass
        );
        let old_bar = pkg("bar", "1.0-1");
        assert!(matches!(
            outcome(vec![cand], vec![pkg("foo", "1.0-1"), old_bar]),
            CheckOutcome::Fail { .. }
        ));
    }

    #[test]
    fn dropped_capability_breaking_survivor_fails() {
        let mut user = pkg("user", "1.0-1");
        user.requires = vec!["libfoo.so.1()(64bit)".to_string()];
        let mut old_lib = pkg("libfoo1", "1.0-1");
        old_lib.provides = vec!["libfoo.so.1()(64bit)".to_string()];
        let mut new_lib = pkg("libfoo2", "2.0-1");
        new_lib.provides = vec!["libfoo.so.2()(64bit)".to_string()];
        new_lib.obsoletes = vec!["libfoo1".to_string()];
        assert!(matches!(
            outcome(vec![new_lib], vec![old_lib, user]),
            CheckOutcome::Fail { .. }
        ));
    }

    #[test]
    fn preexisting_unresolved_does_not_fail() {
        let mut broken = pkg("broken", "1.0-1");
        broken.requires = vec!["libgone.so.9()(64bit)".to_string()];
        assert_eq!(
            outcome(vec![pkg("foo", "2.0-1")], vec![pkg("foo", "1.0-1"), broken]),
            CheckOutcome::Pass
        );
    }

    #[test]
    fn singlespec_rename_with_obsoletes_and_provides_passes() {
        // Renamed candidate obsoletes and provides the old
        // name: the old binary leaves the merged set, its
        // files do not clash, and dependents still resolve.
        let mut user = pkg("user", "1.0-1");
        user.requires = vec!["oldfoo".to_string()];
        let mut cand = pkg("newfoo", "2.0-1");
        cand.obsoletes = vec!["oldfoo < 2.0".to_string()];
        cand.provides = vec!["oldfoo = 2.0-1".to_string()];
        cand.files = vec![file("/usr/bin/oldfoo")];
        assert_eq!(
            outcome(vec![cand], vec![pkg("oldfoo", "1.0-1"), user]),
            CheckOutcome::Pass
        );
    }

    #[test]
    fn rename_without_provides_breaks_dependent() {
        let mut user = pkg("user", "1.0-1");
        user.requires = vec!["oldfoo".to_string()];
        let mut cand = pkg("newfoo", "2.0-1");
        cand.obsoletes = vec!["oldfoo".to_string()];
        assert!(matches!(
            outcome(vec![cand], vec![pkg("oldfoo", "1.0-1"), user]),
            CheckOutcome::Fail { .. }
        ));
    }

    #[test]
    fn co_installable_file_conflict_fails() {
        let mut cand = pkg("foo", "2.0-1");
        cand.files.push(PackageFile {
            digest: Some("candidate-bytes".to_string()),
            ..file("/usr/share/shared")
        });
        let mut other = pkg("other", "1.0-1");
        other.files.push(PackageFile {
            digest: Some("other-bytes".to_string()),
            ..file("/usr/share/shared")
        });
        assert!(matches!(
            outcome(vec![cand], vec![pkg("foo", "1.0-1"), other]),
            CheckOutcome::Fail { .. }
        ));
    }

    #[test]
    fn identical_file_and_shared_dir_pass() {
        let mut cand = pkg("foo", "2.0-1");
        cand.files = vec![
            PackageFile {
                is_dir: true,
                digest: None,
                ..file("/usr/share/foo")
            },
            file("/usr/share/foo/data"),
        ];
        let mut other = pkg("other", "1.0-1");
        other.files = vec![
            PackageFile {
                is_dir: true,
                digest: None,
                ..file("/usr/share/foo")
            },
            file("/usr/share/foo/data"),
        ];
        assert_eq!(
            outcome(vec![cand], vec![pkg("foo", "1.0-1"), other]),
            CheckOutcome::Pass
        );
    }

    #[test]
    fn conflicting_packages_may_share_files() {
        let mut cand = pkg("foo", "2.0-1");
        cand.conflicts = vec!["other".to_string()];
        cand.files = vec![PackageFile {
            digest: Some("a".to_string()),
            ..file("/usr/bin/shared")
        }];
        let mut other = pkg("other", "1.0-1");
        other.files = vec![PackageFile {
            digest: Some("b".to_string()),
            ..file("/usr/bin/shared")
        }];
        assert_eq!(
            outcome(vec![cand], vec![pkg("foo", "1.0-1"), other]),
            CheckOutcome::Pass
        );
    }

    #[test]
    fn ghost_symlink_clash_is_not_hidden() {
        let mut cand = pkg("foo", "2.0-1");
        cand.files = vec![PackageFile {
            ghost: true,
            digest: None,
            link_target: Some("/etc/foo.conf".to_string()),
            ..file("/etc/alternatives/foo")
        }];
        let mut other = pkg("other", "1.0-1");
        other.files = vec![PackageFile {
            digest: Some("real".to_string()),
            ..file("/etc/alternatives/foo")
        }];
        assert!(matches!(
            outcome(vec![cand], vec![pkg("foo", "1.0-1"), other]),
            CheckOutcome::Fail { .. }
        ));
    }

    #[test]
    fn empty_unread_and_partial_are_unknown_never_pass() {
        assert!(matches!(
            installcheck_outcome(None),
            CheckOutcome::Unknown { .. }
        ));
        assert!(matches!(
            installcheck_outcome(Some(&[])),
            CheckOutcome::Unknown { .. }
        ));
        assert!(matches!(
            outcome(vec![], vec![pkg("foo", "1.0-1")]),
            CheckOutcome::Unknown { .. }
        ));
        assert!(matches!(
            outcome(vec![pkg("foo", "2.0-1")], vec![]),
            CheckOutcome::Unknown { .. }
        ));
        let mut partial = cell(vec![pkg("foo", "2.0-1")], vec![pkg("foo", "1.0-1")]);
        partial.complete = false;
        assert!(matches!(
            installcheck_outcome(Some(&[partial])),
            CheckOutcome::Unknown { .. }
        ));
    }

    #[test]
    fn unjudged_cell_is_ignored_and_no_judged_cell_is_unknown() {
        let mut unjudged = cell(vec![], vec![]);
        unjudged.judged = false;
        unjudged.arch = "ppc64le".to_string();
        assert!(matches!(
            installcheck_outcome(Some(&[unjudged.clone()])),
            CheckOutcome::Unknown { .. }
        ));
        let judged = cell(vec![pkg("foo", "2.0-1")], vec![pkg("foo", "1.0-1")]);
        assert_eq!(
            installcheck_outcome(Some(&[unjudged, judged])),
            CheckOutcome::Pass
        );
    }

    #[test]
    fn unparsable_inputs_are_unknown() {
        for bad in [
            "(foo or bar)",
            "foo >=",
            "foo >= ",
            "foo => 1.0",
            "foo >= x:y",
            "",
        ] {
            let mut cand = pkg("foo", "2.0-1");
            cand.requires = vec![bad.to_string()];
            assert!(
                matches!(
                    outcome(vec![cand], vec![pkg("foo", "1.0-1")]),
                    CheckOutcome::Unknown { .. }
                ),
                "{bad:?}"
            );
        }
        // Duplicate candidate binary.
        assert!(matches!(
            outcome(
                vec![pkg("foo", "2.0-1"), pkg("foo", "2.0-2")],
                vec![pkg("foo", "1.0-1")]
            ),
            CheckOutcome::Unknown { .. }
        ));
        // Relative file path.
        let mut cand = pkg("foo", "2.0-1");
        cand.files = vec![file("usr/bin/foo")];
        assert!(matches!(
            outcome(vec![cand], vec![pkg("foo", "1.0-1")]),
            CheckOutcome::Unknown { .. }
        ));
    }

    #[test]
    fn proven_failure_beats_unknown_cell() {
        let mut cand = pkg("foo", "2.0-1");
        cand.requires = vec!["libgone.so.2()(64bit)".to_string()];
        let failing = cell(vec![cand], vec![pkg("foo", "1.0-1")]);
        let mut unknown = cell(vec![pkg("bar", "2.0-1")], vec![pkg("bar", "1.0-1")]);
        unknown.repository = "standard".to_string();
        unknown.arch = "aarch64".to_string();
        unknown.complete = false;
        assert!(matches!(
            installcheck_outcome(Some(&[failing, unknown])),
            CheckOutcome::Fail { .. }
        ));
    }
    #[test]
    fn parenthesised_capabilities_parse_and_resolve() {
        let mut cand = pkg("foo", "2.0-1");
        cand.requires = vec![
            "pkgconfig(bar)".to_string(),
            "cmake(Baz)".to_string(),
            "perl(Module::Name)".to_string(),
            "python3dist(qux)".to_string(),
            "foo(x86-64) = 2.0-1".to_string(),
        ];
        cand.provides = vec!["foo(x86-64) = 2.0-1".to_string()];
        let mut lib = pkg("libbar", "1.0-1");
        lib.provides = vec![
            "pkgconfig(bar)".to_string(),
            "cmake(Baz)".to_string(),
            "perl(Module::Name)".to_string(),
            "python3dist(qux)".to_string(),
        ];
        assert_eq!(
            outcome(vec![cand], vec![pkg("foo", "1.0-1"), lib]),
            CheckOutcome::Pass
        );
    }

    #[test]
    fn unrelated_rich_dep_and_multilib_target_do_not_poison() {
        let mut other = pkg("other", "1.0-1");
        other.arch = "i586".to_string();
        other.requires = vec!["(liba or libb)".to_string()];
        other.provides = vec!["pkgconfig(other)".to_string()];
        assert_eq!(
            outcome(
                vec![pkg("foo", "2.0-1")],
                vec![pkg("foo", "1.0-1"), pkg("foo", "0.9-1"), other]
            ),
            CheckOutcome::Pass
        );
    }

    #[test]
    fn conflicting_sole_provider_does_not_resolve() {
        let mut cand = pkg("foo", "2.0-1");
        cand.requires = vec!["virt".to_string()];
        let mut provider = pkg("provider", "1.0-1");
        provider.provides = vec!["virt".to_string()];
        provider.conflicts = vec!["foo".to_string()];
        assert!(matches!(
            outcome(vec![cand], vec![pkg("foo", "1.0-1"), provider]),
            CheckOutcome::Fail { .. }
        ));
    }

    #[test]
    fn arch_switch_replaces_and_obsoletes_by_provide_replaces() {
        let mut cand = pkg("foo", "2.0-1");
        cand.arch = "noarch".to_string();
        assert_eq!(
            outcome(vec![cand], vec![pkg("foo", "1.0-1")]),
            CheckOutcome::Pass
        );
        let mut old = pkg("oldfoo", "1.0-1");
        old.provides = vec!["virtfoo".to_string()];
        let mut cand = pkg("newfoo", "2.0-1");
        cand.obsoletes = vec!["virtfoo".to_string()];
        cand.files = vec![file("/usr/bin/oldfoo")];
        assert_eq!(outcome(vec![cand], vec![old]), CheckOutcome::Pass);
    }

    #[test]
    fn malformed_provide_operator_and_evr_are_unknown() {
        let mut cand = pkg("foo", "2.0-1");
        cand.provides = vec!["bar < 3.0".to_string()];
        assert!(matches!(
            outcome(vec![cand], vec![pkg("foo", "1.0-1")]),
            CheckOutcome::Unknown { .. }
        ));
        let mut cand = pkg("foo", "1:2:3");
        cand.evr = "1:2:3".to_string();
        assert!(matches!(
            outcome(vec![cand], vec![pkg("foo", "1.0-1")]),
            CheckOutcome::Unknown { .. }
        ));
    }

    #[test]
    fn dir_against_file_and_identical_symlink() {
        let mut cand = pkg("foo", "2.0-1");
        cand.files = vec![PackageFile {
            is_dir: true,
            digest: None,
            ..file("/usr/share/foo")
        }];
        let mut other = pkg("other", "1.0-1");
        other.files = vec![file("/usr/share/foo")];
        assert!(matches!(
            outcome(vec![cand], vec![pkg("foo", "1.0-1"), other]),
            CheckOutcome::Fail { .. }
        ));
        let link = |digest: Option<String>| PackageFile {
            ghost: true,
            digest,
            link_target: Some("/etc/foo.conf".to_string()),
            ..file("/etc/alternatives/foo")
        };
        let mut cand = pkg("foo", "2.0-1");
        cand.files = vec![link(None)];
        let mut other = pkg("other", "1.0-1");
        other.files = vec![link(None)];
        assert_eq!(
            outcome(vec![cand], vec![pkg("foo", "1.0-1"), other]),
            CheckOutcome::Pass
        );
    }

    #[test]
    fn malformed_survivor_identity_touching_candidate_is_unknown() {
        // A survivor whose arch is malformed (padded, empty,
        // control bearing) rather than foreign, owning a
        // candidate path: the clash evidence is in the
        // snapshot and only the malformed arch hides it.
        // Unknown, never dropped as foreign.
        for arch in [" x86_64", "x86_64 ", "", "x86_64\u{1}"] {
            let mut other = pkg("other", "1.0-1");
            other.arch = arch.to_string();
            other.files = vec![file("/usr/bin/foo")];
            let outcome = outcome(vec![pkg("foo", "2.0-1")], vec![pkg("foo", "1.0-1"), other]);
            assert!(
                matches!(outcome, CheckOutcome::Unknown { .. }),
                "{arch:?}: {outcome:?}"
            );
        }
        // A case variant of the cell arch is a malformed
        // spelling, not a foreign arch.
        let mut other = pkg("other", "1.0-1");
        other.arch = "X86_64".to_string();
        other.files = vec![file("/usr/bin/foo")];
        assert!(matches!(
            outcome(vec![pkg("foo", "2.0-1")], vec![pkg("foo", "1.0-1"), other]),
            CheckOutcome::Unknown { .. }
        ));
        // A survivor name outside the RPM name charset
        // collapsing to the replaced name touches it.
        let mut slashed = pkg("f/oo", "1.0-1");
        slashed.files = vec![file("/usr/share/other")];
        assert!(matches!(
            outcome(
                vec![pkg("foo", "2.0-1")],
                vec![pkg("foo", "1.0-1"), slashed]
            ),
            CheckOutcome::Unknown { .. }
        ));
        assert!(matches!(
            outcome(vec![pkg("foo/bar", "2.0-1")], vec![pkg("foo", "1.0-1")]),
            CheckOutcome::Unknown { .. }
        ));
        // A well-formed foreign or source arch survivor is
        // not installable in the cell: its files clash with
        // nothing here.
        for arch in ["aarch64", "src", "nosrc"] {
            let mut other = pkg("other", "1.0-1");
            other.arch = arch.to_string();
            other.files = vec![file("/usr/bin/foo")];
            assert_eq!(
                outcome(vec![pkg("foo", "2.0-1")], vec![pkg("foo", "1.0-1"), other]),
                CheckOutcome::Pass,
                "{arch}"
            );
        }
        // A malformed survivor that touches nothing the
        // candidate replaces or owns stays lenient: the
        // whole-repository target does not poison the cell.
        let mut other = pkg("other", "1.0-1");
        other.arch = " x86_64".to_string();
        assert_eq!(
            outcome(vec![pkg("foo", "2.0-1")], vec![pkg("foo", "1.0-1"), other]),
            CheckOutcome::Pass
        );
        // A survivor whose name is a malformed spelling of
        // the replaced name, or of a name the candidate
        // obsoletes, touches the replacement.
        let mut padded = pkg("foo ", "1.0-1");
        padded.files = vec![file("/usr/share/other")];
        assert!(matches!(
            outcome(vec![pkg("foo", "2.0-1")], vec![pkg("foo", "1.0-1"), padded]),
            CheckOutcome::Unknown { .. }
        ));
        let mut cand = pkg("newfoo", "2.0-1");
        cand.obsoletes = vec!["oldfoo".to_string()];
        let mut padded = pkg("oldfoo ", "1.0-1");
        padded.files = vec![file("/usr/share/other")];
        assert!(matches!(
            outcome(vec![cand], vec![pkg("oldfoo", "1.0-1"), padded]),
            CheckOutcome::Unknown { .. }
        ));
        // An empty-name survivor owning a candidate path
        // is malformed evidence touching the candidate; an
        // empty-name survivor touching nothing is lenient.
        let mut nameless = pkg("", "1.0-1");
        nameless.files = vec![file("/usr/bin/foo")];
        assert!(matches!(
            outcome(
                vec![pkg("foo", "2.0-1")],
                vec![pkg("foo", "1.0-1"), nameless]
            ),
            CheckOutcome::Unknown { .. }
        ));
        let mut nameless = pkg("", "1.0-1");
        nameless.files = vec![file("/usr/bin/other")];
        assert_eq!(
            outcome(
                vec![pkg("foo", "2.0-1")],
                vec![pkg("foo", "1.0-1"), nameless]
            ),
            CheckOutcome::Pass
        );
    }

    #[test]
    fn malformed_identity_hides_no_broken_requirement() {
        // A malformed-identity survivor requiring the
        // capability the replacement drops: its requirement
        // cannot be judged satisfied-before/after, so the
        // cell is Unknown, never a skipped Pass.
        let mut old_lib = pkg("libfoo1", "1.0-1");
        old_lib.provides = vec!["libfoo.so.1()(64bit)".to_string()];
        let mut new_lib = pkg("libfoo2", "2.0-1");
        new_lib.provides = vec!["libfoo.so.2()(64bit)".to_string()];
        new_lib.obsoletes = vec!["libfoo1".to_string()];
        for mutate in [
            (|p: &mut BinaryPackage| p.arch = " x86_64".to_string()) as fn(&mut BinaryPackage),
            |p: &mut BinaryPackage| p.evr = "1:2:3".to_string(),
            |p: &mut BinaryPackage| p.name = "user ".to_string(),
        ] {
            let mut user = pkg("user", "1.0-1");
            user.requires = vec!["libfoo.so.1()(64bit)".to_string()];
            mutate(&mut user);
            let outcome = outcome(vec![new_lib.clone()], vec![old_lib.clone(), user]);
            assert!(
                matches!(outcome, CheckOutcome::Unknown { .. }),
                "{outcome:?}"
            );
        }
        // A control-bearing spelling of the dropped
        // capability in a survivor requirement touches the
        // replacement the same way.
        let mut user = pkg("user", "1.0-1");
        user.requires = vec!["libfoo.so.1\u{1}()(64bit)".to_string()];
        assert!(matches!(
            outcome(vec![new_lib.clone()], vec![old_lib.clone(), user]),
            CheckOutcome::Unknown { .. }
        ));
        // The replaced binary itself carrying a malformed
        // arch or EVR: what the replacement removes cannot
        // be read whole, so a dependent on its capability
        // is Unknown, never Pass.
        for mutate in [
            (|p: &mut BinaryPackage| p.arch = " x86_64".to_string()) as fn(&mut BinaryPackage),
            |p: &mut BinaryPackage| p.evr = "1:2:3".to_string(),
        ] {
            let mut old = pkg("foo", "1.0-1");
            old.provides = vec!["libfoo.so.1()(64bit)".to_string()];
            mutate(&mut old);
            let mut user = pkg("user", "1.0-1");
            user.requires = vec!["libfoo.so.1()(64bit)".to_string()];
            let outcome = outcome(vec![pkg("foo", "2.0-1")], vec![old, user]);
            assert!(
                matches!(outcome, CheckOutcome::Unknown { .. }),
                "{outcome:?}"
            );
        }
    }

    #[test]
    fn malformed_provider_satisfies_nothing_and_proven_fail_dominates() {
        // A malformed-identity provider satisfies no
        // candidate requirement, by provide or by owned
        // file path: unresolved on trustworthy evidence
        // fails, it does not pass on malformed evidence.
        let mut cand = pkg("foo", "2.0-1");
        cand.requires = vec!["/usr/bin/bar".to_string()];
        let mut padded = pkg("bar ", "1.0-1");
        padded.files = vec![file("/usr/bin/bar")];
        assert!(matches!(
            outcome(vec![cand.clone()], vec![pkg("foo", "1.0-1"), padded]),
            CheckOutcome::Fail { .. }
        ));
        let mut bad_evr = pkg("bar", "1:2:3");
        bad_evr.files = vec![file("/usr/bin/bar")];
        assert!(matches!(
            outcome(vec![cand], vec![pkg("foo", "1.0-1"), bad_evr]),
            CheckOutcome::Fail { .. }
        ));
        // A proven failure in the cell dominates the
        // malformed-survivor Unknown.
        let mut cand = pkg("foo", "2.0-1");
        cand.requires = vec!["libgone.so.2()(64bit)".to_string()];
        let mut other = pkg("other", "1.0-1");
        other.arch = " x86_64".to_string();
        other.files = vec![file("/usr/bin/foo")];
        assert!(matches!(
            outcome(vec![cand], vec![pkg("foo", "1.0-1"), other]),
            CheckOutcome::Fail { .. }
        ));
        // Candidate identity and capability names carrying
        // control characters are malformed, like
        // whitespace.
        assert!(matches!(
            outcome(vec![pkg("foo\u{1}", "2.0-1")], vec![pkg("foo", "1.0-1")]),
            CheckOutcome::Unknown { .. }
        ));
        let mut cand = pkg("foo", "2.0-1");
        cand.requires = vec!["bar\u{1}".to_string()];
        assert!(matches!(
            outcome(vec![cand], vec![pkg("foo", "1.0-1")]),
            CheckOutcome::Unknown { .. }
        ));
        let mut cand = pkg("foo", "2.0-1");
        cand.files = vec![file("/usr/bin/foo\u{1}")];
        assert!(matches!(
            outcome(vec![cand], vec![pkg("foo", "1.0-1")]),
            CheckOutcome::Unknown { .. }
        ));
    }

    #[test]
    fn empty_replaced_path_touches_no_unparsable_survivor() {
        let mut old = pkg("foo", "1.0-1");
        old.files = vec![file("")];
        let mut other = pkg("other", "1.0-1");
        other.requires = vec!["(liba or libb)".to_string()];
        assert_eq!(
            outcome(vec![pkg("foo", "2.0-1")], vec![old, other]),
            CheckOutcome::Pass
        );
    }

    #[test]
    fn malformed_survivor_path_spelling_hides_no_clash() {
        // A survivor file path spelled so it only
        // lexically names the candidate path is malformed
        // evidence touching the candidate: Unknown, never
        // a non-matching Pass.
        for path in [
            "/usr/bin//foo",
            "/usr/lib/../bin/foo",
            "/usr/bin/./foo",
            "/usr/bin/foo\u{1}",
        ] {
            let mut other = pkg("other", "1.0-1");
            other.files = vec![file(path)];
            let outcome = outcome(vec![pkg("foo", "2.0-1")], vec![pkg("foo", "1.0-1"), other]);
            assert!(
                matches!(outcome, CheckOutcome::Unknown { .. }),
                "{path:?}: {outcome:?}"
            );
        }
    }

    #[test]
    fn empty_candidate_cell_beside_a_judged_cell_is_unknown() {
        let judged = cell(vec![pkg("foo", "2.0-1")], vec![pkg("foo", "1.0-1")]);
        let mut empty = cell(vec![], vec![pkg("foo", "1.0-1")]);
        empty.arch = "aarch64".to_string();
        assert!(matches!(
            installcheck_outcome(Some(&[judged, empty])),
            CheckOutcome::Unknown { .. }
        ));
    }
}
