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
//!   that drops a required capability still fails. A
//!   subpackage the source stops shipping is neither
//!   same-name replaced nor obsoleted. Where its
//!   recorded source identity is the exact source build
//!   a replaced binary came from and that source is the
//!   candidate's own, it is a proven dropped output and
//!   leaves the merged set with the replaced binaries.
//!   The candidate's recorded source names are
//!   authoritative once it carries any; the cell source
//!   name binds proven only for a candidate carrying no
//!   source identity at all, exact or by the
//!   dotted/multibuild prefix reading, and a
//!   malformed-only candidate source binds only
//!   plausibly, under its own usable name where it
//!   carries one and under the cell name, as does a
//!   cell name the recorded candidate source
//!   contradicts; a survivor recorded under a usable
//!   source name with a malformed version or release
//!   binds plausibly under that name too. A survivor
//!   recorded under another source is an ordinary
//!   survivor, and one recorded under the
//!   candidate's source at any build the proven arm did
//!   not remove - another build, a name-only identity, or
//!   the candidate build itself with the output absent
//!   from the candidate set - or under no usable source
//!   identity where the evidence plausibly binds it to
//!   the old build (its name under the source, candidate
//!   or replaced name at the replaced build's EVR, or
//!   pinned to or by the old build at an exact EVR), is a
//!   plausible dropped output: a verdict resting on it -
//!   sole satisfaction of a requirement, its own broken
//!   requirement, a file overlap - reads Unknown, never a
//!   Pass on the stale copy and never a proven Fail on
//!   unproven ownership, except a survivor bound only by
//!   the old build pinning it, with no name relation,
//!   judged on the satisfaction arm alone.
//!   A well-formed foreign or
//!   source row contributes no replacement names at all:
//!   its provides were never installable in the cell.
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
//!   obsoletes the other — and the files are provably
//!   different. Directories shared by both are not a
//!   conflict; a directory against a non-directory is.
//!   Provably identical files (same digest, or same
//!   symlink target, mode and owner agreeing) pass, and
//!   so do the co-ownership shapes a published repository
//!   carries by construction: ghost against ghost (the
//!   update-alternatives managed link every provider
//!   owns, `/etc/alternatives/*` and the ghost soname /
//!   `java` links alike), a symlink into
//!   `/etc/alternatives/<name>` against a co-owner whose
//!   metadata does not prove a real file there, and a
//!   `-32bit` pair at the same EVR sharing its
//!   architecture-independent files. A ghost file still
//!   owns its path against a real file: a ghost symlink
//!   against a proven real file at the same path is a
//!   conflict unless the link targets match, so the
//!   ghost spelling cannot hide a clash. Co-ownership
//!   whose identity the snapshot cannot prove either way
//!   — repodata carries no per-file digest, link target,
//!   mode or owner for the target side, so a candidate
//!   file co-owned by a survivor is usually exactly
//!   this — reads Unknown, never a proven Fail on
//!   unproven difference and never a Pass on unproven
//!   identity. Usrmerge aliases are the same path:
//!   `/bin`, `/sbin`, `/lib` and `/lib64` spellings are
//!   judged against their `/usr` counterparts, so a
//!   legacy-spelling candidate cannot hide a clash (or
//!   earn a Pass) behind the alias. Explicit Conflicts
//!   between packages that stay in the repository is not
//!   itself a failure — alternatives coexist in a
//!   repository; it only means the pair cannot
//!   co-install. An unversioned
//!   `Conflicts: otherproviders(<capability>)` is the
//!   recorded form of that reading: it names every other
//!   package providing the capability (the wine and
//!   branding provider families), never the owner
//!   itself; the same text versioned, malformed, or
//!   outside Conflicts is unjudged and fails closed.
//! - Candidate binaries parse strictly: a rich (boolean)
//!   dependency outside the judged shapes below, a
//!   malformed capability or EVR, a relative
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
//!   stays lenient. Capability text is judged by whole
//!   atoms: a malformed-identity target retains its raw
//!   capability texts, and a dropped or obsoleted
//!   capability named as a whole atom anywhere in that
//!   text - second rich alternative, split or
//!   control-bearing spelling - touches the replacement
//!   the same as the plain spelling, while a longer
//!   capability naming it only as a prefix (`foobar`
//!   against a replacement named `foo`) touches nothing,
//!   as does
//!   a replaced binary's unparsable capability naming a
//!   survivor requirement, conflict or obsolete. Target
//!   binaries are the whole repository - multilib arches
//!   and duplicate versions coexist, parenthesised
//!   capabilities (`pkgconfig(foo)`) are ordinary, and an
//!   unparsable target capability only poisons the cell
//!   when it touches a replaced, candidate-required or
//!   candidate-obsoleted name, or hides co-installability
//!   with the candidate or a requirer of a replaced
//!   capability; on a well-formed foreign or source arch
//!   it is not this cell's evidence at all. A capability
//!   name outside the RPM charset the published distro
//!   actually records - not an absolute valid path, a
//!   `name:/path` file provide, or alphanumerics and
//!   `-._+~` with parenthesised suffix groups whose
//!   content carries the separators generators emit
//!   (`perl(Foo::Bar)`, `locale(pkg:lang)`,
//!   `font(:lang=aa)`, `mimehandler(image/jpeg)`,
//!   `application()`, `libfoo.so.1()(64bit)`,
//!   `gstreamer1(element-x)()(64bit)`,
//!   `bundled(golang(example.com/pkg))`) - is unparsable
//!   text the same way, never a distinct capability
//!   collapsing to the identity it lexically names
//!   (`oth/er`, `oth()er`, `oth()(er)`, `usr/bin/foo`).
//!   The widened replay corpus (392 whole-source cases
//!   against the pinned snapshot, no false positives)
//!   measured the narrower charset reading 290 of those
//!   cases unproven on capability text alone; the shapes
//!   above are the plausible recorded forms it found,
//!   and anything outside them still fails closed. The
//!   rich requirement shapes judged are a
//!   parenthesised plain requirement, `with`
//!   `(A with B)`, alternatives `(alt or alt ...)`,
//!   `and` `(A and B ...)`, a conditional
//!   `(required if trigger)`, and a conditional with
//!   an else branch `(required if trigger else
//!   fallback)`, whose sides are plain capabilities,
//!   optionally versioned: both `with` sides must be
//!   satisfied by one provider binary together, never
//!   split across two providers (the recorded version
//!   range `(name >= lo with name < hi)` is the
//!   same-name subcase), every `and` side is required
//!   through any co-installable provider, split
//!   providers included, one alternative satisfied by
//!   a co-installable provider resolves an
//!   alternatives requirement while no alternative
//!   satisfied is a proven unresolved or dropped
//!   Fail, and a conditional resolves when its
//!   required capability resolves through a
//!   co-installable provider or no provider of its
//!   trigger exists in the judged set, and fails
//!   proven only when the required capability is
//!   proven unresolvable and the trigger definitely
//!   fires (the requirer itself, or the candidate
//!   replacement against a survivor requirer); a
//!   trigger provider merely existing beside an
//!   unresolvable required capability is Unknown,
//!   never a guessed verdict, because the trigger may
//!   not be installed beside the requirer. An else
//!   branch is the requirement when no trigger
//!   provider exists, the required branch is the
//!   requirement when the trigger definitely fires,
//!   both branches resolving resolves it whatever the
//!   trigger, both branches proven unresolvable fails
//!   proven, and a trigger merely existing beside one
//!   unresolvable branch is Unknown. An equality
//!   `with` or `and` side binds its provider, so it
//!   is an exact-EVR pin; an alternative, a
//!   conditional trigger, or an else branch binds
//!   nothing. Every other rich shape (nesting, a
//!   mixed shape, an else arm with no trigger) is
//!   unparsable text the same way and fails closed, as
//!   are rich provides, conflicts and obsoletes.
//!
//! Touch matrix, capability kinds against roles: every
//! pair whose satisfaction, replacement or
//! co-installability the verdict reads is touch-checked
//! whole-text in both directions, parsed names and raw
//! text alike. Candidate x survivor: survivor text of any
//! kind against replaced, candidate-required and
//! candidate-obsoleted names, survivor provides text
//! against candidate conflicts, survivor conflicts or
//! obsoletes text against the candidate identity (name,
//! provides, owned files). Requirer of a replaced
//! capability x surviving provider satisfying that
//! requirement, and requirer x replaced: the shared
//! co-installability text touch - conflicts or obsoletes
//! text against the other identity and its provides text,
//! provides text against the other conflict names and
//! its conflicts or obsoletes text - scoped to the pair,
//! so third-party, self and version-unsatisfying text
//! poisons nothing. Replaced x survivor: a replaced
//! unparsable provide or malformed path spelling against
//! survivor requires, conflicts and obsoletes, parsed,
//! unparsable and malformed-identity raw text alike.
//! Malformed-identity survivor x candidate or replaced:
//! raw name, requires and provides text against the
//! replacement; its conflicts or obsoletes alone stay
//! lenient, as a well-formed conflict alone is no
//! failure, except against a replaced unparsable provide
//! or path above. Survivor x survivor outside a
//! requirer/provider pair and candidate x replaced carry
//! no verdict interaction and stay lenient. A well-formed
//! foreign or source arch is excluded from every arm; a
//! malformed name, arch or EVR never reads as foreign. Satisfaction is name-indexed and only
//!   survivors on replaced capability names are
//!   rechecked, so the leg scales to a full repository. A proven failure in any
//!   judged cell still fails the leg even when another
//!   cell is Unknown: red is proven, the rest is unproven.
//!
//! The judge is pure over a supplied snapshot. Reading the
//! repository metadata is the caller's evidence: geectl's
//! candidate-only leaf (candidate binaries plus the target
//! snapshot identity, no target repodata) on a snapshot-index
//! cache hit, its merged-repo leaf (candidate build plus the
//! whole target repository, per judged cell) on a miss; a
//! snapshot with no judged cell reads Unknown, never an
//! attested or defaulted Pass.
//!
//! Whole-distro efficiency: the target side is indexed
//! once per snapshot identity (the repomd revision and
//! primary/filelists checksums geectl verified), never
//! rescanned per submission. The index parses the target
//! capabilities once, name-indexes provides, and stores
//! owned files as a dir-interned sorted array (directory
//! and basename interned, one compact entry per file), so
//! a candidate file or file requirement is a binary-search
//! lookup and exemption checks run on hit owners only.
//! Indexes are cached bounded (four resident,
//! least-recently-used evicted); a later submission
//! naming the same identity judges
//! against the cached index, and a cell naming an identity
//! with no cached index and no supplied target reads
//! Unknown, never Pass on a stale or unread snapshot. An
//! identity that does not bind the cell's project,
//! repository and arch, or carries no source checksum,
//! reads Unknown the same way. The capability-text touch
//! arms judge against name sets indexed once per cell
//! (exact and normalized spellings), never a per-survivor
//! scan of every replaced name and file path: rich
//! dependencies are common in a whole repository and a
//! replaced binary can own thousands of files, so the
//! scan shape is quadratic in exactly the cells the
//! corpus replays.

use crate::duplicated_binaries::{
    compat_host, malformed_arch, malformed_binary_arch, malformed_binary_name, normalized_name,
};
use crate::gates::CheckOutcome;
use crate::version::compare_dependency_evr;
use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::{Arc, Condvar, Mutex, OnceLock};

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
    /// empty, a rich (boolean) dependency, a name outside
    /// the RPM capability charset, an operator with no
    /// EVR, an EVR with no operator, or a malformed EVR.
    /// Parenthesised names are ordinary RPM capabilities
    /// (`pkgconfig(foo)`, `cmake(Foo)`, `perl(Module)`,
    /// `libfoo.so.1()(64bit)`, `foo(x86-64)`) and parse; a
    /// rich dependency is recognised by its boolean shape
    /// (a leading parenthesis or a boolean keyword),
    /// never by the mere presence of parentheses.
    pub fn parse(text: &str) -> Option<Self> {
        let text = text.trim();
        if text.is_empty() || text.starts_with('(') {
            return None;
        }
        let mut parts = text.split_whitespace();
        let name = parts.next()?;
        if !valid_capability_name(name)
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
    /// name, and when both sides are versioned they
    /// compare as required under dependency overlap
    /// semantics ([`compare_dependency_evr`]): epoch
    /// always compares (absent is 0), release only when
    /// both sides name it, so a provider `2.0-1`
    /// satisfies `= 2.0` and `2.0` satisfies `= 2.0-1`,
    /// but `3:2.0-1` does not satisfy `= 2.0`. An
    /// unversioned provide satisfies a versioned
    /// requirement by name: the published snapshot
    /// carries dozens of such requirements (`perl(Mouse)`
    /// at least 0.35 against the unversioned `perl(Mouse)`
    /// provide, a `-lang` sibling's base-name equality
    /// against the unversioned alias), and the solver
    /// resolves them, so reading them unsatisfied fails
    /// installable candidates. `None` when the
    /// comparison itself is unparsable: unknown, never a
    /// guessed satisfaction or refusal.
    fn satisfied_by(&self, provide: &Capability) -> Option<bool> {
        if self.name != provide.name {
            return Some(false);
        }
        match (self.op, &self.evr, &provide.evr) {
            (None, _, _) | (_, _, None) => Some(true),
            (Some(op), Some(want), Some(have)) => {
                let ord = compare_dependency_evr(have, want)?;
                Some(match op {
                    CapOp::Less => ord == Ordering::Less,
                    CapOp::LessEq => ord != Ordering::Greater,
                    CapOp::Equal => ord == Ordering::Equal,
                    CapOp::GreaterEq => ord != Ordering::Less,
                    CapOp::Greater => ord == Ordering::Greater,
                })
            }
            _ => Some(false),
        }
    }
}

/// One requirement as the judge reads it: a plain
/// capability, a parenthesised plain capability, rich
/// `with` `(A with B)`, rich alternatives
/// `(alt or alt ...)`, a rich conditional
/// `(required if trigger)`, or a rich conditional
/// with an else branch `(required if trigger else
/// fallback)`, whose sides are plain capabilities,
/// optionally versioned. A rich `and` `(A and B ...)`
/// parses to one plain requirement per side, which
/// is exactly its reading: every side required, each
/// through any provider, split providers included.
/// `alternatives` carries one entry per alternative;
/// an entry's bounds must all be satisfied by one
/// provider binary together (a `with` requirement is
/// one entry carrying both sides, the recorded
/// same-name version range included, and two
/// providers satisfying the sides separately do not
/// resolve it, which is exactly the false Pass
/// expanding `with` into two plain requirements
/// would earn), and one satisfied alternative
/// resolves the requirement. A conditional
/// carries its required capability as the sole
/// alternative and its trigger apart: the required
/// capability resolving resolves it, no trigger
/// provider in the judged set resolves it vacuously,
/// and only a definitely firing trigger beside a
/// proven unresolvable required capability fails it.
/// An else branch rides apart the same way: it is
/// the requirement when the trigger cannot fire, the
/// required capability is the requirement when the
/// trigger definitely fires, and between those both
/// branches must resolve (see
/// `requirement_satisfied`). Every other rich
/// shape is unparsable and fails closed.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Requirement {
    alternatives: Vec<Vec<Capability>>,
    trigger: Option<Capability>,
    else_required: Option<Capability>,
}

impl Requirement {
    /// Parse one recorded requirement text. A rich
    /// `and` expands to one plain requirement per
    /// side; every other judged shape is one
    /// requirement. `None` is unparsable.
    fn parse(text: &str) -> Option<Vec<Self>> {
        // otherproviders(...) is a Conflicts reading, not
        // a requirement shape; anywhere in a requirement
        // text it is unparsable and fails closed.
        if text
            .split_whitespace()
            .any(|token| token.trim_start_matches('(').starts_with("otherproviders("))
        {
            return None;
        }
        if let Some(cap) = Capability::parse(text) {
            return Some(vec![Self::plain(cap)]);
        }
        let inner = text.trim().strip_prefix('(')?.strip_suffix(')')?;
        let tokens: Vec<&str> = inner.split_whitespace().collect();
        let bound =
            |name: &str, op: &str, evr: &str| Capability::parse(&format!("{name} {op} {evr}"));
        let plain = |segment: &[&str]| match segment {
            [name] => Capability::parse(name),
            [name, op, evr] => bound(name, op, evr),
            _ => None,
        };
        if tokens.contains(&"or") {
            // Alternatives: each segment between `or`
            // keywords is one plain capability,
            // optionally versioned. A segment carrying
            // any other boolean shape (a `with` range, an
            // `and`/`if` arm, a nested group) is not a
            // plain capability and fails the whole parse.
            let mut alternatives = Vec::new();
            for segment in tokens.split(|token| *token == "or") {
                let cap = match segment {
                    [name] => Capability::parse(name)?,
                    [name, op, evr] => bound(name, op, evr)?,
                    _ => return None,
                };
                alternatives.push(vec![cap]);
            }
            if alternatives.len() < 2 {
                return None;
            }
            return Some(vec![Self {
                alternatives,
                trigger: None,
                else_required: None,
            }]);
        }
        if tokens.contains(&"and") {
            // And: each segment between `and` keywords
            // is one plain capability, optionally
            // versioned, required through any provider.
            // Expanding to one plain requirement per
            // side is the whole judgement, split
            // providers included; a segment carrying
            // any other boolean shape is not a plain
            // capability and fails the whole parse.
            let mut sides = Vec::new();
            for segment in tokens.split(|token| *token == "and") {
                sides.push(Self::plain(plain(segment)?));
            }
            if sides.len() < 2 {
                return None;
            }
            return Some(sides);
        }
        if tokens.contains(&"if") {
            // Conditional: the required side of the one
            // `if` keyword and the trigger after it are
            // plain capabilities, optionally versioned,
            // and one `else` arm after the trigger
            // carries the fallback capability the same
            // way. A second `if` or `else`, or a side
            // carrying any other boolean shape, is not a
            // plain capability and fails the whole parse.
            let mut sides = tokens.split(|token| *token == "if");
            let required = plain(sides.next()?)?;
            let rest = sides.next()?;
            if sides.next().is_some() {
                return None;
            }
            let mut arms = rest.split(|token| *token == "else");
            let trigger = plain(arms.next()?)?;
            let else_required = match arms.next() {
                Some(segment) => Some(plain(segment)?),
                None => None,
            };
            if arms.next().is_some() {
                return None;
            }
            return Some(vec![Self {
                alternatives: vec![vec![required]],
                trigger: Some(trigger),
                else_required,
            }]);
        }
        if tokens.contains(&"with") {
            // With: each side of the one `with` keyword
            // is one plain capability, optionally
            // versioned, same or different name. A
            // second `with`, or a side carrying any
            // other boolean shape, is not a plain
            // capability and fails the whole parse. Both
            // sides ride one alternative, so one
            // provider binary must satisfy them
            // together.
            let mut sides = tokens.split(|token| *token == "with");
            let left = plain(sides.next()?)?;
            let right = plain(sides.next()?)?;
            if sides.next().is_some() {
                return None;
            }
            return Some(vec![Self {
                alternatives: vec![vec![left, right]],
                trigger: None,
                else_required: None,
            }]);
        }
        match tokens.as_slice() {
            [name] => Some(vec![Self::plain(Capability::parse(name)?)]),
            [name, op, evr] => Some(vec![Self::plain(bound(name, op, evr)?)]),
            _ => None,
        }
    }

    fn plain(cap: Capability) -> Self {
        Self {
            alternatives: vec![vec![cap]],
            trigger: None,
            else_required: None,
        }
    }

    /// The branch requirements that can be the
    /// operative requirement in the judged set: a
    /// plain, alternatives or `with` requirement is
    /// its own sole branch; a conditional's required
    /// branch is operative unless its trigger provably
    /// cannot fire, when it resolves vacuously and no
    /// branch is operative; an else requirement's
    /// fallback branch alone is operative when the
    /// trigger cannot fire, its required branch alone
    /// when the trigger definitely fires, and either
    /// branch between those. The sole-satisfaction and
    /// pair-scoped arms judge every operative branch,
    /// so a branch past the required capability is
    /// never invisible to them.
    fn branches(&self, trigger_absent: bool, trigger_definite: bool) -> Vec<Self> {
        let Some(_) = &self.trigger else {
            return vec![self.clone()];
        };
        let required = Self {
            alternatives: self.alternatives.clone(),
            trigger: None,
            else_required: None,
        };
        match &self.else_required {
            None if trigger_absent => Vec::new(),
            None => vec![required],
            Some(fallback) if trigger_absent => vec![Self::plain(fallback.clone())],
            Some(_) if trigger_definite => vec![required],
            Some(fallback) => vec![required, Self::plain(fallback.clone())],
        }
    }

    /// Every capability the requirement names, across
    /// all alternatives, the conditional trigger and
    /// the else branch: the touch and provider-lookup
    /// arms judge all of them, so an alternative,
    /// trigger or fallback past the first name is
    /// never invisible to the replacement arms.
    /// A range names its one name twice; set and any-of
    /// callers read that as the one name it is.
    fn caps(&self) -> impl Iterator<Item = &Capability> {
        self.alternatives
            .iter()
            .flatten()
            .chain(self.trigger.iter())
            .chain(self.else_required.iter())
    }

    /// The exact-EVR pins an equality requirement
    /// carries: a plain equality (an `and` side
    /// included, each side parsing plain), and each
    /// equality side of a `with`, whose sides both
    /// bind the one provider binary. An alternatives
    /// or conditional requirement carries none: the
    /// other alternative may satisfy it, the trigger
    /// may never fire, or the else branch may be the
    /// operative one, so it pins nothing to the old
    /// build.
    fn exact_pins(&self) -> impl Iterator<Item = (&str, &str)> {
        // Borrowing, never a temporary Vec: the survivor
        // scan asks this per requirement and short-circuits
        // on the first pin that binds.
        let bounds: &[Capability] = if self.trigger.is_some() {
            &[]
        } else {
            match self.alternatives.as_slice() {
                [bounds] => bounds,
                _ => &[],
            }
        };
        bounds
            .iter()
            .filter(|cap| cap.op == Some(CapOp::Equal))
            .filter_map(|cap| cap.evr.as_deref().map(|evr| (cap.name.as_str(), evr)))
    }

    /// Whether one provider binary's provides satisfy
    /// this requirement's alternatives: some alternative
    /// whose every bound some provide of that same
    /// binary satisfies. For a conditional this reads
    /// the required capability only; whether the
    /// trigger fires and which branch is operative is
    /// `requirement_satisfied`'s and `branches`'
    /// judgement over the whole provider set. `None`
    /// when no alternative is satisfied and a bound
    /// comparison of an unsatisfied alternative is
    /// unparsable, so that alternative could still
    /// resolve it: unknown, never a guessed refusal.
    fn satisfied_by_provider(&self, provides: &[Capability]) -> Option<bool> {
        let mut unknown = false;
        for bounds in &self.alternatives {
            let mut alternative_unknown = false;
            let mut alternative_satisfied = true;
            for bound in bounds {
                let mut bound_unknown = false;
                let mut bound_satisfied = false;
                for provide in provides {
                    match bound.satisfied_by(provide) {
                        Some(true) => bound_satisfied = true,
                        Some(false) => {}
                        None => bound_unknown = true,
                    }
                }
                if !bound_satisfied {
                    alternative_satisfied = false;
                    if bound_unknown {
                        alternative_unknown = true;
                    } else {
                        // A bound proven unsatisfied kills
                        // the alternative however an earlier
                        // bound's comparison read.
                        alternative_unknown = false;
                        break;
                    }
                }
            }
            if alternative_satisfied {
                return Some(true);
            }
            if alternative_unknown {
                unknown = true;
            }
        }
        if unknown { None } else { Some(false) }
    }

    fn text(&self) -> String {
        if let Some(trigger) = &self.trigger
            && let [bounds] = self.alternatives.as_slice()
            && let [required] = bounds.as_slice()
        {
            // A conditional's sole alternative is its one
            // required capability by construction.
            return match &self.else_required {
                Some(fallback) => format!(
                    "({} if {} else {})",
                    cap_text(required),
                    cap_text(trigger),
                    cap_text(fallback)
                ),
                None => format!("({} if {})", cap_text(required), cap_text(trigger)),
            };
        }
        match self.alternatives.as_slice() {
            [bounds] => match bounds.as_slice() {
                [cap] => cap_text(cap),
                bounds => format!(
                    "({})",
                    bounds
                        .iter()
                        .map(cap_text)
                        .collect::<Vec<_>>()
                        .join(" with ")
                ),
            },
            alternatives => format!(
                "({})",
                alternatives
                    .iter()
                    .map(|bounds| bounds
                        .iter()
                        .map(cap_text)
                        .collect::<Vec<_>>()
                        .join(" with "))
                    .collect::<Vec<_>>()
                    .join(" or ")
            ),
        }
    }
}

/// Whether a capability name is in the RPM charset the
/// published distro records: an absolute valid path, a
/// `name:/path` file provide (`bash:/usr/bin/bash`), or a
/// base of alphanumerics and `-._+~` with up to three
/// parenthesised suffix groups. Group content carries the
/// separators capability generators emit - `::`, a single
/// colon (`locale(pkg:lang)`, `mvn(group:artifact)`), a
/// leading colon with `=` (`font(:lang=aa)`), a slash
/// (`mimehandler(image/jpeg)`), `;` fields
/// (`postscriptdriver(vendor;model;)`), `@` locale
/// modifiers, and one nested group
/// (`bundled(golang(example.com/pkg))`) - and an empty
/// group is the recorded form alone (`application()`,
/// `metainfo()`) or as the soname marker before `(64bit)`
/// (`libfoo.so.1()(64bit)`,
/// `gstreamer1(element-x)()(64bit)`). Nothing sits
/// between or after the groups. A name carrying any
/// other character or parenthesis placement (`oth/er`,
/// `oth;er`, `oth[er]`, `oth()er`, `oth()(er)`,
/// `libfoo.so.1()64bit`, a relative path `usr/bin/foo`)
/// is not a distinct capability; it is malformed
/// evidence collapsing to the identity it lexically
/// names, so it reads as unparsable text the touch arms
/// judge, never an exact-match miss that proves green.
/// The recorded shapes are exact-match distinct in RPM:
/// `application()` is provided and required as itself,
/// never as `application`.
fn valid_capability_name(name: &str) -> bool {
    if name.is_empty() || name.starts_with('(') {
        return false;
    }
    if name.starts_with('/') {
        return valid_path(name) && balanced_parens(name);
    }
    fn charset(c: char) -> bool {
        c.is_ascii_alphanumeric() || "-._+~".contains(c)
    }
    fn group_charset(c: char) -> bool {
        // Font capability names carry the font's own
        // script; the rest is the recorded ASCII separator
        // set.
        c.is_alphanumeric() || "-._+~:;/=@'\\".contains(c)
    }
    /// One group's content: nonempty, recorded separator
    /// characters only, parentheses balanced at most one
    /// level deep (the nested generator group), and no
    /// empty nested group.
    fn valid_group(content: &str) -> bool {
        if content.is_empty()
            || !content.chars().any(|c| c.is_alphanumeric())
            || content.contains(":::")
            || content.starts_with("::")
            || content.ends_with("::")
            || !content
                .chars()
                .next()
                .is_some_and(|c| c.is_alphanumeric() || matches!(c, ':' | '_'))
            || !content
                .chars()
                .last()
                .is_some_and(|c| c.is_alphanumeric() || matches!(c, ';' | ')' | '+' | ':'))
        {
            return false;
        }
        let mut depth = 0i32;
        let mut previous = '\0';
        for c in content.chars() {
            match c {
                '(' => {
                    depth += 1;
                    if depth > 1 {
                        return false;
                    }
                }
                ')' => {
                    if previous == '(' {
                        return false;
                    }
                    depth -= 1;
                    if depth < 0 {
                        return false;
                    }
                }
                _ if group_charset(c) => {}
                _ => return false,
            }
            previous = c;
        }
        depth == 0
    }
    let Some(open) = name.find('(') else {
        if name.chars().all(charset) {
            return true;
        }
        // The `name:/path` file provide: a plain base, a
        // colon, and an absolute valid path.
        return match name.split_once(":/") {
            Some((base, path)) => {
                !base.is_empty() && base.chars().all(charset) && valid_path(&format!("/{path}"))
            }
            None => false,
        };
    };
    let (base, mut rest) = name.split_at(open);
    if base.is_empty() || !base.chars().all(charset) {
        return false;
    }
    // Split the suffix into its top-level groups; a
    // nested group stays inside its outer group's content.
    let mut groups: Vec<&str> = Vec::new();
    while let Some(stripped) = rest.strip_prefix('(') {
        let mut depth = 1i32;
        let mut close = None;
        for (at, c) in stripped.char_indices() {
            match c {
                '(' => depth += 1,
                ')' => {
                    depth -= 1;
                    if depth == 0 {
                        close = Some(at);
                        break;
                    }
                }
                _ => {}
            }
        }
        let Some(close) = close else {
            return false;
        };
        groups.push(&stripped[..close]);
        if groups.len() > 3 {
            return false;
        }
        rest = &stripped[close + 1..];
    }
    if !rest.is_empty() {
        return false;
    }
    match groups.as_slice() {
        [only] => only.is_empty() || valid_group(only),
        [first, second] => {
            (valid_group(first) || (first.is_empty() && *second == "64bit")) && valid_group(second)
        }
        [first, second, third] => valid_group(first) && second.is_empty() && *third == "64bit",
        _ => false,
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

/// An EVR the judge can order: exactly the shared EVR
/// grammar (`geectl::version::Evr::parse`) the dependency
/// comparison parses, so capability validation and
/// comparison can never disagree — `1.0-1-2` and `.1` are
/// malformed evidence here exactly as they are unparsable
/// there, and read Unknown, never a guessed ordering.
fn valid_evr(evr: &str) -> bool {
    geectl::version::Evr::parse(evr).is_some()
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

/// The source package one binary was built from, as the
/// snapshot metadata reports it: a target row's
/// `rpm:sourcerpm`, a candidate header's `SOURCERPM` tag.
/// Version and release are the source package's own,
/// which a subpackage `%version` override can make
/// differ from the binary's; a dump carrying only the
/// source name leaves them `None`, and name-only
/// identity never proves a dropped output.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct SourceIdentity {
    pub name: String,
    pub version: Option<String>,
    pub release: Option<String>,
}

/// Whether a recorded source name is usable material:
/// empty or whitespace/control-bearing material binds
/// no source, however it is spelled.
fn source_name_usable(name: &str) -> bool {
    !name.is_empty()
        && name.trim() == name
        && !name.chars().any(|c| c.is_whitespace() || c.is_control())
}

impl SourceIdentity {
    /// Whether this identity carries a usable source
    /// name, whatever its version and release carry.
    fn name_usable(&self) -> bool {
        source_name_usable(&self.name)
    }

    /// Whether this identity is well-formed whole: a
    /// usable name and no malformed version or release
    /// part.
    fn well_formed(&self) -> bool {
        self.name_usable()
            && [&self.version, &self.release].iter().all(|part| {
                part.as_deref().is_none_or(|part| {
                    !part.is_empty()
                        && part.trim() == part
                        && !part.chars().any(|c| c.is_whitespace() || c.is_control())
                })
            })
    }

    /// Whether this identity names one exact source
    /// build: name, version and release all carried.
    fn exact_build(&self) -> bool {
        self.well_formed() && self.version.is_some() && self.release.is_some()
    }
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
    /// The source package the binary was built from,
    /// when the metadata reports one. `None` is unknown,
    /// never a name guessed from the binary name.
    pub source: Option<SourceIdentity>,
    pub provides: Vec<String>,
    pub requires: Vec<String>,
    pub conflicts: Vec<String>,
    pub obsoletes: Vec<String>,
    pub files: Vec<PackageFile>,
}

/// One repodata metadata checksum as `repomd.xml` states
/// it: the digest algorithm and the hex value a snapshot
/// read verified the metadata against.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct SnapshotChecksum {
    pub algorithm: String,
    pub value: String,
}

impl SnapshotChecksum {
    /// Whether this is checksum material a snapshot read
    /// could have verified against: a known digest
    /// algorithm and a hex value of that digest's length.
    /// Whitespace, garbage or truncated material binds no
    /// snapshot, however it is spelled.
    fn well_formed(&self) -> bool {
        let hex_len = [
            ("md5", 32),
            ("sha1", 40),
            ("sha224", 56),
            ("sha256", 64),
            ("sha384", 96),
            ("sha512", 128),
        ]
        .iter()
        .find(|(algorithm, _)| self.algorithm.eq_ignore_ascii_case(algorithm))
        .map(|(_, len)| *len);
        hex_len == Some(self.value.len()) && self.value.chars().all(|c| c.is_ascii_hexdigit())
    }
}

/// One rpmmd source of a repository snapshot, as identity
/// material: where it is read from, the architecture and
/// archfilter deciding which of its rows the snapshot
/// carries, and its repomd revision and primary/filelists
/// checksums.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct SnapshotSource {
    pub url: String,
    pub arch: Option<String>,
    pub archfilter: Option<String>,
    pub repomd_revision: Option<String>,
    pub primary_checksum: SnapshotChecksum,
    pub filelists_checksum: SnapshotChecksum,
}

/// The identity of one published repository snapshot: the
/// project, repository and architecture it was read for,
/// and every rpmmd source serving it. Two snapshots with
/// the same identity carry the same binaries, so the
/// target index is cached under this identity and a
/// changed identity is a changed snapshot, never a stale
/// index judged as current.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct SnapshotIdentity {
    pub project: String,
    pub repository: String,
    pub arch: String,
    pub sources: Vec<SnapshotSource>,
}

impl SnapshotIdentity {
    /// Whether this identity names `cell`'s target snapshot
    /// and carries checksum material for every source. An
    /// identity for another cell, or with no source or an
    /// empty checksum, binds nothing: the snapshot it names
    /// was not read whole.
    fn binds(&self, cell: &RepoCell) -> bool {
        self.project == cell.project
            && self.repository == cell.repository
            && self.arch == cell.arch
            && !self.sources.is_empty()
            && self.sources.iter().all(|source| {
                !source.url.is_empty()
                    && source.url.trim() == source.url
                    && !source
                        .url
                        .chars()
                        .any(|c| c.is_whitespace() || c.is_control())
                    && source.primary_checksum.well_formed()
                    && source.filelists_checksum.well_formed()
            })
    }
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
    /// The source package the candidate binaries were built
    /// from: the snapshot's source identity, bound
    /// independently of binary names — a dotted maintenance
    /// source, or a source producing only differently named
    /// subpackages, need not emit a binary of its own name.
    pub source_package: String,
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
    /// The identity of the target snapshot, when the read
    /// carried one. The target index is cached under it;
    /// `None` judges the supplied target uncached.
    pub target_identity: Option<SnapshotIdentity>,
    pub candidate: Vec<BinaryPackage>,
    pub target: Vec<BinaryPackage>,
}

/// The `installcheck` outcome over every judged cell in
/// the snapshot. No snapshot at all (`None`, no candidate
/// project named one) reads Unknown, exactly like an
/// empty or unparsable solver result: never Pass.
pub fn installcheck_outcome(cells: Option<&[RepoCell]>) -> CheckOutcome {
    installcheck_outcome_with_cache(cells, SnapshotCache::global())
}

/// The `installcheck` outcome judging target snapshots
/// through `cache`: a cell whose identity the cache holds
/// judges against the cached index, a cell naming a new
/// identity builds and caches its index from the supplied
/// target, and a cell naming an identity with neither a
/// cached index nor a supplied target reads Unknown.
pub fn installcheck_outcome_with_cache(
    cells: Option<&[RepoCell]>,
    cache: &SnapshotCache,
) -> CheckOutcome {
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
    aggregate_cell_verdicts(
        judged
            .iter()
            .map(|cell| (*cell, judge_cell(cell, cache)))
            .collect(),
    )
}

/// The `installcheck` outcome for candidate-only cells
/// whose target snapshots the cache already holds: `Some`
/// when every judged cell names a binding identity with a
/// resident (or in-flight) index, judged against that
/// pinned index with no target supplied; `None` on any
/// cache miss, unbound identity, or no judged cell, so the
/// caller reads the target whole through the merged leaf
/// instead. The indexes are pinned before judging, so an
/// eviction between the cache check and the judge cannot
/// turn a hit into an unread-target Unknown.
pub fn installcheck_outcome_if_cached(cells: &[RepoCell]) -> Option<CheckOutcome> {
    installcheck_outcome_if_cached_with_cache(cells, SnapshotCache::global())
}

fn installcheck_outcome_if_cached_with_cache(
    cells: &[RepoCell],
    cache: &SnapshotCache,
) -> Option<CheckOutcome> {
    let judged: Vec<&RepoCell> = cells.iter().filter(|cell| cell.judged).collect();
    if judged.is_empty() {
        return None;
    }
    let mut pinned = Vec::with_capacity(judged.len());
    for cell in &judged {
        let identity = cell.target_identity.as_ref()?;
        if !identity.binds(cell) {
            return None;
        }
        pinned.push(cache.pinned(identity)?);
    }
    Some(aggregate_cell_verdicts(
        judged
            .iter()
            .zip(pinned)
            .map(|(cell, index)| (*cell, judge_cell_pinned(cell, index)))
            .collect(),
    ))
}

fn aggregate_cell_verdicts(verdicts: Vec<(&RepoCell, CellVerdict)>) -> CheckOutcome {
    let mut failures: Vec<String> = Vec::new();
    let mut unknowns: Vec<String> = Vec::new();
    for (cell, verdict) in verdicts {
        match verdict {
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

/// Whether a merged-repo snapshot is bound to the
/// submission it judges: every cell names the target
/// project and the queried source package, and at least
/// one judged cell carries candidate binaries. Source
/// identity is the cell's `source_package`, never a
/// binary name: a dotted maintenance source or a source
/// producing only differently named subpackages binds
/// exactly as a source emitting its own name does.
pub fn snapshot_bound(cells: &[RepoCell], target_project: &str, source_package: &str) -> bool {
    cells
        .iter()
        .all(|cell| cell.project == target_project && cell.source_package == source_package)
        && cells
            .iter()
            .any(|cell| cell.judged && !cell.candidate.is_empty())
}

/// What a replay case is expected to judge, from evidence
/// outside the judge: a candidate set taken from the
/// published snapshot itself is expected to Pass (the
/// repository it came from passed staging), a planted
/// clash or dropped capability judges Fail, and a
/// shape the snapshot evidence cannot decide judges
/// Unknown. An expected-Pass case the judge Fails on
/// breakage the snapshot already carries is
/// snapshot-broken, counted apart from false positives:
/// the published repository, not the judge, is wrong
/// there.
#[cfg(test)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReplayExpectation {
    Pass,
    Fail,
    Unknown,
}

/// One candidate set replayed against a pinned snapshot.
#[cfg(test)]
#[derive(Debug, Clone)]
pub struct ReplayCase {
    pub name: String,
    pub source_package: String,
    pub candidate: Vec<BinaryPackage>,
    pub expected: ReplayExpectation,
}

/// One replayed case's verdict beside its expectation.
#[cfg(test)]
#[derive(Debug, Clone)]
pub struct ReplayCaseResult {
    pub name: String,
    pub expected: ReplayExpectation,
    pub outcome: CheckOutcome,
    /// The snapshot breakage an expected-Pass Fail rests
    /// on, naming the broken requirement or the verbatim
    /// candidate set: `Some` only for a snapshot-broken
    /// case, never a false positive.
    pub snapshot_broken: Option<String>,
}

/// The candidate-replay report over one pinned snapshot:
/// false positives are expected-Pass cases the judge
/// Fails on breakage the snapshot does not already carry
/// (and expected-Unknown cases it Fails), false
/// negatives are expected-Fail (or expected-Unknown)
/// cases it Passes, snapshot-broken cases are
/// expected-Pass cases it Fails on breakage already in
/// the snapshot, and unproven cases are
/// expected-Pass/Fail cases it cannot decide from the
/// snapshot evidence. Unknown and snapshot-broken are
/// counted apart from both error rates: neither is a
/// false claim by the judge.
#[cfg(test)]
#[derive(Debug, Clone, Default)]
pub struct ReplayReport {
    pub cases: Vec<ReplayCaseResult>,
    pub correct: usize,
    pub false_positives: usize,
    pub false_negatives: usize,
    pub snapshot_broken: usize,
    pub unproven: usize,
    /// Unproven cases by the evidence gap that left them
    /// undecided, so a corpus run names which exemption
    /// shape to pin next instead of one opaque rate.
    pub unproven_by_reason: BTreeMap<&'static str, usize>,
}

/// The co-owned file identity gap, spelled once: the
/// judge's Unknown reason carries it, and
/// `unknown_only_co_owned_identity` reads it back.
const CO_OWNED_IDENTITY_UNKNOWN: &str = "the snapshot carries no per-file identity \
proving the co-owned files identical or different";

/// Whether an Unknown verdict is unproven only on
/// co-owned file identity: every reason part the
/// aggregate joined carries that one gap. A mixed
/// Unknown, or a reason spelling the separator inside a
/// name or path, reads false, so a caller falling
/// through to a merged identity read on this predicate
/// never re-reads for a verdict that read cannot settle.
pub fn unknown_only_co_owned_identity(outcome: &CheckOutcome) -> bool {
    let CheckOutcome::Unknown { reason } = outcome else {
        return false;
    };
    let Some(rest) = reason.strip_prefix("installcheck unproven: ") else {
        return false;
    };
    !rest.is_empty()
        && rest
            .split("; ")
            .all(|part| part.contains(CO_OWNED_IDENTITY_UNKNOWN))
}

/// The evidence gap an unproven replay verdict rests on,
/// read off the judge's reason: co-owned file identity
/// the snapshot does not carry, plausible dropped-output
/// ownership, unparsable capability text or comparison,
/// malformed identity, or anything else.
#[cfg(test)]
fn unproven_reason(outcome: &CheckOutcome) -> &'static str {
    let CheckOutcome::Unknown { reason } = outcome else {
        return "other-unknown";
    };
    if reason.contains(CO_OWNED_IDENTITY_UNKNOWN) {
        "co-owned-file-identity"
    } else if reason.contains("plausible dropped output") {
        "dropped-output-ownership"
    } else if reason.contains("comparison is unparsable")
        || reason.contains("co-installability comparison")
    {
        "unparsable-comparison"
    } else if reason.contains("unparsable") {
        "unparsable-capability-text"
    } else if reason.contains("malformed") {
        "malformed-identity"
    } else {
        "other-unknown"
    }
}

#[cfg(test)]
impl ReplayReport {
    /// False positives over every replayed case.
    pub fn false_positive_rate(&self) -> f64 {
        rate(self.false_positives, self.cases.len())
    }

    /// False negatives over every replayed case.
    pub fn false_negative_rate(&self) -> f64 {
        rate(self.false_negatives, self.cases.len())
    }

    /// Snapshot-broken cases over every replayed case.
    pub fn snapshot_broken_rate(&self) -> f64 {
        rate(self.snapshot_broken, self.cases.len())
    }

    /// Unproven cases over every replayed case.
    pub fn unproven_rate(&self) -> f64 {
        rate(self.unproven, self.cases.len())
    }
}

#[cfg(test)]
fn rate(part: usize, whole: usize) -> f64 {
    if whole == 0 {
        0.0
    } else {
        part as f64 / whole as f64
    }
}

/// The snapshot breakage an expected-Pass Fail rests on,
/// when the breakage pre-exists in the unmodified
/// snapshot: a requirement recorded on a snapshot row
/// and named as a whole unresolved-requirement segment
/// in the Fail reason that nothing in the
/// unmodified snapshot satisfies (judged through the
/// judge's own provider lookup and satisfaction test,
/// co-installability included), or a candidate set
/// that is a verbatim subset of the snapshot rows, so
/// the repository as published already contains the
/// breakage the Fail names - a survivor requirement
/// only a replaced duplicate version satisfied, a
/// co-owned file clash between published rows. A
/// candidate the snapshot does not carry with a missing
/// requirement, or a planted clash, meets neither and
/// stays a false positive. Classification only: the
/// judge outcome is unchanged.
#[cfg(test)]
fn snapshot_broken_reason(
    arch: &str,
    target: &[BinaryPackage],
    index: &TargetIndex,
    case: &ReplayCase,
    outcome: &CheckOutcome,
) -> Option<String> {
    let CheckOutcome::Fail { reason } = outcome else {
        return None;
    };
    let views = index.parsed_views();
    let survivor = vec![true; views.len()];
    let candidate: &[Parsed<'_>] = &[];
    let lookup = ProviderLookup::new(index, candidate, &views, &survivor);
    for view in &views {
        if !arch_in_cell(arch, &view.pkg.arch) || malformed_identity(view.pkg) {
            continue;
        }
        for req in view.requires {
            // Anchor to the judge's unresolved-requirement
            // segment whole: the aggregated reason
            // prefixes each problem with
            // "{repository}/{arch}: " and joins problems
            // with "; ", so the segment is ": {name}
            // requires {cap}, which nothing co-installable
            // in the merged repo provides", ending the
            // reason or before "; ". An unanchored
            // substring masks a candidate Fail whose name,
            // capability or version merely extends the
            // snapshot row's, and the dropped-replacement
            // segment ("..., which the candidate
            // replacement drops ...") never matches: that
            // breakage is the candidate's, not the
            // snapshot's.
            let segment = format!(
                ": {} requires {}, which nothing co-installable in the merged repo provides",
                view.pkg.name,
                req.text()
            );
            let named = reason.match_indices(&segment).any(|(at, _)| {
                let rest = &reason[at + segment.len()..];
                rest.is_empty() || rest.starts_with("; ")
            });
            if !named {
                continue;
            }
            if requirement_satisfied(arch, view, req, &lookup.providers_for(req, false), index)
                == Some(false)
            {
                return Some(format!(
                    "{} requires {}, unsatisfied in the unmodified snapshot",
                    view.pkg.name,
                    req.text()
                ));
            }
        }
    }
    if !case.candidate.is_empty() {
        let mut used = vec![false; target.len()];
        let verbatim = case.candidate.iter().all(|cand| {
            match target
                .iter()
                .enumerate()
                .find(|(at, row)| !used[*at] && *row == cand)
            {
                Some((at, _)) => {
                    used[at] = true;
                    true
                }
                None => false,
            }
        });
        if verbatim {
            return Some(format!(
                "candidate set is verbatim in the snapshot: {reason}"
            ));
        }
    }
    None
}

/// Replay a candidate set against one pinned target
/// snapshot, judging every case through the same cached
/// snapshot index the daemon judges submissions against
/// (built once from `target`, keyed by `identity` when
/// the snapshot read carried one; without an identity
/// each case judges the supplied target uncached). This
/// is the exemption-completeness corpus runner: replay
/// candidates taken from a published Factory snapshot
/// (expected Pass) beside planted clashes (expected
/// Fail) and read the false-positive / false-negative /
/// snapshot-broken / unproven rates off the report,
/// instead of discovering exemption gaps as false gate
/// refusals in live use. An expected-Pass Fail on
/// breakage the snapshot already carries counts
/// snapshot-broken, apart from false positives, so the
/// false-positive rate gates judge regressions only.
#[cfg(test)]
pub fn replay_candidate_set(
    project: &str,
    repository: &str,
    arch: &str,
    identity: Option<SnapshotIdentity>,
    target: Vec<BinaryPackage>,
    cases: &[ReplayCase],
) -> ReplayReport {
    let cache = SnapshotCache::new();
    // Cases judge in parallel over the one cached index:
    // a whole-distro judge pass is seconds of CPU per
    // case, so a sequential corpus run is not usable.
    // Four workers bound the judge working set. The
    // first case judges alone first: it supplies the
    // snapshot the index is built from, and a case with
    // no target of its own reads Unknown until that
    // index is resident.
    let judge = |at: usize, case: &ReplayCase| {
        let cell = RepoCell {
            project: project.to_string(),
            source_package: case.source_package.clone(),
            repository: repository.to_string(),
            arch: arch.to_string(),
            complete: true,
            judged: true,
            target_identity: identity.clone(),
            candidate: case.candidate.clone(),
            target: if identity.is_none() || at == 0 {
                target.clone()
            } else {
                Vec::new()
            },
        };
        installcheck_outcome_with_cache(Some(&[cell]), &cache)
    };
    let workers = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1)
        .min(4)
        .min(cases.len().max(1));
    let first = cases.first().map(|case| judge(0, case));
    let outcomes: Vec<CheckOutcome> = std::thread::scope(|scope| {
        let mut handles = Vec::new();
        for worker in 0..workers {
            let judge = &judge;
            handles.push(scope.spawn(move || {
                cases
                    .iter()
                    .enumerate()
                    .skip(worker + 1)
                    .step_by(workers)
                    .map(|(at, case)| (at, judge(at, case)))
                    .collect::<Vec<_>>()
            }));
        }
        let mut outcomes: Vec<Option<CheckOutcome>> = (0..cases.len()).map(|_| None).collect();
        if let Some(first) = first {
            outcomes[0] = Some(first);
        }
        for handle in handles {
            for (at, outcome) in handle.join().expect("replay worker panicked") {
                outcomes[at] = Some(outcome);
            }
        }
        outcomes
            .into_iter()
            .map(|outcome| outcome.expect("every case judged"))
            .collect()
    });
    let mut report = ReplayReport::default();
    // The unmodified-snapshot index the snapshot-broken
    // classification judges against, built only when an
    // expected-Pass case Fails.
    let mut snapshot_index: Option<TargetIndex> = None;
    for (case, outcome) in cases.iter().zip(outcomes) {
        let snapshot_broken = if matches!(
            (case.expected, &outcome),
            (ReplayExpectation::Pass, CheckOutcome::Fail { .. })
        ) {
            let index =
                snapshot_index.get_or_insert_with(|| TargetIndex::build(None, target.clone()));
            snapshot_broken_reason(arch, &target, index, case, &outcome)
        } else {
            None
        };
        match (case.expected, &outcome) {
            (ReplayExpectation::Pass, CheckOutcome::Pass)
            | (ReplayExpectation::Fail, CheckOutcome::Fail { .. })
            | (ReplayExpectation::Unknown, CheckOutcome::Unknown { .. }) => {
                report.correct += 1;
            }
            (ReplayExpectation::Pass, CheckOutcome::Fail { .. }) if snapshot_broken.is_some() => {
                report.snapshot_broken += 1;
            }
            (ReplayExpectation::Pass, CheckOutcome::Fail { .. })
            | (ReplayExpectation::Unknown, CheckOutcome::Fail { .. }) => {
                report.false_positives += 1;
            }
            (ReplayExpectation::Fail, CheckOutcome::Pass)
            | (ReplayExpectation::Unknown, CheckOutcome::Pass) => {
                report.false_negatives += 1;
            }
            _ => {
                report.unproven += 1;
                *report
                    .unproven_by_reason
                    .entry(unproven_reason(&outcome))
                    .or_default() += 1;
            }
        }
        report.cases.push(ReplayCaseResult {
            name: case.name.clone(),
            expected: case.expected,
            outcome,
            snapshot_broken,
        });
    }
    report
}

enum CellVerdict {
    Pass,
    Fail(Vec<String>),
    Unknown(String),
}

/// One raw capability text with the list it was recorded
/// in. The kind decides which touch set judges it: a
/// provide can hide a replacement or a satisfaction, a
/// conflict or obsolete can hide co-installability, a
/// requirement can hide a broken dependent.
struct RawCap {
    kind: &'static str,
    text: String,
}

/// A binary's capabilities, parsed once. Target caps live
/// in the snapshot index and are reused by every
/// submission judged against that snapshot; candidate
/// caps are parsed per submission.
struct ParsedCaps {
    provides: Vec<Capability>,
    requires: Vec<Requirement>,
    conflicts: Vec<Capability>,
    obsoletes: Vec<Capability>,
    /// Capability strings that did not parse. Empty for
    /// candidate binaries (strict); a target binary may
    /// carry rich dependencies the judge does not solve,
    /// and they only poison the cell when they touch a
    /// capability the candidate replaces, requires or
    /// obsoletes, or hide co-installability.
    unparsable: Vec<RawCap>,
    /// Every raw capability text of a malformed-identity
    /// target binary, plus its name. Its parsed caps are
    /// dropped - malformed evidence satisfies and replaces
    /// nothing - but the raw texts are retained whole so a
    /// requirement on a replaced capability or a provide
    /// of an obsoleted capability named anywhere in the
    /// text still touches the replacement. Empty for a
    /// well-formed identity.
    malformed_caps: Vec<RawCap>,
}

/// A binary with its parsed capabilities, borrowed: the
/// candidate side from the submission, the target side
/// from the snapshot index (`target_idx` names its index
/// row, whose owned files live in the index, not in
/// `pkg.files`).
struct Parsed<'a> {
    pkg: &'a BinaryPackage,
    provides: &'a [Capability],
    requires: &'a [Requirement],
    conflicts: &'a [Capability],
    obsoletes: &'a [Capability],
    unparsable: &'a [RawCap],
    malformed_caps: &'a [RawCap],
    target_idx: Option<usize>,
}

fn parsed_view<'a>(
    pkg: &'a BinaryPackage,
    caps: &'a ParsedCaps,
    target_idx: Option<usize>,
) -> Parsed<'a> {
    Parsed {
        pkg,
        provides: &caps.provides,
        requires: &caps.requires,
        conflicts: &caps.conflicts,
        obsoletes: &caps.obsoletes,
        unparsable: &caps.unparsable,
        malformed_caps: &caps.malformed_caps,
        target_idx,
    }
}

fn parse_one_cap(text: &str, kind: &str) -> Option<Capability> {
    // The recorded otherproviders(/path) form carries a
    // file path inside the group, outside the capability
    // charset; parse that one shape directly so the
    // Conflicts bound below judges it instead of the
    // charset refusing it whole.
    let cap = match Capability::parse(text) {
        Some(cap) => cap,
        None => {
            let mut parts = text.split_whitespace();
            let name = parts.next()?;
            if !name.starts_with("otherproviders(") || !balanced_parens(name) {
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
            Capability {
                name: name.to_string(),
                op,
                evr,
            }
        }
    };
    // A provide is unversioned or an equality; any other
    // operator on a provide is malformed, never a
    // guessed satisfaction.
    if kind == "provides" && !matches!(cap.op, None | Some(CapOp::Equal)) {
        return None;
    }
    // otherproviders(<capability>) is judged only as
    // the recorded unversioned Conflicts form; the same
    // text versioned, malformed, or in any other list
    // is unparsable and fails closed.
    if cap.name.starts_with("otherproviders(")
        && !(kind == "conflicts" && matches!(otherproviders_inner(&cap), Some(Some(_))))
    {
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

fn parse_requirements(pkg: &BinaryPackage) -> Result<Vec<Requirement>, String> {
    let mut reqs = Vec::new();
    for text in &pkg.requires {
        // A rich `and` expands to one plain requirement
        // per side; the recorded text is one entry.
        let parsed = Requirement::parse(text)
            .ok_or_else(|| format!("{}: unparsable requires capability {text:?}", pkg.name))?;
        reqs.extend(parsed);
    }
    Ok(reqs)
}

fn parse_requirements_lenient(list: &[String], unparsable: &mut Vec<RawCap>) -> Vec<Requirement> {
    let mut reqs = Vec::new();
    for text in list {
        match Requirement::parse(text) {
            Some(parsed) => reqs.extend(parsed),
            None => unparsable.push(RawCap {
                kind: "requires",
                text: text.clone(),
            }),
        }
    }
    reqs
}

fn parse_caps_lenient(
    list: &[String],
    kind: &'static str,
    unparsable: &mut Vec<RawCap>,
) -> Vec<Capability> {
    let mut caps = Vec::new();
    for text in list {
        match parse_one_cap(text, kind) {
            Some(cap) => caps.push(cap),
            None => unparsable.push(RawCap {
                kind,
                text: text.clone(),
            }),
        }
    }
    caps
}

/// The whole capability atoms a raw text carries, with
/// their normalized spellings: each whitespace-separated
/// token trimmed of rich-dependency parentheses, boolean
/// keywords and version bounds dropped as separators, and
/// consecutive atoms also joined, so a split spelling
/// (`libfoo.so.1 ()(64bit)`) forms the atom it lexically
/// carries. Matching is whole-atom, never substring: a
/// rich alternative naming `foobar` does not touch a
/// replacement named `foo`, while a control-bearing or
/// charset spelling of the whole atom (`lib/foo.so.1`,
/// `oth/er`) touches through its normalized form, which
/// collapses to the name it lexically carries.
fn cap_text_forms(text: &str) -> (BTreeSet<String>, BTreeSet<String>) {
    let mut atoms: Vec<Option<String>> = Vec::new();
    let mut skip_bound = false;
    for token in text.split_whitespace() {
        let mut token = token;
        while token.len() > 1 && token.starts_with('(') && !token[1..].starts_with(')') {
            token = &token[1..];
        }
        while token.ends_with(')') && token.matches(')').count() > token.matches('(').count() {
            token = &token[..token.len() - 1];
        }
        if token.is_empty() || skip_bound {
            skip_bound = false;
            atoms.push(None);
            continue;
        }
        if matches!(
            token,
            "and" | "or" | "with" | "without" | "if" | "else" | "unless" | "not"
        ) {
            atoms.push(None);
            continue;
        }
        if matches!(token, "<" | "<=" | "=" | ">=" | ">") {
            skip_bound = true;
            atoms.push(None);
            continue;
        }
        // A bound glued to its atom (`foo>=1.0`) still
        // names the atom before the operator.
        let atom = match token.find(['<', '=', '>']) {
            Some(at) if at > 0 => &token[..at],
            Some(_) => {
                atoms.push(None);
                continue;
            }
            None => token,
        };
        if normalized_name(atom).is_empty() {
            // An empty fragment (`()`, `/`) names nothing;
            // dropping it keeps a split spelling's halves
            // adjacent for the join below.
            continue;
        }
        atoms.push(Some(atom.to_string()));
    }
    let mut forms: BTreeSet<String> = BTreeSet::new();
    for (at, atom) in atoms.iter().enumerate() {
        let Some(atom) = atom else { continue };
        forms.insert(atom.clone());
        // Joins of consecutive atoms, bounded: a split
        // spelling is a few fragments, never a whole text.
        let mut joined = atom.clone();
        for next in atoms[at + 1..].iter().take(3) {
            let Some(next) = next else { break };
            joined.push_str(next);
            if joined.len() > 256 {
                break;
            }
            forms.insert(joined.clone());
        }
    }
    // An otherproviders(<capability>) atom names the
    // capability it wraps, so unjudged spellings of it
    // (versioned, or outside Conflicts) still touch
    // the identity they hide co-installability with.
    let inners: Vec<String> = forms
        .iter()
        .filter_map(|form| {
            form.strip_prefix("otherproviders(")
                .and_then(|rest| rest.strip_suffix(')'))
                .filter(|inner| !inner.is_empty() && balanced_parens(inner))
                .map(str::to_string)
        })
        .collect();
    forms.extend(inners);
    let normalized = forms
        .iter()
        .map(|form| normalized_name(form))
        .filter(|form| !form.is_empty())
        .collect();
    (forms, normalized)
}

/// A name set indexed for capability-text touch checks:
/// the exact spellings and their normalized forms, built
/// once per judged cell. Whether raw capability text
/// names any of the set as a whole atom, in exact or
/// normalized spelling, is then a lookup per atom form,
/// never a scan of the set: the replaced-name set carries
/// every file path a replaced binary owns, and rich
/// (unparsable) dependencies are common across a whole
/// repository, so scanning it per survivor capability is
/// quadratic in the repository size.
struct TouchNames {
    exact: HashSet<String>,
    normalized: HashSet<String>,
}

impl TouchNames {
    fn new<'a>(names: impl Iterator<Item = &'a str>) -> Self {
        let mut exact = HashSet::new();
        let mut normalized = HashSet::new();
        for name in names {
            if name.is_empty() {
                continue;
            }
            exact.insert(name.to_string());
            let normalized_name = normalized_name(name);
            if !normalized_name.is_empty() {
                normalized.insert(normalized_name);
            }
        }
        Self { exact, normalized }
    }

    fn touches(&self, text: &str) -> bool {
        let (forms, normalized_forms) = cap_text_forms(text);
        forms.iter().any(|form| self.exact.contains(form))
            || normalized_forms
                .iter()
                .any(|form| self.normalized.contains(form))
    }
}

/// The atom forms of many raw capability texts, unioned
/// once: whether one more text touches any of them, or
/// any of them names one given name, is a lookup instead
/// of a scan of every survivor's raw text per replaced
/// capability or path.
#[derive(Default)]
struct TextForms {
    exact: HashSet<String>,
    normalized: HashSet<String>,
}

impl TextForms {
    fn add_text(&mut self, text: &str) {
        let (forms, normalized_forms) = cap_text_forms(text);
        self.exact.extend(forms);
        self.normalized.extend(normalized_forms);
    }

    /// Whether `text` shares a whole atom with any added
    /// text, exact or normalized: `cap_texts_touch`
    /// against the union.
    fn touches_text(&self, text: &str) -> bool {
        let (forms, normalized_forms) = cap_text_forms(text);
        forms.iter().any(|form| self.exact.contains(form))
            || normalized_forms
                .iter()
                .any(|form| self.normalized.contains(form))
    }

    /// Whether any added text names `name` as a whole
    /// atom, exact or normalized.
    fn touches_name(&self, name: &str) -> bool {
        if name.is_empty() {
            return false;
        }
        if self.exact.contains(name) {
            return true;
        }
        let normalized = normalized_name(name);
        !normalized.is_empty() && self.normalized.contains(&normalized)
    }
}

/// Whether two raw capability texts name a common whole
/// atom, in exact or normalized spelling: a split
/// provide and a rich requirement naming the same
/// capability in any position touch each other, and a
/// longer capability naming a shorter one as a prefix
/// does not.
fn cap_texts_touch(a: &str, b: &str) -> bool {
    let (a_forms, a_normalized) = cap_text_forms(a);
    let (b_forms, b_normalized) = cap_text_forms(b);
    a_forms.iter().any(|form| b_forms.contains(form))
        || a_normalized.iter().any(|form| b_normalized.contains(form))
}

/// The identity names a parsed binary answers to: its
/// name, its parsed provides and its owned file paths -
/// the same three the provide index records, so a
/// conflicts or obsoletes entry naming any of them names
/// the binary. A target binary's paths are reconstructed
/// from the snapshot index, one package at a time.
fn identity_names(parsed: &Parsed<'_>, index: &TargetIndex) -> Vec<String> {
    let mut names = vec![parsed.pkg.name.clone()];
    names.extend(parsed.provides.iter().map(|cap| cap.name.clone()));
    match parsed.target_idx {
        Some(idx) => names.extend(index.pkg_file_paths(idx)),
        None => names.extend(parsed.pkg.files.iter().map(|file| file.path.clone())),
    }
    names
}

/// The parsed conflicts and obsoletes names a binary
/// carries: a provide naming any of them hides whether
/// the two binaries can co-install.
fn conflict_names<'a>(parsed: &'a Parsed<'a>) -> impl Iterator<Item = &'a str> {
    parsed
        .conflicts
        .iter()
        .chain(parsed.obsoletes.iter())
        .flat_map(|cap| {
            // An otherproviders(<capability>) conflict
            // names the capability it wraps as well as
            // its whole spelling.
            let inner = match otherproviders_inner(cap) {
                Some(Some(inner)) => Some(inner),
                _ => None,
            };
            [Some(cap.name.as_str()), inner].into_iter().flatten()
        })
}

/// The shared co-installability text touch for one pair
/// of binaries, both directions: unparsable conflicts or
/// obsoletes text naming the other identity or touching
/// its unparsable provides text, and unparsable provides
/// text naming the other conflict names or touching its
/// unparsable conflicts or obsoletes text. Malformed-
/// identity raw text is not judged here: it satisfies
/// and replaces nothing, and its arms are the deferred
/// touches in judge_cell.
fn co_installability_text_touch(
    a: &Parsed<'_>,
    b: &Parsed<'_>,
    index: &TargetIndex,
    identity_cache: &mut HashMap<usize, TouchNames>,
) -> bool {
    fn direction(
        a: &Parsed<'_>,
        b: &Parsed<'_>,
        index: &TargetIndex,
        identity_cache: &mut HashMap<usize, TouchNames>,
    ) -> bool {
        // The identity set carries every file path `b`
        // owns; it is built once per target row per cell
        // and reused across every pair that row joins,
        // never rebuilt per pair or per raw capability.
        let mut identity: Option<TouchNames> = None;
        let conflicts = TouchNames::new(conflict_names(b));
        for raw in a.unparsable {
            let touched = match raw.kind {
                "conflicts" | "obsoletes" => {
                    let identity = match b.target_idx {
                        Some(idx) => identity_cache.entry(idx).or_insert_with(|| {
                            TouchNames::new(
                                identity_names(b, index).iter().map(|name| name.as_str()),
                            )
                        }),
                        None => identity.get_or_insert_with(|| {
                            TouchNames::new(
                                identity_names(b, index).iter().map(|name| name.as_str()),
                            )
                        }),
                    };
                    identity.touches(&raw.text)
                        || b.unparsable
                            .iter()
                            .filter(|other| other.kind == "provides")
                            .any(|other| cap_texts_touch(&raw.text, &other.text))
                }
                "provides" => {
                    conflicts.touches(&raw.text)
                        || b.unparsable
                            .iter()
                            .filter(|other| matches!(other.kind, "conflicts" | "obsoletes"))
                            .any(|other| cap_texts_touch(&raw.text, &other.text))
                }
                _ => false,
            };
            if touched {
                return true;
            }
        }
        false
    }
    direction(a, b, index, identity_cache) || direction(b, a, index, identity_cache)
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

fn parse_pkg(pkg: &BinaryPackage) -> Result<ParsedCaps, String> {
    parse_pkg_inner(pkg, true)
}

/// Target binaries parse leniently: a rich dependency or
/// other unparsable capability on an unrelated target
/// package does not poison the cell. It is recorded and
/// only matters when it touches a replaced or required
/// capability (see judge_cell).
fn parse_pkg_lenient(pkg: &BinaryPackage) -> ParsedCaps {
    // Lenient parsing never refuses: malformed identity
    // and unparsable text are recorded, not fatal.
    parse_pkg_inner(pkg, false).expect("lenient parse is infallible")
}

fn parse_pkg_inner(pkg: &BinaryPackage, strict: bool) -> Result<ParsedCaps, String> {
    if malformed_identity(pkg) {
        if strict {
            return Err(format!(
                "binary {:?} carries a malformed name, arch or EVR",
                pkg.name
            ));
        }
        // A malformed target binary anywhere in the whole
        // repository does not poison the cell; its parsed
        // caps are dropped and its raw capability texts
        // retained whole, and it only matters if one of
        // them touches the replacement.
        let mut malformed_caps = vec![RawCap {
            kind: "name",
            text: pkg.name.clone(),
        }];
        for (kind, list) in [
            ("provides", &pkg.provides),
            ("requires", &pkg.requires),
            ("conflicts", &pkg.conflicts),
            ("obsoletes", &pkg.obsoletes),
        ] {
            malformed_caps.extend(list.iter().map(|text| RawCap {
                kind,
                text: text.clone(),
            }));
        }
        return Ok(ParsedCaps {
            provides: Vec::new(),
            requires: Vec::new(),
            conflicts: Vec::new(),
            obsoletes: Vec::new(),
            unparsable: Vec::new(),
            malformed_caps,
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
        Ok(ParsedCaps {
            provides: parse_caps(pkg, &pkg.provides, "provides")?,
            requires: parse_requirements(pkg)?,
            conflicts: parse_caps(pkg, &pkg.conflicts, "conflicts")?,
            obsoletes: parse_caps(pkg, &pkg.obsoletes, "obsoletes")?,
            unparsable: Vec::new(),
            malformed_caps: Vec::new(),
        })
    } else {
        let mut unparsable = Vec::new();
        let provides = parse_caps_lenient(&pkg.provides, "provides", &mut unparsable);
        let requires = parse_requirements_lenient(&pkg.requires, &mut unparsable);
        let conflicts = parse_caps_lenient(&pkg.conflicts, "conflicts", &mut unparsable);
        let obsoletes = parse_caps_lenient(&pkg.obsoletes, "obsoletes", &mut unparsable);
        Ok(ParsedCaps {
            provides,
            requires,
            conflicts,
            obsoletes,
            unparsable,
            malformed_caps: Vec::new(),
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

/// Whether `arch` is installable in a cell of
/// `cell_arch`: the cell arch itself, `noarch`, or a
/// compat arch of the cell (the shared compat table).
fn arch_in_cell(cell_arch: &str, arch: &str) -> bool {
    arch == cell_arch || arch == "noarch" || compat_host(arch) == Some(cell_arch)
}

/// Whether a binary's arch is a well-formed foreign or
/// source arch for the cell: readable evidence that it is
/// not installable here, so its capability text, files
/// and requirements are not this cell's. A malformed arch
/// spelling is not foreign; it touches where the rest of
/// the evidence touches.
fn foreign_arch(cell_arch: &str, pkg: &BinaryPackage) -> bool {
    !malformed_arch(&pkg.arch) && !arch_in_cell(cell_arch, &pkg.arch)
}

/// Provider lookup over one judged cell: the candidate
/// side indexed per submission (it is small), the target
/// side answered from the snapshot index - provides and
/// the implicit self-provide by name, owned file paths
/// by the dir-interned file array - filtered to survivors
/// for the merged set and unfiltered for the target set
/// as it stood before the candidate. Malformed-identity
/// target evidence satisfies nothing and is in neither
/// index, exactly as the provide index recorded it.
struct ProviderLookup<'a> {
    index: &'a TargetIndex,
    candidate: &'a [Parsed<'a>],
    target: &'a [Parsed<'a>],
    survivor: &'a [bool],
    candidate_provides: HashMap<String, Vec<(usize, Capability)>>,
}

impl<'a> ProviderLookup<'a> {
    fn new(
        index: &'a TargetIndex,
        candidate: &'a [Parsed<'a>],
        target: &'a [Parsed<'a>],
        survivor: &'a [bool],
    ) -> Self {
        let mut candidate_provides: HashMap<String, Vec<(usize, Capability)>> = HashMap::new();
        for (at, parsed) in candidate.iter().enumerate() {
            for cap in parsed.provides {
                candidate_provides
                    .entry(cap.name.clone())
                    .or_default()
                    .push((at, cap.clone()));
            }
            candidate_provides
                .entry(parsed.pkg.name.clone())
                .or_default()
                .push((
                    at,
                    Capability {
                        name: parsed.pkg.name.clone(),
                        op: Some(CapOp::Equal),
                        evr: Some(parsed.pkg.evr.clone()),
                    },
                ));
            for file in &parsed.pkg.files {
                candidate_provides
                    .entry(file.path.clone())
                    .or_default()
                    .push((
                        at,
                        Capability {
                            name: file.path.clone(),
                            op: None,
                            evr: None,
                        },
                    ));
            }
        }
        Self {
            index,
            candidate,
            target,
            survivor,
            candidate_provides,
        }
    }

    /// Every provider of `name` in the merged set
    /// (`merged`) or in the target set before the
    /// candidate. A file requirement is satisfied by the
    /// package that owns the path, candidate and target
    /// alike.
    fn providers(&self, name: &str, merged: bool) -> Vec<(&'a Parsed<'a>, Capability)> {
        let mut providers = Vec::new();
        if merged && let Some(entries) = self.candidate_provides.get(name) {
            providers.extend(
                entries
                    .iter()
                    .map(|(at, cap)| (&self.candidate[*at], cap.clone())),
            );
        }
        if let Some(entries) = self.index.provides.get(name) {
            for (idx, cap_at) in entries {
                let idx = *idx as usize;
                if merged && !self.survivor[idx] {
                    continue;
                }
                let cap = match cap_at {
                    Some(cap_at) => self.index.caps[idx].provides[*cap_at as usize].clone(),
                    None => Capability {
                        name: self.index.binaries[idx].name.clone(),
                        op: Some(CapOp::Equal),
                        evr: Some(self.index.binaries[idx].evr.clone()),
                    },
                };
                providers.push((&self.target[idx], cap));
            }
        }
        for entry in self.index.files_for_path(name) {
            let idx = entry.pkg as usize;
            if merged && !self.survivor[idx] {
                continue;
            }
            if malformed_identity(&self.index.binaries[idx]) {
                continue;
            }
            providers.push((
                &self.target[idx],
                Capability {
                    name: name.to_string(),
                    op: None,
                    evr: None,
                },
            ));
        }
        providers
    }

    /// Every provider of any name `req` names, in the
    /// merged set (`merged`) or the target set before
    /// the candidate: an alternatives requirement
    /// resolves through a provider of any alternative,
    /// a `with` requirement through a provider of both
    /// sides, and a conditional's trigger presence and
    /// else branch are judged over their providers, so
    /// the lookup unions its names (grouping by binary
    /// downstream merges a provider of two names into
    /// one entry).
    fn providers_for(&self, req: &Requirement, merged: bool) -> Vec<(&'a Parsed<'a>, Capability)> {
        let mut seen: Vec<&str> = Vec::new();
        let mut providers = Vec::new();
        for cap in req.caps() {
            if !seen.contains(&cap.name.as_str()) {
                seen.push(cap.name.as_str());
                providers.extend(self.providers(&cap.name, merged));
            }
        }
        providers
    }
}

/// Provider entries grouped by binary, first-seen
/// order: a `with` requirement's sides must be
/// satisfied by one provider binary together, never
/// split across two providers. Indexed by
/// binary pointer so grouping a ubiquitous name's
/// provider list stays linear.
fn group_providers<'p, 'a>(
    providers: &[(&'p Parsed<'a>, Capability)],
) -> Vec<(&'p Parsed<'a>, Vec<Capability>)> {
    let mut grouped: Vec<(&Parsed<'_>, Vec<Capability>)> = Vec::new();
    let mut at: HashMap<*const Parsed<'_>, usize> = HashMap::new();
    for (provider, cap) in providers {
        match at.get(&(*provider as *const Parsed<'_>)) {
            Some(&idx) => grouped[idx].1.push(cap.clone()),
            None => {
                at.insert(*provider as *const Parsed<'_>, grouped.len());
                grouped.push((provider, vec![cap.clone()]));
            }
        }
    }
    grouped
}

/// Whether `requirer`'s requirement resolves in the
/// judged set. A conditional `(required if trigger)`
/// resolves when its required capability resolves
/// through a co-installable provider, whatever the
/// trigger, or when no provider of the trigger exists
/// in the judged set, so it cannot fire; it fails
/// proven only when the required capability is proven
/// unresolvable and the trigger definitely fires: the
/// requirer itself satisfies the trigger, or the
/// candidate replacement does against a survivor
/// requirer (the replacement is what the judged
/// transaction installs beside the survivor; a sibling
/// candidate output is not definitely installed beside
/// a candidate requirer, and a trigger provider merely
/// existing in the repository is not definitely
/// installed beside anyone). An else branch
/// `(required if trigger else fallback)` is the
/// requirement when the trigger cannot fire and the
/// required capability is the requirement when the
/// trigger definitely fires; between those, both
/// branches resolving resolves it and both branches
/// proven unresolvable fails it proven, whichever
/// branch the trigger's presence makes operative.
/// Every other conditional reading is Unknown, never
/// a guessed verdict. The alternatives judgement
/// itself is `alternatives_satisfied`.
fn requirement_satisfied(
    cell_arch: &str,
    requirer: &Parsed<'_>,
    req: &Requirement,
    providers: &[(&Parsed<'_>, Capability)],
    index: &TargetIndex,
) -> Option<bool> {
    if req.trigger.is_none() {
        return alternatives_satisfied(cell_arch, requirer, req, providers, index);
    }
    let required = alternatives_satisfied(cell_arch, requirer, req, providers, index);
    let fallback = req.else_required.as_ref().map(|cap| {
        alternatives_satisfied(
            cell_arch,
            requirer,
            &Requirement::plain(cap.clone()),
            providers,
            index,
        )
    });
    match fallback {
        None if required == Some(true) => return Some(true),
        Some(fallback) if required == Some(true) && fallback == Some(true) => {
            return Some(true);
        }
        _ => {}
    }
    let grouped = group_providers(providers);
    if conditional_trigger_absent(cell_arch, req, &grouped) {
        // No trigger provider can fire: a plain
        // conditional resolves vacuously, an else
        // requirement reads its fallback branch alone.
        return fallback.unwrap_or(Some(true));
    }
    if conditional_trigger_definite(cell_arch, requirer, req, &grouped) {
        // The trigger definitely fires: the required
        // branch alone judges, fallback or not.
        return required;
    }
    if required == Some(false) && fallback == Some(Some(false)) {
        return Some(false);
    }
    None
}

/// Whether a conditional requirement's trigger
/// definitely fires beside `requirer`: the requirer
/// itself satisfies the trigger, or the candidate
/// replacement does against a survivor requirer (the
/// replacement is what the judged transaction
/// installs beside the survivor; a sibling candidate
/// output is not definitely installed beside a
/// candidate requirer, and a trigger provider merely
/// existing in the repository is not definitely
/// installed beside anyone). The provider entries are
/// the requirement's own lookup, which unions the
/// trigger name, grouped by binary.
fn conditional_trigger_definite(
    cell_arch: &str,
    requirer: &Parsed<'_>,
    req: &Requirement,
    grouped: &[(&Parsed<'_>, Vec<Capability>)],
) -> bool {
    let Some(trigger) = &req.trigger else {
        return false;
    };
    grouped.iter().any(|(provider, caps)| {
        arch_in_cell(cell_arch, &provider.pkg.arch)
            && (std::ptr::eq(*provider, requirer)
                || (requirer.target_idx.is_some() && provider.target_idx.is_none()))
            && caps
                .iter()
                .any(|cap| trigger.satisfied_by(cap) == Some(true))
    })
}

/// Whether a conditional requirement's trigger provably
/// cannot fire in the judged set: no provider in the
/// cell satisfies it and no trigger comparison is
/// unparsable. A non-conditional requirement has no
/// trigger to be absent. The provider entries are the
/// requirement's own lookup, which unions the trigger
/// name, grouped by binary.
fn conditional_trigger_absent(
    cell_arch: &str,
    req: &Requirement,
    grouped: &[(&Parsed<'_>, Vec<Capability>)],
) -> bool {
    let Some(trigger) = &req.trigger else {
        return false;
    };
    grouped.iter().all(|(provider, caps)| {
        !arch_in_cell(cell_arch, &provider.pkg.arch)
            || caps
                .iter()
                .all(|cap| trigger.satisfied_by(cap) == Some(false))
    })
}

/// Whether `requirer`'s requirement alternatives resolve
/// through a provider it can co-install with (or
/// itself). A sole
/// provider that conflicts with or obsoletes the requirer
/// does not make the requirement installable. A provider
/// from the candidate set itself is a sibling output of
/// the same source build: an intra-source requirement
/// still takes the version test, and skips only the
/// obsoletes half of co-installability, whose published
/// shape the snapshot replay carries (a dictionary
/// sibling requiring the base package that obsoletes a
/// virtual provide the sibling carries; a `-lang`
/// sibling's base-name equality against the sibling's
/// unversioned alias already satisfies by name). An
/// explicit Conflicts between siblings is not that
/// shape and still refuses. Sibling consistency beyond
/// that is the build's and staging's evidence; the
/// candidate against the target stays strict.
fn alternatives_satisfied(
    cell_arch: &str,
    requirer: &Parsed<'_>,
    req: &Requirement,
    providers: &[(&Parsed<'_>, Capability)],
    index: &TargetIndex,
) -> Option<bool> {
    let grouped = group_providers(providers);
    let mut unknown = false;
    for (provider, caps) in &grouped {
        if !std::ptr::eq(*provider, requirer) && !arch_in_cell(cell_arch, &provider.pkg.arch) {
            continue;
        }
        match req.satisfied_by_provider(caps) {
            Some(true) => {
                if std::ptr::eq(*provider, requirer) {
                    return Some(true);
                }
                if requirer.target_idx.is_none() && provider.target_idx.is_none() {
                    // Sibling outputs: obsoletes between them
                    // is the recorded dictionary shape, but
                    // an explicit Conflicts either way is
                    // not. Unparsable conflicts text is
                    // unknown, never a guessed pass.
                    let mut conflict_unknown = false;
                    let mut conflicts = false;
                    for (caps, owner, other) in [
                        (&requirer.conflicts, requirer, *provider),
                        (&provider.conflicts, *provider, requirer),
                    ] {
                        for conflict_cap in caps.iter() {
                            match cap_names(owner, conflict_cap, other, index) {
                                Some(true) => conflicts = true,
                                Some(false) => {}
                                None => conflict_unknown = true,
                            }
                        }
                    }
                    if conflicts {
                        continue;
                    }
                    if conflict_unknown {
                        unknown = true;
                        continue;
                    }
                    return Some(true);
                }
                match co_installable(requirer, provider, index) {
                    Some(true) => return Some(true),
                    Some(false) => {}
                    None => unknown = true,
                }
            }
            Some(false) => {}
            None => unknown = true,
        }
    }
    if unknown { None } else { Some(false) }
}

/// The capability an `otherproviders(<capability>)`
/// entry names: `None` when `cap` is not that shape,
/// `Some(None)` when the shape is unjudged (versioned,
/// empty, nested, or carrying whitespace or control
/// material), and `Some(Some(inner))` for the recorded
/// unversioned form. The inner text is a capability
/// name as recorded - a plain name, a parenthesised
/// generator name, or a file path.
fn otherproviders_inner(cap: &Capability) -> Option<Option<&str>> {
    let inner = cap
        .name
        .strip_prefix("otherproviders(")?
        .strip_suffix(')')?;
    if cap.op.is_some()
        || cap.evr.is_some()
        || inner.is_empty()
        || inner.starts_with("otherproviders(")
        || inner.chars().any(|c| c.is_whitespace() || c.is_control())
        || !balanced_parens(inner)
    {
        return Some(None);
    }
    Some(Some(inner))
}

/// Whether `cap` (a conflicts/obsoletes entry of
/// `owner`) names `other`: by package name with the
/// version test against the other's EVR, by a provide
/// the other carries, or - for the recorded
/// `Conflicts: otherproviders(<capability>)` form -
/// by the other being a different package providing
/// the named capability, by name, by a parsed or
/// recorded provide, or by owning the named file.
/// `None` when a version comparison that could name
/// it is unparsable, or the otherproviders shape is
/// unjudged.
fn cap_names(
    owner: &Parsed<'_>,
    cap: &Capability,
    other: &Parsed<'_>,
    index: &TargetIndex,
) -> Option<bool> {
    if let Some(inner) = otherproviders_inner(cap) {
        let inner = inner?;
        if owner.pkg.name == other.pkg.name {
            return Some(false);
        }
        if other.pkg.name == inner
            || other.provides.iter().any(|provide| provide.name == inner)
            || other
                .unparsable
                .iter()
                .chain(other.malformed_caps.iter())
                .any(|raw| {
                    raw.kind == "provides" && raw.text.split_whitespace().next() == Some(inner)
                })
        {
            return Some(true);
        }
        if inner.starts_with('/') {
            let owns = match other.target_idx {
                Some(idx) => index.owns_path(idx, inner),
                None => other.pkg.files.iter().any(|file| file.path == inner),
            };
            if owns {
                return Some(true);
            }
        }
        return Some(false);
    }
    let self_cap = Capability {
        name: other.pkg.name.clone(),
        op: Some(CapOp::Equal),
        evr: Some(other.pkg.evr.clone()),
    };
    let mut unknown = false;
    let mut judge = |result: Option<bool>| match result {
        Some(true) => true,
        Some(false) => false,
        None => {
            unknown = true;
            false
        }
    };
    let file_cap = Capability {
        name: cap.name.clone(),
        op: None,
        evr: None,
    };
    let owns_named_file = match other.target_idx {
        // One index lookup, never a scan of the target
        // binary's files: this runs per target binary
        // against every candidate obsolete.
        Some(idx) => index.owns_path(idx, &cap.name) && judge(cap.satisfied_by(&file_cap)),
        None => other
            .pkg
            .files
            .iter()
            .any(|file| file.path == cap.name && judge(cap.satisfied_by(&file_cap))),
    };
    if (cap.name == other.pkg.name && judge(cap.satisfied_by(&self_cap)))
        || other.provides.iter().any(|p| judge(cap.satisfied_by(p)))
        || owns_named_file
    {
        return Some(true);
    }
    if unknown { None } else { Some(false) }
}

/// Whether two packages can co-install: neither conflicts
/// with nor obsoletes the other. `None` when a naming
/// comparison is unparsable and none proves a clash.
fn co_installable(a: &Parsed<'_>, b: &Parsed<'_>, index: &TargetIndex) -> Option<bool> {
    let mut unknown = false;
    for cap in a.conflicts.iter().chain(a.obsoletes.iter()) {
        match cap_names(a, cap, b, index) {
            Some(true) => return Some(false),
            Some(false) => {}
            None => unknown = true,
        }
    }
    for cap in b.conflicts.iter().chain(b.obsoletes.iter()) {
        match cap_names(b, cap, a, index) {
            Some(true) => return Some(false),
            Some(false) => {}
            None => unknown = true,
        }
    }
    if unknown { None } else { Some(true) }
}

/// One owned file in the snapshot index: the interned
/// directory, the interned basename (offset and length
/// into the basename arena), the owning binary row, and
/// the directory/ghost kind. Per-file digest, link
/// target, mode and owner ride in a sparse side table
/// (`meta`), present only where the source reported one:
/// repodata reports none, so a whole-distro index carries
/// no per-file strings at all.
#[derive(Debug, Clone, Copy)]
struct FileEntry {
    dir: u32,
    base_off: u32,
    base_len: u32,
    pkg: u32,
    meta: u32,
    is_dir: bool,
    ghost: bool,
}

/// The sparse per-file metadata a source reported beyond
/// kind: digest, link target, mode, owner.
struct FileMeta {
    digest: Option<Box<str>>,
    link_target: Option<Box<str>>,
    mode: Option<Box<str>>,
    owner: Option<Box<str>>,
}

/// The whole target repository, indexed once per snapshot
/// identity: binaries with their files moved into the
/// dir-interned sorted file array, capabilities parsed
/// once, provides name-indexed. A candidate path, file
/// requirement or obsolete naming a path is a lookup in
/// this index, never a rescan of the distro; the only
/// per-submission target scans left are over capability
/// lists (one row per binary), never over owned files.
struct TargetIndex {
    identity: Option<SnapshotIdentity>,
    binaries: Vec<BinaryPackage>,
    caps: Vec<ParsedCaps>,
    /// Provide name to (binary row, provide row); a `None`
    /// provide row is the implicit self-provide at the
    /// binary's EVR. Malformed-identity binaries are
    /// absent: their evidence satisfies nothing.
    provides: HashMap<String, Vec<(u32, Option<u32>)>>,
    dirs: Vec<String>,
    dir_ids: HashMap<String, u32>,
    basenames: String,
    /// Every owned file, sorted by (directory, basename,
    /// owner): one binary-search range per path.
    files: Vec<FileEntry>,
    metas: Vec<FileMeta>,
    /// File entry indices grouped by owner row, in the
    /// order the snapshot recorded them, with each row's
    /// range: one package's paths without a distro scan.
    files_by_pkg: Vec<u32>,
    pkg_file_ranges: Vec<(u32, u32)>,
    /// Paths spelled so they only lexically name another
    /// path, keyed by the path they name: the malformed-
    /// spelling touch arms look candidate and required
    /// paths up here instead of scanning every file.
    normalized_files: HashMap<String, Vec<u32>>,
}

impl TargetIndex {
    fn build(identity: Option<SnapshotIdentity>, mut binaries: Vec<BinaryPackage>) -> Self {
        let caps: Vec<ParsedCaps> = binaries.iter().map(parse_pkg_lenient).collect();
        let mut provides: HashMap<String, Vec<(u32, Option<u32>)>> = HashMap::new();
        for (idx, pkg) in binaries.iter().enumerate() {
            if malformed_identity(pkg) {
                continue;
            }
            for (cap_at, cap) in caps[idx].provides.iter().enumerate() {
                provides
                    .entry(cap.name.clone())
                    .or_default()
                    .push((idx as u32, Some(cap_at as u32)));
            }
            provides
                .entry(pkg.name.clone())
                .or_default()
                .push((idx as u32, None));
        }
        // The parsed capabilities (and the recorded
        // unparsable/malformed raw texts) are what the
        // judge reads; the raw lists duplicate them string
        // for string in every resident index.
        for pkg in &mut binaries {
            std::mem::take(&mut pkg.provides);
            std::mem::take(&mut pkg.requires);
            std::mem::take(&mut pkg.conflicts);
            std::mem::take(&mut pkg.obsoletes);
        }
        let mut dirs: Vec<String> = Vec::new();
        let mut dir_ids: HashMap<String, u32> = HashMap::new();
        let mut basenames = String::new();
        let mut basename_ids: HashMap<String, (u32, u32)> = HashMap::new();
        let mut files: Vec<FileEntry> = Vec::new();
        let mut metas: Vec<FileMeta> = Vec::new();
        let mut normalized_files: HashMap<String, Vec<u32>> = HashMap::new();
        let mut files_by_pkg: Vec<u32> = Vec::new();
        let mut pkg_file_ranges: Vec<(u32, u32)> = Vec::with_capacity(binaries.len());
        for (idx, pkg) in binaries.iter_mut().enumerate() {
            let start = files_by_pkg.len() as u32;
            for file in std::mem::take(&mut pkg.files) {
                let (dir, base) = split_path(&file.path);
                let dir_id = match dir_ids.get(dir) {
                    Some(id) => *id,
                    None => {
                        let id = dirs.len() as u32;
                        dirs.push(dir.to_string());
                        dir_ids.insert(dir.to_string(), id);
                        id
                    }
                };
                let (base_off, base_len) = match basename_ids.get(base) {
                    Some(span) => *span,
                    None => {
                        let span = (basenames.len() as u32, base.len() as u32);
                        basenames.push_str(base);
                        basename_ids.insert(base.to_string(), span);
                        span
                    }
                };
                let meta = if file.digest.is_some()
                    || file.link_target.is_some()
                    || file.mode.is_some()
                    || file.owner.is_some()
                {
                    metas.push(FileMeta {
                        digest: file.digest.map(|value| value.into_boxed_str()),
                        link_target: file.link_target.map(|value| value.into_boxed_str()),
                        mode: file.mode.map(|value| value.into_boxed_str()),
                        owner: file.owner.map(|value| value.into_boxed_str()),
                    });
                    (metas.len() - 1) as u32
                } else {
                    u32::MAX
                };
                let entry_at = files.len() as u32;
                if !path_spelling_clean(&file.path) {
                    let normalized = normalized_path(&file.path);
                    if normalized != file.path {
                        normalized_files
                            .entry(normalized)
                            .or_default()
                            .push(entry_at);
                    }
                }
                files.push(FileEntry {
                    dir: dir_id,
                    base_off,
                    base_len,
                    pkg: idx as u32,
                    meta,
                    is_dir: file.is_dir,
                    ghost: file.ghost,
                });
                files_by_pkg.push(entry_at);
            }
            pkg_file_ranges.push((start, files_by_pkg.len() as u32));
        }
        // Sort a permutation, then apply it: entry indices
        // in `files_by_pkg` and `normalized_files` name
        // positions in the sorted array.
        let mut order: Vec<u32> = (0..files.len() as u32).collect();
        order.sort_by(|a, b| {
            let (a, b) = (&files[*a as usize], &files[*b as usize]);
            (a.dir, basename_of(&basenames, a), a.pkg).cmp(&(
                b.dir,
                basename_of(&basenames, b),
                b.pkg,
            ))
        });
        let mut position = vec![0u32; files.len()];
        let mut sorted = Vec::with_capacity(files.len());
        for (at, old) in order.iter().enumerate() {
            position[*old as usize] = at as u32;
            sorted.push(files[*old as usize]);
        }
        for at in files_by_pkg.iter_mut() {
            *at = position[*at as usize];
        }
        for entries in normalized_files.values_mut() {
            for at in entries.iter_mut() {
                *at = position[*at as usize];
            }
        }
        Self {
            identity,
            binaries,
            caps,
            provides,
            dirs,
            dir_ids,
            basenames,
            files: sorted,
            metas,
            files_by_pkg,
            pkg_file_ranges,
            normalized_files,
        }
    }

    fn parsed_views(&self) -> Vec<Parsed<'_>> {
        self.binaries
            .iter()
            .enumerate()
            .map(|(idx, pkg)| parsed_view(pkg, &self.caps[idx], Some(idx)))
            .collect()
    }

    fn basename(&self, entry: &FileEntry) -> &str {
        basename_of(&self.basenames, entry)
    }

    fn entry_path(&self, entry: &FileEntry) -> String {
        let mut path = self.dirs[entry.dir as usize].clone();
        path.push_str(self.basename(entry));
        path
    }

    fn entry_file(&self, entry: &FileEntry) -> PackageFile {
        let meta = (entry.meta != u32::MAX).then(|| &self.metas[entry.meta as usize]);
        PackageFile {
            path: self.entry_path(entry),
            is_dir: entry.is_dir,
            ghost: entry.ghost,
            digest: meta.and_then(|meta| meta.digest.as_deref().map(str::to_string)),
            link_target: meta.and_then(|meta| meta.link_target.as_deref().map(str::to_string)),
            mode: meta.and_then(|meta| meta.mode.as_deref().map(str::to_string)),
            owner: meta.and_then(|meta| meta.owner.as_deref().map(str::to_string)),
        }
    }

    /// Every entry owning exactly `path`: one binary
    /// search over the sorted file array.
    fn files_for_path(&self, path: &str) -> &[FileEntry] {
        let (dir, base) = split_path(path);
        let Some(dir_id) = self.dir_ids.get(dir) else {
            return &[];
        };
        let start = self
            .files
            .partition_point(|entry| (entry.dir, self.basename(entry)) < (*dir_id, base));
        let end = self
            .files
            .partition_point(|entry| (entry.dir, self.basename(entry)) <= (*dir_id, base));
        &self.files[start..end]
    }

    fn owns_path(&self, idx: usize, path: &str) -> bool {
        self.files_for_path(path)
            .iter()
            .any(|entry| entry.pkg as usize == idx)
    }

    fn pkg_file_paths(&self, idx: usize) -> Vec<String> {
        let (start, end) = self.pkg_file_ranges[idx];
        self.files_by_pkg[start as usize..end as usize]
            .iter()
            .map(|at| self.entry_path(&self.files[*at as usize]))
            .collect()
    }

    /// Entries whose recorded spelling only lexically
    /// names `normalized`.
    fn normalized_entries(&self, normalized: &str) -> &[u32] {
        self.normalized_files
            .get(normalized)
            .map(|entries| entries.as_slice())
            .unwrap_or(&[])
    }

    /// Resident bytes the index accounts for, for the
    /// scale measurement: every resident structure - file
    /// array and owner grouping, interned directories and
    /// basenames (and the directory lookup duplicating
    /// them), binary rows with their recorded source
    /// identities, parsed capabilities with their
    /// recorded raw texts, the provides name index,
    /// normalized-spelling index, per-file metadata and
    /// the identity. String and map overhead is counted
    /// at a flat per-entry allowance; allocator rounding
    /// is not.
    #[cfg(test)]
    fn index_bytes(&self) -> usize {
        fn string_bytes(value: &str) -> usize {
            value.len() + 24
        }
        fn cap_bytes(cap: &Capability) -> usize {
            string_bytes(&cap.name)
                + cap.evr.as_deref().map_or(0, string_bytes)
                + std::mem::size_of::<Capability>()
        }
        fn raw_bytes(raw: &RawCap) -> usize {
            string_bytes(&raw.text) + std::mem::size_of::<RawCap>()
        }
        let binaries: usize = self
            .binaries
            .iter()
            .map(|pkg| {
                std::mem::size_of::<BinaryPackage>()
                    + string_bytes(&pkg.name)
                    + string_bytes(&pkg.arch)
                    + string_bytes(&pkg.evr)
                    + pkg.source.as_ref().map_or(0, |source| {
                        string_bytes(&source.name)
                            + source.version.as_deref().map_or(0, string_bytes)
                            + source.release.as_deref().map_or(0, string_bytes)
                    })
            })
            .sum();
        let caps: usize = self
            .caps
            .iter()
            .map(|caps| {
                std::mem::size_of::<ParsedCaps>()
                    + caps.provides.iter().map(cap_bytes).sum::<usize>()
                    + caps
                        .requires
                        .iter()
                        .flat_map(|req| req.alternatives.iter().flatten())
                        .map(cap_bytes)
                        .sum::<usize>()
                    + caps.conflicts.iter().map(cap_bytes).sum::<usize>()
                    + caps.obsoletes.iter().map(cap_bytes).sum::<usize>()
                    + caps.unparsable.iter().map(raw_bytes).sum::<usize>()
                    + caps.malformed_caps.iter().map(raw_bytes).sum::<usize>()
            })
            .sum();
        let provides: usize = self
            .provides
            .iter()
            .map(|(name, rows)| {
                string_bytes(name)
                    + 24
                    + rows.capacity() * std::mem::size_of::<(u32, Option<u32>)>()
            })
            .sum();
        let normalized: usize = self
            .normalized_files
            .iter()
            .map(|(path, rows)| string_bytes(path) + 24 + rows.capacity() * 4)
            .sum();
        let metas: usize = self
            .metas
            .iter()
            .map(|meta| {
                std::mem::size_of::<FileMeta>()
                    + [&meta.digest, &meta.link_target, &meta.mode, &meta.owner]
                        .iter()
                        .filter_map(|value| value.as_deref())
                        .map(string_bytes)
                        .sum::<usize>()
            })
            .sum();
        let identity = self.identity.as_ref().map_or(0, |identity| {
            string_bytes(&identity.project)
                + string_bytes(&identity.repository)
                + string_bytes(&identity.arch)
                + identity
                    .sources
                    .iter()
                    .map(|source| {
                        string_bytes(&source.url)
                            + source.arch.as_deref().map_or(0, string_bytes)
                            + source.archfilter.as_deref().map_or(0, string_bytes)
                            + source.repomd_revision.as_deref().map_or(0, string_bytes)
                            + string_bytes(&source.primary_checksum.algorithm)
                            + string_bytes(&source.primary_checksum.value)
                            + string_bytes(&source.filelists_checksum.algorithm)
                            + string_bytes(&source.filelists_checksum.value)
                    })
                    .sum::<usize>()
        });
        self.files.capacity() * std::mem::size_of::<FileEntry>()
            + self.files_by_pkg.capacity() * std::mem::size_of::<u32>()
            + self.pkg_file_ranges.capacity() * std::mem::size_of::<(u32, u32)>()
            + self.basenames.capacity()
            + self.dirs.iter().map(|dir| string_bytes(dir)).sum::<usize>()
            + self
                .dir_ids
                .keys()
                .map(|dir| string_bytes(dir) + 24)
                .sum::<usize>()
            + binaries
            + caps
            + provides
            + normalized
            + metas
            + identity
    }
}

fn basename_of<'a>(basenames: &'a str, entry: &FileEntry) -> &'a str {
    &basenames[entry.base_off as usize..(entry.base_off + entry.base_len) as usize]
}

/// A path split into its directory prefix (through the
/// final `/`, empty for a relative spelling) and its
/// basename: the pair the file array interns and sorts
/// by, reconstructing the recorded spelling exactly.
fn split_path(path: &str) -> (&str, &str) {
    match path.rfind('/') {
        Some(at) => path.split_at(at + 1),
        None => ("", path),
    }
}

/// Whether `normalized_path` is the identity on `path`:
/// an absolute spelling with no empty, `.` or `..`
/// segment, no trailing slash past the root, and no
/// control character. The index only normalizes
/// spellings this rejects.
fn path_spelling_clean(path: &str) -> bool {
    path.starts_with('/')
        && (path == "/" || !path.ends_with('/'))
        && !path.contains("//")
        && !path.contains("/./")
        && !path.ends_with("/.")
        && !path.contains("/../")
        && !path.ends_with("/..")
        && !path.chars().any(|c| c.is_control())
}

/// How many judged-cell snapshot indexes stay resident.
/// Judged cells are the Factory architectures and a
/// maintenance repository; anything beyond is evicted
/// least-recently-used and rebuilt on its next submission,
/// never judged stale.
const MAX_CACHED_SNAPSHOTS: usize = 4;

/// The bounded snapshot-index cache: one index per
/// snapshot identity, built once and reused by every
/// submission judged against that snapshot.
pub struct SnapshotCache {
    inner: Mutex<SnapshotCacheInner>,
    /// Signalled when an in-flight build lands (or is
    /// abandoned), so submissions naming the same new
    /// identity wait for the one build instead of each
    /// building a whole-distro index of their own.
    built: Condvar,
}

struct SnapshotCacheInner {
    /// Least-recently-used first.
    entries: Vec<Arc<TargetIndex>>,
    /// Identities with a build in flight outside the lock.
    building: Vec<SnapshotIdentity>,
    /// Most builds ever in flight at once, for tests.
    #[cfg(test)]
    max_building: usize,
    builds: u64,
    hits: u64,
}

/// Removes an in-flight identity and wakes its waiters
/// when dropped armed: a build that panics must not leave
/// later submissions waiting on an index that will never
/// land. Disarmed once the built index is resident.
struct BuildingGuard<'a> {
    cache: &'a SnapshotCache,
    identity: Option<SnapshotIdentity>,
}

impl Drop for BuildingGuard<'_> {
    fn drop(&mut self) {
        if let Some(identity) = &self.identity {
            let mut inner = self.cache.lock();
            inner.building.retain(|building| building != identity);
            drop(inner);
            self.cache.built.notify_all();
        }
    }
}

impl SnapshotCache {
    pub fn new() -> Self {
        Self {
            inner: Mutex::new(SnapshotCacheInner {
                entries: Vec::new(),
                building: Vec::new(),
                #[cfg(test)]
                max_building: 0,
                builds: 0,
                hits: 0,
            }),
            built: Condvar::new(),
        }
    }

    fn global() -> &'static Self {
        static GLOBAL: OnceLock<SnapshotCache> = OnceLock::new();
        GLOBAL.get_or_init(SnapshotCache::new)
    }

    /// Builds, cache hits and resident indexes, for tests.
    #[cfg(test)]
    pub fn stats(&self) -> (u64, u64, usize) {
        let inner = self.lock();
        (inner.builds, inner.hits, inner.entries.len())
    }

    /// Most index builds ever in flight at once, for tests.
    #[cfg(test)]
    pub fn max_concurrent_builds(&self) -> usize {
        self.lock().max_building
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, SnapshotCacheInner> {
        self.inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// The resident index for `identity`, pinned by the
    /// returned `Arc` so eviction cannot drop it before the
    /// judge runs: a hit touches the LRU order, an in-flight
    /// build is waited for, and anything else is `None` —
    /// that snapshot was not read, and the caller reads the
    /// target whole instead of judging unread.
    fn pinned(&self, identity: &SnapshotIdentity) -> Option<Arc<TargetIndex>> {
        let mut inner = self.lock();
        loop {
            if let Some(at) = inner
                .entries
                .iter()
                .position(|entry| entry.identity.as_ref() == Some(identity))
            {
                inner.hits += 1;
                let entry = inner.entries.remove(at);
                inner.entries.push(entry.clone());
                return Some(entry);
            }
            if inner.building.contains(identity) {
                inner = self
                    .built
                    .wait(inner)
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                continue;
            }
            return None;
        }
    }

    /// The index for `identity`: the cached one on a hit
    /// (the supplied target, when present, is the same
    /// snapshot by identity and is not re-indexed), built
    /// from the supplied target on a miss. The flag says
    /// whether this call built the index from the supplied
    /// target: only a hit (or a waited-for build) can need
    /// the supplied target's per-file identity overlaid,
    /// a build from that same target already carries it.
    /// `None` on a miss with no supplied target: that
    /// snapshot was not read, and the cell reads Unknown.
    fn index_for(
        &self,
        identity: &SnapshotIdentity,
        target: &[BinaryPackage],
    ) -> Option<(Arc<TargetIndex>, bool)> {
        let mut guard = BuildingGuard {
            cache: self,
            identity: None,
        };
        {
            let mut inner = self.lock();
            loop {
                if let Some(at) = inner
                    .entries
                    .iter()
                    .position(|entry| entry.identity.as_ref() == Some(identity))
                {
                    inner.hits += 1;
                    let entry = inner.entries.remove(at);
                    inner.entries.push(entry.clone());
                    return Some((entry, false));
                }
                if inner.building.contains(identity) {
                    // Another submission is building this
                    // snapshot: wait for its index rather
                    // than building a second whole-distro
                    // index beside it.
                    inner = self
                        .built
                        .wait(inner)
                        .unwrap_or_else(|poisoned| poisoned.into_inner());
                    continue;
                }
                if target.is_empty() {
                    return None;
                }
                if inner.building.len() >= MAX_CACHED_SNAPSHOTS {
                    // Distinct identities in flight are
                    // bounded by the resident cap too: a
                    // roll across judged cells waits for a
                    // build slot instead of piling up
                    // transient whole-distro indexes.
                    inner = self
                        .built
                        .wait(inner)
                        .unwrap_or_else(|poisoned| poisoned.into_inner());
                    continue;
                }
                inner.building.push(identity.clone());
                #[cfg(test)]
                {
                    inner.max_building = inner.max_building.max(inner.building.len());
                }
                guard.identity = Some(identity.clone());
                break;
            }
        }
        // Build outside the lock: a whole-distro index
        // build must not stall submissions judging against
        // resident snapshots. The in-flight registry above
        // keeps the build single per identity, so the
        // resident bound also bounds transient builds.
        let built = Arc::new(TargetIndex::build(Some(identity.clone()), target.to_vec()));
        let mut inner = self.lock();
        inner.building.retain(|building| building != identity);
        inner.builds += 1;
        guard.identity = None;
        inner.entries.push(built.clone());
        while inner.entries.len() > MAX_CACHED_SNAPSHOTS {
            inner.entries.remove(0);
        }
        drop(inner);
        self.built.notify_all();
        Some((built, true))
    }
}

impl Default for SnapshotCache {
    fn default() -> Self {
        Self::new()
    }
}

fn judge_cell(cell: &RepoCell, cache: &SnapshotCache) -> CellVerdict {
    judge_cell_inner(cell, None, Some(cache))
}

/// Judge one candidate-only cell against its pinned cached
/// target index: the target was read when the index was
/// built, so no target binaries are supplied here.
fn judge_cell_pinned(cell: &RepoCell, index: Arc<TargetIndex>) -> CellVerdict {
    judge_cell_inner(cell, Some(index), None)
}

fn judge_cell_inner(
    cell: &RepoCell,
    pinned: Option<Arc<TargetIndex>>,
    cache: Option<&SnapshotCache>,
) -> CellVerdict {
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
    if malformed_binary_arch(&cell.arch) {
        return CellVerdict::Unknown(format!(
            "cell arch {:?} is not a binary architecture",
            cell.arch
        ));
    }
    // Cell arch and candidate binaries validate before
    // the target index is touched: a cell reading Unknown
    // on its own evidence must not build, insert or evict
    // a cached snapshot index on its way there.
    // Candidate binaries are strict, once each; a
    // multilib candidate arch (i586 in an x86_64 cell) is
    // ordinary, a foreign arch (aarch64, src) means the
    // snapshot does not describe this cell's build and
    // reads Unknown. Target binaries are
    // the whole repository: multilib arches and duplicate
    // name+arch versions coexist there, and unparsable
    // capabilities parse leniently (recorded, not fatal).
    let mut seen: BTreeSet<(&str, &str)> = BTreeSet::new();
    let mut candidate_caps: Vec<ParsedCaps> = Vec::new();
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
            Ok(caps) => candidate_caps.push(caps),
            Err(reason) => return CellVerdict::Unknown(reason),
        }
    }
    // The target index: cached under the snapshot
    // identity when the read carried one, built from the
    // supplied target otherwise. An identity that does
    // not bind this cell, or names a snapshot neither
    // cached nor supplied, is unread evidence: Unknown,
    // never a Pass on a stale index.
    let (index, overlay_needed): (Arc<TargetIndex>, bool) = match pinned {
        Some(index) => (index, !cell.target.is_empty()),
        None => match &cell.target_identity {
            Some(identity) => {
                if !identity.binds(cell) {
                    return CellVerdict::Unknown(
                    "merged-repo snapshot identity does not bind this cell with source checksums, so the target snapshot was not read whole"
                        .to_string(),
                );
                }
                match cache
                    .expect("unpinned judge carries the cache")
                    .index_for(identity, &cell.target)
                {
                    Some((index, built_from_supplied)) => (index, !built_from_supplied),
                    None => {
                        return CellVerdict::Unknown(
                        "target repository set is empty and no cached snapshot index names this identity, so the merged repo was not read"
                            .to_string(),
                    );
                    }
                }
            }
            None => {
                if cell.target.is_empty() {
                    return CellVerdict::Unknown(
                        "target repository set is empty, so the merged repo was not read"
                            .to_string(),
                    );
                }
                (
                    Arc::new(TargetIndex::build(None, cell.target.clone())),
                    false,
                )
            }
        },
    };
    if index.binaries.is_empty() {
        return CellVerdict::Unknown(
            "target repository set is empty, so the merged repo was not read".to_string(),
        );
    }
    let candidate: Vec<Parsed<'_>> = cell
        .candidate
        .iter()
        .zip(candidate_caps.iter())
        .map(|(pkg, caps)| parsed_view(pkg, caps, None))
        .collect();
    let target: Vec<Parsed<'_>> = index.parsed_views();

    // Replacement: same name on any arch (an arch switch
    // replaces, it does not co-install with itself), or
    // obsoleted by a candidate binary - by name or by a
    // provide it carries, the same naming co_installable
    // uses. Replaced target binaries leave the merged set.
    let candidate_names: HashSet<&str> = candidate
        .iter()
        .map(|cand| cand.pkg.name.as_str())
        .collect();
    let candidate_obsoletes: Vec<(&Parsed<'_>, &Capability)> = candidate
        .iter()
        .flat_map(|cand| cand.obsoletes.iter().map(move |cap| (cand, cap)))
        .collect();
    let replaced = |t: &Parsed<'_>| {
        candidate_names.contains(t.pkg.name.as_str())
            || candidate_obsoletes
                .iter()
                .any(|(owner, o)| cap_names(owner, o, t, &index) == Some(true))
    };
    // Proven dropped outputs: a target binary the
    // candidate neither replaces by name nor obsoletes,
    // whose recorded source identity is the exact source
    // build a replaced binary came from, where that
    // source is the candidate's own — the cell's source
    // package (a dotted maintenance or multibuild
    // spelling binds its base source name) or a source
    // name a candidate binary itself carries. Publishing
    // the candidate build removes the old build's other
    // outputs from the repository, so a proven dropped
    // output leaves the merged set with the replaced
    // binaries: it satisfies nothing, its own broken
    // requirement is not judged, and its files clash
    // with nothing, while a survivor requirement on a
    // capability it provided is a dropped capability
    // judged below. A sibling of a foreign source the
    // candidate merely obsoletes one binary of proves
    // nothing: that source stays in the repository. A
    // source identity without version and release, or
    // no source identity at all, proves no drop either;
    // the plausible-dropped reading below covers it.
    let candidate_source_names: HashSet<&str> = candidate
        .iter()
        .filter_map(|cand| cand.pkg.source.as_ref())
        .filter(|source| source.well_formed())
        .map(|source| source.name.as_str())
        .collect();
    let candidate_has_source = candidate.iter().any(|cand| cand.pkg.source.is_some());
    // A malformed candidate source identity whose name
    // is still usable (its version or release is the
    // malformed part) binds plausibly under its own
    // name below, never proven: the name is recorded
    // evidence, the exact build is not.
    let candidate_plausible_source_names: HashSet<&str> = candidate
        .iter()
        .filter_map(|cand| cand.pkg.source.as_ref())
        .filter(|source| !source.well_formed() && source.name_usable())
        .map(|source| source.name.as_str())
        .collect();
    // The candidate's recorded source names are
    // authoritative for a proven bind once it carries
    // any: the cell source name binds proven only as a
    // fallback for a candidate carrying no source
    // identity at all, exact or by the dotted/multibuild
    // prefix reading (foo.openSUSE_Leap_16.0_Update and
    // foo:flavor bind foo), so a dotted source in its
    // own right (foo.bar) never binds the foreign base
    // (foo) by prefix. A malformed-only candidate source
    // identity enables no proven fallback, and a cell
    // source name the recorded candidate source
    // contradicts proves no drop either; both bind only
    // plausibly below - the malformed identity under
    // its own usable name as well as the cell name - so
    // ownership reads Unknown rather than a proven
    // drop or an ordinary-survivor Pass.
    let cell_prefix_binds = |name: &str| {
        cell.source_package
            .strip_prefix(name)
            .is_some_and(|rest| rest.starts_with(['.', ':']))
    };
    let source_binds_cell = |name: &str| {
        candidate_source_names.contains(name)
            || (!candidate_has_source && (name == cell.source_package || cell_prefix_binds(name)))
    };
    let source_plausibly_binds_cell = |name: &str| {
        source_binds_cell(name)
            || candidate_plausible_source_names.contains(name)
            || (candidate_has_source
                && candidate_source_names.is_empty()
                && (name == cell.source_package || cell_prefix_binds(name)))
            || (!candidate_source_names.is_empty()
                && !candidate_source_names.contains(name)
                && (name == cell.source_package
                    || (cell_prefix_binds(name)
                        && !candidate_source_names.contains(cell.source_package.as_str()))))
    };
    let old_build_sources: HashSet<&SourceIdentity> = target
        .iter()
        .filter(|t| {
            replaced(t) && arch_in_cell(&cell.arch, &t.pkg.arch) && !malformed_identity(t.pkg)
        })
        .filter_map(|t| t.pkg.source.as_ref())
        .filter(|source| source.exact_build() && source_binds_cell(&source.name))
        .collect();
    let proven_dropped = |t: &Parsed<'_>| {
        arch_in_cell(&cell.arch, &t.pkg.arch)
            && !malformed_identity(t.pkg)
            && t.pkg
                .source
                .as_ref()
                .is_some_and(|source| old_build_sources.contains(source))
    };
    let survivor: Vec<bool> = target
        .iter()
        .map(|t| !replaced(t) && !proven_dropped(t))
        .collect();
    let survivors: Vec<&Parsed<'_>> = target
        .iter()
        .zip(survivor.iter())
        .filter(|(_, kept)| **kept)
        .map(|(t, _)| t)
        .collect();
    let replaced_pkgs: Vec<&Parsed<'_>> = target
        .iter()
        .zip(survivor.iter())
        .filter(|(_, kept)| !**kept)
        .map(|(t, _)| t)
        .collect();
    let lookup = ProviderLookup::new(&index, &candidate, &target, &survivor);
    // Capability names the replacement removes: only
    // survivor requirements on these can have been broken
    // by the candidate, so only those are rechecked. A
    // well-formed foreign or source row was never
    // installable in this cell, so its name, provides and
    // files are not replacement evidence here: a same-name
    // aarch64 binary's provide does not make an x86_64
    // requirement affected. A malformed arch is not
    // foreign and stays in.
    let replaced_names: HashSet<String> = replaced_pkgs
        .iter()
        .filter(|pkg| !foreign_arch(&cell.arch, pkg.pkg))
        .flat_map(|pkg| {
            pkg.provides
                .iter()
                .map(|cap| cap.name.clone())
                .chain(std::iter::once(pkg.pkg.name.clone()))
                .chain(
                    pkg.target_idx
                        .map(|idx| index.pkg_file_paths(idx))
                        .unwrap_or_default(),
                )
                .chain(
                    // First-token anchors of unparsable caps:
                    // touch anchors for whole-text matching,
                    // never proven replaced names on their own
                    // (the whole-text checks below judge the
                    // full spelling).
                    pkg.unparsable
                        .iter()
                        .filter_map(|raw| raw.text.split_whitespace().next())
                        .map(|tok| tok.trim_start_matches('(').to_string()),
                )
        })
        .collect();

    // Plausible dropped output: same-name replacement
    // and Obsoletes do not remove a subpackage the
    // source stops shipping, and only the exact old
    // source build proved a drop above. Where the
    // snapshot evidence plausibly binds a survivor to
    // the old build - its
    // name under the source, candidate or replaced name
    // at the replaced build's EVR, or pinned to or by the
    // old build at an exact EVR - ownership is unproven,
    // so a verdict resting on that survivor reads Unknown
    // below: sole satisfaction of a requirement here, and
    // its own broken requirement or file overlap where
    // those are judged. A survivor bound only by the old
    // build pinning it, with no name relation, is judged
    // on the satisfaction arm alone; it does not downgrade
    // a proven breakage of its own.
    let replaced_in_cell: Vec<&Parsed<'_>> = replaced_pkgs
        .iter()
        .copied()
        .filter(|pkg| arch_in_cell(&cell.arch, &pkg.pkg.arch) && !malformed_identity(pkg.pkg))
        .collect();
    let output_bases: BTreeSet<&str> = std::iter::once(cell.source_package.as_str())
        .chain(candidate.iter().map(|cand| cand.pkg.name.as_str()))
        .chain(replaced_in_cell.iter().map(|pkg| pkg.pkg.name.as_str()))
        .collect();
    let replaced_evrs: BTreeSet<&str> = replaced_in_cell
        .iter()
        .map(|pkg| pkg.pkg.evr.as_str())
        .collect();
    // Exact-EVR pins the old build carries on other
    // binaries, indexed once: the per-survivor check is a
    // lookup, never a scan of every replaced binary's
    // requirements for every survivor in the repository.
    let pinned_by_old: HashSet<(&str, &str)> = replaced_in_cell
        .iter()
        .flat_map(|old| old.requires.iter())
        .flat_map(|req| req.exact_pins())
        .collect();
    let mut plausible_dropped: Vec<&Parsed<'_>> = Vec::new();
    let mut plausible_dropped_providers: Vec<&Parsed<'_>> = Vec::new();
    let old_build_source_names: HashSet<&str> = old_build_sources
        .iter()
        .map(|source| source.name.as_str())
        .collect();
    for surv in &survivors {
        if !arch_in_cell(&cell.arch, &surv.pkg.arch) || malformed_identity(surv.pkg) {
            continue;
        }
        // Recorded source identity decides ownership
        // where it speaks: a survivor built from another
        // source is an ordinary survivor however derived
        // its name or exact its pin, and a survivor built
        // from the candidate's source under a name the
        // candidate set does not carry is a plausible
        // dropped output however unrelated its name —
        // the exact old build already left above, so
        // this is another build of the source, or the
        // candidate build itself with the output absent
        // from the candidate set, and neither proves
        // whether publishing removes it. A usable source
        // name with a malformed version or release binds
        // plausibly under that name the same way, but a
        // malformed foreign name proves no ordinary
        // ownership: it falls through to the name/EVR/pin
        // plausibility below, as does a survivor with no
        // usable source name at all.
        if let Some(source) = surv.pkg.source.as_ref().filter(|s| s.name_usable()) {
            if source_plausibly_binds_cell(&source.name)
                || old_build_source_names.contains(source.name.as_str())
            {
                plausible_dropped.push(surv);
                plausible_dropped_providers.push(surv);
                continue;
            }
            if source.well_formed() {
                continue;
            }
        }
        // Derived subpackage names are not all `<base>-*`:
        // `libfoo1`, `libfoo1_0`, `libfoo-devel`,
        // `python3-foo` and `foo1` derive from source
        // `foo`; `libgtk-3-0` from `gtk3`, `libglib-2_0-0`
        // from `glib2`, `python3-requests-devel` from
        // candidate `python3-requests`. Judge the whole
        // name against each base: the `<base>-*` prefix, a
        // hyphen segment naming the base (lib-stripped,
        // digit suffix allowed), and the separator-free
        // form where the base carries only a digit suffix
        // (`gtk30` over `gtk3`). The EVR/pin bound below
        // keeps it from binding unrelated survivors;
        // `foobar`/`foo2bar` derive from nothing here.
        // Case and separator transforms derive too (below).
        let derived_name = |name: &str, base: &str| {
            // Derived naming transforms case and separators:
            // `typelib-1_0-Gtk-3_0` from `gtk3`, `perl-Foo-Bar`
            // from `foo-bar`, `foo_bar`/`foo+libs` beside
            // `foo-devel`. Judge lowercased, with `-`, `_` and
            // `+` all segment separators.
            let name = name.to_ascii_lowercase();
            let base = base.to_ascii_lowercase();
            let (name, base) = (name.as_str(), base.as_str());
            if name == base
                || name
                    .strip_prefix(base)
                    .is_some_and(|rest| rest.len() > 1 && rest.starts_with(['-', '_', '+', '.']))
            {
                return true;
            }
            let normalized = |text: &str| -> String {
                text.chars()
                    .filter(|c| !matches!(c, '-' | '_' | '+' | '.'))
                    .collect()
            };
            // `lib` and its width spellings strip from a
            // segment wherever it sits: `mingw64-libfoo`,
            // `python3-libfoo-bar`, `lib64foo1`. Every
            // interpretation is tried: `lib64-bar` is both
            // the width spelling over `bar` and plain `lib`
            // over the numeric-leading base `64-bar`, and
            // returning only the first loses the second.
            fn lib_strips(text: &str) -> Vec<&str> {
                if matches!(text, "lib" | "lib32" | "lib64") {
                    return vec![text];
                }
                let strips: Vec<&str> = ["lib64", "lib32", "lib"]
                    .iter()
                    .filter_map(|prefix| text.strip_prefix(prefix))
                    .filter(|stripped| !stripped.is_empty())
                    .collect();
                if strips.is_empty() {
                    vec![text]
                } else {
                    strips
                }
            }
            // A version suffix on the base: digits, or digits
            // and one letter (`libfoo1a`); a digit-led word
            // (`foo2bar`) is not a suffix.
            let version_suffix = |rest: &str| {
                let rest = rest.trim_start_matches('_');
                let digits = rest.chars().take_while(|c| c.is_ascii_digit()).count();
                digits > 0
                    && (digits == rest.len()
                        || (digits + 1 == rest.len()
                            && rest[digits..].chars().all(|c| c.is_ascii_alphabetic())))
            };
            // A hyphenated base embedded in the derived
            // name spans segments: `libfoo-bar-devel` and
            // `python3-foo-bar` carry `foo-bar`, `libgtk-3`
            // carries `gtk3`. Judge every consecutive
            // segment window (first segment lib-stripped)
            // against the base, exact or version-suffixed.
            let segments: Vec<&str> = name.split(['-', '_', '+', '.']).collect();
            let base_norms: Vec<String> = lib_strips(base)
                .iter()
                .map(|stripped| normalized(stripped))
                .collect();
            for start in 0..segments.len() {
                for end in start + 1..=segments.len() {
                    let window = segments[start..end].join("-");
                    for window in lib_strips(&window) {
                        if window == base || window.strip_prefix(base).is_some_and(version_suffix) {
                            return true;
                        }
                        let window_norm = normalized(window);
                        if base_norms.iter().any(|base_norm| {
                            window_norm == *base_norm
                                || window_norm
                                    .strip_prefix(base_norm.as_str())
                                    .is_some_and(version_suffix)
                        }) {
                            return true;
                        }
                    }
                }
            }
            let name_norms: Vec<String> = lib_strips(name)
                .iter()
                .map(|stripped| normalized(stripped))
                .collect();
            if name_norms.iter().any(|name_norm| {
                base_norms.iter().any(|base_norm| {
                    name_norm
                        .strip_prefix(base_norm.as_str())
                        .is_some_and(version_suffix)
                })
            }) {
                return true;
            }
            // Sibling outputs of one stem share a
            // digit-ending prefix and differ in the word
            // after it: `libQt5Gui5`/`libQt5Concurrent5`
            // beside candidate `libQt5Core5`,
            // `libKF5ConfigGui5` beside
            // `libKF5ConfigCore5`, and a stem base itself
            // (`qt5`, `qt5-base`) beside `libQt5Gui5`. Any
            // digit-ending common prefix counts, not only
            // the maximal one (`qt5c` is not digit-ending,
            // `qt5` is). Two separator-carrying names are a
            // namespace, not a stem: `python3-foo1` beside
            // `python3-bar1` derives from nothing. The
            // EVR/pin bound below keeps a shared stem from
            // binding unrelated survivors on its own.
            let has_separator = |text: &str| text.contains(['-', '_', '+', '.']);
            if has_separator(name) && has_separator(base) {
                return false;
            }
            // The derived remainder is a word carrying its
            // own digit (`gui5`); the base remainder is
            // empty (the stem itself) or a word (`core5`,
            // `base`). A bare shared prefix
            // (`python3-foo`/`python3-bar`) is not a stem.
            let stem_word = |rest: &str| {
                rest.starts_with(|c: char| c.is_ascii_alphabetic())
                    && rest.ends_with(|c: char| c.is_ascii_digit())
            };
            name_norms.iter().any(|name_norm| {
                base_norms.iter().any(|base_norm| {
                    let limit = name_norm.len().min(base_norm.len());
                    (3..=limit).any(|common| {
                        name_norm.is_char_boundary(common)
                            && base_norm.is_char_boundary(common)
                            && name_norm[..common] == base_norm[..common]
                            && name_norm[..common].ends_with(|c: char| c.is_ascii_digit())
                            && stem_word(&name_norm[common..])
                            && (base_norm[common..].is_empty()
                                || base_norm[common..]
                                    .starts_with(|c: char| c.is_ascii_alphabetic()))
                    })
                })
            })
        };
        // Eligibility first: the EVR/pin evidence is cheap
        // and bounds the name relation, so a survivor with
        // none of it never pays the derived-name windows.
        // The pinned-by-old fallback below still applies to
        // an unrelated name: it needs no name relation.
        let same_evr = replaced_evrs.contains(surv.pkg.evr.as_str());
        let pin_to_old = surv.requires.iter().any(|req| {
            req.exact_pins()
                .any(|(name, evr)| output_bases.contains(name) && replaced_evrs.contains(evr))
        });
        let pinned_by_old =
            pinned_by_old.contains(&(surv.pkg.name.as_str(), surv.pkg.evr.as_str()));
        let name_relation = (same_evr || pin_to_old || pinned_by_old)
            && output_bases
                .iter()
                .any(|base| derived_name(&surv.pkg.name, base));
        if name_relation {
            plausible_dropped.push(surv);
            plausible_dropped_providers.push(surv);
        } else if pinned_by_old {
            plausible_dropped_providers.push(surv);
        }
    }
    let plausible_ptrs: HashSet<*const Parsed<'_>> = plausible_dropped
        .iter()
        .map(|pkg| *pkg as *const _)
        .collect();
    let plausible_provider_ptrs: HashSet<*const Parsed<'_>> = plausible_dropped_providers
        .iter()
        .map(|pkg| *pkg as *const _)
        .collect();
    // Sole satisfaction by a plausible dropped output: the
    // requirement resolves only on the stale copy, so the
    // cell is unproven, never a Pass. Judged after proven
    // failures below, which dominate it. The scan runs
    // only when a plausible dropped output exists, and
    // only over requirements naming what it provides.
    let dropped_unknown: Option<String> = if plausible_dropped_providers.is_empty() {
        None
    } else {
        let provided_names: BTreeSet<String> = plausible_dropped_providers
            .iter()
            .flat_map(|pkg| identity_names(pkg, &index))
            .collect();
        let mut reason = None;
        'requirers: for (requirer, req) in candidate
            .iter()
            .flat_map(|cand| cand.requires.iter().map(move |req| (cand, req)))
            .chain(
                survivors
                    .iter()
                    .copied()
                    .filter(|surv| {
                        arch_in_cell(&cell.arch, &surv.pkg.arch)
                            && !plausible_provider_ptrs.contains(&(*surv as *const _))
                    })
                    .flat_map(|surv| surv.requires.iter().map(move |req| (surv, req))),
            )
        {
            if !req
                .caps()
                .any(|cap| provided_names.contains(cap.name.as_str()))
            {
                continue;
            }
            let entries = lookup.providers_for(req, true);
            let grouped = group_providers(&entries);
            // Judge every branch that can be operative
            // in the merged set: a conditional whose
            // trigger cannot fire resolves vacuously
            // however its required capability is
            // provided, so it has no operative branch
            // and sole satisfaction by a plausible
            // dropped output is not unproven there; an
            // else requirement reads its fallback branch
            // alone then, its required branch alone when
            // the trigger definitely fires, and either
            // branch between those, so sole satisfaction
            // of either operative branch by a plausible
            // dropped output is unproven however clean
            // the other branch is.
            let branches = req.branches(
                conditional_trigger_absent(&cell.arch, req, &grouped),
                conditional_trigger_definite(&cell.arch, requirer, req, &grouped),
            );
            for branch in &branches {
                let satisfying: Vec<&Parsed<'_>> = grouped
                    .iter()
                    .filter(|(provider, caps)| {
                        arch_in_cell(&cell.arch, &provider.pkg.arch)
                            && branch.satisfied_by_provider(caps) == Some(true)
                            && (std::ptr::eq(*provider, requirer)
                                || co_installable(requirer, provider, &index) == Some(true))
                    })
                    .map(|(provider, _)| *provider)
                    .collect();
                if !satisfying.is_empty()
                    && satisfying
                        .iter()
                        .all(|provider| plausible_provider_ptrs.contains(&(*provider as *const _)))
                {
                    reason = Some(format!(
                        "{} requires {}, which only {} provides, a plausible dropped output of {} whose source ownership the snapshot does not establish",
                        requirer.pkg.name,
                        req.text(),
                        satisfying[0].pkg.name,
                        cell.source_package
                    ));
                    break 'requirers;
                }
            }
        }
        reason
    };

    // An unparsable target capability that touches a
    // replaced name, a candidate requirement or a
    // candidate-obsoleted name cannot be judged leniently:
    // Unknown. The touch set is per kind - a provide also
    // touches candidate conflicts (it can hide
    // co-installability), a conflict or obsolete also
    // touches the candidate identity (name, provides,
    // owned files). Requirer/provider and
    // requirer/replaced co-installability text is judged
    // pair-scoped below, never by a global requirer set a
    // third party or the requirer itself could poison.
    // This runs before the proven-failure
    // computation because those failures rely on the
    // absence of exactly this evidence. A well-formed
    // foreign or source arch survivor is not installable
    // in the cell and its text poisons nothing here.
    let candidate_req_names: BTreeSet<&str> = candidate
        .iter()
        .flat_map(|cand| {
            cand.requires
                .iter()
                .flat_map(|req| req.caps().map(|cap| cap.name.as_str()))
        })
        .collect();
    let candidate_obsoletes_names: BTreeSet<&str> = candidate
        .iter()
        .flat_map(|cand| cand.obsoletes.iter().map(|cap| cap.name.as_str()))
        .collect();
    let candidate_conflicts_names: BTreeSet<&str> = candidate
        .iter()
        .flat_map(|cand| {
            cand.conflicts.iter().flat_map(|cap| {
                let inner = match otherproviders_inner(cap) {
                    Some(Some(inner)) => Some(inner),
                    _ => None,
                };
                [Some(cap.name.as_str()), inner].into_iter().flatten()
            })
        })
        .collect();
    let candidate_identity_names: BTreeSet<String> = candidate
        .iter()
        .flat_map(|cand| identity_names(cand, &index))
        .collect();
    // Requirers of a replaced capability: the survivors
    // whose broken-requirement verdict co-installability
    // evidence can hide, in either direction.
    let requirers: Vec<&Parsed<'_>> = survivors
        .iter()
        .copied()
        .filter(|surv| {
            arch_in_cell(&cell.arch, &surv.pkg.arch)
                && surv.requires.iter().any(|req| {
                    req.caps()
                        .any(|cap| replaced_names.contains(cap.name.as_str()))
                })
        })
        .collect();
    // A judged survivor conditional reads its trigger's
    // absence in the parsed provider index, so
    // unparsable text naming that trigger hides whether
    // it fires: the trigger name touches, scoped to the
    // conditionals this cell judges (naming a replaced
    // capability, or a plausible dropped output's
    // provided name), never every survivor conditional
    // in the repository. A candidate conditional's
    // trigger already touches through the candidate
    // requirement names above.
    let dropped_provided_names: BTreeSet<String> = plausible_dropped_providers
        .iter()
        .flat_map(|pkg| identity_names(pkg, &index))
        .collect();
    let conditional_trigger_names: BTreeSet<&str> = survivors
        .iter()
        .copied()
        .filter(|surv| arch_in_cell(&cell.arch, &surv.pkg.arch))
        .flat_map(|surv| surv.requires.iter())
        .filter(|req| {
            req.trigger.is_some()
                && req.caps().any(|cap| {
                    replaced_names.contains(cap.name.as_str())
                        || dropped_provided_names.contains(cap.name.as_str())
                })
        })
        .filter_map(|req| req.trigger.as_ref().map(|trigger| trigger.name.as_str()))
        .collect();
    // The touch sets, indexed once for the whole cell:
    // the base set carries every replaced file path, so
    // judging each survivor's raw text against it is a
    // lookup per atom form, never a scan of the set.
    let base_touch = TouchNames::new(
        replaced_names
            .iter()
            .map(|name| name.as_str())
            .chain(candidate_req_names.iter().copied())
            .chain(candidate_obsoletes_names.iter().copied())
            .chain(conditional_trigger_names.iter().copied()),
    );
    let conflicts_touch = TouchNames::new(candidate_conflicts_names.iter().copied());
    let identity_touch = TouchNames::new(candidate_identity_names.iter().map(|name| name.as_str()));
    for surv in &survivors {
        if foreign_arch(&cell.arch, surv.pkg) {
            continue;
        }
        for raw in surv.unparsable {
            let touched = base_touch.touches(&raw.text)
                || match raw.kind {
                    "provides" => conflicts_touch.touches(&raw.text),
                    "conflicts" | "obsoletes" => identity_touch.touches(&raw.text),
                    _ => false,
                };
            if touched {
                return CellVerdict::Unknown(format!(
                    "{}: unparsable {} capability {:?} touches the candidate replacement",
                    surv.pkg.name, raw.kind, raw.text
                ));
            }
        }
    }
    // A survivor file path spelled so it only lexically
    // names a candidate-required or replaced path hides
    // whether that requirement resolves: Unknown, never
    // a proven unresolved or dropped Fail. Malformed
    // identity evidence satisfies nothing, so its path
    // spelling hides no satisfaction and the Fail stands.
    // The index keys such spellings by the path they name,
    // so this is a lookup per required or replaced name,
    // never a scan of survivor files.
    {
        let mut first: Option<usize> = None;
        for name in candidate_req_names
            .iter()
            .copied()
            .chain(replaced_names.iter().map(|name| name.as_str()))
        {
            for at in index.normalized_entries(name) {
                let idx = index.files[*at as usize].pkg as usize;
                if survivor[idx]
                    && !foreign_arch(&cell.arch, &index.binaries[idx])
                    && !malformed_identity(&index.binaries[idx])
                {
                    first = Some(first.map_or(idx, |seen| seen.min(idx)));
                }
            }
        }
        if let Some(idx) = first {
            return CellVerdict::Unknown(format!(
                "{:?}: a survivor file path is spelled so it only lexically names a required path",
                index.binaries[idx].name
            ));
        }
    }
    // Pair-scoped co-installability text touches. A
    // requirer of a replaced capability against each
    // surviving provider satisfying that requirement, and
    // against each replaced binary: unparsable conflicts,
    // obsoletes or provides text on either side naming the
    // other hides whether the requirement resolves after
    // the replacement, or was ever satisfied before it -
    // Unknown, never a proven Pass or dropped Fail. The
    // provider set is the satisfying providers only, the
    // requirer itself excluded, so third-party and
    // version-unsatisfying text poisons nothing.
    let mut identity_cache: HashMap<usize, TouchNames> = HashMap::new();
    for requirer in &requirers {
        let mut providers: Vec<&Parsed<'_>> = Vec::new();
        for req in requirer.requires.iter().filter(|req| {
            req.caps()
                .any(|cap| replaced_names.contains(cap.name.as_str()))
        }) {
            let entries = lookup.providers_for(req, true);
            let grouped = group_providers(&entries);
            // Judge every branch that can be operative
            // in the merged set: a conditional whose
            // trigger cannot fire resolves vacuously, so
            // co-installability text beside a provider of
            // its required capability hides nothing; an
            // else requirement reads its fallback branch
            // alone then, its required branch alone when
            // the trigger definitely fires, and either
            // branch between those.
            let branches = req.branches(
                conditional_trigger_absent(&cell.arch, req, &grouped),
                conditional_trigger_definite(&cell.arch, requirer, req, &grouped),
            );
            for (provider, caps) in &grouped {
                if branches
                    .iter()
                    .any(|branch| branch.satisfied_by_provider(caps) == Some(true))
                    && !std::ptr::eq(*provider, *requirer)
                    && arch_in_cell(&cell.arch, &provider.pkg.arch)
                    && provider.target_idx.is_some_and(|idx| survivor[idx])
                    && !providers.iter().any(|seen| std::ptr::eq(*seen, *provider))
                {
                    providers.push(provider);
                }
            }
        }
        for provider in providers {
            if co_installability_text_touch(requirer, provider, &index, &mut identity_cache) {
                return CellVerdict::Unknown(format!(
                    "{}: unparsable capability text hides co-installability with {}, the surviving provider of a replaced capability",
                    requirer.pkg.name, provider.pkg.name
                ));
            }
        }
        for pkg in &replaced_pkgs {
            if !foreign_arch(&cell.arch, pkg.pkg)
                && co_installability_text_touch(requirer, pkg, &index, &mut identity_cache)
            {
                return CellVerdict::Unknown(format!(
                    "{}: unparsable capability text hides co-installability with {}, the replaced binary",
                    requirer.pkg.name, pkg.pkg.name
                ));
            }
        }
    }

    let mut problems: Vec<String> = Vec::new();
    let mut unknowns: Vec<String> = Vec::new();
    // Candidate requirements must resolve in the merged
    // set through a co-installable provider. An
    // unparsable comparison reads Unknown, never a
    // proven unresolved Fail or a guessed Pass.
    for cand in &candidate {
        for req in cand.requires {
            match requirement_satisfied(
                &cell.arch,
                cand,
                req,
                &lookup.providers_for(req, true),
                &index,
            ) {
                Some(true) => {}
                Some(false) => problems.push(format!(
                    "{} requires {}, which nothing co-installable in the merged repo provides",
                    cand.pkg.name,
                    req.text()
                )),
                None => unknowns.push(format!(
                    "{} requires {}, whose satisfaction comparison is unparsable",
                    cand.pkg.name,
                    req.text()
                )),
            }
        }
    }
    // Surviving target requirements the candidate broke:
    // on a replaced capability name, satisfied before,
    // unresolved after.
    for surv in &survivors {
        if !arch_in_cell(&cell.arch, &surv.pkg.arch) {
            continue;
        }
        for req in surv.requires {
            if !req
                .caps()
                .any(|cap| replaced_names.contains(cap.name.as_str()))
            {
                continue;
            }
            match (
                requirement_satisfied(
                    &cell.arch,
                    surv,
                    req,
                    &lookup.providers_for(req, false),
                    &index,
                ),
                requirement_satisfied(
                    &cell.arch,
                    surv,
                    req,
                    &lookup.providers_for(req, true),
                    &index,
                ),
            ) {
                (Some(true), Some(false)) if plausible_ptrs.contains(&(*surv as *const _)) => {
                    // A plausible dropped output may leave
                    // with the old build: its broken
                    // requirement is unproven, not a proven
                    // dropped Fail.
                    unknowns.push(format!(
                        "{} requires {}, which the candidate replacement drops, and {} is a plausible dropped output of {} whose source ownership the snapshot does not establish",
                        surv.pkg.name,
                        req.text(),
                        surv.pkg.name,
                        cell.source_package
                    ))
                }
                (Some(true), Some(false)) => problems.push(format!(
                    "{} requires {}, which the candidate replacement drops from the merged repo",
                    surv.pkg.name,
                    req.text()
                )),
                (Some(true), None) | (None, Some(false)) => unknowns.push(format!(
                    "{} requires {}, whose satisfaction comparison is unparsable",
                    surv.pkg.name,
                    req.text()
                )),
                _ => {}
            }
        }
    }
    // File conflicts: candidate files against co-installable
    // survivors and against each other. Survivor owners
    // come from the snapshot file index, one lookup per
    // candidate path, and only candidate entries are
    // paired - survivor-survivor pairs (shared directories
    // with tens of thousands of owners) are never
    // enumerated, and no survivor file list is scanned.
    let candidate_paths: BTreeSet<&str> = candidate
        .iter()
        .flat_map(|cand| cand.pkg.files.iter().map(|file| file.path.as_str()))
        .collect();
    // Per-file identity the supplied target carries for
    // co-owning rows, keyed by the row, its recorded
    // source identity and the path it was read for. A
    // cached index was built from an earlier
    // submission's merged read, whose bounded identity
    // read covered that candidate's co-owners only, so
    // this candidate's co-owner identity arrives with
    // the supplied target and fills the cached entries'
    // missing identity below; identity the index already
    // carries stands. The overlay is built only when the
    // index was not built from this same supplied target
    // (a cache miss already carries its identity, a
    // candidate-only cell supplies none), and only for
    // the co-owner rows and paths the candidate touches:
    // supplied rows are scanned by row key, never every
    // supplied file. Duplicate supplied rows for one
    // needed key are ambiguous - which row the cached
    // entry is cannot be told apart - so they overlay
    // nothing, never last-row-wins.
    type RowKey<'a> = (&'a str, &'a str, &'a str, Option<&'a SourceIdentity>);
    let identity_overlay: HashMap<(RowKey<'_>, &str), Option<&PackageFile>> =
        if !overlay_needed || cell.target.is_empty() {
            HashMap::new()
        } else {
            let mut needed: HashMap<RowKey<'_>, HashSet<String>> = HashMap::new();
            for path in &candidate_paths {
                let alias =
                    usrmerge_alias(path).filter(|alias| !candidate_paths.contains(alias.as_str()));
                for lookup in std::iter::once(*path).chain(alias.as_deref()) {
                    for entry in index.files_for_path(lookup) {
                        let idx = entry.pkg as usize;
                        if !survivor[idx]
                            || !arch_in_cell(&cell.arch, &index.binaries[idx].arch)
                            || malformed_identity(&index.binaries[idx])
                        {
                            continue;
                        }
                        let row = (
                            index.binaries[idx].name.as_str(),
                            index.binaries[idx].arch.as_str(),
                            index.binaries[idx].evr.as_str(),
                            index.binaries[idx].source.as_ref(),
                        );
                        let owned_path = index.entry_path(entry);
                        let needed_paths = needed.entry(row).or_default();
                        if let Some(alias) = usrmerge_alias(&owned_path) {
                            needed_paths.insert(alias);
                        }
                        needed_paths.insert(owned_path);
                    }
                }
            }
            fn row_of<'a>(pkg: &'a BinaryPackage) -> RowKey<'a> {
                (
                    pkg.name.as_str(),
                    pkg.arch.as_str(),
                    pkg.evr.as_str(),
                    pkg.source.as_ref(),
                )
            }
            let mut seen_rows: HashSet<RowKey<'_>> = HashSet::new();
            let mut duplicate_rows: HashSet<RowKey<'_>> = HashSet::new();
            for pkg in &cell.target {
                let row = row_of(pkg);
                if needed.contains_key(&row) && !seen_rows.insert(row) {
                    duplicate_rows.insert(row);
                }
            }
            let mut overlay: HashMap<(RowKey<'_>, &str), Option<&PackageFile>> = HashMap::new();
            for pkg in &cell.target {
                let row = row_of(pkg);
                if duplicate_rows.contains(&row) {
                    continue;
                }
                // Needed paths grouped by row: the scan
                // looks each supplied path up borrowed in
                // its row's set, so a miss - every other
                // file of a large co-owner package -
                // allocates no temporary path.
                let Some(needed_paths) = needed.get(&row) else {
                    continue;
                };
                for file in &pkg.files {
                    if file.digest.is_none()
                        && file.link_target.is_none()
                        && file.mode.is_none()
                        && file.owner.is_none()
                    {
                        continue;
                    }
                    if !needed_paths.contains(file.path.as_str()) {
                        continue;
                    }
                    match overlay.entry((row, file.path.as_str())) {
                        std::collections::hash_map::Entry::Vacant(entry) => {
                            entry.insert(Some(file));
                        }
                        std::collections::hash_map::Entry::Occupied(mut entry) => {
                            entry.insert(None);
                        }
                    }
                }
            }
            overlay
        };
    let mut survivor_owners: BTreeMap<&str, Vec<(&Parsed<'_>, PackageFile)>> = BTreeMap::new();
    for path in &candidate_paths {
        // The exact path and its usrmerge alias are the
        // same file on a merged system, so a survivor
        // owning either spelling co-owns the candidate
        // path. The alias lookup is skipped when the
        // candidate owns the alias spelling itself: the
        // exact lookup for that path already pairs them.
        let alias = usrmerge_alias(path).filter(|alias| !candidate_paths.contains(alias.as_str()));
        for lookup in std::iter::once(*path).chain(alias.as_deref()) {
            for entry in index.files_for_path(lookup) {
                let idx = entry.pkg as usize;
                // A foreign-arch survivor cannot co-install in
                // this cell, so its files clash with nothing
                // here. A malformed-identity survivor stays out
                // of the proven index too: its conflicts and
                // obsoletes were stripped with its parsed
                // capabilities, so an overlapping candidate
                // path cannot prove a co-installable clash; the
                // deferred arm below reads the overlap Unknown.
                if !survivor[idx]
                    || !arch_in_cell(&cell.arch, &index.binaries[idx].arch)
                    || malformed_identity(&index.binaries[idx])
                {
                    continue;
                }
                let mut owned = index.entry_file(entry);
                // The exact spelling decides where the
                // supplied identity carries it (an
                // ambiguous exact entry overlays nothing);
                // the usrmerge alias spelling is the same
                // file and fills only where no exact entry
                // was supplied. A supplied file whose kind
                // disagrees with the cached entry -
                // directory, ghost, or symlink against a
                // proven real file either way - overlays
                // nothing: filling its digest, link, mode
                // or owner over the cached kind would
                // composite an identity no single read
                // carried and prove what the evidence does
                // not, so the co-owned identity stays
                // unproven on the cached entry alone.
                let row = (
                    index.binaries[idx].name.as_str(),
                    index.binaries[idx].arch.as_str(),
                    index.binaries[idx].evr.as_str(),
                    index.binaries[idx].source.as_ref(),
                );
                let overlay = match identity_overlay.get(&(row, owned.path.as_str())) {
                    Some(overlay) => *overlay,
                    None => usrmerge_alias(&owned.path)
                        .and_then(|alias| identity_overlay.get(&(row, alias.as_str())).copied())
                        .flatten(),
                };
                if let Some(overlay) = overlay.filter(|overlay| {
                    overlay.is_dir == owned.is_dir
                        && overlay.ghost == owned.ghost
                        && !(overlay.link_target.is_some() && proven_real_file(&owned))
                        && !(proven_real_file(overlay) && owned.link_target.is_some())
                }) {
                    if owned.digest.is_none() {
                        owned.digest = overlay.digest.clone();
                    }
                    if owned.link_target.is_none() {
                        owned.link_target = overlay.link_target.clone();
                    }
                    if owned.mode.is_none() {
                        owned.mode = overlay.mode.clone();
                    }
                    if owned.owner.is_none() {
                        owned.owner = overlay.owner.clone();
                    }
                }
                survivor_owners
                    .entry(path)
                    .or_default()
                    .push((&target[idx], owned));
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
                      problems: &mut Vec<String>,
                      unknowns: &mut Vec<String>| {
        if a_pkg.pkg.name == b_pkg.pkg.name && a_pkg.pkg.arch == b_pkg.pkg.arch {
            return;
        }
        // The co-ownership shapes a published repository
        // carries by construction pass before any clash
        // reading: ghost against ghost, an alternatives
        // link against an unproven co-owner, and a
        // `-32bit` pair at one EVR (see
        // `exempt_coownership`).
        if exempt_coownership(a_pkg, a_file, b_pkg, b_file) {
            return;
        }
        match co_installable(a_pkg, b_pkg, &index) {
            Some(true) => {}
            Some(false) => return,
            None => {
                // The shared path is proven; whether the
                // pair can co-install is not, so the clash
                // reads Unknown, never a proven Fail or a
                // silent Pass. Identical files and shared
                // directories clash with nothing either way.
                if !shared_dir(a_file, b_file) && !provably_identical(a_file, b_file) {
                    unknowns.push(format!(
                        "file {} is owned by both {} and {}, whose co-installability comparison is unparsable",
                        a_file.path, a_pkg.pkg.name, b_pkg.pkg.name
                    ));
                }
                return;
            }
        }
        if shared_dir(a_file, b_file) || provably_identical(a_file, b_file) {
            return;
        }
        if [a_pkg, b_pkg]
            .iter()
            .any(|pkg| plausible_ptrs.contains(&(*pkg as *const _)))
        {
            // A plausible dropped output may leave with
            // the old build: the overlap is unproven, not
            // a proven clash.
            unknowns.push(format!(
                "file {} is owned by both {} and {}, and one is a plausible dropped output of {} whose source ownership the snapshot does not establish",
                a_file.path, a_pkg.pkg.name, b_pkg.pkg.name, cell.source_package
            ));
            return;
        }
        if provably_different(a_file, b_file) {
            problems.push(format!(
                "file {} is owned by both {} and {}, which can co-install",
                a_file.path, a_pkg.pkg.name, b_pkg.pkg.name
            ));
        } else {
            // Co-owned, co-installable, and the snapshot
            // proves neither identity nor difference
            // (repodata carries no per-file digest, link
            // target, mode or owner for the target side):
            // unproven, never a proven Fail on unproven
            // difference and never a Pass on unproven
            // identity.
            unknowns.push(format!(
                "file {} is owned by both {} and {}, and {CO_OWNED_IDENTITY_UNKNOWN}",
                a_file.path, a_pkg.pkg.name, b_pkg.pkg.name
            ));
        }
    };
    for (path, entries) in &candidate_owners {
        for (i, (a_pkg, a_file)) in entries.iter().enumerate() {
            for (b_pkg, b_file) in &entries[i + 1..] {
                check_pair(a_pkg, a_file, b_pkg, b_file, &mut problems, &mut unknowns);
            }
            if let Some(survivors_at_path) = survivor_owners.get(path) {
                for (b_pkg, b_file) in survivors_at_path {
                    check_pair(a_pkg, a_file, b_pkg, b_file, &mut problems, &mut unknowns);
                }
            }
        }
        // Candidate binaries spelling one usrmerged path
        // both ways clash with each other exactly as they
        // would with a survivor. Judged once, from the
        // legacy spelling, so the pair is not reported
        // twice.
        if let Some(alias) = usrmerge_alias(path)
            && path < &alias.as_str()
            && let Some(alias_entries) = candidate_owners.get(alias.as_str())
        {
            for (a_pkg, a_file) in entries {
                for (b_pkg, b_file) in alias_entries {
                    check_pair(a_pkg, a_file, b_pkg, b_file, &mut problems, &mut unknowns);
                }
            }
        }
    }
    if !problems.is_empty() {
        problems.sort();
        problems.dedup();
        return CellVerdict::Fail(problems);
    }
    if !unknowns.is_empty() {
        unknowns.sort();
        unknowns.dedup();
        return CellVerdict::Unknown(unknowns.join("; "));
    }
    if let Some(reason) = dropped_unknown {
        return CellVerdict::Unknown(reason);
    }
    // Deferred capability-text touches: evidence that can
    // hide a replacement or a dropped capability, judged
    // after proven failures because a proven Fail on
    // trustworthy evidence dominates it - a malformed
    // provider satisfies nothing and its unresolved
    // requirement fails above, it does not read Unknown
    // here. A replaced binary's unparsable provide naming
    // a survivor requirement, conflict or obsolete (whole
    // text, either direction against unparsable survivor
    // text, malformed-identity raw text alike), a
    // replaced file path spelled so it only lexically
    // names a survivor-required path, and a
    // malformed-identity survivor's raw requirement naming
    // a replaced or obsoleted capability or raw provide
    // naming an obsoleted capability all read Unknown,
    // never a surviving Pass. Malformed conflicts and
    // obsoletes hide co-installability only beside a file
    // or requirement touch, which is judged on its own
    // arm; alone they touch nothing.
    let needs_survivor_cap_names = replaced_pkgs.iter().any(|pkg| {
        !foreign_arch(&cell.arch, pkg.pkg)
            && (pkg.unparsable.iter().any(|raw| raw.kind == "provides")
                || pkg.target_idx.is_some_and(|idx| {
                    index
                        .pkg_file_paths(idx)
                        .iter()
                        .any(|path| normalized_path(path) != *path)
                }))
    });
    let survivor_cap_names: HashSet<&str> = if needs_survivor_cap_names {
        survivors
            .iter()
            .filter(|surv| arch_in_cell(&cell.arch, &surv.pkg.arch))
            .flat_map(|surv| {
                surv.requires
                    .iter()
                    .flat_map(|req| req.caps().map(|cap| cap.name.as_str()))
                    .chain(surv.conflicts.iter().map(|cap| cap.name.as_str()))
                    .chain(surv.obsoletes.iter().map(|cap| cap.name.as_str()))
            })
            .collect()
    } else {
        HashSet::new()
    };
    let survivor_cap_touch = TouchNames::new(survivor_cap_names.iter().copied());
    // Every survivor raw requirement/conflict/obsolete
    // text, unioned once: the replaced-side arms below
    // judge against the union, never a fresh scan of
    // every survivor per replaced capability or path.
    // Both raw-text collections: a valid survivor naming
    // a path inside a rich requirement carries it in
    // `unparsable`, a malformed-identity survivor in
    // `malformed_caps`; either spelling touches.
    let mut survivor_raw_forms = TextForms::default();
    if needs_survivor_cap_names {
        for surv in &survivors {
            if foreign_arch(&cell.arch, surv.pkg) {
                continue;
            }
            for other in surv.unparsable.iter().chain(surv.malformed_caps.iter()) {
                if matches!(other.kind, "requires" | "conflicts" | "obsoletes") {
                    survivor_raw_forms.add_text(&other.text);
                }
            }
        }
    }
    for pkg in &replaced_pkgs {
        if foreign_arch(&cell.arch, pkg.pkg) {
            continue;
        }
        for raw in pkg.unparsable {
            if raw.kind != "provides" {
                continue;
            }
            if survivor_cap_touch.touches(&raw.text) || survivor_raw_forms.touches_text(&raw.text) {
                return CellVerdict::Unknown(format!(
                    "{}: unparsable provides capability {:?} touches a survivor capability",
                    pkg.pkg.name, raw.text
                ));
            }
        }
        for path in pkg
            .target_idx
            .map(|idx| index.pkg_file_paths(idx))
            .unwrap_or_default()
        {
            let normalized = normalized_path(&path);
            let text_touch = normalized != path && survivor_raw_forms.touches_name(&normalized);
            if normalized != path
                && (survivor_cap_names.contains(normalized.as_str()) || text_touch)
            {
                return CellVerdict::Unknown(format!(
                    "{:?}: a replaced file path is spelled so it only lexically names a required path",
                    pkg.pkg.name
                ));
            }
        }
    }
    let malformed_requires_touch = TouchNames::new(
        replaced_names
            .iter()
            .map(|name| name.as_str())
            .chain(candidate_obsoletes_names.iter().copied()),
    );
    let obsoletes_touch = TouchNames::new(candidate_obsoletes_names.iter().copied());
    for surv in &survivors {
        if foreign_arch(&cell.arch, surv.pkg) {
            continue;
        }
        for raw in surv.malformed_caps {
            let touched = match raw.kind {
                "name" => base_touch.touches(&raw.text),
                "requires" => malformed_requires_touch.touches(&raw.text),
                "provides" => obsoletes_touch.touches(&raw.text),
                _ => false,
            };
            if touched {
                return CellVerdict::Unknown(format!(
                    "{:?}: malformed name, arch or EVR on a survivor whose {} capability {:?} touches the candidate replacement",
                    surv.pkg.name, raw.kind, raw.text
                ));
            }
        }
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
    if replaced_pkgs
        .iter()
        .any(|pkg| !foreign_arch(&cell.arch, pkg.pkg) && malformed_identity(pkg.pkg))
    {
        return CellVerdict::Unknown(
            "a replaced target binary carries a malformed name, arch or EVR, so what the replacement removes cannot be read whole"
                .to_string(),
        );
    }
    let touch_names: BTreeSet<&str> = candidate
        .iter()
        .map(|cand| cand.pkg.name.as_str())
        .chain(
            replaced_pkgs
                .iter()
                .filter(|pkg| !foreign_arch(&cell.arch, pkg.pkg))
                .map(|pkg| pkg.pkg.name.as_str()),
        )
        .chain(
            candidate
                .iter()
                .flat_map(|cand| cand.obsoletes.iter().map(|cap| cap.name.as_str())),
        )
        .collect();
    // Owner rows touching a candidate path, exact or by
    // malformed spelling, from the file index: one lookup
    // per candidate path, never a survivor file scan.
    let mut normalized_candidate_owners: BTreeSet<usize> = BTreeSet::new();
    let mut exact_candidate_owners: BTreeSet<usize> = BTreeSet::new();
    for path in &candidate_paths {
        // The usrmerge alias is the same file: a
        // malformed survivor owning either spelling
        // touches the candidate path.
        let alias = usrmerge_alias(path);
        for spelling in std::iter::once(path.to_string()).chain(alias) {
            for at in index.normalized_entries(&spelling) {
                normalized_candidate_owners.insert(index.files[*at as usize].pkg as usize);
            }
            for entry in index.files_for_path(&spelling) {
                exact_candidate_owners.insert(entry.pkg as usize);
            }
        }
    }
    for surv in &survivors {
        if foreign_arch(&cell.arch, surv.pkg) {
            continue;
        }
        let malformed_path_touch = surv
            .target_idx
            .is_some_and(|idx| normalized_candidate_owners.contains(&idx));
        if malformed_path_touch {
            return CellVerdict::Unknown(format!(
                "{:?}: a survivor file path is spelled so it only lexically names a candidate path",
                surv.pkg.name
            ));
        }
        if !malformed_identity(surv.pkg) {
            continue;
        }
        // Requirement-text touch is judged whole above over
        // the retained raw texts; name and file touch remain.
        let name_touch = touch_names.contains(normalized_name(&surv.pkg.name).as_str());
        let file_touch = surv
            .target_idx
            .is_some_and(|idx| exact_candidate_owners.contains(&idx));
        if name_touch || file_touch {
            return CellVerdict::Unknown(format!(
                "{:?}: malformed name, arch or EVR on a survivor touching the candidate replacement",
                surv.pkg.name
            ));
        }
    }
    CellVerdict::Pass
}

/// The usrmerge alias of a path: `/bin`, `/sbin`, `/lib`
/// and `/lib64` are symlinks into `/usr` on a merged
/// system, so the two spellings name one file. `None`
/// for a path outside those trees (and for the tree
/// roots themselves, whose ownership is the filesystem
/// package's, not a clash between spellings).
fn usrmerge_alias(path: &str) -> Option<String> {
    for (legacy, merged) in [
        ("/bin/", "/usr/bin/"),
        ("/sbin/", "/usr/sbin/"),
        ("/lib64/", "/usr/lib64/"),
        ("/lib/", "/usr/lib/"),
    ] {
        if let Some(rest) = path.strip_prefix(legacy) {
            return Some(format!("{merged}{rest}"));
        }
        if let Some(rest) = path.strip_prefix(merged) {
            return Some(format!("{legacy}{rest}"));
        }
    }
    None
}

/// A shared directory: not a conflict unless both sides
/// record a mode or owner and they differ.
fn shared_dir(a: &PackageFile, b: &PackageFile) -> bool {
    a.is_dir
        && b.is_dir
        && !matches!((&a.mode, &b.mode), (Some(x), Some(y)) if x != y)
        && !matches!((&a.owner, &b.owner), (Some(x), Some(y)) if x != y)
}

/// A symlink into the update-alternatives farm for its
/// own name: `/usr/bin/markdown` ->
/// `/etc/alternatives/markdown`, the link every
/// alternatives provider owns at the same path.
fn alternatives_link(file: &PackageFile) -> bool {
    let Some(target) = &file.link_target else {
        return false;
    };
    let Some(name) = file.path.rsplit('/').next() else {
        return false;
    };
    if name.is_empty() {
        return false;
    }
    if target == &format!("/etc/alternatives/{name}") {
        return true;
    }
    // A relative spelling into the farm resolves
    // against the file parent directory and must land
    // exactly on the farm path; a sibling tree proves
    // no shared shape.
    if target.starts_with(char::from(47u8)) {
        return false;
    }
    let mut parts: Vec<&str> = file
        .path
        .rsplit_once(char::from(47u8))
        .map(|(parent, _)| {
            parent
                .split(char::from(47u8))
                .filter(|x| !x.is_empty())
                .collect()
        })
        .unwrap_or_default();
    for segment in target.split(char::from(47u8)) {
        match segment {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            other => parts.push(other),
        }
    }
    parts == ["etc", "alternatives", name]
}

/// Metadata proving a real (non-link) file: a recorded
/// digest with no link target. A symlink's digest is
/// empty or absent in the header evidence, and repodata
/// records neither, so absence proves nothing.
fn proven_real_file(file: &PackageFile) -> bool {
    file.link_target.is_none()
        && file
            .digest
            .as_deref()
            .is_some_and(|digest| !digest.is_empty())
}

/// The co-ownership shapes a published repository
/// carries by construction, exempt from the file-clash
/// reading however the per-file identity evidence reads:
///
/// - ghost against ghost: the update-alternatives
///   managed link (`/etc/alternatives/*`, the ghost
///   soname and `java` links) every provider owns; the
///   payload is created by scriptlets, not shipped, so
///   co-ownership is the mechanism, not a clash;
/// - an alternatives link against a co-owner whose
///   metadata does not prove a real file at the path
///   (repodata proves nothing about the survivor's
///   link, and every provider spells the same link);
/// - a `-32bit` pair at the same EVR: the pair is
///   co-installable by construction and shares its
///   architecture-independent files (documentation,
///   configuration) from one build.
fn exempt_coownership(
    a_pkg: &Parsed<'_>,
    a_file: &PackageFile,
    b_pkg: &Parsed<'_>,
    b_file: &PackageFile,
) -> bool {
    // Proven difference defeats every exemption: the
    // shapes pass only while identity is unproven or
    // identical. Ghost link targets may spell
    // differently by construction (each provider
    // points the managed link at its own payload), so
    // that one variance is exempt; kind, mode, owner
    // and digest clashes are not.
    if a_file.ghost && b_file.ghost && !provably_different_ignoring_link(a_file, b_file) {
        return true;
    }
    if !provably_different(a_file, b_file)
        && ((alternatives_link(a_file) && !proven_real_file(b_file))
            || (alternatives_link(b_file) && !proven_real_file(a_file)))
    {
        return true;
    }
    a_pkg.pkg.evr == b_pkg.pkg.evr
        && !provably_different(a_file, b_file)
        && (a_pkg.pkg.name.strip_suffix("-32bit") == Some(b_pkg.pkg.name.as_str())
            || b_pkg.pkg.name.strip_suffix("-32bit") == Some(a_pkg.pkg.name.as_str()))
}

/// Whether the per-file evidence proves two co-owned
/// files different: a directory against a non-directory,
/// recorded digests, link targets, modes or owners that
/// disagree, or a proven symlink against a proven real
/// file. Missing metadata on either side proves
/// nothing: repodata carries no digest, link target,
/// mode or owner for the target side, so the ordinary
/// candidate-against-survivor co-ownership is unproven
/// identity, judged Unknown by the caller, never a
/// proven clash.
fn provably_different_ignoring_link(a: &PackageFile, b: &PackageFile) -> bool {
    // Kind still counts: a proven symlink against a
    // proven real file is a clash, only target against
    // target spelling is exempt.
    if (a.link_target.is_some() && proven_real_file(b))
        || (b.link_target.is_some() && proven_real_file(a))
    {
        return true;
    }
    let mut a = a.clone();
    let mut b = b.clone();
    a.link_target = None;
    b.link_target = None;
    provably_different(&a, &b)
}

fn provably_different(a: &PackageFile, b: &PackageFile) -> bool {
    if a.is_dir != b.is_dir {
        return true;
    }
    if matches!((&a.digest, &b.digest), (Some(x), Some(y)) if !x.is_empty() && !y.is_empty() && x != y)
    {
        return true;
    }
    if matches!((&a.link_target, &b.link_target), (Some(x), Some(y)) if x != y) {
        return true;
    }
    if matches!((&a.mode, &b.mode), (Some(x), Some(y)) if x != y) {
        return true;
    }
    if matches!((&a.owner, &b.owner), (Some(x), Some(y)) if x != y) {
        return true;
    }
    (a.link_target.is_some() && proven_real_file(b))
        || (b.link_target.is_some() && proven_real_file(a))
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
            source: None,
            provides: vec![],
            requires: vec![],
            conflicts: vec![],
            obsoletes: vec![],
            files: vec![file(&format!("/usr/bin/{name}"))],
        }
    }

    fn sourced(
        mut pkg: BinaryPackage,
        name: &str,
        version: Option<&str>,
        release: Option<&str>,
    ) -> BinaryPackage {
        pkg.source = Some(SourceIdentity {
            name: name.to_string(),
            version: version.map(str::to_string),
            release: release.map(str::to_string),
        });
        pkg
    }

    fn cell(candidate: Vec<BinaryPackage>, target: Vec<BinaryPackage>) -> RepoCell {
        RepoCell {
            project: "openSUSE:Factory".to_string(),
            source_package: "foo".to_string(),
            repository: "standard".to_string(),
            arch: "x86_64".to_string(),
            complete: true,
            judged: true,
            target_identity: None,
            candidate,
            target,
        }
    }

    fn hex64(seed: &str) -> String {
        let mut hex: String = seed.bytes().map(|byte| format!("{byte:02x}")).collect();
        while hex.len() < 64 {
            hex.push('0');
        }
        hex.truncate(64);
        hex
    }

    fn identity(tag: &str) -> SnapshotIdentity {
        SnapshotIdentity {
            project: "openSUSE:Factory".to_string(),
            repository: "standard".to_string(),
            arch: "x86_64".to_string(),
            sources: vec![SnapshotSource {
                url: format!("https://example.invalid/{tag}"),
                arch: Some("x86_64".to_string()),
                archfilter: None,
                repomd_revision: Some(tag.to_string()),
                primary_checksum: SnapshotChecksum {
                    algorithm: "sha256".to_string(),
                    value: hex64(&format!("primary-{tag}")),
                },
                filelists_checksum: SnapshotChecksum {
                    algorithm: "sha256".to_string(),
                    value: hex64(&format!("filelists-{tag}")),
                },
            }],
        }
    }

    fn outcome(candidate: Vec<BinaryPackage>, target: Vec<BinaryPackage>) -> CheckOutcome {
        installcheck_outcome(Some(&[cell(candidate, target)]))
    }

    #[test]
    fn dependency_bound_omits_release_and_epoch_like_rpm() {
        // rpmverOverlap: a provider 2.0-1 satisfies `= 2.0`
        // and a provider 2.0 satisfies `= 2.0-1` (release
        // compares only when both sides name it), but epoch
        // always compares with absent as 0, so 3:2.0-1 does
        // not satisfy `= 2.0`.
        for (provider_evr, bound, passes) in [
            ("2.0-1", "foo = 2.0", true),
            ("2.0", "foo = 2.0-1", true),
            ("3:2.0-1", "foo = 2.0", false),
            ("3:2.0-1", "foo = 3:2.0", true),
            ("3:2.0-1", "foo = 2:2.0", false),
            ("2.0-2", "foo = 2.0-1", false),
            ("2.0-1", "foo = 2.0-1", true),
        ] {
            let mut cand = pkg("bar", "1.0-1");
            cand.requires = vec![bound.to_string()];
            let result = outcome(vec![cand], vec![pkg("foo", provider_evr)]);
            if passes {
                assert_eq!(result, CheckOutcome::Pass, "{provider_evr} vs {bound}");
            } else {
                assert!(
                    matches!(result, CheckOutcome::Fail { .. }),
                    "{provider_evr} vs {bound}: {result:?}"
                );
            }
        }
    }

    #[test]
    fn malformed_capability_evr_reads_unknown_never_decides() {
        // The shared EVR grammar rejects a second dash and a
        // version naming no alphanumeric head; capability
        // validation uses the same grammar.
        for bound in ["foo = 1.0-1-2", "foo = .1", "foo = 1.0-", "foo = :1.0"] {
            let mut cand = pkg("bar", "1.0-1");
            cand.requires = vec![bound.to_string()];
            let result = outcome(vec![cand], vec![pkg("foo", "1.0-1")]);
            assert!(
                matches!(result, CheckOutcome::Unknown { .. }),
                "{bound}: {result:?}"
            );
        }
        // An unparsable comparison itself is unknown.
        let req = Capability::parse("foo = 2.0").expect("bound parses");
        let provide = Capability {
            name: "foo".to_string(),
            op: Some(CapOp::Equal),
            evr: Some("1.0-1-2".to_string()),
        };
        assert_eq!(req.satisfied_by(&provide), None);
    }

    #[test]
    fn snapshot_binds_source_identity_not_binary_names() {
        // A dotted maintenance source producing only a
        // differently named subpackage binds; a snapshot
        // for another source, another project, or with no
        // judged candidate cell does not.
        let mut judged = cell(vec![pkg("libfoo1", "2.0-1")], vec![pkg("libfoo1", "1.0-1")]);
        judged.source_package = "foo.openSUSE_Leap_16.0_Update".to_string();
        assert!(snapshot_bound(
            std::slice::from_ref(&judged),
            "openSUSE:Factory",
            "foo.openSUSE_Leap_16.0_Update"
        ));
        assert!(!snapshot_bound(
            std::slice::from_ref(&judged),
            "openSUSE:Factory",
            "foo"
        ));
        assert!(!snapshot_bound(
            std::slice::from_ref(&judged),
            "devel:foo",
            "foo.openSUSE_Leap_16.0_Update"
        ));
        let mut empty = judged.clone();
        empty.candidate.clear();
        assert!(!snapshot_bound(
            &[empty],
            "openSUSE:Factory",
            "foo.openSUSE_Leap_16.0_Update"
        ));
        let mut unjudged = judged;
        unjudged.judged = false;
        assert!(!snapshot_bound(
            &[unjudged],
            "openSUSE:Factory",
            "foo.openSUSE_Leap_16.0_Update"
        ));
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
    fn unversioned_provide_satisfies_versioned_requirement() {
        let mut cand = pkg("foo", "2.0-1");
        cand.requires = vec!["bar >= 2.0".to_string()];
        // The unversioned alias satisfies by name; the
        // self-provide at 3.0-1 satisfies by version.
        let mut bar = pkg("bar", "3.0-1");
        bar.provides = vec!["bar".to_string()];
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
    fn candidate_sibling_requirement_shapes_pass() {
        // The widened snapshot replay's false positives:
        // intra-source sibling requirements the published
        // repository carries. A `-lang` sibling requires
        // the base name at the build version; the sibling
        // providing it carries the alias unversioned. A
        // dictionary sibling requires the base package,
        // which obsoletes a virtual provide the sibling
        // carries. Both pass; the same shapes against a
        // surviving target provider stay strict.
        let mut lang = pkg("foo-lang", "2.0-1");
        lang.arch = "noarch".to_string();
        lang.provides = vec!["locale(foo:ar)".to_string()];
        lang.requires = vec!["foo-base = 2.0".to_string()];
        let mut lib = pkg("libfoo", "2.0-1");
        lib.provides = vec!["foo-base".to_string()];
        assert_eq!(
            outcome(
                vec![lang.clone(), lib],
                vec![pkg("foo-lang", "1.0-1"), pkg("libfoo", "1.0-1")]
            ),
            CheckOutcome::Pass
        );
        // The unversioned alias on a survivor satisfies
        // the versioned requirement by name as well: the
        // solver resolves the published shape either way.
        let mut survivor_lib = pkg("barfoo", "1.0-1");
        survivor_lib.provides = vec!["foo-base".to_string()];
        assert_eq!(
            outcome(vec![lang], vec![pkg("foo-lang", "1.0-1"), survivor_lib]),
            CheckOutcome::Pass
        );
        let mut dict = pkg("dict-af", "2.0-1");
        dict.arch = "noarch".to_string();
        dict.provides = vec![
            "locale(spellchecker:af)".to_string(),
            "dict-african".to_string(),
        ];
        dict.requires = vec!["dict-base".to_string()];
        let mut base = pkg("dict-base", "2.0-1");
        base.obsoletes = vec!["dict-african".to_string()];
        assert_eq!(
            outcome(
                vec![dict, base],
                vec![pkg("dict-af", "1.0-1"), pkg("dict-base", "1.0-1")]
            ),
            CheckOutcome::Pass
        );
    }

    #[test]
    fn candidate_sibling_version_mismatch_fails() {
        // A sibling provide is still version-tested: the
        // intra-source shape skips obsoletes only,
        // never `satisfied_by`.
        let mut app = pkg("app", "2.0-1");
        app.requires = vec!["foo >= 99".to_string()];
        let mut foo = pkg("foo", "1.0-1");
        foo.provides = vec!["foo = 1.0".to_string()];
        assert!(matches!(
            outcome(
                vec![app, foo],
                vec![pkg("app", "1.0-1"), pkg("foo", "1.0-1")]
            ),
            CheckOutcome::Fail { .. }
        ));
    }

    #[test]
    fn candidate_sibling_explicit_conflict_fails() {
        // The recorded dictionary shape obsoletes a virtual
        // provide; an explicit Conflicts between siblings
        // is not that shape and must not pass, in either
        // direction.
        for provider_conflicts in [true, false] {
            let mut app = pkg("app", "2.0-1");
            app.requires = vec!["foo".to_string()];
            let mut foo = pkg("foo", "2.0-1");
            if provider_conflicts {
                foo.conflicts = vec!["app".to_string()];
            } else {
                app.conflicts = vec!["foo".to_string()];
            }
            assert!(
                matches!(
                    outcome(
                        vec![app, foo],
                        vec![pkg("app", "1.0-1"), pkg("foo", "1.0-1")]
                    ),
                    CheckOutcome::Fail { .. }
                ),
                "provider_conflicts={provider_conflicts}"
            );
        }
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
            "(foo unless bar)",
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
    fn range_with_requirement_judges_same_provider() {
        // The recorded Factory shape: a version range as
        // . One provider in
        // range resolves it; providers only outside it
        // fail, even when two provider versions would
        // satisfy the bounds separately (that is the
        // false Pass expanding  into two plain
        // requirements would earn).
        let mut cand = pkg("foo", "2.0-1");
        cand.requires = vec!["(bar >= 1.0 with bar < 2.0)".to_string()];
        assert_eq!(
            outcome(
                vec![cand.clone()],
                vec![pkg("foo", "1.0-1"), pkg("bar", "1.5-1")]
            ),
            CheckOutcome::Pass
        );
        assert!(matches!(
            outcome(
                vec![cand.clone()],
                vec![
                    pkg("foo", "1.0-1"),
                    pkg("bar", "0.5-1"),
                    pkg("bar", "2.5-1")
                ]
            ),
            CheckOutcome::Fail { .. }
        ));
        // A parenthesised plain requirement is the plain
        // requirement, judged the same way.
        let mut cand = pkg("foo", "2.0-1");
        cand.requires = vec!["(bar >= 1.0)".to_string()];
        assert_eq!(
            outcome(
                vec![cand.clone()],
                vec![pkg("foo", "1.0-1"), pkg("bar", "1.5-1")]
            ),
            CheckOutcome::Pass
        );
        assert!(matches!(
            outcome(vec![cand], vec![pkg("foo", "1.0-1"), pkg("bar", "0.5-1")]),
            CheckOutcome::Fail { .. }
        ));
        // The recorded generator-name shape, an
        // unversioned provide satisfying both bounds by
        // name (the plain-requirement reading), a sibling
        // provider, and a conflicting sole in-range
        // provider all judge as their plain forms do.
        let mut cand = pkg("foo", "2.0-1");
        cand.requires =
            vec!["(python3.13dist(bar) < 2.0 with python3.13dist(bar) >= 1.0)".to_string()];
        let mut provider = pkg("provider", "1.0-1");
        provider.provides = vec!["python3.13dist(bar) = 1.5".to_string()];
        assert_eq!(
            outcome(vec![cand], vec![pkg("foo", "1.0-1"), provider]),
            CheckOutcome::Pass
        );
        let mut cand = pkg("foo", "2.0-1");
        cand.requires = vec!["(bar >= 1.0 with bar < 2.0)".to_string()];
        let mut provider = pkg("provider", "1.0-1");
        provider.provides = vec!["bar".to_string()];
        assert_eq!(
            outcome(
                vec![cand.clone()],
                vec![pkg("foo", "1.0-1"), provider.clone()]
            ),
            CheckOutcome::Pass
        );
        provider.conflicts = vec!["foo".to_string()];
        assert!(matches!(
            outcome(vec![cand.clone()], vec![pkg("foo", "1.0-1"), provider]),
            CheckOutcome::Fail { .. }
        ));
        let mut sibling = pkg("foo-lib", "2.0-1");
        sibling.provides = vec!["bar = 1.5".to_string()];
        assert_eq!(
            outcome(
                vec![cand, sibling],
                vec![pkg("foo", "1.0-1"), pkg("foo-lib", "1.0-1")]
            ),
            CheckOutcome::Pass
        );
        // A survivor range requirement the replacement
        // moves out of range is a proven dropped Fail;
        // staying in range passes.
        let mut user = pkg("user", "1.0-1");
        user.requires = vec!["(foo >= 1.0 with foo < 2.0)".to_string()];
        assert!(matches!(
            outcome(
                vec![pkg("foo", "2.0-1")],
                vec![pkg("foo", "1.5-1"), user.clone()]
            ),
            CheckOutcome::Fail { .. }
        ));
        assert_eq!(
            outcome(vec![pkg("foo", "1.6-1")], vec![pkg("foo", "1.5-1"), user]),
            CheckOutcome::Pass
        );
        // Every other rich shape stays unjudged: a
        // nested group and a mixed shape read Unknown
        // on the candidate, never a guessed verdict. A
        // different-name `with` and unversioned `with`
        // sides are judged in
        // `with_requirement_judges_same_provider`, and
        // `and` and else branches in their own tests.
        for bad in [
            "(bar >= 1.0 unless bar < 2.0)",
            "((bar >= 1.0 with bar < 2.0))",
            "(bar >= 1.0 with bar < 2.0 or baz)",
        ] {
            let mut cand = pkg("foo", "2.0-1");
            cand.requires = vec![bad.to_string()];
            assert!(
                matches!(
                    outcome(
                        vec![cand],
                        vec![
                            pkg("foo", "1.0-1"),
                            pkg("bar", "1.5-1"),
                            pkg("baz", "1.0-1")
                        ]
                    ),
                    CheckOutcome::Unknown { .. }
                ),
                "{bad:?}"
            );
        }
    }

    #[test]
    fn or_requirement_judges_alternatives() {
        // The recorded rich alternative shape: one
        // alternative satisfied by a co-installable
        // provider resolves the requirement, versioned
        // alternatives take the version test, and no
        // alternative satisfied is a proven unresolved
        // Fail, never an unparsable Unknown.
        let mut cand = pkg("foo", "2.0-1");
        cand.requires = vec!["(bar >= 2.0 or baz)".to_string()];
        assert_eq!(
            outcome(
                vec![cand.clone()],
                vec![
                    pkg("foo", "1.0-1"),
                    pkg("bar", "1.0-1"),
                    pkg("baz", "1.0-1")
                ]
            ),
            CheckOutcome::Pass
        );
        assert_eq!(
            outcome(
                vec![cand.clone()],
                vec![pkg("foo", "1.0-1"), pkg("bar", "2.5-1")]
            ),
            CheckOutcome::Pass
        );
        assert!(matches!(
            outcome(
                vec![cand.clone()],
                vec![pkg("foo", "1.0-1"), pkg("bar", "1.0-1")]
            ),
            CheckOutcome::Fail { .. }
        ));
        // Three alternatives, a file-path alternative, and
        // a sibling provider judge as their plain forms do.
        let mut cand = pkg("foo", "2.0-1");
        cand.requires = vec!["(bar or /usr/bin/baz or qux >= 1.0)".to_string()];
        let mut provider = pkg("provider", "1.0-1");
        provider.files = vec![file("/usr/bin/baz")];
        assert_eq!(
            outcome(vec![cand], vec![pkg("foo", "1.0-1"), provider]),
            CheckOutcome::Pass
        );
        let mut cand = pkg("foo", "2.0-1");
        cand.requires = vec!["(bar or baz)".to_string()];
        let mut sibling = pkg("foo-lib", "2.0-1");
        sibling.provides = vec!["baz = 1.0".to_string()];
        assert_eq!(
            outcome(
                vec![cand, sibling],
                vec![pkg("foo", "1.0-1"), pkg("foo-lib", "1.0-1")]
            ),
            CheckOutcome::Pass
        );
        // A conflicting sole provider of one alternative
        // does not resolve it; the other alternative's
        // clean provider still does.
        let mut cand = pkg("foo", "2.0-1");
        cand.requires = vec!["(bar or baz)".to_string()];
        let mut bar = pkg("bar", "1.0-1");
        bar.conflicts = vec!["foo".to_string()];
        assert!(matches!(
            outcome(vec![cand.clone()], vec![pkg("foo", "1.0-1"), bar.clone()]),
            CheckOutcome::Fail { .. }
        ));
        assert_eq!(
            outcome(
                vec![cand],
                vec![pkg("foo", "1.0-1"), bar, pkg("baz", "1.0-1")]
            ),
            CheckOutcome::Pass
        );
        // A survivor alternative requirement the
        // replacement drops one side of still resolves on
        // the other; dropping both is a proven Fail.
        let mut user = pkg("user", "1.0-1");
        user.requires = vec!["(foo >= 2.0 or baz)".to_string()];
        assert_eq!(
            outcome(
                vec![pkg("foo", "1.5-1")],
                vec![pkg("foo", "2.5-1"), pkg("baz", "1.0-1"), user.clone()]
            ),
            CheckOutcome::Pass
        );
        assert!(matches!(
            outcome(vec![pkg("foo", "1.5-1")], vec![pkg("foo", "2.5-1"), user]),
            CheckOutcome::Fail { .. }
        ));
        // Sole satisfaction by a plausible dropped
        // output is unproven for an alternatives
        // requirement too; the other alternative's clean
        // provider resolves it.
        let mut user = pkg("user", "1.0-1");
        user.requires = vec!["(foo-tools or baz)".to_string()];
        let result = outcome(
            vec![pkg("foo", "2.0-1")],
            vec![pkg("foo", "1.0-1"), pkg("foo-tools", "1.0-1"), user.clone()],
        );
        assert!(matches!(result, CheckOutcome::Unknown { .. }), "{result:?}");
        assert_eq!(
            outcome(
                vec![pkg("foo", "2.0-1")],
                vec![
                    pkg("foo", "1.0-1"),
                    pkg("foo-tools", "1.0-1"),
                    pkg("baz", "1.0-1"),
                    user
                ],
            ),
            CheckOutcome::Pass
        );
        // Replay classification: an alternatives
        // requirement recorded on a snapshot row that
        // neither alternative satisfies in the snapshot
        // counts snapshot-broken; the same requirement on
        // a candidate the snapshot does not carry stays a
        // false positive.
        let mut broken = pkg("foo", "1.0-1");
        broken.requires = vec!["(bar or baz)".to_string()];
        let mut broken_cand = pkg("foo", "2.0-1");
        broken_cand.requires = vec!["(bar or baz)".to_string()];
        let mut missing_cand = pkg("newpkg", "2.0-1");
        missing_cand.requires = vec!["(bar or baz)".to_string()];
        let report = replay_candidate_set(
            "openSUSE:Factory",
            "standard",
            "x86_64",
            Some(identity("replay-or")),
            vec![broken, pkg("newpkg", "1.0-1")],
            &[
                ReplayCase {
                    name: "broken-or".to_string(),
                    source_package: "foo".to_string(),
                    candidate: vec![broken_cand],
                    expected: ReplayExpectation::Pass,
                },
                ReplayCase {
                    name: "missing-or".to_string(),
                    source_package: "newpkg".to_string(),
                    candidate: vec![missing_cand],
                    expected: ReplayExpectation::Pass,
                },
            ],
        );
        assert_eq!(
            (report.snapshot_broken, report.false_positives),
            (1, 1),
            "{report:?}"
        );
        // Same-name alternatives judge per provider
        // version: a version between them satisfies
        // neither, either side satisfies one.
        let mut cand = pkg("foo", "2.0-1");
        cand.requires = vec!["(bar < 1.0 or bar >= 2.0)".to_string()];
        assert!(matches!(
            outcome(
                vec![cand.clone()],
                vec![pkg("foo", "1.0-1"), pkg("bar", "1.5-1")]
            ),
            CheckOutcome::Fail { .. }
        ));
        assert_eq!(
            outcome(vec![cand], vec![pkg("foo", "1.0-1"), pkg("bar", "2.5-1")]),
            CheckOutcome::Pass
        );
        // An alternatives requirement is not an exact-EVR
        // pin: the old build naming the survivor only as
        // one alternative does not bind it as a plausible
        // dropped output.
        let mut old = pkg("foo", "1.0-1");
        old.requires = vec!["(otherlib = 1.0-1 or baz)".to_string()];
        let mut user = pkg("user", "1.0-1");
        user.requires = vec!["otherlib".to_string()];
        assert_eq!(
            outcome(
                vec![pkg("foo", "2.0-1")],
                vec![old, pkg("otherlib", "1.0-1"), user],
            ),
            CheckOutcome::Pass
        );
        // Rich alternatives in conflicts stay unparsable:
        // the judged shape is a requirement shape only.
        let mut cand = pkg("foo", "2.0-1");
        cand.conflicts = vec!["(bar or baz)".to_string()];
        assert!(matches!(
            outcome(vec![cand], vec![pkg("foo", "1.0-1")]),
            CheckOutcome::Unknown { .. }
        ));
        // Mixed and nested rich shapes stay unjudged: an
        // alternative carrying its own boolean operator
        // reads Unknown on the candidate, never a guessed
        // verdict.
        for bad in [
            "(bar or baz and qux)",
            "(bar or (baz or qux))",
            "(bar or)",
            "(or bar)",
            "(bar or baz >= )",
        ] {
            let mut cand = pkg("foo", "2.0-1");
            cand.requires = vec![bad.to_string()];
            assert!(
                matches!(
                    outcome(
                        vec![cand],
                        vec![
                            pkg("foo", "1.0-1"),
                            pkg("bar", "1.0-1"),
                            pkg("baz", "1.0-1"),
                            pkg("qux", "1.0-1")
                        ]
                    ),
                    CheckOutcome::Unknown { .. }
                ),
                "{bad:?}"
            );
        }
    }

    #[test]
    fn conditional_requirement_judges_trigger() {
        // The recorded rich conditional shape: the required
        // capability resolving through a co-installable
        // provider resolves `(bar if baz)` whatever the
        // trigger, and no trigger provider in the judged
        // set resolves it vacuously. The required
        // capability proven unresolvable while a trigger
        // provider merely exists is Unknown, never a
        // guessed Fail: the trigger may not be installed
        // beside the requirer.
        let mut cand = pkg("foo", "2.0-1");
        cand.requires = vec!["(bar >= 2.0 if baz)".to_string()];
        assert_eq!(
            outcome(
                vec![cand.clone()],
                vec![
                    pkg("foo", "1.0-1"),
                    pkg("bar", "2.5-1"),
                    pkg("baz", "1.0-1")
                ]
            ),
            CheckOutcome::Pass
        );
        assert!(matches!(
            outcome(
                vec![cand.clone()],
                vec![
                    pkg("foo", "1.0-1"),
                    pkg("bar", "1.0-1"),
                    pkg("baz", "1.0-1")
                ]
            ),
            CheckOutcome::Unknown { .. }
        ));
        assert_eq!(
            outcome(
                vec![cand.clone()],
                vec![pkg("foo", "1.0-1"), pkg("bar", "1.0-1")]
            ),
            CheckOutcome::Pass
        );
        assert_eq!(
            outcome(vec![cand], vec![pkg("foo", "1.0-1")]),
            CheckOutcome::Pass
        );
        // A versioned trigger takes the version test: a
        // trigger provider below the bound cannot fire it.
        let mut cand = pkg("foo", "2.0-1");
        cand.requires = vec!["(bar if baz >= 2.0)".to_string()];
        assert_eq!(
            outcome(
                vec![cand.clone()],
                vec![pkg("foo", "1.0-1"), pkg("baz", "1.0-1")]
            ),
            CheckOutcome::Pass
        );
        assert!(matches!(
            outcome(vec![cand], vec![pkg("foo", "1.0-1"), pkg("baz", "2.5-1")]),
            CheckOutcome::Unknown { .. }
        ));
        // A trigger the requirer itself satisfies definitely
        // fires: the required capability proven
        // unresolvable is then a proven Fail.
        let mut cand = pkg("foo", "2.0-1");
        cand.requires = vec!["(bar if foo)".to_string()];
        assert!(matches!(
            outcome(vec![cand.clone()], vec![pkg("foo", "1.0-1")]),
            CheckOutcome::Fail { .. }
        ));
        assert_eq!(
            outcome(vec![cand], vec![pkg("foo", "1.0-1"), pkg("bar", "1.0-1")]),
            CheckOutcome::Pass
        );
        // A conflicting sole provider of the required
        // capability does not resolve it, and with the
        // trigger merely present that is Unknown; without
        // a trigger provider it is vacuous.
        let mut cand = pkg("foo", "2.0-1");
        cand.requires = vec!["(bar if baz)".to_string()];
        let mut bar = pkg("bar", "1.0-1");
        bar.conflicts = vec!["foo".to_string()];
        assert!(matches!(
            outcome(
                vec![cand.clone()],
                vec![pkg("foo", "1.0-1"), bar.clone(), pkg("baz", "1.0-1")]
            ),
            CheckOutcome::Unknown { .. }
        ));
        assert_eq!(
            outcome(vec![cand], vec![pkg("foo", "1.0-1"), bar]),
            CheckOutcome::Pass
        );
        // A file-path required capability and a sibling
        // provider judge as their plain forms do; a
        // foreign-arch trigger provider cannot fire in
        // this cell.
        let mut cand = pkg("foo", "2.0-1");
        cand.requires = vec!["(/usr/bin/bar if baz)".to_string()];
        assert_eq!(
            outcome(
                vec![cand],
                vec![
                    pkg("foo", "1.0-1"),
                    pkg("bar", "1.0-1"),
                    pkg("baz", "1.0-1")
                ]
            ),
            CheckOutcome::Pass
        );
        let mut cand = pkg("foo", "2.0-1");
        cand.requires = vec!["(bar if baz)".to_string()];
        let mut sibling = pkg("foo-lib", "2.0-1");
        sibling.provides = vec!["bar = 1.0".to_string()];
        assert_eq!(
            outcome(
                vec![cand.clone(), sibling],
                vec![
                    pkg("foo", "1.0-1"),
                    pkg("foo-lib", "1.0-1"),
                    pkg("baz", "1.0-1")
                ]
            ),
            CheckOutcome::Pass
        );
        let mut foreign_baz = pkg("baz", "1.0-1");
        foreign_baz.arch = "aarch64".to_string();
        assert_eq!(
            outcome(vec![cand], vec![pkg("foo", "1.0-1"), foreign_baz]),
            CheckOutcome::Pass
        );
        // A survivor conditional the replacement moves out
        // of range is Unknown while the trigger merely
        // exists, Pass when the required capability still
        // resolves or the trigger cannot fire, and a
        // proven dropped Fail when the trigger definitely
        // fires: satisfied by the candidate replacement,
        // or by the survivor itself.
        let mut user = pkg("user", "1.0-1");
        user.requires = vec!["(foo >= 2.0 if baz)".to_string()];
        assert!(matches!(
            outcome(
                vec![pkg("foo", "1.5-1")],
                vec![pkg("foo", "2.5-1"), pkg("baz", "1.0-1"), user.clone()]
            ),
            CheckOutcome::Unknown { .. }
        ));
        assert_eq!(
            outcome(
                vec![pkg("foo", "2.6-1")],
                vec![pkg("foo", "2.5-1"), pkg("baz", "1.0-1"), user.clone()]
            ),
            CheckOutcome::Pass
        );
        assert_eq!(
            outcome(vec![pkg("foo", "1.5-1")], vec![pkg("foo", "2.5-1"), user]),
            CheckOutcome::Pass
        );
        let mut old = pkg("foo", "1.0-1");
        old.provides = vec!["bar".to_string()];
        let mut user = pkg("user", "1.0-1");
        user.requires = vec!["(bar if foo)".to_string()];
        assert!(matches!(
            outcome(vec![pkg("foo", "2.0-1")], vec![old.clone(), user]),
            CheckOutcome::Fail { .. }
        ));
        let mut user = pkg("user", "1.0-1");
        user.requires = vec!["(bar if user)".to_string()];
        assert!(matches!(
            outcome(vec![pkg("foo", "2.0-1")], vec![old, user]),
            CheckOutcome::Fail { .. }
        ));
        // Sole satisfaction by a plausible dropped output
        // is unproven for a conditional requirement while
        // the trigger can fire; a clean provider resolves
        // it, and no trigger provider makes it vacuous
        // however the required capability is provided.
        let mut user = pkg("user", "1.0-1");
        user.requires = vec!["(foo-tools if baz)".to_string()];
        let result = outcome(
            vec![pkg("foo", "2.0-1")],
            vec![
                pkg("foo", "1.0-1"),
                pkg("foo-tools", "1.0-1"),
                pkg("baz", "1.0-1"),
                user.clone(),
            ],
        );
        assert!(matches!(result, CheckOutcome::Unknown { .. }), "{result:?}");
        let mut clean = pkg("tools-provider", "1.0-1");
        clean.provides = vec!["foo-tools".to_string()];
        assert_eq!(
            outcome(
                vec![pkg("foo", "2.0-1")],
                vec![
                    pkg("foo", "1.0-1"),
                    pkg("foo-tools", "1.0-1"),
                    pkg("baz", "1.0-1"),
                    clean,
                    user.clone()
                ],
            ),
            CheckOutcome::Pass
        );
        assert_eq!(
            outcome(
                vec![pkg("foo", "2.0-1")],
                vec![pkg("foo", "1.0-1"), pkg("foo-tools", "1.0-1"), user],
            ),
            CheckOutcome::Pass
        );
        // A sibling candidate output satisfying the
        // trigger is not definitely installed beside a
        // candidate requirer: Unknown, never a Fail.
        let mut cand = pkg("foo", "2.0-1");
        cand.requires = vec!["(bar if baz)".to_string()];
        assert!(matches!(
            outcome(
                vec![cand, pkg("baz", "2.0-1")],
                vec![pkg("foo", "1.0-1"), pkg("baz", "1.0-1")]
            ),
            CheckOutcome::Unknown { .. }
        ));
        // Unparsable provide text naming a judged
        // survivor conditional's trigger hides whether
        // the trigger fires, so the vacuous reading is
        // unproven: Unknown, on the dropped-requirement
        // arm and on the dropped-output arm alike. The
        // same text beside a conditional this cell does
        // not judge poisons nothing.
        let mut other = pkg("other", "1.0-1");
        other.provides = vec!["(baz or qux)".to_string()];
        let mut old = pkg("foo", "1.0-1");
        old.provides = vec!["bar".to_string()];
        let mut user = pkg("user", "1.0-1");
        user.requires = vec!["(bar if baz)".to_string()];
        assert!(matches!(
            outcome(
                vec![pkg("foo", "2.0-1")],
                vec![old, user.clone(), other.clone()]
            ),
            CheckOutcome::Unknown { .. }
        ));
        let mut user = pkg("user", "1.0-1");
        user.requires = vec!["(foo-tools if baz)".to_string()];
        assert!(matches!(
            outcome(
                vec![pkg("foo", "2.0-1")],
                vec![
                    pkg("foo", "1.0-1"),
                    pkg("foo-tools", "1.0-1"),
                    user,
                    other.clone()
                ]
            ),
            CheckOutcome::Unknown { .. }
        ));
        let mut user = pkg("user", "1.0-1");
        user.requires = vec!["(bar if baz)".to_string()];
        assert_eq!(
            outcome(
                vec![pkg("foo", "2.0-1")],
                vec![pkg("foo", "1.0-1"), pkg("bar", "1.0-1"), user, other]
            ),
            CheckOutcome::Pass
        );
        // Replay classification: a self-triggered
        // conditional recorded on a snapshot row that
        // nothing in the snapshot satisfies counts
        // snapshot-broken; the same shape on a candidate
        // the snapshot does not carry stays a false
        // positive.
        let mut broken = pkg("foo", "1.0-1");
        broken.requires = vec!["(bar if foo)".to_string()];
        let mut broken_cand = pkg("foo", "2.0-1");
        broken_cand.requires = vec!["(bar if foo)".to_string()];
        let mut missing_cand = pkg("newpkg", "2.0-1");
        missing_cand.requires = vec!["(bar if newpkg)".to_string()];
        let report = replay_candidate_set(
            "openSUSE:Factory",
            "standard",
            "x86_64",
            Some(identity("replay-if")),
            vec![broken, pkg("newpkg", "1.0-1")],
            &[
                ReplayCase {
                    name: "broken-if".to_string(),
                    source_package: "foo".to_string(),
                    candidate: vec![broken_cand],
                    expected: ReplayExpectation::Pass,
                },
                ReplayCase {
                    name: "missing-if".to_string(),
                    source_package: "newpkg".to_string(),
                    candidate: vec![missing_cand],
                    expected: ReplayExpectation::Pass,
                },
            ],
        );
        assert_eq!(
            (report.snapshot_broken, report.false_positives),
            (1, 1),
            "{report:?}"
        );
        // A conditional requirement is not an exact-EVR
        // pin: the old build naming the survivor only
        // conditionally does not bind it as a plausible
        // dropped output.
        let mut old = pkg("foo", "1.0-1");
        old.requires = vec!["(otherlib = 1.0-1 if baz)".to_string()];
        let mut user = pkg("user", "1.0-1");
        user.requires = vec!["otherlib".to_string()];
        assert_eq!(
            outcome(
                vec![pkg("foo", "2.0-1")],
                vec![old, pkg("otherlib", "1.0-1"), pkg("baz", "1.0-1"), user],
            ),
            CheckOutcome::Pass
        );
        // Rich conditionals in conflicts stay unparsable:
        // the judged shape is a requirement shape only.
        let mut cand = pkg("foo", "2.0-1");
        cand.conflicts = vec!["(bar if baz)".to_string()];
        assert!(matches!(
            outcome(vec![cand], vec![pkg("foo", "1.0-1")]),
            CheckOutcome::Unknown { .. }
        ));
        // Mixed or nested rich shapes stay unjudged: a
        // side carrying its own boolean operator reads
        // Unknown on the candidate, never a guessed
        // verdict. Else branches are judged in
        // `else_requirement_judges_branches`.
        for bad in [
            "(bar or baz if qux)",
            "(bar if baz and qux)",
            "((bar if baz))",
            "(bar if)",
            "(if baz)",
            "(bar if baz >= )",
        ] {
            let mut cand = pkg("foo", "2.0-1");
            cand.requires = vec![bad.to_string()];
            assert!(
                matches!(
                    outcome(
                        vec![cand],
                        vec![
                            pkg("foo", "1.0-1"),
                            pkg("bar", "1.0-1"),
                            pkg("baz", "1.0-1"),
                            pkg("qux", "1.0-1")
                        ]
                    ),
                    CheckOutcome::Unknown { .. }
                ),
                "{bad:?}"
            );
        }
    }

    #[test]
    fn with_requirement_judges_same_provider() {
        // The rich `with` shape: both sides must be
        // provided by one provider binary together. One
        // co-installable joint provider resolves it;
        // split providers are a proven unresolved Fail,
        // never the false Pass expanding `with` into two
        // plain requirements would earn, and a joint
        // provider failing one side's version test does
        // not resolve it beside a separate provider of
        // that side.
        let mut cand = pkg("foo", "2.0-1");
        cand.requires = vec!["(bar >= 2.0 with baz)".to_string()];
        let mut joint = pkg("bar", "2.5-1");
        joint.provides = vec!["baz".to_string()];
        assert_eq!(
            outcome(vec![cand.clone()], vec![pkg("foo", "1.0-1"), joint]),
            CheckOutcome::Pass
        );
        assert!(matches!(
            outcome(
                vec![cand.clone()],
                vec![
                    pkg("foo", "1.0-1"),
                    pkg("bar", "2.5-1"),
                    pkg("baz", "1.0-1")
                ]
            ),
            CheckOutcome::Fail { .. }
        ));
        let mut low_joint = pkg("provider", "1.0-1");
        low_joint.provides = vec!["bar = 1.0".to_string(), "baz".to_string()];
        assert!(matches!(
            outcome(
                vec![cand],
                vec![pkg("foo", "1.0-1"), low_joint, pkg("bar", "2.5-1")]
            ),
            CheckOutcome::Fail { .. }
        ));
        // Unversioned sides are the same shape, on
        // different names and on one name alike.
        let mut cand = pkg("foo", "2.0-1");
        cand.requires = vec!["(bar with baz >= 1.0)".to_string()];
        let mut joint = pkg("provider", "1.0-1");
        joint.provides = vec!["bar".to_string(), "baz = 1.5".to_string()];
        assert_eq!(
            outcome(vec![cand.clone()], vec![pkg("foo", "1.0-1"), joint]),
            CheckOutcome::Pass
        );
        assert!(matches!(
            outcome(
                vec![cand],
                vec![
                    pkg("foo", "1.0-1"),
                    pkg("bar", "1.0-1"),
                    pkg("baz", "1.5-1")
                ]
            ),
            CheckOutcome::Fail { .. }
        ));
        let mut cand = pkg("foo", "2.0-1");
        cand.requires = vec!["(bar >= 1.0 with bar)".to_string()];
        assert_eq!(
            outcome(
                vec![cand.clone()],
                vec![pkg("foo", "1.0-1"), pkg("bar", "1.5-1")]
            ),
            CheckOutcome::Pass
        );
        assert!(matches!(
            outcome(vec![cand], vec![pkg("foo", "1.0-1"), pkg("bar", "0.5-1")]),
            CheckOutcome::Fail { .. }
        ));
        let mut cand = pkg("foo", "2.0-1");
        cand.requires = vec!["(bar with bar)".to_string()];
        assert_eq!(
            outcome(vec![cand], vec![pkg("foo", "1.0-1"), pkg("bar", "1.0-1")]),
            CheckOutcome::Pass
        );
        // A file-path side, a sibling provider, a
        // conflicting sole joint provider, and a
        // foreign-arch joint provider judge as their
        // plain forms do.
        let mut cand = pkg("foo", "2.0-1");
        cand.requires = vec!["(/usr/bin/bar with baz)".to_string()];
        let mut joint = pkg("provider", "1.0-1");
        joint.files = vec![file("/usr/bin/bar")];
        joint.provides = vec!["baz".to_string()];
        assert_eq!(
            outcome(vec![cand.clone()], vec![pkg("foo", "1.0-1"), joint]),
            CheckOutcome::Pass
        );
        let mut owner = pkg("owner", "1.0-1");
        owner.files = vec![file("/usr/bin/bar")];
        assert!(matches!(
            outcome(
                vec![cand],
                vec![pkg("foo", "1.0-1"), owner, pkg("baz", "1.0-1")]
            ),
            CheckOutcome::Fail { .. }
        ));
        let mut cand = pkg("foo", "2.0-1");
        cand.requires = vec!["(bar with baz)".to_string()];
        let mut sibling = pkg("foo-lib", "2.0-1");
        sibling.provides = vec!["bar".to_string(), "baz".to_string()];
        assert_eq!(
            outcome(
                vec![cand.clone(), sibling],
                vec![pkg("foo", "1.0-1"), pkg("foo-lib", "1.0-1")]
            ),
            CheckOutcome::Pass
        );
        let mut joint = pkg("provider", "1.0-1");
        joint.provides = vec!["bar".to_string(), "baz".to_string()];
        joint.conflicts = vec!["foo".to_string()];
        assert!(matches!(
            outcome(vec![cand.clone()], vec![pkg("foo", "1.0-1"), joint.clone()]),
            CheckOutcome::Fail { .. }
        ));
        joint.conflicts = Vec::new();
        joint.arch = "aarch64".to_string();
        assert!(matches!(
            outcome(vec![cand], vec![pkg("foo", "1.0-1"), joint]),
            CheckOutcome::Fail { .. }
        ));
        // A survivor `with` requirement the replacement
        // splits across two providers is a proven
        // dropped Fail, whichever side names the
        // replaced capability; the replacement still
        // providing both sides passes.
        let mut old = pkg("foo", "1.5-1");
        old.provides = vec!["qux".to_string()];
        let mut user = pkg("user", "1.0-1");
        user.requires = vec!["(foo >= 1.0 with qux)".to_string()];
        assert!(matches!(
            outcome(
                vec![pkg("foo", "2.0-1")],
                vec![old.clone(), pkg("qux", "1.0-1"), user.clone()]
            ),
            CheckOutcome::Fail { .. }
        ));
        let mut user_swapped = pkg("user", "1.0-1");
        user_swapped.requires = vec!["(qux with foo >= 1.0)".to_string()];
        assert!(matches!(
            outcome(
                vec![pkg("foo", "2.0-1")],
                vec![old.clone(), pkg("qux", "1.0-1"), user_swapped]
            ),
            CheckOutcome::Fail { .. }
        ));
        let mut cand = pkg("foo", "2.0-1");
        cand.provides = vec!["qux".to_string()];
        assert_eq!(
            outcome(vec![cand], vec![old, pkg("qux", "1.0-1"), user]),
            CheckOutcome::Pass
        );
        // Sole satisfaction by a plausible dropped
        // output is unproven for a `with` requirement
        // too; a clean joint provider resolves it.
        let mut dropped = pkg("foo-tools", "1.0-1");
        dropped.provides = vec!["baz".to_string()];
        let mut user = pkg("user", "1.0-1");
        user.requires = vec!["(foo-tools with baz)".to_string()];
        let result = outcome(
            vec![pkg("foo", "2.0-1")],
            vec![pkg("foo", "1.0-1"), dropped.clone(), user.clone()],
        );
        assert!(matches!(result, CheckOutcome::Unknown { .. }), "{result:?}");
        let mut clean = pkg("tools-provider", "1.0-1");
        clean.provides = vec!["foo-tools".to_string(), "baz".to_string()];
        assert_eq!(
            outcome(
                vec![pkg("foo", "2.0-1")],
                vec![pkg("foo", "1.0-1"), dropped, clean, user]
            ),
            CheckOutcome::Pass
        );
        // Unparsable survivor text naming the second
        // side touches the candidate requirement and
        // poisons the cell; text naming neither side
        // stays lenient.
        let mut cand = pkg("foo", "2.0-1");
        cand.requires = vec!["(bar with baz)".to_string()];
        let mut joint = pkg("bar", "1.0-1");
        joint.provides = vec!["baz".to_string()];
        let mut other = pkg("other", "1.0-1");
        other.requires = vec!["(baz unless qux)".to_string()];
        assert!(matches!(
            outcome(
                vec![cand.clone()],
                vec![pkg("foo", "1.0-1"), joint.clone(), other]
            ),
            CheckOutcome::Unknown { .. }
        ));
        let mut other = pkg("other", "1.0-1");
        other.requires = vec!["(qux unless zap)".to_string()];
        assert_eq!(
            outcome(vec![cand], vec![pkg("foo", "1.0-1"), joint, other]),
            CheckOutcome::Pass
        );
        // The requirer itself as joint provider
        // resolves it, and unparsable co-installability
        // text beside the surviving joint provider of a
        // replaced capability poisons the cell: the
        // pair-scoped arm reads both sides too.
        let mut cand = pkg("foo", "2.0-1");
        cand.requires = vec!["(bar with baz)".to_string()];
        cand.provides = vec!["bar".to_string(), "baz".to_string()];
        assert_eq!(
            outcome(vec![cand], vec![pkg("foo", "1.0-1")]),
            CheckOutcome::Pass
        );
        let mut old = pkg("foo", "1.0-1");
        old.provides = vec!["baz".to_string()];
        let mut user = pkg("user", "1.0-1");
        user.requires = vec!["(baz with qux)".to_string()];
        let mut joint = pkg("provider", "1.0-1");
        joint.provides = vec!["baz".to_string(), "qux".to_string()];
        assert_eq!(
            outcome(
                vec![pkg("foo", "2.0-1")],
                vec![old.clone(), user.clone(), joint.clone()]
            ),
            CheckOutcome::Pass
        );
        joint.conflicts = vec!["(user and zap)".to_string()];
        assert!(matches!(
            outcome(vec![pkg("foo", "2.0-1")], vec![old, user, joint]),
            CheckOutcome::Unknown { .. }
        ));
        // Replay classification: a `with` requirement
        // recorded on a snapshot row that only split
        // providers name in the snapshot counts
        // snapshot-broken; the same requirement on a
        // candidate the snapshot does not carry stays a
        // false positive.
        let mut broken = pkg("foo", "1.0-1");
        broken.requires = vec!["(bar with baz)".to_string()];
        let mut broken_cand = pkg("foo", "2.0-1");
        broken_cand.requires = vec!["(bar with baz)".to_string()];
        let mut missing_cand = pkg("newpkg", "2.0-1");
        missing_cand.requires = vec!["(bar with baz)".to_string()];
        let report = replay_candidate_set(
            "openSUSE:Factory",
            "standard",
            "x86_64",
            Some(identity("replay-with")),
            vec![
                broken,
                pkg("newpkg", "1.0-1"),
                pkg("bar", "1.0-1"),
                pkg("baz", "1.0-1"),
            ],
            &[
                ReplayCase {
                    name: "broken-with".to_string(),
                    source_package: "foo".to_string(),
                    candidate: vec![broken_cand],
                    expected: ReplayExpectation::Pass,
                },
                ReplayCase {
                    name: "missing-with".to_string(),
                    source_package: "newpkg".to_string(),
                    candidate: vec![missing_cand],
                    expected: ReplayExpectation::Pass,
                },
            ],
        );
        assert_eq!(
            (report.snapshot_broken, report.false_positives),
            (1, 1),
            "{report:?}"
        );
        // An equality side binds, so a `with`
        // requirement is an exact-EVR pin in both
        // directions, unlike an alternative or a
        // conditional trigger: the old build naming the
        // survivor in a `with` binds it as a plausible
        // dropped output, and a derived survivor pinning
        // the old build in a `with` reads its broken
        // requirement Unknown, never a proven Fail.
        let mut old = pkg("foo", "1.0-1");
        old.requires = vec!["(otherlib = 1.0-1 with baz)".to_string()];
        let mut user = pkg("user", "1.0-1");
        user.requires = vec!["otherlib".to_string()];
        let result = outcome(
            vec![pkg("foo", "2.0-1")],
            vec![old, pkg("otherlib", "1.0-1"), pkg("baz", "1.0-1"), user],
        );
        assert!(matches!(result, CheckOutcome::Unknown { .. }), "{result:?}");
        // Both equality sides pin: the second side
        // binds its survivor the same way.
        let mut old = pkg("foo", "1.0-1");
        old.requires = vec!["(otherlib = 1.0-1 with bazlib = 1.0-1)".to_string()];
        let mut user = pkg("user", "1.0-1");
        user.requires = vec!["bazlib".to_string()];
        let result = outcome(
            vec![pkg("foo", "2.0-1")],
            vec![old, pkg("otherlib", "1.0-1"), pkg("bazlib", "1.0-1"), user],
        );
        assert!(matches!(result, CheckOutcome::Unknown { .. }), "{result:?}");
        let mut old = pkg("foo", "1.0-1");
        old.provides = vec!["baz".to_string()];
        let mut tools = pkg("foo-tools", "0.9-1");
        tools.requires = vec!["(foo = 1.0-1 with baz)".to_string()];
        let mut cand = pkg("foo", "2.0-1");
        cand.provides = vec!["baz".to_string()];
        let result = outcome(vec![cand], vec![old, tools]);
        assert!(matches!(result, CheckOutcome::Unknown { .. }), "{result:?}");
        // Rich `with` in conflicts stays unparsable:
        // the judged shape is a requirement shape only.
        let mut cand = pkg("foo", "2.0-1");
        cand.conflicts = vec!["(bar with baz)".to_string()];
        assert!(matches!(
            outcome(vec![cand], vec![pkg("foo", "1.0-1")]),
            CheckOutcome::Unknown { .. }
        ));
        // Mixed and nested rich shapes stay unjudged: a
        // side carrying its own boolean operator reads
        // Unknown on the candidate, never a guessed
        // verdict.
        for bad in [
            "(bar unless baz)",
            "(bar with baz else qux)",
            "(bar with baz with qux)",
            "(bar with baz or qux)",
            "(bar with baz if qux)",
            "((bar with baz))",
            "(bar with)",
            "(with baz)",
            "(bar with baz >= )",
        ] {
            let mut cand = pkg("foo", "2.0-1");
            cand.requires = vec![bad.to_string()];
            assert!(
                matches!(
                    outcome(
                        vec![cand],
                        vec![
                            pkg("foo", "1.0-1"),
                            pkg("bar", "1.0-1"),
                            pkg("baz", "1.0-1"),
                            pkg("qux", "1.0-1")
                        ]
                    ),
                    CheckOutcome::Unknown { .. }
                ),
                "{bad:?}"
            );
        }
    }

    #[test]
    fn and_requirement_judges_each_side() {
        // The rich `and` shape: every side is required,
        // each through any co-installable provider, so
        // split providers resolve it - the exact reading
        // that would be a false Pass for `with`. One side
        // proven unresolvable is a proven unresolved
        // Fail, never an unparsable Unknown.
        let mut cand = pkg("foo", "2.0-1");
        cand.requires = vec!["(bar >= 2.0 and baz)".to_string()];
        assert_eq!(
            outcome(
                vec![cand.clone()],
                vec![
                    pkg("foo", "1.0-1"),
                    pkg("bar", "2.5-1"),
                    pkg("baz", "1.0-1")
                ]
            ),
            CheckOutcome::Pass
        );
        assert!(matches!(
            outcome(
                vec![cand.clone()],
                vec![pkg("foo", "1.0-1"), pkg("bar", "2.5-1")]
            ),
            CheckOutcome::Fail { .. }
        ));
        assert!(matches!(
            outcome(
                vec![cand],
                vec![
                    pkg("foo", "1.0-1"),
                    pkg("bar", "1.0-1"),
                    pkg("baz", "1.0-1")
                ]
            ),
            CheckOutcome::Fail { .. }
        ));
        // Three sides, a file-path side, a sibling
        // provider, and a conflicting sole provider of
        // one side judge as their plain forms do.
        let mut cand = pkg("foo", "2.0-1");
        cand.requires = vec!["(bar and baz and qux >= 1.0)".to_string()];
        assert_eq!(
            outcome(
                vec![cand.clone()],
                vec![
                    pkg("foo", "1.0-1"),
                    pkg("bar", "1.0-1"),
                    pkg("baz", "1.0-1"),
                    pkg("qux", "1.5-1")
                ]
            ),
            CheckOutcome::Pass
        );
        assert!(matches!(
            outcome(
                vec![cand],
                vec![
                    pkg("foo", "1.0-1"),
                    pkg("bar", "1.0-1"),
                    pkg("baz", "1.0-1")
                ]
            ),
            CheckOutcome::Fail { .. }
        ));
        let mut cand = pkg("foo", "2.0-1");
        cand.requires = vec!["(/usr/bin/bar and baz)".to_string()];
        let mut owner = pkg("owner", "1.0-1");
        owner.files = vec![file("/usr/bin/bar")];
        assert_eq!(
            outcome(
                vec![cand],
                vec![pkg("foo", "1.0-1"), owner, pkg("baz", "1.0-1")]
            ),
            CheckOutcome::Pass
        );
        let mut cand = pkg("foo", "2.0-1");
        cand.requires = vec!["(bar and baz)".to_string()];
        let mut sibling = pkg("foo-lib", "2.0-1");
        sibling.provides = vec!["bar".to_string()];
        assert_eq!(
            outcome(
                vec![cand.clone(), sibling],
                vec![
                    pkg("foo", "1.0-1"),
                    pkg("foo-lib", "1.0-1"),
                    pkg("baz", "1.0-1")
                ]
            ),
            CheckOutcome::Pass
        );
        let mut bar = pkg("bar", "1.0-1");
        bar.conflicts = vec!["foo".to_string()];
        assert!(matches!(
            outcome(
                vec![cand],
                vec![pkg("foo", "1.0-1"), bar, pkg("baz", "1.0-1")]
            ),
            CheckOutcome::Fail { .. }
        ));
        // A survivor `and` requirement the replacement
        // drops one side of is a proven dropped Fail,
        // whichever side names the replaced capability;
        // the replacement still providing it passes.
        let mut old = pkg("foo", "1.5-1");
        old.provides = vec!["qux".to_string()];
        let mut user = pkg("user", "1.0-1");
        user.requires = vec!["(qux and baz)".to_string()];
        assert!(matches!(
            outcome(
                vec![pkg("foo", "2.0-1")],
                vec![old.clone(), pkg("baz", "1.0-1"), user.clone()]
            ),
            CheckOutcome::Fail { .. }
        ));
        let mut user_swapped = pkg("user", "1.0-1");
        user_swapped.requires = vec!["(baz and qux)".to_string()];
        assert!(matches!(
            outcome(
                vec![pkg("foo", "2.0-1")],
                vec![old.clone(), pkg("baz", "1.0-1"), user_swapped]
            ),
            CheckOutcome::Fail { .. }
        ));
        let mut cand = pkg("foo", "2.0-1");
        cand.provides = vec!["qux".to_string()];
        assert_eq!(
            outcome(vec![cand], vec![old, pkg("baz", "1.0-1"), user]),
            CheckOutcome::Pass
        );
        // Sole satisfaction of one side by a plausible
        // dropped output is unproven; a clean provider
        // of that side resolves it.
        let mut user = pkg("user", "1.0-1");
        user.requires = vec!["(bar and foo-tools)".to_string()];
        let result = outcome(
            vec![pkg("foo", "2.0-1")],
            vec![
                pkg("foo", "1.0-1"),
                pkg("foo-tools", "1.0-1"),
                pkg("bar", "1.0-1"),
                user.clone(),
            ],
        );
        assert!(matches!(result, CheckOutcome::Unknown { .. }), "{result:?}");
        let mut clean = pkg("tools-provider", "1.0-1");
        clean.provides = vec!["foo-tools".to_string()];
        assert_eq!(
            outcome(
                vec![pkg("foo", "2.0-1")],
                vec![
                    pkg("foo", "1.0-1"),
                    pkg("foo-tools", "1.0-1"),
                    pkg("bar", "1.0-1"),
                    clean,
                    user
                ],
            ),
            CheckOutcome::Pass
        );
        // Unparsable survivor text naming the second
        // side touches the candidate requirement and
        // poisons the cell; text naming neither side
        // stays lenient.
        let mut cand = pkg("foo", "2.0-1");
        cand.requires = vec!["(bar and baz)".to_string()];
        let mut other = pkg("other", "1.0-1");
        other.requires = vec!["(baz unless qux)".to_string()];
        assert!(matches!(
            outcome(
                vec![cand.clone()],
                vec![
                    pkg("foo", "1.0-1"),
                    pkg("bar", "1.0-1"),
                    pkg("baz", "1.0-1"),
                    other
                ]
            ),
            CheckOutcome::Unknown { .. }
        ));
        let mut other = pkg("other", "1.0-1");
        other.requires = vec!["(qux unless zap)".to_string()];
        assert_eq!(
            outcome(
                vec![cand],
                vec![
                    pkg("foo", "1.0-1"),
                    pkg("bar", "1.0-1"),
                    pkg("baz", "1.0-1"),
                    other
                ]
            ),
            CheckOutcome::Pass
        );
        // Replay classification: an `and` requirement
        // recorded on a snapshot row with one side
        // unsatisfied in the snapshot counts
        // snapshot-broken; the same requirement on a
        // candidate the snapshot does not carry stays a
        // false positive.
        let mut broken = pkg("foo", "1.0-1");
        broken.requires = vec!["(bar and baz)".to_string()];
        let mut broken_cand = pkg("foo", "2.0-1");
        broken_cand.requires = vec!["(bar and baz)".to_string()];
        let mut missing_cand = pkg("newpkg", "2.0-1");
        missing_cand.requires = vec!["(bar and baz)".to_string()];
        let report = replay_candidate_set(
            "openSUSE:Factory",
            "standard",
            "x86_64",
            Some(identity("replay-and")),
            vec![broken, pkg("newpkg", "1.0-1"), pkg("bar", "1.0-1")],
            &[
                ReplayCase {
                    name: "broken-and".to_string(),
                    source_package: "foo".to_string(),
                    candidate: vec![broken_cand],
                    expected: ReplayExpectation::Pass,
                },
                ReplayCase {
                    name: "missing-and".to_string(),
                    source_package: "newpkg".to_string(),
                    candidate: vec![missing_cand],
                    expected: ReplayExpectation::Pass,
                },
            ],
        );
        assert_eq!(
            (report.snapshot_broken, report.false_positives),
            (1, 1),
            "{report:?}"
        );
        // An equality side binds, so an `and`
        // requirement is an exact-EVR pin in both
        // directions, like a plain equality: the old
        // build naming the survivor in an `and` binds
        // it as a plausible dropped output, and a
        // derived survivor pinning the old build in an
        // `and` reads its broken requirement Unknown,
        // never a proven Fail.
        let mut old = pkg("foo", "1.0-1");
        old.requires = vec!["(otherlib = 1.0-1 and baz)".to_string()];
        let mut user = pkg("user", "1.0-1");
        user.requires = vec!["otherlib".to_string()];
        let result = outcome(
            vec![pkg("foo", "2.0-1")],
            vec![old, pkg("otherlib", "1.0-1"), pkg("baz", "1.0-1"), user],
        );
        assert!(matches!(result, CheckOutcome::Unknown { .. }), "{result:?}");
        let mut old = pkg("foo", "1.0-1");
        old.provides = vec!["baz".to_string()];
        let mut tools = pkg("foo-tools", "0.9-1");
        tools.requires = vec!["(foo = 1.0-1 and baz)".to_string()];
        let mut cand = pkg("foo", "2.0-1");
        cand.provides = vec!["baz".to_string()];
        let result = outcome(vec![cand], vec![old, tools]);
        assert!(matches!(result, CheckOutcome::Unknown { .. }), "{result:?}");
        // Rich `and` in conflicts stays unparsable: the
        // judged shape is a requirement shape only.
        let mut cand = pkg("foo", "2.0-1");
        cand.conflicts = vec!["(bar and baz)".to_string()];
        assert!(matches!(
            outcome(vec![cand], vec![pkg("foo", "1.0-1")]),
            CheckOutcome::Unknown { .. }
        ));
        // Mixed and nested rich shapes stay unjudged: a
        // side carrying its own boolean operator reads
        // Unknown on the candidate, never a guessed
        // verdict.
        for bad in [
            "(bar and baz or qux)",
            "(bar and baz with qux)",
            "(bar and baz if qux)",
            "(bar unless baz)",
            "((bar and baz))",
            "(bar and)",
            "(and baz)",
            "(bar and baz >= )",
        ] {
            let mut cand = pkg("foo", "2.0-1");
            cand.requires = vec![bad.to_string()];
            assert!(
                matches!(
                    outcome(
                        vec![cand],
                        vec![
                            pkg("foo", "1.0-1"),
                            pkg("bar", "1.0-1"),
                            pkg("baz", "1.0-1"),
                            pkg("qux", "1.0-1")
                        ]
                    ),
                    CheckOutcome::Unknown { .. }
                ),
                "{bad:?}"
            );
        }
    }

    #[test]
    fn else_requirement_judges_branches() {
        // The rich `else` shape `(bar if baz else qux)`:
        // both branches resolving resolves it whatever
        // the trigger, no trigger provider makes the
        // else branch the requirement, and a definitely
        // firing trigger makes the required branch the
        // requirement. A trigger merely existing beside
        // one unresolvable branch is Unknown, never a
        // guessed verdict; both branches unresolvable
        // is a proven Fail.
        let mut cand = pkg("foo", "2.0-1");
        cand.requires = vec!["(bar >= 2.0 if baz else qux)".to_string()];
        assert_eq!(
            outcome(
                vec![cand.clone()],
                vec![
                    pkg("foo", "1.0-1"),
                    pkg("bar", "2.5-1"),
                    pkg("baz", "1.0-1"),
                    pkg("qux", "1.0-1")
                ]
            ),
            CheckOutcome::Pass
        );
        // No trigger provider: the else branch alone
        // judges, the required branch irrelevant either
        // way.
        assert_eq!(
            outcome(
                vec![cand.clone()],
                vec![pkg("foo", "1.0-1"), pkg("qux", "1.0-1")]
            ),
            CheckOutcome::Pass
        );
        assert!(matches!(
            outcome(
                vec![cand.clone()],
                vec![pkg("foo", "1.0-1"), pkg("bar", "2.5-1")]
            ),
            CheckOutcome::Fail { .. }
        ));
        // Trigger merely present: one branch
        // unresolvable is Unknown in either direction,
        // both unresolvable is a proven Fail.
        assert!(matches!(
            outcome(
                vec![cand.clone()],
                vec![
                    pkg("foo", "1.0-1"),
                    pkg("bar", "2.5-1"),
                    pkg("baz", "1.0-1")
                ]
            ),
            CheckOutcome::Unknown { .. }
        ));
        assert!(matches!(
            outcome(
                vec![cand.clone()],
                vec![
                    pkg("foo", "1.0-1"),
                    pkg("baz", "1.0-1"),
                    pkg("qux", "1.0-1")
                ]
            ),
            CheckOutcome::Unknown { .. }
        ));
        assert!(matches!(
            outcome(vec![cand], vec![pkg("foo", "1.0-1"), pkg("baz", "1.0-1")]),
            CheckOutcome::Fail { .. }
        ));
        // A trigger the requirer itself satisfies
        // definitely fires: the required branch alone
        // judges, the else branch irrelevant either way.
        let mut cand = pkg("foo", "2.0-1");
        cand.requires = vec!["(bar if foo else qux)".to_string()];
        assert!(matches!(
            outcome(
                vec![cand.clone()],
                vec![pkg("foo", "1.0-1"), pkg("qux", "1.0-1")]
            ),
            CheckOutcome::Fail { .. }
        ));
        assert_eq!(
            outcome(vec![cand], vec![pkg("foo", "1.0-1"), pkg("bar", "1.0-1")]),
            CheckOutcome::Pass
        );
        // A versioned trigger below its bound cannot
        // fire, and a foreign-arch trigger provider
        // cannot fire in this cell: the else branch
        // judges.
        let mut cand = pkg("foo", "2.0-1");
        cand.requires = vec!["(bar if baz >= 2.0 else qux)".to_string()];
        assert_eq!(
            outcome(
                vec![cand],
                vec![
                    pkg("foo", "1.0-1"),
                    pkg("baz", "1.0-1"),
                    pkg("qux", "1.0-1")
                ]
            ),
            CheckOutcome::Pass
        );
        let mut cand = pkg("foo", "2.0-1");
        cand.requires = vec!["(bar if baz else qux)".to_string()];
        let mut foreign_baz = pkg("baz", "1.0-1");
        foreign_baz.arch = "aarch64".to_string();
        assert_eq!(
            outcome(
                vec![cand],
                vec![pkg("foo", "1.0-1"), foreign_baz, pkg("qux", "1.0-1")]
            ),
            CheckOutcome::Pass
        );
        // A file-path else branch and a sibling provider
        // of the required branch judge as their plain
        // forms do.
        let mut cand = pkg("foo", "2.0-1");
        cand.requires = vec!["(bar if baz else /usr/bin/qux)".to_string()];
        let mut owner = pkg("owner", "1.0-1");
        owner.files = vec![file("/usr/bin/qux")];
        assert_eq!(
            outcome(vec![cand], vec![pkg("foo", "1.0-1"), owner]),
            CheckOutcome::Pass
        );
        let mut cand = pkg("foo", "2.0-1");
        cand.requires = vec!["(bar if baz else qux)".to_string()];
        let mut sibling = pkg("foo-lib", "2.0-1");
        sibling.provides = vec!["bar".to_string()];
        assert_eq!(
            outcome(
                vec![cand, sibling],
                vec![
                    pkg("foo", "1.0-1"),
                    pkg("foo-lib", "1.0-1"),
                    pkg("baz", "1.0-1"),
                    pkg("qux", "1.0-1")
                ]
            ),
            CheckOutcome::Pass
        );
        // A survivor else requirement whose else branch
        // the replacement drops, with no trigger
        // provider, is a proven dropped Fail; the
        // replacement still providing it passes. With
        // the trigger merely present the same drop is
        // Unknown, and with the trigger definitely
        // firing through the replacement a dropped
        // required branch fails proven however the else
        // branch resolves.
        let mut old = pkg("foo", "1.0-1");
        old.provides = vec!["qux".to_string()];
        let mut user = pkg("user", "1.0-1");
        user.requires = vec!["(bar if baz else qux)".to_string()];
        assert!(matches!(
            outcome(
                vec![pkg("foo", "2.0-1")],
                vec![old.clone(), pkg("bar", "1.0-1"), user.clone()]
            ),
            CheckOutcome::Fail { .. }
        ));
        let mut cand = pkg("foo", "2.0-1");
        cand.provides = vec!["qux".to_string()];
        assert_eq!(
            outcome(
                vec![cand],
                vec![old.clone(), pkg("bar", "1.0-1"), user.clone()]
            ),
            CheckOutcome::Pass
        );
        assert!(matches!(
            outcome(
                vec![pkg("foo", "2.0-1")],
                vec![old, pkg("bar", "1.0-1"), pkg("baz", "1.0-1"), user]
            ),
            CheckOutcome::Unknown { .. }
        ));
        let mut old = pkg("foo", "1.0-1");
        old.provides = vec!["bar".to_string()];
        let mut user = pkg("user", "1.0-1");
        user.requires = vec!["(bar if foo else qux)".to_string()];
        assert!(matches!(
            outcome(
                vec![pkg("foo", "2.0-1")],
                vec![old, pkg("qux", "1.0-1"), user]
            ),
            CheckOutcome::Fail { .. }
        ));
        // Sole satisfaction of either branch by a
        // plausible dropped output is unproven while
        // that branch can be the operative one: the
        // else branch beside a clean required branch
        // and a present trigger, the else branch with
        // no trigger provider at all, and the required
        // branch beside a clean else branch. A clean
        // provider of the dropped branch resolves it.
        let mut user = pkg("user", "1.0-1");
        user.requires = vec!["(bar if baz else foo-tools)".to_string()];
        let result = outcome(
            vec![pkg("foo", "2.0-1")],
            vec![
                pkg("foo", "1.0-1"),
                pkg("foo-tools", "1.0-1"),
                pkg("bar", "1.0-1"),
                pkg("baz", "1.0-1"),
                user.clone(),
            ],
        );
        assert!(matches!(result, CheckOutcome::Unknown { .. }), "{result:?}");
        let result = outcome(
            vec![pkg("foo", "2.0-1")],
            vec![pkg("foo", "1.0-1"), pkg("foo-tools", "1.0-1"), user.clone()],
        );
        assert!(matches!(result, CheckOutcome::Unknown { .. }), "{result:?}");
        let mut clean = pkg("tools-provider", "1.0-1");
        clean.provides = vec!["foo-tools".to_string()];
        assert_eq!(
            outcome(
                vec![pkg("foo", "2.0-1")],
                vec![
                    pkg("foo", "1.0-1"),
                    pkg("foo-tools", "1.0-1"),
                    pkg("bar", "1.0-1"),
                    pkg("baz", "1.0-1"),
                    clean,
                    user
                ],
            ),
            CheckOutcome::Pass
        );
        let mut user = pkg("user", "1.0-1");
        user.requires = vec!["(foo-tools if baz else qux)".to_string()];
        let result = outcome(
            vec![pkg("foo", "2.0-1")],
            vec![
                pkg("foo", "1.0-1"),
                pkg("foo-tools", "1.0-1"),
                pkg("baz", "1.0-1"),
                pkg("qux", "1.0-1"),
                user,
            ],
        );
        assert!(matches!(result, CheckOutcome::Unknown { .. }), "{result:?}");
        // Unparsable provide text naming a judged
        // survivor else requirement's trigger hides
        // which branch is operative: Unknown. The same
        // text beside an else requirement this cell
        // does not judge poisons nothing.
        let mut other = pkg("other", "1.0-1");
        other.provides = vec!["(baz or zap)".to_string()];
        let mut old = pkg("foo", "1.0-1");
        old.provides = vec!["bar".to_string()];
        let mut user = pkg("user", "1.0-1");
        user.requires = vec!["(bar if baz else qux)".to_string()];
        assert!(matches!(
            outcome(
                vec![pkg("foo", "2.0-1")],
                vec![old, pkg("qux", "1.0-1"), user.clone(), other.clone()]
            ),
            CheckOutcome::Unknown { .. }
        ));
        assert_eq!(
            outcome(
                vec![pkg("foo", "2.0-1")],
                vec![
                    pkg("foo", "1.0-1"),
                    pkg("bar", "1.0-1"),
                    pkg("qux", "1.0-1"),
                    user,
                    other
                ]
            ),
            CheckOutcome::Pass
        );
        // Unparsable co-installability text beside the
        // surviving provider of either branch of a
        // judged else requirement poisons the cell: the
        // pair-scoped arm reads both branches.
        let mut old = pkg("foo", "1.0-1");
        old.provides = vec!["baz".to_string()];
        let mut user = pkg("user", "1.0-1");
        user.requires = vec!["(baz if qux else zap)".to_string()];
        let mut provider = pkg("provider", "1.0-1");
        provider.provides = vec!["baz".to_string()];
        assert_eq!(
            outcome(
                vec![pkg("foo", "2.0-1")],
                vec![
                    old.clone(),
                    user.clone(),
                    provider.clone(),
                    pkg("qux", "1.0-1"),
                    pkg("zap", "1.0-1")
                ]
            ),
            CheckOutcome::Pass
        );
        provider.conflicts = vec!["(user unless zap)".to_string()];
        assert!(matches!(
            outcome(
                vec![pkg("foo", "2.0-1")],
                vec![
                    old.clone(),
                    user.clone(),
                    provider,
                    pkg("qux", "1.0-1"),
                    pkg("zap", "1.0-1")
                ]
            ),
            CheckOutcome::Unknown { .. }
        ));
        let mut provider = pkg("provider", "1.0-1");
        provider.provides = vec!["zap".to_string()];
        provider.conflicts = vec!["(user unless baz)".to_string()];
        assert!(matches!(
            outcome(
                vec![pkg("foo", "2.0-1")],
                vec![
                    old,
                    user,
                    pkg("baz", "1.0-1"),
                    provider,
                    pkg("qux", "1.0-1")
                ]
            ),
            CheckOutcome::Unknown { .. }
        ));
        // Replay classification: a self-triggered else
        // requirement recorded on a snapshot row with
        // its required branch unsatisfied in the
        // snapshot counts snapshot-broken; the same
        // shape on a candidate the snapshot does not
        // carry stays a false positive.
        let mut broken = pkg("foo", "1.0-1");
        broken.requires = vec!["(bar if foo else qux)".to_string()];
        let mut broken_cand = pkg("foo", "2.0-1");
        broken_cand.requires = vec!["(bar if foo else qux)".to_string()];
        let mut missing_cand = pkg("newpkg", "2.0-1");
        missing_cand.requires = vec!["(bar if newpkg else qux)".to_string()];
        let report = replay_candidate_set(
            "openSUSE:Factory",
            "standard",
            "x86_64",
            Some(identity("replay-else")),
            vec![broken, pkg("newpkg", "1.0-1"), pkg("qux", "1.0-1")],
            &[
                ReplayCase {
                    name: "broken-else".to_string(),
                    source_package: "foo".to_string(),
                    candidate: vec![broken_cand],
                    expected: ReplayExpectation::Pass,
                },
                ReplayCase {
                    name: "missing-else".to_string(),
                    source_package: "newpkg".to_string(),
                    candidate: vec![missing_cand],
                    expected: ReplayExpectation::Pass,
                },
            ],
        );
        assert_eq!(
            (report.snapshot_broken, report.false_positives),
            (1, 1),
            "{report:?}"
        );
        // An else requirement is not an exact-EVR pin:
        // the old build naming the survivor only in an
        // else branch does not bind it as a plausible
        // dropped output.
        let mut old = pkg("foo", "1.0-1");
        old.requires = vec!["(bar if baz else otherlib = 1.0-1)".to_string()];
        let mut user = pkg("user", "1.0-1");
        user.requires = vec!["otherlib".to_string()];
        assert_eq!(
            outcome(
                vec![pkg("foo", "2.0-1")],
                vec![
                    old,
                    pkg("otherlib", "1.0-1"),
                    pkg("bar", "1.0-1"),
                    pkg("baz", "1.0-1"),
                    user
                ],
            ),
            CheckOutcome::Pass
        );
        // Rich else in conflicts stays unparsable: the
        // judged shape is a requirement shape only.
        let mut cand = pkg("foo", "2.0-1");
        cand.conflicts = vec!["(bar if baz else qux)".to_string()];
        assert!(matches!(
            outcome(vec![cand], vec![pkg("foo", "1.0-1")]),
            CheckOutcome::Unknown { .. }
        ));
        // Mixed and nested rich shapes stay unjudged: a
        // side carrying its own boolean operator, an
        // else arm with no trigger, and a second else
        // arm all read Unknown on the candidate, never
        // a guessed verdict.
        for bad in [
            "(bar else qux)",
            "(bar if baz else qux else zap)",
            "(bar if baz else qux or zap)",
            "(bar or baz if qux else zap)",
            "((bar if baz else qux))",
            "(bar if baz else)",
            "(bar if else qux)",
            "(bar if baz else qux >= )",
        ] {
            let mut cand = pkg("foo", "2.0-1");
            cand.requires = vec![bad.to_string()];
            assert!(
                matches!(
                    outcome(
                        vec![cand],
                        vec![
                            pkg("foo", "1.0-1"),
                            pkg("bar", "1.0-1"),
                            pkg("baz", "1.0-1"),
                            pkg("qux", "1.0-1"),
                            pkg("zap", "1.0-1")
                        ]
                    ),
                    CheckOutcome::Unknown { .. }
                ),
                "{bad:?}"
            );
        }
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
        // A malformed survivor owning the usrmerge
        // alias spelling of a candidate path touches it,
        // either direction.
        for (cand_path, surv_path) in [("/bin/foo", "/usr/bin/foo"), ("/usr/bin/foo", "/bin/foo")] {
            let mut cand = pkg("foo", "2.0-1");
            cand.files = vec![file(cand_path)];
            let mut other = pkg("other", "1.0-1");
            other.arch = " x86_64".to_string();
            other.files = vec![file(surv_path)];
            let outcome = outcome(vec![cand], vec![pkg("foo", "1.0-1"), other]);
            assert!(
                matches!(outcome, CheckOutcome::Unknown { .. }),
                "{cand_path} vs {surv_path}: {outcome:?}"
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
    fn malformed_survivor_requirement_text_touch_is_unknown() {
        // The dropped capability named past the first token
        // of a malformed-identity survivor's requirement -
        // second rich alternative, split spelling - touches
        // the replacement the same as the plain spelling.
        let mut old_lib = pkg("libfoo1", "1.0-1");
        old_lib.provides = vec!["libfoo.so.1()(64bit)".to_string()];
        let mut new_lib = pkg("libfoo2", "2.0-1");
        new_lib.provides = vec!["libfoo.so.2()(64bit)".to_string()];
        new_lib.obsoletes = vec!["libfoo1".to_string()];
        for req in [
            "(libbar or libfoo.so.1()(64bit))",
            "libfoo.so.1 ()(64bit)",
            "libfoo.so.1\u{1}()(64bit)",
        ] {
            let mut user = pkg("user", "1.0-1");
            user.arch = " x86_64".to_string();
            user.requires = vec![req.to_string()];
            let result = outcome(vec![new_lib.clone()], vec![old_lib.clone(), user]);
            assert!(
                matches!(result, CheckOutcome::Unknown { .. }),
                "{req:?}: {result:?}"
            );
        }
        // A malformed survivor whose requirement text names
        // nothing the replacement drops stays lenient.
        for req in ["(libbar or libbaz)", "libbar.so.1 ()(64bit)"] {
            let mut user = pkg("user", "1.0-1");
            user.arch = " x86_64".to_string();
            user.requires = vec![req.to_string()];
            assert_eq!(
                outcome(vec![new_lib.clone()], vec![old_lib.clone(), user]),
                CheckOutcome::Pass,
                "{req:?}"
            );
        }
    }

    #[test]
    fn malformed_or_split_provide_hides_no_obsoleted_replacement() {
        // Candidate obsoletes by provide: a malformed or
        // split provide spelling on the obsoleted binary
        // hides the replacement, never a surviving Pass.
        let mut cand = pkg("libfoo2", "2.0-1");
        cand.provides = vec!["libfoo.so.2()(64bit)".to_string()];
        cand.obsoletes = vec!["libfoo.so.1()(64bit)".to_string()];
        let mut user = pkg("user", "1.0-1");
        user.requires = vec!["libfoo.so.1()(64bit)".to_string()];
        // Well-formed provide: replaced, dropped, Fail.
        let mut old = pkg("libfoo1", "1.0-1");
        old.provides = vec!["libfoo.so.1()(64bit)".to_string()];
        assert!(matches!(
            outcome(vec![cand.clone()], vec![old, user.clone()]),
            CheckOutcome::Fail { .. }
        ));
        for (arch, provide) in [
            (" x86_64", "libfoo.so.1()(64bit)"),
            ("x86_64", "libfoo.so.1 ()(64bit)"),
            ("x86_64", "libfoo.so.1\u{1}()(64bit)"),
        ] {
            let mut old = pkg("libfoo1", "1.0-1");
            old.arch = arch.to_string();
            old.provides = vec![provide.to_string()];
            let result = outcome(vec![cand.clone()], vec![old, user.clone()]);
            assert!(
                matches!(result, CheckOutcome::Unknown { .. }),
                "{arch:?} {provide:?}: {result:?}"
            );
        }
        // A malformed survivor providing nothing the
        // candidate obsoletes stays lenient.
        let mut old = pkg("libfoo1", "1.0-1");
        old.arch = " x86_64".to_string();
        old.provides = vec!["libbar.so.1()(64bit)".to_string()];
        assert_eq!(outcome(vec![cand], vec![old]), CheckOutcome::Pass);
    }

    #[test]
    fn replaced_unparsable_capability_touch_is_unknown() {
        // A replaced binary's split/control provide spelling
        // naming the capability a survivor requires,
        // obsoletes or conflicts: what the replacement
        // removes cannot be read whole.
        let mut user = pkg("user", "1.0-1");
        user.requires = vec!["libfoo.so.1()(64bit)".to_string()];
        for provide in ["libfoo.so.1 ()(64bit)", "libfoo.so.1\u{1}()(64bit)"] {
            let mut old = pkg("foo", "1.0-1");
            old.provides = vec![provide.to_string()];
            let result = outcome(vec![pkg("foo", "2.0-1")], vec![old, user.clone()]);
            assert!(
                matches!(result, CheckOutcome::Unknown { .. }),
                "{provide:?}: {result:?}"
            );
        }
        for kind in ["obsoletes", "conflicts"] {
            let mut old = pkg("foo", "1.0-1");
            old.provides = vec!["libfoo.so.1 ()(64bit)".to_string()];
            let mut other = pkg("other", "1.0-1");
            if kind == "obsoletes" {
                other.obsoletes = vec!["libfoo.so.1()(64bit)".to_string()];
            } else {
                other.conflicts = vec!["libfoo.so.1()(64bit)".to_string()];
            }
            let result = outcome(vec![pkg("foo", "2.0-1")], vec![old, other]);
            assert!(
                matches!(result, CheckOutcome::Unknown { .. }),
                "{kind}: {result:?}"
            );
        }
        // A replaced split provide naming nothing a survivor
        // touches stays lenient.
        let mut old = pkg("foo", "1.0-1");
        old.provides = vec!["libbaz.so.1 ()(64bit)".to_string()];
        let mut lib = pkg("libbar1", "1.0-1");
        lib.provides = vec!["libbar.so.1()(64bit)".to_string()];
        let mut user = pkg("user", "1.0-1");
        user.requires = vec!["libbar.so.1()(64bit)".to_string()];
        assert_eq!(
            outcome(vec![pkg("foo", "2.0-1")], vec![old, lib, user]),
            CheckOutcome::Pass
        );
        // A replaced rich provide and a survivor rich
        // requirement naming the same capability in second
        // position touch each other whole-text.
        let mut old = pkg("foo", "1.0-1");
        old.provides = vec!["(liba or libb)".to_string()];
        let mut user = pkg("user", "1.0-1");
        user.requires = vec!["(libx or libb)".to_string()];
        let result = outcome(vec![pkg("foo", "2.0-1")], vec![old, user]);
        assert!(matches!(result, CheckOutcome::Unknown { .. }), "{result:?}");
        // A replaced binary's split conflict naming the
        // requirer hides whether the dropped requirement
        // was ever satisfied: Unknown, never a proven Fail.
        let mut old = pkg("foo", "1.0-1");
        old.provides = vec!["libfoo.so.1()(64bit)".to_string()];
        old.conflicts = vec!["user ()".to_string()];
        let mut user = pkg("user", "1.0-1");
        user.requires = vec!["libfoo.so.1()(64bit)".to_string()];
        let result = outcome(vec![pkg("foo", "2.0-1")], vec![old, user.clone()]);
        assert!(matches!(result, CheckOutcome::Unknown { .. }), "{result:?}");
        // The mirror: a survivor's split conflict naming
        // the dropped capability.
        let mut old = pkg("foo", "1.0-1");
        old.provides = vec!["libfoo.so.1()(64bit)".to_string()];
        let mut user = pkg("user", "1.0-1");
        user.requires = vec!["libfoo.so.1()(64bit)".to_string()];
        user.conflicts = vec!["libfoo.so.1 ()(64bit)".to_string()];
        let result = outcome(vec![pkg("foo", "2.0-1")], vec![old, user]);
        assert!(matches!(result, CheckOutcome::Unknown { .. }), "{result:?}");
    }

    #[test]
    fn unparsable_conflict_and_provide_spellings_hide_nothing() {
        // A sole provider's split/rich conflict naming the
        // candidate hides co-installability: Unknown, never
        // a resolved Pass.
        let mut cand = pkg("newfoo", "2.0-1");
        cand.requires = vec!["virt".to_string()];
        cand.obsoletes = vec!["oldfoo".to_string()];
        for conflict in ["newfoo ()", "(newfoo or bar)"] {
            let mut provider = pkg("provider", "1.0-1");
            provider.provides = vec!["virt".to_string()];
            provider.conflicts = vec![conflict.to_string()];
            let result = outcome(vec![cand.clone()], vec![pkg("oldfoo", "1.0-1"), provider]);
            assert!(
                matches!(result, CheckOutcome::Unknown { .. }),
                "{conflict:?}: {result:?}"
            );
        }
        // A survivor's split conflict naming the candidate
        // beside a file clash: the clash is not proven
        // co-installable.
        let mut other = pkg("other", "1.0-1");
        other.conflicts = vec!["foo ()".to_string()];
        other.files = vec![PackageFile {
            digest: Some("other-bytes".to_string()),
            ..file("/usr/bin/foo")
        }];
        let result = outcome(vec![pkg("foo", "2.0-1")], vec![pkg("foo", "1.0-1"), other]);
        assert!(matches!(result, CheckOutcome::Unknown { .. }), "{result:?}");
        // A survivor's split provide naming a candidate
        // conflict beside a file clash, the same.
        let mut cand = pkg("foo", "2.0-1");
        cand.conflicts = vec!["virt".to_string()];
        let mut other = pkg("other", "1.0-1");
        other.provides = vec!["virt ()".to_string()];
        other.files = vec![PackageFile {
            digest: Some("other-bytes".to_string()),
            ..file("/usr/bin/foo")
        }];
        let result = outcome(vec![cand], vec![pkg("foo", "1.0-1"), other]);
        assert!(matches!(result, CheckOutcome::Unknown { .. }), "{result:?}");
        // A survivor's split provide naming the dropped
        // capability: Unknown, never a proven dropped Fail.
        let mut old_lib = pkg("libfoo1", "1.0-1");
        old_lib.provides = vec!["libfoo.so.1()(64bit)".to_string()];
        let mut new_lib = pkg("libfoo2", "2.0-1");
        new_lib.obsoletes = vec!["libfoo1".to_string()];
        let mut user = pkg("user", "1.0-1");
        user.requires = vec!["libfoo.so.1()(64bit)".to_string()];
        let mut other = pkg("other", "1.0-1");
        other.provides = vec!["libfoo.so.1 ()(64bit)".to_string()];
        let result = outcome(
            vec![new_lib.clone()],
            vec![old_lib.clone(), user.clone(), other],
        );
        assert!(matches!(result, CheckOutcome::Unknown { .. }), "{result:?}");
        // A surviving provider's split conflict naming the
        // requirer of the dropped capability hides whether
        // the requirement still resolves.
        let mut other = pkg("other", "1.0-1");
        other.provides = vec!["libfoo.so.1()(64bit)".to_string()];
        other.conflicts = vec!["user ()".to_string()];
        let result = outcome(
            vec![new_lib.clone()],
            vec![old_lib.clone(), user.clone(), other],
        );
        assert!(matches!(result, CheckOutcome::Unknown { .. }), "{result:?}");
        // A surviving provider's split provide naming a
        // requirer conflict, the same co-installability arm.
        let mut user = pkg("user", "1.0-1");
        user.requires = vec!["libfoo.so.1()(64bit)".to_string()];
        user.conflicts = vec!["virt".to_string()];
        let mut other = pkg("other", "1.0-1");
        other.provides = vec!["libfoo.so.1()(64bit)".to_string(), "virt ()".to_string()];
        let result = outcome(vec![new_lib], vec![old_lib, user, other]);
        assert!(matches!(result, CheckOutcome::Unknown { .. }), "{result:?}");
    }

    #[test]
    fn malformed_path_capability_spelling_hides_nothing() {
        // A path capability or owned path spelled so it only
        // lexically names the required path is malformed
        // evidence touching the requirement, on every side.
        let mut cand = pkg("foo", "2.0-1");
        cand.requires = vec!["/usr/bin/bar".to_string()];
        let mut bar = pkg("bar", "1.0-1");
        bar.files = vec![file("/usr//bin/bar")];
        let result = outcome(vec![cand], vec![pkg("foo", "1.0-1"), bar]);
        assert!(matches!(result, CheckOutcome::Unknown { .. }), "{result:?}");
        // Candidate requirement spelled as a malformed path:
        // strict Unknown.
        let mut cand = pkg("foo", "2.0-1");
        cand.requires = vec!["/usr//bin/bar".to_string()];
        let result = outcome(vec![cand], vec![pkg("foo", "1.0-1"), pkg("bar", "1.0-1")]);
        assert!(matches!(result, CheckOutcome::Unknown { .. }), "{result:?}");
        // Survivor requirement spelled as a malformed path
        // naming the replaced file.
        let mut cand = pkg("foo", "2.0-1");
        cand.files = vec![file("/usr/bin/foo2")];
        let mut user = pkg("user", "1.0-1");
        user.requires = vec!["/usr//bin/foo".to_string()];
        let result = outcome(vec![cand.clone()], vec![pkg("foo", "1.0-1"), user]);
        assert!(matches!(result, CheckOutcome::Unknown { .. }), "{result:?}");
        // Replaced binary owning the malformed spelling of
        // the required path.
        let mut old = pkg("foo", "1.0-1");
        old.files = vec![file("/usr//bin/foo")];
        let mut user = pkg("user", "1.0-1");
        user.requires = vec!["/usr/bin/foo".to_string()];
        let result = outcome(vec![cand.clone()], vec![old, user.clone()]);
        assert!(matches!(result, CheckOutcome::Unknown { .. }), "{result:?}");
        // Survivor owning the malformed spelling of the
        // dropped required path: Unknown, never dropped Fail.
        let mut other = pkg("other", "1.0-1");
        other.files = vec![file("/usr//bin/foo")];
        let result = outcome(vec![cand], vec![pkg("foo", "1.0-1"), user, other]);
        assert!(matches!(result, CheckOutcome::Unknown { .. }), "{result:?}");
    }

    #[test]
    fn foreign_arch_unparsable_capability_does_not_poison() {
        // A well-formed foreign/source arch survivor is not
        // installable in the cell: its unparsable capability
        // text touching the replacement is not this cell's.
        let mut old_lib = pkg("libfoo1", "1.0-1");
        old_lib.provides = vec!["libfoo.so.1()(64bit)".to_string()];
        let mut new_lib = pkg("libfoo2", "2.0-1");
        new_lib.obsoletes = vec!["libfoo1".to_string()];
        let mut user = pkg("user", "1.0-1");
        user.arch = "aarch64".to_string();
        user.requires = vec!["(libbar or libfoo.so.1()(64bit))".to_string()];
        assert_eq!(
            outcome(vec![new_lib.clone()], vec![old_lib.clone(), user]),
            CheckOutcome::Pass
        );
        // A foreign split provide of an obsoleted capability
        // never satisfied the in-cell requirer.
        let mut cand = pkg("libfoo2", "2.0-1");
        cand.obsoletes = vec!["libfoo.so.1()(64bit)".to_string()];
        let mut user = pkg("user", "1.0-1");
        user.requires = vec!["libfoo.so.1()(64bit)".to_string()];
        // A foreign survivor with a malformed name or path
        // spelling beside a candidate path, and a foreign
        // replaced binary with a malformed EVR: the arch
        // establishes exclusion, nothing here is judged.
        let mut other = pkg("other ", "1.0-1");
        other.arch = "aarch64".to_string();
        other.files = vec![PackageFile {
            digest: Some("other-bytes".to_string()),
            ..file("/usr//bin/foo")
        }];
        assert_eq!(
            outcome(vec![pkg("foo", "2.0-1")], vec![pkg("foo", "1.0-1"), other]),
            CheckOutcome::Pass
        );
        let mut old = pkg("foo", "1:2:3");
        old.arch = "aarch64".to_string();
        assert_eq!(
            outcome(vec![pkg("foo", "2.0-1")], vec![old]),
            CheckOutcome::Pass
        );
        for arch in ["aarch64", "src", "nosrc"] {
            let mut old = pkg("libfoo1", "1.0-1");
            old.arch = arch.to_string();
            old.provides = vec!["libfoo.so.1 ()(64bit)".to_string()];
            assert_eq!(
                outcome(vec![cand.clone()], vec![old, user.clone()]),
                CheckOutcome::Pass,
                "{arch}"
            );
        }
    }

    #[test]
    fn requirer_provider_co_installability_text_touch_matrix() {
        // Pairwise matrix, requirer x surviving provider of
        // the replaced capability: unparsable conflicts,
        // obsoletes or provides text on either side naming
        // the other side's name, provides, files or
        // conflict names hides co-installability, in split,
        // rich and control spellings, text against parsed
        // names and text against text.
        let mut old_lib = pkg("libfoo1", "1.0-1");
        old_lib.provides = vec!["libfoo.so.1()(64bit)".to_string()];
        let mut new_lib = pkg("libfoo2", "2.0-1");
        new_lib.obsoletes = vec!["libfoo1".to_string()];
        for case in [
            "conflicts-split",
            "conflicts-rich",
            "conflicts-control",
            "obsoletes-split",
            "conflicts-virt-split",
            "provides-virt-split",
            "both-conflicts-provides",
            "both-provides-conflicts",
            "provider-conflicts-requirer-file",
        ] {
            let mut user = pkg("user", "1.0-1");
            user.requires = vec!["libfoo.so.1()(64bit)".to_string()];
            let mut other = pkg("other", "1.0-1");
            other.provides = vec!["libfoo.so.1()(64bit)".to_string()];
            match case {
                "conflicts-split" => user.conflicts = vec!["other ()".to_string()],
                "conflicts-rich" => user.conflicts = vec!["(other or x)".to_string()],
                "conflicts-control" => user.conflicts = vec!["other\u{1} ()".to_string()],
                "obsoletes-split" => user.obsoletes = vec!["other ()".to_string()],
                "conflicts-virt-split" => {
                    user.conflicts = vec!["virt ()".to_string()];
                    other.provides.push("virt".to_string());
                }
                "provides-virt-split" => {
                    user.provides = vec!["virt ()".to_string()];
                    other.conflicts = vec!["virt".to_string()];
                }
                "both-conflicts-provides" => {
                    user.conflicts = vec!["virt ()".to_string()];
                    other.provides.push("virt ()".to_string());
                }
                "both-provides-conflicts" => {
                    user.provides = vec!["virt ()".to_string()];
                    other.conflicts = vec!["virt ()".to_string()];
                }
                _ => {
                    user.files = vec![file("/usr/bin/zzz")];
                    other.conflicts = vec!["/usr/bin/zzz ()".to_string()];
                }
            }
            let result = outcome(vec![new_lib.clone()], vec![old_lib.clone(), user, other]);
            assert!(
                matches!(result, CheckOutcome::Unknown { .. }),
                "{case}: {result:?}"
            );
        }
        // Controls: no text resolves and passes, the
        // well-formed conflict fails, a version-unsatisfying
        // provider is no provider of the requirement so the
        // dropped Fail stands, and text naming a third
        // party or the requirer itself poisons nothing.
        let mut user = pkg("user", "1.0-1");
        user.requires = vec!["libfoo.so.1()(64bit)".to_string()];
        let mut other = pkg("other", "1.0-1");
        other.provides = vec!["libfoo.so.1()(64bit)".to_string()];
        assert_eq!(
            outcome(
                vec![new_lib.clone()],
                vec![old_lib.clone(), user.clone(), other.clone()]
            ),
            CheckOutcome::Pass
        );
        let mut conflicting = user.clone();
        conflicting.conflicts = vec!["other".to_string()];
        assert!(matches!(
            outcome(
                vec![new_lib.clone()],
                vec![old_lib.clone(), conflicting, other.clone()]
            ),
            CheckOutcome::Fail { .. }
        ));
        let mut self_provider = user.clone();
        self_provider.provides = vec!["libfoo.so.1()(64bit)".to_string()];
        self_provider.conflicts = vec!["(user or x)".to_string()];
        assert_eq!(
            outcome(vec![new_lib.clone()], vec![old_lib.clone(), self_provider]),
            CheckOutcome::Pass
        );
        let mut old_versioned = pkg("libfoo1", "1.0-1");
        old_versioned.provides = vec!["libfoo.so.1()(64bit) = 2.0-1".to_string()];
        let mut user_versioned = pkg("user", "1.0-1");
        user_versioned.requires = vec!["libfoo.so.1()(64bit) >= 2.0".to_string()];
        user_versioned.conflicts = vec!["(other or x)".to_string()];
        let mut other_old = pkg("other", "1.0-1");
        other_old.provides = vec!["libfoo.so.1()(64bit) = 1.0-1".to_string()];
        assert!(matches!(
            outcome(
                vec![new_lib.clone()],
                vec![old_versioned, user_versioned, other_old]
            ),
            CheckOutcome::Fail { .. }
        ));
        // Third party: requirer A naming provider B, who
        // provides only requirer B's capability, is not a
        // requirer/provider pair.
        let mut old_both = pkg("libfoo1", "1.0-1");
        old_both.provides = vec!["liba".to_string(), "libb".to_string()];
        let mut user_a = pkg("user-a", "1.0-1");
        user_a.requires = vec!["liba".to_string()];
        user_a.conflicts = vec!["(provider-b or x)".to_string()];
        let mut provider_a = pkg("provider-a", "1.0-1");
        provider_a.provides = vec!["liba".to_string()];
        let mut user_b = pkg("user-b", "1.0-1");
        user_b.requires = vec!["libb".to_string()];
        let mut provider_b = pkg("provider-b", "1.0-1");
        provider_b.provides = vec!["libb".to_string()];
        assert_eq!(
            outcome(
                vec![new_lib.clone()],
                vec![old_both, user_a, provider_a, user_b, provider_b]
            ),
            CheckOutcome::Pass
        );
        // File-path provider: the requirer's split conflict
        // naming the provider, or the path it owns, hides
        // whether the path requirement still resolves.
        let mut cand = pkg("foo2", "2.0-1");
        cand.obsoletes = vec!["foo".to_string()];
        cand.files = vec![file("/usr/bin/foo2")];
        for conflict in ["(other or x)", "/usr/bin/foo ()"] {
            let mut user = pkg("user", "1.0-1");
            user.requires = vec!["/usr/bin/foo".to_string()];
            user.conflicts = vec![conflict.to_string()];
            let mut other = pkg("other", "1.0-1");
            other.files = vec![file("/usr/bin/foo")];
            let result = outcome(vec![cand.clone()], vec![pkg("foo", "1.0-1"), user, other]);
            assert!(
                matches!(result, CheckOutcome::Unknown { .. }),
                "{conflict:?}: {result:?}"
            );
        }
        // Survivor x candidate identity includes owned
        // files: a split conflict naming only the candidate
        // path beside a clash on that path is Unknown.
        let mut cand = pkg("bar", "2.0-1");
        cand.files = vec![file("/usr/bin/zzz")];
        let mut other = pkg("other", "1.0-1");
        other.conflicts = vec!["/usr/bin/zzz ()".to_string()];
        other.files = vec![PackageFile {
            digest: Some("other-bytes".to_string()),
            ..file("/usr/bin/zzz")
        }];
        let result = outcome(vec![cand], vec![pkg("oldbar", "1.0-1"), other]);
        assert!(matches!(result, CheckOutcome::Unknown { .. }), "{result:?}");
        // Parsed arm of the same cell: a candidate conflict
        // naming the survivor's owned path means the pair
        // cannot co-install, so the shared path is no
        // proven file conflict.
        let mut cand = pkg("bar", "2.0-1");
        cand.conflicts = vec!["/usr/bin/zzz".to_string()];
        cand.files = vec![file("/usr/bin/zzz")];
        let mut other = pkg("other", "1.0-1");
        other.files = vec![PackageFile {
            digest: Some("other-bytes".to_string()),
            ..file("/usr/bin/zzz")
        }];
        assert_eq!(
            outcome(vec![cand], vec![pkg("oldbar", "1.0-1"), other]),
            CheckOutcome::Pass
        );
    }

    #[test]
    fn replaced_requirer_pair_text_touch_is_unknown() {
        // Replaced x requirer pair: text hiding whether the
        // requirement was satisfied before the replacement
        // reads Unknown, never a proven dropped Fail, in
        // both directions.
        let mut old_lib = pkg("libfoo1", "1.0-1");
        old_lib.provides = vec!["libfoo.so.1()(64bit)".to_string()];
        old_lib.conflicts = vec!["virt".to_string()];
        let mut new_lib = pkg("libfoo2", "2.0-1");
        new_lib.obsoletes = vec!["libfoo1".to_string()];
        let mut user = pkg("user", "1.0-1");
        user.requires = vec!["libfoo.so.1()(64bit)".to_string()];
        user.provides = vec!["virt ()".to_string()];
        let result = outcome(vec![new_lib.clone()], vec![old_lib, user]);
        assert!(matches!(result, CheckOutcome::Unknown { .. }), "{result:?}");
        let mut old_lib = pkg("libfoo1", "1.0-1");
        old_lib.provides = vec!["libfoo.so.1()(64bit)".to_string(), "virt ()".to_string()];
        let mut user = pkg("user", "1.0-1");
        user.requires = vec!["libfoo.so.1()(64bit)".to_string()];
        user.conflicts = vec!["virt".to_string()];
        let result = outcome(vec![new_lib], vec![old_lib, user]);
        assert!(matches!(result, CheckOutcome::Unknown { .. }), "{result:?}");
    }

    #[test]
    fn malformed_survivor_text_vs_replaced_unparsable_provide_matrix() {
        // Malformed-identity survivor raw requires,
        // conflicts and obsoletes naming a replaced rich or
        // split provide past its first token, or a replaced
        // malformed path spelling, read Unknown whole-text.
        for kind in ["requires", "conflicts", "obsoletes"] {
            for text in ["libb", "(libx or libb)"] {
                let mut old = pkg("foo", "1.0-1");
                old.provides = vec!["(liba or libb)".to_string()];
                let mut user = pkg("user", "1.0-1");
                user.arch = " x86_64".to_string();
                match kind {
                    "requires" => user.requires = vec![text.to_string()],
                    "conflicts" => user.conflicts = vec![text.to_string()],
                    _ => user.obsoletes = vec![text.to_string()],
                }
                let result = outcome(vec![pkg("foo", "2.0-1")], vec![old, user]);
                assert!(
                    matches!(result, CheckOutcome::Unknown { .. }),
                    "{kind} {text:?}: {result:?}"
                );
            }
        }
        for kind in ["conflicts", "obsoletes"] {
            let mut old = pkg("foo", "1.0-1");
            old.provides = vec!["libfoo.so.1 ()(64bit)".to_string()];
            let mut user = pkg("user", "1.0-1");
            user.arch = " x86_64".to_string();
            if kind == "conflicts" {
                user.conflicts = vec!["libfoo.so.1()(64bit)".to_string()];
            } else {
                user.obsoletes = vec!["libfoo.so.1()(64bit)".to_string()];
            }
            let result = outcome(vec![pkg("foo", "2.0-1")], vec![old, user]);
            assert!(
                matches!(result, CheckOutcome::Unknown { .. }),
                "{kind}: {result:?}"
            );
        }
        // Replaced malformed path spelling against a
        // malformed survivor conflict naming the path.
        let mut old = pkg("foo", "1.0-1");
        old.files = vec![file("/usr//bin/foo")];
        let mut user = pkg("user", "1.0-1");
        user.arch = " x86_64".to_string();
        user.conflicts = vec!["/usr/bin/foo".to_string()];
        let result = outcome(vec![pkg("foo", "2.0-1")], vec![old.clone(), user]);
        assert!(matches!(result, CheckOutcome::Unknown { .. }), "{result:?}");
        // Controls: naming nothing dropped stays lenient,
        // and a well-formed foreign arch excludes even
        // malformed-name evidence.
        let mut user = pkg("user", "1.0-1");
        user.arch = " x86_64".to_string();
        user.conflicts = vec!["/usr/bin/bar".to_string()];
        assert_eq!(
            outcome(vec![pkg("foo", "2.0-1")], vec![old, user]),
            CheckOutcome::Pass
        );
        let mut old = pkg("foo", "1.0-1");
        old.provides = vec!["(liba or libb)".to_string()];
        let mut user = pkg("user ", "1.0-1");
        user.arch = "aarch64".to_string();
        user.conflicts = vec!["libb".to_string()];
        assert_eq!(
            outcome(vec![pkg("foo", "2.0-1")], vec![old, user]),
            CheckOutcome::Pass
        );
    }

    #[test]
    fn capability_name_charset_collapsing_spellings_are_unparsable() {
        // A capability name outside the RPM charset is not a
        // distinct capability: it is malformed evidence
        // collapsing to the identity it lexically names, so
        // it parses as unparsable text and every touch arm
        // judges it Unknown. The recorded forms - absolute
        // paths, sonames, pkgconfig/cmake/perl names - parse.
        for bad in [
            "oth/er",
            "oth;er",
            "oth,er",
            "oth[er]",
            "oth:er",
            "oth@er",
            "oth%er",
            "oth#er",
            "oth*er",
            "oth?er",
            "oth{er}",
            "oth^er",
            "oth`er",
            "oth'er",
            "oth\"er",
            "oth$er",
            "oth\\er",
            "usr/bin/foo",
            "lib/foo.so.1()(64bit)",
            "perl(Foo:::Bar)",
            "perl(::Foo)",
            "perl(Foo::)",
            "foo((bar))",
            "foo(bar)baz/qux",
        ] {
            assert!(Capability::parse(bad).is_none(), "{bad:?}");
        }
        for good in [
            "other",
            "libfoo.so.1()(64bit)",
            "libfoo.so.1(GLIBC_2.2.5)(64bit)",
            "libstdc++.so.6()(64bit)",
            "pkgconfig(gtk+-3.0)",
            "cmake(Foo::Bar)",
            "perl(Foo::Bar::Baz)",
            "perl(Foo::Bar) >= 1.0",
            "python3dist(qux)",
            "perl(Foo:Bar)",
            "pkgconfig(foo/bar)",
            "foo(bar(baz))",
            "foo(x86-64)",
            "/usr/bin/foo",
            "foo~bar",
            "foo_bar",
            "libstdc++6",
        ] {
            assert!(Capability::parse(good).is_some(), "{good:?}");
        }
        // Requirer x surviving provider: a charset spelling
        // of the provider name or its owned path in the
        // requirer's conflicts, and of the requirer name or
        // path in the provider's conflicts, hides
        // co-installability.
        let mut old_lib = pkg("libfoo1", "1.0-1");
        old_lib.provides = vec!["libfoo.so.1()(64bit)".to_string()];
        let mut new_lib = pkg("libfoo2", "2.0-1");
        new_lib.obsoletes = vec!["libfoo1".to_string()];
        for conflict in [
            "oth/er",
            "oth;er",
            "oth,er",
            "oth[er]",
            "oth:er",
            "usr/bin/foo",
        ] {
            let mut user = pkg("user", "1.0-1");
            user.requires = vec!["libfoo.so.1()(64bit)".to_string()];
            user.conflicts = vec![conflict.to_string()];
            let mut other = pkg("other", "1.0-1");
            other.provides = vec!["libfoo.so.1()(64bit)".to_string()];
            other.files = vec![file("/usr/bin/foo")];
            let result = outcome(vec![new_lib.clone()], vec![old_lib.clone(), user, other]);
            assert!(
                matches!(result, CheckOutcome::Unknown { .. }),
                "{conflict:?}: {result:?}"
            );
        }
        for conflict in ["us/er", "usr/bin/user"] {
            let mut user = pkg("user", "1.0-1");
            user.requires = vec!["libfoo.so.1()(64bit)".to_string()];
            let mut other = pkg("other", "1.0-1");
            other.provides = vec!["libfoo.so.1()(64bit)".to_string()];
            other.conflicts = vec![conflict.to_string()];
            let result = outcome(vec![new_lib.clone()], vec![old_lib.clone(), user, other]);
            assert!(
                matches!(result, CheckOutcome::Unknown { .. }),
                "{conflict:?}: {result:?}"
            );
        }
        // Provides against conflicts, both directions of the
        // requirer/provider pair.
        let mut user = pkg("user", "1.0-1");
        user.requires = vec!["libfoo.so.1()(64bit)".to_string()];
        user.provides = vec!["vi/rt".to_string()];
        let mut other = pkg("other", "1.0-1");
        other.provides = vec!["libfoo.so.1()(64bit)".to_string()];
        other.conflicts = vec!["virt".to_string()];
        let result = outcome(
            vec![new_lib.clone()],
            vec![old_lib.clone(), user.clone(), other.clone()],
        );
        assert!(matches!(result, CheckOutcome::Unknown { .. }), "{result:?}");
        let mut user = pkg("user", "1.0-1");
        user.requires = vec!["libfoo.so.1()(64bit)".to_string()];
        user.conflicts = vec!["virt".to_string()];
        let mut other = pkg("other", "1.0-1");
        other.provides = vec!["libfoo.so.1()(64bit)".to_string(), "vi/rt".to_string()];
        let result = outcome(vec![new_lib.clone()], vec![old_lib.clone(), user, other]);
        assert!(matches!(result, CheckOutcome::Unknown { .. }), "{result:?}");
        // Survivor provides against candidate conflicts,
        // candidate requirements and the candidate identity,
        // and survivor requires/obsoletes against
        // candidate-obsoleted and candidate names.
        let mut cand = new_lib.clone();
        cand.requires = vec!["libfoo.so.1()(64bit)".to_string()];
        cand.conflicts = vec!["virt".to_string()];
        let mut other = pkg("other", "1.0-1");
        other.provides = vec!["libfoo.so.1()(64bit)".to_string(), "vi/rt".to_string()];
        let result = outcome(vec![cand], vec![old_lib.clone(), other]);
        assert!(matches!(result, CheckOutcome::Unknown { .. }), "{result:?}");
        let mut cand = pkg("foo2", "2.0-1");
        cand.requires = vec!["virt".to_string()];
        cand.obsoletes = vec!["foo".to_string()];
        let mut provider = pkg("provider", "1.0-1");
        provider.provides = vec!["virt".to_string()];
        let mut other = pkg("other", "1.0-1");
        other.provides = vec!["vi/rt".to_string()];
        let result = outcome(vec![cand], vec![pkg("foo", "1.0-1"), provider, other]);
        assert!(matches!(result, CheckOutcome::Unknown { .. }), "{result:?}");
        let mut cand = pkg("foo2", "2.0-1");
        cand.provides = vec!["virt".to_string()];
        cand.obsoletes = vec!["foo".to_string()];
        let mut other = pkg("other", "1.0-1");
        other.conflicts = vec!["vi/rt".to_string()];
        let result = outcome(vec![cand], vec![pkg("foo", "1.0-1"), other]);
        assert!(matches!(result, CheckOutcome::Unknown { .. }), "{result:?}");
        let mut other = pkg("other", "1.0-1");
        other.obsoletes = vec!["lib/foo2".to_string()];
        let result = outcome(vec![new_lib.clone()], vec![old_lib.clone(), other]);
        assert!(matches!(result, CheckOutcome::Unknown { .. }), "{result:?}");
        let mut user = pkg("user", "1.0-1");
        user.requires = vec!["lib/foo1".to_string()];
        let mut other = pkg("other", "1.0-1");
        other.provides = vec!["libfoo.so.1()(64bit)".to_string()];
        let result = outcome(vec![new_lib.clone()], vec![old_lib.clone(), user, other]);
        assert!(matches!(result, CheckOutcome::Unknown { .. }), "{result:?}");
        // Requirement arm: a charset spelling of the dropped
        // soname or path with no surviving provider is
        // unparsable text touching the replacement, never a
        // requirement the recheck never sees.
        for requirement in ["lib/foo.so.1()(64bit)", "lib;foo.so.1()(64bit)"] {
            let mut user = pkg("user", "1.0-1");
            user.requires = vec![requirement.to_string()];
            let result = outcome(vec![new_lib.clone()], vec![old_lib.clone(), user]);
            assert!(
                matches!(result, CheckOutcome::Unknown { .. }),
                "{requirement:?}: {result:?}"
            );
        }
        let mut cand = pkg("foo2", "2.0-1");
        cand.obsoletes = vec!["foo".to_string()];
        let mut user = pkg("user", "1.0-1");
        user.requires = vec!["usr/bin/foo".to_string()];
        let result = outcome(vec![cand.clone()], vec![pkg("foo", "1.0-1"), user]);
        assert!(matches!(result, CheckOutcome::Unknown { .. }), "{result:?}");
        let mut user = pkg("user", "1.0-1");
        user.requires = vec!["/usr/bin/foo".to_string()];
        let result = outcome(vec![cand], vec![pkg("foo", "1.0-1"), user]);
        assert!(matches!(result, CheckOutcome::Fail { .. }), "{result:?}");
        // A replaced charset provide against a survivor
        // requirement on the capability it lexically names.
        let mut old_lib = pkg("libfoo1", "1.0-1");
        old_lib.provides = vec!["lib/foo.so.1()(64bit)".to_string()];
        let mut user = pkg("user", "1.0-1");
        user.requires = vec!["libfoo.so.1()(64bit)".to_string()];
        let result = outcome(vec![new_lib.clone()], vec![old_lib, user]);
        assert!(matches!(result, CheckOutcome::Unknown { .. }), "{result:?}");
        // Candidate capabilities are strict in every kind.
        for kind in ["requires", "provides", "conflicts", "obsoletes"] {
            let mut cand = pkg("foo2", "2.0-1");
            match kind {
                "requires" => cand.requires = vec!["vi/rt".to_string()],
                "provides" => cand.provides = vec!["vi/rt".to_string()],
                "conflicts" => cand.conflicts = vec!["vi/rt".to_string()],
                _ => cand.obsoletes = vec!["oth/er".to_string()],
            }
            let result = outcome(vec![cand], vec![pkg("foo", "1.0-1")]);
            assert!(
                matches!(result, CheckOutcome::Unknown { .. }),
                "{kind}: {result:?}"
            );
        }
        // Controls: charset text naming a third party, and
        // charset text on a well-formed foreign arch, poison
        // nothing; the recorded forms resolve.
        let mut old_lib = pkg("libfoo1", "1.0-1");
        old_lib.provides = vec!["libfoo.so.1()(64bit)".to_string()];
        let mut user = pkg("user", "1.0-1");
        user.requires = vec!["libfoo.so.1()(64bit)".to_string()];
        user.conflicts = vec!["zzz/yyy".to_string()];
        let mut other = pkg("other", "1.0-1");
        other.provides = vec!["libfoo.so.1()(64bit)".to_string()];
        assert_eq!(
            outcome(
                vec![new_lib.clone()],
                vec![old_lib.clone(), user, other.clone()]
            ),
            CheckOutcome::Pass
        );
        let mut user = pkg("user", "1.0-1");
        user.arch = "aarch64".to_string();
        user.requires = vec!["libfoo.so.1()(64bit)".to_string()];
        user.conflicts = vec!["oth/er".to_string()];
        assert_eq!(
            outcome(vec![new_lib.clone()], vec![old_lib, user, other]),
            CheckOutcome::Pass
        );
        let mut cand = pkg("foo", "2.0-1");
        cand.requires = vec![
            "pkgconfig(gtk+-3.0)".to_string(),
            "cmake(Foo::Bar)".to_string(),
            "perl(Foo::Bar::Baz)".to_string(),
            "libfoo.so.1(GLIBC_2.2.5)(64bit)".to_string(),
            "/usr/bin/foo".to_string(),
        ];
        let mut lib = pkg("libbar", "1.0-1");
        lib.provides = vec![
            "pkgconfig(gtk+-3.0)".to_string(),
            "cmake(Foo::Bar)".to_string(),
            "perl(Foo::Bar::Baz)".to_string(),
            "libfoo.so.1(GLIBC_2.2.5)(64bit)".to_string(),
        ];
        lib.files = vec![file("/usr/bin/foo")];
        assert_eq!(
            outcome(vec![cand], vec![pkg("foo", "1.0-1"), lib]),
            CheckOutcome::Pass
        );
    }

    #[test]
    fn capability_name_parenthesis_placement_collapsing_spellings_are_unparsable() {
        // Parentheses are recorded only as suffix groups - a
        // name, `name(content)`, the empty recorded group
        // alone (`application()`), and the soname
        // `name()(64bit)` / `name(SYMBOL)(64bit)` /
        // `name(element)()(64bit)`. An empty group anywhere
        // else, a second empty group, a fourth group, or text
        // between or after the groups is not a distinct
        // capability: it is malformed evidence collapsing to
        // the identity it lexically names, so it parses as
        // unparsable text and every touch arm judges it
        // Unknown.
        for bad in [
            "oth()er",
            "vi()rt",
            "libfoo.so.1()64bit",
            "libfoo.so.1(64)bit",
            "libfoo.so.1()(64bit)extra",
            "libfoo.so.1(GLIBC_2.2.5)()",
            "foo(bar)baz",
            "foo(bar)baz(qux)",
            "foo(bar)(baz)(qux)",
            "foo(bar)()",
            "foo()()",
            "oth()(er)",
            "vi()(rt)",
            "foo()(bar)",
            "oth[er]",
            "oth;er",
            "foo(bar[baz])",
            "foo(:)",
            "foo(/bar)",
            "bundled(golang((pkg)))",
            "bash:usr/bin/bash",
            "bash:/usr/../etc/passwd",
            "foo(bar)()(64bit)(extra)",
        ] {
            assert!(Capability::parse(bad).is_none(), "{bad:?}");
        }
        for good in [
            "oth(er)",
            "other(x)",
            "other()",
            "application()",
            "metainfo()",
            "pkgconfig(foo)",
            "perl(Foo::Bar)",
            "locale(pkg:lang)",
            "locale(pkg:sr@latin)",
            "font(:lang=aa)",
            "mimehandler(image/jpeg)",
            "mvn(group:artifact)",
            "bundled(rust-crate:adler2)",
            "bundled(golang(example.com/pkg))",
            "postscriptdriver(vendor;model;)",
            "bash:/usr/share/info/bash.info.gz",
            "libfoo.so.1()(64bit)",
            "libfoo.so.1(GLIBC_2.2.5)(64bit)",
            "gstreamer1(element-x)()(64bit)",
            "mvn(group:artifact:pom:)",
            "perl(:MODULE_COMPAT_5.44.0)",
            "rpm_macro(_libdir)",
            "pkgconfig(grpc++)",
            "foo(bar)(baz)",
        ] {
            assert!(Capability::parse(good).is_some(), "{good:?}");
        }
        let mut old_lib = pkg("libfoo1", "1.0-1");
        old_lib.provides = vec!["libfoo.so.1()(64bit)".to_string()];
        let mut new_lib = pkg("libfoo2", "2.0-1");
        new_lib.obsoletes = vec!["libfoo1".to_string()];
        // Requirer x surviving provider: a parenthesis
        // spelling of the provider name in the requirer's
        // conflicts hides co-installability. The well-formed
        // conflict is the Fail control.
        for conflict in ["oth()er", "oth()(er)"] {
            let mut user = pkg("user", "1.0-1");
            user.requires = vec!["libfoo.so.1()(64bit)".to_string()];
            user.conflicts = vec![conflict.to_string()];
            let mut other = pkg("other", "1.0-1");
            other.provides = vec!["libfoo.so.1()(64bit)".to_string()];
            let result = outcome(vec![new_lib.clone()], vec![old_lib.clone(), user, other]);
            assert!(
                matches!(result, CheckOutcome::Unknown { .. }),
                "{conflict:?}: {result:?}"
            );
        }
        let mut user = pkg("user", "1.0-1");
        user.requires = vec!["libfoo.so.1()(64bit)".to_string()];
        user.conflicts = vec!["other".to_string()];
        let mut other = pkg("other", "1.0-1");
        other.provides = vec!["libfoo.so.1()(64bit)".to_string()];
        let result = outcome(vec![new_lib.clone()], vec![old_lib.clone(), user, other]);
        assert!(matches!(result, CheckOutcome::Fail { .. }), "{result:?}");
        // Provides against conflicts, both directions of the
        // requirer/provider pair.
        for provide in ["vi()rt", "vi()(rt)"] {
            let mut user = pkg("user", "1.0-1");
            user.requires = vec!["libfoo.so.1()(64bit)".to_string()];
            user.provides = vec![provide.to_string()];
            let mut other = pkg("other", "1.0-1");
            other.provides = vec!["libfoo.so.1()(64bit)".to_string()];
            other.conflicts = vec!["virt".to_string()];
            let result = outcome(vec![new_lib.clone()], vec![old_lib.clone(), user, other]);
            assert!(
                matches!(result, CheckOutcome::Unknown { .. }),
                "{provide:?}: {result:?}"
            );
            let mut user = pkg("user", "1.0-1");
            user.requires = vec!["libfoo.so.1()(64bit)".to_string()];
            user.conflicts = vec!["virt".to_string()];
            let mut other = pkg("other", "1.0-1");
            other.provides = vec!["libfoo.so.1()(64bit)".to_string(), provide.to_string()];
            let result = outcome(vec![new_lib.clone()], vec![old_lib.clone(), user, other]);
            assert!(
                matches!(result, CheckOutcome::Unknown { .. }),
                "{provide:?}: {result:?}"
            );
        }
        // Requirement arm: a parenthesis spelling of the
        // dropped soname with no surviving provider is
        // unparsable text touching the replacement, never a
        // requirement the recheck never sees.
        for requirement in ["libfoo.so.1()64bit", "libfoo.so.1(64)bit"] {
            let mut user = pkg("user", "1.0-1");
            user.requires = vec![requirement.to_string()];
            let result = outcome(vec![new_lib.clone()], vec![old_lib.clone(), user]);
            assert!(
                matches!(result, CheckOutcome::Unknown { .. }),
                "{requirement:?}: {result:?}"
            );
        }
        // Candidate capabilities are strict: a parenthesis
        // spelling in obsoletes reads Unknown, never a
        // distinct capability that obsoletes nothing.
        for obsolete in ["oth()er", "oth()(er)"] {
            let mut cand = pkg("foo2", "2.0-1");
            cand.obsoletes = vec![obsolete.to_string()];
            let result = outcome(vec![cand], vec![pkg("foo", "1.0-1")]);
            assert!(
                matches!(result, CheckOutcome::Unknown { .. }),
                "{obsolete:?}: {result:?}"
            );
        }
        // Control: parenthesis text naming a third party
        // poisons nothing.
        let mut user = pkg("user", "1.0-1");
        user.requires = vec!["libfoo.so.1()(64bit)".to_string()];
        user.conflicts = vec!["zzz()(yyy)".to_string()];
        let mut other = pkg("other", "1.0-1");
        other.provides = vec!["libfoo.so.1()(64bit)".to_string()];
        assert_eq!(
            outcome(vec![new_lib], vec![old_lib, user, other]),
            CheckOutcome::Pass
        );
    }

    #[test]
    fn dropped_subpackage_output_ownership_unproven_is_unknown() {
        // The candidate source stops shipping foo-tools: the
        // stale target copy is plausibly the old build's
        // output (name under the source name, the replaced
        // build's EVR), but the snapshot carries no source
        // ownership, so a dependent it alone satisfies reads
        // Unknown, never a Pass on the stale copy and never a
        // proven Fail on unproven ownership.
        let mut user = pkg("user", "1.0-1");
        user.requires = vec!["foo-tools".to_string()];
        let result = outcome(
            vec![pkg("foo", "2.0-1")],
            vec![pkg("foo", "1.0-1"), pkg("foo-tools", "1.0-1"), user.clone()],
        );
        assert!(matches!(result, CheckOutcome::Unknown { .. }), "{result:?}");
        // Still shipped by the candidate: replaced by name,
        // the dependent resolves on the new copy.
        assert_eq!(
            outcome(
                vec![pkg("foo", "2.0-1"), pkg("foo-tools", "2.0-1")],
                vec![pkg("foo", "1.0-1"), pkg("foo-tools", "1.0-1"), user.clone()],
            ),
            CheckOutcome::Pass
        );
        // Another provider remains: dropping the stale copy
        // breaks nothing the leg judges.
        let mut other = pkg("other", "1.0-1");
        other.provides = vec!["foo-tools".to_string()];
        assert_eq!(
            outcome(
                vec![pkg("foo", "2.0-1")],
                vec![
                    pkg("foo", "1.0-1"),
                    pkg("foo-tools", "1.0-1"),
                    user.clone(),
                    other
                ],
            ),
            CheckOutcome::Pass
        );
        // A different EVR with no pin to the old build is not
        // bound to it: the survivor stays an ordinary
        // provider.
        assert_eq!(
            outcome(
                vec![pkg("foo", "2.0-1")],
                vec![pkg("foo", "1.0-1"), pkg("foo-tools", "1.1-1"), user],
            ),
            CheckOutcome::Pass
        );
        // The candidate itself requiring the stale copy is
        // the same unproven satisfaction.
        let mut cand = pkg("foo", "2.0-1");
        cand.requires = vec!["foo-tools".to_string()];
        let result = outcome(
            vec![cand],
            vec![pkg("foo", "1.0-1"), pkg("foo-tools", "1.0-1")],
        );
        assert!(matches!(result, CheckOutcome::Unknown { .. }), "{result:?}");
        // A file overlap with the plausible dropped output
        // is not a proven clash either.
        let mut cand = pkg("foo", "2.0-1");
        let mut clash = file("/usr/bin/foo-tools");
        clash.digest = Some("digest-candidate".to_string());
        cand.files.push(clash);
        let result = outcome(
            vec![cand],
            vec![pkg("foo", "1.0-1"), pkg("foo-tools", "1.0-1")],
        );
        assert!(matches!(result, CheckOutcome::Unknown { .. }), "{result:?}");
        // Its own requirement broken by the replacement is
        // not a proven dropped Fail: it may leave with the
        // old build.
        let mut new_lib = pkg("libfoo2", "2.0-1");
        new_lib.provides = vec!["libfoo.so.2()(64bit)".to_string()];
        new_lib.obsoletes = vec!["libfoo1".to_string()];
        let mut old_lib = pkg("libfoo1", "1.0-1");
        old_lib.provides = vec!["libfoo.so.1()(64bit)".to_string()];
        let mut tools = pkg("foo-tools", "1.0-1");
        tools.requires = vec!["libfoo.so.1()(64bit)".to_string()];
        let result = outcome(
            vec![pkg("foo", "2.0-1"), new_lib],
            vec![pkg("foo", "1.0-1"), tools, old_lib],
        );
        assert!(matches!(result, CheckOutcome::Unknown { .. }), "{result:?}");
        // Conventional derived names derive from the source
        // without the `<base>-` shape: libfoo1 and
        // python3-foo at the replaced EVR are plausible
        // dropped outputs the same way.
        for derived in [
            "libfoo1",
            "libfoo-devel",
            "python3-foo",
            "foo1",
            "libfoo1_0",
            "libfoo_1",
            "foo1_0",
            "libfoo2_1",
        ] {
            let mut user = pkg("user", "1.0-1");
            user.requires = vec![derived.to_string()];
            let result = outcome(
                vec![pkg("foo", "2.0-1")],
                vec![pkg("foo", "1.0-1"), pkg(derived, "1.0-1"), user],
            );
            assert!(
                matches!(result, CheckOutcome::Unknown { .. }),
                "{derived}: {result:?}"
            );
        }
        // Hyphenated and digit-carrying bases derive the
        // same way: python3-requests-devel from the
        // candidate, foo-bar1/libfoo-bar1 from foo-bar,
        // libgtk-3-0 from gtk3, libglib-2_0-0 from glib2.
        for (candidate_name, derived) in [
            ("python3-requests", "python3-requests-devel"),
            ("foo-bar", "foo-bar1"),
            ("foo-bar", "libfoo-bar1"),
            ("gtk3", "libgtk-3-0"),
            ("glib2", "libglib-2_0-0"),
        ] {
            let mut user = pkg("user", "1.0-1");
            user.requires = vec![derived.to_string()];
            let result = outcome(
                vec![pkg(candidate_name, "2.0-1")],
                vec![pkg(candidate_name, "1.0-1"), pkg(derived, "1.0-1"), user],
            );
            assert!(
                matches!(result, CheckOutcome::Unknown { .. }),
                "{candidate_name} / {derived}: {result:?}"
            );
        }
        // A hyphenated base embedded in the derived name:
        // libfoo-bar(-devel) and python3-foo-bar from
        // foo-bar, libgtk-3-devel from gtk3,
        // libglib-2_0-devel from glib2,
        // libpython3-requests from python3-requests.
        for (candidate_name, derived) in [
            ("foo-bar", "libfoo-bar"),
            ("foo-bar", "libfoo-bar-devel"),
            ("foo-bar", "python3-foo-bar"),
            ("gtk3", "libgtk-3-devel"),
            ("glib2", "libglib-2_0-devel"),
            ("python3-requests", "libpython3-requests"),
        ] {
            let mut user = pkg("user", "1.0-1");
            user.requires = vec![derived.to_string()];
            let result = outcome(
                vec![pkg(candidate_name, "2.0-1")],
                vec![pkg(candidate_name, "1.0-1"), pkg(derived, "1.0-1"), user],
            );
            assert!(
                matches!(result, CheckOutcome::Unknown { .. }),
                "{candidate_name} / {derived}: {result:?}"
            );
        }
        for (candidate_name, derived) in [
            ("foo", "mingw64-libfoo"),
            ("foo", "mingw64-libfoo1"),
            ("foo", "python3-libfoo"),
            ("foo", "something-libfoo-devel"),
            ("foo-bar", "python3-libfoo-bar"),
            ("foo-bar", "mingw64-libfoo-bar-devel"),
            ("bar", "x-libbar-devel"),
        ] {
            let mut user = pkg("user", "1.0-1");
            user.requires = vec![derived.to_string()];
            let result = outcome(
                vec![pkg(candidate_name, "2.0-1")],
                vec![pkg(candidate_name, "1.0-1"), pkg(derived, "1.0-1"), user],
            );
            assert!(
                matches!(result, CheckOutcome::Unknown { .. }),
                "{candidate_name} / {derived}: {result:?}"
            );
        }
        // Case-transformed and separator-variant derived
        // names derive the same way: typelib/perl shapes
        // carry the base capitalised, a Qt sibling shares
        // the digit-ending stem, and underscore, plus,
        // lib64 and digit-letter suffix forms bind.
        for (candidate_name, derived) in [
            ("gtk3", "typelib-1_0-Gtk-3_0"),
            ("foo", "typelib-1_0-Foo-1_0"),
            ("foo-bar", "perl-Foo-Bar"),
            ("foo", "perl-Foo"),
            ("libQt5Core5", "libQt5Gui5"),
            ("foo", "foo_bar"),
            ("foo", "libfoo1a"),
            ("foo", "foo+libs"),
            ("foo", "lib64foo1"),
            ("libQt5Core5", "libQt5Concurrent5"),
            ("libQt5Core5", "libQt5Charts5"),
            ("libKF5ConfigCore5", "libKF5ConfigGui5"),
            ("qt5", "libQt5Gui5"),
            ("qt5-base", "libQt5Gui5"),
            ("libbar1_0", "bar1.0"),
            ("64-bar", "lib64-bar"),
            ("32-bar", "lib32-bar"),
            ("64bar", "lib64bar1"),
            ("32bar", "lib32bar1"),
            ("gtk+3.0", "typelib-1_0-Gtk-3_0"),
            ("python3.11", "python3_11-foo"),
        ] {
            let mut user = pkg("user", "1.0-1");
            user.requires = vec![derived.to_string()];
            let result = outcome(
                vec![pkg(candidate_name, "2.0-1")],
                vec![pkg(candidate_name, "1.0-1"), pkg(derived, "1.0-1"), user],
            );
            assert!(
                matches!(result, CheckOutcome::Unknown { .. }),
                "{candidate_name} / {derived}: {result:?}"
            );
        }
        // False-positive bounds: a name merely containing
        // the base letters derives from nothing.
        for unrelated in [
            "libbar1",
            "foobar",
            "foo2bar",
            "libfoo2bar",
            "python3-foobar",
        ] {
            let mut user = pkg("user", "1.0-1");
            user.requires = vec![unrelated.to_string()];
            assert_eq!(
                outcome(
                    vec![pkg("foo", "2.0-1")],
                    vec![pkg("foo", "1.0-1"), pkg(unrelated, "1.0-1"), user],
                ),
                CheckOutcome::Pass,
                "{unrelated}"
            );
        }
        // A bare shared prefix is not a stem: python3
        // siblings and a Qt major-version sibling derive
        // from nothing here.
        for (candidate_name, unrelated) in [
            ("python3-foo", "python3-bar"),
            ("python3-foo1", "python3-bar1"),
            ("mingw64-foo1", "mingw64-bar1"),
            ("libQt5Core5", "libQt6Gui6"),
        ] {
            let mut user = pkg("user", "1.0-1");
            user.requires = vec![unrelated.to_string()];
            assert_eq!(
                outcome(
                    vec![pkg(candidate_name, "2.0-1")],
                    vec![pkg(candidate_name, "1.0-1"), pkg(unrelated, "1.0-1"), user],
                ),
                CheckOutcome::Pass,
                "{candidate_name} / {unrelated}"
            );
        }
        // An output with an unrelated name bound only by the
        // old build pinning it at its EVR: sole satisfaction
        // of a dependent is still unproven.
        let mut old = pkg("foo", "1.0-1");
        old.requires = vec!["libfoo1 = 1.0-1".to_string()];
        let mut user = pkg("user", "1.0-1");
        user.requires = vec!["libfoo1".to_string()];
        let result = outcome(
            vec![pkg("foo", "2.0-1")],
            vec![old, pkg("libfoo1", "1.0-1"), user],
        );
        assert!(matches!(result, CheckOutcome::Unknown { .. }), "{result:?}");
    }

    #[test]
    fn foreign_replaced_binary_names_do_not_touch_cell() {
        // A same-name foreign or source row is replaced in
        // name only: its provides were never installable in
        // this cell, so a rich requirement naming one is not
        // affected by the replacement.
        for arch in ["aarch64", "src"] {
            let mut foreign = pkg("foo", "1.0-1");
            foreign.arch = arch.to_string();
            foreign.provides = vec!["libforeign.so.1()(64bit)".to_string()];
            let mut user = pkg("user", "1.0-1");
            user.requires = vec!["(libforeign.so.1()(64bit) or fallback)".to_string()];
            assert_eq!(
                outcome(
                    vec![pkg("foo", "2.0-1")],
                    vec![pkg("foo", "1.0-1"), foreign, user],
                ),
                CheckOutcome::Pass,
                "{arch}"
            );
        }
        // The same provide on the replaced in-cell binary
        // is judged: the requirement resolved through it
        // before and neither alternative resolves after,
        // a proven dropped Fail.
        let mut old = pkg("foo", "1.0-1");
        old.provides = vec!["libforeign.so.1()(64bit)".to_string()];
        let mut user = pkg("user", "1.0-1");
        user.requires = vec!["(libforeign.so.1()(64bit) or fallback)".to_string()];
        let result = outcome(vec![pkg("foo", "2.0-1")], vec![old, user]);
        assert!(matches!(result, CheckOutcome::Fail { .. }), "{result:?}");
        // A foreign binary obsoleted by a provide does not
        // put its name in the replacement touch set either:
        // a malformed survivor collapsing to that name alone
        // stays lenient.
        let mut cand = pkg("newfoo", "2.0-1");
        cand.obsoletes = vec!["virt".to_string()];
        let mut foreign = pkg("other", "1.0-1");
        foreign.arch = "aarch64".to_string();
        foreign.provides = vec!["virt".to_string()];
        let mut malformed = pkg("other ", "1.0-1");
        malformed.files = vec![file("/usr/share/other")];
        assert_eq!(
            outcome(vec![cand], vec![foreign, malformed]),
            CheckOutcome::Pass
        );
    }

    #[test]
    fn rich_text_touch_matches_whole_capability_atoms() {
        // A rich alternative naming a longer capability does
        // not touch the replacement named by its prefix.
        for req in [
            "(foobar or fallback)",
            "(foo-tools or fallback)",
            "(/usr/bin/foobar or fallback)",
        ] {
            let mut user = pkg("user", "1.0-1");
            user.requires = vec![req.to_string()];
            assert_eq!(
                outcome(vec![pkg("foo", "2.0-1")], vec![pkg("foo", "1.0-1"), user]),
                CheckOutcome::Pass,
                "{req:?}"
            );
        }
        // The whole atom itself is judged in any
        // position: the candidate satisfies the second
        // alternative, so the requirement resolves.
        let mut user = pkg("user", "1.0-1");
        user.requires = vec!["(fallback or foo)".to_string()];
        assert_eq!(
            outcome(vec![pkg("foo", "2.0-1")], vec![pkg("foo", "1.0-1"), user]),
            CheckOutcome::Pass
        );
        // Malformed spellings of the whole atom still touch:
        // a split soname, and a charset spelling.
        let mut old = pkg("foo", "1.0-1");
        old.provides = vec!["libfoo.so.1()(64bit)".to_string()];
        for req in ["libfoo.so.1 ()(64bit)", "lib/foo.so.1()(64bit)"] {
            let mut user = pkg("user", "1.0-1");
            user.requires = vec![req.to_string()];
            let result = outcome(vec![pkg("foo", "2.0-1")], vec![old.clone(), user]);
            assert!(
                matches!(result, CheckOutcome::Unknown { .. }),
                "{req:?}: {result:?}"
            );
        }
        // Two unparsable texts touch on whole atoms too: a
        // replaced rich provide naming foobar does not touch
        // a survivor rich requirement naming foo, and does
        // touch one naming the shared atom.
        let mut old = pkg("bar", "1.0-1");
        old.provides = vec!["(foobar or libb)".to_string()];
        let mut user = pkg("user", "1.0-1");
        user.requires = vec!["(foo or libx)".to_string()];
        assert_eq!(
            outcome(vec![pkg("bar", "2.0-1")], vec![old.clone(), user]),
            CheckOutcome::Pass
        );
        let mut user = pkg("user", "1.0-1");
        user.requires = vec!["(foo or libb)".to_string()];
        let result = outcome(vec![pkg("bar", "2.0-1")], vec![old, user]);
        assert!(matches!(result, CheckOutcome::Unknown { .. }), "{result:?}");
    }

    #[test]
    fn malformed_survivor_file_overlap_is_unknown_not_proven_clash() {
        // A survivor on a valid arch with a malformed EVR or
        // name: its conflicts were stripped with its parsed
        // capabilities, so an overlapping candidate path is
        // Unknown, never a proven co-installable clash.
        for mutate in [
            (|p: &mut BinaryPackage| p.evr = "1:2:3".to_string()) as fn(&mut BinaryPackage),
            |p: &mut BinaryPackage| p.name = "other ".to_string(),
        ] {
            let mut other = pkg("other", "1.0-1");
            other.conflicts = vec!["foo".to_string()];
            let mut clash = file("/usr/bin/foo");
            clash.digest = Some("digest-other".to_string());
            other.files = vec![clash];
            mutate(&mut other);
            let result = outcome(vec![pkg("foo", "2.0-1")], vec![pkg("foo", "1.0-1"), other]);
            assert!(matches!(result, CheckOutcome::Unknown { .. }), "{result:?}");
        }
        // Controls: the well-formed survivor's conflict
        // exempts the overlap, and without it the clash is
        // proven.
        let mut other = pkg("other", "1.0-1");
        let mut clash = file("/usr/bin/foo");
        clash.digest = Some("digest-other".to_string());
        other.files = vec![clash];
        let result = outcome(
            vec![pkg("foo", "2.0-1")],
            vec![pkg("foo", "1.0-1"), other.clone()],
        );
        assert!(matches!(result, CheckOutcome::Fail { .. }), "{result:?}");
        other.conflicts = vec!["foo".to_string()];
        assert_eq!(
            outcome(vec![pkg("foo", "2.0-1")], vec![pkg("foo", "1.0-1"), other]),
            CheckOutcome::Pass
        );
    }

    #[test]
    fn replaced_malformed_path_touches_rich_survivor_requirement() {
        // The replaced binary's file path spelled so it only
        // lexically names /opt/shared, against a valid
        // survivor naming that path inside a rich
        // requirement or conflict: the raw text is in the
        // unparsable collection, and the touch reads
        // Unknown, never a silent Pass.
        let mut old = pkg("foo", "1.0-1");
        old.files = vec![file("/opt/old/../shared")];
        for kind in ["requires", "conflicts"] {
            let mut user = pkg("user", "1.0-1");
            if kind == "requires" {
                user.requires = vec!["(fallback or /opt/shared)".to_string()];
            } else {
                user.conflicts = vec!["(fallback or /opt/shared)".to_string()];
            }
            let result = outcome(vec![pkg("foo", "2.0-1")], vec![old.clone(), user]);
            assert!(
                matches!(result, CheckOutcome::Unknown { .. }),
                "{kind}: {result:?}"
            );
        }
        // A rich requirement naming another path stays
        // lenient, and the parsed spelling was already
        // judged.
        let mut user = pkg("user", "1.0-1");
        user.requires = vec!["(fallback or /opt/other)".to_string()];
        assert_eq!(
            outcome(vec![pkg("foo", "2.0-1")], vec![old.clone(), user]),
            CheckOutcome::Pass
        );
        let mut user = pkg("user", "1.0-1");
        user.requires = vec!["/opt/shared".to_string()];
        let result = outcome(vec![pkg("foo", "2.0-1")], vec![old, user]);
        assert!(matches!(result, CheckOutcome::Unknown { .. }), "{result:?}");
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
    #[test]
    fn snapshot_index_cache_reuses_identity_and_never_passes_unread() {
        // Build once per identity, lookup after: the second
        // submission names the same identity with no target
        // supplied and judges against the cached index,
        // verdict identical to the supplied-target run. A
        // new identity with no target, an identity for
        // another cell, and an identity with no source
        // checksum all read Unknown, never Pass.
        let cache = SnapshotCache::new();
        let mut cand = pkg("foo", "2.0-1");
        cand.requires = vec!["/usr/bin/bar".to_string()];
        let mut first = cell(
            vec![cand.clone()],
            vec![pkg("foo", "1.0-1"), pkg("bar", "1.0-1")],
        );
        first.target_identity = Some(identity("snap-1"));
        assert_eq!(
            installcheck_outcome_with_cache(Some(std::slice::from_ref(&first)), &cache),
            CheckOutcome::Pass
        );
        assert_eq!(cache.stats(), (1, 0, 1));
        let mut second = cell(vec![cand.clone()], Vec::new());
        second.target_identity = Some(identity("snap-1"));
        assert_eq!(
            installcheck_outcome_with_cache(Some(std::slice::from_ref(&second)), &cache),
            CheckOutcome::Pass
        );
        assert_eq!(cache.stats(), (1, 1, 1));
        // A changed identity is a changed snapshot: no
        // cached index and no supplied target is unread.
        let mut changed = cell(vec![cand.clone()], Vec::new());
        changed.target_identity = Some(identity("snap-2"));
        assert!(matches!(
            installcheck_outcome_with_cache(Some(std::slice::from_ref(&changed)), &cache),
            CheckOutcome::Unknown { .. }
        ));
        // An identity naming another project does not bind
        // this cell, supplied target or not.
        let mut foreign = cell(vec![cand.clone()], vec![pkg("foo", "1.0-1")]);
        let mut foreign_identity = identity("snap-1");
        foreign_identity.project = "openSUSE:Leap".to_string();
        foreign.target_identity = Some(foreign_identity);
        assert!(matches!(
            installcheck_outcome_with_cache(Some(std::slice::from_ref(&foreign)), &cache),
            CheckOutcome::Unknown { .. }
        ));
        // No source checksum material binds nothing.
        let mut empty = cell(vec![cand], vec![pkg("foo", "1.0-1")]);
        let mut empty_identity = identity("snap-3");
        empty_identity.sources.clear();
        empty.target_identity = Some(empty_identity);
        assert!(matches!(
            installcheck_outcome_with_cache(Some(std::slice::from_ref(&empty)), &cache),
            CheckOutcome::Unknown { .. }
        ));
    }

    #[test]
    fn candidate_only_outcome_needs_a_cached_identity() {
        // The candidate-only leaf's cells judge only on a
        // cache hit: a miss, an unbound identity, and no
        // judged cell all read None so the caller reads the
        // target whole; a hit judges with no target supplied
        // and builds no second index.
        let cache = SnapshotCache::new();
        let mut candidate_only = cell(vec![pkg("foo", "2.0-1")], Vec::new());
        candidate_only.target_identity = Some(identity("candidate-only"));
        assert_eq!(
            installcheck_outcome_if_cached_with_cache(
                std::slice::from_ref(&candidate_only),
                &cache
            ),
            None,
            "a cache miss must not judge an unread target"
        );
        let mut merged = cell(vec![pkg("foo", "2.0-1")], vec![pkg("foo", "1.0-1")]);
        merged.target_identity = Some(identity("candidate-only"));
        assert_eq!(
            installcheck_outcome_with_cache(Some(std::slice::from_ref(&merged)), &cache),
            CheckOutcome::Pass
        );
        assert_eq!(
            installcheck_outcome_if_cached_with_cache(
                std::slice::from_ref(&candidate_only),
                &cache
            ),
            Some(CheckOutcome::Pass)
        );
        assert_eq!(cache.stats(), (1, 1, 1), "the hit builds nothing");
        let mut foreign = candidate_only.clone();
        foreign.target_identity.as_mut().expect("identity").project = "openSUSE:Leap".to_string();
        assert_eq!(
            installcheck_outcome_if_cached_with_cache(std::slice::from_ref(&foreign), &cache),
            None
        );
        let mut unjudged = candidate_only.clone();
        unjudged.judged = false;
        assert_eq!(
            installcheck_outcome_if_cached_with_cache(std::slice::from_ref(&unjudged), &cache),
            None
        );
        assert_eq!(installcheck_outcome_if_cached_with_cache(&[], &cache), None);
    }

    #[test]
    fn snapshot_index_cache_evicts_beyond_judged_cells() {
        // The cache is bounded: past the resident cap the
        // least-recently-used index is evicted and its
        // identity without a supplied target reads Unknown
        // again, never a stale Pass.
        let cache = SnapshotCache::new();
        for at in 0..=MAX_CACHED_SNAPSHOTS {
            let mut judged = cell(vec![pkg("foo", "2.0-1")], vec![pkg("foo", "1.0-1")]);
            judged.target_identity = Some(identity(&format!("evict-{at}")));
            assert_eq!(
                installcheck_outcome_with_cache(Some(std::slice::from_ref(&judged)), &cache),
                CheckOutcome::Pass
            );
        }
        assert_eq!(cache.stats().2, MAX_CACHED_SNAPSHOTS);
        let mut evicted = cell(vec![pkg("foo", "2.0-1")], Vec::new());
        evicted.target_identity = Some(identity("evict-0"));
        assert!(matches!(
            installcheck_outcome_with_cache(Some(std::slice::from_ref(&evicted)), &cache),
            CheckOutcome::Unknown { .. }
        ));
        let mut resident = cell(vec![pkg("foo", "2.0-1")], Vec::new());
        resident.target_identity = Some(identity(&format!("evict-{MAX_CACHED_SNAPSHOTS}")));
        assert_eq!(
            installcheck_outcome_with_cache(Some(std::slice::from_ref(&resident)), &cache),
            CheckOutcome::Pass
        );
    }

    #[test]
    fn snapshot_index_lookup_judges_file_conflicts_and_exemptions() {
        // Candidate-path lookup over the cached index: a
        // clashing survivor file fails, a survivor the
        // candidate conflicts with is exempt, and a shared
        // directory is not a conflict - the same verdicts
        // the supplied-target judge gives, from the index.
        let cache = SnapshotCache::new();
        let mut other = pkg("other", "1.0-1");
        other.files = vec![file("/usr/bin/foo"), file("/usr/share/doc")];
        other.files[0].digest = Some("other-digest".to_string());
        other.files[1].is_dir = true;
        let mut cand = pkg("foo", "2.0-1");
        cand.files.push({
            let mut dir = file("/usr/share/doc");
            dir.is_dir = true;
            dir
        });
        let mut judged = cell(vec![cand.clone()], vec![pkg("foo", "1.0-1"), other.clone()]);
        judged.target_identity = Some(identity("clash-1"));
        assert!(matches!(
            installcheck_outcome_with_cache(Some(std::slice::from_ref(&judged)), &cache),
            CheckOutcome::Fail { .. }
        ));
        let mut exempt = cand;
        exempt.conflicts = vec!["other".to_string()];
        let mut judged = cell(vec![exempt], Vec::new());
        judged.target_identity = Some(identity("clash-1"));
        assert_eq!(
            installcheck_outcome_with_cache(Some(std::slice::from_ref(&judged)), &cache),
            CheckOutcome::Pass
        );
    }

    #[test]
    fn trailing_slash_survivor_path_touches_candidate_and_requirement() {
        // `/usr/bin/foo/` only lexically names
        // `/usr/bin/foo`: a survivor spelling it that way
        // hides both a candidate file clash and whether a
        // candidate file requirement resolves, so both
        // arms read Unknown, never Pass or proven Fail.
        let mut other = pkg("other", "1.0-1");
        other.files = vec![file("/usr/bin/foo/")];
        let result = outcome(vec![pkg("foo", "2.0-1")], vec![pkg("foo", "1.0-1"), other]);
        assert!(matches!(result, CheckOutcome::Unknown { .. }), "{result:?}");
        let mut cand = pkg("foo", "2.0-1");
        cand.requires = vec!["/usr/bin/bar".to_string()];
        let mut bar = pkg("bar", "1.0-1");
        bar.files = vec![file("/usr/bin/bar/")];
        let result = outcome(vec![cand], vec![pkg("foo", "1.0-1"), bar]);
        assert!(matches!(result, CheckOutcome::Unknown { .. }), "{result:?}");
    }

    #[test]
    fn malformed_snapshot_identity_material_binds_nothing() {
        // Whitespace or garbage in the url or checksum
        // material is not identity evidence: the cell reads
        // Unknown with a supplied target and nothing is
        // cached under the malformed identity.
        let cache = SnapshotCache::new();
        let mut mutations: Vec<SnapshotIdentity> = Vec::new();
        let mut bad = identity("bad-url");
        bad.sources[0].url = " https://example.invalid/x ".to_string();
        mutations.push(bad);
        let mut bad = identity("bad-algo");
        bad.sources[0].primary_checksum.algorithm = "bogus".to_string();
        mutations.push(bad);
        let mut bad = identity("bad-algo-ws");
        bad.sources[0].filelists_checksum.algorithm = " sha256".to_string();
        mutations.push(bad);
        let mut bad = identity("bad-value-ws");
        bad.sources[0].primary_checksum.value = format!(" {} ", hex64("x"));
        mutations.push(bad);
        let mut bad = identity("bad-value-hex");
        bad.sources[0].primary_checksum.value = "z".repeat(64);
        mutations.push(bad);
        let mut bad = identity("bad-value-short");
        bad.sources[0].filelists_checksum.value = "abcd".to_string();
        mutations.push(bad);
        let mut bad = identity("bad-value-empty");
        bad.sources[0].primary_checksum.value = String::new();
        mutations.push(bad);
        for bad in mutations {
            let mut judged = cell(vec![pkg("foo", "2.0-1")], vec![pkg("foo", "1.0-1")]);
            judged.target_identity = Some(bad);
            assert!(matches!(
                installcheck_outcome_with_cache(Some(std::slice::from_ref(&judged)), &cache),
                CheckOutcome::Unknown { .. }
            ));
        }
        assert_eq!(cache.stats(), (0, 0, 0));
    }

    #[test]
    fn invalid_cell_neither_builds_nor_evicts_cached_index() {
        // A cell that reads Unknown on its own evidence -
        // malformed cell arch, foreign, duplicate or
        // unparsable candidate - must not build, insert or
        // evict a snapshot index on its way there.
        let cache = SnapshotCache::new();
        let mut resident = cell(vec![pkg("foo", "2.0-1")], vec![pkg("foo", "1.0-1")]);
        resident.target_identity = Some(identity("resident"));
        assert_eq!(
            installcheck_outcome_with_cache(Some(std::slice::from_ref(&resident)), &cache),
            CheckOutcome::Pass
        );
        assert_eq!(cache.stats(), (1, 0, 1));
        let mut invalid: Vec<RepoCell> = Vec::new();
        let mut bad_arch = cell(vec![pkg("foo", "2.0-1")], vec![pkg("foo", "1.0-1")]);
        bad_arch.arch = "x86_64!".to_string();
        bad_arch.target_identity = Some(identity("bad-arch"));
        // Identity arch must name the cell arch to reach
        // the cache at all.
        bad_arch.target_identity.as_mut().expect("identity").arch = "x86_64!".to_string();
        invalid.push(bad_arch);
        let mut foreign = pkg("foo", "2.0-1");
        foreign.arch = "aarch64".to_string();
        let mut judged = cell(vec![foreign], vec![pkg("foo", "1.0-1")]);
        judged.target_identity = Some(identity("foreign-cand"));
        invalid.push(judged);
        let mut judged = cell(
            vec![pkg("foo", "2.0-1"), pkg("foo", "2.0-1")],
            vec![pkg("foo", "1.0-1")],
        );
        judged.target_identity = Some(identity("dup-cand"));
        invalid.push(judged);
        let mut unparsable = pkg("foo", "2.0-1");
        unparsable.requires = vec!["(a unless b)".to_string()];
        let mut judged = cell(vec![unparsable], vec![pkg("foo", "1.0-1")]);
        judged.target_identity = Some(identity("unparsable-cand"));
        invalid.push(judged);
        for judged in &invalid {
            assert!(matches!(
                installcheck_outcome_with_cache(Some(std::slice::from_ref(judged)), &cache),
                CheckOutcome::Unknown { .. }
            ));
        }
        assert_eq!(cache.stats(), (1, 0, 1));
        let mut again = cell(vec![pkg("foo", "2.0-1")], Vec::new());
        again.target_identity = Some(identity("resident"));
        assert_eq!(
            installcheck_outcome_with_cache(Some(std::slice::from_ref(&again)), &cache),
            CheckOutcome::Pass
        );
        assert_eq!(cache.stats(), (1, 1, 1));
    }

    #[test]
    fn concurrent_same_identity_builds_one_index() {
        // A snapshot roll lands many submissions on the
        // same new identity at once: one build, the rest
        // wait and judge against the resident index.
        let cache = std::sync::Arc::new(SnapshotCache::new());
        let target: Vec<BinaryPackage> = (0..2_000)
            .map(|at| {
                let mut binary = pkg(&format!("pkg{at}"), "1.0-1");
                binary.files = (0..20)
                    .map(|file_at| file(&format!("/usr/lib64/pkg{at}/file{file_at}")))
                    .collect();
                binary
            })
            .collect();
        let mut judged = cell(vec![pkg("pkg0", "2.0-1")], target);
        judged.target_identity = Some(identity("concurrent"));
        let judged = std::sync::Arc::new(judged);
        let threads: Vec<_> = (0..8)
            .map(|_| {
                let cache = cache.clone();
                let judged = judged.clone();
                std::thread::spawn(move || {
                    installcheck_outcome_with_cache(Some(std::slice::from_ref(&judged)), &cache)
                })
            })
            .collect();
        for thread in threads {
            assert_eq!(thread.join().expect("judge thread"), CheckOutcome::Pass);
        }
        let (builds, _hits, resident) = cache.stats();
        assert_eq!((builds, resident), (1, 1));
    }

    #[test]
    fn concurrent_distinct_identities_bound_in_flight_builds() {
        // A snapshot roll across judged cells names more
        // distinct identities than stay resident: in-flight
        // builds are bounded by the same cap, so transient
        // whole-distro indexes cannot pile up unbounded
        // beside the resident ones.
        let cache = std::sync::Arc::new(SnapshotCache::new());
        let target: Vec<BinaryPackage> = (0..2_000)
            .map(|at| {
                let mut binary = pkg(&format!("pkg{at}"), "1.0-1");
                binary.files = (0..20)
                    .map(|file_at| file(&format!("/usr/lib64/pkg{at}/file{file_at}")))
                    .collect();
                binary
            })
            .collect();
        let threads: Vec<_> = (0..8)
            .map(|at| {
                let cache = cache.clone();
                let mut judged = cell(vec![pkg("pkg0", "2.0-1")], target.clone());
                judged.target_identity = Some(identity(&format!("distinct-{at}")));
                std::thread::spawn(move || {
                    installcheck_outcome_with_cache(Some(std::slice::from_ref(&judged)), &cache)
                })
            })
            .collect();
        for thread in threads {
            assert_eq!(thread.join().expect("judge thread"), CheckOutcome::Pass);
        }
        let (builds, _hits, resident) = cache.stats();
        assert_eq!((builds, resident), (8, MAX_CACHED_SNAPSHOTS));
        assert!(
            cache.max_concurrent_builds() <= MAX_CACHED_SNAPSHOTS,
            "max in-flight builds {} exceeds resident cap",
            cache.max_concurrent_builds()
        );
    }

    /// A repodata-shaped file: kind only, no digest, link
    /// target, mode or owner — the target-side evidence a
    /// published snapshot actually carries.
    fn repodata_file(path: &str, kind: &str) -> PackageFile {
        PackageFile {
            path: path.to_string(),
            is_dir: kind == "dir",
            ghost: kind == "ghost",
            digest: None,
            link_target: None,
            mode: None,
            owner: None,
        }
    }

    #[test]
    fn exemption_corpus_alternatives_ghost_and_32bit_pass() {
        // Alternatives: every provider owns the ghost
        // /etc/alternatives link and the /usr/bin symlink
        // into it. Ghost against ghost passes however the
        // link targets spell, and the alternatives link
        // passes against a survivor whose repodata
        // metadata proves no real file there.
        let mut cand = pkg("foo", "2.0-1");
        cand.files = vec![
            PackageFile {
                ghost: true,
                digest: None,
                link_target: Some("/usr/bin/foo-new".to_string()),
                ..file("/etc/alternatives/foo")
            },
            PackageFile {
                digest: None,
                link_target: Some("/etc/alternatives/foo".to_string()),
                ..file("/usr/bin/foo")
            },
        ];
        let mut other = pkg("other", "1.0-1");
        other.files = vec![
            repodata_file("/etc/alternatives/foo", "ghost"),
            repodata_file("/usr/bin/foo", "file"),
        ];
        assert_eq!(
            outcome(vec![cand], vec![pkg("foo", "1.0-1"), other]),
            CheckOutcome::Pass
        );
        // The same alternatives link against a proven
        // real file is a clash, not an exemption.
        let mut cand = pkg("foo", "2.0-1");
        cand.files = vec![PackageFile {
            digest: None,
            link_target: Some("/etc/alternatives/foo".to_string()),
            ..file("/usr/bin/foo")
        }];
        let mut other = pkg("other", "1.0-1");
        other.files = vec![PackageFile {
            digest: Some("real-bytes".to_string()),
            ..file("/usr/bin/foo")
        }];
        assert!(matches!(
            outcome(vec![cand], vec![pkg("foo", "1.0-1"), other]),
            CheckOutcome::Fail { .. }
        ));
        // Ghost against an unproven co-owner is Unknown:
        // the ghost spelling hides nothing, and repodata
        // proves neither identity nor difference.
        let mut cand = pkg("foo", "2.0-1");
        cand.files = vec![PackageFile {
            ghost: true,
            digest: None,
            link_target: Some("/etc/foo.conf".to_string()),
            ..file("/etc/alternatives/foo")
        }];
        let mut other = pkg("other", "1.0-1");
        other.files = vec![repodata_file("/etc/alternatives/foo", "file")];
        assert!(matches!(
            outcome(vec![cand], vec![pkg("foo", "1.0-1"), other]),
            CheckOutcome::Unknown { .. }
        ));
        // A -32bit pair at one EVR shares its
        // architecture-independent files by construction;
        // the same pairing across EVRs proves nothing.
        for (survivor_evr, expected_pass) in [("2.0-1", true), ("1.0-1", false)] {
            let mut cand = pkg("libfoo1", "2.0-1");
            cand.files = vec![file("/usr/share/doc/libfoo/README")];
            let mut pair = pkg("libfoo1-32bit", survivor_evr);
            pair.files = vec![repodata_file("/usr/share/doc/libfoo/README", "file")];
            let result = outcome(vec![cand], vec![pkg("libfoo1", "1.0-1"), pair]);
            if expected_pass {
                assert_eq!(result, CheckOutcome::Pass, "{survivor_evr}");
            } else {
                assert!(
                    matches!(result, CheckOutcome::Unknown { .. }),
                    "{survivor_evr}: {result:?}"
                );
            }
        }
        // Proven difference defeats the exemptions: an
        // alternatives link against a proven different
        // symlink or a proven directory, and ghost
        // against ghost with a mode clash, all Fail.
        for other_file in [
            PackageFile {
                digest: None,
                link_target: Some("/usr/bin/foo-real".to_string()),
                ..file("/usr/bin/foo")
            },
            PackageFile {
                is_dir: true,
                digest: None,
                ..file("/usr/bin/foo")
            },
        ] {
            let mut cand = pkg("foo", "2.0-1");
            cand.files = vec![PackageFile {
                digest: None,
                link_target: Some("/etc/alternatives/foo".to_string()),
                ..file("/usr/bin/foo")
            }];
            let mut other = pkg("other", "1.0-1");
            other.files = vec![other_file];
            assert!(matches!(
                outcome(vec![cand], vec![pkg("foo", "1.0-1"), other]),
                CheckOutcome::Fail { .. }
            ));
        }
        let mut cand = pkg("foo", "2.0-1");
        cand.files = vec![PackageFile {
            ghost: true,
            digest: None,
            mode: Some("0755".to_string()),
            ..file("/etc/alternatives/foo")
        }];
        let mut other = pkg("other", "1.0-1");
        other.files = vec![PackageFile {
            ghost: true,
            digest: None,
            mode: Some("0644".to_string()),
            ..file("/etc/alternatives/foo")
        }];
        assert!(matches!(
            outcome(vec![cand], vec![pkg("foo", "1.0-1"), other]),
            CheckOutcome::Fail { .. }
        ));
        // A link into a sibling tree spelling the farm
        // suffix is no alternatives link: unproven
        // co-ownership reads Unknown, never Pass.
        let mut cand = pkg("foo", "2.0-1");
        cand.files = vec![PackageFile {
            digest: None,
            link_target: Some("/opt/etc/alternatives/foo".to_string()),
            ..file("/usr/bin/foo")
        }];
        let mut other = pkg("other", "1.0-1");
        other.files = vec![repodata_file("/usr/bin/foo", "file")];
        assert!(matches!(
            outcome(vec![cand], vec![pkg("foo", "1.0-1"), other]),
            CheckOutcome::Unknown { .. }
        ));
        // Ghost symlink against ghost proven real file
        // is a kind clash, not target variance.
        let mut cand = pkg("foo", "2.0-1");
        cand.files = vec![PackageFile {
            ghost: true,
            digest: None,
            link_target: Some("/usr/bin/foo-new".to_string()),
            mode: Some("0777".to_string()),
            ..file("/etc/alternatives/foo")
        }];
        let mut other = pkg("other", "1.0-1");
        other.files = vec![PackageFile {
            ghost: true,
            digest: Some("real-bytes".to_string()),
            mode: Some("0777".to_string()),
            ..file("/etc/alternatives/foo")
        }];
        assert!(matches!(
            outcome(vec![cand], vec![pkg("foo", "1.0-1"), other]),
            CheckOutcome::Fail { .. }
        ));
        // Relative alternatives spelling resolves
        // against path depth: wrong depth is Unknown,
        // correct depth still Passes.
        for (path, target, pass) in [
            ("/usr/share/foo/foo", "../etc/alternatives/foo", false),
            ("/usr/bin/foo", "../../etc/alternatives/foo", true),
            ("/bin/foo", "../etc/alternatives/foo", true),
        ] {
            let mut cand = pkg("foo", "2.0-1");
            cand.files = vec![PackageFile {
                digest: None,
                link_target: Some(target.to_string()),
                ..file(path)
            }];
            let mut other = pkg("other", "1.0-1");
            other.files = vec![repodata_file(path, "file")];
            let result = outcome(vec![cand], vec![pkg("foo", "1.0-1"), other]);
            if pass {
                assert_eq!(result, CheckOutcome::Pass, "{path} -> {target}");
            } else {
                assert!(
                    matches!(result, CheckOutcome::Unknown { .. }),
                    "{path} -> {target}: {result:?}"
                );
            }
        }
        // Plain co-ownership with no per-file identity
        // on the survivor side is unproven, never a
        // proven Fail; proven-different digests still
        // Fail (co_installable_file_conflict_fails).
        let mut cand = pkg("foo", "2.0-1");
        cand.files = vec![PackageFile {
            digest: Some("candidate-bytes".to_string()),
            ..file("/usr/share/shared")
        }];
        let mut other = pkg("other", "1.0-1");
        other.files = vec![repodata_file("/usr/share/shared", "file")];
        assert!(matches!(
            outcome(vec![cand], vec![pkg("foo", "1.0-1"), other]),
            CheckOutcome::Unknown { .. }
        ));
    }

    #[test]
    fn exemption_corpus_otherproviders_conflict_is_not_co_installable() {
        // The wine-32bit shape: two providers of one
        // capability, each conflicting with
        // otherproviders(<capability>), co-owning files
        // whose recorded identity proves them different.
        // The pair cannot co-install, so the co-ownership
        // is not a file clash.
        let mut cand = pkg("foo-32bit", "2.0-1");
        cand.provides = vec!["foo-32bit = 2.0-1".to_string()];
        cand.conflicts = vec!["otherproviders(foo-32bit)".to_string()];
        cand.files = vec![PackageFile {
            digest: Some("candidate-bytes".to_string()),
            ..file("/usr/lib/foo.so")
        }];
        let mut other = pkg("bar-32bit", "2.0-1");
        other.provides = vec!["foo-32bit = 2.0".to_string()];
        other.conflicts = vec!["otherproviders(foo-32bit)".to_string()];
        other.files = vec![PackageFile {
            digest: Some("other-bytes".to_string()),
            ..file("/usr/lib/foo.so")
        }];
        assert_eq!(
            outcome(
                vec![cand.clone()],
                vec![pkg("foo-32bit", "1.0-1"), other.clone()]
            ),
            CheckOutcome::Pass
        );
        // A survivor providing some other capability is
        // not named by the conflict: the same proven-
        // different co-ownership still Fails.
        let mut unrelated = other.clone();
        unrelated.provides = vec!["bar-32bit = 2.0-1".to_string()];
        unrelated.conflicts = vec![];
        assert!(matches!(
            outcome(
                vec![cand.clone()],
                vec![pkg("foo-32bit", "1.0-1"), unrelated]
            ),
            CheckOutcome::Fail { .. }
        ));
        // The recorded shape is an unversioned Conflicts
        // entry. A versioned, empty or nested spelling,
        // and the same text outside Conflicts, is
        // unjudged and reads Unknown, never a guessed
        // co-installability either way.
        for conflict in [
            "otherproviders(foo-32bit) = 2.0",
            "otherproviders()",
            "otherproviders(otherproviders(foo-32bit))",
        ] {
            let mut exotic = cand.clone();
            exotic.conflicts = vec![conflict.to_string()];
            assert!(
                matches!(
                    outcome(vec![exotic], vec![pkg("foo-32bit", "1.0-1"), other.clone()]),
                    CheckOutcome::Unknown { .. }
                ),
                "{conflict}"
            );
        }
        let mut exotic = cand.clone();
        exotic.conflicts = vec![];
        exotic.obsoletes = vec!["otherproviders(foo-32bit)".to_string()];
        assert!(matches!(
            outcome(vec![exotic], vec![pkg("foo-32bit", "1.0-1"), other.clone()]),
            CheckOutcome::Unknown { .. }
        ));
        // The same exotic spellings on the survivor side
        // hide co-installability with a candidate
        // providing the named capability: Unknown, never
        // a proven file-clash Fail on unjudged text.
        for (conflicts, obsoletes) in [
            (vec!["otherproviders(foo-32bit) = 2.0".to_string()], vec![]),
            (vec![], vec!["otherproviders(foo-32bit)".to_string()]),
        ] {
            let mut survivor = other.clone();
            survivor.conflicts = conflicts;
            survivor.obsoletes = obsoletes;
            let mut plain = cand.clone();
            plain.conflicts = vec![];
            assert!(
                matches!(
                    outcome(vec![plain], vec![pkg("foo-32bit", "1.0-1"), survivor]),
                    CheckOutcome::Unknown { .. }
                ),
                "survivor exotic otherproviders"
            );
        }
        // One-sided well-formed conflicts name the pair
        // either direction, and a path inner names the
        // survivor owning that file.
        let mut plain = cand.clone();
        plain.conflicts = vec![];
        assert_eq!(
            outcome(vec![plain], vec![pkg("foo-32bit", "1.0-1"), other.clone()]),
            CheckOutcome::Pass
        );
        let mut path_conflict = cand;
        path_conflict.conflicts = vec!["otherproviders(/usr/lib/foo.so)".to_string()];
        let mut survivor = other;
        survivor.provides = vec!["bar-32bit = 2.0-1".to_string()];
        survivor.conflicts = vec![];
        assert_eq!(
            outcome(
                vec![path_conflict],
                vec![pkg("foo-32bit", "1.0-1"), survivor]
            ),
            CheckOutcome::Pass
        );
    }

    #[test]
    fn exemption_corpus_multibuild_and_usrmerge_shapes() {
        // Multibuild flavors built together share
        // identical files as candidates; a flavor
        // survivor at the replaced EVR is a plausible
        // dropped output and reads Unknown, never a
        // proven clash or a silent Pass.
        let mut flavor1 = pkg("foo-flavor1", "2.0-1");
        flavor1.files = vec![file("/usr/share/foo/data")];
        let mut flavor2 = pkg("foo-flavor2", "2.0-1");
        flavor2.files = vec![file("/usr/share/foo/data")];
        assert_eq!(
            outcome(
                vec![flavor1.clone(), flavor2],
                vec![pkg("foo-flavor1", "1.0-1"), pkg("foo-flavor2", "1.0-1")]
            ),
            CheckOutcome::Pass
        );
        let mut stale = pkg("foo-flavor2", "1.0-1");
        stale.files = vec![repodata_file("/usr/share/foo/data", "file")];
        assert!(matches!(
            outcome(vec![flavor1], vec![pkg("foo-flavor1", "1.0-1"), stale]),
            CheckOutcome::Unknown { .. }
        ));
        // Usrmerge: /bin/foo and /usr/bin/foo are one
        // path. Unproven identity across the alias is
        // Unknown, proven difference Fails, identical
        // passes, and candidate binaries spelling the
        // alias both ways clash with each other.
        let mut cand = pkg("foo", "2.0-1");
        cand.files = vec![PackageFile {
            digest: Some("candidate-bytes".to_string()),
            ..file("/bin/foo")
        }];
        let mut other = pkg("other", "1.0-1");
        other.files = vec![repodata_file("/usr/bin/foo", "file")];
        assert!(matches!(
            outcome(vec![cand.clone()], vec![pkg("foo", "1.0-1"), other]),
            CheckOutcome::Unknown { .. }
        ));
        let mut other = pkg("other", "1.0-1");
        other.files = vec![PackageFile {
            digest: Some("other-bytes".to_string()),
            ..file("/usr/bin/foo")
        }];
        assert!(matches!(
            outcome(vec![cand.clone()], vec![pkg("foo", "1.0-1"), other]),
            CheckOutcome::Fail { .. }
        ));
        let mut other = pkg("other", "1.0-1");
        other.files = vec![PackageFile {
            digest: Some("candidate-bytes".to_string()),
            ..file("/usr/bin/foo")
        }];
        assert_eq!(
            outcome(vec![cand], vec![pkg("foo", "1.0-1"), other]),
            CheckOutcome::Pass
        );
        let mut legacy = pkg("foo-legacybin", "2.0-1");
        legacy.files = vec![PackageFile {
            digest: Some("legacy-bytes".to_string()),
            ..file("/bin/foo")
        }];
        let mut merged = pkg("foo", "2.0-1");
        merged.files = vec![PackageFile {
            digest: Some("merged-bytes".to_string()),
            ..file("/usr/bin/foo")
        }];
        assert!(matches!(
            outcome(
                vec![merged, legacy],
                vec![pkg("foo", "1.0-1"), pkg("foo-legacybin", "1.0-1")]
            ),
            CheckOutcome::Fail { .. }
        ));
    }

    #[test]
    fn proven_dropped_output_leaves_the_merged_set() {
        // foo-tools is the exact old source build's other
        // output and the candidate set does not carry it:
        // it leaves with the replaced foo, so its file
        // clashes with nothing and its own broken
        // requirement is not judged.
        let mut cand = sourced(pkg("foo", "2.0-1"), "foo", Some("2.0"), Some("1"));
        cand.files = vec![file("/usr/share/foo/data")];
        let old = sourced(pkg("foo", "1.0-1"), "foo", Some("1.0"), Some("1"));
        let mut tools = sourced(pkg("foo-tools", "1.0-1"), "foo", Some("1.0"), Some("1"));
        tools.provides = vec!["baz".to_string()];
        tools.requires = vec!["missing-cap".to_string()];
        tools.files = vec![PackageFile {
            digest: Some("old-bytes".to_string()),
            ..file("/usr/share/foo/data")
        }];
        assert_eq!(
            outcome(vec![cand.clone()], vec![old.clone(), tools.clone()]),
            CheckOutcome::Pass
        );
        // A survivor requirement only the dropped output
        // satisfied is a proven dropped capability.
        let mut bar = pkg("bar", "1.0-1");
        bar.requires = vec!["baz".to_string()];
        assert!(matches!(
            outcome(vec![cand.clone()], vec![old.clone(), tools.clone(), bar]),
            CheckOutcome::Fail { .. }
        ));
        // The candidate requiring the dropped capability
        // is unresolved, never satisfied by the stale copy.
        cand.requires = vec!["baz".to_string()];
        assert!(matches!(
            outcome(vec![cand], vec![old, tools]),
            CheckOutcome::Fail { .. }
        ));
    }

    #[test]
    fn recorded_other_source_survivor_is_ordinary() {
        // A derived name at the replaced EVR reads
        // plausible dropped on name evidence alone; the
        // recorded other source decides ownership, so
        // sole satisfaction passes and a proven file
        // clash fails, neither reading Unknown.
        let mut cand = sourced(pkg("foo", "2.0-1"), "foo", Some("2.0"), Some("1"));
        cand.requires = vec!["baz".to_string()];
        cand.files = vec![file("/usr/share/foo/data")];
        let old = sourced(pkg("foo", "1.0-1"), "foo", Some("1.0"), Some("1"));
        let mut tools = sourced(pkg("foo-tools", "1.0-1"), "other", Some("1.0"), Some("1"));
        tools.provides = vec!["baz".to_string()];
        assert_eq!(
            outcome(vec![cand.clone()], vec![old.clone(), tools.clone()]),
            CheckOutcome::Pass
        );
        tools.files = vec![PackageFile {
            digest: Some("other-bytes".to_string()),
            ..file("/usr/share/foo/data")
        }];
        assert!(matches!(
            outcome(vec![cand], vec![old, tools]),
            CheckOutcome::Fail { .. }
        ));
    }

    #[test]
    fn same_source_other_build_and_name_only_stay_plausible() {
        // Another build of the candidate's source, and a
        // name-only source identity, prove no drop: sole
        // satisfaction by either reads Unknown.
        for tools_source in [
            (Some("0.9"), Some("1")),
            (Some("2.0"), Some("1")),
            (None, None),
        ] {
            let mut cand = sourced(pkg("foo", "2.0-1"), "foo", Some("2.0"), Some("1"));
            cand.requires = vec!["baz".to_string()];
            let old = sourced(pkg("foo", "1.0-1"), "foo", Some("1.0"), Some("1"));
            let mut tools = sourced(
                pkg("foo-tools", "1.0-1"),
                "foo",
                tools_source.0,
                tools_source.1,
            );
            tools.provides = vec!["baz".to_string()];
            assert!(
                matches!(
                    outcome(vec![cand], vec![old, tools]),
                    CheckOutcome::Unknown { .. }
                ),
                "{tools_source:?}"
            );
        }
    }

    #[test]
    fn foreign_obsoleted_source_sibling_stays() {
        // Obsoleting one binary of a foreign source does
        // not remove that source's other outputs: the
        // sibling satisfies and clashes as an ordinary
        // survivor.
        let mut cand = sourced(pkg("foo", "2.0-1"), "foo", Some("2.0"), Some("1"));
        cand.obsoletes = vec!["oldfoo".to_string()];
        cand.requires = vec!["baz".to_string()];
        cand.files = vec![file("/usr/share/foo/data")];
        let oldfoo = sourced(pkg("oldfoo", "1.0-1"), "oldsrc", Some("1.0"), Some("1"));
        let mut tools = sourced(
            pkg("oldfoo-tools", "1.0-1"),
            "oldsrc",
            Some("1.0"),
            Some("1"),
        );
        tools.provides = vec!["baz".to_string()];
        assert_eq!(
            outcome(vec![cand.clone()], vec![oldfoo.clone(), tools.clone()]),
            CheckOutcome::Pass
        );
        tools.files = vec![PackageFile {
            digest: Some("other-bytes".to_string()),
            ..file("/usr/share/foo/data")
        }];
        assert!(matches!(
            outcome(vec![cand], vec![oldfoo, tools]),
            CheckOutcome::Fail { .. }
        ));
    }

    #[test]
    fn supplied_co_owner_identity_overlays_the_cached_index() {
        // The cached index carries no per-file identity
        // for the co-owner, so the candidate-only verdict
        // is Unknown; a merged read supplying that
        // identity judges the same identity through the
        // overlay, identical passing and different
        // failing, without rebuilding the index.
        let cache = SnapshotCache::new();
        let mut cand = pkg("foo", "2.0-1");
        cand.files = vec![PackageFile {
            digest: Some("shared-bytes".to_string()),
            ..file("/usr/share/data")
        }];
        let mut other = pkg("other", "1.0-1");
        other.files = vec![repodata_file("/usr/share/data", "file")];
        let mut first = cell(vec![cand.clone()], vec![pkg("foo", "1.0-1"), other.clone()]);
        first.target_identity = Some(identity("co-owner-overlay"));
        assert!(matches!(
            installcheck_outcome_with_cache(Some(std::slice::from_ref(&first)), &cache),
            CheckOutcome::Unknown { .. }
        ));
        assert_eq!(cache.stats(), (1, 0, 1));
        for (digest, passes) in [("shared-bytes", true), ("other-bytes", false)] {
            let mut identified = other.clone();
            identified.files = vec![PackageFile {
                digest: Some(digest.to_string()),
                ..file("/usr/share/data")
            }];
            let mut merged = cell(vec![cand.clone()], vec![pkg("foo", "1.0-1"), identified]);
            merged.target_identity = Some(identity("co-owner-overlay"));
            let outcome = installcheck_outcome_with_cache(Some(&[merged]), &cache);
            if passes {
                assert_eq!(outcome, CheckOutcome::Pass, "{digest}");
            } else {
                assert!(matches!(outcome, CheckOutcome::Fail { .. }), "{digest}");
            }
        }
        assert_eq!(cache.stats().0, 1, "the overlay builds no second index");
    }

    #[test]
    fn supplied_co_owner_identity_requires_kind_agreement_and_binds_alias() {
        // The supplied identity fills the cached entry
        // only where the file kind agrees: a supplied
        // ghost or directory identity over a cached
        // regular file overlays nothing, so the co-owned
        // identity stays unproven Unknown instead of
        // proving identical. The usrmerge alias spelling
        // is the same file, so identity supplied under
        // the candidate spelling fills a cached entry
        // recorded under the legacy spelling.
        let cache = SnapshotCache::new();
        let mut cand = pkg("foo", "2.0-1");
        cand.files = vec![PackageFile {
            digest: Some("shared-bytes".to_string()),
            ..file("/usr/bin/data")
        }];
        let mut other = pkg("other", "1.0-1");
        other.files = vec![repodata_file("/bin/data", "file")];
        let mut first = cell(vec![cand.clone()], vec![pkg("foo", "1.0-1"), other.clone()]);
        first.target_identity = Some(identity("co-owner-kind-alias"));
        assert!(matches!(
            installcheck_outcome_with_cache(Some(std::slice::from_ref(&first)), &cache),
            CheckOutcome::Unknown { .. }
        ));
        for (digest, passes) in [("shared-bytes", true), ("other-bytes", false)] {
            let mut identified = other.clone();
            identified.files = vec![PackageFile {
                digest: Some(digest.to_string()),
                ..file("/usr/bin/data")
            }];
            let mut merged = cell(vec![cand.clone()], vec![pkg("foo", "1.0-1"), identified]);
            merged.target_identity = Some(identity("co-owner-kind-alias"));
            let outcome = installcheck_outcome_with_cache(Some(&[merged]), &cache);
            if passes {
                assert_eq!(outcome, CheckOutcome::Pass, "{digest}");
            } else {
                assert!(matches!(outcome, CheckOutcome::Fail { .. }), "{digest}");
            }
        }
        for (is_dir, ghost) in [(false, true), (true, false)] {
            let mut identified = other.clone();
            identified.files = vec![PackageFile {
                is_dir,
                ghost,
                digest: Some("shared-bytes".to_string()),
                ..file("/bin/data")
            }];
            let mut merged = cell(vec![cand.clone()], vec![pkg("foo", "1.0-1"), identified]);
            merged.target_identity = Some(identity("co-owner-kind-alias"));
            assert!(
                matches!(
                    installcheck_outcome_with_cache(Some(&[merged]), &cache),
                    CheckOutcome::Unknown { .. }
                ),
                "is_dir={is_dir} ghost={ghost}"
            );
        }
        assert_eq!(cache.stats().0, 1, "the overlay builds no second index");
    }

    #[test]
    fn supplied_co_owner_identity_requires_symlink_real_agreement() {
        // Symlink against real file is a kind
        // disagreement like directory/ghost: a cached
        // link target with a supplied digest-only
        // identity, and a cached digest with a supplied
        // link target, composite neither. The first
        // stays unproven Unknown (the cached link
        // carries no mode/owner for the supplied real
        // file to fill); the second leaves the cached
        // real file standing against the candidate
        // symlink, a proven clash. Neither passes on a
        // composite identity no single read carried.
        let cache = SnapshotCache::new();
        let mut cand = pkg("foo", "2.0-1");
        cand.files = vec![PackageFile {
            digest: None,
            link_target: Some("/usr/share/target".to_string()),
            mode: Some("0120777".to_string()),
            ..file("/usr/share/data")
        }];
        let cached_link = PackageFile {
            digest: None,
            link_target: Some("/usr/share/target".to_string()),
            mode: None,
            owner: None,
            ..file("/usr/share/data")
        };
        let supplied_real = PackageFile {
            digest: Some("shared-bytes".to_string()),
            link_target: None,
            mode: Some("0120777".to_string()),
            ..file("/usr/share/data")
        };
        let cached_real = PackageFile {
            digest: Some("shared-bytes".to_string()),
            link_target: None,
            mode: None,
            owner: None,
            ..file("/usr/share/data")
        };
        let supplied_link = PackageFile {
            digest: None,
            link_target: Some("/usr/share/target".to_string()),
            mode: Some("0120777".to_string()),
            ..file("/usr/share/data")
        };
        for (tag, cached, supplied, stays_unknown) in [
            ("co-owner-link-real", cached_link, supplied_real, true),
            ("co-owner-real-link", cached_real, supplied_link, false),
        ] {
            let mut other = pkg("other", "1.0-1");
            other.files = vec![cached];
            let mut first = cell(vec![cand.clone()], vec![pkg("foo", "1.0-1"), other.clone()]);
            first.target_identity = Some(identity(tag));
            let _ = installcheck_outcome_with_cache(Some(std::slice::from_ref(&first)), &cache);
            other.files = vec![supplied];
            let mut merged = cell(vec![cand.clone()], vec![pkg("foo", "1.0-1"), other]);
            merged.target_identity = Some(identity(tag));
            let outcome = installcheck_outcome_with_cache(Some(&[merged]), &cache);
            if stays_unknown {
                assert!(
                    matches!(outcome, CheckOutcome::Unknown { .. }),
                    "{tag}: {outcome:?}"
                );
            } else {
                assert!(
                    matches!(outcome, CheckOutcome::Fail { .. }),
                    "{tag}: {outcome:?}"
                );
            }
        }
        assert_eq!(cache.stats().0, 2, "the overlay builds no second index");
    }

    #[test]
    fn duplicate_co_owner_rows_overlay_nothing() {
        // Duplicate supplied rows for one co-owner NEVRA
        // disagree on identity: neither reading may fill
        // the cached entry by row order, so the verdict
        // stays Unknown in both orders. Rows recorded
        // under different sources are not duplicates of
        // the cached row: the matching source identity
        // overlays and a proven difference fails.
        let cache = SnapshotCache::new();
        let mut cand = pkg("foo", "2.0-1");
        cand.files = vec![PackageFile {
            digest: Some("shared-bytes".to_string()),
            ..file("/usr/share/data")
        }];
        let mut other = pkg("other", "1.0-1");
        other.files = vec![repodata_file("/usr/share/data", "file")];
        let mut first = cell(vec![cand.clone()], vec![pkg("foo", "1.0-1"), other.clone()]);
        first.target_identity = Some(identity("co-owner-duplicate"));
        assert!(matches!(
            installcheck_outcome_with_cache(Some(std::slice::from_ref(&first)), &cache),
            CheckOutcome::Unknown { .. }
        ));
        for digests in [
            ["other-bytes", "shared-bytes"],
            ["shared-bytes", "other-bytes"],
        ] {
            let rows: Vec<BinaryPackage> = digests
                .iter()
                .map(|digest| {
                    let mut row = other.clone();
                    row.files = vec![PackageFile {
                        digest: Some(digest.to_string()),
                        ..file("/usr/share/data")
                    }];
                    row
                })
                .collect();
            let mut target = vec![pkg("foo", "1.0-1")];
            target.extend(rows);
            let mut merged = cell(vec![cand.clone()], target);
            merged.target_identity = Some(identity("co-owner-duplicate"));
            assert!(
                matches!(
                    installcheck_outcome_with_cache(Some(&[merged]), &cache),
                    CheckOutcome::Unknown { .. }
                ),
                "{digests:?}"
            );
        }
        let sourced_other = sourced(other.clone(), "other-src", Some("1.0"), Some("1"));
        let mut first = cell(
            vec![cand.clone()],
            vec![pkg("foo", "1.0-1"), sourced_other.clone()],
        );
        first.target_identity = Some(identity("co-owner-source-keyed"));
        assert!(matches!(
            installcheck_outcome_with_cache(Some(std::slice::from_ref(&first)), &cache),
            CheckOutcome::Unknown { .. }
        ));
        let identified = |source: &str, digest: &str| {
            let mut row = sourced(other.clone(), source, Some("1.0"), Some("1"));
            row.files = vec![PackageFile {
                digest: Some(digest.to_string()),
                ..file("/usr/share/data")
            }];
            row
        };
        let mut merged = cell(
            vec![cand],
            vec![
                pkg("foo", "1.0-1"),
                identified("foreign-src", "shared-bytes"),
                identified("other-src", "other-bytes"),
            ],
        );
        merged.target_identity = Some(identity("co-owner-source-keyed"));
        assert!(matches!(
            installcheck_outcome_with_cache(Some(&[merged]), &cache),
            CheckOutcome::Fail { .. }
        ));
    }

    #[test]
    fn dotted_and_multibuild_source_names_bind_only_their_base() {
        // A dotted maintenance or multibuild cell source
        // binds its base source name when the candidate
        // carries no source identity of its own: the old
        // build's other output is a proven drop and the
        // capability only it provided is unresolved.
        for source_package in ["foo.openSUSE_Leap_16.0_Update", "foo:flavor"] {
            let mut cand = pkg("foo", "2.0-1");
            cand.requires = vec!["baz".to_string()];
            let old = sourced(pkg("foo", "1.0-1"), "foo", Some("1.0"), Some("1"));
            let mut tools = sourced(pkg("foo-tools", "1.0-1"), "foo", Some("1.0"), Some("1"));
            tools.provides = vec!["baz".to_string()];
            let mut judged = cell(vec![cand], vec![old, tools]);
            judged.source_package = source_package.to_string();
            assert!(
                matches!(
                    installcheck_outcome(Some(&[judged])),
                    CheckOutcome::Fail { .. }
                ),
                "{source_package}"
            );
        }
        // The candidate carrying the base source name
        // binds it under a dotted cell source too.
        let mut cand = sourced(pkg("foo", "2.0-1"), "foo", Some("2.0"), Some("1"));
        cand.requires = vec!["baz".to_string()];
        let old = sourced(pkg("foo", "1.0-1"), "foo", Some("1.0"), Some("1"));
        let mut tools = sourced(pkg("foo-tools", "1.0-1"), "foo", Some("1.0"), Some("1"));
        tools.provides = vec!["baz".to_string()];
        let mut judged = cell(vec![cand], vec![old, tools]);
        judged.source_package = "foo.openSUSE_Leap_16.0_Update".to_string();
        assert!(matches!(
            installcheck_outcome(Some(&[judged])),
            CheckOutcome::Fail { .. }
        ));
        // foo.bar is a source in its own right: when the
        // candidate carries it, the foreign source foo
        // does not bind by prefix, so its other output
        // stays an ordinary survivor and satisfies.
        let mut cand = sourced(pkg("foo", "2.0-1"), "foo.bar", Some("2.0"), Some("1"));
        cand.requires = vec!["baz".to_string()];
        let old = sourced(pkg("foo", "1.0-1"), "foo", Some("1.0"), Some("1"));
        let mut tools = sourced(pkg("foo-tools", "1.0-1"), "foo", Some("1.0"), Some("1"));
        tools.provides = vec!["baz".to_string()];
        let mut judged = cell(vec![cand], vec![old, tools]);
        judged.source_package = "foo.bar".to_string();
        assert_eq!(installcheck_outcome(Some(&[judged])), CheckOutcome::Pass);
    }

    #[test]
    fn malformed_or_conflicting_candidate_source_binds_only_plausibly() {
        // A malformed-only candidate source identity never
        // enables the dotted prefix fallback as a proven
        // bind, and a recorded candidate source that
        // contradicts the cell source name never lets the
        // cell name prove the drop either: ownership is
        // unproven, so sole satisfaction by the old
        // build's other output reads Unknown, never a
        // proven Fail and never an ordinary-survivor Pass.
        for (candidate_source, source_package) in [
            ("foo bar", "foo.openSUSE_Leap_16.0_Update"),
            ("baz", "foo"),
            ("baz", "foo.openSUSE_Leap_16.0_Update"),
            ("foo.bar", "foo"),
        ] {
            let mut cand = sourced(
                pkg("foo", "2.0-1"),
                candidate_source,
                Some("2.0"),
                Some("1"),
            );
            cand.requires = vec!["baz".to_string()];
            let old = sourced(pkg("foo", "1.0-1"), "foo", Some("1.0"), Some("1"));
            let mut tools = sourced(pkg("foo-tools", "1.0-1"), "foo", Some("1.0"), Some("1"));
            tools.provides = vec!["baz".to_string()];
            let mut judged = cell(vec![cand], vec![old, tools]);
            judged.source_package = source_package.to_string();
            assert!(
                matches!(
                    installcheck_outcome(Some(&[judged])),
                    CheckOutcome::Unknown { .. }
                ),
                "{candidate_source} vs {source_package}"
            );
        }
    }

    #[test]
    fn malformed_candidate_source_version_binds_plausibly_under_its_name() {
        // A candidate source identity whose name is
        // usable but whose version or release is
        // malformed binds plausibly under its own name,
        // never proven and never ordinary: sole
        // satisfaction by a survivor recorded under
        // that name reads Unknown, not a proven-drop
        // Fail and not an ordinary-survivor Pass. The
        // mirror shape - a survivor whose own source
        // version is malformed under the candidate's
        // source name - reads Unknown too, and a
        // malformed foreign survivor name does not
        // prove ordinary ownership over derived-name
        // evidence either.
        for (version, release) in [
            (Some(""), Some("1")),
            (Some("2.0"), Some("")),
            (Some(" "), Some("1")),
            (Some("2.0"), Some("1 ")),
        ] {
            let mut cand = sourced(pkg("foo", "2.0-1"), "baz", version, release);
            cand.requires = vec!["baz-cap".to_string()];
            let old = sourced(pkg("foo", "1.0-1"), "baz", Some("1.0"), Some("1"));
            let mut tools = sourced(pkg("tools", "1.0-1"), "baz", Some("1.0"), Some("1"));
            tools.provides = vec!["baz-cap".to_string()];
            assert!(
                matches!(
                    outcome(vec![cand], vec![old, tools]),
                    CheckOutcome::Unknown { .. }
                ),
                "{version:?} {release:?}"
            );
        }
        // A well-formed sibling candidate source does
        // not erase the malformed one's plausible bind.
        let mut cand = sourced(pkg("foo", "2.0-1"), "baz", Some(""), Some("1"));
        cand.requires = vec!["baz-cap".to_string()];
        let sibling = sourced(pkg("bar", "2.0-1"), "foo", Some("2.0"), Some("1"));
        let old = sourced(pkg("foo", "1.0-1"), "baz", Some("1.0"), Some("1"));
        let mut tools = sourced(pkg("tools", "1.0-1"), "baz", Some("1.0"), Some("1"));
        tools.provides = vec!["baz-cap".to_string()];
        assert!(matches!(
            outcome(vec![cand, sibling], vec![old, tools]),
            CheckOutcome::Unknown { .. }
        ));
        // Survivor-side mirror: the survivor's source
        // name is the candidate's, its version malformed.
        let mut cand = sourced(pkg("foo", "2.0-1"), "baz", Some("2.0"), Some("1"));
        cand.requires = vec!["baz-cap".to_string()];
        let old = sourced(pkg("foo", "1.0-1"), "baz", Some("1.0"), Some("1"));
        let mut tools = sourced(pkg("tools", "1.0-1"), "baz", Some(""), Some("1"));
        tools.provides = vec!["baz-cap".to_string()];
        assert!(matches!(
            outcome(vec![cand], vec![old, tools]),
            CheckOutcome::Unknown { .. }
        ));
        // A malformed foreign survivor name proves no
        // ordinary ownership over derived-name evidence.
        let mut cand = sourced(pkg("foo", "2.0-1"), "foo", Some("2.0"), Some("1"));
        cand.requires = vec!["baz-cap".to_string()];
        let old = sourced(pkg("foo", "1.0-1"), "foo", Some("1.0"), Some("1"));
        let mut tools = sourced(pkg("foo-tools", "1.0-1"), "other", Some(""), Some("1"));
        tools.provides = vec!["baz-cap".to_string()];
        assert!(matches!(
            outcome(vec![cand], vec![old, tools]),
            CheckOutcome::Unknown { .. }
        ));
    }

    #[test]
    fn replay_candidate_set_records_fp_fn_and_unproven() {
        // The corpus runner over one pinned snapshot:
        // an alternatives candidate (expected Pass), a
        // planted proven clash (expected Fail), a plain
        // co-ownership the snapshot cannot decide
        // (expected Unknown) and a clean candidate.
        let mut provider = pkg("other", "1.0-1");
        provider.files = vec![
            repodata_file("/etc/alternatives/foo", "ghost"),
            repodata_file("/usr/bin/foo", "file"),
            PackageFile {
                digest: Some("other-bytes".to_string()),
                ..file("/usr/share/shared")
            },
            repodata_file("/usr/share/unproven", "file"),
        ];
        let target = vec![pkg("foo", "1.0-1"), provider];
        let mut alternatives = pkg("foo", "2.0-1");
        alternatives.files = vec![
            repodata_file("/etc/alternatives/foo", "ghost"),
            PackageFile {
                digest: None,
                link_target: Some("/etc/alternatives/foo".to_string()),
                ..file("/usr/bin/foo")
            },
        ];
        let mut clash = pkg("foo", "2.0-1");
        clash.files = vec![PackageFile {
            digest: Some("candidate-bytes".to_string()),
            ..file("/usr/share/shared")
        }];
        let mut unproven = pkg("foo", "2.0-1");
        unproven.files = vec![PackageFile {
            digest: Some("candidate-bytes".to_string()),
            ..file("/usr/share/unproven")
        }];
        let mut clean = pkg("foo", "2.0-1");
        clean.files = vec![file("/usr/bin/foo-clean")];
        let case = |name: &str, candidate: BinaryPackage, expected: ReplayExpectation| ReplayCase {
            name: name.to_string(),
            source_package: "foo".to_string(),
            candidate: vec![candidate],
            expected,
        };
        let report = replay_candidate_set(
            "openSUSE:Factory",
            "standard",
            "x86_64",
            Some(identity("replay-corpus")),
            target.clone(),
            &[
                case("alternatives", alternatives, ReplayExpectation::Pass),
                case("planted-clash", clash.clone(), ReplayExpectation::Fail),
                case("plain-coown", unproven.clone(), ReplayExpectation::Unknown),
                case("clean", clean.clone(), ReplayExpectation::Pass),
            ],
        );
        assert_eq!(
            (
                report.correct,
                report.false_positives,
                report.false_negatives,
                report.snapshot_broken,
                report.unproven
            ),
            (4, 0, 0, 0, 0),
            "{report:?}"
        );
        assert_eq!(report.false_positive_rate(), 0.0);
        assert_eq!(report.false_negative_rate(), 0.0);
        assert_eq!(report.snapshot_broken_rate(), 0.0);
        // Mislabelled expectations land in the rates:
        // a clash expected Pass is a false positive, a
        // clean candidate expected Fail is a false
        // negative, and an undecidable shape expected
        // Pass is unproven, counted apart from both.
        let report = replay_candidate_set(
            "openSUSE:Factory",
            "standard",
            "x86_64",
            Some(identity("replay-corpus")),
            target,
            &[
                case("clash-as-pass", clash, ReplayExpectation::Pass),
                case("clean-as-fail", clean, ReplayExpectation::Fail),
                case("unproven-as-pass", unproven, ReplayExpectation::Pass),
            ],
        );
        assert_eq!(
            (
                report.correct,
                report.false_positives,
                report.false_negatives,
                report.snapshot_broken,
                report.unproven
            ),
            (0, 1, 1, 0, 1),
            "{report:?}"
        );
        assert_eq!(
            report.unproven_by_reason.get("co-owned-file-identity"),
            Some(&1),
            "{report:?}"
        );
    }

    #[test]
    fn replay_snapshot_broken_counts_apart_from_false_positives() {
        // Snapshot breakage is not a judge false
        // positive: a candidate row the snapshot carries
        // requiring a capability nothing provides, and a
        // verbatim candidate whose replacement drops a
        // survivor requirement only a replaced duplicate
        // version satisfied, count snapshot-broken. A
        // candidate the snapshot does not carry with a
        // missing requirement, and a planted clash, stay
        // false positives; expected-Fail and
        // expected-Unknown Fails classify as before.
        let mut broken = pkg("broken", "1.0-1");
        broken.requires = vec!["this-is-only-for-build-envs".to_string()];
        let mut soup_new = pkg("libsoup", "2.0-1");
        soup_new.provides = vec!["libsoup.so.0()(64bit)".to_string()];
        let mut soup_old = pkg("libsoup", "1.0-1");
        soup_old.provides = vec!["pkgconfig(libsoup-2.4)".to_string()];
        let mut soup_user = pkg("soup-user", "3.0-1");
        soup_user.requires = vec!["pkgconfig(libsoup-2.4)".to_string()];
        let mut other = pkg("other", "1.0-1");
        other.files = vec![PackageFile {
            digest: Some("other-bytes".to_string()),
            ..file("/usr/share/shared")
        }];
        let target = vec![
            broken.clone(),
            soup_new.clone(),
            soup_old,
            soup_user,
            other,
            pkg("foo", "1.0-1"),
            pkg("newpkg", "1.0-1"),
        ];
        // Same recorded broken requirement, not a
        // verbatim row: the requirement arm alone
        // classifies it.
        let mut broken_variant = broken.clone();
        broken_variant.files.push(file("/usr/bin/broken-extra"));
        let mut missing = pkg("newpkg", "2.0-1");
        missing.requires = vec!["missing-cap".to_string()];
        let mut clash = pkg("foo", "2.0-1");
        clash.files = vec![PackageFile {
            digest: Some("candidate-bytes".to_string()),
            ..file("/usr/share/shared")
        }];
        let case = |name: &str,
                    source: &str,
                    candidate: BinaryPackage,
                    expected: ReplayExpectation| ReplayCase {
            name: name.to_string(),
            source_package: source.to_string(),
            candidate: vec![candidate],
            expected,
        };
        let report = replay_candidate_set(
            "openSUSE:Factory",
            "standard",
            "x86_64",
            Some(identity("replay-snapshot-broken")),
            target,
            &[
                case(
                    "broken-verbatim",
                    "broken",
                    broken.clone(),
                    ReplayExpectation::Pass,
                ),
                case(
                    "broken-variant",
                    "broken",
                    broken_variant,
                    ReplayExpectation::Pass,
                ),
                case(
                    "soup-verbatim",
                    "libsoup",
                    soup_new,
                    ReplayExpectation::Pass,
                ),
                case(
                    "missing-not-in-snapshot",
                    "newpkg",
                    missing,
                    ReplayExpectation::Pass,
                ),
                case("clash-as-pass", "foo", clash, ReplayExpectation::Pass),
                case(
                    "broken-as-fail",
                    "broken",
                    broken.clone(),
                    ReplayExpectation::Fail,
                ),
                case(
                    "broken-as-unknown",
                    "broken",
                    broken,
                    ReplayExpectation::Unknown,
                ),
            ],
        );
        assert_eq!(
            (
                report.correct,
                report.false_positives,
                report.false_negatives,
                report.snapshot_broken,
                report.unproven
            ),
            (1, 3, 0, 3, 0),
            "{report:?}"
        );
        assert_eq!(report.snapshot_broken_rate(), 3.0 / 7.0);
        let broken_reason = |name: &str| {
            report
                .cases
                .iter()
                .find(|result| result.name == name)
                .unwrap_or_else(|| panic!("case {name} in {report:?}"))
                .snapshot_broken
                .clone()
        };
        assert!(
            broken_reason("broken-verbatim")
                .is_some_and(|reason| reason.contains("this-is-only-for-build-envs")),
            "{report:?}"
        );
        assert!(
            broken_reason("broken-variant")
                .is_some_and(|reason| reason.contains("this-is-only-for-build-envs")),
            "{report:?}"
        );
        assert!(
            broken_reason("soup-verbatim")
                .is_some_and(|reason| reason.contains("pkgconfig(libsoup-2.4)")),
            "{report:?}"
        );
        for name in [
            "missing-not-in-snapshot",
            "clash-as-pass",
            "broken-as-fail",
            "broken-as-unknown",
        ] {
            assert_eq!(broken_reason(name), None, "{name}: {report:?}");
        }
        // Every snapshot-broken case still judges Fail:
        // classification never changes the outcome.
        for result in &report.cases {
            if result.snapshot_broken.is_some() {
                assert!(
                    matches!(result.outcome, CheckOutcome::Fail { .. }),
                    "{result:?}"
                );
            }
        }
    }

    #[test]
    fn snapshot_broken_reason_names_preexisting_survivor_requirement() {
        // A Fail reason naming a survivor requirement
        // nothing in the unmodified snapshot satisfies
        // classifies snapshot-broken even when the
        // candidate set is not verbatim in the snapshot.
        let mut survivor = pkg("survivor", "1.0-1");
        survivor.requires = vec!["missing-cap".to_string()];
        let target = vec![survivor, pkg("foo", "1.0-1")];
        let index = TargetIndex::build(None, target.clone());
        let case = ReplayCase {
            name: "survivor-broken".to_string(),
            source_package: "foo".to_string(),
            candidate: vec![pkg("foo", "2.0-1")],
            expected: ReplayExpectation::Pass,
        };
        let outcome = CheckOutcome::Fail {
            reason: "installcheck: standard/x86_64: survivor requires missing-cap, \
                     which nothing co-installable in the merged repo provides"
                .to_string(),
        };
        assert_eq!(
            snapshot_broken_reason("x86_64", &target, &index, &case, &outcome).as_deref(),
            Some("survivor requires missing-cap, unsatisfied in the unmodified snapshot")
        );
    }

    #[test]
    fn replay_snapshot_broken_match_is_anchored_to_the_judge_segment() {
        // A snapshot row's broken requirement must not
        // mask a candidate Fail whose reason merely
        // contains it as a substring: a candidate name
        // ending in the snapshot name, a capability
        // extending the snapshot capability, and a
        // version extending the snapshot version all
        // stay false positives.
        let mut foo = pkg("foo", "1.0-1");
        foo.requires = vec!["missing-cap".to_string()];
        let mut bar = pkg("bar", "1.0-1");
        bar.requires = vec!["cap2".to_string()];
        let mut baz = pkg("baz", "1.0-1");
        baz.requires = vec!["capv >= 1".to_string()];
        let target = vec![foo, bar, baz];
        let mut libfoo = pkg("libfoo", "1.0-1");
        libfoo.requires = vec!["missing-cap".to_string()];
        let mut bar_new = pkg("bar", "2.0-1");
        bar_new.requires = vec!["cap22".to_string()];
        let mut baz_new = pkg("baz", "2.0-1");
        baz_new.requires = vec!["capv >= 10".to_string()];
        let case = |name: &str, candidate: BinaryPackage| ReplayCase {
            name: name.to_string(),
            source_package: candidate.name.clone(),
            candidate: vec![candidate],
            expected: ReplayExpectation::Pass,
        };
        let report = replay_candidate_set(
            "openSUSE:Factory",
            "standard",
            "x86_64",
            Some(identity("replay-snapshot-broken-anchoring")),
            target,
            &[
                case("suffix-name", libfoo),
                case("cap-prefix", bar_new),
                case("version-prefix", baz_new),
            ],
        );
        assert_eq!(
            (report.false_positives, report.snapshot_broken),
            (3, 0),
            "{report:?}"
        );
        for result in &report.cases {
            assert_eq!(result.snapshot_broken, None, "{result:?}");
            assert!(
                matches!(result.outcome, CheckOutcome::Fail { .. }),
                "{result:?}"
            );
        }
    }

    /// The recorded source name of one snapshot replay
    /// row: `src` when the dump carries a usable one,
    /// unknown otherwise - empty, whitespace-only or
    /// otherwise malformed material is no recorded
    /// source, and the name is never guessed from the
    /// binary name.
    fn replay_source_name(row: &serde_json::Value) -> Option<String> {
        row["src"]
            .as_str()
            .filter(|source| source_name_usable(source))
            .map(str::to_string)
    }

    #[test]
    fn replay_source_name_never_guesses_from_binary_name() {
        let row = |text: &str| serde_json::from_str::<serde_json::Value>(text).expect("row parses");
        assert_eq!(replay_source_name(&row(r#"{"name":"foo"}"#)), None);
        assert_eq!(replay_source_name(&row(r#"{"name":"foo","src":""}"#)), None);
        for src in [" ", "\t\n", " foo-src", "foo src", "foo\u{1}src"] {
            let text = serde_json::json!({"name": "foo", "src": src}).to_string();
            assert_eq!(replay_source_name(&row(&text)), None, "{src:?}");
        }
        assert_eq!(
            replay_source_name(&row(r#"{"name":"foo","src":"foo-src"}"#)),
            Some("foo-src".to_string())
        );
    }

    /// One snapshot replay file row: `[path, kind]`
    /// for the repodata shape, or `[path, kind,
    /// identity]` where the identity object records
    /// per-file evidence from the package header
    /// (`digest`, `link_target`, `mode`, `owner`;
    /// absent or null fields stay unknown). `None` is
    /// a malformed row - wrong shape or kind, an
    /// unknown identity key, or empty, whitespace or
    /// control material where the field carries none -
    /// and the replay refuses it rather than dropping
    /// the file and judging a thinner snapshot.
    fn replay_file(value: &serde_json::Value) -> Option<PackageFile> {
        let row = value.as_array()?;
        let (path, kind, identity) = match row.as_slice() {
            [path, kind] => (path.as_str()?, kind.as_str()?, None),
            [path, kind, identity] => (path.as_str()?, kind.as_str()?, Some(identity)),
            _ => return None,
        };
        if path.is_empty() || !matches!(kind, "dir" | "ghost" | "file") {
            return None;
        }
        let mut file = repodata_file(path, kind);
        let Some(identity) = identity else {
            return Some(file);
        };
        let identity = identity.as_object()?;
        for (key, value) in identity {
            let slot = match key.as_str() {
                "digest" => &mut file.digest,
                "link_target" => &mut file.link_target,
                "mode" => &mut file.mode,
                "owner" => &mut file.owner,
                _ => return None,
            };
            if value.is_null() {
                continue;
            }
            let value = value.as_str()?;
            // A link target is a path and may carry
            // spaces; digest, mode and owner material
            // carries no whitespace. Control material
            // is malformed in every field.
            if value.is_empty()
                || value.chars().any(|c| c.is_control())
                || (key != "link_target" && value.chars().any(|c| c.is_whitespace()))
            {
                return None;
            }
            *slot = Some(value.to_string());
        }
        Some(file)
    }

    #[test]
    fn replay_file_accepts_recorded_identity_and_rejects_malformed_rows() {
        let row = |text: &str| serde_json::from_str::<serde_json::Value>(text).expect("row parses");
        // The repodata shape: path and kind only, no
        // per-file identity.
        assert_eq!(
            replay_file(&row(r#"["/usr/bin/markdown", "file"]"#)),
            Some(repodata_file("/usr/bin/markdown", "file"))
        );
        // A recorded identity object rides as the third
        // element; absent and null fields stay unknown.
        assert_eq!(
            replay_file(&row(
                r#"["/usr/bin/markdown", "file", {"link_target": "/etc/alternatives/markdown", "mode": "0120777", "owner": "root:root", "digest": null}]"#
            )),
            Some(PackageFile {
                path: "/usr/bin/markdown".to_string(),
                is_dir: false,
                ghost: false,
                digest: None,
                link_target: Some("/etc/alternatives/markdown".to_string()),
                mode: Some("0120777".to_string()),
                owner: Some("root:root".to_string()),
            })
        );
        assert_eq!(
            replay_file(&row(
                r#"["/usr/lib/foo.so", "ghost", {"digest": "abc123"}]"#
            ))
            .map(|file| (file.ghost, file.digest)),
            Some((true, Some("abc123".to_string())))
        );
        // Malformed rows carry no file evidence: a wrong
        // shape, kind, identity key or value type, or
        // empty/whitespace identity material.
        for text in [
            r#"[]"#,
            r#"["/usr/bin/markdown"]"#,
            r#"["/usr/bin/markdown", "file", {}, "extra"]"#,
            r#"["", "file"]"#,
            r#"["/usr/bin/markdown", "bogus"]"#,
            r#"["/usr/bin/markdown", "file", "identity"]"#,
            r#"["/usr/bin/markdown", "file", {"sha256": "abc"}]"#,
            r#"["/usr/bin/markdown", "file", {"digest": ""}]"#,
            r#"["/usr/bin/markdown", "file", {"digest": 42}]"#,
            r#"["/usr/bin/markdown", "file", {"mode": " 0100644"}]"#,
            r#"["/usr/bin/markdown", "file", {"link_target": ""}]"#,
        ] {
            assert_eq!(replay_file(&row(text)), None, "{text}");
        }
    }

    /// Live Factory snapshot replay, on demand: the
    /// snapshot is a JSONL dump of one published
    /// repository's primary+filelists (one binary per
    /// line: name, arch, evr, src, src_version and
    /// src_release when the dump carries the sourcerpm
    /// build, provides, requires, conflicts, obsoletes,
    /// files as [path, kind] pairs, optionally carrying
    /// a recorded per-file identity object as a third
    /// element - [path, kind, {digest, link_target,
    /// mode, owner}] from the package header, so an
    /// identity-enriched snapshot judges the co-owned
    /// bucket instead of reading it unproven on the
    /// repodata shape), named by
    /// FRESHCRAB_INSTALLCHECK_SNAPSHOT. The source
    /// identity rides into the judge, so the replay
    /// measures the dropped-output bucket on recorded
    /// ownership, not name plausibility alone. A row
    /// carrying no `src` has unknown source identity,
    /// never a name guessed from the binary name, and is
    /// never picked as a whole-source case.
    /// Candidates are snapshot rows replayed against the
    /// snapshot itself (expected Pass: the repository
    /// they came from passed staging), selected
    /// deterministically — named exemption-shape owners
    /// first, then a fixed stride — up to
    /// FRESHCRAB_INSTALLCHECK_REPLAY_LIMIT (default
    /// 10, the named exemption-shape owners; the indexed
    /// judge runs a whole-source case in well under a
    /// second, so a widened limit is a corpus run, not
    /// an overnight one). The report prints the
    /// FP/FN/snapshot-broken/unproven rates and lists
    /// snapshot-broken cases apart; a false positive is
    /// a judge bug and fails here. Verbatim candidates
    /// can classify snapshot-broken, so the
    /// zero-false-positive assertion is read beside
    /// that printed list, not on its own.
    #[test]
    #[ignore = "live Factory snapshot replay, run on demand with FRESHCRAB_INSTALLCHECK_SNAPSHOT"]
    fn factory_snapshot_candidate_replay() {
        let path = std::env::var("FRESHCRAB_INSTALLCHECK_SNAPSHOT")
            .expect("FRESHCRAB_INSTALLCHECK_SNAPSHOT names the snapshot JSONL");
        let limit: usize = std::env::var("FRESHCRAB_INSTALLCHECK_REPLAY_LIMIT")
            .ok()
            .and_then(|value| value.parse().ok())
            .unwrap_or(10);
        let text = std::fs::read_to_string(&path).expect("snapshot JSONL readable");
        let mut target: Vec<BinaryPackage> = Vec::new();
        let mut sources: Vec<Option<String>> = Vec::new();
        for line in text.lines().filter(|line| !line.trim().is_empty()) {
            let row: serde_json::Value =
                serde_json::from_str(line).expect("snapshot JSONL row parses");
            let strings = |key: &str| -> Vec<String> {
                row[key]
                    .as_array()
                    .map(|values| {
                        values
                            .iter()
                            .filter_map(|value| value.as_str().map(str::to_string))
                            .collect()
                    })
                    .unwrap_or_default()
            };
            let files = match row.get("files") {
                None => Vec::new(),
                Some(values) => values
                    .as_array()
                    .expect("snapshot files field is an array of file rows")
                    .iter()
                    .map(|value| {
                        replay_file(value)
                            .expect("snapshot file row is [path, kind] or [path, kind, identity]")
                    })
                    .collect(),
            };
            let source_name = replay_source_name(&row);
            sources.push(source_name.clone());
            target.push(BinaryPackage {
                name: row["name"].as_str().unwrap_or_default().to_string(),
                arch: row["arch"].as_str().unwrap_or_default().to_string(),
                evr: row["evr"].as_str().unwrap_or_default().to_string(),
                source: source_name.map(|name| SourceIdentity {
                    name,
                    version: row["src_version"].as_str().map(str::to_string),
                    release: row["src_release"].as_str().map(str::to_string),
                }),
                provides: strings("provides"),
                requires: strings("requires"),
                conflicts: strings("conflicts"),
                obsoletes: strings("obsoletes"),
                files,
            });
        }
        assert!(!target.is_empty(), "snapshot carries binaries");
        const NAMED: &[&str] = &[
            "discount",
            "MultiMarkdown-6",
            "java-21-openjdk-devel",
            "libblas3",
            "libulmblas0",
            "wine-32bit",
            "bash-legacybin",
            "bash",
            "ansible-11",
            "libgcc_s1-32bit",
        ];
        let mut picked: Vec<usize> = Vec::new();
        for name in NAMED {
            if let Some(at) = target
                .iter()
                .enumerate()
                .position(|(at, pkg)| pkg.name == *name && sources[at].is_some())
            {
                picked.push(at);
            }
        }
        // One case per source build: two binaries of one
        // source replay the same candidate set, so a
        // duplicate source spends a whole-distro judge
        // pass proving nothing new.
        let mut picked_sources: Vec<&str> = Vec::new();
        picked.retain(|at| match sources[*at].as_deref() {
            Some(source) if !picked_sources.contains(&source) => {
                picked_sources.push(source);
                true
            }
            _ => false,
        });
        let stride = (target.len() / limit.max(1)).max(1);
        let mut at = 0;
        while picked.len() < limit && at < target.len() {
            if !picked.contains(&at)
                && let Some(source) = sources[at].as_deref()
                && !picked_sources.contains(&source)
            {
                picked_sources.push(source);
                picked.push(at);
            }
            at += stride;
        }
        // The candidate set is the whole source build,
        // as a submission carries it: every snapshot
        // binary from the picked binary's source, so
        // sibling outputs replace together instead of
        // reading as plausible dropped outputs.
        let cases: Vec<ReplayCase> = picked
            .iter()
            .map(|at| ReplayCase {
                name: target[*at].name.clone(),
                source_package: sources[*at]
                    .clone()
                    .expect("picked rows carry a recorded source"),
                candidate: target
                    .iter()
                    .zip(sources.iter())
                    .filter(|(_, source)| *source == &sources[*at])
                    .map(|(pkg, _)| pkg.clone())
                    .collect(),
                expected: ReplayExpectation::Pass,
            })
            .collect();
        assert!(
            !cases.is_empty(),
            "snapshot carries no recorded source identity to replay"
        );
        let binaries = target.len();
        let report = replay_candidate_set(
            "openSUSE:Factory",
            "standard",
            "x86_64",
            Some(identity("factory-snapshot-replay")),
            target,
            &cases,
        );
        println!(
            "factory replay: {binaries} snapshot binaries, {} cases, correct {}, false positives {} ({:.3}), false negatives {} ({:.3}), snapshot-broken {} ({:.3}), unproven {} ({:.3})",
            report.cases.len(),
            report.correct,
            report.false_positives,
            report.false_positive_rate(),
            report.false_negatives,
            report.false_negative_rate(),
            report.snapshot_broken,
            report.snapshot_broken_rate(),
            report.unproven,
            report.unproven_rate(),
        );
        println!("  unproven by reason: {:?}", report.unproven_by_reason);
        for result in &report.cases {
            if let Some(broken) = &result.snapshot_broken {
                println!("  snapshot-broken {}: {broken}", result.name);
            } else if !matches!(result.outcome, CheckOutcome::Pass) {
                let outcome = format!("{:?}", result.outcome);
                println!(
                    "  {} (expected {:?}): {}",
                    result.name,
                    result.expected,
                    &outcome[..outcome.len().min(300)]
                );
            }
        }
        assert_eq!(
            report.false_positives, 0,
            "snapshot candidates must never Fail: {report:?}"
        );
    }

    #[test]
    fn index_bytes_counts_source_identity_strings() {
        // The scale measurement accounts for the recorded
        // source identity strings resident on binary rows:
        // name, version and release at the flat per-string
        // allowance.
        let plain = TargetIndex::build(None, vec![pkg("foo", "1.0-1")]);
        let with_source = TargetIndex::build(
            None,
            vec![sourced(
                pkg("foo", "1.0-1"),
                "foo-source",
                Some("1.0"),
                Some("1"),
            )],
        );
        assert_eq!(
            with_source.index_bytes() - plain.index_bytes(),
            ("foo-source".len() + 24) + ("1.0".len() + 24) + ("1".len() + 24)
        );
    }

    #[test]
    #[ignore = "whole-distro scale measurement, run on demand"]
    fn snapshot_index_scale_measurement() {
        // Synthetic whole-distro shape: 30k binaries,
        // 150 files each under a directory per binary,
        // shared basenames, no per-file metadata (the
        // repodata shape). Build
        // once, then judge candidate lookups against the
        // cached index; timings and index bytes print for
        // gate evidence.
        let target: Vec<BinaryPackage> = (0..30_000)
            .map(|at| {
                let mut binary = pkg(&format!("pkg{at}"), "1.0-1");
                binary.provides = vec![format!("libpkg{at}.so.1()(64bit)")];
                binary.files = (0..150)
                    .map(|file_at| {
                        let mut entry = file(&format!("/usr/lib64/pkg{at}/file{file_at}"));
                        entry.digest = None;
                        entry.mode = None;
                        entry.owner = None;
                        entry
                    })
                    .collect();
                binary
            })
            .collect();
        let cache = SnapshotCache::new();
        let mut cand = pkg("pkg0", "2.0-1");
        cand.requires = vec!["libpkg29999.so.1()(64bit)".to_string()];
        cand.files = vec![file("/usr/lib64/pkg0/file0")];
        let mut judged = cell(vec![cand.clone()], target);
        judged.target_identity = Some(identity("scale-1"));
        let started = std::time::Instant::now();
        assert_eq!(
            installcheck_outcome_with_cache(Some(std::slice::from_ref(&judged)), &cache),
            CheckOutcome::Pass
        );
        let build = started.elapsed();
        let mut lookup_cell = cell(vec![cand], Vec::new());
        lookup_cell.target_identity = Some(identity("scale-1"));
        let started = std::time::Instant::now();
        for _ in 0..100 {
            assert_eq!(
                installcheck_outcome_with_cache(Some(std::slice::from_ref(&lookup_cell)), &cache),
                CheckOutcome::Pass
            );
        }
        let lookup = started.elapsed() / 100;
        let inner = cache.lock();
        let index = &inner.entries[0];
        println!(
            "scale: {} binaries, {} files, build+first judge {build:?}, cached judge {lookup:?}, index {} bytes ({:.1} B/file)",
            index.binaries.len(),
            index.files.len(),
            index.index_bytes(),
            index.index_bytes() as f64 / index.files.len() as f64
        );
    }

    #[test]
    fn touch_names_match_whole_atoms_only() {
        let names =
            TouchNames::new(["/usr/bin/foo", "libfoo.so.1()(64bit)", "quux", ""].into_iter());
        // Exact atom, normalized spelling, and a split
        // spelling joined back together all touch.
        assert!(names.touches("(/usr/bin/foo or other)"));
        assert!(names.touches("(usr/bin/foo or other)"));
        assert!(names.touches("(libfoo.so.1()(64bit) or other)"));
        assert!(names.touches("(qu ux or other)"));
        // A longer capability naming a set member only
        // as a prefix touches nothing.
        assert!(!names.touches("(foobar or other)"));
        assert!(!names.touches("(/usr/bin/foobar or other)"));
        assert!(!names.touches("(other or another)"));
        // The union form judges the same way.
        let mut forms = TextForms::default();
        forms.add_text("(foo >= 1.0 or /usr/bin/foo)");
        assert!(forms.touches_text("(other or foo)"));
        assert!(forms.touches_name("/usr/bin/foo"));
        assert!(forms.touches_name("usr/bin/foo"));
        assert!(!forms.touches_name("foobar"));
        assert!(!forms.touches_text("(foobar or other)"));
        // Equivalence with the per-name scan the index
        // replaces, over a fixed shape matrix: exact,
        // normalized, split, prefixed and bound-glued
        // spellings against every set member.
        let members = [
            "/usr/bin/foo",
            "libfoo.so.1()(64bit)",
            "quux",
            "perl(Foo::Bar)",
            "",
            "/",
            "foo-bar_baz+qux",
        ];
        let texts = [
            "(/usr/bin/foo or other)",
            "(usr/bin/foo or other)",
            "(/usr /bin/foo or other)",
            "(libfoo.so.1()(64bit) or other)",
            "(libfoo.so.1() (64bit) or other)",
            "(bar>=1.0 or other)",
            "(qu ux or other)",
            "(foobar or other)",
            "(perl(Foo::Bar) or other)",
            "(perlFooBar or other)",
            "(foo-bar_baz+qux or other)",
            "(foo bar_baz+qux or other)",
            "(/ or other)",
            "(other or another)",
        ];
        let indexed = TouchNames::new(members.into_iter());
        let mut union = TextForms::default();
        for text in texts {
            union.add_text(text);
        }
        for text in texts {
            let (forms, normalized_forms) = cap_text_forms(text);
            let scanned = members.iter().any(|name| {
                !name.is_empty()
                    && (forms.contains(*name)
                        || (!normalized_name(name).is_empty()
                            && normalized_forms.contains(&normalized_name(name))))
            });
            assert_eq!(indexed.touches(text), scanned, "{text}");
        }
        for member in members {
            let scanned = texts.iter().any(|text| {
                let (forms, normalized_forms) = cap_text_forms(text);
                !member.is_empty()
                    && (forms.contains(member)
                        || (!normalized_name(member).is_empty()
                            && normalized_forms.contains(&normalized_name(member))))
            });
            assert_eq!(union.touches_name(member), scanned, "{member}");
        }
    }

    #[test]
    #[ignore = "whole-distro judge scale measurement, run on demand"]
    fn judge_scale_unparsable_touch_measurement() {
        // Factory shape: many survivors carrying rich
        // (unparsable) deps, candidate replacing a binary
        // with thousands of files. The touch arms judge
        // against indexed name sets, so the cached judge
        // stays a per-survivor lookup, never a scan of
        // every replaced file path per survivor.
        let mut target: Vec<BinaryPackage> = (0..20_000)
            .map(|at| {
                let mut binary = pkg(&format!("surv{at}"), "1.0-1");
                binary.requires = vec!["(libfoo or libbar)".to_string()];
                binary.files = vec![repodata_file(&format!("/usr/lib64/surv{at}.so"), "file")];
                binary
            })
            .collect();
        let mut old = pkg("bigpkg", "1.0-1");
        old.files = (0..5_000)
            .map(|at| repodata_file(&format!("/usr/share/bigpkg/file{at}"), "file"))
            .collect();
        target.push(old);
        let mut cand = pkg("bigpkg", "2.0-1");
        cand.files = vec![file("/usr/share/bigpkg/file0")];
        let cache = SnapshotCache::new();
        let mut judged = cell(vec![cand.clone()], target);
        judged.target_identity = Some(identity("scale-touch-1"));
        let started = std::time::Instant::now();
        let first = installcheck_outcome_with_cache(Some(std::slice::from_ref(&judged)), &cache);
        println!(
            "scale first judge (index build + judge): {:?} {first:?}",
            started.elapsed()
        );
        let mut lookup_cell = cell(vec![cand.clone()], Vec::new());
        lookup_cell.target_identity = Some(identity("scale-touch-1"));
        let started = std::time::Instant::now();
        let second =
            installcheck_outcome_with_cache(Some(std::slice::from_ref(&lookup_cell)), &cache);
        println!("scale cached judge: {:?} {second:?}", started.elapsed());
        assert_eq!(second, CheckOutcome::Pass);
        // A rich dep naming a replaced file is judged
        // at this scale: it resolved through the replaced
        // file before and neither alternative resolves
        // after, a proven dropped Fail, never a Pass the
        // indexed lookup waved through.
        let mut touching = pkg("touching", "1.0-1");
        touching.requires = vec!["(/usr/share/bigpkg/file4999 or libfoo)".to_string()];
        let mut target = vec![touching];
        let mut old = pkg("bigpkg", "1.0-1");
        old.files = (0..5_000)
            .map(|at| repodata_file(&format!("/usr/share/bigpkg/file{at}"), "file"))
            .collect();
        target.push(old);
        assert!(matches!(
            outcome(vec![cand], target),
            CheckOutcome::Fail { .. }
        ));
    }
}
