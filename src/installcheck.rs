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
//!   The shapes above are the plausible recorded forms;
//!   anything outside them still fails closed. The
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
//! scan shape is quadratic in exactly the cells a
//! whole-repository judge pass replays.

use crate::duplicated_binaries::{
    compat_host, malformed_arch, malformed_binary_arch, malformed_binary_name, normalized_name,
};
use crate::gates::CheckOutcome;
use crate::version::compare_dependency_evr;
use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::{Arc, Condvar, Mutex, OnceLock};

mod judge;
#[cfg(test)]
pub use judge::{ReplayCase, ReplayExpectation, replay_candidate_set};
mod snapshot;

#[cfg(test)]
pub(crate) use judge::snapshot_broken_reason;
pub use judge::{BinaryPackage, CapOp, Capability, PackageFile};
pub(crate) use judge::{
    CO_OWNED_IDENTITY_UNKNOWN, CellVerdict, Parsed, ParsedCaps, ProviderLookup, TargetIndex,
    TextForms, TouchNames, arch_in_cell, cap_names, co_installability_text_touch, co_installable,
    conditional_trigger_absent, conditional_trigger_definite, foreign_arch, group_providers,
    identity_names, malformed_identity, normalized_path, otherproviders_inner, parse_pkg,
    parsed_view, requirement_satisfied,
};
pub use judge::{
    RepoCell, RepoCellMapping, SnapshotCache, SnapshotChecksum, SnapshotIdentity, SnapshotSource,
    SourceIdentity, installcheck_outcome, installcheck_outcome_if_cached,
};
pub use judge::{snapshot_bound, unknown_only_co_owned_identity};
pub(crate) use snapshot::{cap_text, judge_cell, judge_cell_pinned};

#[cfg(test)]
mod tests;

#[cfg(test)]
pub(crate) use judge::{
    MAX_CACHED_SNAPSHOTS, cap_text_forms, installcheck_outcome_if_cached_with_cache,
    installcheck_outcome_with_cache,
};
