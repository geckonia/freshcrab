//! The duplicated-binaries gate leg: two source packages
//! producing the same binary name for one architecture in one
//! repository break repository consistency — the published repo
//! can carry only one of them, so the other source's build is
//! silently shadowed. Proper checks this in staging
//! (installchecker duplicated binaries); this leg judges the
//! candidate's own binaries against the target repository's
//! published listing before filing.
//!
//! The judge is pure: the worker reads the candidate binaries
//! from the branch build and the published rows for those names
//! from the target repository, and this module decides. Every
//! gap reads Unknown, never Pass: an unread or partial listing,
//! an incomplete candidate set (a judged cell that did not
//! succeed, an unparsable RPM file name), a published row with
//! no source attribution, or no candidate binaries at all. A
//! malformed name or arch spelling (empty, whitespace or
//! control characters; a source arch on a candidate binary)
//! is unattributed evidence where it touches a candidate
//! name, never a non-matching or foreign spelling that
//! proves green. Own evidence is judged as slots
//! against the colliding sources globally, across
//! binaries and arches: a well-formed own source covers
//! itself, a malformed spelling covers only the source
//! it collapses to, and each spelling collapsing to
//! nothing (or no own source at all, as one slot) covers
//! any one source. Colliding sources the slots cannot
//! cover prove a duplicate; coverable ones are
//! unattributed, never a proven duplicate. A duplicate
//! proven on partial evidence still fails - partial
//! evidence can prove red, it just cannot prove green.
//!
//! Scope stated plainly: the listing is the target project's
//! `standard` repository published index, judged per binary
//! name the candidate produces. A binary another source
//! produces that the candidate does not produce is not this
//! submission's duplicate and is not judged. There is no
//! allowlist in this slice: a proven duplicate reddens the run
//! and surfaces for a human decision instead of filing silently.

use crate::gates::CheckOutcome;
use crate::notify::strip_newlines;
use std::collections::{BTreeMap, BTreeSet};

/// One binary the candidate build produced, by name and arch.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct CandidateBinary {
    /// The binary (RPM) name, e.g. `libfoo1`.
    pub name: String,
    /// The architecture it was built for (`noarch` included).
    pub arch: String,
}

/// The candidate binary set read from the branch build.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CandidateBinaries {
    /// Every binary the succeeded cells produced, deduplicated.
    pub binaries: Vec<CandidateBinary>,
    /// True when every judged cell succeeded and every RPM file
    /// name parsed: the set is the candidate's whole output.
    /// False leaves the leg Unknown unless a duplicate is
    /// already proven on the partial set.
    pub complete: bool,
}

/// One published binary row from the target repository listing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublishedBinaryRow {
    /// The binary name.
    pub name: String,
    /// The architecture it is published for.
    pub arch: String,
    /// The source package it was built from, when the listing
    /// row carries it. `None` is unattributed evidence: the row
    /// cannot be judged own-or-foreign, so the leg reads
    /// Unknown rather than guessing.
    pub source: Option<String>,
}

/// The target repository listing evidence for the candidate's
/// binary names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RepoListing {
    /// Every candidate name was read completely.
    Complete(Vec<PublishedBinaryRow>),
    /// Some candidate names were read, then a read failed: the
    /// rows are real but the listing is partial.
    Partial(Vec<PublishedBinaryRow>),
    /// No listing was read at all.
    Unread,
}

/// Whether a binary name is malformed evidence: empty, or
/// carrying whitespace or a control character. No RPM name
/// or arch carries either, so a spelling that does cannot
/// be matched or excluded by exact comparison. Both gate
/// judges share this one validation: malformed identity
/// reads Unknown where it touches the candidate, never as
/// a non-matching or foreign spelling that proves green.
pub(crate) fn malformed_name(name: &str) -> bool {
    name.is_empty() || name.chars().any(|c| c.is_whitespace() || c.is_control())
}

/// Whether a binary name is malformed evidence: a
/// [`malformed_name`], or carrying a character outside the
/// RPM name charset (alphanumerics and `-._+~`). A spelling
/// like `f/oo` is not a different package name; it is
/// malformed evidence collapsing to `foo`.
pub(crate) fn malformed_binary_name(name: &str) -> bool {
    malformed_name(name)
        || !name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "-._+~".contains(c))
}

/// Whether an arch spelling is malformed evidence: empty,
/// or carrying a character outside the arch charset
/// (lowercase alphanumerics and `_`). A case or
/// punctuation variant of a real arch (`X86_64`, `x86-64`)
/// is malformed evidence, not a foreign arch. A
/// well-formed foreign or source arch is not malformed;
/// it is judged by the arch rules of each leg.
pub(crate) fn malformed_arch(arch: &str) -> bool {
    arch.is_empty()
        || !arch
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
}

/// Whether an arch spelling cannot name a binary at all:
/// malformed, or a source arch (`src`/`nosrc`). Where a
/// binary arch is required - a candidate binary, a judged
/// cell - this reads Unknown.
pub(crate) fn malformed_binary_arch(arch: &str) -> bool {
    malformed_arch(arch) || matches!(arch, "src" | "nosrc")
}

/// A name with every character outside the RPM name
/// charset removed: the name a malformed spelling
/// collapses to. A malformed row or survivor name
/// collapsing to a candidate name touches that candidate;
/// one collapsing to nothing cannot be ruled unrelated
/// where the listing is scoped to the candidate names.
pub(crate) fn normalized_name(name: &str) -> String {
    name.chars()
        .filter(|c| c.is_ascii_alphanumeric() || "-._+~".contains(*c))
        .collect()
}

/// Parse one RPM file name (`libfoo1-1.2-3.x86_64.rpm`) into its
/// binary name and arch. Version and release are the last two
/// hyphen segments (neither carries a hyphen in RPM), the arch
/// is the final dot segment. `None` for a non-RPM artifact, a
/// source RPM, or a name that does not carry the full shape —
/// the caller reads that as incomplete candidate evidence, never
/// as a binary to skip silently.
pub fn parse_rpm_file_name(file_name: &str) -> Option<CandidateBinary> {
    // No RPM name, version, release or arch carries
    // whitespace or a control character; a spelling that
    // does (`foo bar-1-1.x86_64.rpm`, `foo-1-1. x86_64.rpm`)
    // is malformed evidence, never a candidate binary whose
    // padded arch then reads as non-colliding.
    if file_name
        .chars()
        .any(|c| c.is_whitespace() || c.is_control())
    {
        return None;
    }
    let stem = file_name.strip_suffix(".rpm")?;
    let (name_version_release, arch) = stem.rsplit_once('.')?;
    if malformed_binary_arch(arch) {
        return None;
    }
    let (name_version, release) = name_version_release.rsplit_once('-')?;
    if release.is_empty() {
        return None;
    }
    let (name, version) = name_version.rsplit_once('-')?;
    if name.is_empty() || version.is_empty() {
        return None;
    }
    Some(CandidateBinary {
        name: name.to_string(),
        arch: arch.to_string(),
    })
}

/// The host arch a compat arch is installable on, when
/// `arch` is one: the x86 32-bit spellings
/// (`i386`/`i486`/`i586`/`i686`, as the gate arch table
/// recognizes them) on `x86_64`, the armv6/armv7 soft-
/// and hard-float spellings on `aarch64`. The one compat
/// table the duplicated-binaries and installcheck legs
/// share.
pub(crate) fn compat_host(arch: &str) -> Option<&'static str> {
    match arch {
        "i386" | "i486" | "i586" | "i686" => Some("x86_64"),
        // The hard-float spellings are the same compat
        // arches the gate's arch table recognizes
        // (`armv7hl` as `armv7l`): a row spelled either
        // way collides on aarch64.
        "armv6l" | "armv6hl" | "armv7l" | "armv7hl" => Some("aarch64"),
        _ => None,
    }
}

/// Whether two architectures collide in one repository
/// view: the same arch, either side `noarch` (a noarch
/// binary is installable on every arch, so it shadows
/// and is shadowed by an arch binary of the same name),
/// or a compat arch inside its host arch's repository
/// view, so a compat-arch binary and a host-arch binary
/// of the same name shadow each other there.
fn arches_collide(a: &str, b: &str) -> bool {
    a == b
        || a == "noarch"
        || b == "noarch"
        || compat_host(a) == Some(b)
        || compat_host(b) == Some(a)
        || (compat_host(a).is_some() && compat_host(a) == compat_host(b))
}

/// The base source name of a listing source: a multibuild flavor
/// travels as `package:flavor` and is the same source as
/// `package`.
fn source_base(source: &str) -> &str {
    match source.split_once(':') {
        Some((base, _flavor)) => base,
        _ => source,
    }
}

/// Whether a listing source attribution is a well-formed source
/// name: a plain package name, or `package:flavor` with both
/// sides non-empty and no further colon. A malformed attribution
/// (`foo:`, `:flavor`, `foo::bar`, whitespace or control
/// characters) establishes neither the own source nor a distinct
/// foreign one — `foo:` beside candidate `foo` does not prove a
/// second producer — so the row is unattributed evidence and
/// reads Unknown unless a separate well-formed row proves the
/// duplicate.
fn well_formed_source(source: &str) -> bool {
    match source.split_once(':') {
        None => !malformed_binary_name(source),
        Some((base, flavor)) => {
            !malformed_binary_name(base) && !malformed_binary_name(flavor) && !flavor.contains(':')
        }
    }
}

/// The `duplicated-binaries` outcome. `own_sources` names the
/// candidate's own source in the target repository — the target
/// package name only, never its devel or branch spelling, which
/// in the target repository would be a different source: a
/// published row from it is the candidate's own previous build,
/// never a duplicate. A row from any other
/// source with a colliding name and arch is a proven duplicate
/// and fails, naming binary, arch and the other source.
pub fn duplicated_binaries_outcome(
    own_sources: &[String],
    candidate: Option<&CandidateBinaries>,
    listing: &RepoListing,
) -> CheckOutcome {
    let Some(candidate) = candidate else {
        return CheckOutcome::Unknown {
            reason: "candidate binaries were not read, so the duplicated-binaries comparison did not run".to_string(),
        };
    };
    if candidate.binaries.is_empty() {
        return CheckOutcome::Unknown {
            reason: "candidate build produced no binaries to judge for duplicates".to_string(),
        };
    }
    // A candidate binary with a malformed name, or an arch
    // that cannot name a binary (empty, whitespace or
    // control characters, or a source arch), cannot be
    // judged colliding or not, however it was constructed.
    // It is skipped and carried as incompleteness, never an
    // early Unknown: a well-formed sibling can still prove
    // a collision, and a proven duplicate dominates. With
    // no proven duplicate the malformed row reads Unknown,
    // never a non-colliding Pass.
    let malformed_candidate = candidate
        .binaries
        .iter()
        .any(|binary| malformed_binary_name(&binary.name) || malformed_binary_arch(&binary.arch));
    let rows: &[PublishedBinaryRow] = match listing {
        RepoListing::Complete(rows) | RepoListing::Partial(rows) => rows,
        RepoListing::Unread => {
            return CheckOutcome::Unknown {
                reason: "target repository listing was not read, so duplicated binaries cannot be ruled out".to_string(),
            };
        }
    };
    // Only a well-formed own-source spelling proves a row
    // own. The remaining own evidence is slots judged
    // against the colliding sources globally below: a
    // malformed spelling covers only the source it
    // collapses to, and each spelling collapsing to
    // nothing (or an empty own-source list, as one slot)
    // covers any one source.
    let own: BTreeSet<&str> = own_sources
        .iter()
        .filter(|s| well_formed_source(s))
        .map(|s| source_base(s))
        .collect();
    let malformed_own: BTreeSet<String> = own_sources
        .iter()
        .filter(|s| !well_formed_source(s))
        .map(|s| normalized_name(source_base(s)))
        .filter(|s| !s.is_empty())
        .collect();
    let unread_slots = if own_sources.is_empty() {
        1
    } else {
        own_sources
            .iter()
            .filter(|s| !well_formed_source(s) && normalized_name(source_base(s)).is_empty())
            .count()
    };
    // Colliding well-formed sources the well-formed own
    // sources do not cover, by source base across every
    // candidate binary and arch: the same source on two
    // binaries is one source for the slots to cover, and
    // distinct sources on different binaries meet here
    // however the own evidence is spelled.
    type CollidingEntries = BTreeSet<(String, String, String)>;
    let mut colliding: BTreeMap<String, CollidingEntries> = BTreeMap::new();
    let mut unattributed = false;
    for binary in candidate.binaries.iter().filter(|binary| {
        !malformed_binary_name(&binary.name) && !malformed_binary_arch(&binary.arch)
    }) {
        for row in rows {
            // A row whose name is a malformed spelling
            // collapsing to the candidate name, or to no
            // name at all in a listing scoped to the
            // candidate names, is unattributed evidence:
            // exact comparison cannot rule it non-colliding,
            // and its arch field establishes no exclusion
            // either. A malformed spelling of a name the
            // candidate does not produce is out of scope.
            if malformed_binary_name(&row.name) {
                let normalized = normalized_name(&row.name);
                if normalized.is_empty() || normalized == binary.name {
                    unattributed = true;
                }
                continue;
            }
            // Source rows are not installable binaries and never
            // collide; a row with a malformed arch cannot be
            // judged colliding or not, so it is unattributed
            // evidence, never a foreign arch that cannot
            // collide.
            if row.name != binary.name || row.arch == "src" || row.arch == "nosrc" {
                continue;
            }
            if malformed_arch(&row.arch) {
                unattributed = true;
                continue;
            }
            if !arches_collide(&row.arch, &binary.arch) {
                continue;
            }
            match &row.source {
                Some(source) if well_formed_source(source) && own.contains(source_base(source)) => {
                }
                Some(source) if well_formed_source(source) => {
                    colliding
                        .entry(source_base(source).to_string())
                        .or_default()
                        .insert((binary.name.clone(), binary.arch.clone(), source.clone()));
                    unattributed = true;
                }
                Some(_) | None => unattributed = true,
            }
        }
    }
    // Cover the colliding sources with the own slots: a
    // malformed spelling covers the source it collapses
    // to, each unread slot covers any one of the rest.
    // What cannot be covered is a proven duplicate - each
    // source on its own when no unread slot could name
    // it, collectively when the unread slots run out.
    let uncovered: Vec<(&String, &CollidingEntries)> = colliding
        .iter()
        .filter(|(source, _)| !malformed_own.contains(source.as_str()))
        .collect();
    let mut duplicates: BTreeSet<String> = BTreeSet::new();
    if uncovered.len() > unread_slots {
        if unread_slots == 0 {
            for (_, entries) in &uncovered {
                for (name, arch, source) in *entries {
                    duplicates.insert(format!(
                        "{} ({}) also produced by {}",
                        strip_newlines(name),
                        strip_newlines(arch),
                        strip_newlines(source)
                    ));
                }
            }
        } else {
            let binaries: BTreeSet<String> = uncovered
                .iter()
                .flat_map(|(_, entries)| entries.iter())
                .map(|(name, arch, _)| {
                    format!("{} ({})", strip_newlines(name), strip_newlines(arch))
                })
                .collect();
            duplicates.insert(format!(
                "{} also produced by multiple sources ({})",
                binaries.into_iter().collect::<Vec<_>>().join(", "),
                uncovered
                    .iter()
                    .map(|(source, _)| strip_newlines(source))
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
        }
    }
    if !duplicates.is_empty() {
        return CheckOutcome::Fail {
            reason: format!(
                "duplicated binaries in the target repository: {}",
                duplicates.into_iter().collect::<Vec<_>>().join(", ")
            ),
        };
    }
    if malformed_candidate {
        return CheckOutcome::Unknown {
            reason: "candidate binary set carries a malformed binary name or arch".to_string(),
        };
    }
    if unattributed {
        return CheckOutcome::Unknown {
            reason:
                "target repository listing carries a colliding binary with no source attribution"
                    .to_string(),
        };
    }
    if !candidate.complete {
        return CheckOutcome::Unknown {
            reason: "candidate binary set is incomplete (a judged cell did not succeed or an RPM name did not parse)".to_string(),
        };
    }
    if matches!(listing, RepoListing::Partial(_)) {
        return CheckOutcome::Unknown {
            reason:
                "target repository listing is partial, so duplicated binaries cannot be ruled out"
                    .to_string(),
        };
    }
    CheckOutcome::Pass
}

#[cfg(test)]
mod tests {
    use super::*;

    fn candidate(binaries: &[(&str, &str)], complete: bool) -> CandidateBinaries {
        CandidateBinaries {
            binaries: binaries
                .iter()
                .map(|(name, arch)| CandidateBinary {
                    name: name.to_string(),
                    arch: arch.to_string(),
                })
                .collect(),
            complete,
        }
    }

    fn row(name: &str, arch: &str, source: Option<&str>) -> PublishedBinaryRow {
        PublishedBinaryRow {
            name: name.to_string(),
            arch: arch.to_string(),
            source: source.map(str::to_string),
        }
    }

    fn own() -> Vec<String> {
        vec!["foo".to_string()]
    }

    #[test]
    fn own_previous_build_passes_foreign_source_fails() {
        let cand = candidate(&[("foo", "x86_64"), ("libfoo1", "x86_64")], true);
        let listing = RepoListing::Complete(vec![
            row("foo", "x86_64", Some("foo")),
            row("libfoo1", "x86_64", Some("foo")),
        ]);
        assert_eq!(
            duplicated_binaries_outcome(&own(), Some(&cand), &listing),
            CheckOutcome::Pass
        );
        let listing = RepoListing::Complete(vec![
            row("foo", "x86_64", Some("foo")),
            row("libfoo1", "x86_64", Some("bar")),
        ]);
        let outcome = duplicated_binaries_outcome(&own(), Some(&cand), &listing);
        assert!(matches!(outcome, CheckOutcome::Fail { .. }), "{outcome:?}");
        let CheckOutcome::Fail { reason } = outcome else {
            unreachable!()
        };
        assert!(reason.contains("libfoo1"), "{reason}");
        assert!(reason.contains("bar"), "{reason}");
    }

    #[test]
    fn malformed_candidate_does_not_hide_a_proven_duplicate() {
        // One malformed candidate row is incompleteness, not
        // an early Unknown: a well-formed sibling colliding
        // with a foreign source still proves the duplicate.
        let cand = candidate(&[("bad name", "x86_64"), ("foo", "x86_64")], true);
        let listing = RepoListing::Complete(vec![row("foo", "x86_64", Some("bar"))]);
        assert!(matches!(
            duplicated_binaries_outcome(&own(), Some(&cand), &listing),
            CheckOutcome::Fail { .. }
        ));
        // Beside no proven duplicate the malformed row still
        // reads Unknown, never Pass.
        let listing = RepoListing::Complete(vec![row("foo", "x86_64", Some("foo"))]);
        assert!(matches!(
            duplicated_binaries_outcome(&own(), Some(&cand), &listing),
            CheckOutcome::Unknown { .. }
        ));
        // A malformed arch arm behaves the same.
        let cand = candidate(&[("foo", "x86 64"), ("libfoo1", "x86_64")], true);
        let listing = RepoListing::Complete(vec![row("libfoo1", "x86_64", Some("bar"))]);
        assert!(matches!(
            duplicated_binaries_outcome(&own(), Some(&cand), &listing),
            CheckOutcome::Fail { .. }
        ));
    }

    #[test]
    fn x86_compat_arches_collide_with_x86_64_both_directions() {
        for compat in ["i386", "i486", "i586", "i686"] {
            let cand = candidate(&[("foo", "x86_64")], true);
            let listing = RepoListing::Complete(vec![row("foo", compat, Some("bar"))]);
            assert!(
                matches!(
                    duplicated_binaries_outcome(&own(), Some(&cand), &listing),
                    CheckOutcome::Fail { .. }
                ),
                "{compat} row against x86_64 candidate"
            );
            let cand = candidate(&[("foo", compat)], true);
            let listing = RepoListing::Complete(vec![row("foo", "x86_64", Some("bar"))]);
            assert!(
                matches!(
                    duplicated_binaries_outcome(&own(), Some(&cand), &listing),
                    CheckOutcome::Fail { .. }
                ),
                "{compat} candidate against x86_64 row"
            );
        }
    }

    #[test]
    fn hard_float_compat_arches_collide_with_aarch64_both_directions() {
        for compat in ["armv7hl", "armv6hl"] {
            let cand = candidate(&[("foo", "aarch64")], true);
            let listing = RepoListing::Complete(vec![row("foo", compat, Some("bar"))]);
            assert!(
                matches!(
                    duplicated_binaries_outcome(&own(), Some(&cand), &listing),
                    CheckOutcome::Fail { .. }
                ),
                "{compat} row against aarch64 candidate"
            );
            let cand = candidate(&[("foo", compat)], true);
            let listing = RepoListing::Complete(vec![row("foo", "aarch64", Some("bar"))]);
            assert!(
                matches!(
                    duplicated_binaries_outcome(&own(), Some(&cand), &listing),
                    CheckOutcome::Fail { .. }
                ),
                "{compat} candidate against aarch64 row"
            );
        }
    }

    #[test]
    fn arch_rules_noarch_collides_foreign_arch_does_not() {
        let cand = candidate(&[("foo-data", "noarch"), ("foo", "x86_64")], true);
        // Same name on a foreign arch from another source: no
        // collision in either arch view.
        let listing = RepoListing::Complete(vec![row("foo", "aarch64", Some("bar"))]);
        assert_eq!(
            duplicated_binaries_outcome(&own(), Some(&cand), &listing),
            CheckOutcome::Pass
        );
        // A noarch candidate collides with an arch row, and an
        // arch candidate with a noarch row.
        let listing = RepoListing::Complete(vec![row("foo-data", "x86_64", Some("bar"))]);
        assert!(matches!(
            duplicated_binaries_outcome(&own(), Some(&cand), &listing),
            CheckOutcome::Fail { .. }
        ));
        let listing = RepoListing::Complete(vec![row("foo", "noarch", Some("bar"))]);
        assert!(matches!(
            duplicated_binaries_outcome(&own(), Some(&cand), &listing),
            CheckOutcome::Fail { .. }
        ));
    }

    #[test]
    fn flavor_source_is_own_and_new_package_passes() {
        let cand = candidate(&[("foo", "x86_64")], true);
        let listing = RepoListing::Complete(vec![row("foo", "x86_64", Some("foo:bootstrap"))]);
        assert_eq!(
            duplicated_binaries_outcome(&own(), Some(&cand), &listing),
            CheckOutcome::Pass
        );
        // Complete empty listing: a new package duplicates
        // nothing.
        assert_eq!(
            duplicated_binaries_outcome(&own(), Some(&cand), &RepoListing::Complete(vec![])),
            CheckOutcome::Pass
        );
    }

    #[test]
    fn partial_evidence_is_unknown_never_pass_but_proven_duplicate_fails() {
        let cand = candidate(&[("foo", "x86_64")], true);
        for listing in [RepoListing::Unread, RepoListing::Partial(vec![])] {
            assert!(matches!(
                duplicated_binaries_outcome(&own(), Some(&cand), &listing),
                CheckOutcome::Unknown { .. }
            ));
        }
        // Duplicate proven on a partial listing still fails.
        let listing = RepoListing::Partial(vec![row("foo", "x86_64", Some("bar"))]);
        assert!(matches!(
            duplicated_binaries_outcome(&own(), Some(&cand), &listing),
            CheckOutcome::Fail { .. }
        ));
        // Incomplete candidate set: Unknown without a proven
        // duplicate, Fail with one.
        let incomplete = candidate(&[("foo", "x86_64")], false);
        assert!(matches!(
            duplicated_binaries_outcome(&own(), Some(&incomplete), &RepoListing::Complete(vec![])),
            CheckOutcome::Unknown { .. }
        ));
        let listing = RepoListing::Complete(vec![row("foo", "x86_64", Some("bar"))]);
        assert!(matches!(
            duplicated_binaries_outcome(&own(), Some(&incomplete), &listing),
            CheckOutcome::Fail { .. }
        ));
        // Unattributed colliding row, unread candidate, empty
        // candidate: all Unknown.
        let listing = RepoListing::Complete(vec![row("foo", "x86_64", None)]);
        assert!(matches!(
            duplicated_binaries_outcome(&own(), Some(&cand), &listing),
            CheckOutcome::Unknown { .. }
        ));
        assert!(matches!(
            duplicated_binaries_outcome(&own(), None, &RepoListing::Complete(vec![])),
            CheckOutcome::Unknown { .. }
        ));
        let empty = candidate(&[], true);
        assert!(matches!(
            duplicated_binaries_outcome(&own(), Some(&empty), &RepoListing::Complete(vec![])),
            CheckOutcome::Unknown { .. }
        ));
    }

    #[test]
    fn compat_arch_and_source_rows_judged() {
        let cand = candidate(&[("foo", "x86_64"), ("bar", "aarch64")], true);
        // Compat-arch foreign rows collide in the host view.
        for row_arch in ["i586", "i686"] {
            let listing = RepoListing::Complete(vec![row("foo", row_arch, Some("other"))]);
            assert!(
                matches!(
                    duplicated_binaries_outcome(&own(), Some(&cand), &listing),
                    CheckOutcome::Fail { .. }
                ),
                "{row_arch}"
            );
        }
        // Compat-vs-compat in one host view also collides.
        let cand32 = candidate(&[("foo", "i586")], true);
        let listing = RepoListing::Complete(vec![row("foo", "i686", Some("other"))]);
        assert!(matches!(
            duplicated_binaries_outcome(&own(), Some(&cand32), &listing),
            CheckOutcome::Fail { .. }
        ));
        // A malformed attribution establishes neither own nor a
        // distinct foreign producer: Unknown, never Fail, and
        // never Pass. A separate well-formed foreign row beside
        // it still proves the duplicate.
        for malformed in ["foo:", ":flavor", "foo::bar", "foo bar", " foo"] {
            let listing = RepoListing::Complete(vec![row("foo", "x86_64", Some(malformed))]);
            assert!(
                matches!(
                    duplicated_binaries_outcome(&own(), Some(&cand), &listing),
                    CheckOutcome::Unknown { .. }
                ),
                "{malformed:?}"
            );
        }
        let listing = RepoListing::Complete(vec![
            row("foo", "x86_64", Some("foo:")),
            row("foo", "x86_64", Some("other")),
        ]);
        assert!(matches!(
            duplicated_binaries_outcome(&own(), Some(&cand), &listing),
            CheckOutcome::Fail { .. }
        ));
        let listing = RepoListing::Complete(vec![row("bar", "armv7l", Some("other"))]);
        assert!(matches!(
            duplicated_binaries_outcome(&own(), Some(&cand), &listing),
            CheckOutcome::Fail { .. }
        ));
        // Source rows never collide, even foreign or
        // unattributed; empty source/arch is unattributed.
        let listing = RepoListing::Complete(vec![
            row("foo", "src", Some("other")),
            row("foo", "nosrc", None),
        ]);
        assert_eq!(
            duplicated_binaries_outcome(&own(), Some(&cand), &listing),
            CheckOutcome::Pass
        );
        for bad in [
            row("foo", "x86_64", Some("")),
            row("foo", "", Some("other")),
            // A whitespace-bearing row arch is malformed
            // evidence, not a foreign arch that cannot collide.
            row("foo", " x86_64", Some("other")),
            row("foo", "x86_64 ", Some("other")),
        ] {
            let listing = RepoListing::Complete(vec![bad]);
            assert!(matches!(
                duplicated_binaries_outcome(&own(), Some(&cand), &listing),
                CheckOutcome::Unknown { .. }
            ));
        }
    }

    #[test]
    fn malformed_row_name_and_candidate_source_arch_are_unknown() {
        let cand = candidate(&[("foo", "x86_64")], true);
        // A published row whose name is a malformed spelling
        // of the candidate name (padded, split, control
        // bearing) or carries no name at all is unattributed
        // evidence in a listing scoped to the candidate
        // names: Unknown, never a non-matching Pass. The
        // arch field does not rescue it - a foreign or
        // source arch beside a malformed name establishes
        // no exclusion either.
        for bad_name in ["foo ", " foo", "f oo", "foo\u{1}", "", "   "] {
            for arch in ["x86_64", "aarch64", "src"] {
                let listing = RepoListing::Complete(vec![row(bad_name, arch, Some("other"))]);
                assert!(
                    matches!(
                        duplicated_binaries_outcome(&own(), Some(&cand), &listing),
                        CheckOutcome::Unknown { .. }
                    ),
                    "{bad_name:?} {arch}"
                );
            }
        }
        // A malformed spelling of a name the candidate does
        // not produce is outside the judged scope.
        let listing = RepoListing::Complete(vec![row("bar ", " x86_64", Some("other"))]);
        assert_eq!(
            duplicated_binaries_outcome(&own(), Some(&cand), &listing),
            CheckOutcome::Pass
        );
        // A candidate binary on a source arch is not a
        // binary: the set cannot prove green, beside a
        // foreign row or an empty listing alike.
        for arch in ["src", "nosrc"] {
            let cand = candidate(&[("foo", arch)], true);
            for listing in [
                RepoListing::Complete(vec![row("foo", "x86_64", Some("other"))]),
                RepoListing::Complete(vec![]),
            ] {
                assert!(
                    matches!(
                        duplicated_binaries_outcome(&own(), Some(&cand), &listing),
                        CheckOutcome::Unknown { .. }
                    ),
                    "{arch}"
                );
            }
        }
        // Arch spellings outside the arch charset and
        // binary names outside the RPM name charset are
        // malformed identity, not foreign spellings: a
        // case or punctuation variant of the candidate
        // arch or name cannot prove non-collision.
        for arch in ["X86_64", "x86-64", "SRC"] {
            let cand = candidate(&[("foo", arch)], true);
            assert!(
                matches!(
                    duplicated_binaries_outcome(
                        &own(),
                        Some(&cand),
                        &RepoListing::Complete(vec![])
                    ),
                    CheckOutcome::Unknown { .. }
                ),
                "{arch}"
            );
            let listing = RepoListing::Complete(vec![row("foo", arch, Some("other"))]);
            assert!(
                matches!(
                    duplicated_binaries_outcome(
                        &own(),
                        Some(&candidate(&[("foo", "x86_64")], true)),
                        &listing
                    ),
                    CheckOutcome::Unknown { .. }
                ),
                "row {arch}"
            );
        }
        let cand = candidate(&[("foo/bar", "x86_64")], true);
        assert!(matches!(
            duplicated_binaries_outcome(&own(), Some(&cand), &RepoListing::Complete(vec![])),
            CheckOutcome::Unknown { .. }
        ));
        let listing = RepoListing::Complete(vec![row("f/oo", "x86_64", Some("other"))]);
        assert!(matches!(
            duplicated_binaries_outcome(
                &own(),
                Some(&candidate(&[("foo", "x86_64")], true)),
                &listing
            ),
            CheckOutcome::Unknown { .. }
        ));
        // Control characters in a candidate name or arch
        // are malformed identity, like whitespace.
        for (name, arch) in [("foo\u{1}", "x86_64"), ("foo", "x86_64\u{1}")] {
            let cand = candidate(&[(name, arch)], true);
            assert!(matches!(
                duplicated_binaries_outcome(&own(), Some(&cand), &RepoListing::Complete(vec![])),
                CheckOutcome::Unknown { .. }
            ));
        }
    }

    #[test]
    fn malformed_source_attribution_spelling_is_unattributed() {
        // A source attribution outside the RPM name charset
        // collapsing to the own source establishes neither
        // own nor a distinct foreign producer.
        let cand = candidate(&[("foo", "x86_64")], true);
        for source in ["f/oo", "foo:bar/baz", "foo::bar"] {
            let listing = RepoListing::Complete(vec![row("foo", "x86_64", Some(source))]);
            let outcome = duplicated_binaries_outcome(&own(), Some(&cand), &listing);
            assert!(
                matches!(outcome, CheckOutcome::Unknown { .. }),
                "{source:?}: {outcome:?}"
            );
        }
        // A malformed own-source spelling collapsing to the
        // row source does not prove the row foreign; a row
        // from a plainly different source still duplicates.
        for own_source in ["foo ", "f/oo", "foo::bar"] {
            let listing = RepoListing::Complete(vec![row("foo", "x86_64", Some("foo"))]);
            let outcome =
                duplicated_binaries_outcome(&[own_source.to_string()], Some(&cand), &listing);
            assert!(
                matches!(outcome, CheckOutcome::Unknown { .. }),
                "{own_source:?}: {outcome:?}"
            );
            let listing = RepoListing::Complete(vec![row("foo", "x86_64", Some("bar"))]);
            let outcome =
                duplicated_binaries_outcome(&[own_source.to_string()], Some(&cand), &listing);
            assert!(
                matches!(outcome, CheckOutcome::Fail { .. }),
                "{own_source:?}: {outcome:?}"
            );
        }
    }

    #[test]
    fn empty_or_malformed_empty_own_source_never_proves_duplicate() {
        // An own-source spelling collapsing to nothing, or
        // no own source at all, is unread own evidence: a
        // single colliding well-formed row is unattributed
        // Unknown, never a proven duplicate naming the
        // candidate's own source as the other producer.
        let cand = candidate(&[("foo", "x86_64")], true);
        for own_sources in [
            vec!["".to_string()],
            vec![" ".to_string()],
            vec!["///".to_string()],
            vec![":foo".to_string()],
            vec![],
        ] {
            for source in ["foo", "bar"] {
                let listing = RepoListing::Complete(vec![row("foo", "x86_64", Some(source))]);
                let outcome = duplicated_binaries_outcome(&own_sources, Some(&cand), &listing);
                assert!(
                    matches!(outcome, CheckOutcome::Unknown { .. }),
                    "{own_sources:?} {source}: {outcome:?}"
                );
            }
            // Two distinct colliding sources prove a
            // duplicate whatever the unread own source is:
            // at most one of them can be own.
            let listing = RepoListing::Complete(vec![
                row("foo", "x86_64", Some("foo")),
                row("foo", "x86_64", Some("bar")),
            ]);
            let outcome = duplicated_binaries_outcome(&own_sources, Some(&cand), &listing);
            assert!(
                matches!(outcome, CheckOutcome::Fail { .. }),
                "{own_sources:?}: {outcome:?}"
            );
            // No colliding row proves green on a complete
            // listing whatever the own evidence is.
            let listing = RepoListing::Complete(vec![row("bar", "x86_64", Some("bar"))]);
            assert_eq!(
                duplicated_binaries_outcome(&own_sources, Some(&cand), &listing),
                CheckOutcome::Pass,
                "{own_sources:?}"
            );
        }
        // A well-formed own source beside an empty spelling:
        // the own row passes, one other source is
        // unattributed, two other sources prove a duplicate.
        let own_sources = vec!["foo".to_string(), "".to_string()];
        let listing = RepoListing::Complete(vec![row("foo", "x86_64", Some("foo"))]);
        assert_eq!(
            duplicated_binaries_outcome(&own_sources, Some(&cand), &listing),
            CheckOutcome::Pass
        );
        let listing = RepoListing::Complete(vec![row("foo", "x86_64", Some("bar"))]);
        assert!(matches!(
            duplicated_binaries_outcome(&own_sources, Some(&cand), &listing),
            CheckOutcome::Unknown { .. }
        ));
        let listing = RepoListing::Complete(vec![
            row("foo", "x86_64", Some("bar")),
            row("foo", "x86_64", Some("baz")),
        ]);
        assert!(matches!(
            duplicated_binaries_outcome(&own_sources, Some(&cand), &listing),
            CheckOutcome::Fail { .. }
        ));
    }

    #[test]
    fn unread_own_source_capacity_is_global_across_binaries() {
        // Own evidence is a set of slots judged against the
        // colliding sources globally, across binaries and
        // arches: a well-formed own source covers itself, a
        // malformed spelling covers only the source it
        // collapses to, and each empty-collapsing spelling
        // (or an empty list as one slot) covers any one
        // source. Colliding sources that cannot be covered
        // prove a duplicate; coverable ones are Unknown.
        let cand = candidate(&[("foo", "x86_64"), ("bar", "x86_64")], true);
        let listing = RepoListing::Complete(vec![
            row("foo", "x86_64", Some("src-a")),
            row("bar", "x86_64", Some("src-b")),
        ]);
        for own_sources in [vec!["".to_string()], vec![]] {
            let outcome = duplicated_binaries_outcome(&own_sources, Some(&cand), &listing);
            assert!(
                matches!(outcome, CheckOutcome::Fail { .. }),
                "{own_sources:?}: {outcome:?}"
            );
        }
        // The same source on both binaries is one source for
        // the one unread slot to cover, flavor spellings
        // included.
        for rows in [
            vec![
                row("foo", "x86_64", Some("src-a")),
                row("bar", "x86_64", Some("src-a")),
            ],
            vec![
                row("foo", "x86_64", Some("src-a:one")),
                row("bar", "x86_64", Some("src-a:two")),
            ],
        ] {
            let outcome = duplicated_binaries_outcome(
                &["".to_string()],
                Some(&cand),
                &RepoListing::Complete(rows),
            );
            assert!(
                matches!(outcome, CheckOutcome::Unknown { .. }),
                "{outcome:?}"
            );
        }
        // Cross-arch, and a well-formed own source beside
        // the unread slot.
        let cand = candidate(&[("foo", "x86_64"), ("foo", "aarch64")], true);
        let listing = RepoListing::Complete(vec![
            row("foo", "x86_64", Some("src-a")),
            row("foo", "aarch64", Some("src-b")),
        ]);
        let outcome = duplicated_binaries_outcome(&["".to_string()], Some(&cand), &listing);
        assert!(matches!(outcome, CheckOutcome::Fail { .. }), "{outcome:?}");
        let cand = candidate(&[("foo", "x86_64"), ("bar", "x86_64")], true);
        let listing = RepoListing::Complete(vec![
            row("foo", "x86_64", Some("src-a")),
            row("bar", "x86_64", Some("src-b")),
        ]);
        let outcome = duplicated_binaries_outcome(
            &["foo".to_string(), "".to_string()],
            Some(&cand),
            &listing,
        );
        assert!(matches!(outcome, CheckOutcome::Fail { .. }), "{outcome:?}");
        // Two unread spellings cover two sources on one
        // binary; a third source proves the duplicate.
        let cand = candidate(&[("foo", "x86_64")], true);
        for own_sources in [
            vec!["".to_string(), " ".to_string()],
            vec!["".to_string(), "///".to_string()],
            vec![" ".to_string(), ":foo".to_string()],
        ] {
            let listing = RepoListing::Complete(vec![
                row("foo", "x86_64", Some("src-a")),
                row("foo", "x86_64", Some("src-b")),
            ]);
            let outcome = duplicated_binaries_outcome(&own_sources, Some(&cand), &listing);
            assert!(
                matches!(outcome, CheckOutcome::Unknown { .. }),
                "{own_sources:?}: {outcome:?}"
            );
            let listing = RepoListing::Complete(vec![
                row("foo", "x86_64", Some("src-a")),
                row("foo", "x86_64", Some("src-b")),
                row("foo", "x86_64", Some("src-c")),
            ]);
            let outcome = duplicated_binaries_outcome(&own_sources, Some(&cand), &listing);
            assert!(
                matches!(outcome, CheckOutcome::Fail { .. }),
                "{own_sources:?}: {outcome:?}"
            );
        }
        // A malformed own spelling beside an unread slot
        // covers its own collapsed source plus one more,
        // and no other pairing.
        let own_sources = vec!["f/oo".to_string(), "".to_string()];
        let listing = RepoListing::Complete(vec![
            row("foo", "x86_64", Some("foo")),
            row("foo", "x86_64", Some("bar")),
        ]);
        let outcome = duplicated_binaries_outcome(&own_sources, Some(&cand), &listing);
        assert!(
            matches!(outcome, CheckOutcome::Unknown { .. }),
            "{outcome:?}"
        );
        for rows in [
            vec![
                row("foo", "x86_64", Some("foo")),
                row("foo", "x86_64", Some("bar")),
                row("foo", "x86_64", Some("baz")),
            ],
            vec![
                row("foo", "x86_64", Some("bar")),
                row("foo", "x86_64", Some("baz")),
            ],
        ] {
            let outcome = duplicated_binaries_outcome(
                &own_sources,
                Some(&cand),
                &RepoListing::Complete(rows),
            );
            assert!(matches!(outcome, CheckOutcome::Fail { .. }), "{outcome:?}");
        }
        // Two malformed spellings cover the two sources they
        // collapse to; a duplicate spelling of one target
        // adds no capacity for another source.
        let listing = RepoListing::Complete(vec![
            row("foo", "x86_64", Some("foo")),
            row("foo", "x86_64", Some("bar")),
        ]);
        let outcome = duplicated_binaries_outcome(
            &["f/oo".to_string(), "b/ar".to_string()],
            Some(&cand),
            &listing,
        );
        assert!(
            matches!(outcome, CheckOutcome::Unknown { .. }),
            "{outcome:?}"
        );
        let outcome = duplicated_binaries_outcome(
            &["f/oo".to_string(), "f;oo".to_string()],
            Some(&cand),
            &listing,
        );
        assert!(matches!(outcome, CheckOutcome::Fail { .. }), "{outcome:?}");
        // Only colliding rows consume capacity: a foreign
        // arch row does not, noarch and compat rows do.
        let listing = RepoListing::Complete(vec![
            row("foo", "x86_64", Some("src-a")),
            row("foo", "aarch64", Some("src-b")),
        ]);
        let outcome = duplicated_binaries_outcome(&["".to_string()], Some(&cand), &listing);
        assert!(
            matches!(outcome, CheckOutcome::Unknown { .. }),
            "{outcome:?}"
        );
        for arch in ["noarch", "i586"] {
            let listing = RepoListing::Complete(vec![
                row("foo", arch, Some("src-a")),
                row("foo", "x86_64", Some("src-b")),
            ]);
            let outcome = duplicated_binaries_outcome(&["".to_string()], Some(&cand), &listing);
            assert!(
                matches!(outcome, CheckOutcome::Fail { .. }),
                "{arch}: {outcome:?}"
            );
        }
        // No colliding row passes whatever the slots are.
        assert_eq!(
            duplicated_binaries_outcome(
                &["".to_string(), " ".to_string()],
                Some(&cand),
                &RepoListing::Complete(vec![row("bar", "x86_64", Some("bar"))]),
            ),
            CheckOutcome::Pass
        );
    }

    #[test]
    fn rpm_file_name_parsing() {
        assert_eq!(
            parse_rpm_file_name("libfoo1-1.2-3.x86_64.rpm"),
            Some(CandidateBinary {
                name: "libfoo1".to_string(),
                arch: "x86_64".to_string()
            })
        );
        assert_eq!(
            parse_rpm_file_name("foo-bar-baz-2.0~rc1-1.1.noarch.rpm"),
            Some(CandidateBinary {
                name: "foo-bar-baz".to_string(),
                arch: "noarch".to_string()
            })
        );
        for bad in [
            "foo-1.0-1.src.rpm",
            "_buildenv",
            "rpmlint.log",
            "foo.rpm",
            "foo-1.0.x86_64.rpm",
            "-1.0-1.x86_64.rpm",
            "foo--1.x86_64.rpm",
            "foo-1.0-.x86_64.rpm",
            "foo-1.0-1.nosrc.rpm",
            "foo-1-1. x86_64.rpm",
            "foo bar-1-1.x86_64.rpm",
            "foo-1 -1.x86_64.rpm",
            "foo-1-1 .x86_64.rpm",
            "foo\t-1-1.x86_64.rpm",
        ] {
            assert_eq!(parse_rpm_file_name(bad), None, "{bad}");
        }
    }
}
