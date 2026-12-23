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
//! duplicate proven on partial evidence still fails — partial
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
use std::collections::BTreeSet;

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
    if arch.is_empty() || arch == "src" || arch == "nosrc" {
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

/// Whether two architectures collide in one repository view: the
/// same arch, either side `noarch` (a noarch binary is
/// installable on every arch, so it shadows and is shadowed by
/// an arch binary of the same name), or a compat arch inside its
/// host arch's repository view (`i586`/`i686` binaries are
/// installable on `x86_64`, `armv6l`/`armv7l` on `aarch64`), so
/// a compat-arch binary and a host-arch binary of the same name
/// shadow each other there.
/// The host arch a compat arch is installable on, when
/// `arch` is one: `i586`/`i686` on `x86_64`,
/// `armv6l`/`armv7l` on `aarch64`. The one compat table
/// the duplicated-binaries and installcheck legs share.
pub(crate) fn compat_host(arch: &str) -> Option<&'static str> {
    match arch {
        "i586" | "i686" => Some("x86_64"),
        "armv6l" | "armv7l" => Some("aarch64"),
        _ => None,
    }
}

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
    if source.is_empty() || source.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return false;
    }
    match source.split_once(':') {
        None => true,
        Some((base, flavor)) => !base.is_empty() && !flavor.is_empty() && !flavor.contains(':'),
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
    // A candidate binary with a malformed name or arch
    // (empty, whitespace or control characters) cannot be
    // judged colliding or not, however it was constructed:
    // Unknown, never a non-colliding Pass.
    if candidate.binaries.iter().any(|binary| {
        binary.name.is_empty()
            || binary.arch.is_empty()
            || binary
                .name
                .chars()
                .chain(binary.arch.chars())
                .any(|c| c.is_whitespace() || c.is_control())
    }) {
        return CheckOutcome::Unknown {
            reason: "candidate binary set carries a malformed binary name or arch".to_string(),
        };
    }
    let rows: &[PublishedBinaryRow] = match listing {
        RepoListing::Complete(rows) | RepoListing::Partial(rows) => rows,
        RepoListing::Unread => {
            return CheckOutcome::Unknown {
                reason: "target repository listing was not read, so duplicated binaries cannot be ruled out".to_string(),
            };
        }
    };
    let own: BTreeSet<&str> = own_sources.iter().map(|s| source_base(s)).collect();
    let mut duplicates: BTreeSet<String> = BTreeSet::new();
    let mut unattributed = false;
    for binary in &candidate.binaries {
        for row in rows {
            // Source rows are not installable binaries and never
            // collide; a row with no arch, or a malformed
            // (whitespace/control-bearing) arch, cannot be
            // judged colliding or not, so it is unattributed
            // evidence, never a foreign arch that cannot
            // collide.
            if row.name != binary.name || row.arch == "src" || row.arch == "nosrc" {
                continue;
            }
            if row.arch.is_empty()
                || row
                    .arch
                    .chars()
                    .any(|c| c.is_whitespace() || c.is_control())
            {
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
                    duplicates.insert(format!(
                        "{} ({}) also produced by {}",
                        strip_newlines(&binary.name),
                        strip_newlines(&binary.arch),
                        strip_newlines(source)
                    ));
                }
                Some(_) | None => unattributed = true,
            }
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
