//! Daemon pre-submit gates: the packaging skill's
//! `gate.sh` check list and stamp semantics, reimplemented as
//! daemon-side checks recorded in the single queue store.
//!
//! What transfers is the check list and the exact-tree binding;
//! what does not transfer is the shell / `osc`-CLI / local-state
//! execution shape. The checks run in the daemon (the worker that
//! owns each check records its outcome here); this module defines
//! the checks, evaluates a run into a verdict, and records the
//! verdict against the entry's [`GateStamp`](crate::queue::GateStamp)
//! through the existing `QueueEntry` API (`record_gate_green`,
//! `record_gate_review`, `record_gate_build`, `record_gate_rpms`,
//! `drop_gate_stamp`) — it reimplements none of that. The queue
//! area owns all record fields; this module computes verdicts and
//! the daemon core wires them into the store.
//!
//! Geectl floor: the gate consumes leaves only the required
//! geectl carries — the `changelog validate` target args
//! ([`validate_changelog_snapshots`]) and the `pull-request submit` leaf
//! the pool route files through — so the Cargo requirement is
//! the floor and cargo refuses anything older. An older geectl
//! has no
//! patch-mention check and no submit leaf, and running the gate
//! without them would be a silent coverage loss. The build
//! enforces the floor (the leaves do not exist in older geectl);
//! the runtime capability surface is a geectl item (G-193-1),
//! not this module.
//!
//! The check list is the skill's 15 red-able checks, in `gate.sh`
//! order — `target`, `tracked`, `skill-scripts`, `parse-surface`
//! (a note, never red), `source_validator`, `download_files`, `rpmspec`,
//! `prep`, `spec-cleaner`, `changelog-validate`,
//! `changes-range` (note only), `build-summary`, `spec-notices`,
//! `spec-header`, `spec-comments`, `patch-tags`,
//! `source-binaries` — plus eight daemon-side checks,
//! `branch-attestation`, `adversarial-audit`, `build-cycle`
//! (the submission must not close a build dependency cycle
//! in its target project; see `crate::build_cycle`), `rdeps`
//! (the submission must not drop a binary/subpackage name
//! other packages still build-require; see `crate::rdeps`),
//! `ownership`, `soname-abi`, `duplicated-binaries` and
//! `installcheck`, plus the daemon-side warning leg
//! `abi-symbols` (exported symbols removed under a retained
//! soname; see `crate::abi_symbols`). Twenty-three red-able
//! checks in all, twenty-six with the three non-red ones
//! (`parse-surface`, `changes-range`, `abi-symbols`): a Note
//! or Unknown on a red-able leg would read NOT-PROVEN and
//! block filing, so the warning leg is non-red-able like
//! the two notes. The inventory is single-source: [`GateCheck::all`]
//! is the list and [`GateCheck::red_able_count`] derives the
//! count from it, so a leg landing after this one recounts
//! by adding its variant and list entry — only the prose
//! number here recounts by hand; the stamp-length and
//! inventory expectations derive from the list, never a
//! second hand-kept count.
//! Three checks are absent from the inventory, and the inventory
//! is pinned to the merged skill state: `changes-patches` is
//! not a gate check — the patch-mention rule is rule V4
//! (`patches-mentioned-in-changelog`)
//! of `geectl changelog validate`, judged by that leaf with target
//! args (see [`validate_changelog_snapshots`]). `source-binaries`
//! is daemon-computed over the exact branch listing: a committed
//! or service-generated prebuilt binary artifact in the sources
//! reddens the run, except exact file names the package's
//! `source_binaries_allow:` override lists; a proven pass
//! records the stamp's separable RPM-check sub-record
//! (`record_gate_rpms_stamped`) with
//! proven provenance. The listing scan judges artifact names in
//! the exact tree; bytes inside source archives are not daemon
//! evidence and no claim is made over them.
//! `changes-guard` and `changes-entry` have no plan-entry match
//! to judge: the executor generates the real `.changes` entry
//! from upstream (`geectl changelog generate`, TODO filled in),
//! so it cannot match a generated template entry — `geectl
//! changelog validate` over the branch snapshot is the only
//! changelog gate, and that leaf judges the history
//! insertion-only against the target snapshot: an older entry
//! edited, re-headed or removed refuses the gate, while a
//! defect in untouched frozen history stays scoped out. Gate
//! verdicts are daemon-computed from the
//! exact checked tree, never worker-attested: the daemon
//! recomputes the source validators over the expanded listing
//! view (service-generated files under their plain names, every
//! spec read) beside the source-policy judge (`_service`
//! modes, stray generated files, `Name:`/spec/target match)
//! and the URL enforce comparison, runs the pinned
//! spec-cleaner over every spec,
//! reads OBS build state for `rpmspec`/`prep`/`build-summary`,
//! and proves `branch-attestation` by the branch tree it read
//! itself. The `adversarial-audit` leg is the daemon-run grader
//! (see `crate::grader`): a separate container the daemon spawns
//! over the exact checked tree, its verdict bound to the tree,
//! pin identity, listing and staged snapshots by an evidence
//! digest — a worker-attested GO never proves it, and an
//! unavailable grader leaves the leg NOT-PROVEN. The
//! `spec-notices` leg is likewise daemon-proven: the daemon
//! downloads the built RPMs from the judged build cells and
//! runs the pinned rpmcrab itself over them plus the branch
//! specs from the verified snapshot, digested over the exact
//! tree and the RPM bytes. The executor's reported counters
//! prove nothing here — a fabricated clean claim stamps
//! nothing — and an unavailable download or tool leaves the
//! leg NOT-PROVEN, never an attested fallback.
//! Legs the daemon does not judge itself are attested, never
//! proven: `target` (the caller's resolved filing target),
//! `skill-scripts` (the executor's attested skill-driven
//! steps), passing `rpmspec`/`prep`/`build-summary` (inferred
//! from the build state the daemon reads, not judged from the
//! log), and passing `spec-header` / `spec-comments` /
//! `patch-tags` (inferred from the spec-cleaner run, not
//! judged separately); an unattested skill-scripts leg or an
//! unresolved target reads Unknown with unknown provenance
//! and stamps nothing, however clean the daemon legs read.
//! `tracked` is proven from the daemon's config-scope read,
//! or Unknown when no scope was supplied.
//! `parse-surface` records a note with unknown provenance: the parse evidence
//! the stamp carries is the `rpmspec` build-cell leg and the
//! pinned spec-cleaner over every spec in the snapshot, and the
//! note claims no parse of every spec in the listing beyond
//! The `ownership` leg judges a filing that would introduce a
//! package to Factory: each of the devel package's effective
//! bugowner and maintainer roles (package- and project-scoped
//! owner entries) must carry at least one live holder — a
//! `confirmed` person, or a group with an active member. One
//! rule for persons and groups at every scope: dead holders
//! beside a live one do not refuse, the same way inactive
//! group members are ignored beside one active member, so a
//! locked ancestor maintainer cannot red a well-owned filing.
//! A role with no holder, or no live holder, refuses; a role
//! whose holders could not be read and none read live is
//! Unknown, never a pass. A package Factory already holds,
//! and a maintenance filing, introduce nothing and pass.
//! A gate that ends UNKNOWN-not-red (no verified snapshot, an
//! unread spec in the listing, no settled build cell, the pinned
//! tool unavailable) surfaces as "not proven" and is never read
//! as proven. Only a run in which every
//! red-able check passed is GREEN: a red-able check that ends
//! Unknown, Skipped, or Note — or that the run never recorded at
//! all — leaves the run NOT-PROVEN, just as `gate.sh` reddens a
//! skipped check instead of reading it green.
//!
//! Every check outcome carries its provenance (see
//! `crate::provenance`): a Pass the daemon verified itself is
//! `proven`, a Pass resting on an executor-attested step is
//! `attested`. GREEN is the verdict; provenance is who stands
//! behind it, and the stamp records both — a GREEN run with
//! attested checks stamps `attested`, never `proven`.
//!
//! The exact-tree gate is the named replacement gate for the Leap
//! `pool/` pull requests the reviewer queue leaves
//! human-reviewed: a pool PR opens only with a GREEN build + PASS
//! review for HEAD's exact tree and base, and the route opens or
//! updates a PR and never merges.
//!
//! The pool route trusts no stamp this module builds:
//! [`pool_route`] persists nothing, and its verdicts come only
//! from the pool-stamp record the daemon core holds in the single
//! store, read through [`pool_gate_input`]. The worker binds that
//! record at filing time, when the filed base is resolved, via
//! [`record_pool_stamp_from_gate`]: the gate stamp's verdicts
//! (build GREEN for a `log`/`obs` kind, review PASS) for the
//! stamp's exact tree, keyed by [`pool_stamp_key`] over that tree
//! and the filed base. A `true` not read from the store record is
//! caller misuse (see [`PoolGateInput`]). With no record for the
//! tree and base, the route has no proof and reads NotReady — the
//! gate stamp alone never authorizes a filing.

use crate::config::DowngradeOverride;
use crate::downgrade_guard::judge_evr_downgrade_with_overrides;
use crate::dry_run::DryRun;
use crate::factory::parse_spec_version;
use crate::notify::strip_newlines;
use crate::provenance::EvidenceProvenance;
use crate::queue::{GateBuild, GateCheckProvenance, Queue, QueueEntry, StampIdentity};
use crate::scope::ValidationContext;
use crate::signing_delta::{SigningState, judge_signing_delta};
use crate::source_policy::{ListingCommitted, ListingKind, judge_source_policy_guarded};
#[cfg(test)]
use crate::validate::{ARTIFACT_WRAPPER_SUFFIXES, PREBUILT_BINARY_SUFFIXES};
use crate::validate::{
    ListingMetadata, generated_entry, generated_plain_name, has_suffix_ignore_case,
    is_prebuilt_binary_artifact, listing_metadata,
};
use crate::waits::{BuildMatrix, SettledBuildState, settled_build_state};
#[cfg(test)]
use geectl::changelog::validate::ValidationReport;
use geectl::changelog::validate::{ExpectedRefs, Rule};
use geectl::changelog::{PackageSnapshot, ValidateOptions};
use geectl::local_build::UrlDownloader;
use geectl::validators::{
    ByteContentValidator, ChangelogInputs, ChangelogValidator, CopyrightHolderValidator,
    EffectivePackage, PatchesAppliedValidator, Severity, SourceFilesValidator, SourceUrlValidator,
    SourceValidator, SpecShapeValidator, ValidationCtx, target_kind_for,
};
use std::collections::{BTreeMap, BTreeSet};
#[cfg(test)]
use std::path::Path;

/// One pre-submit check, by the skill's spelling.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum GateCheck {
    /// The target is a real target (Factory / Leap).
    Target,
    /// The package is tracked (in scope, not excluded).
    Tracked,
    /// The skill scripts the run needs are present and pinned.
    SkillScripts,
    /// The source validator passes on the sources.
    SourceValidator,
    /// The download_files service output is sound.
    DownloadFiles,
    /// `rpmspec` parses the spec: judged from the OBS build
    /// state the daemon reads (a succeeded cell proves the
    /// server parsed it; no settled cell is UNKNOWN).
    Rpmspec,
    /// `%prep` runs: judged from the same daemon-read OBS build
    /// state as `rpmspec`.
    Prep,
    /// spec-cleaner in full mode is clean.
    SpecCleaner,
    /// The `.changes` entries validate (`geectl changelog validate`).
    /// This is the only changelog gate: the executor generates the
    /// real entry from upstream (`geectl changelog generate`, TODO
    /// filled in) and the validator judges it.
    ChangelogValidate,
    /// The daemon read the exact branch tree the gate binds:
    /// proven by construction, never an executor claim.
    BranchAttestation,
    /// The daemon grader's adversarial audit of the exact
    /// checked tree: proven on its bound GO, red on NO-GO,
    /// Unknown when the grader is unavailable — never a
    /// worker-attested fallback. Deferred grading carries
    /// the worker GO claim attested, held/planned only.
    AdversarialAudit,
    /// The build summary is clean (only with a build log).
    BuildSummary,
    /// The spec notices (rpmlint notices in the spec) are sound.
    SpecNotices,
    /// The spec header is sound.
    SpecHeader,
    /// The spec comments are sound.
    SpecComments,
    /// The patch tags are sound.
    PatchTags,
    /// The submission closes no build dependency cycle in its
    /// target project (`crate::build_cycle`).
    BuildCycle,
    /// The submission drops no binary/subpackage name other
    /// packages still build-require (`crate::rdeps`).
    Rdeps,
    /// No prebuilt binary artifact name sits in the exact
    /// branch listing the daemon judged. Archive contents and
    /// renamed/extensionless binaries are not listing evidence.
    SourceBinaries,
    /// A package new to Factory carries a live bugowner and
    /// maintainership (see [`ownership_outcome`]).
    Ownership,
    /// No soname the previous build provided disappears
    /// without a version-bump successor, an Obsoletes
    /// covering its package, or an exact
    /// `soname_removal_allow:` entry for the package.
    SonameAbi,
    /// No exported dynamic symbol disappears under a soname
    /// the candidate still provides (see
    /// `crate::abi_symbols`). A warning leg, never red:
    /// removed symbols record a Note, unjudgeable evidence
    /// Unknown, and neither reddens nor dead-legs the run.
    AbiSymbols,
    /// No other source in the target repository produces a
    /// binary name the candidate produces for a colliding arch
    /// (see `crate::duplicated_binaries`).
    DuplicatedBinaries,
    /// The merged-repo installcheck is clean: no unresolved
    /// requirement and no co-installable file conflict the
    /// candidate introduces into the target repository
    /// ([`crate::installcheck`]).
    Installcheck,
    /// The parse surface: a note with unknown provenance,
    /// never red and never proof. The daemon runs no parse
    /// scan over every spec in the listing; the parse evidence
    /// is the `rpmspec` build-cell leg and the pinned
    /// spec-cleaner over every spec in the snapshot.
    ParseSurface,
    /// The changes range (a note, never red).
    ChangesRange,
}

impl GateCheck {
    /// The skill's spelling of the check.
    pub fn name(&self) -> &'static str {
        match self {
            GateCheck::Target => "target",
            GateCheck::Tracked => "tracked",
            GateCheck::SkillScripts => "skill-scripts",
            GateCheck::SourceValidator => "source_validator",
            GateCheck::DownloadFiles => "download_files",
            GateCheck::Rpmspec => "rpmspec",
            GateCheck::Prep => "prep",
            GateCheck::SpecCleaner => "spec-cleaner",
            GateCheck::ChangelogValidate => "changelog-validate",
            GateCheck::BranchAttestation => "branch-attestation",
            GateCheck::AdversarialAudit => "adversarial-audit",
            GateCheck::BuildSummary => "build-summary",
            GateCheck::SpecNotices => "spec-notices",
            GateCheck::SpecHeader => "spec-header",
            GateCheck::SpecComments => "spec-comments",
            GateCheck::PatchTags => "patch-tags",
            GateCheck::BuildCycle => "build-cycle",
            GateCheck::Rdeps => "rdeps",
            GateCheck::SourceBinaries => "source-binaries",
            GateCheck::Ownership => "ownership",
            GateCheck::SonameAbi => "soname-abi",
            GateCheck::AbiSymbols => "abi-symbols",
            GateCheck::DuplicatedBinaries => "duplicated-binaries",
            GateCheck::Installcheck => "installcheck",
            GateCheck::ParseSurface => "parse-surface",
            GateCheck::ChangesRange => "changes-range",
        }
    }

    /// True when the check can turn a run RED. The other
    /// three never redden a run — `parse-surface` and
    /// `changes-range` are notes only, and `abi-symbols` is
    /// a warning leg whose Note/Unknown must not read
    /// NOT-PROVEN and block filing.
    pub fn is_red_able(&self) -> bool {
        !matches!(
            self,
            GateCheck::ParseSurface | GateCheck::ChangesRange | GateCheck::AbiSymbols
        )
    }

    /// How many checks can turn a run RED, derived from the
    /// inventory itself: the one count every consumer reads,
    /// so adding a leg recounts mechanically instead of
    /// chasing hand-kept literals.
    pub fn red_able_count() -> usize {
        GateCheck::all().iter().filter(|c| c.is_red_able()).count()
    }

    /// The full check list, in the skill's (`gate.sh`) order:
    /// `parse-surface` runs 4th, right after `skill-scripts`, and
    /// `changes-range` runs as a note right after
    /// `changelog-validate`.
    pub fn all() -> Vec<GateCheck> {
        vec![
            GateCheck::Target,
            GateCheck::Tracked,
            GateCheck::SkillScripts,
            GateCheck::ParseSurface,
            GateCheck::SourceValidator,
            GateCheck::DownloadFiles,
            GateCheck::Rpmspec,
            GateCheck::Prep,
            GateCheck::SpecCleaner,
            GateCheck::ChangelogValidate,
            GateCheck::BranchAttestation,
            GateCheck::AdversarialAudit,
            GateCheck::ChangesRange,
            GateCheck::BuildSummary,
            GateCheck::SpecNotices,
            GateCheck::SpecHeader,
            GateCheck::SpecComments,
            GateCheck::PatchTags,
            GateCheck::BuildCycle,
            GateCheck::Rdeps,
            GateCheck::SourceBinaries,
            GateCheck::Ownership,
            GateCheck::SonameAbi,
            GateCheck::AbiSymbols,
            GateCheck::DuplicatedBinaries,
            GateCheck::Installcheck,
        ]
    }
}

/// The outcome of one check in a run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CheckOutcome {
    /// The check passed.
    Pass,
    /// The check failed: the run is RED. Only a red-able check may
    /// report this — a Fail on a never-red check (`parse-surface`,
    /// `changes-range`, `abi-symbols`)
    /// is caller misuse and still reddens the run (fail-closed).
    Fail { reason: String },
    /// The check could not be proven from daemon evidence (no
    /// verified snapshot, an unread spec in the listing, no
    /// settled build cell, the pinned tool unavailable).
    /// UNKNOWN, not red — but the run is not GREEN either.
    Unknown { reason: String },
    /// An informational note: never red, never proof.
    Note { detail: String },
    /// The check did not apply (e.g. `build-summary` without a
    /// build log). Never red, never proof.
    Skipped { reason: String },
}

impl CheckOutcome {
    /// True when the outcome fails the check.
    pub fn is_fail(&self) -> bool {
        matches!(self, CheckOutcome::Fail { .. })
    }

    /// True when the check could not be proven on this host.
    pub fn is_unknown(&self) -> bool {
        matches!(self, CheckOutcome::Unknown { .. })
    }
}

/// One check's outcome in a run, with who stands behind it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GateOutcome {
    /// The check judged.
    pub check: GateCheck,
    /// The outcome recorded for it.
    pub outcome: CheckOutcome,
    /// Who stands behind the outcome: `proven` when the daemon
    /// verified it, `attested` when it rests on an
    /// executor-attested step, `unknown` when unattributed.
    pub provenance: EvidenceProvenance,
    /// The evidence digest binding this outcome to the exact
    /// tree, pin identity and evidence set it judged, for the
    /// legs that carry one (`adversarial-audit`,
    /// `spec-notices`). A Pass on those legs without a digest
    /// is an unbound claim and proves no filing — conversion
    /// from [`LegEvidence`] reads it Unknown. The one
    /// deliberate digest-less Pass is deferred grading:
    /// Attested, never Proven, held/planned only.
    pub evidence_digest: Option<String>,
}

impl GateOutcome {
    /// An outcome the daemon verified itself, for a leg the
    /// daemon judges directly. The evidence-bound legs
    /// (`adversarial-audit`, `spec-notices`) never construct
    /// here: they convert from [`LegEvidence`], whose checked
    /// constructors bind the digest a Pass must carry — a
    /// Proven Pass without a digest proves no filing.
    pub fn proven(check: GateCheck, outcome: CheckOutcome) -> Self {
        Self {
            check,
            outcome,
            provenance: EvidenceProvenance::Proven,
            evidence_digest: None,
        }
    }

    /// An outcome resting on an executor-attested step, for
    /// a leg the daemon does not judge itself (target,
    /// skill-scripts, inferred passes). The evidence-bound
    /// legs never construct here: they convert from
    /// [`LegEvidence`].
    pub fn attested(check: GateCheck, outcome: CheckOutcome) -> Self {
        Self {
            check,
            outcome,
            provenance: EvidenceProvenance::Attested,
            evidence_digest: None,
        }
    }

    /// An outcome no evidence stands behind: recorded for the
    /// inventory, claiming no proof. Unknown provenance blocks
    /// filing downstream; it never reads as attested.
    pub fn unknown(check: GateCheck, outcome: CheckOutcome) -> Self {
        Self {
            check,
            outcome,
            provenance: EvidenceProvenance::Unknown,
            evidence_digest: None,
        }
    }
}

/// One evidence-bound gate leg (`adversarial-audit`,
/// `spec-notices`): the outcome, who stands behind it, and
/// the digest binding it to the exact tree and evidence.
/// Fields are private and construction goes through the
/// checked leg constructors below, so a Proven Pass without
/// a digest cannot be assembled — and conversion to a gate
/// outcome rejects that combination anyway, fail-closed.
/// The one deliberate digest-less Pass is
/// [`LegEvidence::grader_deferred`]: Attested, never Proven,
/// for a held/planned filing live filing refuses.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LegEvidence {
    outcome: CheckOutcome,
    provenance: EvidenceProvenance,
    evidence_digest: Option<String>,
    /// The deliberate deferred-grading Pass (see above):
    /// the only Pass conversion lets through digest-less.
    deferred: bool,
}

impl LegEvidence {
    /// The daemon grader's GO on the exact tree: proven, bound
    /// to the grader evidence digest.
    pub fn daemon_go(evidence_digest: String) -> Self {
        Self {
            outcome: CheckOutcome::Pass,
            provenance: EvidenceProvenance::Proven,
            evidence_digest: Some(evidence_digest),
            deferred: false,
        }
    }

    /// The daemon grader's NO-GO: proven red, bound likewise.
    pub fn daemon_no_go(evidence_digest: String, reason: String) -> Self {
        Self {
            outcome: CheckOutcome::Fail { reason },
            provenance: EvidenceProvenance::Proven,
            evidence_digest: Some(evidence_digest),
            deferred: false,
        }
    }

    /// Grading deferred by mode (dry-run / drain collect): the
    /// worker's claimed GO carries the leg attested for the
    /// held or planned outcome only (a claimed NO-GO blocks
    /// before grading and never defers). No evidence digest,
    /// attested provenance — the stamp it records is
    /// inconsistent for live filing, so a flip to live
    /// refuses until the daemon grader actually grades the
    /// tree.
    pub fn grader_deferred() -> Self {
        Self {
            outcome: CheckOutcome::Pass,
            provenance: EvidenceProvenance::Attested,
            evidence_digest: None,
            deferred: true,
        }
    }

    /// No daemon rpmcrab run: NOT-PROVEN, never an attested
    /// fallback. The executor's reported counters prove
    /// nothing here; only the daemon's own run over the
    /// built RPMs it downloaded proves the leg.
    pub fn rpmcrab_unavailable(reason: String) -> Self {
        Self {
            outcome: CheckOutcome::Unknown { reason },
            provenance: EvidenceProvenance::Proven,
            evidence_digest: None,
            deferred: false,
        }
    }

    /// No daemon grader verdict: NOT-PROVEN, never an attested
    /// fallback.
    pub fn grader_unavailable(reason: String) -> Self {
        Self {
            outcome: CheckOutcome::Unknown { reason },
            provenance: EvidenceProvenance::Proven,
            evidence_digest: None,
            deferred: false,
        }
    }

    /// Convert to the gate outcome for `check`, rejecting a
    /// Pass that carries no well-formed evidence digest:
    /// an evidence-bound leg's Pass is its digest, and a
    /// digest-less Pass (Proven or Attested) reads Unknown
    /// instead of proving a filing. The deferred-grading
    /// Pass is the one deliberate exception — Attested, no
    /// digest, held/planned only.
    fn gate_outcome(&self, check: GateCheck) -> GateOutcome {
        let bound = self
            .evidence_digest
            .as_deref()
            .is_some_and(|digest| crate::digest::is_hex_digest(digest, 64));
        if self.outcome == CheckOutcome::Pass && !bound && !self.deferred {
            return GateOutcome {
                check,
                outcome: CheckOutcome::Unknown {
                    reason: format!(
                        "{} pass carries no evidence digest: an unbound pass proves no filing",
                        check.name()
                    ),
                },
                provenance: self.provenance,
                evidence_digest: None,
            };
        }
        GateOutcome {
            check,
            outcome: self.outcome.clone(),
            provenance: self.provenance,
            evidence_digest: self.evidence_digest.clone(),
        }
    }
}

/// One built RPM the daemon downloaded from a judged build
/// cell for the `spec-notices` leg: the cell coordinates, the
/// file name, the staged path, and the sha256/size of the
/// bytes the gateway verified against the cell listing. The
/// leg re-verifies the staged bytes against this digest
/// before running rpmcrab, so a swapped file reads
/// NOT-PROVEN instead of judging other bytes under this
/// evidence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CandidateRpm {
    /// The repository of the judged cell the RPM came from.
    pub repository: String,
    /// The architecture of the judged cell.
    pub arch: String,
    /// The cell package (a multibuild flavor names its own).
    pub package: String,
    /// The RPM file name as listed in the cell.
    pub name: String,
    /// The staged path the daemon downloaded it to.
    pub path: std::path::PathBuf,
    /// The sha256 of the downloaded bytes, hex.
    pub sha256: String,
    /// The downloaded size in bytes, verified against the
    /// cell listing.
    pub size: u64,
}

/// The built RPMs one candidate read downloaded: the files,
/// and whether the set is complete — every judged cell
/// settled succeeded and listed, every listed RPM downloaded
/// and verified within bounds. An incomplete set proves
/// nothing: the leg reads NOT-PROVEN naming why, and rpmcrab
/// never runs over a partial set under a proven label.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CandidateRpms {
    /// The downloaded RPMs, per judged cell.
    pub files: Vec<CandidateRpm>,
    /// True only when every judged cell's RPMs are present.
    pub complete: bool,
    /// Why the set is incomplete, when it is.
    pub incomplete_reason: Option<String>,
}

/// One daemon rpmcrab run's report: the tool identity
/// (`rpmcrab <version>`) and the `summary.metrics` counters
/// the run reported.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RpmcrabRun {
    /// The tool identity, `rpmcrab <version>`.
    pub tool: String,
    /// The run's nine counters, verbatim.
    pub metrics: crate::api_dto::RpmcrabMetricsDto,
}

/// Runs the pinned rpmcrab over the staged inputs (built
/// RPMs plus the branch specs) and reports its counters.
/// The daemon image carries the pinned tool beside the
/// worker tooling; a host without it reads Unknown, never
/// an attested fallback.
pub trait RpmcrabRunner {
    /// The run's report, or the reason the leg is not
    /// proven on this host.
    fn run(&self, inputs: &[std::path::PathBuf]) -> Result<RpmcrabRun, String>;
}

/// The system rpmcrab: `rpmcrab --format json` over the
/// staged inputs. The exec is pinned and scrubbed like the
/// spec-cleaner leg's: only the daemon image's
/// `/usr/local/bin/rpmcrab` (the pinned version, verified in
/// the image build) ever runs — off-image, with the binary
/// absent, the leg reads Unknown, never an unpinned tool
/// resolved through PATH stamping proven. The environment
/// is cleared except a fixed PATH and a HOME inside a fresh
/// temp dir, the working directory is that dir, and stdin
/// and stderr are null, so no credential-bearing variable,
/// user config (`~/.rpmlintrc`, rpmcrab config), or daemon
/// working directory reaches the tool. Stdout is the JSON
/// report, read under a bound; stderr is discarded, never
/// piped unread.
#[cfg_attr(any(test, feature = "test-support"), allow(dead_code))]
pub struct SystemRpmcrab;

/// The shared system rpmcrab runner.
#[cfg_attr(any(test, feature = "test-support"), allow(dead_code))]
pub static SYSTEM_RPMCRAB: SystemRpmcrab = SystemRpmcrab;

/// The pinned rpmcrab program: the daemon image's binary by
/// absolute path, or `None` off-image. There is no PATH
/// fallback: an unpinned tool's verdict must never stamp
/// proven.
#[cfg_attr(any(test, feature = "test-support"), allow(dead_code))]
fn rpmcrab_program() -> Option<std::path::PathBuf> {
    let pinned = std::path::Path::new("/usr/local/bin/rpmcrab");
    pinned.is_file().then(|| pinned.to_path_buf())
}

impl RpmcrabRunner for SystemRpmcrab {
    fn run(&self, inputs: &[std::path::PathBuf]) -> Result<RpmcrabRun, String> {
        match rpmcrab_program() {
            Some(program) => run_rpmcrab(&program, inputs),
            None => Err(
                "pinned rpmcrab (/usr/local/bin/rpmcrab) is absent on this host; off-image the leg is not proven, never judged by an unpinned tool"
                    .to_string(),
            ),
        }
    }
}

/// The largest rpmcrab JSON report the daemon reads. A
/// report carries one entry per finding; 64 MiB is generous
/// headroom and bounds what a runaway tool can make the
/// daemon allocate.
#[cfg_attr(any(test, feature = "test-support"), allow(dead_code))]
const MAX_RPMCRAB_REPORT_BYTES: u64 = 64 * 1024 * 1024;

/// One rpmcrab run over `inputs`, judged by its JSON
/// report. Split from [`SystemRpmcrab`] so tests drive the
/// exec shape with a scripted tool. A nonzero exit carrying
/// a well-formed report is the tool's findings verdict
/// (exit 64 on errors, exit 3 on parse failures), judged
/// by the counters; any other exit, a malformed report, or
/// a report whose summary contradicts its counters is not
/// proven.
#[cfg_attr(any(test, feature = "test-support"), allow(dead_code))]
fn run_rpmcrab(
    program: &std::path::Path,
    inputs: &[std::path::PathBuf],
) -> Result<RpmcrabRun, String> {
    use std::io::Read;
    let dir = tempfile::tempdir().map_err(|e| format!("cannot stage rpmcrab run: {e}"))?;
    let mut child = std::process::Command::new(program)
        .args(["--format", "json"])
        .args(inputs)
        .current_dir(dir.path())
        .env_clear()
        .env("PATH", SPEC_CLEANER_PATH)
        .env("HOME", dir.path())
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .spawn()
        .map_err(|err| format!("pinned rpmcrab cannot run on this host: {err}"))?;
    // Read stdout on a thread under the report bound: a
    // tool filling an unread pipe would block until the
    // wait bound kills it.
    let mut stdout = child
        .stdout
        .take()
        .ok_or_else(|| "pinned rpmcrab stdout is not piped".to_string())?;
    let reader = std::thread::spawn(move || {
        let mut report = Vec::new();
        let read = stdout
            .by_ref()
            .take(MAX_RPMCRAB_REPORT_BYTES + 1)
            .read_to_end(&mut report);
        // An oversized report is refused below, but the rest
        // of stdout still drains: stopping at the bound
        // leaves the tool blocked on a full pipe until the
        // wait bound kills it.
        let read = match read {
            Ok(_) if report.len() as u64 > MAX_RPMCRAB_REPORT_BYTES => {
                std::io::copy(&mut stdout, &mut std::io::sink()).map(|_| report.len())
            }
            other => other,
        };
        (read, report)
    });
    // Bounded wait: a hung tool is Unknown, never a wedged
    // gate. The bound covers a large package's full judged
    // cell set; the download bound caps the input size.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(600);
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if std::time::Instant::now() < deadline => {
                std::thread::sleep(std::time::Duration::from_millis(50));
            }
            Ok(None) => {
                let _ = child.kill();
                let _ = child.wait();
                let _ = reader.join();
                return Err("pinned rpmcrab did not finish within 600s".to_string());
            }
            Err(err) => {
                let _ = child.kill();
                let _ = child.wait();
                let _ = reader.join();
                return Err(format!("pinned rpmcrab wait failed: {err}"));
            }
        }
    };
    let (read, report) = reader
        .join()
        .map_err(|_| "pinned rpmcrab report reader failed".to_string())?;
    read.map_err(|err| format!("cannot read pinned rpmcrab report: {err}"))?;
    if report.len() as u64 > MAX_RPMCRAB_REPORT_BYTES {
        return Err(format!(
            "pinned rpmcrab report exceeds the {MAX_RPMCRAB_REPORT_BYTES}-byte bound"
        ));
    }
    parse_rpmcrab_report(&report, status.code())
}

/// Judge one rpmcrab JSON report against the process exit
/// code: the program/version identity, the summary counters
/// cross-checked against the summary totals, and the exit
/// code the summary itself records. Anything malformed or
/// contradictory is not proven, never a clean run.
#[cfg_attr(any(test, feature = "test-support"), allow(dead_code))]
fn parse_rpmcrab_report(report: &[u8], exit_code: Option<i32>) -> Result<RpmcrabRun, String> {
    let value: serde_json::Value = serde_json::from_slice(report)
        .map_err(|err| format!("pinned rpmcrab report is not JSON: {err}"))?;
    let program = value
        .get("program")
        .and_then(serde_json::Value::as_str)
        .filter(|program| *program == "rpmcrab")
        .ok_or_else(|| "pinned rpmcrab report names no rpmcrab program".to_string())?;
    let version = value
        .get("version")
        .and_then(serde_json::Value::as_str)
        .filter(|version| {
            !version.is_empty()
                && version
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '+' | '_'))
        })
        .ok_or_else(|| "pinned rpmcrab report names no rpmcrab version".to_string())?;
    let summary = value
        .get("summary")
        .ok_or_else(|| "pinned rpmcrab report carries no summary".to_string())?;
    let metrics: crate::api_dto::RpmcrabMetricsDto = serde_json::from_value(
        summary
            .get("metrics")
            .cloned()
            .ok_or_else(|| "pinned rpmcrab report carries no summary metrics".to_string())?,
    )
    .map_err(|err| format!("pinned rpmcrab summary metrics are malformed: {err}"))?;
    let total = |field: &str| summary.get(field).and_then(serde_json::Value::as_u64);
    if total("errors") != Some(metrics.findings_error)
        || total("warnings") != Some(metrics.findings_warning)
        || total("filtered") != Some(metrics.findings_filtered)
    {
        return Err("pinned rpmcrab summary totals contradict its metrics counters".to_string());
    }
    let recorded = summary
        .get("exit_code")
        .and_then(serde_json::Value::as_i64)
        .ok_or_else(|| "pinned rpmcrab report records no exit code".to_string())?;
    // The tool exits 3 on a fatal per-package error (an
    // input that failed to open, counted in parse_failures),
    // dominating the findings exit; else 64 on errors; else
    // 0, warning-only included. The summary records the
    // same code. A recorded code contradicting the counters
    // is not proven, and any other exit is a tool failure,
    // not a findings verdict.
    let expected = if metrics.parse_failures > 0 {
        3
    } else if metrics.findings_error > 0 {
        64
    } else {
        0
    };
    if exit_code != Some(recorded as i32) || recorded != expected {
        return Err(format!(
            "pinned rpmcrab exited {exit_code:?} with recorded exit code {recorded}, contradicting its counters ({} parse failure(s), {} error(s))",
            metrics.parse_failures, metrics.findings_error
        ));
    }
    Ok(RpmcrabRun {
        tool: format!("{program} {version}"),
        metrics,
    })
}

/// The `spec-notices` leg on daemon evidence: the daemon
/// downloaded the built RPMs from the judged build cells
/// and runs the pinned rpmcrab itself over them plus the
/// branch specs from the verified snapshot — the input set
/// whose counters reconcile exactly (`packages_parsed` the
/// RPM count, `specfiles_parsed` the spec count). Clean
/// counters (0 errors, 0 warnings, no parse failures,
/// checks actually run) Pass proven, digested over the
/// exact tree, pin identity, listing, tool identity,
/// counters and RPM bytes. Counters carrying parse
/// failures, errors or warnings read Fail (RED): the
/// daemon's own run found problems. No RPMs, no spec, a
/// staged RPM whose bytes moved, a runner failure, no
/// checks run, or counters that do not reconcile with the
/// inputs read Unknown (NOT-PROVEN) — never an attested
/// fallback on the executor's reported counters.
pub fn daemon_spec_notices_evidence(
    runner: &dyn RpmcrabRunner,
    rpms: &[CandidateRpm],
    specs: &[(String, String)],
    filters: &[(String, String)],
    tree: &str,
    identity: &crate::queue::StampIdentity,
    files: &BTreeMap<String, String>,
) -> LegEvidence {
    let unknown = |reason: String| LegEvidence::rpmcrab_unavailable(reason);
    if rpms.is_empty() {
        return unknown("daemon holds no built RPMs from the judged build cells".to_string());
    }
    // The staged specs are exactly the listing's spec files:
    // a snapshot missing a listed spec, or carrying one the
    // listing does not name, judges a different tree.
    let listed_specs: std::collections::BTreeSet<&str> = files
        .keys()
        .map(String::as_str)
        .filter(|name| is_spec_file(name))
        .collect();
    let staged_specs: std::collections::BTreeSet<&str> =
        specs.iter().map(|(name, _)| name.as_str()).collect();
    if listed_specs.is_empty() || listed_specs != staged_specs {
        return unknown(
            "branch snapshot specs do not match the stamped listing spec files".to_string(),
        );
    }
    // The staged filters are exactly the listing's rpmlintrc
    // files, the same discipline: a filter the listing
    // carries but the leg did not stage false-reds the run,
    // and a staged filter the listing does not name judges
    // a different tree.
    let listed_filters: std::collections::BTreeSet<&str> = files
        .keys()
        .map(String::as_str)
        .filter(|name| is_rpmlintrc_file(name))
        .collect();
    let staged_filters: std::collections::BTreeSet<&str> =
        filters.iter().map(|(name, _)| name.as_str()).collect();
    if listed_filters != staged_filters {
        return unknown(
            "staged rpmlintrc files do not match the stamped listing rpmlintrc files".to_string(),
        );
    }
    // Re-verify every staged RPM against the digest the
    // gateway recorded at download: the bytes judged are
    // the bytes the evidence names.
    for rpm in rpms {
        match sha256_file(&rpm.path) {
            Ok((digest, size)) if digest == rpm.sha256 && size == rpm.size => {}
            Ok(_) => {
                return unknown(format!(
                    "staged RPM {} changed after download; refusing to judge other bytes",
                    rpm.name
                ));
            }
            Err(err) => {
                return unknown(format!("cannot read staged RPM {}: {err}", rpm.name));
            }
        }
    }
    // Stage the specs beside the RPMs under their file
    // names; a crafted name cannot escape the temp dir.
    let dir = match tempfile::tempdir().map_err(|e| format!("cannot stage specs for rpmcrab: {e}"))
    {
        Ok(dir) => dir,
        Err(reason) => return unknown(reason),
    };
    let mut inputs: Vec<std::path::PathBuf> = rpms.iter().map(|rpm| rpm.path.clone()).collect();
    for (name, text) in specs {
        let Some(file_name) = std::path::Path::new(name)
            .file_name()
            .and_then(|file_name| file_name.to_str())
            .filter(|file_name| *file_name == name && is_spec_file(file_name))
        else {
            return unknown(format!("spec name {name:?} names no spec file"));
        };
        let path = dir.path().join(file_name);
        if let Err(err) = std::fs::write(&path, text) {
            return unknown(format!("cannot stage spec for rpmcrab: {err}"));
        }
        inputs.push(path);
    }
    for (name, text) in filters {
        let Some(file_name) = std::path::Path::new(name)
            .file_name()
            .and_then(|file_name| file_name.to_str())
            .filter(|file_name| *file_name == name && is_rpmlintrc_file(file_name))
        else {
            return unknown(format!("rpmlintrc name {name:?} names no rpmlintrc file"));
        };
        if let Err(err) = std::fs::write(dir.path().join(file_name), text) {
            return unknown(format!("cannot stage rpmlintrc for rpmcrab: {err}"));
        }
    }
    let run = match runner.run(&inputs) {
        Ok(run) => run,
        Err(reason) => return unknown(reason),
    };
    let metrics = &run.metrics;
    if metrics.parse_failures > 0 || metrics.findings_error > 0 || metrics.findings_warning > 0 {
        return LegEvidence {
            outcome: CheckOutcome::Fail {
                reason: format!(
                    "daemon-run rpmcrab over the built RPMs is not clean: {} parse failure(s), {} error(s), {} warning(s)",
                    metrics.parse_failures, metrics.findings_error, metrics.findings_warning
                ),
            },
            provenance: EvidenceProvenance::Proven,
            evidence_digest: None,
            deferred: false,
        };
    }
    if metrics.checks_run == 0
        || metrics.packages_parsed != rpms.len() as u64
        || metrics.specfiles_parsed != specs.len() as u64
    {
        return unknown(format!(
            "daemon-run rpmcrab counters do not reconcile with its inputs: {} checks run, {} packages parsed for {} RPMs, {} specfiles parsed for {} specs",
            metrics.checks_run,
            metrics.packages_parsed,
            rpms.len(),
            metrics.specfiles_parsed,
            specs.len()
        ));
    }
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(b"freshcrab-daemon-spec-notices-evidence\0");
    hasher.update(crate::grader::evidence_tree_digest(tree, identity, files).as_bytes());
    hasher.update(format!("\0tool:{}", run.tool).as_bytes());
    hasher.update(
        format!(
            "\0rpmcrab:{}:{}:{}:{}:{}:{}:{}:{}:{}",
            metrics.checks_run,
            metrics.checks_skipped,
            metrics.packages_parsed,
            metrics.specfiles_parsed,
            metrics.parse_failures,
            metrics.findings_error,
            metrics.findings_warning,
            metrics.findings_info,
            metrics.findings_filtered,
        )
        .as_bytes(),
    );
    let mut bound: Vec<&CandidateRpm> = rpms.iter().collect();
    bound.sort_by(|a, b| {
        (&a.repository, &a.arch, &a.package, &a.name).cmp(&(
            &b.repository,
            &b.arch,
            &b.package,
            &b.name,
        ))
    });
    let mut bound_filters: Vec<&(String, String)> = filters.iter().collect();
    bound_filters.sort();
    for (name, text) in bound_filters {
        use sha2::Digest as _;
        let digest: String = Sha256::digest(text.as_bytes())
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        hasher.update(format!("\0rpmlintrc:{name}:{digest}").as_bytes());
    }
    for rpm in bound {
        hasher.update(
            format!(
                "\0rpm:{}/{}/{}/{}:{}:{}",
                rpm.repository, rpm.arch, rpm.package, rpm.name, rpm.sha256, rpm.size
            )
            .as_bytes(),
        );
    }
    let digest = hasher
        .finalize()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    LegEvidence {
        outcome: CheckOutcome::Pass,
        provenance: EvidenceProvenance::Proven,
        evidence_digest: Some(digest),
        deferred: false,
    }
}

/// The sha256 (hex) and size of one staged file, streamed
/// so a large RPM never loads whole.
pub(crate) fn sha256_file(path: &std::path::Path) -> std::io::Result<(String, u64)> {
    use sha2::{Digest, Sha256};
    use std::io::Read;
    let mut file = std::fs::File::open(path)?;
    let mut hasher = Sha256::new();
    let mut size = 0u64;
    let mut buffer = [0u8; 64 * 1024];
    loop {
        let read = file.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
        size += read as u64;
    }
    Ok((
        hasher
            .finalize()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect(),
        size,
    ))
}

/// The verdict of a gate run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GateVerdict {
    /// Every red-able check passed and nothing is unknown. GREEN
    /// is the verdict, not the provenance: who stands behind the
    /// checks is `GateRun::provenance`.
    Green,
    /// At least one check failed, naming the failed checks.
    Red { failed: Vec<GateCheck> },
    /// No check failed, but at least one red-able check is not
    /// proven — unknown, skipped, noted, or missing from the run —
    /// naming them: "not proven on this host", never read as
    /// proven.
    NotProven { unproven: Vec<GateCheck> },
}

impl GateVerdict {
    /// True only for GREEN. A NotProven run is never GREEN,
    /// however few checks are unproven. GREEN alone does not say
    /// the daemon proved the checks — see `GateRun::provenance`.
    pub fn is_green(&self) -> bool {
        matches!(self, GateVerdict::Green)
    }

    /// The verdict line spelling.
    pub fn as_str(&self) -> &'static str {
        match self {
            GateVerdict::Green => "GREEN",
            GateVerdict::Red { .. } => "RED",
            GateVerdict::NotProven { .. } => "NOT-PROVEN",
        }
    }
}

/// One gate run: the per-check outcomes, the verdict they
/// give, and the expanded identity the evidence was stamped
/// against.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GateRun {
    /// The per-check outcomes with their provenance, in check order.
    pub results: Vec<GateOutcome>,
    /// The verdict the outcomes give.
    pub verdict: GateVerdict,
    /// The stamp identity bound to this run: set by the caller
    /// that captured it, empty until then. A GREEN stamp
    /// records it; an empty identity proves no filing.
    pub identity: StampIdentity,
}

impl GateRun {
    /// The checks that are not proven, by name — the "not proven
    /// on this host" list for the verdict line: the run's
    /// `NotProven` checks, in check order (an empty list unless the
    /// verdict is NOT-PROVEN).
    pub fn unproven_checks(&self) -> Vec<&'static str> {
        match &self.verdict {
            GateVerdict::NotProven { unproven } => {
                unproven.iter().map(|check| check.name()).collect()
            }
            _ => Vec::new(),
        }
    }

    /// The checks that failed, by name.
    pub fn failed_checks(&self) -> Vec<&'static str> {
        self.results
            .iter()
            .filter(|result| result.outcome.is_fail())
            .map(|result| result.check.name())
            .collect()
    }

    /// Who stands behind this run as a whole: the weakest
    /// provenance of its red-able checks. A GREEN run with any
    /// attested check is attested, never proven; a run missing a
    /// red-able check, or carrying an unattributed one, is
    /// unknown.
    pub fn provenance(&self) -> EvidenceProvenance {
        let red_able: Vec<&GateOutcome> = self
            .results
            .iter()
            .filter(|result| result.check.is_red_able())
            .collect();
        // Exact-once coverage: a missing check duplicated over by
        // another still counts to the inventory size and proves nothing.
        let covered = GateCheck::all()
            .iter()
            .filter(|check| check.is_red_able())
            .all(|check| red_able.iter().filter(|r| r.check == *check).count() == 1);
        if !covered {
            return EvidenceProvenance::Unknown;
        }
        EvidenceProvenance::weakest_of(red_able.iter().map(|result| result.provenance))
    }

    /// The red-able checks resting on executor attestation, by
    /// name, in check order.
    pub fn attested_checks(&self) -> Vec<&'static str> {
        self.results
            .iter()
            .filter(|result| {
                result.check.is_red_able() && result.provenance == EvidenceProvenance::Attested
            })
            .map(|result| result.check.name())
            .collect()
    }

    /// The per-check provenance records the stamp carries: one
    /// entry per red-able check, in check order.
    pub fn check_provenance(&self) -> Vec<GateCheckProvenance> {
        GateCheck::all()
            .into_iter()
            .filter(|check| check.is_red_able())
            .map(|check| GateCheckProvenance {
                check: check.name().to_string(),
                evidence_digest: self
                    .results
                    .iter()
                    .find(|result| result.check == check)
                    .and_then(|result| result.evidence_digest.clone()),
                provenance: self
                    .results
                    .iter()
                    .find(|result| result.check == check)
                    .map_or(EvidenceProvenance::Unknown, |result| result.provenance),
            })
            .collect()
    }
}

/// Evaluate a run's per-check outcomes into a verdict. Any Fail
/// reddens the run (fail-closed: a Fail on a never-red check
/// reddens it too). Otherwise the run is GREEN only when every
/// red-able check is present and passed: a red-able check that ends
/// Unknown, Skipped, or Note — or that the run never recorded at
/// all — leaves it NOT-PROVEN, naming the checks that are not
/// proven. Notes, unknowns and skips on the three never-red
/// checks (`parse-surface`, `changes-range`, `abi-symbols`)
/// never redden a run and never
/// prove it. A duplicated check is malformed input — the run
/// records each check once, and the completeness check below reads
/// the first match, so a duplicated check would make the verdict
/// depend on which copy came first: divergent copies `[(Target,
/// Pass), (Target, Unknown)]` would read GREEN on an unproven
/// tree. The guard keys on the check alone, whatever the outcomes,
/// and fails closed to NOT-PROVEN, naming the duplicated checks,
/// never GREEN.
pub fn evaluate_gate(results: Vec<GateOutcome>) -> GateRun {
    // A duplicated check is malformed input, not two recordings:
    // fail closed before the Fail scan, so a duplicated check is
    // NOT-PROVEN even when the duplicated outcome is a Fail. The
    // guard keys on the check alone: divergent copies with
    // different outcomes are still one check recorded twice.
    let mut seen: Vec<GateCheck> = Vec::new();
    let mut duplicated: Vec<GateCheck> = Vec::new();
    for result in &results {
        if seen.contains(&result.check) {
            if !duplicated.contains(&result.check) {
                duplicated.push(result.check);
            }
        } else {
            seen.push(result.check);
        }
    }
    if !duplicated.is_empty() {
        return GateRun {
            results,
            identity: StampIdentity::default(),
            verdict: GateVerdict::NotProven {
                unproven: duplicated,
            },
        };
    }
    let failed: Vec<GateCheck> = results
        .iter()
        .filter(|result| result.outcome.is_fail())
        .map(|result| result.check)
        .collect();
    if !failed.is_empty() {
        return GateRun {
            results,
            identity: StampIdentity::default(),
            verdict: GateVerdict::Red { failed },
        };
    }
    // Completeness: the full red-able set must be present and
    // passed. A missing check proves nothing — an empty run, or a
    // run that never recorded a check, is NOT-PROVEN, never GREEN.
    let unproven: Vec<GateCheck> = GateCheck::all()
        .into_iter()
        .filter(|check| check.is_red_able())
        .filter(|check| {
            !matches!(
                results.iter().find(|result| result.check == *check),
                Some(result) if result.outcome == CheckOutcome::Pass
            )
        })
        .collect();
    if !unproven.is_empty() {
        return GateRun {
            results,
            identity: StampIdentity::default(),
            verdict: GateVerdict::NotProven { unproven },
        };
    }
    GateRun {
        results,
        identity: StampIdentity::default(),
        verdict: GateVerdict::Green,
    }
}

/// What a gate run did to an entry's stamp.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GateRecord {
    /// The run was GREEN: the tree is stamped.
    Stamped,
    /// The run was RED: the stamp is dropped.
    Dropped,
    /// The run left the stamp untouched: not proven (never stamped
    /// GREEN, never deleted), or a GREEN run over a tree with
    /// nothing tracked.
    LeftUntouched,
}

/// Record a gate run against an entry, through the existing
/// `QueueEntry` stamp API. GREEN stamps the exact tree;
/// RED drops the stamp; NOT-PROVEN leaves it untouched — an
/// unproven run is not a verdict on the tree, so it neither
/// stamps nor deletes.
pub fn record_gate_run(
    entry: &mut QueueEntry,
    files: BTreeMap<String, String>,
    run: &GateRun,
) -> GateRecord {
    match &run.verdict {
        GateVerdict::Green => {
            if entry.record_gate_green_stamped(files, run.provenance(), run.check_provenance()) {
                // The stamp carries the expanded identity its
                // evidence judged, set from the current stamp
                // evidence on every GREEN record: a stamp
                // without identity is unknown provenance and
                // proves no filing.
                entry.record_gate_identity(&run.identity);
                // A proven source-binaries pass is the RPM-check
                // sub-record's production caller: the daemon
                // scanned the exact listing this stamp binds, so
                // the sub-record stamps proven, never attested.
                // Any other shape records nothing.
                let source_binaries: Vec<&GateOutcome> = run
                    .results
                    .iter()
                    .filter(|result| result.check == GateCheck::SourceBinaries)
                    .collect();
                if source_binaries.len() == 1
                    && source_binaries[0].outcome == CheckOutcome::Pass
                    && source_binaries[0].provenance == EvidenceProvenance::Proven
                {
                    entry.record_gate_rpms_stamped(
                        "daemon-branch-listing",
                        EvidenceProvenance::Proven,
                    );
                }
                GateRecord::Stamped
            } else {
                GateRecord::LeftUntouched
            }
        }
        GateVerdict::Red { .. } => {
            if entry.drop_gate_stamp() {
                GateRecord::Dropped
            } else {
                GateRecord::LeftUntouched
            }
        }
        GateVerdict::NotProven { .. } => GateRecord::LeftUntouched,
    }
}

/// The changelog target for [`validate_changelog`]: the target
/// snapshot the validate leaf judges the local tree against, or
/// the reason none could be resolved.
///
/// The target is supplied, never resolved here: the
/// target-resolution precedence lives in geectl's
/// `resolve_changelog_target` leaf, which resolves from a
/// directory (`.osc` checkout, git config, working copy) plus
/// an `SshObsClient` handle. The worktree-less daemon has neither,
/// so the daemon's changelog target comes from geectl's
/// `resolve_changelog_target_server` through the gateway (the
/// server-side half of that leaf), and the precedence is never
/// reimplemented in Rust. An unresolvable
/// target is UNKNOWN, never targetless-green — the skill's
/// fail-closed target rule (`notarget`, rc 2).
#[cfg(test)]
#[derive(Debug, Clone)]
pub enum ChangelogTarget {
    /// The resolved target snapshot: the target's files, read
    /// from OBS, a git ref, or a directory.
    Snapshot(PackageSnapshot),
    /// No target could be resolved, with the reason.
    Unresolved { reason: String },
}

/// Run the `changelog-validate` check through geectl's validate
/// leaf (`geectl::changelog::validate::validate`, 0.3.3): the local package
/// directory judged against the explicitly-provided target
/// snapshot. The patch-mention rule V4
/// (`patches-mentioned-in-changelog`) is judged by the leaf when a
/// target is present — it is not a separate check anymore.
///
/// The outcome mapping follows the leaf's contract and the
/// skill's fail-closed target rule:
/// - an unresolvable target is Unknown ("no resolvable changelog
///   target"), never green: without a target the V4 rule cannot
///   be judged, so the check proves nothing;
/// - a local directory that cannot be read is Unknown, not a
///   verdict on the tree;
/// - any finding is Fail, naming the rules that failed and the
///   rules the leaf skipped;
/// - no findings is Pass, but only when no rule was skipped: a
///   skipped rule is unjudged, so no findings with skips reads
///   Note, naming the skipped rules the way the geectl CLI
///   prints them (`skipped <rule>: <reason>`) — the caller may
///   supply releases and identity through `options` to judge
///   those rules instead of skipping them. A Note leaves the
///   run NOT-PROVEN, never GREEN: the CLI passes with skips
///   noted in its output, but this check does not read an
///   unjudged rule as proven.
#[cfg(test)]
pub fn validate_changelog(
    local_dir: &Path,
    target: &ChangelogTarget,
    options: ValidateOptions<'_>,
) -> CheckOutcome {
    let target_snapshot = match target {
        ChangelogTarget::Snapshot(snapshot) => snapshot,
        ChangelogTarget::Unresolved { reason } => {
            return CheckOutcome::Unknown {
                reason: format!("no resolvable changelog target: {}", strip_newlines(reason)),
            };
        }
    };
    let local = match PackageSnapshot::from_dir(local_dir) {
        Ok(local) => local,
        Err(err) => {
            return CheckOutcome::Unknown {
                reason: strip_newlines(&format!(
                    "cannot read the package directory {}: {err}",
                    local_dir.display()
                )),
            };
        }
    };
    let report = geectl::changelog::validate::validate(&local, Some(target_snapshot), &options);
    // Skipped rules are exposed, never dropped: the CLI prints
    // `skipped <rule>: <reason>` lines alongside its pass/fail
    // verdict, and this check names them in its outcome too.
    let mut skipped: Vec<&str> = report.skipped.iter().map(|skip| skip.rule.id()).collect();
    skipped.sort_unstable();
    skipped.dedup();
    if report.findings.is_empty() {
        if skipped.is_empty() {
            return CheckOutcome::Pass;
        }
        // No findings but skips: the skipped rules are unjudged,
        // so the check is not proven — Note, never Pass.
        // Sorted like the Fail suffix, so the same rules read
        // in the same order from either outcome.
        let mut skipped_notes: Vec<String> = report
            .skipped
            .iter()
            .map(|skip| format!("{}: {}", skip.rule.id(), strip_newlines(&skip.reason)))
            .collect();
        skipped_notes.sort_unstable();
        return CheckOutcome::Note {
            detail: format!("skipped {}", skipped_notes.join("; ")),
        };
    }
    fail_outcome(&report, &skipped)
}

/// The Fail reason for a finding list of (rule, message) pairs:
/// the rules that failed, the finding count, and the first
/// rule's first message (sampled under its own rule name), plus
/// the skipped rules.
fn fail_reason(findings: &[(String, String)], skipped: &[&str]) -> String {
    let mut rules: Vec<&str> = findings.iter().map(|(rule, _)| rule.as_str()).collect();
    rules.sort_unstable();
    rules.dedup();
    // The sampled message belongs to the first rule in the sorted
    // list: sampling findings[0] could quote a later rule's
    // message under an earlier rule's name.
    let first_rule = rules[0];
    let first = findings
        .iter()
        .find(|(rule, _)| rule == first_rule)
        .expect("the first sorted rule has a finding");
    let mut reason = format!(
        "{} ({} finding{}): {}",
        rules.join(", "),
        findings.len(),
        if findings.len() == 1 { "" } else { "s" },
        strip_newlines(&first.1),
    );
    if !skipped.is_empty() {
        reason.push_str(&format!("; skipped {}", skipped.join(", ")));
    }
    reason
}

/// The Fail outcome for a validation report with findings.
#[cfg(test)]
fn fail_outcome(report: &ValidationReport, skipped: &[&str]) -> CheckOutcome {
    let findings: Vec<(String, String)> = report
        .findings
        .iter()
        .map(|finding| (finding.rule.id().to_string(), finding.message.clone()))
        .collect();
    CheckOutcome::Fail {
        reason: fail_reason(&findings, skipped),
    }
}

/// A snapshot's files as the registry validator's pairs.
pub(crate) fn snapshot_pairs(snapshot: &PackageSnapshot) -> Vec<(String, String)> {
    snapshot
        .files
        .iter()
        .map(|(name, content)| (name.clone(), content.clone()))
        .collect()
}

/// Validate a `.changes` entry from snapshots the caller read
/// through the gateway (no worktree): the branch snapshot against
/// the filing target's snapshot, or no target when the target
/// carries no package yet (a Gitea pool filing has no OBS target
/// snapshot). The findings are scoped to the submission: the
/// unscoped leaf judges the whole `.changes` file, so a defect in
/// frozen history the submission did not touch — two tail entries
/// sharing a timestamp, as in tmux — refuses the gate. The scoped
/// report comes from geectl's registry validator
/// ([`ChangelogValidator::report`]) judged with the caller's own
/// options and expected references riding in the run context:
/// identity, release list, entry count, downgrade handling and
/// expected CVE/bug references are all judged by that one run, so
/// its findings and skipped rules are the whole verdict — the
/// daemon merges no second run into it and reimplements none of
/// the scoping.
///
/// The skipped-rule mapping differs from the directory form
/// only in the whitelist: a report with no findings passes when
/// the only skipped rule is upstream-releases and the local spec
/// carries the planned version — the daemon cannot fetch the
/// upstream release list (the plan carries the confirmed upstream
/// version, not the list), so that rule always skips here, and
/// the release-list comparison is the collector's already-done
/// job (the version was confirmed against it before the plan was
/// built). A tree at another version was never confirmed against
/// the list, so the skip proves nothing about it. Any other
/// skipped rule reads Note, never Pass: an unjudged rule is not a
/// proven one. The skipped rules are named in the run log, never
/// silently passed: a Pass here means no rule failed and nothing
/// but the whitelisted rule skipped. An unreadable snapshot is
/// the caller's Unknown, never a Pass.
pub fn validate_changelog_snapshots(
    local: &PackageSnapshot,
    target: Option<&PackageSnapshot>,
    options: &ValidateOptions<'_>,
    planned_version: &str,
    spec_name: &str,
    expected: &ExpectedRefs<'_>,
) -> CheckOutcome {
    let new_files = EffectivePackage::new(snapshot_pairs(local));
    let base_files = target.map(|t| EffectivePackage::new(snapshot_pairs(t)));
    let report = ChangelogValidator.report(
        &new_files,
        base_files.as_ref(),
        ValidationCtx {
            changelog: Some(ChangelogInputs { options, expected }),
            ..ValidationCtx::default()
        },
    );
    let findings: Vec<(String, String)> = report
        .findings
        .iter()
        .map(|finding| {
            (
                finding.rule.id().to_string(),
                format!("{}:{}: {}", finding.file, finding.line, finding.message),
            )
        })
        .collect();
    if !findings.is_empty() {
        // Sorted and deduped like `validate_changelog`, so the
        // Fail reason names the skipped rules in the same order
        // from either outcome.
        let mut skipped: Vec<&str> = report.skipped.iter().map(|skip| skip.rule.id()).collect();
        skipped.sort_unstable();
        skipped.dedup();
        return CheckOutcome::Fail {
            reason: fail_reason(&findings, &skipped),
        };
    }
    if !report.skipped.is_empty() {
        let mut skipped_notes: Vec<String> = report
            .skipped
            .iter()
            .map(|skip| format!("{}: {}", skip.rule.id(), strip_newlines(&skip.reason)))
            .collect();
        skipped_notes.sort_unstable();
        // Only the documented upstream-releases skip reads Pass,
        // and only when the branch tree carries the planned
        // version: the daemon cannot fetch the upstream release
        // list — the plan carries the confirmed upstream version,
        // not the list — so that rule always skips here. Any other
        // skipped rule is unjudged, so the check is not proven —
        // Note, never Pass.
        let only_upstream_releases = report
            .skipped
            .iter()
            .all(|skip| skip.rule == Rule::UpstreamReleases);
        let version_matches =
            local_spec_version(local, spec_name).is_some_and(|version| version == planned_version);
        if only_upstream_releases && version_matches {
            eprintln!(
                "changelog validate: no findings; skipped {}",
                skipped_notes.join("; ")
            );
            return CheckOutcome::Pass;
        }
        return CheckOutcome::Note {
            detail: format!("skipped {}", skipped_notes.join("; ")),
        };
    }
    CheckOutcome::Pass
}

/// The `Version:` of the named spec in the local snapshot, when
/// it carries one: the version the branch tree actually ships
/// for the entry package, for the upstream-releases whitelist
/// (see [`validate_changelog_snapshots`]). The stem spec is
/// named by the caller: a multi-spec snapshot's first spec by
/// name is not necessarily the entry package's.
fn local_spec_version(local: &PackageSnapshot, spec_name: &str) -> Option<String> {
    local
        .files
        .get(spec_name)
        .or_else(|| {
            local
                .files
                .iter()
                .find(|(name, _)| name.eq_ignore_ascii_case(spec_name))
                .map(|(_, text)| text)
        })
        .and_then(|text| parse_spec_version(text))
}

/// The daemon-computed gate evidence for one completed plan: the
/// exact branch listing the stamp binds, the hash-verified local
/// snapshot read from that listing, the filing target's snapshot
/// when one exists, and the outcomes the daemon already computed
/// itself (changelog validation, the OBS build-state read, the
/// pinned spec-cleaner run). The worker's claimed steps are not
/// evidence here: the adversarial leg reads the daemon
/// grader's bound verdict and the spec-notices leg reads
/// the daemon rpmcrab run's evidence, both passed as
/// [`LegEvidence`]; only the claim-decided skill-scripts leg
/// reads a claim, as a plain boolean in the evidence; the
/// remaining attested legs are inferred from daemon
/// evidence, never claimed.
pub struct DaemonGateEvidence<'a> {
    /// The exact branch listing: file name to content hash.
    pub listing: &'a BTreeMap<String, String>,
    /// The local snapshot (spec + changes) verified against the
    /// listing, or `None` when it could not be read or the branch
    /// moved between reads: every snapshot leg then reads Unknown.
    pub local: Option<&'a PackageSnapshot>,
    /// The filing target's snapshot: every spec/changes byte
    /// the target read returned, retained even when the target
    /// carries no stem `.changes` (its spec bytes are the
    /// downgrade/copyright base). `None` only when no target
    /// byte was read — the comparisons never ran, so the
    /// source leg reads Unknown, never a proven Pass over
    /// them.
    pub target: Option<&'a PackageSnapshot>,
    /// The byte-judged files' raw bytes by plain name
    /// (patches, zips, signatures, keyrings) plus the signed
    /// payloads a detached signature signs, read from the
    /// branch and verified against the listing hash, for
    /// geectl's `ByteContentValidator` signature
    /// verification. `None` when the byte read did not run
    /// or could not be verified: the byte rules then report
    /// skipped and the source leg reads Unknown, never a
    /// silent Pass. `Some` (possibly empty) is a complete
    /// read of every byte-judged and signed-payload listing
    /// entry.
    pub byte_files: Option<&'a BTreeMap<String, Vec<u8>>>,
    /// The filing target's signing state (keyring names and
    /// verified bytes, signature names), the previous side
    /// of the signing delta guard
    /// (`crate::signing_delta`). `Some` with empty sets is a
    /// proven-unsigned previous package (or a first
    /// submission): signing added against it is accepted.
    /// `None` is a previous state that was not read: the
    /// delta comparison did not run and the source leg
    /// reads Unknown, never a proven Pass over it.
    pub target_signing: Option<&'a SigningState>,
    /// The filing target's project, naming the target the
    /// EVR downgrade guard judges against: the changelog
    /// target's project, or the Leap release project on the
    /// Gitea arm (whose pool base snapshot is the downgrade
    /// base). The guard judges every target kind, Factory
    /// included. `None` names no target, so the source leg
    /// reads Unknown rather than stamping a proven Pass over
    /// an unnamed comparison.
    pub target_project: Option<&'a str>,
    /// The OBS package the filing names: the identity a
    /// downgrade override binds (the spec `Name:` may differ).
    pub package: Option<&'a str>,
    /// The daemon-run changelog validation outcome.
    pub changelog: CheckOutcome,
    /// The daemon-read OBS build-state outcome
    /// ([`build_gate_outcome`] over the gateway read, or Unknown
    /// when the read failed).
    pub build: CheckOutcome,
    /// The daemon-run pinned spec-cleaner outcome
    /// ([`spec_cleaner_outcome`]).
    pub spec_cleaner: CheckOutcome,
    /// The daemon-judged build-cycle outcome
    /// (`crate::build_cycle::build_cycle_outcome` over the
    /// target graph and the candidate's resolved dependencies,
    /// or Unknown when either read failed).
    pub build_cycle: CheckOutcome,
    /// The daemon-judged reverse-dependency outcome
    /// (`crate::rdeps::dropped_names_outcome` over the names
    /// the candidate drops, or Unknown when the graph or
    /// candidate read failed).
    pub rdeps: CheckOutcome,
    /// The daemon's tracked read for the plan package: the
    /// loaded config scope does not exclude it. `Some(true)`
    /// is a proven Pass, `Some(false)` a proven Fail (the
    /// operator excluded the package; it must not file),
    /// `None` no scope was supplied and the leg is Unknown —
    /// never an attested Pass nobody attested. Listed-scope
    /// membership is enforced at discovery/dispatch; the
    /// gate re-reads the exclusion, the one scope fact that
    /// must still hold at filing time for every arm
    /// (maintenance included).
    pub tracked: Option<bool>,
    /// The executor attested the skill-driven steps (branch
    /// and bump ran under the packaging skill): the
    /// skill-scripts leg rests on that attestation, like
    /// the residual legs. Unattested it reads Unknown.
    pub skill_scripts_attested: bool,
    /// The daemon-read new-package ownership outcome
    /// ([`ownership_outcome`] over the gateway owner/person/
    /// group reads, Pass when the filing introduces no package
    /// to Factory, or Unknown when a read failed).
    pub ownership: CheckOutcome,
    /// The package the filing submits as: the target the
    /// source-policy `Name:`/spec/changes stem match judges
    /// against (the devel name on the Factory arm, the
    /// entry name on maintenance/Gitea). Distinct from
    /// `package`, the OBS identity a downgrade override
    /// binds. `None` leaves that rule unjudged, so the
    /// source leg reads Unknown rather than stamping a
    /// proven Pass over it.
    pub filing_package: Option<&'a str>,
    /// The URL downloader the source leg's URL enforce
    /// comparison fetches through. `None` leaves a pending
    /// URL download unjudged, so the source leg reads Unknown
    /// over it instead of passing silently.
    pub url_downloader: Option<&'a (dyn UrlDownloader + Send + Sync)>,
    /// What the listing's `_service:*` entries are: stored
    /// service output on the OBS arms, committed files in
    /// the Gitea arm's git tree.
    pub listing_kind: ListingKind,
    /// Filing source packages beyond the branch package this
    /// evidence binds (a multi-package maintenance payload):
    /// their source, download, spec-cleaner, changelog,
    /// build and branch-tree legs were not daemon-computed
    /// and their trees are not stamp-bound, so every
    /// per-package leg reads Unknown naming them — the run
    /// stays NOT-PROVEN, never a proven GREEN over unjudged
    /// siblings. Empty for the single-package filings the
    /// payload builders construct.
    pub sibling_packages: &'a [String],
    /// The exact source file names the judged package's
    /// `source_binaries_allow:` override exempts from the
    /// `source-binaries` scan. Empty when no override lists
    /// any: every artifact name then fails.
    pub source_binaries_allow: &'a [String],
    /// The soname/ABI outcome the daemon computed from the
    /// candidate and previous binary metadata
    /// ([`soname_abi_outcome`], or Unknown when either read
    /// failed).
    pub soname_abi: CheckOutcome,
    /// The abi-symbols warning outcome the daemon computed
    /// from the candidate and previous RPM symbol surfaces
    /// (`crate::abi_symbols::abi_symbols_outcome`, or
    /// Unknown when either read failed). Non-red-able: a
    /// Note or Unknown here never changes the verdict.
    pub abi_symbols: CheckOutcome,
    /// The operator's recorded intentional-downgrade
    /// decisions from config: a proven downgrade one of them
    /// names exactly (package, target project, EVR pair) is
    /// allowed and logged with its decision, never silent.
    /// Empty authorizes nothing.
    pub downgrade_overrides: &'a [DowngradeOverride],
    /// The daemon-computed duplicated-binaries outcome
    /// (`crate::duplicated_binaries::duplicated_binaries_outcome`
    /// over the candidate binaries and the target repository
    /// listing the worker read, or Unknown when either read
    /// failed).
    pub duplicated_binaries: CheckOutcome,
    /// The merged-repo installcheck outcome the daemon
    /// computed from the candidate and target repository
    /// metadata ([`crate::installcheck::installcheck_outcome`],
    /// or Unknown when that metadata was not read — an
    /// unread merged repo is never a Pass).
    pub installcheck: CheckOutcome,
}

/// Whether a name is a spec file. The one predicate every
/// consumer uses — snapshot reads, the gate legs, the cleaner,
/// the diff classifier — matched case-insensitively like
/// geectl's validators read, so a spec the daemon read
/// (`Bar.SPEC`) is judged by every leg and a package whose
/// only spec is case-variant (`Foo.SPEC`) judges instead of
/// reading Unknown for its spelling.
pub(crate) fn is_spec_file(name: &str) -> bool {
    has_suffix_ignore_case(name, ".spec")
}

/// Whether `name` is a package rpmlintrc the daemon rpmcrab
/// leg stages beside the branch specs: rpmcrab discovers
/// `<stem>-rpmlintrc` / `<stem>.rpmlintrc` beside a spec it
/// judges, so a listing filter file the leg did not stage
/// would false-red findings the package filters. The one
/// predicate the leg's staging and reconciliation read.
pub(crate) fn is_rpmlintrc_file(name: &str) -> bool {
    has_suffix_ignore_case(name, "-rpmlintrc") || has_suffix_ignore_case(name, ".rpmlintrc")
}

/// Whether a name is a `.changes` file, matched
/// case-insensitively like [`is_spec_file`].
pub(crate) fn is_changes_file(name: &str) -> bool {
    has_suffix_ignore_case(name, ".changes")
}

/// The entry count of a `.changes` text: separator lines
/// (unindented, ten or more hyphens) immediately followed by
/// an entry header (`<weekday> <month> <day> ... <year> ...`).
/// A dash-only rule inside an entry body — indented, or
/// followed by body text rather than a header — is not an
/// entry, so the count names actual entries, not every
/// hyphen run the text carries.
fn changes_entry_count(text: &str) -> usize {
    let lines: Vec<&str> = text.lines().collect();
    lines
        .windows(2)
        .filter(|pair| {
            let separator = pair[0];
            separator.len() >= 10
                && separator.bytes().all(|b| b == b'-')
                && is_changes_entry_header(pair[1])
        })
        .count()
}

/// True for a `.changes` entry header line: weekday, month,
/// day of month, and a four-digit year among the remaining
/// words (`Tue Dec 23 12:00:00 UTC 2026 - Name <mail>`,
/// `Tue Nov 24 2026 mail`). The weekday/month/day shape pins
/// it to a header rather than entry body text.
fn is_changes_entry_header(line: &str) -> bool {
    let mut words = line.split_whitespace();
    let weekday = matches!(
        words.next(),
        Some("Mon" | "Tue" | "Wed" | "Thu" | "Fri" | "Sat" | "Sun")
    );
    let month = matches!(
        words.next(),
        Some(
            "Jan"
                | "Feb"
                | "Mar"
                | "Apr"
                | "May"
                | "Jun"
                | "Jul"
                | "Aug"
                | "Sep"
                | "Oct"
                | "Nov"
                | "Dec"
        )
    );
    let day = words
        .next()
        .is_some_and(|day| day.parse::<u32>().is_ok_and(|day| (1..=31).contains(&day)));
    weekday
        && month
        && day
        && words.any(|word| word.len() == 4 && word.bytes().all(|b| b.is_ascii_digit()))
}

/// Whether a name is a spec/changes text file.
pub(crate) fn is_text_file(name: &str) -> bool {
    is_spec_file(name) || is_changes_file(name)
}

/// The spec/changes files in the listing whose bytes the
/// snapshot does not carry: a plain text file the snapshot
/// never read, or a service-generated spec/changes (its
/// expanded bytes are generated, never the committed namesake's
/// bytes the snapshot may hold). A non-empty list means the
/// validator view is incomplete — the unread spec's sources
/// are unjudged and its tarball would read stray — so the
/// snapshot legs read Unknown, never a verdict on a partial
/// view. The worker reads every plain spec/changes in the
/// listing into the snapshot, so in production only a
/// generated spec/changes reaches this guard.
fn unread_text_files(listing: &BTreeMap<String, String>, local: &PackageSnapshot) -> Vec<String> {
    // Spec/changes only: an unread baselibs.conf unknowns
    // the source-validator leg through the policy judge's
    // own unknown, never the changelog/spec-cleaner/
    // download-files legs this list guards — they judge
    // spec/changes bytes, not baselibs references.
    let mut unread = BTreeSet::new();
    for name in listing.keys() {
        if listing_metadata(name).is_some() {
            continue;
        }
        match generated_plain_name(name) {
            Some(plain) if is_text_file(plain) => {
                unread.insert(plain.to_string());
            }
            Some(_) => {}
            None if is_text_file(name) && !local.files.contains_key(name) => {
                unread.insert(name.clone());
            }
            None => {}
        }
    }
    unread.into_iter().collect()
}

/// The effective package the typed validators judge, in expanded
/// shape — the view geectl's filing check builds: every name in
/// the exact listing, service-generated entries under their
/// plain names (`_service:download_files:foo-2.0.tar.gz` is
/// `foo-2.0.tar.gz`, so a generated tarball resolves the spec
/// source that names it), the snapshot's bytes for the files
/// the daemon read (every spec + changes) and no bytes for the
/// rest — the source-files validator judges names and spec
/// entries, never tarball bytes. The `_service` definition
/// itself stays in, so generated-source resolution can see it;
/// `_link` and `_aggregate` stay out, committed or
/// service-generated under their plain names (the snapshot
/// read already fails closed when the stem spec is not in the
/// listing, and aggregation metadata is no stray source
/// file). A committed
/// and a generated namesake collapse to one entry, as in the
/// expanded listing.
fn listing_package(
    listing: &BTreeMap<String, String>,
    local: &PackageSnapshot,
    byte_files: Option<&BTreeMap<String, Vec<u8>>>,
) -> EffectivePackage {
    let mut pairs: BTreeMap<String, String> = BTreeMap::new();
    for name in listing.keys() {
        if matches!(
            listing_metadata(name),
            Some(ListingMetadata::Link | ListingMetadata::Aggregate)
        ) {
            continue;
        }
        let plain = generated_plain_name(name).unwrap_or(name.as_str());
        let content = local.files.get(plain).cloned().unwrap_or_default();
        pairs.entry(plain.to_string()).or_insert(content);
    }
    let view = EffectivePackage::new(pairs.into_iter().collect());
    match byte_files {
        Some(bytes) => view.with_file_bytes(
            bytes
                .iter()
                .map(|(name, bytes)| (name.clone(), bytes.clone())),
        ),
        None => view,
    }
}

/// Whether one `source-urls` skipped line is a pure skip: a
/// source the validator scan judged without downloading, in
/// its `skipped: source-urls: <reason>: <file>` shape. The
/// recognised reasons are the scan's pure outcomes; anything
/// else (a pending download no downloader fetched, a missing
/// input, an unrecognised reason) is not pure and the caller
/// reads it Unknown — fail-closed on prose this leg has not
/// judged, never a silent Pass.
fn url_skip_is_pure(line: &str) -> bool {
    const PURE_REASONS: [&str; 5] = [
        "non-http(s) URL",
        "unresolved macro",
        "no committed md5",
        "service-generated",
        "no committed file",
    ];
    PURE_REASONS.iter().any(|reason| {
        line.strip_prefix("skipped: source-urls: ")
            .and_then(|rest| rest.strip_prefix(reason))
            .is_some_and(|rest| rest.starts_with(": "))
    })
}

/// The `source_validator` outcome, computed by the daemon through
/// geectl's typed validators — copyright holder, source files
/// (the unmentioned-file rule), patches applied, byte content
/// (empty/non-validating patch, encrypted/empty zip,
/// signature verification against the package keyring over
/// the evidence bytes), spec shape
/// (`Name:`/`Version:` and the deprecated `rust-packaging`
/// requirement) and the URL enforce
/// comparison — beside freshcrab's EVR downgrade guard, the
/// signing delta guard (keyring/signature dropped or keyring
/// material changed against the target refuses for human
/// analysis; verification alone passes a dropped keyring
/// vacuously), and
/// the source-policy judge (`_service` modes, stray
/// generated files, `Name:`/spec/target match, and the
/// ingested Factory rules: keyring count, stale `.changes`,
/// forbidden `%files` paths, `baselibs.conf` references,
/// rust audit warnings), over the
/// exact listing and snapshot. The guard judges the
/// submitted EVR against the target EVR on every target
/// kind, Factory included: the registry's version-only
/// downgrade validator never runs on a Tumbleweed target
/// and reads no epoch or release, so it is not the
/// downgrade leg here. An error finding or a downgrade is
/// Fail; warnings alone pass (the registry's own severity
/// contract: a warning is reported, an error refuses). The
/// changelog validator is the separate `changelog-validate`
/// leg. A missing snapshot is Unknown, never Pass; so is a
/// comparison that never ran or could not be judged — no
/// target named, no base snapshot read, a malformed/missing
/// deciding EVR input, a source-policy rule the evidence
/// cannot judge, or a URL download no downloader fetched.
/// The URL validator's pure skips (a non-http(s) URL, an
/// unresolved macro, a service-generated tarball, a
/// committed name with no md5) are its own contract, judged
/// the same at filing; only a pending download reads
/// Unknown here. The no-md5 skip is arm-wide on the Gitea
/// arm, whose git listing carries blob SHAs, never md5s:
/// URL enforce does not judge there, and the filing leg
/// judges the download instead.
fn source_validator_outcome(evidence: &DaemonGateEvidence<'_>) -> CheckOutcome {
    let Some(local) = evidence.local else {
        return CheckOutcome::Unknown {
            reason: "no verified branch snapshot to validate".to_string(),
        };
    };
    // The policy judge runs before the spec check: a
    // spec-less package (kiwi, Dockerfile, mkosi) still
    // carries service rules, and a proven policy refusal is
    // Fail even though the spec legs cannot judge it.
    // The policy judge runs under the unwind guard every
    // policy evaluation shares: a parser panic over the
    // submitted files reads Unknown for this package,
    // never a worker crash.
    let policy = match judge_source_policy_guarded(
        evidence.filing_package,
        evidence.listing_kind,
        &evidence.listing.keys().cloned().collect(),
        &local.files,
    ) {
        Ok(policy) => policy,
        Err(message) => {
            return CheckOutcome::Unknown {
                reason: format!("source-policy run panicked: {message}"),
            };
        }
    };
    // Findings surface in the daemon log, errors and
    // warnings alike — the outcome reason samples one
    // message, and upstream #174 is exactly the dropped
    // remainder; the policy set itself is deduplicated
    // and bounded with a truncation summary. Warnings
    // never refuse: the registry
    // severity contract is reported-and-proceeds.
    for finding in &policy.findings {
        eprintln!(
            "source validator: error: {}: {}",
            finding.rule, finding.message
        );
    }
    for warning in &policy.warnings {
        eprintln!(
            "source validator: warning: {}: {}",
            warning.rule, warning.message
        );
    }
    // The signing delta guard over the exact listing and the
    // target's signing state: a dropped keyring/signature or
    // changed keyring material is a proven trust downgrade
    // and refuses beside the policy findings on every path
    // below; an unread previous state or unread keyring
    // bytes read Unknown, never a silent Pass. A linked OBS
    // candidate listing is unread on the candidate side: the
    // plain listing names `_link` plus local overrides only,
    // so its signing names are partial and prove neither a
    // drop nor a clean delta. A git tree listing names every
    // committed file, `_link` included, and judges as listed.
    let candidate_linked = evidence.listing_kind == ListingKind::Obs
        && evidence
            .listing
            .keys()
            .any(|name| listing_metadata(name) == Some(ListingMetadata::Link));
    // Constructed lazily: a linked candidate's state is
    // discarded unread, so its keyring bytes are never
    // cloned just to be thrown away.
    let current_signing = (!candidate_linked).then(|| {
        SigningState::from_names(
            evidence
                .listing
                .keys()
                .filter(|name| {
                    !matches!(
                        listing_metadata(name),
                        Some(ListingMetadata::Link | ListingMetadata::Aggregate)
                    )
                })
                .map(|name| generated_plain_name(name).unwrap_or(name.as_str())),
            |name| {
                evidence
                    .byte_files
                    .and_then(|bytes| bytes.get(name).cloned())
            },
        )
    });
    let signing_delta = judge_signing_delta(evidence.target_signing, current_signing.as_ref());
    for (rule, message) in &signing_delta.findings {
        eprintln!("source validator: error: {rule}: {message}");
    }
    if !local.files.keys().any(|name| is_spec_file(name)) {
        // A proven byte-content refusal stands beside the
        // policy findings even with no spec to judge.
        let byte_view = listing_package(evidence.listing, local, evidence.byte_files);
        let byte_pairs: Vec<(String, String)> = ByteContentValidator
            .validate(&byte_view, None, ValidationCtx::default())
            .into_iter()
            .filter(|finding| finding.severity == Severity::Error)
            .map(|finding| (finding.rule.to_string(), finding.message.clone()))
            .collect();
        if !policy.findings.is_empty()
            || !byte_pairs.is_empty()
            || !signing_delta.findings.is_empty()
        {
            let mut pairs: Vec<(String, String)> = policy
                .findings
                .iter()
                .map(|finding| (finding.rule.to_string(), finding.message.clone()))
                .collect();
            pairs.extend(byte_pairs);
            pairs.extend(
                signing_delta
                    .findings
                    .iter()
                    .map(|(rule, message)| (rule.to_string(), message.clone())),
            );
            let unknowns: Vec<&str> = policy
                .unknowns
                .iter()
                .chain(signing_delta.unknowns.iter())
                .map(String::as_str)
                .collect();
            return CheckOutcome::Fail {
                reason: fail_reason(&pairs, &unknowns),
            };
        }
        let mut reasons = vec!["branch snapshot carries no spec to validate".to_string()];
        reasons.extend(policy.unknowns.iter().cloned());
        reasons.extend(signing_delta.unknowns.iter().cloned());
        return CheckOutcome::Unknown {
            reason: reasons.join("; "),
        };
    }
    let unread = unread_text_files(evidence.listing, local);
    if !unread.is_empty() {
        // A proven finding on the exact names and bytes
        // read stays Fail beside the unread file, as on
        // the spec-less path above; only the unjudged
        // remainder reads Unknown. Proven here: the
        // policy findings, a downgrade over the specs the
        // snapshot did read (an unread spec's own bytes
        // prove nothing, so it is excluded from the
        // guard's input), and the registry error findings
        // attributable to read specs (below).
        let mut pairs: Vec<(String, String)> = policy
            .findings
            .iter()
            .map(|finding| (finding.rule.to_string(), finding.message.clone()))
            .collect();
        pairs.extend(
            signing_delta
                .findings
                .iter()
                .map(|(rule, message)| (rule.to_string(), message.clone())),
        );
        let read_pairs: Vec<(String, String)> = snapshot_pairs(local)
            .into_iter()
            .filter(|(name, _)| !unread.contains(name))
            .collect();
        if read_pairs.iter().any(|(name, _)| is_spec_file(name)) {
            let target_pairs = evidence.target.map(snapshot_pairs);
            let downgrade = judge_evr_downgrade_with_overrides(
                &read_pairs,
                target_pairs.as_deref(),
                evidence.package,
                evidence.target_project,
                evidence.downgrade_overrides,
            );
            pairs.extend(
                downgrade
                    .downgrades
                    .iter()
                    .map(|message| ("version-downgrade".to_string(), message.clone())),
            );
        }
        // The registry validators over the proven view:
        // every listing name, with bytes only for the
        // files the snapshot read — an unread file stands
        // empty, so every entry the validators judge is a
        // read spec's entry and every error they raise on
        // it is proven (unread bytes cannot add a listed
        // file or un-name a read entry). The one finding
        // an unread spec could explain is an unreferenced
        // file it might reference; that rule is dropped
        // while a spec is unread.
        {
            let mut proven: BTreeMap<String, String> = BTreeMap::new();
            for name in evidence.listing.keys() {
                if matches!(
                    listing_metadata(name),
                    Some(ListingMetadata::Link | ListingMetadata::Aggregate)
                ) {
                    continue;
                }
                let plain = generated_plain_name(name).unwrap_or(name.as_str());
                let content = if unread.iter().any(|unread| unread == plain) {
                    String::new()
                } else {
                    local.files.get(plain).cloned().unwrap_or_default()
                };
                proven.entry(plain.to_string()).or_insert(content);
            }
            let new_files = EffectivePackage::new(proven.into_iter().collect());
            let new_files = match evidence.byte_files {
                Some(bytes) => new_files.with_file_bytes(
                    bytes
                        .iter()
                        .map(|(name, bytes)| (name.clone(), bytes.clone())),
                ),
                None => new_files,
            };
            let base_files = evidence
                .target
                .map(|target| EffectivePackage::new(snapshot_pairs(target)));
            let committed = ListingCommitted {
                listing: evidence.listing,
            };
            let ctx = ValidationCtx {
                target_kind: evidence.target_project.map(target_kind_for),
                downloader: evidence.url_downloader,
                committed: Some(&committed),
                ..ValidationCtx::default()
            };
            let spec_unread = unread.iter().any(|name| is_spec_file(name));
            pairs.extend(
                [
                    &CopyrightHolderValidator as &dyn SourceValidator,
                    &SourceFilesValidator,
                    &PatchesAppliedValidator,
                    &ByteContentValidator,
                    &SpecShapeValidator,
                    &SourceUrlValidator,
                ]
                .iter()
                .flat_map(|validator| validator.validate(&new_files, base_files.as_ref(), ctx))
                .filter(|finding| finding.severity == Severity::Error)
                .filter(|finding| !(spec_unread && finding.rule == "source-file-unreferenced"))
                // An unread spec stands empty in the proven
                // view: its missing-Name/Version shape
                // findings are artifacts of the empty bytes,
                // not proven problems.
                .filter(|finding| {
                    !unread.iter().any(|name| {
                        is_spec_file(name) && finding.message.starts_with(&format!("{name}:"))
                    })
                })
                .map(|finding| (finding.rule.to_string(), finding.message.clone())),
            );
        }
        if !pairs.is_empty() {
            let mut unknowns: Vec<String> = policy.unknowns.clone();
            unknowns.extend(signing_delta.unknowns.iter().cloned());
            unknowns.push(format!(
                "branch listing carries spec/changes the snapshot did not read: {}",
                unread.join(", ")
            ));
            return CheckOutcome::Fail {
                reason: fail_reason(
                    &pairs,
                    &unknowns.iter().map(String::as_str).collect::<Vec<_>>(),
                ),
            };
        }
        let mut reasons = policy.unknowns.clone();
        reasons.extend(signing_delta.unknowns.iter().cloned());
        reasons.push(format!(
            "branch listing carries spec/changes the snapshot did not read: {}",
            unread.join(", ")
        ));
        return CheckOutcome::Unknown {
            reason: reasons.join("; "),
        };
    }
    let new_files = listing_package(evidence.listing, local, evidence.byte_files);
    let base_files = evidence
        .target
        .map(|target| EffectivePackage::new(snapshot_pairs(target)));
    let target_kind = evidence.target_project.map(target_kind_for);
    let committed = ListingCommitted {
        listing: evidence.listing,
    };
    let ctx = ValidationCtx {
        target_kind,
        downloader: evidence.url_downloader,
        committed: Some(&committed),
        ..ValidationCtx::default()
    };
    let findings: Vec<_> = [
        &CopyrightHolderValidator as &dyn SourceValidator,
        &SourceFilesValidator,
        &PatchesAppliedValidator,
        &ByteContentValidator,
        &SpecShapeValidator,
        &SourceUrlValidator,
    ]
    .iter()
    .flat_map(|validator| validator.validate(&new_files, base_files.as_ref(), ctx))
    .collect();
    for finding in &findings {
        eprintln!(
            "source validator: {}: {}: {}",
            finding.severity.as_str(),
            finding.rule,
            finding.message
        );
    }
    // The EVR downgrade guard over the snapshot spec bytes,
    // on every target kind. No base snapshot is its recorded
    // first-submission skip, which the no-base Unknown below
    // still refuses to stamp proven (the copyright comparison
    // never ran either).
    let local_pairs = snapshot_pairs(local);
    let target_pairs = evidence.target.map(snapshot_pairs);
    let downgrade = judge_evr_downgrade_with_overrides(
        &local_pairs,
        target_pairs.as_deref(),
        evidence.package,
        evidence.target_project,
        evidence.downgrade_overrides,
    );
    for allowed in &downgrade.allowed {
        eprintln!("source validator: {allowed}");
    }
    let mut pairs: Vec<(String, String)> = findings
        .iter()
        .filter(|finding| finding.severity == Severity::Error)
        .map(|finding| (finding.rule.to_string(), finding.message.clone()))
        .collect();
    pairs.extend(
        downgrade
            .downgrades
            .iter()
            .map(|message| ("version-downgrade".to_string(), message.clone())),
    );
    pairs.extend(
        policy
            .findings
            .iter()
            .map(|finding| (finding.rule.to_string(), finding.message.clone())),
    );
    pairs.extend(
        signing_delta
            .findings
            .iter()
            .map(|(rule, message)| (rule.to_string(), message.clone())),
    );
    if !pairs.is_empty() {
        // A proven red on the bytes read stays Fail whatever
        // comparison could not run beside it; the unjudged
        // source-policy and signing comparisons are named
        // beside it, as on the spec-less and unread paths.
        let unknowns: Vec<&str> = policy
            .unknowns
            .iter()
            .chain(signing_delta.unknowns.iter())
            .map(String::as_str)
            .collect();
        return CheckOutcome::Fail {
            reason: fail_reason(&pairs, &unknowns),
        };
    }
    if !policy.unknowns.is_empty() || !signing_delta.unknowns.is_empty() {
        let mut reasons = policy.unknowns.clone();
        reasons.extend(signing_delta.unknowns.iter().cloned());
        return CheckOutcome::Unknown {
            reason: reasons.join("; "),
        };
    }
    // A patches-applied, spec-shape, or byte-content rule
    // the scan could not judge is unknown, never a silent
    // pass beside the findings that did run. The byte rules
    // skip when the evidence carries no bytes for a
    // byte-judged file, or a zip/signature shape cannot be
    // classified.
    let shape_skipped: Vec<String> = [
        &PatchesAppliedValidator as &dyn SourceValidator,
        &SpecShapeValidator,
        &ByteContentValidator,
    ]
    .iter()
    .flat_map(|validator| validator.skipped(&new_files, base_files.as_ref(), ctx))
    .collect();
    if !shape_skipped.is_empty() {
        return CheckOutcome::Unknown {
            reason: shape_skipped.join("; "),
        };
    }
    // A download past the size cap warns in the validator;
    // the comparison never ran, so the leg reads Unknown
    // like a pending download, never a proven Pass.
    if findings
        .iter()
        .any(|finding| finding.rule == "source-url-skipped")
    {
        return CheckOutcome::Unknown {
            reason: "a URL Source download passed the size cap, so the URL enforce comparison did not run"
                .to_string(),
        };
    }
    // A URL download the validator could not fetch is an
    // unjudged comparison, never a silent Pass. Only its
    // pure skips pass: a source the scan judged without
    // downloading (non-http(s), unresolved macro, service-
    // generated, no committed file or md5). Every other
    // skipped line — no downloader fetched the pending
    // download, or a reason this leg does not recognise —
    // reads Unknown, so a validator rewording its skip
    // prose can never turn an unjudged download into a
    // silent Pass.
    let url_skipped = SourceUrlValidator.skipped(&new_files, base_files.as_ref(), ctx);
    if url_skipped.iter().any(|line| !url_skip_is_pure(line)) {
        return CheckOutcome::Unknown {
            reason:
                "a URL Source download was not fetched, so the URL enforce comparison did not run"
                    .to_string(),
        };
    }
    // No error finding is a proven Pass only when every
    // comparison actually ran and could be judged. The
    // copyright validator skips quietly with no base, and an
    // unjudgeable EVR comparison is named by the guard: both
    // read Unknown, never Pass — on every arm.
    if target_kind.is_none() {
        return CheckOutcome::Unknown {
            reason: "no filing target names the version-downgrade rule".to_string(),
        };
    }
    if evidence.target.is_none() {
        return CheckOutcome::Unknown {
            reason: "no base snapshot was read, so the version-downgrade and copyright comparisons did not run".to_string(),
        };
    }
    if !downgrade.unknowns.is_empty() {
        return CheckOutcome::Unknown {
            reason: downgrade.unknowns.join("; "),
        };
    }
    CheckOutcome::Pass
}

/// The `download_files` outcome from the exact listing, judged
/// against the spec sources in the expanded view: generated
/// download output (`_service:download_files:<file>` entries)
/// proves the leg only when every generated file that needs a
/// source line is referenced by a spec entry — generated output
/// naming no spec source proves nothing about the download the
/// spec needs and reads Unknown, never Pass on any generated
/// entry. With no generated download output, the leg passes
/// when the package carries no `_service` definition (its
/// committed sources are the source-files leg's judgement) or
/// when every spec source already resolves in the expanded
/// view (a committed file, or another service's generated
/// output under its plain name); a service definition whose
/// output does not cover an unresolved source is Unknown — the
/// download the filing depends on is not proven — never an
/// attested Pass.
fn download_files_outcome(evidence: &DaemonGateEvidence<'_>) -> CheckOutcome {
    let Some(local) = evidence.local else {
        return CheckOutcome::Unknown {
            reason: "no verified branch snapshot to judge download output".to_string(),
        };
    };
    let unread = unread_text_files(evidence.listing, local);
    if !unread.is_empty() {
        return CheckOutcome::Unknown {
            reason: format!(
                "branch listing carries spec/changes the snapshot did not read: {}",
                unread.join(", ")
            ),
        };
    }
    if !local.files.keys().any(|name| is_spec_file(name)) {
        return CheckOutcome::Unknown {
            reason: "branch snapshot carries no spec to judge download output".to_string(),
        };
    }
    let generated: Vec<&str> = evidence
        .listing
        .keys()
        .filter_map(|name| {
            generated_entry(name)
                .filter(|(service, _file)| *service == "download_files")
                .map(|(_service, file)| file)
        })
        .collect();
    if generated.is_empty() && !evidence.listing.contains_key("_service") {
        return CheckOutcome::Pass;
    }
    let new_files = listing_package(evidence.listing, local, None);
    let findings = SourceFilesValidator.validate(&new_files, None, ValidationCtx::default());
    let unreferenced: Vec<&str> = generated
        .iter()
        .copied()
        .filter(|file| !geectl::changelog::files::needs_no_source_line(file))
        .filter(|file| {
            findings.iter().any(|finding| {
                finding.rule == "source-file-unreferenced"
                    && finding
                        .message
                        .starts_with(&format!("{file} is not referenced"))
            })
        })
        .collect();
    if !unreferenced.is_empty() {
        return CheckOutcome::Unknown {
            reason: format!(
                "generated download output names no spec source: {}",
                unreferenced.join(", ")
            ),
        };
    }
    // A spec source resolving to no file in the expanded view
    // is an incomplete download whatever generated output
    // matched beside it: Source0 generated and referenced
    // with Source1 missing proves nothing about Source1.
    let unresolved = findings
        .iter()
        .any(|finding| finding.rule == "source-entry-unresolved");
    if unresolved {
        return CheckOutcome::Unknown {
            reason: "a spec source resolves to no file in the branch listing, so the download the filing depends on is not proven".to_string(),
        };
    }
    // Every spec source resolves in the expanded view (the
    // source-files validator's own judgement), and every
    // generated download output above names a spec source.
    CheckOutcome::Pass
}

/// The build legs' outcome from the OBS build state the daemon
/// read itself through the gateway, judged with the shared
/// evidence discipline ([`settled_build_state`]): an in-scope
/// settled succeeded cell for `package` in the candidate
/// project the matrix was read for proves the spec parsed,
/// `%prep` ran and the build summary is determined; settled
/// failed/unresolvable/broken cells with none succeeded are
/// Fail, whatever the worker claimed; anything else — no
/// cells, only unsettled (scheduled, building, dirty) cells,
/// foreign-project or other-package statuses, stale statuses
/// in a broken/locked/excluded repository, successes only
/// outside the judged scope (the devel subset, or the
/// maintenance specified repository) — is Unknown: not
/// proven, never filed on. A mixed matrix passes this leg:
/// the submitter's parity (devel) and 1:1 (maintenance)
/// judges remain the filing authority over broken cells, so a
/// pre-existing broken cell is not re-judged stricter here.
pub fn build_gate_outcome(
    matrix: &BuildMatrix,
    package: &str,
    context: ValidationContext,
    specified_repository: Option<&str>,
) -> CheckOutcome {
    match settled_build_state(matrix, package, context, specified_repository) {
        SettledBuildState::Succeeded => CheckOutcome::Pass,
        SettledBuildState::Failed => CheckOutcome::Fail {
            reason: "OBS build state read by the daemon: no succeeded cell, settled cells failed"
                .to_string(),
        },
        SettledBuildState::Unsettled => CheckOutcome::Unknown {
            reason: "OBS build state read by the daemon carries no settled in-scope cell for the package".to_string(),
        },
    }
}

/// One holder of an ownership role, as the daemon read it: a
/// person with the outcome of reading that person, or a group
/// with the outcome of reading its members. A holder is never
/// substituted for a failed read: the lookup outcome travels
/// with the holder so the judge can tell proven-absent from
/// unread.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OwnershipHolder {
    /// A person holder and the read of that person.
    Person {
        /// The login the owner entry names.
        login: String,
        /// What reading the person proved.
        lookup: PersonLookup,
    },
    /// A group holder and the read of its members.
    Group {
        /// The group id the owner entry names.
        name: String,
        /// What reading the group proved.
        lookup: GroupLookup,
    },
}

/// What reading one ownership person proved.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PersonLookup {
    /// The person exists and is active (`confirmed`).
    Active,
    /// The person exists in a non-active state (`locked`,
    /// `deleted`, `unconfirmed`, …): named, never read as
    /// active.
    Inactive {
        /// The account state the read returned.
        state: String,
    },
    /// The person does not exist (the read 404ed).
    Missing,
    /// The person could not be read: UNKNOWN, never exists.
    Unread {
        /// Why the read failed.
        reason: String,
    },
}

/// What reading one ownership group proved.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GroupLookup {
    /// The group exists with this many members, at least one
    /// of them active. The count is `NonZeroUsize`: an empty
    /// group is [`GroupLookup::Empty`], and a zero-member
    /// live holder is unrepresentable at every match site,
    /// so `Members` always proves a live holder.
    Members(std::num::NonZeroUsize),
    /// The group exists and has no members: no live holder
    /// behind it.
    Empty,
    /// The group exists and has members, but every member read
    /// missing or inactive: no live holder behind the group.
    NoActiveMembers,
    /// The group does not exist (the read 404ed).
    Missing,
    /// The group could not be read: UNKNOWN, never exists.
    Unread {
        /// Why the read failed.
        reason: String,
    },
}

/// The effective ownership of a package new to Factory, as read:
/// the bugowner and maintainer holders over the package- and
/// project-scoped owner entries. An empty list is proven-empty
/// (the owner search ran and named no holder), never a failed
/// read — a failed owner search is the caller's Unknown and
/// never reaches this struct. A list may stop at the first live
/// holder: once a role is proven held, its remaining holders
/// need no read, so their absence proves nothing either way.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OwnershipRead {
    /// Holders of role `bugowner`.
    pub bugowners: Vec<OwnershipHolder>,
    /// Holders of role `maintainer`.
    pub maintainers: Vec<OwnershipHolder>,
}

/// The `ownership` outcome for a package new to Factory: the
/// package must land owned. Each role is held when at least
/// one holder is live — a `confirmed` person, or a group with
/// an active member. Dead holders (missing, inactive, empty
/// name, group with no active member) beside a live one do
/// not refuse, at any scope: the rule is the group rule
/// applied uniformly, so ancestor metadata the submitter does
/// not control cannot red a well-owned package. A role with
/// no holder at all, or with holders all proven dead, refuses
/// (Fail, naming the role and the dead holders). A role with
/// no live holder and at least one unread holder is Unknown,
/// never a pass and never a proven refusal: the unread holder
/// might be the live one. Proven failures dominate Unknown
/// across roles, so a proven-unowned role beside an unread
/// one is RED, not merely not-proven.
pub fn ownership_outcome(read: &OwnershipRead) -> CheckOutcome {
    let mut failures: BTreeSet<String> = BTreeSet::new();
    let mut unknowns: BTreeSet<String> = BTreeSet::new();
    for (role, holders) in [
        ("bugowner", &read.bugowners),
        ("maintainer", &read.maintainers),
    ] {
        let mut live = false;
        let mut dead: Vec<String> = Vec::new();
        let mut unread: Vec<String> = Vec::new();
        for holder in holders {
            match holder {
                OwnershipHolder::Person { login, lookup } => {
                    if login.trim().is_empty() {
                        dead.push(format!("{role} holder name is empty"));
                        continue;
                    }
                    match lookup {
                        PersonLookup::Active => live = true,
                        PersonLookup::Inactive { state } => {
                            dead.push(format!("{role} {login:?} is inactive (state {state:?})"));
                        }
                        PersonLookup::Missing => {
                            dead.push(format!("{role} {login:?} does not exist"));
                        }
                        PersonLookup::Unread { reason } => {
                            unread.push(format!("could not read {role} {login:?}: {reason}"));
                        }
                    }
                }
                OwnershipHolder::Group { name, lookup } => {
                    if name.trim().is_empty() {
                        dead.push(format!("{role} holder name is empty"));
                        continue;
                    }
                    match lookup {
                        GroupLookup::Empty => {
                            dead.push(format!("{role} group {name:?} has no members"));
                        }
                        GroupLookup::Members(_) => live = true,
                        GroupLookup::NoActiveMembers => {
                            dead.push(format!("{role} group {name:?} has no active members"));
                        }
                        GroupLookup::Missing => {
                            dead.push(format!("{role} group {name:?} does not exist"));
                        }
                        GroupLookup::Unread { reason } => {
                            unread.push(format!("could not read {role} group {name:?}: {reason}"));
                        }
                    }
                }
            }
        }
        if live {
            continue;
        }
        if holders.is_empty() {
            failures.insert(format!(
                "new package has no {role} holder: it would land unowned"
            ));
        } else if unread.is_empty() {
            failures.extend(dead);
        } else {
            unknowns.extend(unread);
            unknowns.extend(dead);
        }
    }
    if !failures.is_empty() {
        CheckOutcome::Fail {
            reason: failures.into_iter().collect::<Vec<_>>().join("; "),
        }
    } else if !unknowns.is_empty() {
        CheckOutcome::Unknown {
            reason: unknowns.into_iter().collect::<Vec<_>>().join("; "),
        }
    } else {
        CheckOutcome::Pass
    }
}

/// Runs the pinned spec-cleaner over one spec's exact bytes and
/// judges whether full mode would change it. The daemon image
/// carries the pinned tool beside the worker tooling; a host
/// without it reads Unknown, never an attested fallback.
pub trait SpecCleanerRunner {
    /// Pass when full-mode spec-cleaner leaves `spec_text`
    /// byte-identical, Fail when it would rewrite it, Unknown
    /// when the tool cannot run or errors.
    fn check(&self, spec_name: &str, spec_text: &str) -> CheckOutcome;
}

/// The system spec-cleaner: `spec-cleaner -i --remove-groups
/// --suse-copyright` over a temp copy of the exact snapshot spec,
/// byte-compared after. The spec name is reduced to its file name
/// inside a fresh temp dir, so a crafted name cannot escape it.
/// The exec is pinned and scrubbed: only the daemon image's
/// `/usr/local/bin/spec-cleaner` symlink (the pinned version,
/// verified in the image build) ever runs — off-image, with
/// the symlink absent, the leg reads Unknown, never an
/// unpinned tool resolved through PATH stamping proven. The
/// environment is cleared except a fixed PATH and a HOME
/// inside the temp dir, the working directory is the staging
/// dir, and stdin/stdout/stderr are null, so no
/// credential-bearing variable, user config, `PYTHON*`
/// injection, or daemon working directory reaches the tool.
/// Stderr is discarded, never piped unread: a tool filling an
/// unread pipe would block until the bound kills it, and the
/// reason string never uses stderr.
#[cfg_attr(any(test, feature = "test-support"), allow(dead_code))]
pub struct SystemSpecCleaner;

/// The shared system spec-cleaner runner.
#[cfg_attr(any(test, feature = "test-support"), allow(dead_code))]
pub static SYSTEM_SPEC_CLEANER: SystemSpecCleaner = SystemSpecCleaner;

/// The fixed PATH the pinned spec-cleaner resolves and runs
/// with: the image symlink's directory first, then the system
/// directories. Never the daemon's inherited PATH.
#[cfg_attr(any(test, feature = "test-support"), allow(dead_code))]
const SPEC_CLEANER_PATH: &str = "/usr/local/bin:/usr/bin:/bin";

/// The pinned spec-cleaner program: the daemon image's
/// symlink by absolute path, or `None` off-image. There is
/// no PATH fallback: an unpinned tool's verdict must never
/// stamp proven.
#[cfg_attr(any(test, feature = "test-support"), allow(dead_code))]
fn spec_cleaner_program() -> Option<std::path::PathBuf> {
    let pinned = std::path::Path::new("/usr/local/bin/spec-cleaner");
    pinned.is_file().then(|| pinned.to_path_buf())
}

impl SpecCleanerRunner for SystemSpecCleaner {
    fn check(&self, spec_name: &str, spec_text: &str) -> CheckOutcome {
        match spec_cleaner_program() {
            Some(program) => run_spec_cleaner(&program, spec_name, spec_text),
            None => CheckOutcome::Unknown {
                reason: "pinned spec-cleaner (/usr/local/bin/spec-cleaner) is absent on this host; off-image the leg is not proven, never judged by an unpinned tool".to_string(),
            },
        }
    }
}

/// One spec-cleaner run over `spec_text` staged under
/// `spec_name`'s file name in a fresh temp dir, judged by byte
/// comparison. Split from [`SystemSpecCleaner`] so tests drive
/// the exec shape (stderr, environment) with a scripted tool.
#[cfg_attr(any(test, feature = "test-support"), allow(dead_code))]
fn run_spec_cleaner(program: &std::path::Path, spec_name: &str, spec_text: &str) -> CheckOutcome {
    let Some(file_name) = std::path::Path::new(spec_name)
        .file_name()
        .and_then(|name| name.to_str())
        .filter(|name| is_spec_file(name))
    else {
        return CheckOutcome::Unknown {
            reason: format!("spec name {spec_name:?} names no spec file"),
        };
    };
    let dir = match tempfile::tempdir().map_err(|e| CheckOutcome::Unknown {
        reason: format!("cannot stage spec for spec-cleaner: {e}"),
    }) {
        Ok(dir) => dir,
        Err(outcome) => return outcome,
    };
    let path = dir.path().join(file_name);
    if let Err(err) = std::fs::write(&path, spec_text) {
        return CheckOutcome::Unknown {
            reason: format!("cannot stage spec for spec-cleaner: {err}"),
        };
    }
    let mut child = match std::process::Command::new(program)
        .args(["-i", "--remove-groups", "--suse-copyright"])
        .arg(&path)
        .current_dir(dir.path())
        .env_clear()
        .env("PATH", SPEC_CLEANER_PATH)
        .env("HOME", dir.path())
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
    {
        Ok(child) => child,
        Err(err) => {
            return CheckOutcome::Unknown {
                reason: format!("pinned spec-cleaner cannot run on this host: {err}"),
            };
        }
    };
    // Bounded wait: a hung tool is Unknown, never a wedged gate.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(120);
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if std::time::Instant::now() < deadline => {
                std::thread::sleep(std::time::Duration::from_millis(50));
            }
            Ok(None) => {
                let _ = child.kill();
                let _ = child.wait();
                return CheckOutcome::Unknown {
                    reason: "pinned spec-cleaner did not finish within 120s".to_string(),
                };
            }
            Err(err) => {
                return CheckOutcome::Unknown {
                    reason: format!("pinned spec-cleaner wait failed: {err}"),
                };
            }
        }
    };
    if !status.success() {
        return CheckOutcome::Unknown {
            reason: format!("pinned spec-cleaner exited {status} on the branch spec"),
        };
    }
    match std::fs::read_to_string(&path) {
        Ok(cleaned) if cleaned == spec_text => CheckOutcome::Pass,
        Ok(_) => CheckOutcome::Fail {
            reason: "daemon-run spec-cleaner full mode would rewrite the branch spec".to_string(),
        },
        Err(err) => CheckOutcome::Unknown {
            reason: format!("cannot read spec-cleaner output: {err}"),
        },
    }
}

/// The spec-cleaner family outcome over the verified snapshot:
/// every spec in the snapshot judged by `runner` — a multi-spec
/// package's second spec is cleaned or the family does not
/// pass. Fail when any spec would be rewritten (a proven red
/// on exact bytes), else Unknown when any spec cannot be
/// judged, else Pass. No snapshot or no spec is Unknown.
pub fn spec_cleaner_outcome(
    runner: &dyn SpecCleanerRunner,
    local: Option<&PackageSnapshot>,
) -> CheckOutcome {
    let Some(local) = local else {
        return CheckOutcome::Unknown {
            reason: "no verified branch snapshot to clean".to_string(),
        };
    };
    let mut specs = local
        .files
        .iter()
        .filter(|(name, _)| is_spec_file(name))
        .peekable();
    if specs.peek().is_none() {
        return CheckOutcome::Unknown {
            reason: "branch snapshot carries no spec to clean".to_string(),
        };
    }
    let mut unknown: Option<CheckOutcome> = None;
    for (name, text) in specs {
        match runner.check(name, text) {
            CheckOutcome::Pass => {}
            fail @ CheckOutcome::Fail { .. } => return fail,
            other => {
                if unknown.is_none() {
                    unknown = Some(other);
                }
            }
        }
    }
    unknown.unwrap_or(CheckOutcome::Pass)
}

/// One built binary's ABI surface: its package name, the
/// sonames it provides, and the package names it obsoletes.
/// Built by the gateway from OBS fileinfo (geectl typed
/// parse); the judge never parses RPM or spec text itself.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BinaryAbi {
    /// The binary package name.
    pub name: String,
    /// The RPM file name in its cell listing
    /// (`libfoo1-2.0-1.x86_64.rpm`): the exact file the
    /// abi-symbols leg downloads for a soname-providing
    /// binary, so the symbol surface judges the same RPM
    /// the soname surface was read from.
    pub filename: String,
    /// Soname provides as recorded, arch and symbol-version
    /// qualifiers kept (`libfoo.so.1()(64bit)`): stripping
    /// them would collapse distinct ABI.
    pub sonames: Vec<String>,
    /// Obsoletes entries as recorded, version constraints
    /// kept (`libfoo1 < 2.0`).
    pub obsoletes: Vec<String>,
    /// The binary's EVR (`epoch:version-release`), when the
    /// metadata carries it: Obsoletes constraints judge
    /// against the previous binary's EVR.
    pub evr: Option<String>,
    /// The architecture cell this binary was read from:
    /// judged per arch, never unioned across arches.
    pub arch: String,
}

/// The soname a provides entry names, under the strict
/// soname grammar: `name.so.N`, with an optional
/// symbol-version qualifier and an optional bitness
/// qualifier (`libfoo.so.1`, `libfoo.so.1()(64bit)`,
/// `libfoo.so.1(V1)(64bit)`), or the unversioned runtime
/// `name.so()(64bit)` / `name.so()(32bit)` /
/// `name.so(V1)(64bit)` / `name.so(V1)`. The library
/// marker is the final `.so` before any qualifiers, so a
/// stem may itself carry `.so` (`libfoo.socket.so.1()(64bit)`
/// is the `libfoo.socket` library, not a `libfoo` soname
/// with a `cket` tail). Qualifiers are
/// kept as recorded: stripping them would collapse
/// distinct ABI. Everything else names no soname: a path
/// provide (`/usr/lib64/libfoo.so.1`, a plugin path), a
/// bare `libfoo.so`, `foo.so.txt`, a non-numeric version
/// suffix. A path or plugin provide moving or renaming is
/// not an ABI break this leg judges. The one grammar both
/// the gateway's surface read and the config's
/// `soname_removal_allow:` validation judge by, so an
/// allow entry the surface can never carry fails load.
pub(crate) fn judged_soname(provide: &str) -> Option<String> {
    let token = provide.split_whitespace().next()?;
    if token.contains('/') {
        return None;
    }
    // Final `.so` marker in the pre-qualifier base: a stem
    // carrying `.so` (`libfoo.socket.so.1`) keeps its whole
    // name, and a qualifier can never supply the marker.
    let base = token.split('(').next()?;
    let marker = base.rfind(".so")?;
    let name = &base[..marker];
    let rest = &token[marker + ".so".len()..];
    if name.is_empty()
        || !name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '+' | '-'))
        || name.starts_with('.')
        || name.ends_with('.')
    {
        return None;
    }
    // The qualifier tail after the version: zero or more
    // parenthesized groups, judged as a whole below.
    let (version, qualifiers) = match rest.find('(') {
        Some(at) => (&rest[..at], &rest[at..]),
        None => (rest, ""),
    };
    let mut groups: Vec<&str> = Vec::new();
    let mut tail = qualifiers;
    while !tail.is_empty() {
        let inner = tail.strip_prefix('(')?;
        let close = inner.find(')')?;
        groups.push(&inner[..close]);
        tail = &inner[close + 1..];
    }
    let bitness = |group: &str| matches!(group, "64bit" | "32bit");
    let symbol_version = |group: &str| {
        !group.is_empty()
            && !bitness(group)
            && group
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '+' | '-' | '~'))
    };
    let qualifiers_ok = match groups.as_slice() {
        [] => true,
        [group] => bitness(group) || symbol_version(group),
        ["", group] => bitness(group),
        [version_group, group] => symbol_version(version_group) && bitness(group),
        _ => false,
    };
    if !qualifiers_ok {
        return None;
    }
    if version.is_empty() {
        // Unversioned runtime: `name.so()(64bit)` (or
        // 32bit), or a symbol-qualified `name.so(V1)(64bit)`
        // / `name.so(V1)` -- dropping the symbol version is
        // an ABI removal even with no soname suffix. A bare
        // `name.so` stays excluded: it is a devel symlink
        // or plugin file, not a runtime provide.
        let runtime = match groups.as_slice() {
            ["", group] => bitness(group),
            [group] => symbol_version(group),
            [version_group, group] => symbol_version(version_group) && bitness(group),
            _ => false,
        };
        return runtime.then(|| token.to_string());
    }
    // Versioned: `.N` with a numeric dotted version.
    let digits = version.strip_prefix('.')?;
    let numeric = !digits.is_empty()
        && digits
            .split('.')
            .all(|part| !part.is_empty() && part.chars().all(|c| c.is_ascii_digit()));
    numeric.then(|| token.to_string())
}

/// The previous build's ABI evidence, distinguished: a new
/// package provided nothing; an existing package with no
/// binaries read is missing evidence, not a new package.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PreviousAbi {
    /// Absent from the shipped project: nothing provided.
    NewPackage,
    /// The shipped binaries' surface.
    Surface(Vec<BinaryAbi>),
    /// Not read: the comparison did not run.
    Unread,
}

/// Whether an Obsoletes arch qualifier names `arch`: the
/// qualifier spellings RPM and spec writers use, mapped to
/// the build-cell arch they cover. An unknown qualifier
/// covers nothing — a spelling this table does not know is
/// not evidence about any arch.
fn arch_qualifier_covers(qualifier: &str, arch: &str) -> bool {
    match qualifier {
        "x86_64" | "x86-64" => arch == "x86_64",
        "i386" | "i486" | "i586" | "i686" | "x86-32" => {
            matches!(arch, "i386" | "i486" | "i586" | "i686")
        }
        "aarch64" | "aarch-64" => arch == "aarch64",
        "armv6l" | "armv6hl" | "armv6hl-32" => arch == "armv6l",
        "armv7l" | "armv7hl" | "armv7hl-32" => arch == "armv7l",
        "ppc64" | "ppc-64" => arch == "ppc64",
        "ppc64le" | "ppc64le-64" => arch == "ppc64le",
        "s390" => arch == "s390",
        "s390x" | "s390-64" => arch == "s390x",
        "riscv64" | "riscv-64" => arch == "riscv64",
        "loongarch64" | "loongarch-64" => arch == "loongarch64",
        "noarch" => arch == "noarch",
        _ => false,
    }
}

/// Whether one Obsoletes entry covers `previous`, under the
/// exact entry grammar: `name`, `name(arch)`, optionally
/// followed by one operator and bound (`libfoo1 < 2.0`).
/// Anything else — trailing tokens, a rich dependency, a
/// malformed qualifier, a non-RPM operator — covers
/// nothing. The bound judges by RPM dependency overlap
/// ([`crate::version::compare_dependency_evr`]): the epoch
/// always compares (absent is 0 on both sides), and the
/// release compares only when both sides name it. An
/// entry whose constraint cannot be judged (no previous
/// EVR, malformed bound) covers nothing.
fn obsoletes_entry_covers(entry: &str, previous: &BinaryAbi) -> bool {
    let parts: Vec<&str> = entry.split_whitespace().collect();
    let (name, constraint) = match parts.as_slice() {
        [name] => (*name, None),
        [name, operator, bound] => (*name, Some((*operator, *bound))),
        _ => return false,
    };
    let (base, qualifier) = match name.split_once('(') {
        Some((base, rest)) => match rest.strip_suffix(')') {
            Some(qualifier)
                if !qualifier.is_empty() && !qualifier.contains(['(', ')']) && !base.is_empty() =>
            {
                (base, Some(qualifier))
            }
            _ => return false,
        },
        None => (name, None),
    };
    if base != previous.name.as_str() {
        return false;
    }
    if let Some(qualifier) = qualifier
        && !arch_qualifier_covers(qualifier, &previous.arch)
    {
        return false;
    }
    match constraint {
        None => true,
        Some((operator, bound)) => {
            let Some(evr) = previous.evr.as_deref() else {
                return false;
            };
            let Some(ordering) = crate::version::compare_dependency_evr(evr, bound) else {
                return false;
            };
            use std::cmp::Ordering;
            match operator {
                "<" => ordering == Ordering::Less,
                "<=" => ordering != Ordering::Greater,
                "=" => ordering == Ordering::Equal,
                ">=" => ordering != Ordering::Less,
                ">" => ordering == Ordering::Greater,
                _ => false,
            }
        }
    }
}

/// The bitness qualifier class of a soname provide:
/// `Some("64bit")`, `Some("32bit")`, or `None` for an
/// unqualified soname. Obsoletes credit must match the
/// dropped soname's class exactly: a 32-bit successor is
/// no successor for a 64-bit drop.
fn soname_qualifier_class(soname: &str) -> Option<&str> {
    if soname.ends_with("(64bit)") {
        Some("64bit")
    } else if soname.ends_with("(32bit)") {
        Some("32bit")
    } else {
        None
    }
}

/// Whether a binary is no ABI evidence on either side: the
/// `-devel`, `-debuginfo` and `-debugsource` siblings,
/// including their compat `-32bit` forms
/// (`libfoo-devel-32bit`). A devel symlink provide is not
/// the runtime library, and a previous devel binary's
/// sonames are not judged surface.
pub(crate) fn is_non_abi_binary(name: &str) -> bool {
    let name = name.strip_suffix("-32bit").unwrap_or(name);
    name.ends_with("-devel") || name.ends_with("-debuginfo") || name.ends_with("-debugsource")
}

/// The `soname-abi` outcome: every soname the previous build
/// provided must still be provided by the candidate, bump
/// with the package version to a successor soname of the
/// same stem and bitness class (the intentional ABI
/// transition rebuilds handle), or the candidate must
/// obsolete the package that provided it (the
/// renamed-library shape: `libfoo2` obsoleting `libfoo1`).
/// A soname dropped without a version update, or with no
/// successor soname at all, fails: an accidental ABI break
/// or a vanishing library, not a bump. The one legitimate
/// shape that has no in-tree fix — the library removed
/// upstream with no successor and no version bump — passes
/// only when the package's `soname_removal_allow:` override
/// names that exact soname, qualifiers as judged
/// (`removal_allow`): the entry exempts that proven removal
/// and nothing else, never another soname and never
/// Unknown evidence. Judged
/// per architecture over the arches both sides carry: a
/// previous-only arch (the credited candidate repository
/// builds a subset of the shipped arches) is not judged and
/// does not dead-leg the filing, and a candidate-only arch
/// has no previous surface to break; no common arch at all
/// is Unknown. Missing evidence is Unknown, never Pass: no
/// candidate binaries, either side unread, or an existing
/// previous package with no binaries read. Only
/// [`PreviousAbi::NewPackage`] — absent from the shipped
/// project — passes without a comparison.
pub fn soname_abi_outcome(
    previous: &PreviousAbi,
    candidate: Option<&[BinaryAbi]>,
    removal_allow: &[String],
) -> CheckOutcome {
    let Some(candidate) = candidate else {
        return CheckOutcome::Unknown {
            reason: "candidate binary metadata was not read, so the soname comparison did not run"
                .to_string(),
        };
    };
    if candidate.is_empty() {
        return CheckOutcome::Unknown {
            reason: "candidate build carries no binaries to judge".to_string(),
        };
    }
    let previous: &[BinaryAbi] = match previous {
        PreviousAbi::NewPackage => return CheckOutcome::Pass,
        PreviousAbi::Unread => {
            return CheckOutcome::Unknown {
                reason:
                    "previous binary metadata was not read, so the soname comparison did not run"
                        .to_string(),
            };
        }
        PreviousAbi::Surface(surface) if surface.is_empty() => {
            return CheckOutcome::Unknown {
                reason: "previous package exists but carries no binaries to judge against"
                    .to_string(),
            };
        }
        PreviousAbi::Surface(surface) => surface,
    };
    let candidate_arches: BTreeSet<&str> = candidate
        .iter()
        .map(|binary| binary.arch.as_str())
        .collect();
    let previous_arches: BTreeSet<&str> =
        previous.iter().map(|binary| binary.arch.as_str()).collect();
    let common: Vec<&str> = candidate_arches
        .intersection(&previous_arches)
        .copied()
        .collect();
    if common.is_empty() {
        return CheckOutcome::Unknown {
            reason: "candidate and previous builds share no architecture to judge the soname comparison on"
                .to_string(),
        };
    }
    for arch in common {
        let previous_arch: Vec<BinaryAbi> = previous
            .iter()
            .filter(|binary| binary.arch == arch)
            .cloned()
            .collect();
        let candidate_arch: Vec<BinaryAbi> = candidate
            .iter()
            .filter(|binary| binary.arch == arch)
            .cloned()
            .collect();
        match soname_abi_outcome_arch(&previous_arch, &candidate_arch, removal_allow) {
            CheckOutcome::Pass => {}
            other => return other,
        }
    }
    CheckOutcome::Pass
}

/// A soname's stem and version suffix: `libfoo` and `1` for
/// `libfoo.so.1()(64bit)`, `libfoo.socket` and `1` for
/// `libfoo.socket.so.1()(64bit)` (the final `.so` before
/// qualifiers is the library marker, as in
/// [`judged_soname`]), `libfoo` and the empty suffix for
/// the unversioned `libfoo.so()(64bit)`. `None` for a
/// spelling with no `.so` stem to compare.
fn soname_stem_suffix(soname: &str) -> Option<(&str, &str)> {
    let base = soname.split('(').next()?;
    let marker = base.rfind(".so")?;
    let (stem, rest) = (&base[..marker], &base[marker + ".so".len()..]);
    if stem.is_empty() {
        return None;
    }
    match rest {
        "" => Some((stem, "")),
        _ => rest.strip_prefix('.').map(|suffix| (stem, suffix)),
    }
}

/// One architecture's soname comparison.
fn soname_abi_outcome_arch(
    previous: &[BinaryAbi],
    candidate: &[BinaryAbi],
    removal_allow: &[String],
) -> CheckOutcome {
    let provided: BTreeSet<&str> = candidate
        .iter()
        .filter(|binary| !is_non_abi_binary(&binary.name))
        .flat_map(|binary| binary.sonames.iter().map(String::as_str))
        .collect();
    // Obsoletes credit only from a candidate binary that
    // itself provides a soname of the dropped soname's
    // qualifier class (the renamed library, not its -devel
    // sibling, and not a 32-bit successor for a 64-bit
    // drop) and whose constraint, when present, the
    // previous binary's EVR satisfies. No stem filter: a
    // stem-changing rename obsoleting the old package is
    // the same upgrade path.
    let obsoletes_cover = |previous_binary: &BinaryAbi, dropped: &str| {
        let class = soname_qualifier_class(dropped);
        candidate
            .iter()
            .filter(|binary| {
                !is_non_abi_binary(&binary.name)
                    && binary
                        .sonames
                        .iter()
                        .any(|soname| soname_qualifier_class(soname) == class)
            })
            .flat_map(|binary| binary.obsoletes.iter())
            .any(|entry| obsoletes_entry_covers(entry, previous_binary))
    };
    // Version-bump cover: a dropped soname whose successor
    // (same stem, same bitness qualifier class, greater
    // soname suffix) is provided by a non-ABI-sibling
    // candidate binary whose version updated over the
    // previous providing binary is an intentional ABI
    // transition. No successor, a different stem, a soname
    // downgrade, or no version update (a release-only
    // rebuild included) covers nothing; a malformed or
    // missing EVR proves no bump.
    let version_bump_cover = |previous_binary: &BinaryAbi, dropped: &str| {
        let Some((stem, suffix)) = soname_stem_suffix(dropped) else {
            return false;
        };
        let class = soname_qualifier_class(dropped);
        let Some(previous_evr) = previous_binary.evr.as_deref() else {
            return false;
        };
        candidate
            .iter()
            .filter(|binary| !is_non_abi_binary(&binary.name))
            .any(|binary| {
                binary.evr.as_deref().is_some_and(|candidate_evr| {
                    crate::version::evr_version_bumped(previous_evr, candidate_evr)
                }) && binary.sonames.iter().any(|soname| {
                    soname_qualifier_class(soname) == class
                        && soname_stem_suffix(soname).is_some_and(
                            |(candidate_stem, candidate_suffix)| {
                                candidate_stem == stem
                                    && crate::version::rpmvercmp(candidate_suffix, suffix)
                                        == std::cmp::Ordering::Greater
                            },
                        )
                })
            })
    };
    let candidate_names: BTreeSet<&str> = candidate
        .iter()
        .map(|binary| binary.name.as_str())
        .collect();
    let mut uncovered: Vec<String> = Vec::new();
    for binary in previous.iter().filter(|b| !is_non_abi_binary(&b.name)) {
        for soname in &binary.sonames {
            if provided.contains(soname.as_str()) {
                continue;
            }
            // Covered by a version-bump soname transition,
            // by a rename (the providing package is gone
            // and a candidate binary obsoletes it), or by
            // the package's exact `soname_removal_allow:`
            // entry for this soname. Anything else dropping
            // the soname is the break itself.
            if removal_allow.iter().any(|allowed| allowed == soname)
                || version_bump_cover(binary, soname)
                || (!candidate_names.contains(binary.name.as_str())
                    && obsoletes_cover(binary, soname))
            {
                continue;
            }
            uncovered.push(format!("{} ({})", soname, binary.name));
        }
    }
    if uncovered.is_empty() {
        CheckOutcome::Pass
    } else {
        uncovered.sort();
        uncovered.dedup();
        CheckOutcome::Fail {
            reason: format!(
                "soname(s) provided by the previous build disappear without a version-bump successor, an Obsoletes covering the providing package, or a soname_removal_allow entry: {}",
                uncovered.join(", ")
            ),
        }
    }
}

/// The `source-binaries` outcome, computed by the daemon over
/// the exact branch listing: every entry under its expanded
/// plain name (a service-generated artifact is still a prebuilt
/// binary in the sources), `_link`/`_aggregate`/`_service`
/// metadata excluded by plain name like the other listing
/// legs (see [`listing_metadata`]). A prebuilt
/// artifact is Fail naming it, except an exact plain name in
/// `allow` (the package's `source_binaries_allow:` override: a
/// legitimately shipped firmware/blob file, still a judged
/// name, exempt by exact spelling only). A `_link` leaves the
/// linked files unjudged, so a clean plain scan beside one
/// reads Unknown naming them; `_aggregate` and the `_service`
/// definition are metadata in the package itself and block
/// nothing by themselves. An empty listing, and a listing
/// carrying only aggregate/service metadata, prove nothing
/// and read Unknown with distinct reasons.
fn source_binaries_outcome(listing: &BTreeMap<String, String>, allow: &[String]) -> CheckOutcome {
    let mut artifacts = BTreeSet::new();
    let mut judged = 0usize;
    // A link pulls files from another package into the expanded
    // tree the stamp binds; the plain listing names none of
    // them, so a clean plain scan proves nothing over the
    // linked files. An aggregate copies binaries, not sources:
    // the plain listing is the whole source tree to scan.
    let linked = listing
        .keys()
        .any(|name| listing_metadata(name) == Some(ListingMetadata::Link));
    for name in listing.keys() {
        if listing_metadata(name).is_some() {
            continue;
        }
        // A malformed service entry (no generated file part)
        // is not a judged source either, but its name still
        // fails closed below when it is an artifact.
        if !(name.starts_with("_service:") && generated_plain_name(name).is_none()) {
            judged += 1;
        }
        let plain = generated_plain_name(name).unwrap_or(name.as_str());
        if is_prebuilt_binary_artifact(plain) && !allow.iter().any(|allowed| allowed == plain) {
            artifacts.insert(strip_newlines(plain));
        }
    }
    if !artifacts.is_empty() {
        CheckOutcome::Fail {
            reason: format!(
                "prebuilt binary artifacts in the sources: {}",
                artifacts.into_iter().collect::<Vec<_>>().join(", ")
            ),
        }
    } else if linked {
        // Checked before the empty case: a link-only listing
        // also judges nothing, but its reason is the
        // unavailable linked contents, not an empty listing.
        CheckOutcome::Unknown {
            reason: "branch listing links another package: linked files are not in the plain listing to scan"
                .to_string(),
        }
    } else if judged == 0 && listing.is_empty() {
        CheckOutcome::Unknown {
            reason: "branch listing is empty: no source tree to scan for prebuilt binaries"
                .to_string(),
        }
    } else if judged == 0 {
        CheckOutcome::Unknown {
            reason: "branch listing carries only _aggregate/_service metadata: no source tree to scan for prebuilt binaries"
                .to_string(),
        }
    } else {
        CheckOutcome::Pass
    }
}

/// The gate outcomes for a completed plan, daemon-computed from
/// the exact checked tree: every leg the daemon can judge reads
/// Pass only on daemon evidence and carries `proven` provenance,
/// whatever the worker claimed. Legs the daemon does not judge
/// — a resolved `target`, attested `skill-scripts`, passing
/// `rpmspec`/`prep`/`build-summary`, passing
/// `spec-header`/`spec-comments`/`patch-tags` — carry
/// `attested` on Pass, never a hardcoded proven Pass; an
/// unresolved target or unattested skill-scripts leg reads
/// Unknown with unknown provenance. `tracked` is proven from
/// the daemon's config-scope read (or Unknown when no scope
/// was supplied). The `adversarial-audit` leg is the daemon
/// grader's bound verdict (proven on GO, red on NO-GO,
/// Unknown when the grader is unavailable — never a
/// worker-attested fallback); `spec-notices` reads Pass only
/// on the daemon's own rpmcrab run over the built RPMs it
/// downloaded and carries `proven`.
/// `branch-attestation` is proven only when the listing the
/// daemon read is non-empty. `parse-surface` records a note,
/// never proof, with unknown provenance, because no daemon
/// parse scan judges every spec in the listing — the build
/// cell parses the package spec on OBS and the pinned
/// spec-cleaner formats every spec in the snapshot, and
/// neither leg is a parse of every spec. A filing naming
/// sibling source packages beyond the branch package
/// ([`DaemonGateEvidence::sibling_packages`]) is a named
/// NOT-PROVEN residual, not another attested leg: the
/// per-package legs read Unknown naming the siblings, so no
/// proven GREEN stamps over trees the daemon never judged.
pub fn daemon_gate_outcomes(
    evidence: DaemonGateEvidence<'_>,
    adversarial: &LegEvidence,
    spec_notices: &LegEvidence,
) -> Vec<GateOutcome> {
    // An unattested leg is unknown provenance, not attested:
    // no step stands behind it, so it stays out of the
    // attested checks like an unresolved target does.
    let attested_or_unknown = |check: GateCheck, attested: bool, step: &str| {
        if attested {
            GateOutcome::attested(check, CheckOutcome::Pass)
        } else {
            GateOutcome::unknown(
                check,
                CheckOutcome::Unknown {
                    reason: format!("no {step} attested by the executor"),
                },
            )
        }
    };
    let source_validator = source_validator_outcome(&evidence);
    let download_files = download_files_outcome(&evidence);
    // A listing spec/changes the snapshot did not read leaves
    // the changelog and spec-cleaner family judging a partial
    // view: a Pass there is unproven and reads Unknown. A Fail
    // on the exact bytes that were read stays Fail — it is
    // proven red whatever the unread file holds.
    let unread = evidence
        .local
        .map(|local| unread_text_files(evidence.listing, local))
        .unwrap_or_default();
    let guard_partial = |outcome: CheckOutcome| {
        if unread.is_empty() || matches!(outcome, CheckOutcome::Fail { .. }) {
            outcome
        } else {
            CheckOutcome::Unknown {
                reason: format!(
                    "branch listing carries spec/changes the snapshot did not read: {}",
                    unread.join(", ")
                ),
            }
        }
    };
    let changelog = guard_partial(evidence.changelog);
    let spec_cleaner = guard_partial(evidence.spec_cleaner);
    // Sibling source packages the evidence does not bind: a
    // per-package Pass over the branch package proves nothing
    // about them, so it reads Unknown naming them. A Fail on
    // the branch package's exact bytes stays Fail.
    let guard_siblings =
        |outcome: CheckOutcome| guard_siblings_outcome(outcome, evidence.sibling_packages);
    let guard_leg = |leg: &LegEvidence, check: GateCheck| {
        guarded_leg_outcome(leg, check, evidence.sibling_packages)
    };
    let build = guard_siblings(evidence.build);
    let spec_cleaner = guard_siblings(spec_cleaner);
    let ownership = guard_siblings(evidence.ownership);
    // A Pass inferred from another leg's evidence is attested;
    // a Fail/Unknown the daemon read itself stays proven.
    let pass_attested = |check: GateCheck, outcome: CheckOutcome| {
        if matches!(outcome, CheckOutcome::Pass) {
            GateOutcome::attested(check, outcome)
        } else {
            GateOutcome::proven(check, outcome)
        }
    };
    // Target is dispatch scope: the daemon gate does not
    // judge it, so a resolved target is attested at best. An
    // unresolved filing target is Unknown with unknown
    // provenance — nothing resolved or attested it — never a
    // Pass and never an attested check.
    let target = match evidence.target_project {
        Some(_) => GateOutcome::attested(GateCheck::Target, CheckOutcome::Pass),
        None => GateOutcome::unknown(
            GateCheck::Target,
            CheckOutcome::Unknown {
                reason: "no filing target resolved for the gate".to_string(),
            },
        ),
    };
    // Tracked is the daemon's config-scope read: proven
    // Pass/Fail from the exclusion check, Unknown when no
    // scope was supplied — never an attested Pass with no
    // attestor behind it.
    let mut tracked = match evidence.tracked {
        Some(true) => GateOutcome::proven(GateCheck::Tracked, CheckOutcome::Pass),
        Some(false) => GateOutcome::proven(
            GateCheck::Tracked,
            CheckOutcome::Fail {
                reason: "package is excluded by the loaded config scope".to_string(),
            },
        ),
        None => GateOutcome::unknown(
            GateCheck::Tracked,
            CheckOutcome::Unknown {
                reason: "no config scope supplied to the gate".to_string(),
            },
        ),
    };
    // Tracked judged the branch package's scope only: a
    // sibling filing's exclusion is unjudged, like every
    // per-package leg.
    tracked.outcome = guard_siblings(tracked.outcome);
    // Skill-scripts rests on the executor's attested
    // skill-driven steps, like the residual legs.
    let mut skill_scripts = attested_or_unknown(
        GateCheck::SkillScripts,
        evidence.skill_scripts_attested,
        "skill-scripts step",
    );
    skill_scripts.outcome = guard_siblings(skill_scripts.outcome);
    // Parse-surface records a note with unknown provenance:
    // no daemon parse scan judges every spec in the listing,
    // so the leg claims no proof however whole the verified
    // snapshot read was. The parse evidence is the rpmspec
    // build-cell leg and the pinned spec-cleaner leg.
    let parse_surface = GateOutcome::unknown(
        GateCheck::ParseSurface,
        CheckOutcome::Note {
            detail: "no daemon parse scan over every spec in the listing; \
                     parse evidence is the rpmspec and spec-cleaner legs"
                .to_string(),
        },
    );
    let branch_attestation = if evidence.listing.is_empty() {
        GateOutcome::unknown(
            GateCheck::BranchAttestation,
            CheckOutcome::Unknown {
                reason: "branch listing the daemon read is empty".to_string(),
            },
        )
    } else {
        GateOutcome::proven(
            GateCheck::BranchAttestation,
            guard_siblings(CheckOutcome::Pass),
        )
    };
    // Changes-range note: count the entry headers in the
    // verified snapshot's .changes files. No snapshot (or no
    // .changes in it) is an unattributed note, never a
    // hardcoded count.
    let changes_range = match evidence.local {
        Some(local) => {
            let changes: Vec<&String> = local
                .files
                .iter()
                .filter(|(name, _)| is_changes_file(name))
                .map(|(_, text)| text)
                .collect();
            if changes.is_empty() {
                GateOutcome::unknown(
                    GateCheck::ChangesRange,
                    CheckOutcome::Note {
                        detail: "not counted: snapshot carries no .changes".to_string(),
                    },
                )
            } else {
                let entries: usize = changes.iter().map(|text| changes_entry_count(text)).sum();
                GateOutcome::proven(
                    GateCheck::ChangesRange,
                    guard_siblings(guard_partial(CheckOutcome::Note {
                        detail: format!(
                            "{entries} changelog {} in the verified snapshot",
                            if entries == 1 { "entry" } else { "entries" }
                        ),
                    })),
                )
            }
        }
        None => GateOutcome::unknown(
            GateCheck::ChangesRange,
            CheckOutcome::Note {
                detail: "not counted: no verified snapshot".to_string(),
            },
        ),
    };
    vec![
        target,
        tracked,
        skill_scripts,
        parse_surface,
        GateOutcome::proven(GateCheck::SourceValidator, guard_siblings(source_validator)),
        GateOutcome::proven(GateCheck::DownloadFiles, guard_siblings(download_files)),
        // A passing rpmspec/prep is inferred from build
        // state (a settled cell proves the server got past
        // parse and %prep; the daemon judged neither
        // directly), so the Pass is attested like
        // build-summary. A Fail/Unknown stays proven.
        pass_attested(GateCheck::Rpmspec, build.clone()),
        pass_attested(GateCheck::Prep, build.clone()),
        GateOutcome::proven(GateCheck::SpecCleaner, spec_cleaner.clone()),
        GateOutcome::proven(GateCheck::ChangelogValidate, guard_siblings(changelog)),
        branch_attestation,
        guard_leg(adversarial, GateCheck::AdversarialAudit),
        changes_range,
        pass_attested(GateCheck::BuildSummary, build),
        guard_leg(spec_notices, GateCheck::SpecNotices),
        pass_attested(GateCheck::SpecHeader, spec_cleaner.clone()),
        pass_attested(GateCheck::SpecComments, spec_cleaner.clone()),
        pass_attested(GateCheck::PatchTags, spec_cleaner),
        GateOutcome::proven(GateCheck::BuildCycle, guard_siblings(evidence.build_cycle)),
        GateOutcome::proven(GateCheck::Rdeps, guard_siblings(evidence.rdeps)),
        GateOutcome::proven(
            GateCheck::SourceBinaries,
            guard_siblings(source_binaries_outcome(
                evidence.listing,
                evidence.source_binaries_allow,
            )),
        ),
        GateOutcome::proven(GateCheck::Ownership, ownership),
        GateOutcome::proven(
            GateCheck::SonameAbi,
            guard_siblings(evidence.soname_abi.clone()),
        ),
        GateOutcome::proven(
            GateCheck::AbiSymbols,
            guard_abi_symbols_siblings(evidence.abi_symbols.clone(), evidence.sibling_packages),
        ),
        GateOutcome::proven(
            GateCheck::DuplicatedBinaries,
            guard_siblings(evidence.duplicated_binaries),
        ),
        GateOutcome::proven(
            GateCheck::Installcheck,
            guard_siblings(evidence.installcheck),
        ),
    ]
}

/// A per-package outcome judged against the filing's sibling
/// source packages: a non-Fail outcome over the branch
/// package alone proves nothing about unjudged siblings and
/// reads Unknown naming them; a Fail on the branch
/// package's exact bytes stays Fail.
fn guard_siblings_outcome(outcome: CheckOutcome, sibling_packages: &[String]) -> CheckOutcome {
    if sibling_packages.is_empty() || matches!(outcome, CheckOutcome::Fail { .. }) {
        outcome
    } else {
        CheckOutcome::Unknown {
            reason: format!(
                "filing names sibling source packages the daemon gate did not judge: {}",
                sibling_packages.join(", ")
            ),
        }
    }
}

/// The abi-symbols outcome judged against sibling source
/// packages: only the Pass claim is guarded (a Pass over
/// the branch package alone proves nothing about unjudged
/// siblings and reads Unknown naming them). A proven Note
/// is exact-bytes evidence like a Fail and stands, with
/// the sibling caveat appended; an Unknown keeps its
/// reason with the same caveat.
fn guard_abi_symbols_siblings(outcome: CheckOutcome, sibling_packages: &[String]) -> CheckOutcome {
    if sibling_packages.is_empty() {
        return outcome;
    }
    let caveat = format!(
        "sibling source packages the daemon gate did not judge: {}",
        sibling_packages.join(", ")
    );
    match outcome {
        CheckOutcome::Pass => CheckOutcome::Unknown { reason: caveat },
        CheckOutcome::Note { detail } => CheckOutcome::Note {
            detail: format!("{detail}; {caveat}"),
        },
        CheckOutcome::Unknown { reason } => CheckOutcome::Unknown {
            reason: format!("{reason}; {caveat}"),
        },
        other => other,
    }
}

/// One evidence-bound leg as a gate outcome, sibling-guarded
/// like every per-package leg: a sibling filing's Pass reads
/// Unknown and carries no digest, a Fail stays Fail.
fn guarded_leg_outcome(
    leg: &LegEvidence,
    check: GateCheck,
    sibling_packages: &[String],
) -> GateOutcome {
    let mut outcome = leg.gate_outcome(check);
    outcome.outcome = guard_siblings_outcome(outcome.outcome, sibling_packages);
    if outcome.outcome != CheckOutcome::Pass {
        outcome.evidence_digest = None;
    }
    outcome
}

/// The `adversarial-audit` outcome for a grader leg decided
/// after the other gate outcomes were computed: the caller
/// computes the non-grader outcomes exactly once (the source
/// leg's URL downloads spend a fresh budget per computation,
/// and a second computation could change the evidence after
/// the decision to spend on grading), then replaces the
/// placeholder adversarial entry with this outcome — the
/// same sibling-guarded conversion [`daemon_gate_outcomes`]
/// applies, so the replaced entry is the one a single
/// computation with the final leg would have produced.
pub fn daemon_adversarial_outcome(
    adversarial: &LegEvidence,
    sibling_packages: &[String],
) -> GateOutcome {
    guarded_leg_outcome(adversarial, GateCheck::AdversarialAudit, sibling_packages)
}

/// The `spec-notices` outcome for a daemon rpmcrab leg
/// decided after the other gate outcomes were computed:
/// the caller computes the non-rpmcrab outcomes exactly
/// once, runs the daemon rpmcrab leg only when they pass
/// (a gate that cannot stamp GREEN downloads no RPMs), then
/// replaces the placeholder spec-notices entry with this
/// outcome — the same sibling-guarded conversion
/// [`daemon_gate_outcomes`] applies.
pub fn daemon_spec_notices_outcome(
    spec_notices: &LegEvidence,
    sibling_packages: &[String],
) -> GateOutcome {
    guarded_leg_outcome(spec_notices, GateCheck::SpecNotices, sibling_packages)
}

/// Why a pool PR may not open: the skill's refusal set, plus the
/// no-double-filing refusals. No production path constructs one
/// yet: the daemon evaluates none of the local-worktree guards
/// and the forge-side refusals need the gateway pull-request
/// search read (see [`pool_gate_input`]), so the variants are
/// test-only until that read exists.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PoolRefusal {
    /// The worktree is dirty.
    #[cfg(test)]
    DirtyWorktree,
    /// HEAD is detached.
    #[cfg(test)]
    DetachedHead,
    /// LFS objects are unsmudged.
    #[cfg(test)]
    UnsmudgedLfs,
    /// The clone lives under /tmp.
    #[cfg(test)]
    CloneUnderTmp,
    /// HEAD is not on top of `origin/<base>`.
    #[cfg(test)]
    HeadNotOnBase,
    /// HEAD is stacked on more than one of your open PRs.
    #[cfg(test)]
    HeadStackedOnMultiplePrs,
    /// The host architecture is one the PR project does not build.
    #[cfg(test)]
    HostArchNotBuilt,
    /// Someone else already has an open PR on the base.
    #[cfg(test)]
    OtherOpenPrOnBase,
    /// You already have two open PRs on the base.
    #[cfg(test)]
    TwoOwnOpenPrs,
}

impl PoolRefusal {
    /// The refusal, as the gate reports it.
    pub fn as_str(&self) -> &'static str {
        #[cfg(not(test))]
        match *self {}
        #[cfg(test)]
        match self {
            PoolRefusal::DirtyWorktree => "dirty worktree",
            PoolRefusal::DetachedHead => "detached HEAD",
            PoolRefusal::UnsmudgedLfs => "unsmudged LFS",
            PoolRefusal::CloneUnderTmp => "clone under /tmp",
            PoolRefusal::HeadNotOnBase => "HEAD not on top of origin/<base>",
            PoolRefusal::HeadStackedOnMultiplePrs => {
                "HEAD stacked on more than one of your open PRs"
            }
            PoolRefusal::HostArchNotBuilt => "host arch the PR project does not build",
            PoolRefusal::OtherOpenPrOnBase => "someone else's open PR on the base",
            PoolRefusal::TwoOwnOpenPrs => "two of your open PRs on the base",
        }
    }
}

/// The input to the exact-tree pool gate: HEAD's exact tree and
/// base, whether they carry a GREEN build and a PASS review, whether
/// one of your PRs is already open on the base, and the refusal set
/// as found.
///
/// The stamp key is part of the contract: `build_green` and
/// `review_pass` are the verdicts stored under [`pool_stamp_key`]
/// for this tree and base — read from the pool-stamp record the
/// daemon core holds in the single store (see
/// [`pool_gate_input`]), never caller-supplied, and
/// [`pool_route`] persists nothing itself. A `true` that was not
/// read from that stamp is caller misuse: the route would open a
/// PR on an unproven tree.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PoolGateInput {
    /// HEAD's exact tree: the gate stamp's tree key (the gate.sh
    /// sha256-over-md5s key), the exact-tree identity the daemon
    /// holds.
    pub tree: String,
    /// The filed PR base: the pool branch the target resolves
    /// (e.g. `slfo-1.2` for a `leap-16.0` entry) — never the
    /// entry's target, which names the release, not the branch
    /// the PR lands on.
    pub base: String,
    /// True when HEAD's exact tree has a GREEN build for this base.
    pub build_green: bool,
    /// True when HEAD's exact tree has a PASS review for this base.
    pub review_pass: bool,
    /// Who stands behind the build/review verdicts, read from
    /// the pool-stamp record. `unknown` never routes, however
    /// green the verdicts read.
    pub provenance: EvidenceProvenance,
    /// True when one of your PRs is already open on the base (so
    /// the route updates it instead of opening a new one).
    pub own_open_pr_on_base: bool,
    /// The refusals found (empty when none).
    pub refusals: Vec<PoolRefusal>,
}

impl PoolGateInput {
    /// The stamp key this route is bound to: [`pool_stamp_key`]
    /// over this input's tree and base.
    #[cfg(test)]
    pub fn stamp_key(&self) -> String {
        pool_stamp_key(&self.tree, &self.base)
    }
}

/// Where the exact-tree pool gate routes. There is no merge arm:
/// the route opens or updates a PR and never merges.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PoolRoute {
    /// Open a new PR for HEAD's exact tree and base.
    Open,
    /// Update the already-open own PR on the base. Unsupported
    /// today: the worker files via create and the Update arm
    /// falls through to it — the update path needs the gateway
    /// to expose a pull-request search/update API first (see
    /// [`pool_gate_input`]).
    Update,
    /// The gate is not met: no GREEN build + PASS review for
    /// HEAD's exact tree and base yet.
    NotReady {
        /// Whether the build is GREEN for this tree and base.
        build_green: bool,
        /// Whether the review is PASS for this tree and base.
        review_pass: bool,
    },
    /// A refusal from the refusal set blocks the route.
    Refused { reasons: Vec<PoolRefusal> },
}

/// The stamp key for a pool gate: `<tree>-<base>`, where `tree`
/// is the gate stamp's tree key — the exact-tree identity the
/// daemon holds (the `gate.sh` sha256-over-md5s key), not a git
/// tree hash: the daemon has no git tree hash, and a key over one
/// could never match a record the daemon wrote. A different key
/// from the gate.sh tree key alone (which carries no base), not
/// the same record: the pool stamp binds the tree's verdicts to
/// one base.
pub fn pool_stamp_key(tree: &str, base: &str) -> String {
    format!("{tree}-{base}")
}

/// Route a Leap pool PR through the exact-tree gate: the PR opens
/// only with a GREEN build + PASS review for HEAD's exact tree and
/// base; the route opens (no own PR on the base) or updates (one
/// own open PR on the base) the PR and never merges. An empty tree
/// or base fails closed to `NotReady`: the stamp key needs both
/// halves, so no verdict can be read from a stamp for it. A refusal
/// from the refusal set blocks the route outright. The build and
/// review verdicts are the ones stored under the input's
/// [`pool_stamp_key`] in the pool-stamp store (see
/// [`pool_gate_input`]); this function only routes on them.
pub fn pool_route(input: &PoolGateInput) -> PoolRoute {
    if !input.refusals.is_empty() {
        return PoolRoute::Refused {
            reasons: input.refusals.clone(),
        };
    }
    // An empty tree or base proves nothing: the stamp key is
    // `<tree>-<base>`, so a route on an empty half would open a PR
    // on verdicts read from no stamp at all. Fail closed.
    if input.tree.is_empty()
        || input.base.is_empty()
        || !input.provenance.is_known()
        || !input.build_green
        || !input.review_pass
    {
        return PoolRoute::NotReady {
            build_green: input.build_green,
            review_pass: input.review_pass,
        };
    }
    if input.own_open_pr_on_base {
        PoolRoute::Update
    } else {
        PoolRoute::Open
    }
}

/// Bind an entry's gate stamp to a pool base in the pool-stamp
/// store: record the pool stamp for `pool_stamp_key(stamp.tree, base)`
/// from the stamp's build (GREEN only for a `log`/`obs` kind — an
/// invalid kind, including one hand-edited into the store, reads
/// not-green) and review (PASS) sub-records. A carried build still
/// proves the build half: it was recorded for the same tree except
/// `.changes`, which does not affect the build (the review, unlike
/// the build, is never carried). The worker calls this at filing
/// time, when the filed base is resolved from the pool target, and
/// then routes on the store record via [`pool_gate_input`]: the
/// route trusts no stamp the store does not hold, and the same gate
/// stamp never yields proof for another base — each base binds
/// under its own key. False when the entry carries no gate stamp
/// (no proof for the tree at all), and false — binding nothing,
/// replacing nothing — when the stamp's provenance is
/// inconsistent: a deferred-grading stamp carries no adversarial
/// digest, so its evidence was never judged, and an unjudged
/// completion must not downgrade a pool stamp a graded run bound
/// for the same tree and base. A stamp without the build or the
/// review binds `false` for that half, so the route reads NotReady.
/// Re-binding replaces the verdicts for the key; a red run drops
/// the gate stamp, so a later tree binds under a new key and the
/// old pool stamp is never read again. In dry-run the record
/// lands in the shadow preview only.
pub fn record_pool_stamp_from_gate(
    queue: &mut Queue,
    entry: &QueueEntry,
    base: &str,
    dry_run: &DryRun,
) -> bool {
    let Some(stamp) = entry.gate_stamp.as_ref() else {
        return false;
    };
    if !stamp.provenance_consistent() {
        return false;
    }
    let build_green = stamp
        .build
        .as_ref()
        .is_some_and(|build| GateBuild::is_valid_kind(&build.kind) && build.provenance.is_known());
    let review_pass = stamp
        .review
        .as_ref()
        .is_some_and(|review| review.verdict == "PASS" && review.provenance.is_known());
    // The pool bind reads the one shared derivation the
    // submitter's stored leg reads (`GateStamp::derived_provenance`):
    // a missing or unattributed build or review sub-record, or
    // an unattributed RPM sub-record, binds unknown here too,
    // so the pool gate never routes on evidence the filing leg
    // refuses. An inconsistent stamp never reaches the bind:
    // it returns above, binding and replacing nothing.
    let provenance = stamp.derived_provenance();
    let key = pool_stamp_key(&stamp.tree, base);
    queue
        .record_pool_stamp(&key, build_green, review_pass, provenance, dry_run)
        .is_ok()
}

/// Derive the exact-tree pool-gate input from the pool-stamp
/// record for this tree and base: the tree is the gate stamp's
/// tree key, the build and review verdicts are the ones stored
/// under [`pool_stamp_key`]. None when the entry
/// carries no gate stamp, or when the store holds no pool stamp
/// for the key: no record means no proof for this tree and base,
/// so the route cannot be read from it. The worker binds the
/// record first, at filing time when the filed base is resolved
/// — see [`record_pool_stamp_from_gate`].
///
/// `own_open_pr_on_base` is caller knowledge, not stamp state:
/// the worker passes false — no own PR known open — because the
/// gateway exposes no pull-request search to ask. A route that
/// opens when one is already open fails at the create: geectl
/// maps the create's 409 to `AlreadyExists`, and the submitter
/// escalates it as a duplicate for human triage instead of
/// filing twice (see `is_open_gitea_pr_duplicate` in
/// `crate::submitter`). The Update arm — updating the already-open
/// own PR instead of opening a new one — needs that search read;
/// until the gateway exposes it, the route only ever opens.
/// The input carries no refusals: the daemon evaluates none of
/// the skill's local-worktree guards (there is no worktree), and
/// the forge-side refusals (another open PR on the base, two of
/// your own) need the same search read.
pub fn pool_gate_input(
    queue: &Queue,
    entry: &QueueEntry,
    base: &str,
    own_open_pr_on_base: bool,
) -> Option<PoolGateInput> {
    let stamp = entry.gate_stamp.as_ref()?;
    let pool = queue.pool_stamp(&pool_stamp_key(&stamp.tree, base))?;
    Some(PoolGateInput {
        tree: stamp.tree.clone(),
        base: base.to_string(),
        build_green: pool.build_green,
        review_pass: pool.review_pass,
        provenance: pool.provenance,
        own_open_pr_on_base,
        refusals: Vec::new(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    fn all_pass() -> Vec<GateOutcome> {
        GateCheck::all()
            .into_iter()
            .map(|check| GateOutcome::proven(check, CheckOutcome::Pass))
            .collect()
    }

    fn with_outcome(results: &mut [GateOutcome], check: GateCheck, outcome: CheckOutcome) {
        let position = results.iter().position(|r| r.check == check).unwrap();
        results[position].outcome = outcome;
    }

    static EMPTY_SIGNING: SigningState = SigningState {
        keyring_names: BTreeSet::new(),
        keyring_bytes: BTreeMap::new(),
        signatures: BTreeSet::new(),
    };

    fn daemon_evidence<'a>(
        listing: &'a BTreeMap<String, String>,
        local: Option<&'a PackageSnapshot>,
        build: CheckOutcome,
        spec_cleaner: CheckOutcome,
    ) -> DaemonGateEvidence<'a> {
        DaemonGateEvidence {
            listing,
            local,
            // The base snapshot is the local snapshot itself:
            // same version, same holders, so the downgrade and
            // copyright comparisons run and pass. Tests that
            // judge another base override `target`.
            target: local,
            target_project: Some("openSUSE:Factory"),
            package: Some("foo"),
            filing_package: Some("foo"),
            url_downloader: None,
            listing_kind: ListingKind::Obs,
            changelog: CheckOutcome::Pass,
            build,
            spec_cleaner,
            build_cycle: CheckOutcome::Pass,
            rdeps: CheckOutcome::Pass,
            tracked: Some(true),
            skill_scripts_attested: true,
            ownership: CheckOutcome::Pass,
            sibling_packages: &[],
            source_binaries_allow: &[],
            soname_abi: CheckOutcome::Pass,
            abi_symbols: CheckOutcome::Pass,
            downgrade_overrides: &[],
            duplicated_binaries: CheckOutcome::Pass,
            installcheck: CheckOutcome::Pass,
            byte_files: None,
            // The base is proven-unsigned by default: signing
            // in a test listing reads as added. Tests judging
            // a signed base override `target_signing`.
            target_signing: Some(&EMPTY_SIGNING),
        }
    }

    fn daemon_go_leg() -> LegEvidence {
        LegEvidence::daemon_go("e".repeat(64))
    }

    fn spec_notices_leg() -> LegEvidence {
        LegEvidence {
            outcome: CheckOutcome::Pass,
            provenance: EvidenceProvenance::Proven,
            evidence_digest: Some("f".repeat(64)),
            deferred: false,
        }
    }

    fn clean_metrics() -> crate::api_dto::RpmcrabMetricsDto {
        crate::api_dto::RpmcrabMetricsDto {
            checks_run: 10,
            checks_skipped: 0,
            packages_parsed: 1,
            specfiles_parsed: 1,
            parse_failures: 0,
            findings_error: 0,
            findings_warning: 0,
            findings_info: 0,
            findings_filtered: 0,
        }
    }

    fn clean_listing_and_snapshot() -> (BTreeMap<String, String>, PackageSnapshot) {
        let spec = "Name:           foo\nVersion:        2.0\nRelease:        0\nSummary:        Foo\nLicense:        MIT\nSource0:        foo-2.0.tar.gz\n\n%description\nFoo.\n";
        let listing = BTreeMap::from([
            ("foo.spec".to_string(), "a".repeat(32)),
            ("foo.changes".to_string(), "b".repeat(32)),
            ("foo-2.0.tar.gz".to_string(), "c".repeat(32)),
        ]);
        let local = PackageSnapshot {
            files: BTreeMap::from([
                ("foo.spec".to_string(), spec.to_string()),
                ("foo.changes".to_string(), "entry".to_string()),
            ]),
        };
        (listing, local)
    }

    #[test]
    fn daemon_gate_agreement_is_green_with_only_residual_attested() {
        // Daemon evidence clean, the daemon grader GO bound,
        // spec-notices on the daemon rpmcrab run, and the
        // claim-decided skill-scripts leg claimed: GREEN. The
        // attested checks are exactly the legs the daemon does
        // not judge itself — target, skill-scripts, the
        // inferred rpmspec/prep/build-summary and
        // spec-header/comments/patch-tags passes. The
        // adversarial and spec-notices legs are daemon-proven
        // and tracked is proven from the scope read.
        // No hardcoded proven Pass.
        let (listing, local) = clean_listing_and_snapshot();
        let run = evaluate_gate(daemon_gate_outcomes(
            daemon_evidence(
                &listing,
                Some(&local),
                CheckOutcome::Pass,
                CheckOutcome::Pass,
            ),
            &daemon_go_leg(),
            &spec_notices_leg(),
        ));
        assert_eq!(run.verdict, GateVerdict::Green, "{run:?}");
        assert_eq!(
            run.attested_checks(),
            vec![
                "target",
                "skill-scripts",
                "rpmspec",
                "prep",
                "build-summary",
                "spec-header",
                "spec-comments",
                "patch-tags",
            ]
        );
        assert_eq!(run.provenance(), EvidenceProvenance::Attested);
    }

    #[test]
    fn daemon_gate_parse_surface_is_a_note_never_a_proven_pass() {
        // No daemon parse scan judges every spec in the listing:
        // the build cell parses the package spec on OBS and the
        // pinned spec-cleaner formats every snapshot spec, and
        // neither is a parse of every spec. The leg therefore
        // records a note with unknown provenance — never a
        // proven Pass — and the note neither reddens nor proves
        // the run.
        let (listing, local) = clean_listing_and_snapshot();
        let outcomes = daemon_gate_outcomes(
            daemon_evidence(
                &listing,
                Some(&local),
                CheckOutcome::Pass,
                CheckOutcome::Pass,
            ),
            &daemon_go_leg(),
            &spec_notices_leg(),
        );
        let parse_surface = outcomes
            .iter()
            .find(|result| result.check == GateCheck::ParseSurface)
            .expect("parse-surface outcome recorded");
        assert!(
            matches!(parse_surface.outcome, CheckOutcome::Note { .. }),
            "parse-surface reads Note, got {:?}",
            parse_surface.outcome
        );
        assert_eq!(parse_surface.provenance, EvidenceProvenance::Unknown);
        let run = evaluate_gate(outcomes);
        assert_eq!(run.verdict, GateVerdict::Green, "{run:?}");
        assert_eq!(run.provenance(), EvidenceProvenance::Attested);
        assert!(
            !run.check_provenance()
                .iter()
                .any(|record| record.check == "parse-surface"),
            "the stamp carries no parse-surface provenance claim"
        );
    }

    #[test]
    fn daemon_gate_installcheck_unknown_and_fail_bind_the_verdict() {
        // The installcheck leg is red-able daemon evidence:
        // Unknown (unread merged repo) leaves the run
        // NOT-PROVEN naming it, Fail reddens it, and a
        // sibling filing guards its Pass to Unknown.
        let (listing, local) = clean_listing_and_snapshot();
        let mut evidence = daemon_evidence(
            &listing,
            Some(&local),
            CheckOutcome::Pass,
            CheckOutcome::Pass,
        );
        evidence.installcheck = CheckOutcome::Unknown {
            reason: "merged-repo metadata was not read".to_string(),
        };
        let run = evaluate_gate(daemon_gate_outcomes(
            evidence,
            &daemon_go_leg(),
            &spec_notices_leg(),
        ));
        assert_eq!(run.unproven_checks(), vec!["installcheck"], "{run:?}");

        let mut evidence = daemon_evidence(
            &listing,
            Some(&local),
            CheckOutcome::Pass,
            CheckOutcome::Pass,
        );
        evidence.installcheck = CheckOutcome::Fail {
            reason: "installcheck: unresolved".to_string(),
        };
        let run = evaluate_gate(daemon_gate_outcomes(
            evidence,
            &daemon_go_leg(),
            &spec_notices_leg(),
        ));
        assert_eq!(run.failed_checks(), vec!["installcheck"], "{run:?}");

        let siblings = vec!["bar".to_string()];
        let mut evidence = daemon_evidence(
            &listing,
            Some(&local),
            CheckOutcome::Pass,
            CheckOutcome::Pass,
        );
        evidence.sibling_packages = &siblings;
        let run = evaluate_gate(daemon_gate_outcomes(
            evidence,
            &daemon_go_leg(),
            &spec_notices_leg(),
        ));
        assert!(run.unproven_checks().contains(&"installcheck"), "{run:?}");
    }

    #[test]
    fn daemon_gate_forged_build_claim_recomputes_red() {
        // Worker claims every step; the daemon build-state read
        // says settled-failed. The claim is not evidence: RED.
        let (listing, local) = clean_listing_and_snapshot();
        let build = build_gate_outcome(
            &BuildMatrix::new(
                "home:u:branches:foo-2.0",
                geectl::obs::BuildResults {
                    state: None,
                    results: vec![geectl::obs::BuildResult {
                        project: "home:u:branches:foo-2.0".to_string(),
                        repository: "openSUSE_Factory".to_string(),
                        arch: "x86_64".to_string(),
                        code: "published".to_string(),
                        state: "published".to_string(),
                        dirty: false,
                        details: None,
                        statuses: vec![geectl::obs::PackageBuildStatus {
                            package: "foo".to_string(),
                            code: "failed".to_string(),
                            details: None,
                        }],
                    }],
                },
            ),
            "foo",
            ValidationContext::Devel,
            None,
        );
        assert!(matches!(build, CheckOutcome::Fail { .. }), "{build:?}");
        let run = evaluate_gate(daemon_gate_outcomes(
            daemon_evidence(&listing, Some(&local), build, CheckOutcome::Pass),
            &daemon_go_leg(),
            &spec_notices_leg(),
        ));
        assert_eq!(
            run.failed_checks(),
            vec!["rpmspec", "prep", "build-summary"]
        );
    }

    #[test]
    fn daemon_gate_forged_spec_and_source_claims_recompute_red() {
        // Spec-cleaner would rewrite the exact spec, and the
        // listing carries no tarball the spec sources: both legs
        // Fail on daemon evidence despite a full claim.
        let (mut listing, local) = clean_listing_and_snapshot();
        listing.remove("foo-2.0.tar.gz");
        let run = evaluate_gate(daemon_gate_outcomes(
            daemon_evidence(
                &listing,
                Some(&local),
                CheckOutcome::Pass,
                CheckOutcome::Fail {
                    reason: "would rewrite".to_string(),
                },
            ),
            &daemon_go_leg(),
            &spec_notices_leg(),
        ));
        assert!(run.failed_checks().contains(&"source_validator"), "{run:?}");
        assert!(run.failed_checks().contains(&"spec-cleaner"), "{run:?}");
        assert!(run.failed_checks().contains(&"spec-header"), "{run:?}");
        assert!(run.failed_checks().contains(&"patch-tags"), "{run:?}");
    }

    #[test]
    fn source_validator_policy_fail_dominates_unread_text_unknown() {
        // A proven policy finding beside an unread generated
        // spec/changes file stays Fail, as on the spec-less
        // path; the unread file does not demote it to Unknown.
        let (mut listing, mut local) = clean_listing_and_snapshot();
        listing.insert("_service".to_string(), "d".repeat(32));
        listing.insert("_service:tar_scm:foo.spec".to_string(), "e".repeat(32));
        local.files.insert(
            "_service".to_string(),
            "<services><service name=\"tar_scm\"/></services>".to_string(),
        );
        let evidence = daemon_evidence(
            &listing,
            Some(&local),
            CheckOutcome::Pass,
            CheckOutcome::Pass,
        );
        let outcome = source_validator_outcome(&evidence);
        assert!(
            matches!(&outcome, CheckOutcome::Fail { reason } if reason.contains("service-mode-not-allowed")),
            "{outcome:?}"
        );
    }

    #[test]
    fn source_validator_downgrade_fail_dominates_unread_text_unknown() {
        // A proven downgrade on the exact spec bytes read
        // beside an unread generated changes file stays
        // Fail; the unread file does not demote it.
        let (mut listing, mut local) = clean_listing_and_snapshot();
        listing.insert("_service".to_string(), "d".repeat(32));
        listing.insert("_service:tar_scm:foo.changes".to_string(), "e".repeat(32));
        local.files.insert(
            "_service".to_string(),
            "<services><service name=\"tar_scm\" mode=\"manual\"/></services>".to_string(),
        );
        local.files.insert(
            "foo.spec".to_string(),
            "Name:           foo\nVersion:        1.0\nRelease:        0\nSummary:        Foo\nLicense:        MIT\nSource0:        foo-1.0.tar.gz\n\n%description\nFoo.\n".to_string(),
        );
        let (_target_listing, target) = clean_listing_and_snapshot();
        let mut evidence = daemon_evidence(
            &listing,
            Some(&local),
            CheckOutcome::Pass,
            CheckOutcome::Pass,
        );
        evidence.target = Some(&target);
        let outcome = source_validator_outcome(&evidence);
        assert!(
            matches!(&outcome, CheckOutcome::Fail { reason } if reason.contains("version-downgrade")),
            "{outcome:?}"
        );
    }

    #[test]
    fn source_validator_registry_error_beside_unread_spec_stays_fail() {
        // A registry error attributable to a read spec —
        // its Source0 resolves to no listed file, and
        // unread bytes cannot add a file — stays Fail
        // beside an unread generated spec. An unreferenced
        // file the unread spec could reference proves
        // nothing and stays Unknown.
        let (mut listing, mut local) = clean_listing_and_snapshot();
        listing.insert("_service".to_string(), "d".repeat(32));
        listing.insert("_service:tar_scm:bar.spec".to_string(), "e".repeat(32));
        local.files.insert(
            "_service".to_string(),
            "<services><service name=\"tar_scm\" mode=\"manual\"/></services>".to_string(),
        );
        local.files.insert(
            "foo.spec".to_string(),
            "Name:           foo\nVersion:        2.0\nRelease:        0\nSummary:        Foo\nLicense:        MIT\nSource0:        missing-2.0.tar.gz\n\n%description\nFoo.\n".to_string(),
        );
        let (_target_listing, target) = clean_listing_and_snapshot();
        let mut evidence = daemon_evidence(
            &listing,
            Some(&local),
            CheckOutcome::Pass,
            CheckOutcome::Pass,
        );
        evidence.target = Some(&target);
        let outcome = source_validator_outcome(&evidence);
        assert!(
            matches!(&outcome, CheckOutcome::Fail { reason } if reason.contains("source-entry-unresolved")),
            "{outcome:?}"
        );
        // Control: the only registry finding is an
        // unreferenced file the unread spec could name.
        let (mut listing, mut local) = clean_listing_and_snapshot();
        listing.insert("_service".to_string(), "d".repeat(32));
        listing.insert("_service:tar_scm:bar.spec".to_string(), "e".repeat(32));
        listing.insert("stray.tar.gz".to_string(), "f".repeat(32));
        local.files.insert(
            "_service".to_string(),
            "<services><service name=\"tar_scm\" mode=\"manual\"/></services>".to_string(),
        );
        let mut evidence = daemon_evidence(
            &listing,
            Some(&local),
            CheckOutcome::Pass,
            CheckOutcome::Pass,
        );
        evidence.target = Some(&target);
        let outcome = source_validator_outcome(&evidence);
        assert!(
            matches!(outcome, CheckOutcome::Unknown { .. }),
            "{outcome:?}"
        );
    }

    #[test]
    fn unread_baselibs_unknowns_only_the_source_validator_leg() {
        // An unread baselibs.conf leaves its references
        // unjudged, so the source-validator leg reads Unknown
        // naming it; the changelog, spec-cleaner and
        // download-files legs judge spec/changes bytes the
        // snapshot did read and keep their Pass.
        let (mut listing, local) = clean_listing_and_snapshot();
        listing.insert("baselibs.conf".to_string(), "d".repeat(32));
        let outcomes = daemon_gate_outcomes(
            daemon_evidence(
                &listing,
                Some(&local),
                CheckOutcome::Pass,
                CheckOutcome::Pass,
            ),
            &daemon_go_leg(),
            &spec_notices_leg(),
        );
        let outcome = |check: GateCheck| {
            outcomes
                .iter()
                .find(|outcome| outcome.check == check)
                .unwrap()
                .outcome
                .clone()
        };
        assert!(
            matches!(&outcome(GateCheck::SourceValidator), CheckOutcome::Unknown { reason } if reason.contains("baselibs.conf") && !reason.contains("spec/changes")),
            "{:?}",
            outcome(GateCheck::SourceValidator)
        );
        assert_eq!(outcome(GateCheck::ChangelogValidate), CheckOutcome::Pass);
        assert_eq!(outcome(GateCheck::SpecCleaner), CheckOutcome::Pass);
        assert_eq!(outcome(GateCheck::DownloadFiles), CheckOutcome::Pass);
        // Read baselibs.conf bytes naming a built package pass.
        let mut local = local;
        local
            .files
            .insert("baselibs.conf".to_string(), "foo\n".to_string());
        let evidence = daemon_evidence(
            &listing,
            Some(&local),
            CheckOutcome::Pass,
            CheckOutcome::Pass,
        );
        assert_eq!(source_validator_outcome(&evidence), CheckOutcome::Pass);
        // Generated-only baselibs.conf: the snapshot reads
        // the generated copy and its references judge the
        // same way, never unknown for want of a plain copy.
        listing.remove("baselibs.conf");
        listing.insert("_service".to_string(), "s".repeat(32));
        listing.insert(
            "_service:generate:baselibs.conf".to_string(),
            "g".repeat(32),
        );
        local.files.remove("baselibs.conf");
        local.files.insert(
            "_service".to_string(),
            "<services><service name=\"generate\" mode=\"manual\"/></services>".to_string(),
        );
        local.files.insert(
            "_service:generate:baselibs.conf".to_string(),
            "foo\n".to_string(),
        );
        let evidence = daemon_evidence(
            &listing,
            Some(&local),
            CheckOutcome::Pass,
            CheckOutcome::Pass,
        );
        assert_eq!(source_validator_outcome(&evidence), CheckOutcome::Pass);
    }

    #[test]
    fn source_validator_policy_unknowns_surface_beside_unread_text() {
        // An unread spec/changes file reads Unknown naming
        // the unread file and the policy unknowns beside
        // it: an unread baselibs.conf is named in the same
        // reason, never dropped behind the unread-text
        // reason alone.
        let (mut listing, mut local) = clean_listing_and_snapshot();
        listing.insert("_service".to_string(), "d".repeat(32));
        listing.insert("_service:tar_scm:bar.spec".to_string(), "e".repeat(32));
        listing.insert("baselibs.conf".to_string(), "l".repeat(32));
        local.files.insert(
            "_service".to_string(),
            "<services><service name=\"tar_scm\" mode=\"manual\"/></services>".to_string(),
        );
        let evidence = daemon_evidence(
            &listing,
            Some(&local),
            CheckOutcome::Pass,
            CheckOutcome::Pass,
        );
        let outcome = source_validator_outcome(&evidence);
        assert!(
            matches!(&outcome, CheckOutcome::Unknown { reason }
                if reason.contains("baselibs.conf bytes were not read")
                    && reason.contains("spec/changes the snapshot did not read")),
            "{outcome:?}"
        );
    }

    #[test]
    fn source_validator_policy_warning_proceeds() {
        // A policy warning reports and proceeds in the
        // daemon leg, never a refusal: a signature with
        // no keyring beside an otherwise clean view
        // passes the source-validator leg.
        let (mut listing, mut local) = clean_listing_and_snapshot();
        listing.insert("foo-2.0.tar.gz.asc".to_string(), "s".repeat(32));
        // The spec references the signature, so no registry
        // error rides beside the policy warning.
        local.files.insert(
            "foo.spec".to_string(),
            "Name:           foo\nVersion:        2.0\nRelease:        0\nSummary:        Foo\nLicense:        MIT\nSource0:        foo-2.0.tar.gz\nSource1:        foo-2.0.tar.gz.asc\n\n%description\nFoo.\n".to_string(),
        );
        let byte_files = BTreeMap::from([(
            "foo-2.0.tar.gz.asc".to_string(),
            b"-----BEGIN PGP SIGNATURE-----\n\nabc\n-----END PGP SIGNATURE-----\n".to_vec(),
        )]);
        let mut evidence = daemon_evidence(
            &listing,
            Some(&local),
            CheckOutcome::Pass,
            CheckOutcome::Pass,
        );
        evidence.byte_files = Some(&byte_files);
        assert_eq!(source_validator_outcome(&evidence), CheckOutcome::Pass);
    }

    // Real signature vectors (throwaway Ed25519 key over
    // SIGNING_PAYLOAD), the same shape geectl's validator
    // tests pin: no private material.
    const SIGNING_PAYLOAD: &[u8] = b"payload bytes for signature tests\n";
    const SIGNING_KEYRING: &[u8] = b"-----BEGIN PGP PUBLIC KEY BLOCK-----\n\nmDMEay+T/BYJKwYBBAHaRw8BAQdArbqowzxxrqzTQ3qn6qRSH/FV5s1KfSyd1Ove\niqWVgxi0IlRlc3QgU2lnbmVyIDx0ZXN0QGV4YW1wbGUuaW52YWxpZD6IrwQTFgoA\nVxYhBAMw8XtJolzgyqyQ5QV/D9uJChQjBQJrL5P8GxSAAAAAAAQADm1hbnUyLDIu\nNSsxLjEyLDAsMwIbIwULCQgHAgIiAgYVCgkICwIEFgIDAQIeBwIXgAAKCRAFfw/b\niQoUIxL2AQDTfgQJFAFEdW/cUbPV/IF6hMrMHIp1oZwPL6yOLAdbrQEAkVX69dK4\nby9uc0zojKE8/vY5wgmW55CQxrWsrEXM7AM=\n=3e4j\n-----END PGP PUBLIC KEY BLOCK-----\n";
    const SIGNING_SIG: &[u8] = b"-----BEGIN PGP SIGNATURE-----\n\niJEEABYKADkWIQQDMPF7SaJc4MqskOUFfw/biQoUIwUCay+T/BsUgAAAAAAEAA5t\nYW51MiwyLjUrMS4xMiwwLDMACgkQBX8P24kKFCNr6AEAxunXbtZ9GMM0d4ye89PX\n75zpF5deReuCPPkdbcxuD+QBAKjTH7QJqNuOqkXLHtyD3VVwMD2KRxpkBGnvqtme\nsIMI\n=Rs19\n-----END PGP SIGNATURE-----\n";

    fn signed_listing_and_snapshot() -> (BTreeMap<String, String>, PackageSnapshot) {
        let (mut listing, mut local) = clean_listing_and_snapshot();
        listing.insert("foo-2.0.tar.gz.asc".to_string(), "s".repeat(32));
        listing.insert("foo.keyring".to_string(), "k".repeat(32));
        local.files.insert(
            "foo.spec".to_string(),
            "Name:           foo\nVersion:        2.0\nRelease:        0\nSummary:        Foo\nLicense:        MIT\nSource0:        foo-2.0.tar.gz\nSource1:        foo-2.0.tar.gz.asc\nSource2:        foo.keyring\n\n%description\nFoo.\n".to_string(),
        );
        (listing, local)
    }

    fn signed_byte_files() -> BTreeMap<String, Vec<u8>> {
        BTreeMap::from([
            ("foo-2.0.tar.gz".to_string(), SIGNING_PAYLOAD.to_vec()),
            ("foo-2.0.tar.gz.asc".to_string(), SIGNING_SIG.to_vec()),
            ("foo.keyring".to_string(), SIGNING_KEYRING.to_vec()),
        ])
    }

    #[test]
    fn source_validator_added_verifying_signing_passes() {
        // Signing added against a proven-unsigned target,
        // verifying against the keyring over the payload
        // bytes the evidence carries: Pass.
        let (listing, local) = signed_listing_and_snapshot();
        let byte_files = signed_byte_files();
        let mut evidence = daemon_evidence(
            &listing,
            Some(&local),
            CheckOutcome::Pass,
            CheckOutcome::Pass,
        );
        evidence.byte_files = Some(&byte_files);
        assert_eq!(source_validator_outcome(&evidence), CheckOutcome::Pass);
    }

    #[test]
    fn source_validator_invalid_signature_refuses() {
        // A well-formed signature over different bytes than
        // the payload carried refuses: shape alone no longer
        // passes the source leg.
        let (listing, local) = signed_listing_and_snapshot();
        let mut byte_files = signed_byte_files();
        byte_files.insert("foo-2.0.tar.gz".to_string(), b"tampered payload\n".to_vec());
        let mut evidence = daemon_evidence(
            &listing,
            Some(&local),
            CheckOutcome::Pass,
            CheckOutcome::Pass,
        );
        evidence.byte_files = Some(&byte_files);
        let outcome = source_validator_outcome(&evidence);
        assert!(
            matches!(&outcome, CheckOutcome::Fail { reason } if reason.contains("signature-invalid")),
            "{outcome:?}"
        );
    }

    #[test]
    fn source_validator_missing_signed_payload_reads_unknown() {
        // Signature and keyring bytes carried but not the
        // signed payload's: verification cannot run, so the
        // leg reads Unknown, never a silent Pass.
        let (listing, local) = signed_listing_and_snapshot();
        let mut byte_files = signed_byte_files();
        byte_files.remove("foo-2.0.tar.gz");
        let mut evidence = daemon_evidence(
            &listing,
            Some(&local),
            CheckOutcome::Pass,
            CheckOutcome::Pass,
        );
        evidence.byte_files = Some(&byte_files);
        let outcome = source_validator_outcome(&evidence);
        assert!(
            matches!(&outcome, CheckOutcome::Unknown { reason } if reason.contains("foo-2.0.tar.gz")),
            "{outcome:?}"
        );
    }

    #[test]
    fn source_validator_dropped_signing_refuses() {
        // The target carried keyring and signature, the
        // candidate carries neither: verification passes
        // vacuously, the delta guard refuses for analysis.
        let (listing, local) = clean_listing_and_snapshot();
        let previous = SigningState::from_names(["foo.keyring", "foo-1.0.tar.gz.asc"], |_| {
            Some(SIGNING_KEYRING.to_vec())
        });
        let mut evidence = daemon_evidence(
            &listing,
            Some(&local),
            CheckOutcome::Pass,
            CheckOutcome::Pass,
        );
        evidence.target_signing = Some(&previous);
        let outcome = source_validator_outcome(&evidence);
        assert!(
            matches!(&outcome, CheckOutcome::Fail { reason }
                if reason.contains("signing-keyring-dropped")
                    && reason.contains("signing-signature-dropped")),
            "{outcome:?}"
        );
    }

    #[test]
    fn source_validator_fail_names_unjudged_policy_beside_refusal() {
        // A proven refusal (dropped signing) beside an
        // unjudged source-policy rule (unread baselibs.conf
        // bytes) stays Fail, and the reason names the
        // unjudged policy comparison beside the refusal, as
        // the spec-less and unread Fail paths do — never a
        // Fail that silently drops what could not be judged.
        let (mut listing, local) = clean_listing_and_snapshot();
        listing.insert("baselibs.conf".to_string(), "l".repeat(32));
        let previous = SigningState::from_names(["foo.keyring", "foo-1.0.tar.gz.asc"], |_| {
            Some(SIGNING_KEYRING.to_vec())
        });
        let mut evidence = daemon_evidence(
            &listing,
            Some(&local),
            CheckOutcome::Pass,
            CheckOutcome::Pass,
        );
        evidence.target_signing = Some(&previous);
        let outcome = source_validator_outcome(&evidence);
        assert!(
            matches!(&outcome, CheckOutcome::Fail { reason }
                if reason.contains("signing-keyring-dropped")
                    && reason.contains("baselibs.conf bytes were not read")),
            "{outcome:?}"
        );
    }

    #[test]
    fn source_validator_changed_keyring_refuses() {
        // Same signature count, different keyring material:
        // trust must not re-root silently.
        let (listing, local) = signed_listing_and_snapshot();
        let byte_files = signed_byte_files();
        let previous = SigningState::from_names(["foo.keyring", "foo-1.0.tar.gz.asc"], |_| {
            Some(b"different key material".to_vec())
        });
        let mut evidence = daemon_evidence(
            &listing,
            Some(&local),
            CheckOutcome::Pass,
            CheckOutcome::Pass,
        );
        evidence.byte_files = Some(&byte_files);
        evidence.target_signing = Some(&previous);
        let outcome = source_validator_outcome(&evidence);
        assert!(
            matches!(&outcome, CheckOutcome::Fail { reason } if reason.contains("signing-keyring-changed")),
            "{outcome:?}"
        );
    }

    #[test]
    fn source_validator_unread_previous_signing_reads_unknown() {
        // No previous signing state read: the delta
        // comparison did not run, so even a clean unsigned
        // candidate reads Unknown, never proven Pass.
        let (listing, local) = clean_listing_and_snapshot();
        let mut evidence = daemon_evidence(
            &listing,
            Some(&local),
            CheckOutcome::Pass,
            CheckOutcome::Pass,
        );
        evidence.target_signing = None;
        let outcome = source_validator_outcome(&evidence);
        assert!(
            matches!(&outcome, CheckOutcome::Unknown { reason } if reason.contains("signing delta")),
            "{outcome:?}"
        );
    }

    #[test]
    fn source_validator_linked_candidate_signing_reads_unknown() {
        // The candidate listing links another package: its
        // plain names are local overrides only, so an unsigned
        // plain listing proves no dropped signing against a
        // signed target. The delta comparison did not run and
        // the leg reads Unknown, never a proven Fail or Pass
        // over the partial candidate state.
        let (mut listing, local) = clean_listing_and_snapshot();
        listing.insert("_link".to_string(), "l".repeat(32));
        let previous = SigningState::from_names(["foo.keyring", "foo-1.0.tar.gz.asc"], |_| {
            Some(SIGNING_KEYRING.to_vec())
        });
        let mut evidence = daemon_evidence(
            &listing,
            Some(&local),
            CheckOutcome::Pass,
            CheckOutcome::Pass,
        );
        evidence.target_signing = Some(&previous);
        let outcome = source_validator_outcome(&evidence);
        assert!(
            matches!(&outcome, CheckOutcome::Unknown { reason }
                if reason.contains("candidate package's signing state")),
            "{outcome:?}"
        );
    }

    #[test]
    fn source_validator_byte_rules_judge_evidence_bytes() {
        // An empty patch in the evidence bytes refuses; the
        // same listing with no byte evidence reads Unknown
        // (skipped byte rule), never Pass; a plausible patch
        // passes.
        let (mut listing, mut local) = clean_listing_and_snapshot();
        listing.insert("fix.patch".to_string(), "p".repeat(32));
        local.files.insert(
            "foo.spec".to_string(),
            "Name:           foo\nVersion:        2.0\nRelease:        0\nSummary:        Foo\nLicense:        MIT\nSource0:        foo-2.0.tar.gz\nPatch0:         fix.patch\n\n%description\nFoo.\n%prep\n%patch -P0\n".to_string(),
        );
        let evidence = daemon_evidence(
            &listing,
            Some(&local),
            CheckOutcome::Pass,
            CheckOutcome::Pass,
        );
        let outcome = source_validator_outcome(&evidence);
        assert!(
            matches!(&outcome, CheckOutcome::Unknown { reason } if reason.contains("fix.patch")),
            "{outcome:?}"
        );
        let empty = BTreeMap::from([("fix.patch".to_string(), Vec::new())]);
        let mut evidence = daemon_evidence(
            &listing,
            Some(&local),
            CheckOutcome::Pass,
            CheckOutcome::Pass,
        );
        evidence.byte_files = Some(&empty);
        let outcome = source_validator_outcome(&evidence);
        assert!(
            matches!(&outcome, CheckOutcome::Fail { reason } if reason.contains("patch-empty")),
            "{outcome:?}"
        );
        let good = BTreeMap::from([(
            "fix.patch".to_string(),
            b"--- a/x\n+++ b/x\n@@ -1 +1 @@\n-a\n+b\n".to_vec(),
        )]);
        evidence.byte_files = Some(&good);
        assert_eq!(source_validator_outcome(&evidence), CheckOutcome::Pass);
    }

    #[test]
    fn source_validator_byte_finding_fails_spec_less_and_unread() {
        // A proven empty patch refuses even with no spec,
        // and beside an unread spec/changes file.
        let (mut listing, mut local) = clean_listing_and_snapshot();
        listing.insert("fix.patch".to_string(), "p".repeat(32));
        let empty = BTreeMap::from([("fix.patch".to_string(), Vec::new())]);
        // Spec-less: drop the spec from the snapshot.
        local.files.remove("foo.spec");
        let mut evidence = daemon_evidence(
            &listing,
            Some(&local),
            CheckOutcome::Pass,
            CheckOutcome::Pass,
        );
        evidence.byte_files = Some(&empty);
        let outcome = source_validator_outcome(&evidence);
        assert!(
            matches!(&outcome, CheckOutcome::Fail { reason } if reason.contains("patch-empty")),
            "{outcome:?}"
        );
        // Unread: spec back, an unread changes beside it.
        let (mut listing, local) = clean_listing_and_snapshot();
        listing.insert("fix.patch".to_string(), "p".repeat(32));
        listing.insert("bar.changes".to_string(), "q".repeat(32));
        let mut evidence = daemon_evidence(
            &listing,
            Some(&local),
            CheckOutcome::Pass,
            CheckOutcome::Pass,
        );
        evidence.byte_files = Some(&empty);
        let outcome = source_validator_outcome(&evidence);
        assert!(
            matches!(&outcome, CheckOutcome::Fail { reason } if reason.contains("patch-empty")),
            "{outcome:?}"
        );
    }

    #[test]
    fn source_validator_shape_skipped_reads_unknown() {
        // A patches-applied rule the typed validator could
        // not judge (a macro patch number) is a skipped
        // line, and the leg reads Unknown over it, never a
        // silent Pass beside the rules that did run.
        let (mut listing, mut local) = clean_listing_and_snapshot();
        listing.insert("foo-crash.patch".to_string(), "d".repeat(32));
        local.files.insert(
            "foo.spec".to_string(),
            "Name:           foo\nVersion:        2.0\nRelease:        0\nSummary:        Foo\nLicense:        MIT\nSource0:        foo-2.0.tar.gz\nPatch0:         foo-crash.patch\n\n%description\nFoo.\n\n%prep\n%patch%{n} -p1\n"
                .to_string(),
        );
        let evidence = daemon_evidence(
            &listing,
            Some(&local),
            CheckOutcome::Pass,
            CheckOutcome::Pass,
        );
        let outcome = source_validator_outcome(&evidence);
        assert!(
            matches!(&outcome, CheckOutcome::Unknown { reason } if reason.contains("patches-applied")),
            "{outcome:?}"
        );
    }

    #[test]
    fn daemon_gate_missing_snapshot_is_not_proven_never_attested_pass() {
        // Moved/missing identity: no verified snapshot, so the
        // snapshot legs read Unknown proven — a full worker claim
        // cannot stamp them.
        let (listing, _local) = clean_listing_and_snapshot();
        let spec = spec_cleaner_outcome(&SystemSpecCleaner, None);
        let run = evaluate_gate(daemon_gate_outcomes(
            daemon_evidence(&listing, None, CheckOutcome::Pass, spec),
            &daemon_go_leg(),
            &spec_notices_leg(),
        ));
        match &run.verdict {
            GateVerdict::NotProven { unproven } => {
                for check in [
                    GateCheck::SourceValidator,
                    GateCheck::DownloadFiles,
                    GateCheck::SpecCleaner,
                ] {
                    assert!(unproven.contains(&check), "{check:?} in {unproven:?}");
                }
            }
            other => panic!("expected NOT-PROVEN, got {other:?}"),
        }
    }

    #[test]
    fn daemon_gate_unattested_residuals_stay_not_proven() {
        // Daemon legs clean but no grader verdict and no
        // daemon rpmcrab run: NOT-PROVEN naming only the
        // residuals; daemon-judged legs Pass proven, unjudged
        // legs Pass attested.
        let (listing, local) = clean_listing_and_snapshot();
        let outcomes = daemon_gate_outcomes(
            daemon_evidence(
                &listing,
                Some(&local),
                CheckOutcome::Pass,
                CheckOutcome::Pass,
            ),
            &LegEvidence::grader_unavailable("no daemon grader".to_string()),
            &LegEvidence::rpmcrab_unavailable("no daemon rpmcrab run".to_string()),
        );
        for result in &outcomes {
            if matches!(
                result.check,
                GateCheck::AdversarialAudit | GateCheck::SpecNotices
            ) {
                assert!(matches!(result.outcome, CheckOutcome::Unknown { .. }));
                // Both unavailable daemon legs are daemon
                // reads: proven provenance on an Unknown
                // outcome, never an attested fallback.
                assert_eq!(result.provenance, EvidenceProvenance::Proven);
                assert!(result.evidence_digest.is_none());
            } else if result.check.is_red_able() {
                assert_eq!(result.outcome, CheckOutcome::Pass, "{:?}", result.check);
                let expected = if matches!(
                    result.check,
                    GateCheck::Target
                        | GateCheck::SkillScripts
                        | GateCheck::Rpmspec
                        | GateCheck::Prep
                        | GateCheck::BuildSummary
                        | GateCheck::SpecHeader
                        | GateCheck::SpecComments
                        | GateCheck::PatchTags
                ) {
                    EvidenceProvenance::Attested
                } else {
                    EvidenceProvenance::Proven
                };
                assert_eq!(result.provenance, expected, "{:?}", result.check);
            }
        }
        let run = evaluate_gate(outcomes);
        assert!(matches!(run.verdict, GateVerdict::NotProven { .. }));
    }

    #[test]
    fn daemon_gate_unjudged_legs_bind_to_evidence() {
        // No resolved filing target: target reads Unknown, never
        // a hardcoded Pass. No snapshot: parse-surface and the
        // changes-range note are unattributed, and the note
        // claims no count. Skill-scripts is attested, never
        // proven — the daemon runs no skill scripts.
        let (listing, local) = clean_listing_and_snapshot();
        let mut evidence = daemon_evidence(
            &listing,
            Some(&local),
            CheckOutcome::Pass,
            CheckOutcome::Pass,
        );
        evidence.target_project = None;
        let outcomes = daemon_gate_outcomes(evidence, &daemon_go_leg(), &spec_notices_leg());
        let leg = |check: GateCheck| {
            outcomes
                .iter()
                .find(|result| result.check == check)
                .unwrap()
                .clone()
        };
        assert!(matches!(
            leg(GateCheck::Target).outcome,
            CheckOutcome::Unknown { .. }
        ));
        assert_eq!(
            leg(GateCheck::Target).provenance,
            EvidenceProvenance::Unknown
        );
        assert_eq!(
            leg(GateCheck::SkillScripts).provenance,
            EvidenceProvenance::Attested
        );
        // Tracked with a scope read is proven; excluded is a
        // proven Fail, no scope is Unknown, and unattested
        // skill-scripts reads Unknown.
        assert_eq!(
            leg(GateCheck::Tracked).provenance,
            EvidenceProvenance::Proven
        );
        let mut evidence = daemon_evidence(
            &listing,
            Some(&local),
            CheckOutcome::Pass,
            CheckOutcome::Pass,
        );
        evidence.tracked = Some(false);
        evidence.skill_scripts_attested = false;
        let outcomes = daemon_gate_outcomes(evidence, &daemon_go_leg(), &spec_notices_leg());
        let leg = |check: GateCheck| {
            outcomes
                .iter()
                .find(|result| result.check == check)
                .unwrap()
                .clone()
        };
        assert!(matches!(
            leg(GateCheck::Tracked).outcome,
            CheckOutcome::Fail { .. }
        ));
        assert!(matches!(
            leg(GateCheck::SkillScripts).outcome,
            CheckOutcome::Unknown { .. }
        ));
        assert_eq!(
            leg(GateCheck::SkillScripts).provenance,
            EvidenceProvenance::Unknown
        );
        let mut evidence = daemon_evidence(
            &listing,
            Some(&local),
            CheckOutcome::Pass,
            CheckOutcome::Pass,
        );
        evidence.tracked = None;
        let outcomes = daemon_gate_outcomes(evidence, &daemon_go_leg(), &spec_notices_leg());
        let tracked = outcomes
            .iter()
            .find(|result| result.check == GateCheck::Tracked)
            .unwrap();
        assert!(matches!(tracked.outcome, CheckOutcome::Unknown { .. }));
        assert_eq!(tracked.provenance, EvidenceProvenance::Unknown);
        // The fixture .changes carries no entry separator: the
        // note counts zero, it does not claim "one entry".
        match outcomes
            .iter()
            .find(|result| result.check == GateCheck::ChangesRange)
            .unwrap()
            .outcome
            .clone()
        {
            CheckOutcome::Note { detail } => {
                assert!(detail.starts_with("0 changelog entries"), "{detail}")
            }
            other => panic!("changes-range must note, got {other:?}"),
        }
        // A case-variant .CHANGES counts like .changes: the
        // leg reads is_changes_file, not an exact suffix.
        let listing = BTreeMap::from([
            ("foo.spec".to_string(), "a".repeat(32)),
            ("foo.CHANGES".to_string(), "b".repeat(32)),
        ]);
        let local = PackageSnapshot {
            files: BTreeMap::from([
                (
                    "foo.spec".to_string(),
                    "Name: foo\nVersion: 2.0\n".to_string(),
                ),
                (
                    "foo.CHANGES".to_string(),
                    "-------------------------------------------------------------------\nTue Dec 23 12:00:00 UTC 2026 - Someone <someone@example.com>\n\n- Update\n  ----------\n  indented rule in the entry body\n".to_string(),
                ),
            ]),
        };
        let outcomes = daemon_gate_outcomes(
            daemon_evidence(
                &listing,
                Some(&local),
                CheckOutcome::Pass,
                CheckOutcome::Pass,
            ),
            &daemon_go_leg(),
            &spec_notices_leg(),
        );
        let changes_range = outcomes
            .iter()
            .find(|result| result.check == GateCheck::ChangesRange)
            .unwrap();
        match &changes_range.outcome {
            CheckOutcome::Note { detail } => {
                assert!(detail.starts_with("1 changelog entry"), "{detail}")
            }
            other => panic!("changes-range must note, got {other:?}"),
        }
        let outcomes = daemon_gate_outcomes(
            daemon_evidence(&listing, None, CheckOutcome::Pass, CheckOutcome::Pass),
            &daemon_go_leg(),
            &spec_notices_leg(),
        );
        let leg = |check: GateCheck| {
            outcomes
                .iter()
                .find(|result| result.check == check)
                .unwrap()
                .clone()
        };
        assert_eq!(
            leg(GateCheck::ParseSurface).provenance,
            EvidenceProvenance::Unknown
        );
        assert_eq!(
            leg(GateCheck::ChangesRange).provenance,
            EvidenceProvenance::Unknown
        );
        // An empty listing attests no branch.
        let empty = BTreeMap::new();
        let outcomes = daemon_gate_outcomes(
            daemon_evidence(&empty, Some(&local), CheckOutcome::Pass, CheckOutcome::Pass),
            &daemon_go_leg(),
            &spec_notices_leg(),
        );
        let branch = outcomes
            .iter()
            .find(|result| result.check == GateCheck::BranchAttestation)
            .unwrap();
        assert!(matches!(branch.outcome, CheckOutcome::Unknown { .. }));
        assert_eq!(branch.provenance, EvidenceProvenance::Unknown);
    }

    #[test]
    fn daemon_gate_parse_surface_note_and_rpmspec_bind_to_evidence() {
        // Parse-surface is a note with unknown provenance in
        // every view — whole snapshot, partial snapshot (a
        // listing spec the snapshot did not read), and beside
        // sibling packages alike: no daemon parse scan judges
        // every spec in the listing, so the leg never reads
        // Pass, proven or otherwise. Rpmspec/prep passes are
        // inferred from build state, so they are attested; a
        // build Fail stays proven.
        let (mut listing, local) = clean_listing_and_snapshot();
        listing.insert("bar.spec".to_string(), "d".repeat(32));
        let outcomes = daemon_gate_outcomes(
            daemon_evidence(
                &listing,
                Some(&local),
                CheckOutcome::Pass,
                CheckOutcome::Pass,
            ),
            &daemon_go_leg(),
            &spec_notices_leg(),
        );
        let leg = |check: GateCheck| {
            outcomes
                .iter()
                .find(|result| result.check == check)
                .unwrap()
                .clone()
        };
        assert!(
            matches!(
                leg(GateCheck::ParseSurface).outcome,
                CheckOutcome::Note { .. }
            ),
            "{:?}",
            leg(GateCheck::ParseSurface)
        );
        assert_eq!(
            leg(GateCheck::ParseSurface).provenance,
            EvidenceProvenance::Unknown
        );
        assert_eq!(
            leg(GateCheck::Rpmspec).provenance,
            EvidenceProvenance::Attested
        );
        assert_eq!(
            leg(GateCheck::Prep).provenance,
            EvidenceProvenance::Attested
        );
        let (listing, local) = clean_listing_and_snapshot();
        let siblings = vec!["bar.openSUSE_Leap_15.6_Update".to_string()];
        let mut evidence = daemon_evidence(
            &listing,
            Some(&local),
            CheckOutcome::Fail {
                reason: "build failed".to_string(),
            },
            CheckOutcome::Pass,
        );
        evidence.sibling_packages = &siblings;
        let outcomes = daemon_gate_outcomes(evidence, &daemon_go_leg(), &spec_notices_leg());
        let leg = |check: GateCheck| {
            outcomes
                .iter()
                .find(|result| result.check == check)
                .unwrap()
                .clone()
        };
        assert!(
            matches!(
                leg(GateCheck::ParseSurface).outcome,
                CheckOutcome::Note { .. }
            ),
            "{:?}",
            leg(GateCheck::ParseSurface)
        );
        assert_eq!(
            leg(GateCheck::ParseSurface).provenance,
            EvidenceProvenance::Unknown
        );
        assert_eq!(
            leg(GateCheck::Rpmspec).provenance,
            EvidenceProvenance::Proven
        );
    }

    #[test]
    fn daemon_gate_sibling_packages_stay_not_proven() {
        // A multi-package filing whose branch package is clean:
        // the per-package legs read Unknown naming the sibling
        // the daemon never judged, so the run stays NOT-PROVEN
        // — never a proven GREEN over an unjudged sibling tree.
        // A proven red on the branch package stays RED.
        let (listing, local) = clean_listing_and_snapshot();
        let siblings = vec!["bar.openSUSE_Leap_15.6_Update".to_string()];
        let mut evidence = daemon_evidence(
            &listing,
            Some(&local),
            CheckOutcome::Pass,
            CheckOutcome::Pass,
        );
        evidence.sibling_packages = &siblings;
        let outcomes = daemon_gate_outcomes(evidence, &daemon_go_leg(), &spec_notices_leg());
        for result in &outcomes {
            if matches!(
                result.check,
                GateCheck::Tracked
                    | GateCheck::SkillScripts
                    | GateCheck::SourceValidator
                    | GateCheck::DownloadFiles
                    | GateCheck::Rpmspec
                    | GateCheck::Prep
                    | GateCheck::BuildSummary
                    | GateCheck::SpecCleaner
                    | GateCheck::SpecHeader
                    | GateCheck::SpecComments
                    | GateCheck::PatchTags
                    | GateCheck::Ownership
                    | GateCheck::ChangelogValidate
                    | GateCheck::BranchAttestation
                    | GateCheck::BuildCycle
                    | GateCheck::Rdeps
                    | GateCheck::SourceBinaries
                    | GateCheck::SonameAbi
                    | GateCheck::DuplicatedBinaries
                    | GateCheck::Installcheck
            ) {
                match &result.outcome {
                    CheckOutcome::Unknown { reason } => assert!(
                        reason.contains("bar.openSUSE_Leap_15.6_Update"),
                        "{:?} names the sibling: {reason}",
                        result.check
                    ),
                    other => panic!("{:?} must read Unknown, got {other:?}", result.check),
                }
            }
        }
        let run = evaluate_gate(outcomes);
        assert!(
            matches!(run.verdict, GateVerdict::NotProven { .. }),
            "{run:?}"
        );
        let mut evidence = daemon_evidence(
            &listing,
            Some(&local),
            CheckOutcome::Fail {
                reason: "settled failed".to_string(),
            },
            CheckOutcome::Pass,
        );
        evidence.sibling_packages = &siblings;
        let run = evaluate_gate(daemon_gate_outcomes(
            evidence,
            &daemon_go_leg(),
            &spec_notices_leg(),
        ));
        assert!(matches!(run.verdict, GateVerdict::Red { .. }), "{run:?}");
    }

    /// A scripted daemon rpmcrab runner: returns the pinned
    /// run, or the pinned failure, and records its inputs.
    struct ScriptedRpmcrab {
        run: Result<RpmcrabRun, String>,
        inputs: std::cell::RefCell<Vec<std::path::PathBuf>>,
    }

    impl RpmcrabRunner for ScriptedRpmcrab {
        fn run(&self, inputs: &[std::path::PathBuf]) -> Result<RpmcrabRun, String> {
            self.inputs.borrow_mut().extend(inputs.iter().cloned());
            self.run.clone()
        }
    }

    fn scripted_rpmcrab(metrics: crate::api_dto::RpmcrabMetricsDto) -> ScriptedRpmcrab {
        ScriptedRpmcrab {
            run: Ok(RpmcrabRun {
                tool: "rpmcrab 0.4.8".to_string(),
                metrics,
            }),
            inputs: Default::default(),
        }
    }

    fn candidate_rpm(dir: &std::path::Path, name: &str, bytes: &[u8]) -> CandidateRpm {
        let path = dir.join(name);
        std::fs::write(&path, bytes).expect("stage candidate rpm");
        use sha2::{Digest, Sha256};
        CandidateRpm {
            repository: "openSUSE_Factory".to_string(),
            arch: "x86_64".to_string(),
            package: "foo".to_string(),
            name: name.to_string(),
            path,
            sha256: Sha256::digest(bytes)
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect(),
            size: bytes.len() as u64,
        }
    }

    #[test]
    fn daemon_gate_abi_symbols_note_survives_sibling_guard() {
        // A proven symbol removal on the branch package is
        // exact-bytes evidence: the sibling guard keeps the
        // Note (with the sibling caveat), while a Pass claim
        // over unjudged siblings still reads Unknown.
        let (listing, local) = clean_listing_and_snapshot();
        let siblings = vec!["bar.openSUSE_Leap_15.6_Update".to_string()];
        let mut evidence = daemon_evidence(
            &listing,
            Some(&local),
            CheckOutcome::Pass,
            CheckOutcome::Pass,
        );
        evidence.sibling_packages = &siblings;
        evidence.abi_symbols = CheckOutcome::Note {
            detail: "exported symbol(s) removed under retained soname(s): \
                     libfoo.so.1(64bit) (x86_64): foo_bar"
                .to_string(),
        };
        let outcomes = daemon_gate_outcomes(evidence, &daemon_go_leg(), &spec_notices_leg());
        let abi = outcomes
            .iter()
            .find(|result| result.check == GateCheck::AbiSymbols)
            .expect("abi-symbols outcome recorded");
        match &abi.outcome {
            CheckOutcome::Note { detail } => {
                assert!(detail.contains("foo_bar"), "{detail}");
                assert!(detail.contains("bar.openSUSE_Leap_15.6_Update"), "{detail}");
            }
            other => panic!("proven Note must stand, got {other:?}"),
        }
        let mut evidence = daemon_evidence(
            &listing,
            Some(&local),
            CheckOutcome::Pass,
            CheckOutcome::Pass,
        );
        evidence.sibling_packages = &siblings;
        evidence.abi_symbols = CheckOutcome::Pass;
        let outcomes = daemon_gate_outcomes(evidence, &daemon_go_leg(), &spec_notices_leg());
        let abi = outcomes
            .iter()
            .find(|result| result.check == GateCheck::AbiSymbols)
            .expect("abi-symbols outcome recorded");
        assert!(
            matches!(abi.outcome, CheckOutcome::Unknown { .. }),
            "Pass over siblings reads Unknown: {:?}",
            abi.outcome
        );
        // An Unknown keeps its reason with the caveat.
        let mut evidence = daemon_evidence(
            &listing,
            Some(&local),
            CheckOutcome::Pass,
            CheckOutcome::Pass,
        );
        evidence.sibling_packages = &siblings;
        evidence.abi_symbols = CheckOutcome::Unknown {
            reason: "symbol comparison unjudgeable".to_string(),
        };
        let outcomes = daemon_gate_outcomes(evidence, &daemon_go_leg(), &spec_notices_leg());
        let abi = outcomes
            .iter()
            .find(|result| result.check == GateCheck::AbiSymbols)
            .expect("abi-symbols outcome recorded");
        match &abi.outcome {
            CheckOutcome::Unknown { reason } => {
                assert!(reason.contains("symbol comparison unjudgeable"), "{reason}");
                assert!(reason.contains("bar.openSUSE_Leap_15.6_Update"), "{reason}");
            }
            other => panic!("Unknown must stand, got {other:?}"),
        }
    }

    #[test]
    fn daemon_spec_notices_proves_only_on_the_daemon_rpmcrab_run() {
        // The leg is proven by the daemon's own rpmcrab run
        // over the built RPMs it downloaded plus the branch
        // spec from the verified snapshot: clean counters
        // reconciling exactly with the inputs Pass proven
        // with a digest binding tree, tool, counters and RPM
        // bytes. Dirty counters read Fail (RED); a runner
        // failure, no RPMs, a swapped RPM, or counters that
        // do not reconcile with the inputs read Unknown
        // (NOT-PROVEN), never Pass.
        let (listing, local) = clean_listing_and_snapshot();
        let identity = crate::queue::StampIdentity::default();
        let tree = "a".repeat(64);
        let specs: Vec<(String, String)> = local
            .files
            .iter()
            .filter(|(name, _)| is_spec_file(name))
            .map(|(name, text)| (name.clone(), text.clone()))
            .collect();
        let dir = crate::test_support::test_tempdir().expect("tempdir");
        let rpms = vec![
            candidate_rpm(dir.path(), "foo-2.0-0.x86_64.rpm", b"binary-rpm"),
            candidate_rpm(dir.path(), "foo-2.0-0.src.rpm", b"source-rpm"),
        ];
        let mut metrics = clean_metrics();
        metrics.packages_parsed = 2;
        let runner = scripted_rpmcrab(metrics.clone());
        let clean =
            daemon_spec_notices_evidence(&runner, &rpms, &specs, &[], &tree, &identity, &listing);
        assert_eq!(clean.outcome, CheckOutcome::Pass, "{clean:?}");
        assert_eq!(clean.provenance, EvidenceProvenance::Proven);
        assert!(clean.evidence_digest.is_some());
        // The runner judged the RPMs and the staged spec.
        let inputs = runner.inputs.borrow();
        assert_eq!(inputs.len(), 3, "{inputs:?}");
        assert!(inputs.iter().any(|path| path.ends_with("foo.spec")));
        drop(inputs);
        // The digest binds the tree and the RPM bytes:
        // another tree, or other RPM bytes, another digest.
        let other_tree = daemon_spec_notices_evidence(
            &scripted_rpmcrab(metrics.clone()),
            &rpms,
            &specs,
            &[],
            &"b".repeat(64),
            &identity,
            &listing,
        );
        assert_ne!(clean.evidence_digest, other_tree.evidence_digest);
        let other_dir = crate::test_support::test_tempdir().expect("tempdir");
        let other_rpms = vec![
            candidate_rpm(other_dir.path(), "foo-2.0-0.x86_64.rpm", b"other-binary"),
            candidate_rpm(other_dir.path(), "foo-2.0-0.src.rpm", b"source-rpm"),
        ];
        let other_bytes = daemon_spec_notices_evidence(
            &scripted_rpmcrab(metrics.clone()),
            &other_rpms,
            &specs,
            &[],
            &tree,
            &identity,
            &listing,
        );
        assert_ne!(clean.evidence_digest, other_bytes.evidence_digest);
        // Dirty counters: Fail, proven.
        let mut dirty = metrics.clone();
        dirty.findings_warning = 2;
        let dirty = daemon_spec_notices_evidence(
            &scripted_rpmcrab(dirty),
            &rpms,
            &specs,
            &[],
            &tree,
            &identity,
            &listing,
        );
        assert!(
            matches!(dirty.outcome, CheckOutcome::Fail { .. }),
            "{dirty:?}"
        );
        assert_eq!(dirty.provenance, EvidenceProvenance::Proven);
        // Runner failure, no RPMs, unreconciled counters, no
        // checks, and a swapped RPM file: Unknown, never Pass.
        let failed = daemon_spec_notices_evidence(
            &ScriptedRpmcrab {
                run: Err("pinned rpmcrab is absent".to_string()),
                inputs: Default::default(),
            },
            &rpms,
            &specs,
            &[],
            &tree,
            &identity,
            &listing,
        );
        assert!(matches!(failed.outcome, CheckOutcome::Unknown { .. }));
        let none = daemon_spec_notices_evidence(
            &scripted_rpmcrab(metrics.clone()),
            &[],
            &specs,
            &[],
            &tree,
            &identity,
            &listing,
        );
        assert!(matches!(none.outcome, CheckOutcome::Unknown { .. }));
        for (packages, specfiles, checks) in [(1, 1, 10), (2, 0, 10), (2, 1, 0), (3, 1, 10)] {
            let mut off = metrics.clone();
            off.packages_parsed = packages;
            off.specfiles_parsed = specfiles;
            off.checks_run = checks;
            let off = daemon_spec_notices_evidence(
                &scripted_rpmcrab(off),
                &rpms,
                &specs,
                &[],
                &tree,
                &identity,
                &listing,
            );
            assert!(
                matches!(off.outcome, CheckOutcome::Unknown { .. }),
                "packages={packages} specfiles={specfiles} checks={checks}: {off:?}"
            );
        }
        // A listing rpmlintrc stages beside the spec (rpmcrab
        // discovers it there) and rides the digest; the same
        // listing without the staged filter is NOT-PROVEN,
        // never a run that false-reds filtered findings.
        let mut filtered_listing = listing.clone();
        filtered_listing.insert("foo-rpmlintrc".to_string(), "d".repeat(32));
        let filters = vec![(
            "foo-rpmlintrc".to_string(),
            "addFilter(\"no-copyright-comment\")\n".to_string(),
        )];
        let filtered = daemon_spec_notices_evidence(
            &scripted_rpmcrab(metrics.clone()),
            &rpms,
            &specs,
            &filters,
            &tree,
            &identity,
            &filtered_listing,
        );
        assert_eq!(filtered.outcome, CheckOutcome::Pass, "{filtered:?}");
        assert_ne!(clean.evidence_digest, filtered.evidence_digest);
        let unstaged = daemon_spec_notices_evidence(
            &scripted_rpmcrab(metrics.clone()),
            &rpms,
            &specs,
            &[],
            &tree,
            &identity,
            &filtered_listing,
        );
        assert!(
            matches!(unstaged.outcome, CheckOutcome::Unknown { .. }),
            "{unstaged:?}"
        );
        std::fs::write(&rpms[0].path, b"swapped-rpm!").expect("swap rpm");
        let swapped = daemon_spec_notices_evidence(
            &scripted_rpmcrab(metrics),
            &rpms,
            &specs,
            &[],
            &tree,
            &identity,
            &listing,
        );
        assert!(
            matches!(swapped.outcome, CheckOutcome::Unknown { .. }),
            "{swapped:?}"
        );
    }

    #[test]
    fn daemon_grader_no_go_reddens_the_gate() {
        let (listing, local) = clean_listing_and_snapshot();
        let run = evaluate_gate(daemon_gate_outcomes(
            daemon_evidence(
                &listing,
                Some(&local),
                CheckOutcome::Pass,
                CheckOutcome::Pass,
            ),
            &LegEvidence::daemon_no_go(
                "e".repeat(64),
                "daemon grader NO-GO: 1 low finding".to_string(),
            ),
            &spec_notices_leg(),
        ));
        assert_eq!(run.failed_checks(), vec!["adversarial-audit"]);
    }

    #[test]
    fn evidence_bound_pass_without_digest_reads_unknown() {
        // A Proven (or Attested) Pass on an evidence-bound leg
        // without a well-formed digest is an unbound claim:
        // conversion reads it Unknown, never a filing proof.
        // The deliberate exception is deferred grading:
        // Attested Pass, no digest, held/planned only.
        let (listing, local) = clean_listing_and_snapshot();
        let adversarial_of = |leg: &LegEvidence| {
            daemon_gate_outcomes(
                daemon_evidence(
                    &listing,
                    Some(&local),
                    CheckOutcome::Pass,
                    CheckOutcome::Pass,
                ),
                leg,
                &spec_notices_leg(),
            )
            .into_iter()
            .find(|result| result.check == GateCheck::AdversarialAudit)
            .expect("adversarial outcome")
        };
        for leg in [
            LegEvidence::daemon_go(String::new()),
            LegEvidence::daemon_go("not-a-digest".to_string()),
            LegEvidence {
                outcome: CheckOutcome::Pass,
                provenance: EvidenceProvenance::Proven,
                evidence_digest: None,
                deferred: false,
            },
            LegEvidence {
                outcome: CheckOutcome::Pass,
                provenance: EvidenceProvenance::Attested,
                evidence_digest: None,
                deferred: false,
            },
        ] {
            let outcome = adversarial_of(&leg);
            assert!(
                matches!(outcome.outcome, CheckOutcome::Unknown { .. }),
                "digest-less pass must not prove: {outcome:?}"
            );
            assert!(outcome.evidence_digest.is_none());
        }
        // Bound Proven Pass stands; deferred Attested Pass
        // stands digest-less by design.
        let bound = adversarial_of(&daemon_go_leg());
        assert_eq!(bound.outcome, CheckOutcome::Pass);
        assert_eq!(bound.provenance, EvidenceProvenance::Proven);
        assert!(bound.evidence_digest.is_some());
        let deferred = adversarial_of(&LegEvidence::grader_deferred());
        assert_eq!(deferred.outcome, CheckOutcome::Pass);
        assert_eq!(deferred.provenance, EvidenceProvenance::Attested);
        assert!(deferred.evidence_digest.is_none());
        // The same rejection on the spec-notices leg.
        let outcomes = daemon_gate_outcomes(
            daemon_evidence(
                &listing,
                Some(&local),
                CheckOutcome::Pass,
                CheckOutcome::Pass,
            ),
            &daemon_go_leg(),
            &LegEvidence {
                outcome: CheckOutcome::Pass,
                provenance: EvidenceProvenance::Attested,
                evidence_digest: None,
                deferred: false,
            },
        );
        let spec_notices = outcomes
            .into_iter()
            .find(|result| result.check == GateCheck::SpecNotices)
            .expect("spec-notices outcome");
        assert!(
            matches!(spec_notices.outcome, CheckOutcome::Unknown { .. }),
            "digest-less spec-notices pass must not prove: {spec_notices:?}"
        );
    }

    #[test]
    fn build_gate_outcome_settled_states() {
        let cell = |code: &str, dirty: bool| {
            BuildMatrix::new(
                "p",
                geectl::obs::BuildResults {
                    state: None,
                    results: vec![geectl::obs::BuildResult {
                        project: "p".to_string(),
                        repository: "openSUSE_Factory".to_string(),
                        arch: "x86_64".to_string(),
                        code: "published".to_string(),
                        state: "published".to_string(),
                        dirty,
                        details: None,
                        statuses: vec![geectl::obs::PackageBuildStatus {
                            package: "foo".to_string(),
                            code: code.to_string(),
                            details: None,
                        }],
                    }],
                },
            )
        };
        let outcome = |matrix: &BuildMatrix| {
            build_gate_outcome(matrix, "foo", ValidationContext::Devel, None)
        };
        assert_eq!(outcome(&cell("succeeded", false)), CheckOutcome::Pass);
        assert!(matches!(
            outcome(&cell("unresolvable", false)),
            CheckOutcome::Fail { .. }
        ));
        assert!(matches!(
            outcome(&cell("scheduled", false)),
            CheckOutcome::Unknown { .. }
        ));
        // A dirty succeeded cell is the previous build's state.
        assert!(matches!(
            outcome(&cell("succeeded", true)),
            CheckOutcome::Unknown { .. }
        ));
        assert!(matches!(
            outcome(&BuildMatrix::new(
                "p",
                geectl::obs::BuildResults {
                    state: None,
                    results: vec![],
                },
            )),
            CheckOutcome::Unknown { .. }
        ));
    }

    #[test]
    fn build_gate_outcome_foreign_and_stale_cells_earn_no_credit() {
        // The build leg judges the package's own settled cells
        // in the candidate project, nothing else: a foreign
        // project's success, another package's success, a stale
        // success in a broken or locked repository, and a
        // success only outside the judged scope prove nothing
        // about this package, and a foreign settled failure
        // does not fail it either.
        let cell = |project: &str, repo: &str, repo_code: &str, package: &str, code: &str| {
            geectl::obs::BuildResults {
                state: None,
                results: vec![geectl::obs::BuildResult {
                    project: project.to_string(),
                    repository: repo.to_string(),
                    arch: "x86_64".to_string(),
                    code: repo_code.to_string(),
                    state: repo_code.to_string(),
                    dirty: false,
                    details: None,
                    statuses: vec![geectl::obs::PackageBuildStatus {
                        package: package.to_string(),
                        code: code.to_string(),
                        details: None,
                    }],
                }],
            }
        };
        for (label, results) in [
            (
                "foreign project",
                cell(
                    "home:other:branches:bar-1.0",
                    "openSUSE_Factory",
                    "published",
                    "foo",
                    "succeeded",
                ),
            ),
            (
                "other package",
                cell(
                    "home:u:branches:foo-2.0",
                    "openSUSE_Factory",
                    "published",
                    "bar",
                    "succeeded",
                ),
            ),
            (
                "broken repository",
                cell(
                    "home:u:branches:foo-2.0",
                    "openSUSE_Factory",
                    "broken",
                    "foo",
                    "succeeded",
                ),
            ),
            (
                "locked repository",
                cell(
                    "home:u:branches:foo-2.0",
                    "openSUSE_Factory",
                    "locked",
                    "foo",
                    "succeeded",
                ),
            ),
            (
                "out of scope repository",
                cell(
                    "home:u:branches:foo-2.0",
                    "openSUSE_Leap_15.6_Update",
                    "published",
                    "foo",
                    "succeeded",
                ),
            ),
            (
                "foreign failure",
                cell(
                    "home:other:branches:bar-1.0",
                    "openSUSE_Factory",
                    "published",
                    "foo",
                    "failed",
                ),
            ),
        ] {
            assert!(
                matches!(
                    build_gate_outcome(
                        &BuildMatrix::new("home:u:branches:foo-2.0", results),
                        "foo",
                        ValidationContext::Devel,
                        None,
                    ),
                    CheckOutcome::Unknown { .. }
                ),
                "{label}: no settled in-scope cell for foo, Unknown"
            );
        }
        // The maintenance arm credits only the specified
        // repository: the same Leap 15.6 Update success that
        // is out of devel scope passes there, a Factory-only
        // success earns no maintenance credit, and no named
        // specified repository credits nothing.
        let specified = cell(
            "home:u:branches:OBS_Maintained:foo",
            "openSUSE_Leap_15.6_Update",
            "published",
            "foo.openSUSE_Leap_15.6_Update",
            "succeeded",
        );
        assert_eq!(
            build_gate_outcome(
                &BuildMatrix::new("home:u:branches:OBS_Maintained:foo", specified.clone()),
                "foo.openSUSE_Leap_15.6_Update",
                ValidationContext::Maintenance,
                Some("openSUSE_Leap_15.6_Update"),
            ),
            CheckOutcome::Pass
        );
        assert!(matches!(
            build_gate_outcome(
                &BuildMatrix::new("home:u:branches:OBS_Maintained:foo", specified),
                "foo.openSUSE_Leap_15.6_Update",
                ValidationContext::Maintenance,
                None,
            ),
            CheckOutcome::Unknown { .. }
        ));
        let factory_only = cell(
            "home:u:branches:OBS_Maintained:foo",
            "openSUSE_Factory",
            "published",
            "foo.openSUSE_Leap_15.6_Update",
            "succeeded",
        );
        assert!(matches!(
            build_gate_outcome(
                &BuildMatrix::new("home:u:branches:OBS_Maintained:foo", factory_only),
                "foo.openSUSE_Leap_15.6_Update",
                ValidationContext::Maintenance,
                Some("openSUSE_Leap_15.6_Update"),
            ),
            CheckOutcome::Unknown { .. }
        ));
    }

    #[test]
    fn download_files_matched_output_with_unresolved_second_source_is_unknown() {
        // Source0's generated download output is present and
        // referenced, but Source1 resolves to no file: the
        // download the filing depends on is incomplete, so the
        // leg reads Unknown, never Pass on the matched output.
        let spec = "Name:           foo\nVersion:        2.0\nRelease:        0\nSummary:        Foo\nLicense:        MIT\nSource0:        foo-2.0.tar.gz\nSource1:        bar.tar.gz\n\n%description\nFoo.\n";
        let listing = BTreeMap::from([
            ("foo.spec".to_string(), "a".repeat(32)),
            ("foo.changes".to_string(), "b".repeat(32)),
            ("_service".to_string(), "d".repeat(32)),
            (
                "_service:download_files:foo-2.0.tar.gz".to_string(),
                "e".repeat(32),
            ),
        ]);
        let local = PackageSnapshot {
            files: BTreeMap::from([
                ("foo.spec".to_string(), spec.to_string()),
                ("foo.changes".to_string(), "entry".to_string()),
            ]),
        };
        let outcome = download_files_outcome(&daemon_evidence(
            &listing,
            Some(&local),
            CheckOutcome::Pass,
            CheckOutcome::Pass,
        ));
        assert!(
            matches!(outcome, CheckOutcome::Unknown { .. }),
            "unresolved Source1 beside matched generated output: {outcome:?}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn spec_cleaner_exec_runs_in_the_staging_dir() {
        // The tool runs with the staging dir as its working
        // directory, never the daemon's: a scripted tool that
        // rewrites only when the staged spec is in its cwd
        // proves the pin.
        let (_dir, program) =
            scripted_spec_cleaner("test -f foo.spec && echo rewritten >> \"$4\"\nexit 0");
        let outcome = run_spec_cleaner(&program, "foo.spec", "Name: foo\n");
        assert!(
            matches!(outcome, CheckOutcome::Fail { .. }),
            "cwd is the staging dir, so the tool saw foo.spec: {outcome:?}"
        );
    }

    #[test]
    fn download_files_service_without_output_is_unknown() {
        let (mut listing, local) = clean_listing_and_snapshot();
        listing.remove("foo-2.0.tar.gz");
        listing.insert("_service".to_string(), "d".repeat(32));
        let outcome = download_files_outcome(&daemon_evidence(
            &listing,
            Some(&local),
            CheckOutcome::Pass,
            CheckOutcome::Pass,
        ));
        assert!(
            matches!(outcome, CheckOutcome::Unknown { .. }),
            "{outcome:?}"
        );
        listing.insert(
            "_service:download_files:foo-2.0.tar.gz".to_string(),
            "e".repeat(32),
        );
        assert_eq!(
            download_files_outcome(&daemon_evidence(
                &listing,
                Some(&local),
                CheckOutcome::Pass,
                CheckOutcome::Pass,
            )),
            CheckOutcome::Pass
        );
    }

    #[test]
    fn daemon_gate_generated_tarball_resolves_in_expanded_view() {
        // Service-generated tarball, not committed: the listing
        // carries `_service` + the generated entry under its
        // service name. The expanded view names it plain, so the
        // source leg resolves it and the download leg agrees —
        // no false RED for the generated class.
        let (mut listing, mut local) = clean_listing_and_snapshot();
        listing.remove("foo-2.0.tar.gz");
        listing.insert("_service".to_string(), "d".repeat(32));
        listing.insert(
            "_service:download_files:foo-2.0.tar.gz".to_string(),
            "e".repeat(32),
        );
        local.files.insert(
            "_service".to_string(),
            "<services><service name=\"download_files\" mode=\"manual\"/></services>".to_string(),
        );
        let run = evaluate_gate(daemon_gate_outcomes(
            daemon_evidence(
                &listing,
                Some(&local),
                CheckOutcome::Pass,
                CheckOutcome::Pass,
            ),
            &daemon_go_leg(),
            &spec_notices_leg(),
        ));
        assert_eq!(run.verdict, GateVerdict::Green, "{run:?}");
    }

    #[test]
    fn download_files_unmatched_generated_output_is_not_pass() {
        // Generated output naming no spec source proves nothing
        // about the download the spec needs: the leg reads
        // Unknown, never Pass on any generated entry.
        let (mut listing, local) = clean_listing_and_snapshot();
        listing.remove("foo-2.0.tar.gz");
        listing.insert("_service".to_string(), "d".repeat(32));
        listing.insert(
            "_service:download_files:other-9.9.tar.gz".to_string(),
            "e".repeat(32),
        );
        let outcome = download_files_outcome(&daemon_evidence(
            &listing,
            Some(&local),
            CheckOutcome::Pass,
            CheckOutcome::Pass,
        ));
        assert!(
            matches!(outcome, CheckOutcome::Unknown { .. }),
            "{outcome:?}"
        );
    }

    #[test]
    fn daemon_gate_unread_second_spec_is_unknown_not_false_red() {
        // A second spec in the listing whose bytes the snapshot
        // does not carry: its sources are unjudged and its
        // tarball must not read stray. Source and spec-cleaner
        // family read Unknown, never Fail/Pass on a partial view.
        let (mut listing, local) = clean_listing_and_snapshot();
        listing.insert("bar.spec".to_string(), "f".repeat(32));
        listing.insert("bar.changes".to_string(), "0".repeat(32));
        listing.insert("bar-1.0.tar.gz".to_string(), "1".repeat(32));
        let outcomes = daemon_gate_outcomes(
            daemon_evidence(
                &listing,
                Some(&local),
                CheckOutcome::Pass,
                CheckOutcome::Pass,
            ),
            &daemon_go_leg(),
            &spec_notices_leg(),
        );
        for result in &outcomes {
            if matches!(
                result.check,
                GateCheck::SourceValidator
                    | GateCheck::SpecCleaner
                    | GateCheck::SpecHeader
                    | GateCheck::SpecComments
                    | GateCheck::PatchTags
                    | GateCheck::ChangelogValidate
            ) {
                assert!(
                    matches!(result.outcome, CheckOutcome::Unknown { .. }),
                    "{:?}: {:?}",
                    result.check,
                    result.outcome
                );
            }
        }
    }

    #[test]
    fn daemon_gate_read_second_spec_judges_its_sources() {
        // Every spec read into the snapshot: the second spec's
        // tarball is referenced, the view is complete, GREEN.
        let (mut listing, mut local) = clean_listing_and_snapshot();
        let bar_spec = "Name:           bar\nVersion:        1.0\nRelease:        0\nSummary:        Bar\nLicense:        MIT\nSource0:        bar-1.0.tar.gz\n\n%description\nBar.\n";
        listing.insert("bar.spec".to_string(), "f".repeat(32));
        listing.insert("bar.changes".to_string(), "0".repeat(32));
        listing.insert("bar-1.0.tar.gz".to_string(), "1".repeat(32));
        local
            .files
            .insert("bar.spec".to_string(), bar_spec.to_string());
        local
            .files
            .insert("bar.changes".to_string(), "entry".to_string());
        let run = evaluate_gate(daemon_gate_outcomes(
            daemon_evidence(
                &listing,
                Some(&local),
                CheckOutcome::Pass,
                CheckOutcome::Pass,
            ),
            &daemon_go_leg(),
            &spec_notices_leg(),
        ));
        assert_eq!(run.verdict, GateVerdict::Green, "{run:?}");
    }

    #[test]
    fn source_validator_downgrade_without_target_kind_is_unknown() {
        // Local 2.0 against a base 3.0 is a proven downgrade on
        // the bytes read: Fail with a Leap kind named, and Fail
        // without one — the guard judges every kind, and a
        // proven red is never softened to Unknown by an unnamed
        // target. With no downgrade proven and no target named,
        // the leg reads Unknown, never a proven Pass over an
        // unnamed comparison.
        let (listing, local) = clean_listing_and_snapshot();
        let target = PackageSnapshot {
            files: BTreeMap::from([
                (
                    "foo.spec".to_string(),
                    "Name:           foo\nVersion:        3.0\nRelease:        0\nSummary:        Foo\nLicense:        MIT\nSource0:        foo-3.0.tar.gz\n\n%description\nFoo.\n".to_string(),
                ),
                ("foo.changes".to_string(), "entry".to_string()),
            ]),
        };
        let mut evidence = daemon_evidence(
            &listing,
            Some(&local),
            CheckOutcome::Pass,
            CheckOutcome::Pass,
        );
        evidence.target = Some(&target);
        evidence.target_project = Some("openSUSE:Leap:16.0");
        assert!(
            matches!(
                source_validator_outcome(&evidence),
                CheckOutcome::Fail { .. }
            ),
            "Leap kind judges the downgrade"
        );
        evidence.target_project = None;
        assert!(
            matches!(
                source_validator_outcome(&evidence),
                CheckOutcome::Fail { .. }
            ),
            "a proven downgrade fails even with no target named"
        );
        evidence.target = Some(&local);
        assert!(
            matches!(
                source_validator_outcome(&evidence),
                CheckOutcome::Unknown { .. }
            ),
            "no downgrade proven and no target named: Unknown, never Pass"
        );
    }

    #[test]
    fn source_validator_evr_downgrade_fails_on_factory_epoch_and_release() {
        // The submitted EVR against the target EVR, on every
        // target kind: a Factory version downgrade, an epoch
        // drop under a newer version, and a release drop under
        // the same version are all downgrades. A malformed
        // release is unjudged: Unknown, never Pass. The
        // build-counter placeholder against a concrete
        // release on a version tie passes: it is OBS-assigned
        // at build time, not a release value.
        let listing = BTreeMap::from([
            ("foo.spec".to_string(), "a".repeat(32)),
            ("foo.changes".to_string(), "b".repeat(32)),
            ("foo.tar.gz".to_string(), "c".repeat(32)),
        ]);
        let spec = |epoch: &str, version: &str, release: &str| {
            format!(
                "Name:           foo\n{epoch}Version:        {version}\nRelease:        {release}\nSummary:        Foo\nLicense:        MIT\nSource0:        foo.tar.gz\n\n%description\nFoo.\n"
            )
        };
        let snapshot = |text: String| PackageSnapshot {
            files: BTreeMap::from([
                ("foo.spec".to_string(), text),
                ("foo.changes".to_string(), "entry".to_string()),
            ]),
        };
        for (project, new, base, want_fail) in [
            (
                "openSUSE:Factory",
                spec("", "1.0", "0"),
                spec("", "2.0", "0"),
                true,
            ),
            (
                "openSUSE:Leap:16.0",
                spec("", "2.0", "0"),
                spec("Epoch:          1\n", "1.0", "0"),
                true,
            ),
            (
                "devel:languages:python",
                spec("", "2.0", "1"),
                spec("", "2.0", "2"),
                true,
            ),
            (
                "openSUSE:Factory",
                spec("", "2.0", "%(echo 1)"),
                spec("", "2.0", "0"),
                false,
            ),
        ] {
            let local = snapshot(new);
            let target = snapshot(base);
            let mut evidence = daemon_evidence(
                &listing,
                Some(&local),
                CheckOutcome::Pass,
                CheckOutcome::Pass,
            );
            evidence.target = Some(&target);
            evidence.target_project = Some(project);
            let outcome = source_validator_outcome(&evidence);
            if want_fail {
                assert!(
                    matches!(outcome, CheckOutcome::Fail { .. }),
                    "{project}: EVR downgrade fails: {outcome:?}"
                );
            } else {
                assert!(
                    matches!(outcome, CheckOutcome::Unknown { .. }),
                    "{project}: malformed EVR is Unknown: {outcome:?}"
                );
            }
        }
        // The one-sided build-counter placeholder on a
        // version tie is the normal same-version resubmission:
        // Pass, not Unknown noise.
        let local = snapshot(spec("", "2.0", "<CI_CNT>.<B_CNT>"));
        let target = snapshot(spec("", "2.0", "0"));
        let mut evidence = daemon_evidence(
            &listing,
            Some(&local),
            CheckOutcome::Pass,
            CheckOutcome::Pass,
        );
        evidence.target = Some(&target);
        evidence.target_project = Some("openSUSE:Factory");
        assert_eq!(source_validator_outcome(&evidence), CheckOutcome::Pass);
        // A proven downgrade with a recorded override naming
        // exactly this package, target, and EVR pair passes;
        // the same downgrade with no override fails (the
        // first loop case).
        let local = snapshot(spec("", "1.0", "0"));
        let target = snapshot(spec("", "2.0", "0"));
        let overrides = [DowngradeOverride {
            package: "foo".to_string(),
            target_project: "openSUSE:Factory".to_string(),
            filed_evr: "1.0-0".to_string(),
            target_evr: "2.0-0".to_string(),
            decided_by: "tom".to_string(),
            reason: "bad upstream release".to_string(),
        }];
        let mut evidence = daemon_evidence(
            &listing,
            Some(&local),
            CheckOutcome::Pass,
            CheckOutcome::Pass,
        );
        evidence.target = Some(&target);
        evidence.target_project = Some("openSUSE:Factory");
        evidence.downgrade_overrides = &overrides;
        assert_eq!(source_validator_outcome(&evidence), CheckOutcome::Pass);
    }

    #[test]
    fn spec_cleaner_outcome_judges_every_spec() {
        // The family stamps proven for the package: a second
        // spec the runner would rewrite fails the family, even
        // when the stem spec is clean.
        struct BarRewriter;
        impl SpecCleanerRunner for BarRewriter {
            fn check(&self, spec_name: &str, _spec_text: &str) -> CheckOutcome {
                if spec_name == "bar.spec" {
                    CheckOutcome::Fail {
                        reason: "would rewrite bar".to_string(),
                    }
                } else {
                    CheckOutcome::Pass
                }
            }
        }
        let (_listing, mut local) = clean_listing_and_snapshot();
        local
            .files
            .insert("bar.spec".to_string(), "Name: bar\n".to_string());
        assert!(matches!(
            spec_cleaner_outcome(&BarRewriter, Some(&local)),
            CheckOutcome::Fail { .. }
        ));
    }

    #[test]
    fn spec_cleaner_outcome_judges_case_variant_second_spec() {
        // The snapshot reads `Bar.SPEC` (the listing predicate is
        // case-insensitive, like the validators), so the cleaner
        // family must judge it too: a runner that would rewrite
        // it fails the family, never a proven Pass over a spec
        // the daemon read but never cleaned.
        struct BarRewriter;
        impl SpecCleanerRunner for BarRewriter {
            fn check(&self, spec_name: &str, _spec_text: &str) -> CheckOutcome {
                if spec_name == "Bar.SPEC" {
                    CheckOutcome::Fail {
                        reason: "would rewrite Bar.SPEC".to_string(),
                    }
                } else {
                    CheckOutcome::Pass
                }
            }
        }
        let (_listing, mut local) = clean_listing_and_snapshot();
        local
            .files
            .insert("Bar.SPEC".to_string(), "Name: bar\n".to_string());
        assert!(matches!(
            spec_cleaner_outcome(&BarRewriter, Some(&local)),
            CheckOutcome::Fail { .. }
        ));
    }

    #[test]
    fn daemon_gate_case_variant_only_spec_judges() {
        // Mirror shape: the only spec is `Foo.SPEC`. Every leg
        // that asks "is there a spec" answers with the same
        // case-insensitive predicate the snapshot read used, so
        // the package judges instead of reading Unknown forever.
        let spec = "Name:           foo\nVersion:        2.0\nRelease:        0\nSummary:        Foo\nLicense:        MIT\nSource0:        foo-2.0.tar.gz\n\n%description\nFoo.\n";
        let listing = BTreeMap::from([
            ("Foo.SPEC".to_string(), "a".repeat(32)),
            ("foo.changes".to_string(), "b".repeat(32)),
            ("foo-2.0.tar.gz".to_string(), "c".repeat(32)),
        ]);
        let local = PackageSnapshot {
            files: BTreeMap::from([
                ("Foo.SPEC".to_string(), spec.to_string()),
                ("foo.changes".to_string(), "entry".to_string()),
            ]),
        };
        let mut evidence = daemon_evidence(
            &listing,
            Some(&local),
            CheckOutcome::Pass,
            CheckOutcome::Pass,
        );
        evidence.target = Some(&local);
        evidence.target_project = Some("devel:languages:python");
        let run = evaluate_gate(daemon_gate_outcomes(
            evidence,
            &daemon_go_leg(),
            &spec_notices_leg(),
        ));
        assert_eq!(run.verdict, GateVerdict::Green, "{run:?}");
    }

    #[cfg(unix)]
    #[test]
    fn spec_cleaner_exec_accepts_case_variant_spec_name() {
        // The exec staging guard uses the same predicate: a
        // case-variant name stages and judges instead of
        // reading Unknown for its spelling alone.
        let (_dir, program) = scripted_spec_cleaner("exit 0");
        let outcome = run_spec_cleaner(&program, "Bar.SPEC", "Name: bar\n");
        assert_eq!(outcome, CheckOutcome::Pass);
    }

    #[test]
    fn source_validator_without_base_snapshot_is_unknown_never_pass() {
        // A kind named but no base snapshot read: the downgrade
        // and copyright comparisons never ran, so the leg reads
        // Unknown on every arm — Leap, devel, and Factory kind
        // alike. A base carrying only the spec (no `.changes`)
        // still judges the downgrade from the read spec bytes;
        // a base with no spec leaves it unjudged (Unknown).
        let (listing, local) = clean_listing_and_snapshot();
        for project in [
            "openSUSE:Leap:16.0",
            "devel:languages:python",
            "openSUSE:Factory",
        ] {
            let mut evidence = daemon_evidence(
                &listing,
                Some(&local),
                CheckOutcome::Pass,
                CheckOutcome::Pass,
            );
            evidence.target = None;
            evidence.target_project = Some(project);
            assert!(
                matches!(
                    source_validator_outcome(&evidence),
                    CheckOutcome::Unknown { .. }
                ),
                "{project} with no base snapshot: Unknown, never proven Pass"
            );
        }
        let spec_only_base = PackageSnapshot {
            files: BTreeMap::from([(
                "foo.spec".to_string(),
                "Name:           foo\nVersion:        3.0\nRelease:        0\nSummary:        Foo\nLicense:        MIT\nSource0:        foo-3.0.tar.gz\n\n%description\nFoo.\n".to_string(),
            )]),
        };
        let mut evidence = daemon_evidence(
            &listing,
            Some(&local),
            CheckOutcome::Pass,
            CheckOutcome::Pass,
        );
        evidence.target = Some(&spec_only_base);
        evidence.target_project = Some("openSUSE:Leap:16.0");
        assert!(
            matches!(
                source_validator_outcome(&evidence),
                CheckOutcome::Fail { .. }
            ),
            "spec-only base at 3.0 judges the downgrade from its spec bytes"
        );
        let changes_only_base = PackageSnapshot {
            files: BTreeMap::from([("foo.changes".to_string(), "entry".to_string())]),
        };
        evidence.target = Some(&changes_only_base);
        assert!(
            matches!(
                source_validator_outcome(&evidence),
                CheckOutcome::Unknown { .. }
            ),
            "base with no spec: downgrade unjudged, Unknown"
        );
    }

    #[cfg(unix)]
    fn scripted_spec_cleaner(body: &str) -> (crate::test_support::TestTempDir, std::path::PathBuf) {
        use std::os::unix::fs::PermissionsExt;
        let dir = crate::test_support::test_tempdir().expect("tempdir");
        let program = dir.path().join("spec-cleaner");
        std::fs::write(&program, format!("#!/bin/sh\n{body}\n")).expect("write script");
        std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o755))
            .expect("chmod script");
        (dir, program)
    }

    #[cfg(unix)]
    #[test]
    fn spec_cleaner_exec_discards_stderr_instead_of_stalling() {
        // A tool emitting far more than a pipe buffer of stderr
        // completes: stderr is discarded, never piped unread to
        // block the tool until the 120s bound.
        let (_dir, program) = scripted_spec_cleaner("yes x | head -c 300000 >&2\nexit 0");
        let outcome = run_spec_cleaner(&program, "foo.spec", "Name: foo\n");
        assert_eq!(outcome, CheckOutcome::Pass);
    }

    #[cfg(unix)]
    #[test]
    fn spec_cleaner_exec_scrubs_the_environment() {
        // The tool sees a fixed PATH and a temp-dir HOME, and
        // none of the daemon's inherited environment (credentials
        // included): env is cleared except those two.
        let dir = crate::test_support::test_tempdir().expect("tempdir");
        let dump = dir.path().join("env-dump");
        let (_script_dir, program) =
            scripted_spec_cleaner(&format!("env > {}\nexit 0", dump.display()));
        let outcome = run_spec_cleaner(&program, "foo.spec", "Name: foo\n");
        assert_eq!(outcome, CheckOutcome::Pass);
        let dumped = std::fs::read_to_string(&dump).expect("env dump");
        let keys: Vec<&str> = dumped
            .lines()
            .filter_map(|line| line.split_once('=').map(|(key, _)| key))
            .collect();
        assert!(
            dumped.contains(&format!("PATH={SPEC_CLEANER_PATH}")),
            "fixed PATH: {dumped}"
        );
        for key in &keys {
            assert!(
                matches!(*key, "PATH" | "HOME" | "PWD" | "SHLVL" | "_"),
                "inherited variable {key} reached spec-cleaner: {dumped}"
            );
        }
        if let Ok(parent_home) = std::env::var("HOME") {
            assert!(
                !dumped.contains(&format!("HOME={parent_home}\n")),
                "daemon HOME reached spec-cleaner: {dumped}"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn rpmcrab_exec_judges_the_json_report_and_scrubs_the_environment() {
        // A scripted tool emitting the pinned report shape:
        // the run reads its tool identity and counters, the
        // findings exit (64) is a verdict not a failure, and
        // the environment is cleared except the fixed PATH
        // and a temp-dir HOME. A malformed report, a summary
        // contradicting its counters, and an unrecorded exit
        // are not proven.
        let report = |errors: u64, parse_failures: u64, exit: i64| {
            format!(
                "{{\"program\":\"rpmcrab\",\"version\":\"0.4.8\",\"summary\":{{\"errors\":{errors},\"warnings\":0,\"filtered\":0,\"exit_code\":{exit},\"metrics\":{{\"checks_run\":10,\"checks_skipped\":0,\"packages_parsed\":2,\"specfiles_parsed\":1,\"parse_failures\":{parse_failures},\"findings_error\":{errors},\"findings_warning\":0,\"findings_info\":0,\"findings_filtered\":0}}}}}}"
            )
        };
        let dir = crate::test_support::test_tempdir().expect("tempdir");
        let dump = dir.path().join("env-dump");
        let (_script_dir, program) = scripted_spec_cleaner(&format!(
            "env > {}\nprintf '%s' '{}'\nexit 0",
            dump.display(),
            report(0, 0, 0)
        ));
        let run = run_rpmcrab(&program, &[]).expect("clean report");
        assert_eq!(run.tool, "rpmcrab 0.4.8");
        assert_eq!(run.metrics.packages_parsed, 2);
        let dumped = std::fs::read_to_string(&dump).expect("env dump");
        assert!(
            dumped.contains(&format!("PATH={SPEC_CLEANER_PATH}")),
            "fixed PATH: {dumped}"
        );
        for line in dumped.lines() {
            let key = line.split('=').next().unwrap_or_default();
            assert!(
                matches!(key, "PATH" | "HOME" | "PWD" | "SHLVL" | "_"),
                "inherited variable {key} reached rpmcrab: {dumped}"
            );
        }
        let (_script_dir, program) =
            scripted_spec_cleaner(&format!("printf '%s' '{}'\nexit 64", report(1, 0, 64)));
        let run = run_rpmcrab(&program, &[]).expect("findings report");
        assert_eq!(run.metrics.findings_error, 1);
        // A fatal per-package error exits 3, dominating the
        // findings exit: parse failures are the leg's Fail
        // verdict, not a tool failure reading Unknown.
        for (errors, parse_failures) in [(0, 1), (2, 1)] {
            let (_script_dir, program) = scripted_spec_cleaner(&format!(
                "printf '%s' '{}'\nexit 3",
                report(errors, parse_failures, 3)
            ));
            let run = run_rpmcrab(&program, &[]).expect("parse-failure report");
            assert_eq!(run.metrics.parse_failures, parse_failures);
            assert_eq!(run.metrics.findings_error, errors);
        }
        // The recorded exit code cross-checks the counters:
        // 3 exactly on parse failures, else 64 exactly on
        // errors, else 0. A report contradicting its own
        // counters is not proven.
        for body in [
            "printf 'not json'\nexit 0".to_string(),
            format!("printf '%s' '{}'\nexit 0", report(1, 0, 64)),
            format!("printf '%s' '{}'\nexit 2", report(0, 0, 2)),
            format!("printf '%s' '{}'\nexit 0", report(1, 0, 0)),
            format!("printf '%s' '{}'\nexit 64", report(0, 0, 64)),
            format!("printf '%s' '{}'\nexit 3", report(0, 0, 3)),
            format!("printf '%s' '{}'\nexit 0", report(0, 1, 0)),
            format!("printf '%s' '{}'\nexit 64", report(1, 1, 64)),
        ] {
            let (_script_dir, program) = scripted_spec_cleaner(&body);
            assert!(run_rpmcrab(&program, &[]).is_err(), "{body}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn rpmcrab_exec_drains_an_oversized_report() {
        // A report past the bound is refused, but the reader
        // drains the rest of stdout: stopping at the bound
        // leaves the tool blocked on a full pipe until the
        // wait bound kills it.
        let (_script_dir, program) = scripted_spec_cleaner("head -c 70000000 /dev/zero\nexit 0");
        let err = run_rpmcrab(&program, &[]).expect_err("oversized report");
        assert!(err.contains("exceeds"), "{err}");
    }

    #[test]
    fn verdict_as_str_spellings() {
        assert_eq!(GateVerdict::Green.as_str(), "GREEN");
        assert_eq!(GateVerdict::Red { failed: vec![] }.as_str(), "RED");
        assert_eq!(
            GateVerdict::NotProven { unproven: vec![] }.as_str(),
            "NOT-PROVEN"
        );
    }

    #[test]
    fn all_pass_is_green() {
        let run = evaluate_gate(all_pass());
        assert_eq!(run.verdict, GateVerdict::Green);
        assert!(run.verdict.is_green());
        assert!(run.unproven_checks().is_empty());
        assert!(run.failed_checks().is_empty());
    }

    #[test]
    fn green_run_with_attested_checks_stamps_attested_never_proven() {
        let mut results = all_pass();
        for result in &mut results {
            if matches!(
                result.check,
                GateCheck::BranchAttestation | GateCheck::AdversarialAudit
            ) {
                result.provenance = EvidenceProvenance::Attested;
            }
        }
        let run = evaluate_gate(results);
        assert_eq!(run.verdict, GateVerdict::Green);
        assert_eq!(run.provenance(), EvidenceProvenance::Attested);
        assert_eq!(
            run.attested_checks(),
            vec!["branch-attestation", "adversarial-audit"]
        );
        let mut entry = QueueEntry::new(
            "foo",
            "1.9",
            "2.0",
            "repology",
            &crate::target::Target::Factory,
            crate::queue::UpdateKind::Routine,
        );
        assert_eq!(
            record_gate_run(&mut entry, gate_files(), &run),
            GateRecord::Stamped
        );
        let stamp = entry.gate_stamp.as_ref().unwrap();
        assert_eq!(stamp.provenance, EvidenceProvenance::Attested);
        assert_eq!(stamp.checks.len(), GateCheck::red_able_count());
        assert!(
            stamp
                .checks
                .iter()
                .any(|c| c.check == "changelog-validate"
                    && c.provenance == EvidenceProvenance::Proven)
        );
    }

    #[test]
    fn run_provenance_missing_plus_duplicate_is_unknown() {
        let mut results = all_pass();
        results.retain(|r| r.check != GateCheck::Prep);
        results.push(GateOutcome::proven(GateCheck::Target, CheckOutcome::Pass));
        let run = evaluate_gate(results);
        assert_eq!(run.provenance(), EvidenceProvenance::Unknown);
    }

    #[test]
    fn pool_stamp_from_inconsistent_stamp_never_binds_or_replaces() {
        let mut queue = test_queue();
        let dry = DryRun::new(false);
        let mut entry = stamped_entry();
        // Claim proven over attested checks, with proven
        // sub-records: the stored leg proves nothing, and the
        // pool bind must refuse outright — the deferred-grading
        // shape (no adversarial digest) is the same class: an
        // unjudged completion binds nothing and replaces
        // nothing.
        entry.gate_stamp.as_mut().unwrap().provenance = EvidenceProvenance::Proven;
        let tree = stamp_tree(&entry);
        assert!(entry.record_gate_build_stamped("obs", EvidenceProvenance::Proven));
        assert!(entry.record_gate_review_stamped(
            &tree[..12],
            &"e".repeat(64),
            EvidenceProvenance::Proven
        ));
        assert!(!record_pool_stamp_from_gate(
            &mut queue, &entry, "slfo-1.2", &dry
        ));
        assert!(pool_gate_input(&queue, &entry, "slfo-1.2", false).is_none());
        // A pool stamp a graded run bound for the same tree and
        // base stands untouched by the inconsistent bind.
        queue
            .record_pool_stamp(
                &pool_stamp_key(&tree, "slfo-1.2"),
                true,
                true,
                EvidenceProvenance::Proven,
                &dry,
            )
            .expect("pool stamp records");
        assert!(!record_pool_stamp_from_gate(
            &mut queue, &entry, "slfo-1.2", &dry
        ));
        let input = pool_gate_input(&queue, &entry, "slfo-1.2", false).expect("bound stamp");
        assert_eq!(input.provenance, EvidenceProvenance::Proven);
        assert_eq!(pool_route(&input), PoolRoute::Open);
    }

    #[test]
    fn pool_stamp_from_unknown_rpms_binds_unknown() {
        let mut queue = test_queue();
        let dry = DryRun::new(false);
        let mut entry = stamped_entry();
        let tree = stamp_tree(&entry);
        assert!(entry.record_gate_build_stamped("obs", EvidenceProvenance::Attested));
        assert!(entry.record_gate_review_stamped(
            &tree[..12],
            &"e".repeat(64),
            EvidenceProvenance::Attested
        ));
        // A legacy RPM sub-record with no provenance: the stored
        // leg refuses this evidence, so the pool bind must too.
        assert!(entry.record_gate_rpms("/tmp/rpms"));
        assert!(record_pool_stamp_from_gate(
            &mut queue, &entry, "slfo-1.2", &dry
        ));
        let input = pool_gate_input(&queue, &entry, "slfo-1.2", false).expect("bound stamp");
        assert_eq!(input.provenance, EvidenceProvenance::Unknown);
        assert!(matches!(pool_route(&input), PoolRoute::NotReady { .. }));
        // The same leg stamped attested binds attested and routes.
        assert!(entry.record_gate_rpms_stamped("/tmp/rpms", EvidenceProvenance::Attested));
        assert!(record_pool_stamp_from_gate(
            &mut queue, &entry, "slfo-1.2", &dry
        ));
        let input = pool_gate_input(&queue, &entry, "slfo-1.2", false).expect("bound stamp");
        assert_eq!(input.provenance, EvidenceProvenance::Attested);
        assert_eq!(pool_route(&input), PoolRoute::Open);
    }

    #[test]
    fn pool_route_refuses_unknown_provenance() {
        let input = PoolGateInput {
            tree: "abc123".to_string(),
            base: "leap-16.0".to_string(),
            build_green: true,
            review_pass: true,
            provenance: EvidenceProvenance::Unknown,
            own_open_pr_on_base: false,
            refusals: vec![],
        };
        assert_eq!(
            pool_route(&input),
            PoolRoute::NotReady {
                build_green: true,
                review_pass: true
            }
        );
    }

    #[test]
    fn a_duplicated_pair_is_not_proven_never_green() {
        // A duplicated check is malformed input: the run records
        // each check once, so the evaluation fails closed to
        // NOT-PROVEN, naming the duplicated check — never GREEN,
        // whatever the duplicated outcome is.
        let mut results = all_pass();
        results.push(GateOutcome::proven(GateCheck::Target, CheckOutcome::Pass));
        let run = evaluate_gate(results);
        assert_eq!(
            run.verdict,
            GateVerdict::NotProven {
                unproven: vec![GateCheck::Target]
            }
        );
        assert!(!run.verdict.is_green());
        // A divergent duplicate is malformed input too: the
        // first-match scan would otherwise read the Pass copy and
        // report GREEN on an unproven tree.
        let mut results = all_pass();
        results.push(GateOutcome::proven(
            GateCheck::Target,
            CheckOutcome::Unknown {
                reason: "not proven on this host".to_string(),
            },
        ));
        let run = evaluate_gate(results);
        assert_eq!(
            run.verdict,
            GateVerdict::NotProven {
                unproven: vec![GateCheck::Target]
            }
        );
        assert!(!run.verdict.is_green());
        // A duplicated Fail pair is malformed input too: the run
        // is NOT-PROVEN rather than RED.
        let mut results = all_pass();
        with_outcome(
            &mut results,
            GateCheck::SpecCleaner,
            CheckOutcome::Fail {
                reason: "spec-cleaner output differs".to_string(),
            },
        );
        results.push(GateOutcome::proven(
            GateCheck::SpecCleaner,
            CheckOutcome::Fail {
                reason: "spec-cleaner output differs".to_string(),
            },
        ));
        let run = evaluate_gate(results);
        assert_eq!(
            run.verdict,
            GateVerdict::NotProven {
                unproven: vec![GateCheck::SpecCleaner]
            }
        );
    }

    #[test]
    fn one_fail_is_red() {
        let mut results = all_pass();
        with_outcome(
            &mut results,
            GateCheck::SpecCleaner,
            CheckOutcome::Fail {
                reason: "spec-cleaner output differs".to_string(),
            },
        );
        let run = evaluate_gate(results);
        assert_eq!(
            run.verdict,
            GateVerdict::Red {
                failed: vec![GateCheck::SpecCleaner]
            }
        );
        assert!(!run.verdict.is_green());
        assert_eq!(run.failed_checks(), vec!["spec-cleaner"]);
    }

    #[test]
    fn unknown_is_not_proven_not_red() {
        let mut results = all_pass();
        with_outcome(
            &mut results,
            GateCheck::Rpmspec,
            CheckOutcome::Unknown {
                reason: "no sandbox on this host".to_string(),
            },
        );
        let run = evaluate_gate(results);
        assert_eq!(
            run.verdict,
            GateVerdict::NotProven {
                unproven: vec![GateCheck::Rpmspec]
            }
        );
        assert!(!run.verdict.is_green());
        assert_eq!(run.unproven_checks(), vec!["rpmspec"]);
        assert!(run.failed_checks().is_empty());
    }

    #[test]
    fn fail_beats_unknown() {
        let mut results = all_pass();
        with_outcome(
            &mut results,
            GateCheck::Rpmspec,
            CheckOutcome::Unknown {
                reason: "no sandbox on this host".to_string(),
            },
        );
        with_outcome(
            &mut results,
            GateCheck::Prep,
            CheckOutcome::Fail {
                reason: "%prep failed".to_string(),
            },
        );
        let run = evaluate_gate(results);
        assert!(matches!(run.verdict, GateVerdict::Red { .. }));
    }

    #[test]
    fn note_on_a_never_red_check_stays_green() {
        // A note on changes-range is its normal outcome: it never
        // reddens a run, and with every red-able check passed the
        // run is GREEN.
        let mut results = all_pass();
        with_outcome(
            &mut results,
            GateCheck::ChangesRange,
            CheckOutcome::Note {
                detail: "3 entries".to_string(),
            },
        );
        let run = evaluate_gate(results);
        assert_eq!(run.verdict, GateVerdict::Green);
    }

    #[test]
    fn abi_symbols_warning_never_dead_legs_the_run() {
        // The warning leg's Note (removed symbols) and its
        // Unknown (unjudgeable evidence) are both recorded
        // without reddening or dead-legging: with every
        // red-able check passed the run is GREEN either way.
        for outcome in [
            CheckOutcome::Note {
                detail: "exported symbol(s) removed".to_string(),
            },
            CheckOutcome::Unknown {
                reason: "symbol comparison unjudgeable".to_string(),
            },
        ] {
            let mut results = all_pass();
            with_outcome(&mut results, GateCheck::AbiSymbols, outcome);
            assert_eq!(evaluate_gate(results).verdict, GateVerdict::Green);
        }
    }

    #[test]
    fn skip_on_a_red_able_check_is_not_proven() {
        // A skip on a red-able check proves nothing: build-summary
        // without a build log leaves the run NOT-PROVEN, never
        // GREEN — gate.sh reddens a skipped check for the same
        // reason.
        let mut results = all_pass();
        with_outcome(
            &mut results,
            GateCheck::BuildSummary,
            CheckOutcome::Skipped {
                reason: "no build log".to_string(),
            },
        );
        let run = evaluate_gate(results);
        assert_eq!(
            run.verdict,
            GateVerdict::NotProven {
                unproven: vec![GateCheck::BuildSummary]
            }
        );
        assert!(!run.verdict.is_green());
        assert_eq!(run.unproven_checks(), vec!["build-summary"]);
    }

    #[test]
    fn note_on_a_red_able_check_is_not_proven() {
        let mut results = all_pass();
        with_outcome(
            &mut results,
            GateCheck::SpecCleaner,
            CheckOutcome::Note {
                detail: "deviation named".to_string(),
            },
        );
        let run = evaluate_gate(results);
        assert_eq!(
            run.verdict,
            GateVerdict::NotProven {
                unproven: vec![GateCheck::SpecCleaner]
            }
        );
        assert!(!run.verdict.is_green());
    }

    #[test]
    fn a_partial_run_is_not_proven_never_green() {
        // An empty run proves nothing, and neither does a run that
        // never recorded one red-able check.
        let run = evaluate_gate(Vec::new());
        assert_eq!(
            run.verdict,
            GateVerdict::NotProven {
                unproven: GateCheck::all()
                    .into_iter()
                    .filter(|c| c.is_red_able())
                    .collect()
            }
        );
        let mut results = all_pass();
        results.retain(|r| r.check != GateCheck::Prep);
        let run = evaluate_gate(results);
        assert_eq!(
            run.verdict,
            GateVerdict::NotProven {
                unproven: vec![GateCheck::Prep]
            }
        );
        assert!(!run.verdict.is_green());
    }

    #[test]
    fn fail_on_a_never_red_check_still_reddens() {
        // Fail-closed: a Fail outcome on parse-surface is caller
        // misuse, and the run must not read GREEN on it.
        let mut results = all_pass();
        with_outcome(
            &mut results,
            GateCheck::ParseSurface,
            CheckOutcome::Fail {
                reason: "caller error".to_string(),
            },
        );
        let run = evaluate_gate(results);
        assert!(matches!(run.verdict, GateVerdict::Red { .. }));
    }

    fn person_holder(login: &str, lookup: PersonLookup) -> OwnershipHolder {
        OwnershipHolder::Person {
            login: login.to_string(),
            lookup,
        }
    }

    fn group_holder(name: &str, lookup: GroupLookup) -> OwnershipHolder {
        OwnershipHolder::Group {
            name: name.to_string(),
            lookup,
        }
    }

    #[test]
    fn ownership_passes_only_with_live_holders_in_both_roles() {
        let read = OwnershipRead {
            bugowners: vec![person_holder("alice", PersonLookup::Active)],
            maintainers: vec![
                person_holder("alice", PersonLookup::Active),
                group_holder(
                    "team",
                    GroupLookup::Members(std::num::NonZeroUsize::new(3).unwrap()),
                ),
            ],
        };
        assert_eq!(ownership_outcome(&read), CheckOutcome::Pass);
    }

    #[test]
    fn ownership_refuses_empty_roles() {
        // Empty bugowner or empty maintainership lands unowned:
        // refuse, naming the empty role. Both empty names both.
        for (bugowners, maintainers, named) in [
            (
                vec![],
                vec![person_holder("alice", PersonLookup::Active)],
                "bugowner",
            ),
            (
                vec![person_holder("alice", PersonLookup::Active)],
                vec![],
                "maintainer",
            ),
            (vec![], vec![], "bugowner"),
        ] {
            let read = OwnershipRead {
                bugowners,
                maintainers,
            };
            match ownership_outcome(&read) {
                CheckOutcome::Fail { reason } => {
                    assert!(reason.contains(named), "{reason}");
                    assert!(reason.contains("unowned"), "{reason}");
                }
                other => panic!("expected Fail, got {other:?}"),
            }
        }
        let both_empty = OwnershipRead {
            bugowners: vec![],
            maintainers: vec![],
        };
        match ownership_outcome(&both_empty) {
            CheckOutcome::Fail { reason } => {
                assert!(reason.contains("no bugowner"), "{reason}");
                assert!(reason.contains("no maintainer"), "{reason}");
            }
            other => panic!("expected Fail, got {other:?}"),
        }
    }

    #[test]
    fn ownership_refuses_missing_inactive_and_empty_holders() {
        let live = || vec![person_holder("alice", PersonLookup::Active)];
        for (holder, named) in [
            (person_holder("ghost", PersonLookup::Missing), "ghost"),
            (
                person_holder(
                    "locked-user",
                    PersonLookup::Inactive {
                        state: "locked".to_string(),
                    },
                ),
                "locked-user",
            ),
            (group_holder("empty-team", GroupLookup::Empty), "empty-team"),
            (group_holder("gone-team", GroupLookup::Missing), "gone-team"),
            (
                group_holder("stale-team", GroupLookup::NoActiveMembers),
                "stale-team",
            ),
            (person_holder("", PersonLookup::Active), "empty"),
            (
                group_holder(
                    "  ",
                    GroupLookup::Members(std::num::NonZeroUsize::new(2).unwrap()),
                ),
                "empty",
            ),
        ] {
            // The sole holder is broken: no live holder holds
            // the role, so the filing refuses naming it.
            let read = OwnershipRead {
                bugowners: vec![holder],
                maintainers: live(),
            };
            match ownership_outcome(&read) {
                CheckOutcome::Fail { reason } => assert!(reason.contains(named), "{reason}"),
                other => panic!("expected Fail for {named}, got {other:?}"),
            }
        }
    }

    #[test]
    fn ownership_unread_lookup_is_unknown_never_pass() {
        let read = OwnershipRead {
            bugowners: vec![person_holder(
                "alice",
                PersonLookup::Unread {
                    reason: "server error".to_string(),
                },
            )],
            maintainers: vec![group_holder(
                "team",
                GroupLookup::Unread {
                    reason: "timeout".to_string(),
                },
            )],
        };
        match ownership_outcome(&read) {
            CheckOutcome::Unknown { reason } => {
                assert!(reason.contains("alice"), "{reason}");
                assert!(reason.contains("team"), "{reason}");
            }
            other => panic!("expected Unknown, got {other:?}"),
        }
    }

    #[test]
    fn ownership_proven_failure_dominates_unread() {
        let read = OwnershipRead {
            bugowners: vec![],
            maintainers: vec![person_holder(
                "alice",
                PersonLookup::Unread {
                    reason: "server error".to_string(),
                },
            )],
        };
        assert!(matches!(
            ownership_outcome(&read),
            CheckOutcome::Fail { .. }
        ));
    }

    #[test]
    fn ownership_dead_or_unread_holder_beside_live_one_passes() {
        // One rule for persons and groups, package- and
        // project-scoped alike: a role is held when at least one
        // holder is live. A locked ancestor maintainer beside a
        // live package maintainer does not red the filing, the
        // same way inactive group members are ignored beside one
        // active member; an unread holder beside a live one does
        // not either.
        let read = OwnershipRead {
            bugowners: vec![
                person_holder("alice", PersonLookup::Active),
                person_holder(
                    "locked-ancestor",
                    PersonLookup::Inactive {
                        state: "locked".to_string(),
                    },
                ),
                group_holder("gone-team", GroupLookup::Missing),
            ],
            maintainers: vec![
                group_holder(
                    "team",
                    GroupLookup::Members(std::num::NonZeroUsize::new(2).unwrap()),
                ),
                person_holder(
                    "unread-ancestor",
                    PersonLookup::Unread {
                        reason: "timeout".to_string(),
                    },
                ),
            ],
        };
        assert_eq!(ownership_outcome(&read), CheckOutcome::Pass);
    }

    #[test]
    fn ownership_no_live_holder_dead_and_unread_is_unknown() {
        // No live holder, some proven dead and some unread: the
        // unread one might be live, so Unknown, never Fail and
        // never Pass.
        let read = OwnershipRead {
            bugowners: vec![
                person_holder("ghost", PersonLookup::Missing),
                person_holder(
                    "alice",
                    PersonLookup::Unread {
                        reason: "server error".to_string(),
                    },
                ),
            ],
            maintainers: vec![person_holder("alice", PersonLookup::Active)],
        };
        match ownership_outcome(&read) {
            CheckOutcome::Unknown { reason } => {
                assert!(reason.contains("alice"), "{reason}");
            }
            other => panic!("expected Unknown, got {other:?}"),
        }
    }

    #[test]
    fn check_list_inventory_recounts_mechanically() {
        let all = GateCheck::all();
        // The total derives from the inventory: the red-able
        // checks plus the three non-red ones, no hand-kept
        // literal — a new leg recounts by its list entry.
        assert_eq!(all.len(), GateCheck::red_able_count() + 3);
        assert_eq!(
            all.iter().filter(|c| c.is_red_able()).count(),
            GateCheck::red_able_count()
        );
        let mut names: Vec<&str> = all.iter().map(|c| c.name()).collect();
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), all.len());
        assert!(GateCheck::BuildCycle.is_red_able());
        assert!(GateCheck::Rdeps.is_red_able());
        assert_eq!(all.last(), Some(&GateCheck::Installcheck));
        assert!(GateCheck::Ownership.is_red_able());
        assert!(!GateCheck::ParseSurface.is_red_able());
        assert!(!GateCheck::ChangesRange.is_red_able());
        // The abi-symbols warning leg is non-red-able: its
        // Note/Unknown must never read NOT-PROVEN.
        assert!(!GateCheck::AbiSymbols.is_red_able());
        // The order is gate.sh's: parse-surface runs 4th, right
        // after skill-scripts, and changes-range runs as a note
        // after changelog-validate — with the two daemon-side
        // attestation checks between them.
        assert_eq!(all[3], GateCheck::ParseSurface);
        assert_eq!(all[9], GateCheck::ChangelogValidate);
        assert_eq!(all[10], GateCheck::BranchAttestation);
        assert_eq!(all[11], GateCheck::AdversarialAudit);
        assert_eq!(
            all.iter()
                .position(|c| *c == GateCheck::ChangesRange)
                .unwrap(),
            all.iter()
                .position(|c| *c == GateCheck::ChangelogValidate)
                .unwrap()
                + 3
        );
        // Three checks are absent from the inventory:
        // `changes-patches` is rule V4 of `changelog-validate`,
        // and `changes-guard` / `changes-entry` have no
        // plan-entry match to judge — `geectl changelog
        // validate` is the only changelog gate. None of the
        // names is in the list; `source-binaries` is present
        // and red-able.
        assert!(!all.iter().any(|c| c.name() == "changes-patches"));
        assert!(GateCheck::SourceBinaries.is_red_able());
        assert!(!all.iter().any(|c| c.name() == "changes-guard"));
        assert!(!all.iter().any(|c| c.name() == "changes-entry"));
    }

    fn abi(name: &str, sonames: &[&str], obsoletes: &[&str]) -> BinaryAbi {
        BinaryAbi {
            name: name.to_string(),
            filename: format!("{name}-2.0-1.x86_64.rpm"),
            sonames: sonames.iter().map(|s| s.to_string()).collect(),
            obsoletes: obsoletes.iter().map(|s| s.to_string()).collect(),
            evr: Some("2.0-1".to_string()),
            arch: "x86_64".to_string(),
        }
    }

    #[test]
    fn soname_abi_kept_soname_passes_and_new_package_passes() {
        let previous = vec![abi("libfoo1", &["libfoo.so.1"], &[])];
        let candidate = vec![abi("libfoo1", &["libfoo.so.1", "libbar.so.2"], &[])];
        assert_eq!(
            soname_abi_outcome(
                &PreviousAbi::Surface(previous.clone()),
                Some(&candidate),
                &[]
            ),
            CheckOutcome::Pass
        );
        assert_eq!(
            soname_abi_outcome(&PreviousAbi::NewPackage, Some(&candidate), &[]),
            CheckOutcome::Pass
        );
        let plain = vec![abi("foo", &[], &[])];
        assert_eq!(
            soname_abi_outcome(&PreviousAbi::Surface(plain.clone()), Some(&plain), &[]),
            CheckOutcome::Pass
        );
    }

    #[test]
    fn soname_abi_dropped_soname_same_name_fails() {
        let previous = vec![abi("libfoo1", &["libfoo.so.1"], &[])];
        let candidate = vec![abi("libfoo1", &["libfoo.so.2"], &["libfoo1"])];
        assert!(matches!(
            soname_abi_outcome(
                &PreviousAbi::Surface(previous.clone()),
                Some(&candidate),
                &[]
            ),
            CheckOutcome::Fail { .. }
        ));
    }

    #[test]
    fn soname_abi_renamed_library_with_obsoletes_passes_without_fails() {
        let previous = vec![abi("libfoo1", &["libfoo.so.1"], &[])];
        let renamed = vec![abi("libfoo2", &["libfoo.so.2"], &["libfoo1"])];
        assert_eq!(
            soname_abi_outcome(&PreviousAbi::Surface(previous.clone()), Some(&renamed), &[]),
            CheckOutcome::Pass
        );
        let bare = vec![abi("libfoo2", &["libfoo.so.2"], &[])];
        assert!(matches!(
            soname_abi_outcome(&PreviousAbi::Surface(previous.clone()), Some(&bare), &[]),
            CheckOutcome::Fail { .. }
        ));
    }

    #[test]
    fn soname_abi_missing_evidence_is_unknown_never_pass() {
        let candidate = vec![abi("libfoo1", &["libfoo.so.1"], &[])];
        assert!(matches!(
            soname_abi_outcome(&PreviousAbi::Unread, Some(&candidate), &[]),
            CheckOutcome::Unknown { .. }
        ));
        assert!(matches!(
            soname_abi_outcome(&PreviousAbi::Surface(candidate.clone()), None, &[]),
            CheckOutcome::Unknown { .. }
        ));
        assert!(matches!(
            soname_abi_outcome(&PreviousAbi::Surface(candidate.clone()), Some(&[]), &[]),
            CheckOutcome::Unknown { .. }
        ));
        // Existing previous package, no binaries: Unknown,
        // never the new-package Pass.
        assert!(matches!(
            soname_abi_outcome(&PreviousAbi::Surface(Vec::new()), Some(&candidate), &[]),
            CheckOutcome::Unknown { .. }
        ));
        // Soname kept on x86_64, dropped on aarch64: Fail.
        let mut previous_arm = abi("libfoo1", &["libfoo.so.1()(64bit)"], &[]);
        previous_arm.arch = "aarch64".to_string();
        let previous_both = vec![abi("libfoo1", &["libfoo.so.1()(64bit)"], &[]), previous_arm];
        let mut candidate_arm = abi("libfoo1", &["libfoo.so.2()(64bit)"], &[]);
        candidate_arm.arch = "aarch64".to_string();
        let candidate_both = vec![
            abi("libfoo1", &["libfoo.so.1()(64bit)"], &[]),
            candidate_arm,
        ];
        assert!(matches!(
            soname_abi_outcome(
                &PreviousAbi::Surface(previous_both),
                Some(&candidate_both),
                &[]
            ),
            CheckOutcome::Fail { .. }
        ));
    }

    #[test]
    fn soname_abi_obsoletes_constraint_and_devel_credit_judged() {
        let previous = vec![abi("libfoo1", &["libfoo.so.1()(64bit)"], &[])];
        // Constraint the previous EVR does not satisfy: no cover.
        let stale = vec![abi(
            "libfoo2",
            &["libfoo.so.2()(64bit)"],
            &["libfoo1 < 1.0"],
        )];
        assert!(matches!(
            soname_abi_outcome(&PreviousAbi::Surface(previous.clone()), Some(&stale), &[]),
            CheckOutcome::Fail { .. }
        ));
        let covering = vec![abi(
            "libfoo2",
            &["libfoo.so.2()(64bit)"],
            &["libfoo1 < 3.0"],
        )];
        assert_eq!(
            soname_abi_outcome(
                &PreviousAbi::Surface(previous.clone()),
                Some(&covering),
                &[]
            ),
            CheckOutcome::Pass
        );
        // Obsoletes only on the -devel sibling: no cover.
        let devel = vec![
            abi("libfoo2", &["libfoo.so.2()(64bit)"], &[]),
            abi("libfoo2-devel", &[], &["libfoo1"]),
        ];
        assert!(matches!(
            soname_abi_outcome(&PreviousAbi::Surface(previous.clone()), Some(&devel), &[]),
            CheckOutcome::Fail { .. }
        ));
        // 32-bit soname does not cover the dropped 64-bit one.
        let compat = vec![
            abi("libfoo2", &["libfoo.so.2()(64bit)"], &["libfoo1"]),
            abi("libfoo1-32bit", &["libfoo.so.1()(32bit)"], &[]),
        ];
        assert_eq!(
            soname_abi_outcome(&PreviousAbi::Surface(previous.clone()), Some(&compat), &[]),
            CheckOutcome::Pass
        );
        let compat_bare = vec![
            abi("libfoo2", &["libfoo.so.2()(64bit)"], &[]),
            abi("libfoo1-32bit", &["libfoo.so.1()(32bit)"], &[]),
        ];
        assert!(matches!(
            soname_abi_outcome(
                &PreviousAbi::Surface(previous.clone()),
                Some(&compat_bare),
                &[]
            ),
            CheckOutcome::Fail { .. }
        ));
    }

    fn abi_evr(name: &str, sonames: &[&str], evr: Option<&str>) -> BinaryAbi {
        BinaryAbi {
            evr: evr.map(str::to_string),
            ..abi(name, sonames, &[])
        }
    }

    #[test]
    fn soname_abi_version_bump_soname_bump_passes() {
        // Intentional ABI transition: the soname bumps with
        // the package version, same stem and bitness class.
        // Rebuilds handle it; no Obsoletes required, whether
        // the package keeps its name or renames with the
        // soname.
        let previous = vec![abi_evr("libfoo1", &["libfoo.so.1()(64bit)"], Some("1.9-1"))];
        for candidate in [
            vec![abi_evr("libfoo1", &["libfoo.so.2()(64bit)"], Some("2.0-1"))],
            vec![abi_evr("libfoo2", &["libfoo.so.2()(64bit)"], Some("2.0-1"))],
            vec![abi_evr(
                "libfoo1",
                &["libfoo.so.2()(64bit)"],
                Some("1:1.0-1"),
            )],
        ] {
            assert_eq!(
                soname_abi_outcome(
                    &PreviousAbi::Surface(previous.clone()),
                    Some(&candidate),
                    &[]
                ),
                CheckOutcome::Pass,
                "{candidate:?}"
            );
        }
        // The unversioned soname gaining a version suffix
        // under a version bump is the same transition: the
        // empty suffix is below any numeric successor.
        let previous = vec![abi_evr("libfoo", &["libfoo.so()(64bit)"], Some("1.9-1"))];
        let candidate = vec![abi_evr("libfoo1", &["libfoo.so.1()(64bit)"], Some("2.0-1"))];
        assert_eq!(
            soname_abi_outcome(&PreviousAbi::Surface(previous), Some(&candidate), &[]),
            CheckOutcome::Pass
        );
        // A symbol-version qualifier rides along with a
        // greater suffix: the qualifier class is bitness
        // only, so the bump covers it.
        let previous = vec![abi_evr(
            "libfoo1",
            &["libfoo.so.1(V1)(64bit)"],
            Some("1.9-1"),
        )];
        let candidate = vec![abi_evr(
            "libfoo2",
            &["libfoo.so.2(V2)(64bit)"],
            Some("2.0-1"),
        )];
        assert_eq!(
            soname_abi_outcome(&PreviousAbi::Surface(previous), Some(&candidate), &[]),
            CheckOutcome::Pass
        );
    }

    #[test]
    fn soname_abi_drop_without_version_bump_fails() {
        // Same version (a release-only rebuild included)
        // dropping the soname is an accidental ABI break,
        // successor soname or not. A version bump with no
        // successor, a different-stem successor, a 32-bit
        // successor for a 64-bit drop, a -devel successor, a
        // soname downgrade, or no readable candidate EVR is
        // a vanishing library, not a bump: Fail either way.
        let previous = vec![abi_evr("libfoo1", &["libfoo.so.1()(64bit)"], Some("1.9-1"))];
        for candidate in [
            vec![abi_evr("libfoo1", &["libfoo.so.2()(64bit)"], Some("1.9-2"))],
            vec![abi_evr("libfoo1", &["libfoo.so.2()(64bit)"], Some("1.8-1"))],
            vec![abi_evr("libfoo1", &[], Some("2.0-1"))],
            vec![abi_evr("libbar2", &["libbar.so.2()(64bit)"], Some("2.0-1"))],
            vec![abi_evr("libfoo1", &["libfoo.so.2()(32bit)"], Some("2.0-1"))],
            vec![
                abi_evr("libfoo1", &[], Some("2.0-1")),
                abi_evr("libfoo-devel", &["libfoo.so.2()(64bit)"], Some("2.0-1")),
            ],
            vec![abi_evr("libfoo1", &["libfoo.so.2()(64bit)"], Some("2.0-"))],
            vec![abi_evr("libfoo1", &["libfoo.so.2()(64bit)"], None)],
        ] {
            assert!(
                matches!(
                    soname_abi_outcome(
                        &PreviousAbi::Surface(previous.clone()),
                        Some(&candidate),
                        &[]
                    ),
                    CheckOutcome::Fail { .. }
                ),
                "{candidate:?} must fail"
            );
        }
        // Soname downgrade under a version bump: no cover.
        let previous = vec![abi_evr("libfoo2", &["libfoo.so.2()(64bit)"], Some("1.9-1"))];
        let candidate = vec![abi_evr("libfoo1", &["libfoo.so.1()(64bit)"], Some("2.0-1"))];
        assert!(matches!(
            soname_abi_outcome(&PreviousAbi::Surface(previous), Some(&candidate), &[]),
            CheckOutcome::Fail { .. }
        ));
        // Losing the version suffix under a version bump is
        // a downgrade the same way: no cover.
        let previous = vec![abi_evr("libfoo1", &["libfoo.so.1()(64bit)"], Some("1.9-1"))];
        let candidate = vec![abi_evr("libfoo", &["libfoo.so()(64bit)"], Some("2.0-1"))];
        assert!(matches!(
            soname_abi_outcome(&PreviousAbi::Surface(previous), Some(&candidate), &[]),
            CheckOutcome::Fail { .. }
        ));
        // A symbol-version qualifier change at the same
        // suffix is not a successor soname, version bump or
        // not: the exact provide disappeared, no cover.
        let previous = vec![abi_evr(
            "libfoo1",
            &["libfoo.so.1(V1)(64bit)"],
            Some("1.9-1"),
        )];
        let candidate = vec![abi_evr(
            "libfoo1",
            &["libfoo.so.1(V2)(64bit)"],
            Some("2.0-1"),
        )];
        assert!(matches!(
            soname_abi_outcome(&PreviousAbi::Surface(previous), Some(&candidate), &[]),
            CheckOutcome::Fail { .. }
        ));
    }

    #[test]
    fn soname_abi_removal_allow_exempts_only_the_exact_proven_removal() {
        // A legitimate removal without a version bump (the
        // library is gone upstream, no successor soname, the
        // providing package stays) fails without an allow
        // entry and passes with the exact soname named,
        // qualifiers as judged.
        let previous = vec![abi_evr(
            "libfoo1",
            &["libfoo.so.1()(64bit)", "libbar.so.3()(64bit)"],
            Some("1.9-1"),
        )];
        let candidate = vec![abi_evr("libfoo1", &["libbar.so.3()(64bit)"], Some("1.9-2"))];
        let allow = vec!["libfoo.so.1()(64bit)".to_string()];
        assert!(matches!(
            soname_abi_outcome(
                &PreviousAbi::Surface(previous.clone()),
                Some(&candidate),
                &[]
            ),
            CheckOutcome::Fail { .. }
        ));
        assert_eq!(
            soname_abi_outcome(
                &PreviousAbi::Surface(previous.clone()),
                Some(&candidate),
                &allow
            ),
            CheckOutcome::Pass
        );
        // A different soname, the same stem without its
        // qualifiers, or the wrong bitness class exempts
        // nothing.
        for wrong in [
            "libbar.so.3()(64bit)",
            "libfoo.so.1",
            "libfoo.so.1()(32bit)",
            "libfoo.so.2()(64bit)",
        ] {
            assert!(
                matches!(
                    soname_abi_outcome(
                        &PreviousAbi::Surface(previous.clone()),
                        Some(&candidate),
                        &[wrong.to_string()]
                    ),
                    CheckOutcome::Fail { .. }
                ),
                "{wrong} must not exempt the removal"
            );
        }
        // The allow names one soname: a second uncovered
        // removal beside the allowed one still fails, naming
        // only the uncovered soname.
        let candidate_bare = vec![abi_evr("libfoo1", &[], Some("1.9-2"))];
        match soname_abi_outcome(
            &PreviousAbi::Surface(previous.clone()),
            Some(&candidate_bare),
            &allow,
        ) {
            CheckOutcome::Fail { reason } => {
                assert!(reason.contains("libbar.so.3()(64bit)"), "{reason}");
                assert!(!reason.contains("libfoo.so.1"), "{reason}");
            }
            other => panic!("expected Fail for the second removal, got {other:?}"),
        }
        // Unknown evidence stays Unknown with an allow entry:
        // the exemption covers a proven removal only, never
        // unread evidence.
        for outcome in [
            soname_abi_outcome(&PreviousAbi::Unread, Some(&candidate), &allow),
            soname_abi_outcome(&PreviousAbi::Surface(previous.clone()), None, &allow),
            soname_abi_outcome(&PreviousAbi::Surface(previous), Some(&[]), &allow),
        ] {
            assert!(
                matches!(outcome, CheckOutcome::Unknown { .. }),
                "{outcome:?}"
            );
        }
    }

    fn abi_on_arch(name: &str, sonames: &[&str], obsoletes: &[&str], arch: &str) -> BinaryAbi {
        BinaryAbi {
            arch: arch.to_string(),
            ..abi(name, sonames, obsoletes)
        }
    }

    #[test]
    fn soname_abi_judges_arch_intersection_only() {
        // Previous built on three arches, candidate credited
        // repository only x86_64 and keeps the soname there:
        // previous-only arches are not a dead-leg Unknown.
        let previous = vec![
            abi("libfoo1", &["libfoo.so.1()(64bit)"], &[]),
            abi_on_arch("libfoo1", &["libfoo.so.1()(64bit)"], &[], "aarch64"),
            abi_on_arch("libfoo1", &["libfoo.so.1()(64bit)"], &[], "ppc64le"),
        ];
        let candidate = vec![abi("libfoo1", &["libfoo.so.1()(64bit)"], &[])];
        assert_eq!(
            soname_abi_outcome(
                &PreviousAbi::Surface(previous.clone()),
                Some(&candidate),
                &[]
            ),
            CheckOutcome::Pass
        );
        // No common arch at all: no evidence either way.
        let foreign = vec![abi_on_arch(
            "libfoo1",
            &["libfoo.so.1()(64bit)"],
            &[],
            "s390x",
        )];
        assert!(matches!(
            soname_abi_outcome(&PreviousAbi::Surface(previous), Some(&foreign), &[]),
            CheckOutcome::Unknown { .. }
        ));
    }

    #[test]
    fn soname_abi_obsoletes_credit_is_qualifier_matched_and_stem_free() {
        let previous = vec![abi("libfoo1", &["libfoo.so.1()(64bit)"], &[])];
        // A 32-bit-only successor obsoleting the 64-bit
        // package covers nothing: no 64-bit successor exists.
        let compat_only = vec![abi(
            "libfoo2-32bit",
            &["libfoo.so.2()(32bit)"],
            &["libfoo1"],
        )];
        assert!(matches!(
            soname_abi_outcome(
                &PreviousAbi::Surface(previous.clone()),
                Some(&compat_only),
                &[]
            ),
            CheckOutcome::Fail { .. }
        ));
        // An unqualified successor likewise does not cover a
        // (64bit) drop.
        let unqualified = vec![abi("libfoo2", &["libfoo.so.2"], &["libfoo1"])];
        assert!(matches!(
            soname_abi_outcome(
                &PreviousAbi::Surface(previous.clone()),
                Some(&unqualified),
                &[]
            ),
            CheckOutcome::Fail { .. }
        ));
        // A stem-changing rename with a qualifier-matched
        // soname and Obsoletes covers.
        let renamed = vec![abi("libfoo2", &["libbar.so.2()(64bit)"], &["libfoo1"])];
        assert_eq!(
            soname_abi_outcome(&PreviousAbi::Surface(previous), Some(&renamed), &[]),
            CheckOutcome::Pass
        );
    }

    #[test]
    fn soname_abi_devel_and_debug_binaries_are_no_abi_evidence() {
        let previous = vec![abi("libfoo1", &["libfoo.so.1()(64bit)"], &[])];
        // The dropped soname provided only by -devel,
        // -debuginfo or -debugsource siblings is not provided.
        for sibling in [
            "libfoo1-devel",
            "libfoo1-debuginfo",
            "libfoo1-debugsource",
            "libfoo1-devel-32bit",
            "libfoo1-debuginfo-32bit",
            "libfoo1-debugsource-32bit",
        ] {
            let candidate = vec![
                abi("libfoo1", &["libfoo.so.2()(64bit)"], &[]),
                abi(sibling, &["libfoo.so.1()(64bit)"], &[]),
            ];
            assert!(
                matches!(
                    soname_abi_outcome(
                        &PreviousAbi::Surface(previous.clone()),
                        Some(&candidate),
                        &[]
                    ),
                    CheckOutcome::Fail { .. }
                ),
                "{sibling} provide must not count"
            );
        }
        // Symmetrically, a previous -devel binary's sonames
        // are not judged ABI surface.
        let previous_devel = vec![
            abi("libfoo1", &["libfoo.so.1()(64bit)"], &[]),
            abi("libfoo1-devel", &["libfoo.so()(64bit)"], &[]),
            abi("libfoo1-devel-32bit", &["libfoo.so()(32bit)"], &[]),
        ];
        let candidate = vec![abi("libfoo1", &["libfoo.so.1()(64bit)"], &[])];
        assert_eq!(
            soname_abi_outcome(&PreviousAbi::Surface(previous_devel), Some(&candidate), &[]),
            CheckOutcome::Pass
        );
    }

    #[test]
    fn soname_abi_obsoletes_grammar_is_exact() {
        let previous = vec![abi("libfoo1", &["libfoo.so.1()(64bit)"], &[])];
        // Trailing tokens, rich dependencies, malformed
        // qualifiers and non-RPM operators cover nothing.
        for entry in [
            "libfoo1 < 3.0 with libbar",
            "libfoo1 with libbar",
            "libfoo1(x86-64",
            "libfoo1()",
            "libfoo1(x86-64)extra",
            "libfoo1 == 2.0-1",
            "libfoo1 <",
            "(libfoo1 or libbar)",
            "libfoo1(64bit)",
            "libfoo1(sparc64)",
            "libfoo1(aarch64)",
        ] {
            let candidate = vec![abi("libfoo2", &["libfoo.so.2()(64bit)"], &[entry])];
            assert!(
                matches!(
                    soname_abi_outcome(
                        &PreviousAbi::Surface(previous.clone()),
                        Some(&candidate),
                        &[]
                    ),
                    CheckOutcome::Fail { .. }
                ),
                "{entry:?} must not cover"
            );
        }
        assert_eq!(
            soname_abi_outcome(
                &PreviousAbi::Surface(previous),
                Some(&[abi(
                    "libfoo2",
                    &["libfoo.so.2()(64bit)"],
                    &["libfoo1(x86-64)"]
                )]),
                &[]
            ),
            CheckOutcome::Pass
        );
    }

    #[test]
    fn soname_abi_obsoletes_arch_qualifier_table() {
        for (qualifier, arch) in [
            ("x86-64", "x86_64"),
            ("x86_64", "x86_64"),
            ("x86-32", "i586"),
            ("i686", "i586"),
            ("i586", "i586"),
            ("aarch-64", "aarch64"),
            ("aarch64", "aarch64"),
            ("armv7hl", "armv7l"),
            ("armv7l", "armv7l"),
            ("armv6hl", "armv6l"),
            ("armv6hl-32", "armv6l"),
            ("armv7hl-32", "armv7l"),
            ("ppc64le", "ppc64le"),
            ("ppc64le-64", "ppc64le"),
            ("s390x", "s390x"),
            ("s390-64", "s390x"),
            ("riscv64", "riscv64"),
            ("riscv-64", "riscv64"),
            ("loongarch64", "loongarch64"),
            ("loongarch-64", "loongarch64"),
        ] {
            let soname = if arch == "i586" || arch.starts_with("arm") {
                "libfoo.so.1"
            } else {
                "libfoo.so.1()(64bit)"
            };
            let successor = if arch == "i586" || arch.starts_with("arm") {
                "libfoo.so.2"
            } else {
                "libfoo.so.2()(64bit)"
            };
            let previous = vec![abi_on_arch("libfoo1", &[soname], &[], arch)];
            let entry = format!("libfoo1({qualifier})");
            let candidate = vec![abi_on_arch("libfoo2", &[successor], &[&entry], arch)];
            assert_eq!(
                soname_abi_outcome(&PreviousAbi::Surface(previous), Some(&candidate), &[]),
                CheckOutcome::Pass,
                "{qualifier} must cover {arch}"
            );
        }
    }

    #[test]
    fn soname_abi_obsoletes_bound_judges_by_dependency_overlap() {
        // (previous EVR, bound entry, covers). Epoch always
        // compares (absent is 0), so an epoch-bearing
        // previous binary earns no credit from an epoch-less
        // bound it exceeds -- the old named-components pins
        // (`3:1.0-5` = `1.0`, `5:1.0-1` = `1.0-1`) covered.
        // Release compares only when both sides name it.
        for (evr, entry, covers) in [
            ("2.0-1", "libfoo1 <= 2.0", true),
            ("2.0-1", "libfoo1 < 2.0", false),
            ("1.0-5", "libfoo1 = 1.0", true),
            ("3:2.0-1", "libfoo1 <= 2.0", false),
            ("1:2.0-1", "libfoo1 < 3.0", false),
            ("3:1.0-5", "libfoo1 = 1.0", false),
            ("0:2.0-1", "libfoo1 <= 2.0", true),
            ("2:1.0-5", "libfoo1 = 2:1.0", true),
            ("3:1.0-1", "libfoo1 = 2:1.0", false),
            ("5:1.0-1", "libfoo1 = 1.0-1", false),
            ("2.0", "libfoo1 = 2.0-1", true),
            ("2.0-1", "libfoo1 = 2.0", true),
            ("1.0-2", "libfoo1 = 1.0-1", false),
            ("1.0-1", "libfoo1 = 1.0-2", false),
            ("2.0-1", "libfoo1 <= 2.0-0", false),
            ("2.0-1", "libfoo1 < 3.0", true),
        ] {
            let mut previous_binary = abi("libfoo1", &["libfoo.so.1()(64bit)"], &[]);
            previous_binary.evr = Some(evr.to_string());
            // Same EVR on the candidate: no version-bump
            // cover, the Obsoletes bound alone decides.
            let mut candidate_binary = abi("libfoo2", &["libfoo.so.2()(64bit)"], &[entry]);
            candidate_binary.evr = Some(evr.to_string());
            let candidate = vec![candidate_binary];
            let outcome = soname_abi_outcome(
                &PreviousAbi::Surface(vec![previous_binary]),
                Some(&candidate),
                &[],
            );
            assert_eq!(
                outcome == CheckOutcome::Pass,
                covers,
                "{entry:?} against previous {evr}: {outcome:?}"
            );
        }
    }

    #[test]
    fn soname_grammar_final_marker_and_symbol_qualified_unversioned() {
        // A stem carrying `.so` keeps its whole name: the
        // final `.so` before qualifiers is the marker.
        for provide in [
            "libfoo.socket.so.1()(64bit)",
            "libfoo.socket.so.1",
            "libfoo.socket.so(V1)(64bit)",
            // Unversioned runtime, symbol-qualified: the
            // symbol version is judged ABI surface.
            "libfoo.so(V1)(64bit)",
            "libfoo.so(V1)",
            "libfoo.so()(64bit)",
            "libfoo.so.1(V1)(64bit)",
        ] {
            assert_eq!(
                judged_soname(provide).as_deref(),
                Some(provide),
                "{provide:?} is a soname"
            );
        }
        for provide in [
            // Bare devel symlink / plugin file, `.so` stem
            // or not.
            "libfoo.so",
            "libfoo.socket.so",
            "libfoo.socket.so.txt",
            "libfoo.so.txt.1",
            "libfoo.so()",
            "libfoo.so(64bit)",
        ] {
            assert_eq!(judged_soname(provide), None, "{provide:?} is no soname");
        }
        // Dropping either shape is a judged removal: the
        // candidate keeping only the unqualified
        // `libfoo.so()(64bit)` does not cover the dropped
        // `libfoo.socket.so.1()(64bit)` or the dropped
        // symbol version `libfoo.so(V1)(64bit)`.
        let previous = vec![abi(
            "libfoo1",
            &["libfoo.socket.so.1()(64bit)", "libfoo.so(V1)(64bit)"],
            &[],
        )];
        let candidate = vec![abi("libfoo1", &["libfoo.so()(64bit)"], &[])];
        let outcome = soname_abi_outcome(&PreviousAbi::Surface(previous), Some(&candidate), &[]);
        assert!(
            matches!(&outcome, CheckOutcome::Fail { reason }
                if reason.contains("libfoo.socket.so.1()(64bit)")
                    && reason.contains("libfoo.so(V1)(64bit)")),
            "{outcome:?}"
        );
        // The `.so`-stem library still bumps as one stem: a
        // greater suffix under a version update covers.
        let previous = vec![abi_evr(
            "libfoo1",
            &["libfoo.socket.so.1()(64bit)"],
            Some("1.9-1"),
        )];
        let candidate = vec![abi_evr(
            "libfoo1",
            &["libfoo.socket.so.2()(64bit)"],
            Some("2.0-1"),
        )];
        assert_eq!(
            soname_abi_outcome(&PreviousAbi::Surface(previous), Some(&candidate), &[]),
            CheckOutcome::Pass
        );
    }

    #[test]
    fn source_binaries_scan_judges_the_exact_listing() {
        let listing = |names: &[&str]| -> BTreeMap<String, String> {
            names
                .iter()
                .map(|name| {
                    (
                        name.to_string(),
                        "d41d8cd98f00b204e9800998ecf8427e".to_string(),
                    )
                })
                .collect()
        };
        // Clean sources pass: spec, changes, tarball, patch.
        assert_eq!(
            source_binaries_outcome(
                &listing(&["foo.spec", "foo.changes", "foo-2.0.tar.gz", "fix.patch",]),
                &[]
            ),
            CheckOutcome::Pass
        );
        // Committed and service-generated artifacts fail, named;
        // case and versioned sonames count.
        for name in [
            "libfoo.so",
            "libfoo.so.1.2",
            "libfoo.so.1a",
            "libfoo.dylib.1",
            "libfoo.so.gz",
            "mod.ko.xz",
            "helper.exe.zip",
            "helper.EXE",
            "blob.jar",
            "built.rpm",
            "native.node",
            "pkg.whl",
            "obj.obj",
            "boot.efi",
            "_service:download_files:prebuilt.so",
        ] {
            let outcome = source_binaries_outcome(&listing(&["foo.spec", name]), &[]);
            assert!(
                matches!(&outcome, CheckOutcome::Fail { reason } if reason.contains("prebuilt")),
                "{name}: {outcome:?}"
            );
        }
        // Lookalikes pass: a source file merely containing the
        // suffix, and a non-numeric soname tail.
        assert_eq!(
            source_binaries_outcome(
                &listing(&[
                    "foo.spec",
                    "notes.so.txt",
                    "libfoo.so.bak",
                    "libfoo.so.1.bak",
                ]),
                &[]
            ),
            CheckOutcome::Pass
        );
        // Exhaustive sweep over the shared tables: every
        // suffix and wrapper production judges fails here,
        // including any future addition to either table.
        assert!(!PREBUILT_BINARY_SUFFIXES.is_empty());
        assert!(!ARTIFACT_WRAPPER_SUFFIXES.is_empty());
        for suffix in PREBUILT_BINARY_SUFFIXES {
            let name = format!("artifact{suffix}");
            assert!(
                matches!(
                    source_binaries_outcome(&listing(&["foo.spec", &name]), &[]),
                    CheckOutcome::Fail { .. }
                ),
                "{name} must fail"
            );
        }
        for wrapper in ARTIFACT_WRAPPER_SUFFIXES {
            let name = format!("libfoo.so{wrapper}");
            assert!(
                matches!(
                    source_binaries_outcome(&listing(&["foo.spec", &name]), &[]),
                    CheckOutcome::Fail { .. }
                ),
                "{name} must fail"
            );
        }
        // Independent representatives, not derived from the
        // tables: mixed case through stacked wrappers.
        assert!(matches!(
            source_binaries_outcome(&listing(&["foo.spec", "libfoo.SO.Gz"]), &[]),
            CheckOutcome::Fail { .. }
        ));
        assert!(matches!(
            source_binaries_outcome(&listing(&["foo.spec", "libfoo.so.gz.zip"]), &[]),
            CheckOutcome::Fail { .. }
        ));
        assert!(matches!(
            source_binaries_outcome(&listing(&["foo.spec", "x.cab.gz"]), &[]),
            CheckOutcome::Fail { .. }
        ));
        assert!(matches!(
            source_binaries_outcome(&listing(&["foo.spec", "x.pkg.tar.zst"]), &[]),
            CheckOutcome::Fail { .. }
        ));
        // An empty listing proves nothing, and says so.
        assert!(matches!(
            source_binaries_outcome(&listing(&[]), &[]),
            CheckOutcome::Unknown { reason } if reason.contains("listing is empty")
        ));
        // A link-only listing is not empty: the linked contents
        // are unavailable to scan, and the reason names that
        // instead of the empty-listing reason. An aggregate-only
        // listing judges no source tree either, with its own
        // reason — aggregation metadata is not linked sources.
        for names in [&["_link"][..], &["_link", "_aggregate"][..]] {
            assert!(
                matches!(
                    source_binaries_outcome(&listing(names), &[]),
                    CheckOutcome::Unknown { reason }
                        if reason.contains("links another package")
                            && !reason.contains("empty")
                ),
                "{names:?} must read Unknown for unavailable linked contents"
            );
        }
        assert!(matches!(
            source_binaries_outcome(&listing(&["_aggregate"]), &[]),
            CheckOutcome::Unknown { reason }
                if reason.contains("only _aggregate/_service metadata")
                    && !reason.contains("links another package")
        ));
        // The `_service` definition is metadata, not a judged
        // source: alone (or with an aggregate) it proves no
        // source tree, like aggregate-only; beside clean
        // sources it blocks nothing.
        for names in [
            &["_service"][..],
            &["_service", "_aggregate"][..],
            &["_service:generate:_service"][..],
            &["_service:generate"][..],
        ] {
            assert!(
                matches!(
                    source_binaries_outcome(&listing(names), &[]),
                    CheckOutcome::Unknown { reason }
                        if reason.contains("only _aggregate/_service metadata")
                ),
                "{names:?} must read Unknown with no source tree to scan"
            );
        }
        assert_eq!(
            source_binaries_outcome(&listing(&["foo.spec", "_service"]), &[]),
            CheckOutcome::Pass
        );
        // A malformed service entry still fails closed when its
        // name is an artifact.
        assert!(matches!(
            source_binaries_outcome(&listing(&["foo.spec", "_service:firmware.bin"]), &[]),
            CheckOutcome::Fail { .. }
        ));
        // Service-generated metadata classifies by its plain
        // name, exactly like the committed namesake: a
        // generated `_link` leaves linked files unjudged, a
        // generated `_aggregate` blocks nothing beside clean
        // sources and proves nothing alone.
        for names in [
            &["foo.spec", "_service:generate:_link"][..],
            &["_service:generate:_link"][..],
        ] {
            assert!(
                matches!(
                    source_binaries_outcome(&listing(names), &[]),
                    CheckOutcome::Unknown { reason }
                        if reason.contains("links another package")
                ),
                "{names:?} must read Unknown for unavailable linked contents"
            );
        }
        assert!(matches!(
            source_binaries_outcome(
                &listing(&["foo.spec", "_service:generate:_link", "libfoo.so"]),
                &[]
            ),
            CheckOutcome::Fail { .. }
        ));
        assert_eq!(
            source_binaries_outcome(&listing(&["foo.spec", "_service:generate:_aggregate"]), &[]),
            CheckOutcome::Pass
        );
        assert!(matches!(
            source_binaries_outcome(&listing(&["_service:generate:_aggregate"]), &[]),
            CheckOutcome::Unknown { reason }
                if reason.contains("only _aggregate/_service metadata")
        ));
        // Linked files are unjudged: a clean plain listing
        // beside a link reads Unknown, while an artifact in the
        // plain listing still fails. An aggregate beside clean
        // sources passes — the legs agree it is metadata — and
        // beside an artifact still fails.
        assert!(matches!(
            source_binaries_outcome(&listing(&["foo.spec", "_link"]), &[]),
            CheckOutcome::Unknown { reason } if reason.contains("links another package")
        ));
        assert!(matches!(
            source_binaries_outcome(&listing(&["foo.spec", "_link", "libfoo.so"]), &[]),
            CheckOutcome::Fail { .. }
        ));
        assert_eq!(
            source_binaries_outcome(&listing(&["foo.spec", "_aggregate"]), &[]),
            CheckOutcome::Pass
        );
        assert!(matches!(
            source_binaries_outcome(&listing(&["foo.spec", "_aggregate", "libfoo.so"]), &[]),
            CheckOutcome::Fail { .. }
        ));
        // The per-package allowlist exempts the exact name
        // only: the same file without the allowlist fails, a
        // case/lookalike spelling is not exempt, another
        // artifact beside an allowlisted one still fails named,
        // and an allowlisted name that is absent changes
        // nothing. The allowlist never turns an unjudged
        // listing (empty, link-only, metadata-only) into Pass.
        let allow = vec!["firmware.bin".to_string()];
        assert_eq!(
            source_binaries_outcome(&listing(&["foo.spec", "firmware.bin"]), &allow),
            CheckOutcome::Pass
        );
        assert_eq!(
            source_binaries_outcome(&listing(&["firmware.bin"]), &allow),
            CheckOutcome::Pass
        );
        assert!(matches!(
            source_binaries_outcome(&listing(&["foo.spec", "firmware.bin"]), &[]),
            CheckOutcome::Fail { .. }
        ));
        for name in ["Firmware.bin", "firmware.bin.gz", "xfirmware.bin"] {
            assert!(
                matches!(
                    source_binaries_outcome(&listing(&["foo.spec", name]), &allow),
                    CheckOutcome::Fail { .. }
                ),
                "{name} is not the allowlisted exact name"
            );
        }
        assert!(matches!(
            source_binaries_outcome(
                &listing(&["foo.spec", "firmware.bin", "libfoo.so"]),
                &allow
            ),
            CheckOutcome::Fail { reason }
                if reason.contains("libfoo.so") && !reason.contains("firmware.bin")
        ));
        assert_eq!(
            source_binaries_outcome(&listing(&["foo.spec"]), &allow),
            CheckOutcome::Pass
        );
        for names in [
            &[][..],
            &["_link"][..],
            &["_aggregate"][..],
            &["_service"][..],
            &["_service:generate:_link"][..],
            &["_service:generate:_aggregate"][..],
        ] {
            assert!(
                matches!(
                    source_binaries_outcome(&listing(names), &allow),
                    CheckOutcome::Unknown { .. }
                ),
                "{names:?} stays Unknown under an allowlist"
            );
        }
    }

    #[test]
    fn daemon_gate_source_binaries_reads_the_allowlist_evidence() {
        // The evidence allowlist reaches the leg: the same
        // listing fails without it and passes with the exact
        // name listed.
        let (mut listing, local) = clean_listing_and_snapshot();
        listing.insert("firmware.bin".to_string(), "d".repeat(32));
        let outcome = |allow: &[String]| {
            let mut evidence = daemon_evidence(
                &listing,
                Some(&local),
                CheckOutcome::Pass,
                CheckOutcome::Pass,
            );
            evidence.source_binaries_allow = allow;
            daemon_gate_outcomes(evidence, &daemon_go_leg(), &spec_notices_leg())
                .into_iter()
                .find(|outcome| outcome.check == GateCheck::SourceBinaries)
                .unwrap()
                .outcome
        };
        assert!(matches!(outcome(&[]), CheckOutcome::Fail { .. }));
        assert_eq!(outcome(&["firmware.bin".to_string()]), CheckOutcome::Pass);
        assert!(matches!(
            outcome(&["other.bin".to_string()]),
            CheckOutcome::Fail { .. }
        ));
    }

    #[test]
    fn listing_metadata_stays_out_of_the_validator_view() {
        // `_aggregate` (like `_link`) is metadata, not a stray
        // source file: the effective package the validators
        // judge carries neither name.
        let (mut listing, local) = clean_listing_and_snapshot();
        listing.insert("_aggregate".to_string(), "d".repeat(32));
        listing.insert("_link".to_string(), "e".repeat(32));
        // Service-generated metadata classifies by its plain
        // name too; the `_service` definition itself stays in
        // so generated-source resolution can see it.
        listing.insert("_service:generate:_aggregate".to_string(), "f".repeat(32));
        listing.insert("_service:generate:_link".to_string(), "0".repeat(32));
        listing.insert("_service".to_string(), "1".repeat(32));
        let package = listing_package(&listing, &local, None);
        let names = package.names();
        assert!(!names.contains(&"_aggregate"), "{names:?}");
        assert!(!names.contains(&"_link"), "{names:?}");
        assert!(names.contains(&"_service"), "{names:?}");
        assert!(names.contains(&"foo.spec"), "{names:?}");
        assert!(unread_text_files(&listing, &local).is_empty());
    }

    #[test]
    fn green_run_records_proven_rpms_subrecord() {
        let mut entry = QueueEntry::new(
            "foo",
            "1.9",
            "2.0",
            "repology",
            &crate::target::Target::Factory,
            crate::queue::UpdateKind::Routine,
        );
        let run = evaluate_gate(all_pass());
        assert_eq!(
            record_gate_run(&mut entry, gate_files(), &run),
            GateRecord::Stamped
        );
        let rpms = entry
            .gate_stamp
            .as_ref()
            .unwrap()
            .rpms
            .as_ref()
            .expect("proven source-binaries pass records the RPM sub-record");
        assert_eq!(rpms.provenance, EvidenceProvenance::Proven);
        assert_eq!(rpms.dir, "daemon-branch-listing");
        // An attested pass records nothing: only the daemon's
        // own proven scan stands behind the sub-record.
        let mut entry = QueueEntry::new(
            "foo",
            "1.9",
            "2.0",
            "repology",
            &crate::target::Target::Factory,
            crate::queue::UpdateKind::Routine,
        );
        let mut results = all_pass();
        for result in &mut results {
            if result.check == GateCheck::SourceBinaries {
                result.provenance = EvidenceProvenance::Attested;
            }
        }
        let run = evaluate_gate(results);
        assert_eq!(
            record_gate_run(&mut entry, gate_files(), &run),
            GateRecord::Stamped
        );
        assert!(entry.gate_stamp.as_ref().unwrap().rpms.is_none());
    }

    fn gate_files() -> BTreeMap<String, String> {
        BTreeMap::from([
            (
                "foo.spec".to_string(),
                "d41d8cd98f00b204e9800998ecf8427e".to_string(),
            ),
            (
                "foo.changes".to_string(),
                "d41d8cd98f00b204e9800998ecf8427e".to_string(),
            ),
        ])
    }

    #[test]
    fn record_green_stamps_red_drops_not_proven_leaves() {
        use crate::queue::QueueEntry;
        use crate::queue::UpdateKind;
        use crate::target::Target;
        use crate::worker::OcrVerdict;
        let mut entry = QueueEntry::new(
            "foo",
            "1.0",
            "1.1",
            "repology",
            &Target::Factory,
            UpdateKind::Routine,
        );
        let run = evaluate_gate(all_pass());
        assert_eq!(
            record_gate_run(&mut entry, gate_files(), &run),
            GateRecord::Stamped
        );
        assert!(entry.gate_stamp.is_some());
        // The recorded verdict binds the stamped tree, so a red
        // run that drops the stamp drops the verdict with it.
        let tree = entry.gate_stamp.as_ref().unwrap().tree.clone();
        entry.ocr_verdict = Some(
            OcrVerdict::go(
                tree,
                "ocr-run-1".to_string(),
                None,
                "2026-12-09T17:30:00Z".to_string(),
            )
            .expect("grader names the OCR run"),
        );

        let mut results = all_pass();
        with_outcome(
            &mut results,
            GateCheck::Rpmspec,
            CheckOutcome::Unknown {
                reason: "no sandbox on this host".to_string(),
            },
        );
        let run = evaluate_gate(results);
        assert_eq!(
            record_gate_run(&mut entry, gate_files(), &run),
            GateRecord::LeftUntouched
        );
        assert!(entry.gate_stamp.is_some());
        assert!(entry.ocr_verdict.is_some());

        let mut results = all_pass();
        with_outcome(
            &mut results,
            GateCheck::Target,
            CheckOutcome::Fail {
                reason: "bad target".to_string(),
            },
        );
        let run = evaluate_gate(results);
        assert_eq!(
            record_gate_run(&mut entry, gate_files(), &run),
            GateRecord::Dropped
        );
        assert!(entry.gate_stamp.is_none());
        assert!(entry.ocr_verdict.is_none());
    }

    fn changelog_fixture_dir(name: &str) -> std::path::PathBuf {
        crate::test_support::test_tmp_fixture_dir(&format!("freshcrab-gate-{name}"))
            .expect("fixture dir")
    }

    fn write_fixture(dir: &std::path::Path, name: &str, content: &str) {
        std::fs::write(dir.join(name), content).expect("fixture file");
    }

    fn validate_options() -> ValidateOptions<'static> {
        ValidateOptions {
            entries: 1,
            ..Default::default()
        }
    }

    /// Options with every skippable rule judged: releases fetched
    /// and the submitter identity resolved, so a clean tree reads
    /// Pass instead of Note.
    fn validate_options_full() -> ValidateOptions<'static> {
        ValidateOptions {
            entries: 1,
            releases: Some(geectl::changelog::UpstreamReleases::Fetched {
                releases: vec![geectl::changelog::Release {
                    version: "1.1".to_string(),
                    tag: "1.1".to_string(),
                    date: None,
                    flagged: false,
                    object: false,
                }],
                tag_prefix: None,
            }),
            expected_author: Some("Tomas Chvatal <tomas.chvatal@gmail.com>"),
            // A clock after the fixture entry (6 Dec 2026), so
            // future-entry-date judges instead of skipping.
            now: Some(1_798_243_200),
            ..Default::default()
        }
    }

    fn target_spec() -> &'static str {
        "Name:           foo\n\
         Version:        1.0\n\
         Release:        0\n\
         Summary:        Foo test package\n\
         License:        MIT\n\
         Source0:        foo-1.0.tar.gz\n\
         \n\
         %description\n\
         Foo test package.\n\
         \n\
         %changelog\n"
    }

    fn target_changes() -> &'static str {
        "-------------------------------------------------------------------\n\
         Tue Dec  1 12:00:00 UTC 2026 - Tomas Chvatal <tomas.chvatal@gmail.com>\n\
         \n\
         - Update to 1.0.\n"
    }

    fn local_spec() -> &'static str {
        "Name:           foo\n\
         Version:        1.1\n\
         Release:        0\n\
         Summary:        Foo test package\n\
         License:        MIT\n\
         Source0:        foo-1.1.tar.gz\n\
         Patch0:         foo-crash.patch\n\
         \n\
         %description\n\
         Foo test package.\n\
         \n\
         %changelog\n"
    }

    fn local_changes(patch_mentioned: bool) -> String {
        let patch_line = if patch_mentioned {
            "Fix the crash when opening an empty file (foo-crash.patch)."
        } else {
            "Fix the crash when opening an empty file."
        };
        format!(
            "-------------------------------------------------------------------\n\
             Sun Dec  6 12:00:00 UTC 2026 - Tomas Chvatal <tomas.chvatal@gmail.com>\n\
             \n\
             - Update to 1.1.\n  * {patch_line}\n\
             \n\
             -------------------------------------------------------------------\n\
             Tue Dec  1 12:00:00 UTC 2026 - Tomas Chvatal <tomas.chvatal@gmail.com>\n\
             \n\
             - Update to 1.0.\n"
        )
    }

    fn changelog_pair(patch_mentioned: bool) -> (std::path::PathBuf, std::path::PathBuf) {
        let target_dir = changelog_fixture_dir("target");
        write_fixture(&target_dir, "foo.spec", target_spec());
        write_fixture(&target_dir, "foo.changes", target_changes());
        let local_dir = changelog_fixture_dir("local");
        write_fixture(&local_dir, "foo.spec", local_spec());
        write_fixture(&local_dir, "foo.changes", &local_changes(patch_mentioned));
        write_fixture(
            &local_dir,
            "foo-crash.patch",
            "--- a/foo.c\n+++ b/foo.c\n@@ -1 +1 @@\n-foo\n+bar\n",
        );
        (local_dir, target_dir)
    }

    #[test]
    fn validate_changelog_passes_a_clean_tree_with_a_mentioned_patch() {
        let (local_dir, target_dir) = changelog_pair(true);
        let target = ChangelogTarget::Snapshot(
            PackageSnapshot::from_dir(&target_dir).expect("target snapshot"),
        );
        assert_eq!(
            validate_changelog(&local_dir, &target, validate_options_full()),
            CheckOutcome::Pass
        );
        let _ = std::fs::remove_dir_all(&local_dir);
        let _ = std::fs::remove_dir_all(&target_dir);
    }

    #[test]
    fn validate_changelog_notes_a_clean_tree_with_skipped_rules() {
        // No releases fetched, no identity resolved: the leaf
        // skips those rules, so the check reads Note — not
        // proven — naming the skipped rules, never a bare Pass.
        let (local_dir, target_dir) = changelog_pair(true);
        let target = ChangelogTarget::Snapshot(
            PackageSnapshot::from_dir(&target_dir).expect("target snapshot"),
        );
        match validate_changelog(&local_dir, &target, validate_options()) {
            CheckOutcome::Note { detail } => {
                assert!(
                    detail.contains("upstream-releases"),
                    "note names the skipped releases rule: {detail}"
                );
                assert!(
                    detail.contains("entry-author-matches-submitter"),
                    "note names the skipped identity rule: {detail}"
                );
            }
            other => panic!("expected Note on the skipped rules, got {other:?}"),
        }
        let _ = std::fs::remove_dir_all(&local_dir);
        let _ = std::fs::remove_dir_all(&target_dir);
    }

    #[test]
    fn validate_changelog_snapshots_passes_when_only_upstream_releases_skips() {
        // The one documented skip: the daemon cannot fetch the
        // upstream release list, so upstream-releases alone reads
        // Pass — the plan carries the confirmed version, not the
        // list.
        let (local_dir, target_dir) = changelog_pair(true);
        let local = PackageSnapshot::from_dir(&local_dir).expect("local snapshot");
        let target = PackageSnapshot::from_dir(&target_dir).expect("target snapshot");
        let options = ValidateOptions {
            entries: 1,
            expected_author: Some("Tomas Chvatal <tomas.chvatal@gmail.com>"),
            ..Default::default()
        };
        assert_eq!(
            validate_changelog_snapshots(
                &local,
                Some(&target),
                &options,
                "1.1",
                "foo.spec",
                &ExpectedRefs::default()
            ),
            CheckOutcome::Pass
        );
        let _ = std::fs::remove_dir_all(&local_dir);
        let _ = std::fs::remove_dir_all(&target_dir);
    }

    #[test]
    fn validate_changelog_snapshots_notes_upstream_releases_skip_on_version_mismatch() {
        // Only upstream-releases skips, but the local spec carries
        // 1.1 against a planned 2.0: the tree was never confirmed
        // against the release list, so the skip reads Note, never
        // Pass.
        let (local_dir, target_dir) = changelog_pair(true);
        let local = PackageSnapshot::from_dir(&local_dir).expect("local snapshot");
        let target = PackageSnapshot::from_dir(&target_dir).expect("target snapshot");
        let options = ValidateOptions {
            entries: 1,
            expected_author: Some("Tomas Chvatal <tomas.chvatal@gmail.com>"),
            ..Default::default()
        };
        match validate_changelog_snapshots(
            &local,
            Some(&target),
            &options,
            "2.0",
            "foo.spec",
            &ExpectedRefs::default(),
        ) {
            CheckOutcome::Note { detail } => {
                assert!(
                    detail.contains("upstream-releases"),
                    "note names the skipped releases rule: {detail}"
                );
            }
            other => panic!("expected Note on the version mismatch, got {other:?}"),
        }
        let _ = std::fs::remove_dir_all(&local_dir);
        let _ = std::fs::remove_dir_all(&target_dir);
    }

    #[test]
    fn validate_changelog_snapshots_notes_other_skipped_rules() {
        // Default options skip entry-author-matches-submitter too:
        // unjudged, so the check reads Note naming it, never Pass.
        let (local_dir, target_dir) = changelog_pair(true);
        let local = PackageSnapshot::from_dir(&local_dir).expect("local snapshot");
        let target = PackageSnapshot::from_dir(&target_dir).expect("target snapshot");
        match validate_changelog_snapshots(
            &local,
            Some(&target),
            &validate_options(),
            "1.1",
            "foo.spec",
            &ExpectedRefs::default(),
        ) {
            CheckOutcome::Note { detail } => {
                assert!(
                    detail.contains("entry-author-matches-submitter"),
                    "note names the skipped identity rule: {detail}"
                );
            }
            other => panic!("expected Note on the skipped rules, got {other:?}"),
        }
        let _ = std::fs::remove_dir_all(&local_dir);
        let _ = std::fs::remove_dir_all(&target_dir);
    }

    #[test]
    fn validate_changelog_snapshots_passes_a_fully_judged_tree() {
        let (local_dir, target_dir) = changelog_pair(true);
        let local = PackageSnapshot::from_dir(&local_dir).expect("local snapshot");
        let target = PackageSnapshot::from_dir(&target_dir).expect("target snapshot");
        assert_eq!(
            validate_changelog_snapshots(
                &local,
                Some(&target),
                &validate_options_full(),
                "1.1",
                "foo.spec",
                &ExpectedRefs::default()
            ),
            CheckOutcome::Pass
        );
        let _ = std::fs::remove_dir_all(&local_dir);
        let _ = std::fs::remove_dir_all(&target_dir);
    }

    /// A `.changes` pair whose frozen history carries a defect the
    /// submission did not introduce: two tail entries sharing the
    /// identical timestamp, so the entry-sequence rule fires on the
    /// tail in an unscoped run. The target carries the same tail;
    /// the local tree adds one well-formed head entry over it.
    /// `broken_new_separator` shortens the new entry's separator
    /// instead, so the new entry itself carries a defect.
    fn frozen_history_pair(broken_new_separator: bool) -> (PackageSnapshot, PackageSnapshot) {
        let sep = "-".repeat(67);
        let tail = format!(
            "{sep}\n\
             Mon Dec 21 00:00:00 UTC 2009 - Guido Berhoerster <guido+opensuse.org@berhoerster.name>\n\
             \n\
             - Fix something old.\n\
             \n\
             {sep}\n\
             Mon Dec 21 00:00:00 UTC 2009 - Guido Berhoerster <guido+opensuse.org@berhoerster.name>\n\
             \n\
             - Fix something older.\n"
        );
        let new_sep = if broken_new_separator {
            "-".repeat(60)
        } else {
            sep.clone()
        };
        let local_changes = format!(
            "{new_sep}\n\
             Sun Dec  6 12:00:00 UTC 2026 - Tomas Chvatal <tomas.chvatal@gmail.com>\n\
             \n\
             - Update to 1.1.\n  * Fix the crash when opening an empty file.\n\
             \n\
             {tail}"
        );
        let spec = |version: &str| {
            format!(
                "Name:           foo\n\
                 Version:        {version}\n\
                 Release:        0\n\
                 Summary:        Foo test package\n\
                 License:        MIT\n\
                 Source0:        foo-{version}.tar.gz\n\
                 \n\
                 %description\n\
                 Foo test package.\n\
                 \n\
                 %changelog\n"
            )
        };
        let mut local_files = BTreeMap::new();
        local_files.insert("foo.spec".to_string(), spec("1.1"));
        local_files.insert("foo.changes".to_string(), local_changes);
        let mut target_files = BTreeMap::new();
        target_files.insert("foo.spec".to_string(), spec("1.0"));
        target_files.insert("foo.changes".to_string(), tail);
        (
            PackageSnapshot { files: local_files },
            PackageSnapshot {
                files: target_files,
            },
        )
    }

    /// One `.changes` entry in the insertion-only fixtures.
    fn history_entry(header: &str, body: &str) -> String {
        format!("{}\n{header}\n\n{body}\n", "-".repeat(67))
    }

    /// A snapshot pair for the insertion-only history cases: the
    /// local spec carries 1.1, the target 1.0, and the two
    /// `.changes` texts are the case under judgement.
    fn history_pair(
        local_changes: String,
        target_changes: String,
    ) -> (PackageSnapshot, PackageSnapshot) {
        let spec = |version: &str| {
            format!(
                "Name:           foo\n\
                 Version:        {version}\n\
                 Release:        0\n\
                 Summary:        Foo test package\n\
                 License:        MIT\n\
                 Source0:        foo-{version}.tar.gz\n\
                 \n\
                 %description\n\
                 Foo test package.\n\
                 \n\
                 %changelog\n"
            )
        };
        let snapshot = |version: &str, changes: String| PackageSnapshot {
            files: BTreeMap::from([
                ("foo.spec".to_string(), spec(version)),
                ("foo.changes".to_string(), changes),
            ]),
        };
        (
            snapshot("1.1", local_changes),
            snapshot("1.0", target_changes),
        )
    }

    fn insertion_only_outcome(local_changes: String, target_changes: String) -> CheckOutcome {
        let (local, target) = history_pair(local_changes, target_changes);
        let options = ValidateOptions {
            entries: 1,
            expected_author: Some("Tomas Chvatal <tomas.chvatal@gmail.com>"),
            ..Default::default()
        };
        validate_changelog_snapshots(
            &local,
            Some(&target),
            &options,
            "1.1",
            "foo.spec",
            &ExpectedRefs::default(),
        )
    }

    #[test]
    fn validate_changelog_snapshots_passes_an_insertion_only_prepend() {
        // The ordinary filing shape: one new entry over the
        // target history, byte-identical below it.
        let old = history_entry(
            "Tue Dec  1 12:00:00 UTC 2026 - Tomas Chvatal <tomas.chvatal@gmail.com>",
            "- Update to 1.0.\n  * Fix the crash when opening an empty file.",
        );
        let older = history_entry(
            "Mon Nov  2 12:00:00 UTC 2026 - Tomas Chvatal <tomas.chvatal@gmail.com>",
            "- Update to 0.9.",
        );
        let new = history_entry(
            "Sun Dec  6 12:00:00 UTC 2026 - Tomas Chvatal <tomas.chvatal@gmail.com>",
            "- Update to 1.1.\n  * Fix the crash when opening an empty file.",
        );
        assert_eq!(
            insertion_only_outcome(format!("{new}\n{old}\n{older}"), format!("{old}\n{older}"),),
            CheckOutcome::Pass
        );
    }

    #[test]
    fn validate_changelog_snapshots_refuses_an_edited_older_entry() {
        // Insertion-only history, proven through the pinned
        // geectl leaf: rewriting the body of an entry the target
        // already carries refuses, even under a clean new entry.
        let old = history_entry(
            "Tue Dec  1 12:00:00 UTC 2026 - Tomas Chvatal <tomas.chvatal@gmail.com>",
            "- Update to 1.0.\n  * Fix the crash when opening an empty file.",
        );
        let edited = history_entry(
            "Tue Dec  1 12:00:00 UTC 2026 - Tomas Chvatal <tomas.chvatal@gmail.com>",
            "- Update to 1.0.\n  * Fix a different crash entirely.",
        );
        let new = history_entry(
            "Sun Dec  6 12:00:00 UTC 2026 - Tomas Chvatal <tomas.chvatal@gmail.com>",
            "- Update to 1.1.\n  * Fix the crash when opening an empty file.",
        );
        match insertion_only_outcome(format!("{new}\n{edited}"), old) {
            CheckOutcome::Fail { reason } => {
                assert!(
                    reason.contains("changes-file-format"),
                    "fail names the format rule: {reason}"
                );
                assert!(
                    reason.contains("never alter a previous entry"),
                    "fail names the insertion-only rule: {reason}"
                );
            }
            other => panic!("expected Fail on the edited older entry, got {other:?}"),
        }
    }

    #[test]
    fn validate_changelog_snapshots_refuses_a_reheaded_older_entry() {
        // The same body under a new header is a rewritten entry,
        // not a surviving one.
        let body = "- Update to 1.0.\n  * Fix the crash when opening an empty file.";
        let old = history_entry(
            "Tue Dec  1 12:00:00 UTC 2026 - Tomas Chvatal <tomas.chvatal@gmail.com>",
            body,
        );
        let reheaded = history_entry(
            "Sat Dec  5 12:00:00 UTC 2026 - Tomas Chvatal <tomas.chvatal@gmail.com>",
            body,
        );
        let new = history_entry(
            "Sun Dec  6 12:00:00 UTC 2026 - Tomas Chvatal <tomas.chvatal@gmail.com>",
            "- Update to 1.1.\n  * Fix the crash when opening an empty file.",
        );
        match insertion_only_outcome(format!("{new}\n{reheaded}"), old) {
            CheckOutcome::Fail { reason } => {
                assert!(
                    reason.contains("never alter a previous entry"),
                    "fail names the insertion-only rule: {reason}"
                );
            }
            other => panic!("expected Fail on the re-headed older entry, got {other:?}"),
        }
    }

    #[test]
    fn validate_changelog_snapshots_refuses_a_removed_older_entry() {
        // Dropping a middle entry under a clean new entry (the
        // tail survives byte-identical), and shrinking the file
        // outright, both refuse.
        let old = history_entry(
            "Tue Dec  1 12:00:00 UTC 2026 - Tomas Chvatal <tomas.chvatal@gmail.com>",
            "- Update to 1.0.\n  * Fix the crash when opening an empty file.",
        );
        let older = history_entry(
            "Mon Nov  2 12:00:00 UTC 2026 - Tomas Chvatal <tomas.chvatal@gmail.com>",
            "- Update to 0.9.",
        );
        let tail = history_entry(
            "Mon Oct  5 12:00:00 UTC 2026 - Tomas Chvatal <tomas.chvatal@gmail.com>",
            "- Update to 0.8.",
        );
        let new = history_entry(
            "Sun Dec  6 12:00:00 UTC 2026 - Tomas Chvatal <tomas.chvatal@gmail.com>",
            "- Update to 1.1.\n  * Fix the crash when opening an empty file.",
        );
        match insertion_only_outcome(
            format!("{new}\n{old}\n{tail}"),
            format!("{old}\n{older}\n{tail}"),
        ) {
            CheckOutcome::Fail { reason } => {
                assert!(
                    reason.contains("an older entry was removed"),
                    "fail names the removal: {reason}"
                );
            }
            other => panic!("expected Fail on the removed older entry, got {other:?}"),
        }
        match insertion_only_outcome(new, format!("{old}\n{older}")) {
            CheckOutcome::Fail { reason } => {
                assert!(
                    reason.contains("entries removed vs the target"),
                    "fail names the entry-count shrink: {reason}"
                );
            }
            other => panic!("expected Fail on the shrunken history, got {other:?}"),
        }
    }

    #[test]
    fn validate_changelog_snapshots_refuses_an_unmentioned_patch_removal() {
        // Changes-guard delta: a patch the target carries and the
        // submission drops must be named in a new entry, exactly
        // like an added patch.
        let old = history_entry(
            "Tue Dec  1 12:00:00 UTC 2026 - Tomas Chvatal <tomas.chvatal@gmail.com>",
            "- Update to 1.0.",
        );
        let new = history_entry(
            "Sun Dec  6 12:00:00 UTC 2026 - Tomas Chvatal <tomas.chvatal@gmail.com>",
            "- Update to 1.1.\n  * Fix the crash when opening an empty file.",
        );
        let (mut local, mut target) = history_pair(format!("{new}\n{old}"), old.clone());
        target.files.insert(
            "foo-crash.patch".to_string(),
            "--- a/foo.c\n+++ b/foo.c\n@@ -1 +1 @@\n-foo\n+bar\n".to_string(),
        );
        if let Some(spec) = target.files.get_mut("foo.spec") {
            *spec = spec.replace(
                "Source0:        foo-1.0.tar.gz\n",
                "Source0:        foo-1.0.tar.gz\nPatch0:         foo-crash.patch\n",
            );
        }
        let options = ValidateOptions {
            entries: 1,
            expected_author: Some("Tomas Chvatal <tomas.chvatal@gmail.com>"),
            ..Default::default()
        };
        match validate_changelog_snapshots(
            &local,
            Some(&target),
            &options,
            "1.1",
            "foo.spec",
            &ExpectedRefs::default(),
        ) {
            CheckOutcome::Fail { reason } => {
                assert!(
                    reason.contains("patches-mentioned-in-changelog"),
                    "fail names the patch-mention rule: {reason}"
                );
                assert!(
                    reason.contains("foo-crash.patch"),
                    "fail names the dropped patch: {reason}"
                );
            }
            other => panic!("expected Fail on unmentioned patch removal, got {other:?}"),
        }
        // Mentioning the dropped patch in the new entry passes.
        let mentioned = history_entry(
            "Sun Dec  6 12:00:00 UTC 2026 - Tomas Chvatal <tomas.chvatal@gmail.com>",
            "- Update to 1.1.\n  * Drop foo-crash.patch, fixed upstream.",
        );
        local
            .files
            .insert("foo.changes".to_string(), format!("{mentioned}\n{old}"));
        assert_eq!(
            validate_changelog_snapshots(
                &local,
                Some(&target),
                &options,
                "1.1",
                "foo.spec",
                &ExpectedRefs::default(),
            ),
            CheckOutcome::Pass
        );
    }

    #[test]
    fn validate_changelog_snapshots_refuses_a_deleted_issue_tag() {
        // Changes-guard delta: deleting a boo# tag from an entry
        // the target already carries is a history rewrite and
        // refuses, even under a clean new entry.
        let old = history_entry(
            "Tue Dec  1 12:00:00 UTC 2026 - Tomas Chvatal <tomas.chvatal@gmail.com>",
            "- Update to 1.0.\n  * Fix the crash (boo#1234567).",
        );
        let stripped = history_entry(
            "Tue Dec  1 12:00:00 UTC 2026 - Tomas Chvatal <tomas.chvatal@gmail.com>",
            "- Update to 1.0.\n  * Fix the crash.",
        );
        let new = history_entry(
            "Sun Dec  6 12:00:00 UTC 2026 - Tomas Chvatal <tomas.chvatal@gmail.com>",
            "- Update to 1.1.\n  * Fix the crash when opening an empty file.",
        );
        match insertion_only_outcome(format!("{new}\n{stripped}"), old) {
            CheckOutcome::Fail { reason } => {
                assert!(
                    reason.contains("never alter a previous entry"),
                    "fail names the insertion-only rule: {reason}"
                );
            }
            other => panic!("expected Fail on deleted issue tag, got {other:?}"),
        }
    }

    #[test]
    fn validate_changelog_snapshots_refuses_a_missing_expected_issue_tag() {
        // Changes-guard delta: a tag the submission claims
        // (expected refs) must appear in a new entry; a mention
        // in older history does not satisfy it.
        let old = history_entry(
            "Tue Dec  1 12:00:00 UTC 2026 - Tomas Chvatal <tomas.chvatal@gmail.com>",
            "- Update to 1.0.\n  * Fix the crash (boo#1234567).",
        );
        let new = history_entry(
            "Sun Dec  6 12:00:00 UTC 2026 - Tomas Chvatal <tomas.chvatal@gmail.com>",
            "- Update to 1.1.\n  * Fix the crash when opening an empty file.",
        );
        let (local, target) = history_pair(format!("{new}\n{old}"), old);
        let options = ValidateOptions {
            entries: 1,
            expected_author: Some("Tomas Chvatal <tomas.chvatal@gmail.com>"),
            ..Default::default()
        };
        let bugs: std::collections::BTreeSet<String> =
            ["boo#1234567".to_string()].into_iter().collect();
        let expected = ExpectedRefs {
            cves: None,
            bugs: Some(&bugs),
        };
        match validate_changelog_snapshots(
            &local,
            Some(&target),
            &options,
            "1.1",
            "foo.spec",
            &expected,
        ) {
            CheckOutcome::Fail { reason } => {
                assert!(
                    reason.contains("1234567"),
                    "fail names the missing tag: {reason}"
                );
            }
            other => panic!("expected Fail on missing expected tag, got {other:?}"),
        }
        // Mentioning the claimed tag in the new entry passes.
        let mentioned = history_entry(
            "Sun Dec  6 12:00:00 UTC 2026 - Tomas Chvatal <tomas.chvatal@gmail.com>",
            "- Update to 1.1.\n  * Fix the crash (boo#1234567).",
        );
        let (local, target) = history_pair(
            format!(
                "{mentioned}\n{}",
                history_entry(
                    "Tue Dec  1 12:00:00 UTC 2026 - Tomas Chvatal <tomas.chvatal@gmail.com>",
                    "- Update to 1.0.\n  * Fix the crash (boo#1234567).",
                )
            ),
            history_entry(
                "Tue Dec  1 12:00:00 UTC 2026 - Tomas Chvatal <tomas.chvatal@gmail.com>",
                "- Update to 1.0.\n  * Fix the crash (boo#1234567).",
            ),
        );
        assert_eq!(
            validate_changelog_snapshots(
                &local,
                Some(&target),
                &options,
                "1.1",
                "foo.spec",
                &expected,
            ),
            CheckOutcome::Pass
        );
    }

    #[test]
    fn validate_changelog_snapshots_without_target_is_not_proven() {
        // Targetless (Gitea arm): the patch/history delta cannot
        // be judged, so a clean-looking tree reads Note, never
        // Pass.
        let new = history_entry(
            "Sun Dec  6 12:00:00 UTC 2026 - Tomas Chvatal <tomas.chvatal@gmail.com>",
            "- Update to 1.1.\n  * Fix the crash when opening an empty file.",
        );
        let (local, _target) = history_pair(new.clone(), new);
        let options = ValidateOptions {
            entries: 1,
            expected_author: Some("Tomas Chvatal <tomas.chvatal@gmail.com>"),
            ..Default::default()
        };
        match validate_changelog_snapshots(
            &local,
            None,
            &options,
            "1.1",
            "foo.spec",
            &ExpectedRefs::default(),
        ) {
            CheckOutcome::Note { detail } => {
                assert!(
                    detail.contains("patches-mentioned-in-changelog"),
                    "note names the unjudged patch delta: {detail}"
                );
            }
            other => panic!("expected Note without target, got {other:?}"),
        }
    }

    #[test]
    fn validate_changelog_snapshots_refuses_an_unmentioned_patch_addition() {
        // Daemon-path patch-add leg, mirroring removal: scoped
        // snapshot report, both arms.
        let old = history_entry(
            "Tue Dec  1 12:00:00 UTC 2026 - Tomas Chvatal <tomas.chvatal@gmail.com>",
            "- Update to 1.0.",
        );
        let new = history_entry(
            "Sun Dec  6 12:00:00 UTC 2026 - Tomas Chvatal <tomas.chvatal@gmail.com>",
            "- Update to 1.1.\n  * Fix the crash when opening an empty file.",
        );
        let (mut local, target) = history_pair(format!("{new}\n{old}"), old.clone());
        local.files.insert(
            "foo-crash.patch".to_string(),
            "--- a/foo.c\n+++ b/foo.c\n@@ -1 +1 @@\n-foo\n+bar\n".to_string(),
        );
        if let Some(spec) = local.files.get_mut("foo.spec") {
            *spec = spec.replace(
                "Source0:        foo-1.1.tar.gz\n",
                "Source0:        foo-1.1.tar.gz\nPatch0:         foo-crash.patch\n",
            );
        }
        let options = ValidateOptions {
            entries: 1,
            expected_author: Some("Tomas Chvatal <tomas.chvatal@gmail.com>"),
            ..Default::default()
        };
        match validate_changelog_snapshots(
            &local,
            Some(&target),
            &options,
            "1.1",
            "foo.spec",
            &ExpectedRefs::default(),
        ) {
            CheckOutcome::Fail { reason } => assert!(
                reason.contains("patches-mentioned-in-changelog")
                    && reason.contains("foo-crash.patch"),
                "fail names rule and patch: {reason}"
            ),
            other => panic!("expected Fail on unmentioned patch addition, got {other:?}"),
        }
        let mentioned = history_entry(
            "Sun Dec  6 12:00:00 UTC 2026 - Tomas Chvatal <tomas.chvatal@gmail.com>",
            "- Update to 1.1.\n  * Fix the crash (foo-crash.patch).",
        );
        local
            .files
            .insert("foo.changes".to_string(), format!("{mentioned}\n{old}"));
        assert_eq!(
            validate_changelog_snapshots(
                &local,
                Some(&target),
                &options,
                "1.1",
                "foo.spec",
                &ExpectedRefs::default(),
            ),
            CheckOutcome::Pass
        );
    }

    #[test]
    fn validate_changelog_snapshots_passes_frozen_history_entry_sequence() {
        // tmux: the branch adds one entry over a tail whose two
        // 2009 entries share a timestamp. Unscoped, the
        // entry-sequence finding on the frozen tail refuses;
        // scoped to the submission, the tail is not the
        // submission's, so the check passes (only
        // upstream-releases skips, whitelisted by the version
        // match).
        let (local, target) = frozen_history_pair(false);
        let options = ValidateOptions {
            entries: 1,
            expected_author: Some("Tomas Chvatal <tomas.chvatal@gmail.com>"),
            ..Default::default()
        };
        assert_eq!(
            validate_changelog_snapshots(
                &local,
                Some(&target),
                &options,
                "1.1",
                "foo.spec",
                &ExpectedRefs::default()
            ),
            CheckOutcome::Pass
        );
    }

    #[test]
    fn validate_changelog_snapshots_still_refuses_a_defect_in_the_new_entry() {
        // Scoping is not a blanket pass: a format defect in the
        // added entry itself still refuses.
        let (local, target) = frozen_history_pair(true);
        let options = ValidateOptions {
            entries: 1,
            expected_author: Some("Tomas Chvatal <tomas.chvatal@gmail.com>"),
            ..Default::default()
        };
        match validate_changelog_snapshots(
            &local,
            Some(&target),
            &options,
            "1.1",
            "foo.spec",
            &ExpectedRefs::default(),
        ) {
            CheckOutcome::Fail { reason } => {
                assert!(
                    reason.contains("changes-file-format"),
                    "fail names the format rule: {reason}"
                );
            }
            other => panic!("expected Fail on the new entry's separator, got {other:?}"),
        }
    }

    /// A `.changes` pair with two new entries over a clean tail:
    /// the local tree adds two well-formed entries over the
    /// target's one entry, except `broken_second_separator`
    /// shortens the second new entry's separator instead, so only
    /// the second submitted entry carries a defect.
    fn two_new_entries_pair(broken_second_separator: bool) -> (PackageSnapshot, PackageSnapshot) {
        let sep = "-".repeat(67);
        let tail = format!(
            "{sep}\n\
             Tue Dec  1 12:00:00 UTC 2026 - Tomas Chvatal <tomas.chvatal@gmail.com>\n\
             \n\
             - Update to 1.0.\n"
        );
        let second_sep = if broken_second_separator {
            "-".repeat(60)
        } else {
            sep.clone()
        };
        let local_changes = format!(
            "{sep}\n\
             Sun Dec  6 12:00:00 UTC 2026 - Tomas Chvatal <tomas.chvatal@gmail.com>\n\
             \n\
             - Update to 1.1.\n  * Fix the crash when opening an empty file.\n\
             \n\
             {second_sep}\n\
             Sat Dec  5 12:00:00 UTC 2026 - Tomas Chvatal <tomas.chvatal@gmail.com>\n\
             \n\
             - Update to 1.1.\n  * Fix the crash when opening a second file.\n\
             \n\
             {tail}"
        );
        let spec = |version: &str| {
            format!(
                "Name:           foo\n\
                 Version:        {version}\n\
                 Release:        0\n\
                 Summary:        Foo test package\n\
                 License:        MIT\n\
                 Source0:        foo-{version}.tar.gz\n\
                 \n\
                 %description\n\
                 Foo test package.\n\
                 \n\
                 %changelog\n"
            )
        };
        let mut local_files = BTreeMap::new();
        local_files.insert("foo.spec".to_string(), spec("1.1"));
        local_files.insert("foo.changes".to_string(), local_changes);
        let mut target_files = BTreeMap::new();
        target_files.insert("foo.spec".to_string(), spec("1.0"));
        target_files.insert("foo.changes".to_string(), tail);
        (
            PackageSnapshot { files: local_files },
            PackageSnapshot {
                files: target_files,
            },
        )
    }

    #[test]
    fn validate_changelog_snapshots_refuses_a_format_defect_in_the_second_new_entry() {
        // entries=2, two submitted entries, no target (a new
        // package / the Gitea arm): the caller's entry count
        // rides into the scoped run, so a malformed separator
        // confined to the second entry refuses. The assertion
        // names the separator defect itself: with a target the
        // run would refuse the same fixture on the entry count
        // instead, which would pass this test for the wrong
        // reason.
        let (local, _target) = two_new_entries_pair(true);
        let options = ValidateOptions {
            entries: 2,
            expected_author: Some("Tomas Chvatal <tomas.chvatal@gmail.com>"),
            ..Default::default()
        };
        match validate_changelog_snapshots(
            &local,
            None,
            &options,
            "1.1",
            "foo.spec",
            &ExpectedRefs::default(),
        ) {
            CheckOutcome::Fail { reason } => {
                assert!(
                    reason.contains("separator is 60 dashes"),
                    "fail names the second entry's separator defect: {reason}"
                );
            }
            other => panic!("expected Fail on the second entry's separator, got {other:?}"),
        }
    }

    #[test]
    fn validate_changelog_snapshots_passes_two_clean_new_entries() {
        // The same two-entry submission with both separators
        // well-formed passes under entries=2.
        let (local, target) = two_new_entries_pair(false);
        let options = ValidateOptions {
            entries: 2,
            expected_author: Some("Tomas Chvatal <tomas.chvatal@gmail.com>"),
            ..Default::default()
        };
        assert_eq!(
            validate_changelog_snapshots(
                &local,
                Some(&target),
                &options,
                "1.1",
                "foo.spec",
                &ExpectedRefs::default()
            ),
            CheckOutcome::Pass
        );
    }

    #[test]
    fn validate_changelog_snapshots_honors_a_caller_allowed_downgrade() {
        // A downgrade the caller allows (or defers to the version
        // validator) is skipped by the scoped run judging with
        // the caller's options, never refused a second time.
        let (local, target) = release_pair(
            "1.0",
            "1.1",
            "- Update to 1.0.\n  * Fix the crash when opening an empty file.\n",
            "- Update to 1.1.\n  * Fix the crash when opening an empty file.\n",
        );
        for (downgrade_allowed, downgrade_deferred) in [(true, false), (false, true)] {
            let options = ValidateOptions {
                entries: 1,
                expected_author: Some("Tomas Chvatal <tomas.chvatal@gmail.com>"),
                downgrade_allowed,
                downgrade_deferred,
                ..Default::default()
            };
            assert_eq!(
                validate_changelog_snapshots(
                    &local,
                    Some(&target),
                    &options,
                    "1.0",
                    "foo.spec",
                    &ExpectedRefs::default()
                ),
                CheckOutcome::Pass,
                "allowed={downgrade_allowed} deferred={downgrade_deferred}"
            );
        }
    }

    #[test]
    fn validate_changelog_snapshots_fails_when_the_rewritten_entry_drops_a_claimed_cve() {
        // The snapshot checks received no claimed CVEs, so a rewritten
        // branch entry missing one claimed id passed even when the
        // older history still contained it. The expected-refs
        // completeness half judges the submission's newest entry
        // only — a mention in frozen history never satisfies it.
        let (local, target) = release_pair(
            "1.1",
            "1.0",
            "- Update to 1.1.\n  * Fix the crash when opening an empty file.\n",
            "- Update to 1.0.\n  * Fix CVE-2026-12345.\n",
        );
        let options = ValidateOptions {
            entries: 1,
            expected_author: Some("Tomas Chvatal <tomas.chvatal@gmail.com>"),
            ..Default::default()
        };
        let expected_cves: BTreeSet<String> = ["CVE-2026-12345".to_string()].into_iter().collect();
        let expected = ExpectedRefs {
            cves: Some(&expected_cves),
            bugs: None,
        };
        match validate_changelog_snapshots(
            &local,
            Some(&target),
            &options,
            "1.1",
            "foo.spec",
            &expected,
        ) {
            CheckOutcome::Fail { reason } => {
                assert!(
                    reason.contains("do not mention expected CVE-2026-12345"),
                    "fail names the missing claimed CVE: {reason}"
                );
            }
            other => panic!("expected Fail on the dropped claimed CVE, got {other:?}"),
        }
    }

    #[test]
    fn validate_changelog_snapshots_passes_when_the_rewritten_entry_names_the_claimed_cve() {
        // The same submission with the claimed CVE cited in the
        // rewritten entry passes: the completeness half is
        // satisfied by the submission's own entry.
        let (local, target) = release_pair(
            "1.1",
            "1.0",
            "- Update to 1.1.\n  * Fix CVE-2026-12345.\n",
            "- Update to 1.0.\n  * Fix the crash when opening an empty file.\n",
        );
        let options = ValidateOptions {
            entries: 1,
            expected_author: Some("Tomas Chvatal <tomas.chvatal@gmail.com>"),
            ..Default::default()
        };
        let expected_cves: BTreeSet<String> = ["CVE-2026-12345".to_string()].into_iter().collect();
        let expected = ExpectedRefs {
            cves: Some(&expected_cves),
            bugs: None,
        };
        assert_eq!(
            validate_changelog_snapshots(
                &local,
                Some(&target),
                &options,
                "1.1",
                "foo.spec",
                &expected,
            ),
            CheckOutcome::Pass
        );
    }

    #[test]
    fn validate_changelog_snapshots_fails_a_claimed_cve_only_in_history_without_a_target() {
        // The Gitea arm with no base `.changes` reads targetless:
        // a claimed CVE mentioned only in an older entry still
        // refuses — the searched set is the newest entry, never
        // the whole history.
        let (local, _target) = release_pair(
            "1.1",
            "1.0",
            "- Update to 1.1.\n  * Fix the crash when opening an empty file.\n",
            "- Update to 1.0.\n  * Fix CVE-2026-12345.\n",
        );
        let options = ValidateOptions {
            entries: 1,
            expected_author: Some("Tomas Chvatal <tomas.chvatal@gmail.com>"),
            ..Default::default()
        };
        let expected_cves: BTreeSet<String> = ["CVE-2026-12345".to_string()].into_iter().collect();
        let expected = ExpectedRefs {
            cves: Some(&expected_cves),
            bugs: None,
        };
        match validate_changelog_snapshots(&local, None, &options, "1.1", "foo.spec", &expected) {
            CheckOutcome::Fail { reason } => {
                assert!(
                    reason.contains("do not mention expected CVE-2026-12345"),
                    "fail names the missing claimed CVE: {reason}"
                );
            }
            other => panic!("expected Fail on the history-only CVE, got {other:?}"),
        }
    }

    /// A `.changes` pair for the upstream-releases sub-cases the
    /// scoped validator judges with no release list: the target
    /// carries one entry over `target_version`, the local tree
    /// adds one well-formed head entry over it. The local spec
    /// carries `local_version`.
    fn release_pair(
        local_version: &str,
        target_version: &str,
        new_body: &str,
        target_body: &str,
    ) -> (PackageSnapshot, PackageSnapshot) {
        let sep = "-".repeat(67);
        // The body carries its own trailing newline: a second
        // one would leave a trailing blank line at end of file,
        // a format finding outside the submission's scope.
        let target_changes = format!(
            "{sep}\n\
             Mon Dec 21 00:00:00 UTC 2009 - Tomas Chvatal <tomas.chvatal@gmail.com>\n\
             \n\
             {target_body}"
        );
        let local_changes = format!(
            "{sep}\n\
             Sun Dec  6 12:00:00 UTC 2026 - Tomas Chvatal <tomas.chvatal@gmail.com>\n\
             \n\
             {new_body}\n\
             \n\
             {target_changes}"
        );
        let spec = |version: &str| {
            format!(
                "Name:           foo\n\
                 Version:        {version}\n\
                 Release:        0\n\
                 Summary:        Foo test package\n\
                 License:        MIT\n\
                 Source0:        foo-{version}.tar.gz\n\
                 \n\
                 %description\n\
                 Foo test package.\n\
                 \n\
                 %changelog\n"
            )
        };
        let mut local_files = BTreeMap::new();
        local_files.insert("foo.spec".to_string(), spec(local_version));
        local_files.insert("foo.changes".to_string(), local_changes);
        let mut target_files = BTreeMap::new();
        target_files.insert("foo.spec".to_string(), spec(target_version));
        target_files.insert("foo.changes".to_string(), target_changes);
        (
            PackageSnapshot { files: local_files },
            PackageSnapshot {
                files: target_files,
            },
        )
    }

    #[test]
    fn validate_changelog_snapshots_counts_a_downgrade_once() {
        // The scoped run judges the downgrade with no release
        // list (geectl's check_release_range fires OLDER whenever
        // the new version is older than the target's): one
        // defect, one finding.
        let (local, target) = release_pair(
            "1.0",
            "1.1",
            "- Update to 1.0.\n  * Fix the crash when opening an empty file.\n",
            "- Update to 1.1.\n  * Fix the crash when opening an empty file.\n",
        );
        let options = ValidateOptions {
            entries: 1,
            expected_author: Some("Tomas Chvatal <tomas.chvatal@gmail.com>"),
            ..Default::default()
        };
        match validate_changelog_snapshots(
            &local,
            Some(&target),
            &options,
            "1.0",
            "foo.spec",
            &ExpectedRefs::default(),
        ) {
            CheckOutcome::Fail { reason } => {
                assert!(
                    reason.starts_with("upstream-releases (1 finding):"),
                    "one defect, one finding: {reason}"
                );
            }
            other => panic!("expected Fail on the downgrade, got {other:?}"),
        }
    }

    #[test]
    fn validate_changelog_snapshots_counts_a_repeated_version_once() {
        // Same shape for REPEATED: the new entries describe 1.0
        // and the target's .changes already does, so the scoped
        // run fires it once with no release list.
        let (local, target) = release_pair(
            "1.1",
            "1.0",
            "- 1.0: fix the crash.\n",
            "- 1.0: first upload.\n",
        );
        let options = ValidateOptions {
            entries: 1,
            expected_author: Some("Tomas Chvatal <tomas.chvatal@gmail.com>"),
            ..Default::default()
        };
        match validate_changelog_snapshots(
            &local,
            Some(&target),
            &options,
            "1.1",
            "foo.spec",
            &ExpectedRefs::default(),
        ) {
            CheckOutcome::Fail { reason } => {
                assert!(
                    reason.starts_with("upstream-releases (1 finding):"),
                    "one defect, one finding: {reason}"
                );
            }
            other => panic!("expected Fail on the repeated version, got {other:?}"),
        }
    }

    #[test]
    fn validate_changelog_fails_an_unmentioned_patch() {
        let (local_dir, target_dir) = changelog_pair(false);
        let target = ChangelogTarget::Snapshot(
            PackageSnapshot::from_dir(&target_dir).expect("target snapshot"),
        );
        match validate_changelog(&local_dir, &target, validate_options()) {
            CheckOutcome::Fail { reason } => {
                // V4 is the only finding: the reason names the
                // rule and the count, so a second rule firing on
                // this fixture would fail the test, not hide
                // behind the V4 mention.
                assert!(
                    reason.starts_with("patches-mentioned-in-changelog (1 finding):"),
                    "V4 is the only finding: {reason}"
                );
                // The skipped rules are named too, sorted like the
                // Note detail: the fixture supplies neither releases
                // nor an identity, and no clock, so all three skip.
                assert!(
                    reason.contains(
                        "; skipped entry-author-matches-submitter, future-entry-date, upstream-releases"
                    ),
                    "Fail names the skipped rules: {reason}"
                );
            }
            other => panic!("expected Fail on the unmentioned patch, got {other:?}"),
        }
        let _ = std::fs::remove_dir_all(&local_dir);
        let _ = std::fs::remove_dir_all(&target_dir);
    }

    #[test]
    fn validate_changelog_is_unknown_without_a_target() {
        // No target means the V4 rule cannot be judged: the leaf
        // would pass with the target-relative rules skipped, so
        // the check reads UNKNOWN here instead — never
        // targetless-green.
        let (local_dir, target_dir) = changelog_pair(true);
        let target = ChangelogTarget::Unresolved {
            reason: "no OBS target resolves for this tree".to_string(),
        };
        match validate_changelog(&local_dir, &target, validate_options()) {
            CheckOutcome::Unknown { reason } => {
                assert!(
                    reason.contains("no resolvable changelog target"),
                    "unknown names the missing target: {reason}"
                );
            }
            other => panic!("expected Unknown without a target, got {other:?}"),
        }
        let _ = std::fs::remove_dir_all(&local_dir);
        let _ = std::fs::remove_dir_all(&target_dir);
    }

    #[test]
    fn validate_changelog_is_unknown_for_an_unreadable_directory() {
        let missing = crate::test_support::test_tmp_root()
            .join(format!("freshcrab-gate-missing-{}", std::process::id()));
        // The test proves the unreadable case only when the
        // directory is actually absent: a leftover from an
        // earlier run would make from_dir succeed.
        let _ = std::fs::remove_dir_all(&missing);
        assert!(!missing.exists(), "missing fixture dir must not exist");
        let target = ChangelogTarget::Snapshot(PackageSnapshot::default());
        match validate_changelog(&missing, &target, validate_options()) {
            CheckOutcome::Unknown { reason } => {
                assert!(
                    reason.contains("cannot read the package directory"),
                    "unknown names the unreadable directory: {reason}"
                );
            }
            other => panic!("expected Unknown for an unreadable directory, got {other:?}"),
        }
    }

    #[test]
    fn pool_route_opens_updates_or_refuses() {
        let base = PoolGateInput {
            tree: "abc123".to_string(),
            base: "leap-16.0".to_string(),
            build_green: true,
            review_pass: true,
            provenance: EvidenceProvenance::Attested,
            own_open_pr_on_base: false,
            refusals: vec![],
        };
        assert_eq!(pool_route(&base), PoolRoute::Open);
        let update = PoolGateInput {
            own_open_pr_on_base: true,
            ..base.clone()
        };
        assert_eq!(pool_route(&update), PoolRoute::Update);
        let not_ready = PoolGateInput {
            review_pass: false,
            ..base.clone()
        };
        assert_eq!(
            pool_route(&not_ready),
            PoolRoute::NotReady {
                build_green: true,
                review_pass: false
            }
        );
        let refused = PoolGateInput {
            refusals: vec![PoolRefusal::DirtyWorktree],
            ..base.clone()
        };
        assert_eq!(
            pool_route(&refused),
            PoolRoute::Refused {
                reasons: vec![PoolRefusal::DirtyWorktree]
            }
        );
        // An empty tree or base proves nothing: the route fails
        // closed to NotReady even with GREEN build + PASS review.
        let empty_tree = PoolGateInput {
            tree: String::new(),
            ..base.clone()
        };
        assert_eq!(
            pool_route(&empty_tree),
            PoolRoute::NotReady {
                build_green: true,
                review_pass: true
            }
        );
        let empty_base = PoolGateInput {
            base: String::new(),
            ..base.clone()
        };
        assert_eq!(
            pool_route(&empty_base),
            PoolRoute::NotReady {
                build_green: true,
                review_pass: true
            }
        );
    }

    #[test]
    fn pool_refusal_strings_are_pinned() {
        // The refusal strings are what the gate reports to a
        // human; pin every one so a reword is a deliberate edit.
        let cases = [
            (PoolRefusal::DirtyWorktree, "dirty worktree"),
            (PoolRefusal::DetachedHead, "detached HEAD"),
            (PoolRefusal::UnsmudgedLfs, "unsmudged LFS"),
            (PoolRefusal::CloneUnderTmp, "clone under /tmp"),
            (
                PoolRefusal::HeadNotOnBase,
                "HEAD not on top of origin/<base>",
            ),
            (
                PoolRefusal::HeadStackedOnMultiplePrs,
                "HEAD stacked on more than one of your open PRs",
            ),
            (
                PoolRefusal::HostArchNotBuilt,
                "host arch the PR project does not build",
            ),
            (
                PoolRefusal::OtherOpenPrOnBase,
                "someone else's open PR on the base",
            ),
            (
                PoolRefusal::TwoOwnOpenPrs,
                "two of your open PRs on the base",
            ),
        ];
        for (refusal, text) in cases {
            assert_eq!(refusal.as_str(), text);
        }
    }

    #[test]
    fn pool_stamp_key_is_tree_plus_base() {
        assert_eq!(pool_stamp_key("abc123", "leap-16.0"), "abc123-leap-16.0");
    }

    #[test]
    fn pool_gate_input_carries_its_stamp_key() {
        let input = PoolGateInput {
            tree: "abc123".to_string(),
            base: "leap-16.0".to_string(),
            build_green: true,
            review_pass: true,
            provenance: EvidenceProvenance::Attested,
            own_open_pr_on_base: false,
            refusals: vec![],
        };
        assert_eq!(input.stamp_key(), "abc123-leap-16.0");
    }

    fn test_queue() -> Queue {
        // A process-wide counter (not just the clock) makes the
        // path unique: parallel tests can otherwise share a
        // nanosecond and collide on the same queue file.
        use std::sync::atomic::{AtomicU64, Ordering};
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let n = COUNTER.fetch_add(1, Ordering::SeqCst);
        let path = format!(
            "{}/freshcrab-gate-test-queue-{}-{n}.json",
            crate::test_support::test_tmp_root().display(),
            std::process::id()
        );
        Queue::open(&path).expect("test queue")
    }

    fn stamped_entry() -> QueueEntry {
        use crate::queue::UpdateKind;
        use crate::target::Target;
        let mut entry = QueueEntry::new(
            "foo",
            "1.0",
            "1.1",
            "repology",
            &Target::Factory,
            UpdateKind::Routine,
        );
        assert!(entry.record_gate_green_stamped(
            gate_files(),
            crate::provenance::EvidenceProvenance::Attested,
            crate::test_support::attested_gate_checks()
        ));
        entry
    }

    fn stamp_tree(entry: &QueueEntry) -> String {
        entry
            .gate_stamp
            .as_ref()
            .expect("stamped entry")
            .tree
            .clone()
    }

    #[test]
    fn pool_gate_input_is_none_without_a_stamp() {
        use crate::queue::UpdateKind;
        use crate::target::Target;
        let queue = test_queue();
        let entry = QueueEntry::new(
            "foo",
            "1.0",
            "1.1",
            "repology",
            &Target::Factory,
            UpdateKind::Routine,
        );
        assert!(pool_gate_input(&queue, &entry, "slfo-1.2", false).is_none());
    }

    #[test]
    fn pool_gate_input_is_none_without_a_pool_stamp() {
        // A gate stamp alone proves nothing for the route: the
        // verdicts come from the pool-stamp record, and with no
        // record for this tree and base the input is None.
        let queue = test_queue();
        let entry = stamped_entry();
        assert!(pool_gate_input(&queue, &entry, "slfo-1.2", false).is_none());
    }

    #[test]
    fn pool_gate_input_reads_verdicts_from_the_pool_stamp() {
        let mut queue = test_queue();
        let dry = DryRun::new(false);
        let mut entry = stamped_entry();
        // A fresh stamp carries neither sub-record: binding it
        // records both halves false, and the route reads NotReady.
        assert!(record_pool_stamp_from_gate(
            &mut queue, &entry, "slfo-1.2", &dry
        ));
        let input = pool_gate_input(&queue, &entry, "slfo-1.2", false).expect("bound stamp");
        assert_eq!(input.tree, stamp_tree(&entry));
        assert_eq!(input.base, "slfo-1.2");
        assert!(!input.build_green);
        assert!(!input.review_pass);
        // The build sub-record proves the build half only.
        assert!(
            entry.record_gate_build_stamped("log", crate::provenance::EvidenceProvenance::Attested)
        );
        assert!(record_pool_stamp_from_gate(
            &mut queue, &entry, "slfo-1.2", &dry
        ));
        let input = pool_gate_input(&queue, &entry, "slfo-1.2", false).expect("bound stamp");
        assert!(input.build_green);
        assert!(!input.review_pass);
        // The review PASS proves the review half.
        let tree = stamp_tree(&entry);
        assert!(entry.record_gate_review_stamped(
            &tree[..12],
            &"e".repeat(64),
            crate::provenance::EvidenceProvenance::Attested
        ));
        assert!(record_pool_stamp_from_gate(
            &mut queue, &entry, "slfo-1.2", &dry
        ));
        let input = pool_gate_input(&queue, &entry, "slfo-1.2", false).expect("bound stamp");
        assert!(input.build_green);
        assert!(input.review_pass);
        assert_eq!(pool_route(&input), PoolRoute::Open);
        // The own-open-PR flag rides through: with one open the
        // same proven tree updates instead of opening.
        let input = pool_gate_input(&queue, &entry, "slfo-1.2", true).expect("bound stamp");
        assert_eq!(pool_route(&input), PoolRoute::Update);
        // A stamp bound to one base does not authorize another:
        // the record for (tree, leap-16.0) is a different key,
        // and none was ever bound for it.
        assert!(pool_gate_input(&queue, &entry, "leap-16.0", false).is_none());
    }

    #[test]
    fn pool_gate_input_reads_an_invalid_build_kind_as_not_green() {
        // A build kind outside log/obs — e.g. hand-edited into the
        // store before record_gate_build refused it — binds as
        // not-green, never as proof.
        let mut queue = test_queue();
        let dry = DryRun::new(false);
        let mut entry = stamped_entry();
        assert!(
            entry.record_gate_build_stamped("log", crate::provenance::EvidenceProvenance::Attested)
        );
        entry
            .gate_stamp
            .as_mut()
            .unwrap()
            .build
            .as_mut()
            .unwrap()
            .kind = "bogus".to_string();
        let tree = stamp_tree(&entry);
        assert!(entry.record_gate_review_stamped(
            &tree[..12],
            &"e".repeat(64),
            crate::provenance::EvidenceProvenance::Attested
        ));
        assert!(record_pool_stamp_from_gate(
            &mut queue, &entry, "slfo-1.2", &dry
        ));
        let input = pool_gate_input(&queue, &entry, "slfo-1.2", false).expect("bound stamp");
        assert!(!input.build_green);
        assert!(input.review_pass);
    }

    #[test]
    fn pool_gate_input_keeps_a_carried_build_and_drops_the_review() {
        // A .changes-only diff carries the build to the new tree
        // but never the review: the carried build still proves
        // the build half, and the review half stays unproven
        // until a review is recorded for the new tree.
        let mut queue = test_queue();
        let dry = DryRun::new(false);
        let mut entry = stamped_entry();
        assert!(
            entry.record_gate_build_stamped("log", crate::provenance::EvidenceProvenance::Attested)
        );
        let old_tree = stamp_tree(&entry);
        assert!(entry.record_gate_review_stamped(
            &old_tree[..12],
            &"e".repeat(64),
            crate::provenance::EvidenceProvenance::Attested
        ));
        let mut changed = gate_files();
        changed.insert("foo.changes".to_string(), "d".repeat(32));
        assert!(entry.record_gate_green_stamped(
            changed,
            crate::provenance::EvidenceProvenance::Attested,
            crate::test_support::attested_gate_checks()
        ));
        let new_tree = stamp_tree(&entry);
        assert_ne!(new_tree, old_tree);
        assert!(record_pool_stamp_from_gate(
            &mut queue, &entry, "slfo-1.2", &dry
        ));
        let input = pool_gate_input(&queue, &entry, "slfo-1.2", false).expect("bound stamp");
        assert!(input.build_green, "carried build proves the build half");
        assert!(!input.review_pass, "review is never carried");
        assert!(entry.record_gate_review_stamped(
            &new_tree[..12],
            &"e".repeat(64),
            crate::provenance::EvidenceProvenance::Attested
        ));
        assert!(record_pool_stamp_from_gate(
            &mut queue, &entry, "slfo-1.2", &dry
        ));
        let input = pool_gate_input(&queue, &entry, "slfo-1.2", false).expect("bound stamp");
        assert!(input.build_green);
        assert!(input.review_pass);
        assert_eq!(pool_route(&input), PoolRoute::Open);
    }

    #[test]
    fn daemon_gate_source_policy_refusals_redden_the_source_leg() {
        // A server-side _service mode, a stray generated file,
        // and a Name naming another package each Fail the
        // source leg on daemon evidence.
        let (mut listing, mut local) = clean_listing_and_snapshot();
        listing.insert("_service".to_string(), "d".repeat(32));
        local.files.insert(
            "_service".to_string(),
            "<services><service name=\"tar_scm\"/></services>".to_string(),
        );
        let run = evaluate_gate(daemon_gate_outcomes(
            daemon_evidence(
                &listing,
                Some(&local),
                CheckOutcome::Pass,
                CheckOutcome::Pass,
            ),
            &daemon_go_leg(),
            &spec_notices_leg(),
        ));
        assert!(run.failed_checks().contains(&"source_validator"), "{run:?}");

        let (mut listing, local) = clean_listing_and_snapshot();
        listing.insert(
            "_service:tar_scm:foo-2.0.tar.gz".to_string(),
            "d".repeat(32),
        );
        let run = evaluate_gate(daemon_gate_outcomes(
            daemon_evidence(
                &listing,
                Some(&local),
                CheckOutcome::Pass,
                CheckOutcome::Pass,
            ),
            &daemon_go_leg(),
            &spec_notices_leg(),
        ));
        assert!(run.failed_checks().contains(&"source_validator"), "{run:?}");

        let (listing, mut local) = clean_listing_and_snapshot();
        local.files.insert(
            "foo.spec".to_string(),
            "Name: bar\nVersion: 2.0\nSource0: foo-2.0.tar.gz\n".to_string(),
        );
        let run = evaluate_gate(daemon_gate_outcomes(
            daemon_evidence(
                &listing,
                Some(&local),
                CheckOutcome::Pass,
                CheckOutcome::Pass,
            ),
            &daemon_go_leg(),
            &spec_notices_leg(),
        ));
        assert!(run.failed_checks().contains(&"source_validator"), "{run:?}");
    }

    #[test]
    fn daemon_gate_unmentioned_file_reddens_the_source_leg() {
        // The unmentioned-file rule is the source-files
        // validator's: a committed file no Source:/Patch:
        // entry names Fails beside the policy judge.
        let (mut listing, local) = clean_listing_and_snapshot();
        listing.insert("stray.patch".to_string(), "d".repeat(32));
        let run = evaluate_gate(daemon_gate_outcomes(
            daemon_evidence(
                &listing,
                Some(&local),
                CheckOutcome::Pass,
                CheckOutcome::Pass,
            ),
            &daemon_go_leg(),
            &spec_notices_leg(),
        ));
        assert!(run.failed_checks().contains(&"source_validator"), "{run:?}");
    }

    #[test]
    fn daemon_gate_patch_not_applied_and_spec_shape_redden_the_source_leg() {
        // Upstream 30-patches-applied and 50-spec-version /
        // 80-rust-packaging, as geectl typed validators: a
        // defined-but-unapplied patch, a dashed Version, and
        // BuildRequires: rust-packaging each Fail the source
        // leg on daemon evidence, not only at filing.
        for (spec, extra) in [
            (
                "Name: foo\nVersion: 2.0\nSource0: foo-2.0.tar.gz\nPatch0: fix.patch\n%prep\n%autosetup -N\n",
                Some("fix.patch"),
            ),
            ("Name: foo\nVersion: 2.0-1\nSource0: foo-2.0.tar.gz\n", None),
            (
                "Name: foo\nVersion: 2.0\nSource0: foo-2.0.tar.gz\nBuildRequires: rust-packaging\n",
                None,
            ),
        ] {
            let (mut listing, mut local) = clean_listing_and_snapshot();
            if let Some(extra) = extra {
                listing.insert(extra.to_string(), "d".repeat(32));
            }
            local.files.insert("foo.spec".to_string(), spec.to_string());
            let run = evaluate_gate(daemon_gate_outcomes(
                daemon_evidence(
                    &listing,
                    Some(&local),
                    CheckOutcome::Pass,
                    CheckOutcome::Pass,
                ),
                &daemon_go_leg(),
                &spec_notices_leg(),
            ));
            assert!(
                run.failed_checks().contains(&"source_validator"),
                "{spec}: {run:?}"
            );
        }
    }

    /// A downloader answering every URL with one canned md5.
    struct CannedDownloader(String);

    impl geectl::local_build::UrlDownloader for CannedDownloader {
        fn download_urls(
            &self,
            _workdir: &std::path::Path,
            urls: &[String],
        ) -> Result<
            Vec<geectl::local_build::ServiceUrlOutcome>,
            opensuse_source_validator::error::Error,
        > {
            Ok(urls
                .iter()
                .map(|_| geectl::local_build::ServiceUrlOutcome::Downloaded {
                    md5: self.0.clone(),
                    size: 1,
                })
                .collect())
        }
    }

    fn url_listing_and_snapshot() -> (BTreeMap<String, String>, PackageSnapshot) {
        let spec = "Name: foo\nVersion: 2.0\nSource0: https://example.com/foo-2.0.tar.gz\n";
        let listing = BTreeMap::from([
            ("foo.spec".to_string(), "a".repeat(32)),
            ("foo.changes".to_string(), "b".repeat(32)),
            ("foo-2.0.tar.gz".to_string(), "c".repeat(32)),
        ]);
        let local = PackageSnapshot {
            files: BTreeMap::from([
                ("foo.spec".to_string(), spec.to_string()),
                ("foo.changes".to_string(), "entry".to_string()),
            ]),
        };
        (listing, local)
    }

    #[test]
    fn daemon_gate_spec_less_service_mode_refuses() {
        // A kiwi/Dockerfile/mkosi package carries no spec,
        // but its service rules still judge: a server-side
        // mode is Fail, not Unknown-with-no-spec.
        let listing = BTreeMap::from([
            ("_service".to_string(), "a".repeat(32)),
            ("config.kiwi".to_string(), "b".repeat(32)),
        ]);
        let local = PackageSnapshot {
            files: BTreeMap::from([(
                "_service".to_string(),
                "<services><service name=\"tar_scm\"/></services>".to_string(),
            )]),
        };
        let evidence = daemon_evidence(
            &listing,
            Some(&local),
            CheckOutcome::Pass,
            CheckOutcome::Pass,
        );
        let outcome = source_validator_outcome(&evidence);
        assert!(
            matches!(outcome, CheckOutcome::Fail { ref reason } if reason.contains("service-mode-not-allowed")),
            "{outcome:?}"
        );
    }

    #[test]
    fn daemon_adversarial_outcome_replaces_the_placeholder_entry() {
        // Outcomes computed once with the pending placeholder,
        // the decided grader leg replacing that one entry, are
        // the outcomes a single computation with the final leg
        // produces — sibling guard included: a sibling filing's
        // grader GO reads Unknown with no digest, its NO-GO
        // stays Fail.
        let (listing, local) = clean_listing_and_snapshot();
        let placeholder = LegEvidence::grader_unavailable("daemon grader pending".to_string());
        let mut outcomes = daemon_gate_outcomes(
            daemon_evidence(
                &listing,
                Some(&local),
                CheckOutcome::Pass,
                CheckOutcome::Pass,
            ),
            &placeholder,
            &spec_notices_leg(),
        );
        let slot = outcomes
            .iter_mut()
            .find(|outcome| outcome.check == GateCheck::AdversarialAudit)
            .unwrap();
        *slot = daemon_adversarial_outcome(&daemon_go_leg(), &[]);
        assert_eq!(
            outcomes,
            daemon_gate_outcomes(
                daemon_evidence(
                    &listing,
                    Some(&local),
                    CheckOutcome::Pass,
                    CheckOutcome::Pass,
                ),
                &daemon_go_leg(),
                &spec_notices_leg(),
            )
        );
        let siblings = vec!["bar".to_string()];
        let go = daemon_adversarial_outcome(&daemon_go_leg(), &siblings);
        assert!(
            matches!(&go.outcome, CheckOutcome::Unknown { reason } if reason.contains("bar")),
            "{go:?}"
        );
        assert_eq!(go.evidence_digest, None);
        let no_go = daemon_adversarial_outcome(
            &LegEvidence::daemon_no_go("e".repeat(64), "finding".to_string()),
            &siblings,
        );
        assert!(no_go.outcome.is_fail(), "{no_go:?}");
    }

    #[test]
    fn daemon_gate_url_enforce_judges_the_download() {
        let (listing, local) = url_listing_and_snapshot();
        // No downloader: the pending download is unjudged and
        // the leg reads Unknown, never a silent Pass.
        let outcomes = daemon_gate_outcomes(
            daemon_evidence(
                &listing,
                Some(&local),
                CheckOutcome::Pass,
                CheckOutcome::Pass,
            ),
            &daemon_go_leg(),
            &spec_notices_leg(),
        );
        let source = outcomes
            .iter()
            .find(|outcome| outcome.check == GateCheck::SourceValidator)
            .unwrap();
        assert!(
            matches!(&source.outcome, CheckOutcome::Unknown { reason } if reason.contains("URL enforce")),
            "{source:?}"
        );
        // A download matching the committed md5 passes; a
        // differing download refuses.
        for (md5, passes) in [("c".repeat(32), true), ("d".repeat(32), false)] {
            let downloader = CannedDownloader(md5);
            let mut evidence = daemon_evidence(
                &listing,
                Some(&local),
                CheckOutcome::Pass,
                CheckOutcome::Pass,
            );
            evidence.url_downloader = Some(&downloader);
            let outcomes = daemon_gate_outcomes(evidence, &daemon_go_leg(), &spec_notices_leg());
            let source = outcomes
                .iter()
                .find(|outcome| outcome.check == GateCheck::SourceValidator)
                .unwrap();
            if passes {
                assert_eq!(source.outcome, CheckOutcome::Pass, "{source:?}");
            } else {
                assert!(source.outcome.is_fail(), "{source:?}");
            }
        }
        // A pure skip passes with no downloader: a non-http(s)
        // source needs no download, so its skip is the
        // validator's judged contract, not an unjudged
        // comparison. Only a pending download (above) or an
        // unrecognised skip reason reads Unknown.
        let (listing, mut local) = url_listing_and_snapshot();
        local.files.insert(
            "foo.spec".to_string(),
            "Name: foo\nVersion: 2.0\nSource0: ftp://example.com/foo-2.0.tar.gz\n".to_string(),
        );
        let outcomes = daemon_gate_outcomes(
            daemon_evidence(
                &listing,
                Some(&local),
                CheckOutcome::Pass,
                CheckOutcome::Pass,
            ),
            &daemon_go_leg(),
            &spec_notices_leg(),
        );
        let source = outcomes
            .iter()
            .find(|outcome| outcome.check == GateCheck::SourceValidator)
            .unwrap();
        assert_eq!(source.outcome, CheckOutcome::Pass, "{source:?}");
        // A download past the size cap never proved the
        // comparison: Unknown, not a warning-only Pass.
        let (listing, local) = url_listing_and_snapshot();
        let downloader = &crate::source_policy::TOO_LARGE_URL_DOWNLOADER;
        let mut evidence = daemon_evidence(
            &listing,
            Some(&local),
            CheckOutcome::Pass,
            CheckOutcome::Pass,
        );
        evidence.url_downloader = Some(downloader);
        let outcomes = daemon_gate_outcomes(evidence, &daemon_go_leg(), &spec_notices_leg());
        let source = outcomes
            .iter()
            .find(|outcome| outcome.check == GateCheck::SourceValidator)
            .unwrap();
        assert!(
            matches!(&source.outcome, CheckOutcome::Unknown { reason } if reason.contains("size cap")),
            "{source:?}"
        );
    }
}
