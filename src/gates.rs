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
//! or Unknown on a red-able leg would read UNJUDGED and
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
//! modes, stray generated files; the registry remainder
//! rules beside it)
//! and the URL enforce comparison, runs the pinned
//! spec-cleaner over every spec,
//! reads OBS build state for `rpmspec`/`prep`/`build-summary`,
//! and proves `branch-attestation` by the branch tree it read
//! itself. The `adversarial-audit` leg is the daemon-run grader
//! (see `crate::grader`): a separate container the daemon spawns
//! over the exact checked tree, its verdict bound to the tree,
//! pin identity, listing and staged snapshots by an evidence
//! digest — a worker-attested GO never proves it, and an
//! unavailable grader leaves the leg UNJUDGED. The
//! `spec-notices` leg is likewise daemon-proven: the daemon
//! downloads the built RPMs from the judged build cells and
//! runs the pinned rpmcrab itself over them plus the branch
//! specs from the verified snapshot, digested over the exact
//! tree and the RPM bytes. The executor's reported counters
//! prove nothing here — a fabricated clean claim stamps
//! nothing — and an unavailable download or tool leaves the
//! leg UNJUDGED, never an attested fallback.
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
//! daemon spec-cleaner container over every spec in the snapshot, and the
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
//! tool unavailable) surfaces as "unjudged" and is never read
//! as proven. Only a run in which every
//! red-able check passed is GREEN: a red-able check that ends
//! Unknown, Skipped, or Note — or that the run never recorded at
//! all — leaves the run UNJUDGED, just as `gate.sh` reddens a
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
//! stamp's exact tree, keyed by `pool_stamp_key` over that tree
//! and the filed base. A `true` not read from the store record is
//! caller misuse (see `PoolGateInput`). With no record for the
//! tree and base, the route has no proof and reads NotReady — the
//! gate stamp alone never authorizes a filing.

use crate::config::DowngradeOverride;
use crate::downgrade_policy::judge_downgrade;
#[cfg(test)]
use crate::dry_run::DryRun;
use crate::factory::parse_spec_version;
use crate::notify::strip_newlines;
use crate::provenance::EvidenceProvenance;
#[cfg(test)]
use crate::queue::Queue;
use crate::queue::{GateCheckProvenance, QueueEntry, StampIdentity};
use crate::scope::ValidationContext;
use crate::signing_delta::{SigningState, judge_signing_delta};
use crate::source_policy::{ListingCommitted, ListingKind, judge_source_policy_guarded};
#[cfg(test)]
use crate::validate::{ARTIFACT_WRAPPER_SUFFIXES, PREBUILT_BINARY_SUFFIXES};
use crate::validate::{
    ListingMetadata, generated_plain_name, has_suffix_ignore_case, is_prebuilt_binary_artifact,
    listing_metadata,
};
use crate::waits::{BuildMatrix, SettledBuildState, settled_build_state};
#[cfg(test)]
use geectl::changelog::validate::ValidationReport;
use geectl::changelog::validate::{ExpectedRefs, Rule};
use geectl::changelog::{PackageSnapshot, ValidateOptions};
use geectl::local_build::UrlDownloader;
use geectl::validators::{
    BaselibsValidator, ByteContentValidator, ChangelogInputs, ChangelogValidator,
    CopyrightHolderValidator, EffectivePackage, ForbiddenFilesPathsValidator, NameTargetValidator,
    PatchesAppliedValidator, RustServiceValidator, ServiceListingKind, ServicePolicy, Severity,
    SourceFilesValidator, SourceUrlValidator, SourceValidator, SpecShapeValidator,
    StaleChangesValidator, ValidationCtx, generated_service_entry, judge_service_listing,
    target_kind_for,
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
    /// UNJUDGED and block filing.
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

    /// No daemon rpmcrab run: UNJUDGED, never an attested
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

    /// No daemon grader verdict: UNJUDGED, never an attested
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
/// UNJUDGED instead of judging other bytes under this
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
/// nothing: the leg reads UNJUDGED naming why, and rpmcrab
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
    /// The run's report, or the reason the leg is
    /// unjudged on this host.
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
                "pinned rpmcrab (/usr/local/bin/rpmcrab) is absent on this host; off-image the leg is unjudged, never judged by an unpinned tool"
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

/// The fixed PATH the pinned rpmcrab exec runs with. Never
/// the daemon's inherited PATH. The daemon spec-cleaner
/// step pins no PATH here: its podman client takes the
/// scrubbed daemon PATH and the container takes the
/// image's.
#[cfg_attr(any(test, feature = "test-support"), allow(dead_code))]
const PINNED_RPMCRAB_PATH: &str = "/usr/local/bin:/usr/bin:/bin";

/// One rpmcrab run over `inputs`, judged by its JSON
/// report. Split from [`SystemRpmcrab`] so tests drive the
/// exec shape with a scripted tool. A nonzero exit carrying
/// a well-formed report is the tool's findings verdict
/// (exit 64 on errors, exit 3 on parse failures), judged
/// by the counters; any other exit, a malformed report, or
/// a report whose summary contradicts its counters is
/// unjudged.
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
        .env("PATH", PINNED_RPMCRAB_PATH)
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
/// contradictory is unjudged, never a clean run.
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
    // is unjudged, and any other exit is a tool failure,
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
/// inputs read Unknown (UNJUDGED) — never an attested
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
    /// No check failed, but at least one red-able check is
    /// unjudged — unknown, skipped, noted, or missing from the run —
    /// naming them: "unjudged on this host", never read as
    /// proven.
    Unjudged { unproven: Vec<GateCheck> },
}

impl GateVerdict {
    /// True only for GREEN. An Unjudged run is never GREEN,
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
            GateVerdict::Unjudged { .. } => "UNJUDGED",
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
    /// The checks that are unjudged, by name — the "unjudged
    /// on this host" list for the verdict line: the run's
    /// `Unjudged` checks, in check order (an empty list unless the
    /// verdict is UNJUDGED).
    pub fn unproven_checks(&self) -> Vec<&'static str> {
        match &self.verdict {
            GateVerdict::Unjudged { unproven } => {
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
/// all — leaves it UNJUDGED, naming the checks that are
/// unjudged. Notes, unknowns and skips on the three never-red
/// checks (`parse-surface`, `changes-range`, `abi-symbols`)
/// never redden a run and never
/// prove it. A duplicated check is malformed input — the run
/// records each check once, and the completeness check below reads
/// the first match, so a duplicated check would make the verdict
/// depend on which copy came first: divergent copies `[(Target,
/// Pass), (Target, Unknown)]` would read GREEN on an unproven
/// tree. The guard keys on the check alone, whatever the outcomes,
/// and fails closed to UNJUDGED, naming the duplicated checks,
/// never GREEN.
pub fn evaluate_gate(results: Vec<GateOutcome>) -> GateRun {
    // A duplicated check is malformed input, not two recordings:
    // fail closed before the Fail scan, so a duplicated check is
    // UNJUDGED even when the duplicated outcome is a Fail. The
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
            verdict: GateVerdict::Unjudged {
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
    // run that never recorded a check, is UNJUDGED, never GREEN.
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
            verdict: GateVerdict::Unjudged { unproven },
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
    /// The run left the stamp untouched: unjudged (never stamped
    /// GREEN, never deleted), or a GREEN run over a tree with
    /// nothing tracked.
    LeftUntouched,
}

/// Record a gate run against an entry, through the existing
/// `QueueEntry` stamp API. GREEN stamps the exact tree;
/// RED drops the stamp; UNJUDGED leaves it untouched — an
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
        GateVerdict::Unjudged { .. } => GateRecord::LeftUntouched,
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
///   run UNJUDGED, never GREEN: the CLI passes with skips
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
        // so the check is unjudged — Note, never Pass.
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
/// identity, release list, entry count and expected CVE/bug
/// references are all judged by that one run, and the daemon
/// merges no second changelog run into it and reimplements
/// none of the scoping. The one verdict the report defers is
/// the downgrade: with a base to compare against, the
/// upstream-releases OLDER finding defers to the version
/// validator, so this leg judges it through the consumer
/// policy over the validator's full-EVR judgement — a proven
/// downgrade fails here once, under `version-downgrade`,
/// unless the caller's options record it allowed (the
/// recorded-override decision the worker resolved), an
/// unjudgeable comparison reads Unknown, and a comparison
/// that never ran against a present target reads Unknown
/// too, never the whitelisted Pass below.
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
    let mut findings: Vec<(String, String)> = report
        .findings
        .iter()
        .map(|finding| {
            (
                finding.rule.id().to_string(),
                format!("{}:{}: {}", finding.file, finding.line, finding.message),
            )
        })
        .collect();
    // The deferred downgrade verdict, judged here: the
    // report's upstream-releases skip records the deferral,
    // and this leg is the version-validator consumer it
    // defers to. The caller's recorded allowance is the
    // only silent path past a proven downgrade, exactly as
    // it was past the OLDER finding.
    let downgrade = judge_downgrade(
        new_files.files(),
        base_files.as_ref().map(|files| files.files()),
        None,
        None,
        &[],
    );
    if !options.downgrade_allowed {
        findings.extend(
            downgrade
                .downgrades
                .iter()
                .map(|message| ("version-downgrade".to_string(), message.clone())),
        );
    }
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
    if !downgrade.unknowns.is_empty() {
        return CheckOutcome::Unknown {
            reason: downgrade.unknowns.join("; "),
        };
    }
    if target.is_some()
        && let Some(skipped) = &downgrade.skipped
    {
        return CheckOutcome::Unknown {
            reason: skipped.clone(),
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
        // skipped rule is unjudged, so the check is unjudged —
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
/// daemon spec-cleaner container run). The worker's claimed steps are not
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
    /// The branch package's expanded listing, `Some` only
    /// when the expanded read was binding-validated and
    /// the pin over it proved: the tree a linked or
    /// serviced branch actually submits, where the plain
    /// listing names `_link`/`_service` plus local
    /// overrides only. Every listing-judged leg judges
    /// these names when present (the effective listing);
    /// `None` beside a linked plain listing leaves both
    /// unjudged (Unknown), never judged partial. `None`
    /// for a package that does not float, whose plain
    /// listing is already the whole tree, and on the Gitea
    /// arm, whose git tree names every committed file.
    pub expanded_listing: Option<&'a BTreeMap<String, String>>,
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
    /// downgrade judgement judges against: the changelog
    /// target's project, or the Leap release project on the
    /// Gitea arm (whose pool base snapshot is the downgrade
    /// base). The judgement runs on every target kind, Factory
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
    /// The daemon spec-cleaner container outcome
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
    /// service output on the submit arm, committed files in
    /// the Gitea arm's git tree.
    pub listing_kind: ListingKind,
    /// Filing source packages beyond the branch package this
    /// evidence binds (a multi-package maintenance payload):
    /// their source, download, spec-cleaner, changelog,
    /// build and branch-tree legs were not daemon-computed
    /// and their trees are not stamp-bound, so every
    /// per-package leg reads Unknown naming them — the run
    /// stays UNJUDGED, never a proven GREEN over unjudged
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

impl<'a> DaemonGateEvidence<'a> {
    /// The listing every listing-judged leg judges: the
    /// proven expanded tree when present (what a linked
    /// or serviced branch submits), else the plain
    /// listing. Judging the plain `_link` plus overrides
    /// beside a proven expansion would let expanded-only
    /// files escape source-policy, registry, download,
    /// and unread-text legs while the SR submits them.
    pub fn effective_listing(&self) -> &'a BTreeMap<String, String> {
        self.expanded_listing.unwrap_or(self.listing)
    }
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
    let bytes = listing_bytes(listing, local, byte_files);
    if bytes.is_empty() {
        view
    } else {
        view.with_file_bytes(bytes)
    }
}

/// The byte view beside the name-and-content view: the byte
/// evidence, plus the `_service` and `baselibs.conf` text the
/// snapshot already read, as bytes for the registry rules
/// that judge them (`RustServiceValidator`,
/// `BaselibsValidator`). A `baselibs.conf` carried under
/// more than one entry supplies bytes only when every copy
/// was read identical; differing or unread copies withhold
/// them, so the baselibs rule reports skipped instead of
/// claiming one copy's references. A sole generated copy
/// supplies bytes only when its service is defined. An
/// unread `_service` or `baselibs.conf` likewise carries no
/// bytes and its rule reports skipped, never a pass.
fn listing_bytes(
    listing: &BTreeMap<String, String>,
    local: &PackageSnapshot,
    byte_files: Option<&BTreeMap<String, Vec<u8>>>,
) -> BTreeMap<String, Vec<u8>> {
    let mut bytes: BTreeMap<String, Vec<u8>> = byte_files
        .map(|bytes| {
            bytes
                .iter()
                .map(|(name, bytes)| (name.clone(), bytes.clone()))
                .collect()
        })
        .unwrap_or_default();
    if listing.contains_key("_service")
        && let Some(text) = local.files.get("_service")
    {
        bytes
            .entry("_service".to_string())
            .or_insert_with(|| text.clone().into_bytes());
    }
    let baselibs_copies: Vec<&String> = listing
        .keys()
        .filter(|name| generated_plain_name(name).unwrap_or(name.as_str()) == "baselibs.conf")
        .collect();
    // Every copy read with identical bytes is unambiguous,
    // plain or generated; differing or unread copies withhold
    // the bytes and the rule reports skipped. A sole generated
    // copy is effective only when its service is defined: an
    // unread or malformed `_service` leaves the defined set
    // unknown, so the generated copy claims no finding.
    let copy_texts: Vec<Option<&String>> = baselibs_copies
        .iter()
        .map(|copy| {
            local
                .files
                .get(copy.as_str())
                .or_else(|| local.files.get("baselibs.conf"))
        })
        .collect();
    let identical = copy_texts.len() > 1
        && copy_texts.iter().all(|text| text.is_some())
        && copy_texts.iter().all(|text| *text == copy_texts[0]);
    let sole_generated_defined = match baselibs_copies.as_slice() {
        [copy] => match generated_service_entry(copy) {
            None => true,
            Some((service, _)) => local.files.get("_service").is_some_and(|text| {
                judge_service_listing(
                    listing.keys().map(String::as_str),
                    Some(text.as_bytes()),
                    ServicePolicy::submission(ServiceListingKind::Obs),
                )
                .defined
                .is_some_and(|defined| defined.contains(service))
            }),
        },
        _ => false,
    };
    let identical_effective = identical
        && baselibs_copies.iter().any(|copy| {
            generated_service_entry(copy).is_none()
                || local.files.get("_service").is_some_and(|text| {
                    judge_service_listing(
                        listing.keys().map(String::as_str),
                        Some(text.as_bytes()),
                        ServicePolicy::submission(ServiceListingKind::Obs),
                    )
                    .defined
                    .is_some_and(|defined| {
                        generated_service_entry(copy)
                            .is_some_and(|(service, _)| defined.contains(service))
                    })
                })
        });
    if (identical_effective || sole_generated_defined)
        && let Some(Some(text)) = copy_texts.first()
    {
        bytes
            .entry("baselibs.conf".to_string())
            .or_insert_with(|| (*text).clone().into_bytes());
    }
    bytes
}

/// Whether a registry finding claims a judgement from a
/// spec copy the duplicate judge read Unknown: a plain spec
/// beside generated output of the same plain name with
/// differing or unread bytes. The gates view collapses the
/// duplicate to one entry, so the registry cannot see the
/// ambiguity; findings from the ambiguous copy wait beside
/// the duplicate unknown instead of proving a Fail.
fn duplicate_ambiguous_finding(rule: &str, policy_unknowns: &[String]) -> bool {
    matches!(
        rule,
        "name-target-mismatch"
            | "files-forbidden-path"
            | "rust-cargo-vendor-update"
            | "rust-service-missing"
            | "rust-service-unparsable"
            | "baselibs-stale-package"
            | "stale-changes-file"
    ) && policy_unknowns
        .iter()
        .any(|unknown| unknown.contains("duplicate entries carry the plain name"))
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
/// comparison — beside the downgrade policy judgement, the
/// signing delta guard (keyring/signature dropped or keyring
/// material changed against the target refuses for human
/// analysis; verification alone passes a dropped keyring
/// vacuously), the stale-changes validator (a `.changes`
/// naming no built (sub)package refuses; a rule the view
/// cannot judge is unknown, never a pass), and the registry
/// remainder rules, beside the source-policy judge (the
/// validator's `_service` mode/stray judgement folded in),
/// and the ingested Factory rules (keyring count,
/// forbidden `%files` paths, `baselibs.conf` references,
/// rust audit, Name/target), over the exact listing and
/// snapshot. The downgrade leg judges
/// the submitted EVR against the target EVR on every
/// target kind, Factory included, through the consumer
/// policy over the validator's full-EVR judgement: the
/// registry validators run beside it here do not include
/// the version-downgrade validator, whose verdict this
/// leg renders itself so a recorded override authorizes
/// its exact downgrade and an unjudgeable comparison
/// reads Unknown rather than Fail. An error finding or a
/// downgrade is Fail; warnings alone pass (the registry's own severity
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
        &evidence.effective_listing().keys().cloned().collect(),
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
    // candidate judges its proven expanded listing, whose
    // names are the submitted tree's; without one the plain
    // listing names `_link` plus local overrides only, so
    // its signing names are partial and prove neither a
    // drop nor a clean delta — unread, like an expanded
    // listing still carrying a `_link`. A git tree listing
    // names every committed file, `_link` included, and
    // judges as listed.
    let signing_listing = evidence.effective_listing();
    let candidate_linked = evidence.listing_kind == ListingKind::Obs
        && signing_listing
            .keys()
            .any(|name| listing_metadata(name) == Some(ListingMetadata::Link));
    // Constructed lazily: a linked candidate's state is
    // discarded unread, so its keyring bytes are never
    // cloned just to be thrown away.
    let current_signing = (!candidate_linked).then(|| {
        SigningState::from_names(
            signing_listing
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
        // policy findings even with no spec to judge, as do
        // the registry remainder rules the view can judge
        // (baselibs references, the Name/target stem over a
        // generated spec the listing names); a rule the view
        // cannot judge reports skipped and reads Unknown
        // beside the no-spec reason, never a pass.
        let byte_view = listing_package(evidence.effective_listing(), local, evidence.byte_files);
        let ctx = ValidationCtx {
            target_package: evidence.filing_package,
            ..ValidationCtx::default()
        };
        let remainder: [&dyn SourceValidator; 6] = [
            &ByteContentValidator,
            &StaleChangesValidator,
            &BaselibsValidator,
            &ForbiddenFilesPathsValidator,
            &RustServiceValidator,
            &NameTargetValidator,
        ];
        let byte_pairs: Vec<(String, String)> = remainder
            .iter()
            .flat_map(|validator| validator.validate(&byte_view, None, ctx))
            .filter(|finding| finding.severity == Severity::Error)
            .filter(|finding| !duplicate_ambiguous_finding(finding.rule, &policy.unknowns))
            .map(|finding| (finding.rule.to_string(), finding.message.clone()))
            .collect();
        let remainder_skipped: Vec<String> = remainder
            .iter()
            .flat_map(|validator| validator.skipped(&byte_view, None, ctx))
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
                .chain(remainder_skipped.iter())
                .map(String::as_str)
                .collect();
            return CheckOutcome::Fail {
                reason: fail_reason(&pairs, &unknowns),
            };
        }
        let mut reasons = vec!["branch snapshot carries no spec to validate".to_string()];
        reasons.extend(policy.unknowns.iter().cloned());
        reasons.extend(signing_delta.unknowns.iter().cloned());
        reasons.extend(remainder_skipped.iter().cloned());
        return CheckOutcome::Unknown {
            reason: reasons.join("; "),
        };
    }
    let unread = unread_text_files(evidence.effective_listing(), local);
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
            let downgrade = judge_downgrade(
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
        let remainder_skipped: Vec<String>;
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
            for name in evidence.effective_listing().keys() {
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
            let bytes = listing_bytes(evidence.effective_listing(), local, evidence.byte_files);
            let new_files = if bytes.is_empty() {
                new_files
            } else {
                new_files.with_file_bytes(bytes)
            };
            let base_files = evidence
                .target
                .map(|target| EffectivePackage::new(snapshot_pairs(target)));
            let committed = ListingCommitted {
                listing: evidence.effective_listing(),
            };
            let ctx = ValidationCtx {
                target_kind: evidence.target_project.map(target_kind_for),
                target_package: evidence.filing_package,
                downloader: evidence.url_downloader,
                committed: Some(&committed),
                ..ValidationCtx::default()
            };
            let spec_unread = unread.iter().any(|name| is_spec_file(name));
            remainder_skipped = [
                &StaleChangesValidator as &dyn SourceValidator,
                &BaselibsValidator,
                &ForbiddenFilesPathsValidator,
                &RustServiceValidator,
                &NameTargetValidator,
            ]
            .iter()
            .flat_map(|validator| validator.skipped(&new_files, base_files.as_ref(), ctx))
            .collect();
            pairs.extend(
                [
                    &CopyrightHolderValidator as &dyn SourceValidator,
                    &SourceFilesValidator,
                    &PatchesAppliedValidator,
                    &ByteContentValidator,
                    &SpecShapeValidator,
                    &StaleChangesValidator,
                    &BaselibsValidator,
                    &ForbiddenFilesPathsValidator,
                    &RustServiceValidator,
                    &NameTargetValidator,
                    &SourceUrlValidator,
                ]
                .iter()
                .flat_map(|validator| validator.validate(&new_files, base_files.as_ref(), ctx))
                .filter(|finding| finding.severity == Severity::Error)
                .filter(|finding| !(spec_unread && finding.rule == "source-file-unreferenced"))
                // A stale-changes finding is proven only
                // over every spec: an unread spec could
                // build the named package or mention the
                // file as a source, so the finding waits
                // and the rule's skipped line names the
                // unjudged remainder instead.
                .filter(|finding| !(spec_unread && finding.rule == "stale-changes-file"))
                // A baselibs reference is proven stale only
                // over every spec: an unread spec could build
                // the named package, so the finding waits and
                // the unread remainder reads Unknown instead.
                .filter(|finding| !(spec_unread && finding.rule == "baselibs-stale-package"))
                .filter(|finding| !duplicate_ambiguous_finding(finding.rule, &policy.unknowns))
                // An unread spec stands empty in the proven
                // view: its missing-Name/Version shape
                // findings are artifacts of the empty bytes,
                // never proven problems.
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
            unknowns.extend(remainder_skipped.iter().cloned());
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
        reasons.extend(remainder_skipped.iter().cloned());
        reasons.push(format!(
            "branch listing carries spec/changes the snapshot did not read: {}",
            unread.join(", ")
        ));
        return CheckOutcome::Unknown {
            reason: reasons.join("; "),
        };
    }
    let new_files = listing_package(evidence.effective_listing(), local, evidence.byte_files);
    let base_files = evidence
        .target
        .map(|target| EffectivePackage::new(snapshot_pairs(target)));
    let target_kind = evidence.target_project.map(target_kind_for);
    let committed = ListingCommitted {
        listing: evidence.effective_listing(),
    };
    let ctx = ValidationCtx {
        target_kind,
        target_package: evidence.filing_package,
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
        &StaleChangesValidator,
        &BaselibsValidator,
        &ForbiddenFilesPathsValidator,
        &RustServiceValidator,
        &NameTargetValidator,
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
    // The downgrade policy judgement over the snapshot spec bytes,
    // on every target kind. No base snapshot is its recorded
    // first-submission skip, which the no-base Unknown below
    // still refuses to stamp proven (the copyright comparison
    // never ran either).
    let local_pairs = snapshot_pairs(local);
    let target_pairs = evidence.target.map(snapshot_pairs);
    let downgrade = judge_downgrade(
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
        .filter(|finding| !duplicate_ambiguous_finding(finding.rule, &policy.unknowns))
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
    // A registry rule the scan could not judge is unknown,
    // never a silent pass beside the findings that did run:
    // the byte rules skip when the evidence carries no
    // bytes for a byte-judged file or a zip/signature shape
    // cannot be classified, and the stale-changes, baselibs,
    // forbidden %files, rust-service, and name-target rules
    // skip over unread or macro-bearing specs, unknown
    // defined services, unread bytes, an inexact spec
    // context, or no filing package named.
    let shape_skipped: Vec<String> = [
        &PatchesAppliedValidator as &dyn SourceValidator,
        &SpecShapeValidator,
        &ByteContentValidator,
        &StaleChangesValidator,
        &BaselibsValidator,
        &ForbiddenFilesPathsValidator,
        &RustServiceValidator,
        &NameTargetValidator,
    ]
    .iter()
    .flat_map(|validator| validator.skipped(&new_files, base_files.as_ref(), ctx))
    .collect();
    if !pairs.is_empty() {
        // A proven red on the bytes read stays Fail whatever
        // comparison could not run beside it; the unjudged
        // source-policy, signing, and registry comparisons
        // are named beside it, as on the spec-less and
        // unread paths.
        let unknowns: Vec<&str> = policy
            .unknowns
            .iter()
            .chain(signing_delta.unknowns.iter())
            .chain(shape_skipped.iter())
            .map(String::as_str)
            .collect();
        return CheckOutcome::Fail {
            reason: fail_reason(&pairs, &unknowns),
        };
    }
    if !policy.unknowns.is_empty()
        || !signing_delta.unknowns.is_empty()
        || !shape_skipped.is_empty()
    {
        let mut reasons = policy.unknowns.clone();
        reasons.extend(signing_delta.unknowns.iter().cloned());
        reasons.extend(shape_skipped.iter().cloned());
        return CheckOutcome::Unknown {
            reason: reasons.join("; "),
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
    // unjudgeable EVR comparison is named by the downgrade
    // judgement: both read Unknown, never Pass — on every
    // arm. A comparison that never ran against a present
    // base (a spec-less or disjoint side) is the same
    // unjudged verdict, never the recorded skip read as a
    // Pass.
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
    if let Some(skipped) = &downgrade.skipped {
        return CheckOutcome::Unknown {
            reason: skipped.clone(),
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
/// download the filing depends on is unjudged — never an
/// attested Pass.
fn download_files_outcome(evidence: &DaemonGateEvidence<'_>) -> CheckOutcome {
    let Some(local) = evidence.local else {
        return CheckOutcome::Unknown {
            reason: "no verified branch snapshot to judge download output".to_string(),
        };
    };
    let unread = unread_text_files(evidence.effective_listing(), local);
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
        .effective_listing()
        .keys()
        .filter_map(|name| {
            opensuse_source_validator::validators::generated_service_entry(name)
                .filter(|(service, _file)| *service == "download_files")
                .map(|(_service, file)| file)
        })
        .collect();
    if evidence
        .effective_listing()
        .keys()
        .any(|name| listing_metadata(name) == Some(ListingMetadata::Link))
    {
        return CheckOutcome::Unknown {
            reason: "branch listing carries an unresolved _link, so whether the linked tree has download output is unjudged".to_string(),
        };
    }
    if generated.is_empty() && !evidence.effective_listing().contains_key("_service") {
        return CheckOutcome::Pass;
    }
    let new_files = listing_package(evidence.effective_listing(), local, None);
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
            reason: "a spec source resolves to no file in the branch listing, so the download the filing depends on is unjudged".to_string(),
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
/// maintenance specified repository) — is Unknown:
/// unjudged, never filed on. A mixed matrix passes this leg:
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
/// one is RED, not merely unjudged.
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

/// One spec file handed to the daemon spec-cleaner step:
/// the exact snapshot name and bytes. Typed input is the
/// whole surface — the step stages only these files, never
/// a checkout, and no worker variant runs spec-cleaner
/// itself (container, Muse SSH, and external briefs all
/// leave cleaning to the daemon).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpecFileInput {
    pub name: String,
    pub text: String,
}

/// One spec file back from the daemon spec-cleaner step:
/// the cleaned bytes, whether they differ from the input,
/// and the bounded diff between them (empty when unchanged).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CleanedSpecFile {
    pub name: String,
    pub cleaned: String,
    pub diff: String,
    pub changed: bool,
}

/// The daemon spec-cleaner step's result: the cleaned files
/// and the gate verdict over them. Pass when full-mode
/// spec-cleaner leaves every spec byte-identical, Fail when
/// it would rewrite one (the reason names the first
/// difference and carries a bounded diagnostic excerpt,
/// not a patch a re-spawned worker applies), and
/// Unknown when the step cannot run — no image, no podman,
/// a container failure — never a host tool or an attested
/// fallback. `files` is empty on Unknown: no partial cleaned
/// claim rides beside an unjudged verdict.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpecCleanerOutcome {
    pub files: Vec<CleanedSpecFile>,
    pub verdict: CheckOutcome,
}

#[cfg_attr(any(test, feature = "test-support"), allow(dead_code))]
impl SpecCleanerOutcome {
    fn unknown(reason: String) -> Self {
        SpecCleanerOutcome {
            files: Vec::new(),
            verdict: CheckOutcome::Unknown { reason },
        }
    }
}

/// The daemon spec-cleaner step: typed spec files in,
/// cleaned files plus diff and verdict out.
pub trait SpecCleanerRunner {
    fn clean(&self, specs: &[SpecFileInput]) -> SpecCleanerOutcome;
}

/// No daemon spec-cleaner step configured: Unknown, never a
/// host spec-cleaner, a version check, or a worker claim.
#[cfg_attr(any(test, feature = "test-support"), allow(dead_code))]
pub struct UnavailableSpecCleaner {
    pub reason: std::borrow::Cow<'static, str>,
}

impl SpecCleanerRunner for UnavailableSpecCleaner {
    fn clean(&self, _specs: &[SpecFileInput]) -> SpecCleanerOutcome {
        SpecCleanerOutcome::unknown(self.reason.clone().into_owned())
    }
}

/// The shared unavailable spec-cleaner runner: production
/// starts here until the pipeline wires the container step
/// from the agent config, like the daemon grader.
#[cfg_attr(any(test, feature = "test-support"), allow(dead_code))]
pub static UNAVAILABLE_SPEC_CLEANER: UnavailableSpecCleaner = UnavailableSpecCleaner {
    reason: std::borrow::Cow::Borrowed(
        "daemon spec-cleaner step unavailable: no container image is configured for it, so the leg is unjudged, never judged by a host tool",
    ),
};

/// The mount point of the spec staging dir inside the
/// spec-cleaner container: the typed spec files are the
/// only writable path and the only mount.
#[cfg_attr(any(test, feature = "test-support"), allow(dead_code))]
const SPEC_CLEANER_MOUNT: &str = "/specs";

/// How long one daemon spec-cleaner container run may take:
/// a hung container is Unknown, never a wedged gate.
#[cfg_attr(any(test, feature = "test-support"), allow(dead_code))]
const SPEC_CLEANER_TIMEOUT_SECS: u64 = 120;

/// The largest cleaned spec the step reads back: generous
/// beside any real spec, bounded against a container
/// filling the staging mount.
#[cfg_attr(any(test, feature = "test-support"), allow(dead_code))]
const SPEC_CLEANER_MAX_OUTPUT_BYTES: u64 = 16 * 1024 * 1024;

/// The `podman run` argv for one daemon spec-cleaner step,
/// as a pure function so the isolation shape is pinned by a
/// unit test: removed on exit, named (so a timeout can
/// force-remove it), `--pull=never` (the configured image
/// must already exist daemon-side; the step never reaches a
/// registry), no network, no host proxy environment copied
/// in, no capabilities, no new privileges, bounded pids and
/// memory, a read-only root filesystem with tmpfs scratch,
/// one read-write mount holding only the typed spec files,
/// `HOME` on the tmpfs, then the image spec-cleaner by
/// absolute path in full mode over the spec names. No
/// checkout mount, no credential, config, or socket mount,
/// and no host spec-cleaner or version check anywhere in
/// the shape.
#[cfg_attr(any(test, feature = "test-support"), allow(dead_code))]
pub fn spec_cleaner_container_argv(
    image: &str,
    staging: &std::path::Path,
    run_as: &str,
    container_name: &str,
    spec_names: &[String],
) -> Vec<String> {
    let mut argv: Vec<String> = [
        "run",
        "--rm",
        "--pull=never",
        "--name",
        container_name,
        "--user",
        run_as,
        // Rootless mapping: keep-id makes the container uid
        // the staging owner, so the cleaned specs stay
        // writable and daemon-owned.
        "--userns=keep-id",
        "--network=none",
        // Podman copies host proxy variables into the
        // container by default; they can carry credentials
        // and must never cross into the cleaner.
        "--http-proxy=false",
        "--cap-drop=ALL",
        "--security-opt=no-new-privileges",
        "--pids-limit=256",
        "--memory=2g",
        "--read-only",
        "--tmpfs=/tmp:rw,nosuid,nodev,size=256m",
        "--tmpfs=/var/tmp:rw,nosuid,nodev,size=64m",
        "-v",
    ]
    .iter()
    .map(|arg| arg.to_string())
    .collect();
    argv.push(format!("{}:{SPEC_CLEANER_MOUNT}:rw,Z", staging.display()));
    argv.extend(
        [
            "-w",
            SPEC_CLEANER_MOUNT,
            "-e",
            "HOME=/tmp",
            "--entrypoint",
            "/usr/local/bin/spec-cleaner",
            image,
            "-i",
            "--remove-groups",
            "--suse-copyright",
        ]
        .iter()
        .map(|arg| arg.to_string()),
    );
    // `./` prefix: a spec name spelling an option
    // (`-foo.spec`) is a file argument, never a flag.
    argv.extend(spec_names.iter().map(|name| format!("./{name}")));
    argv
}

/// The daemon spec-cleaner step in the configured container
/// image: the daemon stages the typed spec files alone in a
/// fresh temp dir, runs the image's spec-cleaner over them
/// in the isolated container
/// ([`spec_cleaner_container_argv`]), and reads the cleaned
/// files back. The worker never runs spec-cleaner — not in
/// its container, not over SSH, not in a watcher container —
/// and no host tool or version check stands in for the
/// image: an empty image, a missing podman, or a failed
/// container reads Unknown.
#[cfg_attr(any(test, feature = "test-support"), allow(dead_code))]
pub struct ContainerSpecCleaner {
    image: String,
    program: std::path::PathBuf,
}

#[cfg_attr(any(test, feature = "test-support"), allow(dead_code))]
impl ContainerSpecCleaner {
    pub fn new(image: impl Into<String>) -> Self {
        ContainerSpecCleaner {
            image: image.into(),
            program: std::path::PathBuf::from("podman"),
        }
    }

    /// The same step over a scripted container runtime, so
    /// tests drive the exec shape (staging, argv, cleaned
    /// output) without a real image.
    #[cfg(test)]
    pub(crate) fn with_program(image: impl Into<String>, program: std::path::PathBuf) -> Self {
        ContainerSpecCleaner {
            image: image.into(),
            program,
        }
    }
}

impl SpecCleanerRunner for ContainerSpecCleaner {
    fn clean(&self, specs: &[SpecFileInput]) -> SpecCleanerOutcome {
        run_container_spec_cleaner(&self.program, &self.image, specs)
    }
}

/// A process-unique spec-cleaner container name, so a
/// timeout force-removes exactly the container it started.
#[cfg_attr(any(test, feature = "test-support"), allow(dead_code))]
fn spec_cleaner_container_name() -> String {
    static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    format!("freshcrab-spec-cleaner-{}-{n}", std::process::id())
}

/// One daemon spec-cleaner container run over `specs`,
/// judged by byte comparison. Split from
/// [`ContainerSpecCleaner`] so tests drive it with a fake
/// container runtime.
#[cfg_attr(any(test, feature = "test-support"), allow(dead_code))]
fn run_container_spec_cleaner(
    program: &std::path::Path,
    image: &str,
    specs: &[SpecFileInput],
) -> SpecCleanerOutcome {
    run_container_spec_cleaner_with(
        program,
        image,
        specs,
        std::time::Duration::from_secs(SPEC_CLEANER_TIMEOUT_SECS),
        &|name| std::env::var_os(name),
    )
}

/// [`run_container_spec_cleaner`] with the wait bound and
/// the daemon-environment lookup injected, so tests pin the
/// podman client's environment (run and timeout
/// force-remove alike) and the timeout path without waiting
/// out the production bound or mutating the process
/// environment.
#[cfg_attr(any(test, feature = "test-support"), allow(dead_code))]
fn run_container_spec_cleaner_with(
    program: &std::path::Path,
    image: &str,
    specs: &[SpecFileInput],
    timeout: std::time::Duration,
    lookup: &dyn Fn(&str) -> Option<std::ffi::OsString>,
) -> SpecCleanerOutcome {
    if image.trim().is_empty() {
        return SpecCleanerOutcome::unknown(
            "daemon spec-cleaner step unavailable: no container image is configured for it, so the leg is unjudged, never judged by a host tool"
                .to_string(),
        );
    }
    if image.starts_with('-') || image.chars().any(char::is_whitespace) {
        return SpecCleanerOutcome::unknown(format!(
            "daemon spec-cleaner container image {image:?} is not a plain image name; the leg is unjudged"
        ));
    }
    if specs.is_empty() {
        return SpecCleanerOutcome::unknown(
            "no spec files handed to the daemon spec-cleaner step".to_string(),
        );
    }
    // Every input names one plain spec file: a path, a
    // non-spec name, or a duplicate refuses the whole step
    // Unknown rather than staging a crafted name outside
    // the staging dir or silently dropping a spec.
    let mut names: Vec<String> = Vec::with_capacity(specs.len());
    for spec in specs {
        let plain = std::path::Path::new(&spec.name)
            .file_name()
            .and_then(|name| name.to_str())
            .filter(|name| *name == spec.name && is_spec_file(name));
        let Some(name) = plain else {
            return SpecCleanerOutcome::unknown(format!(
                "spec name {:?} names no plain spec file",
                spec.name
            ));
        };
        if names.iter().any(|seen| seen == name) {
            return SpecCleanerOutcome::unknown(format!(
                "duplicate spec file {name:?} handed to the daemon spec-cleaner step"
            ));
        }
        names.push(name.to_string());
    }
    let dir = match tempfile::tempdir().map_err(|e| {
        SpecCleanerOutcome::unknown(format!(
            "cannot stage specs for the daemon spec-cleaner step: {e}"
        ))
    }) {
        Ok(dir) => dir,
        Err(outcome) => return outcome,
    };
    for spec in specs {
        if let Err(err) = std::fs::write(dir.path().join(&spec.name), &spec.text) {
            return SpecCleanerOutcome::unknown(format!(
                "cannot stage specs for the daemon spec-cleaner step: {err}"
            ));
        }
    }
    #[cfg(unix)]
    let run_as = {
        use std::os::unix::fs::MetadataExt as _;
        match std::fs::metadata(dir.path()) {
            Ok(meta) => format!("{}:{}", meta.uid(), meta.gid()),
            Err(_) => "1000:1000".to_string(),
        }
    };
    #[cfg(not(unix))]
    let run_as = "1000:1000".to_string();
    let container_name = spec_cleaner_container_name();
    let argv = spec_cleaner_container_argv(image, dir.path(), &run_as, &container_name, &names);
    let mut command = std::process::Command::new(program);
    // The podman client keeps only the runtime/config
    // selectors it resolves its own state through; daemon
    // credentials never ride into the child, and the
    // container environment is the argv's explicit HOME
    // alone (`--http-proxy=false` keeps host proxy values
    // out). Stdin/stdout/stderr are null: stderr is
    // discarded, never piped unread to stall the container
    // on a full pipe, and no reason string uses it.
    crate::live_executor::scrub_podman_env_from(&mut command, lookup);
    let mut child = match command
        .args(&argv)
        .current_dir(dir.path())
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
    {
        Ok(child) => child,
        Err(err) => {
            return SpecCleanerOutcome::unknown(format!(
                "daemon spec-cleaner container cannot start (podman unavailable?): {err}"
            ));
        }
    };
    let deadline = std::time::Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if std::time::Instant::now() < deadline => {
                std::thread::sleep(std::time::Duration::from_millis(50));
            }
            Ok(None) => {
                // Kill the client and force-remove the named
                // container: killing podman alone can leave
                // the cleaner running past the bound.
                let _ = child.kill();
                let _ = child.wait();
                let mut remove = std::process::Command::new(program);
                // The force-remove resolves the container
                // through the same configured store/connection
                // as the run, so it takes the same scrubbed
                // podman environment.
                crate::live_executor::scrub_podman_env_from(&mut remove, lookup);
                if let Ok(mut remove_child) = remove
                    .args(["rm", "--force", &container_name])
                    .stdin(std::process::Stdio::null())
                    .stdout(std::process::Stdio::null())
                    .stderr(std::process::Stdio::null())
                    .spawn()
                {
                    // Bounded like the run itself: a wedged
                    // runtime must not wedge the gate on the
                    // cleanup either.
                    let remove_deadline =
                        std::time::Instant::now() + std::time::Duration::from_secs(10);
                    loop {
                        match remove_child.try_wait() {
                            Ok(Some(_)) => break,
                            Ok(None) if std::time::Instant::now() < remove_deadline => {
                                std::thread::sleep(std::time::Duration::from_millis(50));
                            }
                            _ => {
                                let _ = remove_child.kill();
                                let _ = remove_child.wait();
                                break;
                            }
                        }
                    }
                }
                return SpecCleanerOutcome::unknown(format!(
                    "daemon spec-cleaner container did not finish within {timeout:?}"
                ));
            }
            Err(err) => {
                return SpecCleanerOutcome::unknown(format!(
                    "daemon spec-cleaner container wait failed: {err}"
                ));
            }
        }
    };
    if !status.success() {
        return SpecCleanerOutcome::unknown(format!(
            "daemon spec-cleaner container exited {status} on the branch specs (image {image:?} absent or the cleaner failed; the leg is unjudged, never judged by a host tool)"
        ));
    }
    let mut files = Vec::with_capacity(specs.len());
    for spec in specs {
        // The staging mount is container-writable: a cleaned
        // spec swapped for a symlink (or grown without
        // bound) is refused Unknown, never read through to a
        // host path or into an unbounded allocation.
        let staged = dir.path().join(&spec.name);
        match std::fs::symlink_metadata(&staged) {
            Ok(meta)
                if meta.file_type().is_file() && meta.len() <= SPEC_CLEANER_MAX_OUTPUT_BYTES => {}
            Ok(_) => {
                return SpecCleanerOutcome::unknown(format!(
                    "daemon spec-cleaner output for {:?} is not a bounded regular file; the leg is unjudged",
                    spec.name
                ));
            }
            Err(err) => {
                return SpecCleanerOutcome::unknown(format!(
                    "cannot read daemon spec-cleaner output for {:?}: {err}",
                    spec.name
                ));
            }
        }
        match std::fs::read_to_string(&staged) {
            Ok(cleaned) => {
                let changed = cleaned != spec.text;
                let diff = if changed {
                    spec_cleaner_diff(&spec.name, &spec.text, &cleaned)
                } else {
                    String::new()
                };
                files.push(CleanedSpecFile {
                    name: spec.name.clone(),
                    cleaned,
                    diff,
                    changed,
                });
            }
            Err(err) => {
                return SpecCleanerOutcome::unknown(format!(
                    "cannot read daemon spec-cleaner output for {:?}: {err}",
                    spec.name
                ));
            }
        }
    }
    let verdict = match files.iter().find(|file| file.changed) {
        None => CheckOutcome::Pass,
        Some(file) => {
            let original = specs
                .iter()
                .find(|spec| spec.name == file.name)
                .map(|spec| spec.text.as_str())
                .unwrap_or_default();
            CheckOutcome::Fail {
                reason: format!(
                    "daemon spec-cleaner container would rewrite {:?} ({}); the diff below is a bounded diagnostic excerpt, not a patch to apply: edit the spec so the daemon cleaner leaves it unchanged, addressing the shown changes, then rebuild and let collect re-clean it:\n{}",
                    file.name,
                    spec_cleaner_first_difference(original, &file.cleaned),
                    bounded_reason_diff(&file.diff),
                ),
            }
        }
    };
    SpecCleanerOutcome { files, verdict }
}

/// The bounded diff between a spec and its cleaned form:
/// common leading/trailing lines trimmed, the changed block
/// as `-`/`+` lines under a unified header. Bounded so one
/// rewritten spec cannot mint an outcome as large as the
/// spec; the cleaned text itself rides beside it in
/// [`CleanedSpecFile::cleaned`].
#[cfg_attr(any(test, feature = "test-support"), allow(dead_code))]
fn spec_cleaner_diff(name: &str, original: &str, cleaned: &str) -> String {
    const MAX_DIFF_CHARS: usize = 16_384;
    let before: Vec<&str> = original.lines().collect();
    let after: Vec<&str> = cleaned.lines().collect();
    let mut start = 0;
    while start < before.len() && start < after.len() && before[start] == after[start] {
        start += 1;
    }
    let mut before_end = before.len();
    let mut after_end = after.len();
    while before_end > start && after_end > start && before[before_end - 1] == after[after_end - 1]
    {
        before_end -= 1;
        after_end -= 1;
    }
    let name = format!("{name:?}");
    let mut diff = format!(
        "--- a/{name}\n+++ b/{name}\n@@ -{},{} +{},{} @@\n",
        start + 1,
        before_end - start,
        start + 1,
        after_end - start,
    );
    for line in &before[start..before_end] {
        diff.push('-');
        diff.push_str(line);
        diff.push('\n');
    }
    for line in &after[start..after_end] {
        diff.push('+');
        diff.push_str(line);
        diff.push('\n');
    }
    if before[start..before_end].is_empty() && after[start..after_end].is_empty() {
        diff.push_str("(trailing newline or line endings only)\n");
    }
    if diff.chars().count() > MAX_DIFF_CHARS {
        let head: String = diff.chars().take(MAX_DIFF_CHARS).collect();
        return format!("{head}... (diff truncated)\n");
    }
    diff
}

/// The cleaned diff as it rides in a Fail reason: bounded
/// tighter than the typed diff (the reason flows into the
/// handoff record a re-spawned worker reads) and control
/// characters escaped, never raw into the reason.
#[cfg_attr(any(test, feature = "test-support"), allow(dead_code))]
fn bounded_reason_diff(diff: &str) -> String {
    const MAX_REASON_DIFF_CHARS: usize = 1_200;
    let mut out = String::new();
    for ch in diff.chars() {
        match ch {
            '\n' | '\t' => out.push(ch),
            ch if ch.is_control() => out.extend(ch.escape_debug()),
            ch => out.push(ch),
        }
        if out.chars().count() > MAX_REASON_DIFF_CHARS {
            let head: String = out.chars().take(MAX_REASON_DIFF_CHARS).collect();
            return format!("{head}... (diff truncated)");
        }
    }
    out.trim_end().to_string()
}

/// The first line spec-cleaner would add, drop, or change,
/// for the Fail reason: a refusal naming only "would
/// rewrite" leaves the worker unable to see the lines at
/// issue. Each side is
/// bounded, so one long line cannot mint a reason as large
/// as the spec; control characters ride escaped, never raw
/// into the reason.
#[cfg_attr(any(test, feature = "test-support"), allow(dead_code))]
fn spec_cleaner_first_difference(original: &str, cleaned: &str) -> String {
    fn bounded(line: &str) -> String {
        const MAX_LINE_CHARS: usize = 120;
        if line.chars().count() <= MAX_LINE_CHARS {
            return format!("{line:?}");
        }
        let head: String = line.chars().take(MAX_LINE_CHARS).collect();
        format!("{head:?}... (truncated)")
    }
    let mut original_lines = original.lines();
    let mut cleaned_lines = cleaned.lines();
    let mut line_number = 1usize;
    loop {
        match (original_lines.next(), cleaned_lines.next()) {
            (Some(before), Some(after)) if before == after => line_number += 1,
            (Some(before), Some(after)) => {
                return format!(
                    "first difference at line {line_number}: - {} + {}",
                    bounded(before),
                    bounded(after)
                );
            }
            (None, Some(after)) => {
                return format!(
                    "first difference at line {line_number}: + {}",
                    bounded(after)
                );
            }
            (Some(before), None) => {
                return format!(
                    "first difference at line {line_number}: - {}",
                    bounded(before)
                );
            }
            (None, None) => {
                return "no line-content difference: trailing newline or line endings only"
                    .to_string();
            }
        }
    }
}

/// The spec-cleaner family outcome over the verified
/// snapshot: every spec in the snapshot handed to the
/// daemon step in one typed run — a multi-spec package's
/// second spec is cleaned or the family does not pass.
/// Fail when any spec would be rewritten (a proven red on
/// exact bytes), else Unknown when the step cannot judge,
/// else Pass. No snapshot or no spec is Unknown.
pub fn spec_cleaner_outcome(
    runner: &dyn SpecCleanerRunner,
    local: Option<&PackageSnapshot>,
) -> CheckOutcome {
    let Some(local) = local else {
        return CheckOutcome::Unknown {
            reason: "no verified branch snapshot to clean".to_string(),
        };
    };
    let specs: Vec<SpecFileInput> = local
        .files
        .iter()
        .filter(|(name, _)| is_spec_file(name))
        .map(|(name, text)| SpecFileInput {
            name: name.clone(),
            text: text.clone(),
        })
        .collect();
    if specs.is_empty() {
        return CheckOutcome::Unknown {
            reason: "branch snapshot carries no spec to clean".to_string(),
        };
    }
    runner.clean(&specs).verdict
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
/// the judged branch listing — the proven expanded listing
/// when the evidence carries one, else the plain listing —
/// every entry under its plain name (a service-generated
/// artifact is still a prebuilt
/// binary in the sources), `_link`/`_aggregate`/`_service`
/// metadata excluded by plain name like the other listing
/// legs (see [`listing_metadata`]). A prebuilt
/// artifact is Fail naming it, except an exact plain name in
/// `allow` (the package's `source_binaries_allow:` override: a
/// legitimately shipped firmware/blob file, still a judged
/// name, exempt by exact spelling only). A `_link` in the
/// judged listing leaves the linked files unjudged — an
/// unproven expansion judged by its plain listing, or an
/// expanded listing still carrying a link — so a clean scan
/// beside one reads Unknown naming them; a proven expanded
/// listing without a `_link` judges whole, Pass or Fail on
/// its own names. `_aggregate` and the `_service`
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
/// UNJUDGED residual, not another attested leg: the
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
    let effective_listing = evidence.effective_listing();
    let source_validator = source_validator_outcome(&evidence);
    let download_files = download_files_outcome(&evidence);
    // A listing spec/changes the snapshot did not read leaves
    // the changelog and spec-cleaner family judging a partial
    // view: a Pass there is unproven and reads Unknown. A Fail
    // on the exact bytes that were read stays Fail — it is
    // proven red whatever the unread file holds.
    let unread = evidence
        .local
        .map(|local| unread_text_files(evidence.effective_listing(), local))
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
    // build-cell leg and the daemon spec-cleaner container leg.
    let parse_surface = GateOutcome::unknown(
        GateCheck::ParseSurface,
        CheckOutcome::Note {
            detail: "no daemon parse scan over every spec in the listing; \
                     parse evidence is the rpmspec and spec-cleaner legs"
                .to_string(),
        },
    );
    let branch_attestation = if effective_listing.is_empty() {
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
                effective_listing,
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

// ---------------------------------------------------------------------
// Pool route
// ---------------------------------------------------------------------

mod pool;

#[cfg(test)]
pub use pool::{PoolGateInput, pool_stamp_key};
pub use pool::{PoolRefusal, PoolRoute, pool_gate_input, pool_route, record_pool_stamp_from_gate};

#[cfg(test)]
mod tests;
